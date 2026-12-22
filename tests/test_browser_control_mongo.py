"""Stage 3B.3 tests: Async MongoDB browser-control REST, WebSocket, and kick revocation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.browser_control import BrowserControlPlane, build_browser_router  # noqa: E402
from app.repositories import RoomMembershipRepository, UserRepository  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def browser_mongo_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_stage3b3_syncstream.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "stage3b3-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "stage3b3-test-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import app.database as db_mod
    import app.main as main_mod

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db_mod.engine = engine
    db_mod.SessionLocal = session_factory
    main_mod.engine = engine
    main_mod.SessionLocal = session_factory
    db_mod.Base.metadata.create_all(bind=engine)

    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.peak_users.clear()
    main_mod.room_manager.latencies.clear()
    main_mod.room_manager.connections.clear()
    main_mod.viewer_ready_db.clear()
    main_mod.browser_control_plane.permissions.clear()
    main_mod.browser_control_plane.clients.clear()
    main_mod.browser_control_plane.video_clients.clear()
    main_mod.browser_control_plane.audio_clients.clear()
    main_mod._clear_user_summary_cache()

    mock_mongo_db = make_mock_db()

    async def fake_connect_to_mongo():
        db_mod._mongo_db = mock_mongo_db
        db_mod._mongo_connected = True
        return True

    async def fake_close_mongo_connection():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect_to_mongo)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close_mongo_connection)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect_to_mongo)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close_mongo_connection)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_db", mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_connected", True)

    worker_calls: list[tuple[str, str, dict | None, dict | None]] = []

    async def fake_call_worker(method, path, json_body=None, params=None):
        worker_calls.append((method, path, json_body, params))
        if path == "/internal/sessions/ensure":
            is_priv = bool((json_body or {}).get("isPrivate"))
            rc = (json_body or {}).get("roomCode", "")
            user = (json_body or {}).get("username", "")
            return {
                "sessionKey": f"private:{rc}:{user}" if is_priv else f"shared:{rc}",
                "roomCode": rc,
                "isPrivate": is_priv,
                "ownerUsername": user if is_priv else (json_body or {}).get("hostUsername", ""),
                "activeTabId": "tab-1",
                "tabs": [{"tabId": "tab-1", "title": "New Tab", "url": "about:blank", "loading": False, "canGoBack": False, "canGoForward": False, "error": None}],
                "maxTabs": 6,
                "adBlockingEnabled": True,
                "trackerProtectionEnabled": True,
                "popupBlockingEnabled": True,
                "compatibilityMode": "standard",
                "sharedLoginEnabled": False,
                "stats": {"adsBlocked": 0, "trackersBlocked": 0, "popupsBlocked": 0},
                "history": [],
                "viewport": {"width": 1280, "height": 720},
            }
        if path == "/internal/sessions/action":
            return {"result": {"ok": True}, "state": {"roomCode": (json_body or {}).get("roomCode"), "tabs": []}}
        if path == "/internal/sessions/policy":
            return {"ok": True, **(json_body or {}).get("policy", {})}
        if path == "/internal/sessions/history/clear":
            return {"ok": True, "history": []}
        return {"ok": True}

    monkeypatch.setattr(main_mod.browser_control_plane, "call_worker", fake_call_worker)

    sent_pins: dict[str, str] = {}

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_pins[to_email] = pin

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    with TestClient(main_mod.app) as client:
        client.sent_pins = sent_pins  # type: ignore[attr-defined]
        yield client, main_mod, mock_mongo_db, worker_calls


def _register_and_login(client: TestClient, username: str, password: str = "PassWord!123") -> str:
    email = f"{username}@example.com"
    assert (
        client.post(
            "/api/auth/register",
            json={"username": username, "email": email, "password": password, "confirmPassword": password},
        ).status_code
        == 200
    )
    assert (
        client.post("/api/auth/verify-email", json={"email": email, "pin": client.sent_pins[email]}).status_code
        == 200
    )
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200
    return login.json()["token"]


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _stomp_frame(cmd: str, headers: dict, body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{cmd}\n{hdrs}\n\n{body}\x00"


def test_async_callbacks_awaited_directly_by_browser_router():
    calls = {"membership": 0, "creator": 0, "active_members": 0}
    cp = BrowserControlPlane()

    async def fake_call_worker(method, path, json_body=None, params=None):
        return {"ok": True, "roomCode": (json_body or {}).get("roomCode", "")}

    cp.call_worker = fake_call_worker

    async def fake_user():
        return {"id": "u1", "mongoId": "u1", "username": "host1", "role": "ROLE_USER"}

    async def fake_membership(code: str, username: str):
        calls["membership"] += 1
        return {"code": code, "creator": {"username": "host1"}, "active": True}

    async def fake_creator(code: str, user: dict):
        calls["creator"] += 1
        return {"code": code, "creator": {"username": "host1"}, "active": True}

    async def fake_active_members(code: str) -> set[str]:
        calls["active_members"] += 1
        return {"host1", "viewer1"}

    test_app = FastAPI()
    test_app.include_router(
        build_browser_router(
            control_plane=cp,
            get_current_user=fake_user,
            verify_jwt_fn=lambda tok: "host1",
            ensure_room_membership_fn=fake_membership,
            require_room_creator_fn=fake_creator,
            get_active_members_fn=fake_active_members,
        )
    )

    with TestClient(test_app) as client:
        assert client.get("/api/rooms/ABCD12/browser/permissions").status_code == 200
        assert (
            client.post("/api/rooms/ABCD12/browser/control/grant", json={"targetUsername": "viewer1"}).status_code
            == 200
        )
        with client.websocket_connect("/ws-browser/ABCD12") as ws:
            ws.send_text(json.dumps({"type": "AUTH", "token": "ok", "mode": "shared"}))
            assert json.loads(ws.receive_text())["type"] == "AUTH_OK"

    assert calls["membership"] == 2
    assert calls["creator"] == 1
    assert calls["active_members"] == 1


@pytest.mark.asyncio
async def test_browser_rest_authorization_active_ended_and_kicked(browser_mongo_env):
    client, main_mod, mock_mongo_db, _ = browser_mongo_env
    tok_host = _register_and_login(client, "br_host")
    tok_member = _register_and_login(client, "br_member")
    tok_outsider = _register_and_login(client, "br_outsider")
    tok_inactive = _register_and_login(client, "br_inactive")

    room = client.post("/api/rooms", json={"name": "Browser Auth Room"}, headers=_headers(tok_host)).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_member)).status_code == 200
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_inactive)).status_code == 200

    # 1. Creator & active member REST permissions
    assert client.post(f"/api/rooms/{code}/browser/session", headers=_headers(tok_host)).status_code == 200
    assert client.get(f"/api/rooms/{code}/browser/permissions", headers=_headers(tok_member)).status_code == 200
    assert (
        client.post(
            f"/api/rooms/{code}/browser/control/grant",
            json={"targetUsername": "br_member"},
            headers=_headers(tok_host),
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/rooms/{code}/browser/action",
            json={"isPrivate": False, "action": "navigate", "url": "https://example.com"},
            headers=_headers(tok_member),
        ).status_code
        == 200
    )
    assert client.post(f"/api/rooms/{code}/browser/control/revoke", headers=_headers(tok_host)).status_code == 200
    assert (
        client.post(
            f"/api/rooms/{code}/browser/action",
            json={"isPrivate": False, "action": "navigate", "url": "https://example.com"},
            headers=_headers(tok_member),
        ).status_code
        == 403
    )

    # 2. Non-member rejected across browser REST endpoints
    assert client.post(f"/api/rooms/{code}/browser/session", headers=_headers(tok_outsider)).status_code == 403
    assert client.get(f"/api/rooms/{code}/browser/permissions", headers=_headers(tok_outsider)).status_code == 403
    assert (
        client.post(
            f"/api/rooms/{code}/browser/action",
            json={"isPrivate": True, "action": "navigate", "url": "https://example.com"},
            headers=_headers(tok_outsider),
        ).status_code
        == 403
    )

    # 3. Deactivated user account rejected (401)
    inact_doc = await UserRepository(mock_mongo_db).get_by_username("br_inactive")
    await UserRepository(mock_mongo_db).set_active(inact_doc["_id"], False)
    assert client.get(f"/api/rooms/{code}/browser/permissions", headers=_headers(tok_inactive)).status_code == 401

    # 4. Deactivated MongoDB membership rejected even if user lingers in in-memory room_manager
    main_mod.room_manager.add_member(code, "br_member")
    await RoomMembershipRepository(mock_mongo_db).deactivate_membership(room_code=code, username="br_member")
    active_members = await main_mod.get_active_members_async(code)
    assert "br_member" not in active_members
    assert "br_host" in active_members
    assert client.get(f"/api/rooms/{code}/browser/permissions", headers=_headers(tok_member)).status_code == 403
    assert (
        client.post(
            f"/api/rooms/{code}/browser/control/grant",
            json={"targetUsername": "br_member"},
            headers=_headers(tok_host),
        ).status_code
        == 400
    )

    # 5. Ended/inactive room rejected (410)
    assert client.delete(f"/api/rooms/{code}", headers=_headers(tok_host)).status_code == 200
    assert client.post(f"/api/rooms/{code}/browser/session", headers=_headers(tok_host)).status_code == 410
    assert client.get(f"/api/rooms/{code}/browser/permissions", headers=_headers(tok_host)).status_code == 410


@pytest.mark.asyncio
async def test_browser_video_audio_websockets_auth_query_token_and_no_per_frame_queries(
    browser_mongo_env, monkeypatch
):
    client, main_mod, mock_mongo_db, _ = browser_mongo_env
    tok_host = _register_and_login(client, "wsb_host")
    tok_member = _register_and_login(client, "wsb_member")
    tok_outsider = _register_and_login(client, "wsb_outsider")

    room = client.post("/api/rooms", json={"name": "WS Browser Room"}, headers=_headers(tok_host)).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_member)).status_code == 200

    # 1. Query-parameter JWT tokens rejected on all 3 WebSockets
    for path in (f"/ws-browser/{code}?token={tok_host}", f"/ws-browser/{code}/video?token={tok_host}", f"/ws-browser/{code}/audio?token={tok_host}"):
        with client.websocket_connect(path) as ws:
            msg = json.loads(ws.receive_text())
            assert msg["type"] == "ERROR"
            assert "not permitted" in msg["message"]

    # 2. Invalid JWT & non-member rejected on control, video, audio WS
    for path in (f"/ws-browser/{code}", f"/ws-browser/{code}/video", f"/ws-browser/{code}/audio"):
        with client.websocket_connect(path) as ws:
            ws.send_text(json.dumps({"type": "AUTH", "token": "bad.token.sig", "mode": "shared"}))
            assert json.loads(ws.receive_text())["type"] == "ERROR"
        with client.websocket_connect(path) as ws:
            ws.send_text(json.dumps({"type": "AUTH", "token": tok_outsider, "mode": "shared"}))
            assert json.loads(ws.receive_text())["type"] == "ERROR"

    # 3. Live ACTION rechecks MongoDB membership; revocation blocks subsequent actions on open WS
    with client.websocket_connect(f"/ws-browser/{code}") as ws_mem:
        ws_mem.send_text(json.dumps({"type": "AUTH", "token": tok_member, "mode": "shared"}))
        auth_ok = json.loads(ws_mem.receive_text())
        assert auth_ok["type"] == "AUTH_OK"
        assert json.loads(ws_mem.receive_text())["type"] == "STATE"

        # Unauthorized action when host holds control
        ws_mem.send_text(json.dumps({"type": "ACTION", "payload": {"action": "click", "x": 10, "y": 10}}))
        denied_msg = json.loads(ws_mem.receive_text())
        assert denied_msg["type"] == "ERROR"
        assert "Control denied" in denied_msg["message"]

        # Revoke member in MongoDB while WS is open -> next ACTION rejected immediately and socket closes
        await RoomMembershipRepository(mock_mongo_db).deactivate_membership(room_code=code, username="wsb_member")
        ws_mem.send_text(json.dumps({"type": "ACTION", "payload": {"action": "click", "x": 10, "y": 10}}))
        revoked_msg = json.loads(ws_mem.receive_text())
        assert revoked_msg["type"] == "ERROR"
        assert "not a member" in revoked_msg["message"]

    # Re-activate member for media streaming test
    mem_doc = await UserRepository(mock_mongo_db).get_by_username("wsb_member")
    await RoomMembershipRepository(mock_mongo_db).upsert_membership(
        room_id=room["id"], room_code=code, user_id=mem_doc["_id"], username="wsb_member"
    )

    # 4. Media frame delivery MUST NOT invoke MongoDB queries per frame
    query_calls = 0
    orig_find_one = mock_mongo_db["room_memberships"].find_one

    async def counted_find_one(*args, **kwargs):
        nonlocal query_calls
        query_calls += 1
        return await orig_find_one(*args, **kwargs)

    monkeypatch.setattr(mock_mongo_db["room_memberships"], "find_one", counted_find_one)

    with (
        client.websocket_connect(f"/ws-browser/{code}/video") as ws_vid,
        client.websocket_connect(f"/ws-browser/{code}/audio") as ws_aud,
    ):
        ws_vid.send_text(json.dumps({"type": "AUTH", "token": tok_member, "mode": "shared", "clientId": "c1"}))
        assert json.loads(ws_vid.receive_text())["type"] == "VIDEO_AUTH_OK"

        ws_aud.send_text(json.dumps({"type": "AUTH", "token": tok_member, "mode": "shared"}))
        assert json.loads(ws_aud.receive_text())["type"] == "AUDIO_AUTH_OK"

        from app.browser_control import VIDEO_FRAME_HDR_STRUCT

        calls_after_auth = query_calls
        room_bytes = code.encode("utf-8")
        tab_bytes = b"tab-1"
        for seq in range(1, 6):
            jpeg = b"\xff\xd8" + bytes([seq]) * 16
            pkt = (
                VIDEO_FRAME_HDR_STRUCT.pack(
                    b"SV", 1, 0, 1280, 720, float(seq * 16), len(jpeg), len(room_bytes), 0, len(tab_bytes)
                )
                + room_bytes
                + tab_bytes
                + jpeg
            )
            client.portal.call(main_mod.browser_control_plane._route_worker_binary_frame, pkt)
            rx_vid = ws_vid.receive_bytes()
            assert rx_vid == pkt

            client.portal.call(
                main_mod.browser_control_plane._route_worker_audio,
                {
                    "roomCode": code,
                    "isPrivate": False,
                    "isYouTube": False,
                    "ownerUsername": "",
                    "seq": seq,
                    "tsMs": float(seq * 20),
                    "reset": False,
                },
                b"\x01\x02\x03\x04",
            )
            rx_aud = ws_aud.receive_bytes()
            assert rx_aud.endswith(b"\x01\x02\x03\x04")

        assert query_calls == calls_after_auth  # zero per-frame MongoDB queries

    # 5. Inactive room rejects /ws-browser/{code}, /video, /audio
    assert client.delete(f"/api/rooms/{code}", headers=_headers(tok_host)).status_code == 200
    for path in (f"/ws-browser/{code}", f"/ws-browser/{code}/video", f"/ws-browser/{code}/audio"):
        with client.websocket_connect(path) as ws:
            ws.send_text(json.dumps({"type": "AUTH", "token": tok_host, "mode": "shared"}))
            assert json.loads(ws.receive_text())["type"] == "ERROR"


@pytest.mark.asyncio
async def test_stomp_kick_revokes_browser_permissions_closes_sockets_and_blocks_reconnect(browser_mongo_env):
    client, main_mod, mock_mongo_db, worker_calls = browser_mongo_env
    tok_host = _register_and_login(client, "kh_host")
    tok_target = _register_and_login(client, "kh_target")

    room = client.post("/api/rooms", json={"name": "Kick Browser Room"}, headers=_headers(tok_host)).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_target)).status_code == 200

    # Grant control & download permission to target first
    assert (
        client.post(
            f"/api/rooms/{code}/browser/control/grant",
            json={"targetUsername": "kh_target"},
            headers=_headers(tok_host),
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/rooms/{code}/browser/downloads/permission",
            json={"targetUsername": "kh_target", "allowed": True},
            headers=_headers(tok_host),
        ).status_code
        == 200
    )

    with (
        client.websocket_connect("/ws-sync/websocket") as ws_stomp_host,
        client.websocket_connect(f"/ws-browser/{code}") as ws_host_br,
        client.websocket_connect(f"/ws-browser/{code}") as ws_target_br,
        client.websocket_connect(f"/ws-browser/{code}/video") as ws_target_vid,
        client.websocket_connect(f"/ws-browser/{code}/audio") as ws_target_aud,
    ):
        ws_stomp_host.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
        assert ws_stomp_host.receive_text().startswith("CONNECTED")

        ws_host_br.send_text(json.dumps({"type": "AUTH", "token": tok_host, "mode": "shared"}))
        assert json.loads(ws_host_br.receive_text())["type"] == "AUTH_OK"
        assert json.loads(ws_host_br.receive_text())["type"] == "STATE"

        ws_target_br.send_text(json.dumps({"type": "AUTH", "token": tok_target, "mode": "shared"}))
        assert json.loads(ws_target_br.receive_text())["type"] == "AUTH_OK"
        assert json.loads(ws_target_br.receive_text())["type"] == "STATE"

        ws_target_vid.send_text(json.dumps({"type": "AUTH", "token": tok_target, "mode": "shared", "clientId": "kt1"}))
        assert json.loads(ws_target_vid.receive_text())["type"] == "VIDEO_AUTH_OK"

        ws_target_aud.send_text(json.dumps({"type": "AUTH", "token": tok_target, "mode": "shared"}))
        assert json.loads(ws_target_aud.receive_text())["type"] == "AUDIO_AUTH_OK"

        # Kick target via STOMP
        ws_stomp_host.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/kick/kh_target"}, ""))

        # Host browser remains active and receives reverted PERMISSIONS_UPDATE (controller back to host, downloads cleared)
        perm_msg = json.loads(ws_host_br.receive_text())
        assert perm_msg["type"] == "PERMISSIONS_UPDATE"
        assert perm_msg["permissions"]["controllerUsername"] == "kh_host"
        assert "kh_target" not in perm_msg["permissions"]["downloadAllowedUsers"]

        # Worker private session cleanup was triggered for kicked user
        assert any(
            m == "DELETE" and p == f"/internal/sessions/{code}" and (pr or {}).get("username") == "kh_target"
            for m, p, _, pr in worker_calls
        )

    # MongoDB membership deactivated, and target cannot reconnect to any browser WS or REST with old JWT
    assert await RoomMembershipRepository(mock_mongo_db).is_active_member(room_code=code, username="kh_target") is False
    assert client.get(f"/api/rooms/{code}/browser/permissions", headers=_headers(tok_target)).status_code == 403
    for path in (f"/ws-browser/{code}", f"/ws-browser/{code}/video", f"/ws-browser/{code}/audio"):
        with client.websocket_connect(path) as ws:
            ws.send_text(json.dumps({"type": "AUTH", "token": tok_target, "mode": "shared"}))
            assert json.loads(ws.receive_text())["type"] == "ERROR"
