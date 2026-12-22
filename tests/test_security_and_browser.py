import importlib
import json
import os
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture()
def test_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_syncstream.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "test-only-jwt-secret-key-at-least-32-bytes-long")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "test-only-worker-secret-xyz")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import app.database as db_mod
    import app.models as models_mod
    import app.main as main_mod

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db_mod.engine = engine
    db_mod.SessionLocal = session_factory
    main_mod.engine = engine
    main_mod.SessionLocal = session_factory
    db_mod.Base.metadata.create_all(bind=engine)

    # Clear ephemeral in-memory state between tests
    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.peak_users.clear()
    main_mod.room_manager.latencies.clear()
    main_mod.room_manager.connections.clear()
    main_mod.browser_control_plane.permissions.clear()
    main_mod.browser_control_plane.clients.clear()
    main_mod._clear_user_summary_cache()

    # Isolate MongoDB user authentication to an in-memory mock database per test
    from tests.test_repositories import make_mock_db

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

    # Mock worker HTTP calls in unit/API tests so FastAPI control-plane logic tests deterministically
    async def fake_call_worker(method, path, json_body=None, params=None):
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

    sent_pins: dict[str, str] = {}

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_pins[to_email] = pin

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)
    main_mod.browser_control_plane.call_worker = fake_call_worker

    with TestClient(main_mod.app) as client:
        client.sent_pins = sent_pins  # type: ignore[attr-defined]
        yield client, main_mod


def register_and_login(client: TestClient, username: str, password: str, role: str = "ROLE_VIEWER") -> str:
    email = f"{username}@example.com"
    strong_pw = password if (len(password) >= 8 and any(c.isupper() for c in password) and any(c.isdigit() for c in password)) else f"Sec{password}1!"
    r1 = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": strong_pw, "confirmPassword": strong_pw, "role": role},
    )
    assert r1.status_code in (200, 400)
    if email in getattr(client, "sent_pins", {}):
        client.post("/api/auth/verify-email", json={"email": email, "pin": client.sent_pins[email]})
    r2 = client.post("/api/auth/login", json={"username": username, "password": strong_pw})
    assert r2.status_code == 200
    return r2.json()["token"]


def stomp_frame(cmd: str, headers: dict, body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{cmd}\n{hdrs}\n\n{body}\x00"


def test_rest_endpoints_require_valid_jwt_and_membership(test_env):
    client, main_mod = test_env

    # Unauthenticated access blocked on room endpoints
    assert client.get("/api/rooms").status_code == 401
    assert client.post("/api/rooms/join/FAKE01").status_code == 401
    assert client.get("/api/rooms/FAKE01").status_code == 401
    assert client.get("/api/rooms/FAKE01/chat-history").status_code == 401
    assert client.get("/api/rooms/FAKE01/participants").status_code == 401
    assert client.get("/api/rooms/FAKE01/analytics").status_code == 401
    assert client.get("/api/rooms/FAKE01/viewer-readiness").status_code == 401

    # Invalid & expired JWT rejected
    bad_headers = {"Authorization": "Bearer invalid.jwt.token"}
    assert client.get("/api/rooms", headers=bad_headers).status_code == 401

    expired_payload = main_mod.base64url_encode(
        json.dumps({"sub": "alice", "iat": 1000, "exp": int(time.time()) - 60}).encode("utf-8")
    )
    expired_hdr = main_mod.base64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    import hmac, hashlib
    sig = main_mod.base64url_encode(
        hmac.new(main_mod.SECRET_KEY, f"{expired_hdr}.{expired_payload}".encode("utf-8"), hashlib.sha256).digest()
    )
    expired_token = f"{expired_hdr}.{expired_payload}.{sig}"
    assert client.get("/api/rooms", headers={"Authorization": f"Bearer {expired_token}"}).status_code == 401

    # Create Room A as host_alice, Room B as host_bob
    tok_alice = register_and_login(client, "host_alice", "pass1234", "ROLE_ADMIN")
    tok_bob = register_and_login(client, "host_bob", "pass1234", "ROLE_ADMIN")

    room_a = client.post("/api/rooms", json={"name": "Room A"}, headers={"Authorization": f"Bearer {tok_alice}"}).json()
    room_b = client.post("/api/rooms", json={"name": "Room B"}, headers={"Authorization": f"Bearer {tok_bob}"}).json()
    code_a = room_a["code"]
    code_b = room_b["code"]

    # Cross-room access: host_alice cannot read Room B without joining it
    assert client.get(f"/api/rooms/{code_b}", headers={"Authorization": f"Bearer {tok_alice}"}).status_code == 403
    assert client.get(f"/api/rooms/{code_b}/chat-history", headers={"Authorization": f"Bearer {tok_alice}"}).status_code == 403
    assert client.get(f"/api/rooms/{code_b}/browser/permissions", headers={"Authorization": f"Bearer {tok_alice}"}).status_code == 403

    # Even if host_bob has global ROLE_ADMIN and joins Room A, host_bob CANNOT perform Host-only actions in Room A
    assert client.post(f"/api/rooms/join/{code_a}", headers={"Authorization": f"Bearer {tok_bob}"}).status_code == 200
    assert client.delete(f"/api/rooms/{code_a}", headers={"Authorization": f"Bearer {tok_bob}"}).status_code == 403
    assert client.post(
        f"/api/rooms/{code_a}/browser/control/grant",
        json={"targetUsername": "host_bob"},
        headers={"Authorization": f"Bearer {tok_bob}"},
    ).status_code == 403
    assert client.post(
        f"/api/rooms/{code_a}/browser/downloads/permission",
        json={"targetUsername": "host_bob", "allowed": True},
        headers={"Authorization": f"Bearer {tok_bob}"},
    ).status_code == 403
    assert client.post(
        f"/api/rooms/{code_a}/browser/history/clear",
        headers={"Authorization": f"Bearer {tok_bob}"},
    ).status_code == 403
    assert client.post(
        f"/api/rooms/{code_a}/browser/policy",
        json={"isPrivate": False, "sharedLoginEnabled": True},
        headers={"Authorization": f"Bearer {tok_bob}"},
    ).status_code == 403


def test_stomp_websocket_auth_and_room_isolation(test_env):
    client, _ = test_env
    tok_alice = register_and_login(client, "ws_alice", "pass1234", "ROLE_ADMIN")
    tok_bob = register_and_login(client, "ws_bob", "pass1234", "ROLE_VIEWER")

    room_a = client.post("/api/rooms", json={"name": "WS Room A"}, headers={"Authorization": f"Bearer {tok_alice}"}).json()
    code_a = room_a["code"]

    # 1. Missing JWT on STOMP CONNECT must fail with ERROR
    with client.websocket_connect("/ws-sync/websocket") as ws:
        ws.send_text(stomp_frame("CONNECT", {"accept-version": "1.1"}))
        reply = ws.receive_text()
        assert reply.startswith("ERROR")

    # 2. Invalid JWT on STOMP CONNECT must fail with ERROR
    with client.websocket_connect("/ws-sync/websocket") as ws:
        ws.send_text(stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": "Bearer wrong.token.sig"}))
        reply = ws.receive_text()
        assert reply.startswith("ERROR")

    # 3. ws_bob (not a member of Room A) cannot subscribe to Room A chat
    with client.websocket_connect("/ws-sync/websocket") as ws:
        ws.send_text(stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_bob}"}))
        conn_reply = ws.receive_text()
        assert conn_reply.startswith("CONNECTED")

        ws.send_text(stomp_frame("SUBSCRIBE", {"id": "sub-1", "destination": f"/topic/room/{code_a}/chat"}))
        sub_reply = ws.receive_text()
        assert sub_reply.startswith("ERROR")
        assert "Forbidden" in sub_reply


def test_browser_websocket_and_permissions_and_downloads(test_env):
    client, _ = test_env
    tok_host = register_and_login(client, "b_host", "pass1234", "ROLE_ADMIN")
    tok_viewer = register_and_login(client, "b_viewer", "pass1234", "ROLE_VIEWER")
    tok_outsider = register_and_login(client, "b_outsider", "pass1234", "ROLE_VIEWER")

    room = client.post("/api/rooms", json={"name": "Browser Room"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_viewer}"}).status_code == 200

    # Outsider rejected on /ws-browser/{code}
    with client.websocket_connect(f"/ws-browser/{code}") as ws:
        ws.send_text(json.dumps({"type": "AUTH", "token": tok_outsider, "mode": "shared"}))
        msg = json.loads(ws.receive_text())
        assert msg["type"] == "ERROR"

    # Viewer cannot perform browser action before host grants control
    res_denied = client.post(
        f"/api/rooms/{code}/browser/action",
        json={"isPrivate": False, "action": "navigate", "url": "https://example.com"},
        headers={"Authorization": f"Bearer {tok_viewer}"},
    )
    assert res_denied.status_code == 403

    # Host grants control to viewer -> viewer action succeeds -> host revokes -> denied again
    res_grant = client.post(
        f"/api/rooms/{code}/browser/control/grant",
        json={"targetUsername": "b_viewer"},
        headers={"Authorization": f"Bearer {tok_host}"},
    )
    assert res_grant.status_code == 200
    assert res_grant.json()["controllerUsername"] == "b_viewer"

    res_allowed = client.post(
        f"/api/rooms/{code}/browser/action",
        json={"isPrivate": False, "action": "navigate", "url": "https://example.com"},
        headers={"Authorization": f"Bearer {tok_viewer}"},
    )
    assert res_allowed.status_code == 200

    res_revoke = client.post(
        f"/api/rooms/{code}/browser/control/revoke",
        headers={"Authorization": f"Bearer {tok_host}"},
    )
    assert res_revoke.status_code == 200
    assert res_revoke.json()["controllerUsername"] == "b_host"

    res_denied_again = client.post(
        f"/api/rooms/{code}/browser/action",
        json={"isPrivate": False, "action": "navigate", "url": "https://example.com"},
        headers={"Authorization": f"Bearer {tok_viewer}"},
    )
    assert res_denied_again.status_code == 403

    # Unauthorized download endpoint blocked for viewer without permission
    dl_denied = client.get(
        f"/api/rooms/{code}/browser/downloads/nonexistent123",
        headers={"Authorization": f"Bearer {tok_viewer}"},
    )
    assert dl_denied.status_code == 403

    # Controller auto-reverts to host if controller disconnects from /ws-browser/{code}
    client.post(
        f"/api/rooms/{code}/browser/control/grant",
        json={"targetUsername": "b_viewer"},
        headers={"Authorization": f"Bearer {tok_host}"},
    )
    with client.websocket_connect(f"/ws-browser/{code}") as ws:
        ws.send_text(json.dumps({"type": "AUTH", "token": tok_viewer, "mode": "shared"}))
        auth_ok = json.loads(ws.receive_text())
        assert auth_ok["type"] == "AUTH_OK", f"Unexpected WS msg: {auth_ok}"
    # After ws exits, permissions must revert to b_host
    perms_after = client.get(
        f"/api/rooms/{code}/browser/permissions",
        headers={"Authorization": f"Bearer {tok_host}"},
    ).json()
    assert perms_after["controllerUsername"] == "b_host"


def test_browser_ws_latest_frame_backpressure_and_isolation():
    import asyncio
    from app.browser_control import BrowserControlPlane, BrowserWSClient

    class DummyWS:
        def __init__(self):
            self.sent: list[str] = []
            self.first_send_started = asyncio.Event()
            self.allow_finish = asyncio.Event()

        async def send_text(self, data: str):
            self.first_send_started.set()
            await self.allow_finish.wait()
            self.sent.append(data)

    async def run():
        plane = BrowserControlPlane()
        ws_shared = DummyWS()
        ws_private = DummyWS()
        ws_private.allow_finish.set()

        c_shared = BrowserWSClient(websocket=ws_shared, room_code="R1", username="alice", mode="shared")
        c_private = BrowserWSClient(websocket=ws_private, room_code="R1", username="bob", mode="private")
        plane.clients["R1"] = {c_shared, c_private}

        c_shared.start_sender()
        c_private.start_sender()

        # First frame starts sending and blocks on slow client
        raw_0 = json.dumps({
            "type": "FRAME",
            "roomCode": "R1",
            "isPrivate": False,
            "ownerUsername": "alice",
            "data": "frame-0",
        })
        await plane._route_worker_event(json.loads(raw_0), raw_text=raw_0)
        await ws_shared.first_send_started.wait()

        # While frame-0 is in-flight, send 3 newer frames -> frame-1 & frame-2 are superseded by frame-3
        for i in (1, 2, 3):
            raw_frame = json.dumps({
                "type": "FRAME",
                "roomCode": "R1",
                "isPrivate": False,
                "ownerUsername": "alice",
                "data": f"frame-{i}",
            })
            await plane._route_worker_event(json.loads(raw_frame), raw_text=raw_frame)

        # Control message is never dropped
        await plane._route_worker_event({
            "type": "STATE",
            "roomCode": "R1",
            "isPrivate": False,
            "ownerUsername": "alice",
            "activeTabId": "tab-1",
        })

        # Private frame goes ONLY to bob's private client
        priv_frame = json.dumps({
            "type": "FRAME",
            "roomCode": "R1",
            "isPrivate": True,
            "ownerUsername": "bob",
            "data": "bob-secret-frame",
        })
        await plane._route_worker_event(json.loads(priv_frame), raw_text=priv_frame)

        ws_shared.allow_finish.set()
        await asyncio.sleep(0.05)
        await c_shared.stop_sender()
        await c_private.stop_sender()

        assert c_shared.dropped_frames == 2
        shared_msgs = [json.loads(m) for m in ws_shared.sent]
        assert any(m["type"] == "STATE" for m in shared_msgs)
        shared_frames = [m for m in shared_msgs if m["type"] == "FRAME"]
        assert [f["data"] for f in shared_frames] == ["frame-0", "frame-3"]

        priv_msgs = [json.loads(m) for m in ws_private.sent]
        assert len(priv_msgs) == 1 and priv_msgs[0]["data"] == "bob-secret-frame"

    asyncio.run(run())


def test_browser_control_plane_persistent_http_client_reuse_concurrency_and_lifecycle(monkeypatch):
    import asyncio
    from fastapi import FastAPI, Header, HTTPException
    import httpx
    from app.browser_control import BrowserControlPlane

    monkeypatch.setenv("BROWSER_WORKER_SECRET", "unit-test-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18090")

    dummy_worker = FastAPI()
    received_secrets: list[str] = []

    @dummy_worker.post("/internal/sessions/action")
    async def dummy_action(body: dict, x_worker_secret: str | None = Header(None)):
        received_secrets.append(x_worker_secret or "")
        return {"ok": True, "seq": body.get("payload", {}).get("seq")}

    async def run():
        plane = BrowserControlPlane()
        created_clients: list[httpx.AsyncClient] = []
        transport = httpx.ASGITransport(app=dummy_worker)

        def build_test_client():
            c = httpx.AsyncClient(
                timeout=25.0,
                limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
                transport=transport,
            )
            created_clients.append(c)
            return c

        monkeypatch.setattr(plane, "_build_http_client", build_test_client)

        await plane.start_worker_bridge()
        try:
            assert len(created_clients) == 1
            first_client = plane._http_client
            assert first_client is not None and not first_client.is_closed
            assert first_client.timeout.read == 25.0

            # 1. 100 sequential calls reuse the exact same HTTPX client & preserve X-Worker-Secret
            for i in range(100):
                res = await plane.call_worker(
                    "POST",
                    "/internal/sessions/action",
                    json_body={"payload": {"action": "click", "seq": i}},
                )
                assert res == {"ok": True, "seq": i}
                assert plane._http_client is first_client
            assert len(created_clients) == 1
            assert len(received_secrets) == 100
            assert all(s == "unit-test-worker-secret" for s in received_secrets)

            # 2. Concurrent requests succeed using the same persistent client
            concurrent_results = await asyncio.gather(
                *[
                    plane.call_worker(
                        "POST",
                        "/internal/sessions/action",
                        json_body={"payload": {"action": "wheel", "seq": i}},
                    )
                    for i in range(25)
                ]
            )
            assert [r["seq"] for r in concurrent_results] == list(range(25))
            assert len(created_clients) == 1
        finally:
            await plane.stop_worker_bridge()

        # 3. Client shutdown and cleanup + prevent requests from using a closed client
        assert first_client.is_closed
        assert plane._http_client is None
        with pytest.raises(HTTPException) as exc_info:
            await plane.call_worker(
                "POST",
                "/internal/sessions/action",
                json_body={"payload": {"action": "click"}},
            )
        assert exc_info.value.status_code == 503
        assert len(created_clients) == 1

    asyncio.run(run())


def test_browser_control_plane_http_client_startup_failure_and_closed_guard(monkeypatch):
    import asyncio
    from fastapi import HTTPException
    import httpx
    from app.browser_control import BrowserControlPlane

    monkeypatch.setenv("BROWSER_WORKER_SECRET", "unit-test-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18090")

    async def run():
        plane = BrowserControlPlane()
        attempts = {"n": 0}

        def failing_build():
            attempts["n"] += 1
            raise RuntimeError("simulated TLS/client init failure")

        monkeypatch.setattr(plane, "_build_http_client", failing_build)

        # Startup failure must be handled gracefully without crashing bridge startup
        await plane.start_worker_bridge()
        assert plane._http_client is None
        assert attempts["n"] == 1

        # Calling worker while client creation keeps failing returns clean 503
        with pytest.raises(HTTPException) as exc_info:
            await plane.call_worker("POST", "/internal/sessions/action", json_body={"payload": {"action": "click"}})
        assert exc_info.value.status_code == 503

        # Clean shutdown when _http_client is None must not fail
        await plane.stop_worker_bridge()
        assert plane._http_client is None

        # If client is manually closed while active, call_worker must not reuse the closed client
        plane2 = BrowserControlPlane()
        built: list[httpx.AsyncClient] = []

        async def ok_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"ok": True})

        def build_mock():
            c = httpx.AsyncClient(timeout=25.0, transport=httpx.MockTransport(ok_handler))
            built.append(c)
            return c

        monkeypatch.setattr(plane2, "_build_http_client", build_mock)
        await plane2.start_worker_bridge()
        try:
            assert len(built) == 1
            await built[0].aclose()
            assert built[0].is_closed
            res = await plane2.call_worker("POST", "/internal/sessions/action", json_body={"payload": {"action": "click"}})
            assert res == {"ok": True}
            assert len(built) == 2
            assert plane2._http_client is built[1]
            assert not built[1].is_closed
        finally:
            await plane2.stop_worker_bridge()
            assert built[1].is_closed

    asyncio.run(run())


def test_browser_audio_websocket_auth_isolation_and_routing(test_env):
    import asyncio
    import struct
    from app.browser_control import BrowserAudioClient, BrowserControlPlane

    client, _ = test_env
    tok_host = register_and_login(client, "aud_host", "pass1234", "ROLE_ADMIN")
    tok_viewer = register_and_login(client, "aud_viewer", "pass1234", "ROLE_VIEWER")
    tok_outsider = register_and_login(client, "aud_outsider", "pass1234", "ROLE_VIEWER")

    room_a = client.post("/api/rooms", json={"name": "Audio Room A"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code_a = room_a["code"]
    assert client.post(f"/api/rooms/join/{code_a}", headers={"Authorization": f"Bearer {tok_viewer}"}).status_code == 200

    # Outsider rejected on /ws-browser/{code}/audio
    with client.websocket_connect(f"/ws-browser/{code_a}/audio") as ws:
        ws.send_text(json.dumps({"type": "AUTH", "token": tok_outsider, "mode": "shared"}))
        err_msg = json.loads(ws.receive_text())
        assert err_msg["type"] == "ERROR"

    # Authorized viewer connects and receives AUDIO_AUTH_OK + SET_MODE reset packet
    with client.websocket_connect(f"/ws-browser/{code_a}/audio") as ws:
        ws.send_text(json.dumps({"type": "AUTH", "token": tok_viewer, "mode": "shared"}))
        auth_ok = json.loads(ws.receive_text())
        assert auth_ok["type"] == "AUDIO_AUTH_OK"
        assert auth_ok["mode"] == "shared"
        ws.send_text(json.dumps({"type": "SET_MODE", "mode": "private"}))
        reset_bytes = ws.receive_bytes()
        assert len(reset_bytes) == 13
        assert reset_bytes[0] == 2

    # Verify room & shared/private isolation + bounded queue backpressure on BrowserControlPlane._route_worker_audio
    class DummyAudioWS:
        def __init__(self):
            self.sent: list[bytes] = []

        async def send_bytes(self, data: bytes):
            self.sent.append(data)

    async def run_routing():
        plane = BrowserControlPlane()
        ws_shared_1 = DummyAudioWS()
        ws_shared_2 = DummyAudioWS()
        ws_private_bob = DummyAudioWS()
        ws_other_room = DummyAudioWS()

        c1 = BrowserAudioClient(websocket=ws_shared_1, room_code="RA", username="alice", mode="shared")
        c2 = BrowserAudioClient(websocket=ws_shared_2, room_code="RA", username="bob", mode="shared")
        cp = BrowserAudioClient(websocket=ws_private_bob, room_code="RA", username="bob", mode="private")
        co = BrowserAudioClient(websocket=ws_other_room, room_code="RB", username="eve", mode="shared")
        plane.audio_clients["RA"] = {c1, c2, cp}
        plane.audio_clients["RB"] = {co}

        for c in (c1, c2, cp, co):
            c.start_sender()

        await plane._route_worker_audio(
            {"roomCode": "RA", "isPrivate": False, "ownerUsername": "alice", "seq": 7, "tsMs": 1234.5, "reset": False},
            b"\xaa\xbb\xcc",
        )
        await plane._route_worker_audio(
            {"roomCode": "RA", "isPrivate": True, "ownerUsername": "bob", "seq": 8, "tsMs": 1254.5, "reset": False},
            b"\xdd\xee",
        )
        await asyncio.sleep(0.05)

        for c in (c1, c2, cp, co):
            await c.stop_sender()

        assert len(ws_shared_1.sent) == 1
        assert len(ws_shared_2.sent) == 1
        msg_type, seq, ts_ms = struct.unpack("!BId", ws_shared_1.sent[0][:13])
        assert msg_type == 1 and seq == 7 and ts_ms == 1234.5
        assert ws_shared_1.sent[0][13:] == b"\xaa\xbb\xcc"

        assert len(ws_private_bob.sent) == 1
        assert ws_private_bob.sent[0][13:] == b"\xdd\xee"
        assert len(ws_other_room.sent) == 0

    asyncio.run(run_routing())


def test_worker_audio_binary_v2_and_reconnect_reset():
    import asyncio
    import struct
    from app.browser_control import BrowserAudioClient, BrowserControlPlane

    class DummyAudioWS:
        def __init__(self):
            self.sent: list[bytes] = []

        async def send_bytes(self, data: bytes):
            self.sent.append(data)

    async def run_v2():
        plane = BrowserControlPlane()
        ws = DummyAudioWS()
        client = BrowserAudioClient(websocket=ws, room_code="V2R", username="u1", mode="shared")
        plane.audio_clients["V2R"] = {client}
        client.start_sender()

        # Simulate queue reset broadcast upon worker audio bridge reconnect
        client.enqueue_audio(struct.pack("!BId", 1, 99, 5000.0) + b"\x01\x02")
        await plane._reset_connected_audio_clients()
        await asyncio.sleep(0.03)
        assert len(ws.sent) >= 1
        assert ws.sent[-1][0] == 2  # reset packet (stale queued packet cleared or followed by reset)

        # Decode binary v2 packet as worker emits it
        room_b = b"V2R"
        owner_b = b""
        pkt = (
            struct.pack("!HBBIdBB", 0xFFFF, 1, 0, 42, 7777.25, len(room_b), len(owner_b))
            + room_b
            + owner_b
            + b"\xde\xad\xbe\xef"
        )
        ver, flags, seq, ts_ms, rlen, olen = struct.unpack("!BBIdBB", pkt[2:18])
        assert ver == 1
        off = 18
        rc = bytes(pkt[off : off + rlen]).decode("utf-8")
        off += rlen + olen
        await plane._route_worker_audio_fields(
            room_code=rc,
            is_private=bool(flags & 1),
            owner_username="",
            is_reset=bool(flags & 2),
            seq=seq,
            ts_ms=ts_ms,
            opus_bytes=bytes(pkt[off:]),
        )
        await asyncio.sleep(0.03)
        await client.stop_sender()

        last_pkt = ws.sent[-1]
        mt, out_seq, out_ts = struct.unpack("!BId", last_pkt[:13])
        assert mt == 1 and out_seq == 42 and out_ts == 7777.25
        assert last_pkt[13:] == b"\xde\xad\xbe\xef"

    asyncio.run(run_v2())


def test_binary_video_frame_validation_isolation_and_legacy_fallback():
    import asyncio
    import struct
    from app.browser_control import (
        BrowserControlPlane,
        BrowserWSClient,
        VIDEO_FRAME_HDR_STRUCT,
        VIDEO_FRAME_MAX_PAYLOAD_BYTES,
        parse_binary_video_frame,
    )

    def make_pkt(
        magic=b"SV",
        ver=1,
        flags=0,
        w=960,
        h=540,
        ts=1234.5,
        room=b"BINR",
        owner=b"",
        tab=b"tab-1",
        jpeg=b"\xff\xd8\xff\xe0TESTJPEG",
        declared_len=None,
    ):
        plen = len(jpeg) if declared_len is None else declared_len
        hdr = VIDEO_FRAME_HDR_STRUCT.pack(magic, ver, flags, w, h, ts, plen, len(room), len(owner), len(tab))
        return hdr + room + owner + tab + jpeg

    # Malformed / truncated / oversized / unsupported-version packets MUST be rejected
    assert parse_binary_video_frame(b"short") is None
    assert parse_binary_video_frame(make_pkt(magic=b"XX")) is None
    assert parse_binary_video_frame(make_pkt(ver=2)) is None
    assert parse_binary_video_frame(make_pkt(flags=0x10)) is None  # reserved bit set
    yt_parsed = parse_binary_video_frame(make_pkt(flags=0x08))
    assert yt_parsed is not None and yt_parsed[0] == "BINR" and yt_parsed[1] is False and yt_parsed[2] == ""
    assert parse_binary_video_frame(make_pkt(flags=0x06)) is None  # fmt_code=3 invalid
    assert parse_binary_video_frame(make_pkt(w=0)) is None
    assert parse_binary_video_frame(make_pkt(h=5000)) is None
    assert parse_binary_video_frame(make_pkt(ts=float("nan"))) is None
    assert parse_binary_video_frame(make_pkt(ts=-5.0)) is None
    assert parse_binary_video_frame(make_pkt(declared_len=len(b"\xff\xd8\xff\xe0TESTJPEG") + 10)) is None  # truncated
    assert parse_binary_video_frame(make_pkt(declared_len=4)) is None  # trailing bytes / length mismatch
    assert parse_binary_video_frame(make_pkt(jpeg=b"")) is None  # empty payload
    assert parse_binary_video_frame(make_pkt(flags=1, owner=b"")) is None  # private missing owner
    assert parse_binary_video_frame(make_pkt(room=b"\xff\xfe")) is None  # invalid utf-8
    oversized = b"\xff\xd8" + b"\x00" * (VIDEO_FRAME_MAX_PAYLOAD_BYTES + 1)
    assert parse_binary_video_frame(make_pkt(jpeg=oversized)) is None

    class DualWS:
        def __init__(self):
            self.text_msgs: list[str] = []
            self.bin_msgs: list[bytes] = []

        async def send_text(self, data: str):
            self.text_msgs.append(data)

        async def send_bytes(self, data: bytes):
            self.bin_msgs.append(data)

    async def run_bin_route():
        plane = BrowserControlPlane()
        ws_shared = DualWS()
        ws_bob_priv = DualWS()
        ws_other = DualWS()

        c_shared = BrowserWSClient(websocket=ws_shared, room_code="BINR", username="alice", mode="shared")
        c_priv = BrowserWSClient(websocket=ws_bob_priv, room_code="BINR", username="bob", mode="private")
        c_other = BrowserWSClient(websocket=ws_other, room_code="OTHER", username="eve", mode="shared")
        plane.clients["BINR"] = {c_shared, c_priv}
        plane.clients["OTHER"] = {c_other}
        for c in (c_shared, c_priv, c_other):
            c.start_sender()

        # Invalid binary packet is ignored cleanly and increments counter
        await plane._route_worker_binary_frame(make_pkt(ver=99))
        assert plane.invalid_binary_frames == 1

        # Valid shared binary frame forwards verbatim via send_bytes (never converted to Base64)
        shared_pkt = make_pkt(flags=0, owner=b"", jpeg=b"\xff\xd8\xff\xd9SHARED")
        await plane._route_worker_binary_frame(shared_pkt)
        await asyncio.sleep(0.01)

        # Valid private binary frame for bob goes ONLY to bob's private client
        priv_pkt = make_pkt(flags=1, owner=b"bob", jpeg=b"\xff\xd8\xff\xd9PRIVATE")
        await plane._route_worker_binary_frame(priv_pkt)

        # Legacy JSON FRAME still forwards via send_text seamlessly
        legacy = json.dumps({"type": "FRAME", "roomCode": "BINR", "isPrivate": False, "data": "LEGACY_B64"})
        await plane._route_worker_event(json.loads(legacy), raw_text=legacy)

        await asyncio.sleep(0.05)
        for c in (c_shared, c_priv, c_other):
            await c.stop_sender()

        assert ws_shared.bin_msgs == [shared_pkt]
        assert any(json.loads(t).get("data") == "LEGACY_B64" for t in ws_shared.text_msgs)
        assert ws_bob_priv.bin_msgs == [priv_pkt]
        assert ws_other.bin_msgs == [] and ws_other.text_msgs == []

    asyncio.run(run_bin_route())


def test_dedicated_video_websocket_auth_dedup_fallback_and_isolation(test_env):
    import asyncio
    from app.browser_control import (
        BrowserControlPlane,
        BrowserWSClient,
        VIDEO_FRAME_HDR_STRUCT,
    )

    client, _ = test_env
    tok_host = register_and_login(client, "vid4_host", "pass1234", "ROLE_ADMIN")
    tok_viewer = register_and_login(client, "vid4_viewer", "pass1234", "ROLE_VIEWER")
    tok_outsider = register_and_login(client, "vid4_outsider", "pass1234", "ROLE_VIEWER")

    room_a = client.post("/api/rooms", json={"name": "Video Room 4"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code_a = room_a["code"]
    assert client.post(f"/api/rooms/join/{code_a}", headers={"Authorization": f"Bearer {tok_viewer}"}).status_code == 200

    # Outsider rejected on /ws-browser/{code}/video
    with client.websocket_connect(f"/ws-browser/{code_a}/video") as ws:
        ws.send_text(json.dumps({"type": "AUTH", "token": tok_outsider, "mode": "shared"}))
        err = json.loads(ws.receive_text())
        assert err["type"] == "ERROR"

    # Authorized viewer connects, receives VIDEO_AUTH_OK and can SET_MODE cleanly
    with client.websocket_connect(f"/ws-browser/{code_a}/video") as ws:
        ws.send_text(json.dumps({"type": "AUTH", "token": tok_viewer, "mode": "shared"}))
        auth_ok = json.loads(ws.receive_text())
        assert auth_ok["type"] == "VIDEO_AUTH_OK"
        assert auth_ok["mode"] == "shared"
        ws.send_text(json.dumps({"type": "SET_MODE", "mode": "private"}))

    class DualWS:
        def __init__(self):
            self.text_msgs: list[str] = []
            self.bin_msgs: list[bytes] = []

        async def send_text(self, data: str):
            self.text_msgs.append(data)

        async def send_bytes(self, data: bytes):
            self.bin_msgs.append(data)

    def mk_sv1(room: bytes, owner: bytes, flags: int, jpeg: bytes) -> bytes:
        tab = b"tab-1"
        hdr = VIDEO_FRAME_HDR_STRUCT.pack(b"SV", 1, flags, 960, 540, 100.0, len(jpeg), len(room), len(owner), len(tab))
        return hdr + room + owner + tab + jpeg

    async def run_dedup_and_fallback():
        plane = BrowserControlPlane()
        ws_alice_ctrl = DualWS()
        ws_alice_vid = DualWS()
        ws_bob_ctrl = DualWS()  # legacy/fallback viewer with NO /video WS
        ws_bob_priv_vid = DualWS()

        c_alice_ctrl = BrowserWSClient(websocket=ws_alice_ctrl, room_code="RP4", username="alice", mode="shared")
        c_alice_vid = BrowserWSClient(websocket=ws_alice_vid, room_code="RP4", username="alice", mode="shared")
        c_bob_ctrl = BrowserWSClient(websocket=ws_bob_ctrl, room_code="RP4", username="bob", mode="shared")
        c_bob_priv = BrowserWSClient(websocket=ws_bob_priv_vid, room_code="RP4", username="bob", mode="private")

        plane.clients["RP4"] = {c_alice_ctrl, c_bob_ctrl}
        plane.video_clients["RP4"] = {c_alice_vid, c_bob_priv}
        for c in (c_alice_ctrl, c_alice_vid, c_bob_ctrl, c_bob_priv):
            c.start_sender()

        # Frame 1: alice gets it ONLY on /video (no duplicate on /ctrl); bob gets fallback on /ctrl
        pkt1 = mk_sv1(b"RP4", b"", 0, b"\xff\xd8FRAME1")
        await plane._route_worker_binary_frame(pkt1)
        await asyncio.sleep(0.03)
        assert ws_alice_vid.bin_msgs == [pkt1]
        assert ws_alice_ctrl.bin_msgs == []
        assert ws_bob_ctrl.bin_msgs == [pkt1]
        assert ws_bob_priv_vid.bin_msgs == []

        # Frame 2: private frame for bob goes ONLY to bob's private /video socket
        pkt_priv = mk_sv1(b"RP4", b"bob", 1, b"\xff\xd8PRIVBOB")
        await plane._route_worker_binary_frame(pkt_priv)
        await asyncio.sleep(0.03)
        assert ws_bob_priv_vid.bin_msgs == [pkt_priv]
        assert ws_alice_vid.bin_msgs == [pkt1]
        assert ws_bob_ctrl.bin_msgs == [pkt1]

        # Frame 3: simulate alice's /video disconnecting -> fallback resumes seamlessly on /ctrl
        await c_alice_vid.stop_sender()
        plane.video_clients["RP4"].discard(c_alice_vid)
        pkt3 = mk_sv1(b"RP4", b"", 0, b"\xff\xd8FALLBACK3")
        await plane._route_worker_binary_frame(pkt3)
        await asyncio.sleep(0.03)
        assert ws_alice_ctrl.bin_msgs == [pkt3]
        assert ws_bob_ctrl.bin_msgs == [pkt1, pkt3]

        for c in (c_alice_ctrl, c_bob_ctrl, c_bob_priv):
            await c.stop_sender()

    asyncio.run(run_dedup_and_fallback())


def test_per_client_identity_dual_tab_legacy_kick_and_reconnect(test_env):
    import asyncio
    from app.browser_control import (
        BrowserAudioClient,
        BrowserControlPlane,
        BrowserWSClient,
        VIDEO_FRAME_HDR_STRUCT,
    )

    client, _ = test_env
    tok_host = register_and_login(client, "id_host", "pass1234", "ROLE_ADMIN")
    room = client.post("/api/rooms", json={"name": "Identity Room"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code = room["code"]

    # 1. Control & Video WS echo clientId and evict ghost duplicate sockets with identical clientId
    with client.websocket_connect(f"/ws-browser/{code}/video") as ws_tab1_a:
        ws_tab1_a.send_text(json.dumps({"type": "AUTH", "token": tok_host, "mode": "shared", "clientId": "tab-1"}))
        ok1 = json.loads(ws_tab1_a.receive_text())
        assert ok1["type"] == "VIDEO_AUTH_OK"
        assert ok1["clientId"] == "tab-1"

        with client.websocket_connect(f"/ws-browser/{code}/video") as ws_tab2:
            ws_tab2.send_text(json.dumps({"type": "AUTH", "token": tok_host, "mode": "shared", "clientId": "tab-2"}))
            ok2 = json.loads(ws_tab2.receive_text())
            assert ok2["type"] == "VIDEO_AUTH_OK"
            assert ok2["clientId"] == "tab-2"

            # Reconnecting tab-1 with same clientId works cleanly and does not evict tab-2
            with client.websocket_connect(f"/ws-browser/{code}/video") as ws_tab1_b:
                ws_tab1_b.send_text(json.dumps({"type": "AUTH", "token": tok_host, "mode": "shared", "clientId": "tab-1"}))
                ok1b = json.loads(ws_tab1_b.receive_text())
                assert ok1b["type"] == "VIDEO_AUTH_OK"
                assert ok1b["clientId"] == "tab-1"
                ws_tab2.send_text(json.dumps({"type": "SET_MODE", "mode": "private"}))

    class DualWS:
        def __init__(self):
            self.text_msgs: list[str] = []
            self.bin_msgs: list[bytes] = []
            self.closed_codes: list[int] = []

        async def send_text(self, data: str):
            self.text_msgs.append(data)

        async def send_bytes(self, data: bytes):
            self.bin_msgs.append(data)

        async def close(self, code: int = 1000):
            self.closed_codes.append(code)

    def mk_sv1(room_b: bytes, owner: bytes, flags: int, jpeg: bytes) -> bytes:
        tab = b"tab-1"
        hdr = VIDEO_FRAME_HDR_STRUCT.pack(b"SV", 1, flags, 960, 540, 200.0, len(jpeg), len(room_b), len(owner), len(tab))
        return hdr + room_b + owner + tab + jpeg

    async def run_matrix():
        plane = BrowserControlPlane()

        # Same user alice: Tab 1 (updated, clientId="t1"), Tab 2 (updated, clientId="t2"),
        # Tab 3 (legacy cached client: client_id=None, NO /video WS), Tab 4 (private, clientId="t4-priv")
        ws_a_t1_ctrl, ws_a_t1_vid = DualWS(), DualWS()
        ws_a_t2_ctrl, ws_a_t2_vid = DualWS(), DualWS()
        ws_a_legacy_ctrl = DualWS()
        ws_a_priv_vid = DualWS()

        # Second user bob: updated shared clientId="bob-1" + /video, legacy shared (client_id=None, no /video)
        ws_b_upd_ctrl, ws_b_upd_vid = DualWS(), DualWS()
        ws_b_legacy_ctrl = DualWS()

        a_t1_ctrl = BrowserWSClient(websocket=ws_a_t1_ctrl, room_code="MAT", username="alice", mode="shared", client_id="t1")
        a_t1_vid = BrowserWSClient(websocket=ws_a_t1_vid, room_code="MAT", username="alice", mode="shared", client_id="t1")
        a_t2_ctrl = BrowserWSClient(websocket=ws_a_t2_ctrl, room_code="MAT", username="alice", mode="shared", client_id="t2")
        a_t2_vid = BrowserWSClient(websocket=ws_a_t2_vid, room_code="MAT", username="alice", mode="shared", client_id="t2")
        a_leg_ctrl = BrowserWSClient(websocket=ws_a_legacy_ctrl, room_code="MAT", username="alice", mode="shared", client_id=None)
        a_priv_vid = BrowserWSClient(websocket=ws_a_priv_vid, room_code="MAT", username="alice", mode="private", client_id="t4-priv")

        b_upd_ctrl = BrowserWSClient(websocket=ws_b_upd_ctrl, room_code="MAT", username="bob", mode="shared", client_id="bob-1")
        b_upd_vid = BrowserWSClient(websocket=ws_b_upd_vid, room_code="MAT", username="bob", mode="shared", client_id="bob-1")
        b_leg_ctrl = BrowserWSClient(websocket=ws_b_legacy_ctrl, room_code="MAT", username="bob", mode="shared", client_id=None)

        plane.clients["MAT"] = {a_t1_ctrl, a_t2_ctrl, a_leg_ctrl, b_upd_ctrl, b_leg_ctrl}
        plane.video_clients["MAT"] = {a_t1_vid, a_t2_vid, a_priv_vid, b_upd_vid}
        all_clients = list(plane.clients["MAT"] | plane.video_clients["MAT"])
        for c in all_clients:
            c.start_sender()

        # Frame 1 (SV v1 shared):
        # - Updated tabs get it ONLY on /video
        # - Same-user legacy tabs (alice & bob without clientId) STILL receive fallback binary frame!
        # - Private tab receives nothing
        f1 = mk_sv1(b"MAT", b"", 0, b"\xff\xd8F1")
        await plane._route_worker_binary_frame(f1)
        await asyncio.sleep(0.03)
        assert ws_a_t1_vid.bin_msgs == [f1] and ws_a_t1_ctrl.bin_msgs == []
        assert ws_a_t2_vid.bin_msgs == [f1] and ws_a_t2_ctrl.bin_msgs == []
        assert ws_a_legacy_ctrl.bin_msgs == [f1]
        assert ws_b_upd_vid.bin_msgs == [f1] and ws_b_upd_ctrl.bin_msgs == []
        assert ws_b_legacy_ctrl.bin_msgs == [f1]
        assert ws_a_priv_vid.bin_msgs == []

        # Frame 2 (Legacy JSON shared): updated tabs must NOT suppress legacy JSON fallback for legacy tabs
        legacy_json = json.dumps({"type": "FRAME", "roomCode": "MAT", "isPrivate": False, "data": "LEG_JSON_1"})
        await plane._route_worker_event(json.loads(legacy_json), raw_text=legacy_json)
        await asyncio.sleep(0.03)
        assert len(ws_a_t1_vid.text_msgs) == 1 and ws_a_t1_ctrl.text_msgs == []
        assert len(ws_a_t2_vid.text_msgs) == 1 and ws_a_t2_ctrl.text_msgs == []
        assert len(ws_a_legacy_ctrl.text_msgs) == 1
        assert len(ws_b_legacy_ctrl.text_msgs) == 1

        # Frame 3 (Private SV v1 for alice): goes ONLY to alice's private tab
        f_priv = mk_sv1(b"MAT", b"alice", 1, b"\xff\xd8PRIV_A")
        await plane._route_worker_binary_frame(f_priv)
        await asyncio.sleep(0.03)
        assert ws_a_priv_vid.bin_msgs == [f_priv]
        assert ws_a_t1_vid.bin_msgs == [f1]
        assert ws_a_legacy_ctrl.bin_msgs == [f1]
        assert ws_b_upd_vid.bin_msgs == [f1]

        # Disconnect ONLY alice's tab-1 /video WS -> tab-1 /ctrl resumes fallback; tab-2 stays on /video unaffected
        await a_t1_vid.stop_sender()
        plane.video_clients["MAT"].discard(a_t1_vid)
        f4 = mk_sv1(b"MAT", b"", 0, b"\xff\xd8F4")
        await plane._route_worker_binary_frame(f4)
        await asyncio.sleep(0.03)
        assert ws_a_t1_ctrl.bin_msgs == [f4]
        assert ws_a_t2_vid.bin_msgs == [f1, f4] and ws_a_t2_ctrl.bin_msgs == []
        assert ws_a_legacy_ctrl.bin_msgs == [f1, f4]

        # Reconnect duplicate eviction helper prevents duplicate frame delivery for same (username, client_id)
        ws_a_t2_vid_dup = DualWS()
        a_t2_vid_dup = BrowserWSClient(
            websocket=ws_a_t2_vid_dup, room_code="MAT", username="alice", mode="shared", client_id="t2"
        )
        from app.browser_control import _evict_same_client_sockets
        plane.video_clients["MAT"].add(a_t2_vid_dup)
        await _evict_same_client_sockets(plane.video_clients["MAT"], a_t2_vid_dup)
        a_t2_vid_dup.start_sender()
        assert a_t2_vid not in plane.video_clients["MAT"]
        assert ws_a_t2_vid.closed_codes == [1000]

        f5 = mk_sv1(b"MAT", b"", 0, b"\xff\xd8F5")
        await plane._route_worker_binary_frame(f5)
        await asyncio.sleep(0.03)
        assert ws_a_t2_vid_dup.bin_msgs == [f5]
        assert ws_a_t2_vid.bin_msgs == [f1, f4]  # old socket received no duplicate

        # Kicking bob closes ALL of bob's sockets (control + video + audio) and leaves alice untouched
        ws_b_aud = DualWS()
        b_aud = BrowserAudioClient(websocket=ws_b_aud, room_code="MAT", username="bob", mode="shared")
        plane.audio_clients["MAT"] = {b_aud}
        b_aud.start_sender()
        plane.call_worker = lambda *a, **kw: asyncio.sleep(0)  # no-op async stub
        await plane.handle_user_kicked("MAT", "bob")
        assert ws_b_upd_ctrl.closed_codes == [1008]
        assert ws_b_legacy_ctrl.closed_codes == [1008]
        assert ws_b_upd_vid.closed_codes == [1008]
        assert ws_b_aud.closed_codes == [1008]
        assert a_t2_vid_dup in plane.video_clients["MAT"]

        # close_room tears down remaining clients, video_clients, audio_clients cleanly
        await plane.close_room("MAT")
        assert ws_a_t2_vid_dup.closed_codes == [1000]
        assert "MAT" not in plane.clients and "MAT" not in plane.video_clients and "MAT" not in plane.audio_clients

    asyncio.run(run_matrix())


def test_legacy_non_binary_control_client_receives_json_frame_from_sv1(test_env):
    import asyncio
    import base64
    from app.browser_control import (
        BrowserControlPlane,
        BrowserWSClient,
        VIDEO_FRAME_HDR_STRUCT,
        binary_video_frame_to_legacy_json,
    )

    client, mod = test_env
    tok = register_and_login(client, "leg_json_user", "pass1234", "ROLE_ADMIN")
    room = client.post("/api/rooms", json={"name": "Legacy Compat Room"}, headers={"Authorization": f"Bearer {tok}"}).json()
    code = room["code"]

    # 1. Verify live /ws-browser/{code} sets supports_binary_video=False for pre-Priority-3 AUTH (no clientId/binaryVideo)
    #    and supports_binary_video=True when clientId (or binaryVideo) is sent
    with client.websocket_connect(f"/ws-browser/{code}") as ws_legacy:
        ws_legacy.send_text(json.dumps({"type": "AUTH", "token": tok, "mode": "shared"}))
        auth_ok_leg = json.loads(ws_legacy.receive_text())
        assert auth_ok_leg["type"] == "AUTH_OK"
        leg_entries = [c for c in mod.browser_control_plane.clients.get(code, set()) if c.client_id is None]
        assert len(leg_entries) == 1
        assert leg_entries[0].supports_binary_video is False

    with client.websocket_connect(f"/ws-browser/{code}") as ws_modern:
        ws_modern.send_text(json.dumps({"type": "AUTH", "token": tok, "mode": "shared", "clientId": "mod-1"}))
        auth_ok_mod = json.loads(ws_modern.receive_text())
        assert auth_ok_mod["type"] == "AUTH_OK"
        mod_entries = [c for c in mod.browser_control_plane.clients.get(code, set()) if c.client_id == "mod-1"]
        assert len(mod_entries) == 1
        assert mod_entries[0].supports_binary_video is True

    # 2. Route SV v1 packet to both non-binary legacy control socket and binary-capable control socket
    raw_jpeg = b"\xff\xd8\xff\xe0LEG_TEST_JPEG\xff\xd9"
    room_b, owner_b, tab_b = b"LEGR", b"", b"tab-9"
    pkt = VIDEO_FRAME_HDR_STRUCT.pack(b"SV", 1, 0, 960, 540, 321.5, len(raw_jpeg), len(room_b), len(owner_b), len(tab_b)) + room_b + owner_b + tab_b + raw_jpeg
    assert binary_video_frame_to_legacy_json(b"bad") is None

    class DualWS:
        def __init__(self):
            self.text_msgs: list[str] = []
            self.bin_msgs: list[bytes] = []

        async def send_text(self, data: str):
            self.text_msgs.append(data)

        async def send_bytes(self, data: bytes):
            self.bin_msgs.append(data)

    async def run_compat():
        plane = BrowserControlPlane()
        ws_leg = DualWS()
        ws_mod = DualWS()
        c_leg = BrowserWSClient(websocket=ws_leg, room_code="LEGR", username="u1", mode="shared", supports_binary_video=False)
        c_mod = BrowserWSClient(websocket=ws_mod, room_code="LEGR", username="u2", mode="shared", client_id="c2", supports_binary_video=True)
        plane.clients["LEGR"] = {c_leg, c_mod}
        c_leg.start_sender()
        c_mod.start_sender()

        await plane._route_worker_binary_frame(pkt)
        await asyncio.sleep(0.03)
        await c_leg.stop_sender()
        await c_mod.stop_sender()

        assert ws_leg.bin_msgs == []
        assert len(ws_leg.text_msgs) == 1
        frame_msg = json.loads(ws_leg.text_msgs[0])
        assert frame_msg["type"] == "FRAME"
        assert frame_msg["width"] == 960 and frame_msg["height"] == 540
        assert frame_msg["tabId"] == "tab-9"
        assert frame_msg["format"] == "jpeg"
        assert frame_msg["timestampMs"] == 321.5
        assert base64.b64decode(frame_msg["data"]) == raw_jpeg

        assert ws_mod.bin_msgs == [pkt]
        assert ws_mod.text_msgs == []

    asyncio.run(run_compat())


def test_stage_b_delta_routing_isolation_and_location_dedup(test_env):
    import asyncio
    from app.browser_control import BrowserControlPlane, BrowserWSClient

    client, mod = test_env
    tok_a = register_and_login(client, "stgb_alice", "pass1234", "ROLE_ADMIN")
    tok_b = register_and_login(client, "stgb_bob", "pass1234", "ROLE_VIEWER")
    room = client.post("/api/rooms", json={"name": "StageB Room"}, headers={"Authorization": f"Bearer {tok_a}"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 200

    # 1. Worker delta events (STATS_UPDATE, TAB_UPDATE, HISTORY_ENTRY) respect shared/private isolation
    class TextWS:
        def __init__(self):
            self.msgs: list[dict] = []

        async def send_text(self, data: str):
            self.msgs.append(json.loads(data))

    async def run_delta_routing():
        plane = BrowserControlPlane()
        ws_shared = TextWS()
        ws_priv = TextWS()
        c_sh = BrowserWSClient(websocket=ws_shared, room_code="SB1", username="alice", mode="shared")
        c_pr = BrowserWSClient(websocket=ws_priv, room_code="SB1", username="bob", mode="private")
        plane.clients["SB1"] = {c_sh, c_pr}
        c_sh.start_sender()
        c_pr.start_sender()

        await plane._route_worker_event({"type": "STATS_UPDATE", "roomCode": "SB1", "isPrivate": False, "stats": {"adsBlocked": 2}})
        await plane._route_worker_event({"type": "TAB_UPDATE", "roomCode": "SB1", "isPrivate": True, "ownerUsername": "bob", "tabs": []})
        await asyncio.sleep(0.03)
        await c_sh.stop_sender()
        await c_pr.stop_sender()

        assert [m["type"] for m in ws_shared.msgs] == ["STATS_UPDATE"]
        assert [m["type"] for m in ws_priv.msgs] == ["TAB_UPDATE"]

    asyncio.run(run_delta_routing())

    # 2. STOMP location requires voluntary opt-in, rounds coordinates, and deduplicates within 45s
    mod.locations_db.clear()
    with client.websocket_connect("/ws-sync/websocket") as ws_a, client.websocket_connect("/ws-sync/websocket") as ws_b:
        ws_a.send_text(stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_a}"}))
        assert ws_a.receive_text().startswith("CONNECTED")
        ws_b.send_text(stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_b}"}))
        assert ws_b.receive_text().startswith("CONNECTED")

        ws_b.send_text(stomp_frame("SUBSCRIBE", {"id": "loc-1", "destination": f"/topic/room/{code}/location"}))

        # Unconsented STOMP location update must be rejected with ERROR
        ws_a.send_text(
            stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/location"},
                json.dumps({"latitude": 12.9716, "longitude": 77.5946}),
            )
        )
        unconsented_err = ws_a.receive_text()
        assert unconsented_err.startswith("ERROR")

        # Explicitly opt into voluntary location sharing for Room A
        assert (
            client.post(
                f"/api/rooms/{code}/location-sharing",
                json={"enabled": True},
                headers={"Authorization": f"Bearer {tok_a}"},
            ).status_code
            == 200
        )

        ws_a.send_text(
            stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/location"},
                json.dumps({"latitude": 12.9716, "longitude": 77.5946}),
            )
        )
        first = ws_b.receive_text()
        assert "12.97" in first
        assert "12.9716" not in first
        # Second identical send within 45s should NOT broadcast a duplicate frame; moving >1e-4 DOES broadcast
        ws_a.send_text(
            stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/location"},
                json.dumps({"latitude": 12.9716, "longitude": 77.5946}),
            )
        )
        ws_a.send_text(
            stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/location"},
                json.dumps({"latitude": 13.0827, "longitude": 80.2707}),
            )
        )
        second = ws_b.receive_text()
        assert "13.08" in second


def test_client_telemetry_aggregates_adapt_hint_without_buffering():
    import asyncio
    import json
    import time
    from app.browser_control import BrowserControlPlane, BrowserWSClient

    class FakeWorkerEventsWS:
        def __init__(self):
            self.sent: list[dict] = []

        async def send(self, payload: str):
            self.sent.append(json.loads(payload))

    class DummyWS:
        async def send_text(self, _):
            pass

        async def send_bytes(self, _):
            pass

    async def run_adapt_test():
        plane = BrowserControlPlane()
        worker_ws = FakeWorkerEventsWS()
        plane._worker_events_ws = worker_ws

        c_admin = BrowserWSClient(websocket=DummyWS(), room_code="AD1", username="admin", mode="shared")
        c_admin.telemetry_max_w = 1280
        c_admin.telemetry_decode_ms = 6.0
        c_admin.telemetry_dropped = 0
        c_admin.telemetry_at = time.monotonic()

        c_mobile = BrowserWSClient(websocket=DummyWS(), room_code="AD1", username="mob", mode="shared")
        c_mobile.telemetry_max_w = 854
        c_mobile.telemetry_decode_ms = 24.5
        c_mobile.telemetry_dropped = 4
        c_mobile.telemetry_at = time.monotonic()

        # Private/hidden viewer telemetry must NOT constrain shared room viewers
        c_priv = BrowserWSClient(websocket=DummyWS(), room_code="AD1", username="priv", mode="private")
        c_priv.telemetry_max_w = 640
        c_priv.telemetry_at = time.monotonic()

        v_mob = BrowserWSClient(websocket=DummyWS(), room_code="AD1", username="mob", mode="shared")
        v_mob.dropped_frames = 5

        plane.clients["AD1"] = {c_admin, c_mobile, c_priv}
        plane.video_clients["AD1"] = {v_mob}

        await plane._maybe_send_adapt_hint(room_code="AD1", is_private=False, owner_username="")
        assert len(worker_ws.sent) == 1
        hint1 = worker_ws.sent[0]
        assert hint1["type"] == "ADAPT_HINT"
        assert hint1["maxWidth"] == 854
        assert hint1["decodeAvgMs"] == 24.5
        assert hint1["droppedRate"] == 4

        # Rate-limited duplicate (<1.8s) without force should not emit
        await plane._maybe_send_adapt_hint(room_code="AD1", is_private=False, owner_username="")
        assert len(worker_ws.sent) == 1

        # Mobile viewer disconnects -> force=True immediately restores 1280 ceiling
        plane.clients["AD1"].discard(c_mobile)
        await plane._maybe_send_adapt_hint(room_code="AD1", is_private=False, owner_username="", force=True)
        assert len(worker_ws.sent) == 2
        assert worker_ws.sent[1]["maxWidth"] == 1280

    asyncio.run(run_adapt_test())


def test_youtube_session_routing_permissions_and_independent_close(test_env):
    import asyncio
    from app.browser_control import (
        BrowserControlPlane,
        BrowserWSClient,
        VIDEO_FRAME_HDR_STRUCT,
    )

    client, app_main = test_env
    recorded_calls: list[tuple[str, str, dict]] = []
    orig_call_worker = app_main.browser_control_plane.call_worker

    async def recording_call_worker(method, path, json_body=None, params=None):
        recorded_calls.append((method, path, {"json_body": json_body, "params": params}))
        return await orig_call_worker(method, path, json_body=json_body, params=params)

    app_main.browser_control_plane.call_worker = recording_call_worker

    tok_host = register_and_login(client, "yt_host", "pass1234", "ROLE_ADMIN")
    tok_viewer = register_and_login(client, "yt_viewer", "pass1234", "ROLE_VIEWER")

    room = client.post("/api/rooms", json={"name": "YT Room"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_viewer}"}).status_code == 200

    # Ensure YouTube session forwards isYouTube=True, while shared stays False
    r_yt = client.post(
        f"/api/rooms/{code}/browser/session?isPrivate=false&isYouTube=true",
        headers={"Authorization": f"Bearer {tok_host}"},
    )
    assert r_yt.status_code == 200
    assert any(
        m == "POST" and "/internal/sessions/ensure" in u and (kw.get("json_body") or {}).get("isYouTube") is True
        for m, u, kw in recorded_calls
    )

    # Connect Shared + YouTube video WS clients and verify SV1 bit-3 (0x08) routing isolation
    class DualWS:
        def __init__(self):
            self.text_msgs: list[str] = []
            self.bin_msgs: list[bytes] = []

        async def send_text(self, data: str):
            self.text_msgs.append(data)

        async def send_bytes(self, data: bytes):
            self.bin_msgs.append(data)

        async def close(self, code: int = 1000):
            pass

    def mk_sv1(flags: int, payload: bytes) -> bytes:
        room_b, owner_b, tab_b = code.encode("utf-8"), b"", b"tab-1"
        hdr = VIDEO_FRAME_HDR_STRUCT.pack(b"SV", 1, flags, 1280, 720, 123.0, len(payload), len(room_b), 0, len(tab_b))
        return hdr + room_b + owner_b + tab_b + payload

    async def run_yt_routing():
        plane = BrowserControlPlane()
        ws_shared_vid = DualWS()
        ws_yt_vid = DualWS()
        c_shared = BrowserWSClient(websocket=ws_shared_vid, room_code=code, username="yt_host", mode="shared")
        c_yt = BrowserWSClient(websocket=ws_yt_vid, room_code=code, username="yt_host", mode="youtube")
        plane.video_clients[code] = {c_shared, c_yt}
        c_shared.start_sender()
        c_yt.start_sender()

        pkt_shared = mk_sv1(0x02, b"SHARED_WEBP")
        pkt_yt = mk_sv1(0x0A, b"YT_WEBP")  # 0x08 (isYouTube) | 0x02 (webp)
        await plane._route_worker_binary_frame(pkt_shared)
        await plane._route_worker_binary_frame(pkt_yt)
        await asyncio.sleep(0.04)

        assert ws_shared_vid.bin_msgs == [pkt_shared]
        assert ws_yt_vid.bin_msgs == [pkt_yt]

        # JSON state events respect isYouTube mode routing too
        ev_yt = {"type": "TAB_UPDATE", "roomCode": code, "isPrivate": False, "isYouTube": True, "activeTabId": "t1", "tabs": []}
        ws_shared_ctrl = DualWS()
        ws_yt_ctrl = DualWS()
        cc_sh = BrowserWSClient(websocket=ws_shared_ctrl, room_code=code, username="yt_viewer", mode="shared")
        cc_yt = BrowserWSClient(websocket=ws_yt_ctrl, room_code=code, username="yt_viewer", mode="youtube")
        plane.clients[code] = {cc_sh, cc_yt}
        cc_sh.start_sender()
        cc_yt.start_sender()

        await plane._route_worker_event(ev_yt, json.dumps(ev_yt))
        await asyncio.sleep(0.03)
        assert ws_shared_ctrl.text_msgs == []
        assert len(ws_yt_ctrl.text_msgs) == 1

        for c in (c_shared, c_yt, cc_sh, cc_yt):
            await c.stop_sender()

    asyncio.run(run_yt_routing())

    # WebSocket /video accepts mode=youtube and viewer cannot close room-level YouTube session
    with client.websocket_connect(f"/ws-browser/{code}/video") as ws:
        ws.send_text(json.dumps({"type": "AUTH", "token": tok_viewer, "mode": "youtube"}))
        auth_ok = json.loads(ws.receive_text())
        assert auth_ok["type"] == "VIDEO_AUTH_OK"
        assert auth_ok["mode"] == "youtube"

    r_viewer_del = client.delete(
        f"/api/rooms/{code}/browser/session?isPrivate=false&isYouTube=true",
        headers={"Authorization": f"Bearer {tok_viewer}"},
    )
    assert r_viewer_del.status_code == 403

    r_host_del = client.delete(
        f"/api/rooms/{code}/browser/session?isPrivate=false&isYouTube=true",
        headers={"Authorization": f"Bearer {tok_host}"},
    )
    assert r_host_del.status_code == 200
    assert any(
        m == "DELETE" and f"/internal/sessions/{code}" in u and (kw.get("params") or {}).get("isYouTube") == "true"
        for m, u, kw in recorded_calls
    )
