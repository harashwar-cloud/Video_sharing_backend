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

    # Seed admin user if needed
    with main_mod.db_session() as db:
        if not db.query(models_mod.User).filter_by(username="admin").first():
            db.add(models_mod.User(username="admin", password_hash=main_mod.hash_password("admin"), role="ROLE_ADMIN"))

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

    main_mod.browser_control_plane.call_worker = fake_call_worker

    with TestClient(main_mod.app) as client:
        yield client, main_mod


def register_and_login(client: TestClient, username: str, password: str, role: str = "ROLE_VIEWER") -> str:
    r1 = client.post("/api/auth/register", json={"username": username, "password": password, "role": role})
    assert r1.status_code in (200, 400)
    r2 = client.post("/api/auth/login", json={"username": username, "password": password})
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
