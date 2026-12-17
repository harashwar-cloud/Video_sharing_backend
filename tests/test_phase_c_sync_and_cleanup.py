"""Phase C tests: calibrated STOMP sync, malformed numeric guards, auto-pause, and unified cleanup."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.init_admin import hash_admin_password  # noqa: E402
from app.repositories import RoomMembershipRepository, UserRepository, VideoRepository  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


def _stomp_frame(command: str, headers: dict[str, str], body: str = "") -> str:
    hdr_lines = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{command}\n{hdr_lines}\n\n{body}\x00"


def _parse_frame(raw: str) -> tuple[str, dict[str, str], str]:
    clean = raw.rstrip("\x00")
    head, _, body = clean.partition("\n\n")
    lines = head.split("\n")
    cmd = lines[0].strip()
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return cmd, headers, body


@pytest.fixture()
def phase_c_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase_c_sync.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "phase-c-sync-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "phase-c-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import app.database as db_mod
    import app.main as main_mod

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(db_mod, "engine", engine)
    monkeypatch.setattr(db_mod, "SessionLocal", session_factory)
    monkeypatch.setattr(main_mod, "engine", engine)
    monkeypatch.setattr(main_mod, "SessionLocal", session_factory)
    db_mod.Base.metadata.create_all(bind=engine)

    main_mod._clear_user_summary_cache()
    main_mod.reset_security_rate_limiters()
    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.peak_users.clear()
    main_mod.room_manager.latencies.clear()
    main_mod.room_manager.connections.clear()
    main_mod.room_locations_db.clear()
    main_mod.room_playback_runtime.clear()
    main_mod.viewer_ready_db.clear()
    main_mod._sync_seq_counters.clear()
    main_mod.browser_control_plane.permissions.clear()
    main_mod.browser_control_plane.clients.clear()
    main_mod.browser_control_plane.video_clients.clear()
    main_mod.browser_control_plane.audio_clients.clear()

    mock_mongo_db = make_mock_db()

    async def fake_connect():
        db_mod._mongo_db = mock_mongo_db
        db_mod._mongo_connected = True
        return True

    async def fake_close():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    async def fake_call_worker(method: str, path: str, params=None, json_body=None):
        return {
            "sessionKey": "fake:shared",
            "roomCode": "FAKE",
            "isPrivate": False,
            "isYouTube": False,
            "ownerUsername": "host",
            "activeTabId": "tab-1",
            "tabs": [],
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

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod.browser_control_plane, "call_worker", fake_call_worker)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db
    main_mod._clear_user_summary_cache()
    engine.dispose()


def _seed_and_login(client: TestClient, mock_mongo_db, username: str, role: str = "ROLE_USER") -> str:
    async def _create():
        repo = UserRepository(mock_mongo_db)
        await repo.create_user(
            username=username,
            email=f"{username}@example.test",
            email_verified=True,
            password_hash=hash_admin_password("PhaseC!Pass1"),
            role=role,
            active=True,
        )

    asyncio.run(_create())
    login = client.post(
        "/api/auth/login",
        json={"identifier": username, "password": "PhaseC!Pass1"},
    )
    assert login.status_code == 200
    return login.json()["token"]


def test_stomp_headers_malformed_numbers_unicast_sync_and_single_heartbeat(phase_c_env):
    client, main_mod, mock_mongo_db = phase_c_env
    tok_host = _seed_and_login(client, mock_mongo_db, "sync_host", "ROLE_ADMIN")
    tok_fa = _seed_and_login(client, mock_mongo_db, "sync_fa", "ROLE_USER")
    tok_viewer = _seed_and_login(client, mock_mongo_db, "sync_viewer", "ROLE_USER")

    room = client.post("/api/rooms", json={"name": "Sync Precision"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_fa}"}).status_code == 200
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_viewer}"}).status_code == 200

    # Grant FULL_ACCESS to sync_fa
    grant_res = client.post(
        f"/api/rooms/{code}/members/sync_fa/permissions",
        json={"permissionLevel": "FULL_ACCESS", "canManageParticipants": False},
        headers={"Authorization": f"Bearer {tok_host}"},
    )
    assert grant_res.status_code == 200

    with client.websocket_connect("/ws-sync/websocket") as ws_host:
        ws_host.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
        conn_cmd, conn_hdrs, _ = _parse_frame(ws_host.receive_text())
        assert conn_cmd == "CONNECTED"
        assert conn_hdrs.get("heart-beat") == "10000,10000"
        assert int(conn_hdrs.get("server-time", "0")) > 1_600_000_000_000

        ws_host.send_text(_stomp_frame("SUBSCRIBE", {"id": "hsync", "destination": f"/topic/room/{code}/sync"}))
        ws_host.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}))

        # 1. Malformed floats / NaN / Inf return ERROR frame WITHOUT dropping socket!
        for bad_payload in (
            {"action": "PLAY", "currentTime": "bad_float", "clientTime": "bad_int"},
            {"action": "SEEK", "currentTime": float("nan")},
            {"action": "TIME_HEARTBEAT", "currentTime": "inf", "playing": True},
        ):
            ws_host.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{code}/sync"},
                    json.dumps(bad_payload),
                )
            )
            err_cmd, _, _ = _parse_frame(ws_host.receive_text())
            assert err_cmd == "ERROR"

        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/viewer_ready"},
                json.dumps({"bufferedSeconds": "bad_buffered"}),
            )
        )
        assert _parse_frame(ws_host.receive_text())[0] == "ERROR"

        # Socket STILL alive after bad payloads -> send valid PLAY
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "PLAY", "currentTime": 14.5, "playbackRate": 1.25}),
            )
        )
        play_cmd, _, play_body = _parse_frame(ws_host.receive_text())
        assert play_cmd == "MESSAGE"
        play_json = json.loads(play_body)
        assert play_json["action"] == "PLAY"
        assert play_json["syncSeq"] == 1
        assert play_json["controllerUsername"] == "sync_host"

        # 2. SYNC_REQUEST from viewer unicasts SYNC_STATE ONLY to viewer, NOT to host!
        with client.websocket_connect("/ws-sync/websocket") as ws_viewer:
            ws_viewer.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_viewer}"}))
            assert _parse_frame(ws_viewer.receive_text())[0] == "CONNECTED"
            ws_viewer.send_text(_stomp_frame("SUBSCRIBE", {"id": "vsync", "destination": f"/topic/room/{code}/sync"}))
            ws_viewer.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{code}/sync"},
                    json.dumps({"action": "SYNC_REQUEST", "currentTime": 0}),
                )
            )
            u_cmd, _, u_body = _parse_frame(ws_viewer.receive_text())
            assert u_cmd == "MESSAGE"
            u_json = json.loads(u_body)
            assert u_json["action"] == "SYNC_STATE"
            assert u_json["targetUsername"] == "sync_viewer"
            assert u_json["syncSeq"] >= 1

        # Verify host did NOT receive SYNC_STATE by sending SEEK next and reading next frame
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "SEEK", "currentTime": 33.0}),
            )
        )
        next_cmd, _, next_body = _parse_frame(ws_host.receive_text())
        assert next_cmd == "MESSAGE"
        next_json = json.loads(next_body)
        assert next_json["action"] == "SEEK"
        assert next_json["syncSeq"] == 2

        # 3. FULL_ACCESS member cannot hijack TIME_HEARTBEAT while active controller (sync_host) is online
        with client.websocket_connect("/ws-sync/websocket") as ws_fa:
            ws_fa.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_fa}"}))
            assert _parse_frame(ws_fa.receive_text())[0] == "CONNECTED"
            ws_fa.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}))
            ws_fa.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{code}/sync"},
                    json.dumps({"action": "TIME_HEARTBEAT", "currentTime": 999.0, "playing": True}),
                )
            )
            # Ping roundtrip to guarantee server processed TIME_HEARTBEAT before assertion
            ws_fa.send_text(
                _stomp_frame("SEND", {"destination": f"/app/room/{code}/viewer_ready"}, json.dumps({"bufferedSeconds": 8.0}))
            )
            _parse_frame(ws_host.receive_text())
            assert main_mod.room_playback_runtime[code]["currentTime"] == 33.0
            assert main_mod.room_playback_runtime[code]["controllerUsername"] == "sync_host"


def test_controller_disconnect_auto_pauses_and_multi_tab_does_not(phase_c_env):
    client, main_mod, mock_mongo_db = phase_c_env
    tok_host = _seed_and_login(client, mock_mongo_db, "ap_host", "ROLE_ADMIN")
    tok_viewer = _seed_and_login(client, mock_mongo_db, "ap_viewer", "ROLE_USER")

    room = client.post("/api/rooms", json={"name": "AutoPause Room"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_viewer}"}).status_code == 200

    with client.websocket_connect("/ws-sync/websocket") as ws_viewer:
        ws_viewer.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_viewer}"}))
        assert _parse_frame(ws_viewer.receive_text())[0] == "CONNECTED"
        ws_viewer.send_text(_stomp_frame("SUBSCRIBE", {"id": "vs", "destination": f"/topic/room/{code}/sync"}))

        with client.websocket_connect("/ws-sync/websocket") as ws_host_1:
            ws_host_1.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
            assert _parse_frame(ws_host_1.receive_text())[0] == "CONNECTED"
            ws_host_1.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}))
            ws_host_1.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{code}/sync"},
                    json.dumps({"action": "PLAY", "currentTime": 20.0}),
                )
            )
            assert json.loads(_parse_frame(ws_viewer.receive_text())[2])["action"] == "PLAY"

            # Open second host tab -> closing tab 2 must NOT auto-pause while tab 1 remains open
            with client.websocket_connect("/ws-sync/websocket") as ws_host_2:
                ws_host_2.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
                assert _parse_frame(ws_host_2.receive_text())[0] == "CONNECTED"
                ws_host_2.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}))

            doc_mid = asyncio.run(mock_mongo_db["rooms"].find_one({"code": code}))
            assert doc_mid["playbackState"]["playing"] is True

        # Now ws_host_1 has ALSO disconnected -> room auto-pauses cleanly & viewer receives PAUSE
        pause_cmd, _, pause_body = _parse_frame(ws_viewer.receive_text())
        assert pause_cmd == "MESSAGE"
        pause_json = json.loads(pause_body)
        assert pause_json["action"] == "PAUSE"
        assert pause_json["playing"] is False
        assert pause_json.get("autoPaused") is True
        assert pause_json.get("reason") == "CONTROLLER_DISCONNECTED"

        doc_after = asyncio.run(mock_mongo_db["rooms"].find_one({"code": code}))
        assert doc_after["playbackState"]["playing"] is False


def test_leave_and_delete_room_revoke_all_sockets_and_free_runtime_state(phase_c_env):
    client, main_mod, mock_mongo_db = phase_c_env
    tok_host = _seed_and_login(client, mock_mongo_db, "cl_host", "ROLE_ADMIN")
    tok_v = _seed_and_login(client, mock_mongo_db, "cl_viewer", "ROLE_USER")

    room = client.post("/api/rooms", json={"name": "Cleanup Theater"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_v}"}).status_code == 200
    assert (
        client.post(
            f"/api/rooms/{code}/members/cl_viewer/permissions",
            json={"permissionLevel": "FULL_ACCESS", "canManageParticipants": False},
            headers={"Authorization": f"Bearer {tok_host}"},
        ).status_code
        == 200
    )

    # Open control + video + audio sockets for viewer with clientId (including duplicate audio connect eviction!)
    with (
        client.websocket_connect(f"/ws-browser/{code}") as ws_ctrl,
        client.websocket_connect(f"/ws-browser/{code}/video") as ws_vid,
        client.websocket_connect(f"/ws-browser/{code}/audio") as ws_aud_old,
    ):
        ws_ctrl.send_text(json.dumps({"type": "AUTH", "token": tok_v, "mode": "shared", "clientId": "tab-c"}))
        auth_ok = json.loads(ws_ctrl.receive_text())
        assert auth_ok["type"] == "AUTH_OK"
        # Full Access user re-hydrated from MongoDB on WS connect
        assert "cl_viewer" in auth_ok["permissions"]["fullAccessUsers"]

        ws_vid.send_text(json.dumps({"type": "AUTH", "token": tok_v, "mode": "shared", "clientId": "tab-c"}))
        assert json.loads(ws_vid.receive_text())["type"] == "VIDEO_AUTH_OK"

        ws_aud_old.send_text(json.dumps({"type": "AUTH", "token": tok_v, "mode": "shared", "clientId": "tab-c"}))
        assert json.loads(ws_aud_old.receive_text())["type"] == "AUDIO_AUTH_OK"

        with client.websocket_connect(f"/ws-browser/{code}/audio") as ws_aud_new:
            ws_aud_new.send_text(json.dumps({"type": "AUTH", "token": tok_v, "mode": "shared", "clientId": "tab-c"}))
            assert json.loads(ws_aud_new.receive_text())["type"] == "AUDIO_AUTH_OK"
            # Duplicate audio client for same clientId evicted immediately!
            assert len(main_mod.browser_control_plane.audio_clients.get(code, set())) == 1

            # Viewer leaves via POST /leave -> ALL browser/video/audio sockets closed immediately!
            leave_res = client.post(f"/api/rooms/{code}/leave", headers={"Authorization": f"Bearer {tok_v}"})
            assert leave_res.status_code == 200
            assert not any(c.username == "cl_viewer" for c in main_mod.browser_control_plane.clients.get(code, set()))
            assert not any(c.username == "cl_viewer" for c in main_mod.browser_control_plane.video_clients.get(code, set()))
            assert not any(c.username == "cl_viewer" for c in main_mod.browser_control_plane.audio_clients.get(code, set()))

    # Seed STOMP + runtime dicts then DELETE /api/rooms/{code} -> frees EVERY runtime dict + closes STOMP
    with client.websocket_connect("/ws-sync/websocket") as ws_host:
        ws_host.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
        assert _parse_frame(ws_host.receive_text())[0] == "CONNECTED"
        ws_host.send_text(_stomp_frame("SUBSCRIBE", {"id": "he", "destination": f"/topic/room/{code}/events"}))
        ws_host.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}))
        join_evt_cmd, _, join_evt_body = _parse_frame(ws_host.receive_text())
        assert join_evt_cmd == "MESSAGE"
        assert json.loads(join_evt_body)["type"] == "ROOM_MEMBER_CONNECTED"

        main_mod.room_manager.record_latency(code, 22.0)
        main_mod.viewer_ready_db[code] = {"cl_host": 10.0}

        del_res = client.delete(f"/api/rooms/{code}", headers={"Authorization": f"Bearer {tok_host}"})
        assert del_res.status_code == 200

        evt_cmd, _, evt_body = _parse_frame(ws_host.receive_text())
        assert evt_cmd == "MESSAGE"
        assert json.loads(evt_body)["type"] == "ROOM_ENDED"

    assert code not in main_mod.room_manager.room_members
    assert code not in main_mod.room_manager.peak_users
    assert code not in main_mod.room_manager.latencies
    assert code not in main_mod.viewer_ready_db
    assert code not in main_mod.room_playback_runtime
    assert code not in main_mod._sync_seq_counters
    assert code not in main_mod.room_locations_db


def test_close_room_bounds_slow_worker_teardown(monkeypatch):
    """close_room must not stall DELETE /api/rooms/{code} when the worker hangs/drops SYN packets."""
    import time
    from app import browser_control as app_browser_control

    plane = app_browser_control.BrowserControlPlane()

    async def slow_worker(*args, **kwargs):
        await asyncio.sleep(5.0)
        return {"ok": True}

    monkeypatch.setattr(plane, "call_worker", slow_worker)
    t0 = time.perf_counter()
    asyncio.run(plane.close_room("SLOWRM"))
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.5, f"close_room stalled {elapsed:.2f}s waiting on slow worker"
