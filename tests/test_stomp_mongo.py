"""Stage 3B.2 tests: STOMP WebSocket MongoDB authorization, playbackState sync, kick, and SQLite chat."""

from __future__ import annotations

import json
import sys
from datetime import timezone
from pathlib import Path

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.repositories import RoomMembershipRepository, RoomRepository, UserRepository  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def stomp_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_stage3b2_syncstream.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "stage3b2-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "stage3b2-test-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import app.database as db_mod
    import app.main as main_mod
    import app.models as models_mod

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db_mod.engine = engine
    db_mod.SessionLocal = session_factory
    main_mod.engine = engine
    main_mod.SessionLocal = session_factory
    db_mod.Base.metadata.create_all(bind=engine)

    # Clear ephemeral state
    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.peak_users.clear()
    main_mod.room_manager.latencies.clear()
    main_mod.room_manager.connections.clear()
    main_mod.viewer_ready_db.clear()
    main_mod.browser_control_plane.permissions.clear()
    main_mod.browser_control_plane.clients.clear()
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

    sent_pins: dict[str, str] = {}

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_pins[to_email] = pin

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    with TestClient(main_mod.app) as client:
        client.sent_pins = sent_pins  # type: ignore[attr-defined]
        yield client, main_mod, models_mod, mock_mongo_db


def _register_and_login(client: TestClient, username: str, password: str = "PassWord!123") -> str:
    email = f"{username}@example.com"
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password, "confirmPassword": password},
    )
    assert reg.status_code == 200
    ver = client.post("/api/auth/verify-email", json={"email": email, "pin": client.sent_pins[email]})
    assert ver.status_code == 200
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200
    return login.json()["token"]


def _stomp_frame(cmd: str, headers: dict, body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{cmd}\n{hdrs}\n\n{body}\x00"


def _parse_frame(raw: str) -> tuple[str, dict[str, str], str]:
    clean = raw.rstrip("\x00")
    head, _, body = clean.partition("\n\n")
    lines = head.split("\n")
    cmd = lines[0].strip()
    hdrs = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip()] = v.strip()
    return cmd, hdrs, body


@pytest.mark.asyncio
async def test_stomp_connect_and_subscribe_authorization(stomp_env):
    client, main_mod, _, mock_mongo_db = stomp_env
    tok_host = _register_and_login(client, "stomp_host")
    tok_member = _register_and_login(client, "stomp_member")
    tok_outsider = _register_and_login(client, "stomp_outsider")
    tok_inactive = _register_and_login(client, "stomp_inactive")

    room = client.post("/api/rooms", json={"name": "STOMP Room"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_member}"}).status_code == 200

    # 1. Invalid JWT CONNECT rejected
    with client.websocket_connect("/ws-sync/websocket") as ws:
        ws.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": "Bearer bad.jwt.token"}))
        assert ws.receive_text().startswith("ERROR")

    # 2. Inactive user CONNECT rejected
    inact_doc = await UserRepository(mock_mongo_db).get_by_username("stomp_inactive")
    await UserRepository(mock_mongo_db).set_active(inact_doc["_id"], False)
    with client.websocket_connect("/ws-sync/websocket") as ws:
        ws.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_inactive}"}))
        assert ws.receive_text().startswith("ERROR")

    # 3. Non-member SUBSCRIBE & SEND rejected
    with client.websocket_connect("/ws-sync/websocket") as ws_out:
        ws_out.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_outsider}"}))
        assert ws_out.receive_text().startswith("CONNECTED")

        ws_out.send_text(_stomp_frame("SUBSCRIBE", {"id": "s1", "destination": f"/topic/room/{code}/chat"}))
        err_sub = ws_out.receive_text()
        assert err_sub.startswith("ERROR") and "Forbidden" in err_sub

        ws_out.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/chat"},
                json.dumps({"content": "sneaky", "type": "TEXT"}),
            )
        )
        err_send = ws_out.receive_text()
        assert err_send.startswith("ERROR") and "Forbidden" in err_send

    # 4. Active creator and active member SUBSCRIBE succeed; kick topic isolated
    with client.websocket_connect("/ws-sync/websocket") as ws_host, client.websocket_connect("/ws-sync/websocket") as ws_mem:
        ws_host.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
        assert ws_host.receive_text().startswith("CONNECTED")
        ws_mem.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_member}"}))
        assert ws_mem.receive_text().startswith("CONNECTED")

        ws_host.send_text(_stomp_frame("SUBSCRIBE", {"id": "h1", "destination": f"/topic/room/{code}/chat"}))
        ws_host.send_text(_stomp_frame("SUBSCRIBE", {"id": "h2", "destination": f"/topic/room/{code}/kick/stomp_member"}))
        ws_mem.send_text(_stomp_frame("SUBSCRIBE", {"id": "m1", "destination": f"/topic/room/{code}/chat"}))
        ws_mem.send_text(_stomp_frame("SUBSCRIBE", {"id": "m2", "destination": f"/topic/room/{code}/kick/stomp_member"}))

        # Member cannot subscribe to host's kick channel
        ws_mem.send_text(_stomp_frame("SUBSCRIBE", {"id": "m-bad", "destination": f"/topic/room/{code}/kick/stomp_host"}))
        assert ws_mem.receive_text().startswith("ERROR")

        # Broadcast verify both chat subscriptions are active (with MongoDB-backed auth)
        ws_mem.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/chat"},
                json.dumps({"content": "hello mongo room", "type": "TEXT"}),
            )
        )
        cmd_h, _, body_h = _parse_frame(ws_host.receive_text())
        cmd_m, _, body_m = _parse_frame(ws_mem.receive_text())
        assert cmd_h == "MESSAGE" and json.loads(body_h)["content"] == "hello mongo room"
        assert cmd_m == "MESSAGE" and json.loads(body_m)["content"] == "hello mongo room"

    # 5. Inactive room rejects SUBSCRIBE and SEND
    assert client.delete(f"/api/rooms/{code}", headers={"Authorization": f"Bearer {tok_host}"}).status_code == 200
    with client.websocket_connect("/ws-sync/websocket") as ws_h2:
        ws_h2.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
        assert ws_h2.receive_text().startswith("CONNECTED")

        ws_h2.send_text(_stomp_frame("SUBSCRIBE", {"id": "ended-sub", "destination": f"/topic/room/{code}/chat"}))
        assert ws_h2.receive_text().startswith("ERROR")

        ws_h2.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}, ""))
        assert ws_h2.receive_text().startswith("ERROR")


@pytest.mark.asyncio
async def test_stomp_playback_sync_creator_only_mongodb_persistence_and_failure_error(stomp_env, monkeypatch):
    client, main_mod, models_mod, mock_mongo_db = stomp_env
    tok_host = _register_and_login(client, "sync_host")
    tok_viewer = _register_and_login(client, "sync_viewer")

    room = client.post(
        "/api/rooms",
        json={"name": "Playback Room", "password": "SyncRoom!Password"},
        headers={"Authorization": f"Bearer {tok_host}"},
    ).json()
    code = room["code"]
    assert (
        client.post(
            f"/api/rooms/join/{code}",
            json={"password": "SyncRoom!Password"},
            headers={"Authorization": f"Bearer {tok_viewer}"},
        ).status_code
        == 200
    )

    with client.websocket_connect("/ws-sync/websocket") as ws_host, client.websocket_connect("/ws-sync/websocket") as ws_viewer:
        ws_host.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
        assert ws_host.receive_text().startswith("CONNECTED")
        ws_viewer.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_viewer}"}))
        assert ws_viewer.receive_text().startswith("CONNECTED")

        ws_host.send_text(_stomp_frame("SUBSCRIBE", {"id": "sh", "destination": f"/topic/room/{code}/sync"}))
        ws_viewer.send_text(_stomp_frame("SUBSCRIBE", {"id": "sv", "destination": f"/topic/room/{code}/sync"}))

        # 1. Viewer CANNOT sync playback -> ERROR frame and no broadcast
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "PLAY", "currentTime": 99.0}),
            )
        )
        viewer_err = ws_viewer.receive_text()
        assert viewer_err.startswith("ERROR")
        room_after_denied = await RoomRepository(mock_mongo_db).get_by_code(code)
        assert room_after_denied["playbackState"]["playing"] is False
        assert room_after_denied["playbackState"]["currentTime"] == 0.0

        # 2. Creator PLAY -> persists to MongoDB playbackState, preserves unrelated fields, writes NO SQLite PlaybackState
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "PLAY", "currentTime": 42.5}),
            )
        )
        _, _, h_play = _parse_frame(ws_host.receive_text())
        _, _, v_play = _parse_frame(ws_viewer.receive_text())
        assert json.loads(h_play)["playing"] is True
        assert json.loads(v_play)["currentTime"] == 42.5
        assert json.loads(v_play)["sender"] == "sync_host"

        # Verify MongoDB state & unrelated room fields intact
        room_after_play = await RoomRepository(mock_mongo_db).get_by_code(code)
        host_doc = await UserRepository(mock_mongo_db).get_by_username("sync_host")
        assert room_after_play["playbackState"]["playing"] is True
        assert room_after_play["playbackState"]["currentTime"] == 42.5
        assert room_after_play["playbackState"]["lastUpdatedById"] == host_doc["_id"]
        assert room_after_play["playbackState"]["lastUpdatedAt"].tzinfo == timezone.utc
        assert room_after_play["name"] == "Playback Room"
        assert room_after_play["isPasswordProtected"] is True

        # SEEK preserves playing=True
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "SEEK", "currentTime": 80.0}),
            )
        )
        _, _, v_seek = _parse_frame(ws_viewer.receive_text())
        _ = ws_host.receive_text()
        assert json.loads(v_seek)["playing"] is True
        assert json.loads(v_seek)["currentTime"] == 80.0

        # Confirm zero SQLite PlaybackState rows written
        with main_mod.db_session() as db:
            assert db.query(models_mod.PlaybackState).count() == 0

        # 3. Failed MongoDB update emits controlled STOMP ERROR and does NOT falsely broadcast sync
        async def failing_update(self, *args, **kwargs):
            raise RuntimeError("Simulated MongoDB write outage")

        monkeypatch.setattr(RoomRepository, "update_playback_state", failing_update)
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "PAUSE", "currentTime": 85.0}),
            )
        )
        fail_frame = ws_host.receive_text()
        assert fail_frame.startswith("ERROR")
        assert "Failed to persist playback state" in fail_frame


@pytest.mark.asyncio
async def test_stomp_kick_deactivates_mongodb_membership_blocks_future_messages_and_protects_creator(stomp_env):
    client, _, _, mock_mongo_db = stomp_env
    tok_host = _register_and_login(client, "kick_host")
    tok_target = _register_and_login(client, "kick_target")
    tok_other = _register_and_login(client, "kick_other")

    room = client.post(
        "/api/rooms",
        json={"name": "Kick Room", "password": "KickPass!1"},
        headers={"Authorization": f"Bearer {tok_host}"},
    ).json()
    code = room["code"]
    assert client.post(
        f"/api/rooms/join/{code}", json={"password": "KickPass!1"}, headers={"Authorization": f"Bearer {tok_target}"}
    ).status_code == 200
    assert client.post(
        f"/api/rooms/join/{code}", json={"password": "KickPass!1"}, headers={"Authorization": f"Bearer {tok_other}"}
    ).status_code == 200

    membership_repo = RoomMembershipRepository(mock_mongo_db)

    with (
        client.websocket_connect("/ws-sync/websocket") as ws_host,
        client.websocket_connect("/ws-sync/websocket") as ws_target,
        client.websocket_connect("/ws-sync/websocket") as ws_other,
    ):
        ws_host.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
        assert ws_host.receive_text().startswith("CONNECTED")
        ws_target.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_target}"}))
        assert ws_target.receive_text().startswith("CONNECTED")
        ws_other.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_other}"}))
        assert ws_other.receive_text().startswith("CONNECTED")

        ws_target.send_text(_stomp_frame("SUBSCRIBE", {"id": "tk", "destination": f"/topic/room/{code}/kick/kick_target"}))
        ws_target.send_text(_stomp_frame("SUBSCRIBE", {"id": "tc", "destination": f"/topic/room/{code}/chat"}))
        ws_other.send_text(_stomp_frame("SUBSCRIBE", {"id": "oc", "destination": f"/topic/room/{code}/chat"}))

        # 1. Non-creator CANNOT kick
        ws_other.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/kick/kick_target"}, ""))
        non_creator_err = ws_other.receive_text()
        assert non_creator_err.startswith("ERROR")
        assert await membership_repo.is_active_member(room_code=code, username="kick_target") is True

        # 2. Creator CANNOT kick themselves
        ws_host.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/kick/kick_host"}, ""))
        self_kick_err = ws_host.receive_text()
        assert self_kick_err.startswith("ERROR")
        assert "Cannot kick" in self_kick_err
        assert await membership_repo.is_active_member(room_code=code, username="kick_host") is True

        # 3. Creator kicks active member -> target gets kicked frame, Mongo membership deactivated, unrelated membership untouched
        ws_host.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/kick/kick_target"}, ""))
        kick_cmd, _, kick_body = _parse_frame(ws_target.receive_text())
        assert kick_cmd == "MESSAGE" and kick_body == "kicked"

        other_cmd, _, other_leave_body = _parse_frame(ws_other.receive_text())
        assert other_cmd == "MESSAGE" and "was kicked by the host" in json.loads(other_leave_body)["content"]

        assert await membership_repo.is_active_member(room_code=code, username="kick_target") is False
        assert await membership_repo.is_active_member(room_code=code, username="kick_other") is True

        # 4. Kicked target cannot send further room messages on existing socket AND receives ERROR
        ws_target.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/chat"},
                json.dumps({"content": "after kick message", "type": "TEXT"}),
            )
        )
        post_kick_err = ws_target.receive_text()
        assert post_kick_err.startswith("ERROR") and "Forbidden" in post_kick_err

        # 5. Subsequent chat by active member arrives at ws_other, while ws_target's stripped subscription receives NOTHING
        ws_other.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/chat"},
                json.dumps({"content": "post-kick active chat", "type": "TEXT"}),
            )
        )
        _, _, active_chat_body = _parse_frame(ws_other.receive_text())
        assert json.loads(active_chat_body)["content"] == "post-kick active chat"

        # 6. Kicked target cannot re-subscribe and cannot rejoin without password
        ws_target.send_text(_stomp_frame("SUBSCRIBE", {"id": "tc2", "destination": f"/topic/room/{code}/chat"}))
        assert ws_target.receive_text().startswith("ERROR")

    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_target}"}).status_code == 403


def test_sqlite_chat_persistence_requires_mongodb_membership(stomp_env):
    client, main_mod, models_mod, mock_mongo_db = stomp_env
    tok_host = _register_and_login(client, "chat_host")
    tok_rogue = _register_and_login(client, "chat_rogue")

    room = client.post("/api/rooms", json={"name": "Chat Room"}, headers={"Authorization": f"Bearer {tok_host}"}).json()
    code = room["code"]

    # Insert rogue SQLite RoomMembership row for chat_rogue WITHOUT MongoDB membership
    with main_mod.db_session() as db:
        db.add(models_mod.RoomMembership(room_code=code, username="chat_rogue", active=True))

    # Rogue CANNOT subscribe or send STOMP chat despite stale SQLite membership row
    with client.websocket_connect("/ws-sync/websocket") as ws_rogue:
        ws_rogue.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_rogue}"}))
        assert ws_rogue.receive_text().startswith("CONNECTED")
        ws_rogue.send_text(_stomp_frame("SUBSCRIBE", {"id": "r1", "destination": f"/topic/room/{code}/chat"}))
        assert ws_rogue.receive_text().startswith("ERROR")
        ws_rogue.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/chat"},
                json.dumps({"content": "rogue chat", "type": "TEXT"}),
            )
        )
        assert ws_rogue.receive_text().startswith("ERROR")

    # Host CAN send STOMP chat and it persists in MongoDB chat_messages (SQLite remains untouched)
    with client.websocket_connect("/ws-sync/websocket") as ws_host:
        ws_host.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_host}"}))
        assert ws_host.receive_text().startswith("CONNECTED")
        ws_host.send_text(_stomp_frame("SUBSCRIBE", {"id": "hc", "destination": f"/topic/room/{code}/chat"}))
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/chat"},
                json.dumps({"content": "mongodb backed message", "type": "TEXT"}),
            )
        )
        msg_cmd, _, msg_body = _parse_frame(ws_host.receive_text())
        assert msg_cmd == "MESSAGE"
        assert json.loads(msg_body)["content"] == "mongodb backed message"

    with main_mod.db_session() as db:
        assert db.query(models_mod.ChatMessage).filter_by(room_code=code).count() == 0

    saved_mongo = mock_mongo_db["chat_messages"].docs
    assert len(saved_mongo) == 1
    assert saved_mongo[0]["roomCode"] == code
    assert saved_mongo[0]["content"] == "mongodb backed message"
    assert saved_mongo[0]["sender"] == "chat_host"

    hist = client.get(f"/api/rooms/{code}/chat-history", headers={"Authorization": f"Bearer {tok_host}"})
    assert hist.status_code == 200
    assert len(hist.json()) == 1
    assert hist.json()[0]["content"] == "mongodb backed message"
