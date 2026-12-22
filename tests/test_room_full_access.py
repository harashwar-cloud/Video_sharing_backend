"""Tests for room-level Grant Full Access / Revoke Full Access permissions and isolation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.init_admin import hash_admin_password  # noqa: E402
from app.repositories import PERMISSION_FULL_ACCESS, PERMISSION_STANDARD, RoomMembershipRepository, UserRepository  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


def _stomp_frame(command: str, headers: dict[str, str], body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{command}\n{hdrs}\n\n{body}\x00"


@pytest.fixture()
def full_access_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_room_full_access.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "full-access-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "full-access-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")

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

    async def fake_close_mongo():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    def fake_get_mongo_db():
        return mock_mongo_db

    async def fake_send_pin_email(**kwargs):
        return None

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect_to_mongo)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close_mongo)
    monkeypatch.setattr(db_mod, "get_mongo_database", fake_get_mongo_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect_to_mongo)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close_mongo)
    monkeypatch.setattr(main_mod, "get_mongo_database", fake_get_mongo_db)
    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin_email)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, models_mod, mock_mongo_db


def _seed_user_token(client: TestClient, repo: UserRepository, username: str, role: str, email: str) -> str:
    import asyncio

    async def _create():
        return await repo.create_user(
            username=username,
            email=email,
            email_verified=True,
            password_hash=hash_admin_password("Strong!Pass1"),
            role=role,
            active=True,
            full_name=username.replace("_", " ").title(),
        )

    asyncio.get_event_loop().run_until_complete(_create())
    res = client.post("/api/auth/login", json={"identifier": username, "password": "Strong!Pass1"})
    assert res.status_code == 200
    return res.json()["token"]


@pytest.mark.asyncio
async def test_grant_and_revoke_room_full_access_lifecycle_and_isolation(full_access_env):
    client, main_mod, models_mod, mock_mongo_db = full_access_env
    user_repo = UserRepository(mock_mongo_db)

    await user_repo.create_user(
        username="room_admin",
        email="room_admin@example.com",
        email_verified=True,
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_ADMIN",
        active=True,
        full_name="Room Admin",
    )
    await user_repo.create_user(
        username="viewer_a",
        email="viewer_a@example.com",
        email_verified=True,
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_USER",
        active=True,
        full_name="Viewer A",
    )
    await user_repo.create_user(
        username="viewer_b",
        email="viewer_b@example.com",
        email_verified=True,
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_USER",
        active=True,
        full_name="Viewer B",
    )
    await user_repo.create_user(
        username="other_admin",
        email="other_admin@example.com",
        email_verified=True,
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_ADMIN",
        active=True,
        full_name="Other Admin",
    )

    tok_admin = client.post("/api/auth/login", json={"identifier": "room_admin", "password": "Strong!Pass1"}).json()["token"]
    tok_a = client.post("/api/auth/login", json={"identifier": "viewer_a", "password": "Strong!Pass1"}).json()["token"]
    tok_b = client.post("/api/auth/login", json={"identifier": "viewer_b", "password": "Strong!Pass1"}).json()["token"]

    h_admin = {"Authorization": f"Bearer {tok_admin}"}
    h_a = {"Authorization": f"Bearer {tok_a}"}
    h_b = {"Authorization": f"Bearer {tok_b}"}

    # Seed one video in MongoDB for change-video testing
    from app.repositories import VideoRepository

    vid_doc = await VideoRepository(mock_mongo_db).create_video(
        title="Test Movie",
        description="Sample",
        source="upload",
        local_path="test.mp4",
        file_size=1234,
        duration=120.0,
        content_type="video/mp4",
    )
    video_id = str(vid_doc["_id"])

    # Admin creates Room 1 (protected) and Room 2 (separate room)
    room1 = client.post("/api/rooms", json={"name": "Main Theater", "password": "Secret!1"}, headers=h_admin).json()
    room2 = client.post("/api/rooms", json={"name": "Second Theater", "password": "Other!2"}, headers=h_admin).json()
    code1, code2 = room1["code"], room2["code"]

    # Both viewers join Room 1 and Room 2 cleanly
    assert client.post(f"/api/rooms/join/{code1}", json={"password": "Secret!1"}, headers=h_a).status_code == 200
    assert client.post(f"/api/rooms/join/{code1}", json={"password": "Secret!1"}, headers=h_b).status_code == 200
    assert client.post(f"/api/rooms/join/{code2}", json={"password": "Other!2"}, headers=h_a).status_code == 200

    # Before Full Access: viewer_a cannot change video or grant permissions
    assert client.post(f"/api/rooms/{code1}/change-video/{video_id}", headers=h_a).status_code == 403
    assert (
        client.post(
            f"/api/rooms/{code1}/members/viewer_b/permissions",
            json={"permissionLevel": "FULL_ACCESS"},
            headers=h_a,
        ).status_code
        == 403
    )

    # Admin inspects member roster & grants Full Access to viewer_a in Room 1 ONLY
    roster_before = client.get(f"/api/rooms/{code1}/members", headers=h_admin).json()["members"]
    assert {m["username"] for m in roster_before} == {"room_admin", "viewer_a", "viewer_b"}

    grant_res = client.post(
        f"/api/rooms/{code1}/members/viewer_a/permissions",
        json={"permissionLevel": "FULL_ACCESS", "canManageParticipants": False},
        headers=h_admin,
    )
    assert grant_res.status_code == 200
    assert grant_res.json()["member"]["permissionLevel"] == PERMISSION_FULL_ACCESS

    # Verify viewer_b stayed STANDARD & viewer_a in Room 2 stayed STANDARD
    m1_a = await RoomMembershipRepository(mock_mongo_db).get_membership(room_code=code1, username="viewer_a")
    m1_b = await RoomMembershipRepository(mock_mongo_db).get_membership(room_code=code1, username="viewer_b")
    m2_a = await RoomMembershipRepository(mock_mongo_db).get_membership(room_code=code2, username="viewer_a")
    assert m1_a is not None and m1_a["permissionLevel"] == PERMISSION_FULL_ACCESS
    assert m1_b is not None and m1_b["permissionLevel"] == PERMISSION_STANDARD
    assert m2_a is not None and m2_a["permissionLevel"] == PERMISSION_STANDARD

    # viewer_a promoted to ROOM_ADMIN can manage settings/password in Room 1,
    # STILL cannot access Movbee Team /api/admin/*, end room (creator-only), or control Room 2,
    # while viewer_b (ROOM_VIEWER) is denied room admin operations.
    assert client.get("/api/admin/users", headers=h_a).status_code == 403
    assert client.delete(f"/api/rooms/{code1}", headers=h_a).status_code == 403
    assert client.put(f"/api/rooms/{code1}/password", json={"password": "NewPass!8"}, headers=h_b).status_code == 403
    assert client.put(f"/api/rooms/{code1}/password", json={"password": "NewPass!9"}, headers=h_a).status_code == 200
    assert client.post(f"/api/rooms/{code2}/change-video/{video_id}", headers=h_a).status_code == 403

    # viewer_a CAN change video in Room 1 AND room details reflect ROOM_ADMIN / FULL_ACCESS
    r1_a = client.get(f"/api/rooms/{code1}", headers=h_a).json()
    assert r1_a["myRoomRole"] == "ROOM_ADMIN"
    assert r1_a["myRoomPermission"] == PERMISSION_FULL_ACCESS
    assert r1_a["canControlPlayback"] is True
    assert client.post(f"/api/rooms/{code1}/change-video/{video_id}", headers=h_a).status_code == 200
    assert await main_mod.has_room_full_access_async(code1, "viewer_a") is True
    assert await main_mod.has_room_full_access_async(code2, "viewer_a") is False

    # STOMP sync: viewer_a succeeds while viewer_b is rejected
    with (
        client.websocket_connect("/ws-sync/websocket") as ws_a,
        client.websocket_connect("/ws-sync/websocket") as ws_b,
    ):
        ws_a.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_a}"}))
        assert ws_a.receive_text().startswith("CONNECTED")
        ws_b.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_b}"}))
        assert ws_b.receive_text().startswith("CONNECTED")

        ws_a.send_text(_stomp_frame("SUBSCRIBE", {"id": "s1", "destination": f"/topic/room/{code1}/sync"}))
        ws_b.send_text(_stomp_frame("SUBSCRIBE", {"id": "s2", "destination": f"/topic/room/{code1}/sync"}))

        ws_a.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code1}/sync"},
                json.dumps({"action": "PLAY", "currentTime": 25.0}),
            )
        )
        msg_a = ws_a.receive_text()
        assert "MESSAGE" in msg_a and '"playing": true' in msg_a

        ws_b.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code1}/sync"},
                json.dumps({"action": "PAUSE", "currentTime": 10.0}),
            )
        )
        # Drain sync broadcast from ws_a first if queued, then receive ERROR
        err_or_sync = ws_b.receive_text()
        if "MESSAGE" in err_or_sync:
            err_or_sync = ws_b.receive_text()
        assert err_or_sync.startswith("ERROR")

    # Revoke ROOM_ADMIN -> viewer_a immediately loses control in Room 1
    revoke_res = client.post(
        f"/api/rooms/{code1}/members/viewer_a/permissions",
        json={"permissionLevel": "STANDARD"},
        headers=h_admin,
    )
    assert revoke_res.status_code == 200
    assert revoke_res.json()["member"]["roomRole"] == "ROOM_VIEWER"
    assert revoke_res.json()["member"]["permissionLevel"] == PERMISSION_STANDARD
    assert await main_mod.has_room_full_access_async(code1, "viewer_a") is False
    assert client.post(f"/api/rooms/{code1}/change-video/{video_id}", headers=h_a).status_code == 403

    # Room-scoped audit log contains ROOM_ADMIN grant & revoke events (and Movbee Team API remains 403 for host)
    assert client.get(f"/api/admin/permission-history?roomCode={code1}", headers=h_admin).status_code == 403
    events = client.get(f"/api/rooms/{code1}/permission-history", headers=h_admin).json()["events"]
    event_types = [e["eventType"] for e in events]
    assert "ROOM_ADMIN_GRANTED" in event_types
    assert "ROOM_ADMIN_REVOKED" in event_types
