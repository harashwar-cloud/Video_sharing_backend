"""Comprehensive integration tests for Movbee room-level RBAC, universal access, Team isolation, and migration."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.init_admin import initialize_first_admin  # noqa: E402
from app.migrate_room_rbac import migrate_room_rbac  # noqa: E402
from app.repositories import (  # noqa: E402
    ROOM_ROLE_ADMIN,
    ROOM_ROLE_VIEWER,
    RoomMembershipRepository,
    UserRepository,
)
from app.services import google_auth_service  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


def _stomp_frame(command: str, headers: dict[str, str], body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{command}\n{hdrs}\n\n{body}\x00"


@pytest.fixture()
def rbac_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_room_rbac.db"
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "rbac-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "rbac-test-otp-hmac-secret-key-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "rbac-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "1234567890-testclient.apps.googleusercontent.com")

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

    main_mod._clear_user_summary_cache()
    main_mod.reset_security_rate_limiters()
    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.connections.clear()
    main_mod.viewer_ready_db.clear()
    main_mod.browser_control_plane.permissions.clear()

    mock_mongo_db = make_mock_db()

    async def fake_connect():
        db_mod._mongo_db = mock_mongo_db
        db_mod._mongo_connected = True
        return True

    async def fake_close():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_db", mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_connected", True)

    sent_pins: dict[str, str] = {}

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_pins[to_email.lower()] = pin

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db, sent_pins


def _register_verify_login(client: TestClient, sent_pins: dict[str, str], username: str, email: str) -> str:
    reg = client.post(
        "/api/auth/register",
        json={
            "fullName": username.replace("_", " ").title(),
            "username": username,
            "email": email,
            "password": "Strong!Password1",
            "confirmPassword": "Strong!Password1",
            "accountType": "ADMIN",  # Even if supplied, ignored cleanly
        },
    )
    assert reg.status_code == 200
    assert reg.json()["accountType"] == "STANDARD"
    pin = sent_pins[email.lower()]
    ver = client.post("/api/auth/verify-email", json={"email": email, "pin": pin})
    assert ver.status_code == 200
    assert ver.json()["role"] == "ROLE_USER"
    assert ver.json()["isTeamMember"] is False

    login = client.post("/api/auth/login", json={"identifier": email, "password": "Strong!Password1"})
    assert login.status_code == 200
    assert login.json()["role"] == "ROLE_USER"
    assert login.json()["isTeamMember"] is False
    return login.json()["token"]


@pytest.mark.asyncio
async def test_universal_access_multi_room_independent_rbac_and_viewer_protections(rbac_env, monkeypatch):
    client, main_mod, mock_mongo_db, sent_pins = rbac_env

    # 1. Register User 1 (email/OTP), User 2 (email/OTP), User 3 (Google), and seed Movbee Team + legacy user
    tok1 = _register_verify_login(client, sent_pins, "alice_rbac", "alice@example.com")
    tok2 = _register_verify_login(client, sent_pins, "bob_rbac", "bob@example.com")

    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-charlie-3",
            "email": "charlie@gmail.com",
            "email_verified": True,
            "name": "Charlie Google",
        },
    )
    g3 = client.post("/api/auth/google", json={"credential": "tok-charlie", "accountType": "ADMIN"})
    assert g3.status_code == 200
    assert g3.json()["role"] == "ROLE_USER"
    assert g3.json()["isTeamMember"] is False
    tok3 = g3.json()["token"]

    await initialize_first_admin(mock_mongo_db, username="team_lead", password="Team!Password1")
    team_tok = client.post("/api/auth/login", json={"identifier": "team_lead", "password": "Team!Password1"}).json()["token"]

    # Legacy account holding ROLE_ADMIN without isTeamMember
    await UserRepository(mock_mongo_db).create_user(
        username="legacy_global",
        password_hash=main_mod.hash_password("Legacy!Pass1"),
        role="ROLE_ADMIN",
        is_team_member=False,
        active=True,
        email="legacy_global@example.com",
        email_verified=True,
    )
    tok_legacy = client.post("/api/auth/login", json={"identifier": "legacy_global", "password": "Legacy!Pass1"}).json()["token"]

    h1 = {"Authorization": f"Bearer {tok1}"}
    h2 = {"Authorization": f"Bearer {tok2}"}
    h3 = {"Authorization": f"Bearer {tok3}"}
    h_team = {"Authorization": f"Bearer {team_tok}"}
    h_legacy = {"Authorization": f"Bearer {tok_legacy}"}

    # 2. Every standard user can upload videos cleanly
    up1 = client.post(
        "/api/videos/upload",
        data={"title": "Alice Screening"},
        files={"file": ("alice_movie.mp4", io.BytesIO(b"0123456789ABCDEF"), "video/mp4")},
        headers=h1,
    )
    assert up1.status_code == 200
    vid1 = up1.json()["id"]

    up_unshared = client.post(
        "/api/videos/local-metadata",
        json={"title": "Alice Private Other", "fileName": "private_other.mp4", "size": 500, "duration": 20.0},
        headers=h1,
    )
    assert up_unshared.status_code == 200
    vid_unshared = up_unshared.json()["id"]

    # 3. Alice creates Room A -> automatically ROOM_ADMIN & creator
    room_a = client.post("/api/rooms", json={"name": "Room Alpha", "password": "Alpha!Pass1"}, headers=h1).json()
    code_a = room_a["code"]
    assert room_a["myRoomRole"] == ROOM_ROLE_ADMIN
    assert room_a["isCreator"] is True
    assert room_a["canControlPlayback"] is True
    assert room_a["canManageParticipants"] is True
    assert room_a["canManageSettings"] is True
    assert room_a["canModerateChat"] is True

    # 4. Bob, Charlie, legacy_global, and even Movbee Team member join Room A -> ALL start as ROOM_VIEWER
    for tok, hdrs in [(tok2, h2), (tok3, h3), (tok_legacy, h_legacy), (team_tok, h_team)]:
        j = client.post(f"/api/rooms/join/{code_a}", json={"password": "Alpha!Pass1"}, headers=hdrs)
        assert j.status_code == 200
        assert j.json()["myRoomRole"] == ROOM_ROLE_VIEWER
        assert j.json()["isCreator"] is False
        assert j.json()["canControlPlayback"] is False
        assert j.json()["canManageSettings"] is False
        assert j.json()["canModerateChat"] is False

    # 5. Viewer Bob participates normally: views room, streams Alice's selected Room A movie (but NOT unshared upload), chats & requests sync
    assert client.post(f"/api/rooms/{code_a}/change-video/{vid1}", headers=h1).status_code == 200
    assert client.get(f"/api/videos/{vid1}/stream", headers=h2).status_code == 200
    assert client.get(f"/api/videos/{vid_unshared}/stream", headers=h2).status_code == 403

    # 6. Viewer Bob is denied EVERY room administration operation inside Room A (and even legacy ROLE_ADMIN & Team guest are denied!)
    for denied_h in (h2, h_legacy, h_team):
        assert client.patch(f"/api/rooms/{code_a}", json={"name": "Hacked"}, headers=denied_h).status_code == 403
        assert client.put(f"/api/rooms/{code_a}/settings", json={"chatLocked": True}, headers=denied_h).status_code == 403
        assert client.put(f"/api/rooms/{code_a}/password", json={"password": "Hack!9"}, headers=denied_h).status_code == 403
        assert client.delete(f"/api/rooms/{code_a}/password", headers=denied_h).status_code == 403
        assert client.delete(f"/api/rooms/{code_a}", headers=denied_h).status_code == 403
        assert client.post(
            f"/api/rooms/{code_a}/members/charlie/role",
            json={"roomRole": ROOM_ROLE_ADMIN},
            headers=denied_h,
        ).status_code == 403
        assert client.delete(f"/api/rooms/{code_a}/members/charlie", headers=denied_h).status_code == 403
        assert client.post(f"/api/rooms/{code_a}/change-video/{vid1}", headers=denied_h).status_code == 403
        assert client.get(f"/api/rooms/{code_a}/permission-history", headers=denied_h).status_code == 403
        assert client.post(
            f"/api/rooms/{code_a}/members/charlie/chat-moderation",
            json={"muted": True},
            headers=denied_h,
        ).status_code == 403
        assert client.post(
            f"/api/rooms/{code_a}/browser/control/grant",
            json={"targetUsername": "charlie"},
            headers=denied_h,
        ).status_code == 403

    # 7 & 8. Bob (ROOM_VIEWER in Room A) creates Room B -> automatically ROOM_ADMIN in Room B; Alice joins Room B -> ROOM_VIEWER in Room B
    room_b = client.post("/api/rooms", json={"name": "Room Beta", "password": "Beta!Pass2"}, headers=h2).json()
    code_b = room_b["code"]
    assert room_b["myRoomRole"] == ROOM_ROLE_ADMIN
    assert client.post(f"/api/rooms/join/{code_b}", json={"password": "Beta!Pass2"}, headers=h1).json()["myRoomRole"] == ROOM_ROLE_VIEWER

    # Roles in Room A and Room B remain strictly independent
    assert client.get(f"/api/rooms/{code_a}", headers=h1).json()["myRoomRole"] == ROOM_ROLE_ADMIN
    assert client.get(f"/api/rooms/{code_b}", headers=h1).json()["myRoomRole"] == ROOM_ROLE_VIEWER
    assert client.get(f"/api/rooms/{code_a}", headers=h2).json()["myRoomRole"] == ROOM_ROLE_VIEWER
    assert client.get(f"/api/rooms/{code_b}", headers=h2).json()["myRoomRole"] == ROOM_ROLE_ADMIN
    assert client.put(f"/api/rooms/{code_b}/password", json={"password": "Beta!PassNew"}, headers=h2).status_code == 200
    assert client.put(f"/api/rooms/{code_b}/password", json={"password": "Alice!Hack"}, headers=h1).status_code == 403

    # Promote Bob to ROOM_ADMIN inside Room A ONLY: Bob can update Room A settings, password, moderate chat, kick legacy_global, but NEVER touch creator or Room B/Team
    prom = client.post(
        f"/api/rooms/{code_a}/members/bob_rbac/role",
        json={"roomRole": ROOM_ROLE_ADMIN},
        headers=h1,
    )
    assert prom.status_code == 200
    assert prom.json()["member"]["roomRole"] == ROOM_ROLE_ADMIN

    # Bob as Room A ROOM_ADMIN updates settings (name & chatLocked)
    upd_settings = client.patch(
        f"/api/rooms/{code_a}",
        json={"name": "Room Alpha Updated", "chatLocked": True},
        headers=h2,
    )
    assert upd_settings.status_code == 200
    assert upd_settings.json()["name"] == "Room Alpha Updated"
    assert upd_settings.json()["chatLocked"] is True

    # STOMP chat respects chatLocked for ROOM_VIEWER Charlie while allowing ROOM_ADMIN Bob, and Bob can moderate messages
    with (
        client.websocket_connect("/ws-sync/websocket") as ws_bob,
        client.websocket_connect("/ws-sync/websocket") as ws_charlie,
    ):
        ws_bob.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok2}"}))
        assert ws_bob.receive_text().startswith("CONNECTED")
        ws_charlie.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok3}"}))
        assert ws_charlie.receive_text().startswith("CONNECTED")

        ws_bob.send_text(_stomp_frame("SUBSCRIBE", {"id": "sb", "destination": f"/topic/room/{code_a}/chat"}))
        ws_charlie.send_text(_stomp_frame("SUBSCRIBE", {"id": "sc", "destination": f"/topic/room/{code_a}/chat"}))

        # Viewer Charlie blocked while chatLocked=True
        ws_charlie.send_text(
            _stomp_frame("SEND", {"destination": f"/app/room/{code_a}/chat"}, json.dumps({"content": "Blocked msg"}))
        )
        err_frame = ws_charlie.receive_text()
        assert err_frame.startswith("ERROR")

        # Unlock chat -> Charlie can post -> Bob (ROOM_ADMIN) deletes Charlie's message!
        assert client.put(f"/api/rooms/{code_a}/settings", json={"chatLocked": False}, headers=h2).status_code == 200
        ws_charlie.send_text(
            _stomp_frame("SEND", {"destination": f"/app/room/{code_a}/chat"}, json.dumps({"content": "Hello chat"}))
        )
        msg_frame = ws_bob.receive_text()
        assert "Hello chat" in msg_frame

    hist = client.get(f"/api/rooms/{code_a}/chat-history", headers=h1).json()
    charlie_msg_id = next(m["id"] for m in hist if m["sender"] == "charlie" and m["content"] == "Hello chat")

    # Viewer cannot delete chat message; ROOM_ADMIN Bob can!
    assert client.delete(f"/api/rooms/{code_a}/chat/{charlie_msg_id}", headers=h3).status_code == 403
    assert client.delete(f"/api/rooms/{code_a}/chat/{charlie_msg_id}", headers=h2).status_code == 200

    # Promoted Bob CANNOT demote or kick creator Alice or end Alice's room
    assert client.post(
        f"/api/rooms/{code_a}/members/alice_rbac/role",
        json={"roomRole": ROOM_ROLE_VIEWER},
        headers=h2,
    ).status_code == 400
    assert client.delete(f"/api/rooms/{code_a}/members/alice_rbac", headers=h2).status_code == 400
    assert client.delete(f"/api/rooms/{code_a}", headers=h2).status_code == 403

    # Promoted Bob CAN kick legacy global ROLE_ADMIN user from Room A (no global admin immunity!)
    assert client.delete(f"/api/rooms/{code_a}/members/legacy_global", headers=h2).status_code == 200

    # 9. Movbee Team strict isolation: standard users, room creators, promoted ROOM_ADMINs, and legacy ROLE_ADMIN are blocked (403)
    for non_team_hdr in (h1, h2, h3, h_legacy):
        assert client.get("/api/admin/status", headers=non_team_hdr).status_code == 403
        assert client.get("/api/admin/users", headers=non_team_hdr).status_code == 403
        assert client.get("/api/admin/permission-history", headers=non_team_hdr).status_code == 403
        assert client.get(f"/api/admin/permission-history?roomCode={code_a}", headers=non_team_hdr).status_code == 403

    # Movbee Team user can access /api/admin/* cleanly
    assert client.get("/api/admin/status", headers=h_team).status_code == 200
    assert client.get("/api/admin/users", headers=h_team).status_code == 200
    assert client.get("/api/admin/permission-history", headers=h_team).status_code == 200

    # Leaving Room A resets non-creator promoted ROOM_ADMIN back to ROOM_VIEWER on rejoin
    assert client.post(f"/api/rooms/{code_a}/leave", headers=h2).status_code == 200
    rejoined = client.post(f"/api/rooms/join/{code_a}", json={"password": "Alpha!Pass1"}, headers=h2)
    assert rejoined.status_code == 200
    assert rejoined.json()["myRoomRole"] == ROOM_ROLE_VIEWER


@pytest.mark.asyncio
async def test_non_destructive_room_rbac_migration():
    db = make_mock_db()
    user_repo = UserRepository(db)
    team_user = await user_repo.create_user(
        username="ops_team",
        role="ROLE_ADMIN",
        is_team_member=True,
        email="ops@movbee.example",
        email_verified=True,
    )
    legacy_admin = await user_repo.create_user(
        username="old_admin_user",
        role="ROLE_ADMIN",
        is_team_member=False,
        email="old_admin@example.com",
        email_verified=True,
        requested_account_type="ADMIN",
    )
    legacy_viewer = await user_repo.create_user(
        username="old_viewer_user",
        role="ROLE_VIEWER",
        is_team_member=False,
        email="old_viewer@example.com",
        email_verified=True,
    )

    from app.repositories import RoomRepository

    room_repo = RoomRepository(db)
    room_doc = await room_repo.create_room(
        code="MIG123",
        name="Legacy Room",
        creator_id=legacy_admin["_id"],
        creator_username="old_admin_user",
        creator_role="ROLE_ADMIN",
        is_password_protected=True,
        password_hash="hash",
    )
    # Seed legacy membership lacking roomRole
    await db["room_memberships"].insert_one(
        {
            "roomId": room_doc["_id"],
            "roomCode": "MIG123",
            "userId": legacy_viewer["_id"],
            "username": "old_viewer_user",
            "active": True,
            "permissionLevel": "FULL_ACCESS",
        }
    )

    # Dry-run writes nothing
    dry = await migrate_room_rbac(db, dry_run=True)
    assert dry["dryRun"] is True
    assert dry["usersNormalizedToStandard"] == 2
    assert dry["teamAccountsPreserved"] == 1
    assert dry["creatorMembershipsInitialized"] == 1
    assert dry["membershipsBackfilled"] == 1
    assert (await user_repo.get_by_username("old_admin_user"))["role"] == "ROLE_ADMIN"

    # Apply migrates safely without deleting anything
    applied = await migrate_room_rbac(db, dry_run=False)
    assert applied["dryRun"] is False
    assert applied["errors"] == []

    assert len(db["users"].docs) == 3
    assert len(db["rooms"].docs) == 1
    assert (await user_repo.get_by_username("ops_team"))["isTeamMember"] is True
    assert (await user_repo.get_by_username("ops_team"))["role"] == "ROLE_ADMIN"
    migrated_admin = await user_repo.get_by_username("old_admin_user")
    assert migrated_admin["role"] == "ROLE_USER"
    assert migrated_admin["legacyRole"] == "ROLE_ADMIN"

    mem_repo = RoomMembershipRepository(db)
    creator_mem = await mem_repo.get_membership(room_code="MIG123", username="old_admin_user")
    viewer_mem = await mem_repo.get_membership(room_code="MIG123", username="old_viewer_user")
    assert creator_mem["roomRole"] == ROOM_ROLE_ADMIN
    assert viewer_mem["roomRole"] == ROOM_ROLE_ADMIN

    # Second run is a clean idempotent no-op
    second = await migrate_room_rbac(db, dry_run=False)
    assert second["usersNormalizedToStandard"] == 0
    assert second["creatorMembershipsInitialized"] == 0
    assert second["membershipsBackfilled"] == 0
