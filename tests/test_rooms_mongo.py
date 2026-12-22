"""Stage 3B.1 tests: MongoDB room REST migration, password protection, hybrid videos, and partial failure rollback."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.repositories import RoomMembershipRepository, RoomRepository, VideoRepository  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def rooms_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_stage3b1_syncstream.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "stage3b1-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "stage3b1-test-worker-secret")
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


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_room_creation_protected_unprotected_and_listing_redaction(rooms_env, caplog):
    client, main_mod, models_mod, mock_mongo_db = rooms_env
    tok_host = _register_and_login(client, "room_host")

    # 1. Room creation always enables a unique password
    r_open = client.post("/api/rooms", json={"name": "Open Room"}, headers=_headers(tok_host))
    assert r_open.status_code == 200
    open_payload = r_open.json()
    assert ObjectId.is_valid(open_payload["id"])
    assert open_payload["name"] == "Open Room"
    assert open_payload["isPasswordProtected"] is True
    assert open_payload["generatedPassword"]
    assert open_payload["active"] is True
    assert open_payload["creator"]["username"] == "room_host"
    assert "passwordHash" not in open_payload

    # 2. Protected room creation
    secret_pw = "SuperRoomSecret!99"
    r_prot = client.post(
        "/api/rooms",
        json={"name": "Locked Room", "password": secret_pw},
        headers=_headers(tok_host),
    )
    assert r_prot.status_code == 200
    prot_payload = r_prot.json()
    assert ObjectId.is_valid(prot_payload["id"])
    assert prot_payload["isPasswordProtected"] is True
    assert "passwordHash" not in prot_payload
    assert prot_payload["generatedPassword"] == secret_pw

    # Confirm stored in MongoDB rooms + room_memberships and NEVER written to SQLite
    assert len(mock_mongo_db["rooms"].docs) == 2
    assert len(mock_mongo_db["room_memberships"].docs) == 2
    locked_doc = next(d for d in mock_mongo_db["rooms"].docs if d["code"] == prot_payload["code"])
    assert locked_doc["isPasswordProtected"] is True
    assert locked_doc["passwordHash"] != secret_pw
    assert main_mod.verify_password(secret_pw, locked_doc["passwordHash"]) is True
    assert locked_doc["playbackState"]["playing"] is False
    assert locked_doc["playbackState"]["currentTime"] == 0.0

    with main_mod.db_session() as db:
        assert db.query(models_mod.Room).count() == 0
        assert db.query(models_mod.RoomMembership).count() == 0

    # 3. Room listing preserves shape and NEVER exposes passwordHash or plaintext password
    listing = client.get("/api/rooms", headers=_headers(tok_host))
    assert listing.status_code == 200
    items = listing.json()
    assert len(items) == 2
    raw_listing = json.dumps(items)
    assert "passwordHash" not in raw_listing
    assert "password_hash" not in raw_listing
    assert secret_pw not in raw_listing
    assert secret_pw not in caplog.text
    assert "$2b$" not in caplog.text


@pytest.mark.asyncio
async def test_room_password_join_bypass_kick_and_inactive_behavior(rooms_env):
    client, _, _, mock_mongo_db = rooms_env
    tok_host = _register_and_login(client, "host_pw")
    tok_alice = _register_and_login(client, "alice_pw")
    tok_bob = _register_and_login(client, "bob_pw")

    prot = client.post(
        "/api/rooms",
        json={"name": "VIP Room", "password": "RoomPass!42"},
        headers=_headers(tok_host),
    ).json()
    code = prot["code"]

    # Non-member rejected on protected endpoints
    assert client.get(f"/api/rooms/{code}", headers=_headers(tok_alice)).status_code == 403
    assert client.get(f"/api/rooms/{code}/participants", headers=_headers(tok_alice)).status_code == 403
    assert client.get(f"/api/rooms/{code}/analytics", headers=_headers(tok_alice)).status_code == 403
    assert client.get(f"/api/rooms/{code}/chat-history", headers=_headers(tok_alice)).status_code == 403
    assert client.get(f"/api/rooms/{code}/viewer-readiness", headers=_headers(tok_alice)).status_code == 403

    # Missing password rejected with structured error and NO membership created
    no_pw = client.post(f"/api/rooms/join/{code}", headers=_headers(tok_alice))
    assert no_pw.status_code == 403
    assert no_pw.json().get("requiresPassword") is True
    assert len(mock_mongo_db["room_memberships"].docs) == 1  # host only

    # Incorrect password rejected and NO membership created
    bad_pw = client.post(f"/api/rooms/join/{code}", json={"password": "wrong"}, headers=_headers(tok_alice))
    assert bad_pw.status_code == 403
    assert bad_pw.json().get("requiresPassword") is True
    assert len(mock_mongo_db["room_memberships"].docs) == 1
    assert client.get(f"/api/rooms/{code}", headers=_headers(tok_alice)).status_code == 403

    # Correct password authorizes join and creates active membership
    ok_join = client.post(
        f"/api/rooms/join/{code}", json={"password": "RoomPass!42"}, headers=_headers(tok_alice)
    )
    assert ok_join.status_code == 200
    assert "passwordHash" not in ok_join.json()
    assert client.get(f"/api/rooms/{code}", headers=_headers(tok_alice)).status_code == 200
    assert client.get(f"/api/rooms/{code}/analytics", headers=_headers(tok_alice)).status_code == 200
    assert client.get(f"/api/rooms/{code}/participants", headers=_headers(tok_alice)).status_code == 200
    assert client.get(f"/api/rooms/{code}/chat-history", headers=_headers(tok_alice)).status_code == 200
    assert client.get(f"/api/rooms/{code}/viewer-readiness", headers=_headers(tok_alice)).status_code == 200

    # Non-creator active member MUST still supply password on POST /api/rooms/join/{code}
    rejoin_without_pw = client.post(f"/api/rooms/join/{code}", headers=_headers(tok_alice))
    assert rejoin_without_pw.status_code == 403
    assert rejoin_without_pw.json().get("requiresPassword") is True

    # Already-authorized active member continues accessing GET /api/rooms/{code} cleanly
    assert client.get(f"/api/rooms/{code}", headers=_headers(tok_alice)).status_code == 200

    # Creator (matching creatorId) bypasses password check cleanly
    host_rejoin = client.post(f"/api/rooms/join/{code}", headers=_headers(tok_host))
    assert host_rejoin.status_code == 200

    # Kicked / deactivated member CANNOT use active-member bypass and CANNOT access room endpoints
    membership_repo = RoomMembershipRepository(mock_mongo_db)
    assert await membership_repo.deactivate_membership(room_code=code, username="alice_pw") is True
    assert client.get(f"/api/rooms/{code}", headers=_headers(tok_alice)).status_code == 403
    kicked_rejoin = client.post(f"/api/rooms/join/{code}", headers=_headers(tok_alice))
    assert kicked_rejoin.status_code == 403
    assert kicked_rejoin.json().get("requiresPassword") is True

    # Member cannot perform creator-only operations
    assert (
        client.post(
            f"/api/rooms/join/{code}", json={"password": "RoomPass!42"}, headers=_headers(tok_bob)
        ).status_code
        == 200
    )
    assert client.delete(f"/api/rooms/{code}", headers=_headers(tok_bob)).status_code == 403
    assert client.post(f"/api/rooms/{code}/change-video/1", headers=_headers(tok_bob)).status_code == 403

    # Ending room sets active=False; joining inactive room MUST NOT reactivate it
    end_res = client.delete(f"/api/rooms/{code}", headers=_headers(tok_host))
    assert end_res.status_code == 200
    room_doc = await RoomRepository(mock_mongo_db).get_by_code(code)
    assert room_doc is not None and room_doc["active"] is False

    ended_join = client.post(
        f"/api/rooms/join/{code}", json={"password": "RoomPass!42"}, headers=_headers(tok_host)
    )
    assert ended_join.status_code == 410
    room_doc_after = await RoomRepository(mock_mongo_db).get_by_code(code)
    assert room_doc_after is not None and room_doc_after["active"] is False
    assert client.get(f"/api/rooms/{code}", headers=_headers(tok_host)).status_code == 410

    # Nonexistent room returns 404
    assert client.post("/api/rooms/join/NOPE99", headers=_headers(tok_host)).status_code == 404
    assert client.get("/api/rooms/NOPE99", headers=_headers(tok_host)).status_code == 404
    assert client.delete("/api/rooms/NOPE99", headers=_headers(tok_host)).status_code == 404


@pytest.mark.asyncio
async def test_hybrid_video_selection_sqlite_and_mongodb_clear_mutual_exclusion(rooms_env):
    client, main_mod, models_mod, mock_mongo_db = rooms_env
    tok_host = _register_and_login(client, "vid_host")

    # Seed one MongoDB video with numeric legacyId compatibility
    legacy_vid = await VideoRepository(mock_mongo_db).create_video(
        title="Legacy SQLite Movie",
        description="Migrated video with numeric legacyId",
        source="upload",
        local_path="legacy_movie.mp4",
        content_type="video/mp4",
        legacy_id=77,
    )
    legacy_vid_id = 77

    # Seed one native MongoDB video
    mongo_vid = await VideoRepository(mock_mongo_db).create_video(
        title="MongoDB Cloud Movie",
        source="upload",
        local_path="mongo_movie.mp4",
        content_type="video/mp4",
    )
    mongo_vid_id = str(mongo_vid["_id"])

    room = client.post("/api/rooms", json={"name": "Hybrid Video Room"}, headers=_headers(tok_host)).json()
    code = room["code"]
    assert client.get(f"/api/rooms/{code}/analytics", headers=_headers(tok_host)).json()["playbackStatus"] == "IDLE"

    # 1. Select video by numeric legacyId -> stores currentVideoLegacyId, clears currentVideoId
    sel_legacy = client.post(
        f"/api/rooms/{code}/change-video/{legacy_vid_id}", headers=_headers(tok_host)
    )
    assert sel_legacy.status_code == 200
    assert sel_legacy.json()["currentVideo"]["id"] == str(legacy_vid["_id"])
    assert sel_legacy.json()["currentVideo"]["title"] == "Legacy SQLite Movie"

    doc_after_legacy = await RoomRepository(mock_mongo_db).get_by_code(code)
    assert doc_after_legacy["currentVideoLegacyId"] == legacy_vid_id
    assert doc_after_legacy["currentVideoId"] is None
    assert doc_after_legacy["playbackState"]["playing"] is False
    assert doc_after_legacy["playbackState"]["currentTime"] == 0.0

    analytics_legacy = client.get(f"/api/rooms/{code}/analytics", headers=_headers(tok_host)).json()
    assert analytics_legacy["currentVideoTitle"] == "Legacy SQLite Movie"
    assert analytics_legacy["playbackStatus"] == "PAUSED"

    # 2. Select MongoDB video -> stores currentVideoId, clears currentVideoLegacyId
    sel_mongo = client.post(
        f"/api/rooms/{code}/change-video/{mongo_vid_id}", headers=_headers(tok_host)
    )
    assert sel_mongo.status_code == 200
    assert sel_mongo.json()["currentVideo"]["id"] == mongo_vid_id
    assert sel_mongo.json()["currentVideo"]["title"] == "MongoDB Cloud Movie"

    doc_after_mongo = await RoomRepository(mock_mongo_db).get_by_code(code)
    assert doc_after_mongo["currentVideoId"] == mongo_vid["_id"]
    assert doc_after_mongo["currentVideoLegacyId"] is None

    # 3. Switching back to SQLite video clears currentVideoId again
    sel_legacy_again = client.post(
        f"/api/rooms/{code}/change-video/{legacy_vid_id}", headers=_headers(tok_host)
    )
    assert sel_legacy_again.status_code == 200
    doc_back = await RoomRepository(mock_mongo_db).get_by_code(code)
    assert doc_back["currentVideoLegacyId"] == legacy_vid_id
    assert doc_back["currentVideoId"] is None


def test_partial_room_creation_failure_rolls_back_without_deleting_unrelated_rooms(rooms_env, monkeypatch):
    client, _, _, mock_mongo_db = rooms_env
    tok_host = _register_and_login(client, "rollback_host")

    # Create an unrelated healthy room first
    healthy = client.post("/api/rooms", json={"name": "Healthy Room"}, headers=_headers(tok_host))
    assert healthy.status_code == 200
    healthy_code = healthy.json()["code"]
    assert len(mock_mongo_db["rooms"].docs) == 1

    # Inject membership creation failure on the next call
    async def failing_upsert(self, **kwargs):
        raise RuntimeError("Simulated MongoDB membership write outage")

    monkeypatch.setattr(RoomMembershipRepository, "upsert_membership", failing_upsert)

    failed = client.post("/api/rooms", json={"name": "Doomed Room"}, headers=_headers(tok_host))
    assert failed.status_code == 500

    # Partially created room rolled back cleanly, and unrelated room remains intact
    assert len(mock_mongo_db["rooms"].docs) == 1
    assert mock_mongo_db["rooms"].docs[0]["code"] == healthy_code
    assert len(mock_mongo_db["room_memberships"].docs) == 1


@pytest.mark.asyncio
async def test_async_room_auth_helpers_reject_inactive_user_deactivated_member_and_ended_room(rooms_env):
    from fastapi import HTTPException
    from app.repositories import UserRepository

    client, main_mod, _, mock_mongo_db = rooms_env
    tok_host = _register_and_login(client, "async_host")
    tok_guest = _register_and_login(client, "async_guest")

    room = client.post("/api/rooms", json={"name": "Async Auth Room"}, headers=_headers(tok_host)).json()
    code = room["code"]
    assert client.post(
        f"/api/rooms/join/{code}",
        json={"password": room["generatedPassword"]},
        headers=_headers(tok_guest),
    ).status_code == 200

    members = await main_mod.get_active_members_async(code)
    assert {"async_host", "async_guest"}.issubset(members)

    # Active user + active membership allowed
    doc = await main_mod.ensure_room_membership_async(code, "async_guest")
    assert doc["code"] == code

    # Deactivate guest membership -> rejected (403) and omitted from active members
    membership_repo = RoomMembershipRepository(mock_mongo_db)
    await membership_repo.deactivate_membership(room_code=code, username="async_guest")
    members_after = await main_mod.get_active_members_async(code)
    assert "async_guest" not in members_after
    with pytest.raises(HTTPException) as exc_mem:
        await main_mod.ensure_room_membership_async(code, "async_guest")
    assert exc_mem.value.status_code == 403

    # Deactivate host user account -> rejected (401)
    user_repo = UserRepository(mock_mongo_db)
    host_doc = await user_repo.get_by_username("async_host")
    await user_repo.set_active(host_doc["_id"], False)
    with pytest.raises(HTTPException) as exc_usr:
        await main_mod.ensure_room_membership_async(code, "async_host")
    assert exc_usr.value.status_code == 401
    with pytest.raises(HTTPException) as exc_req:
        await main_mod.require_room_creator_async(
            code, {"id": str(host_doc["_id"]), "mongoId": str(host_doc["_id"]), "username": "async_host"}
        )
    assert exc_req.value.status_code == 401


@pytest.mark.asyncio
async def test_creator_only_password_bypass_other_admin_rejection_and_password_management(rooms_env, caplog):
    from app.repositories import UserRepository

    client, main_mod, _, mock_mongo_db = rooms_env
    user_repo = UserRepository(mock_mongo_db)

    # Create two distinct ROLE_ADMIN users and one normal ROLE_USER
    await user_repo.create_user(
        username="creator_admin",
        password_hash=main_mod.hash_password("CreatorAdmin!1"),
        role="ROLE_ADMIN",
    )
    await user_repo.create_user(
        username="other_admin",
        password_hash=main_mod.hash_password("OtherAdmin!2"),
        role="ROLE_ADMIN",
    )
    tok_creator = client.post(
        "/api/auth/login", json={"username": "creator_admin", "password": "CreatorAdmin!1"}
    ).json()["token"]
    tok_other_admin = client.post(
        "/api/auth/login", json={"username": "other_admin", "password": "OtherAdmin!2"}
    ).json()["token"]
    tok_normal = _register_and_login(client, "normal_user", "NormalUser!3")

    # 1. Creator creates password-protected room
    initial_pw = "CreatorSecret!100"
    created = client.post(
        "/api/rooms",
        json={"name": "Creator Locked Room", "password": initial_pw},
        headers=_headers(tok_creator),
    )
    assert created.status_code == 200
    room = created.json()
    code = room["code"]
    assert room["isPasswordProtected"] is True
    assert "passwordHash" not in room
    assert room["generatedPassword"] == initial_pw

    # 2. Creator (by MongoDB creatorId) enters own room WITHOUT password
    creator_enter = client.post(f"/api/rooms/join/{code}", headers=_headers(tok_creator))
    assert creator_enter.status_code == 200
    assert creator_enter.json()["code"] == code

    # 3. Other ROLE_ADMIN CANNOT bypass password (must supply correct password)
    other_admin_no_pw = client.post(f"/api/rooms/join/{code}", headers=_headers(tok_other_admin))
    assert other_admin_no_pw.status_code == 403
    assert other_admin_no_pw.json().get("requiresPassword") is True

    other_admin_bad_pw = client.post(
        f"/api/rooms/join/{code}", json={"password": "wrong-admin-pw"}, headers=_headers(tok_other_admin)
    )
    assert other_admin_bad_pw.status_code == 403
    assert other_admin_bad_pw.json().get("requiresPassword") is True

    # 4. Normal ROLE_USER CANNOT enter without password or with wrong password
    normal_no_pw = client.post(f"/api/rooms/join/{code}", headers=_headers(tok_normal))
    assert normal_no_pw.status_code == 403
    assert normal_no_pw.json().get("requiresPassword") is True

    normal_bad_pw = client.post(
        f"/api/rooms/join/{code}", json={"password": "wrong-user-pw"}, headers=_headers(tok_normal)
    )
    assert normal_bad_pw.status_code == 403
    assert normal_bad_pw.json().get("requiresPassword") is True

    # Correct password grants entry for both other admin and normal user
    assert (
        client.post(f"/api/rooms/join/{code}", json={"password": initial_pw}, headers=_headers(tok_other_admin)).status_code
        == 200
    )
    assert (
        client.post(f"/api/rooms/join/{code}", json={"password": initial_pw}, headers=_headers(tok_normal)).status_code
        == 200
    )

    # Even after joining once, non-creator cannot join again via /join without password
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_other_admin)).status_code == 403
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_normal)).status_code == 403

    # 5. Non-creator (other ROLE_ADMIN & ROLE_USER) CANNOT change, reset, or remove room password
    for non_creator_tok in (tok_other_admin, tok_normal):
        assert (
            client.put(
                f"/api/rooms/{code}/password",
                json={"password": "HijackedPassword!9"},
                headers=_headers(non_creator_tok),
            ).status_code
            == 403
        )
        assert (
            client.delete(f"/api/rooms/{code}/password", headers=_headers(non_creator_tok)).status_code == 403
        )

    # 6. Creator resets room password -> old password stops working, new password works, creator still bypasses
    reset_pw = "RotatedSecret!200"
    reset_res = client.put(
        f"/api/rooms/{code}/password",
        json={"password": reset_pw},
        headers=_headers(tok_creator),
    )
    assert reset_res.status_code == 200
    assert reset_res.json()["isPasswordProtected"] is True
    assert "passwordHash" not in reset_res.json()
    assert reset_pw not in json.dumps(reset_res.json())

    assert client.post(f"/api/rooms/join/{code}", json={"password": initial_pw}, headers=_headers(tok_normal)).status_code == 403
    assert client.post(f"/api/rooms/join/{code}", json={"password": reset_pw}, headers=_headers(tok_normal)).status_code == 200
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_creator)).status_code == 200

    # 7. Creator removes room password -> unprotected entry allowed cleanly
    rem_res = client.delete(f"/api/rooms/{code}/password", headers=_headers(tok_creator))
    assert rem_res.status_code == 200
    assert rem_res.json()["isPasswordProtected"] is False
    assert "passwordHash" not in rem_res.json()

    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_normal)).status_code == 200
    assert initial_pw not in caplog.text
    assert reset_pw not in caplog.text
    assert "$2b$" not in caplog.text


