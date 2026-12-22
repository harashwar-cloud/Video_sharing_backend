"""Stage 3A tests: MongoDB-backed user registration, login, JWT auth, profile, and hybrid SQLite room compatibility."""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
from pathlib import Path

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.init_admin import AdminAlreadyExistsError, initialize_first_admin, main as init_admin_cli  # noqa: E402
from app.repositories import DuplicateResourceError, UserRepository  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def auth_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_stage3a_syncstream.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "stage3a-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "stage3a-test-worker-secret")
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


def _stomp_frame(cmd: str, headers: dict, body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{cmd}\n{hdrs}\n\n{body}\x00"


def test_empty_mongo_users_does_not_auto_seed_default_admin(auth_env):
    _, _, models_mod, mock_mongo_db = auth_env
    # Neither MongoDB nor SQLite should contain auto-seeded credentials on startup
    assert len(mock_mongo_db["users"].docs) == 0


def test_user_registration_enforces_role_user_and_rejects_duplicate(auth_env, caplog):
    client, main_mod, models_mod, mock_mongo_db = auth_env

    # Normal registration without supplying role -> sends PIN, starts unverified/inactive, then verifies to ROLE_USER
    res = client.post(
        "/api/auth/register",
        json={
            "username": "mongo_alice",
            "email": "mongo_alice@example.com",
            "password": "Strong-password-1",
            "confirmPassword": "Strong-password-1",
        },
    )
    assert res.status_code == 200
    assert res.json()["requiresVerification"] is True
    assert "passwordHash" not in res.text
    assert "$2b$" not in res.text

    pin = client.sent_pins["mongo_alice@example.com"]
    ver = client.post("/api/auth/verify-email", json={"email": "mongo_alice@example.com", "pin": pin})
    assert ver.status_code == 200
    assert ver.json()["verified"] is True

    # Stored in MongoDB users collection with ROLE_USER and bcrypt hash
    assert len(mock_mongo_db["users"].docs) == 1
    stored = mock_mongo_db["users"].docs[0]
    assert isinstance(stored["_id"], ObjectId)
    assert stored["username"] == "mongo_alice"
    assert stored["role"] == "ROLE_USER"
    assert stored["active"] is True
    assert stored["emailVerified"] is True
    assert stored["passwordHash"] != "Strong-password-1"
    assert main_mod.verify_password("Strong-password-1", stored["passwordHash"])

    # Confirm user was NOT written to SQLite users table
    with main_mod.db_session() as db:
        assert db.query(models_mod.User).filter_by(username="mongo_alice").first() is None

    # Duplicate username rejected cleanly with HTTP 400
    dup = client.post(
        "/api/auth/register",
        json={
            "username": "mongo_alice",
            "email": "mongo_alice_other@example.com",
            "password": "Another-password1",
            "confirmPassword": "Another-password1",
        },
    )
    assert dup.status_code == 400
    assert dup.json() == {"message": "Username is already taken!"}
    assert "passwordHash" not in caplog.text
    assert "$2b$" not in caplog.text


def _register_and_verify(client, username: str, password: str, role: str | None = None) -> None:
    email = f"{username}@example.com"
    body = {
        "username": username,
        "email": email,
        "password": password,
        "confirmPassword": password,
    }
    if role is not None:
        body["role"] = role
    reg = client.post("/api/auth/register", json=body)
    assert reg.status_code == 200
    ver = client.post("/api/auth/verify-email", json={"email": email, "pin": client.sent_pins[email]})
    assert ver.status_code == 200


def test_public_registration_cannot_escalate_to_admin_or_other_privileged_roles(auth_env):
    client, _, _, mock_mongo_db = auth_env

    # Attempt self-promotion with role=ROLE_ADMIN, custom privileged role strings
    _register_and_verify(client, "attacker_admin", "Pw-secure-1", role="ROLE_ADMIN")
    _register_and_verify(client, "attacker_super", "Pw-secure-2", role="ROLE_SUPERADMIN")
    _register_and_verify(client, "attacker_root", "Pw-secure-3", role="root")

    docs_by_name = {d["username"]: d for d in mock_mongo_db["users"].docs}
    assert docs_by_name["attacker_admin"]["role"] == "ROLE_USER"
    assert docs_by_name["attacker_super"]["role"] == "ROLE_USER"
    assert docs_by_name["attacker_root"]["role"] == "ROLE_USER"

    # Login and /api/auth/me confirm effective role is ROLE_USER
    tok = client.post(
        "/api/auth/login", json={"username": "attacker_admin", "password": "Pw-secure-1"}
    ).json()
    assert tok["role"] == "ROLE_USER"
    assert "passwordHash" not in tok
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok['token']}"}).json()
    assert me["role"] == "ROLE_USER"
    assert "passwordHash" not in me


def test_login_success_wrong_password_and_jwt_verification(auth_env):
    client, main_mod, _, _ = auth_env

    _register_and_verify(client, "jwt_user", "Correct-password1", role="ROLE_VIEWER")

    # Wrong password rejected
    bad_pw = client.post(
        "/api/auth/login",
        json={"username": "jwt_user", "password": "wrong-password"},
    )
    assert bad_pw.status_code == 401

    # Unknown username rejected
    bad_user = client.post(
        "/api/auth/login",
        json={"username": "nobody", "password": "Correct-password1"},
    )
    assert bad_user.status_code == 401

    # Correct login returns expected response format without passwordHash
    ok = client.post(
        "/api/auth/login",
        json={"username": "jwt_user", "password": "Correct-password1"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["tokenType"] == "Bearer"
    assert body["username"] == "jwt_user"
    assert body["role"] == "ROLE_USER"
    assert "passwordHash" not in body
    assert "password_hash" not in body

    # Verify JWT subject and reject tampered/expired tokens
    assert main_mod.verify_jwt(body["token"]) == "jwt_user"

    with pytest.raises(ValueError):
        main_mod.verify_jwt(body["token"] + "tampered")

    expired_payload = main_mod.base64url_encode(
        json.dumps({"sub": "jwt_user", "iat": 1000, "exp": int(time.time()) - 30}).encode("utf-8")
    )
    expired_hdr = main_mod.base64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    sig = main_mod.base64url_encode(
        hmac.new(main_mod.SECRET_KEY, f"{expired_hdr}.{expired_payload}".encode("utf-8"), hashlib.sha256).digest()
    )
    with pytest.raises(ValueError):
        main_mod.verify_jwt(f"{expired_hdr}.{expired_payload}.{sig}")


@pytest.mark.asyncio
async def test_inactive_user_rejected_everywhere(auth_env):
    client, _, _, mock_mongo_db = auth_env
    _register_and_verify(client, "disabled_user", "Pass1234!", role="ROLE_VIEWER")

    login_res = client.post("/api/auth/login", json={"username": "disabled_user", "password": "Pass1234!"})
    assert login_res.status_code == 200
    token = login_res.json()["token"]

    # Deactivate user in MongoDB via UserRepository
    repo = UserRepository(mock_mongo_db)
    doc = await repo.get_by_username("disabled_user")
    assert doc is not None
    await repo.set_active(doc["_id"], False)

    # Login blocked
    relogin = client.post("/api/auth/login", json={"username": "disabled_user", "password": "Pass1234!"})
    assert relogin.status_code == 401

    # Protected routes reject previously issued JWT when user becomes inactive
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert client.get("/api/rooms", headers={"Authorization": f"Bearer {token}"}).status_code == 401

    # STOMP CONNECT also rejects inactive user
    with client.websocket_connect("/ws-sync/websocket") as ws:
        ws.send_text(_stomp_frame("CONNECT", {"accept-version": "1.2", "Authorization": f"Bearer {token}"}))
        reply = ws.receive_text()
        assert reply.startswith("ERROR")


def test_profile_redaction_and_legacy_id_compatibility(auth_env):
    client, main_mod, _, mock_mongo_db = auth_env

    _register_and_verify(client, "profile_user", "Secret-password1", role="ROLE_VIEWER")
    token = client.post("/api/auth/login", json={"username": "profile_user", "password": "Secret-password1"}).json()["token"]

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    profile = me.json()
    assert ObjectId.is_valid(profile["id"])
    assert profile["username"] == "profile_user"
    assert profile["role"] == "ROLE_USER"
    assert profile["active"] is True
    assert "createdAt" in profile
    assert "passwordHash" not in profile
    assert "password_hash" not in profile

    # Simulate legacy SQLite user migrated with integer legacyId
    mock_mongo_db["users"].docs.append(
        {
            "_id": ObjectId(),
            "username": "legacy_host",
            "passwordHash": main_mod.hash_password("legacy-pass"),
            "role": "ROLE_ADMIN",
            "active": True,
            "legacyId": 77,
        }
    )
    legacy_token = client.post(
        "/api/auth/login", json={"username": "legacy_host", "password": "legacy-pass"}
    ).json()["token"]

    legacy_me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {legacy_token}"}).json()
    assert legacy_me["legacyId"] == 77
    assert ObjectId.is_valid(legacy_me["id"])
    assert "passwordHash" not in legacy_me

    legacy_room = client.post(
        "/api/rooms", json={"name": "Legacy Host Room"}, headers={"Authorization": f"Bearer {legacy_token}"}
    )
    assert legacy_room.status_code == 200
    room_payload = legacy_room.json()
    assert room_payload["creator"]["id"] == 77
    assert room_payload["creator"]["username"] == "legacy_host"
    assert room_payload["creator"]["role"] == "ROLE_ADMIN"
    assert "passwordHash" not in json.dumps(room_payload)

    # Clear summary cache to simulate server restart and verify room creator still resolves cleanly
    main_mod._clear_user_summary_cache()
    fetched = client.get(f"/api/rooms/{room_payload['code']}", headers={"Authorization": f"Bearer {legacy_token}"})
    assert fetched.status_code == 200
    assert fetched.json()["creator"]["id"] == 77
    assert fetched.json()["creator"]["username"] == "legacy_host"


@pytest.mark.asyncio
async def test_first_admin_init_and_second_init_rejection(auth_env, monkeypatch, capsys, caplog):
    client, main_mod, _, mock_mongo_db = auth_env

    # Empty username or password refused
    with pytest.raises(ValueError):
        await initialize_first_admin(mock_mongo_db, username="", password="strong-admin-password")
    with pytest.raises(ValueError):
        await initialize_first_admin(mock_mongo_db, username="root_admin", password="   ")

    # Non-admin user already exists: refuse initializing over existing username
    _register_and_verify(client, "taken_user", "User-pass-1")
    with pytest.raises(DuplicateResourceError):
        await initialize_first_admin(mock_mongo_db, username="taken_user", password="admin-pass-1")

    # First-admin initialization succeeds when no ROLE_ADMIN exists yet
    created = await initialize_first_admin(
        mock_mongo_db, username="root_admin", password="OperatorSecret!Password9"
    )
    assert created["username"] == "root_admin"
    assert created["role"] == "ROLE_ADMIN"
    assert created["active"] is True
    assert "passwordHash" not in created
    assert "password_hash" not in created

    # Existing ROLE_ADMIN logs in cleanly and retains ROLE_ADMIN without exposing passwordHash
    login_res = client.post(
        "/api/auth/login", json={"username": "root_admin", "password": "OperatorSecret!Password9"}
    )
    assert login_res.status_code == 200
    login_body = login_res.json()
    assert login_body["role"] == "ROLE_ADMIN"
    assert "passwordHash" not in login_body
    me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {login_body['token']}"})
    assert me_res.status_code == 200
    assert me_res.json()["role"] == "ROLE_ADMIN"
    assert "passwordHash" not in me_res.text

    # Second initialization attempt MUST be rejected and MUST NOT overwrite existing admin
    with pytest.raises(AdminAlreadyExistsError):
        await initialize_first_admin(
            mock_mongo_db, username="second_admin", password="AnotherSecret!Password9"
        )
    with pytest.raises(AdminAlreadyExistsError):
        await initialize_first_admin(
            mock_mongo_db, username="root_admin", password="OverwriteAttempt!Password"
        )

    # Original admin password remains intact
    assert (
        client.post(
            "/api/auth/login", json={"username": "root_admin", "password": "OperatorSecret!Password9"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/auth/login", json={"username": "root_admin", "password": "OverwriteAttempt!Password"}
        ).status_code
        == 401
    )

    combined_logs = caplog.text
    assert "OperatorSecret!Password9" not in combined_logs
    assert "passwordHash" not in combined_logs
    assert "$2b$" not in combined_logs


def test_init_admin_cli_works_once_then_rejects_second_admin(auth_env, monkeypatch, capsys):
    client, _, _, _ = auth_env

    # Empty operator password env var rejected before connecting
    monkeypatch.delenv("TEST_OPERATOR_PW", raising=False)
    assert init_admin_cli(["--username", "cli_admin", "--password-env", "TEST_OPERATOR_PW"]) == 2

    # First CLI initialization succeeds and creates ROLE_ADMIN
    monkeypatch.setenv("TEST_OPERATOR_PW", "CliOperator!Secret123")
    rc_first = init_admin_cli(["--username", "cli_admin", "--password-env", "TEST_OPERATOR_PW"])
    assert rc_first == 0

    login_res = client.post(
        "/api/auth/login", json={"username": "cli_admin", "password": "CliOperator!Secret123"}
    )
    assert login_res.status_code == 200
    assert login_res.json()["role"] == "ROLE_ADMIN"

    # Second CLI attempt is rejected cleanly
    monkeypatch.setenv("TEST_OPERATOR_PW", "SecondOperator!Secret456")
    rc_second = init_admin_cli(["--username", "cli_admin_2", "--password-env", "TEST_OPERATOR_PW"])
    assert rc_second == 1

    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "CliOperator!Secret123" not in combined
    assert "SecondOperator!Secret456" not in combined
    assert "passwordHash" not in combined
    assert "$2b$" not in combined
    assert "already exists" in captured.err


@pytest.mark.asyncio
async def test_existing_admin_retains_role_and_room_ownership_with_cold_cache_hydration(auth_env):
    client, main_mod, _, mock_mongo_db = auth_env

    # First admin created through controlled initialization; second user registered publicly (ROLE_USER)
    await initialize_first_admin(mock_mongo_db, username="admin_one", password="admin-password-1")
    # Also simulate a second pre-existing admin account already in MongoDB
    await UserRepository(mock_mongo_db).create_user(
        username="admin_two",
        password_hash=main_mod.hash_password("admin-password-2"),
        role="ROLE_ADMIN",
    )

    tok_one = client.post(
        "/api/auth/login", json={"username": "admin_one", "password": "admin-password-1"}
    ).json()["token"]
    tok_two_res = client.post(
        "/api/auth/login", json={"username": "admin_two", "password": "admin-password-2"}
    ).json()
    assert tok_two_res["role"] == "ROLE_ADMIN"
    tok_two = tok_two_res["token"]

    create_res = client.post("/api/rooms", json={"name": "Admin Room"}, headers={"Authorization": f"Bearer {tok_one}"})
    assert create_res.status_code == 200
    room = create_res.json()
    assert ObjectId.is_valid(room["creator"]["id"])
    assert room["creator"]["username"] == "admin_one"
    assert room["creator"]["role"] == "ROLE_ADMIN"

    # Global ROLE_ADMIN cannot delete or control a room created by a different host
    assert client.post(f"/api/rooms/join/{room['code']}", headers={"Authorization": f"Bearer {tok_two}"}).status_code == 200
    assert client.delete(f"/api/rooms/{room['code']}", headers={"Authorization": f"Bearer {tok_two}"}).status_code == 403

    # Simulate cold user summary cache: creator still resolves from MongoDB before owner deletes room
    main_mod._clear_user_summary_cache()
    assert client.delete(f"/api/rooms/{room['code']}", headers={"Authorization": f"Bearer {tok_one}"}).status_code == 200


@pytest.mark.asyncio
async def test_login_role_selection_and_admin_api_enforcement(auth_env):
    client, main_mod, _, mock_mongo_db = auth_env

    _register_and_verify(client, "viewer_acct", "Viewer!Pass123", role="ROLE_ADMIN")
    await initialize_first_admin(mock_mongo_db, username="admin_acct", password="Admin!Pass123")

    # 1. Valid Viewer login with Viewer option selected -> succeeds and returns DB role ROLE_USER
    v_ok = client.post(
        "/api/auth/login",
        json={"username": "viewer_acct", "password": "Viewer!Pass123", "expectedRole": "ROLE_VIEWER"},
    )
    assert v_ok.status_code == 200
    assert v_ok.json()["role"] == "ROLE_USER"
    v_token = v_ok.json()["token"]

    # 2. Viewer attempting to log in by selecting Admin option -> rejected cleanly with 403
    v_as_admin = client.post(
        "/api/auth/login",
        json={"username": "viewer_acct", "password": "Viewer!Pass123", "expectedRole": "ROLE_ADMIN"},
    )
    assert v_as_admin.status_code == 403

    # 3. Tampering request body role=ROLE_ADMIN still never promotes Viewer
    v_tamper = client.post(
        "/api/auth/login",
        json={"username": "viewer_acct", "password": "Viewer!Pass123", "role": "ROLE_ADMIN"},
    )
    assert v_tamper.status_code == 200
    assert v_tamper.json()["role"] == "ROLE_USER"

    # 4. Valid Admin login with Admin option selected -> succeeds with ROLE_ADMIN
    a_ok = client.post(
        "/api/auth/login",
        json={"username": "admin_acct", "password": "Admin!Pass123", "expectedRole": "ROLE_ADMIN"},
    )
    assert a_ok.status_code == 200
    assert a_ok.json()["role"] == "ROLE_ADMIN"
    a_token = a_ok.json()["token"]

    # 5. Viewer attempting to call Admin-only APIs directly -> 403 Forbidden
    v_headers = {"Authorization": f"Bearer {v_token}"}
    assert client.get("/api/admin/status", headers=v_headers).status_code == 403
    assert client.post(
        "/api/videos/local-metadata",
        json={"title": "Test", "fileName": "t.mp4", "size": 100, "duration": 10.0},
        headers=v_headers,
    ).status_code == 403
    assert client.delete("/api/videos/999", headers=v_headers).status_code == 403
    assert client.post(
        "/api/drive/folder",
        json={"folderUrl": "https://drive.google.com/drive/folders/abc123"},
        headers=v_headers,
    ).status_code == 403
    assert client.delete("/api/drive/cache/nonexistent", headers=v_headers).status_code == 403

    # 6. Admin accessing authorized Admin APIs -> permitted cleanly
    a_headers = {"Authorization": f"Bearer {a_token}"}
    admin_status = client.get("/api/admin/status", headers=a_headers)
    assert admin_status.status_code == 200
    assert admin_status.json() == {"authorized": True, "username": "admin_acct", "role": "ROLE_ADMIN"}

    local_meta = client.post(
        "/api/videos/local-metadata",
        json={"title": "Admin Clip", "fileName": "clip.mp4", "size": 1024, "duration": 12.0},
        headers=a_headers,
    )
    assert local_meta.status_code == 200
    assert local_meta.json()["title"] == "Admin Clip"

    # 7. Unauthenticated direct access to Admin API -> 401
    assert client.get("/api/admin/status").status_code == 401


@pytest.mark.asyncio
async def test_email_registration_account_type_and_admin_approval_workflow(auth_env):
    client, _, _, mock_mongo_db = auth_env
    await initialize_first_admin(mock_mongo_db, username="root_approver", password="Approver!Pass1")
    root_tok = client.post(
        "/api/auth/login",
        json={"username": "root_approver", "password": "Approver!Pass1"},
    )
    assert root_tok.status_code == 200
    assert root_tok.json()["role"] == "ROLE_ADMIN"
    root_headers = {"Authorization": f"Bearer {root_tok.json()['token']}"}

    # 1. Invalid accountType rejected with 400
    bad_type = client.post(
        "/api/auth/register",
        json={
            "fullName": "Bad Type User",
            "username": "bad_type_user",
            "email": "badtype@example.com",
            "password": "Strong!Pass1",
            "confirmPassword": "Strong!Pass1",
            "accountType": "SUPERADMIN",
        },
    )
    assert bad_type.status_code == 400

    # 2. Direct Viewer registration with fullName + email OTP -> activates as ROLE_USER
    v_reg = client.post(
        "/api/auth/register",
        json={
            "fullName": "Regular Viewer",
            "username": "reg_viewer",
            "email": "reg_viewer@example.com",
            "password": "Strong!Pass1",
            "confirmPassword": "Strong!Pass1",
            "accountType": "VIEWER",
        },
    )
    assert v_reg.status_code == 200
    assert v_reg.json()["accountType"] == "VIEWER"
    assert v_reg.json()["fullName"] == "Regular Viewer"
    assert v_reg.json()["adminRequestStatus"] is None
    v_ver = client.post(
        "/api/auth/verify-email",
        json={"email": "reg_viewer@example.com", "pin": client.sent_pins["reg_viewer@example.com"]},
    )
    assert v_ver.status_code == 200
    assert v_ver.json()["verified"] is True
    assert v_ver.json()["role"] == "ROLE_USER"
    assert v_ver.json()["message"] == "Your account has been created successfully."

    v_login = client.post(
        "/api/auth/login",
        json={"identifier": "reg_viewer@example.com", "password": "Strong!Pass1"},
    )
    assert v_login.status_code == 200
    assert v_login.json()["role"] == "ROLE_USER"
    viewer_headers = {"Authorization": f"Bearer {v_login.json()['token']}"}

    # Viewer cannot access Admin APIs or promote themselves
    assert client.get("/api/admin/users", headers=viewer_headers).status_code == 403
    assert client.get("/api/admin/status", headers=viewer_headers).status_code == 403
    assert client.get("/api/admin/permission-history", headers=viewer_headers).status_code == 403

    # 3. Uninvited Admin registration -> activates ONLY as ROLE_USER with adminRequestStatus=PENDING until Admin approves
    a_reg = client.post(
        "/api/auth/register",
        json={
            "fullName": "Direct Admin",
            "username": "direct_admin_1",
            "email": "direct_admin@example.com",
            "password": "Strong!Pass2",
            "confirmPassword": "Strong!Pass2",
            "accountType": "ADMIN",
        },
    )
    assert a_reg.status_code == 200
    assert a_reg.json()["accountType"] == "ADMIN"
    assert a_reg.json()["adminRequestStatus"] == "PENDING"

    # Before OTP verification: inactive, unverified, cannot log in
    stored_before = await UserRepository(mock_mongo_db).get_by_username("direct_admin_1")
    assert stored_before is not None
    assert stored_before["active"] is False
    assert stored_before["emailVerified"] is False
    pre_otp_login = client.post(
        "/api/auth/login",
        json={"identifier": "direct_admin_1", "password": "Strong!Pass2"},
    )
    assert pre_otp_login.status_code == 403

    a_ver = client.post(
        "/api/auth/verify-email",
        json={"email": "direct_admin@example.com", "pin": client.sent_pins["direct_admin@example.com"]},
    )
    assert a_ver.status_code == 200
    assert a_ver.json()["verified"] is True
    assert a_ver.json()["role"] == "ROLE_USER"
    assert a_ver.json()["accountType"] == "VIEWER"
    assert a_ver.json()["adminRequestStatus"] == "PENDING"

    # Unapproved applicant CANNOT access Admin APIs
    a_login = client.post(
        "/api/auth/login",
        json={"identifier": "direct_admin_1", "password": "Strong!Pass2"},
    )
    assert a_login.status_code == 200
    assert a_login.json()["role"] == "ROLE_USER"
    assert a_login.json()["adminRequestStatus"] == "PENDING"
    pending_headers = {"Authorization": f"Bearer {a_login.json()['token']}"}
    assert client.get("/api/admin/status", headers=pending_headers).status_code == 403

    # Root Admin lists pending requests & approves applicant -> now ROLE_ADMIN
    pending_list = client.get("/api/admin/requests?status=PENDING", headers=root_headers)
    assert pending_list.status_code == 200
    applicant_id = next(u["id"] for u in pending_list.json()["requests"] if u["username"] == "direct_admin_1")
    assert client.post(f"/api/admin/requests/{applicant_id}/approve", headers=viewer_headers).status_code == 403
    approved = client.post(f"/api/admin/requests/{applicant_id}/approve", headers=root_headers)
    assert approved.status_code == 200
    assert approved.json()["user"]["role"] == "ROLE_ADMIN"
    assert approved.json()["user"]["adminRequestStatus"] == "APPROVED"

    approved_login = client.post(
        "/api/auth/login",
        json={"identifier": "direct_admin_1", "password": "Strong!Pass2"},
    )
    assert approved_login.status_code == 200
    assert approved_login.json()["role"] == "ROLE_ADMIN"
    new_admin_headers = {"Authorization": f"Bearer {approved_login.json()['token']}"}
    assert client.get("/api/admin/status", headers=new_admin_headers).status_code == 200

    # 3b. Invited Admin email registration -> consumes single-use invite upon OTP verification -> ROLE_ADMIN
    inv_res = client.post(
        "/api/admin/authorizations",
        json={"email": "invited_admin@example.com", "expiresInHours": 24},
        headers=root_headers,
    )
    assert inv_res.status_code == 200
    inv_reg = client.post(
        "/api/auth/register",
        json={
            "fullName": "Invited Admin",
            "username": "invited_admin_1",
            "email": "invited_admin@example.com",
            "password": "Strong!Pass3",
            "confirmPassword": "Strong!Pass3",
            "accountType": "ADMIN",
        },
    )
    assert inv_reg.status_code == 200
    assert inv_reg.json()["adminRequestStatus"] is None
    inv_ver = client.post(
        "/api/auth/verify-email",
        json={"email": "invited_admin@example.com", "pin": client.sent_pins["invited_admin@example.com"]},
    )
    assert inv_ver.status_code == 200
    assert inv_ver.json()["role"] == "ROLE_ADMIN"

    # 4. Admin can search users & authorize an existing verified Viewer, while Viewer / self-promotion checks hold
    users_res = client.get("/api/admin/users?search=reg_viewer", headers=root_headers)
    assert users_res.status_code == 200
    assert [u["username"] for u in users_res.json()["users"]] == ["reg_viewer"]
    viewer_id = users_res.json()["users"][0]["id"]

    root_doc = await UserRepository(mock_mongo_db).get_by_username("root_approver")
    assert root_doc is not None
    assert client.post(f"/api/admin/users/{root_doc['_id']}/authorize-admin", headers=root_headers).status_code == 400
    assert client.post(f"/api/admin/users/{viewer_id}/authorize-admin", headers=viewer_headers).status_code == 403

    promoted = client.post(f"/api/admin/users/{viewer_id}/authorize-admin", headers=root_headers)
    assert promoted.status_code == 200
    assert promoted.json()["user"]["role"] == "ROLE_ADMIN"
