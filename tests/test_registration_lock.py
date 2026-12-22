"""Comprehensive tests for the centralized REGISTRATION_ENABLED temporary registration lock."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.init_admin import initialize_first_admin  # noqa: E402
from app.repositories import UserRepository  # noqa: E402
from app.services import google_auth_service  # noqa: E402
from app.services.otp import reset_otp_verify_limiters  # noqa: E402
from app.services.registration_policy import (  # noqa: E402
    EMAIL_REGISTRATION_DISABLED_DETAIL,
    REGISTRATION_DISABLED_DETAIL,
    is_google_registration_enabled,
    is_registration_enabled,
)
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def lock_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_registration_lock.db"
    monkeypatch.delenv("REGISTRATION_ENABLED", raising=False)
    monkeypatch.delenv("GOOGLE_REGISTRATION_ENABLED", raising=False)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "reg-lock-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "reg-lock-otp-hmac-secret-key-32-bytes-min")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "reg-lock-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "1234567890-testclient.apps.googleusercontent.com")
    monkeypatch.setenv("EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("RESEND_API_KEY", "re_live_mock_key_999")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "verify@movbee.example")
    monkeypatch.setenv("SMTP_FROM_NAME", "Movbee Team")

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
    reset_otp_verify_limiters()
    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.connections.clear()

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

    sent_emails: list[dict] = []

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_emails.append({"email": to_email, "username": username, "pin": pin, "expires": expires_minutes})

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db, sent_emails


def test_registration_defaults_to_google_only_and_exposes_non_secret_status(lock_env, monkeypatch):
    client, _, _, _ = lock_env

    # Default (unset): email signup disabled, Google signup enabled
    assert is_registration_enabled() is False
    assert is_google_registration_enabled() is True
    health = client.get("/health").json()
    assert health["registrationEnabled"] is False
    assert health["emailRegistrationEnabled"] is False
    assert health["googleRegistrationEnabled"] is True

    st = client.get("/api/auth/registration-status")
    assert st.status_code == 200
    assert st.json() == {
        "registrationEnabled": False,
        "emailRegistrationEnabled": False,
        "googleRegistrationEnabled": True,
        "message": EMAIL_REGISTRATION_DISABLED_DETAIL,
    }

    for non_true in ("", "false", "FALSE", "0", "1", "yes", "on", "no", "off"):
        monkeypatch.setenv("REGISTRATION_ENABLED", non_true)
        assert is_registration_enabled() is False
        assert client.get("/api/auth/registration-status").json()["emailRegistrationEnabled"] is False

    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "false")
    assert is_google_registration_enabled() is False
    assert client.get("/health").json()["googleRegistrationEnabled"] is False
    assert client.get("/api/auth/registration-status").json() == {
        "registrationEnabled": False,
        "emailRegistrationEnabled": False,
        "googleRegistrationEnabled": False,
        "message": REGISTRATION_DISABLED_DETAIL,
    }

    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    assert is_registration_enabled() is True
    assert is_google_registration_enabled() is True
    assert client.get("/health").json()["registrationEnabled"] is True
    assert client.get("/api/auth/registration-status").json() == {
        "registrationEnabled": True,
        "emailRegistrationEnabled": True,
        "googleRegistrationEnabled": True,
        "message": None,
    }


def test_new_email_and_otp_registration_routes_are_blocked_when_locked(lock_env):
    client, _, mock_mongo_db, sent_emails = lock_env

    # 1. /api/auth/register is blocked cleanly with HTTP 503
    reg = client.post(
        "/api/auth/register",
        json={
            "fullName": "Locked User",
            "username": "locked_user",
            "email": "locked@example.com",
            "password": "StrongPassword!1",
            "confirmPassword": "StrongPassword!1",
            "accountType": "VIEWER",
        },
    )
    assert reg.status_code == 503
    assert reg.json()["detail"] == EMAIL_REGISTRATION_DISABLED_DETAIL
    assert reg.json()["code"] == "REGISTRATION_DISABLED"
    assert reg.json()["googleRegistrationEnabled"] is True

    # 2a. /api/auth/otp/send with full registration payload is blocked with HTTP 503
    otp_full = client.post(
        "/api/auth/otp/send",
        json={
            "fullName": "OTP User",
            "username": "otp_locked_user",
            "email": "otp.locked@example.com",
            "password": "StrongPassword!1",
            "confirmPassword": "StrongPassword!1",
            "accountType": "ADMIN",
        },
    )
    assert otp_full.status_code == 503
    assert otp_full.json()["detail"] == EMAIL_REGISTRATION_DISABLED_DETAIL
    assert otp_full.json()["code"] == "REGISTRATION_DISABLED"

    # 2b. /api/auth/otp/send with bare email payload (no pendingToken) is also blocked with HTTP 503
    otp_email_only = client.post(
        "/api/auth/otp/send",
        json={"email": "new.only@example.com"},
    )
    assert otp_email_only.status_code == 503
    assert otp_email_only.json()["detail"] == EMAIL_REGISTRATION_DISABLED_DETAIL

    assert len(mock_mongo_db["users"].docs) == 0
    assert len(mock_mongo_db["otp_records"].docs) == 0
    assert len(sent_emails) == 0


def test_google_only_signup_allowed_while_email_locked_and_can_be_disabled(lock_env, monkeypatch):
    client, main_mod, mock_mongo_db, _ = lock_env

    token_map = {
        "tok-existing-google-viewer": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-existing-viewer",
            "email": "existing.viewer@gmail.com",
            "email_verified": True,
            "name": "Existing Viewer",
        },
        "tok-existing-google-admin": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-existing-admin",
            "email": "existing.admin@gmail.com",
            "email_verified": True,
            "name": "Existing Admin",
        },
        "tok-existing-local-link": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-local-link",
            "email": "local.existing@example.com",
            "email_verified": True,
            "name": "Local Existing",
        },
        "tok-new-google-viewer": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-new-viewer-111",
            "email": "new.google.viewer@gmail.com",
            "email_verified": True,
            "name": "New Google Viewer",
        },
        "tok-new-google-admin": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-new-admin-222",
            "email": "new.google.admin@gmail.com",
            "email_verified": True,
            "name": "New Google Admin",
        },
        "tok-blocked-google": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-blocked-999",
            "email": "blocked.user@gmail.com",
            "email_verified": True,
            "name": "Blocked User",
        },
    }

    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: token_map[cred],
    )

    # With REGISTRATION_ENABLED=false (email locked) and default GOOGLE_REGISTRATION_ENABLED=true,
    # brand-new Google Viewer & Admin request creation works cleanly!
    created_viewer = client.post(
        "/api/auth/google",
        json={"credential": "tok-new-google-viewer", "accountType": "VIEWER"},
    )
    assert created_viewer.status_code == 200
    assert created_viewer.json()["isNewUser"] is True
    assert created_viewer.json()["role"] == "ROLE_USER"

    created_admin_req = client.post(
        "/api/auth/google",
        json={"credential": "tok-new-google-admin", "accountType": "ADMIN"},
    )
    assert created_admin_req.status_code == 200
    assert created_admin_req.json()["isNewUser"] is True
    assert created_admin_req.json()["role"] == "ROLE_USER"
    assert created_admin_req.json()["isTeamMember"] is False

    # Seed existing Google Viewer, existing Google Admin & unlinked local password user
    import asyncio

    async def seed():
        repo = UserRepository(mock_mongo_db)
        await repo.create_user(
            username="g_viewer_existing",
            password_hash=None,
            role="ROLE_USER",
            active=True,
            email="existing.viewer@gmail.com",
            email_verified=True,
            auth_provider="google",
            google_sub="sub-existing-viewer",
            requested_account_type="VIEWER",
        )
        await repo.create_user(
            username="g_admin_existing",
            password_hash=None,
            role="ROLE_ADMIN",
            active=True,
            email="existing.admin@gmail.com",
            email_verified=True,
            auth_provider="google",
            google_sub="sub-existing-admin",
            requested_account_type="ADMIN",
        )
        await repo.create_user(
            username="local_existing_user",
            password_hash=main_mod.hash_password("Local!Pass123"),
            role="ROLE_USER",
            active=True,
            email="local.existing@example.com",
            email_verified=True,
            auth_provider="local",
        )

    asyncio.run(seed())

    # Locking GOOGLE_REGISTRATION_ENABLED=false blocks ONLY new Google signups while keeping existing logins/links intact
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "false")
    initial_user_count = len(mock_mongo_db["users"].docs)

    blocked_viewer = client.post(
        "/api/auth/google",
        json={"credential": "tok-blocked-google", "accountType": "VIEWER"},
    )
    assert blocked_viewer.status_code == 503
    assert blocked_viewer.json()["detail"] == REGISTRATION_DISABLED_DETAIL

    blocked_admin = client.post(
        "/api/auth/google",
        json={"credential": "tok-blocked-google", "accountType": "ADMIN"},
    )
    assert blocked_admin.status_code == 503
    assert blocked_admin.json()["detail"] == REGISTRATION_DISABLED_DETAIL
    assert len(mock_mongo_db["users"].docs) == initial_user_count

    # Existing Google users (both Viewer & Admin) continue to authenticate cleanly
    v_login = client.post("/api/auth/google", json={"credential": "tok-existing-google-viewer"})
    assert v_login.status_code == 200
    assert v_login.json()["isNewUser"] is False
    assert v_login.json()["role"] == "ROLE_USER"

    a_login = client.post(
        "/api/auth/google",
        json={"credential": "tok-existing-google-admin", "expectedRole": "ROLE_ADMIN"},
    )
    assert a_login.status_code == 200
    assert a_login.json()["role"] == "ROLE_ADMIN"

    # Existing unlinked local account still receives linking challenge and links safely
    link_challenge = client.post("/api/auth/google", json={"credential": "tok-existing-local-link"})
    assert link_challenge.status_code == 200
    assert link_challenge.json()["requiresAccountLink"] is True
    linked = client.post(
        "/api/auth/google/link",
        json={"linkToken": link_challenge.json()["linkToken"], "password": "Local!Pass123"},
    )
    assert linked.status_code == 200
    assert main_mod.verify_jwt(linked.json()["token"]) == "local_existing_user"


@pytest.mark.asyncio
async def test_existing_admin_viewer_login_rooms_and_pending_verification_work_when_locked(lock_env):
    client, main_mod, mock_mongo_db, sent_emails = lock_env

    # Create pre-existing Admin, verified Viewer, and already-pending unverified local user
    await initialize_first_admin(mock_mongo_db, username="lock_admin", password="Admin!Pass123")
    repo = UserRepository(mock_mongo_db)
    await repo.create_user(
        username="lock_viewer",
        password_hash=main_mod.hash_password("Viewer!Pass123"),
        role="ROLE_USER",
        active=True,
        email="lock.viewer@example.com",
        email_verified=True,
        auth_provider="local",
    )
    await repo.create_user(
        username="already_pending",
        password_hash=main_mod.hash_password("Pending!Pass123"),
        role="ROLE_USER",
        active=False,
        email="already.pending@example.com",
        email_verified=False,
        auth_provider="local",
        requested_account_type="VIEWER",
    )

    # 4 & 6. Existing Admin and Viewer email/password login remain functional
    admin_login = client.post(
        "/api/auth/login",
        json={"identifier": "lock_admin", "password": "Admin!Pass123", "expectedRole": "ROLE_ADMIN"},
    )
    assert admin_login.status_code == 200
    assert admin_login.json()["role"] == "ROLE_ADMIN"
    admin_tok = admin_login.json()["token"]

    viewer_as_admin = client.post(
        "/api/auth/login",
        json={"identifier": "lock_viewer", "password": "Viewer!Pass123", "expectedRole": "ROLE_ADMIN"},
    )
    assert viewer_as_admin.status_code == 200
    assert viewer_as_admin.json()["isTeamMember"] is False

    viewer_login = client.post(
        "/api/auth/login",
        json={"identifier": "lock.viewer@example.com", "password": "Viewer!Pass123", "expectedRole": "ROLE_VIEWER"},
    )
    assert viewer_login.status_code == 200
    assert viewer_login.json()["role"] == "ROLE_USER"
    viewer_tok = viewer_login.json()["token"]

    # 7. Existing users can create and join rooms normally while registration is locked
    room_res = client.post(
        "/api/rooms",
        json={"name": "Locked Reg Screening", "password": "RoomPass!123"},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert room_res.status_code == 200
    room_code = room_res.json()["code"]
    join_res = client.post(
        f"/api/rooms/join/{room_code}",
        json={"password": "RoomPass!123"},
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert join_res.status_code == 200
    assert client.get(f"/api/rooms/{room_code}", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code == 200

    # Existing pre-created unverified account can still resend OTP and verify without being blocked
    resend_res = client.post("/api/auth/otp/resend", json={"email": "already.pending@example.com"})
    assert resend_res.status_code == 200
    assert len(sent_emails) == 1
    verify_res = client.post(
        "/api/auth/otp/verify",
        json={"email": "already.pending@example.com", "otp": sent_emails[0]["pin"]},
    )
    assert verify_res.status_code == 200
    assert verify_res.json()["verified"] is True


def test_registration_can_be_re_enabled_with_config_true(lock_env, monkeypatch):
    client, _, mock_mongo_db, sent_emails = lock_env

    # Initially locked -> 503
    assert (
        client.post(
            "/api/auth/register",
            json={
                "fullName": "Reenable User",
                "username": "reenable_user",
                "email": "reenable@example.com",
                "password": "StrongPassword!1",
                "confirmPassword": "StrongPassword!1",
                "accountType": "VIEWER",
            },
        ).status_code
        == 503
    )

    # Toggle REGISTRATION_ENABLED=true -> email/OTP registration and new Google OAuth work again
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    reg_ok = client.post(
        "/api/auth/register",
        json={
            "fullName": "Reenable User",
            "username": "reenable_user",
            "email": "reenable@example.com",
            "password": "StrongPassword!1",
            "confirmPassword": "StrongPassword!1",
            "accountType": "VIEWER",
        },
    )
    assert reg_ok.status_code == 200
    assert reg_ok.json()["code"] == "OTP_SENT"
    assert len(sent_emails) == 1

    ver_ok = client.post(
        "/api/auth/otp/verify",
        json={"email": "reenable@example.com", "otp": sent_emails[0]["pin"]},
    )
    assert ver_ok.status_code == 200 and ver_ok.json()["verified"] is True

    # New Google account also succeeds when REGISTRATION_ENABLED=true
    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-reenabled-1",
            "email": "reenabled.google@gmail.com",
            "email_verified": True,
            "name": "Reenabled Google",
        },
    )
    g_ok = client.post("/api/auth/google", json={"credential": "tok-reenabled"})
    assert g_ok.status_code == 200
    assert g_ok.json()["isNewUser"] is True
    assert len(mock_mongo_db["users"].docs) == 2


def test_production_startup_defers_email_check_only_when_locked_and_keeps_otp_secret_mandatory(
    tmp_path, monkeypatch
):
    import app.database as db_mod
    import app.main as main_mod

    db_file = tmp_path / "prod_locked_boot.db"
    monkeypatch.delenv("REGISTRATION_ENABLED", raising=False)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "prod-locked-jwt-secret-key-at-least-32-chars")
    monkeypatch.setenv("OTP_HASH_SECRET", "prod-locked-otp-secret-key-at-least-32-chars")
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "movbee.official@gmail.com")
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.delenv("EMAIL_PROVIDER", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.setattr(main_mod, "JWT_SECRET", "prod-locked-jwt-secret-key-at-least-32-chars")
    monkeypatch.setattr(db_mod, "connect_to_mongo", lambda: db_mod.asyncio.sleep(0, result=False))
    monkeypatch.setattr(main_mod, "connect_to_mongo", lambda: db_mod.asyncio.sleep(0, result=False))

    # 1. With REGISTRATION_ENABLED unset/false, Render boots cleanly even without Resend domain/key
    with TestClient(main_mod.app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["registrationEnabled"] is False
        st = client.get("/api/auth/registration-status")
        assert st.status_code == 200 and st.json()["registrationEnabled"] is False
        reg = client.post(
            "/api/auth/register",
            json={
                "fullName": "Prod Lock",
                "username": "prod_lock_user",
                "email": "prod.lock@example.com",
                "password": "StrongPassword!1",
                "confirmPassword": "StrongPassword!1",
            },
        )
        assert reg.status_code == 503
        assert reg.json()["code"] == "REGISTRATION_DISABLED"

    # 2. OTP_HASH_SECRET remains mandatory in production even while locked
    monkeypatch.delenv("OTP_HASH_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="OTP_HASH_SECRET"):
        with TestClient(main_mod.app):
            pass

    # 3. Enabling REGISTRATION_ENABLED=true still enforces strict email validation on production boot
    monkeypatch.setenv("OTP_HASH_SECRET", "prod-locked-otp-secret-key-at-least-32-chars")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("RESEND_API_KEY", "re_prod_secret_123456")
    with pytest.raises(RuntimeError, match="gmail.com"):
        with TestClient(main_mod.app):
            pass
