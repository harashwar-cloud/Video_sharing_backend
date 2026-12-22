"""Comprehensive tests for email registration, hashed 6-digit PIN verification, cooldown/rate limits, and login."""

from __future__ import annotations

import sys
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.repositories import EmailVerificationRepository, UserRepository  # noqa: E402
from app.repositories.base import utc_now  # noqa: E402
from app.services.email_service import EmailDeliveryError  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def email_auth_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_email_auth.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "email-auth-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "email-auth-test-worker-secret")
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

    sent_emails: list[dict] = []

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_emails.append({"email": to_email, "username": username, "pin": pin, "expires": expires_minutes})

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db, sent_emails


def test_registration_validation_and_role_enforcement(email_auth_env):
    client, _, mock_mongo_db, sent_emails = email_auth_env

    # Invalid username
    bad_user = client.post(
        "/api/auth/register",
        json={
            "username": "ab",
            "email": "valid@example.com",
            "password": "Password1",
            "confirmPassword": "Password1",
        },
    )
    assert bad_user.status_code == 400

    # Invalid email
    bad_email = client.post(
        "/api/auth/register",
        json={
            "username": "valid_user",
            "email": "not-an-email",
            "password": "Password1",
            "confirmPassword": "Password1",
        },
    )
    assert bad_email.status_code == 400

    # Weak password
    weak_pw = client.post(
        "/api/auth/register",
        json={
            "username": "valid_user",
            "email": "valid@example.com",
            "password": "weak",
            "confirmPassword": "weak",
        },
    )
    assert weak_pw.status_code == 400

    # Mismatched confirmation password
    mismatch = client.post(
        "/api/auth/register",
        json={
            "username": "valid_user",
            "email": "valid@example.com",
            "password": "Password1",
            "confirmPassword": "Password2",
        },
    )
    assert mismatch.status_code == 400
    assert len(mock_mongo_db["users"].docs) == 0
    assert len(sent_emails) == 0

    # Client passes ROLE_ADMIN -> forced ROLE_USER, email normalized to lowercase, account unverified until PIN
    ok = client.post(
        "/api/auth/register",
        json={
            "username": "alice_dev",
            "email": "  Alice.Dev@Example.COM ",
            "password": "Password123",
            "confirmPassword": "Password123",
            "role": "ROLE_ADMIN",
        },
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["requiresVerification"] is True
    assert body["email"] == "alice.dev@example.com"
    assert len(sent_emails) == 1
    pin = sent_emails[0]["pin"]
    assert len(pin) == 6 and pin.isdigit()
    assert pin not in ok.text

    stored_user = mock_mongo_db["users"].docs[0]
    assert stored_user["role"] == "ROLE_USER"
    assert stored_user["email"] == "alice.dev@example.com"
    assert stored_user["emailVerified"] is False
    assert stored_user["active"] is False

    # Verification record stores hashed OTP only, never plaintext PIN
    ver_rec = mock_mongo_db["otp_records"].docs[0]
    assert "pin" not in ver_rec and "otp" not in ver_rec
    assert ver_rec["otpHash"] != pin
    assert len(ver_rec["otpHash"]) == 64
    assert ver_rec["purpose"] == "email_verification"


def test_unverified_login_blocked_then_verified_username_or_email_login(email_auth_env, caplog):
    client, _, mock_mongo_db, sent_emails = email_auth_env

    reg = client.post(
        "/api/auth/register",
        json={
            "username": "bob_stream",
            "email": "Bob@Example.com",
            "password": "MySecretPassword1",
            "confirmPassword": "MySecretPassword1",
        },
    )
    assert reg.status_code == 200
    pin = sent_emails[0]["pin"]

    # Login blocked before email verification (using both username & email)
    blocked = client.post(
        "/api/auth/login",
        json={"identifier": "bob@example.com", "password": "MySecretPassword1"},
    )
    assert blocked.status_code == 403
    assert blocked.json()["requiresVerification"] is True

    # Verify PIN
    ver = client.post("/api/auth/verify-email", json={"email": "BOB@example.com", "pin": pin})
    assert ver.status_code == 200
    assert ver.json()["verified"] is True

    # Single-use: reusing the same PIN fails
    reuse = client.post("/api/auth/verify-email", json={"email": "bob@example.com", "pin": pin})
    assert reuse.status_code == 400

    # Duplicate normalized email or username rejected
    dup_email = client.post(
        "/api/auth/register",
        json={
            "username": "bob_two",
            "email": "bob@example.com",
            "password": "MySecretPassword1",
            "confirmPassword": "MySecretPassword1",
        },
    )
    assert dup_email.status_code == 400

    # Login with username succeeds
    by_user = client.post(
        "/api/auth/login",
        json={"identifier": "bob_stream", "password": "MySecretPassword1"},
    )
    assert by_user.status_code == 200
    assert by_user.json()["username"] == "bob_stream"
    assert by_user.json()["role"] == "ROLE_USER"

    # Login with mixed-case email succeeds
    by_email = client.post(
        "/api/auth/login",
        json={"identifier": "  Bob@Example.COM ", "password": "MySecretPassword1"},
    )
    assert by_email.status_code == 200
    assert by_email.json()["username"] == "bob_stream"

    # Password and PIN never appear in logs
    assert pin not in caplog.text
    assert "MySecretPassword1" not in caplog.text
    assert "passwordHash" not in caplog.text


def test_wrong_pin_attempts_expiry_and_resend_invalidation_cooldown(email_auth_env):
    client, _, mock_mongo_db, sent_emails = email_auth_env

    assert (
        client.post(
            "/api/auth/register",
            json={
                "username": "charlie",
                "email": "charlie@example.com",
                "password": "StrongPass9",
                "confirmPassword": "StrongPass9",
            },
        ).status_code
        == 200
    )
    first_pin = sent_emails[0]["pin"]
    wrong_pin = "000000" if first_pin != "000000" else "999999"

    # Immediate resend blocked by 60s cooldown
    cooldown_hit = client.post("/api/auth/resend-verification", json={"email": "charlie@example.com"})
    assert cooldown_hit.status_code == 429
    assert int(cooldown_hit.headers["Retry-After"]) >= 1

    # 5 wrong verification attempts invalidate the active PIN
    for attempt in range(5):
        r = client.post("/api/auth/verify-email", json={"email": "charlie@example.com", "pin": wrong_pin})
        assert r.status_code == 400
        if attempt < 4:
            assert r.json()["status"] == "invalid"
        else:
            assert r.json()["status"] == "max_attempts"

    # Correct first PIN now fails because max attempts exceeded
    locked = client.post("/api/auth/verify-email", json={"email": "charlie@example.com", "pin": first_pin})
    assert locked.status_code == 400

    # Backdate first record beyond 60s cooldown so resend works and issues a new PIN
    mock_mongo_db["otp_records"].docs[0]["createdAt"] = utc_now() - timedelta(seconds=65)
    resend_ok = client.post("/api/auth/resend-verification", json={"email": "charlie@example.com"})
    assert resend_ok.status_code == 200
    second_pin = sent_emails[1]["pin"]

    # Simulate expiry (> 10 min) on second PIN
    mock_mongo_db["otp_records"].docs[1]["expiresAt"] = utc_now() - timedelta(seconds=5)
    expired_res = client.post("/api/auth/verify-email", json={"email": "charlie@example.com", "pin": second_pin})
    assert expired_res.status_code == 400
    assert expired_res.json()["status"] == "expired"

    # Generic resend response does not reveal whether an unknown email exists
    unknown_resend = client.post("/api/auth/resend-verification", json={"email": "nobody@example.com"})
    assert unknown_resend.status_code == 200
    assert unknown_resend.json()["message"] == resend_ok.json()["message"]
    assert len(sent_emails) == 2

    # Issue a third PIN after advancing cooldown, then verify cleanly
    mock_mongo_db["otp_records"].docs[1]["createdAt"] = utc_now() - timedelta(seconds=65)
    assert client.post("/api/auth/resend-verification", json={"email": "charlie@example.com"}).status_code == 200
    third_pin = sent_emails[2]["pin"]

    # Second PIN was already expired/superseded; third PIN verifies cleanly
    assert client.post("/api/auth/verify-email", json={"email": "charlie@example.com", "pin": third_pin}).status_code == 200


def test_email_delivery_failure_does_not_verify_and_allows_safe_retry(email_auth_env, monkeypatch):
    client, main_mod, mock_mongo_db, sent_emails = email_auth_env

    async def failing_smtp(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        raise EmailDeliveryError("SMTP unreachable")

    monkeypatch.setattr(main_mod, "send_verification_pin_email", failing_smtp)

    fail_res = client.post(
        "/api/auth/register",
        json={
            "username": "retry_user",
            "email": "retry@example.com",
            "password": "RetryPass1!",
            "confirmPassword": "RetryPass1!",
        },
    )
    assert fail_res.status_code == 503
    assert len(mock_mongo_db["users"].docs) == 1
    assert mock_mongo_db["users"].docs[0]["emailVerified"] is False
    assert mock_mongo_db["users"].docs[0]["active"] is False
    assert mock_mongo_db["otp_records"].docs[0]["deliveryStatus"] == "failed"

    # Restore SMTP and retry registration with same credentials -> succeeds WITHOUT duplicate user document
    async def recovered_smtp(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_emails.append({"email": to_email, "pin": pin})

    monkeypatch.setattr(main_mod, "send_verification_pin_email", recovered_smtp)
    retry_res = client.post(
        "/api/auth/register",
        json={
            "username": "retry_user",
            "email": "retry@example.com",
            "password": "RetryPass1!",
            "confirmPassword": "RetryPass1!",
        },
    )
    assert retry_res.status_code == 200
    assert len(mock_mongo_db["users"].docs) == 1
    assert len(sent_emails) == 1

    assert (
        client.post(
            "/api/auth/verify-email",
            json={"email": "retry@example.com", "pin": sent_emails[0]["pin"]},
        ).status_code
        == 200
    )


def test_hourly_email_rate_limit_enforced(email_auth_env):
    client, _, mock_mongo_db, _ = email_auth_env

    assert (
        client.post(
            "/api/auth/register",
            json={
                "username": "limiter",
                "email": "limiter@example.com",
                "password": "LimitPass1!",
                "confirmPassword": "LimitPass1!",
            },
        ).status_code
        == 200
    )

    # Space out prior sends > 60s apart within the 1-hour window up to EMAIL_RATE_LIMIT_MAX (5)
    for idx in range(EmailVerificationRepository.EMAIL_RATE_LIMIT_MAX - 1):
        for rec in mock_mongo_db["otp_records"].docs:
            rec["createdAt"] = rec["createdAt"] - timedelta(seconds=65)
        r = client.post("/api/auth/resend-verification", json={"email": "limiter@example.com"})
        assert r.status_code == 200

    # Advance latest past cooldown, hourly email cap (5 in 1 hour) still blocks 6th
    for rec in mock_mongo_db["otp_records"].docs:
        rec["createdAt"] = rec["createdAt"] - timedelta(seconds=65)
    capped = client.post("/api/auth/resend-verification", json={"email": "limiter@example.com"})
    assert capped.status_code == 429


def test_email_service_supports_https_providers_and_bounded_smtp_timeouts(monkeypatch, caplog):
    import asyncio
    import app.services.email_service as email_svc

    captured: list[dict] = []

    class FakeResponse:
        def __init__(self, status_code: int = 200, url: str = "https://example.invalid/ok", payload=None):
            self.status_code = status_code
            self.url = url
            self._payload = payload if payload is not None else {"ok": True}

        def json(self):
            return self._payload

    next_response = FakeResponse(200)

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            self.timeout = kwargs.get("timeout")

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def post(self, url, headers=None, json=None):
            captured.append({"url": url, "headers": headers or {}, "json": json or {}, "timeout": self.timeout})
            return next_response

    monkeypatch.setattr(email_svc.httpx, "AsyncClient", FakeAsyncClient)

    # 1. Resend HTTPS transport (bypasses blocked outbound SMTP ports)
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key_123")
    monkeypatch.delenv("BREVO_API_KEY", raising=False)
    monkeypatch.delenv("EMAIL_WEBHOOK_URL", raising=False)
    monkeypatch.setenv("SMTP_FROM_EMAIL", "noreply@movbee.app")
    asyncio.run(email_svc.send_verification_pin_email(to_email="u@example.com", username="hari", pin="482910"))
    assert len(captured) == 1
    assert captured[0]["url"] == "https://api.resend.com/emails"
    assert captured[0]["json"]["to"] == ["u@example.com"]
    assert "482910" in captured[0]["json"]["text"]

    # 2. HTTPS webhook relay transport with Bearer secret
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.setenv("EMAIL_WEBHOOK_URL", "https://script.google.com/macros/s/test-webhook/exec")
    monkeypatch.setenv("EMAIL_WEBHOOK_SECRET", "webhook-secret-xyz")
    asyncio.run(email_svc.send_verification_pin_email(to_email="w@example.com", username="hari", pin="654321"))
    assert len(captured) == 2
    assert captured[1]["headers"]["Authorization"] == "Bearer webhook-secret-xyz"
    assert captured[1]["json"]["toEmail"] == "w@example.com"

    # 2b. Webhook JSON {"ok": false} or Apps Script login redirect rejects cleanly
    next_response = FakeResponse(200, payload={"ok": False, "error": "Unauthorized"})
    with pytest.raises(EmailDeliveryError):
        asyncio.run(email_svc.send_verification_pin_email(to_email="w@example.com", username="hari", pin="654321"))

    next_response = FakeResponse(200, url="https://accounts.google.com/v3/signin/rejected")
    with pytest.raises(email_svc.EmailConfigurationError):
        asyncio.run(email_svc.send_verification_pin_email(to_email="w@example.com", username="hari", pin="654321"))
    next_response = FakeResponse(200)

    # 3. SMTP TimeoutError converts cleanly into EmailDeliveryError without leaking PINs/passwords
    monkeypatch.delenv("EMAIL_WEBHOOK_URL", raising=False)
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", "sender@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "app-secret-password")

    def fake_timeout_smtp(**kwargs):
        raise TimeoutError("SMTP SYN blocked")

    monkeypatch.setattr(email_svc, "_send_smtp_sync", fake_timeout_smtp)
    with pytest.raises(EmailDeliveryError):
        asyncio.run(email_svc.send_verification_pin_email(to_email="t@example.com", username="hari", pin="777888"))

    assert "app-secret-password" not in caplog.text
    assert "777888" not in caplog.text


@pytest.mark.asyncio
async def test_registration_distinguishes_pending_verified_google_and_cooldown_states(email_auth_env):
    client, main_mod, mock_mongo_db, sent_emails = email_auth_env
    repo = UserRepository(mock_mongo_db)

    # 1. Existing verified local email -> structured SIGN_IN recovery (400, zero duplicates)
    await repo.create_user(
        username="verified_local",
        email="verified.local@example.com",
        email_verified=True,
        password_hash=main_mod.hash_password("ValidPass!123"),
        role="ROLE_USER",
        active=True,
        auth_provider="local",
    )
    res_local = client.post(
        "/api/auth/register",
        json={
            "username": "new_handle_1",
            "email": "VERIFIED.LOCAL@example.com",
            "password": "AnotherValid!123",
            "confirmPassword": "AnotherValid!123",
        },
    )
    assert res_local.status_code == 400
    body_local = res_local.json()
    assert body_local["code"] == "EMAIL_ALREADY_REGISTERED"
    assert body_local["action"] == "SIGN_IN"
    assert body_local["email"] == "verified.local@example.com"

    # 2. Existing verified Google email -> structured GOOGLE_SIGN_IN prompt (never tells user to verify email)
    await repo.create_user(
        username="verified_google",
        email="verified.google@gmail.com",
        email_verified=True,
        password_hash=None,
        role="ROLE_USER",
        active=True,
        auth_provider="google",
        google_sub="sub-existing-google-1",
    )
    res_google = client.post(
        "/api/auth/register",
        json={
            "username": "new_handle_2",
            "email": "verified.google@gmail.com",
            "password": "AnotherValid!123",
            "confirmPassword": "AnotherValid!123",
        },
    )
    assert res_google.status_code == 400
    body_google = res_google.json()
    assert body_google["code"] == "EMAIL_EXISTS_GOOGLE"
    assert body_google["action"] == "GOOGLE_SIGN_IN"
    assert body_google["authProvider"] == "google"

    # 3. Unverified local account retried with a DIFFERENT username -> actionable VERIFY_EMAIL recovery without overwriting passwordHash
    orig_hash = main_mod.hash_password("OriginalPass!1")
    pending_doc = await repo.create_user(
        username="pending_first",
        email="pending.user@example.com",
        email_verified=False,
        password_hash=orig_hash,
        role="ROLE_USER",
        active=False,
        auth_provider="local",
    )
    res_pending_diff_user = client.post(
        "/api/auth/register",
        json={
            "username": "pending_second_try",
            "email": "pending.user@example.com",
            "password": "AttackerNewPass!9",
            "confirmPassword": "AttackerNewPass!9",
        },
    )
    assert res_pending_diff_user.status_code == 400
    body_pending = res_pending_diff_user.json()
    assert body_pending["code"] == "EMAIL_PENDING_VERIFICATION"
    assert body_pending["action"] == "VERIFY_EMAIL"
    assert body_pending["requiresVerification"] is True
    assert body_pending["email"] == "pending.user@example.com"
    # Password hash of existing unverified user MUST NOT be overwritten when username mismatches
    reloaded = await repo.get_by_id(pending_doc["_id"])
    assert reloaded is not None and reloaded["passwordHash"] == orig_hash

    # Same email can resend PIN and verify cleanly
    assert client.post("/api/auth/resend-verification", json={"email": "pending.user@example.com"}).status_code == 200
    assert (
        client.post(
            "/api/auth/verify-email",
            json={"email": "pending.user@example.com", "pin": sent_emails[-1]["pin"]},
        ).status_code
        == 200
    )

    # 4. Same-username pending retry hitting 60s cooldown returns 429 WITH requiresVerification + email
    assert (
        client.post(
            "/api/auth/register",
            json={
                "username": "cool_user",
                "email": "cool@example.com",
                "password": "CoolPass!123",
                "confirmPassword": "CoolPass!123",
            },
        ).status_code
        == 200
    )
    cooldown_retry = client.post(
        "/api/auth/register",
        json={
            "username": "cool_user",
            "email": "cool@example.com",
            "password": "CoolPass!123",
            "confirmPassword": "CoolPass!123",
        },
    )
    assert cooldown_retry.status_code == 429
    cooldown_body = cooldown_retry.json()
    assert cooldown_body["requiresVerification"] is True
    assert cooldown_body["code"] == "OTP_COOLDOWN"
    assert cooldown_body["email"] == "cool@example.com"


