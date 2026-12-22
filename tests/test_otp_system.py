"""Comprehensive unit & integration tests for the rebuilt modular Movbee Email OTP system (Phases 2-6)."""

from __future__ import annotations

import asyncio
import logging
import sys
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.repositories import OtpRepository, UserRepository  # noqa: E402
from app.repositories.base import utc_now  # noqa: E402
from app.services import google_auth_service  # noqa: E402
from app.services.otp import (  # noqa: E402
    EmailConfigurationError,
    EmailDeliveryError,
    EmailDeliveryTimeoutError,
    EmailProviderAuthError,
    EmailProviderRateLimitError,
    OtpService,
    OtpSettings,
    generate_otp,
    generate_otp_salt,
    hash_otp,
    reset_otp_verify_limiters,
    resolve_otp_secret,
    validate_email_provider_config,
    validate_production_otp_secret,
    verify_otp_hash,
)
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def otp_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_otp_system.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "otp-test-jwt-secret-key-at-least-32-bytes-long")
    monkeypatch.setenv("OTP_HASH_SECRET", "otp-dedicated-hmac-secret-key-32-bytes-min")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "otp-test-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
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
        yield client, main_mod, db_mod, mock_mongo_db, sent_emails


def test_otp_generator_and_dedicated_hmac_hasher_with_leading_zero():
    # 1. Valid 6-digit OTP & 2. Leading zero handling
    codes = [generate_otp(6) for _ in range(150)]
    assert all(len(c) == 6 and c.isdigit() for c in codes)

    leading_zero_otp = "004219"
    salt = generate_otp_salt()
    digest = hash_otp(
        email="  Zero.Lead@Example.com ",
        otp=leading_zero_otp,
        salt=salt,
        purpose="email_verification",
        secret="dedicated-otp-hmac-secret-key",
    )
    assert len(digest) == 64
    assert leading_zero_otp not in digest
    assert verify_otp_hash(
        email="zero.lead@example.com",
        otp="004219",
        salt=salt,
        stored_hash=digest,
        purpose="email_verification",
        secret="dedicated-otp-hmac-secret-key",
    )
    # Wrong OTP, wrong email, wrong purpose, or wrong secret all fail constant-time comparison
    assert not verify_otp_hash(
        email="zero.lead@example.com",
        otp="4219",
        salt=salt,
        stored_hash=digest,
        purpose="email_verification",
        secret="dedicated-otp-hmac-secret-key",
    )
    assert not verify_otp_hash(
        email="zero.lead@example.com",
        otp="004219",
        salt=salt,
        stored_hash=digest,
        purpose="password_reset",
        secret="dedicated-otp-hmac-secret-key",
    )
    assert not verify_otp_hash(
        email="zero.lead@example.com",
        otp="004219",
        salt=salt,
        stored_hash=digest,
        purpose="email_verification",
        secret="different-otp-secret",
    )


@pytest.mark.asyncio
async def test_otp_send_verify_leading_zero_and_atomic_reuse_protection(otp_env, monkeypatch, caplog):
    client, main_mod, _, mock_mongo_db, sent_emails = otp_env

    # Force leading-zero OTP cleanly through app.services.otp.otp_service.generate_otp
    import app.services.otp.otp_service as otp_svc_mod

    monkeypatch.setattr(otp_svc_mod, "generate_otp", lambda length=6: "007312")

    reg = client.post(
        "/api/auth/otp/send",
        json={
            "fullName": "Zero User",
            "username": "zero_user",
            "email": "Zero.User@Example.com",
            "password": "StrongPass!123",
            "confirmPassword": "StrongPass!123",
            "accountType": "VIEWER",
        },
    )
    assert reg.status_code == 200
    body = reg.json()
    assert body["success"] is True
    assert body["code"] == "OTP_SENT"
    assert body["email"] == "zero.user@example.com"
    assert body["maskedEmail"].startswith("ze")
    assert body["pendingToken"]
    assert "007312" not in reg.text
    assert sent_emails[0]["pin"] == "007312"

    # Stored OTP document has hash only, purpose bound, separate cleanupAt > expiresAt
    otp_rec = mock_mongo_db["otp_records"].docs[0]
    assert otp_rec["purpose"] == "email_verification"
    assert "otp" not in otp_rec and "pin" not in otp_rec
    assert otp_rec["otpHash"] != "007312"
    assert otp_rec["cleanupAt"] > otp_rec["expiresAt"]

    # Incorrect OTP decrements attempts & account stays inactive
    bad = client.post(
        "/api/auth/otp/verify",
        json={"email": "zero.user@example.com", "otp": "111111"},
    )
    assert bad.status_code == 400
    assert bad.json()["code"] == "OTP_INVALID"
    assert bad.json()["attemptsRemaining"] == 4
    user_before = await UserRepository(mock_mongo_db).get_by_email("zero.user@example.com")
    assert user_before is not None and user_before["active"] is False and user_before["emailVerified"] is False

    # 3. Correct leading-zero OTP activates account & 6. Reuse is blocked atomically
    ok = client.post(
        "/api/auth/otp/verify",
        json={"email": "zero.user@example.com", "otp": "007312"},
    )
    assert ok.status_code == 200
    assert ok.json()["success"] is True
    assert ok.json()["verified"] is True
    assert ok.json()["code"] == "OTP_VERIFIED"

    user_after = await UserRepository(mock_mongo_db).get_by_email("zero.user@example.com")
    assert user_after is not None and user_after["active"] is True and user_after["emailVerified"] is True
    assert mock_mongo_db["otp_records"].docs[0]["used"] is True
    assert mock_mongo_db["otp_records"].docs[0]["consumedAt"] is not None

    # Replay same OTP fails with OTP_ALREADY_USED
    replay = client.post(
        "/api/auth/otp/verify",
        json={"email": "zero.user@example.com", "otp": "007312"},
    )
    assert replay.status_code == 400
    assert replay.json()["code"] == "OTP_ALREADY_USED"
    assert "007312" not in caplog.text


@pytest.mark.asyncio
async def test_expired_otp_preserves_rate_limit_history_and_invalidation(otp_env):
    client, _, _, mock_mongo_db, sent_emails = otp_env

    # Register initial account
    assert (
        client.post(
            "/api/auth/register",
            json={
                "username": "expiry_tester",
                "email": "expiry@example.com",
                "password": "ValidPassword!1",
                "confirmPassword": "ValidPassword!1",
            },
        ).status_code
        == 200
    )
    otp1 = sent_emails[0]["pin"]

    # 5. Simulate OTP expiry (>10m) WITHOUT deleting document (cleanupAt is 2h away)
    mock_mongo_db["otp_records"].docs[0]["expiresAt"] = utc_now() - timedelta(seconds=30)
    mock_mongo_db["otp_records"].docs[0]["createdAt"] = utc_now() - timedelta(seconds=630)

    exp_res = client.post("/api/auth/otp/verify", json={"email": "expiry@example.com", "otp": otp1})
    assert exp_res.status_code == 400
    assert exp_res.json()["code"] == "OTP_EXPIRED"

    # Account remains inactive
    user_doc = await UserRepository(mock_mongo_db).get_by_email("expiry@example.com")
    assert user_doc is not None and user_doc["active"] is False

    # Resend issues 2nd OTP & invalidates 1st; rate-limit history STILL counts expired 1st OTP (independent of expiry!)
    r2 = client.post("/api/auth/otp/resend", json={"email": "expiry@example.com"})
    assert r2.status_code == 200
    otp2 = sent_emails[1]["pin"]

    # Space sends past 60s cooldown inside the 1-hour window -> hit hourly limit (5 total sends, including expired ones!)
    for _ in range(3):
        for rec in mock_mongo_db["otp_records"].docs:
            rec["createdAt"] = rec["createdAt"] - timedelta(seconds=65)
        assert client.post("/api/auth/otp/resend", json={"email": "expiry@example.com"}).status_code == 200

    for rec in mock_mongo_db["otp_records"].docs:
        rec["createdAt"] = rec["createdAt"] - timedelta(seconds=65)
    capped = client.post("/api/auth/otp/resend", json={"email": "expiry@example.com"})
    assert capped.status_code == 429
    assert capped.json()["success"] is False
    assert capped.json()["code"] == "OTP_RATE_LIMIT"
    assert capped.json()["retryAfter"] >= 1

    # 10. New OTP invalidates previous OTP (`otp2` was superseded by `otp3`, `otp4`, `otp5`)
    old_superseded = client.post("/api/auth/otp/verify", json={"email": "expiry@example.com", "otp": otp2})
    assert old_superseded.status_code == 400
    assert old_superseded.json()["code"] != "OTP_VERIFIED"

    # Latest active OTP activates cleanly
    latest_otp = sent_emails[-1]["pin"]
    assert client.post("/api/auth/otp/verify", json={"email": "expiry@example.com", "otp": latest_otp}).status_code == 200
    user_verified = await UserRepository(mock_mongo_db).get_by_email("expiry@example.com")
    assert user_verified is not None and user_verified["active"] is True and user_verified["emailVerified"] is True


def test_max_attempts_cooldown_and_concurrent_double_consume(otp_env):
    client, _, _, mock_mongo_db, sent_emails = otp_env

    assert (
        client.post(
            "/api/auth/register",
            json={
                "username": "brute_guard",
                "email": "guard@example.com",
                "password": "GuardPassword!1",
                "confirmPassword": "GuardPassword!1",
            },
        ).status_code
        == 200
    )
    real_otp = sent_emails[0]["pin"]
    wrong_otp = "000000" if real_otp != "000000" else "999999"

    # 8. Immediate resend blocked by 60s cooldown with structured JSON
    cd = client.post("/api/auth/otp/resend", json={"email": "guard@example.com"})
    assert cd.status_code == 429
    assert cd.json()["success"] is False
    assert cd.json()["code"] == "OTP_COOLDOWN"
    assert cd.json()["retryAfter"] >= 1

    # 7. 5 failed verification attempts permanently lock that OTP
    for idx in range(5):
        resp = client.post("/api/auth/otp/verify", json={"email": "guard@example.com", "otp": wrong_otp})
        assert resp.status_code == 400
        if idx < 4:
            assert resp.json()["code"] == "OTP_INVALID"
            assert resp.json()["attemptsRemaining"] == 4 - idx
        else:
            assert resp.json()["code"] == "OTP_MAX_ATTEMPTS"
            assert resp.json()["attemptsRemaining"] == 0

    # Real OTP is now rejected because maxAttempts was reached
    blocked = client.post("/api/auth/otp/verify", json={"email": "guard@example.com", "otp": real_otp})
    assert blocked.status_code == 400
    assert blocked.json()["code"] == "OTP_MAX_ATTEMPTS"


@pytest.mark.asyncio
async def test_resend_provider_timeout_invalid_key_domain_validation_and_request_id_logging(monkeypatch, caplog):
    from app.services.otp import otp_delivery

    caplog.set_level(logging.INFO, logger="Movbee.Email")

    # 12b. Configuration / sender domain validation fails closed without SMTP fallback
    monkeypatch.setenv("EMAIL_PROVIDER", "resend")
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "sender@movbee.example")
    cfg_missing = validate_email_provider_config(require_strict_resend=True)
    assert cfg_missing.ok is False and cfg_missing.code == "EMAIL_PROVIDER_NOT_CONFIGURED"

    monkeypatch.setenv("RESEND_API_KEY", "re_secret_test_value_123456")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "myuser@gmail.com")
    monkeypatch.delenv("RESEND_ALLOW_CONSUMER_SENDER", raising=False)
    cfg_domain = validate_email_provider_config(require_strict_resend=True)
    assert cfg_domain.ok is False and cfg_domain.code == "EMAIL_SENDER_DOMAIN_UNVERIFIED"

    # Valid domain succeeds config validation
    monkeypatch.setenv("SMTP_FROM_EMAIL", "noreply@movbee.example")
    assert validate_email_provider_config(require_strict_resend=True).ok is True

    class _FakeResp:
        def __init__(self, status_code: int, json_data=None, headers=None):
            self.status_code = status_code
            self._json = json_data or {}
            self.headers = headers or {}

        def json(self):
            return self._json

    next_behavior = {"mode": "ok"}

    class _FakeHttpClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def post(self, url, headers=None, json=None):
            mode = next_behavior["mode"]
            if mode == "timeout":
                raise httpx.ReadTimeout("Resend read timed out")
            if mode == "unauthorized":
                return _FakeResp(401, {"message": "Invalid API key"})
            if mode == "ratelimit":
                return _FakeResp(429, {"message": "Rate limited"}, headers={"Retry-After": "42"})
            return _FakeResp(200, {"id": "re_msg_abc123"})

    # 11. Provider timeout -> EmailDeliveryTimeoutError
    next_behavior["mode"] = "timeout"
    with pytest.raises(EmailDeliveryTimeoutError):
        await otp_delivery.send_via_resend(
            to_email="alex@example.com",
            username="alex",
            from_email="noreply@movbee.example",
            from_name="Movbee Team",
            subject="Verify",
            plain_body="PIN 123456",
            html_body="<p>123456</p>",
            http_client_cls=_FakeHttpClient,
        )

    # 12. Invalid provider API key -> EmailProviderAuthError
    next_behavior["mode"] = "unauthorized"
    with pytest.raises(EmailProviderAuthError):
        await otp_delivery.send_via_resend(
            to_email="alex@example.com",
            username="alex",
            from_email="noreply@movbee.example",
            from_name="Movbee Team",
            subject="Verify",
            plain_body="PIN 123456",
            html_body="<p>123456</p>",
            http_client_cls=_FakeHttpClient,
        )

    # Provider 429 rate limit preserves retryAfter
    next_behavior["mode"] = "ratelimit"
    with pytest.raises(EmailProviderRateLimitError) as rl_exc:
        await otp_delivery.send_via_resend(
            to_email="alex@example.com",
            username="alex",
            from_email="noreply@movbee.example",
            from_name="Movbee Team",
            subject="Verify",
            plain_body="PIN 123456",
            html_body="<p>123456</p>",
            http_client_cls=_FakeHttpClient,
        )
    assert rl_exc.value.retry_after_seconds == 42

    # 200 OK captures & logs Resend message ID, never logging API key or raw email/OTP
    next_behavior["mode"] = "ok"
    res = await otp_delivery.send_via_resend(
        to_email="alex@example.com",
        username="alex",
        from_email="noreply@movbee.example",
        from_name="Movbee Team",
        subject="Verify",
        plain_body="PIN 123456",
        html_body="<p>123456</p>",
        http_client_cls=_FakeHttpClient,
    )
    assert res.provider == "resend"
    assert res.message_id == "re_msg_abc123"
    assert "re_msg_abc123" in caplog.text
    assert "re_secret_test_value_123456" not in caplog.text
    assert "123456" not in caplog.text


@pytest.mark.asyncio
async def test_pending_change_email_delivery_failure_recovery_and_db_unavailable(otp_env, monkeypatch):
    client, main_mod, db_mod, mock_mongo_db, sent_emails = otp_env

    # 13. Database unavailable returns 503 safely and creates nothing
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: None)
    db_down = client.post(
        "/api/auth/otp/verify",
        json={"email": "nobody@example.com", "otp": "123456"},
    )
    assert db_down.status_code == 503
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_mongo_db)

    # 15 & 6. Delivery fails on typoed email -> user gets pendingToken + recovery on change-email without losing username
    async def failing_sender(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        raise EmailDeliveryTimeoutError("Timed out")

    monkeypatch.setattr(main_mod, "send_verification_pin_email", failing_sender)
    failed_reg = client.post(
        "/api/auth/register",
        json={
            "fullName": "Typo Fixer",
            "username": "typo_fixer",
            "email": "typo@gmial.com",
            "password": "TypoPassword!1",
            "confirmPassword": "TypoPassword!1",
        },
    )
    assert failed_reg.status_code == 503
    fail_body = failed_reg.json()
    assert fail_body["requiresVerification"] is True
    assert fail_body["pendingToken"]
    assert fail_body["code"] == "EMAIL_PROVIDER_TIMEOUT"

    # Restore email sender & change email via /api/auth/otp/change-email using pendingToken
    async def ok_sender(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_emails.append({"email": to_email, "username": username, "pin": pin})

    monkeypatch.setattr(main_mod, "send_verification_pin_email", ok_sender)
    changed = client.post(
        "/api/auth/otp/change-email",
        json={
            "pendingToken": fail_body["pendingToken"],
            "newEmail": "corrected@gmail.com",
            "currentEmail": "typo@gmial.com",
        },
    )
    assert changed.status_code == 200
    changed_body = changed.json()
    assert changed_body["success"] is True
    assert changed_body["email"] == "corrected@gmail.com"
    assert len(mock_mongo_db["users"].docs) == 1
    assert mock_mongo_db["users"].docs[0]["username"] == "typo_fixer"
    assert mock_mongo_db["users"].docs[0]["email"] == "corrected@gmail.com"

    # Bad pendingToken rejected with 401
    bad_tok = client.post(
        "/api/auth/otp/change-email",
        json={"pendingToken": "invalid.token.here", "newEmail": "hacker@gmail.com"},
    )
    assert bad_tok.status_code == 401

    # Verify with OTP sent to corrected email activates account
    ver = client.post(
        "/api/auth/otp/verify",
        json={"email": "corrected@gmail.com", "otp": sent_emails[-1]["pin"]},
    )
    assert ver.status_code == 200
    assert ver.json()["verified"] is True

    # Already verified user CANNOT use old pendingToken to mutate email
    after_ver_change = client.post(
        "/api/auth/otp/change-email",
        json={"pendingToken": changed_body["pendingToken"], "newEmail": "another@gmail.com"},
    )
    assert after_ver_change.status_code == 400
    assert after_ver_change.json()["code"] == "ACCOUNT_ALREADY_VERIFIED"

    # 18. Google Sign-In remains intact for new Google user alongside unverified-local guard
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "1234567890-testclient.apps.googleusercontent.com")
    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: {
            "iss": "https://accounts.google.com",
            "aud": audience,
            "sub": "sub-otp-compat-1",
            "email": "google.compat@gmail.com",
            "email_verified": True,
            "name": "Google Compat User",
        },
    )
    g_ok = client.post("/api/auth/google", json={"credential": "tok-compat"})
    assert g_ok.status_code == 200
    assert g_ok.json()["role"] == "ROLE_USER"
    assert main_mod.verify_jwt(g_ok.json()["token"])


@pytest.mark.asyncio
async def test_concurrent_atomic_consume_and_password_matched_username_email_recovery(otp_env, monkeypatch):
    client, main_mod, _, mock_mongo_db, sent_emails = otp_env

    # 1) Password-matched username recovery after typo in email (prevents user lockout)
    reg1 = client.post(
        "/api/auth/register",
        json={
            "username": "recover_me",
            "email": "wrong_domain@gmial.com",
            "password": "RecoverPass!123",
            "confirmPassword": "RecoverPass!123",
        },
    )
    assert reg1.status_code == 200
    old_pin = sent_emails[0]["pin"]

    # Wrong password CANNOT hijack the unverified username
    hijack = client.post(
        "/api/auth/register",
        json={
            "username": "recover_me",
            "email": "attacker@example.com",
            "password": "WrongPassword!99",
            "confirmPassword": "WrongPassword!99",
        },
    )
    assert hijack.status_code == 400
    assert hijack.json() == {"message": "Username is already taken!"}

    # Immediate typo-email registration retry must honor per-userId 60s cooldown (FIX 3)
    immediate_recover = client.post(
        "/api/auth/register",
        json={
            "username": "recover_me",
            "email": "right_domain@gmail.com",
            "password": "RecoverPass!123",
            "confirmPassword": "RecoverPass!123",
        },
    )
    assert immediate_recover.status_code == 429
    assert immediate_recover.json()["code"] == "OTP_COOLDOWN"

    # Once cooldown passes, correct password recovers same username onto corrected email cleanly without duplicates
    mock_mongo_db["otp_records"].docs[0]["createdAt"] -= timedelta(seconds=65)
    recover_ok = client.post(
        "/api/auth/register",
        json={
            "username": "recover_me",
            "email": "right_domain@gmail.com",
            "password": "RecoverPass!123",
            "confirmPassword": "RecoverPass!123",
        },
    )
    assert recover_ok.status_code == 200
    assert recover_ok.json()["email"] == "right_domain@gmail.com"
    assert len(mock_mongo_db["users"].docs) == 1
    new_pin = sent_emails[1]["pin"]

    # Old email OTP was invalidated automatically
    old_try = client.post("/api/auth/otp/verify", json={"email": "wrong_domain@gmial.com", "otp": old_pin})
    assert old_try.status_code == 400

    # 2) Atomic consumption under concurrent double-submission -> strictly one succeeds
    otp_svc = OtpService(mock_mongo_db, secret="otp-dedicated-hmac-secret-key-32-bytes-min")
    res_a, res_b = await asyncio.gather(
        otp_svc.verify_and_activate(email="right_domain@gmail.com", otp=new_pin, client_ip="127.0.0.1"),
        otp_svc.verify_and_activate(email="right_domain@gmail.com", otp=new_pin, client_ip="127.0.0.1"),
    )
    success_count = int(res_a.ok) + int(res_b.ok)
    assert success_count == 1
    loser = res_b if res_a.ok else res_a
    assert loser.code in {"OTP_ALREADY_USED", "OTP_NOT_FOUND"}


def test_production_startup_requires_explicit_otp_hash_secret(tmp_path, monkeypatch):
    import app.main as main_mod
    import app.database as db_mod

    db_file = tmp_path / "prod_otp_secret.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "prod-jwt-secret-key-at-least-32-chars-long")
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("RESEND_API_KEY", "re_prod_secret_123456")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "noreply@movbee.example")
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("VERCEL_ENV", raising=False)
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.setattr(main_mod, "JWT_SECRET", "prod-jwt-secret-key-at-least-32-chars-long")
    monkeypatch.setattr(db_mod, "connect_to_mongo", lambda: asyncio.sleep(0, result=False))

    # 1) Missing OTP_HASH_SECRET fails both resolver and FastAPI production startup (never falls back to JWT_SECRET)
    monkeypatch.delenv("OTP_HASH_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="OTP_HASH_SECRET"):
        resolve_otp_secret()
    with pytest.raises(RuntimeError, match="OTP_HASH_SECRET"):
        validate_production_otp_secret()
    with pytest.raises(RuntimeError, match="OTP_HASH_SECRET"):
        with TestClient(main_mod.app):
            pass

    # 2) Blank / placeholder OTP_HASH_SECRET also fails production startup
    for bad_secret in ("", "   ", "replace_with_dedicated_random_otp_hmac_secret"):
        monkeypatch.setenv("OTP_HASH_SECRET", bad_secret)
        with pytest.raises(RuntimeError, match="OTP_HASH_SECRET"):
            resolve_otp_secret()
        with pytest.raises(RuntimeError, match="OTP_HASH_SECRET"):
            with TestClient(main_mod.app):
                pass

    # 3) Explicit OTP_HASH_SECRET allows startup cleanly and derives a key distinct from JWT_SECRET
    monkeypatch.setenv("OTP_HASH_SECRET", "dedicated-prod-otp-hmac-secret-999999")
    assert resolve_otp_secret() == b"dedicated-prod-otp-hmac-secret-999999"
    with TestClient(main_mod.app) as client:
        assert client.get("/health").status_code == 200

    # 4) Local development retains clearly isolated dev fallback when not in production
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("OTP_HASH_SECRET", raising=False)
    dev_digest_with_jwt = resolve_otp_secret()
    assert len(dev_digest_with_jwt) == 32
    with TestClient(main_mod.app) as client:
        assert client.get("/health").status_code == 200


def test_production_startup_strict_resend_validation(tmp_path, monkeypatch):
    import app.main as main_mod
    import app.database as db_mod

    db_file = tmp_path / "prod_resend_cfg.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "prod-jwt-secret-key-at-least-32-chars-long")
    monkeypatch.setenv("OTP_HASH_SECRET", "dedicated-prod-otp-hmac-secret-999999")
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("VERCEL_ENV", raising=False)
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.setattr(main_mod, "JWT_SECRET", "prod-jwt-secret-key-at-least-32-chars-long")
    monkeypatch.setattr(db_mod, "connect_to_mongo", lambda: asyncio.sleep(0, result=False))

    # 1) Non-resend or unset EMAIL_PROVIDER rejected in production
    for bad_provider in ("", "smtp", "brevo", "webhook"):
        if bad_provider:
            monkeypatch.setenv("EMAIL_PROVIDER", bad_provider)
        else:
            monkeypatch.delenv("EMAIL_PROVIDER", raising=False)
        monkeypatch.setenv("RESEND_API_KEY", "re_prod_secret_123456")
        monkeypatch.setenv("SMTP_FROM_EMAIL", "noreply@movbee.example")
        assert validate_email_provider_config().ok is False
        with pytest.raises(RuntimeError):
            with TestClient(main_mod.app):
                pass

    monkeypatch.setenv("EMAIL_PROVIDER", "resend")

    # 2) Missing or invalid RESEND_API_KEY rejected in production
    for bad_key in ("", "   ", "invalid-no-prefix", "re_your_placeholder_key"):
        if bad_key:
            monkeypatch.setenv("RESEND_API_KEY", bad_key)
        else:
            monkeypatch.delenv("RESEND_API_KEY", raising=False)
        monkeypatch.setenv("SMTP_FROM_EMAIL", "noreply@movbee.example")
        assert validate_email_provider_config().ok is False
        with pytest.raises(RuntimeError):
            with TestClient(main_mod.app):
                pass

    monkeypatch.setenv("RESEND_API_KEY", "re_prod_secret_123456")

    # 3) Missing sender, sandbox onboarding@resend.dev, or consumer domains rejected in production
    monkeypatch.setenv("RESEND_ALLOW_CONSUMER_SENDER", "true")
    for bad_sender in (
        "",
        "   ",
        "onboarding@resend.dev",
        "verify@resend.dev",
        "team@gmail.com",
        "noreply@your-verified-domain.example",
    ):
        if bad_sender:
            monkeypatch.setenv("SMTP_FROM_EMAIL", bad_sender)
        else:
            monkeypatch.delenv("SMTP_FROM_EMAIL", raising=False)
        cfg = validate_email_provider_config()
        assert cfg.ok is False
        with pytest.raises(RuntimeError):
            with TestClient(main_mod.app):
                pass

    # 4) Explicitly verified sending domain succeeds in production startup
    monkeypatch.delenv("RESEND_ALLOW_CONSUMER_SENDER", raising=False)
    monkeypatch.setenv("SMTP_FROM_EMAIL", "noreply@movbee.example")
    cfg_ok = validate_email_provider_config()
    assert cfg_ok.ok is True and cfg_ok.from_email == "noreply@movbee.example"
    with TestClient(main_mod.app) as client:
        assert client.get("/health").status_code == 200

    # 5) Local development stays compatible even when Resend vars are omitted
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.delenv("SMTP_FROM_EMAIL", raising=False)
    with TestClient(main_mod.app) as client:
        assert client.get("/health").status_code == 200


@pytest.mark.asyncio
async def test_change_email_and_typo_recovery_enforce_per_user_rate_limits_and_ip_rotation(
    otp_env, monkeypatch
):
    client, main_mod, _, mock_mongo_db, sent_emails = otp_env
    monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")

    # Initial registration from IP 1 -> 1st successful send
    reg = client.post(
        "/api/auth/register",
        headers={"X-Forwarded-For": "198.51.100.1"},
        json={
            "username": "quota_evader",
            "email": "addr1@example.com",
            "password": "StrongPassword!123",
            "confirmPassword": "StrongPassword!123",
        },
    )
    assert reg.status_code == 200
    pending_token = reg.json()["pendingToken"]

    # Immediate change-email to different destination + rotated IP blocked by per-userId 60s cooldown
    cd_change = client.post(
        "/api/auth/otp/change-email",
        headers={"X-Forwarded-For": "198.51.100.2"},
        json={
            "pendingToken": pending_token,
            "currentEmail": "addr1@example.com",
            "newEmail": "addr2@example.com",
        },
    )
    assert cd_change.status_code == 429
    assert cd_change.json()["code"] == "OTP_COOLDOWN"

    # Immediate typo-email /register retry to different destination + rotated IP ALSO blocked by cooldown
    cd_typo = client.post(
        "/api/auth/register",
        headers={"X-Forwarded-For": "198.51.100.3"},
        json={
            "username": "quota_evader",
            "email": "addr2_typo@example.com",
            "password": "StrongPassword!123",
            "confirmPassword": "StrongPassword!123",
        },
    )
    assert cd_typo.status_code == 429
    assert cd_typo.json()["code"] == "OTP_COOLDOWN"

    # Failed delivery attempt does not burn userId hourly quota, allowing retry on new destination after cooldown
    for rec in mock_mongo_db["otp_records"].docs:
        rec["createdAt"] = rec["createdAt"] - timedelta(seconds=65)

    async def transient_failure(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        raise EmailDeliveryError("Temporary upstream glitch")

    monkeypatch.setattr(main_mod, "send_verification_pin_email", transient_failure)
    failed_change = client.post(
        "/api/auth/otp/change-email",
        headers={"X-Forwarded-For": "198.51.100.4"},
        json={
            "pendingToken": pending_token,
            "currentEmail": "addr1@example.com",
            "newEmail": "addr2@example.com",
        },
    )
    assert failed_change.status_code == 503
    pending_token = failed_change.json()["pendingToken"]

    async def ok_sender(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_emails.append({"email": to_email, "username": username, "pin": pin})

    monkeypatch.setattr(main_mod, "send_verification_pin_email", ok_sender)

    # Space 4 more successful dispatches across distinct emails & rotated IPs (reaching 5 successful sends total)
    current_email = "addr2@example.com"
    res2 = client.post(
        "/api/auth/otp/resend",
        headers={"X-Forwarded-For": "198.51.100.5"},
        json={"email": current_email},
    )
    assert res2.status_code == 200  # Send #2 succeeded because failed delivery wasn't counted

    # Send #3 via /change-email, #4 via pending_same_username_typo_email, #5 via /change-email
    steps = [
        ("change", "addr3@example.com", "198.51.100.6"),
        ("typo", "addr4@example.com", "198.51.100.7"),
        ("change", "addr5@example.com", "198.51.100.8"),
    ]
    for mode, target_email, fake_ip in steps:
        for rec in mock_mongo_db["otp_records"].docs:
            rec["createdAt"] = rec["createdAt"] - timedelta(seconds=65)
        if mode == "change":
            resp = client.post(
                "/api/auth/otp/change-email",
                headers={"X-Forwarded-For": fake_ip},
                json={
                    "pendingToken": pending_token,
                    "currentEmail": current_email,
                    "newEmail": target_email,
                },
            )
        else:
            resp = client.post(
                "/api/auth/register",
                headers={"X-Forwarded-For": fake_ip},
                json={
                    "username": "quota_evader",
                    "email": target_email,
                    "password": "StrongPassword!123",
                    "confirmPassword": "StrongPassword!123",
                },
            )
        assert resp.status_code == 200
        pending_token = resp.json()["pendingToken"]
        current_email = target_email

    # After 5 successful sends, Wait >60s & rotate IP -> 6th attempt via /change-email OR /resend OR typo MUST fail 429 OTP_RATE_LIMIT
    for rec in mock_mongo_db["otp_records"].docs:
        rec["createdAt"] = rec["createdAt"] - timedelta(seconds=65)

    capped_change = client.post(
        "/api/auth/otp/change-email",
        headers={"X-Forwarded-For": "203.0.113.50"},
        json={
            "pendingToken": pending_token,
            "currentEmail": current_email,
            "newEmail": "addr6@example.com",
        },
    )
    assert capped_change.status_code == 429
    assert capped_change.json()["code"] == "OTP_RATE_LIMIT"

    capped_typo = client.post(
        "/api/auth/register",
        headers={"X-Forwarded-For": "203.0.113.51"},
        json={
            "username": "quota_evader",
            "email": "addr7@example.com",
            "password": "StrongPassword!123",
            "confirmPassword": "StrongPassword!123",
        },
    )
    assert capped_typo.status_code == 429
    assert capped_typo.json()["code"] == "OTP_RATE_LIMIT"

    capped_resend = client.post(
        "/api/auth/otp/resend",
        headers={"X-Forwarded-For": "203.0.113.52"},
        json={"email": current_email},
    )
    assert capped_resend.status_code == 429
    assert capped_resend.json()["code"] == "OTP_RATE_LIMIT"

    # IP flood protection remains intact for rapid registrations from a single IP across fresh usernames
    for idx in range(15):
        r_ip = client.post(
            "/api/auth/register",
            headers={"X-Forwarded-For": "203.0.113.200"},
            json={
                "username": f"flood_user_{idx}",
                "email": f"flood_{idx}@example.com",
                "password": "FloodPassword!123",
                "confirmPassword": "FloodPassword!123",
            },
        )
        assert r_ip.status_code == 200
    r_ip_blocked = client.post(
        "/api/auth/register",
        headers={"X-Forwarded-For": "203.0.113.200"},
        json={
            "username": "flood_user_over",
            "email": "flood_over@example.com",
            "password": "FloodPassword!123",
            "confirmPassword": "FloodPassword!123",
        },
    )
    assert r_ip_blocked.status_code == 429
    assert r_ip_blocked.json()["code"] == "OTP_IP_RATE_LIMIT"

