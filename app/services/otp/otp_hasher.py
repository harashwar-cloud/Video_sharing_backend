"""Keyed HMAC-SHA256 hashing and constant-time comparison for OTP verification."""

from __future__ import annotations

import hashlib
import hmac
import os

from .otp_delivery import is_production_runtime

_DEV_ONLY_EPHEMERAL_OTP_SECRET = b"movbee.local.dev.ephemeral.otp.secret.v1"
_PLACEHOLDER_OTP_SECRETS = frozenset(
    {
        "replace_with_dedicated_random_otp_hmac_secret",
        "changeme",
        "your_otp_hash_secret",
    }
)


def _is_valid_configured_otp_secret(raw: str | None) -> bool:
    clean = (raw or "").strip()
    if not clean:
        return False
    return clean.lower() not in _PLACEHOLDER_OTP_SECRETS


def validate_production_otp_secret() -> bytes:
    """Require an explicit, non-blank OTP_HASH_SECRET in production runtimes.

    Never falls back to JWT_SECRET or a hardcoded development secret in production.
    """
    env_otp_secret = (os.getenv("OTP_HASH_SECRET") or "").strip()
    if not _is_valid_configured_otp_secret(env_otp_secret):
        raise RuntimeError(
            "OTP_HASH_SECRET must be explicitly configured in production and cannot fall back to JWT_SECRET."
        )
    return env_otp_secret.encode("utf-8")


def resolve_otp_secret(explicit_secret: str | bytes | None = None) -> bytes:
    """Resolve dedicated server-side OTP HMAC key.

    In production, OTP_HASH_SECRET (or an explicit non-empty secret) is mandatory
    and never falls back to JWT_SECRET or any hardcoded default.
    In local development and non-production tests, a domain-separated fallback
    from JWT_SECRET (or a dev-only constant) is preserved for convenience.
    """
    if isinstance(explicit_secret, bytes) and explicit_secret:
        return explicit_secret
    if isinstance(explicit_secret, str) and explicit_secret.strip():
        return explicit_secret.strip().encode("utf-8")

    env_otp_secret = (os.getenv("OTP_HASH_SECRET") or "").strip()
    if _is_valid_configured_otp_secret(env_otp_secret):
        return env_otp_secret.encode("utf-8")

    if is_production_runtime():
        return validate_production_otp_secret()

    # Development-only fallback (never reached when is_production_runtime() is True).
    jwt_fallback = (os.getenv("JWT_SECRET") or "").strip()
    if jwt_fallback:
        return hmac.new(
            jwt_fallback.encode("utf-8"),
            b"movbee.otp.hmac.key.v1",
            hashlib.sha256,
        ).digest()

    return hashlib.sha256(_DEV_ONLY_EPHEMERAL_OTP_SECRET).digest()


def hash_otp(
    *,
    email: str,
    otp: str,
    salt: str,
    purpose: str = "email_verification",
    secret: str | bytes | None = None,
) -> str:
    """Compute a domain-separated HMAC-SHA256 digest of an OTP (never plaintext)."""
    norm_email = (email or "").strip().lower()
    clean_purpose = (purpose or "email_verification").strip().lower()
    key = resolve_otp_secret(secret)
    message = f"v1|{clean_purpose}|{salt}|{norm_email}|{otp}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_otp_hash(
    *,
    email: str,
    otp: str,
    salt: str,
    stored_hash: str,
    purpose: str = "email_verification",
    secret: str | bytes | None = None,
) -> bool:
    """Verify candidate OTP against stored HMAC-SHA256 digest using constant-time comparison."""
    if not stored_hash or not salt or not otp:
        return False
    expected = hash_otp(
        email=email,
        otp=otp,
        salt=salt,
        purpose=purpose,
        secret=secret,
    )
    return hmac.compare_digest(expected, str(stored_hash))
