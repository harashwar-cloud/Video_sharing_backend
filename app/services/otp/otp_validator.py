"""Validation, normalization, email masking, and settings helpers for OTP flows."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime

from app.repositories.base import ensure_utc_datetime, utc_now

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
OTP_DIGITS_RE = re.compile(r"^\d{6}$")
OTP_PURPOSE_EMAIL_VERIFICATION = "email_verification"
VALID_OTP_PURPOSES = frozenset({OTP_PURPOSE_EMAIL_VERIFICATION})


class OtpValidationError(ValueError):
    """Raised when OTP input (email, code, or purpose) fails validation."""

    def __init__(self, message: str, *, code: str = "INVALID_INPUT") -> None:
        super().__init__(message)
        self.code = code


def _env_int(name: str, default: int, *, min_value: int = 1, max_value: int = 86400) -> int:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
    except ValueError:
        return default
    return max(min_value, min(parsed, max_value))


@dataclass(frozen=True)
class OtpSettings:
    expiry_seconds: int = 600
    resend_cooldown_seconds: int = 60
    max_attempts: int = 5
    max_resends_per_hour: int = 5
    rate_limit_window_seconds: int = 3600
    ip_rate_limit_max: int = 15
    cleanup_ttl_seconds: int = 7200

    @classmethod
    def from_env(cls) -> "OtpSettings":
        expiry = _env_int("OTP_EXPIRY_SECONDS", 600, min_value=60, max_value=3600)
        cooldown = _env_int("OTP_RESEND_COOLDOWN_SECONDS", 60, min_value=10, max_value=600)
        attempts = _env_int("OTP_MAX_ATTEMPTS", 5, min_value=1, max_value=10)
        hourly_max = _env_int("OTP_MAX_RESENDS_PER_HOUR", 5, min_value=1, max_value=20)
        window = _env_int("OTP_RATE_LIMIT_WINDOW_SECONDS", 3600, min_value=300, max_value=86400)
        ip_max = _env_int("OTP_IP_RATE_LIMIT_MAX", 15, min_value=3, max_value=100)
        cleanup = max(window + 3600, expiry + 3600, 7200)
        return cls(
            expiry_seconds=expiry,
            resend_cooldown_seconds=cooldown,
            max_attempts=attempts,
            max_resends_per_hour=hourly_max,
            rate_limit_window_seconds=window,
            ip_rate_limit_max=ip_max,
            cleanup_ttl_seconds=cleanup,
        )


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def mask_email(email: str | None) -> str:
    norm = normalize_email(email or "")
    if "@" not in norm:
        return "***"
    local, domain = norm.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = f"{local[0]}*"
    else:
        masked_local = f"{local[:2]}{'*' * min(4, len(local) - 2)}"
    return f"{masked_local}@{domain}"


def validate_email(email: str) -> str:
    norm = normalize_email(email)
    if not norm or len(norm) > 254 or ".." in norm or not EMAIL_RE.match(norm):
        raise OtpValidationError("Please provide a valid email address.", code="INVALID_EMAIL")
    return norm


def validate_otp_digits(otp: str) -> str:
    clean = (otp or "").strip()
    if not OTP_DIGITS_RE.match(clean):
        raise OtpValidationError("Please enter a valid 6-digit verification code.", code="OTP_INVALID_FORMAT")
    return clean


def validate_purpose(purpose: str | None) -> str:
    clean = (purpose or OTP_PURPOSE_EMAIL_VERIFICATION).strip().lower()
    if clean not in VALID_OTP_PURPOSES:
        raise OtpValidationError("Unsupported verification purpose.", code="INVALID_OTP_PURPOSE")
    return clean


def is_otp_expired(expires_at: datetime | str | None, *, now: datetime | None = None) -> bool:
    """Validate OTP expiry strictly in application logic rather than relying on TTL cleanup."""
    exp_dt = ensure_utc_datetime(expires_at)
    if exp_dt is None:
        return True
    current = now or utc_now()
    return exp_dt <= current
