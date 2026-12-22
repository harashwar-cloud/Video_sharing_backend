"""Centralized runtime toggles for controlling new account registration channels."""

from __future__ import annotations

import os

from fastapi.responses import JSONResponse

REGISTRATION_DISABLED_DETAIL = "New account registration is temporarily unavailable. Please try again later."
EMAIL_REGISTRATION_DISABLED_DETAIL = (
    "Email and password registration is temporarily unavailable. Please continue with Google."
)
GOOGLE_REGISTRATION_DISABLED_DETAIL = (
    "New Google account registration is temporarily unavailable. Please use email signup or try again later."
)


def is_registration_enabled() -> bool:
    """Return True only when REGISTRATION_ENABLED (email/form signup) is explicitly 'true'.

    Defaults to False so email/password + OTP account creation stays safely locked
    unless explicitly enabled with REGISTRATION_ENABLED=true.
    """
    raw = (os.getenv("REGISTRATION_ENABLED") or "false").strip().lower()
    return raw == "true"


def is_google_registration_enabled() -> bool:
    """Return True when GOOGLE_REGISTRATION_ENABLED allows new Google accounts.

    Defaults to True so users can create new Movbee accounts via Google Sign-In
    while email/password form registration remains disabled. Set
    GOOGLE_REGISTRATION_ENABLED=false to lock new Google signups as well.
    """
    raw = (os.getenv("GOOGLE_REGISTRATION_ENABLED") or "true").strip().lower()
    return raw == "true"


def build_registration_disabled_response(detail: str | None = None) -> JSONResponse:
    """Return HTTP 503 Service Unavailable with the standardized registration lock payload."""
    email_enabled = is_registration_enabled()
    google_enabled = is_google_registration_enabled()
    resolved_detail = detail or (
        EMAIL_REGISTRATION_DISABLED_DETAIL
        if google_enabled and not email_enabled
        else REGISTRATION_DISABLED_DETAIL
    )
    return JSONResponse(
        status_code=503,
        content={
            "success": False,
            "code": "REGISTRATION_DISABLED",
            "registrationEnabled": email_enabled,
            "emailRegistrationEnabled": email_enabled,
            "googleRegistrationEnabled": google_enabled,
            "detail": resolved_detail,
            "message": resolved_detail,
        },
    )
