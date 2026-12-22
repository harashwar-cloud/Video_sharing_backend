"""Centralized runtime toggle for temporarily locking new account registration."""

from __future__ import annotations

import os

from fastapi.responses import JSONResponse

REGISTRATION_DISABLED_DETAIL = "New account registration is temporarily unavailable. Please try again later."


def is_registration_enabled() -> bool:
    """Return True only when REGISTRATION_ENABLED is explicitly set to 'true'.

    Defaults to False so new account creation stays safely locked during rollout
    unless explicitly enabled with REGISTRATION_ENABLED=true.
    """
    raw = (os.getenv("REGISTRATION_ENABLED") or "false").strip().lower()
    return raw == "true"


def build_registration_disabled_response() -> JSONResponse:
    """Return HTTP 503 Service Unavailable with the standardized registration lock payload."""
    return JSONResponse(
        status_code=503,
        content={
            "success": False,
            "code": "REGISTRATION_DISABLED",
            "registrationEnabled": False,
            "detail": REGISTRATION_DISABLED_DETAIL,
            "message": REGISTRATION_DISABLED_DETAIL,
        },
    )
