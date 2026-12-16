"""Google ID token verification service supporting personal Gmail and Google Workspace."""

from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass

from google.auth import exceptions as google_auth_exceptions
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token

logger = logging.getLogger("movbee.google_auth")

VALID_GOOGLE_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})


class GoogleAuthConfigurationError(RuntimeError):
    """Raised when GOOGLE_CLIENT_ID is not configured or Google certs are unreachable."""


class GoogleTokenInvalidError(ValueError):
    """Raised when the Google ID token fails signature, audience, issuer, or verification checks."""


@dataclass(frozen=True)
class VerifiedGoogleIdentity:
    sub: str
    email: str
    email_verified: bool
    name: str
    picture: str | None = None
    hosted_domain: str | None = None


def _verify_google_token_sync(credential: str, client_id: str) -> dict:
    request_adapter = google_requests.Request()
    try:
        return google_id_token.verify_oauth2_token(
            credential,
            request_adapter,
            audience=client_id,
        )
    except ValueError as exc:
        if "too early" in str(exc).lower():
            return google_id_token.verify_oauth2_token(
                credential,
                request_adapter,
                audience=client_id,
                clock_skew_in_seconds=10,
            )
        raise


async def verify_google_id_token(credential: str) -> VerifiedGoogleIdentity:
    """Cryptographically verify a Google ID token and return normalized identity claims."""
    client_id = (os.getenv("GOOGLE_CLIENT_ID") or "").strip()
    if not client_id:
        raise GoogleAuthConfigurationError("Google Sign-In is not configured on the backend.")

    token_str = (credential or "").strip()
    if not token_str:
        raise GoogleTokenInvalidError("Missing Google credential token.")

    try:
        claims = await asyncio.to_thread(_verify_google_token_sync, token_str, client_id)
    except google_auth_exceptions.TransportError as exc:
        logger.warning("Google certificate fetch failed during ID token verification: %s", type(exc).__name__)
        raise GoogleAuthConfigurationError(
            "Unable to reach Google verification servers right now. Please check backend network access and try again."
        ) from exc
    except Exception as exc:
        logger.warning("Google ID token verification rejected credential: %s", type(exc).__name__)
        raise GoogleTokenInvalidError("Invalid or expired Google Sign-In credential.") from exc

    issuer = str(claims.get("iss") or "")
    if issuer not in VALID_GOOGLE_ISSUERS:
        raise GoogleTokenInvalidError("Untrusted Google token issuer.")

    aud = str(claims.get("aud") or "")
    if aud != client_id:
        raise GoogleTokenInvalidError("Google token audience mismatch.")

    sub = str(claims.get("sub") or "").strip()
    email = str(claims.get("email") or "").strip().lower()
    email_verified = claims.get("email_verified") is True

    if not sub:
        raise GoogleTokenInvalidError("Google credential is missing account subject.")
    if not email:
        raise GoogleTokenInvalidError("Google credential is missing email address.")
    if not email_verified:
        raise GoogleTokenInvalidError("Google account email address is not verified.")

    name = str(claims.get("name") or "").strip()
    picture = str(claims.get("picture") or "").strip() or None
    hosted_domain = str(claims.get("hd") or "").strip() or None

    return VerifiedGoogleIdentity(
        sub=sub,
        email=email,
        email_verified=True,
        name=name,
        picture=picture,
        hosted_domain=hosted_domain,
    )
