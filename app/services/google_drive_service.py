"""Official Google Drive OAuth 2.0 (PKCE), Drive API v3 client, token encryption, and Range streaming service."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html as html_lib
import json
import logging
import os
import re
import secrets
import time
import urllib.parse
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, AsyncIterator
from urllib.parse import urlparse, parse_qs

import httpx
from cryptography.fernet import Fernet, InvalidToken

from app.services.playback_metrics import playback_metrics

logger = logging.getLogger("movbee.google_drive")

DRIVE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
RESOURCE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")

GOOGLE_OAUTH_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_OAUTH_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"
GOOGLE_TOKENINFO_URL = "https://www.googleapis.com/oauth2/v3/tokeninfo"
GOOGLE_DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"

DEFAULT_DRIVE_SCOPES = (
    "https://www.googleapis.com/auth/drive.readonly",
    "openid",
    "email",
)
ALLOWED_OAUTH_SCOPES = frozenset(
    {
        "https://www.googleapis.com/auth/drive.readonly",
        "openid",
        "email",
        "profile",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
    }
)

HTML5_NATIVE_VIDEO_MIME_TYPES = frozenset(
    {
        "video/mp4",
        "video/webm",
        "video/ogg",
        "application/ogg",
        "video/x-m4v",
    }
)
HLS_MANIFEST_MIME_TYPES = frozenset(
    {
        "application/vnd.apple.mpegurl",
        "application/x-mpegurl",
        "audio/mpegurl",
    }
)
DASH_MANIFEST_MIME_TYPES = frozenset({"application/dash+xml"})
SUPPORTED_VIDEO_EXTENSIONS = frozenset(
    {
        "mp4",
        "m4v",
        "webm",
        "mov",
        "mkv",
        "avi",
        "mpg",
        "mpeg",
        "wmv",
        "flv",
        "3gp",
        "ts",
        "m2ts",
        "ogv",
        "m3u8",
        "mpd",
    }
)
HTML5_SAFE_EXTENSIONS = frozenset({"mp4", "m4v", "webm", "ogv"})
NON_HTML5_FALLBACK_EXTENSIONS = frozenset({"mkv", "avi", "wmv", "flv", "3gp", "ts", "m2ts", "mpg", "mpeg", "mov"})


class DriveConfigurationError(RuntimeError):
    """Raised when required Google Drive OAuth or encryption environment variables are missing."""


class DriveAuthorizationError(PermissionError):
    """Raised when OAuth authorization is missing, expired, or revoked."""


class DriveAccessDeniedError(PermissionError):
    """Raised when Google Drive denies access to a file or folder."""


class DriveNotFoundError(LookupError):
    """Raised when a Google Drive file or folder does not exist or is trashed."""


class DriveValidationError(ValueError):
    """Raised when user-supplied URLs, IDs, ranges, or parameters are invalid."""


class DriveRateLimitError(RuntimeError):
    """Raised when Movbee or Google Drive API rate limits / quotas are exceeded."""


class DriveUpstreamError(RuntimeError):
    """Raised on transient or unexpected upstream Google Drive HTTP errors."""


@dataclass(frozen=True)
class DriveOAuthConfig:
    client_id: str
    client_secret: str
    redirect_uri: str | None
    scopes: tuple[str, ...]
    api_key: str | None


def get_drive_oauth_config() -> DriveOAuthConfig:
    client_id = (os.getenv("GOOGLE_CLIENT_ID") or "").strip()
    client_secret = (os.getenv("GOOGLE_CLIENT_SECRET") or "").strip()
    redirect_uri = (os.getenv("GOOGLE_REDIRECT_URI") or "").strip() or None
    api_key = (os.getenv("GOOGLE_DRIVE_API_KEY") or "").strip() or None

    raw_scopes = (os.getenv("GOOGLE_OAUTH_SCOPES") or "").strip()
    if raw_scopes:
        requested = [s.strip() for s in re.split(r"[\s,]+", raw_scopes) if s.strip()]
        scopes = tuple(s for s in requested if s in ALLOWED_OAUTH_SCOPES)
        if "https://www.googleapis.com/auth/drive.readonly" not in scopes:
            scopes = ("https://www.googleapis.com/auth/drive.readonly", *scopes)
    else:
        scopes = DEFAULT_DRIVE_SCOPES

    return DriveOAuthConfig(
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
        scopes=scopes,
        api_key=api_key,
    )


def _is_production_env() -> bool:
    return (
        os.getenv("RENDER", "").lower() == "true"
        or os.getenv("ENVIRONMENT", "").lower() == "production"
        or os.getenv("PRODUCTION", "").lower() == "true"
    )


def _get_fernet() -> Fernet:
    raw_key = (os.getenv("GOOGLE_TOKEN_ENCRYPTION_KEY") or "").strip()
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except Exception:
            derived = base64.urlsafe_b64encode(hashlib.sha256(raw_key.encode("utf-8")).digest())
            return Fernet(derived)

    if _is_production_env():
        raise DriveConfigurationError(
            "GOOGLE_TOKEN_ENCRYPTION_KEY must be configured in production before storing Google Drive tokens."
        )

    dev_secret = os.getenv("JWT_SECRET", "movbee-dev-drive-token-secret")
    derived = base64.urlsafe_b64encode(
        hashlib.sha256(f"movbee-gdrive-token-v1:{dev_secret}".encode("utf-8")).digest()
    )
    return Fernet(derived)


def encrypt_refresh_token(plaintext_token: str) -> str:
    clean = (plaintext_token or "").strip()
    if not clean:
        raise DriveValidationError("Cannot encrypt an empty Google Drive refresh token.")
    return _get_fernet().encrypt(clean.encode("utf-8")).decode("utf-8")


def decrypt_refresh_token(ciphertext: str) -> str:
    clean = (ciphertext or "").strip()
    if not clean:
        raise DriveAuthorizationError("Stored Google Drive authorization token is empty. Please reconnect.")
    try:
        return _get_fernet().decrypt(clean.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise DriveAuthorizationError(
            "Stored Google Drive authorization could not be decrypted. Please reconnect Google Drive."
        ) from exc


# Ephemeral in-memory stores (never persisted in MongoDB; strictly single-use / short-lived)
_oauth_states: dict[str, dict[str, Any]] = {}
_access_token_cache: dict[str, tuple[str, float]] = {}
_user_rate_buckets: dict[str, deque[float]] = defaultdict(deque)
_inflight_probes: dict[tuple[str, str], asyncio.Future[dict[str, Any]]] = {}
_public_web_resolved_url_cache: dict[str, tuple[str, float]] = {}
_public_probe_cache: dict[str, tuple[dict[str, Any], float]] = {}

_OAUTH_STATE_TTL_SECONDS = 600
_PUBLIC_PROBE_CACHE_TTL_SECONDS = 60.0
_METADATA_RATE_LIMIT_MAX = int(os.getenv("GOOGLE_DRIVE_RATE_LIMIT_PER_MIN", "90") or 90)
_INITIAL_OPEN_RANGE_SLICE_BYTES = max(
    1024 * 1024,
    min(
        int(os.getenv("DRIVE_STREAM_INITIAL_OPEN_RANGE_BYTES", str(4096 * 1024)) or (4096 * 1024)),
        8 * 1024 * 1024,
    ),
)
_OPEN_RANGE_SLICE_BYTES = max(
    524288,
    min(int(os.getenv("DRIVE_STREAM_OPEN_RANGE_BYTES", str(1536 * 1024)) or (1536 * 1024)), 8 * 1024 * 1024),
)
_STREAM_CHUNK_BYTES = max(
    32768,
    min(int(os.getenv("DRIVE_STREAM_CHUNK_BYTES", "131072") or 131072), 524288),
)


def reset_drive_runtime_caches() -> None:
    """Clear in-memory OAuth state, short-lived access tokens, resolved public URLs, and rate buckets."""
    _oauth_states.clear()
    _access_token_cache.clear()
    _user_rate_buckets.clear()
    _public_web_resolved_url_cache.clear()
    _public_probe_cache.clear()
    _inflight_probes.clear()


def _enforce_user_rate_limit(bucket_key: str, *, limit_per_minute: int = _METADATA_RATE_LIMIT_MAX) -> None:
    now = time.monotonic()
    q = _user_rate_buckets[bucket_key]
    cutoff = now - 60.0
    while q and q[0] < cutoff:
        q.popleft()
    if len(q) >= limit_per_minute:
        raise DriveRateLimitError("Too many Google Drive requests. Please wait a moment and try again.")
    q.append(now)


def _sweep_expired_states() -> None:
    now = time.time()
    expired = [k for k, v in _oauth_states.items() if float(v.get("expiresAt", 0.0)) <= now]
    for k in expired:
        _oauth_states.pop(k, None)


def _state_signing_secret() -> bytes:
    secret = (os.getenv("JWT_SECRET") or "").strip()
    if not secret or secret.startswith("SyncStreamSecretKeyMust"):
        if _is_production_env():
            raise DriveConfigurationError("JWT_SECRET must be configured in production.")
        secret = secret or "movbee-oauth-state-signing-key"
    return f"gdrive-oauth-state:{secret}".encode("utf-8")


def _sign_state_jti(jti: str, user_id: str) -> str:
    mac = hmac.new(_state_signing_secret(), f"{jti}:{user_id}".encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("utf-8")


def sign_oauth_user_cookie(state: str, user_id: str) -> str:
    """Create an HttpOnly session-binding token tying a browser OAuth flow to its initiating user."""
    clean_state = (state or "").strip()
    jti = clean_state.split(".", 1)[0] if "." in clean_state else ""
    if not jti or not user_id:
        raise DriveAuthorizationError("Cannot bind Google Drive OAuth session.")
    mac = hmac.new(
        _state_signing_secret(),
        f"oauth-browser:{jti}:{user_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    sig = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("utf-8")
    return f"{user_id}.{jti}.{sig}"


def verify_oauth_user_cookie(cookie_value: str | None, state: str) -> str:
    """Verify the HttpOnly OAuth initiator cookie against the callback state and return expected user_id."""
    clean_cookie = (cookie_value or "").strip()
    clean_state = (state or "").strip()
    if not clean_cookie or "." not in clean_state:
        raise DriveAuthorizationError("Missing or invalid Google Drive OAuth browser session. Please reconnect from Movbee.")
    parts = clean_cookie.split(".", 2)
    if len(parts) != 3:
        raise DriveAuthorizationError("Invalid Google Drive OAuth session cookie.")
    cookie_uid, cookie_jti, cookie_sig = parts
    state_jti = clean_state.split(".", 1)[0]
    if not cookie_uid or not hmac.compare_digest(cookie_jti, state_jti):
        raise DriveAuthorizationError("Google Drive OAuth session mismatch. Please restart connecting your account.")
    mac = hmac.new(
        _state_signing_secret(),
        f"oauth-browser:{cookie_jti}:{cookie_uid}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    expected_sig = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("utf-8")
    if not hmac.compare_digest(cookie_sig, expected_sig):
        raise DriveAuthorizationError("Invalid Google Drive OAuth browser session signature.")
    return cookie_uid


def build_google_drive_oauth_url(
    *,
    user_id: str,
    username: str,
    redirect_path: str = "/profile",
    callback_url_fallback: str | None = None,
) -> dict[str, str]:
    """Generate a single-use PKCE + HMAC-bound Google OAuth authorization URL (`drive.readonly`)."""
    cfg = get_drive_oauth_config()
    if not cfg.client_id or not cfg.client_secret:
        raise DriveConfigurationError(
            "Google Drive OAuth is not configured on the backend (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET missing)."
        )

    redirect_uri = cfg.redirect_uri or (callback_url_fallback or "").strip()
    if not redirect_uri:
        raise DriveConfigurationError("GOOGLE_REDIRECT_URI could not be determined.")

    _sweep_expired_states()
    jti = secrets.token_urlsafe(24)
    sig = _sign_state_jti(jti, user_id)
    state = f"{jti}.{sig}"

    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    _oauth_states[jti] = {
        "userId": user_id,
        "username": username,
        "codeVerifier": code_verifier,
        "redirectUri": redirect_uri,
        "redirectPath": redirect_path,
        "expiresAt": time.time() + _OAUTH_STATE_TTL_SECONDS,
    }

    params = {
        "client_id": cfg.client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(cfg.scopes),
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "access_type": "offline",
        "prompt": "select_account consent",
        "include_granted_scopes": "true",
    }
    auth_url = f"{GOOGLE_OAUTH_AUTH_URL}?{urllib.parse.urlencode(params)}"
    return {"authorizationUrl": auth_url, "state": state}


def consume_google_drive_oauth_state(state: str, *, expected_user_id: str | None = None) -> dict[str, Any]:
    """Validate HMAC + single-use PKCE state record and pop it atomically only after verification."""
    _sweep_expired_states()
    clean = (state or "").strip()
    if "." not in clean:
        raise DriveAuthorizationError("Invalid Google Drive OAuth state parameter.")
    jti, sig = clean.split(".", 1)
    record = _oauth_states.get(jti)
    if not record:
        raise DriveAuthorizationError("Google Drive OAuth session expired or already used. Please try again.")
    if float(record.get("expiresAt", 0.0)) <= time.time():
        _oauth_states.pop(jti, None)
        raise DriveAuthorizationError("Google Drive OAuth session expired. Please try again.")
    uid = str(record.get("userId") or "")
    expected_sig = _sign_state_jti(jti, uid)
    if not hmac.compare_digest(sig, expected_sig):
        raise DriveAuthorizationError("Invalid Google Drive OAuth state signature.")
    if expected_user_id is not None and uid != expected_user_id:
        raise DriveAuthorizationError("Google Drive OAuth state does not belong to the authenticated user.")
    _oauth_states.pop(jti, None)
    return record


async def exchange_drive_oauth_code(
    *,
    code: str,
    state_record: dict[str, Any],
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Exchange OAuth authorization code + PKCE verifier for encrypted refresh token and verified email."""
    cfg = get_drive_oauth_config()
    if not cfg.client_id or not cfg.client_secret:
        raise DriveConfigurationError("Google Drive OAuth credentials are not configured on the backend.")

    clean_code = (code or "").strip()
    if not clean_code:
        raise DriveValidationError("Missing authorization code from Google OAuth callback.")

    form_data = {
        "client_id": cfg.client_id,
        "client_secret": cfg.client_secret,
        "code": clean_code,
        "code_verifier": state_record["codeVerifier"],
        "redirect_uri": state_record["redirectUri"],
        "grant_type": "authorization_code",
    }

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)
    try:
        token_resp = await client.post(GOOGLE_OAUTH_TOKEN_URL, data=form_data)
        if token_resp.status_code != 200:
            err_json = _safe_json(token_resp)
            err_code = err_json.get("error") or ""
            if err_code in {"invalid_grant", "redirect_uri_mismatch", "unauthorized_client"}:
                raise DriveAuthorizationError(
                    f"Google OAuth authorization could not be completed ({err_code})."
                )
            raise DriveUpstreamError("Failed to exchange Google Drive authorization code.")

        token_payload = token_resp.json()
        access_token = (token_payload.get("access_token") or "").strip()
        refresh_token = (token_payload.get("refresh_token") or "").strip() or None
        expires_in = int(token_payload.get("expires_in") or 3600)
        scope_str = str(token_payload.get("scope") or "")
        granted_scopes = [s for s in scope_str.split() if s] or list(cfg.scopes)

        if not access_token:
            raise DriveUpstreamError("Google OAuth did not return a valid access token.")

        if "https://www.googleapis.com/auth/drive.readonly" not in granted_scopes:
            raise DriveAuthorizationError(
                "Google Drive read permission was not granted. Please approve read-only Drive access to browse videos."
            )

        userinfo_resp = await client.get(
            GOOGLE_USERINFO_URL,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        google_email = ""
        if userinfo_resp.status_code == 200:
            info = userinfo_resp.json()
            google_email = str(info.get("email") or "").strip().lower()

        if not google_email:
            raise DriveAuthorizationError("Unable to identify the connected Google account email.")

        # Cache short-lived access token server-side only (never sent to frontend)
        uid = str(state_record["userId"])
        _access_token_cache[uid] = (access_token, time.time() + max(60, expires_in - 60))

        encrypted_refresh = encrypt_refresh_token(refresh_token) if refresh_token else None
        return {
            "userId": uid,
            "username": state_record["username"],
            "googleAccountEmail": google_email,
            "encryptedRefreshToken": encrypted_refresh,
            "grantedScopes": granted_scopes,
            "redirectPath": state_record.get("redirectPath") or "/profile",
        }
    finally:
        if owns_client:
            await client.aclose()


async def verify_and_encrypt_gis_drive_token(
    *,
    access_token: str,
    expires_in: int | None = None,
    user_id: str,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Verify a browser GIS OAuth access token with Google tokeninfo/userinfo and encrypt it with Fernet."""
    clean_token = (access_token or "").strip()
    if not clean_token:
        raise DriveValidationError("Google Drive authorization token is missing.")

    cfg = get_drive_oauth_config()
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)
    try:
        info_resp = await client.get(GOOGLE_TOKENINFO_URL, params={"access_token": clean_token})
        if info_resp.status_code != 200:
            raise DriveAuthorizationError("Google did not recognize the Drive authorization token. Please try again.")
        info_data = info_resp.json()

        if not cfg.client_id:
            raise DriveConfigurationError("Google Drive OAuth client ID is not configured on the backend.")
        token_aud = (info_data.get("azp") or info_data.get("aud") or "").strip()
        if not token_aud or token_aud != cfg.client_id:
            raise DriveAuthorizationError("Google Drive authorization belongs to a different OAuth client.")

        raw_scope = str(info_data.get("scope") or "")
        granted_scopes = [s for s in raw_scope.split() if s]
        if not any(
            s in granted_scopes
            for s in (
                "https://www.googleapis.com/auth/drive.readonly",
                "https://www.googleapis.com/auth/drive",
            )
        ):
            raise DriveAuthorizationError(
                "Please grant read-only Google Drive permission when choosing your Google account."
            )

        google_email = str(info_data.get("email") or "").strip().lower()
        if not google_email:
            uinfo_resp = await client.get(
                GOOGLE_USERINFO_URL,
                headers={"Authorization": f"Bearer {clean_token}"},
            )
            if uinfo_resp.status_code == 200:
                google_email = str((uinfo_resp.json() or {}).get("email") or "").strip().lower()

        raw_exp = info_data.get("expires_in") or expires_in or 3600
        try:
            ttl_sec = max(120, min(int(raw_exp), 7200))
        except Exception:
            ttl_sec = 3600

        exp_epoch = time.time() + max(60, ttl_sec - 30)
        _access_token_cache[str(user_id)] = (clean_token, exp_epoch)
        encrypted_session = encrypt_refresh_token(clean_token)
        return {
            "googleAccountEmail": google_email,
            "encryptedSessionToken": encrypted_session,
            "grantedScopes": granted_scopes or list(cfg.scopes),
            "expiresAt": datetime.fromtimestamp(exp_epoch, tz=timezone.utc),
        }
    finally:
        if owns_client:
            await client.aclose()


async def get_valid_user_drive_access_token(
    *,
    user_id: str,
    connection_repo: Any,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[str, dict[str, Any]]:
    """Return a valid short-lived Google Drive access token, refreshing safely if needed."""
    conn_doc = await connection_repo.get_by_user_id(user_id)
    if not conn_doc or (conn_doc.get("connectionStatus") or "").upper() != "CONNECTED":
        raise DriveAuthorizationError("Google Drive account is not connected.")

    cached = _access_token_cache.get(str(user_id))
    if cached and cached[1] > time.time() + 30:
        return cached[0], conn_doc

    auth_mode = (conn_doc.get("authMode") or "oauth_refresh").strip()
    encrypted_session = conn_doc.get("encryptedSessionToken")
    encrypted_refresh = conn_doc.get("encryptedRefreshToken")

    if auth_mode == "gis_token" or (encrypted_session and not encrypted_refresh):
        exp_raw = conn_doc.get("sessionExpiresAt")
        exp_dt = (
            exp_raw.replace(tzinfo=timezone.utc)
            if isinstance(exp_raw, datetime) and exp_raw.tzinfo is None
            else exp_raw
        )
        if encrypted_session and isinstance(exp_dt, datetime) and exp_dt.timestamp() > time.time() + 15:
            session_tok = decrypt_refresh_token(encrypted_session)
            _access_token_cache[str(user_id)] = (session_tok, exp_dt.timestamp())
            return session_tok, conn_doc
        _access_token_cache.pop(str(user_id), None)
        await connection_repo.update_status(user_id, status="EXPIRED", clear_token=True)
        raise DriveAuthorizationError(
            "Your Google Drive authorization expired. Click Connect Google Drive to select your Google account again."
        )

    if not encrypted_refresh:
        raise DriveAuthorizationError("Google Drive authorization missing. Please reconnect Google Drive.")

    cfg = get_drive_oauth_config()
    if not cfg.client_id or not cfg.client_secret:
        raise DriveConfigurationError("Google Drive OAuth credentials are not configured on the backend.")

    refresh_token = decrypt_refresh_token(encrypted_refresh)
    client, owns_client = _acquire_drive_stream_client(http_client)
    try:
        resp = await client.post(
            GOOGLE_OAUTH_TOKEN_URL,
            data={
                "client_id": cfg.client_id,
                "client_secret": cfg.client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
        )
        if resp.status_code != 200:
            err_json = _safe_json(resp)
            err_code = err_json.get("error") or ""
            if err_code in {"invalid_grant", "unauthorized_client"}:
                _access_token_cache.pop(str(user_id), None)
                await connection_repo.update_status(user_id, status="REVOKED", clear_token=True)
                raise DriveAuthorizationError(
                    "Your Google Drive access was revoked or expired. Please connect Google Drive again."
                )
            raise DriveUpstreamError("Unable to refresh Google Drive authorization right now.")

        payload = resp.json()
        access_token = (payload.get("access_token") or "").strip()
        if not access_token:
            raise DriveUpstreamError("Google token refresh did not return an access token.")
        expires_in = int(payload.get("expires_in") or 3600)
        _access_token_cache[str(user_id)] = (access_token, time.time() + max(60, expires_in - 60))
        return access_token, conn_doc
    finally:
        if owns_client:
            await client.aclose()


async def revoke_google_drive_connection(
    *,
    user_id: str,
    connection_repo: Any,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any] | None:
    """Revoke stored Google OAuth/session token remotely if possible and mark local connection disconnected."""
    conn_doc = await connection_repo.get_by_user_id(user_id)
    cached_entry = _access_token_cache.pop(str(user_id), None)

    token_to_revoke: str | None = None
    if conn_doc and conn_doc.get("encryptedRefreshToken"):
        try:
            token_to_revoke = decrypt_refresh_token(conn_doc["encryptedRefreshToken"])
        except Exception:
            token_to_revoke = None
    elif conn_doc and conn_doc.get("encryptedSessionToken"):
        try:
            token_to_revoke = decrypt_refresh_token(conn_doc["encryptedSessionToken"])
        except Exception:
            token_to_revoke = None
    elif cached_entry:
        token_to_revoke = cached_entry[0]

    if token_to_revoke:
        try:
            owns_client = http_client is None
            client = http_client or httpx.AsyncClient(timeout=15.0)
            try:
                await client.post(GOOGLE_OAUTH_REVOKE_URL, params={"token": token_to_revoke})
            finally:
                if owns_client:
                    await client.aclose()
        except Exception:
            # Always proceed with clearing local encrypted token on disconnect
            pass

    return await connection_repo.update_status(user_id, status="DISCONNECTED", clear_token=True)


def parse_drive_folder_input(url_or_id: str) -> tuple[str, str | None]:
    """Validate and extract (folder_id, optional_resource_key) from official Drive folder URLs or bare IDs."""
    raw = (url_or_id or "").strip()
    if not raw:
        raise DriveValidationError("Please provide a Google Drive folder URL or folder ID.")

    if DRIVE_ID_RE.match(raw):
        return raw, None

    try:
        parsed = urlparse(raw)
    except Exception as exc:
        raise DriveValidationError("Invalid Google Drive folder URL.") from exc

    if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").lower() not in {
        "drive.google.com",
        "docs.google.com",
    }:
        raise DriveValidationError(
            "Please paste an official Google Drive folder URL (https://drive.google.com/drive/folders/...)."
        )

    if "/file/" in parsed.path:
        raise DriveValidationError("You pasted a single file link. Please paste a Google Drive folder link.")

    qs = parse_qs(parsed.query)
    resource_key: str | None = None
    if qs.get("resourcekey"):
        rk = qs["resourcekey"][0].strip()
        if RESOURCE_KEY_RE.match(rk):
            resource_key = rk

    m_folder = re.search(r"/folders/([A-Za-z0-9_-]{8,128})", parsed.path)
    if m_folder:
        return m_folder.group(1), resource_key

    if qs.get("id"):
        fid = qs["id"][0].strip()
        if DRIVE_ID_RE.match(fid):
            return fid, resource_key

    raise DriveValidationError("Could not extract a valid Google Drive folder ID from the URL.")


def validate_drive_file_id(file_id_or_url: str) -> str:
    """Strictly validate a Google Drive file ID or extract it from a Drive file link."""
    raw = (file_id_or_url or "").strip()
    if not raw:
        raise DriveValidationError("Missing Google Drive file ID.")

    if DRIVE_ID_RE.match(raw):
        return raw

    try:
        parsed = urlparse(raw)
    except Exception as exc:
        raise DriveValidationError("Invalid Google Drive file identifier.") from exc

    if parsed.scheme in {"http", "https"} and (parsed.hostname or "").lower() in {
        "drive.google.com",
        "docs.google.com",
    }:
        m = re.search(r"/file/d/([A-Za-z0-9_-]{8,128})", parsed.path)
        if m:
            return m.group(1)
        qs = parse_qs(parsed.query)
        if qs.get("id") and DRIVE_ID_RE.match(qs["id"][0].strip()):
            return qs["id"][0].strip()

    raise DriveValidationError("Invalid Google Drive file ID format.")


def classify_drive_video_metadata(meta: dict[str, Any]) -> dict[str, Any]:
    """Inspect Drive API metadata to classify browser playability, resolution, duration, and adaptive manifests."""
    name = str(meta.get("name") or "")
    mime = str(meta.get("mimeType") or "").lower().strip()
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""

    if mime == "application/vnd.google-apps.folder":
        return {"isFolder": True, "isSupportedVideo": False}

    is_hls = mime in HLS_MANIFEST_MIME_TYPES or ext == "m3u8"
    is_dash = mime in DASH_MANIFEST_MIME_TYPES or ext == "mpd"
    # If filename carries a real extension, it MUST be a supported video/manifest extension
    # even when upstream mistakenly reports video/* or application/octet-stream.
    has_disallowed_ext = bool(ext and len(ext) <= 8 and ext.isalnum() and ext not in SUPPORTED_VIDEO_EXTENSIONS)
    is_supported = (not has_disallowed_ext) and (
        mime.startswith("video/") or is_hls or is_dash or ext in SUPPORTED_VIDEO_EXTENSIONS
    )

    media_meta = meta.get("videoMediaMetadata") or {}
    width = int(media_meta.get("width") or 0) or None
    height = int(media_meta.get("height") or 0) or None
    duration_millis = int(media_meta.get("durationMillis") or 0) or None
    resolution = f"{width}x{height}" if (width and height) else None

    playable_in_html5 = is_supported and (
        mime in HTML5_NATIVE_VIDEO_MIME_TYPES
        or ext in HTML5_SAFE_EXTENSIONS
        or is_hls
        or is_dash
    )

    compatibility_note: str | None = None
    if is_hls:
        recommendation = "adaptive_hls"
    elif is_dash:
        recommendation = "adaptive_dash"
    elif ext in NON_HTML5_FALLBACK_EXTENSIONS or (
        mime and not playable_in_html5 and mime.startswith("video/")
    ):
        playable_in_html5 = False
        recommendation = "drive_preview_fallback"
        compatibility_note = (
            f"Format '{ext or mime}' is often unsupported for direct HTML5 playback; "
            "Google Drive preview fallback is available if direct playback fails."
        )
    else:
        recommendation = "backend_range_stream"

    return {
        "isFolder": False,
        "isSupportedVideo": is_supported,
        "playableInHtml5": playable_in_html5,
        "isAdaptiveManifest": is_hls or is_dash,
        "adaptiveManifestType": "hls" if is_hls else "dash" if is_dash else None,
        "width": width,
        "height": height,
        "durationMillis": duration_millis,
        "durationSeconds": round(duration_millis / 1000.0, 2) if duration_millis else None,
        "resolution": resolution,
        "playbackRecommendation": recommendation,
        "compatibilityNote": compatibility_note,
    }


def _safe_json(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _raise_for_drive_api_error(resp: httpx.Response, *, context: str = "resource", anonymous: bool = False) -> None:
    status = resp.status_code
    payload = _safe_json(resp)
    err_obj = payload.get("error") if isinstance(payload.get("error"), dict) else {}
    errors_list = err_obj.get("errors") if isinstance(err_obj.get("errors"), list) else []
    reason = str(errors_list[0].get("reason") or "") if errors_list and isinstance(errors_list[0], dict) else ""

    if status == 401:
        raise DriveAuthorizationError("Google Drive authorization expired or invalid. Please reconnect Google Drive.")
    if status == 429 or (status == 403 and reason in {"rateLimitExceeded", "userRateLimitExceeded", "quotaExceeded", "downloadQuotaExceeded"}):
        raise DriveRateLimitError(
            "Google Drive API rate or download quota exceeded for this file. Please try again later."
        )
    if status == 403:
        if anonymous:
            raise DriveAccessDeniedError(
                f"Unable to access this Google Drive {context} without signing in. Connect your Google Drive account or set sharing to 'Anyone with the link can view'."
            )
        raise DriveAccessDeniedError(f"You do not have Google Drive permission to access this {context}.")
    if status == 404:
        if anonymous:
            raise DriveNotFoundError(
                f"This Google Drive {context} was not found or is private. Connect your Google account or verify sharing permissions."
            )
        raise DriveNotFoundError(f"Google Drive {context} not found.")
    if status >= 500:
        raise DriveUpstreamError(f"Google Drive returned a temporary server error ({status}).")
    raise DriveUpstreamError(f"Google Drive API request failed ({status}).")


async def _drive_get_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str],
    params: dict[str, Any] | None = None,
    context: str = "resource",
    anonymous: bool = False,
) -> httpx.Response:
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            resp = await client.get(url, headers=headers, params=params)
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
            if attempt < 2:
                await asyncio.sleep(0.25 * (attempt + 1))
                continue
            raise DriveUpstreamError("Network interruption while contacting Google Drive.") from exc

        if resp.status_code in {429, 500, 502, 503, 504} and attempt < 2:
            # Wait briefly unless clearly a permanent downloadQuotaExceeded error
            payload = _safe_json(resp)
            err_list = (payload.get("error") or {}).get("errors") or []
            reason = str(err_list[0].get("reason") or "") if err_list and isinstance(err_list[0], dict) else ""
            if reason == "downloadQuotaExceeded":
                _raise_for_drive_api_error(resp, context=context, anonymous=anonymous)
            await asyncio.sleep(0.25 * (attempt + 1))
            continue

        if resp.status_code >= 400:
            _raise_for_drive_api_error(resp, context=context, anonymous=anonymous)
        return resp

    raise DriveUpstreamError("Unable to reach Google Drive.") from last_exc


def _build_drive_headers_and_params(
    *,
    access_token: str | None = None,
    api_key: str | None = None,
    resource_key: str | None = None,
    folder_id: str | None = None,
) -> tuple[dict[str, str], dict[str, Any], bool]:
    headers: dict[str, str] = {}
    params: dict[str, Any] = {}
    anonymous = access_token is None

    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"
    elif api_key:
        params["key"] = api_key
    else:
        raise DriveAuthorizationError(
            "Connect your Google Drive account or configure GOOGLE_DRIVE_API_KEY for public Google Drive folder lookups."
        )

    if resource_key and folder_id:
        headers["X-Goog-Drive-Resource-Keys"] = f"{folder_id}/{resource_key}"
    return headers, params, anonymous


async def list_drive_folder_videos(
    *,
    folder_id: str,
    user_rate_key: str,
    access_token: str | None = None,
    api_key: str | None = None,
    resource_key: str | None = None,
    search: str | None = None,
    sort_by: str = "name",
    sort_dir: str = "asc",
    page_token: str | None = None,
    page_size: int = 50,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """List folders and supported video files inside a Google Drive folder using official API v3 (or public share fallback)."""
    _enforce_user_rate_limit(user_rate_key)
    clean_folder_id = parse_drive_folder_input(folder_id)[0]
    if not access_token and not api_key:
        return await _list_public_drive_folder_web(
            folder_id=clean_folder_id,
            resource_key=resource_key,
            search=search,
            sort_by=sort_by,
            sort_dir=sort_dir,
            http_client=http_client,
        )
    headers, base_params, anonymous = _build_drive_headers_and_params(
        access_token=access_token,
        api_key=api_key,
        resource_key=resource_key,
        folder_id=clean_folder_id,
    )

    norm_sort_by = sort_by if sort_by in {"name", "size", "modifiedTime"} else "name"
    order_field = "quotaBytesUsed" if norm_sort_by == "size" else norm_sort_by
    order_clause = f"{order_field} desc" if sort_dir.lower() == "desc" else order_field

    safe_size = max(1, min(int(page_size or 50), 100))
    q_parts = [f"'{clean_folder_id}' in parents", "trashed = false"]
    clean_search = (search or "").strip()
    if clean_search:
        escaped = clean_search.replace("\\", "\\\\").replace("'", "\\'")
        q_parts.append(f"name contains '{escaped}'")

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)
    try:
        folder_params = {
            **base_params,
            "fields": "id,name,mimeType,driveId,shared,capabilities(canListChildren)",
            "supportsAllDrives": "true",
            "includeItemsFromAllDrives": "true",
        }
        folder_resp = await _drive_get_with_retry(
            client,
            f"{GOOGLE_DRIVE_API_BASE}/files/{clean_folder_id}",
            headers=headers,
            params=folder_params,
            context="folder",
            anonymous=anonymous,
        )
        folder_meta = folder_resp.json()
        if folder_meta.get("mimeType") != "application/vnd.google-apps.folder":
            raise DriveValidationError("The provided Google Drive link does not point to a folder.")

        list_params: dict[str, Any] = {
            **base_params,
            "q": " and ".join(q_parts),
            "fields": (
                "nextPageToken,"
                "files(id,name,mimeType,size,modifiedTime,thumbnailLink,parents,shared,driveId,"
                "videoMediaMetadata(width,height,durationMillis),capabilities(canDownload))"
            ),
            "pageSize": safe_size,
            "orderBy": order_clause,
            "supportsAllDrives": "true",
            "includeItemsFromAllDrives": "true",
        }
        if page_token:
            list_params["pageToken"] = page_token

        files_resp = await _drive_get_with_retry(
            client,
            f"{GOOGLE_DRIVE_API_BASE}/files",
            headers=headers,
            params=list_params,
            context="folder",
            anonymous=anonymous,
        )
        raw_payload = files_resp.json()
        raw_items = list(raw_payload.get("files") or [])

        folders: list[dict[str, Any]] = []
        videos: list[dict[str, Any]] = []
        skipped_unsupported = 0

        for item in raw_items:
            info = classify_drive_video_metadata(item)
            if info.get("isFolder"):
                folders.append(
                    {
                        "folderId": item["id"],
                        "name": item.get("name") or "Untitled Folder",
                        "modifiedTime": item.get("modifiedTime"),
                        "isSharedDrive": bool(item.get("driveId")),
                    }
                )
            elif info.get("isSupportedVideo"):
                videos.append(
                    {
                        "fileId": item["id"],
                        "fileName": item.get("name") or "Untitled Video",
                        "mimeType": item.get("mimeType") or "video/mp4",
                        "fileSize": int(item.get("size") or 0),
                        "modifiedTime": item.get("modifiedTime"),
                        "thumbnail": item.get("thumbnailLink"),
                        "parentFolderId": (item.get("parents") or [clean_folder_id])[0],
                        "durationMillis": info.get("durationMillis"),
                        "durationSeconds": info.get("durationSeconds"),
                        "width": info.get("width"),
                        "height": info.get("height"),
                        "resolution": info.get("resolution"),
                        "playableInHtml5": bool(info.get("playableInHtml5")),
                        "isAdaptiveManifest": bool(info.get("isAdaptiveManifest")),
                        "adaptiveManifestType": info.get("adaptiveManifestType"),
                        "playbackRecommendation": info.get("playbackRecommendation"),
                        "compatibilityNote": info.get("compatibilityNote"),
                        "canDownload": bool((item.get("capabilities") or {}).get("canDownload", True)),
                    }
                )
            else:
                skipped_unsupported += 1

        return {
            "folderId": folder_meta["id"],
            "folderName": folder_meta.get("name") or "Google Drive Folder",
            "isSharedDrive": bool(folder_meta.get("driveId")),
            "folders": folders,
            "videos": videos,
            "videoCount": len(videos),
            "skippedUnsupportedCount": skipped_unsupported,
            "nextPageToken": raw_payload.get("nextPageToken"),
            "connectionMode": "public_api" if anonymous else "oauth",
        }
    finally:
        if owns_client:
            await client.aclose()


async def _probe_drive_file_playback_impl(
    *,
    clean_file_id: str,
    access_token: str | None = None,
    api_key: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    if not access_token and not api_key:
        return await _probe_public_drive_file_web(
            file_id=clean_file_id,
            http_client=http_client,
        )
    headers, base_params, anonymous = _build_drive_headers_and_params(
        access_token=access_token,
        api_key=api_key,
    )

    client, owns_client = _acquire_drive_stream_client(http_client)
    try:
        meta_params = {
            **base_params,
            "fields": (
                "id,name,mimeType,size,modifiedTime,thumbnailLink,parents,shared,trashed,"
                "capabilities(canDownload),videoMediaMetadata(width,height,durationMillis),"
                "permissions(type,role)"
            ),
            "supportsAllDrives": "true",
            "includeItemsFromAllDrives": "true",
        }
        meta_resp = await _drive_get_with_retry(
            client,
            f"{GOOGLE_DRIVE_API_BASE}/files/{clean_file_id}",
            headers=headers,
            params=meta_params,
            context="file",
            anonymous=anonymous,
        )
        meta = meta_resp.json()
        if meta.get("trashed"):
            raise DriveNotFoundError("This Google Drive video has been moved to trash.")

        classified = classify_drive_video_metadata(meta)
        if not classified.get("isSupportedVideo"):
            raise DriveValidationError("Video format unsupported.")

        file_size = int(meta.get("size") or 0)
        can_download = bool((meta.get("capabilities") or {}).get("canDownload", True))
        if not can_download:
            raise DriveAccessDeniedError("The owner disabled downloading/streaming for this Google Drive video.")

        perms = meta.get("permissions") or []
        is_public_access = anonymous or any(
            isinstance(p, dict) and p.get("type") in {"anyone", "domain"}
            for p in perms
        )

        # Lightweight Range probe (bytes=0-1023 only, streamed and immediately closed!)
        supports_range = False
        probe_content_type = meta.get("mimeType") or "video/mp4"
        media_url = f"{GOOGLE_DRIVE_API_BASE}/files/{clean_file_id}"
        probe_params = {**base_params, "alt": "media", "supportsAllDrives": "true"}
        probe_headers = {**headers, "Range": "bytes=0-1023"}

        async with client.stream("GET", media_url, headers=probe_headers, params=probe_params) as probe_resp:
            if probe_resp.status_code >= 400:
                await probe_resp.aread()
                _raise_for_drive_api_error(probe_resp, context="file", anonymous=anonymous)
            supports_range = probe_resp.status_code == 206 or (
                "bytes" in (probe_resp.headers.get("accept-ranges") or "").lower()
            )
            upstream_ct = probe_resp.headers.get("content-type")
            if upstream_ct and "text/html" not in upstream_ct.lower():
                probe_content_type = upstream_ct.split(";")[0].strip()
            cr = probe_resp.headers.get("content-range") or ""
            m_total = re.search(r"/(\d+)$", cr)
            if m_total:
                file_size = int(m_total.group(1))
            elif probe_resp.headers.get("content-length") and file_size == 0 and probe_resp.status_code == 200:
                file_size = int(probe_resp.headers["content-length"])

        playback_method = classified["playbackRecommendation"]
        if playback_method not in {"adaptive_hls", "adaptive_dash", "drive_preview_fallback"}:
            playback_method = "backend_range_stream"

        preview_url = f"https://drive.google.com/file/d/{clean_file_id}/preview"
        qualities: list[dict[str, Any]] = []
        if not classified["isAdaptiveManifest"]:
            label = (
                f"Original ({classified['height']}p)"
                if classified.get("height")
                else "Original"
            )
            qualities.append(
                {
                    "id": "original",
                    "label": label,
                    "height": classified.get("height"),
                    "width": classified.get("width"),
                    "isOriginal": True,
                }
            )

        return {
            "fileId": clean_file_id,
            "fileName": meta.get("name") or "Google Drive Video",
            "mimeType": probe_content_type or meta.get("mimeType") or "video/mp4",
            "fileSize": file_size,
            "modifiedTime": meta.get("modifiedTime"),
            "thumbnail": meta.get("thumbnailLink"),
            "parentFolderId": (meta.get("parents") or [None])[0],
            "durationMillis": classified.get("durationMillis"),
            "durationSeconds": classified.get("durationSeconds") or 0.0,
            "width": classified.get("width"),
            "height": classified.get("height"),
            "resolution": classified.get("resolution"),
            "playableInHtml5": bool(classified.get("playableInHtml5")),
            "isAdaptiveManifest": bool(classified.get("isAdaptiveManifest")),
            "adaptiveManifestType": classified.get("adaptiveManifestType"),
            "supportsRange": supports_range,
            "isPublicAccess": is_public_access,
            "playbackMethod": playback_method,
            "compatibilityNote": classified.get("compatibilityNote"),
            "previewUrl": preview_url,
            "qualities": qualities,
            "connectionMode": "public_api" if anonymous else "oauth",
        }
    finally:
        if owns_client:
            await client.aclose()


async def probe_drive_file_playback(
    *,
    file_id: str,
    user_rate_key: str,
    access_token: str | None = None,
    api_key: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Fetch official metadata and run a single-flight 1 KB Range probe (deduplicates concurrent probes)."""
    _enforce_user_rate_limit(user_rate_key)
    clean_file_id = validate_drive_file_id(file_id)

    if http_client is not None:
        playback_metrics.record_probe(coalesced=False)
        return await _probe_drive_file_playback_impl(
            clean_file_id=clean_file_id,
            access_token=access_token,
            api_key=api_key,
            http_client=http_client,
        )

    cached_entry = _public_probe_cache.get(clean_file_id)
    if cached_entry is not None:
        cached_meta, cached_expires_at = cached_entry
        if time.monotonic() < cached_expires_at:
            playback_metrics.record_probe(coalesced=True)
            copied = dict(cached_meta)
            copied["connectionMode"] = (
                "oauth"
                if access_token
                else ("public_api" if api_key else "public_web")
            )
            return copied
        _public_probe_cache.pop(clean_file_id, None)

    scope_key = f"oauth:{user_rate_key}" if access_token else ("public_api" if api_key else "public_web")
    flight_key = (scope_key, clean_file_id)
    existing_future = _inflight_probes.get(flight_key)
    if existing_future is not None and not existing_future.done():
        playback_metrics.record_probe(coalesced=True)
        return dict(await asyncio.shield(existing_future))

    playback_metrics.record_probe(coalesced=False)
    loop = asyncio.get_running_loop()
    future: asyncio.Future[dict[str, Any]] = loop.create_future()
    _inflight_probes[flight_key] = future
    try:
        result = await _probe_drive_file_playback_impl(
            clean_file_id=clean_file_id,
            access_token=access_token,
            api_key=api_key,
            http_client=None,
        )
        if result.get("isPublicAccess"):
            _public_probe_cache[clean_file_id] = (
                dict(result),
                time.monotonic() + _PUBLIC_PROBE_CACHE_TTL_SECONDS,
            )
        if not future.done():
            future.set_result(result)
        return dict(result)
    except Exception as exc:
        if not future.done():
            future.set_exception(exc)
            # Mark exception retrieved so failed unawaited single-flight probes do not spam asyncio logs.
            future.exception()
        raise
    finally:
        if _inflight_probes.get(flight_key) is future:
            _inflight_probes.pop(flight_key, None)


def parse_and_validate_http_range(range_header: str | None, total_size: int) -> tuple[int, int] | None:
    """Parse HTTP Range header safely without downloading full content."""
    if not range_header:
        return None
    raw = range_header.strip()
    if not raw.lower().startswith("bytes="):
        raise DriveValidationError("Only byte Range requests are supported.")
    spec = raw[6:].split(",", 1)[0].strip()
    if "-" not in spec:
        raise DriveValidationError("Malformed byte Range header.")
    start_s, end_s = spec.split("-", 1)
    start_s = start_s.strip()
    end_s = end_s.strip()

    if total_size > 0:
        if start_s == "":
            # Suffix range: bytes=-N
            suffix_len = int(end_s)
            if suffix_len <= 0:
                raise DriveValidationError("Invalid suffix Range.")
            start = max(0, total_size - suffix_len)
            end = total_size - 1
            return start, end
        start = int(start_s)
        if end_s:
            end = int(end_s)
        else:
            # Cap open-ended HTML5 <video> requests (Range: bytes=start-) to bounded slices:
            # 4 MiB at offset 0 covers larger MP4 moov atoms in one round-trip, while keeping
            # seek offsets compact at 1.5 MiB for responsive scrubbing and low memory overhead.
            slice_bytes = _INITIAL_OPEN_RANGE_SLICE_BYTES if start == 0 else _OPEN_RANGE_SLICE_BYTES
            end = min(total_size - 1, start + slice_bytes - 1)
        if start < 0 or start >= total_size or end < start:
            raise DriveValidationError("Requested byte range is outside file bounds.")
        end = min(end, total_size - 1)
        return start, end

    start = int(start_s) if start_s else 0
    slice_bytes = _INITIAL_OPEN_RANGE_SLICE_BYTES if start == 0 else _OPEN_RANGE_SLICE_BYTES
    end = int(end_s) if end_s else (start + slice_bytes - 1)
    if start < 0 or end < start:
        raise DriveValidationError("Requested byte range is invalid.")
    return start, end


async def fetch_drive_small_text(
    *,
    file_id: str,
    access_token: str | None = None,
    api_key: str | None = None,
    max_bytes: int = 1024 * 1024,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[str, str]:
    """Fetch a small manifest file (.m3u8 / .mpd) up to max_bytes strictly."""
    clean_file_id = validate_drive_file_id(file_id)
    if not access_token and not api_key:
        return await _fetch_public_drive_small_text_web(
            file_id=clean_file_id,
            max_bytes=max_bytes,
            http_client=http_client,
        )
    headers, base_params, anonymous = _build_drive_headers_and_params(
        access_token=access_token,
        api_key=api_key,
    )
    client, owns_client = _acquire_drive_stream_client(http_client)
    try:
        url = f"{GOOGLE_DRIVE_API_BASE}/files/{clean_file_id}"
        params = {**base_params, "alt": "media", "supportsAllDrives": "true"}
        resp = await _drive_get_with_retry(
            client,
            url,
            headers={**headers, "Range": f"bytes=0-{max_bytes - 1}"},
            params=params,
            context="manifest",
            anonymous=anonymous,
        )
        ct = resp.headers.get("content-type") or "application/octet-stream"
        return resp.text, ct
    finally:
        if owns_client:
            await client.aclose()


def parse_hls_master_variants(manifest_text: str) -> list[dict[str, Any]]:
    """Extract real resolution & bandwidth levels from an HLS master playlist."""
    lines = [ln.strip() for ln in (manifest_text or "").splitlines() if ln.strip()]
    variants: list[dict[str, Any]] = []
    pending_inf: dict[str, Any] | None = None

    for ln in lines:
        if ln.startswith("#EXT-X-STREAM-INF:"):
            attrs_raw = ln.split(":", 1)[1]
            bw_match = re.search(r"BANDWIDTH=(\d+)", attrs_raw)
            res_match = re.search(r"RESOLUTION=(\d+)x(\d+)", attrs_raw)
            bandwidth = int(bw_match.group(1)) if bw_match else None
            width = int(res_match.group(1)) if res_match else None
            height = int(res_match.group(2)) if res_match else None
            pending_inf = {
                "bandwidth": bandwidth,
                "width": width,
                "height": height,
                "label": f"{height}p" if height else (f"{round((bandwidth or 0)/1000)} kbps" if bandwidth else "Stream"),
            }
        elif not ln.startswith("#") and pending_inf is not None:
            variants.append({**pending_inf, "uri": ln, "id": f"hls-{len(variants)}"})
            pending_inf = None

    variants.sort(key=lambda v: (v.get("height") or 0, v.get("bandwidth") or 0))
    return variants


async def _empty_byte_iterator() -> AsyncIterator[bytes]:
    if False:
        yield b""


async def stream_drive_file_range(
    *,
    file_id: str,
    access_token: str | None = None,
    api_key: str | None = None,
    range_header: str | None = None,
    chunk_size: int = _STREAM_CHUNK_BYTES,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[int, dict[str, str], AsyncIterator[bytes]]:
    """
    Open a true chunked streaming HTTP response from Drive API v3 without buffering the full file in RAM/disk.
    Returns (status_code, response_headers, async_byte_iterator).
    """
    clean_file_id = validate_drive_file_id(file_id)
    if not access_token and not api_key:
        return await _stream_public_drive_file_web_range(
            file_id=clean_file_id,
            range_header=range_header,
            chunk_size=chunk_size,
            http_client=http_client,
        )
    headers, base_params, anonymous = _build_drive_headers_and_params(
        access_token=access_token,
        api_key=api_key,
    )
    req_headers = dict(headers)
    if range_header:
        req_headers["Range"] = range_header

    url = f"{GOOGLE_DRIVE_API_BASE}/files/{clean_file_id}"
    params = {**base_params, "alt": "media", "supportsAllDrives": "true"}

    client, owns_client = _acquire_drive_stream_client(http_client)
    open_t0 = time.monotonic()

    stream_ctx = client.stream("GET", url, headers=req_headers, params=params)
    try:
        upstream_resp = await stream_ctx.__aenter__()
    except Exception as exc:
        if owns_client:
            await client.aclose()
        playback_metrics.record_range_response(
            status_code=502,
            had_range_header=bool(range_header),
            open_latency_ms=(time.monotonic() - open_t0) * 1000.0,
            errored=True,
        )
        raise DriveUpstreamError("Unable to open Google Drive media stream.") from exc

    open_ms = (time.monotonic() - open_t0) * 1000.0

    if upstream_resp.status_code == 416:
        try:
            await upstream_resp.aread()
            err_416_headers: dict[str, str] = {
                "Accept-Ranges": "bytes",
                "Cache-Control": "no-store, private",
                "X-Content-Type-Options": "nosniff",
            }
            cr_416 = upstream_resp.headers.get("content-range")
            if cr_416:
                err_416_headers["Content-Range"] = cr_416
        finally:
            await stream_ctx.__aexit__(None, None, None)
            if owns_client:
                await client.aclose()
        playback_metrics.record_range_response(
            status_code=416,
            had_range_header=bool(range_header),
            open_latency_ms=open_ms,
        )
        return 416, err_416_headers, _empty_byte_iterator()

    if upstream_resp.status_code >= 400:
        try:
            await upstream_resp.aread()
            playback_metrics.record_range_response(
                status_code=upstream_resp.status_code,
                had_range_header=bool(range_header),
                open_latency_ms=open_ms,
                errored=True,
            )
            _raise_for_drive_api_error(upstream_resp, context="file", anonymous=anonymous)
        finally:
            await stream_ctx.__aexit__(None, None, None)
            if owns_client:
                await client.aclose()

    status_code = 206 if upstream_resp.status_code == 206 else 200
    accept_ranges = "bytes"
    if range_header and status_code == 200:
        # Upstream ignored the Range request and returned full 200 content
        accept_ranges = "none"

    out_headers: dict[str, str] = {
        "Accept-Ranges": accept_ranges,
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
    }
    ct = (upstream_resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    if "text/html" in ct:
        await stream_ctx.__aexit__(None, None, None)
        if owns_client:
            await client.aclose()
        playback_metrics.record_range_response(
            status_code=502,
            had_range_header=bool(range_header),
            open_latency_ms=open_ms,
            errored=True,
        )
        raise DriveUpstreamError("Google Drive returned an HTML page instead of a playable video stream.")
    out_headers["Content-Type"] = ct if ct else "application/octet-stream"
    for hdr in ("Content-Length", "Content-Range"):
        val = upstream_resp.headers.get(hdr)
        if val:
            out_headers[hdr] = val

    playback_metrics.record_range_response(
        status_code=status_code,
        had_range_header=bool(range_header),
        open_latency_ms=open_ms,
    )

    async def _chunk_iterator() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream_resp.aiter_bytes(chunk_size=chunk_size):
                if chunk:
                    yield chunk
        except (asyncio.CancelledError, GeneratorExit):
            raise
        except httpx.HTTPError:
            # Cleanly terminate truncated mid-stream transfer so pooled keepalive connection resets safely
            return
        finally:
            await stream_ctx.__aexit__(None, None, None)
            if owns_client:
                await client.aclose()

    return status_code, out_headers, _chunk_iterator()


# Signed HttpOnly playback-cookie helper (prevents exposing JWTs or OAuth tokens in <video src> URLs)
def sign_playback_cookie_token(*, session_id: str, user_id: str, expires_epoch: int) -> str:
    payload = f"{session_id}:{user_id}:{expires_epoch}"
    mac = hmac.new(_state_signing_secret(), payload.encode("utf-8"), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("utf-8")
    return f"{session_id}.{user_id}.{expires_epoch}.{sig}"


def verify_playback_cookie_token(cookie_value: str | None, *, expected_session_id: str) -> str | None:
    """Verify HttpOnly playback cookie and return bound user_id if valid, else None."""
    if not cookie_value:
        return None
    parts = cookie_value.strip().split(".")
    if len(parts) != 4:
        return None
    sid, uid, exp_str, sig = parts
    if sid != expected_session_id:
        return None
    try:
        exp_epoch = int(exp_str)
    except ValueError:
        return None
    if exp_epoch <= int(time.time()):
        return None
    expected_token = sign_playback_cookie_token(session_id=sid, user_id=uid, expires_epoch=exp_epoch)
    expected_sig = expected_token.split(".")[-1]
    if not hmac.compare_digest(sig, expected_sig):
        return None
    return uid


def sign_playback_stream_grant(*, session_id: str, owner_user_id: str, expires_epoch: int) -> str:
    """Create a short-lived, single-session HMAC grant (contains no JWT, user ID, or OAuth secret)."""
    payload = f"pb-grant:{session_id}:{owner_user_id}:{expires_epoch}"
    mac = hmac.new(_state_signing_secret(), payload.encode("utf-8"), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("utf-8")
    return f"{expires_epoch}.{sig}"


def verify_playback_stream_grant(
    grant_value: str | None,
    *,
    expected_session_id: str,
    expected_owner_user_id: str,
) -> bool:
    """Verify an opaque playback stream grant for a specific session and owner."""
    if not grant_value or not expected_session_id or not expected_owner_user_id:
        return False
    parts = grant_value.strip().split(".")
    if len(parts) != 2:
        return False
    exp_str, sig = parts
    try:
        exp_epoch = int(exp_str)
    except ValueError:
        return False
    if exp_epoch <= int(time.time()):
        return False
    expected_grant = sign_playback_stream_grant(
        session_id=expected_session_id,
        owner_user_id=expected_owner_user_id,
        expires_epoch=exp_epoch,
    )
    expected_sig = expected_grant.split(".")[-1]
    return hmac.compare_digest(sig, expected_sig)


# ---------------------------------------------------------------------------
# Public Shared ("Anyone with the link") Fallback (used only when neither
# OAuth access_token nor GOOGLE_DRIVE_API_KEY is configured)
# ---------------------------------------------------------------------------

_PUBLIC_WEB_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}

_EXT_MIME_MAP = {
    "mp4": "video/mp4",
    "m4v": "video/x-m4v",
    "webm": "video/webm",
    "ogv": "application/ogg",
    "mov": "video/quicktime",
    "mkv": "video/x-matroska",
    "avi": "video/x-msvideo",
    "wmv": "video/x-ms-wmv",
    "flv": "video/x-flv",
    "mpg": "video/mpeg",
    "mpeg": "video/mpeg",
    "3gp": "video/3gpp",
    "ts": "video/mp2t",
    "m2ts": "video/mp2t",
    "m3u8": "application/vnd.apple.mpegurl",
    "mpd": "application/dash+xml",
}


def _guess_video_mime_from_name(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return _EXT_MIME_MAP.get(ext, "application/octet-stream")


_NON_VIDEO_MAGIC_PREFIXES = (
    b"PK\x03\x04",      # ZIP / DOCX / XLSX / PPTX
    b"PK\x05\x06",
    b"%PDF-",           # PDF
    b"{\\rtf",          # RTF
    b"MZ",              # Windows PE executable
    b"\x7fELF",         # Linux ELF binary
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",    # JPEG
    b"GIF87a",
    b"GIF89a",
)


def has_disallowed_non_video_signature(sample_bytes: bytes) -> bool:
    """Detect clearly non-video containers (DOCX/ZIP/PDF/HTML/SVG/images/executables)."""
    if not sample_bytes:
        return False
    if sample_bytes.startswith(_NON_VIDEO_MAGIC_PREFIXES):
        return True
    head = sample_bytes[:256].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<svg", b"<?xml")) and b"<mpd" not in head:
        return True
    return False


async def fetch_drive_thumbnail(
    *,
    file_id: str,
    access_token: str | None = None,
    api_key: str | None = None,
    size: str = "w640",
    max_bytes: int = 2 * 1024 * 1024,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[str, bytes]:
    """Fetch a Google Drive thumbnail safely (image/* only, bounded size)."""
    clean_file_id = validate_drive_file_id(file_id)
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=15.0, follow_redirects=True)
    try:
        target_url = f"https://drive.google.com/thumbnail?id={clean_file_id}&sz={size}"
        req_headers = dict(_PUBLIC_WEB_HEADERS)
        if access_token:
            meta_headers, meta_params, anonymous = _build_drive_headers_and_params(
                access_token=access_token,
                api_key=api_key,
            )
            meta_resp = await _drive_get_with_retry(
                client,
                f"{GOOGLE_DRIVE_API_BASE}/files/{clean_file_id}",
                headers=meta_headers,
                params={**meta_params, "fields": "thumbnailLink", "supportsAllDrives": "true"},
                context="thumbnail",
                anonymous=anonymous,
            )
            thumb_link = (meta_resp.json() or {}).get("thumbnailLink")
            if isinstance(thumb_link, str) and thumb_link.startswith("https://"):
                target_url = thumb_link
                req_headers["Authorization"] = f"Bearer {access_token}"
        elif api_key:
            meta_headers, meta_params, anonymous = _build_drive_headers_and_params(
                access_token=None,
                api_key=api_key,
            )
            meta_resp = await _drive_get_with_retry(
                client,
                f"{GOOGLE_DRIVE_API_BASE}/files/{clean_file_id}",
                headers=meta_headers,
                params={**meta_params, "fields": "thumbnailLink", "supportsAllDrives": "true"},
                context="thumbnail",
                anonymous=anonymous,
            )
            thumb_link = (meta_resp.json() or {}).get("thumbnailLink")
            if isinstance(thumb_link, str) and thumb_link.startswith("https://"):
                target_url = thumb_link

        async with client.stream("GET", target_url, headers=req_headers, follow_redirects=True) as resp:
            if resp.status_code >= 400:
                await resp.aread()
                raise DriveNotFoundError("Google Drive thumbnail unavailable.")
            ct = (resp.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
            if not ct.startswith("image/"):
                await resp.aread()
                raise DriveNotFoundError("Google Drive did not return an image thumbnail.")
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes(chunk_size=65536):
                total += len(chunk)
                if total > max_bytes:
                    raise DriveValidationError("Thumbnail exceeds maximum allowed size.")
                chunks.append(chunk)
            data = b"".join(chunks)
            if not data:
                raise DriveNotFoundError("Empty thumbnail image.")
            return ct, data
    finally:
        if owns_client:
            await client.aclose()


def _extract_filename_from_disposition(header_val: str | None) -> str | None:
    if not header_val:
        return None
    m_star = re.search(r"filename\*=UTF-8''([^;\r\n]+)", header_val, re.IGNORECASE)
    if m_star:
        try:
            return urllib.parse.unquote(m_star.group(1)).strip(' "\'')
        except Exception:
            pass
    m_plain = re.search(r'filename="?([^";\r\n]+)"?', header_val, re.IGNORECASE)
    if m_plain:
        return m_plain.group(1).strip(' "\'')
    return None


def _check_public_web_response(
    status_code: int,
    url_str: str,
    body_text: str,
    *,
    context: str,
) -> None:
    url_lower = (url_str or "").lower()
    text_lower = (body_text or "").lower()

    # Never solve, bypass, or wait out CAPTCHA / automated-traffic challenges
    if (
        "/sorry/" in url_lower
        or "g-recaptcha" in text_lower
        or "hcaptcha" in text_lower
        or "unusual traffic from your computer network" in text_lower
    ):
        raise DriveUpstreamError(
            "Google blocked anonymous public access with a verification check. Connect your Google account or configure GOOGLE_DRIVE_API_KEY."
        )

    if (
        status_code == 429
        or "too many users have viewed or downloaded this file" in text_lower
        or "download quota exceeded" in text_lower
    ):
        raise DriveRateLimitError(
            "Google Drive download quota exceeded for this shared file. Connect your Google account or try again later."
        )

    if (
        status_code in {401, 403}
        or "accounts.google.com/servicelogin" in url_lower
        or "accounts.google.com/v3/signin" in url_lower
        or any(
            marker in text_lower
            for marker in (
                "you need permission",
                "request access",
                "to view this page, you need to sign in",
            )
        )
    ):
        raise DriveAccessDeniedError(
            f"This Google Drive {context} is private or requires sign-in. Set sharing to 'Anyone with the link can view' or connect your Google account."
        )

    if status_code == 404:
        raise DriveNotFoundError(f"Google Drive {context} not found.")

    if status_code >= 400:
        raise DriveUpstreamError(f"Google Drive returned HTTP {status_code} while reading public {context}.")


def _parse_public_folder_entries(folder_id: str, html_text: str) -> tuple[str | None, list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse subfolder and supported video items from public Google Drive folder HTML."""
    folder_name: str | None = None
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    if title_m:
        cleaned = re.sub(r"\s*-\s*Google\s+Drive\s*$", "", html_lib.unescape(title_m.group(1)).strip(), flags=re.IGNORECASE)
        if cleaned and "google drive" not in cleaned.lower():
            folder_name = cleaned

    folders: list[dict[str, Any]] = []
    videos: list[dict[str, Any]] = []
    seen_ids: set[str] = {folder_id}

    # Strategy 1: embeddedfolderview `.flip-entry` blocks (distinguishes subfolders cleanly; ignore flip-entry-title)
    entry_blocks = re.split(r'(?=<div[^>]+class="[^"]*\bflip-entry\b(?!-)[^"]*")', html_text)
    for block in entry_blocks:
        id_m = re.search(r'id="entry-([A-Za-z0-9_-]{8,128})"', block)
        title_entry_m = re.search(r'class="flip-entry-title"[^>]*>(.*?)</div>', block, re.DOTALL)
        if not id_m or not title_entry_m:
            continue
        item_id = id_m.group(1)
        if item_id in seen_ids:
            continue
        item_name = html_lib.unescape(re.sub(r"<[^>]+>", "", title_entry_m.group(1))).strip()
        if not item_name:
            continue
        alt_m = re.search(r'alt="([^"]*)"', block)
        is_subfolder = "/folders/" in block or "folder" in (alt_m.group(1) if alt_m else "").lower()
        if is_subfolder:
            seen_ids.add(item_id)
            folders.append({"folderId": item_id, "name": item_name, "modifiedTime": None, "isSharedDrive": False})
            continue
        mime = _guess_video_mime_from_name(item_name)
        info = classify_drive_video_metadata({"name": item_name, "mimeType": mime})
        if info.get("isSupportedVideo"):
            seen_ids.add(item_id)
            videos.append(
                {
                    "fileId": item_id,
                    "fileName": item_name,
                    "mimeType": mime,
                    "fileSize": 0,
                    "modifiedTime": None,
                    "thumbnail": f"https://drive.google.com/thumbnail?id={item_id}&sz=w480",
                    "parentFolderId": folder_id,
                    "durationMillis": None,
                    "durationSeconds": None,
                    "width": None,
                    "height": None,
                    "resolution": None,
                    "playableInHtml5": bool(info.get("playableInHtml5")),
                    "isAdaptiveManifest": bool(info.get("isAdaptiveManifest")),
                    "adaptiveManifestType": info.get("adaptiveManifestType"),
                    "playbackRecommendation": info.get("playbackRecommendation"),
                    "compatibilityNote": info.get("compatibilityNote"),
                    "canDownload": True,
                }
            )

    # Strategy 2: Standard /drive/folders/ HTML script JSON extraction (mirrors legacy public link behavior)
    if not videos and not folders:
        video_ext = "|".join(sorted(SUPPORTED_VIDEO_EXTENSIONS))
        drive_id_re = r'((?:1[0-9A-Za-z_-]|0[A-Za-z0-9_-])[a-zA-Z0-9_-]{18,53})'
        name_re = rf'"([^"<>]+\.(?:{video_ext}))"'
        seen_names: set[str] = set()

        for nm in re.finditer(name_re, html_text, re.IGNORECASE):
            raw_name = html_lib.unescape(nm.group(1).split("/")[-1]).strip()
            if not raw_name or raw_name in seen_names:
                continue
            window = html_text[nm.start() : min(len(html_text), nm.end() + 2000)]
            id_m = re.search(drive_id_re, window)
            if id_m:
                fid = id_m.group(1)
                if fid not in seen_ids:
                    seen_ids.add(fid)
                    seen_names.add(raw_name)
                    mime = _guess_video_mime_from_name(raw_name)
                    info = classify_drive_video_metadata({"name": raw_name, "mimeType": mime})
                    videos.append(
                        {
                            "fileId": fid,
                            "fileName": raw_name,
                            "mimeType": mime,
                            "fileSize": 0,
                            "modifiedTime": None,
                            "thumbnail": f"https://drive.google.com/thumbnail?id={fid}&sz=w480",
                            "parentFolderId": folder_id,
                            "durationMillis": None,
                            "durationSeconds": None,
                            "width": None,
                            "height": None,
                            "resolution": None,
                            "playableInHtml5": bool(info.get("playableInHtml5")),
                            "isAdaptiveManifest": bool(info.get("isAdaptiveManifest")),
                            "adaptiveManifestType": info.get("adaptiveManifestType"),
                            "playbackRecommendation": info.get("playbackRecommendation"),
                            "compatibilityNote": info.get("compatibilityNote"),
                            "canDownload": True,
                        }
                    )

        if not videos:
            for id_m in re.finditer(drive_id_re, html_text):
                fid = id_m.group(1)
                if fid in seen_ids:
                    continue
                window = html_text[id_m.end() : min(len(html_text), id_m.end() + 1000)]
                nm = re.search(name_re, window, re.IGNORECASE)
                if nm:
                    raw_name = html_lib.unescape(nm.group(1).split("/")[-1]).strip()
                    seen_ids.add(fid)
                    mime = _guess_video_mime_from_name(raw_name)
                    info = classify_drive_video_metadata({"name": raw_name, "mimeType": mime})
                    videos.append(
                        {
                            "fileId": fid,
                            "fileName": raw_name,
                            "mimeType": mime,
                            "fileSize": 0,
                            "modifiedTime": None,
                            "thumbnail": f"https://drive.google.com/thumbnail?id={fid}&sz=w480",
                            "parentFolderId": folder_id,
                            "durationMillis": None,
                            "durationSeconds": None,
                            "width": None,
                            "height": None,
                            "resolution": None,
                            "playableInHtml5": bool(info.get("playableInHtml5")),
                            "isAdaptiveManifest": bool(info.get("isAdaptiveManifest")),
                            "adaptiveManifestType": info.get("adaptiveManifestType"),
                            "playbackRecommendation": info.get("playbackRecommendation"),
                            "compatibilityNote": info.get("compatibilityNote"),
                            "canDownload": True,
                        }
                    )

    return folder_name, folders, videos


async def _list_public_drive_folder_web(
    *,
    folder_id: str,
    resource_key: str | None = None,
    search: str | None = None,
    sort_by: str = "name",
    sort_dir: str = "asc",
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """List publicly shared ('Anyone with the link') Google Drive folders without requiring an API key."""
    rk_qs = f"&resourcekey={urllib.parse.quote(resource_key)}" if resource_key else ""
    rk_only_qs = f"?resourcekey={urllib.parse.quote(resource_key)}" if resource_key else ""
    candidate_urls = [
        f"https://drive.google.com/embeddedfolderview?id={folder_id}{rk_qs}",
        f"https://drive.google.com/drive/folders/{folder_id}{rk_only_qs}",
    ]

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0, follow_redirects=True)
    try:
        folder_name: str | None = None
        folders: list[dict[str, Any]] = []
        videos: list[dict[str, Any]] = []
        last_404 = False

        for target_url in candidate_urls:
            try:
                resp = await client.get(target_url, headers=_PUBLIC_WEB_HEADERS, follow_redirects=True)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                raise DriveUpstreamError("Network interruption while contacting Google Drive.") from exc

            if resp.status_code == 404:
                last_404 = True
                continue
            _check_public_web_response(resp.status_code, str(resp.url), resp.text, context="folder")
            parsed_name, parsed_folders, parsed_videos = _parse_public_folder_entries(folder_id, resp.text)
            if parsed_name and not folder_name:
                folder_name = parsed_name
            if parsed_folders or parsed_videos:
                folders = parsed_folders
                videos = parsed_videos
                break

        if last_404 and not folders and not videos and folder_name is None:
            raise DriveNotFoundError("This Google Drive folder was not found or is private. Check sharing permissions ('Anyone with the link can view').")

        q_clean = (search or "").strip().lower()
        if q_clean:
            videos = [v for v in videos if q_clean in (v.get("fileName") or "").lower()]
            folders = [f for f in folders if q_clean in (f.get("name") or "").lower()]

        reverse_dir = (sort_dir or "asc").lower() == "desc"
        if sort_by == "size":
            videos.sort(key=lambda v: int(v.get("fileSize") or 0), reverse=reverse_dir)
        else:
            videos.sort(key=lambda v: (v.get("fileName") or "").lower(), reverse=reverse_dir)
            folders.sort(key=lambda f: (f.get("name") or "").lower(), reverse=reverse_dir)

        return {
            "folderId": folder_id,
            "folderName": folder_name or "Shared Google Drive Folder",
            "isSharedDrive": False,
            "folders": folders,
            "videos": videos,
            "videoCount": len(videos),
            "skippedUnsupportedCount": 0,
            "nextPageToken": None,
            "connectionMode": "public_web",
        }
    finally:
        if owns_client:
            await client.aclose()


async def _open_public_web_media_stream(
    client: httpx.AsyncClient,
    file_id: str,
    *,
    range_header: str | None = None,
) -> tuple[Any, httpx.Response]:
    """Open a streaming response for a public Drive file using cached resolved download URLs on seeks."""
    req_headers = dict(_PUBLIC_WEB_HEADERS)
    if range_header:
        req_headers["Range"] = range_header

    # Fast path for seeks/subsequent Range chunks: hit previously resolved direct CDN stream URL directly
    if range_header is not None:
        cached = _public_web_resolved_url_cache.get(file_id)
        if cached is not None:
            cached_url, exp_mono = cached
            if exp_mono > time.monotonic():
                try:
                    c_ctx = client.stream("GET", cached_url, headers=req_headers, follow_redirects=True)
                    c_resp = await c_ctx.__aenter__()
                    c_ct = (c_resp.headers.get("content-type") or "").lower()
                    if (c_resp.status_code < 400 or c_resp.status_code == 416) and "text/html" not in c_ct:
                        return c_ctx, c_resp
                    try:
                        await c_resp.aread()
                    finally:
                        await c_ctx.__aexit__(None, None, None)
                except Exception:
                    pass
            _public_web_resolved_url_cache.pop(file_id, None)

    uc_url = f"https://drive.usercontent.google.com/download?id={file_id}&export=download&confirm=t"
    ctx1 = client.stream("GET", uc_url, headers=req_headers, follow_redirects=True)
    resp1 = await ctx1.__aenter__()
    ct1 = (resp1.headers.get("content-type") or "").lower()
    if resp1.status_code == 416:
        return ctx1, resp1
    if resp1.status_code < 400 and "text/html" not in ct1:
        _public_web_resolved_url_cache[file_id] = (str(resp1.url), time.monotonic() + 240.0)
        return ctx1, resp1

    # Inspect HTML or retry via legacy /uc virus-scan confirm token if not permission/CAPTCHA blocked
    body1 = ""
    try:
        body1 = (await resp1.aread()).decode("utf-8", errors="replace")
    finally:
        await ctx1.__aexit__(None, None, None)

    if resp1.status_code != 404:
        _check_public_web_response(resp1.status_code, str(resp1.url), body1, context="file")

    legacy_url = f"https://drive.google.com/uc?export=download&id={file_id}"
    ctx2 = client.stream("GET", legacy_url, headers=req_headers, follow_redirects=True)
    resp2 = await ctx2.__aenter__()
    ct2 = (resp2.headers.get("content-type") or "").lower()
    if resp2.status_code == 416:
        return ctx2, resp2
    if resp2.status_code < 400 and "text/html" not in ct2:
        _public_web_resolved_url_cache[file_id] = (str(resp2.url), time.monotonic() + 240.0)
        return ctx2, resp2

    body2 = ""
    try:
        body2 = (await resp2.aread()).decode("utf-8", errors="replace")
    finally:
        await ctx2.__aexit__(None, None, None)

    _check_public_web_response(resp2.status_code, str(resp2.url), body2, context="file")

    # Resolve Google Drive's large-file virus-scan confirmation form/cookie (never CAPTCHA)
    conf_url: str | None = None
    warn_val = next((v for k, v in client.cookies.items() if "download_warning" in k.lower()), None)
    if warn_val:
        conf_url = f"{legacy_url}&confirm={urllib.parse.quote(warn_val)}"
    else:
        form_m = re.search(r'<form[^>]+id="download-form"[^>]+action="([^"]+)"[^>]*>(.*?)</form>', body2, re.DOTALL)
        if form_m:
            action = html_lib.unescape(form_m.group(1))
            params = {
                m.group(1): html_lib.unescape(m.group(2))
                for m in re.finditer(r'<input[^>]+type="hidden"[^>]+name="([^"]+)"[^>]+value="([^"]*)"', form_m.group(2))
            }
            if action.startswith("https://"):
                conf_url = f"{action}?{urllib.parse.urlencode(params)}" if params else action
        if not conf_url:
            href_m = re.search(r'href="(https://drive\.google\.com/uc\?[^"]*confirm=[^"]+)"', body2)
            if href_m:
                conf_url = html_lib.unescape(href_m.group(1))

    if not conf_url:
        raise DriveAccessDeniedError(
            "Unable to obtain direct download stream for this public Google Drive link. Connect your Google account or ensure the owner allows viewer downloads."
        )

    ctx3 = client.stream("GET", conf_url, headers=req_headers, follow_redirects=True)
    resp3 = await ctx3.__aenter__()
    ct3 = (resp3.headers.get("content-type") or "").lower()
    if resp3.status_code == 416:
        return ctx3, resp3
    if resp3.status_code >= 400 or "text/html" in ct3:
        body3 = ""
        try:
            body3 = (await resp3.aread()).decode("utf-8", errors="replace")
        finally:
            await ctx3.__aexit__(None, None, None)
        _check_public_web_response(resp3.status_code, str(resp3.url), body3, context="file")
        raise DriveUpstreamError("Google Drive did not return a playable media stream for this link.")
    _public_web_resolved_url_cache[file_id] = (str(resp3.url), time.monotonic() + 240.0)
    return ctx3, resp3


async def _probe_public_drive_file_web(
    *,
    file_id: str,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Probe filename, size, Range support, and playability for a publicly shared Drive file without an API key."""
    client, owns_client = _acquire_drive_stream_client(http_client)
    try:
        file_name = "Google Drive Video"
        view_url = f"https://drive.google.com/file/d/{file_id}/view"
        try:
            vresp = await client.get(view_url, headers=_PUBLIC_WEB_HEADERS, follow_redirects=True)
            if vresp.status_code != 404:
                _check_public_web_response(vresp.status_code, str(vresp.url), vresp.text, context="file")
                og_m = re.search(r'<meta[^>]+property="og:title"[^>]+content="([^"]+)"', vresp.text, re.IGNORECASE)
                title_m = re.search(r"<title[^>]*>(.*?)</title>", vresp.text, re.IGNORECASE | re.DOTALL)
                raw_title = og_m.group(1) if og_m else (title_m.group(1) if title_m else "")
                cleaned = re.sub(r"\s*-\s*Google\s+Drive\s*$", "", html_lib.unescape(raw_title).strip(), flags=re.IGNORECASE)
                if cleaned and "google drive" not in cleaned.lower():
                    file_name = cleaned
        except (DriveAccessDeniedError, DriveNotFoundError, DriveRateLimitError):
            raise
        except Exception:
            # Proceed to direct download header probe if /view page structure differs
            pass

        stream_ok = False
        supports_range = False
        file_size = 0
        probe_content_type = _guess_video_mime_from_name(file_name)
        download_blocked_note: str | None = None

        try:
            ctx, media_resp = await _open_public_web_media_stream(client, file_id, range_header="bytes=0-1023")
            try:
                stream_ok = True
                disp_name = _extract_filename_from_disposition(media_resp.headers.get("content-disposition"))
                if disp_name:
                    file_name = disp_name
                supports_range = media_resp.status_code == 206 or (
                    "bytes" in (media_resp.headers.get("accept-ranges") or "").lower()
                )
                upstream_ct = (media_resp.headers.get("content-type") or "").split(";")[0].strip().lower()
                if upstream_ct and upstream_ct not in {"text/html", "application/octet-stream"}:
                    probe_content_type = upstream_ct
                elif disp_name:
                    probe_content_type = _guess_video_mime_from_name(disp_name)
                cr = media_resp.headers.get("content-range") or ""
                m_total = re.search(r"/(\d+)$", cr)
                if m_total:
                    file_size = int(m_total.group(1))
                elif media_resp.headers.get("content-length") and media_resp.status_code == 200:
                    file_size = int(media_resp.headers["content-length"])
                first_bytes = b""
                async for chunk in media_resp.aiter_bytes(chunk_size=1024):
                    first_bytes = chunk[:1024]
                    break
                if has_disallowed_non_video_signature(first_bytes):
                    raise DriveValidationError("File content is not a supported video format.")
            finally:
                await ctx.__aexit__(None, None, None)
        except DriveAccessDeniedError as exc:
            if file_name == "Google Drive Video":
                raise
            # /view succeeded publicly, so fallback cleanly to Drive Preview if direct download is disabled
            download_blocked_note = str(exc)

        classified = classify_drive_video_metadata({"name": file_name, "mimeType": probe_content_type})
        if file_name != "Google Drive Video" and not classified.get("isSupportedVideo") and "." in file_name:
            raise DriveValidationError("Video format unsupported.")

        playback_method = classified.get("playbackRecommendation") or "backend_range_stream"
        if not stream_ok and download_blocked_note:
            playback_method = "drive_preview_fallback"
        elif playback_method not in {"adaptive_hls", "adaptive_dash", "drive_preview_fallback"}:
            playback_method = "backend_range_stream"

        preview_url = f"https://drive.google.com/file/d/{file_id}/preview"
        qualities: list[dict[str, Any]] = []
        if not classified.get("isAdaptiveManifest"):
            qualities.append({"id": "original", "label": "Original", "isOriginal": True})

        return {
            "fileId": file_id,
            "fileName": file_name,
            "mimeType": probe_content_type,
            "fileSize": file_size,
            "modifiedTime": None,
            "thumbnail": f"https://drive.google.com/thumbnail?id={file_id}&sz=w480",
            "parentFolderId": None,
            "durationMillis": None,
            "durationSeconds": 0.0,
            "width": None,
            "height": None,
            "resolution": None,
            "playableInHtml5": bool(classified.get("playableInHtml5", True)) and stream_ok,
            "isAdaptiveManifest": bool(classified.get("isAdaptiveManifest", False)),
            "adaptiveManifestType": classified.get("adaptiveManifestType"),
            "supportsRange": supports_range,
            "isPublicAccess": True,
            "playbackMethod": playback_method,
            "compatibilityNote": download_blocked_note or classified.get("compatibilityNote"),
            "previewUrl": preview_url,
            "qualities": qualities,
            "connectionMode": "public_web",
        }
    finally:
        if owns_client:
            await client.aclose()


async def _fetch_public_drive_small_text_web(
    *,
    file_id: str,
    max_bytes: int = 1024 * 1024,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[str, str]:
    client, owns_client = _acquire_drive_stream_client(http_client)
    try:
        ctx, resp = await _open_public_web_media_stream(client, file_id, range_header=f"bytes=0-{max_bytes - 1}")
        try:
            raw = await resp.aread()
            return raw[:max_bytes].decode("utf-8", errors="replace"), resp.headers.get("content-type") or "application/octet-stream"
        finally:
            await ctx.__aexit__(None, None, None)
    finally:
        if owns_client:
            await client.aclose()


_STREAM_CLIENT_POOL: dict[int, httpx.AsyncClient] = {}


async def close_drive_stream_clients() -> None:
    """Close pooled HTTP streaming clients during application shutdown."""
    _public_web_resolved_url_cache.clear()
    _public_probe_cache.clear()
    _inflight_probes.clear()
    clients = list(_STREAM_CLIENT_POOL.values())
    _STREAM_CLIENT_POOL.clear()
    for client in clients:
        try:
            if not client.is_closed:
                await client.aclose()
        except Exception:
            pass


def _acquire_drive_stream_client(http_client: httpx.AsyncClient | None) -> tuple[httpx.AsyncClient, bool]:
    """Reuse a keep-alive pooled httpx.AsyncClient in production while honoring caller/test clients."""
    if http_client is not None:
        return http_client, False
    if getattr(httpx.AsyncClient, "__module__", "").startswith("httpx"):
        try:
            loop_id = id(asyncio.get_running_loop())
        except RuntimeError:
            loop_id = 0
        pooled = _STREAM_CLIENT_POOL.get(loop_id)
        if pooled is not None and not pooled.is_closed:
            return pooled, False
        pooled = httpx.AsyncClient(
            timeout=httpx.Timeout(45.0, connect=10.0),
            follow_redirects=True,
            limits=httpx.Limits(max_keepalive_connections=32, max_connections=100),
        )
        _STREAM_CLIENT_POOL[loop_id] = pooled
        return pooled, False
    return httpx.AsyncClient(timeout=httpx.Timeout(45.0, connect=10.0), follow_redirects=True), True


async def _stream_public_drive_file_web_range(
    *,
    file_id: str,
    range_header: str | None = None,
    chunk_size: int = _STREAM_CHUNK_BYTES,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[int, dict[str, str], AsyncIterator[bytes]]:
    client, owns_client = _acquire_drive_stream_client(http_client)
    open_t0 = time.monotonic()
    try:
        stream_ctx, upstream_resp = await _open_public_web_media_stream(
            client, file_id, range_header=range_header
        )
    except Exception:
        if owns_client:
            await client.aclose()
        playback_metrics.record_range_response(
            status_code=502,
            had_range_header=bool(range_header),
            open_latency_ms=(time.monotonic() - open_t0) * 1000.0,
            errored=True,
        )
        raise

    open_ms = (time.monotonic() - open_t0) * 1000.0
    if upstream_resp.status_code == 416:
        try:
            await upstream_resp.aread()
            err_416_headers: dict[str, str] = {
                "Accept-Ranges": "bytes",
                "Cache-Control": "no-store, private",
                "X-Content-Type-Options": "nosniff",
            }
            cr_416 = upstream_resp.headers.get("content-range")
            if cr_416:
                err_416_headers["Content-Range"] = cr_416
        finally:
            await stream_ctx.__aexit__(None, None, None)
            if owns_client:
                await client.aclose()
        playback_metrics.record_range_response(
            status_code=416,
            had_range_header=bool(range_header),
            open_latency_ms=open_ms,
        )
        return 416, err_416_headers, _empty_byte_iterator()

    status_code = 206 if upstream_resp.status_code == 206 else 200
    accept_ranges = "none" if (range_header and status_code == 200) else "bytes"
    out_headers: dict[str, str] = {
        "Accept-Ranges": accept_ranges,
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
    }
    ct = (upstream_resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    if "text/html" in ct:
        await stream_ctx.__aexit__(None, None, None)
        if owns_client:
            await client.aclose()
        _public_web_resolved_url_cache.pop(file_id, None)
        playback_metrics.record_range_response(
            status_code=502,
            had_range_header=bool(range_header),
            open_latency_ms=open_ms,
            errored=True,
        )
        raise DriveUpstreamError("Google Drive returned an HTML page instead of a playable video stream.")
    out_headers["Content-Type"] = ct if ct else "application/octet-stream"
    for hdr in ("Content-Length", "Content-Range"):
        val = upstream_resp.headers.get(hdr)
        if val:
            out_headers[hdr] = val

    playback_metrics.record_range_response(
        status_code=status_code,
        had_range_header=bool(range_header),
        open_latency_ms=open_ms,
    )

    async def _public_chunk_iterator() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream_resp.aiter_bytes(chunk_size=chunk_size):
                if chunk:
                    yield chunk
        except (asyncio.CancelledError, GeneratorExit):
            raise
        except httpx.HTTPError:
            return
        finally:
            await stream_ctx.__aexit__(None, None, None)
            if owns_client:
                await client.aclose()

    return status_code, out_headers, _public_chunk_iterator()
