import os
import re
import time
import uuid
import hmac
import secrets
import hashlib
import base64
import json
import math
import asyncio
import ipaddress
import threading
import tempfile
import urllib.parse
import anyio
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import requests as http_requests
from dotenv import load_dotenv
from fastapi import FastAPI, Request, Depends, UploadFile, File, Form, Header, HTTPException, WebSocket, WebSocketDisconnect, Query, Body, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

_BACKEND_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
if _BACKEND_ENV_FILE.is_file():
    load_dotenv(_BACKEND_ENV_FILE)
load_dotenv()

from types import SimpleNamespace
from bson import ObjectId
from pymongo import MongoClient
from sqlalchemy.orm import make_transient_to_detached
from sqlalchemy.orm.attributes import set_committed_value
from .browser_control import BrowserControlPlane, build_browser_router, get_bridge_mode
from .init_runtime_indexes import ensure_runtime_indexes
from .database import (
    engine,
    SessionLocal,
    Base,
    MONGO_CODEC_OPTIONS,
    _mongo_client_kwargs,
    connect_to_mongo,
    close_mongo_connection,
    check_mongo_health,
    ensure_mongo_connected,
    get_mongo_database,
    get_mongo_settings,
    is_mongo_connected,
)
from .repositories import (
    AdminAuthorizationRepository,
    ChatMessageRepository,
    DuplicateResourceError,
    EmailVerificationRepository,
    GoogleDriveConnectionRepository,
    GoogleDriveFileCacheRepository,
    InvalidIdentifierError,
    OtpRepository,
    PERMISSION_FULL_ACCESS,
    PERMISSION_STANDARD,
    PermissionAuditRepository,
    PlaybackSessionRepository,
    PublicDriveCollectionRepository,
    PublicDriveItemRepository,
    PublicDriveReportRepository,
    ROOM_FULL_ACCESS_CAPABILITIES,
    ROOM_ROLE_ADMIN,
    ROOM_ROLE_VIEWER,
    RoomMembershipRepository,
    RoomRepository,
    UserRepository,
    VALID_CHAT_TYPES,
    VerificationRateLimitError,
    VideoRepository,
    format_iso_utc,
    is_playable_video_doc,
    normalize_email,
    normalize_room_role_value,
    resolve_effective_room_role,
    utc_now,
)
from .routes.otp import (
    OtpSendRequest,
    build_otp_router,
    execute_otp_resend,
    execute_otp_verify,
)
from .routes.public_library import build_public_library_router
from .routes.netmirror import build_netmirror_router
from .routes.online_movies import build_online_movies_router
from .services.playback_metrics import playback_metrics
from .services.tmdb_service import TmdbService
from .services.movie_playback_providers import PlaybackProviderRegistry
from .services.nexstream_provider import validate_nexstream_config_at_startup
from .services.public_drive_service import sign_public_stream_grant
from .services.email_service import (
    EmailConfigurationError,
    EmailDeliveryError,
    send_verification_pin_email,
)
from .services.external_website_service import (
    ExternalWebsiteValidationError,
    get_external_website_allowlist,
    probe_external_website_embeddability,
    validate_external_website_url,
)
from .services.netmirror_service import (
    NETMIRROR_DEFAULT_URL,
    NetMirrorValidationError,
    probe_netmirror_availability,
    validate_netmirror_url,
)
from .services.desktop_handoff import (
    DESKTOP_HANDOFF_TTL_SECONDS,
    ROOM_HANDOFF_GRANT_TTL_SECONDS,
    DesktopHandoffError,
    DesktopHandoffRepository,
    build_wait_members_summary,
    extract_room_code_from_redirect_path,
    sanitize_desktop_redirect_path,
    validate_live_netmirror_sync_url,
)
from .services.youtube_sync_service import (
    YouTubeValidationError,
    parse_youtube_target,
)
from .services.otp import (
    OTP_PURPOSE_EMAIL_VERIFICATION,
    OtpRateLimitException,
    OtpService,
    mask_email,
    reset_otp_verify_limiters,
    resolve_otp_secret,
    validate_email_provider_config,
    validate_production_otp_secret,
)

_REAL_SEND_VERIFICATION_PIN_EMAIL = send_verification_pin_email
from .services.google_auth_service import (
    GoogleAuthConfigurationError,
    GoogleTokenInvalidError,
    verify_google_id_token,
)
from .services.registration_policy import (
    EMAIL_REGISTRATION_DISABLED_DETAIL,
    GOOGLE_REGISTRATION_DISABLED_DETAIL,
    REGISTRATION_DISABLED_DETAIL,
    build_registration_disabled_response,
    is_google_registration_enabled,
    is_registration_enabled,
)
from .services.google_drive_service import (
    DriveAccessDeniedError,
    DriveAuthorizationError,
    DriveConfigurationError,
    DriveNotFoundError,
    DriveRateLimitError,
    DriveUpstreamError,
    DriveValidationError,
    build_google_drive_oauth_url,
    classify_drive_video_metadata,
    close_drive_stream_clients,
    consume_google_drive_oauth_state,
    exchange_drive_oauth_code,
    fetch_drive_small_text,
    fetch_drive_thumbnail,
    get_drive_oauth_config,
    get_valid_user_drive_access_token,
    has_disallowed_non_video_signature,
    list_drive_folder_videos,
    parse_and_validate_http_range,
    parse_drive_folder_input,
    parse_hls_master_variants,
    probe_drive_file_playback,
    revoke_google_drive_connection,
    sign_oauth_user_cookie,
    sign_playback_cookie_token,
    sign_playback_stream_grant,
    stream_drive_file_range,
    validate_drive_file_id,
    verify_and_encrypt_gis_drive_token,
    verify_oauth_user_cookie,
    verify_playback_cookie_token,
    verify_playback_stream_grant,
)
from .services.storage_service import (
    StorageConfigurationError,
    StorageObjectNotFoundError,
    build_gcs_object_key,
    delete_gcs_object,
    generate_gcs_signed_upload_url,
    get_gcs_blob_metadata,
    get_gcs_bucket,
    get_gcs_signed_url_expiration_seconds,
    get_storage_health_summary,
    inspect_gcs_object,
    is_gcs_enabled,
    iter_gcs_range_chunks,
    sign_gcs_upload_token,
    upload_local_file_to_gcs,
    verify_gcs_upload_token,
)

browser_control_plane = BrowserControlPlane()


def _is_vercel_runtime() -> bool:
    return os.getenv("VERCEL", "").strip() == "1"


def _is_render_runtime() -> bool:
    return os.getenv("RENDER", "").strip().lower() == "true"


def _platform_tmp_subdir(name: str) -> str:
    base_tmp = "/tmp" if os.name != "nt" else tempfile.gettempdir()
    return os.path.join(base_tmp, name)


@asynccontextmanager
async def lifespan(fastapi_app: FastAPI):
    _require_production_jwt_secret()
    _require_production_otp_secret()
    email_cfg = _require_production_email_config()
    if get_bridge_mode() == "eager" and not _is_vercel_runtime():
        await browser_control_plane.start_worker_bridge()
    else:
        await browser_control_plane.prepare_on_demand_bridge()
    mongo_ok = await connect_to_mongo()
    mongo_db = get_mongo_database() if mongo_ok else None
    fastapi_app.state.mongo_db = mongo_db
    run_startup_indexes = (not _is_vercel_runtime()) or (
        os.getenv("RUN_STARTUP_INDEX_CHECK", "").strip().lower() == "true"
    )
    if mongo_db is not None and run_startup_indexes:
        try:
            idx_summary = await ensure_runtime_indexes(mongo_db, raise_on_conflict=False)
            if idx_summary:
                created_cnt = sum(1 for v in idx_summary.values() if v == "created")
                conflict_cnt = sum(1 for v in idx_summary.values() if v in {"conflict", "error"})
                logger.info(
                    "MongoDB runtime indexes verified (total=%d, created=%d, warnings=%d).",
                    len(idx_summary),
                    created_cnt,
                    conflict_cnt,
                )
        except Exception as exc:
            logger.warning("MongoDB runtime index verification encountered a warning: %s", exc)
    if mongo_db is not None and not _is_vercel_runtime():
        try:
            existing_user = await mongo_db["users"].find_one({}, {"_id": 1})
            if existing_user is None:
                logger.info(
                    "MongoDB 'users' collection is empty. No default admin credentials were auto-seeded; "
                    "initialize the first admin account using the controlled CLI tool: python -m app.init_admin"
                )
        except Exception as exc:
            logger.warning("Unable to inspect MongoDB 'users' collection during startup: %s", exc)
    if email_cfg.ok:
        logger.info("OTP email delivery validated (provider=%s).", email_cfg.provider)
    elif _is_production_runtime() and not is_registration_enabled():
        logger.info(
            "OTP email provider setup deferred while registration is locked (provider=%s, code=%s).",
            email_cfg.provider,
            email_cfg.code,
        )
    else:
        logger.info(
            "OTP email provider setup incomplete in non-production mode (provider=%s, code=%s).",
            email_cfg.provider,
            email_cfg.code,
        )
    logger.info(
        "New account registration gates: email=%s, google=%s.",
        "enabled" if is_registration_enabled() else "disabled (REGISTRATION_ENABLED=false)",
        "enabled" if is_google_registration_enabled() else "disabled (GOOGLE_REGISTRATION_ENABLED=false)",
    )
    validate_nexstream_config_at_startup()
    try:
        yield
    finally:
        fastapi_app.state.mongo_db = None
        await room_manager.close_all_connections(code=1001, reason="Server shutting down")
        await close_drive_stream_clients()
        _close_sync_mongo_client()
        await close_mongo_connection()
        await browser_control_plane.stop_worker_bridge()


app = FastAPI(
    title="Movbee API",
    description="Movbee — Watch. Share. Connect. Social video-sharing and synchronized watch-together platform.",
    lifespan=lifespan,
)

FRONTEND_URL = os.getenv("FRONTEND_URL", os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174"))
ALLOWED_ORIGINS = [url.strip() for url in FRONTEND_URL.split(",") if url.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Range", "Content-Length", "Accept-Ranges"],
)

@app.middleware("http")
async def ensure_mongo_available_middleware(request: Request, call_next):
    if request.method != "OPTIONS" and request.url.path.startswith("/api/") and not is_mongo_connected():
        await ensure_mongo_connected()
    return await call_next(request)


# Custom exception handlers to match the error JSON format expected by the frontend
@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"message": exc.detail},
        headers=getattr(exc, "headers", None),
    )

@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled server exception on %s", request.url.path)
    return JSONResponse(
        status_code=500,
        content={"message": "An unexpected error occurred. Please try again."},
    )

# Upload directory (uses /tmp/movbee_uploads on Vercel; local app/uploads otherwise)
_default_upload_dir = (
    _platform_tmp_subdir("movbee_uploads")
    if _is_vercel_runtime()
    else os.path.join(os.path.dirname(__file__), "uploads")
)
UPLOAD_DIR = os.path.abspath(
    os.getenv("UPLOAD_DIR") or _default_upload_dir
)
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Disposable Drive cache directory (uses /tmp/movbee_cache on Vercel, Cloud Run, or Render)
_default_cache_dir = (
    _platform_tmp_subdir("movbee_cache")
    if (_is_vercel_runtime() or _is_render_runtime() or os.getenv("K_SERVICE", "").strip())
    else os.path.join(os.path.dirname(__file__), "cache")
)
CACHE_DIR = os.path.abspath(os.getenv("CACHE_DIR") or _default_cache_dir)
os.makedirs(CACHE_DIR, exist_ok=True)

_DEV_JWT_FALLBACK = "SyncStreamSecretKeyMustBeAtLeast256BitsLongForHMACSHA256AlgorithmSyncStreamSecretKeyMustBeAtLeast256BitsLongForHMACSHA256Algorithm"
JWT_SECRET = os.getenv("JWT_SECRET", _DEV_JWT_FALLBACK)
SECRET_KEY = JWT_SECRET.encode('utf-8') if isinstance(JWT_SECRET, str) else JWT_SECRET


def _is_production_runtime() -> bool:
    return (
        os.getenv("RENDER", "").lower() == "true"
        or os.getenv("ENVIRONMENT", "").lower() == "production"
        or os.getenv("PRODUCTION", "").lower() == "true"
        or os.getenv("VERCEL_ENV", "").strip().lower() == "production"
        or bool(os.getenv("K_SERVICE", "").strip())
    )


def _require_production_jwt_secret() -> None:
    if _is_production_runtime() and ((not JWT_SECRET) or JWT_SECRET == _DEV_JWT_FALLBACK or len(JWT_SECRET) < 32):
        raise RuntimeError("A strong custom JWT_SECRET (>=32 chars) must be configured in production.")


def _require_production_otp_secret() -> None:
    if _is_production_runtime():
        validate_production_otp_secret()


def _require_production_email_config():
    if _is_production_runtime():
        cfg = validate_email_provider_config(require_strict_resend=True)
        if not cfg.ok:
            if not is_registration_enabled():
                logger.warning(
                    "Deferring strict production email validation while REGISTRATION_ENABLED=false (provider=%s, code=%s).",
                    cfg.provider,
                    cfg.code or "EMAIL_PROVIDER_NOT_CONFIGURED",
                )
                return cfg
            raise RuntimeError(
                cfg.message
                or f"Production email delivery configuration is invalid ({cfg.code or 'EMAIL_PROVIDER_NOT_CONFIGURED'})."
            )
        return cfg
    return validate_email_provider_config(require_strict_resend=False)


def _is_https_request(request: Request) -> bool:
    fwd_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[-1].strip().lower()
    return fwd_proto == "https" or request.url.scheme == "https"

def base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('utf-8')

def base64url_decode(data: str) -> bytes:
    padding = '=' * (4 - (len(data) % 4))
    return base64.urlsafe_b64decode(data + padding)

def create_jwt(username: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": username,
        "iat": int(time.time()),
        "exp": int(time.time()) + 86400
    }
    header_encoded = base64url_encode(json.dumps(header).encode('utf-8'))
    payload_encoded = base64url_encode(json.dumps(payload).encode('utf-8'))
    
    signature_base = f"{header_encoded}.{payload_encoded}".encode('utf-8')
    signature = hmac.new(SECRET_KEY, signature_base, hashlib.sha256).digest()
    signature_encoded = base64url_encode(signature)
    
    return f"{header_encoded}.{payload_encoded}.{signature_encoded}"

def verify_jwt(token: str) -> str:
    try:
        parts = token.split('.')
        if len(parts) != 3:
            raise ValueError("Invalid token format")
        
        header_encoded, payload_encoded, signature_encoded = parts
        signature_base = f"{header_encoded}.{payload_encoded}".encode('utf-8')
        expected_signature = hmac.new(SECRET_KEY, signature_base, hashlib.sha256).digest()
        expected_signature_encoded = base64url_encode(expected_signature)
        
        if not hmac.compare_digest(signature_encoded, expected_signature_encoded):
            raise ValueError("Signature mismatch")
            
        payload = json.loads(base64url_decode(payload_encoded).decode('utf-8'))
        if payload.get("exp", 0) < time.time():
            raise ValueError("Token expired")
        if payload.get("purpose") is not None:
            raise ValueError("Invalid token purpose")
            
        return payload["sub"]
    except Exception as e:
        raise ValueError(f"Token verification failed: {e}")


def _sign_scoped_token(payload_fields: dict[str, Any], *, purpose: str, ttl_seconds: int) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        **payload_fields,
        "purpose": purpose,
        "iat": now,
        "exp": now + int(ttl_seconds),
    }
    header_encoded = base64url_encode(json.dumps(header).encode("utf-8"))
    payload_encoded = base64url_encode(json.dumps(payload).encode("utf-8"))
    signature_base = f"{header_encoded}.{payload_encoded}".encode("utf-8")
    signature = hmac.new(SECRET_KEY, signature_base, hashlib.sha256).digest()
    return f"{header_encoded}.{payload_encoded}.{base64url_encode(signature)}"


def _verify_scoped_token(
    token: str,
    *,
    expected_purpose: str,
    expired_message: str,
    invalid_message: str,
) -> dict:
    try:
        parts = (token or "").split(".")
        if len(parts) != 3:
            raise ValueError(invalid_message)
        header_encoded, payload_encoded, signature_encoded = parts
        signature_base = f"{header_encoded}.{payload_encoded}".encode("utf-8")
        expected_signature = hmac.new(SECRET_KEY, signature_base, hashlib.sha256).digest()
        if not hmac.compare_digest(signature_encoded, base64url_encode(expected_signature)):
            raise ValueError(invalid_message)
        payload = json.loads(base64url_decode(payload_encoded).decode("utf-8"))
        if payload.get("purpose") != expected_purpose:
            raise ValueError(invalid_message)
        if payload.get("exp", 0) < time.time():
            raise ValueError(expired_message)
        return payload
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(invalid_message) from exc


def create_google_link_token(
    *,
    user_id: str,
    google_sub: str,
    email: str,
    display_name: str = "",
    account_type: Optional[str] = None,
) -> str:
    payload: dict[str, Any] = {
        "uid": user_id,
        "sub": google_sub,
        "email": email,
        "name": display_name,
    }
    if account_type in {"VIEWER", "ADMIN"}:
        payload["accountType"] = account_type
    return _sign_scoped_token(payload, purpose="google_account_link", ttl_seconds=300)


def verify_google_link_token(token: str) -> dict:
    return _verify_scoped_token(
        token,
        expected_purpose="google_account_link",
        expired_message="Account linking session expired. Please click Continue with Google again.",
        invalid_message="Invalid or expired account linking session.",
    )


def create_pending_registration_token(*, user_id: str, email: str) -> str:
    return _sign_scoped_token(
        {"uid": str(user_id), "email": normalize_email(email)},
        purpose="pending_email_registration",
        ttl_seconds=1800,
    )


def verify_pending_registration_token(token: str) -> dict:
    return _verify_scoped_token(
        token,
        expected_purpose="pending_email_registration",
        expired_message="Pending registration session expired. Please submit your registration again.",
        invalid_message="Invalid pending registration session.",
    )

# Database context manager and session config
from contextlib import contextmanager
from . import models
import bcrypt

# Auto-create tables on startup
import logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("movbee")

Base.metadata.create_all(bind=engine)
logger.info("Database connection established and tables validated.")

def upload_file_to_cloud(file_name: str, content: bytes, content_type: str) -> Optional[str]:
    """
    Upload a file to Supabase Storage if configured.
    Returns the public download URL if successful, or None to fallback to local storage.
    """
    supabase_url = os.getenv("SUPABASE_URL")
    supabase_key = os.getenv("SUPABASE_KEY")
    supabase_bucket = os.getenv("SUPABASE_BUCKET", "videos")
    
    if supabase_url and supabase_key:
        logger.info(f"Cloud storage configured. Uploading {file_name} to Supabase Storage bucket '{supabase_bucket}'...")
        try:
            base_url = supabase_url.rstrip("/")
            upload_url = f"{base_url}/storage/v1/object/{supabase_bucket}/{file_name}"
            headers = {
                "Authorization": f"Bearer {supabase_key}",
                "apikey": supabase_key,
                "Content-Type": content_type
            }
            r = http_requests.post(upload_url, headers=headers, data=content)
            if r.status_code == 200:
                public_url = f"{base_url}/storage/v1/object/public/{supabase_bucket}/{file_name}"
                logger.info(f"Supabase upload successful! Public URL: {public_url}")
                return public_url
            else:
                logger.error(f"Supabase upload failed: status_code={r.status_code}, response={r.text}")
        except Exception as e:
            logger.error(f"Error during Supabase upload: {e}")
    return None

@contextmanager
def db_session():
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

MAX_BCRYPT_PASSWORD_BYTES = 72


def _validate_password_byte_limit(password: str, *, field_label: str = "Password") -> None:
    if len((password or "").encode("utf-8")) > MAX_BCRYPT_PASSWORD_BYTES:
        raise ValueError(f"{field_label} cannot exceed {MAX_BCRYPT_PASSWORD_BYTES} bytes.")


# Password hashing using bcrypt
def hash_password(password: str) -> str:
    encoded = (password or "").encode("utf-8")
    if len(encoded) > MAX_BCRYPT_PASSWORD_BYTES:
        raise ValueError(f"Password cannot exceed {MAX_BCRYPT_PASSWORD_BYTES} bytes.")
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(encoded, salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str | None) -> bool:
    if not plain_password or not hashed_password:
        return False
    encoded = plain_password.encode("utf-8")
    if len(encoded) > MAX_BCRYPT_PASSWORD_BYTES:
        return False
    try:
        return bcrypt.checkpw(encoded, hashed_password.encode("utf-8"))
    except Exception:
        return False


async def hash_password_async(password: str) -> str:
    return await asyncio.to_thread(hash_password, password)


async def verify_password_async(plain_password: str, hashed_password: str | None) -> bool:
    return await asyncio.to_thread(verify_password, plain_password, hashed_password)

# Stage 3A: User identity cache and MongoDB repository bridge (keeps SQLite rooms compatible
# without auto-seeding credentials or writing MongoDB users into SQLite).
_mongo_user_cache_lock = threading.Lock()
_MAX_USER_SUMMARY_CACHE_ENTRIES = 1024
_mongo_user_summary_cache: OrderedDict[str, SimpleNamespace] = OrderedDict()
_sync_mongo_client: Optional[MongoClient] = None
_sync_mongo_db = None


def _api_user_id(user_doc: dict):
    """Return integer legacyId when present, otherwise MongoDB ObjectId string."""
    legacy_id = user_doc.get("legacyId")
    if legacy_id is not None:
        return int(legacy_id)
    return str(user_doc["_id"])


def _cache_user_summary(user_doc: Optional[dict]) -> Optional[SimpleNamespace]:
    """Cache lightweight public user summary with bounded LRU eviction."""
    if not user_doc:
        return None
    summary = SimpleNamespace(
        id=_api_user_id(user_doc),
        username=user_doc["username"],
        role=user_doc.get("role") or "ROLE_VIEWER",
    )
    keys = {
        str(user_doc["_id"]),
        str(summary.id),
        f"u:{user_doc['username']}",
    }
    if user_doc.get("legacyId") is not None:
        keys.add(str(user_doc["legacyId"]))
    with _mongo_user_cache_lock:
        for key in keys:
            if key in _mongo_user_summary_cache:
                _mongo_user_summary_cache.move_to_end(key)
            _mongo_user_summary_cache[key] = summary
        while len(_mongo_user_summary_cache) > _MAX_USER_SUMMARY_CACHE_ENTRIES:
            _mongo_user_summary_cache.popitem(last=False)
    return summary


def _evict_user_summary_cache(user_doc: Optional[dict]) -> None:
    """Evict cached user entries after role or account state changes."""
    if not user_doc:
        return
    keys = {str(user_doc.get("_id") or ""), f"u:{user_doc.get('username') or ''}"}
    if user_doc.get("legacyId") is not None:
        keys.add(str(user_doc["legacyId"]))
    with _mongo_user_cache_lock:
        for key in keys:
            if key:
                _mongo_user_summary_cache.pop(key, None)


def _clear_user_summary_cache() -> None:
    """Clear in-memory Mongo user summary cache (used in isolated tests)."""
    with _mongo_user_cache_lock:
        _mongo_user_summary_cache.clear()


def _close_sync_mongo_client() -> None:
    """Close optional sync read-only MongoDB fallback client cleanly on shutdown."""
    global _sync_mongo_client, _sync_mongo_db
    with _mongo_user_cache_lock:
        client = _sync_mongo_client
        _sync_mongo_client = None
        _sync_mongo_db = None
    if client is not None:
        try:
            client.close()
        except Exception:
            pass


def _get_user_repo() -> UserRepository:
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB user database is unavailable")
    return UserRepository(mongo_db)


def _get_sync_mongo_db():
    """Lazy PyMongo sync handle configured cleanly from 2-tuple get_mongo_settings()."""
    global _sync_mongo_client, _sync_mongo_db
    mongo_db = get_mongo_database()
    if mongo_db is None or isinstance(mongo_db, dict):
        return None
    with _mongo_user_cache_lock:
        if _sync_mongo_db is not None:
            return _sync_mongo_db
        uri, db_name = get_mongo_settings()
        if not uri:
            return None
        _sync_mongo_client = MongoClient(uri, **_mongo_client_kwargs(uri))
        _sync_mongo_db = _sync_mongo_client.get_database(db_name, codec_options=MONGO_CODEC_OPTIONS)
        return _sync_mongo_db


def _resolve_creator_from_mongo_sync(creator_id) -> Optional[SimpleNamespace]:
    if creator_id is None:
        return None
    key = str(creator_id)
    with _mongo_user_cache_lock:
        cached = _mongo_user_summary_cache.get(key)
        if cached is not None:
            _mongo_user_summary_cache.move_to_end(key)
    if cached is not None:
        return cached

    mongo_db = get_mongo_database()
    if isinstance(mongo_db, dict) and "users" in mongo_db and hasattr(mongo_db["users"], "docs"):
        for doc in mongo_db["users"].docs:
            if str(doc.get("_id")) == key or (doc.get("legacyId") is not None and str(doc.get("legacyId")) == key):
                return _cache_user_summary(doc)
        return None

    sync_db = _get_sync_mongo_db()
    if sync_db is None:
        return None
    users_col = sync_db["users"]
    query = None
    if ObjectId.is_valid(key):
        query = {"_id": ObjectId(key)}
    elif key.lstrip("-").isdigit():
        query = {"legacyId": int(key)}
    if query is None:
        return None
    doc = users_col.find_one(query, {"passwordHash": 0})
    return _cache_user_summary(doc)


def _hydrate_room_creator(room):
    """Attach MongoDB creator summary as a detached ORM User onto SQLite Room instances cleanly."""
    if room is not None and room.creator is None and room.creator_id is not None:
        creator_ns = _resolve_creator_from_mongo_sync(room.creator_id)
        if creator_ns is not None:
            creator_orm = models.User(
                id=creator_ns.id,
                username=creator_ns.username,
                password_hash="",
                role=creator_ns.role,
                active=True,
            )
            make_transient_to_detached(creator_orm)
            set_committed_value(room, "creator", creator_orm)
    return room

# Ephemeral room-scoped latest approximate locations and drive caches (NO location history stored)
room_locations_db: Dict[str, Dict[str, dict]] = {}  # room_code -> {username: location_dict}
locations_db = room_locations_db  # Compatibility alias for existing test cleanup
drive_cache_db: Dict[str, dict] = {}
_cache_lock = threading.Lock()
viewer_ready_db: Dict[str, Dict[str, float]] = {}
_online_movie_ready_db: Dict[str, dict[str, Any]] = {}
_netmirror_ready_db: Dict[str, dict[str, Any]] = {}
room_playback_runtime: Dict[str, dict] = {}  # room_code -> {playbackRate, provider, fileId, sessionId, updatedAtMs, syncSeq, operationId, scheduledStartAt}
_sync_seq_counters: Dict[str, int] = {}
_room_seek_barriers: Dict[str, dict] = {}
# Fast short-TTL caches keyed by id(mongo_db) to eliminate repeated DB queries on HTTP Range seeks
_playback_session_auth_cache: Dict[tuple[int, str], tuple[dict, float]] = {}
_room_member_auth_cache: Dict[tuple[int, str, str], float] = {}
_stream_drive_cred_cache: Dict[tuple[int, str], tuple[Optional[str], Optional[str], str, float]] = {}

COORDINATED_SEEK_BARRIER_MS = 1200
COORDINATED_RESUME_LEAD_MS = 160


def _reset_online_movie_wait_state(
    room_code: str, online_movie_sync: Optional[dict[str, Any]]
) -> None:
    if (
        not online_movie_sync
        or not online_movie_sync.get("tmdbId")
        or not bool(online_movie_sync.get("syncSupported", False))
    ):
        _online_movie_ready_db.pop(room_code, None)
        return
    rev = int(online_movie_sync.get("revision") or 1)
    _online_movie_ready_db[room_code] = {
        "revision": rev,
        "wasPlayingBeforeWait": False,
        "members": {},
    }


def _get_online_movie_wait_bucket(
    room_code: str, ms_state: dict[str, Any]
) -> dict[str, Any]:
    rev = int(ms_state.get("revision") or 1)
    bucket = _online_movie_ready_db.get(room_code)
    if not bucket or int(bucket.get("revision") or 0) != rev:
        bucket = {
            "revision": rev,
            "wasPlayingBeforeWait": False,
            "members": {},
        }
        _online_movie_ready_db[room_code] = bucket
    return bucket


def _build_online_movie_wait_payload(
    room_code: str, ms_state: Optional[dict[str, Any]]
) -> dict[str, Any]:
    if not ms_state or not ms_state.get("tmdbId"):
        return {
            "type": "MOVIE_WAIT_STATUS",
            "roomCode": room_code,
            "revision": 0,
            "allReady": True,
            "waitingUsers": [],
            "wasPlayingBeforeWait": False,
            "members": [],
        }
    bucket = _get_online_movie_wait_bucket(room_code, ms_state)
    raw_members = bucket.get("members") or {}
    connected = set(room_manager.get_members(room_code))
    if connected:
        active_names = [u for u in sorted(raw_members.keys()) if u in connected]
    else:
        active_names = sorted(raw_members.keys())

    members_detail = []
    waiting_users: list[str] = []
    for u in active_names:
        info = raw_members.get(u) or {}
        is_ready = bool(info.get("ready", False))
        state_val = str(info.get("state") or ("ready" if is_ready else "loading"))
        if not is_ready:
            waiting_users.append(u)
        members_detail.append(
            {
                "username": u,
                "ready": is_ready,
                "state": state_val,
                "currentTime": float(info.get("currentTime") or 0.0),
            }
        )
    return {
        "type": "MOVIE_WAIT_STATUS",
        "roomCode": room_code,
        "revision": int(ms_state.get("revision") or 1),
        "allReady": len(waiting_users) == 0,
        "waitingUsers": waiting_users,
        "wasPlayingBeforeWait": bool(bucket.get("wasPlayingBeforeWait", False)),
        "members": members_detail,
    }


def _live_online_movie_time(ms_state: dict[str, Any], now_ms: int) -> float:
    serialized = RoomRepository.serialize_online_movie_sync(ms_state, now_ms=now_ms)
    if serialized and isinstance(serialized.get("currentTime"), (int, float)):
        return max(0.0, float(serialized["currentTime"]))
    return max(0.0, float(ms_state.get("currentTime") or 0.0))


def _make_movie_sync_broadcast_payload(
    *,
    action: str,
    updated_ms: dict[str, Any],
    playing: bool,
    current_time: float,
    playback_rate: float,
    duration: float,
    revision: int,
    sync_seq: int,
    operation_id: str,
    actor_username: str,
    room_code: str,
    now_ms: int,
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "action": action,
        "tmdbId": updated_ms.get("tmdbId"),
        "mediaType": updated_ms.get("mediaType"),
        "title": updated_ms.get("title"),
        "seasonNumber": updated_ms.get("seasonNumber"),
        "episodeNumber": updated_ms.get("episodeNumber"),
        "episodeTitle": updated_ms.get("episodeTitle"),
        "providerId": updated_ms.get("providerId"),
        "playbackTransport": updated_ms.get("playbackTransport"),
        "syncSupported": bool(updated_ms.get("syncSupported", False)),
        "playing": playing,
        "currentTime": current_time,
        "playbackRate": playback_rate,
        "duration": duration,
        "revision": revision,
        "syncSeq": sync_seq,
        "operationId": operation_id,
        "updatedBy": actor_username,
        "sender": actor_username,
        "controllerUsername": actor_username,
        "isController": True,
        "roomCode": room_code,
        "serverTimestamp": now_ms,
        "updatedAtMs": now_ms,
    }
    if extra:
        payload.update(extra)
    return payload


async def _evaluate_online_movie_wait_barrier(
    room_code: str,
    room_doc: dict[str, Any],
    mongo_db,
    *,
    actor_username: str,
    now_ms: int,
    preferred_time: Optional[float] = None,
) -> None:
    """Pause room playback while any participant is loading/buffering, or resume when everyone is ready."""
    ms_state = room_doc.get("onlineMovieSync") or {}
    if not ms_state.get("tmdbId") or not bool(ms_state.get("syncSupported", False)):
        return
    bucket = _get_online_movie_wait_bucket(room_code, ms_state)
    wait_payload = _build_online_movie_wait_payload(room_code, ms_state)
    rev = int(ms_state.get("revision") or 1)
    rate = float(ms_state.get("playbackRate", 1.0) or 1.0)
    dur = float(ms_state.get("duration", 0.0) or 0.0)

    if not wait_payload["allReady"]:
        if bool(ms_state.get("playing", False)):
            bucket["wasPlayingBeforeWait"] = True
            wait_payload["wasPlayingBeforeWait"] = True
            paused_time = (
                max(0.0, float(preferred_time))
                if preferred_time is not None
                else _live_online_movie_time(ms_state, now_ms)
            )
            op_id = f"mv_wait_{secrets.token_hex(6)}"
            updated_doc = None
            if mongo_db is not None:
                updated_doc = await RoomRepository(mongo_db).update_online_movie_playback(
                    room_code,
                    playing=False,
                    current_time=paused_time,
                    playback_rate=rate,
                    duration=dur,
                    updated_by=actor_username,
                    updated_at_ms=now_ms,
                    operation_id=op_id,
                    expected_revision=rev,
                )
            updated_ms = (updated_doc or {}).get("onlineMovieSync") or ms_state
            seq = int(updated_ms.get("syncSeq") or (int(ms_state.get("syncSeq") or 1) + 1))
            await room_manager.broadcast(
                f"/topic/room/{room_code}/sync",
                json.dumps(
                    _make_movie_sync_broadcast_payload(
                        action="MOVIE_PAUSE",
                        updated_ms=updated_ms,
                        playing=False,
                        current_time=paused_time,
                        playback_rate=rate,
                        duration=dur,
                        revision=rev,
                        sync_seq=seq,
                        operation_id=op_id,
                        actor_username=actor_username,
                        room_code=room_code,
                        now_ms=now_ms,
                        extra={
                            "pausedForLoading": True,
                            "waitingUsers": wait_payload["waitingUsers"],
                        },
                    )
                ),
            )
        await room_manager.broadcast(f"/topic/room/{room_code}/sync", json.dumps(wait_payload))
        return

    await room_manager.broadcast(f"/topic/room/{room_code}/sync", json.dumps(wait_payload))
    if bucket.get("wasPlayingBeforeWait"):
        bucket["wasPlayingBeforeWait"] = False
        resume_time = max(0.0, float(ms_state.get("currentTime") or 0.0))
        op_id = f"mv_resume_{secrets.token_hex(6)}"
        updated_doc = None
        if mongo_db is not None:
            updated_doc = await RoomRepository(mongo_db).update_online_movie_playback(
                room_code,
                playing=True,
                current_time=resume_time,
                playback_rate=rate,
                duration=dur,
                updated_by=actor_username,
                updated_at_ms=now_ms,
                operation_id=op_id,
                expected_revision=rev,
            )
        if mongo_db is not None and updated_doc is None:
            return
        updated_ms = (updated_doc or {}).get("onlineMovieSync") or ms_state
        seq = int(updated_ms.get("syncSeq") or (int(ms_state.get("syncSeq") or 1) + 1))
        await room_manager.broadcast(
            f"/topic/room/{room_code}/sync",
            json.dumps(
                _make_movie_sync_broadcast_payload(
                    action="MOVIE_PLAY",
                    updated_ms=updated_ms,
                    playing=True,
                    current_time=resume_time,
                    playback_rate=rate,
                    duration=dur,
                    revision=rev,
                    sync_seq=seq,
                    operation_id=op_id,
                    actor_username=actor_username,
                    room_code=room_code,
                    now_ms=now_ms,
                    extra={"resumedFromWait": True},
                )
            ),
        )


def _reset_netmirror_wait_state(
    room_code: str, nm_sync: Optional[dict[str, Any]]
) -> None:
    if not nm_sync or not nm_sync.get("url"):
        _netmirror_ready_db.pop(room_code, None)
        return
    rev = int(nm_sync.get("revision") or 1)
    _netmirror_ready_db[room_code] = {
        "revision": rev,
        "wasPlayingBeforeWait": False,
        "members": {},
    }


def _get_netmirror_wait_bucket(
    room_code: str, nm_sync: dict[str, Any]
) -> dict[str, Any]:
    rev = int(nm_sync.get("revision") or 1)
    bucket = _netmirror_ready_db.get(room_code)
    if not bucket or int(bucket.get("revision") or 0) != rev:
        bucket = {
            "revision": rev,
            "wasPlayingBeforeWait": False,
            "members": {},
        }
        _netmirror_ready_db[room_code] = bucket
    return bucket


def _build_netmirror_wait_payload(
    room_code: str, nm_sync: Optional[dict[str, Any]]
) -> dict[str, Any]:
    if not nm_sync or not nm_sync.get("url"):
        return {
            "type": "NETMIRROR_WAIT_STATUS",
            "roomCode": room_code,
            "revision": 0,
            "allReady": True,
            "waitingUsers": [],
            "wasPlayingBeforeWait": False,
            "members": [],
        }
    bucket = _get_netmirror_wait_bucket(room_code, nm_sync)
    raw_members = bucket.get("members") or {}
    connected = set(room_manager.get_members(room_code))
    waiting_users, members_detail = build_wait_members_summary(raw_members, connected)
    return {
        "type": "NETMIRROR_WAIT_STATUS",
        "roomCode": room_code,
        "revision": int(nm_sync.get("revision") or 1),
        "allReady": len(waiting_users) == 0,
        "waitingUsers": waiting_users,
        "wasPlayingBeforeWait": bool(bucket.get("wasPlayingBeforeWait", False)),
        "members": members_detail,
    }


def _live_netmirror_time(nm_sync: dict[str, Any], now_ms: int) -> float:
    serialized = RoomRepository.serialize_netmirror_sync(nm_sync, now_ms=now_ms)
    if serialized and isinstance(serialized.get("currentTime"), (int, float)):
        return max(0.0, float(serialized["currentTime"]))
    return max(0.0, float(nm_sync.get("currentTime") or 0.0))


def _make_netmirror_sync_broadcast_payload(
    *,
    action: str,
    updated_nm: dict[str, Any],
    playing: bool,
    current_time: float,
    playback_rate: float,
    duration: float,
    revision: int,
    sync_seq: int,
    operation_id: str,
    actor_username: str,
    room_code: str,
    now_ms: int,
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "action": action,
        "url": updated_nm.get("url"),
        "title": updated_nm.get("title") or "NetMirror",
        "hasVideoControl": bool(updated_nm.get("hasVideoControl", True)),
        "playing": playing,
        "currentTime": current_time,
        "playbackRate": playback_rate,
        "duration": duration,
        "revision": revision,
        "syncSeq": sync_seq,
        "operationId": operation_id,
        "updatedBy": actor_username,
        "sender": actor_username,
        "controllerUsername": actor_username,
        "isController": True,
        "roomCode": room_code,
        "serverTimestamp": now_ms,
        "updatedAtMs": now_ms,
    }
    if extra:
        payload.update(extra)
    return payload


async def _evaluate_netmirror_wait_barrier(
    room_code: str,
    room_doc: dict[str, Any],
    mongo_db,
    *,
    actor_username: str,
    now_ms: int,
    preferred_time: Optional[float] = None,
) -> None:
    """Pause Server 2 NetMirror playback while any participant buffers, or resume when all are ready."""
    nm_sync = room_doc.get("netmirrorSync") or {}
    if not nm_sync.get("url"):
        return
    bucket = _get_netmirror_wait_bucket(room_code, nm_sync)
    wait_payload = _build_netmirror_wait_payload(room_code, nm_sync)
    rev = int(nm_sync.get("revision") or 1)
    rate = float(nm_sync.get("playbackRate", 1.0) or 1.0)
    dur = float(nm_sync.get("duration", 0.0) or 0.0)

    if not wait_payload["allReady"]:
        if bool(nm_sync.get("playing", False)):
            bucket["wasPlayingBeforeWait"] = True
            wait_payload["wasPlayingBeforeWait"] = True
            paused_time = (
                max(0.0, float(preferred_time))
                if preferred_time is not None
                else _live_netmirror_time(nm_sync, now_ms)
            )
            op_id = f"nm_wait_{secrets.token_hex(6)}"
            updated_doc = None
            if mongo_db is not None:
                updated_doc = await RoomRepository(mongo_db).update_netmirror_playback(
                    room_code,
                    playing=False,
                    current_time=paused_time,
                    playback_rate=rate,
                    duration=dur,
                    updated_by=actor_username,
                    updated_at_ms=now_ms,
                    operation_id=op_id,
                    expected_revision=rev,
                )
            updated_nm = (updated_doc or {}).get("netmirrorSync") or nm_sync
            seq = int(updated_nm.get("syncSeq") or (int(nm_sync.get("syncSeq") or 1) + 1))
            await room_manager.broadcast(
                f"/topic/room/{room_code}/sync",
                json.dumps(
                    _make_netmirror_sync_broadcast_payload(
                        action="NETMIRROR_PAUSE",
                        updated_nm=updated_nm,
                        playing=False,
                        current_time=paused_time,
                        playback_rate=rate,
                        duration=dur,
                        revision=rev,
                        sync_seq=seq,
                        operation_id=op_id,
                        actor_username=actor_username,
                        room_code=room_code,
                        now_ms=now_ms,
                        extra={
                            "pausedForLoading": True,
                            "waitingUsers": wait_payload["waitingUsers"],
                        },
                    )
                ),
            )
        await room_manager.broadcast(f"/topic/room/{room_code}/sync", json.dumps(wait_payload))
        return

    await room_manager.broadcast(f"/topic/room/{room_code}/sync", json.dumps(wait_payload))
    if bucket.get("wasPlayingBeforeWait"):
        bucket["wasPlayingBeforeWait"] = False
        resume_time = max(0.0, float(nm_sync.get("currentTime") or 0.0))
        op_id = f"nm_resume_{secrets.token_hex(6)}"
        updated_doc = None
        if mongo_db is not None:
            updated_doc = await RoomRepository(mongo_db).update_netmirror_playback(
                room_code,
                playing=True,
                current_time=resume_time,
                playback_rate=rate,
                duration=dur,
                updated_by=actor_username,
                updated_at_ms=now_ms,
                operation_id=op_id,
                expected_revision=rev,
            )
        if mongo_db is not None and updated_doc is None:
            return
        updated_nm = (updated_doc or {}).get("netmirrorSync") or nm_sync
        seq = int(updated_nm.get("syncSeq") or (int(nm_sync.get("syncSeq") or 1) + 1))
        await room_manager.broadcast(
            f"/topic/room/{room_code}/sync",
            json.dumps(
                _make_netmirror_sync_broadcast_payload(
                    action="NETMIRROR_PLAY",
                    updated_nm=updated_nm,
                    playing=True,
                    current_time=resume_time,
                    playback_rate=rate,
                    duration=dur,
                    revision=rev,
                    sync_seq=seq,
                    operation_id=op_id,
                    actor_username=actor_username,
                    room_code=room_code,
                    now_ms=now_ms,
                    extra={"resumedFromWait": True},
                )
            ),
        )


def _invalidate_playback_session_cache(
    *,
    session_id: Optional[str] = None,
    room_code: Optional[str] = None,
    username: Optional[str] = None,
    user_id: Optional[str] = None,
) -> None:
    if session_id:
        for k in [k for k in _playback_session_auth_cache if k[1] == session_id]:
            _playback_session_auth_cache.pop(k, None)
    if room_code:
        for k, (sdoc, _exp) in list(_playback_session_auth_cache.items()):
            if sdoc.get("roomCode") == room_code:
                _playback_session_auth_cache.pop(k, None)
        for k in [k for k in _room_member_auth_cache if k[1] == room_code and (username is None or k[2] == username)]:
            _room_member_auth_cache.pop(k, None)
    if user_id:
        uid_str = str(user_id)
        for k in [k for k in _stream_drive_cred_cache if k[1] == uid_str]:
            _stream_drive_cred_cache.pop(k, None)
        for k, (sdoc, _exp) in list(_playback_session_auth_cache.items()):
            if str(sdoc.get("ownerUserId") or "") == uid_str:
                _playback_session_auth_cache.pop(k, None)


def _cancel_room_seek_barrier(room_code: str) -> dict[str, Any] | None:
    barrier = _room_seek_barriers.pop(room_code, None)
    if barrier:
        task = barrier.get("timerTask")
        if task is not None and not task.done():
            task.cancel()
    return barrier


async def _complete_coordinated_seek_barrier(room_code: str, barrier: dict, *, reason: str) -> None:
    """Finish a coordinated seek barrier and broadcast synchronized scheduled resume timestamp."""
    if _room_seek_barriers.get(room_code) is not barrier:
        return
    _room_seek_barriers.pop(room_code, None)
    timer_task = barrier.get("timerTask")
    current_task = asyncio.current_task()
    if timer_task is not None and timer_task is not current_task and not timer_task.done():
        timer_task.cancel()

    now_ms = int(time.time() * 1000)
    elapsed_ms = max(0.0, float(now_ms - int(barrier.get("startedAtMs") or now_ms)))
    playback_metrics.record_seek_barrier(
        room_code,
        completed=(reason == "ALL_READY"),
        timed_out=(reason != "ALL_READY"),
        duration_ms=elapsed_ms,
    )

    scheduled_start_ms = now_ms + COORDINATED_RESUME_LEAD_MS
    target_time = float(barrier.get("targetTime") or 0.0)
    pb_rate = float(barrier.get("playbackRate") or 1.0)
    op_id = barrier.get("operationId")
    controller_username = barrier.get("controllerUsername") or ""
    controller_user_id = barrier.get("controllerUserId")

    mongo_db = get_mongo_database()
    if mongo_db is not None:
        try:
            await RoomRepository(mongo_db).update_playback_state(
                room_code,
                action_type="SEEK_RESUME",
                current_time=target_time,
                updated_by_id=controller_user_id,
                playback_rate=pb_rate,
                operation_id=op_id,
                scheduled_start_at=scheduled_start_ms,
                force_playing=True,
                media_id=barrier.get("mediaId"),
            )
        except Exception:
            pass

    existing_rt = room_playback_runtime.get(room_code, {})
    seq = _next_sync_seq(room_code)
    duration_val = float(barrier.get("duration") or existing_rt.get("duration") or 0.0)
    room_playback_runtime[room_code] = {
        "currentTime": target_time,
        "playing": True,
        "playbackRate": pb_rate,
        "provider": barrier.get("provider") or existing_rt.get("provider"),
        "fileId": barrier.get("fileId") or existing_rt.get("fileId"),
        "mediaId": barrier.get("mediaId") or existing_rt.get("mediaId"),
        "updatedAtMs": now_ms,
        "syncSeq": seq,
        "operationId": op_id,
        "scheduledStartAt": scheduled_start_ms,
        "controllerUsername": controller_username,
        "duration": duration_val,
    }
    await room_manager.broadcast(
        f"/topic/room/{room_code}/sync",
        json.dumps(
            {
                "action": "PLAY",
                "reason": "COORDINATED_SEEK_RESUME",
                "resumeReason": reason,
                "roomCode": room_code,
                "sender": controller_username,
                "controllerUsername": controller_username,
                "isController": True,
                "playing": True,
                "isPlaying": True,
                "currentTime": target_time,
                "currentPosition": target_time,
                "duration": duration_val,
                "playbackRate": pb_rate,
                "operationId": op_id,
                "playbackRevision": seq,
                "syncSeq": seq,
                "scheduledStartAt": scheduled_start_ms,
                "serverTimestamp": now_ms,
                "status": "playing",
                "updated_at": now_ms,
                "ackedCount": len(barrier.get("ackedUsers") or ()),
                "expectedCount": len(barrier.get("expectedUsers") or ()),
            }
        ),
    )


def _next_sync_seq(room_code: str, *, min_floor: int = 0) -> int:
    prev = int(_sync_seq_counters.get(room_code, 0) or 0)
    next_val = max(prev, int(min_floor or 0)) + 1
    _sync_seq_counters[room_code] = next_val
    return next_val


def _parse_finite_float(
    raw_value: Any,
    *,
    default: float = 0.0,
    min_val: Optional[float] = None,
    max_val: Optional[float] = None,
    strict: bool = False,
) -> float:
    """Parse an untrusted numeric payload value, rejecting booleans, NaN, and Inf."""
    if raw_value is None or raw_value == "":
        val = float(default)
    elif isinstance(raw_value, bool):
        if strict:
            raise ValueError("Invalid boolean value for numeric field")
        val = float(default)
    else:
        val = float(raw_value)
        if not math.isfinite(val):
            raise ValueError("Numeric field must be finite")
    if min_val is not None:
        val = max(float(min_val), val)
    if max_val is not None:
        val = min(float(max_val), val)
    return val


def _parse_optional_duration(raw_value: Any, default: float = 0.0) -> float:
    """Parse client-reported media duration without allowing bad telemetry to break sync."""
    try:
        return _parse_finite_float(raw_value, default=default, min_val=0.0, strict=False)
    except (TypeError, ValueError):
        return max(0.0, float(default or 0.0))


def _parse_finite_int(raw_value: Any) -> Optional[int]:
    """Parse an optional integer timestamp safely without raising on malformed client inputs."""
    if raw_value is None or raw_value == "" or isinstance(raw_value, bool):
        return None
    try:
        num = float(raw_value)
        if not math.isfinite(num):
            return None
        return int(num)
    except (TypeError, ValueError, OverflowError):
        return None


def _clear_user_room_location(room_code: str, username: str) -> bool:
    bucket = room_locations_db.get(room_code)
    if not bucket:
        return False
    removed = bucket.pop(username, None) is not None
    if not bucket:
        room_locations_db.pop(room_code, None)
    return removed


def _clear_all_room_locations(room_code: str) -> None:
    room_locations_db.pop(room_code, None)


def _format_approximate_region(lat: float, lng: float) -> str:
    ns = "N" if lat >= 0 else "S"
    ew = "E" if lng >= 0 else "W"
    return f"~{abs(lat):.2f}° {ns}, {abs(lng):.2f}° {ew}"


def _validate_and_round_coordinates(latitude: object, longitude: object) -> tuple[float, float]:
    if latitude is None or longitude is None or isinstance(latitude, bool) or isinstance(longitude, bool):
        raise ValueError("Latitude and longitude must be finite numbers.")
    try:
        raw_lat = float(latitude)
        raw_lng = float(longitude)
    except (TypeError, ValueError) as exc:
        raise ValueError("Latitude and longitude must be valid numbers.") from exc
    if not (math.isfinite(raw_lat) and math.isfinite(raw_lng)):
        raise ValueError("Latitude and longitude must be finite numbers.")
    if raw_lat < -90.0 or raw_lat > 90.0 or raw_lng < -180.0 or raw_lng > 180.0:
        raise ValueError("Coordinates out of valid range (latitude [-90, 90], longitude [-180, 180]).")
    return round(raw_lat, 2), round(raw_lng, 2)


def _store_room_approximate_location(
    *,
    room_code: str,
    username: str,
    full_name: Optional[str],
    latitude: float,
    longitude: float,
) -> tuple[dict, bool]:
    now_mono = time.monotonic()
    bucket = room_locations_db.setdefault(room_code, {})
    prev_loc = bucket.get(username)
    changed = (
        prev_loc is None
        or abs(latitude - float(prev_loc.get("latitude", 0.0))) > 1e-4
        or abs(longitude - float(prev_loc.get("longitude", 0.0))) > 1e-4
        or (now_mono - float(prev_loc.get("_monoTs", 0.0))) >= 45.0
    )
    loc = {
        "username": username,
        "roomCode": room_code,
        "fullName": full_name or username,
        "latitude": latitude,
        "longitude": longitude,
        "approximateRegion": _format_approximate_region(latitude, longitude),
        "enabled": True,
        "lastUpdated": format_iso_utc(utc_now()),
        "_monoTs": now_mono,
    }
    bucket[username] = loc
    return {k: v for k, v in loc.items() if k != "_monoTs"}, changed

EMAIL_VALIDATION_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
USERNAME_VALIDATION_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _validate_registration_inputs(
    username: str,
    email: str,
    password: str,
    confirm_password: str,
    full_name: Optional[str] = None,
) -> tuple[str, str, Optional[str]]:
    clean_full_name: Optional[str] = None
    if full_name is not None:
        stripped_name = full_name.strip()
        if len(stripped_name) < 2 or len(stripped_name) > 80:
            raise ValueError("Full name must be between 2 and 80 characters.")
        clean_full_name = stripped_name

    clean_username = (username or "").strip()
    if not USERNAME_VALIDATION_RE.match(clean_username):
        raise ValueError("Username must be 3-32 characters using letters, numbers, '_', '.', or '-'.")

    norm_email = normalize_email(email)
    if not norm_email or len(norm_email) > 254 or not EMAIL_VALIDATION_RE.match(norm_email) or ".." in norm_email:
        raise ValueError("Please enter a valid email address.")

    if not password or len(password) < 8 or len(password) > 128 or len(password.encode("utf-8")) > MAX_BCRYPT_PASSWORD_BYTES:
        raise ValueError("Password must be between 8 and 72 bytes.")
    if not any(ch.isupper() for ch in password) or not any(ch.islower() for ch in password) or not any(ch.isdigit() for ch in password):
        raise ValueError("Password must include uppercase, lowercase, and numeric characters.")

    if password != confirm_password:
        raise ValueError("Passwords do not match.")

    return clean_username, norm_email, clean_full_name


class SlidingWindowRateLimiter:
    """Thread-safe bounded sliding-window rate limiter for auth and room password checks."""

    def __init__(self, *, max_attempts: int, window_seconds: int, max_keys: int = 4096) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.window_seconds = max(1, int(window_seconds))
        self.max_keys = max(100, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def check(self, key: str) -> int:
        """Return 0 if allowed, or retry_after_seconds (>0) if limit reached."""
        if not key:
            return 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                return 0
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._buckets.pop(key, None)
                return 0
            self._buckets.move_to_end(key)
            if len(dq) >= self.max_attempts:
                return max(1, int(math.ceil(dq[0] + self.window_seconds - now)))
            return 0

    def record_failure(self, key: str) -> int:
        """Record a failed attempt and return current retry_after_seconds if limit reached."""
        if not key:
            return 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                while len(self._buckets) >= self.max_keys:
                    self._buckets.popitem(last=False)
                dq = deque()
                self._buckets[key] = dq
            else:
                self._buckets.move_to_end(key)
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.max_attempts:
                return max(1, int(math.ceil(dq[0] + self.window_seconds - now)))
            return 0

    def reset(self, key: str) -> None:
        if not key:
            return
        with self._lock:
            self._buckets.pop(key, None)


_login_rate_limiter = SlidingWindowRateLimiter(max_attempts=10, window_seconds=300)
_login_ip_flood_limiter = SlidingWindowRateLimiter(max_attempts=60, window_seconds=300)
_verify_rate_limiter = SlidingWindowRateLimiter(max_attempts=10, window_seconds=600)
_verify_ip_flood_limiter = SlidingWindowRateLimiter(max_attempts=60, window_seconds=600)
_link_rate_limiter = SlidingWindowRateLimiter(max_attempts=8, window_seconds=300)
_link_ip_flood_limiter = SlidingWindowRateLimiter(max_attempts=50, window_seconds=300)
_room_join_rate_limiter = SlidingWindowRateLimiter(max_attempts=10, window_seconds=300)
_public_library_write_rate_limiter = SlidingWindowRateLimiter(max_attempts=15, window_seconds=600)
_public_library_read_rate_limiter = SlidingWindowRateLimiter(max_attempts=180, window_seconds=60)
_desktop_handoff_create_limiter = SlidingWindowRateLimiter(max_attempts=25, window_seconds=300)
_desktop_handoff_exchange_limiter = SlidingWindowRateLimiter(max_attempts=30, window_seconds=300)


def reset_security_rate_limiters() -> None:
    for lim in (
        _login_rate_limiter,
        _login_ip_flood_limiter,
        _verify_rate_limiter,
        _verify_ip_flood_limiter,
        _link_rate_limiter,
        _link_ip_flood_limiter,
        _room_join_rate_limiter,
        _public_library_write_rate_limiter,
        _public_library_read_rate_limiter,
        _desktop_handoff_create_limiter,
        _desktop_handoff_exchange_limiter,
    ):
        lim._buckets.clear()
    reset_otp_verify_limiters()


def _extract_client_ip(request: Request) -> str:
    """Resolve client IP without trusting client-spoofed leftmost X-Forwarded-For values."""
    trust_proxy = (
        os.getenv("TRUST_PROXY_HEADERS", "").lower() == "true"
        or os.getenv("RENDER", "").lower() == "true"
        or _is_vercel_runtime()
        or bool(os.getenv("K_SERVICE", "").strip())
    )
    if trust_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            for candidate in reversed(forwarded.split(",")):
                clean = candidate.strip()
                if not clean:
                    continue
                try:
                    ipaddress.ip_address(clean)
                    return clean
                except ValueError:
                    continue
    return request.client.host if request.client else ""


# Pydantic models for request validation
class RegisterRequest(BaseModel):
    fullName: Optional[str] = None
    username: str
    email: str
    password: str
    confirmPassword: str
    accountType: Optional[str] = "VIEWER"
    role: Optional[str] = None


class AdminAuthorizationCreateRequest(BaseModel):
    email: str
    expiresInHours: Optional[int] = 168


class RoomPermissionUpdateRequest(BaseModel):
    roomRole: Optional[str] = None
    permissionLevel: Optional[str] = None
    canManageParticipants: Optional[bool] = None


class RoomRoleUpdateRequest(BaseModel):
    roomRole: str


class RoomSettingsUpdateRequest(BaseModel):
    name: Optional[str] = None
    chatLocked: Optional[bool] = None


class RoomExternalWebsiteUpdateRequest(BaseModel):
    url: str
    title: Optional[str] = None


class RoomNetMirrorUpdateRequest(BaseModel):
    url: str = NETMIRROR_DEFAULT_URL


class RoomYouTubeUpdateRequest(BaseModel):
    url: str
    title: Optional[str] = None


class RoomChatModerationRequest(BaseModel):
    muted: bool


class RoomLocationSharingRequest(BaseModel):
    enabled: bool
    latitude: Optional[float] = None
    longitude: Optional[float] = None


class RoomLocationUpdateRequest(BaseModel):
    latitude: float
    longitude: float

class VerifyEmailRequest(BaseModel):
    email: str
    pin: str

class ResendVerificationRequest(BaseModel):
    email: str

class LoginRequest(BaseModel):
    username: Optional[str] = None
    identifier: Optional[str] = None
    email: Optional[str] = None
    password: str
    expectedRole: Optional[str] = None

class GoogleAuthRequest(BaseModel):
    credential: Optional[str] = None
    idToken: Optional[str] = None
    expectedRole: Optional[str] = None
    accountType: Optional[str] = None

class GoogleLinkRequest(BaseModel):
    linkToken: str
    password: str
    expectedRole: Optional[str] = None
    accountType: Optional[str] = None

class RoomRequest(BaseModel):
    name: str
    password: Optional[str] = None

class JoinRoomRequest(BaseModel):
    password: Optional[str] = None
    handoffGrant: Optional[str] = None


class DesktopHandoffCreateRequest(BaseModel):
    nextPath: Optional[str] = "/movies?server=2"


class DesktopHandoffExchangeRequest(BaseModel):
    code: str


class RoomNetMirrorSyncUpdateRequest(BaseModel):
    url: str
    title: Optional[str] = None
    hasVideoControl: Optional[bool] = True

class LocalVideoMetadataRequest(BaseModel):
    title: str
    fileName: str
    size: int
    duration: float
    resolution: Optional[str] = "Unknown"
    checksum: Optional[str] = None


class SignedVideoUploadInitRequest(BaseModel):
    fileName: str
    contentType: Optional[str] = "video/mp4"
    fileSize: Optional[int] = None
    title: Optional[str] = None
    description: Optional[str] = None


class SignedVideoUploadCompleteRequest(BaseModel):
    uploadToken: str
    title: Optional[str] = None
    description: Optional[str] = None
    duration: Optional[float] = None
    checksum: Optional[str] = None

# Video serializer
def serialize_video(v):
    if not v:
        return None
    return {
        "id": v.id,
        "title": v.title,
        "description": v.description,
        "fileName": v.local_path,
        "contentType": v.content_type,
        "size": v.file_size,
        "duration": v.duration,
        "thumbnailUrl": None,
        "uploadDate": v.upload_date,
        "checksum": v.checksum,
        "downloadUrl": v.download_url,
        "source": v.source,
        "driveFileId": v.drive_file_id,
        "resolution": v.resolution
    }

def _get_room_repo() -> RoomRepository:
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")
    return RoomRepository(mongo_db)


def _get_membership_repo() -> RoomMembershipRepository:
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB membership database is unavailable")
    return RoomMembershipRepository(mongo_db)


def _compute_live_playback_snapshot(room_doc: dict, now_ms: Optional[int] = None) -> dict:
    """Compute live authoritative playback timestamp without mutating MongoDB or disrupting watchers."""
    ts_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    code = str(room_doc.get("code") or "")
    playback = room_doc.get("playbackState") or {}
    current_video = room_doc.get("currentVideo") or {}
    runtime = room_playback_runtime.get(code, {})

    db_updated_ms: Optional[int] = None
    if playback.get("lastUpdatedAt") is not None:
        try:
            db_updated_ms = int(playback["lastUpdatedAt"].timestamp() * 1000)
        except Exception:
            db_updated_ms = None

    rt_updated_ms = runtime.get("updatedAtMs")
    use_runtime = (
        rt_updated_ms is not None
        and runtime.get("currentTime") is not None
        and (db_updated_ms is None or int(rt_updated_ms) >= db_updated_ms)
    )

    if use_runtime:
        base_time = float(runtime.get("currentTime") or 0.0)
        ref_ms = int(rt_updated_ms)
        is_playing_now = bool(runtime.get("playing", playback.get("playing", False)))
        pb_rate = float(runtime.get("playbackRate", playback.get("playbackRate", 1.0)) or 1.0)
        op_id = runtime.get("operationId") or playback.get("operationId")
        scheduled_start_ms = runtime.get("scheduledStartAt")
        media_id = runtime.get("mediaId") or playback.get("mediaId")
        rev = max(int(runtime.get("syncSeq", 0) or 0), int(playback.get("playbackRevision", 0) or 0))
    else:
        base_time = float(playback.get("currentTime") or 0.0)
        ref_ms = int(rt_updated_ms) if rt_updated_ms is not None else db_updated_ms
        is_playing_now = bool(playback.get("playing", False))
        pb_rate = float(playback.get("playbackRate", runtime.get("playbackRate", 1.0)) or 1.0)
        op_id = playback.get("operationId") or runtime.get("operationId")
        scheduled_start_ms = playback.get("scheduledStartAt")
        media_id = playback.get("mediaId") or runtime.get("mediaId")
        rev = max(int(playback.get("playbackRevision", 0) or 0), int(runtime.get("syncSeq", 0) or 0))

    live_time = base_time
    if is_playing_now and ref_ms:
        effective_start_ms = int(scheduled_start_ms) if isinstance(scheduled_start_ms, (int, float)) and int(scheduled_start_ms) > int(ref_ms) else int(ref_ms)
        elapsed_s = max(0.0, (ts_ms - effective_start_ms) / 1000.0)
        live_time = base_time + (elapsed_s * pb_rate)

    if media_id is None:
        if room_doc.get("currentVideoId") is not None:
            media_id = str(room_doc["currentVideoId"])
        elif room_doc.get("currentPublicLibraryItemId") is not None:
            media_id = str(room_doc["currentPublicLibraryItemId"])
        elif room_doc.get("currentVideoLegacyId") is not None:
            media_id = str(room_doc["currentVideoLegacyId"])

    return {
        "roomId": str(room_doc.get("_id") or ""),
        "mediaId": media_id,
        "playing": is_playing_now,
        "isPlaying": is_playing_now,
        "currentTime": max(0.0, float(live_time)),
        "currentPosition": max(0.0, float(live_time)),
        "playbackRate": pb_rate,
        "updatedAtMs": ts_ms,
        "syncSeq": rev,
        "playbackRevision": rev,
        "operationId": op_id,
        "scheduledStartAt": int(scheduled_start_ms) if scheduled_start_ms is not None else None,
        "provider": runtime.get("provider"),
        "fileId": runtime.get("fileId"),
        "controllerUsername": runtime.get("controllerUsername"),
        "lastUpdatedById": str(playback.get("lastUpdatedById") or room_doc.get("creatorId") or ""),
        # Duration is room media metadata, not client telemetry.  Prefer the
        # selected video's probed duration so late joiners share one timeline.
        "duration": float(
            runtime.get("duration")
            or current_video.get("duration")
            or current_video.get("durationSeconds")
            or 0.0
        ),
    }


_UNSET = object()


async def serialize_room_async(
    room_doc: Optional[dict],
    mongo_db=None,
    *,
    include_playback_state: bool = False,
    viewer_username: Optional[str] = None,
    viewer_user_id: Optional[str] = None,
    preloaded_video: Any = _UNSET,
    preloaded_creator: Any = _UNSET,
    preloaded_membership: Any = _UNSET,
) -> Optional[dict]:
    """Serialize a MongoDB room document cleanly from MongoDB collections."""
    if not room_doc:
        return None
    if mongo_db is None:
        mongo_db = get_mongo_database()

    current_video_doc = None
    if preloaded_video is not _UNSET:
        current_video_doc = preloaded_video
    elif room_doc.get("currentVideoId") is not None and mongo_db is not None:
        current_video_doc = await VideoRepository(mongo_db).get_by_id(room_doc["currentVideoId"])
    elif room_doc.get("currentVideoLegacyId") is not None and mongo_db is not None:
        current_video_doc = await VideoRepository(mongo_db).get_by_legacy_id(
            int(room_doc["currentVideoLegacyId"])
        )

    current_video_payload: dict[str, Any] | None = None
    if current_video_doc is None and room_doc.get("currentPublicLibraryItemId") is not None and mongo_db is not None:
        pub_item_doc = await PublicDriveItemRepository(mongo_db).get_by_id(
            room_doc["currentPublicLibraryItemId"]
        )
        if pub_item_doc is not None:
            grant = (
                sign_public_stream_grant(
                    item_id=str(pub_item_doc["_id"]),
                    user_id=str(viewer_user_id),
                )
                if viewer_user_id and pub_item_doc.get("category") == "video" and pub_item_doc.get("available", True)
                else None
            )
            current_video_payload = PublicDriveItemRepository.serialize_item(
                pub_item_doc,
                stream_grant=grant,
            )

    creator_doc = None
    if preloaded_creator is not _UNSET:
        creator_doc = preloaded_creator
    elif mongo_db is not None and room_doc.get("creatorId") is not None:
        creator_doc = await UserRepository(mongo_db).get_by_id(room_doc["creatorId"])

    payload = RoomRepository.serialize_room(
        room_doc,
        current_video_doc=current_video_doc,
        current_video_payload=current_video_payload,
        creator_doc=creator_doc,
        include_playback_state=include_playback_state,
    )
    if payload is not None and include_playback_state and isinstance(payload.get("playbackState"), dict):
        live = _compute_live_playback_snapshot(room_doc)
        payload["playbackState"]["playing"] = live["playing"]
        payload["playbackState"]["isPlaying"] = live["isPlaying"]
        payload["playbackState"]["currentTime"] = live["currentTime"]
        payload["playbackState"]["currentPosition"] = live["currentPosition"]
        payload["playbackState"]["playbackRate"] = live["playbackRate"]
        payload["playbackState"]["serverTimestamp"] = live["updatedAtMs"]
        payload["playbackState"]["syncSeq"] = live["syncSeq"]
        payload["playbackState"]["playbackRevision"] = live["playbackRevision"]
        payload["playbackState"]["operationId"] = live.get("operationId")
        payload["playbackState"]["scheduledStartAt"] = live.get("scheduledStartAt")
        payload["playbackState"]["mediaId"] = live.get("mediaId")
        if live.get("controllerUsername"):
            payload["playbackState"]["controllerUsername"] = live["controllerUsername"]
    if payload is not None and creator_doc is not None and creator_doc.get("legacyId") is not None:
        payload["creator"]["id"] = int(creator_doc["legacyId"])

    if payload is not None and viewer_username:
        is_owner = bool(viewer_user_id and RoomRepository.is_creator(room_doc, viewer_user_id))
        if preloaded_membership is not _UNSET:
            membership_doc = preloaded_membership
        else:
            membership_doc = None
            if not is_owner and mongo_db is not None:
                membership_doc = await RoomMembershipRepository(mongo_db).get_membership(
                    room_code=room_doc["code"], username=viewer_username
                )
        if membership_doc is not None and not bool(membership_doc.get("active", True)):
            membership_doc = None
        if is_owner or membership_doc is not None:
            room_role = resolve_effective_room_role(membership_doc, is_creator=is_owner)
        else:
            room_role = None
        is_room_admin = room_role == ROOM_ROLE_ADMIN
        payload["myRoomRole"] = room_role
        payload["isCreator"] = is_owner
        payload["myRoomPermission"] = (
            "OWNER"
            if is_owner
            else (PERMISSION_FULL_ACCESS if is_room_admin else PERMISSION_STANDARD)
        )
        payload["canControlPlayback"] = is_room_admin
        payload["canManageParticipants"] = is_room_admin
        payload["canManageSettings"] = is_room_admin
        payload["canModerateChat"] = is_room_admin
        payload["myChatMuted"] = bool(
            not is_room_admin and membership_doc and membership_doc.get("chatMuted", False)
        )
        payload["fullAccessCapabilities"] = list(ROOM_FULL_ACCESS_CAPABILITIES)
    return payload


# Legacy synchronous room/membership helpers removed (replaced by MongoDB async helpers).

# Dependency to retrieve the current user from JWT token
async def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization Header")
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid Authorization Scheme")
    token = authorization[len("Bearer "):]
    try:
        username = verify_jwt(token)
        user_doc = await _get_user_repo().get_by_username(username)
        if not user_doc:
            raise HTTPException(status_code=401, detail="User not found")
        if not bool(user_doc.get("active", True)):
            raise HTTPException(status_code=401, detail="User account is inactive")
        _cache_user_summary(user_doc)
        return {
            "id": _api_user_id(user_doc),
            "mongoId": str(user_doc["_id"]),
            "username": user_doc["username"],
            "role": user_doc.get("role") or "ROLE_VIEWER",
            "isTeamMember": bool(user_doc.get("isTeamMember", False)),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=401, detail=str(e))


def _normalize_requested_login_role(expected_role: Optional[str]) -> Optional[str]:
    clean = (expected_role or "").strip().upper()
    if clean in {"ADMIN", "ROLE_ADMIN"}:
        return "ADMIN"
    if clean in {"VIEWER", "ROLE_VIEWER", "USER", "ROLE_USER"}:
        return "VIEWER"
    return None


def _normalize_account_type(account_type: Optional[str]) -> str:
    clean = (account_type or "").strip().upper()
    if not clean or clean in {"VIEWER", "ROLE_VIEWER", "USER", "ROLE_USER"}:
        return "VIEWER"
    if clean in {"ADMIN", "ROLE_ADMIN"}:
        return "ADMIN"
    raise ValueError("Invalid account type. Choose Viewer or Admin.")


async def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user.get("role") != "ROLE_ADMIN":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return user


async def require_team_member(user: dict = Depends(get_current_user)) -> dict:
    if user.get("role") != "ROLE_ADMIN" or not bool(user.get("isTeamMember", False)):
        raise HTTPException(status_code=403, detail="Movbee internal team privileges required")
    return user


async def _get_accessible_room_codes_for_user(mongo_db, user: dict) -> set[str]:
    room_codes = await RoomMembershipRepository(mongo_db).get_user_active_room_codes(user["username"])
    owned_rooms = await RoomRepository(mongo_db).list_rooms(active_only=True)
    for r in owned_rooms:
        if RoomRepository.is_creator(r, user["mongoId"]) and r.get("code"):
            room_codes.add(str(r["code"]).upper())
    return room_codes


# ── MongoDB Async Room Authorization Helpers (Stage 3B.1 REST endpoints) ──────
async def ensure_room_membership_async(
    room_code: str,
    username: str,
    *,
    verified_user_id: Optional[str] = None,
) -> dict:
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    room_doc = await RoomRepository(mongo_db).get_by_code(room_code)
    if not room_doc:
        raise HTTPException(status_code=404, detail="Room not found")
    if not bool(room_doc.get("active", True)):
        raise HTTPException(status_code=410, detail="Room session has ended")

    check_user_ref: Any = verified_user_id
    if check_user_ref is None:
        user_doc = await UserRepository(mongo_db).get_by_username(username)
        if not user_doc or not bool(user_doc.get("active", True)):
            raise HTTPException(status_code=401, detail="User not found or inactive")
        check_user_ref = user_doc["_id"]

    if RoomRepository.is_creator(room_doc, check_user_ref):
        return room_doc

    is_member = await RoomMembershipRepository(mongo_db).is_active_member(
        room_code=room_code, username=username
    )
    if not is_member:
        raise HTTPException(status_code=403, detail="Unauthorized: You are not a member of this room")
    return room_doc


async def require_room_creator_async(room_code: str, user: dict) -> dict:
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    room_doc = await RoomRepository(mongo_db).get_by_code(room_code)
    if not room_doc:
        raise HTTPException(status_code=404, detail="Room not found")
    if not bool(room_doc.get("active", True)):
        raise HTTPException(status_code=410, detail="Room session has ended")

    user_doc = await UserRepository(mongo_db).get_by_username(user["username"])
    if not user_doc or not bool(user_doc.get("active", True)):
        raise HTTPException(status_code=401, detail="User not found or inactive")

    mongo_id = user.get("mongoId") or str(user_doc["_id"])
    if not RoomRepository.is_creator(room_doc, mongo_id):
        raise HTTPException(
            status_code=403,
            detail="Only the room owner can perform this action.",
        )
    return room_doc


async def require_room_admin_async(room_code: str, user: dict) -> dict:
    """Allow only the room creator or an active ROOM_ADMIN member of that specific room."""
    room_doc = await ensure_room_membership_async(
        room_code, user["username"], verified_user_id=user["mongoId"]
    )
    if RoomRepository.is_creator(room_doc, user["mongoId"]):
        return room_doc
    mongo_db = get_mongo_database()
    if mongo_db is not None and await RoomMembershipRepository(mongo_db).is_room_admin(
        room_code=room_doc["code"], username=user["username"]
    ):
        return room_doc
    raise HTTPException(
        status_code=403,
        detail="Only an authorized Room Admin can perform this action.",
    )


async def require_room_controller_async(room_code: str, user: dict) -> dict:
    """Allow room owner OR an active ROOM_ADMIN member of that room to manage media/playback."""
    return await require_room_admin_async(room_code, user)


async def require_room_permission_manager_async(room_code: str, user: dict) -> dict:
    """Allow any authorized ROOM_ADMIN of that room to grant/revoke ROOM_ADMIN on non-creator members."""
    return await require_room_admin_async(room_code, user)


async def require_room_participant_remover_async(room_code: str, user: dict) -> tuple[dict, bool]:
    """Allow any authorized ROOM_ADMIN of that room to remove non-creator participants."""
    room_doc = await require_room_admin_async(room_code, user)
    is_owner = RoomRepository.is_creator(room_doc, user["mongoId"])
    return room_doc, is_owner


async def has_room_full_access_async(room_code: str, username: str) -> bool:
    mongo_db = get_mongo_database()
    if mongo_db is None:
        return False
    room_doc = await RoomRepository(mongo_db).get_by_code(room_code)
    if room_doc and (room_doc.get("creator") or {}).get("username") == username:
        return True
    return await RoomMembershipRepository(mongo_db).is_room_admin(
        room_code=room_code, username=username
    )


async def _user_can_access_video_or_room(
    mongo_db,
    vdoc: dict[str, Any],
    *,
    user: dict,
    accessible_rooms: set[str],
) -> bool:
    if VideoRepository.can_user_access_video(
        vdoc,
        user_id=user["mongoId"],
        accessible_room_codes=accessible_rooms,
    ):
        return True
    if not accessible_rooms or mongo_db is None:
        return False
    target_oid = vdoc.get("_id")
    target_legacy = vdoc.get("legacyId")
    query: dict[str, Any] = {"code": {"$in": list(accessible_rooms)}, "active": True}
    or_clauses: list[dict[str, Any]] = []
    if target_oid is not None:
        or_clauses.append({"currentVideoId": target_oid})
    if target_legacy is not None:
        or_clauses.append({"currentVideoLegacyId": int(target_legacy)})
    if not or_clauses:
        return False
    query["$or"] = or_clauses
    matched_room = await RoomRepository(mongo_db).collection.find_one(query, {"_id": 1})
    return matched_room is not None


async def get_active_members_async(room_code: str) -> set[str]:
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    membership_docs = await RoomMembershipRepository(mongo_db).list_by_room_code(
        room_code, active_only=False
    )
    active_usernames = {
        doc["username"]
        for doc in membership_docs
        if bool(doc.get("active", True)) and doc.get("username")
    }
    deactivated_usernames = {
        doc["username"]
        for doc in membership_docs
        if not bool(doc.get("active", True)) and doc.get("username")
    }

    room_doc = await RoomRepository(mongo_db).get_by_code(room_code)
    creator_username = (room_doc.get("creator") or {}).get("username") if room_doc else None
    if creator_username and creator_username not in deactivated_usernames:
        active_usernames.add(creator_username)

    # Combine with in-memory connected members without ever overriding deactivated MongoDB memberships
    for connected_user in room_manager.get_members(room_code):
        if connected_user in active_usernames and connected_user not in deactivated_usernames:
            active_usernames.add(connected_user)

    return active_usernames


# REST Endpoints
@app.get("/health")
async def health_check():
    if _is_vercel_runtime():
        runtime = "vercel"
    elif os.getenv("K_SERVICE", "").strip():
        runtime = "cloud_run"
    elif _is_render_runtime():
        runtime = "render"
    else:
        runtime = "standard"
    ephemeral_fs = bool(
        _is_vercel_runtime()
        or os.getenv("K_SERVICE", "").strip()
        or (_is_render_runtime() and not os.getenv("UPLOAD_DIR", "").strip())
    )
    return {
        "status": "ok",
        "service": "movbee-backend",
        "runtime": runtime,
        "ephemeralFilesystem": ephemeral_fs,
        "registrationEnabled": is_registration_enabled(),
        "emailRegistrationEnabled": is_registration_enabled(),
        "googleRegistrationEnabled": is_google_registration_enabled(),
        "bridge": browser_control_plane.get_bridge_health(),
        "storage": get_storage_health_summary(),
    }


@app.get("/api/auth/registration-status")
async def get_registration_status():
    email_enabled = is_registration_enabled()
    google_enabled = is_google_registration_enabled()
    if email_enabled:
        message = None
    elif google_enabled:
        message = EMAIL_REGISTRATION_DISABLED_DETAIL
    else:
        message = REGISTRATION_DISABLED_DETAIL
    return {
        "registrationEnabled": email_enabled,
        "emailRegistrationEnabled": email_enabled,
        "googleRegistrationEnabled": google_enabled,
        "message": message,
    }


@app.get("/health/mongodb")
async def mongodb_health_check():
    health = await check_mongo_health()
    status_code = 200 if health.get("pingOk") else 503
    return JSONResponse(status_code=status_code, content=health)

def _build_existing_email_register_response(existing: dict[str, Any], norm_email: str) -> JSONResponse:
    """Return an accurate, security-safe registration response for an existing email record."""
    if existing.get("emailVerified") is False and (existing.get("authProvider") or "local") == "local":
        return JSONResponse(
            status_code=400,
            content={
                "code": "EMAIL_PENDING_VERIFICATION",
                "action": "VERIFY_EMAIL",
                "requiresVerification": True,
                "email": norm_email,
                "authProvider": "local",
                "message": "This email already has an unverified registration. Verify your email with the 6-digit PIN or request a new code.",
            },
        )
    if not bool(existing.get("active", True)):
        return JSONResponse(
            status_code=403,
            content={
                "code": "ACCOUNT_INACTIVE",
                "action": "CONTACT_SUPPORT",
                "authProvider": existing.get("authProvider") or "local",
                "message": "This account is inactive. Please contact an Admin or Support.",
            },
        )
    is_google_only = (
        (existing.get("authProvider") or "local") == "google"
        or (bool(existing.get("googleSub")) and not existing.get("passwordHash"))
    )
    if is_google_only:
        return JSONResponse(
            status_code=400,
            content={
                "code": "EMAIL_EXISTS_GOOGLE",
                "action": "GOOGLE_SIGN_IN",
                "authProvider": "google",
                "email": norm_email,
                "message": "An account with this email already uses Google Sign-In. Please continue with Google to sign in.",
            },
        )
    return JSONResponse(
        status_code=400,
        content={
            "code": "EMAIL_ALREADY_REGISTERED",
            "action": "SIGN_IN",
            "authProvider": existing.get("authProvider") or "local",
            "email": norm_email,
            "message": "An account with this email is already registered. Please sign in.",
        },
    )


def _build_otp_service(mongo_db: Any) -> OtpService:
    sender = None
    if send_verification_pin_email is not _REAL_SEND_VERIFICATION_PIN_EMAIL:
        async def _send_email(**kwargs):
            return await send_verification_pin_email(**kwargs)

        sender = _send_email

    return OtpService(
        mongo_db,
        email_sender=sender,
        secret=resolve_otp_secret(),
    )


async def _register_pending_account_with_otp(
    req: RegisterRequest | OtpSendRequest,
    request: Request,
) -> JSONResponse | dict[str, Any]:
    if not is_registration_enabled():
        return build_registration_disabled_response()

    try:
        clean_username, norm_email, clean_full_name = _validate_registration_inputs(
            req.username or "",
            req.email,
            req.password or "",
            req.confirmPassword or "",
            req.fullName,
        )
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"success": False, "code": "INVALID_INPUT", "message": str(exc)})
    requested_type = "VIEWER"

    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    if send_verification_pin_email is _REAL_SEND_VERIFICATION_PIN_EMAIL:
        provider_check = validate_email_provider_config(require_strict_resend=_is_production_runtime())
        if not provider_check.ok:
            return JSONResponse(
                status_code=503,
                content={
                    "success": False,
                    "code": provider_check.code or "EMAIL_PROVIDER_NOT_CONFIGURED",
                    "action": "GOOGLE_SIGN_IN",
                    "message": provider_check.message or "Email verification delivery is not configured.",
                },
            )

    repo = UserRepository(mongo_db)
    otp_service = _build_otp_service(mongo_db)
    client_ip = _extract_client_ip(request)

    by_username = await repo.get_by_username(clean_username)
    by_email = await repo.get_by_email(norm_email)

    pending_same_user = (
        by_username is not None
        and by_email is not None
        and by_username.get("_id") == by_email.get("_id")
        and by_username.get("emailVerified") is False
        and not bool(by_username.get("active", True))
        and (by_username.get("authProvider") or "local") == "local"
    )

    pending_same_username_typo_email = (
        not pending_same_user
        and by_username is not None
        and by_email is None
        and by_username.get("emailVerified") is False
        and not bool(by_username.get("active", True))
        and (by_username.get("authProvider") or "local") == "local"
        and await verify_password_async(req.password or "", by_username.get("passwordHash"))
    )

    if not pending_same_user and not pending_same_username_typo_email:
        if by_username is not None:
            return JSONResponse(status_code=400, content={"message": "Username is already taken!"})
        if by_email is not None:
            return _build_existing_email_register_response(by_email, norm_email)

    # Check rate limit against destination email, IP, and existing pending account ID so
    # typo-email recovery cannot bypass cooldowns or the hourly send quota.
    pending_rate_limit_user_id = (
        by_username["_id"]
        if (pending_same_user or pending_same_username_typo_email) and by_username is not None
        else None
    )
    try:
        await otp_service.rate_limiter.check_send_allowed(
            email=norm_email,
            purpose=OTP_PURPOSE_EMAIL_VERIFICATION,
            client_ip=client_ip,
            user_id=pending_rate_limit_user_id,
            enforce_cooldown=True,
        )
    except OtpRateLimitException as exc:
        cooldown_payload: dict[str, Any] = {
            "success": False,
            "code": exc.code,
            "message": str(exc),
            "retryAfter": exc.retry_after_seconds,
        }
        if pending_same_user and by_username is not None:
            cooldown_payload["action"] = "VERIFY_EMAIL"
            cooldown_payload["requiresVerification"] = True
            cooldown_payload["email"] = norm_email
            cooldown_payload["maskedEmail"] = mask_email(norm_email)
            cooldown_payload["pendingToken"] = create_pending_registration_token(
                user_id=str(by_username["_id"]),
                email=norm_email,
            )
        return JSONResponse(
            status_code=exc.status_code,
            headers={"Retry-After": str(exc.retry_after_seconds)},
            content=cooldown_payload,
        )

    hashed = await hash_password_async(req.password or "")
    old_typo_email: str | None = None
    try:
        if pending_same_user and by_username is not None:
            user_doc = await repo.update_pending_registration(
                by_username["_id"],
                password_hash=hashed,
                full_name=clean_full_name,
                requested_account_type=requested_type,
            )
            if user_doc is None:
                return JSONResponse(status_code=400, content={"message": "Unable to update pending registration."})
        elif pending_same_username_typo_email and by_username is not None:
            old_typo_email = by_username.get("email")
            updated_email_doc = await repo.update_pending_email(by_username["_id"], new_email=norm_email)
            if updated_email_doc is None:
                return JSONResponse(status_code=400, content={"message": "Unable to update pending registration."})
            user_doc = await repo.update_pending_registration(
                by_username["_id"],
                password_hash=hashed,
                full_name=clean_full_name,
                requested_account_type=requested_type,
            )
            if user_doc is None:
                return JSONResponse(status_code=400, content={"message": "Unable to update pending registration."})
            if old_typo_email and old_typo_email != norm_email:
                await otp_service.otp_repo.invalidate_active_otps(
                    email=old_typo_email,
                    purpose=OTP_PURPOSE_EMAIL_VERIFICATION,
                    reason="email_changed",
                )
        else:
            # Never trust client-supplied roles on public registration; start ROLE_USER until OTP + authorization verified.
            user_doc = await repo.create_user(
                username=clean_username,
                email=norm_email,
                email_verified=False,
                password_hash=hashed,
                role="ROLE_USER",
                active=False,
                auth_provider="local",
                full_name=clean_full_name,
                requested_account_type=requested_type,
            )
    except DuplicateResourceError:
        race_email = await repo.get_by_email(norm_email)
        if race_email is not None:
            return _build_existing_email_register_response(race_email, norm_email)
        if await repo.get_by_username(clean_username) is not None:
            return JSONResponse(status_code=400, content={"message": "Username is already taken!"})
        return JSONResponse(status_code=400, content={"message": "Username or email is already registered."})

    pending_token = create_pending_registration_token(user_id=str(user_doc["_id"]), email=norm_email)

    try:
        outcome = await otp_service.send_verification_otp(
            email=norm_email,
            user_id=user_doc["_id"],
            username=clean_username,
            client_ip=client_ip,
            purpose=OTP_PURPOSE_EMAIL_VERIFICATION,
            enforce_cooldown=False,
            check_rate_limit=False,
        )
    except (EmailConfigurationError, EmailDeliveryError) as exc:
        err_body: dict[str, Any] = {
            "success": False,
            "code": getattr(exc, "code", "OTP_DELIVERY_FAILED"),
            "action": "VERIFY_EMAIL",
            "requiresVerification": True,
            "email": norm_email,
            "maskedEmail": mask_email(norm_email),
            "pendingToken": pending_token,
            "message": str(exc) or "Failed to send verification code right now. Please try again.",
        }
        retry_after = getattr(exc, "retry_after_seconds", None)
        if retry_after:
            err_body["retryAfter"] = retry_after
        return JSONResponse(status_code=503, content=err_body)

    return {
        "success": True,
        "code": "OTP_SENT",
        "requiresVerification": True,
        "email": outcome.email,
        "maskedEmail": outcome.masked_email,
        "username": clean_username,
        "fullName": user_doc.get("fullName"),
        "accountType": "STANDARD",
        "adminRequestStatus": None,
        "pendingToken": pending_token,
        "expiresInSeconds": outcome.expires_in_seconds,
        "resendCooldownSeconds": outcome.resend_cooldown_seconds,
        "message": "Enter the verification code sent to your email.",
    }


@app.post("/api/auth/register")
async def register(req: RegisterRequest, request: Request):
    return await _register_pending_account_with_otp(req, request)


@app.post("/api/auth/verify-email")
async def verify_email_pin(req: VerifyEmailRequest, request: Request):
    return await execute_otp_verify(
        email=req.email,
        code_value=req.pin,
        purpose=OTP_PURPOSE_EMAIL_VERIFICATION,
        request=request,
        get_mongo_db_fn=lambda: get_mongo_database(),
        build_otp_service_fn=_build_otp_service,
        extract_client_ip_fn=_extract_client_ip,
        cache_user_summary_fn=_cache_user_summary,
    )


@app.post("/api/auth/resend-verification")
async def resend_verification_pin(req: ResendVerificationRequest, request: Request):
    return await execute_otp_resend(
        email=req.email,
        purpose=OTP_PURPOSE_EMAIL_VERIFICATION,
        request=request,
        get_mongo_db_fn=lambda: get_mongo_database(),
        build_otp_service_fn=_build_otp_service,
        extract_client_ip_fn=_extract_client_ip,
    )


app.include_router(
    build_otp_router(
        get_mongo_db_fn=lambda: get_mongo_database(),
        build_otp_service_fn=_build_otp_service,
        extract_client_ip_fn=_extract_client_ip,
        cache_user_summary_fn=_cache_user_summary,
        verify_pending_token_fn=verify_pending_registration_token,
        create_pending_token_fn=create_pending_registration_token,
        build_existing_email_response_fn=_build_existing_email_register_response,
        register_from_payload_fn=_register_pending_account_with_otp,
    )
)
app.include_router(
    build_public_library_router(
        get_mongo_db_fn=lambda: get_mongo_database(),
        get_current_user=get_current_user,
        require_team_member=require_team_member,
        verify_jwt_fn=verify_jwt,
        get_user_by_username_fn=lambda db, uname: UserRepository(db).get_by_username(uname),
        write_rate_limiter=_public_library_write_rate_limiter,
        read_rate_limiter=_public_library_read_rate_limiter,
        extract_client_ip_fn=_extract_client_ip,
    )
)

tmdb_service = TmdbService()
movie_playback_registry = PlaybackProviderRegistry()


@app.post("/api/auth/login")
async def login(req: LoginRequest, request: Request):
    identifier = (req.identifier or req.username or req.email or "").strip()
    if not identifier or not req.password:
        raise HTTPException(status_code=401, detail="Incorrect email or password. Please try again.")

    client_ip = _extract_client_ip(request)
    rate_key = f"{client_ip}:{identifier.lower()}"
    retry_after = max(_login_rate_limiter.check(rate_key), _login_ip_flood_limiter.check(client_ip))
    if retry_after > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )

    repo = _get_user_repo()
    user_doc = await repo.get_by_username_or_email(identifier)
    if not user_doc or not await verify_password_async(req.password, user_doc.get("passwordHash")):
        _login_rate_limiter.record_failure(rate_key)
        _login_ip_flood_limiter.record_failure(client_ip)
        raise HTTPException(status_code=401, detail="Incorrect email or password. Please try again.")

    _login_rate_limiter.reset(rate_key)

    if user_doc.get("emailVerified") is False:
        return JSONResponse(
            status_code=403,
            content={
                "detail": "Please verify your email before logging in.",
                "message": "Please verify your email before logging in.",
                "requiresVerification": True,
                "email": user_doc.get("email"),
            },
        )

    if not bool(user_doc.get("active", True)):
        raise HTTPException(status_code=401, detail="Your account is inactive. Please contact an Admin.")

    actual_role = user_doc.get("role") or "ROLE_USER"

    _cache_user_summary(user_doc)
    token = create_jwt(user_doc["username"])
    return {
        "token": token,
        "tokenType": "Bearer",
        "username": user_doc["username"],
        "fullName": user_doc.get("fullName") or user_doc.get("displayName"),
        "role": actual_role,
        "isTeamMember": bool(user_doc.get("isTeamMember", False)),
    }


def _build_google_username_base(email: str, display_name: str) -> str:
    local = (email.split("@")[0] if "@" in email else display_name or "user").strip()
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", local).strip("._-")
    if len(cleaned) < 3:
        cleaned = f"user_{cleaned}" if cleaned else "sync_user"
    return cleaned[:24]


@app.post("/api/auth/google")
async def google_sign_in(req: GoogleAuthRequest):
    credential = (req.credential or req.idToken or "").strip()
    try:
        identity = await verify_google_id_token(credential)
    except GoogleAuthConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except GoogleTokenInvalidError as exc:
        raise HTTPException(status_code=401, detail=str(exc))

    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    repo = UserRepository(mongo_db)

    # Case B & D: Returning user identified by immutable verified Google sub preserves account & team status
    by_sub = await repo.get_by_google_sub(identity.sub)
    if by_sub is not None:
        if not bool(by_sub.get("active", True)):
            raise HTTPException(status_code=401, detail="Your account is inactive. Please contact Movbee support.")
        actual_role = by_sub.get("role") or "ROLE_USER"

        _cache_user_summary(by_sub)
        token = create_jwt(by_sub["username"])
        return {
            "token": token,
            "tokenType": "Bearer",
            "username": by_sub["username"],
            "fullName": by_sub.get("fullName") or by_sub.get("displayName"),
            "role": actual_role,
            "isTeamMember": bool(by_sub.get("isTeamMember", False)),
            "isNewUser": False,
        }

    # Case C: Existing account with matching email not yet linked to this Google sub
    by_email = await repo.get_by_email(identity.email)
    if by_email is not None:
        existing_sub = by_email.get("googleSub")
        if existing_sub and existing_sub != identity.sub:
            raise HTTPException(status_code=409, detail="This email is already linked to another Google account.")
        if by_email.get("emailVerified") is False:
            return JSONResponse(
                status_code=403,
                content={
                    "code": "EMAIL_VERIFICATION_REQUIRED",
                    "action": "VERIFY_EMAIL",
                    "requiresVerification": True,
                    "email": identity.email,
                    "detail": "Please verify your email address before linking Google Sign-In.",
                    "message": "Your pending email registration is not verified yet. Verify your email with the 6-digit PIN before connecting Google Sign-In.",
                },
            )
        if not bool(by_email.get("active", True)):
            raise HTTPException(status_code=401, detail="Your account is inactive. Please contact Movbee support.")
        if not by_email.get("passwordHash"):
            raise HTTPException(status_code=409, detail="Existing account cannot be linked automatically.")

        link_token = create_google_link_token(
            user_id=str(by_email["_id"]),
            google_sub=identity.sub,
            email=identity.email,
            display_name=identity.name,
            account_type="VIEWER",
        )
        return {
            "requiresAccountLink": True,
            "linkToken": link_token,
            "email": identity.email,
            "username": by_email["username"],
            "message": "An account with this email already exists. Enter your Movbee password to connect Google Sign-In.",
        }

    if not is_google_registration_enabled():
        return build_registration_disabled_response(
            GOOGLE_REGISTRATION_DISABLED_DETAIL
            if is_registration_enabled()
            else REGISTRATION_DISABLED_DETAIL
        )

    # Case A: Brand new Google user always starts as a standard Movbee account (ROLE_USER, isTeamMember=False).
    import secrets as _secrets

    base_name = _build_google_username_base(identity.email, identity.name)
    created_user = None
    for attempt in range(6):
        candidate = base_name if attempt == 0 else f"{base_name[:20]}_{_secrets.token_hex(2)}"
        if await repo.get_by_username(candidate) is not None:
            continue
        try:
            created_user = await repo.create_user(
                username=candidate,
                password_hash=None,
                role="ROLE_USER",
                active=True,
                email=identity.email,
                email_verified=True,
                auth_provider="google",
                full_name=identity.name or candidate,
                display_name=identity.name or candidate,
                google_sub=identity.sub,
            )
            break
        except DuplicateResourceError:
            if await repo.get_by_google_sub(identity.sub) is not None:
                created_user = await repo.get_by_google_sub(identity.sub)
                break
            continue

    if created_user is None:
        raise HTTPException(status_code=409, detail="Could not create a unique username. Please try again.")

    _cache_user_summary(created_user)
    token = create_jwt(created_user["username"])
    return {
        "token": token,
        "tokenType": "Bearer",
        "username": created_user["username"],
        "fullName": created_user.get("fullName") or created_user.get("displayName"),
        "role": created_user.get("role") or "ROLE_USER",
        "isTeamMember": bool(created_user.get("isTeamMember", False)),
        "isNewUser": True,
    }


@app.post("/api/auth/google/link")
async def link_google_account(req: GoogleLinkRequest, request: Request):
    if not req.password:
        raise HTTPException(status_code=401, detail="Password is required to connect your account.")
    try:
        claims = verify_google_link_token(req.linkToken)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc))

    client_ip = _extract_client_ip(request)
    link_uid = str(claims.get("uid") or "")
    rate_key = f"{client_ip}:{link_uid}"
    retry_after = max(_link_rate_limiter.check(rate_key), _link_ip_flood_limiter.check(client_ip))
    if retry_after > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many password attempts while linking Google Sign-In. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    requested_type = claims.get("accountType")
    if requested_type is None and req.accountType is not None:
        try:
            requested_type = _normalize_account_type(req.accountType)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    repo = UserRepository(mongo_db)
    user_doc = await repo.get_by_id(link_uid)
    if not user_doc:
        raise HTTPException(status_code=401, detail="Account not found.")
    if not bool(user_doc.get("active", True)):
        raise HTTPException(status_code=401, detail="Your account is inactive.")
    if user_doc.get("emailVerified") is False:
        raise HTTPException(status_code=403, detail="Please verify your email address before connecting Google Sign-In.")
    if normalize_email(user_doc.get("email") or "") != normalize_email(claims.get("email") or ""):
        raise HTTPException(status_code=401, detail="Account email mismatch.")

    if not await verify_password_async(req.password, user_doc.get("passwordHash")):
        _link_rate_limiter.record_failure(rate_key)
        _link_ip_flood_limiter.record_failure(client_ip)
        raise HTTPException(status_code=401, detail="Incorrect Movbee password. Please try again.")

    _link_rate_limiter.reset(rate_key)

    target_sub = str(claims.get("sub") or "").strip()
    existing_sub = user_doc.get("googleSub")
    if existing_sub and existing_sub != target_sub:
        raise HTTPException(status_code=409, detail="This account is already linked to another Google account.")

    try:
        linked_user = await repo.link_google_account(
            user_doc["_id"],
            google_sub=target_sub,
            email=claims["email"],
            display_name=claims.get("name"),
        )
    except DuplicateResourceError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    if not linked_user:
        raise HTTPException(status_code=500, detail="Failed to connect Google account.")

    _cache_user_summary(linked_user)
    token = create_jwt(linked_user["username"])
    final_role = linked_user.get("role") or "ROLE_USER"
    return {
        "token": token,
        "tokenType": "Bearer",
        "username": linked_user["username"],
        "fullName": linked_user.get("fullName") or linked_user.get("displayName"),
        "role": final_role,
        "isTeamMember": bool(linked_user.get("isTeamMember", False)),
    }


@app.get("/api/auth/me")
async def get_current_user_profile(user: dict = Depends(get_current_user)):
    repo = _get_user_repo()
    user_doc = await repo.get_by_username(user["username"])
    if not user_doc or not bool(user_doc.get("active", True)):
        raise HTTPException(status_code=401, detail="User not found or inactive")
    _cache_user_summary(user_doc)
    profile = UserRepository.serialize_user(user_doc)
    if profile is not None and user_doc.get("legacyId") is not None:
        profile["legacyId"] = int(user_doc["legacyId"])
    return profile


@app.post("/api/auth/desktop-handoff")
async def create_desktop_handoff(
    req: DesktopHandoffCreateRequest,
    request: Request,
    user: dict = Depends(get_current_user),
):
    """Issue a short-lived, single-use handoff code so Movbee Desktop can sign in without URL JWTs."""
    client_ip = _extract_client_ip(request)
    rate_key = f"{client_ip}:{user['mongoId']}"
    retry_after = _desktop_handoff_create_limiter.check(rate_key)
    if retry_after > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many desktop launch requests. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )
    _desktop_handoff_create_limiter.record_failure(rate_key)

    try:
        redirect_path = sanitize_desktop_redirect_path(req.nextPath)
    except DesktopHandoffError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    verified_room_code: Optional[str] = None
    target_room_code = extract_room_code_from_redirect_path(redirect_path)
    if target_room_code:
        room_doc = await RoomRepository(mongo_db).get_by_code(target_room_code)
        if room_doc and bool(room_doc.get("active", True)):
            if RoomRepository.is_creator(room_doc, user["mongoId"]):
                verified_room_code = room_doc["code"]
            else:
                membership = await RoomMembershipRepository(mongo_db).get_membership(
                    room_code=room_doc["code"], username=user["username"]
                )
                if membership and bool(membership.get("active", True)):
                    verified_room_code = room_doc["code"]

    ticket = await DesktopHandoffRepository(mongo_db).create_ticket(
        user_id=user["mongoId"],
        username=user["username"],
        redirect_path=redirect_path,
        verified_room_code=verified_room_code,
        ttl_seconds=DESKTOP_HANDOFF_TTL_SECONDS,
    )
    return ticket


@app.post("/api/auth/desktop-handoff/exchange")
async def exchange_desktop_handoff(
    req: DesktopHandoffExchangeRequest,
    request: Request,
):
    """Atomically exchange a single-use handoff code for a desktop session token and target route."""
    client_ip = _extract_client_ip(request)
    retry_after = _desktop_handoff_exchange_limiter.check(client_ip)
    if retry_after > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many desktop handoff exchange attempts. Please wait and try again.",
            headers={"Retry-After": str(retry_after)},
        )
    _desktop_handoff_exchange_limiter.record_failure(client_ip)

    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    ticket = await DesktopHandoffRepository(mongo_db).consume_ticket(req.code)
    if not ticket:
        raise HTTPException(status_code=401, detail="Desktop session handoff code is invalid or expired.")

    user_doc = await UserRepository(mongo_db).get_by_id(ticket["userId"])
    if not user_doc or not bool(user_doc.get("active", True)) or user_doc.get("emailVerified") is False:
        raise HTTPException(status_code=401, detail="Account is unavailable for desktop sign-in.")

    _cache_user_summary(user_doc)
    token = create_jwt(user_doc["username"])
    actual_role = user_doc.get("role") or "ROLE_USER"

    verified_room_code = ticket.get("verifiedRoomCode")
    room_entry_grant: Optional[str] = None
    if isinstance(verified_room_code, str) and verified_room_code:
        room_entry_grant = _sign_scoped_token(
            {"uid": str(user_doc["_id"]), "roomCode": verified_room_code},
            purpose="desktop_room_grant",
            ttl_seconds=ROOM_HANDOFF_GRANT_TTL_SECONDS,
        )

    return {
        "token": token,
        "tokenType": "Bearer",
        "username": user_doc["username"],
        "fullName": user_doc.get("fullName") or user_doc.get("displayName"),
        "role": actual_role,
        "isTeamMember": bool(user_doc.get("isTeamMember", False)),
        "redirectPath": ticket["redirectPath"],
        "verifiedRoomCode": verified_room_code,
        "roomEntryGrant": room_entry_grant,
    }

@app.get("/api/admin/status")
async def get_admin_status(user: dict = Depends(require_team_member)):
    return {
        "authorized": True,
        "username": user["username"],
        "role": user["role"],
        "isTeamMember": True,
    }


@app.get("/api/admin/users")
async def list_registered_users(
    search: Optional[str] = Query(None),
    user: dict = Depends(require_team_member),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    users = await UserRepository(mongo_db).list_users(search=search)
    return {"users": users}


@app.post("/api/admin/users/{user_id}/authorize-admin")
async def authorize_existing_user_as_admin(
    user_id: str,
    user: dict = Depends(require_team_member),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    try:
        updated = await UserRepository(mongo_db).grant_admin_role(
            user_id,
            granted_by_id=user["mongoId"],
            granted_by_username=user["username"],
        )
    except InvalidIdentifierError:
        raise HTTPException(status_code=400, detail="Invalid user identifier")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if updated is None:
        raise HTTPException(status_code=404, detail="User not found")

    _cache_user_summary(updated)
    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ADMIN_ROLE_GRANTED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_user_id=updated["_id"],
        target_username=updated["username"],
        target_email=updated.get("email"),
        permission_level="ROLE_ADMIN",
        summary=f"{user['username']} authorized {updated['username']} as Admin.",
    )
    return {"user": UserRepository.serialize_user(updated)}


@app.get("/api/admin/requests")
async def list_admin_access_requests(
    status: Optional[str] = Query("PENDING"),
    user: dict = Depends(require_team_member),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    requests_list = await UserRepository(mongo_db).list_admin_requests(status=status)
    return {"requests": requests_list}


@app.post("/api/admin/requests/{user_id}/approve")
async def approve_admin_access_request(
    user_id: str,
    user: dict = Depends(require_team_member),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    try:
        updated = await UserRepository(mongo_db).review_admin_request(
            user_id,
            approve=True,
            reviewer_id=user["mongoId"],
            reviewer_username=user["username"],
        )
    except InvalidIdentifierError:
        raise HTTPException(status_code=400, detail="Invalid user identifier")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if updated is None:
        raise HTTPException(status_code=404, detail="User not found")
    _cache_user_summary(updated)
    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ADMIN_REQUEST_APPROVED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_user_id=updated["_id"],
        target_username=updated["username"],
        target_email=updated.get("email"),
        permission_level="ROLE_ADMIN",
        summary=f"{user['username']} approved Admin access request for {updated['username']}.",
    )
    return {"user": UserRepository.serialize_user(updated)}


@app.post("/api/admin/requests/{user_id}/reject")
async def reject_admin_access_request(
    user_id: str,
    user: dict = Depends(require_team_member),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    try:
        updated = await UserRepository(mongo_db).review_admin_request(
            user_id,
            approve=False,
            reviewer_id=user["mongoId"],
            reviewer_username=user["username"],
        )
    except InvalidIdentifierError:
        raise HTTPException(status_code=400, detail="Invalid user identifier")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if updated is None:
        raise HTTPException(status_code=404, detail="User not found")
    _cache_user_summary(updated)
    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ADMIN_REQUEST_REJECTED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_user_id=updated["_id"],
        target_username=updated["username"],
        target_email=updated.get("email"),
        permission_level="REJECTED",
        summary=f"{user['username']} rejected Admin access request for {updated['username']}.",
    )
    return {"user": UserRepository.serialize_user(updated)}


@app.get("/api/admin/authorizations")
async def list_admin_authorizations(user: dict = Depends(require_team_member)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    invitations = await AdminAuthorizationRepository(mongo_db).list_invitations()
    return {"authorizations": invitations}


@app.post("/api/admin/authorizations")
async def create_admin_authorization(
    req: AdminAuthorizationCreateRequest,
    user: dict = Depends(require_team_member),
):
    norm_email = normalize_email(req.email)
    if not norm_email or len(norm_email) > 254 or not EMAIL_VALIDATION_RE.match(norm_email) or ".." in norm_email:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    invite_doc = await AdminAuthorizationRepository(mongo_db).create_invitation(
        email=norm_email,
        invited_by_id=user["mongoId"],
        invited_by_username=user["username"],
        expires_in_hours=req.expiresInHours or 168,
    )
    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ADMIN_INVITE_CREATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_email=norm_email,
        permission_level="ROLE_ADMIN",
        summary=f"{user['username']} invited {norm_email} to create an Admin account.",
    )
    return {"authorization": AdminAuthorizationRepository.serialize_authorization(invite_doc)}


@app.delete("/api/admin/authorizations/{auth_id}")
async def revoke_admin_authorization(
    auth_id: str,
    user: dict = Depends(require_team_member),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    revoked = await AdminAuthorizationRepository(mongo_db).revoke_invitation(
        auth_id, revoked_by_username=user["username"]
    )
    if revoked is None:
        raise HTTPException(status_code=404, detail="Pending Admin invitation not found.")
    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ADMIN_INVITE_REVOKED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_email=revoked.get("email"),
        permission_level="REVOKED",
        summary=f"{user['username']} revoked Admin invitation for {revoked.get('email')}.",
    )
    return {"authorization": AdminAuthorizationRepository.serialize_authorization(revoked)}


@app.get("/api/admin/permission-history")
async def get_permission_history(
    roomCode: Optional[str] = Query(None),
    user: dict = Depends(require_team_member),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    norm_room = roomCode.strip().upper() if roomCode and roomCode.strip() else None
    events = await PermissionAuditRepository(mongo_db).list_recent(room_code=norm_room)
    return {"events": events}


ALLOWED_VIDEO_EXTENSIONS = {".mp4", ".webm", ".ogg", ".mov", ".m4v", ".mkv"}
ALLOWED_VIDEO_CONTENT_TYPES = {
    "video/mp4",
    "video/webm",
    "video/ogg",
    "video/quicktime",
    "video/x-matroska",
    "application/octet-stream",
}
MAX_VIDEO_UPLOAD_BYTES = max(1024 * 1024, int(os.getenv("MAX_VIDEO_UPLOAD_BYTES", str(500 * 1024 * 1024))))


def _validate_video_filename_and_extension(filename: Optional[str]) -> str:
    clean = (filename or "").strip()
    if not clean or "\x00" in clean or "/" in clean or "\\" in clean or ":" in clean or clean in {".", ".."}:
        raise HTTPException(status_code=400, detail="Invalid video filename.")
    ext = os.path.splitext(clean)[1].lower()
    if ext not in ALLOWED_VIDEO_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Unsupported video file extension. Allowed formats: mp4, webm, ogg, mov, m4v, mkv.",
        )
    return clean


def _safe_resolve_upload_path(local_path: Optional[str]) -> str:
    clean = (local_path or "").strip()
    if not clean or "\x00" in clean or os.path.isabs(clean) or ":" in clean:
        raise HTTPException(status_code=400, detail="Invalid video file path.")
    upload_root = os.path.realpath(UPLOAD_DIR)
    candidate = os.path.realpath(os.path.join(upload_root, clean))
    try:
        in_root = os.path.commonpath([upload_root, candidate]) == upload_root
    except ValueError:
        in_root = False
    if not in_root or candidate == upload_root:
        raise HTTPException(status_code=403, detail="Access to requested file path is forbidden.")
    return candidate


# Video Management
@app.post("/api/videos/upload")
async def upload_video(
    request: Request,
    file: UploadFile = File(...),
    title: str = Form(...),
    description: Optional[str] = Form(None),
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB video database is unavailable")

    original_filename = os.path.basename((file.filename or "").strip())
    _validate_video_filename_and_extension(original_filename)
    file_extension = os.path.splitext(original_filename)[1].lower()
    unique_filename = f"{uuid.uuid4()}{file_extension}"
    use_gcs = is_gcs_enabled()
    staged_temp_path: Optional[str] = None
    if use_gcs:
        tmp_fh = tempfile.NamedTemporaryFile(delete=False, suffix=file_extension)
        staged_temp_path = tmp_fh.name
        tmp_fh.close()
        file_path = staged_temp_path
    else:
        file_path = _safe_resolve_upload_path(unique_filename)

    raw_ct = (file.content_type or "video/mp4").split(";")[0].strip().lower()
    safe_content_type = raw_ct if raw_ct in ALLOWED_VIDEO_CONTENT_TYPES else "video/mp4"

    hasher = hashlib.sha256()
    total_written = 0
    checked_magic = False
    uploaded_gcs_key: Optional[str] = None
    gcs_bucket = get_gcs_bucket() if use_gcs else ""
    try:
        with open(file_path, "wb") as f:
            while True:
                chunk = await file.read(65536)
                if not chunk:
                    break
                if not checked_magic:
                    checked_magic = True
                    if has_disallowed_non_video_signature(chunk[:1024]):
                        raise HTTPException(
                            status_code=400,
                            detail="File content does not match a supported video format.",
                        )
                total_written += len(chunk)
                if total_written > MAX_VIDEO_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Uploaded file exceeds the maximum allowed size.")
                hasher.update(chunk)
                await asyncio.to_thread(f.write, chunk)

        checksum = hasher.hexdigest()
        storage_provider = "local"
        if use_gcs:
            uploaded_gcs_key = build_gcs_object_key(unique_filename)
            try:
                await upload_local_file_to_gcs(
                    local_file_path=file_path,
                    object_key=uploaded_gcs_key,
                    content_type=safe_content_type,
                    bucket_name=gcs_bucket,
                )
            except StorageConfigurationError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            except Exception as exc:
                logger.exception("Failed uploading video to GCS object %s", uploaded_gcs_key)
                raise HTTPException(status_code=502, detail="Failed to store uploaded video in Google Cloud Storage.") from exc
            storage_provider = "gcs"

        video_repo = VideoRepository(mongo_db)
        vdoc = await video_repo.create_video(
            title=title,
            description=description,
            source="upload",
            local_path=unique_filename,
            file_size=total_written,
            duration=180.0,
            checksum=checksum,
            content_type=safe_content_type,
            owner_user_id=user["mongoId"],
            visibility="private",
            media_category="video",
            storage_provider=storage_provider,
            gcs_bucket=gcs_bucket or None,
            gcs_object_key=uploaded_gcs_key,
        )
        base_url = str(request.base_url).rstrip("/")
        download_url = f"{base_url}/api/videos/{vdoc['_id']}/stream"
        updated_doc = await video_repo.update_download_url(vdoc["_id"], download_url)
        return VideoRepository.serialize_video(updated_doc or vdoc)
    except Exception:
        if uploaded_gcs_key and gcs_bucket:
            try:
                await delete_gcs_object(object_key=uploaded_gcs_key, bucket_name=gcs_bucket)
            except Exception:
                pass
        try:
            if not use_gcs and os.path.exists(file_path):
                os.remove(file_path)
        except Exception:
            pass
        raise
    finally:
        if staged_temp_path and os.path.exists(staged_temp_path):
            try:
                os.remove(staged_temp_path)
            except Exception:
                pass


@app.post("/api/videos/upload-url")
async def request_signed_video_upload_url(
    req: SignedVideoUploadInitRequest,
    user: dict = Depends(get_current_user),
):
    if not is_gcs_enabled():
        raise HTTPException(
            status_code=501,
            detail="Google Cloud Storage (GCS_BUCKET) is not configured. Use POST /api/videos/upload for direct local storage.",
        )

    original_filename = os.path.basename((req.fileName or "").strip())
    _validate_video_filename_and_extension(original_filename)
    if req.fileSize is not None:
        if req.fileSize <= 0:
            raise HTTPException(status_code=400, detail="Video file size must be greater than zero.")
        if req.fileSize > MAX_VIDEO_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Requested upload size exceeds the maximum allowed limit.")

    file_extension = os.path.splitext(original_filename)[1].lower()
    unique_filename = f"{uuid.uuid4()}{file_extension}"
    object_key = build_gcs_object_key(unique_filename)
    raw_ct = (req.contentType or "video/mp4").split(";")[0].strip().lower()
    safe_content_type = raw_ct if raw_ct in ALLOWED_VIDEO_CONTENT_TYPES else "video/mp4"
    expires_in = get_gcs_signed_url_expiration_seconds()
    gcs_bucket = get_gcs_bucket()

    try:
        signed_url = await generate_gcs_signed_upload_url(
            object_key=object_key,
            content_type=safe_content_type,
            bucket_name=gcs_bucket,
            expiration_seconds=expires_in,
        )
    except StorageConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Failed generating GCS signed upload URL for %s", object_key)
        raise HTTPException(status_code=502, detail="Failed to prepare Google Cloud Storage upload URL.") from exc

    token_payload = {
        "sub": user["mongoId"],
        "username": user["username"],
        "objectKey": object_key,
        "bucket": gcs_bucket,
        "uniqueFilename": unique_filename,
        "contentType": safe_content_type,
        "title": (req.title or os.path.splitext(original_filename)[0] or "Uploaded Video").strip()[:200],
        "description": req.description,
        "exp": int(time.time()) + expires_in + 60,
    }
    upload_token = sign_gcs_upload_token(token_payload, SECRET_KEY)
    return {
        "uploadMode": "gcs_signed_url",
        "uploadUrl": signed_url,
        "method": "PUT",
        "requiredHeaders": {"Content-Type": safe_content_type},
        "uploadToken": upload_token,
        "objectKey": object_key,
        "expiresInSeconds": expires_in,
    }


@app.post("/api/videos/upload-complete")
async def complete_signed_video_upload(
    req: SignedVideoUploadCompleteRequest,
    request: Request,
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB video database is unavailable")

    try:
        claims = verify_gcs_upload_token(req.uploadToken, SECRET_KEY)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if claims.get("sub") != user["mongoId"]:
        raise HTTPException(status_code=403, detail="Upload token belongs to a different user.")

    bucket_name = str(claims.get("bucket") or get_gcs_bucket()).strip()
    object_key = str(claims.get("objectKey") or "").strip()
    unique_filename = str(claims.get("uniqueFilename") or "").strip()
    safe_content_type = str(claims.get("contentType") or "video/mp4")
    if not bucket_name or not object_key or not unique_filename:
        raise HTTPException(status_code=400, detail="Malformed upload reservation claims.")

    try:
        obj_meta = await inspect_gcs_object(object_key=object_key, bucket_name=bucket_name)
    except StorageObjectNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Uploaded object was not found in Google Cloud Storage.") from exc
    except StorageConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Failed inspecting GCS object %s", object_key)
        raise HTTPException(status_code=502, detail="Failed to verify uploaded video in Google Cloud Storage.") from exc

    file_size = int(obj_meta.get("size") or 0)
    header_bytes = obj_meta.get("headerBytes") or b""
    if file_size <= 0:
        try:
            await delete_gcs_object(object_key=object_key, bucket_name=bucket_name)
        except Exception:
            pass
        raise HTTPException(status_code=400, detail="Uploaded file cannot be empty.")
    if file_size > MAX_VIDEO_UPLOAD_BYTES:
        try:
            await delete_gcs_object(object_key=object_key, bucket_name=bucket_name)
        except Exception:
            pass
        raise HTTPException(status_code=413, detail="Uploaded file exceeds the maximum allowed size.")
    if has_disallowed_non_video_signature(header_bytes[:1024]):
        try:
            await delete_gcs_object(object_key=object_key, bucket_name=bucket_name)
        except Exception:
            pass
        raise HTTPException(status_code=400, detail="File content does not match a supported video format.")

    final_title = (req.title or claims.get("title") or "Uploaded Video").strip()[:200]
    final_desc = req.description if req.description is not None else claims.get("description")
    final_duration = _parse_finite_float(req.duration, default=180.0, min_val=0.0, strict=False)
    checksum = (req.checksum or obj_meta.get("md5Hash") or "").strip() or None

    video_repo = VideoRepository(mongo_db)
    vdoc = await video_repo.create_video(
        title=final_title,
        description=final_desc,
        source="upload",
        local_path=unique_filename,
        file_size=file_size,
        duration=final_duration or 180.0,
        checksum=checksum,
        content_type=safe_content_type,
        owner_user_id=user["mongoId"],
        visibility="private",
        media_category="video",
        storage_provider="gcs",
        gcs_bucket=bucket_name,
        gcs_object_key=object_key,
    )
    base_url = str(request.base_url).rstrip("/")
    download_url = f"{base_url}/api/videos/{vdoc['_id']}/stream"
    updated_doc = await video_repo.update_download_url(vdoc["_id"], download_url)
    return VideoRepository.serialize_video(updated_doc or vdoc)


@app.post("/api/videos/local-metadata")
async def create_local_video_metadata(req: LocalVideoMetadataRequest, user: dict = Depends(get_current_user)):
    safe_file_name = _validate_video_filename_and_extension(req.fileName)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB video database is unavailable")

    vdoc = await VideoRepository(mongo_db).create_video(
        title=req.title,
        description=f"Local video file (Resolution: {req.resolution})",
        source="local",
        local_path=safe_file_name,
        file_size=req.size,
        duration=req.duration,
        checksum=req.checksum,
        content_type="video/mp4",
        resolution=req.resolution,
        download_url=None,
        owner_user_id=user["mongoId"],
        visibility="private",
        media_category="video",
    )
    return VideoRepository.serialize_video(vdoc)


@app.get("/api/videos")
async def get_videos(
    search: Optional[str] = Query(None),
    includeUnsupported: bool = Query(False),
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB video database is unavailable")
    accessible_rooms = await _get_accessible_room_codes_for_user(mongo_db, user)
    docs = await VideoRepository(mongo_db).list_videos(
        search=search,
        owner_user_id=user["mongoId"],
        accessible_room_codes=accessible_rooms,
        include_unsupported=bool(includeUnsupported and user.get("isTeamMember")),
    )
    return [VideoRepository.serialize_video(v) for v in docs]


@app.get("/api/videos/{video_id}")
async def get_video(video_id: str, user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB video database is unavailable")
    vdoc = await VideoRepository(mongo_db).get_by_id_or_legacy(video_id)
    if not vdoc:
        raise HTTPException(status_code=404, detail="Video not found")
    accessible_rooms = await _get_accessible_room_codes_for_user(mongo_db, user)
    if not await _user_can_access_video_or_room(
        mongo_db,
        vdoc,
        user=user,
        accessible_rooms=accessible_rooms,
    ):
        raise HTTPException(status_code=403, detail="You do not have permission to access this video.")
    if not is_playable_video_doc(vdoc):
        raise HTTPException(
            status_code=415,
            detail="This file is not a supported video format for room playback.",
        )
    return VideoRepository.serialize_video(vdoc)


@app.delete("/api/videos/{video_id}")
async def delete_video(video_id: str, user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB video database is unavailable")
    repo = VideoRepository(mongo_db)
    existing = await repo.get_by_id_or_legacy(video_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Video not found")
    owner_id = str(existing.get("ownerUserId") or "")
    is_team = user.get("role") == "ROLE_ADMIN" and bool(user.get("isTeamMember", False))
    if (not owner_id or owner_id != user["mongoId"]) and not is_team:
        raise HTTPException(status_code=403, detail="Only the video owner or Movbee team can delete this video.")
    vdoc = await repo.delete_video(video_id)
    if not vdoc:
        raise HTTPException(status_code=404, detail="Video not found")

    gcs_object_key = vdoc.get("gcsObjectKey")
    if gcs_object_key:
        try:
            await delete_gcs_object(
                object_key=gcs_object_key,
                bucket_name=vdoc.get("gcsBucket") or get_gcs_bucket(),
            )
        except Exception as exc:
            logger.warning("Failed deleting GCS object %s: %s", gcs_object_key, exc)

    local_path = vdoc.get("localPath")
    if local_path:
        try:
            file_path = _safe_resolve_upload_path(local_path)
            if os.path.exists(file_path):
                os.remove(file_path)
        except Exception:
            pass
    return "Video deleted successfully"


def _stream_range_response(
    *,
    file_size: int,
    range_header: Optional[str],
    content_type: str,
    chunk_factory,
):
    """Serve full (200) or HTTP byte-range (206/416) video responses uniformly."""
    if not range_header:
        return StreamingResponse(
            chunk_factory(0, None),
            status_code=200,
            headers={
                "Accept-Ranges": "bytes",
                "Content-Length": str(file_size),
                "Content-Type": content_type,
                "X-Content-Type-Options": "nosniff",
            },
        )
    try:
        parsed_range = parse_and_validate_http_range(range_header, file_size)
        if parsed_range is None or file_size <= 0:
            raise DriveValidationError("Empty or invalid Range.")
        start, end = parsed_range
    except (DriveValidationError, ValueError):
        return JSONResponse(
            status_code=416,
            content={"message": "Requested byte range not satisfiable."},
            headers={
                "Content-Range": f"bytes */{file_size}",
                "Accept-Ranges": "bytes",
                "X-Content-Type-Options": "nosniff",
            },
        )
    chunk_size = end - start + 1
    return StreamingResponse(
        chunk_factory(start, end),
        status_code=206,
        headers={
            "Content-Range": f"bytes {start}-{end}/{file_size}",
            "Accept-Ranges": "bytes",
            "Content-Length": str(chunk_size),
            "Content-Type": content_type,
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.api_route("/api/videos/{video_id}/stream", methods=["GET", "HEAD"])
async def stream_video(video_id: str, request: Request, user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB video database is unavailable")
    vdoc = await VideoRepository(mongo_db).get_by_id_or_legacy(video_id)
    if not vdoc:
        raise HTTPException(status_code=404, detail="Video not found")
    accessible_rooms = await _get_accessible_room_codes_for_user(mongo_db, user)
    if not await _user_can_access_video_or_room(
        mongo_db,
        vdoc,
        user=user,
        accessible_rooms=accessible_rooms,
    ):
        raise HTTPException(status_code=403, detail="You do not have permission to access this video.")
    source = vdoc.get("source")
    drive_file_id = vdoc.get("driveFileId")
    local_path = vdoc.get("localPath")
    content_type = vdoc.get("contentType")

    if source == "drive":
        if not is_playable_video_doc(vdoc):
            raise HTTPException(status_code=415, detail="This file is not a supported video format for room playback.")
        return await stream_drive_video(drive_file_id, request, user=user)

    if not is_playable_video_doc(vdoc):
        raise HTTPException(status_code=415, detail="This file is not a supported video format for room playback.")

    raw_ct = (content_type or "video/mp4").split(";")[0].strip().lower()
    safe_ct = raw_ct if raw_ct in ALLOWED_VIDEO_CONTENT_TYPES else "video/mp4"
    range_header = request.headers.get("range")

    gcs_object_key = vdoc.get("gcsObjectKey")
    if gcs_object_key:
        gcs_bucket = str(vdoc.get("gcsBucket") or get_gcs_bucket()).strip()
        try:
            blob_meta = await get_gcs_blob_metadata(object_key=gcs_object_key, bucket_name=gcs_bucket)
        except StorageObjectNotFoundError:
            raise HTTPException(status_code=404, detail="Video file not found")
        except StorageConfigurationError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:
            logger.exception("Failed fetching GCS stream metadata for %s", gcs_object_key)
            raise HTTPException(status_code=502, detail="Failed to stream video from Google Cloud Storage.") from exc

        file_size = int(blob_meta.get("size") or 0)
        return _stream_range_response(
            file_size=file_size,
            range_header=range_header,
            content_type=safe_ct,
            chunk_factory=lambda start, end: iter_gcs_range_chunks(
                object_key=gcs_object_key,
                bucket_name=gcs_bucket,
                start=start,
                end=end,
            ),
        )

    if not local_path:
        raise HTTPException(status_code=404, detail="Video file not found")
    file_path = _safe_resolve_upload_path(local_path)
    if not os.path.isfile(file_path):
        raise HTTPException(status_code=404, detail="Video file not found")

    file_size = os.path.getsize(file_path)

    def _local_chunk_factory(start: int, end: Optional[int]):
        remaining = (end - start + 1) if end is not None else None
        with open(file_path, "rb") as f:
            if start > 0:
                f.seek(start)
            while True:
                to_read = 65536 if remaining is None else min(65536, remaining)
                if to_read <= 0:
                    break
                chunk = f.read(to_read)
                if not chunk:
                    break
                yield chunk
                if remaining is not None:
                    remaining -= len(chunk)

    return _stream_range_response(
        file_size=file_size,
        range_header=range_header,
        content_type=safe_ct,
        chunk_factory=_local_chunk_factory,
    )

# Room Management (MongoDB Stage 3B.1)
async def generate_room_code_async(room_repo: RoomRepository) -> str:
    import random
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    while True:
        code = "".join(random.choice(chars) for _ in range(6))
        if not await room_repo.code_exists(code):
            return code


@app.post("/api/rooms")
async def create_room(req: RoomRequest, user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    room_repo = RoomRepository(mongo_db)
    membership_repo = RoomMembershipRepository(mongo_db)

    # Every room is protected. When the caller does not provide a password,
    # generate one from the unique room code so it cannot collide with another
    # room's generated password. The plaintext is returned only in this create
    # response so the creator can share it with invitees.
    requested_password = (req.password or "").strip()
    has_password = True

    room_doc = None
    for _ in range(5):
        code = await generate_room_code_async(room_repo)
        room_password = requested_password or f"Movbee-{code}-{secrets.token_urlsafe(4)}"
        try:
            _validate_password_byte_limit(room_password, field_label="Room password")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        password_hash = await hash_password_async(room_password)
        try:
            room_doc = await room_repo.create_room(
                code=code,
                name=req.name,
                creator_id=user["mongoId"],
                creator_username=user["username"],
                creator_role="ROOM_ADMIN",
                is_password_protected=has_password,
                password_hash=password_hash,
                active=True,
            )
            break
        except DuplicateResourceError:
            continue

    if room_doc is None:
        raise HTTPException(status_code=500, detail="Failed to allocate unique room code")

    try:
        await membership_repo.upsert_membership(
            room_id=room_doc["_id"],
            room_code=room_doc["code"],
            user_id=user["mongoId"],
            username=user["username"],
            room_role=ROOM_ROLE_ADMIN,
            ensure_role=True,
        )
    except Exception as exc:
        safe_detail = str(exc)[:240]
        if "mongodb" in safe_detail.lower() or "://" in safe_detail:
            safe_detail = "database operation error"
        logger.error(
            "Failed to create creator membership for room %s (%s, code=%s: %s); rolling back room",
            room_doc["code"],
            type(exc).__name__,
            getattr(exc, "code", "n/a"),
            safe_detail,
        )
        try:
            await room_repo.delete_by_id(room_doc["_id"])
        except Exception as rollback_exc:
            logger.error("Rollback deletion failed for room %s: %s", room_doc["code"], rollback_exc)
            try:
                await room_repo.set_active(room_doc["code"], False)
            except Exception:
                pass
        raise HTTPException(
            status_code=500,
            detail="Failed to initialize creator membership for room",
        ) from exc

    serialized = await serialize_room_async(
        room_doc,
        mongo_db,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    serialized["generatedPassword"] = room_password
    return serialized


@app.get("/api/rooms")
async def get_all_rooms(user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    room_docs = await RoomRepository(mongo_db).list_rooms(active_only=False)
    if not room_docs:
        return []

    video_ids = [doc["currentVideoId"] for doc in room_docs if doc.get("currentVideoId") is not None]
    legacy_video_ids = [
        int(doc["currentVideoLegacyId"])
        for doc in room_docs
        if doc.get("currentVideoId") is None and doc.get("currentVideoLegacyId") is not None
    ]
    creator_ids = [doc["creatorId"] for doc in room_docs if doc.get("creatorId") is not None]

    video_repo = VideoRepository(mongo_db)
    videos_by_id: dict[ObjectId, dict] = {}
    if video_ids:
        for vdoc in await video_repo.list_by_ids(video_ids):
            if vdoc.get("_id") is not None:
                videos_by_id[vdoc["_id"]] = vdoc

    videos_by_legacy_id: dict[int, dict] = {}
    if legacy_video_ids:
        for vdoc in await video_repo.list_by_legacy_ids(legacy_video_ids):
            if vdoc.get("legacyId") is not None:
                videos_by_legacy_id[int(vdoc["legacyId"])] = vdoc

    creators_by_id = await UserRepository(mongo_db).get_by_ids(creator_ids) if creator_ids else {}
    my_memberships = {
        str(m["roomCode"]).upper(): m
        async for m in RoomMembershipRepository(mongo_db).collection.find(
            {"username": user["username"], "active": True}
        )
        if m.get("roomCode")
    }

    serialized: list[dict] = []
    for doc in room_docs:
        vid_doc = None
        if doc.get("currentVideoId") is not None:
            vid_doc = videos_by_id.get(doc["currentVideoId"])
        elif doc.get("currentVideoLegacyId") is not None:
            vid_doc = videos_by_legacy_id.get(int(doc["currentVideoLegacyId"]))

        c_doc = creators_by_id.get(str(doc.get("creatorId"))) if doc.get("creatorId") is not None else None
        m_doc = my_memberships.get(str(doc.get("code") or "").upper())
        serialized.append(
            await serialize_room_async(
                doc,
                mongo_db,
                viewer_username=user["username"],
                viewer_user_id=user["mongoId"],
                preloaded_video=vid_doc,
                preloaded_creator=c_doc,
                preloaded_membership=m_doc,
            )
        )
    return serialized


@app.post("/api/rooms/join/{code}")
async def join_room(
    code: str,
    request: Request,
    req: Optional[JoinRoomRequest] = Body(default=None),
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    room_repo = RoomRepository(mongo_db)
    membership_repo = RoomMembershipRepository(mongo_db)

    room_doc = await room_repo.get_by_code(code)
    if not room_doc:
        raise HTTPException(status_code=404, detail="Room not found")
    if not bool(room_doc.get("active", True)):
        raise HTTPException(status_code=410, detail="Room session has ended")

    is_creator = RoomRepository.is_creator(room_doc, user["mongoId"])
    client_ip = _extract_client_ip(request)
    join_rate_key = f"{client_ip}:{user['username']}:{room_doc['code']}"
    if bool(room_doc.get("isPasswordProtected", False)):
        # Only the creator or an actively joined member presenting a short-lived desktop handoff grant may skip the prompt.
        bypass_via_handoff = False
        raw_grant = req.handoffGrant if req is not None else None
        if not is_creator and raw_grant:
            try:
                grant_payload = _verify_scoped_token(
                    raw_grant,
                    expected_purpose="desktop_room_grant",
                    expired_message="Desktop room handoff grant expired.",
                    invalid_message="Invalid desktop room handoff grant.",
                )
                if (
                    grant_payload.get("uid") == user["mongoId"]
                    and str(grant_payload.get("roomCode") or "").upper() == room_doc["code"]
                ):
                    existing_membership = await membership_repo.get_membership(
                        room_code=room_doc["code"], username=user["username"]
                    )
                    if existing_membership and bool(existing_membership.get("active", True)):
                        bypass_via_handoff = True
            except ValueError:
                bypass_via_handoff = False

        if not is_creator and not bypass_via_handoff:
            supplied_password = req.password if req is not None else None
            if supplied_password is None or supplied_password == "":
                return JSONResponse(
                    status_code=403,
                    content={
                        "message": "Room password required",
                        "detail": "Room password required",
                        "requiresPassword": True,
                    },
                )
            retry_after = _room_join_rate_limiter.check(join_rate_key)
            if retry_after > 0:
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "message": "Too many incorrect room password attempts. Please wait and try again.",
                        "detail": "Too many incorrect room password attempts. Please wait and try again.",
                    },
                )
            if not await verify_password_async(supplied_password, room_doc.get("passwordHash") or ""):
                _room_join_rate_limiter.record_failure(join_rate_key)
                return JSONResponse(
                    status_code=403,
                    content={
                        "message": "Incorrect room password",
                        "detail": "Incorrect room password",
                        "requiresPassword": True,
                    },
                )
            _room_join_rate_limiter.reset(join_rate_key)

    await membership_repo.upsert_membership(
        room_id=room_doc["_id"],
        room_code=room_doc["code"],
        user_id=user["mongoId"],
        username=user["username"],
        room_role=ROOM_ROLE_ADMIN if is_creator else ROOM_ROLE_VIEWER,
        ensure_role=is_creator,
    )
    # Sync browser control full-access set cleanly on join
    membership_doc = await membership_repo.get_membership(room_code=room_doc["code"], username=user["username"])
    eff_role = resolve_effective_room_role(membership_doc, is_creator=is_creator)
    is_room_admin = bool(
        is_creator
        or (membership_doc and bool(membership_doc.get("active", True)) and eff_role == ROOM_ROLE_ADMIN)
    )
    host_username = (room_doc.get("creator") or {}).get("username") or ""
    await browser_control_plane.set_full_access_user(room_doc["code"], host_username, user["username"], is_room_admin)
    await _broadcast_room_state(
        room_doc,
        mongo_db,
        event_type="ROOM_MEMBER_JOINED",
        actor_username=user["username"],
        target_username=user["username"],
        message=f"{user['username']} joined the room.",
    )
    return await serialize_room_async(
        room_doc,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )


@app.get("/api/rooms/{code}")
async def get_room(code: str, user: dict = Depends(get_current_user)):
    room_doc = await ensure_room_membership_async(code, user["username"])
    return await serialize_room_async(
        room_doc,
        get_mongo_database(),
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )


@app.get("/api/rooms/{code}/participants")
async def get_participants(code: str, user: dict = Depends(get_current_user)):
    await ensure_room_membership_async(code, user["username"])
    return list(room_manager.get_members(code))


async def _build_room_member_roster(room_doc: dict, mongo_db) -> list[dict]:
    room_code = room_doc["code"]
    creator_username = (room_doc.get("creator") or {}).get("username") or ""
    online_members = room_manager.get_members(room_code)
    room_locs = room_locations_db.get(room_code, {})
    membership_docs = await RoomMembershipRepository(mongo_db).list_by_room_code(room_code, active_only=True)
    user_repo = UserRepository(mongo_db)

    usernames_to_fetch = [m.get("username") for m in membership_docs if m.get("username")]
    if creator_username:
        usernames_to_fetch.append(creator_username)
    users_by_name = await user_repo.get_by_usernames(usernames_to_fetch)

    seen: set[str] = set()
    roster: list[dict] = []

    for mdoc in membership_docs:
        uname = mdoc.get("username")
        if not uname or uname in seen:
            continue
        seen.add(uname)
        udoc = users_by_name.get(uname)
        is_owner = RoomRepository.is_creator(room_doc, mdoc.get("userId")) or uname == creator_username
        room_role = resolve_effective_room_role(mdoc, is_creator=is_owner)
        is_room_admin = room_role == ROOM_ROLE_ADMIN
        level = "OWNER" if is_owner else (PERMISSION_FULL_ACCESS if is_room_admin else PERMISSION_STANDARD)
        is_online = uname in online_members
        sharing_enabled = bool(mdoc.get("locationSharingEnabled", False))
        raw_loc = room_locs.get(uname) if sharing_enabled else None
        approx_location = (
            {
                "latitude": raw_loc["latitude"],
                "longitude": raw_loc["longitude"],
                "approximateRegion": raw_loc.get("approximateRegion"),
                "lastUpdated": raw_loc.get("lastUpdated"),
            }
            if raw_loc
            else None
        )
        full_name = (udoc.get("fullName") or udoc.get("displayName")) if udoc else None
        roster.append(
            {
                "username": uname,
                "userId": str(mdoc.get("userId") or (udoc.get("_id") if udoc else "")),
                "fullName": full_name or uname,
                "roomRole": room_role,
                "isRoomAdmin": is_room_admin,
                "roomRoleLabel": "Room Admin" if is_room_admin else "Room Viewer",
                "accountTypeLabel": "Room Admin" if is_room_admin else "Room Viewer",
                "isCreator": is_owner,
                "online": is_online,
                "connectionStatus": "ACTIVE" if is_online else "OFFLINE",
                "locationSharingEnabled": sharing_enabled,
                "approximateLocation": approx_location,
                "lastActivityAt": format_iso_utc(
                    mdoc.get("lastActivityAt") or mdoc.get("updatedAt") or mdoc.get("joinedAt")
                ),
                "permissionLevel": level,
                "permissionLabel": (
                    "Room Owner"
                    if is_owner
                    else "Room Admin"
                    if is_room_admin
                    else "Room Viewer"
                ),
                "hasFullAccess": is_room_admin,
                "canManageParticipants": is_room_admin,
                "canManageSettings": is_room_admin,
                "canModerateChat": is_room_admin,
                "chatMuted": bool(not is_room_admin and mdoc.get("chatMuted", False)),
                "grantedBy": mdoc.get("grantedBy"),
                "grantedAt": format_iso_utc(mdoc.get("grantedAt")),
            }
        )

    if creator_username and creator_username not in seen:
        c_doc = users_by_name.get(creator_username)
        is_online = creator_username in online_members
        full_name = (c_doc.get("fullName") or c_doc.get("displayName")) if c_doc else None
        roster.insert(
            0,
            {
                "username": creator_username,
                "userId": str((c_doc.get("_id") if c_doc else None) or room_doc.get("creatorId") or ""),
                "fullName": full_name or creator_username,
                "roomRole": ROOM_ROLE_ADMIN,
                "isRoomAdmin": True,
                "roomRoleLabel": "Room Admin",
                "accountTypeLabel": "Room Admin",
                "isCreator": True,
                "online": is_online,
                "connectionStatus": "ACTIVE" if is_online else "OFFLINE",
                "locationSharingEnabled": False,
                "approximateLocation": None,
                "lastActivityAt": format_iso_utc(room_doc.get("updatedAt") or room_doc.get("createdAt")),
                "permissionLevel": "OWNER",
                "permissionLabel": "Room Owner",
                "hasFullAccess": True,
                "canManageParticipants": True,
                "canManageSettings": True,
                "canModerateChat": True,
                "chatMuted": False,
                "grantedBy": None,
                "grantedAt": None,
            },
        )

    roster.sort(
        key=lambda item: (
            0 if item["isCreator"] else 1 if item["hasFullAccess"] else 2,
            0 if item["online"] else 1,
            item["username"].lower(),
        )
    )
    return roster


def _extract_room_locations_from_roster(room_code: str, roster: list[dict]) -> list[dict]:
    locations: list[dict] = []
    for member in roster:
        loc = member.get("approximateLocation")
        if member.get("locationSharingEnabled") and loc:
            locations.append(
                {
                    "username": member["username"],
                    "userId": member.get("userId"),
                    "fullName": member.get("fullName") or member["username"],
                    "roomCode": room_code,
                    "accountTypeLabel": member.get("accountTypeLabel", "Viewer"),
                    "isCreator": bool(member.get("isCreator", False)),
                    "permissionLevel": member.get("permissionLevel", "STANDARD"),
                    "online": bool(member.get("online", False)),
                    "connectionStatus": member.get("connectionStatus", "OFFLINE"),
                    "latitude": loc["latitude"],
                    "longitude": loc["longitude"],
                    "approximateRegion": loc.get("approximateRegion"),
                    "lastUpdated": loc.get("lastUpdated"),
                    "enabled": True,
                }
            )
    return locations


def _compute_room_status_counts(roster: list[dict]) -> dict:
    return {
        "activeUsers": sum(1 for item in roster if item.get("online")),
        "presentInRoom": len(roster),
        "sharingLocation": sum(1 for item in roster if item.get("locationSharingEnabled")),
    }


async def _build_room_snapshot(room_doc: dict, mongo_db) -> dict:
    roster = await _build_room_member_roster(room_doc, mongo_db)
    locations = _extract_room_locations_from_roster(room_doc["code"], roster)
    status_counts = _compute_room_status_counts(roster)
    return {
        "roomCode": room_doc["code"],
        "roomName": room_doc.get("name"),
        "fullAccessCapabilities": list(ROOM_FULL_ACCESS_CAPABILITIES),
        "members": roster,
        "locations": locations,
        "statusCounts": status_counts,
    }


async def _broadcast_room_state(
    room_doc: dict,
    mongo_db,
    *,
    event_type: Optional[str] = None,
    actor_username: Optional[str] = None,
    target_username: Optional[str] = None,
    message: Optional[str] = None,
    extra: Optional[dict] = None,
) -> dict:
    snapshot = await _build_room_snapshot(room_doc, mongo_db)
    code = room_doc["code"]
    await room_manager.broadcast(
        f"/topic/room/{code}/members",
        json.dumps(
            {
                "roomCode": code,
                "members": snapshot["members"],
                "locations": snapshot["locations"],
                "statusCounts": snapshot["statusCounts"],
            }
        ),
    )
    online_usernames = [m["username"] for m in snapshot["members"] if m.get("online")]
    await room_manager.broadcast(
        f"/topic/room/{code}/participants",
        json.dumps(online_usernames),
    )
    if event_type:
        event_payload = {
            "type": event_type,
            "roomCode": code,
            "actorUsername": actor_username,
            "targetUsername": target_username,
            "message": message,
            "statusCounts": snapshot["statusCounts"],
            "timestamp": format_iso_utc(utc_now()),
        }
        if extra:
            event_payload.update(extra)
        await room_manager.broadcast(
            f"/topic/room/{code}/events",
            json.dumps(event_payload),
        )
    return snapshot


async def _pause_room_playback_on_controller_disconnect(
    room_code: str,
    controller_username: str,
    mongo_db,
) -> None:
    """Pause active room playback cleanly if the sole active controller disconnects or leaves."""
    if not room_code or not controller_username or mongo_db is None:
        return
    try:
        room_doc = await RoomRepository(mongo_db).get_by_code(room_code)
    except Exception:
        return
    if not room_doc or not bool(room_doc.get("active", True)):
        return

    runtime = room_playback_runtime.get(room_code, {})
    creator_username = (room_doc.get("creator") or {}).get("username") or ""
    active_controller = runtime.get("controllerUsername") or creator_username
    if controller_username != active_controller:
        return

    playback = room_doc.get("playbackState") or {}
    is_playing = bool(runtime.get("playing", playback.get("playing", False)))
    if not is_playing:
        return

    now_ms = int(time.time() * 1000)
    live = _compute_live_playback_snapshot(room_doc, now_ms=now_ms)
    paused_time = live["currentTime"]
    pb_rate = live["playbackRate"]
    seq = _next_sync_seq(room_code)

    try:
        await RoomRepository(mongo_db).update_playback_state(
            room_code,
            action_type="PAUSE",
            current_time=paused_time,
            updated_by_id=playback.get("lastUpdatedById") or room_doc.get("creatorId"),
        )
    except Exception:
        pass

    room_playback_runtime[room_code] = {
        "currentTime": paused_time,
        "playing": False,
        "playbackRate": pb_rate,
        "provider": runtime.get("provider"),
        "fileId": runtime.get("fileId"),
        "updatedAtMs": now_ms,
        "syncSeq": seq,
        "controllerUsername": active_controller,
    }
    pause_payload = {
        "action": "PAUSE",
        "sender": controller_username,
        "controllerUsername": active_controller,
        "isController": True,
        "playing": False,
        "status": "paused",
        "currentTime": paused_time,
        "current_time": paused_time,
        "playbackRate": pb_rate,
        "serverTimestamp": now_ms,
        "updated_at": now_ms,
        "syncSeq": seq,
        "autoPaused": True,
        "reason": "CONTROLLER_DISCONNECTED",
    }
    await room_manager.broadcast(f"/topic/room/{room_code}/sync", json.dumps(pause_payload))


async def _revoke_user_room_runtime(room_code: str, username: str) -> None:
    """Revoke all ephemeral state, STOMP room subs, and browser/video/audio WS sockets for a user in a room."""
    _clear_user_room_location(room_code, username)
    _invalidate_playback_session_cache(room_code=room_code, username=username)
    playback_metrics.remove_member(room_code, username)
    ready_bucket = viewer_ready_db.get(room_code)
    if ready_bucket is not None:
        ready_bucket.pop(username, None)
        if not ready_bucket:
            viewer_ready_db.pop(room_code, None)
    om_bucket = _online_movie_ready_db.get(room_code)
    if om_bucket is not None:
        (om_bucket.get("members") or {}).pop(username, None)
    nm_bucket = _netmirror_ready_db.get(room_code)
    if nm_bucket is not None:
        (nm_bucket.get("members") or {}).pop(username, None)

    room_manager.remove_member(room_code, username)
    await browser_control_plane.handle_user_kicked(room_code, username)

    for active_conn in list(room_manager.connections.values()):
        if active_conn.username == username:
            for sid in [
                k for k, v in active_conn.subscriptions.items()
                if v.startswith(f"/topic/room/{room_code}/")
            ]:
                del active_conn.subscriptions[sid]
            active_conn.room_codes.discard(room_code)
            if active_conn.room_code == room_code:
                active_conn.room_code = next(iter(active_conn.room_codes), None)


async def _close_room_runtime(room_code: str, actor_username: str, mongo_db) -> None:
    """Teardown all runtime state, STOMP sockets, metrics dicts, and browser sessions for an ended room."""
    _clear_all_room_locations(room_code)
    _cancel_room_seek_barrier(room_code)
    _invalidate_playback_session_cache(room_code=room_code)
    playback_metrics.clear_room(room_code)
    room_playback_runtime.pop(room_code, None)
    _sync_seq_counters.pop(room_code, None)
    viewer_ready_db.pop(room_code, None)
    _online_movie_ready_db.pop(room_code, None)
    _netmirror_ready_db.pop(room_code, None)
    if mongo_db is not None:
        await RoomMembershipRepository(mongo_db).clear_room_ephemeral_state(room_code)
        await PlaybackSessionRepository(mongo_db).release_room_sessions(room_code)

    await room_manager.broadcast(
        f"/topic/room/{room_code}/events",
        json.dumps(
            {
                "type": "ROOM_ENDED",
                "roomCode": room_code,
                "actorUsername": actor_username,
                "message": "Room session ended by the host.",
                "timestamp": format_iso_utc(utc_now()),
            }
        ),
    )
    await room_manager.close_room_connections(room_code)
    await browser_control_plane.close_room(room_code)


async def _execute_remove_room_member(
    room_doc: dict,
    mongo_db,
    *,
    actor_username: str,
    actor_user_id: Optional[str],
    target_username: str,
) -> dict:
    room_code = room_doc["code"]
    clean_target = (target_username or "").strip()
    creator_username = (room_doc.get("creator") or {}).get("username") or ""
    if not clean_target or clean_target == actor_username or clean_target == creator_username:
        raise HTTPException(status_code=400, detail="Cannot kick or remove the room creator or yourself.")

    target_doc = await UserRepository(mongo_db).get_by_username(clean_target)
    if target_doc is None:
        raise HTTPException(status_code=404, detail="User not found.")

    membership_repo = RoomMembershipRepository(mongo_db)
    deactivated = await membership_repo.deactivate_membership(
        room_code=room_code, username=clean_target
    )
    if not deactivated:
        raise HTTPException(status_code=404, detail="User is not a member of this room.")

    _clear_user_room_location(room_code, clean_target)
    _invalidate_playback_session_cache(room_code=room_code, username=clean_target)
    playback_metrics.remove_member(room_code, clean_target)
    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_PARTICIPANT_KICKED",
        actor_username=actor_username,
        actor_user_id=actor_user_id,
        target_user_id=target_doc["_id"],
        target_username=clean_target,
        room_code=room_code,
        permission_level="REMOVED",
        summary=f"{clean_target} was removed from room {room_code} by {actor_username}.",
    )

    await room_manager.broadcast(f"/topic/room/{room_code}/kick/{clean_target}", "kicked")
    await _pause_room_playback_on_controller_disconnect(room_code, clean_target, mongo_db)
    await _revoke_user_room_runtime(room_code, clean_target)

    leave_msg = {
        "sender": "System",
        "content": f"{clean_target} was kicked by the host",
        "type": "LEAVE",
        "timestamp": datetime.now().isoformat(),
    }
    await room_manager.broadcast(f"/topic/room/{room_code}/chat", json.dumps(leave_msg))
    await room_manager.broadcast(
        f"/topic/room/{room_code}/location",
        json.dumps(
            {
                "username": clean_target,
                "roomCode": room_code,
                "enabled": False,
                "removed": True,
                "lastUpdated": format_iso_utc(utc_now()),
            }
        ),
    )
    return await _broadcast_room_state(
        room_doc,
        mongo_db,
        event_type="ROOM_MEMBER_REMOVED",
        actor_username=actor_username,
        target_username=clean_target,
        message=f"{clean_target} was removed from the room.",
    )


@app.get("/api/rooms/{code}/members")
async def get_room_members(code: str, user: dict = Depends(get_current_user)):
    room_doc = await ensure_room_membership_async(
        code, user["username"], verified_user_id=user["mongoId"]
    )
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    return await _build_room_snapshot(room_doc, mongo_db)


@app.get("/api/rooms/{code}/map")
async def get_room_map(code: str, user: dict = Depends(get_current_user)):
    room_doc = await ensure_room_membership_async(
        code, user["username"], verified_user_id=user["mongoId"]
    )
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    return await _build_room_snapshot(room_doc, mongo_db)


@app.post("/api/rooms/{code}/location-sharing")
async def set_room_location_sharing(
    code: str,
    req: RoomLocationSharingRequest,
    user: dict = Depends(get_current_user),
):
    room_doc = await ensure_room_membership_async(code, user["username"])
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    membership_repo = RoomMembershipRepository(mongo_db)
    updated_membership = await membership_repo.set_location_sharing(
        room_code=room_doc["code"],
        username=user["username"],
        enabled=req.enabled,
    )
    if updated_membership is None and RoomRepository.is_creator(room_doc, user["mongoId"]):
        await membership_repo.upsert_membership(
            room_id=room_doc["_id"],
            room_code=room_doc["code"],
            user_id=user["mongoId"],
            username=user["username"],
        )
        updated_membership = await membership_repo.set_location_sharing(
            room_code=room_doc["code"],
            username=user["username"],
            enabled=req.enabled,
        )

    if req.enabled:
        if req.latitude is not None or req.longitude is not None:
            try:
                approx_lat, approx_lng = _validate_and_round_coordinates(req.latitude, req.longitude)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            user_doc = await UserRepository(mongo_db).get_by_username(user["username"])
            full_name = (user_doc.get("fullName") or user_doc.get("displayName")) if user_doc else None
            loc_payload, _ = _store_room_approximate_location(
                room_code=room_doc["code"],
                username=user["username"],
                full_name=full_name,
                latitude=approx_lat,
                longitude=approx_lng,
            )
            await room_manager.broadcast(
                f"/topic/room/{room_doc['code']}/location", json.dumps(loc_payload)
            )
        snapshot = await _broadcast_room_state(
            room_doc,
            mongo_db,
            event_type="ROOM_LOCATION_SHARING_ENABLED",
            actor_username=user["username"],
            target_username=user["username"],
            message=f"{user['username']} enabled approximate location sharing.",
        )
    else:
        _clear_user_room_location(room_doc["code"], user["username"])
        await room_manager.broadcast(
            f"/topic/room/{room_doc['code']}/location",
            json.dumps(
                {
                    "username": user["username"],
                    "roomCode": room_doc["code"],
                    "enabled": False,
                    "removed": True,
                    "lastUpdated": format_iso_utc(utc_now()),
                }
            ),
        )
        snapshot = await _broadcast_room_state(
            room_doc,
            mongo_db,
            event_type="ROOM_LOCATION_SHARING_DISABLED",
            actor_username=user["username"],
            target_username=user["username"],
            message=f"{user['username']} disabled location sharing.",
        )

    return {
        "roomCode": room_doc["code"],
        "locationSharingEnabled": bool(req.enabled),
        "members": snapshot["members"],
        "locations": snapshot["locations"],
        "statusCounts": snapshot["statusCounts"],
    }


@app.post("/api/rooms/{code}/location")
async def update_room_location(
    code: str,
    req: RoomLocationUpdateRequest,
    user: dict = Depends(get_current_user),
):
    room_doc = await ensure_room_membership_async(code, user["username"])
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    membership_repo = RoomMembershipRepository(mongo_db)
    membership_doc = await membership_repo.get_membership(
        room_code=room_doc["code"], username=user["username"]
    )
    if not membership_doc or not bool(membership_doc.get("locationSharingEnabled", False)):
        raise HTTPException(
            status_code=403,
            detail="Location sharing is disabled for your membership in this room.",
        )

    try:
        approx_lat, approx_lng = _validate_and_round_coordinates(req.latitude, req.longitude)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    user_doc = await UserRepository(mongo_db).get_by_username(user["username"])
    full_name = (user_doc.get("fullName") or user_doc.get("displayName")) if user_doc else None
    loc_payload, changed = _store_room_approximate_location(
        room_code=room_doc["code"],
        username=user["username"],
        full_name=full_name,
        latitude=approx_lat,
        longitude=approx_lng,
    )
    await membership_repo.mark_activity(room_code=room_doc["code"], username=user["username"])
    if changed:
        await room_manager.broadcast(
            f"/topic/room/{room_doc['code']}/location", json.dumps(loc_payload)
        )
        await _broadcast_room_state(
            room_doc,
            mongo_db,
            event_type="ROOM_LOCATION_UPDATED",
            actor_username=user["username"],
            target_username=user["username"],
            extra={"location": loc_payload},
        )
    return {"location": loc_payload}


@app.post("/api/rooms/{code}/leave")
async def leave_room(code: str, user: dict = Depends(get_current_user)):
    room_doc = await ensure_room_membership_async(code, user["username"])
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    room_code = room_doc["code"]
    _clear_user_room_location(room_code, user["username"])
    membership_repo = RoomMembershipRepository(mongo_db)

    if RoomRepository.is_creator(room_doc, user["mongoId"]):
        await membership_repo.set_location_sharing(
            room_code=room_code, username=user["username"], enabled=False
        )
        await membership_repo.set_connection_status(
            room_code=room_code, username=user["username"], status="OFFLINE"
        )
    else:
        await membership_repo.deactivate_membership(
            room_code=room_code, username=user["username"]
        )

    await _pause_room_playback_on_controller_disconnect(room_code, user["username"], mongo_db)
    await _revoke_user_room_runtime(room_code, user["username"])

    await room_manager.broadcast(
        f"/topic/room/{room_code}/location",
        json.dumps(
            {
                "username": user["username"],
                "roomCode": room_code,
                "enabled": False,
                "removed": True,
                "lastUpdated": format_iso_utc(utc_now()),
            }
        ),
    )
    snapshot = await _broadcast_room_state(
        room_doc,
        mongo_db,
        event_type="ROOM_MEMBER_LEFT",
        actor_username=user["username"],
        target_username=user["username"],
        message=f"{user['username']} left the room.",
    )
    return {
        "roomCode": room_code,
        "left": True,
        "statusCounts": snapshot["statusCounts"],
    }


@app.delete("/api/rooms/{code}/members/{target_username}")
async def remove_room_member(
    code: str,
    target_username: str,
    user: dict = Depends(get_current_user),
):
    room_doc, _ = await require_room_participant_remover_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    snapshot = await _execute_remove_room_member(
        room_doc,
        mongo_db,
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_username=target_username,
    )
    clean_target = target_username.strip()
    return {
        "removedUsername": clean_target,
        "members": snapshot["members"],
        "locations": snapshot["locations"],
        "statusCounts": snapshot["statusCounts"],
        "message": f"{clean_target} has been removed from the room.",
    }


async def _apply_room_role_change(
    code: str,
    target_username: str,
    requested_role_or_level: str,
    *,
    user: dict,
    can_manage_participants: Optional[bool] = None,
) -> dict:
    room_doc = await require_room_permission_manager_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    clean_target = target_username.strip()
    creator_username = (room_doc.get("creator") or {}).get("username") or ""
    if not clean_target or clean_target == creator_username or clean_target == user["username"]:
        raise HTTPException(
            status_code=400,
            detail="Cannot change room role for the room owner or yourself.",
        )

    try:
        norm_role = normalize_room_role_value(requested_role_or_level)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid room role. Choose ROOM_ADMIN or ROOM_VIEWER.") from exc

    membership_repo = RoomMembershipRepository(mongo_db)
    target_user_doc = await UserRepository(mongo_db).get_by_username(clean_target)
    if target_user_doc is None:
        raise HTTPException(status_code=404, detail="Target user not found.")

    is_room_admin = norm_role == ROOM_ROLE_ADMIN
    norm_level = PERMISSION_FULL_ACCESS if is_room_admin else PERMISSION_STANDARD
    updated_membership = await membership_repo.set_room_role(
        room_code=room_doc["code"],
        target_username=clean_target,
        room_role=norm_role,
        granted_by_id=user["mongoId"],
        granted_by_username=user["username"],
        can_manage_participants=can_manage_participants,
    )
    if updated_membership is None:
        raise HTTPException(status_code=404, detail="User is not an active member of this room.")

    await browser_control_plane.set_full_access_user(
        room_doc["code"], creator_username, clean_target, is_room_admin
    )

    event_type = "ROOM_ADMIN_GRANTED" if is_room_admin else "ROOM_ADMIN_REVOKED"
    summary_text = (
        f"Room Admin role granted to {clean_target} in room {room_doc['code']} by {user['username']}."
        if is_room_admin
        else f"Room Admin role revoked from {clean_target} in room {room_doc['code']} by {user['username']}."
    )
    await PermissionAuditRepository(mongo_db).record_event(
        event_type=event_type,
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_user_id=target_user_doc["_id"],
        target_username=clean_target,
        room_code=room_doc["code"],
        permission_level=norm_role,
        summary=summary_text,
    )

    msg_text = (
        "Room Admin role has been granted."
        if is_room_admin
        else "Room Admin role has been revoked."
    )
    event_payload = {
        "type": "ROOM_PERMISSION_UPDATED",
        "roomCode": room_doc["code"],
        "targetUsername": clean_target,
        "roomRole": norm_role,
        "isRoomAdmin": is_room_admin,
        "permissionLevel": norm_level,
        "hasFullAccess": is_room_admin,
        "canManageParticipants": bool(updated_membership.get("canManageParticipants", False)),
        "canManageSettings": is_room_admin,
        "canModerateChat": is_room_admin,
        "grantedBy": user["username"],
        "message": msg_text,
    }
    await room_manager.broadcast(
        f"/topic/room/{room_doc['code']}/permissions", json.dumps(event_payload)
    )
    snapshot = await _broadcast_room_state(
        room_doc,
        mongo_db,
        event_type="ROOM_PERMISSION_UPDATED",
        actor_username=user["username"],
        target_username=clean_target,
        message=msg_text,
        extra={
            "roomRole": norm_role,
            "isRoomAdmin": is_room_admin,
            "permissionLevel": norm_level,
            "hasFullAccess": is_room_admin,
        },
    )
    return {
        "member": RoomMembershipRepository.serialize_membership(updated_membership),
        "members": snapshot["members"],
        "statusCounts": snapshot["statusCounts"],
        "message": msg_text,
    }


@app.post("/api/rooms/{code}/members/{target_username}/role")
async def update_room_member_role(
    code: str,
    target_username: str,
    req: RoomRoleUpdateRequest,
    user: dict = Depends(get_current_user),
):
    return await _apply_room_role_change(
        code,
        target_username,
        req.roomRole,
        user=user,
    )


@app.post("/api/rooms/{code}/members/{target_username}/permissions")
async def update_room_member_permissions(
    code: str,
    target_username: str,
    req: RoomPermissionUpdateRequest,
    user: dict = Depends(get_current_user),
):
    requested_val = req.roomRole or req.permissionLevel or ""
    return await _apply_room_role_change(
        code,
        target_username,
        requested_val,
        user=user,
        can_manage_participants=req.canManageParticipants,
    )


@app.get("/api/rooms/{code}/analytics")
async def get_analytics(code: str, user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    room_doc = await ensure_room_membership_async(
        code, user["username"], verified_user_id=user["mongoId"]
    )

    playback = room_doc.get("playbackState") or {}
    playing = bool(playback.get("playing", False))

    video_title = "No Active Video"
    current_video_ref = None
    if room_doc.get("currentVideoId") is not None and mongo_db is not None:
        vdoc = await VideoRepository(mongo_db).get_by_id(room_doc["currentVideoId"])
        if vdoc:
            video_title = vdoc.get("title") or video_title
            current_video_ref = str(vdoc["_id"])
    elif room_doc.get("currentVideoLegacyId") is not None and mongo_db is not None:
        vdoc = await VideoRepository(mongo_db).get_by_legacy_id(int(room_doc["currentVideoLegacyId"]))
        if vdoc:
            video_title = vdoc.get("title") or video_title
            current_video_ref = str(vdoc["_id"])

    active_viewers = len(room_manager.get_members(code))
    peak_users = room_manager.peak_users.get(code, 0)
    avg_latency = room_manager.get_avg_latency(code)

    playback_status = "PLAYING" if playing else "PAUSED"
    if not current_video_ref:
        playback_status = "IDLE"

    return {
        "activeViewers": active_viewers,
        "peakUsers": peak_users,
        "averageLatency": avg_latency,
        "playbackStatus": playback_status,
        "currentVideoTitle": video_title,
    }


@app.get("/api/rooms/{code}/playback-metrics")
async def get_room_playback_metrics(code: str, user: dict = Depends(get_current_user)):
    """Internal performance and synchronization diagnostics (admin-scoped participant breakdown, zero URLs/secrets)."""
    mongo_db = get_mongo_database()
    room_doc = await ensure_room_membership_async(
        code, user["username"], verified_user_id=user["mongoId"]
    )
    is_admin = RoomRepository.is_creator(room_doc, user["mongoId"])
    if not is_admin and mongo_db is not None:
        is_admin = await RoomMembershipRepository(mongo_db).is_room_admin(
            room_code=room_doc["code"], username=user["username"]
        )
    if not is_admin and user.get("role") == "ROLE_ADMIN" and user.get("isTeamMember"):
        is_admin = True

    snap = playback_metrics.snapshot(room_code=room_doc["code"])
    if not is_admin and isinstance(snap.get("room"), dict):
        snap["room"]["participants"] = []
    return snap


class RoomSelectPublicLibraryVideoRequest(BaseModel):
    itemId: str


async def _activate_room_public_library_video(
    code: str,
    item_id: str,
    user: dict,
    mongo_db,
):
    room_repo = RoomRepository(mongo_db)
    pub_doc = await PublicDriveItemRepository(mongo_db).get_by_id(item_id)
    if not pub_doc:
        raise HTTPException(status_code=404, detail="Video not found")
    if pub_doc.get("category") != "video" or not bool(pub_doc.get("available", True)):
        raise HTTPException(
            status_code=415,
            detail="This public library file is not available for video playback.",
        )

    updated_room = await room_repo.set_current_public_library_item_and_reset_playback(
        code,
        public_item_id=pub_doc["_id"],
        updated_by_id=user["mongoId"],
    )
    serialized_room = await serialize_room_async(
        updated_room,
        mongo_db,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    # Never place Drive file IDs, URLs, or caller-specific playback grants in STOMP broadcasts
    broadcast_video = PublicDriveItemRepository.serialize_item(pub_doc)
    _cancel_room_seek_barrier(code)
    viewer_ready_db[code] = {}
    vid_change_seq = _next_sync_seq(code)
    room_playback_runtime[code] = {
        "currentTime": 0.0,
        "playing": False,
        "playbackRate": 1.0,
        "provider": "public_library",
        "fileId": None,
        "updatedAtMs": int(time.time() * 1000),
        "syncSeq": vid_change_seq,
        "controllerUsername": user["username"],
    }
    await room_manager.broadcast(
        f"/topic/room/{code}/sync",
        json.dumps(
            {
                "action": "VIDEO_SELECTED",
                "type": "VIDEO_SELECTED",
                "roomCode": code,
                "video": broadcast_video,
                "provider": "public_library",
                "fileId": None,
                "currentTime": 0.0,
                "playing": False,
                "playbackRate": 1.0,
                "syncSeq": vid_change_seq,
                "controllerUsername": user["username"],
                "serverTimestamp": int(time.time() * 1000),
            }
        ),
    )
    return serialized_room


@app.post("/api/rooms/{code}/public-library-video")
async def select_room_public_library_video(
    code: str,
    req: RoomSelectPublicLibraryVideoRequest,
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")
    await require_room_controller_async(code, user)
    return await _activate_room_public_library_video(code, req.itemId, user, mongo_db)


@app.post("/api/rooms/{code}/change-video/{video_id}")
async def change_room_video(code: str, video_id: str, user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    await require_room_controller_async(code, user)
    room_repo = RoomRepository(mongo_db)

    vdoc = await VideoRepository(mongo_db).get_by_id_or_legacy(video_id)
    if not vdoc:
        pub_doc = await PublicDriveItemRepository(mongo_db).get_by_id(video_id)
        if pub_doc:
            return await _activate_room_public_library_video(code, video_id, user, mongo_db)
        raise HTTPException(status_code=404, detail="Video not found")
    accessible_rooms = await _get_accessible_room_codes_for_user(mongo_db, user)
    if not VideoRepository.can_user_access_video(
        vdoc,
        user_id=user["mongoId"],
        accessible_room_codes=accessible_rooms,
    ):
        raise HTTPException(status_code=403, detail="You do not have permission to access this video.")
    if not is_playable_video_doc(vdoc):
        raise HTTPException(
            status_code=415,
            detail="This file is not a supported video format for room playback.",
        )

    if (not ObjectId.is_valid(video_id)) and vdoc.get("legacyId") is not None:
        updated_room = await room_repo.set_current_video_and_reset_playback(
            code,
            legacy_video_id=int(vdoc["legacyId"]),
            updated_by_id=user["mongoId"],
        )
    else:
        updated_room = await room_repo.set_current_video_and_reset_playback(
            code,
            video_id=vdoc["_id"],
            updated_by_id=user["mongoId"],
        )
    source = vdoc.get("source")
    drive_file_id = vdoc.get("driveFileId")
    content_type = vdoc.get("contentType")

    serialized_room = await serialize_room_async(
        updated_room,
        mongo_db,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )

    # Reset viewer pre-buffer gate for this room and update runtime playback metadata
    _cancel_room_seek_barrier(code)
    viewer_ready_db[code] = {}
    vid_change_seq = _next_sync_seq(code)
    room_playback_runtime[code] = {
        "currentTime": 0.0,
        "playing": False,
        "playbackRate": 1.0,
        "provider": "google_drive" if source == "drive" else source,
        "fileId": drive_file_id,
        "updatedAtMs": int(time.time() * 1000),
        "syncSeq": vid_change_seq,
        "controllerUsername": user["username"],
    }

    await room_manager.broadcast(
        f"/topic/room/{code}/sync",
        json.dumps(
            {
                "action": "VIDEO_SELECTED",
                "type": "VIDEO_SELECTED",
                "roomCode": code,
                "video": serialized_room.get("currentVideo"),
                "provider": "google_drive" if source == "drive" else source,
                "fileId": drive_file_id,
                "currentTime": 0.0,
                "playing": False,
                "playbackRate": 1.0,
                "syncSeq": vid_change_seq,
                "controllerUsername": user["username"],
                "serverTimestamp": int(time.time() * 1000),
            }
        ),
    )

    return serialized_room


@app.delete("/api/rooms/{code}")
async def end_room_session(code: str, user: dict = Depends(get_current_user)):
    await require_room_creator_async(code, user)
    await _get_room_repo().set_active(code, False)
    mongo_db = get_mongo_database()
    await _close_room_runtime(code, user["username"], mongo_db)
    return "Session ended successfully"


@app.put("/api/rooms/{code}/password")
async def update_room_password(
    code: str,
    req: Optional[JoinRoomRequest] = Body(default=None),
    user: dict = Depends(get_current_user),
):
    await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    raw_password = req.password if req is not None else None
    has_password = raw_password is not None and raw_password != ""
    if has_password:
        try:
            _validate_password_byte_limit(raw_password, field_label="Room password")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    password_hash = await hash_password_async(raw_password) if has_password else None

    updated_room = await RoomRepository(mongo_db).update_password(
        code,
        is_password_protected=has_password,
        password_hash=password_hash,
    )
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")
    return await serialize_room_async(
        updated_room,
        mongo_db,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )


@app.delete("/api/rooms/{code}/password")
async def remove_room_password(code: str, user: dict = Depends(get_current_user)):
    await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    updated_room = await RoomRepository(mongo_db).update_password(
        code,
        is_password_protected=False,
        password_hash=None,
    )
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")
    return await serialize_room_async(
        updated_room,
        mongo_db,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )


async def _apply_room_settings_update(
    code: str,
    req: RoomSettingsUpdateRequest,
    user: dict,
) -> dict:
    await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    try:
        updated_room = await RoomRepository(mongo_db).update_room_settings(
            code,
            name=req.name,
            chat_locked=req.chatLocked,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_SETTINGS_UPDATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        room_code=updated_room["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} updated settings for room {updated_room['code']}.",
    )
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_SETTINGS_UPDATED",
        actor_username=user["username"],
        message=f"Room settings updated by {user['username']}.",
        extra={
            "name": updated_room.get("name"),
            "chatLocked": bool(updated_room.get("chatLocked", False)),
        },
    )
    return serialized


@app.patch("/api/rooms/{code}")
@app.put("/api/rooms/{code}/settings")
async def update_room_settings(
    code: str,
    req: RoomSettingsUpdateRequest,
    user: dict = Depends(get_current_user),
):
    return await _apply_room_settings_update(code, req, user)


def _resolve_frontend_origin() -> Optional[str]:
    raw_fe = (os.getenv("FRONTEND_URL") or "").strip()
    if not raw_fe:
        return None
    parsed = urllib.parse.urlparse(raw_fe)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}".lower()
    return None


@app.get("/api/external-websites/allowlist")
async def list_external_website_allowlist(user: dict = Depends(get_current_user)):
    """Return authorized public external website providers and domains for Movbee rooms."""
    return get_external_website_allowlist()


@app.put("/api/rooms/{code}/external-website")
async def set_room_external_website(
    code: str,
    req: RoomExternalWebsiteUpdateRequest,
    user: dict = Depends(get_current_user),
):
    """Allow a Room Admin to validate and broadcast an allowlisted HTTPS external website URL."""
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    try:
        validated = validate_external_website_url(req.url)
    except ExternalWebsiteValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    frontend_origin = _resolve_frontend_origin()
    probe = await anyio.to_thread.run_sync(
        lambda: probe_external_website_embeddability(
            validated["embedUrl"],
            frontend_origin=frontend_origin,
        )
    )

    clean_title = (
        re.sub(r"[\x00-\x1f\x7f]+", " ", req.title).strip()[:120]
        if isinstance(req.title, str)
        else ""
    )
    resolved_title = clean_title or f"{validated['providerLabel']} · {validated['domain']}"

    ext_payload = {
        "url": validated["url"],
        "embedUrl": validated["embedUrl"],
        "openExternallyUrl": validated["openExternallyUrl"],
        "domain": validated["domain"],
        "provider": validated["provider"],
        "providerLabel": validated["providerLabel"],
        "title": resolved_title,
        "syncMode": validated["syncMode"],
        "supportsPlaybackSync": validated["supportsPlaybackSync"],
        "embedOrigin": validated["embedOrigin"],
        "embeddableStatus": probe.get("embeddableStatus") or "unknown",
        "blockReason": probe.get("blockReason"),
        "updatedBy": user["username"],
        "playing": False,
        "currentTime": float(validated.get("initialTime") or 0.0),
        "updatedAtMs": int(time.time() * 1000),
    }

    updated_room = await RoomRepository(mongo_db).set_external_website(
        room_doc["code"],
        ext_payload,
    )
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_EXTERNAL_WEBSITE_UPDATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        room_code=updated_room["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} shared external website ({validated['domain']}) in room {updated_room['code']}.",
    )
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_EXTERNAL_WEBSITE_UPDATED",
        actor_username=user["username"],
        message=f"External website updated to {validated['domain']} by {user['username']}.",
        extra={"externalWebsite": serialized.get("externalWebsite")},
    )
    return serialized


@app.delete("/api/rooms/{code}/external-website")
async def clear_room_external_website(
    code: str,
    user: dict = Depends(get_current_user),
):
    """Allow a Room Admin to clear the active shared external website in the room."""
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    updated_room = await RoomRepository(mongo_db).set_external_website(
        room_doc["code"],
        None,
    )
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_EXTERNAL_WEBSITE_UPDATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        room_code=updated_room["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} cleared the external website in room {updated_room['code']}.",
    )
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_EXTERNAL_WEBSITE_UPDATED",
        actor_username=user["username"],
        message=f"External website cleared by {user['username']}.",
        extra={"externalWebsite": None},
    )
    return serialized


async def _apply_room_netmirror_update(
    code: str,
    target_url: str,
    user: dict,
) -> dict:
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    try:
        validated = validate_netmirror_url(target_url)
    except NetMirrorValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    frontend_origin = _resolve_frontend_origin()
    probe = await anyio.to_thread.run_sync(
        lambda: probe_netmirror_availability(
            validated["url"],
            frontend_origin=frontend_origin,
        )
    )
    nm_payload = {
        **probe,
        "updatedBy": user["username"],
    }

    updated_room = await RoomRepository(mongo_db).set_netmirror(room_doc["code"], nm_payload)
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_NETMIRROR_UPDATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        room_code=updated_room["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} checked NetMirror ({probe['status']}) in room {updated_room['code']}.",
    )
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_NETMIRROR_UPDATED",
        actor_username=user["username"],
        message=f"NetMirror state updated ({probe['status']}) by {user['username']}.",
        extra={"netmirror": serialized.get("netmirror")},
    )
    return serialized


@app.get("/api/rooms/{code}/netmirror")
async def get_room_netmirror_status(
    code: str,
    user: dict = Depends(get_current_user),
):
    """Return the room's persisted NetMirror URL and availability/framing status."""
    room_doc = await ensure_room_membership_async(
        code, user["username"], verified_user_id=user["mongoId"]
    )
    return {
        "roomCode": room_doc["code"],
        "netmirror": RoomRepository.serialize_netmirror(room_doc.get("netmirror")),
    }


@app.put("/api/rooms/{code}/netmirror")
async def set_room_netmirror(
    code: str,
    req: RoomNetMirrorUpdateRequest,
    user: dict = Depends(get_current_user),
):
    """Validate NetMirror URL, run live DNS/HTTPS/framing check, persist, and broadcast to room."""
    return await _apply_room_netmirror_update(code, req.url, user)


@app.post("/api/rooms/{code}/netmirror/recheck")
async def recheck_room_netmirror(
    code: str,
    user: dict = Depends(get_current_user),
):
    """Re-run live NetMirror availability and framing check for the room's active or default URL."""
    room_doc = await require_room_admin_async(code, user)
    existing_nm = room_doc.get("netmirror") or {}
    target_url = existing_nm.get("url") or NETMIRROR_DEFAULT_URL
    return await _apply_room_netmirror_update(room_doc["code"], target_url, user)


@app.delete("/api/rooms/{code}/netmirror")
async def clear_room_netmirror(
    code: str,
    user: dict = Depends(get_current_user),
):
    """Clear the active NetMirror state in the room (Room Admin only)."""
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    updated_room = await RoomRepository(mongo_db).set_netmirror(room_doc["code"], None)
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_NETMIRROR_UPDATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        room_code=updated_room["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} cleared NetMirror in room {updated_room['code']}.",
    )
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_NETMIRROR_UPDATED",
        actor_username=user["username"],
        message=f"NetMirror cleared by {user['username']}.",
        extra={"netmirror": None},
    )
    return serialized


@app.get("/api/rooms/{code}/netmirror-sync")
async def get_room_netmirror_sync(
    code: str,
    user: dict = Depends(get_current_user),
):
    """Return synchronized live Server 2 (NetMirror) URL & playback state for a room."""
    room_doc = await ensure_room_membership_async(
        code, user["username"], verified_user_id=user["mongoId"]
    )
    return {
        "roomCode": room_doc["code"],
        "netmirrorSync": RoomRepository.serialize_netmirror_sync(room_doc.get("netmirrorSync")),
    }


@app.put("/api/rooms/{code}/netmirror-sync")
async def set_room_netmirror_sync(
    code: str,
    req: RoomNetMirrorSyncUpdateRequest,
    user: dict = Depends(get_current_user),
):
    """Persist and broadcast live Server 2 (NetMirror) URL selection inside a room (Room Admin only)."""
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    try:
        canonical_url = validate_live_netmirror_sync_url(req.url)
    except DesktopHandoffError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    now_ms = int(time.time() * 1000)
    clean_title = (req.title or "").strip()[:160] or "NetMirror"
    state_payload = {
        "url": canonical_url,
        "title": clean_title,
        "playing": False,
        "currentTime": 0.0,
        "playbackRate": 1.0,
        "duration": 0.0,
        "hasVideoControl": True if req.hasVideoControl is None else bool(req.hasVideoControl),
        "updatedBy": user["username"],
        "updatedAtMs": now_ms,
        "operationId": f"nm_nav_{secrets.token_hex(6)}",
    }
    updated_room = await RoomRepository(mongo_db).set_netmirror_sync(room_doc["code"], state_payload)
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    updated_nm = updated_room.get("netmirrorSync") or state_payload
    _reset_netmirror_wait_state(updated_room["code"], updated_nm)
    serialized_nm = RoomRepository.serialize_netmirror_sync(updated_nm, now_ms=now_ms)
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_NETMIRROR_SYNC_UPDATED",
        actor_username=user["username"],
        message=f"Server 2 (NetMirror) synced by {user['username']}.",
        extra={"netmirrorSync": serialized_nm},
    )
    await room_manager.broadcast(
        f"/topic/room/{updated_room['code']}/sync",
        json.dumps(
            _make_netmirror_sync_broadcast_payload(
                action="NETMIRROR_NAVIGATE",
                updated_nm=updated_nm,
                playing=False,
                current_time=0.0,
                playback_rate=1.0,
                duration=0.0,
                revision=int(updated_nm.get("revision") or 1),
                sync_seq=int(updated_nm.get("syncSeq") or 1),
                operation_id=str(updated_nm.get("operationId") or "nm_nav"),
                actor_username=user["username"],
                room_code=updated_room["code"],
                now_ms=now_ms,
            )
        ),
    )
    return serialized


@app.delete("/api/rooms/{code}/netmirror-sync")
async def clear_room_netmirror_sync(
    code: str,
    user: dict = Depends(get_current_user),
):
    """Clear live Server 2 (NetMirror) room sync state (Room Admin only)."""
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    updated_room = await RoomRepository(mongo_db).set_netmirror_sync(room_doc["code"], None)
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    _reset_netmirror_wait_state(updated_room["code"], None)
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_NETMIRROR_SYNC_UPDATED",
        actor_username=user["username"],
        message=f"Server 2 (NetMirror) cleared by {user['username']}.",
        extra={"netmirrorSync": None},
    )
    await room_manager.broadcast(
        f"/topic/room/{updated_room['code']}/sync",
        json.dumps(
            {
                "action": "NETMIRROR_CLEAR",
                "roomCode": updated_room["code"],
                "sender": user["username"],
                "serverTimestamp": int(time.time() * 1000),
            }
        ),
    )
    return serialized


@app.get("/api/rooms/{code}/youtube")
async def get_room_youtube_sync(
    code: str,
    user: dict = Depends(get_current_user),
):
    """Return the room's synchronized official YouTube IFrame Player API state."""
    room_doc = await ensure_room_membership_async(
        code, user["username"], verified_user_id=user["mongoId"]
    )
    return {
        "roomCode": room_doc["code"],
        "youtubeSync": RoomRepository.serialize_youtube_sync(room_doc.get("youtubeSync")),
    }


@app.put("/api/rooms/{code}/youtube")
async def set_room_youtube_sync(
    code: str,
    req: RoomYouTubeUpdateRequest,
    user: dict = Depends(get_current_user),
):
    """Validate an official YouTube video/playlist URL, persist room state, and broadcast to members."""
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    try:
        parsed = await anyio.to_thread.run_sync(
            lambda: parse_youtube_target(
                req.url,
                custom_title=req.title,
                fetch_oembed=True,
            )
        )
    except YouTubeValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now_ms = int(time.time() * 1000)
    op_id = f"yt_load_{secrets.token_hex(6)}"
    yt_payload = {
        "videoId": parsed.get("videoId"),
        "playlistId": parsed.get("playlistId"),
        "canonicalUrl": parsed["canonicalUrl"],
        "embedUrl": parsed["embedUrl"],
        "embedOrigin": parsed["embedOrigin"],
        "title": parsed["title"],
        "playing": False,
        "currentTime": float(parsed.get("initialTime") or 0.0),
        "playbackRate": 1.0,
        "duration": 0.0,
        "updatedBy": user["username"],
        "updatedAtMs": now_ms,
        "operationId": op_id,
        "scheduledStartAt": None,
    }

    updated_room = await RoomRepository(mongo_db).set_youtube_sync(room_doc["code"], yt_payload)
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_YOUTUBE_UPDATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        room_code=updated_room["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} loaded YouTube video ({parsed.get('videoId') or parsed.get('playlistId')}) in room {updated_room['code']}.",
    )
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    yt_serialized = serialized.get("youtubeSync")
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_YOUTUBE_UPDATED",
        actor_username=user["username"],
        message=f"YouTube video updated by {user['username']}.",
        extra={"youtubeSync": yt_serialized},
    )
    if yt_serialized is not None:
        await room_manager.broadcast(
            f"/topic/room/{updated_room['code']}/sync",
            json.dumps(
                {
                    "action": "YT_LOAD",
                    **yt_serialized,
                    "sender": user["username"],
                    "controllerUsername": user["username"],
                    "isController": True,
                    "roomCode": updated_room["code"],
                    "serverTimestamp": now_ms,
                }
            ),
        )
    return serialized


@app.delete("/api/rooms/{code}/youtube")
async def clear_room_youtube_sync(
    code: str,
    user: dict = Depends(get_current_user),
):
    """Clear the active synchronized YouTube video in the room (Room Admin only)."""
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    updated_room = await RoomRepository(mongo_db).set_youtube_sync(room_doc["code"], None)
    if not updated_room:
        raise HTTPException(status_code=404, detail="Room not found")

    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_YOUTUBE_UPDATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        room_code=updated_room["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} cleared the YouTube player in room {updated_room['code']}.",
    )
    serialized = await serialize_room_async(
        updated_room,
        mongo_db,
        include_playback_state=True,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )
    await _broadcast_room_state(
        updated_room,
        mongo_db,
        event_type="ROOM_YOUTUBE_UPDATED",
        actor_username=user["username"],
        message=f"YouTube session cleared by {user['username']}.",
        extra={"youtubeSync": None},
    )
    await room_manager.broadcast(
        f"/topic/room/{updated_room['code']}/sync",
        json.dumps(
            {
                "action": "YT_CLEAR",
                "sender": user["username"],
                "controllerUsername": user["username"],
                "isController": True,
                "roomCode": updated_room["code"],
                "serverTimestamp": int(time.time() * 1000),
            }
        ),
    )
    return serialized


@app.get("/api/rooms/{code}/permission-history")
async def get_room_permission_history(code: str, user: dict = Depends(get_current_user)):
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    events = await PermissionAuditRepository(mongo_db).list_recent(room_code=room_doc["code"])
    return {"events": events}


@app.delete("/api/rooms/{code}/chat/{message_id}")
async def delete_room_chat_message(
    code: str,
    message_id: str,
    user: dict = Depends(get_current_user),
):
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB chat database is unavailable")

    deleted = await ChatMessageRepository(mongo_db).delete_room_message(
        room_code=room_doc["code"],
        message_id=message_id,
    )
    if deleted is None:
        raise HTTPException(status_code=404, detail="Chat message not found in this room")

    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_CHAT_MODERATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_username=deleted.get("sender"),
        room_code=room_doc["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} removed a chat message in room {room_doc['code']}.",
    )
    payload = {
        "id": str(deleted["_id"]),
        "type": "CHAT_MESSAGE_DELETED",
        "messageId": str(deleted["_id"]),
        "roomCode": room_doc["code"],
        "deletedBy": user["username"],
    }
    await room_manager.broadcast(f"/topic/room/{room_doc['code']}/chat", json.dumps(payload))
    return {"deleted": True, "messageId": str(deleted["_id"])}


@app.post("/api/rooms/{code}/members/{target_username}/chat-moderation")
async def moderate_room_member_chat(
    code: str,
    target_username: str,
    req: RoomChatModerationRequest,
    user: dict = Depends(get_current_user),
):
    room_doc = await require_room_admin_async(code, user)
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    clean_target = target_username.strip()
    creator_username = (room_doc.get("creator") or {}).get("username") or ""
    if not clean_target or clean_target == creator_username or clean_target == user["username"]:
        raise HTTPException(status_code=400, detail="Cannot mute the room owner or yourself.")

    membership_repo = RoomMembershipRepository(mongo_db)
    target_mem = await membership_repo.get_membership(room_code=room_doc["code"], username=clean_target)
    if not target_mem or not bool(target_mem.get("active", True)):
        raise HTTPException(status_code=404, detail="User is not an active member of this room.")
    if resolve_effective_room_role(target_mem) == ROOM_ROLE_ADMIN and req.muted:
        raise HTTPException(status_code=400, detail="Revoke Room Admin before muting this participant.")

    updated = await membership_repo.set_chat_muted(
        room_code=room_doc["code"],
        target_username=clean_target,
        muted=req.muted,
        moderated_by=user["username"],
    )
    action_label = "muted" if req.muted else "unmuted"
    await PermissionAuditRepository(mongo_db).record_event(
        event_type="ROOM_CHAT_MODERATED",
        actor_username=user["username"],
        actor_user_id=user["mongoId"],
        target_username=clean_target,
        room_code=room_doc["code"],
        permission_level="ROOM_ADMIN",
        summary=f"{user['username']} {action_label} {clean_target} in room {room_doc['code']} chat.",
    )
    snapshot = await _broadcast_room_state(
        room_doc,
        mongo_db,
        event_type="ROOM_CHAT_MODERATED",
        actor_username=user["username"],
        target_username=clean_target,
        message=f"{clean_target} was {action_label} in chat by {user['username']}.",
    )
    return {
        "member": RoomMembershipRepository.serialize_membership(updated),
        "members": snapshot["members"],
        "message": f"{clean_target} was {action_label} in chat.",
    }


@app.get("/api/rooms/{code}/chat-history")
async def get_chat_history(
    code: str,
    limit: int = Query(default=200, ge=1, le=500),
    user: dict = Depends(get_current_user),
):
    await ensure_room_membership_async(
        code, user["username"], verified_user_id=user["mongoId"]
    )
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB chat database is unavailable")
    history_docs = await ChatMessageRepository(mongo_db).list_latest_by_room_code(code, limit=limit)
    return [ChatMessageRepository.serialize_message(doc) for doc in history_docs]


# ─────────────────────────────────────────────
# Google Drive Official OAuth 2.0, API v3 & Range Playback Integration
# ─────────────────────────────────────────────


class DriveConnectRequest(BaseModel):
    redirectPath: Optional[str] = "/profile"


class DriveResolveFolderRequest(BaseModel):
    folderUrl: str
    preferPublic: bool = False


class DrivePlaybackCreateRequest(BaseModel):
    fileId: Optional[str] = None
    roomCode: Optional[str] = None
    sourceUrl: Optional[str] = None
    fileName: Optional[str] = None
    preferPublic: bool = False


class RoomSelectDriveVideoRequest(BaseModel):
    fileId: str
    preferPublic: bool = False


class DriveFolder(BaseModel):
    folderUrl: str


def _safe_frontend_redirect_path(raw_path: Optional[str], default: str = "/profile") -> str:
    candidate = (raw_path or "").strip()
    if (
        not candidate
        or not candidate.startswith("/")
        or candidate.startswith("//")
        or "\\" in candidate
        or "://" in candidate
        or "\n" in candidate
        or "\r" in candidate
    ):
        return default
    return candidate


def _primary_frontend_origin() -> str:
    env_url = (os.getenv("FRONTEND_URL") or "").split(",")[0].strip().rstrip("/")
    if env_url.startswith("http"):
        return env_url
    for origin in ALLOWED_ORIGINS:
        if origin.startswith("http"):
            return origin.rstrip("/")
    return "http://127.0.0.1:5173"


def _translate_drive_exception(exc: Exception) -> HTTPException:
    if isinstance(exc, DriveValidationError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, DriveAuthorizationError):
        return HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"X-Drive-Auth-Required": "true"},
        )
    if isinstance(exc, DriveAccessDeniedError):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, DriveNotFoundError):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, DriveRateLimitError):
        return HTTPException(status_code=429, detail=str(exc))
    if isinstance(exc, DriveConfigurationError):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, DriveUpstreamError):
        return HTTPException(status_code=502, detail=str(exc))
    return HTTPException(status_code=500, detail="Google Drive request failed.")


async def _resolve_drive_credentials_for_user(
    mongo_db,
    user_id: str,
    *,
    prefer_public: bool = False,
    use_stream_cache: bool = False,
) -> tuple[Optional[str], Optional[str], str]:
    cfg = get_drive_oauth_config()
    if prefer_public:
        return None, cfg.api_key, "public_api"

    cache_key = (id(mongo_db), str(user_id))
    if use_stream_cache:
        cached = _stream_drive_cred_cache.get(cache_key)
        if cached is not None and cached[3] > time.monotonic():
            return cached[0], cached[1], cached[2]

    conn_repo = GoogleDriveConnectionRepository(mongo_db)
    conn_doc = await conn_repo.get_by_user_id(user_id)
    if conn_doc and (conn_doc.get("connectionStatus") or "").upper() == "CONNECTED":
        access_token, _ = await get_valid_user_drive_access_token(
            user_id=user_id,
            connection_repo=conn_repo,
        )
        res = (access_token, cfg.api_key, "oauth")
        if use_stream_cache:
            if len(_stream_drive_cred_cache) > 1000:
                _stream_drive_cred_cache.clear()
            _stream_drive_cred_cache[cache_key] = (access_token, cfg.api_key, "oauth", time.monotonic() + 15.0)
        return res

    res = (None, cfg.api_key, "public_api")
    if use_stream_cache:
        if len(_stream_drive_cred_cache) > 1000:
            _stream_drive_cred_cache.clear()
        _stream_drive_cred_cache[cache_key] = (None, cfg.api_key, "public_api", time.monotonic() + 15.0)
    return res


def _validate_direct_adaptive_url(raw_url: str) -> str:
    clean = (raw_url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"https", "http"} or not host:
        raise DriveValidationError("Invalid stream URL.")
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0", "169.254.169.254"}:
        raise DriveValidationError("Local or internal stream URLs are not permitted.")
    if parsed.scheme == "http":
        raise DriveValidationError("Direct external stream URLs must use HTTPS.")
    return clean


@app.post("/api/integrations/google-drive/connect")
async def connect_google_drive(
    request: Request,
    req: Optional[DriveConnectRequest] = Body(default=None),
    user: dict = Depends(get_current_user),
):
    safe_redirect = _safe_frontend_redirect_path(req.redirectPath if req else "/profile")
    fallback_cb = f"{str(request.base_url).rstrip('/')}/api/integrations/google-drive/callback"
    try:
        oauth_payload = build_google_drive_oauth_url(
            user_id=user["mongoId"],
            username=user["username"],
            redirect_path=safe_redirect,
            callback_url_fallback=fallback_cb,
        )
        binding_cookie = sign_oauth_user_cookie(oauth_payload["state"], user["mongoId"])
        resp = JSONResponse(content=oauth_payload)
        is_https = _is_https_request(request)
        resp.set_cookie(
            key="movbee_gdrive_oauth_user",
            value=binding_cookie,
            max_age=600,
            httponly=True,
            samesite="none" if is_https else "lax",
            secure=is_https,
            path="/api/integrations/google-drive/callback",
        )
        return resp
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


@app.get("/api/integrations/google-drive/callback")
async def google_drive_oauth_callback(
    request: Request,
    code: Optional[str] = Query(default=None),
    state: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
    mode: Optional[str] = Query(default=None),
):
    frontend_origin = _primary_frontend_origin()
    if error:
        safe_err = urllib.parse.quote(error.strip()[:64])
        if mode == "json":
            raise HTTPException(status_code=400, detail=f"Google Drive authorization failed ({error}).")
        resp = RedirectResponse(url=f"{frontend_origin}/profile?drive=error&reason={safe_err}", status_code=302)
        resp.delete_cookie("movbee_gdrive_oauth_user", path="/api/integrations/google-drive/callback")
        return resp

    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    try:
        expected_user_id = verify_oauth_user_cookie(
            request.cookies.get("movbee_gdrive_oauth_user"),
            state or "",
        )
        state_record = consume_google_drive_oauth_state(
            state or "",
            expected_user_id=expected_user_id,
        )
        exchanged = await exchange_drive_oauth_code(code=code or "", state_record=state_record)
        conn_repo = GoogleDriveConnectionRepository(mongo_db)
        existing = await conn_repo.get_by_user_id(exchanged["userId"])
        encrypted_refresh = exchanged.get("encryptedRefreshToken") or (
            existing.get("encryptedRefreshToken") if existing else None
        )
        if not encrypted_refresh:
            raise DriveAuthorizationError(
                "Google did not issue a refresh token. Please reconnect and approve offline Drive access."
            )

        saved_doc = await conn_repo.upsert_connection(
            user_id=exchanged["userId"],
            username=exchanged["username"],
            google_account_email=exchanged["googleAccountEmail"],
            encrypted_refresh_token=encrypted_refresh,
            granted_scopes=exchanged["grantedScopes"],
            connection_status="CONNECTED",
        )
        _invalidate_playback_session_cache(user_id=exchanged["userId"])
        serialized = GoogleDriveConnectionRepository.serialize_connection(saved_doc)
        if mode == "json":
            resp: Response = JSONResponse(content={"connected": True, "connection": serialized})
            resp.delete_cookie("movbee_gdrive_oauth_user", path="/api/integrations/google-drive/callback")
            return resp

        safe_path = _safe_frontend_redirect_path(exchanged.get("redirectPath"), "/profile")
        sep = "&" if "?" in safe_path else "?"
        resp = RedirectResponse(url=f"{frontend_origin}{safe_path}{sep}drive=connected", status_code=302)
        resp.delete_cookie("movbee_gdrive_oauth_user", path="/api/integrations/google-drive/callback")
        return resp
    except Exception as exc:
        if mode == "json":
            raise _translate_drive_exception(exc) from exc
        resp = RedirectResponse(url=f"{frontend_origin}/profile?drive=error", status_code=302)
        resp.delete_cookie("movbee_gdrive_oauth_user", path="/api/integrations/google-drive/callback")
        return resp


class DriveGisTokenRequest(BaseModel):
    accessToken: str
    expiresIn: Optional[int] = None


@app.get("/api/integrations/google-drive/status")
async def get_google_drive_status(user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    cfg = get_drive_oauth_config()
    doc = await GoogleDriveConnectionRepository(mongo_db).get_by_user_id(user["mongoId"])
    serialized = GoogleDriveConnectionRepository.serialize_connection(doc)
    return {
        "configured": {
            "oauth": bool(cfg.client_id and cfg.client_secret),
            "gisClient": bool(cfg.client_id),
            "publicApi": bool(cfg.api_key),
        },
        "connected": bool(serialized and serialized.get("connected")),
        "connection": serialized,
    }


@app.post("/api/integrations/google-drive/gis-token")
async def complete_google_drive_gis_token(
    req: DriveGisTokenRequest,
    user: dict = Depends(get_current_user),
):
    """Store an encrypted short-lived Drive OAuth token obtained via Google Identity Services account chooser."""
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    try:
        verified = await verify_and_encrypt_gis_drive_token(
            access_token=req.accessToken,
            expires_in=req.expiresIn,
            user_id=user["mongoId"],
        )
        saved_doc = await GoogleDriveConnectionRepository(mongo_db).upsert_connection(
            user_id=user["mongoId"],
            username=user["username"],
            google_account_email=verified["googleAccountEmail"],
            encrypted_refresh_token=None,
            encrypted_session_token=verified["encryptedSessionToken"],
            auth_mode="gis_token",
            session_expires_at=verified["expiresAt"],
            granted_scopes=verified["grantedScopes"],
            connection_status="CONNECTED",
        )
        _invalidate_playback_session_cache(user_id=user["mongoId"])
        return {
            "connected": True,
            "connection": GoogleDriveConnectionRepository.serialize_connection(saved_doc),
        }
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


@app.post("/api/integrations/google-drive/disconnect")
async def disconnect_google_drive(user: dict = Depends(get_current_user)):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    conn_repo = GoogleDriveConnectionRepository(mongo_db)
    updated = await revoke_google_drive_connection(user_id=user["mongoId"], connection_repo=conn_repo)
    _invalidate_playback_session_cache(user_id=user["mongoId"])
    return {
        "disconnected": True,
        "connection": GoogleDriveConnectionRepository.serialize_connection(updated),
    }


@app.post("/api/google-drive/folders/resolve")
async def resolve_google_drive_folder(
    req: DriveResolveFolderRequest,
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    try:
        folder_id, resource_key = parse_drive_folder_input(req.folderUrl)
        access_token, api_key, _ = await _resolve_drive_credentials_for_user(
            mongo_db, user["mongoId"], prefer_public=req.preferPublic
        )
        result = await list_drive_folder_videos(
            folder_id=folder_id,
            user_rate_key=user["mongoId"],
            access_token=access_token,
            api_key=api_key,
            resource_key=resource_key,
        )
        result["resourceKey"] = resource_key
        return result
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


@app.get("/api/google-drive/folders/{folder_id}/files")
async def list_google_drive_folder_files(
    folder_id: str,
    search: Optional[str] = Query(default=None),
    sortBy: str = Query(default="name"),
    sortDir: str = Query(default="asc"),
    pageToken: Optional[str] = Query(default=None),
    pageSize: int = Query(default=50),
    resourceKey: Optional[str] = Query(default=None),
    preferPublic: bool = Query(default=False),
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    try:
        access_token, api_key, _ = await _resolve_drive_credentials_for_user(
            mongo_db, user["mongoId"], prefer_public=preferPublic
        )
        return await list_drive_folder_videos(
            folder_id=folder_id,
            user_rate_key=user["mongoId"],
            access_token=access_token,
            api_key=api_key,
            resource_key=resourceKey,
            search=search,
            sort_by=sortBy,
            sort_dir=sortDir,
            page_token=pageToken,
            page_size=pageSize,
        )
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


@app.get("/api/google-drive/files/{file_id}")
async def get_google_drive_file_metadata(
    file_id: str,
    refresh: bool = Query(default=False),
    preferPublic: bool = Query(default=False),
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    try:
        clean_id = validate_drive_file_id(file_id)
        cache_repo = GoogleDriveFileCacheRepository(mongo_db)
        if not refresh:
            cached = await cache_repo.get_fresh_file(file_id=clean_id, owner_user_id=user["mongoId"])
            if cached is not None:
                return GoogleDriveFileCacheRepository.serialize_file(cached)

        access_token, api_key, _ = await _resolve_drive_credentials_for_user(
            mongo_db, user["mongoId"], prefer_public=preferPublic
        )
        probed = await probe_drive_file_playback(
            file_id=clean_id,
            user_rate_key=user["mongoId"],
            access_token=access_token,
            api_key=api_key,
        )
        await cache_repo.upsert_file_metadata(
            file_id=clean_id,
            owner_user_id=user["mongoId"],
            file_name=probed["fileName"],
            mime_type=probed["mimeType"],
            file_size=probed["fileSize"],
            modified_time_raw=probed.get("modifiedTime"),
            thumbnail=probed.get("thumbnail"),
            parent_folder_id=probed.get("parentFolderId"),
            duration_millis=probed.get("durationMillis"),
            width=probed.get("width"),
            height=probed.get("height"),
            resolution=probed.get("resolution"),
            playable_in_html5=probed["playableInHtml5"],
            is_adaptive_manifest=probed["isAdaptiveManifest"],
            supports_range=probed["supportsRange"],
            is_public_access=probed["isPublicAccess"],
            playback_recommendation=probed["playbackMethod"],
            compatibility_note=probed.get("compatibilityNote"),
        )
        return probed
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


@app.get("/api/google-drive/files/{file_id}/thumbnail")
async def get_google_drive_file_thumbnail(
    file_id: str,
    preferPublic: bool = Query(default=False),
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    try:
        clean_id = validate_drive_file_id(file_id)
        access_token, api_key, _ = await _resolve_drive_credentials_for_user(
            mongo_db, user["mongoId"], prefer_public=preferPublic
        )
        content_type, image_bytes = await fetch_drive_thumbnail(
            file_id=clean_id,
            access_token=access_token,
            api_key=api_key,
        )
        return Response(
            content=image_bytes,
            media_type=content_type,
            headers={
                "Cache-Control": "private, max-age=3600",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


@app.post("/api/google-drive/playback/create")
async def create_google_drive_playback_session(
    req: DrivePlaybackCreateRequest,
    request: Request,
    response: Response,
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    room_code_norm: Optional[str] = None
    if req.roomCode:
        room_doc = await ensure_room_membership_async(req.roomCode.strip().upper(), user["username"])
        room_code_norm = room_doc["code"]

    pb_repo = PlaybackSessionRepository(mongo_db)
    session_id = f"pb_{secrets.token_urlsafe(24)}"
    ttl_seconds = 14400  # 4 hours

    try:
        if req.sourceUrl:
            direct_url = _validate_direct_adaptive_url(req.sourceUrl)
            lower_u = direct_url.lower().split("?", 1)[0]
            if lower_u.endswith(".m3u8"):
                pb_method = "adaptive_hls"
                manifest_type = "hls"
                is_adaptive = True
                mime_type = "application/vnd.apple.mpegurl"
            elif lower_u.endswith(".mpd"):
                pb_method = "adaptive_dash"
                manifest_type = "dash"
                is_adaptive = True
                mime_type = "application/dash+xml"
            else:
                pb_method = "direct_authorized_media"
                manifest_type = None
                is_adaptive = False
                mime_type = "video/mp4"

            created_doc = await pb_repo.create_session(
                session_id=session_id,
                owner_user_id=user["mongoId"],
                owner_username=user["username"],
                room_code=room_code_norm,
                provider="google_drive" if req.fileId else ("adaptive_hls" if manifest_type == "hls" else "direct_url"),
                file_id=req.fileId,
                file_name=(req.fileName or direct_url.rsplit("/", 1)[-1] or "Remote Video")[:200],
                mime_type=mime_type,
                playback_method=pb_method,
                connection_mode="direct",
                is_public_access=True,
                supports_range=True,
                has_adaptive_manifest=is_adaptive,
                adaptive_manifest_type=manifest_type,
                direct_media_url=direct_url,
                ttl_seconds=ttl_seconds,
            )
            payload = PlaybackSessionRepository.serialize_session(created_doc)
            payload["streamUrl"] = direct_url
            payload["manifestUrl"] = direct_url if is_adaptive else None
            return payload

        if not req.fileId:
            raise DriveValidationError("Please provide a Google Drive fileId or valid direct media URL.")

        clean_file_id = validate_drive_file_id(req.fileId)
        access_token, api_key, conn_mode = await _resolve_drive_credentials_for_user(
            mongo_db, user["mongoId"], prefer_public=req.preferPublic
        )
        probed = await probe_drive_file_playback(
            file_id=clean_file_id,
            user_rate_key=user["mongoId"],
            access_token=access_token,
            api_key=api_key,
        )

        # Cache metadata safely
        await GoogleDriveFileCacheRepository(mongo_db).upsert_file_metadata(
            file_id=clean_file_id,
            owner_user_id=user["mongoId"],
            file_name=probed["fileName"],
            mime_type=probed["mimeType"],
            file_size=probed["fileSize"],
            modified_time_raw=probed.get("modifiedTime"),
            thumbnail=probed.get("thumbnail"),
            parent_folder_id=probed.get("parentFolderId"),
            duration_millis=probed.get("durationMillis"),
            width=probed.get("width"),
            height=probed.get("height"),
            resolution=probed.get("resolution"),
            playable_in_html5=probed["playableInHtml5"],
            is_adaptive_manifest=probed["isAdaptiveManifest"],
            supports_range=probed["supportsRange"],
            is_public_access=probed["isPublicAccess"],
            playback_recommendation=probed["playbackMethod"],
            compatibility_note=probed.get("compatibilityNote"),
        )

        qualities = list(probed.get("qualities") or [])
        if probed.get("isAdaptiveManifest") and probed.get("adaptiveManifestType") == "hls":
            manifest_txt, _ = await fetch_drive_small_text(
                file_id=clean_file_id,
                access_token=access_token,
                api_key=api_key,
            )
            parsed_variants = parse_hls_master_variants(manifest_txt)
            if parsed_variants:
                qualities = parsed_variants

        return await _create_drive_playback_session_from_probed(
            pb_repo=pb_repo,
            request=request,
            response=response,
            user=user,
            room_code_norm=room_code_norm,
            clean_file_id=clean_file_id,
            conn_mode=conn_mode,
            probed=probed,
            qualities=qualities,
            ttl_seconds=ttl_seconds,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


async def _create_drive_playback_session_from_probed(
    *,
    pb_repo: PlaybackSessionRepository,
    request: Request,
    response: Response,
    user: dict,
    room_code_norm: Optional[str],
    clean_file_id: str,
    conn_mode: str,
    probed: dict,
    qualities: list,
    ttl_seconds: int = 14400,
) -> dict:
    session_id = f"pb_{secrets.token_urlsafe(24)}"
    created_doc = await pb_repo.create_session(
        session_id=session_id,
        owner_user_id=user["mongoId"],
        owner_username=user["username"],
        room_code=room_code_norm,
        provider="google_drive",
        file_id=clean_file_id,
        file_name=probed["fileName"],
        mime_type=probed["mimeType"],
        file_size=probed["fileSize"],
        duration_seconds=probed["durationSeconds"],
        resolution=probed.get("resolution"),
        playback_method=probed["playbackMethod"],
        connection_mode=probed.get("connectionMode") or conn_mode,
        is_public_access=probed["isPublicAccess"],
        supports_range=probed["supportsRange"],
        has_adaptive_manifest=probed["isAdaptiveManifest"],
        adaptive_manifest_type=probed.get("adaptiveManifestType"),
        qualities=qualities,
        preview_url=probed.get("previewUrl"),
        compatibility_warning=probed.get("compatibilityNote"),
        ttl_seconds=ttl_seconds,
    )

    # Bind signed HttpOnly cookie so HTML5 <video> streams without JWT or OAuth tokens in URLs
    expires_epoch = int(time.time()) + ttl_seconds
    cookie_token = sign_playback_cookie_token(
        session_id=session_id,
        user_id=user["mongoId"],
        expires_epoch=expires_epoch,
    )
    is_https = (
        request.url.scheme == "https"
        or (request.headers.get("x-forwarded-proto") or "").lower() == "https"
    )
    response.set_cookie(
        key=f"movbee_pb_{session_id}",
        value=cookie_token,
        max_age=ttl_seconds,
        httponly=True,
        secure=is_https,
        samesite="none" if is_https else "lax",
        path="/api/google-drive/playback",
    )

    payload = PlaybackSessionRepository.serialize_session(created_doc)
    payload["streamUrl"] = f"/api/google-drive/playback/{session_id}/stream"
    payload["manifestUrl"] = (
        f"/api/google-drive/playback/{session_id}/manifest"
        if probed["isAdaptiveManifest"]
        else None
    )
    payload["streamGrant"] = sign_playback_stream_grant(
        session_id=session_id,
        owner_user_id=user["mongoId"],
        expires_epoch=expires_epoch,
    )
    payload["thumbnail"] = probed.get("thumbnail")
    payload["playableInHtml5"] = probed["playableInHtml5"]
    return payload


async def _authorize_playback_session_request(
    session_id: str,
    request: Request,
    authorization: Optional[str],
    mongo_db,
) -> dict:
    db_cache_id = id(mongo_db)
    now_m = time.monotonic()
    cached_entry = _playback_session_auth_cache.get((db_cache_id, session_id))
    if cached_entry is not None and cached_entry[1] > now_m:
        session_doc = cached_entry[0]
    else:
        pb_repo = PlaybackSessionRepository(mongo_db)
        session_doc = await pb_repo.get_by_session_id(session_id)
        if session_doc:
            if len(_playback_session_auth_cache) > 1000:
                _playback_session_auth_cache.clear()
            _playback_session_auth_cache[(db_cache_id, session_id)] = (session_doc, now_m + 20.0)

    if not session_doc:
        raise HTTPException(status_code=404, detail="Playback session not found.")

    eff_status = PlaybackSessionRepository._effective_status(session_doc)
    if eff_status == "EXPIRED":
        _invalidate_playback_session_cache(session_id=session_id)
        raise HTTPException(status_code=410, detail="Playback session expired. Please retry playback.")
    if eff_status != "ACTIVE":
        _invalidate_playback_session_cache(session_id=session_id)
        raise HTTPException(status_code=410, detail="Playback session has been released.")

    caller_user_id: Optional[str] = None
    caller_username: Optional[str] = None
    owner_id = str(session_doc.get("ownerUserId") or "")
    owner_username = str(session_doc.get("ownerUsername") or "")

    if authorization and authorization.startswith("Bearer "):
        token = authorization[len("Bearer "):].strip()
        try:
            uname = verify_jwt(token)
            if owner_username and uname == owner_username and cached_entry is not None and cached_entry[1] > now_m:
                caller_user_id = owner_id
                caller_username = owner_username
            else:
                udoc = await _get_user_repo().get_by_username(uname)
                if udoc and bool(udoc.get("active", True)):
                    caller_user_id = str(udoc["_id"])
                    caller_username = udoc["username"]
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired authentication token.") from exc

    if caller_user_id is None:
        cookie_val = request.cookies.get(f"movbee_pb_{session_id}")
        verified_uid = verify_playback_cookie_token(cookie_val, expected_session_id=session_id)
        if verified_uid:
            if verified_uid == owner_id and owner_username:
                caller_user_id = owner_id
                caller_username = owner_username
            else:
                udoc = await UserRepository(mongo_db).get_by_id(verified_uid)
                if udoc and bool(udoc.get("active", True)):
                    caller_user_id = str(udoc["_id"])
                    caller_username = udoc["username"]

    if caller_user_id is None and owner_id:
        pb_grant = request.query_params.get("pb")
        if verify_playback_stream_grant(
            pb_grant,
            expected_session_id=session_id,
            expected_owner_user_id=owner_id,
        ):
            if owner_username:
                caller_user_id = owner_id
                caller_username = owner_username
            else:
                udoc = await UserRepository(mongo_db).get_by_id(owner_id)
                if udoc and bool(udoc.get("active", True)):
                    caller_user_id = str(udoc["_id"])
                    caller_username = udoc["username"]

    if caller_user_id is None or caller_username is None:
        raise HTTPException(status_code=401, detail="Unauthorized: authentication required for playback stream.")

    if caller_user_id != owner_id:
        raise HTTPException(
            status_code=403,
            detail="Playback session belongs to another user. Request your own authorized playback session.",
        )

    room_code = session_doc.get("roomCode")
    if room_code:
        member_key = (db_cache_id, str(room_code), caller_username)
        member_exp = _room_member_auth_cache.get(member_key, 0.0)
        if member_exp <= now_m:
            await ensure_room_membership_async(room_code, caller_username)
            if len(_room_member_auth_cache) > 2000:
                _room_member_auth_cache.clear()
            _room_member_auth_cache[member_key] = now_m + 20.0

    return session_doc


@app.get("/api/google-drive/playback/{session_id}/manifest")
async def get_google_drive_playback_manifest(
    session_id: str,
    request: Request,
    authorization: Optional[str] = Header(default=None),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    session_doc = await _authorize_playback_session_request(session_id, request, authorization, mongo_db)
    if not bool(session_doc.get("hasAdaptiveManifest", False)):
        raise HTTPException(
            status_code=400,
            detail="Adaptive manifest is only available for genuine HLS/DASH media sources.",
        )

    file_id = session_doc.get("fileId")
    if not file_id:
        raise HTTPException(status_code=404, detail="Manifest file not found.")

    try:
        access_token, api_key, _ = await _resolve_drive_credentials_for_user(
            mongo_db,
            str(session_doc["ownerUserId"]),
            prefer_public=(session_doc.get("connectionMode") in {"public_api", "public_web"}),
        )
        manifest_text, _ = await fetch_drive_small_text(
            file_id=file_id,
            access_token=access_token,
            api_key=api_key,
        )
        media_type = (
            "application/dash+xml"
            if session_doc.get("adaptiveManifestType") == "dash"
            else "application/vnd.apple.mpegurl"
        )
        return Response(
            content=manifest_text,
            media_type=media_type,
            headers={"Cache-Control": "no-store, private"},
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


@app.head("/api/google-drive/playback/{session_id}/stream")
async def head_google_drive_playback_session(
    session_id: str,
    request: Request,
    authorization: Optional[str] = Header(default=None),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    session_doc = await _authorize_playback_session_request(session_id, request, authorization, mongo_db)
    total_size = int(session_doc.get("fileSize") or 0)
    headers = {
        "Accept-Ranges": "bytes" if session_doc.get("supportsRange", True) else "none",
        "Content-Type": str(session_doc.get("mimeType") or "video/mp4"),
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
    }
    if total_size > 0:
        headers["Content-Length"] = str(total_size)
    return Response(status_code=200, headers=headers)


@app.get("/api/google-drive/playback/{session_id}/stream")
async def stream_google_drive_playback_session(
    session_id: str,
    request: Request,
    authorization: Optional[str] = Header(default=None),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    session_doc = await _authorize_playback_session_request(session_id, request, authorization, mongo_db)
    file_id = session_doc.get("fileId")
    if not file_id:
        raise HTTPException(status_code=404, detail="Media source file not found.")

    range_header = request.headers.get("range")
    total_size = int(session_doc.get("fileSize") or 0)
    forwarded_range: Optional[str] = None
    if range_header:
        try:
            parsed = parse_and_validate_http_range(range_header, total_size)
            if parsed is None:
                raise DriveValidationError("Empty or invalid Range.")
            start, end = parsed
            forwarded_range = f"bytes={start}-{end}"
        except DriveValidationError as exc:
            playback_metrics.record_range_response(status_code=416, had_range_header=True)
            headers = {
                "Accept-Ranges": "bytes",
                **({"Content-Range": f"bytes */{total_size}"} if total_size > 0 else {}),
            }
            raise HTTPException(status_code=416, detail=str(exc), headers=headers) from exc

    try:
        access_token, api_key, _ = await _resolve_drive_credentials_for_user(
            mongo_db,
            str(session_doc["ownerUserId"]),
            prefer_public=(session_doc.get("connectionMode") in {"public_api", "public_web"}),
            use_stream_cache=True,
        )
        status_code, out_headers, byte_iter = await stream_drive_file_range(
            file_id=file_id,
            access_token=access_token,
            api_key=api_key,
            range_header=forwarded_range,
        )
        return StreamingResponse(byte_iter, status_code=status_code, headers=out_headers)
    except HTTPException:
        raise
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


@app.delete("/api/google-drive/playback/{session_id}")
async def release_google_drive_playback_session(
    session_id: str,
    response: Response,
    user: dict = Depends(get_current_user),
):
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    pb_repo = PlaybackSessionRepository(mongo_db)
    session_doc = await pb_repo.get_by_session_id(session_id)
    if not session_doc:
        raise HTTPException(status_code=404, detail="Playback session not found.")

    owner_id = str(session_doc.get("ownerUserId") or "")
    if owner_id != user["mongoId"]:
        if session_doc.get("roomCode"):
            await require_room_controller_async(session_doc["roomCode"], user)
        else:
            raise HTTPException(status_code=403, detail="Not authorized to release this playback session.")

    updated = await pb_repo.mark_status(session_id, "RELEASED")
    _invalidate_playback_session_cache(session_id=session_id)
    response.delete_cookie(f"movbee_pb_{session_id}", path="/api/google-drive/playback")
    return {"released": True, "session": PlaybackSessionRepository.serialize_session(updated)}


@app.post("/api/rooms/{code}/drive-video")
async def select_room_drive_video(
    code: str,
    req: RoomSelectDriveVideoRequest,
    request: Request,
    response: Response,
    user: dict = Depends(get_current_user),
):
    """Validate and select a Google Drive video directly into an active Movbee watchroom."""
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

    await require_room_controller_async(code, user)
    try:
        clean_file_id = validate_drive_file_id(req.fileId)
        access_token, api_key, conn_mode = await _resolve_drive_credentials_for_user(
            mongo_db, user["mongoId"], prefer_public=req.preferPublic
        )
        probed = await probe_drive_file_playback(
            file_id=clean_file_id,
            user_rate_key=user["mongoId"],
            access_token=access_token,
            api_key=api_key,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc

    # Ensure cache has latest metadata
    await GoogleDriveFileCacheRepository(mongo_db).upsert_file_metadata(
        file_id=clean_file_id,
        owner_user_id=user["mongoId"],
        file_name=probed["fileName"],
        mime_type=probed["mimeType"],
        file_size=probed["fileSize"],
        modified_time_raw=probed.get("modifiedTime"),
        thumbnail=probed.get("thumbnail"),
        parent_folder_id=probed.get("parentFolderId"),
        duration_millis=probed.get("durationMillis"),
        width=probed.get("width"),
        height=probed.get("height"),
        resolution=probed.get("resolution"),
        playable_in_html5=probed["playableInHtml5"],
        is_adaptive_manifest=probed["isAdaptiveManifest"],
        supports_range=probed["supportsRange"],
        is_public_access=probed["isPublicAccess"],
        playback_recommendation=probed["playbackMethod"],
        compatibility_note=probed.get("compatibilityNote"),
    )

    video_repo = VideoRepository(mongo_db)
    vdoc = await video_repo.get_by_drive_file_id(clean_file_id)
    classified_sel = classify_drive_video_metadata(
        {"name": probed.get("fileName"), "mimeType": probed.get("mimeType")}
    )
    if not classified_sel.get("isSupportedVideo"):
        raise HTTPException(status_code=400, detail="Unsupported non-video file cannot be selected in a room.")
    if vdoc is None:
        vdoc = await video_repo.create_video(
            title=probed["fileName"],
            source="drive",
            description="Streamed securely from Google Drive",
            drive_file_id=clean_file_id,
            file_size=probed["fileSize"],
            duration=float(probed.get("durationSeconds") or 0.0),
            content_type=probed["mimeType"],
            resolution=probed.get("resolution"),
            thumbnail_url=probed.get("thumbnail"),
            owner_user_id=user["mongoId"],
            visibility="room",
            room_code=code,
            media_category="video",
        )
    else:
        updated_v = await video_repo.promote_or_update_drive_metadata(
            vdoc["_id"],
            thumbnail_url=probed.get("thumbnail"),
            duration=float(probed.get("durationSeconds") or 0.0),
            resolution=probed.get("resolution"),
            file_size=int(probed.get("fileSize") or 0),
        )
        if updated_v is not None:
            vdoc = updated_v

    updated_room = await RoomRepository(mongo_db).set_current_video_and_reset_playback(
        code,
        video_id=vdoc["_id"],
        updated_by_id=user["mongoId"],
    )
    serialized_room = await serialize_room_async(
        updated_room,
        mongo_db,
        viewer_username=user["username"],
        viewer_user_id=user["mongoId"],
    )

    _cancel_room_seek_barrier(code)
    viewer_ready_db[code] = {}
    drive_sel_seq = _next_sync_seq(code)
    room_playback_runtime[code] = {
        "currentTime": 0.0,
        "playing": False,
        "playbackRate": 1.0,
        "provider": "google_drive",
        "fileId": clean_file_id,
        "mediaId": str(vdoc["_id"]),
        "updatedAtMs": int(time.time() * 1000),
        "syncSeq": drive_sel_seq,
        "operationId": None,
        "scheduledStartAt": None,
        "controllerUsername": user["username"],
        "duration": float(probed.get("durationSeconds") or 0.0),
    }

    qualities = list(probed.get("qualities") or [])
    if probed.get("isAdaptiveManifest") and probed.get("adaptiveManifestType") == "hls":
        try:
            manifest_txt, _ = await fetch_drive_small_text(
                file_id=clean_file_id,
                access_token=access_token,
                api_key=api_key,
            )
            parsed_variants = parse_hls_master_variants(manifest_txt)
            if parsed_variants:
                qualities = parsed_variants
        except Exception:
            pass

    host_playback = await _create_drive_playback_session_from_probed(
        pb_repo=PlaybackSessionRepository(mongo_db),
        request=request,
        response=response,
        user=user,
        room_code_norm=code,
        clean_file_id=clean_file_id,
        conn_mode=probed.get("connectionMode") or conn_mode,
        probed=probed,
        qualities=qualities,
    )

    await room_manager.broadcast(
        f"/topic/room/{code}/sync",
        json.dumps(
            {
                "action": "VIDEO_SELECTED",
                "type": "VIDEO_SELECTED",
                "roomCode": code,
                "provider": "google_drive",
                "fileId": clean_file_id,
                "video": serialized_room.get("currentVideo"),
                "currentTime": 0.0,
                "playing": False,
                "playbackRate": 1.0,
                "syncSeq": drive_sel_seq,
                "playbackRevision": drive_sel_seq,
                "isPublicAccess": probed["isPublicAccess"],
                "controllerUsername": user["username"],
                "serverTimestamp": int(time.time() * 1000),
            }
        ),
    )

    return {
        "room": serialized_room,
        "driveFile": probed,
        "hostPlayback": host_playback,
        "sharingNotice": (
            None
            if probed["isPublicAccess"]
            else "This Google Drive video is private. Only room members whose connected Google accounts have Drive view permission will be able to play it."
        ),
    }


def parse_drive_folder_id(url_or_id: str) -> str:
    """Validate and extract folder ID from a Google Drive URL or return ID directly."""
    try:
        folder_id, _ = parse_drive_folder_input(url_or_id)
        return folder_id
    except DriveValidationError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/drive/folder")
async def load_drive_folder(req: DriveFolder, request: Request, user: dict = Depends(get_current_user)):
    """Load video files from a Google Drive folder OR a single Drive video URL via official Drive API v3."""
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    raw_url = (req.folderUrl or "").strip()
    try:
        access_token, api_key, _ = await _resolve_drive_credentials_for_user(mongo_db, user["mongoId"])
        if "/file/" in raw_url:
            file_id = validate_drive_file_id(raw_url)
            probed = await probe_drive_file_playback(
                file_id=file_id,
                user_rate_key=user["mongoId"],
                access_token=access_token,
                api_key=api_key,
            )
            drive_files = [probed]
        else:
            folder_id, resource_key = parse_drive_folder_input(raw_url)
            listed = await list_drive_folder_videos(
                folder_id=folder_id,
                user_rate_key=user["mongoId"],
                access_token=access_token,
                api_key=api_key,
                resource_key=resource_key,
            )
            drive_files = listed.get("videos") or []
    except HTTPException:
        raise
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc
    if not drive_files:
        raise HTTPException(
            404,
            "No supported video files found in this folder.",
        )

    video_repo = VideoRepository(mongo_db)
    all_drive_docs = await video_repo.list_by_source("drive")
    by_drive_id = {d.get("driveFileId"): d for d in all_drive_docs if d.get("driveFileId")}

    added = []
    skipped_unsupported = 0
    for df in drive_files:
        fid = df["fileId"]
        classified_df = classify_drive_video_metadata(
            {"name": df.get("fileName"), "mimeType": df.get("mimeType")}
        )
        if not classified_df.get("isSupportedVideo"):
            skipped_unsupported += 1
            continue
        existing_doc = by_drive_id.get(fid)
        if existing_doc is None:
            new_doc = await video_repo.create_video(
                title=df["fileName"],
                description="Streamed from Google Drive",
                source="drive",
                local_path=None,
                file_size=int(df.get("fileSize") or 0),
                duration=float(df.get("durationSeconds") or 0.0),
                checksum=None,
                content_type=df.get("mimeType") or "application/octet-stream",
                download_url=None,
                drive_file_id=fid,
                resolution=df.get("resolution"),
                thumbnail_url=df.get("thumbnail"),
                owner_user_id=user["mongoId"],
                visibility="private",
                media_category="video",
            )
            by_drive_id[fid] = new_doc
            all_drive_docs.append(new_doc)
            added.append(VideoRepository.serialize_video(new_doc))
        else:
            refreshed = await video_repo.promote_or_update_drive_metadata(
                existing_doc["_id"],
                thumbnail_url=df.get("thumbnail"),
                duration=float(df.get("durationSeconds") or 0.0),
                resolution=df.get("resolution"),
                file_size=int(df.get("fileSize") or 0),
                visibility="private",
            )
            if refreshed is not None:
                by_drive_id[fid] = refreshed

    if not added and skipped_unsupported > 0 and len(drive_files) == skipped_unsupported:
        raise HTTPException(
            400,
            "No supported video files found. Document or non-video files cannot be imported as videos.",
        )

    valid_drive_docs = [d for d in by_drive_id.values() if is_playable_video_doc(d)]
    serialized_all_drive = [VideoRepository.serialize_video(d) for d in valid_drive_docs]
    return {
        "added": len(added),
        "total": len(drive_files) - skipped_unsupported,
        "skippedUnsupported": skipped_unsupported,
        "videos": serialized_all_drive,
    }



# ─── Drive stream helpers ───────────────────────────────────────────────────

# 2 MB chunks — large enough that the browser can build a solid play buffer
# quickly (same order of magnitude as YouTube's initial segment size).
_DRIVE_CHUNK_SIZE = 2 * 1024 * 1024  # 2 MB


def _resolve_drive_response(
    session: http_requests.Session,
    file_id: str,
    req_headers: dict,
) -> http_requests.Response:
    """
    Resolve a Google Drive download URL, handling the virus-scan confirm page
    that Drive shows for large files.  Returns a streaming Response object
    whose body is the actual video data.
    """
    drive_url = f"https://drive.google.com/uc?export=download&id={file_id}"
    resp = session.get(drive_url, headers=req_headers, stream=True,
                       allow_redirects=True, timeout=30)

    content_type_hdr = resp.headers.get("Content-Type", "")
    if "text/html" not in content_type_hdr:
        return resp  # Already a direct video stream — done.

    # ── Virus-scan warning page: find the bypass token ──────────────────────
    # 1. Cookie-based confirm token (common for smaller large files)
    confirm_token = next(
        (v for k, v in session.cookies.items() if "download_warning" in k.lower()),
        None,
    )
    if confirm_token:
        conf_url = f"{drive_url}&confirm={confirm_token}&uuid={uuid.uuid4()}"
        return session.get(conf_url, headers=req_headers, stream=True,
                           allow_redirects=True, timeout=30)

    body_text = resp.text

    # 2. Parse the download form hidden inputs
    form_match = re.search(
        r'<form id="download-form" action="([^"]+)"[^>]*>(.*?)</form>',
        body_text, re.DOTALL,
    )
    if form_match:
        action_url = form_match.group(1)
        inputs_html = form_match.group(2)
        params = [
            f"{m.group(1)}={m.group(2)}"
            for m in re.finditer(
                r'<input type="hidden" name="([^"]+)" value="([^"]*)"',
                inputs_html,
            )
        ]
        if params:
            conf_url = f"{action_url}?{'&'.join(params)}"
            return session.get(conf_url, headers=req_headers, stream=True,
                               allow_redirects=True, timeout=30)

    # 3. Legacy href-based confirm link
    m = re.search(
        r'href="(https://drive\.google\.com/uc\?[^"]*confirm=[^"]+)"', body_text
    ) or re.search(r'href="(/uc\?[^"]*confirm=[^"]+)"', body_text)
    if m:
        conf_url = m.group(1).replace("&amp;", "&")
        if conf_url.startswith("/"):
            conf_url = "https://drive.google.com" + conf_url
        return session.get(conf_url, headers=req_headers, stream=True,
                           allow_redirects=True, timeout=30)

    # Could not bypass — return whatever we have and let the client deal with it
    return resp


@app.get("/api/drive/prefetch/{file_id}")
async def prefetch_drive_video(file_id: str, user: dict = Depends(get_current_user)):
    """Authorized metadata + tiny Range warm-up probe via official Drive API v3."""
    mongo_db = get_mongo_database()
    try:
        clean_id = validate_drive_file_id(file_id)
        access_token, api_key, _ = await _resolve_drive_credentials_for_user(mongo_db, user["mongoId"])
        probed = await probe_drive_file_playback(
            file_id=clean_id,
            user_rate_key=user["mongoId"],
            access_token=access_token,
            api_key=api_key,
        )
        return {
            "ready": True,
            "fileId": clean_id,
            "contentType": probed["mimeType"],
            "contentLength": probed["fileSize"],
            "totalSize": probed["fileSize"],
            "supportsRange": probed["supportsRange"],
        }
    except Exception as exc:
        return {"ready": False, "fileId": file_id, "error": str(exc)}



# ─────────────────────────────────────────────────────────────────────────────
# Server-Side Cache System
# ─────────────────────────────────────────────────────────────────────────────

def _cache_path(file_id: str) -> str:
    """Return the local file path for a cached Drive file."""
    # Sanitise file_id so it is safe as a filename
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", file_id)
    return os.path.join(CACHE_DIR, f"{safe}.bin")


def _start_background_download(file_id: str, content_type: str = "video/mp4") -> None:
    """
    Start downloading a Google Drive file to the local cache in a background
    thread.  Safe to call multiple times — subsequent calls are no-ops if a
    download is already in progress or complete.
    """
    with _cache_lock:
        existing = drive_cache_db.get(file_id, {})
        if existing.get("status") in ("downloading", "complete"):
            return  # Already running or done — nothing to do
        path = _cache_path(file_id)
        drive_cache_db[file_id] = {
            "status": "downloading",
            "cached_bytes": 0,
            "total_size": None,
            "content_type": content_type,
            "path": path,
            "error": None,
            "started_at": datetime.now().isoformat(),
        }

    def _download_worker():
        WORKER_CHUNK = 512 * 1024  # 512 KB write chunks
        path = _cache_path(file_id)
        session = http_requests.Session()
        req_headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
        }
        sha256_hash = hashlib.sha256()
        try:
            print(f"[Cache] Starting download: {file_id}", flush=True)
            resp = _resolve_drive_response(session, file_id, req_headers)

            # Read total size from headers
            total_size = None
            cl = resp.headers.get("Content-Length") or resp.headers.get("content-length")
            if cl:
                total_size = int(cl)
            cr = resp.headers.get("Content-Range") or resp.headers.get("content-range")
            if cr:
                m = re.search(r"/(\d+)$", cr)
                if m:
                    total_size = int(m.group(1))
            ct = resp.headers.get("Content-Type", "video/mp4")

            with _cache_lock:
                drive_cache_db[file_id]["total_size"] = total_size
                drive_cache_db[file_id]["content_type"] = ct

            written = 0
            with open(path, "wb") as f:
                for chunk in resp.iter_content(chunk_size=WORKER_CHUNK):
                    if not chunk:
                        continue
                    f.write(chunk)
                    sha256_hash.update(chunk)
                    written += len(chunk)
                    with _cache_lock:
                        drive_cache_db[file_id]["cached_bytes"] = written

            checksum = sha256_hash.hexdigest()
            with _cache_lock:
                drive_cache_db[file_id]["status"] = "complete"
                drive_cache_db[file_id]["cached_bytes"] = written
                drive_cache_db[file_id]["total_size"] = written  # authoritative
                drive_cache_db[file_id]["checksum"] = checksum
                drive_cache_db[file_id]["completed_at"] = datetime.now().isoformat()

            # Update MongoDB video metadata for cached Drive asset
            sync_db = _get_sync_mongo_db()
            if sync_db is not None:
                sync_db["videos"].update_many(
                    {"source": "drive", "driveFileId": file_id},
                    {"$set": {"fileSize": max(0, int(written)), "checksum": checksum}},
                )

            print(f"[Cache] Complete: {file_id} ({written:,} bytes, checksum: {checksum})", flush=True)

        except Exception as exc:
            print(f"[Cache] Error downloading {file_id}: {exc}", flush=True)
            with _cache_lock:
                drive_cache_db[file_id]["status"] = "error"
                drive_cache_db[file_id]["error"] = str(exc)

    t = threading.Thread(target=_download_worker, daemon=True)
    t.start()


def _serve_local_file(path: str, total_size: int, content_type: str, range_header: Optional[str]):
    """
    Serve a fully-cached local file with proper HTTP Range support.
    Returns a StreamingResponse with status 206.
    """
    start, end = 0, total_size - 1

    if range_header:
        try:
            raw = range_header.strip().split("=")[-1]
            parts = raw.split("-")
            if parts[0]:
                start = int(parts[0])
            if len(parts) > 1 and parts[1]:
                end = int(parts[1])
        except ValueError:
            pass

    # Clamp to file bounds
    end = min(end, total_size - 1)
    length = end - start + 1

    headers = {
        "Content-Range": f"bytes {start}-{end}/{total_size}",
        "Accept-Ranges": "bytes",
        "Content-Length": str(length),
        "Content-Type": content_type,
    }

    READ_CHUNK = 1 * 1024 * 1024  # 1 MB read chunks

    def _iter():
        with open(path, "rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                data = f.read(min(READ_CHUNK, remaining))
                if not data:
                    break
                yield data
                remaining -= len(data)

    return StreamingResponse(_iter(), status_code=206, headers=headers)


# ─────────────────────────────────────────────────────────────────────────────
# Upgraded Drive stream endpoint  (cache-aware)
# ─────────────────────────────────────────────────────────────────────────────

@app.api_route("/api/drive/stream/{file_id}", methods=["GET", "HEAD"])
async def stream_drive_video(file_id: str, request: Request, user: dict = Depends(get_current_user)):
    """Authorized official Drive Range stream without full-file disk downloads."""
    mongo_db = get_mongo_database()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    range_header = request.headers.get("range")
    forwarded_range: Optional[str] = None
    if range_header:
        try:
            parsed = parse_and_validate_http_range(range_header, 0)
            if parsed is None:
                raise DriveValidationError("Empty or invalid Range.")
            start, end = parsed
            forwarded_range = f"bytes={start}-{end}"
        except DriveValidationError as exc:
            playback_metrics.record_range_response(status_code=416, had_range_header=True)
            raise HTTPException(status_code=416, detail=str(exc), headers={"Accept-Ranges": "bytes"}) from exc

    try:
        clean_id = validate_drive_file_id(file_id)
        if request.method == "HEAD":
            access_token, api_key, _ = await _resolve_drive_credentials_for_user(
                mongo_db, user["mongoId"], use_stream_cache=True
            )
            probed = await probe_drive_file_playback(
                file_id=clean_id,
                user_rate_key=user["mongoId"],
                access_token=access_token,
                api_key=api_key,
            )
            headers = {
                "Accept-Ranges": "bytes" if probed.get("supportsRange", True) else "none",
                "Content-Type": str(probed.get("mimeType") or "video/mp4"),
                "Cache-Control": "no-store, private",
                "X-Content-Type-Options": "nosniff",
            }
            if int(probed.get("fileSize") or 0) > 0:
                headers["Content-Length"] = str(int(probed["fileSize"]))
            return Response(status_code=200, headers=headers)

        access_token, api_key, _ = await _resolve_drive_credentials_for_user(
            mongo_db, user["mongoId"], use_stream_cache=True
        )
        status_code, out_headers, byte_iter = await stream_drive_file_range(
            file_id=clean_id,
            access_token=access_token,
            api_key=api_key,
            range_header=forwarded_range,
        )
        return StreamingResponse(byte_iter, status_code=status_code, headers=out_headers)
    except HTTPException:
        raise
    except Exception as exc:
        raise _translate_drive_exception(exc) from exc


# ─────────────────────────────────────────────────────────────────────────────
# Cache management REST endpoints
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/api/drive/cache")
async def list_cached_files(user: dict = Depends(get_current_user)):
    """List all cached Drive files and their download status."""
    result = []
    for fid, info in drive_cache_db.items():
        total   = info.get("total_size") or 0
        cached  = info.get("cached_bytes", 0)
        percent = round(cached / total * 100, 1) if total else 0
        result.append({
            "fileId":       fid,
            "status":       info.get("status"),
            "cachedBytes":  cached,
            "totalSize":    total,
            "percent":      percent,
            "contentType":  info.get("content_type"),
            "startedAt":    info.get("started_at"),
            "completedAt":  info.get("completed_at"),
            "error":        info.get("error"),
            "checksum":     info.get("checksum"),
        })
    return result


def _read_and_hash_cache_file(path: str) -> tuple[int, Optional[str]]:
    """Compute file byte size and SHA-256 checksum incrementally without loading whole file into RAM."""
    size = os.path.getsize(path)
    hasher = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
        return size, hasher.hexdigest()
    except Exception:
        return size, None


@app.get("/api/drive/cache/{file_id}")
async def get_cache_status(file_id: str, user: dict = Depends(get_current_user)):
    """Return the current download/cache status for a single Drive file."""
    info = drive_cache_db.get(file_id)
    if not info:
        # Also check if the file already exists on disk from a previous run
        path = _cache_path(file_id)
        if await asyncio.to_thread(os.path.exists, path):
            size, chk = await asyncio.to_thread(_read_and_hash_cache_file, path)
            with _cache_lock:
                drive_cache_db[file_id] = {
                    "status": "complete",
                    "cached_bytes": size,
                    "total_size": size,
                    "content_type": "video/mp4",
                    "path": path,
                    "error": None,
                    "checksum": chk,
                }
            info = drive_cache_db[file_id]
        else:
            return {"fileId": file_id, "status": "not_cached", "cachedBytes": 0,
                    "totalSize": None, "percent": 0}

    total   = info.get("total_size") or 0
    cached  = info.get("cached_bytes", 0)
    percent = round(cached / total * 100, 1) if total else 0
    return {
        "fileId":      file_id,
        "status":      info.get("status"),
        "cachedBytes": cached,
        "totalSize":   total,
        "percent":     percent,
        "contentType": info.get("content_type"),
        "error":       info.get("error"),
        "checksum":    info.get("checksum"),
    }


@app.delete("/api/drive/cache/{file_id}")
async def evict_cache(file_id: str, user: dict = Depends(get_current_user)):
    """Remove a cached Drive file from disk and the in-memory registry."""
    info = drive_cache_db.pop(file_id, None)
    path = _cache_path(file_id)
    if os.path.exists(path):
        try:
            os.remove(path)
        except Exception:
            pass
    if not info and not os.path.exists(path):
        raise HTTPException(404, "No cached file found for this ID")
    return {"message": f"Cache evicted for {file_id}"}


# ─────────────────────────────────────────────────────────────────────────────
# Viewer Pre-Buffer Readiness endpoint
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/api/rooms/{code}/viewer-readiness")
async def get_viewer_readiness(code: str, user: dict = Depends(get_current_user)):
    """
    Return the current viewer buffering readiness for a room.
    Used by the admin to know when all viewers have buffered enough to play.
    """
    await ensure_room_membership_async(code, user["username"])

    members        = room_manager.get_members(code)
    total_viewers  = len(members)
    ready_info     = viewer_ready_db.get(code, {})

    _READY_THRESHOLD = 5.0  # seconds that count as "ready"

    viewers_detail = [
        {
            "username":       u,
            "bufferedSeconds": ready_info.get(u, 0.0),
            "isReady":        ready_info.get(u, 0.0) >= _READY_THRESHOLD,
        }
        for u in members
    ]

    ready_count = sum(1 for v in viewers_detail if v["isReady"])
    all_ready   = total_viewers > 0 and ready_count >= total_viewers

    return {
        "totalViewers":  total_viewers,
        "readyViewers":  ready_count,
        "allReady":      all_ready,
        "viewers":       viewers_detail,
    }



class StompConnection:
    def __init__(self, websocket: WebSocket):
        self.websocket = websocket
        self.username = None
        self.user_id = None
        self.room_code = None
        self.room_codes: Set[str] = set()
        self.subscriptions = {}  # subscription_id -> destination

def match_destination(subscription: str, target: str) -> bool:
    if subscription == target:
        return True
    if "/typing/" in subscription and "/typing/" in target:
        sub_prefix = subscription.split("/typing/")[0]
        target_prefix = target.split("/typing/")[0]
        return sub_prefix == target_prefix
    return False

def parse_stomp_frame(frame_text: str):
    if frame_text.endswith('\x00'):
        frame_text = frame_text[:-1]
    
    lines = frame_text.split('\n')
    if not lines or not lines[0].strip():
        return None
        
    command = lines[0].strip()
    headers = {}
    idx = 1
    while idx < len(lines) and lines[idx].strip():
        line = lines[idx]
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip()] = v.strip()
        idx += 1
    
    body = '\n'.join(lines[idx+1:])
    return {"command": command, "headers": headers, "body": body}

def make_stomp_frame(command: str, headers: dict, body: str = ""):
    header_lines = "\n".join(f"{k}:{v}" for k, v in headers.items())
    frame = f"{command}\n{header_lines}\n\n{body}\x00"
    return frame

class StompRoomManager:
    def __init__(self):
        self.room_members: Dict[str, Set[str]] = {}
        self.peak_users: Dict[str, int] = {}
        self.latencies: Dict[str, List[float]] = {}
        self.connections: Dict[WebSocket, StompConnection] = {}

    def add_member(self, room_code: str, username: str):
        if room_code not in self.room_members:
            self.room_members[room_code] = set()
        self.room_members[room_code].add(username)
        current_count = len(self.room_members[room_code])
        if current_count > self.peak_users.get(room_code, 0):
            self.peak_users[room_code] = current_count

    def remove_member(self, room_code: str, username: str):
        if room_code in self.room_members:
            self.room_members[room_code].discard(username)
            if not self.room_members[room_code]:
                self.room_members.pop(room_code, None)

    def get_members(self, room_code: str) -> set:
        return self.room_members.get(room_code, set())

    def record_latency(self, room_code: str, latency: float):
        if room_code not in self.latencies:
            self.latencies[room_code] = []
        self.latencies[room_code].append(latency)

    def get_avg_latency(self, room_code: str) -> float:
        lats = self.latencies.get(room_code, [])
        if not lats:
            return 0.0
        return sum(lats) / len(lats)

    async def send_to_connection(self, conn: StompConnection, destination: str, body: str, headers: dict = None):
        extra_headers = headers or {}
        for sub_id, sub_dest in list(conn.subscriptions.items()):
            if match_destination(sub_dest, destination):
                msg_headers = {
                    "subscription": sub_id,
                    "message-id": f"msg-{id(conn)}-{int(time.time()*1000)}",
                    "destination": destination,
                    "content-type": "application/json",
                }
                msg_headers.update(extra_headers)
                frame = make_stomp_frame("MESSAGE", msg_headers, body)
                try:
                    await conn.websocket.send_text(frame)
                except Exception:
                    pass

    async def close_room_connections(self, room_code: str) -> None:
        self.room_members.pop(room_code, None)
        self.peak_users.pop(room_code, None)
        self.latencies.pop(room_code, None)
        prefix = f"/topic/room/{room_code}/"
        for conn in list(self.connections.values()):
            removed_sub = False
            for sid in [k for k, v in conn.subscriptions.items() if v.startswith(prefix)]:
                del conn.subscriptions[sid]
                removed_sub = True
            had_room = room_code in conn.room_codes or conn.room_code == room_code
            conn.room_codes.discard(room_code)
            if conn.room_code == room_code:
                conn.room_code = next(iter(conn.room_codes), None)
            if (removed_sub or had_room) and not conn.subscriptions and not conn.room_codes:
                try:
                    await conn.websocket.close(code=1000)
                except Exception:
                    pass

    async def broadcast(self, destination: str, body: str, headers: dict = None):
        if headers is None:
            headers = {}
            
        for conn in list(self.connections.values()):
            for sub_id, sub_dest in list(conn.subscriptions.items()):
                if match_destination(sub_dest, destination):
                    msg_headers = {
                        "subscription": sub_id,
                        "message-id": f"msg-{id(conn)}-{int(time.time()*1000)}",
                        "destination": destination,
                        "content-type": "application/json"
                    }
                    msg_headers.update(headers)
                    frame = make_stomp_frame("MESSAGE", msg_headers, body)
                    try:
                        await conn.websocket.send_text(frame)
                    except Exception:
                        pass

    async def close_all_connections(self, *, code: int = 1001, reason: str = "Server shutting down") -> None:
        """Close all connected STOMP sockets cleanly on container SIGTERM shutdown."""
        conns = list(self.connections.items())
        self.connections.clear()
        self.room_members.clear()
        self.peak_users.clear()
        self.latencies.clear()
        for ws, _conn in conns:
            try:
                await ws.close(code=code, reason=reason)
            except Exception:
                pass


async def _handle_stomp_member_departed(
    room_code: str,
    conn_obj: StompConnection,
    mongo_db,
    *,
    fallback_room_doc: Optional[dict] = None,
) -> None:
    """Cleanly transition room presence and auto-pause controller playback on last STOMP tab departure."""
    if not room_code or not conn_obj.username:
        return
    username = conn_obj.username
    has_other_tab = any(
        other is not conn_obj
        and other.username == username
        and (room_code in other.room_codes or other.room_code == room_code)
        for other in room_manager.connections.values()
    )
    if has_other_tab:
        return

    was_connected = username in room_manager.get_members(room_code)
    room_manager.remove_member(room_code, username)
    playback_metrics.remove_member(room_code, username)
    barrier = _room_seek_barriers.get(room_code)
    if barrier is not None:
        remaining = room_manager.get_members(room_code)
        if remaining and barrier["ackedUsers"].issuperset(remaining):
            await _complete_coordinated_seek_barrier(room_code, barrier, reason="ALL_READY")
    ready_bucket = viewer_ready_db.get(room_code)
    if ready_bucket is not None:
        ready_bucket.pop(username, None)
        if not ready_bucket:
            viewer_ready_db.pop(room_code, None)
    om_bucket = _online_movie_ready_db.get(room_code)
    if om_bucket is not None and username in (om_bucket.get("members") or {}):
        om_bucket["members"].pop(username, None)
        if mongo_db is not None:
            latest_om_room = await RoomRepository(mongo_db).get_by_code(room_code) or fallback_room_doc
            if latest_om_room and bool(latest_om_room.get("active", True)):
                await _evaluate_online_movie_wait_barrier(
                    room_code,
                    latest_om_room,
                    mongo_db,
                    actor_username=username,
                    now_ms=int(time.time() * 1000),
                )
    nm_bucket = _netmirror_ready_db.get(room_code)
    if nm_bucket is not None and username in (nm_bucket.get("members") or {}):
        nm_bucket["members"].pop(username, None)
        if mongo_db is not None:
            latest_nm_room = await RoomRepository(mongo_db).get_by_code(room_code) or fallback_room_doc
            if latest_nm_room and bool(latest_nm_room.get("active", True)):
                await _evaluate_netmirror_wait_barrier(
                    room_code,
                    latest_nm_room,
                    mongo_db,
                    actor_username=username,
                    now_ms=int(time.time() * 1000),
                )

    await browser_control_plane.handle_user_disconnected(room_code, username)
    if mongo_db is not None:
        await RoomMembershipRepository(mongo_db).set_connection_status(
            room_code=room_code, username=username, status="OFFLINE"
        )
        await _pause_room_playback_on_controller_disconnect(room_code, username, mongo_db)

        latest_room = await RoomRepository(mongo_db).get_by_code(room_code) or fallback_room_doc
        creator_username = ((latest_room or {}).get("creator") or {}).get("username") or ""
        if creator_username and creator_username == username:
            # The host owns the room lifecycle. When the last host tab disconnects,
            # destroy the session so it cannot be listed or joined later.
            await _close_room_runtime(room_code, username, mongo_db)
            await RoomMembershipRepository(mongo_db).delete_by_room_code(room_code)
            await RoomRepository(mongo_db).delete_by_code(room_code)
            return

    if was_connected:
        leave_msg = {
            "sender": "System",
            "content": f"{username} left the room",
            "type": "LEAVE",
            "timestamp": datetime.now().isoformat(),
        }
        await room_manager.broadcast(f"/topic/room/{room_code}/chat", json.dumps(leave_msg))
        if mongo_db is not None:
            latest_room = await RoomRepository(mongo_db).get_by_code(room_code) or fallback_room_doc
            if latest_room and bool(latest_room.get("active", True)):
                await _broadcast_room_state(
                    latest_room,
                    mongo_db,
                    event_type="ROOM_MEMBER_DISCONNECTED",
                    actor_username=username,
                    target_username=username,
                    message=f"{username} disconnected from the room.",
                )
            else:
                members = list(room_manager.get_members(room_code))
                await room_manager.broadcast(f"/topic/room/{room_code}/participants", json.dumps(members))
        else:
            members = list(room_manager.get_members(room_code))
            await room_manager.broadcast(f"/topic/room/{room_code}/participants", json.dumps(members))

room_manager = StompRoomManager()

@app.websocket("/ws-sync/websocket")
async def websocket_endpoint(websocket: WebSocket):
    subprotocol = None
    sec_proto = websocket.headers.get("sec-websocket-protocol")
    if sec_proto:
        for proto in sec_proto.split(","):
            proto = proto.strip()
            if proto in ("v10.stomp", "v11.stomp"):
                subprotocol = proto
                break
    await websocket.accept(subprotocol=subprotocol)
    print(f"[WS] Connection accepted with subprotocol: {subprotocol}", flush=True)
    conn = StompConnection(websocket)
    room_manager.connections[websocket] = conn
    
    try:
        while True:
            data = await websocket.receive_text()
            if not data.strip():
                # STOMP heartbeat
                continue
                
            frame = parse_stomp_frame(data)
            if not frame:
                print("[WS] Failed to parse STOMP frame", flush=True)
                continue
                
            cmd = frame["command"]
            headers = frame["headers"]
            body = frame["body"]
            print(f"[WS] Command: {cmd}, Destination: {headers.get('destination')}", flush=True)
            
            if cmd in ("CONNECT", "STOMP"):
                # Require valid JWT token on WebSocket CONNECT
                auth_header = headers.get("Authorization") or headers.get("authorization")
                if not auth_header or not auth_header.startswith("Bearer "):
                    err_frame = make_stomp_frame("ERROR", {"message": "Authentication required"}, "Missing Bearer token")
                    await websocket.send_text(err_frame)
                    await websocket.close(code=1008)
                    break

                token = auth_header[len("Bearer "):]
                try:
                    verified_username = verify_jwt(token)
                    user_doc = await _get_user_repo().get_by_username(verified_username)
                    if not user_doc or not bool(user_doc.get("active", True)):
                        raise ValueError("User not found or inactive")
                    _cache_user_summary(user_doc)
                    conn.username = verified_username
                    conn.user_id = str(user_doc["_id"])
                except Exception as exc:
                    err_frame = make_stomp_frame("ERROR", {"message": "Authentication failed"}, str(exc))
                    await websocket.send_text(err_frame)
                    await websocket.close(code=1008)
                    break

                resp = make_stomp_frame("CONNECTED", {
                    "version": "1.1",
                    "heart-beat": "10000,10000",
                    "server-time": str(int(time.time() * 1000)),
                })
                await websocket.send_text(resp)

            elif cmd == "SUBSCRIBE":
                if not conn.username:
                    err_frame = make_stomp_frame("ERROR", {"message": "Unauthenticated subscription rejected"})
                    await websocket.send_text(err_frame)
                    await websocket.close(code=1008)
                    break

                sub_id = headers.get("id")
                dest = headers.get("destination") or ""
                parts = dest.split("/")
                # Expected room topic: /topic/room/{roomCode}/{channel}...
                if len(parts) < 5 or parts[1] != "topic" or parts[2] != "room":
                    err_frame = make_stomp_frame("ERROR", {"message": "Unauthorized subscription topic"})
                    await websocket.send_text(err_frame)
                    continue

                sub_room_code = parts[3]
                sub_channel = parts[4]
                authorized_sub = False
                err_detail = "Forbidden: not authorized for this room topic"
                try:
                    room_doc = await ensure_room_membership_async(sub_room_code, conn.username)
                    if sub_channel == "kick" and len(parts) >= 6:
                        target_kick = parts[5]
                        authorized_sub = (target_kick == conn.username) or RoomRepository.is_creator(
                            room_doc, conn.user_id
                        )
                    else:
                        authorized_sub = True
                except HTTPException as exc:
                    authorized_sub = False
                    err_detail = f"Forbidden: {exc.detail}"

                if not authorized_sub:
                    err_frame = make_stomp_frame("ERROR", {"message": err_detail})
                    await websocket.send_text(err_frame)
                    continue

                if sub_id and dest:
                    conn.subscriptions[sub_id] = dest
                    conn.room_codes.add(sub_room_code)

            elif cmd == "UNSUBSCRIBE":
                sub_id = headers.get("id")
                if sub_id and sub_id in conn.subscriptions:
                    del conn.subscriptions[sub_id]

            elif cmd == "SEND":
                if not conn.username:
                    continue

                dest = headers.get("destination", "")

                # Check room code in destination path
                # e.g., /app/room/{roomCode}/join
                parts = dest.split('/')
                room_code = None
                action = None

                if len(parts) >= 4 and parts[1] == "app" and parts[2] == "room":
                    room_code = parts[3]
                    action = parts[4] if len(parts) > 4 else None

                if not room_code:
                    continue

                # Enforce MongoDB room membership and active status on all room SEND operations
                try:
                    room_doc = await ensure_room_membership_async(room_code, conn.username)
                except HTTPException as exc:
                    err_frame = make_stomp_frame("ERROR", {"message": f"Forbidden: {exc.detail}"})
                    await websocket.send_text(err_frame)
                    continue

                conn.room_code = room_code
                conn.room_codes.add(room_code)

                if action == "join":
                    if conn.username:
                        already_connected = conn.username in room_manager.get_members(room_code)
                        room_manager.add_member(room_code, conn.username)
                        mongo_db = get_mongo_database()
                        if mongo_db is not None:
                            await RoomMembershipRepository(mongo_db).set_connection_status(
                                room_code=room_code, username=conn.username, status="ACTIVE"
                            )

                        if not already_connected:
                            join_msg = {
                                "sender": "System",
                                "content": f"{conn.username} joined the room",
                                "type": "JOIN",
                                "timestamp": datetime.now().isoformat(),
                            }
                            await room_manager.broadcast(f"/topic/room/{room_code}/chat", json.dumps(join_msg))

                        if mongo_db is not None:
                            await _broadcast_room_state(
                                room_doc,
                                mongo_db,
                                event_type="ROOM_MEMBER_CONNECTED",
                                actor_username=conn.username,
                                target_username=conn.username,
                                message=f"{conn.username} connected to the room.",
                            )
                        else:
                            members = list(room_manager.get_members(room_code))
                            await room_manager.broadcast(f"/topic/room/{room_code}/participants", json.dumps(members))

                elif action == "leave":
                    if conn.username:
                        mongo_db = get_mongo_database()
                        await _handle_stomp_member_departed(
                            room_code,
                            conn,
                            mongo_db,
                            fallback_room_doc=room_doc,
                        )
                        conn.room_codes.discard(room_code)
                        if conn.room_code == room_code:
                            conn.room_code = next(iter(conn.room_codes), None)
                elif action == "chat":
                    if conn.username:
                        mongo_db = get_mongo_database()
                        if mongo_db is None:
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "MongoDB chat database is unavailable"},
                            )
                            await websocket.send_text(err_frame)
                            continue
                        is_chat_admin = RoomRepository.is_creator(room_doc, conn.user_id)
                        membership_repo = RoomMembershipRepository(mongo_db)
                        if not is_chat_admin:
                            is_chat_admin = await membership_repo.is_room_admin(
                                room_code=room_code, username=conn.username
                            )
                        if not is_chat_admin:
                            if bool(room_doc.get("chatLocked", False)):
                                await websocket.send_text(
                                    make_stomp_frame(
                                        "ERROR",
                                        {"message": "Chat is currently locked by a Room Admin."},
                                    )
                                )
                                continue
                            if await membership_repo.is_chat_muted(
                                room_code=room_code, username=conn.username
                            ):
                                await websocket.send_text(
                                    make_stomp_frame(
                                        "ERROR",
                                        {"message": "You are muted in this room's chat."},
                                    )
                                )
                                continue
                        try:
                            msg_data = json.loads(body)
                        except Exception:
                            msg_data = {"content": body}

                        raw_type = str(msg_data.get("type") or "TEXT").strip().upper()
                        msg_type = raw_type if raw_type in VALID_CHAT_TYPES else "TEXT"
                        content = str(msg_data.get("content") or "")

                        chat_doc = await ChatMessageRepository(mongo_db).create_message(
                            room_id=room_doc["_id"],
                            room_code=room_code,
                            sender=conn.username,
                            content=content,
                            msg_type=msg_type,
                            sender_id=conn.user_id,
                        )
                        saved_msg = ChatMessageRepository.serialize_message(chat_doc)
                        await room_manager.broadcast(f"/topic/room/{room_code}/chat", json.dumps(saved_msg))
                        
                elif action == "sync":
                    if conn.username:
                        mongo_db = get_mongo_database()
                        try:
                            msg_data = json.loads(body)
                        except Exception:
                            msg_data = {}

                        action_type = str(msg_data.get("action") or "").upper()
                        now_ms = int(time.time() * 1000)
                        creator_username = (room_doc.get("creator") or {}).get("username") or ""
                        runtime = room_playback_runtime.get(room_code, {})

                        if action_type == "CLOCK_PING":
                            client_send_ms = _parse_finite_int(msg_data.get("clientSendMs"))
                            await room_manager.send_to_connection(
                                conn,
                                f"/topic/room/{room_code}/sync",
                                json.dumps(
                                    {
                                        "action": "CLOCK_PONG",
                                        "roomCode": room_code,
                                        "clientSendMs": client_send_ms,
                                        "serverRecvMs": now_ms,
                                        "serverSendMs": int(time.time() * 1000),
                                        "serverTimestamp": int(time.time() * 1000),
                                    }
                                ),
                            )
                            continue

                        if action_type == "PLAYBACK_METRICS":
                            playback_metrics.record_client_telemetry(room_code, conn.username, msg_data)
                            rtt_val = _parse_finite_int(msg_data.get("rttMs"))
                            if rtt_val is not None and 0 <= rtt_val <= 120000:
                                playback_metrics.record_ws_latency(room_code, rtt_val // 2)
                            continue

                        if action_type == "SEEK_ACK":
                            barrier = _room_seek_barriers.get(room_code)
                            ack_op_id = str(msg_data.get("operationId") or "")
                            ack_rev = _parse_finite_int(msg_data.get("playbackRevision")) or 0
                            if (
                                barrier is not None
                                and ack_op_id
                                and ack_op_id == barrier.get("operationId")
                                and ack_rev >= int(barrier.get("playbackRevision") or 0)
                            ):
                                barrier["ackedUsers"].add(conn.username)
                                expected = room_manager.get_members(room_code) or barrier["expectedUsers"]
                                if expected and barrier["ackedUsers"].issuperset(expected):
                                    await _complete_coordinated_seek_barrier(
                                        room_code, barrier, reason="ALL_READY"
                                    )
                            continue

                        # 1. Non-destructive room member sync request / local telemetry events
                        if action_type == "SYNC_REQUEST":
                            live = _compute_live_playback_snapshot(room_doc, now_ms=now_ms)
                            # A late join can request state before the first
                            # controller heartbeat. Resolve duration from the
                            # selected room video so the initial sync is complete.
                            if not live.get("duration") and mongo_db is not None:
                                current_video_doc = None
                                if room_doc.get("currentVideoId") is not None:
                                    current_video_doc = await VideoRepository(mongo_db).get_by_id(
                                        room_doc["currentVideoId"]
                                    )
                                elif room_doc.get("currentVideoLegacyId") is not None:
                                    current_video_doc = await VideoRepository(mongo_db).get_by_legacy_id(
                                        int(room_doc["currentVideoLegacyId"])
                                    )
                                if current_video_doc:
                                    live["duration"] = float(current_video_doc.get("duration") or 0.0)
                            sync_state_payload = {
                                "action": "SYNC_STATE",
                                "room_id": room_code,
                                "roomCode": room_code,
                                "mediaId": live.get("mediaId"),
                                "provider": live["provider"],
                                "file_id": live["fileId"],
                                "fileId": live["fileId"],
                                "status": "playing" if live["playing"] else "paused",
                                "playing": live["playing"],
                                "isPlaying": live["isPlaying"],
                                "current_time": live["currentTime"],
                                "currentTime": live["currentTime"],
                                "currentPosition": live["currentPosition"],
                                "duration": live.get("duration", 0),
                                "playback_rate": live["playbackRate"],
                                "playbackRate": live["playbackRate"],
                                "updated_at": now_ms,
                                "serverTimestamp": now_ms,
                                "syncSeq": live["syncSeq"],
                                "playbackRevision": live["playbackRevision"],
                                "operationId": live.get("operationId"),
                                "scheduledStartAt": live.get("scheduledStartAt"),
                                "controller_user_id": live["lastUpdatedById"],
                                "controllerUsername": live["controllerUsername"] or creator_username,
                                "targetUsername": conn.username,
                                "youtubeSync": RoomRepository.serialize_youtube_sync(
                                    room_doc.get("youtubeSync"), now_ms=now_ms
                                ),
                                "onlineMovieSync": RoomRepository.serialize_online_movie_sync(
                                    room_doc.get("onlineMovieSync"), now_ms=now_ms
                                ),
                                "movieWaitStatus": _build_online_movie_wait_payload(
                                    room_code, room_doc.get("onlineMovieSync")
                                ),
                                "netmirrorSync": RoomRepository.serialize_netmirror_sync(
                                    room_doc.get("netmirrorSync"), now_ms=now_ms
                                ),
                                "netmirrorWaitStatus": _build_netmirror_wait_payload(
                                    room_code, room_doc.get("netmirrorSync")
                                ),
                            }
                            await room_manager.send_to_connection(
                                conn,
                                f"/topic/room/{room_code}/sync",
                                json.dumps(sync_state_payload),
                            )
                            continue

                        if action_type == "TIME_HEARTBEAT":
                            if room_code in _room_seek_barriers:
                                continue
                            active_controller = runtime.get("controllerUsername") or creator_username
                            controller_online = active_controller in room_manager.get_members(room_code)
                            is_hb_ctrl = conn.username == active_controller
                            if not is_hb_ctrl and not controller_online:
                                is_hb_ctrl = RoomRepository.is_creator(room_doc, conn.user_id)
                                if not is_hb_ctrl and mongo_db is not None:
                                    is_hb_ctrl = await RoomMembershipRepository(mongo_db).has_full_access(
                                        room_code=room_code, username=conn.username
                                    )
                            if is_hb_ctrl:
                                try:
                                    hb_time = _parse_finite_float(
                                        msg_data.get("currentTime"), default=0.0, min_val=0.0, strict=True
                                    )
                                    hb_rate = _parse_finite_float(
                                        msg_data.get("playbackRate"),
                                        default=float(runtime.get("playbackRate", 1.0) or 1.0),
                                        min_val=0.25,
                                        max_val=4.0,
                                        strict=True,
                                    )
                                except (TypeError, ValueError):
                                    err_frame = make_stomp_frame(
                                        "ERROR",
                                        {"message": "Invalid numeric TIME_HEARTBEAT payload"},
                                    )
                                    await websocket.send_text(err_frame)
                                    continue

                                playback = room_doc.get("playbackState") or {}
                                hb_playing = bool(msg_data.get("playing")) if "playing" in msg_data else bool(playback.get("playing", False))
                                seq = _next_sync_seq(
                                    room_code,
                                    min_floor=int(playback.get("playbackRevision") or 0),
                                )
                                room_playback_runtime[room_code] = {
                                    "currentTime": hb_time,
                                    "playing": hb_playing,
                                    "playbackRate": hb_rate,
                                    "provider": msg_data.get("provider") or runtime.get("provider"),
                                    "fileId": msg_data.get("fileId") or runtime.get("fileId"),
                                    "mediaId": runtime.get("mediaId") or playback.get("mediaId"),
                                    "operationId": runtime.get("operationId") or playback.get("operationId"),
                                    "scheduledStartAt": runtime.get("scheduledStartAt"),
                                    "updatedAtMs": now_ms,
                                    "syncSeq": seq,
                                    "controllerUsername": conn.username,
                                    "duration": _parse_optional_duration(
                                        msg_data.get("duration"),
                                        default=float(runtime.get("duration", 0.0) or 0.0),
                                    ),
                                }
                                await room_manager.broadcast(
                                    f"/topic/room/{room_code}/sync",
                                    json.dumps({
                                        "action": "TIME_HEARTBEAT",
                                        "sender": conn.username,
                                        "controllerUsername": conn.username,
                                        "isController": True,
                                        "provider": room_playback_runtime[room_code].get("provider"),
                                        "fileId": room_playback_runtime[room_code].get("fileId"),
                                        "mediaId": room_playback_runtime[room_code].get("mediaId"),
                                        "playing": hb_playing,
                                        "isPlaying": hb_playing,
                                        "currentTime": hb_time,
                                        "currentPosition": hb_time,
                                        "duration": room_playback_runtime[room_code]["duration"],
                                        "playbackRate": hb_rate,
                                        "operationId": room_playback_runtime[room_code]["operationId"],
                                        "playbackRevision": seq,
                                        "serverTimestamp": now_ms,
                                        "syncSeq": seq,
                                    }),
                                )
                            continue

                        if action_type == "QUALITY_CHANGED":
                            # Quality is local to each viewer; report telemetry without overwriting room state
                            await room_manager.broadcast(
                                f"/topic/room/{room_code}/sync",
                                json.dumps(
                                    {
                                        "action": "QUALITY_CHANGED",
                                        "sender": conn.username,
                                        "quality": msg_data.get("quality"),
                                        "roomCode": room_code,
                                        "serverTimestamp": now_ms,
                                    }
                                ),
                            )
                            continue

                        has_control = RoomRepository.is_creator(room_doc, conn.user_id)
                        if not has_control and mongo_db is not None:
                            has_control = await RoomMembershipRepository(mongo_db).has_full_access(
                                room_code=room_code, username=conn.username
                            )

                        if action_type in ("YT_PLAY", "YT_PAUSE", "YT_SEEK", "YT_RATE", "YT_HEARTBEAT"):
                            if not has_control:
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Only a Room Admin can control synchronized YouTube playback."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            yt_state = room_doc.get("youtubeSync") or {}
                            if not yt_state.get("canonicalUrl"):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "No active YouTube video is loaded in this room."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            current_rev = int(yt_state.get("revision") or 1)
                            req_rev = _parse_finite_int(msg_data.get("revision"))
                            if req_rev is not None and req_rev != current_rev:
                                continue

                            try:
                                yt_time = _parse_finite_float(
                                    msg_data.get("currentTime"), default=0.0, min_val=0.0, strict=True
                                )
                                yt_rate = _parse_finite_float(
                                    msg_data.get("playbackRate"),
                                    default=float(yt_state.get("playbackRate", 1.0) or 1.0),
                                    min_val=0.25,
                                    max_val=2.0,
                                    strict=True,
                                )
                                yt_duration = _parse_optional_duration(
                                    msg_data.get("duration"),
                                    default=float(yt_state.get("duration", 0.0) or 0.0),
                                )
                            except (TypeError, ValueError):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Invalid numeric YouTube playback sync payload"},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            if action_type == "YT_HEARTBEAT" and not bool(yt_state.get("playing", False)):
                                continue

                            if action_type == "YT_PLAY":
                                next_playing = True
                            elif action_type == "YT_PAUSE":
                                next_playing = False
                            elif action_type == "YT_SEEK" and "playing" in msg_data:
                                next_playing = bool(msg_data.get("playing"))
                            else:
                                next_playing = bool(yt_state.get("playing", False))

                            client_time = _parse_finite_int(msg_data.get("clientTime"))
                            if client_time is not None:
                                latency = now_ms - client_time
                                if 0 < latency < 120000:
                                    room_manager.record_latency(room_code, latency)
                                    playback_metrics.record_ws_latency(room_code, latency)

                            op_id = str(msg_data.get("operationId") or f"yt_{secrets.token_hex(6)}")[:80]
                            updated_yt_doc = None
                            if mongo_db is not None:
                                updated_yt_doc = await RoomRepository(mongo_db).update_youtube_playback(
                                    room_code,
                                    playing=next_playing,
                                    current_time=yt_time,
                                    playback_rate=yt_rate,
                                    duration=yt_duration,
                                    updated_by=conn.username,
                                    updated_at_ms=now_ms,
                                    operation_id=op_id,
                                    scheduled_start_at=None,
                                    expected_revision=current_rev,
                                )
                            if mongo_db is not None and updated_yt_doc is None:
                                continue

                            updated_yt = (updated_yt_doc or {}).get("youtubeSync") or yt_state
                            updated_seq = int(updated_yt.get("syncSeq") or (int(yt_state.get("syncSeq") or 1) + 1))

                            await room_manager.broadcast(
                                f"/topic/room/{room_code}/sync",
                                json.dumps(
                                    {
                                        "action": action_type,
                                        "videoId": updated_yt.get("videoId"),
                                        "playlistId": updated_yt.get("playlistId"),
                                        "canonicalUrl": updated_yt.get("canonicalUrl"),
                                        "embedUrl": updated_yt.get("embedUrl"),
                                        "playing": next_playing,
                                        "currentTime": yt_time,
                                        "playbackRate": yt_rate,
                                        "duration": yt_duration,
                                        "revision": current_rev,
                                        "syncSeq": updated_seq,
                                        "operationId": op_id,
                                        "scheduledStartAt": None,
                                        "sender": conn.username,
                                        "controllerUsername": conn.username,
                                        "isController": True,
                                        "roomCode": room_code,
                                        "serverTimestamp": now_ms,
                                        "updatedAtMs": now_ms,
                                    }
                                ),
                            )
                            continue

                        if action_type == "MOVIE_READINESS":
                            ms_state = room_doc.get("onlineMovieSync") or {}
                            if not ms_state.get("tmdbId") or not bool(ms_state.get("syncSupported", False)):
                                continue
                            current_rev = int(ms_state.get("revision") or 1)
                            req_rev = _parse_finite_int(msg_data.get("revision"))
                            if req_rev is not None and req_rev != current_rev:
                                continue
                            try:
                                mr_time = _parse_finite_float(
                                    msg_data.get("currentTime"),
                                    default=float(ms_state.get("currentTime") or 0.0),
                                    min_val=0.0,
                                    strict=True,
                                )
                            except (TypeError, ValueError):
                                mr_time = max(0.0, float(ms_state.get("currentTime") or 0.0))

                            mr_ready = bool(msg_data.get("ready", False))
                            mr_state = str(msg_data.get("state") or ("ready" if mr_ready else "loading")).strip().lower()[:24]
                            if mr_state not in ("loading", "buffering", "seeking", "ready"):
                                mr_state = "ready" if mr_ready else "loading"
                            bucket = _get_online_movie_wait_bucket(room_code, ms_state)
                            bucket["members"][conn.username] = {
                                "ready": mr_ready,
                                "state": mr_state,
                                "currentTime": mr_time,
                                "updatedAtMs": now_ms,
                            }
                            await _evaluate_online_movie_wait_barrier(
                                room_code,
                                room_doc,
                                mongo_db,
                                actor_username=conn.username,
                                now_ms=now_ms,
                            )
                            continue

                        if action_type in ("MOVIE_PLAY", "MOVIE_PAUSE", "MOVIE_SEEK", "MOVIE_RATE", "MOVIE_HEARTBEAT"):
                            if not has_control:
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Only a Room Admin can control synchronized Online Movies playback."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            ms_state = room_doc.get("onlineMovieSync") or {}
                            if not ms_state.get("tmdbId"):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "No Online Movie or episode is currently selected in this room."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            if not bool(ms_state.get("syncSupported", False)):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "This playback provider does not support synchronized player controls."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            current_rev = int(ms_state.get("revision") or 1)
                            req_rev = _parse_finite_int(msg_data.get("revision"))
                            if req_rev is not None and req_rev != current_rev:
                                continue

                            try:
                                mv_time = _parse_finite_float(
                                    msg_data.get("currentTime"), default=0.0, min_val=0.0, strict=True
                                )
                                mv_rate = _parse_finite_float(
                                    msg_data.get("playbackRate"),
                                    default=float(ms_state.get("playbackRate", 1.0) or 1.0),
                                    min_val=0.25,
                                    max_val=2.0,
                                    strict=True,
                                )
                                mv_duration = _parse_optional_duration(
                                    msg_data.get("duration"),
                                    default=float(ms_state.get("duration", 0.0) or 0.0),
                                )
                            except (TypeError, ValueError):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Invalid numeric Online Movies playback sync payload"},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            if action_type == "MOVIE_HEARTBEAT" and not bool(ms_state.get("playing", False)):
                                continue

                            bucket = _get_online_movie_wait_bucket(room_code, ms_state)
                            wait_before = _build_online_movie_wait_payload(room_code, ms_state)
                            force_play = bool(msg_data.get("forcePlay", False))
                            paused_for_loading = False
                            awaiting_seek_ready = False

                            if action_type == "MOVIE_PLAY":
                                if force_play:
                                    bucket["wasPlayingBeforeWait"] = False
                                    for m_info in (bucket.get("members") or {}).values():
                                        m_info["ready"] = True
                                        m_info["state"] = "ready"
                                    next_playing = True
                                elif not wait_before["allReady"]:
                                    bucket["wasPlayingBeforeWait"] = True
                                    next_playing = False
                                    paused_for_loading = True
                                else:
                                    bucket["wasPlayingBeforeWait"] = False
                                    next_playing = True
                            elif action_type == "MOVIE_PAUSE":
                                bucket["wasPlayingBeforeWait"] = False
                                next_playing = False
                            elif action_type == "MOVIE_SEEK":
                                desired_playing = (
                                    bool(msg_data.get("playing"))
                                    if "playing" in msg_data
                                    else (bool(ms_state.get("playing", False)) or bool(bucket.get("wasPlayingBeforeWait", False)))
                                )
                                tracked_members = bucket.get("members") or {}
                                live_mv_time = _live_online_movie_time(ms_state, now_ms)
                                is_large_seek = abs(mv_time - live_mv_time) > 15.0
                                if not force_play and desired_playing and len(tracked_members) > 1 and is_large_seek:
                                    bucket["wasPlayingBeforeWait"] = True
                                    for uname_k, m_info in tracked_members.items():
                                        if uname_k != conn.username:
                                            m_info["ready"] = False
                                            m_info["state"] = "seeking"
                                    next_playing = False
                                    awaiting_seek_ready = True
                                elif not force_play and desired_playing and not wait_before["allReady"]:
                                    bucket["wasPlayingBeforeWait"] = True
                                    next_playing = False
                                    paused_for_loading = True
                                else:
                                    if not desired_playing:
                                        bucket["wasPlayingBeforeWait"] = False
                                    next_playing = desired_playing
                            else:
                                next_playing = bool(ms_state.get("playing", False))

                            client_time = _parse_finite_int(msg_data.get("clientTime"))
                            if client_time is not None:
                                latency = now_ms - client_time
                                if 0 < latency < 120000:
                                    room_manager.record_latency(room_code, latency)
                                    playback_metrics.record_ws_latency(room_code, latency)

                            op_id = str(msg_data.get("operationId") or f"mv_{secrets.token_hex(6)}")[:80]
                            seq_key = f"{room_code}:mv:{current_rev}"
                            updated_seq = max(int(ms_state.get("syncSeq") or 1), _sync_seq_counters.get(seq_key, 1)) + 1
                            _sync_seq_counters[seq_key] = updated_seq

                            broadcast_action = (
                                "MOVIE_PAUSE"
                                if (action_type == "MOVIE_PLAY" and paused_for_loading)
                                else action_type
                            )
                            broadcast_ms = int(time.time() * 1000)
                            scheduled_start_ms = (
                                broadcast_ms + COORDINATED_RESUME_LEAD_MS
                                if (broadcast_action == "MOVIE_PLAY" and next_playing and len(room_manager.get_members(room_code)) > 1)
                                else None
                            )
                            await room_manager.broadcast(
                                f"/topic/room/{room_code}/sync",
                                json.dumps(
                                    _make_movie_sync_broadcast_payload(
                                        action=broadcast_action,
                                        updated_ms=ms_state,
                                        playing=next_playing,
                                        current_time=mv_time,
                                        playback_rate=mv_rate,
                                        duration=mv_duration,
                                        revision=current_rev,
                                        sync_seq=updated_seq,
                                        operation_id=op_id,
                                        actor_username=conn.username,
                                        room_code=room_code,
                                        now_ms=broadcast_ms,
                                        extra={
                                            "pausedForLoading": paused_for_loading,
                                            "awaitingSeekReady": awaiting_seek_ready,
                                            "waitingUsers": wait_before["waitingUsers"] if paused_for_loading else None,
                                            "scheduledStartAt": scheduled_start_ms,
                                        },
                                    )
                                ),
                            )
                            if paused_for_loading or awaiting_seek_ready or force_play:
                                await room_manager.broadcast(
                                    f"/topic/room/{room_code}/sync",
                                    json.dumps(_build_online_movie_wait_payload(room_code, ms_state)),
                                )
                            if mongo_db is not None and action_type != "MOVIE_HEARTBEAT":
                                await RoomRepository(mongo_db).update_online_movie_playback(
                                    room_code,
                                    playing=next_playing,
                                    current_time=mv_time,
                                    playback_rate=mv_rate,
                                    duration=mv_duration,
                                    updated_by=conn.username,
                                    updated_at_ms=broadcast_ms,
                                    operation_id=op_id,
                                    expected_revision=current_rev,
                                )
                            continue

                        if action_type == "NETMIRROR_READINESS":
                            nm_sync = room_doc.get("netmirrorSync") or {}
                            if not nm_sync.get("url"):
                                continue
                            current_rev = int(nm_sync.get("revision") or 1)
                            req_rev = _parse_finite_int(msg_data.get("revision"))
                            if req_rev is not None and req_rev != current_rev:
                                continue
                            try:
                                nr_time = _parse_finite_float(
                                    msg_data.get("currentTime"),
                                    default=float(nm_sync.get("currentTime") or 0.0),
                                    min_val=0.0,
                                    strict=True,
                                )
                            except (TypeError, ValueError):
                                nr_time = max(0.0, float(nm_sync.get("currentTime") or 0.0))

                            nr_ready = bool(msg_data.get("ready", False))
                            nr_state = str(msg_data.get("state") or ("ready" if nr_ready else "loading")).strip().lower()[:24]
                            if nr_state not in ("loading", "buffering", "seeking", "ready"):
                                nr_state = "ready" if nr_ready else "loading"
                            bucket = _get_netmirror_wait_bucket(room_code, nm_sync)
                            bucket["members"][conn.username] = {
                                "ready": nr_ready,
                                "state": nr_state,
                                "currentTime": nr_time,
                                "updatedAtMs": now_ms,
                            }
                            await _evaluate_netmirror_wait_barrier(
                                room_code,
                                room_doc,
                                mongo_db,
                                actor_username=conn.username,
                                now_ms=now_ms,
                            )
                            continue

                        if action_type == "NETMIRROR_NAVIGATE":
                            if not has_control:
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Only a Room Admin can change the shared NetMirror page."},
                                )
                                await websocket.send_text(err_frame)
                                continue
                            try:
                                target_nm_url = validate_live_netmirror_sync_url(msg_data.get("url"))
                            except DesktopHandoffError as exc:
                                err_frame = make_stomp_frame("ERROR", {"message": str(exc)})
                                await websocket.send_text(err_frame)
                                continue
                            clean_title = str(msg_data.get("title") or "NetMirror").strip()[:160] or "NetMirror"
                            op_id = str(msg_data.get("operationId") or f"nm_nav_{secrets.token_hex(6)}")[:80]
                            next_state = {
                                "url": target_nm_url,
                                "title": clean_title,
                                "playing": False,
                                "currentTime": 0.0,
                                "playbackRate": 1.0,
                                "duration": 0.0,
                                "hasVideoControl": bool(msg_data.get("hasVideoControl", True)),
                                "updatedBy": conn.username,
                                "updatedAtMs": now_ms,
                                "operationId": op_id,
                            }
                            updated_room_doc = (
                                await RoomRepository(mongo_db).set_netmirror_sync(room_code, next_state)
                                if mongo_db is not None
                                else None
                            )
                            updated_nm = (updated_room_doc or {}).get("netmirrorSync") or next_state
                            rev_val = int(updated_nm.get("revision") or 1)
                            seq_val = int(updated_nm.get("syncSeq") or 1)
                            _reset_netmirror_wait_state(room_code, updated_nm)
                            await room_manager.broadcast(
                                f"/topic/room/{room_code}/sync",
                                json.dumps(
                                    _make_netmirror_sync_broadcast_payload(
                                        action="NETMIRROR_NAVIGATE",
                                        updated_nm=updated_nm,
                                        playing=False,
                                        current_time=0.0,
                                        playback_rate=1.0,
                                        duration=0.0,
                                        revision=rev_val,
                                        sync_seq=seq_val,
                                        operation_id=op_id,
                                        actor_username=conn.username,
                                        room_code=room_code,
                                        now_ms=now_ms,
                                    )
                                ),
                            )
                            continue

                        if action_type in ("NETMIRROR_PLAY", "NETMIRROR_PAUSE", "NETMIRROR_SEEK", "NETMIRROR_RATE", "NETMIRROR_HEARTBEAT"):
                            if not has_control:
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Only a Room Admin can control synchronized Server 2 playback."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            nm_sync = room_doc.get("netmirrorSync") or {}
                            if not nm_sync.get("url"):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "No NetMirror page is currently synced in this room."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            current_rev = int(nm_sync.get("revision") or 1)
                            req_rev = _parse_finite_int(msg_data.get("revision"))
                            if req_rev is not None and req_rev != current_rev:
                                continue

                            try:
                                nm_time = _parse_finite_float(
                                    msg_data.get("currentTime"), default=0.0, min_val=0.0, strict=True
                                )
                                nm_rate = _parse_finite_float(
                                    msg_data.get("playbackRate"),
                                    default=float(nm_sync.get("playbackRate", 1.0) or 1.0),
                                    min_val=0.25,
                                    max_val=2.0,
                                    strict=True,
                                )
                                nm_duration = _parse_optional_duration(
                                    msg_data.get("duration"),
                                    default=float(nm_sync.get("duration", 0.0) or 0.0),
                                )
                            except (TypeError, ValueError):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Invalid numeric NetMirror playback sync payload"},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            if action_type == "NETMIRROR_HEARTBEAT" and not bool(nm_sync.get("playing", False)):
                                continue

                            bucket = _get_netmirror_wait_bucket(room_code, nm_sync)
                            wait_before = _build_netmirror_wait_payload(room_code, nm_sync)
                            force_play = bool(msg_data.get("forcePlay", False))
                            paused_for_loading = False
                            awaiting_seek_ready = False

                            if action_type == "NETMIRROR_PLAY":
                                if force_play:
                                    bucket["wasPlayingBeforeWait"] = False
                                    for m_info in (bucket.get("members") or {}).values():
                                        m_info["ready"] = True
                                        m_info["state"] = "ready"
                                    next_playing = True
                                elif not wait_before["allReady"]:
                                    bucket["wasPlayingBeforeWait"] = True
                                    next_playing = False
                                    paused_for_loading = True
                                else:
                                    bucket["wasPlayingBeforeWait"] = False
                                    next_playing = True
                            elif action_type == "NETMIRROR_PAUSE":
                                bucket["wasPlayingBeforeWait"] = False
                                next_playing = False
                            elif action_type == "NETMIRROR_SEEK":
                                desired_playing = (
                                    bool(msg_data.get("playing"))
                                    if "playing" in msg_data
                                    else (bool(nm_sync.get("playing", False)) or bool(bucket.get("wasPlayingBeforeWait", False)))
                                )
                                tracked_members = bucket.get("members") or {}
                                live_nm_time = _live_netmirror_time(nm_sync, now_ms)
                                is_large_seek = abs(nm_time - live_nm_time) > 15.0
                                if not force_play and desired_playing and len(tracked_members) > 1 and is_large_seek:
                                    bucket["wasPlayingBeforeWait"] = True
                                    for uname_k, m_info in tracked_members.items():
                                        if uname_k != conn.username:
                                            m_info["ready"] = False
                                            m_info["state"] = "seeking"
                                    next_playing = False
                                    awaiting_seek_ready = True
                                elif not force_play and desired_playing and not wait_before["allReady"]:
                                    bucket["wasPlayingBeforeWait"] = True
                                    next_playing = False
                                    paused_for_loading = True
                                else:
                                    if not desired_playing:
                                        bucket["wasPlayingBeforeWait"] = False
                                    next_playing = desired_playing
                            else:
                                next_playing = bool(nm_sync.get("playing", False))

                            has_video_ctrl = (
                                bool(msg_data.get("hasVideoControl"))
                                if "hasVideoControl" in msg_data
                                else None
                            )
                            op_id = str(msg_data.get("operationId") or f"nm_{secrets.token_hex(6)}")[:80]
                            seq_key = f"{room_code}:nm:{current_rev}"
                            updated_seq = max(int(nm_sync.get("syncSeq") or 1), _sync_seq_counters.get(seq_key, 1)) + 1
                            _sync_seq_counters[seq_key] = updated_seq

                            broadcast_action = (
                                "NETMIRROR_PAUSE"
                                if (action_type == "NETMIRROR_PLAY" and paused_for_loading)
                                else action_type
                            )
                            broadcast_ms = int(time.time() * 1000)
                            scheduled_start_ms = (
                                broadcast_ms + COORDINATED_RESUME_LEAD_MS
                                if (broadcast_action == "NETMIRROR_PLAY" and next_playing and len(room_manager.get_members(room_code)) > 1)
                                else None
                            )
                            updated_nm_view = (
                                {**nm_sync, "hasVideoControl": has_video_ctrl}
                                if has_video_ctrl is not None
                                else nm_sync
                            )
                            await room_manager.broadcast(
                                f"/topic/room/{room_code}/sync",
                                json.dumps(
                                    _make_netmirror_sync_broadcast_payload(
                                        action=broadcast_action,
                                        updated_nm=updated_nm_view,
                                        playing=next_playing,
                                        current_time=nm_time,
                                        playback_rate=nm_rate,
                                        duration=nm_duration,
                                        revision=current_rev,
                                        sync_seq=updated_seq,
                                        operation_id=op_id,
                                        actor_username=conn.username,
                                        room_code=room_code,
                                        now_ms=broadcast_ms,
                                        extra={
                                            "pausedForLoading": paused_for_loading,
                                            "awaitingSeekReady": awaiting_seek_ready,
                                            "waitingUsers": wait_before["waitingUsers"] if paused_for_loading else None,
                                            "scheduledStartAt": scheduled_start_ms,
                                        },
                                    )
                                ),
                            )
                            if paused_for_loading or awaiting_seek_ready or force_play:
                                await room_manager.broadcast(
                                    f"/topic/room/{room_code}/sync",
                                    json.dumps(_build_netmirror_wait_payload(room_code, updated_nm_view)),
                                )
                            if mongo_db is not None and action_type != "NETMIRROR_HEARTBEAT":
                                await RoomRepository(mongo_db).update_netmirror_playback(
                                    room_code,
                                    playing=next_playing,
                                    current_time=nm_time,
                                    playback_rate=nm_rate,
                                    duration=nm_duration,
                                    has_video_control=has_video_ctrl,
                                    updated_by=conn.username,
                                    updated_at_ms=broadcast_ms,
                                    operation_id=op_id,
                                    expected_revision=current_rev,
                                )
                            continue

                        if action_type == "EXTERNAL_SITE_SYNC":
                            if not has_control:
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Only a Room Admin can synchronize external player playback."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            ext_state = room_doc.get("externalWebsite") or {}
                            if not ext_state.get("url") or not ext_state.get("supportsPlaybackSync"):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Playback sync is only active for official SDK external players (YouTube / Vimeo)."},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            current_rev = int(ext_state.get("revision") or 1)
                            req_rev = _parse_finite_int(msg_data.get("revision"))
                            if req_rev is not None and req_rev != current_rev:
                                continue

                            try:
                                ext_time = _parse_finite_float(
                                    msg_data.get("currentTime"), default=0.0, min_val=0.0, strict=True
                                )
                            except (TypeError, ValueError):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Invalid numeric external playback sync payload"},
                                )
                                await websocket.send_text(err_frame)
                                continue

                            ext_cmd = str(msg_data.get("command") or ("PLAY" if msg_data.get("playing") else "PAUSE")).upper()[:16]
                            if ext_cmd not in ("PLAY", "PAUSE", "SEEK", "STATE"):
                                ext_cmd = "STATE"
                            ext_playing = True if ext_cmd == "PLAY" else (False if ext_cmd == "PAUSE" else bool(msg_data.get("playing")))

                            if mongo_db is not None:
                                await RoomRepository(mongo_db).update_external_website_playback(
                                    room_code,
                                    playing=ext_playing,
                                    current_time=ext_time,
                                    updated_by=conn.username,
                                    updated_at_ms=now_ms,
                                    expected_revision=current_rev,
                                )

                            await room_manager.broadcast(
                                f"/topic/room/{room_code}/sync",
                                json.dumps(
                                    {
                                        "action": "EXTERNAL_SITE_SYNC",
                                        "command": ext_cmd,
                                        "playing": ext_playing,
                                        "currentTime": ext_time,
                                        "revision": current_rev,
                                        "url": ext_state.get("url"),
                                        "provider": ext_state.get("provider"),
                                        "syncMode": ext_state.get("syncMode"),
                                        "sender": conn.username,
                                        "controllerUsername": conn.username,
                                        "isController": True,
                                        "roomCode": room_code,
                                        "serverTimestamp": now_ms,
                                    }
                                ),
                            )
                            continue

                        # Buffering indicators must never cancel seek barriers or mutate persistent playback state;
                        # viewers reporting individual PLAYBACK_ERROR likewise never pause the room.
                        if action_type == "BUFFERING" or (action_type == "PLAYBACK_ERROR" and not has_control):
                            try:
                                buf_time = _parse_finite_float(
                                    msg_data.get("currentTime"), default=0.0, min_val=0.0, strict=True
                                )
                            except (TypeError, ValueError):
                                err_frame = make_stomp_frame(
                                    "ERROR",
                                    {"message": "Invalid numeric sync payload"},
                                )
                                await websocket.send_text(err_frame)
                                continue
                            await room_manager.broadcast(
                                f"/topic/room/{room_code}/sync",
                                json.dumps(
                                    {
                                        "action": action_type,
                                        "sender": conn.username,
                                        "controllerUsername": conn.username if has_control else runtime.get("controllerUsername"),
                                        "isController": bool(has_control),
                                        "currentTime": buf_time,
                                        "reason": msg_data.get("reason"),
                                        "serverTimestamp": now_ms,
                                    }
                                ),
                            )
                            continue

                        if not has_control:
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Only a Room Admin can control room playback."},
                            )
                            await websocket.send_text(err_frame)
                            continue

                        try:
                            current_time = _parse_finite_float(
                                msg_data.get("currentTime"), default=0.0, min_val=0.0, strict=True
                            )
                            playback_rate = _parse_finite_float(
                                msg_data.get("playbackRate"),
                                default=float(runtime.get("playbackRate", 1.0) or 1.0),
                                min_val=0.25,
                                max_val=4.0,
                                strict=True,
                            )
                        except (TypeError, ValueError):
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Invalid numeric playback sync payload"},
                            )
                            await websocket.send_text(err_frame)
                            continue

                        client_time = _parse_finite_int(msg_data.get("clientTime"))
                        if client_time is not None:
                            latency = now_ms - client_time
                            if 0 < latency < 120000:
                                room_manager.record_latency(room_code, latency)
                                playback_metrics.record_ws_latency(room_code, latency)

                        if mongo_db is None:
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Failed to persist playback state: MongoDB unavailable"},
                            )
                            await websocket.send_text(err_frame)
                            continue

                        # Any authoritative admin state transition supersedes pending coordinated seek barriers
                        cancelled_barrier = _cancel_room_seek_barrier(room_code)
                        op_id = str(msg_data.get("operationId") or f"op_{secrets.token_hex(6)}")[:80]
                        playback_existing = room_doc.get("playbackState") or {}
                        was_playing = bool(
                            msg_data.get("wasPlaying")
                            if "wasPlaying" in msg_data
                            else runtime.get("playing", playback_existing.get("playing", False))
                        )
                        if action_type == "SEEK" and cancelled_barrier is not None:
                            was_playing = True
                        room_members = set(room_manager.get_members(room_code))
                        use_coord_seek = (
                            action_type == "SEEK"
                            and (bool(msg_data.get("coordinatedSeek")) or (cancelled_barrier is not None and was_playing))
                            and was_playing
                            and len(room_members) > 1
                        )
                        media_ref = (
                            msg_data.get("mediaId")
                            or (str(msg_data.get("videoId")) if msg_data.get("videoId") is not None else None)
                            or runtime.get("mediaId")
                        )

                        try:
                            updated_room = await RoomRepository(mongo_db).update_playback_state(
                                room_code,
                                action_type=action_type,
                                current_time=current_time,
                                updated_by_id=conn.user_id,
                                playback_rate=playback_rate,
                                operation_id=op_id,
                                scheduled_start_at=(now_ms + COORDINATED_SEEK_BARRIER_MS) if use_coord_seek else None,
                                force_playing=(
                                    False
                                    if use_coord_seek
                                    else (True if (action_type == "SEEK" and cancelled_barrier is not None and was_playing) else None)
                                ),
                                media_id=media_ref,
                            )
                            if updated_room is None:
                                raise RuntimeError("Room not found during playback state update")
                        except Exception as exc:
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Failed to persist playback state"},
                                str(exc),
                            )
                            await websocket.send_text(err_frame)
                            continue

                        updated_playback = updated_room.get("playbackState") or {}
                        is_playing = bool(updated_playback.get("playing", False))
                        seq = _next_sync_seq(
                            room_code,
                            min_floor=max(0, int(updated_playback.get("playbackRevision") or 0) - 1),
                        )
                        duration_val = _parse_optional_duration(
                            msg_data.get("duration"),
                            default=float(runtime.get("duration", 0.0) or 0.0),
                        )
                        room_playback_runtime[room_code] = {
                            "currentTime": current_time,
                            "playing": is_playing,
                            "playbackRate": playback_rate,
                            "provider": msg_data.get("provider") or runtime.get("provider"),
                            "fileId": msg_data.get("fileId") or runtime.get("fileId"),
                            "mediaId": media_ref or updated_playback.get("mediaId"),
                            "operationId": op_id,
                            "scheduledStartAt": (now_ms + COORDINATED_SEEK_BARRIER_MS) if use_coord_seek else None,
                            "updatedAtMs": now_ms,
                            "syncSeq": seq,
                            "controllerUsername": conn.username,
                            "duration": duration_val,
                        }

                        if use_coord_seek:
                            barrier_entry: dict[str, Any] = {
                                "operationId": op_id,
                                "playbackRevision": seq,
                                "targetTime": current_time,
                                "playbackRate": playback_rate,
                                "duration": duration_val,
                                "provider": room_playback_runtime[room_code]["provider"],
                                "fileId": room_playback_runtime[room_code]["fileId"],
                                "mediaId": room_playback_runtime[room_code]["mediaId"],
                                "controllerUsername": conn.username,
                                "controllerUserId": conn.user_id,
                                "expectedUsers": room_members,
                                "ackedUsers": set(),
                                "startedAtMs": now_ms,
                                "timerTask": None,
                            }

                            async def _seek_barrier_timeout(r_code: str = room_code, b_ref: dict = barrier_entry) -> None:
                                try:
                                    await asyncio.sleep(COORDINATED_SEEK_BARRIER_MS / 1000.0)
                                    await _complete_coordinated_seek_barrier(
                                        r_code, b_ref, reason="BARRIER_TIMEOUT"
                                    )
                                except asyncio.CancelledError:
                                    return

                            barrier_entry["timerTask"] = asyncio.create_task(_seek_barrier_timeout())
                            _room_seek_barriers[room_code] = barrier_entry
                            msg_data["willResume"] = True
                            msg_data["awaitingSeekAck"] = True
                            msg_data["scheduledStartAt"] = now_ms + COORDINATED_SEEK_BARRIER_MS
                        else:
                            msg_data["willResume"] = False
                            msg_data["awaitingSeekAck"] = False
                            msg_data["scheduledStartAt"] = None

                        # Always include the authoritative playing state & server timestamp in broadcast
                        msg_data["action"] = action_type
                        msg_data["sender"] = conn.username
                        msg_data["controllerUsername"] = conn.username
                        msg_data["isController"] = True
                        msg_data["playing"] = is_playing
                        msg_data["isPlaying"] = is_playing
                        msg_data["currentTime"] = current_time
                        msg_data["currentPosition"] = current_time
                        msg_data["duration"] = duration_val
                        msg_data["playbackRate"] = playback_rate
                        msg_data["operationId"] = op_id
                        msg_data["playbackRevision"] = seq
                        msg_data["serverTimestamp"] = now_ms
                        msg_data["syncSeq"] = seq
                        msg_data["status"] = "playing" if is_playing else "paused"
                        msg_data["updated_at"] = now_ms
                        await room_manager.broadcast(f"/topic/room/{room_code}/sync", json.dumps(msg_data))
                        
                elif action == "location":
                    if conn.username:
                        mongo_db = get_mongo_database()
                        if mongo_db is None:
                            err_frame = make_stomp_frame("ERROR", {"message": "Database unavailable for location update"})
                            await websocket.send_text(err_frame)
                            continue
                        membership_repo = RoomMembershipRepository(mongo_db)
                        membership_doc = await membership_repo.get_membership(
                            room_code=room_code, username=conn.username
                        )
                        if not membership_doc or not bool(membership_doc.get("locationSharingEnabled", False)):
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Location sharing is disabled. Opt in before sharing location."},
                            )
                            await websocket.send_text(err_frame)
                            continue

                        try:
                            msg_data = json.loads(body)
                        except Exception:
                            msg_data = {}

                        try:
                            approx_lat, approx_lng = _validate_and_round_coordinates(
                                msg_data.get("latitude"), msg_data.get("longitude")
                            )
                        except ValueError as exc:
                            err_frame = make_stomp_frame("ERROR", {"message": str(exc)})
                            await websocket.send_text(err_frame)
                            continue

                        user_doc = await UserRepository(mongo_db).get_by_username(conn.username)
                        full_name = (user_doc.get("fullName") or user_doc.get("displayName")) if user_doc else None
                        broadcast_loc, changed = _store_room_approximate_location(
                            room_code=room_code,
                            username=conn.username,
                            full_name=full_name,
                            latitude=approx_lat,
                            longitude=approx_lng,
                        )
                        await membership_repo.mark_activity(room_code=room_code, username=conn.username)
                        if changed:
                            await room_manager.broadcast(
                                f"/topic/room/{room_code}/location", json.dumps(broadcast_loc)
                            )
                            await _broadcast_room_state(
                                room_doc,
                                mongo_db,
                                event_type="ROOM_LOCATION_UPDATED",
                                actor_username=conn.username,
                                target_username=conn.username,
                                extra={"location": broadcast_loc},
                            )
                        
                elif action == "typing":
                    if conn.username:
                        mongo_db = get_mongo_database()
                        allow_typing = True
                        if mongo_db is not None and not RoomRepository.is_creator(room_doc, conn.user_id):
                            m_repo = RoomMembershipRepository(mongo_db)
                            if not await m_repo.is_room_admin(room_code=room_code, username=conn.username):
                                if bool(room_doc.get("chatLocked", False)) or await m_repo.is_chat_muted(
                                    room_code=room_code, username=conn.username
                                ):
                                    allow_typing = False
                        if allow_typing:
                            await room_manager.broadcast(f"/topic/room/{room_code}/typing/{conn.username}", body)
 
                elif action == "viewer_ready":
                    # Viewer reports if they are ready (meaning local download & verification complete).
                    # Body: {"isReady": true, "bufferedSeconds": 6.2}
                    if conn.username:
                        try:
                            msg_data = json.loads(body)
                        except Exception:
                            msg_data = {}
 
                        is_ready = bool(msg_data.get("isReady", False))
                        try:
                            buffered = _parse_finite_float(
                                msg_data.get("bufferedSeconds"), default=0.0, min_val=0.0, strict=True
                            )
                        except (TypeError, ValueError):
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Invalid numeric bufferedSeconds value"},
                            )
                            await websocket.send_text(err_frame)
                            continue
                        _READY_THRESHOLD = 5.0
                        
                        ready_val = 10.0 if (is_ready or buffered >= _READY_THRESHOLD) else 0.0
 
                        if room_code not in viewer_ready_db:
                            viewer_ready_db[room_code] = {}
                        viewer_ready_db[room_code][conn.username] = ready_val
 
                        # Tally readiness across all room members
                        members       = room_manager.get_members(room_code)
                        total         = len(members)
                        ready_info    = viewer_ready_db.get(room_code, {})
                        ready_count   = sum(
                            1 for u in members if ready_info.get(u, 0.0) >= _READY_THRESHOLD
                        )
                        all_ready     = total > 0 and ready_count >= total
 
                        viewers_detail = [
                            {
                                "username":       u,
                                "bufferedSeconds": ready_info.get(u, 0.0),
                                "isReady":        ready_info.get(u, 0.0) >= _READY_THRESHOLD,
                            }
                            for u in members
                        ]
 
                        status_msg = {
                            "type":         "VIEWER_READY_STATUS",
                            "readyViewers": ready_count,
                            "totalViewers": total,
                            "allReady":     all_ready,
                            "viewers":      viewers_detail,
                        }
 
                        print(
                            f"[ViewerReady] {room_code}: {ready_count}/{total} ready "
                            f"(last: {conn.username} is_ready={is_ready})",
                            flush=True,
                        )
 
                        # Broadcast to the whole room — admin listens to unlock Play
                        await room_manager.broadcast(
                            f"/topic/room/{room_code}/sync", json.dumps(status_msg)
                        )
 
                elif action == "kick":
                    # Check if target username is in the sub-path
                    # e.g., /app/room/{roomCode}/kick/{targetUsername}
                    if len(parts) >= 6:
                        target_username = parts[5]
                        mongo_db = get_mongo_database()
                        if mongo_db is None:
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Failed to process kick: MongoDB unavailable"},
                            )
                            await websocket.send_text(err_frame)
                            continue

                        latest_room = await RoomRepository(mongo_db).get_by_code(room_code)
                        if not latest_room or not bool(latest_room.get("active", True)):
                            err_frame = make_stomp_frame("ERROR", {"message": "Room not found or inactive"})
                            await websocket.send_text(err_frame)
                            continue

                        is_creator = RoomRepository.is_creator(latest_room, conn.user_id)
                        can_manage_members = is_creator
                        if not can_manage_members:
                            can_manage_members = await RoomMembershipRepository(mongo_db).can_manage_participants(
                                room_code=room_code, username=conn.username
                            )
                        if not can_manage_members:
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Only an authorized Room Admin can remove participants."},
                            )
                            await websocket.send_text(err_frame)
                            continue

                        creator_username = (latest_room.get("creator") or {}).get("username")
                        if target_username == conn.username or target_username == creator_username:
                            err_frame = make_stomp_frame(
                                "ERROR",
                                {"message": "Cannot kick the room creator"},
                            )
                            await websocket.send_text(err_frame)
                            continue

                        try:
                            await _execute_remove_room_member(
                                latest_room,
                                mongo_db,
                                actor_username=conn.username,
                                actor_user_id=conn.user_id,
                                target_username=target_username,
                            )
                        except HTTPException as exc:
                            err_frame = make_stomp_frame("ERROR", {"message": str(exc.detail)})
                            await websocket.send_text(err_frame)
                            continue
                            
            elif cmd == "DISCONNECT":
                break
                
    except WebSocketDisconnect:
        print("[WS] WebSocketDisconnect", flush=True)
    except Exception as e:
        import traceback
        print(f"[WS] Exception in websocket: {e}", flush=True)
        traceback.print_exc()
    finally:
        print("[WS] Connection cleanup", flush=True)
        # Cleanup connection (shield from teardown cancellation so disconnect broadcast completes)
        with anyio.CancelScope(shield=True):
            if websocket in room_manager.connections:
                c = room_manager.connections[websocket]
                del room_manager.connections[websocket]
                departed_rooms = set(c.room_codes)
                if c.room_code:
                    departed_rooms.add(c.room_code)
                if c.username and departed_rooms:
                    mongo_db = get_mongo_database()
                    for departed_code in list(departed_rooms):
                        await _handle_stomp_member_departed(departed_code, c, mongo_db)


app.include_router(
    build_browser_router(
        control_plane=browser_control_plane,
        get_current_user=get_current_user,
        verify_jwt_fn=verify_jwt,
        ensure_room_membership_fn=ensure_room_membership_async,
        require_room_creator_fn=require_room_admin_async,
        get_active_members_fn=get_active_members_async,
        has_room_full_access_fn=has_room_full_access_async,
    )
)

app.include_router(
    build_online_movies_router(
        get_mongo_db_fn=lambda: get_mongo_database(),
        get_current_user=get_current_user,
        require_room_admin_fn=require_room_admin_async,
        ensure_room_member_fn=lambda code, uname, vid: ensure_room_membership_async(
            code, uname, verified_user_id=vid
        ),
        serialize_room_fn=serialize_room_async,
        broadcast_room_state_fn=_broadcast_room_state,
        room_manager=room_manager,
        tmdb_service=tmdb_service,
        provider_registry=movie_playback_registry,
        resolve_frontend_origin_fn=_resolve_frontend_origin,
        on_online_movie_changed_fn=_reset_online_movie_wait_state,
    )
)

app.include_router(build_netmirror_router())
