import asyncio
import inspect
import logging
import os
import re
import tempfile
import time
from datetime import timezone
from pathlib import Path
from typing import Any, Optional

from bson.codec_options import CodecOptions
from fastapi import HTTPException
from pymongo import AsyncMongoClient
from pymongo.asynchronous.database import AsyncDatabase
# pyrefly: ignore [missing-import]
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from dotenv import load_dotenv

try:
    import certifi
except ImportError:  # pragma: no cover
    certifi = None  # type: ignore[assignment]

BASE_DIR = Path(__file__).resolve().parents[1]
load_dotenv(BASE_DIR / ".env")
load_dotenv()

logger = logging.getLogger("movbee.db")

def is_vercel_runtime() -> bool:
    return os.getenv("VERCEL", "").strip() == "1"


def is_render_runtime() -> bool:
    return os.getenv("RENDER", "").strip().lower() == "true"


def _default_sqlite_database_url() -> str:
    if is_vercel_runtime():
        tmp_root = "/tmp" if os.name != "nt" else tempfile.gettempdir().replace(os.sep, "/")
        return f"sqlite:///{tmp_root.rstrip('/')}/movbee_syncstream.db"
    return "sqlite:///./syncstream.db"


_raw_database_url = os.getenv("DATABASE_URL", "").strip()
if not _raw_database_url or (is_vercel_runtime() and _raw_database_url.startswith("sqlite:///./")):
    DATABASE_URL = _default_sqlite_database_url()
else:
    DATABASE_URL = _raw_database_url

# Render sometimes passes DATABASE_URL starting with postgres://, but SQLAlchemy requires postgresql://
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

connect_args = {}
if DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(
    DATABASE_URL, connect_args=connect_args
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------------------------------------------------
# MongoDB Async Connection Management (Stage 1 — Preserves SQLite Alongside)
# ---------------------------------------------------------------------------

_mongo_client: Optional[AsyncMongoClient] = None
_mongo_db: Optional[AsyncDatabase] = None
_mongo_last_error: Optional[str] = None
_mongo_connected: bool = False
_mongo_last_attempt_ts: float = 0.0
_mongo_lock_state: Optional[tuple[asyncio.AbstractEventLoop, asyncio.Lock]] = None
_MONGO_RECONNECT_COOLDOWN_SECONDS = 5.0
MONGO_CODEC_OPTIONS = CodecOptions(tz_aware=True, tzinfo=timezone.utc)


def _get_mongo_connect_lock() -> asyncio.Lock:
    global _mongo_lock_state
    loop = asyncio.get_running_loop()
    if _mongo_lock_state is None or _mongo_lock_state[0] is not loop:
        _mongo_lock_state = (loop, asyncio.Lock())
    return _mongo_lock_state[1]


def is_mongo_connected() -> bool:
    return bool(_mongo_connected and _mongo_db is not None)


def _env_int(name: str, default: int, *, min_value: int = 0) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(min_value, int(raw))
    except ValueError:
        return default


def _mongo_client_kwargs(uri: str) -> dict[str, Any]:
    vercel = is_vercel_runtime()
    render = is_render_runtime()
    default_pool_size = 10 if vercel else (25 if render else 50)
    kwargs: dict[str, Any] = {
        "serverSelectionTimeoutMS": _env_int(
            "MONGODB_SERVER_SELECTION_TIMEOUT_MS", 5000 if vercel else 10000, min_value=1000
        ),
        "connectTimeoutMS": _env_int(
            "MONGODB_CONNECT_TIMEOUT_MS", 5000 if vercel else 10000, min_value=1000
        ),
        "socketTimeoutMS": _env_int(
            "MONGODB_SOCKET_TIMEOUT_MS", 15000 if vercel else 20000, min_value=1000
        ),
        "maxPoolSize": _env_int("MONGODB_MAX_POOL_SIZE", default_pool_size, min_value=1),
        "minPoolSize": _env_int("MONGODB_MIN_POOL_SIZE", 0, min_value=0),
        "maxIdleTimeMS": _env_int(
            "MONGODB_MAX_IDLE_TIME_MS", 30000 if vercel else 60000, min_value=0
        ),
        "retryWrites": True,
        "retryReads": True,
        "appname": "MovbeeBackend",
    }
    lower_uri = uri.lower()
    uses_tls = (
        uri.startswith("mongodb+srv://")
        or "tls=true" in lower_uri
        or "ssl=true" in lower_uri
    )
    if uses_tls and certifi is not None:
        kwargs["tlsCAFile"] = certifi.where()
    return kwargs


def redact_mongo_secrets(text: str) -> str:
    """Strip any embedded MongoDB credentials before logging or returning status."""
    return re.sub(
        r"(mongodb(?:\+srv)?://)([^:@/\s]+):([^@/\s]+)@",
        r"\1<redacted>:<redacted>@",
        text,
        flags=re.IGNORECASE,
    )


def get_mongo_settings() -> tuple[str, str]:
    """Read MongoDB URI and target database name from environment / backend .env."""
    load_dotenv(BASE_DIR / ".env")
    uri = os.getenv("MONGODB_URI", "").strip()
    db_name = os.getenv("MONGODB_DATABASE", "syncstream").strip() or "syncstream"
    return uri, db_name


async def _connect_to_mongo_impl(*, max_attempts: int = 2) -> bool:
    """Initialize AsyncMongoClient and verify connectivity via startup ping."""
    global _mongo_client, _mongo_db, _mongo_last_error, _mongo_connected, _mongo_last_attempt_ts

    await close_mongo_connection()

    uri, db_name = get_mongo_settings()
    _mongo_last_attempt_ts = time.monotonic()
    if not uri:
        _mongo_last_error = "MONGODB_URI is not configured"
        _mongo_connected = False
        logger.warning("MongoDB connection skipped: MONGODB_URI is not configured.")
        return False

    if not (uri.startswith("mongodb://") or uri.startswith("mongodb+srv://")):
        _mongo_last_error = "Invalid MONGODB_URI scheme"
        _mongo_connected = False
        logger.warning("MongoDB connection skipped: invalid URI scheme.")
        return False

    attempts = max(1, int(max_attempts))
    for attempt in range(1, attempts + 1):
        client: Optional[AsyncMongoClient] = None
        _mongo_last_attempt_ts = time.monotonic()
        try:
            client = AsyncMongoClient(uri, **_mongo_client_kwargs(uri))
            ping_res = await client.admin.command("ping")
            if ping_res.get("ok") != 1:
                raise RuntimeError("MongoDB ping returned non-ok status")
            _mongo_client = client
            _mongo_db = client.get_database(db_name, codec_options=MONGO_CODEC_OPTIONS)
            _mongo_last_error = None
            _mongo_connected = True
            logger.info("MongoDB connection established (database='%s').", db_name)
            return True
        except Exception as exc:
            _mongo_last_error = redact_mongo_secrets(str(exc))
            _mongo_connected = False
            _mongo_client = None
            _mongo_db = None
            if client is not None:
                try:
                    res = client.close()
                    if inspect.isawaitable(res):
                        await res
                except Exception:
                    pass
            if attempt < attempts:
                logger.warning(
                    "MongoDB ping attempt %d/%d failed (%s); retrying...",
                    attempt,
                    attempts,
                    _mongo_last_error,
                )
                await asyncio.sleep(1.0)
            else:
                logger.warning("MongoDB startup ping failed: %s", _mongo_last_error)
    return False


async def connect_to_mongo() -> bool:
    """Zero-arg MongoDB connect helper compatible with FastAPI lifespan and test monkeypatching."""
    attempts = 1 if is_vercel_runtime() else 2
    return await _connect_to_mongo_impl(max_attempts=attempts)


_ORIG_CONNECT_FN = connect_to_mongo


async def ensure_mongo_connected(force: bool = False) -> bool:
    """Lazily recover MongoDB connectivity if initial startup ping suffered a transient failure."""
    if is_mongo_connected():
        return True
    uri, _ = get_mongo_settings()
    if not uri:
        return False
    now = time.monotonic()
    if not force and _mongo_last_attempt_ts > 0.0 and (now - _mongo_last_attempt_ts) < _MONGO_RECONNECT_COOLDOWN_SECONDS:
        return False

    async with _get_mongo_connect_lock():
        if is_mongo_connected():
            return True
        now_locked = time.monotonic()
        if (
            not force
            and _mongo_last_attempt_ts > 0.0
            and (now_locked - _mongo_last_attempt_ts) < _MONGO_RECONNECT_COOLDOWN_SECONDS
        ):
            return False
        if connect_to_mongo is _ORIG_CONNECT_FN:
            return await _connect_to_mongo_impl(max_attempts=1)
        return await connect_to_mongo()


async def close_mongo_connection() -> None:
    """Close AsyncMongoClient cleanly on FastAPI shutdown."""
    global _mongo_client, _mongo_db, _mongo_connected
    client = _mongo_client
    _mongo_client = None
    _mongo_db = None
    _mongo_connected = False
    if client is not None:
        try:
            res = client.close()
            if inspect.isawaitable(res):
                await res
            logger.info("MongoDB connection closed.")
        except Exception as exc:
            logger.warning("Error closing MongoDB client: %s", redact_mongo_secrets(str(exc)))


def get_mongo_database() -> AsyncDatabase:
    """FastAPI dependency returning the initialized MongoDB database handle."""
    if _mongo_db is None or not _mongo_connected:
        raise HTTPException(
            status_code=503,
            detail="MongoDB database connection is not available.",
        )
    return _mongo_db


async def check_mongo_health() -> dict[str, Any]:
    """Execute a live MongoDB ping and return non-sensitive health metadata."""
    global _mongo_connected, _mongo_last_error
    uri, db_name = get_mongo_settings()
    configured = bool(uri)
    if configured and not is_mongo_connected():
        await ensure_mongo_connected()
    if not configured or _mongo_client is None or _mongo_db is None:
        return {
            "status": "unavailable",
            "configured": configured,
            "connected": False,
            "database": db_name,
            "pingOk": False,
            "latencyMs": None,
            "error": _mongo_last_error or ("MONGODB_URI not configured" if not configured else "MongoDB client not initialized"),
        }

    t0 = time.perf_counter()
    try:
        ping_res = await _mongo_client.admin.command("ping")
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ping_ok = ping_res.get("ok") == 1
        _mongo_connected = bool(ping_ok)
        if ping_ok:
            _mongo_last_error = None
        return {
            "status": "ok" if ping_ok else "unavailable",
            "configured": True,
            "connected": bool(ping_ok),
            "database": db_name,
            "pingOk": bool(ping_ok),
            "latencyMs": latency_ms,
            "error": None if ping_ok else "MongoDB ping returned non-ok status",
        }
    except Exception as exc:
        _mongo_connected = False
        _mongo_last_error = redact_mongo_secrets(str(exc))
        return {
            "status": "unavailable",
            "configured": True,
            "connected": False,
            "database": db_name,
            "pingOk": False,
            "latencyMs": round((time.perf_counter() - t0) * 1000.0, 2),
            "error": _mongo_last_error,
        }
