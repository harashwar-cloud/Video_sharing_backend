"""One-time Movbee Desktop session handoff tickets and live Server 2 (NetMirror) room sync helpers."""

from __future__ import annotations

import hashlib
import re
import secrets
import time
import urllib.parse
from datetime import timedelta
from typing import Any

from ..repositories.base import utc_now

DESKTOP_HANDOFF_TTL_SECONDS = 60
ROOM_HANDOFF_GRANT_TTL_SECONDS = 120
NETMIRROR_LIVE_ENTRY_URL = "https://netmirror.show/"
NETMIRROR_LIVE_ALLOWED_DOMAINS = (
    "netmirror.show",
    "netmirror.mov",
    "netmirror.fast",
    "netmirror.film",
    "netmirror.cc",
    "netmirror.gg",
    "netmirror.to",
    "netmirror.live",
)
_NETMIRROR_ROTATED_HOST_RE = re.compile(r"^([a-z0-9-]+\.)*netmirror\.[a-z0-9-]{2,16}$")

_ROOM_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{3,24}$")
_MEDIA_ID_RE = re.compile(r"^(?:tt\d{5,12}|\d{1,12})$", re.IGNORECASE)
_SAFE_QUERY_KEYS = frozenset({"mode", "server", "language"})


class DesktopHandoffError(ValueError):
    """Raised when a desktop handoff target route or URL is invalid."""


def _has_unsafe_url_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw) or any(
        ch in raw for ch in ("\\", " ")
    )


def sanitize_desktop_redirect_path(raw_path: str | None) -> str:
    """Validate and canonicalize an internal Movbee Server 2 target path for browser-to-desktop handoff."""
    candidate = (raw_path or "/movies?server=2").strip()
    if not candidate or len(candidate) > 512 or _has_unsafe_url_chars(candidate):
        raise DesktopHandoffError("Invalid desktop handoff route.")
    if candidate.startswith("//") or "@" in candidate or "#" in candidate:
        raise DesktopHandoffError("Desktop handoff route must be a relative Movbee app path.")

    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme or parsed.netloc:
        raise DesktopHandoffError("External origins are not permitted in desktop handoff routes.")

    pathname = parsed.path or "/movies"
    if not pathname.startswith("/"):
        raise DesktopHandoffError("Desktop handoff path must start with '/'.")

    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
    clean_params: dict[str, str] = {}
    for k, v in query_pairs:
        if k in _SAFE_QUERY_KEYS and len(v) <= 64 and not _has_unsafe_url_chars(v):
            clean_params[k] = v

    if pathname == "/movies":
        clean_params["server"] = "2"
        return f"/movies?{urllib.parse.urlencode(clean_params)}"

    watch_movie = re.fullmatch(r"/watch/movie/([^/]+)", pathname)
    if watch_movie:
        media_id = watch_movie.group(1)
        if not _MEDIA_ID_RE.fullmatch(media_id):
            raise DesktopHandoffError("Invalid movie identifier in desktop handoff route.")
        clean_params["server"] = "2"
        return f"/watch/movie/{media_id}?{urllib.parse.urlencode(clean_params)}"

    watch_tv = re.fullmatch(r"/watch/tv/([^/]+)/(\d{1,4})/(\d{1,4})", pathname)
    if watch_tv:
        media_id, season_str, episode_str = watch_tv.groups()
        if not _MEDIA_ID_RE.fullmatch(media_id):
            raise DesktopHandoffError("Invalid TV identifier in desktop handoff route.")
        clean_params["server"] = "2"
        return f"/watch/tv/{media_id}/{int(season_str)}/{int(episode_str)}?{urllib.parse.urlencode(clean_params)}"

    room_match = re.fullmatch(r"/room/([^/]+)", pathname)
    if room_match:
        room_code = room_match.group(1).strip().upper()
        if not _ROOM_CODE_RE.fullmatch(room_code):
            raise DesktopHandoffError("Invalid room code in desktop handoff route.")
        clean_params["mode"] = "movies"
        clean_params["server"] = "2"
        return f"/room/{room_code}?{urllib.parse.urlencode(clean_params)}"

    raise DesktopHandoffError("Unsupported target route for Movbee Desktop handoff.")


def extract_room_code_from_redirect_path(redirect_path: str) -> str | None:
    """Return normalized room code when redirect_path points inside a Watch Room."""
    parsed = urllib.parse.urlparse(redirect_path or "")
    match = re.fullmatch(r"/room/([A-Za-z0-9_-]{3,24})", parsed.path or "")
    return match.group(1).upper() if match else None


def hash_desktop_handoff_code(raw_code: str) -> str:
    """Hash one-time desktop handoff ticket before storing or querying in MongoDB."""
    return hashlib.sha256(raw_code.encode("utf-8")).hexdigest()


def is_allowed_live_netmirror_host(hostname: str) -> bool:
    host = hostname.strip(".").lower()
    if not host:
        return False
    if any(host == d or host.endswith(f".{d}") for d in NETMIRROR_LIVE_ALLOWED_DOMAINS):
        return True
    return bool(_NETMIRROR_ROTATED_HOST_RE.fullmatch(host))


def validate_live_netmirror_sync_url(raw_url: str | None) -> str:
    """Validate live Desktop Server 2 (NetMirror) room sync URLs strictly to HTTPS NetMirror hosts."""
    candidate = (raw_url or NETMIRROR_LIVE_ENTRY_URL).strip()
    if not candidate:
        return NETMIRROR_LIVE_ENTRY_URL
    if len(candidate) > 2048 or _has_unsafe_url_chars(candidate) or "\t" in candidate:
        raise DesktopHandoffError("Invalid NetMirror URL.")

    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme.lower() != "https":
        raise DesktopHandoffError("Only HTTPS NetMirror URLs are permitted.")
    if parsed.username is not None or parsed.password is not None:
        raise DesktopHandoffError("NetMirror URLs must not contain embedded credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise DesktopHandoffError("Invalid port in NetMirror URL.") from exc
    if port is not None and port != 443:
        raise DesktopHandoffError("Only standard HTTPS port 443 is permitted for NetMirror.")

    host = (parsed.hostname or "").strip(".").lower()
    if not is_allowed_live_netmirror_host(host):
        raise DesktopHandoffError("NetMirror room sync only accepts HTTPS NetMirror URLs.")

    path = parsed.path or "/"
    return urllib.parse.urlunparse(("https", host, path, parsed.params, parsed.query, ""))


def build_wait_members_summary(
    raw_members: dict[str, dict[str, Any]],
    connected_members: set[str],
) -> tuple[list[str], list[dict[str, Any]]]:
    """Summarize participant readiness and buffering status for synchronized room playback."""
    active_names = (
        [u for u in sorted(raw_members.keys()) if u in connected_members]
        if connected_members
        else sorted(raw_members.keys())
    )
    members_detail: list[dict[str, Any]] = []
    waiting_users: list[str] = []
    for uname in active_names:
        info = raw_members.get(uname) or {}
        is_ready = bool(info.get("ready", False))
        state_val = str(info.get("state") or ("ready" if is_ready else "loading"))
        if not is_ready:
            waiting_users.append(uname)
        members_detail.append(
            {
                "username": uname,
                "ready": is_ready,
                "state": state_val,
                "currentTime": float(info.get("currentTime") or 0.0),
            }
        )
    return waiting_users, members_detail


class DesktopHandoffRepository:
    """Short-lived single-use desktop handoff ticket persistence in MongoDB."""

    def __init__(self, db: Any):
        self.collection = db["desktop_handoffs"]

    async def create_ticket(
        self,
        *,
        user_id: str,
        username: str,
        redirect_path: str,
        verified_room_code: str | None = None,
        ttl_seconds: int = DESKTOP_HANDOFF_TTL_SECONDS,
    ) -> dict[str, Any]:
        now = utc_now()
        ttl = max(15, min(300, int(ttl_seconds)))
        expires_at = now + timedelta(seconds=ttl)
        raw_code = secrets.token_urlsafe(32)
        code_hash = hash_desktop_handoff_code(raw_code)

        await self.collection.insert_one(
            {
                "codeHash": code_hash,
                "userId": str(user_id),
                "username": str(username),
                "redirectPath": redirect_path,
                "verifiedRoomCode": verified_room_code,
                "createdAt": now,
                "expiresAt": expires_at,
            }
        )
        return {
            "code": raw_code,
            "redirectPath": redirect_path,
            "expiresInSeconds": ttl,
            "expiresAt": expires_at.isoformat(),
        }

    async def consume_ticket(self, raw_code: str) -> dict[str, Any] | None:
        clean_code = (raw_code or "").strip()
        if len(clean_code) < 16 or len(clean_code) > 256 or _has_unsafe_url_chars(clean_code):
            return None
        code_hash = hash_desktop_handoff_code(clean_code)
        now = utc_now()
        doc = await self.collection.find_one_and_delete(
            {
                "codeHash": code_hash,
                "expiresAt": {"$gt": now},
            }
        )
        if not doc:
            return None
        # Also remove stale expired records opportunistically if TTL monitor hasn't run yet.
        return doc
