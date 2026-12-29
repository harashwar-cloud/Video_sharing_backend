"""Asynchronous NetMirror metadata search client (Server 2) using verified suggest.php."""

from __future__ import annotations

import ipaddress
import os
import re
import threading
import time
import urllib.parse
from collections import OrderedDict, deque
from typing import Any, Awaitable, Callable

import httpx

DEFAULT_NETMIRROR_METADATA_BASE = "https://api2.imdb4.shop"
_CACHE_TTL_SECONDS = 300
_MAX_CACHE_ENTRIES = 512
_RATE_LIMIT_WINDOW_SECONDS = 60.0
_MAX_QUERY_LEN = 120
_YEAR_RE = re.compile(r"\b((?:19|20)\d{2})\b")


class NetMirrorMetadataError(Exception):
    """Sanitized upstream/validation exception safe for HTTP API responses."""

    def __init__(
        self,
        detail: str,
        *,
        status_code: int = 502,
        code: str = "netmirror_upstream_error",
        retry_after: int | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code
        self.code = code
        self.retry_after = retry_after


class _NetMirrorSearchCache:
    """Thread-safe bounded TTL cache for metadata search results."""

    def __init__(self, max_entries: int = _MAX_CACHE_ENTRIES) -> None:
        self._max_entries = max(32, int(max_entries))
        self._store: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str, *, now: float | None = None) -> Any | None:
        ts = time.monotonic() if now is None else now
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if ts >= expires_at:
                self._store.pop(key, None)
                return None
            self._store.move_to_end(key)
            return value

    def set(
        self,
        key: str,
        value: Any,
        ttl_seconds: int = _CACHE_TTL_SECONDS,
        *,
        now: float | None = None,
    ) -> None:
        ts = time.monotonic() if now is None else now
        with self._lock:
            self._store[key] = (ts + max(1, int(ttl_seconds)), value)
            self._store.move_to_end(key)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


class _NetMirrorRateLimiter:
    """Per-client sliding-window limiter protecting upstream metadata quota."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check_and_consume(
        self,
        key: str,
        limit_per_min: int,
        *,
        now: float | None = None,
    ) -> None:
        if limit_per_min <= 0:
            return
        ts = time.monotonic() if now is None else now
        cutoff = ts - _RATE_LIMIT_WINDOW_SECONDS
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit_per_min:
                retry_after = max(1, int(_RATE_LIMIT_WINDOW_SECONDS - (ts - q[0]))) if q else 10
                raise NetMirrorMetadataError(
                    "NetMirror search rate limit exceeded. Please pause briefly and try again.",
                    status_code=429,
                    code="netmirror_rate_limited",
                    retry_after=retry_after,
                )
            q.append(ts)
            if len(self._buckets) > 4096:
                stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
                for k in stale[:512]:
                    self._buckets.pop(k, None)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


_search_cache = _NetMirrorSearchCache()
_rate_limiter = _NetMirrorRateLimiter()


def clear_netmirror_search_state() -> None:
    """Reset in-memory search cache and rate-limit buckets (used by tests)."""
    _search_cache.clear()
    _rate_limiter.reset()


def resolve_netmirror_metadata_base(override_base: str | None = None) -> str:
    """Resolve and validate NETMIRROR_API_BASE without exposing credentials."""
    raw = (
        override_base
        if override_base is not None
        else (os.getenv("NETMIRROR_API_BASE") or DEFAULT_NETMIRROR_METADATA_BASE)
    )
    trimmed = raw.strip().rstrip("/")
    if not trimmed:
        raise NetMirrorMetadataError(
            "NetMirror metadata service base URL is not configured.",
            status_code=503,
            code="netmirror_unconfigured",
        )
    try:
        parsed = urllib.parse.urlparse(trimmed)
    except ValueError as exc:
        raise NetMirrorMetadataError(
            "NetMirror service configuration is invalid.",
            status_code=500,
            code="netmirror_bad_config",
        ) from exc

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip(".").lower()
    is_loopback = host in {"127.0.0.1", "localhost", "::1"}
    if not host or parsed.username is not None or parsed.password is not None:
        raise NetMirrorMetadataError(
            "NetMirror service configuration is invalid.",
            status_code=500,
            code="netmirror_bad_config",
        )
    if scheme == "http" and not is_loopback:
        raise NetMirrorMetadataError(
            "NetMirror metadata endpoint must use HTTPS.",
            status_code=500,
            code="netmirror_bad_config",
        )
    if scheme not in {"http", "https"}:
        raise NetMirrorMetadataError(
            "NetMirror metadata endpoint scheme is unsupported.",
            status_code=500,
            code="netmirror_bad_config",
        )
    if not is_loopback:
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
                raise NetMirrorMetadataError(
                    "NetMirror metadata endpoint host is restricted.",
                    status_code=500,
                    code="netmirror_bad_config",
                )
        except ValueError:
            if host.endswith(".local") or host.endswith(".internal"):
                raise NetMirrorMetadataError(
                    "NetMirror metadata endpoint host is restricted.",
                    status_code=500,
                    code="netmirror_bad_config",
                )
    # Strip trailing suggest.php if caller supplied full file path instead of origin
    clean_path = re.sub(r"/suggest\.php$", "", parsed.path, flags=re.IGNORECASE).rstrip("/")
    return f"{scheme}://{parsed.netloc}{clean_path}"


def normalize_search_query(raw_query: str | None) -> str:
    """Normalize whitespace and enforce safe query length bounds."""
    collapsed = " ".join((raw_query or "").split())
    return collapsed[:_MAX_QUERY_LEN].strip()


def _sanitize_image_url(raw_url: Any) -> str | None:
    if not isinstance(raw_url, str):
        return None
    trimmed = raw_url.strip()
    if not trimmed:
        return None
    try:
        parsed = urllib.parse.urlparse(trimmed)
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    return trimmed


def _extract_year(raw_release_date: Any) -> int | None:
    if isinstance(raw_release_date, bool):
        return None
    if isinstance(raw_release_date, int) and 1880 <= raw_release_date <= 2100:
        return raw_release_date
    if isinstance(raw_release_date, float) and raw_release_date.is_integer():
        yr = int(raw_release_date)
        return yr if 1880 <= yr <= 2100 else None
    if isinstance(raw_release_date, str):
        m = _YEAR_RE.search(raw_release_date.strip())
        if m:
            yr = int(m.group(1))
            if 1880 <= yr <= 2100:
                return yr
    return None


def _normalize_media_type(raw_media_type: Any, raw_type: Any) -> str:
    mt = str(raw_media_type or "").strip().lower()
    if mt in {"tv", "series", "tv_series", "show"}:
        return "tv"
    if mt in {"movie", "film", "feature"}:
        return "movie"
    rt = str(raw_type or "").strip().lower()
    if any(tok in rt for tok in ("series", "tv show", "minisode", "episode", "show")):
        return "tv"
    return "movie"


def normalize_suggest_item(item: Any) -> dict[str, Any] | None:
    """Normalize a raw api2.imdb4.shop/suggest.php object cleanly with null-safe fallbacks."""
    if not isinstance(item, dict):
        return None

    title = str(item.get("title") or "").strip()
    if not title:
        return None

    tmdb_id: int | None = None
    raw_id = item.get("id")
    if raw_id is not None and not isinstance(raw_id, bool):
        try:
            parsed_id = int(str(raw_id).strip())
            if parsed_id > 0:
                tmdb_id = parsed_id
        except ValueError:
            tmdb_id = None

    imdb_raw = str(item.get("imdb_id") or "").strip()
    imdb_id = imdb_raw if re.fullmatch(r"tt\d{4,12}", imdb_raw, re.IGNORECASE) else None

    if tmdb_id is None and imdb_id is None:
        return None

    media_type = _normalize_media_type(item.get("media_type"), item.get("type"))
    raw_type = str(item.get("type") or ("TV series" if media_type == "tv" else "feature")).strip()
    release_year = _extract_year(item.get("release_date"))

    rating: float | None = None
    raw_vote = item.get("vote_average")
    if raw_vote is not None and not isinstance(raw_vote, bool):
        try:
            parsed_rating = float(raw_vote)
            if 0.0 <= parsed_rating <= 10.0:
                rating = round(parsed_rating, 3)
        except (TypeError, ValueError):
            rating = None

    image_url = _sanitize_image_url(item.get("backdrop_path"))

    return {
        "id": tmdb_id,
        "imdb_id": imdb_id,
        "title": title,
        "media_type": media_type,
        "type": raw_type,
        "release_date": release_year,
        "vote_average": rating,
        "backdrop_path": image_url,
    }


async def search_netmirror_metadata(
    raw_query: str,
    *,
    limit: int = 12,
    media_type: str = "all",
    client_key: str = "anonymous",
    base_url: str | None = None,
    async_get_fn: Callable[[str, dict[str, Any]], Awaitable[httpx.Response]] | None = None,
) -> dict[str, Any]:
    """
    Query verified NetMirror suggest endpoint asynchronously with caching and rate limiting.
    Never exposes upstream internal exceptions or credentials.
    """
    clean_query = normalize_search_query(raw_query)
    mt_filter = (media_type or "all").strip().lower()
    if mt_filter not in {"all", "movie", "tv"}:
        mt_filter = "all"

    if not clean_query:
        return {
            "provider": "netmirror",
            "query": "",
            "mediaType": mt_filter,
            "count": 0,
            "cached": False,
            "results": [],
        }

    resolved_base = resolve_netmirror_metadata_base(base_url)
    clamped_limit = max(1, min(30, int(limit)))

    cache_key = f"{resolved_base}:{mt_filter}:{clamped_limit}:{clean_query.lower()}"
    cached_payload = _search_cache.get(cache_key)
    if cached_payload is not None:
        return {
            **cached_payload,
            "cached": True,
        }

    rate_limit = int((os.getenv("NETMIRROR_RATE_LIMIT_PER_MIN") or "60").strip() or "60")
    _rate_limiter.check_and_consume(client_key, rate_limit)

    upstream_url = f"{resolved_base}/suggest.php"
    params = {"q": clean_query, "p": clamped_limit}

    try:
        if async_get_fn is not None:
            response = await async_get_fn(upstream_url, params)
        else:
            timeout = httpx.Timeout(connect=4.0, read=6.0, write=4.0, pool=4.0)
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
                response = await client.get(
                    upstream_url,
                    params=params,
                    headers={
                        "User-Agent": "Mozilla/5.0 (compatible; MovbeeMetadata/1.0)",
                        "Accept": "application/json",
                    },
                )
    except NetMirrorMetadataError:
        raise
    except httpx.TimeoutException as exc:
        raise NetMirrorMetadataError(
            "NetMirror metadata service timed out. Please retry shortly.",
            status_code=504,
            code="netmirror_timeout",
        ) from exc
    except httpx.HTTPError as exc:
        raise NetMirrorMetadataError(
            "Unable to connect to NetMirror metadata service.",
            status_code=502,
            code="netmirror_connection_error",
        ) from exc

    if response.status_code == 429:
        raise NetMirrorMetadataError(
            "NetMirror metadata service is temporarily rate limited. Please retry shortly.",
            status_code=429,
            code="netmirror_upstream_rate_limited",
            retry_after=15,
        )
    if response.status_code >= 400:
        raise NetMirrorMetadataError(
            "NetMirror metadata service returned an error response.",
            status_code=502,
            code="netmirror_bad_status",
        )

    try:
        payload = response.json()
    except ValueError as exc:
        raise NetMirrorMetadataError(
            "NetMirror metadata service returned an unreadable response.",
            status_code=502,
            code="netmirror_invalid_json",
        ) from exc

    if not isinstance(payload, dict):
        raise NetMirrorMetadataError(
            "NetMirror metadata service returned an unexpected format.",
            status_code=502,
            code="netmirror_unexpected_payload",
        )

    raw_results = payload.get("results")
    if raw_results is None:
        raw_results = []
    if not isinstance(raw_results, list):
        raise NetMirrorMetadataError(
            "NetMirror metadata service returned malformed results.",
            status_code=502,
            code="netmirror_malformed_results",
        )

    normalized: list[dict[str, Any]] = []
    seen_keys: set[tuple[Any, ...]] = set()
    for entry in raw_results:
        item = normalize_suggest_item(entry)
        if item is None:
            continue
        if mt_filter != "all" and item["media_type"] != mt_filter:
            continue
        primary_id = item["id"] if item["id"] is not None else item["imdb_id"]
        dedupe_key = (
            (item["media_type"], f"id:{primary_id}")
            if primary_id is not None
            else (item["media_type"], item["title"].lower(), item["release_date"])
        )
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)
        normalized.append(item)

    result_doc = {
        "provider": "netmirror",
        "query": clean_query,
        "mediaType": mt_filter,
        "count": len(normalized),
        "cached": False,
        "results": normalized,
    }
    _search_cache.set(cache_key, result_doc, _CACHE_TTL_SECONDS)
    return result_doc
