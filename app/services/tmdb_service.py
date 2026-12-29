"""Server-side TMDB metadata proxy with validation, TTL caching, rate limiting, and mandatory attribution."""

from __future__ import annotations

import logging
import os
import re
import threading
import time
import urllib.parse
from collections import OrderedDict, deque
from typing import Any, Callable
import requests as http_requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger("movbee.tmdb")

TMDB_API_BASE_URL = "https://api.themoviedb.org/3"
TMDB_FALLBACK_API_BASE_URL = "https://api.tmdb.org/3"
TMDB_IMAGE_BASE_URL = "https://image.tmdb.org/t/p/"
TMDB_ATTRIBUTION_TEXT = "This product uses the TMDB API but is not endorsed or certified by TMDB."
JUSTWATCH_ATTRIBUTION_TEXT = "Streaming, rental, and purchase availability data provided by JustWatch via TMDB."

# TMDB terms strictly prohibit caching responses beyond 6 months; cap runtime TTL to <= 30 days.
_MAX_CACHE_TTL_SECONDS = 30 * 86400
_SAFE_IMAGE_PATH_RE = re.compile(r"^/[A-Za-z0-9_.-]+\.(?:jpg|jpeg|png|webp)$", re.IGNORECASE)
_SAFE_VIDEO_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{6,32}$")
_LANGUAGE_RE = re.compile(r"^[a-z]{2}(?:-[A-Z]{2})?$")
_REGION_RE = re.compile(r"^[A-Z]{2}$")


class TmdbServiceError(Exception):
    """Sanitized TMDB proxy error that never leaks upstream API credentials."""

    def __init__(
        self,
        detail: str,
        *,
        status_code: int = 502,
        code: str = "tmdb_error",
        retry_after: int | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = int(status_code)
        self.code = code
        self.retry_after = retry_after


def _bounded_ttl(env_name: str, default_seconds: int) -> int:
    raw = (os.getenv(env_name) or "").strip()
    if not raw:
        return default_seconds
    try:
        parsed = int(raw)
        return max(30, min(_MAX_CACHE_TTL_SECONDS, parsed))
    except ValueError:
        return default_seconds


def sanitize_tmdb_image_path(raw_path: Any) -> str | None:
    if not isinstance(raw_path, str):
        return None
    clean = raw_path.strip()
    if _SAFE_IMAGE_PATH_RE.fullmatch(clean):
        return clean
    return None


def validate_tmdb_id(raw_id: Any, *, field_name: str = "tmdbId") -> int:
    try:
        if isinstance(raw_id, bool):
            raise ValueError("bool")
        val = int(raw_id)
    except (TypeError, ValueError) as exc:
        raise TmdbServiceError(
            f"Invalid {field_name}: must be a positive integer.",
            status_code=400,
            code="invalid_tmdb_id",
        ) from exc
    if val < 1 or val > 999_999_999:
        raise TmdbServiceError(
            f"Invalid {field_name}: out of allowed range.",
            status_code=400,
            code="invalid_tmdb_id",
        )
    return val


def validate_page(raw_page: Any) -> int:
    try:
        if isinstance(raw_page, bool):
            raise ValueError("bool")
        val = int(raw_page)
    except (TypeError, ValueError) as exc:
        raise TmdbServiceError("Page must be a positive integer.", status_code=400, code="invalid_page") from exc
    if val < 1 or val > 500:
        raise TmdbServiceError("Page must be between 1 and 500.", status_code=400, code="invalid_page")
    return val


class TmdbTtlCache:
    """Thread-safe bounded in-memory LRU cache honoring TMDB caching limits."""

    def __init__(self, max_entries: int = 1024) -> None:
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

    def set(self, key: str, value: Any, ttl_seconds: int, *, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        capped_ttl = max(1, min(_MAX_CACHE_TTL_SECONDS, int(ttl_seconds)))
        with self._lock:
            self._store[key] = (ts + capped_ttl, value)
            self._store.move_to_end(key)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


class _PerUserRateLimiter:
    """Sliding-window rate limiter protecting upstream TMDB quota."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check_and_consume(self, key: str, limit_per_min: int, *, now: float | None = None) -> None:
        if limit_per_min <= 0:
            return
        ts = time.monotonic() if now is None else now
        cutoff = ts - 60.0
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit_per_min:
                retry_after = max(1, int(60.0 - (ts - q[0]))) if q else 10
                raise TmdbServiceError(
                    "Catalog request rate limit exceeded. Please pause briefly and try again.",
                    status_code=429,
                    code="client_rate_limited",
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


def normalize_media_card(item: dict[str, Any], *, media_type_override: str | None = None) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    raw_type = media_type_override or str(item.get("media_type") or "").strip().lower()
    if raw_type not in ("movie", "tv"):
        if "first_air_date" in item or "name" in item:
            raw_type = "tv"
        elif "release_date" in item or "title" in item:
            raw_type = "movie"
        else:
            return None

    try:
        tmdb_id = int(item.get("id"))
    except (TypeError, ValueError):
        return None
    if tmdb_id < 1:
        return None

    title = str(item.get("title") or item.get("name") or "").strip()
    if not title:
        return None
    original_title = str(item.get("original_title") or item.get("original_name") or title).strip()
    release_date = str(item.get("release_date") or item.get("first_air_date") or "").strip() or None
    release_year = release_date[:4] if release_date and len(release_date) >= 4 and release_date[:4].isdigit() else None

    raw_genres = item.get("genre_ids")
    genre_ids: list[int] = []
    if isinstance(raw_genres, list):
        for gid in raw_genres:
            if isinstance(gid, int) and not isinstance(gid, bool) and gid > 0:
                genre_ids.append(gid)

    raw_vote = item.get("vote_average")
    vote_avg = round(float(raw_vote), 1) if isinstance(raw_vote, (int, float)) else None
    vote_cnt = int(item.get("vote_count") or 0) if isinstance(item.get("vote_count"), int) else 0

    return {
        "tmdbId": tmdb_id,
        "mediaType": raw_type,
        "title": title[:200],
        "originalTitle": original_title[:200],
        "overview": str(item.get("overview") or "").strip()[:1200],
        "posterPath": sanitize_tmdb_image_path(item.get("poster_path")),
        "backdropPath": sanitize_tmdb_image_path(item.get("backdrop_path")),
        "releaseDate": release_date,
        "releaseYear": release_year,
        "voteAverage": vote_avg,
        "voteCount": vote_cnt,
        "genreIds": genre_ids,
        "popularity": round(float(item.get("popularity") or 0.0), 2),
        "adult": bool(item.get("adult", False)),
    }


def normalize_paginated_cards(
    raw: dict[str, Any],
    *,
    media_type_override: str | None = None,
) -> dict[str, Any]:
    results_raw = raw.get("results") if isinstance(raw, dict) else []
    cards: list[dict[str, Any]] = []
    if isinstance(results_raw, list):
        for entry in results_raw:
            card = normalize_media_card(entry, media_type_override=media_type_override)
            if card is not None:
                cards.append(card)
    page = max(1, int(raw.get("page") or 1)) if isinstance(raw, dict) else 1
    total_pages = min(500, max(1, int(raw.get("total_pages") or 1))) if isinstance(raw, dict) else 1
    total_results = max(len(cards), int(raw.get("total_results") or len(cards))) if isinstance(raw, dict) else len(cards)
    return {
        "page": page,
        "totalPages": total_pages,
        "totalResults": total_results,
        "hasMore": page < total_pages,
        "results": cards,
    }


def _normalize_genres_list(raw_list: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw_list, list):
        return out
    for g in raw_list:
        if isinstance(g, dict) and isinstance(g.get("id"), int) and g.get("name"):
            out.append({"id": int(g["id"]), "name": str(g["name"]).strip()[:80]})
    return out


def _normalize_cast_list(credits_obj: Any, *, limit: int = 15) -> list[dict[str, Any]]:
    if not isinstance(credits_obj, dict):
        return []
    cast_raw = credits_obj.get("cast")
    if not isinstance(cast_raw, list):
        return []
    out: list[dict[str, Any]] = []
    for member in cast_raw[:limit]:
        if not isinstance(member, dict):
            continue
        name = str(member.get("name") or "").strip()
        if not name:
            continue
        out.append(
            {
                "id": int(member.get("id") or 0),
                "name": name[:120],
                "character": str(member.get("character") or "").strip()[:120] or None,
                "profilePath": sanitize_tmdb_image_path(member.get("profile_path")),
            }
        )
    return out


def normalize_tmdb_videos(videos_obj: Any) -> list[dict[str, Any]]:
    if not isinstance(videos_obj, dict):
        return []
    results = videos_obj.get("results")
    if not isinstance(results, list):
        return []
    out: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        site = str(item.get("site") or "").strip()
        key = str(item.get("key") or "").strip()
        if not site or not _SAFE_VIDEO_KEY_RE.fullmatch(key):
            continue
        out.append(
            {
                "id": str(item.get("id") or key)[:64],
                "name": str(item.get("name") or "Video").strip()[:160],
                "key": key,
                "site": site,
                "type": str(item.get("type") or "Trailer").strip()[:40],
                "official": bool(item.get("official", False)),
                "size": int(item.get("size") or 0) if isinstance(item.get("size"), int) else 0,
            }
        )
    # Prioritize official Studio Trailers on YouTube
    out.sort(
        key=lambda v: (
            0 if v["site"].lower() == "youtube" else 1,
            0 if v["official"] else 1,
            0 if v["type"] == "Trailer" else (1 if v["type"] == "Teaser" else 2),
        )
    )
    return out


def normalize_watch_providers(raw_wp: Any, *, region: str = "US") -> dict[str, Any]:
    results = (raw_wp or {}).get("results") if isinstance(raw_wp, dict) else None
    if not isinstance(results, dict):
        return {
            "region": region,
            "link": None,
            "attribution": JUSTWATCH_ATTRIBUTION_TEXT,
            "flatrate": [],
            "rent": [],
            "buy": [],
            "free": [],
        }
    reg_data = results.get(region) or results.get("US")
    used_region = region if region in results else ("US" if "US" in results else region)
    if not isinstance(reg_data, dict):
        return {
            "region": used_region,
            "link": None,
            "attribution": JUSTWATCH_ATTRIBUTION_TEXT,
            "flatrate": [],
            "rent": [],
            "buy": [],
            "free": [],
        }

    def _map_items(bucket: Any) -> list[dict[str, Any]]:
        mapped: list[dict[str, Any]] = []
        if not isinstance(bucket, list):
            return mapped
        for row in bucket:
            if not isinstance(row, dict) or not row.get("provider_name"):
                continue
            mapped.append(
                {
                    "providerId": int(row.get("provider_id") or 0),
                    "providerName": str(row["provider_name"]).strip()[:80],
                    "logoPath": sanitize_tmdb_image_path(row.get("logo_path")),
                    "displayPriority": int(row.get("display_priority") or 999),
                }
            )
        return mapped

    raw_link = reg_data.get("link")
    safe_link: str | None = None
    if isinstance(raw_link, str) and raw_link.startswith("https://www.themoviedb.org/"):
        safe_link = raw_link[:512]

    return {
        "region": used_region,
        "link": safe_link,
        "attribution": JUSTWATCH_ATTRIBUTION_TEXT,
        "flatrate": _map_items(reg_data.get("flatrate")),
        "rent": _map_items(reg_data.get("rent")),
        "buy": _map_items(reg_data.get("buy")),
        "free": _map_items(reg_data.get("free")),
    }


def normalize_movie_details(raw: dict[str, Any], *, region: str = "US") -> dict[str, Any]:
    card = normalize_media_card(raw, media_type_override="movie")
    if card is None:
        raise TmdbServiceError("Invalid movie payload from TMDB.", status_code=502, code="invalid_tmdb_payload")

    similar_raw = raw.get("similar") if isinstance(raw.get("similar"), dict) else {}
    similar_cards = normalize_paginated_cards(similar_raw, media_type_override="movie")["results"][:16]

    return {
        **card,
        "tagline": str(raw.get("tagline") or "").strip()[:240] or None,
        "runtime": int(raw["runtime"]) if isinstance(raw.get("runtime"), int) and raw["runtime"] > 0 else None,
        "status": str(raw.get("status") or "").strip()[:60] or None,
        "genres": _normalize_genres_list(raw.get("genres")),
        "cast": _normalize_cast_list(raw.get("credits")),
        "videos": normalize_tmdb_videos(raw.get("videos")),
        "similar": similar_cards,
        "watchProviders": normalize_watch_providers(raw.get("watch/providers"), region=region),
        "attribution": TMDB_ATTRIBUTION_TEXT,
    }


def normalize_tv_details(raw: dict[str, Any], *, region: str = "US") -> dict[str, Any]:
    card = normalize_media_card(raw, media_type_override="tv")
    if card is None:
        raise TmdbServiceError("Invalid TV series payload from TMDB.", status_code=502, code="invalid_tmdb_payload")

    seasons_out: list[dict[str, Any]] = []
    if isinstance(raw.get("seasons"), list):
        for s in raw["seasons"]:
            if not isinstance(s, dict):
                continue
            s_num = s.get("season_number")
            if not isinstance(s_num, int) or isinstance(s_num, bool) or s_num < 0:
                continue
            seasons_out.append(
                {
                    "id": int(s.get("id") or s_num),
                    "seasonNumber": s_num,
                    "name": str(s.get("name") or f"Season {s_num}").strip()[:120],
                    "overview": str(s.get("overview") or "").strip()[:800],
                    "episodeCount": int(s.get("episode_count") or 0),
                    "airDate": str(s.get("air_date") or "").strip() or None,
                    "posterPath": sanitize_tmdb_image_path(s.get("poster_path")),
                }
            )
    seasons_out.sort(key=lambda item: (item["seasonNumber"] == 0, item["seasonNumber"]))

    ep_rt_raw = raw.get("episode_run_time")
    ep_runtime: int | None = None
    if isinstance(ep_rt_raw, list) and ep_rt_raw and isinstance(ep_rt_raw[0], int) and ep_rt_raw[0] > 0:
        ep_runtime = int(ep_rt_raw[0])

    similar_raw = raw.get("similar") if isinstance(raw.get("similar"), dict) else {}
    similar_cards = normalize_paginated_cards(similar_raw, media_type_override="tv")["results"][:16]

    return {
        **card,
        "tagline": str(raw.get("tagline") or "").strip()[:240] or None,
        "runtime": ep_runtime,
        "numberOfSeasons": int(raw.get("number_of_seasons") or len(seasons_out)),
        "numberOfEpisodes": int(raw.get("number_of_episodes") or 0),
        "status": str(raw.get("status") or "").strip()[:60] or None,
        "genres": _normalize_genres_list(raw.get("genres")),
        "seasons": seasons_out,
        "cast": _normalize_cast_list(raw.get("credits")),
        "videos": normalize_tmdb_videos(raw.get("videos")),
        "similar": similar_cards,
        "watchProviders": normalize_watch_providers(raw.get("watch/providers"), region=region),
        "attribution": TMDB_ATTRIBUTION_TEXT,
    }


def normalize_tv_season(raw: dict[str, Any], *, tmdb_id: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise TmdbServiceError("Invalid season payload from TMDB.", status_code=502, code="invalid_tmdb_payload")
    season_num = raw.get("season_number")
    if not isinstance(season_num, int) or season_num < 0:
        raise TmdbServiceError("Season number missing from TMDB response.", status_code=502, code="invalid_tmdb_payload")

    episodes_out: list[dict[str, Any]] = []
    if isinstance(raw.get("episodes"), list):
        for ep in raw["episodes"]:
            if not isinstance(ep, dict):
                continue
            ep_num = ep.get("episode_number")
            if not isinstance(ep_num, int) or ep_num < 1:
                continue
            raw_vote = ep.get("vote_average")
            episodes_out.append(
                {
                    "id": int(ep.get("id") or ep_num),
                    "episodeNumber": ep_num,
                    "seasonNumber": int(ep.get("season_number") if isinstance(ep.get("season_number"), int) else season_num),
                    "name": str(ep.get("name") or f"Episode {ep_num}").strip()[:180],
                    "overview": str(ep.get("overview") or "").strip()[:1000],
                    "airDate": str(ep.get("air_date") or "").strip() or None,
                    "runtime": int(ep["runtime"]) if isinstance(ep.get("runtime"), int) and ep["runtime"] > 0 else None,
                    "stillPath": sanitize_tmdb_image_path(ep.get("still_path")),
                    "voteAverage": round(float(raw_vote), 1) if isinstance(raw_vote, (int, float)) else None,
                }
            )
    return {
        "tmdbId": tmdb_id,
        "seasonNumber": season_num,
        "name": str(raw.get("name") or f"Season {season_num}").strip()[:140],
        "overview": str(raw.get("overview") or "").strip()[:1000],
        "airDate": str(raw.get("air_date") or "").strip() or None,
        "posterPath": sanitize_tmdb_image_path(raw.get("poster_path")),
        "episodes": episodes_out,
        "attribution": TMDB_ATTRIBUTION_TEXT,
    }


class TmdbService:
    """Reusable server-side TMDB API v3 proxy with caching, validation, and rate limiting."""

    def __init__(
        self,
        *,
        http_get_fn: Callable[..., Any] | None = None,
        cache: TmdbTtlCache | None = None,
    ) -> None:
        self._thread_local = threading.local()
        self._http_get = http_get_fn or self._default_session_get
        self._cache = cache or TmdbTtlCache()
        self._rate_limiter = _PerUserRateLimiter()
        self._base_lock = threading.Lock()
        self._preferred_base: str | None = None
        self._preferred_until: float = 0.0

    def _get_thread_session(self, *, reset: bool = False) -> http_requests.Session:
        sess = getattr(self._thread_local, "session", None)
        if reset and sess is not None:
            try:
                sess.close()
            except Exception:
                pass
            sess = None
        if sess is None:
            sess = http_requests.Session()
            retry_cfg = Retry(
                total=2,
                connect=0,
                read=2,
                backoff_factor=0.2,
                allowed_methods=["GET"],
                status_forcelist=[502, 503, 504],
                raise_on_status=False,
            )
            adapter = HTTPAdapter(pool_connections=8, pool_maxsize=16, max_retries=retry_cfg)
            sess.mount("https://", adapter)
            self._thread_local.session = sess
        return sess

    def _default_session_get(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | tuple[float, float] = (2.5, 5.5),
    ) -> Any:
        effective_timeout: float | tuple[float, float] = (
            (2.5, timeout) if isinstance(timeout, (int, float)) else timeout
        )
        last_exc: Exception | None = None
        for attempt in range(2):
            sess = self._get_thread_session(reset=(attempt > 0))
            try:
                return sess.get(url, params=params, headers=headers, timeout=effective_timeout)
            except http_requests.exceptions.ConnectTimeout:
                # Immediately propagate TCP/DNS block so alternate TMDB host is attempted without stalling
                raise
            except (http_requests.exceptions.SSLError, http_requests.exceptions.ConnectionError) as exc:
                last_exc = exc
                msg = str(exc).lower()
                if "timed out" in msg or "timeout" in msg or "refused" in msg:
                    raise
                if attempt < 1:
                    time.sleep(0.12)
                    continue
                raise
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("TMDB request failed unexpectedly")

    def _candidate_base_urls(self) -> list[str]:
        configured = (os.getenv("TMDB_API_BASE_URL") or "").strip().rstrip("/")
        candidates: list[str] = []
        for cand in (configured, TMDB_API_BASE_URL, TMDB_FALLBACK_API_BASE_URL):
            if not cand:
                continue
            try:
                parsed = urllib.parse.urlparse(cand)
            except ValueError:
                continue
            if parsed.scheme.lower() != "https" or not parsed.netloc:
                continue
            if cand not in candidates:
                candidates.append(cand)
        now = time.monotonic()
        with self._base_lock:
            if self._preferred_base and now < self._preferred_until and self._preferred_base in candidates:
                candidates = [self._preferred_base] + [c for c in candidates if c != self._preferred_base]
        return candidates or [TMDB_API_BASE_URL, TMDB_FALLBACK_API_BASE_URL]

    @staticmethod
    def _credentials() -> tuple[str, str]:
        read_token = (os.getenv("TMDB_READ_ACCESS_TOKEN") or "").strip()
        api_key = (os.getenv("TMDB_API_KEY") or "").strip()
        return read_token, api_key

    @classmethod
    def is_configured(cls) -> bool:
        read_token, api_key = cls._credentials()
        return bool(read_token or api_key)

    @staticmethod
    def default_language(raw_lang: str | None = None) -> str:
        candidate = (raw_lang or os.getenv("TMDB_LANGUAGE") or "en-US").strip()
        return candidate if _LANGUAGE_RE.fullmatch(candidate) else "en-US"

    @staticmethod
    def default_region(raw_region: str | None = None) -> str:
        candidate = (raw_region or os.getenv("TMDB_REGION") or "US").strip().upper()
        return candidate if _REGION_RE.fullmatch(candidate) else "US"

    @staticmethod
    def _list_ttl() -> int:
        return _bounded_ttl("TMDB_CACHE_TTL_SECONDS", 900)

    @staticmethod
    def _details_ttl() -> int:
        return _bounded_ttl("TMDB_DETAILS_CACHE_TTL_SECONDS", 3600)

    @staticmethod
    def _rate_limit_per_min() -> int:
        raw = (os.getenv("ONLINE_MOVIES_RATE_LIMIT_PER_MIN") or "60").strip()
        try:
            return max(1, min(600, int(raw)))
        except ValueError:
            return 60

    def clear_cache(self) -> None:
        self._cache.clear()
        self._rate_limiter.reset()

    def _request_json(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        cache_key: str | None = None,
        ttl_seconds: int = 900,
        user_key: str = "anon",
    ) -> dict[str, Any]:
        if cache_key:
            cached = self._cache.get(cache_key)
            if cached is not None:
                return cached

        read_token, api_key = self._credentials()
        if not read_token and not api_key:
            raise TmdbServiceError(
                "Online Movies catalog is not configured on this server (TMDB credentials not set).",
                status_code=503,
                code="tmdb_not_configured",
            )

        self._rate_limiter.check_and_consume(user_key, self._rate_limit_per_min())

        clean_params: dict[str, Any] = {k: v for k, v in (params or {}).items() if v is not None}
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "Movbee-OnlineMovies/1.0",
        }
        if read_token:
            headers["Authorization"] = f"Bearer {read_token}"
        else:
            clean_params["api_key"] = api_key

        base_urls = self._candidate_base_urls()
        resp = None
        last_timeout: Exception | None = None
        last_conn_exc: Exception | None = None

        for idx, base_url in enumerate(base_urls):
            url = f"{base_url}{path}"
            try:
                resp = self._http_get(
                    url,
                    params=clean_params,
                    headers=headers,
                    timeout=5.5,
                )
                with self._base_lock:
                    if idx > 0 or self._preferred_base == base_url:
                        self._preferred_base = base_url
                        self._preferred_until = time.monotonic() + 900.0
                break
            except http_requests.Timeout as exc:
                last_timeout = exc
                logger.warning("TMDB request timed out via %s on %s; checking fallback host", base_url, path)
                continue
            except Exception as exc:
                last_conn_exc = exc
                logger.warning("TMDB network failure via %s on %s: %s", base_url, path, type(exc).__name__)
                continue

        if resp is None:
            if last_timeout is not None and last_conn_exc is None:
                raise TmdbServiceError(
                    "TMDB catalog request timed out. Please retry.",
                    status_code=504,
                    code="tmdb_timeout",
                ) from last_timeout
            raise TmdbServiceError(
                "Unable to reach TMDB catalog service right now.",
                status_code=502,
                code="tmdb_unreachable",
            ) from (last_conn_exc or last_timeout)

        status = int(getattr(resp, "status_code", 0) or 0)
        if status in (401, 403):
            logger.error("TMDB upstream rejected configured credentials with HTTP %s on %s", status, path)
            raise TmdbServiceError(
                "TMDB API credentials expired or invalid. Contact the server administrator.",
                status_code=503,
                code="tmdb_auth_expired",
            )
        if status == 404:
            raise TmdbServiceError(
                "Requested title or season was not found on TMDB.",
                status_code=404,
                code="tmdb_not_found",
            )
        if status == 429:
            retry_hdr = getattr(resp, "headers", {}).get("Retry-After")
            try:
                retry_sec = max(1, min(120, int(retry_hdr))) if retry_hdr else 10
            except ValueError:
                retry_sec = 10
            raise TmdbServiceError(
                "TMDB catalog rate limit reached. Please wait a moment.",
                status_code=429,
                code="tmdb_rate_limited",
                retry_after=retry_sec,
            )
        if status >= 400 or status == 0:
            raise TmdbServiceError(
                f"TMDB catalog service returned HTTP {status or 'error'}.",
                status_code=502,
                code="tmdb_upstream_error",
            )

        try:
            payload = resp.json()
        except Exception as exc:
            raise TmdbServiceError(
                "Received invalid response from TMDB catalog service.",
                status_code=502,
                code="tmdb_invalid_json",
            ) from exc

        if not isinstance(payload, dict):
            raise TmdbServiceError(
                "Unexpected TMDB catalog payload shape.",
                status_code=502,
                code="tmdb_invalid_json",
            )

        if cache_key:
            self._cache.set(cache_key, payload, ttl_seconds)
        return payload

    def get_config(self) -> dict[str, Any]:
        return {
            "tmdbConfigured": self.is_configured(),
            "imageBaseUrl": TMDB_IMAGE_BASE_URL,
            "posterSizes": ["w185", "w342", "w500", "w780"],
            "backdropSizes": ["w780", "w1280", "original"],
            "profileSizes": ["w185", "h632"],
            "defaultLanguage": self.default_language(),
            "defaultRegion": self.default_region(),
            "attributionText": TMDB_ATTRIBUTION_TEXT,
            "justWatchAttributionText": JUSTWATCH_ATTRIBUTION_TEXT,
            "metadataOnlyDisclaimer": (
                "TMDB provides movie/TV metadata and Watch Provider listings only. "
                "Playback requires a verified authorized provider or official trailer."
            ),
        }

    def get_genres(self, user_key: str, *, language: str | None = None) -> dict[str, Any]:
        lang = self.default_language(language)
        movie_raw = self._request_json(
            "/genre/movie/list",
            params={"language": lang},
            cache_key=f"genres:movie:{lang}",
            ttl_seconds=self._details_ttl(),
            user_key=user_key,
        )
        tv_raw = self._request_json(
            "/genre/tv/list",
            params={"language": lang},
            cache_key=f"genres:tv:{lang}",
            ttl_seconds=self._details_ttl(),
            user_key=user_key,
        )
        movie_genres = _normalize_genres_list(movie_raw.get("genres"))
        tv_genres = _normalize_genres_list(tv_raw.get("genres"))
        merged: dict[int, dict[str, Any]] = {}
        for g in [*movie_genres, *tv_genres]:
            merged.setdefault(g["id"], g)
        return {
            "movie": movie_genres,
            "tv": tv_genres,
            "all": sorted(merged.values(), key=lambda x: x["name"]),
        }

    def get_home_feed(
        self,
        user_key: str,
        *,
        language: str | None = None,
        region: str | None = None,
    ) -> dict[str, Any]:
        lang = self.default_language(language)
        reg = self.default_region(region)
        ttl = self._list_ttl()
        trending_raw = self._request_json(
            "/trending/all/day",
            params={"language": lang, "page": 1},
            cache_key=f"trending:all:{lang}:1",
            ttl_seconds=ttl,
            user_key=user_key,
        )
        popular_movies_raw = self._request_json(
            "/movie/popular",
            params={"language": lang, "page": 1, "region": reg},
            cache_key=f"movie:popular:{lang}:{reg}:1",
            ttl_seconds=ttl,
            user_key=user_key,
        )
        top_rated_raw = self._request_json(
            "/movie/top_rated",
            params={"language": lang, "page": 1, "region": reg},
            cache_key=f"movie:top_rated:{lang}:{reg}:1",
            ttl_seconds=ttl,
            user_key=user_key,
        )
        upcoming_raw = self._request_json(
            "/movie/upcoming",
            params={"language": lang, "page": 1, "region": reg},
            cache_key=f"movie:upcoming:{lang}:{reg}:1",
            ttl_seconds=ttl,
            user_key=user_key,
        )
        popular_tv_raw = self._request_json(
            "/tv/popular",
            params={"language": lang, "page": 1},
            cache_key=f"tv:popular:{lang}:1",
            ttl_seconds=ttl,
            user_key=user_key,
        )

        trending_cards = normalize_paginated_cards(trending_raw)["results"]
        popular_movies = normalize_paginated_cards(popular_movies_raw, media_type_override="movie")["results"]
        top_rated_movies = normalize_paginated_cards(top_rated_raw, media_type_override="movie")["results"]
        upcoming_movies = normalize_paginated_cards(upcoming_raw, media_type_override="movie")["results"]
        popular_tv = normalize_paginated_cards(popular_tv_raw, media_type_override="tv")["results"]

        hero = next(
            (c for c in [*trending_cards, *popular_movies] if c.get("backdropPath") and c.get("overview")),
            trending_cards[0] if trending_cards else (popular_movies[0] if popular_movies else None),
        )

        return {
            "featured": hero,
            "sections": {
                "trending": trending_cards,
                "popularMovies": popular_movies,
                "topRatedMovies": top_rated_movies,
                "upcomingMovies": upcoming_movies,
                "popularTv": popular_tv,
            },
            "attribution": TMDB_ATTRIBUTION_TEXT,
        }

    def discover(
        self,
        user_key: str,
        *,
        category: str = "popular_movies",
        genre_id: int | None = None,
        sort_by: str = "popularity.desc",
        page: int = 1,
        language: str | None = None,
        region: str | None = None,
    ) -> dict[str, Any]:
        lang = self.default_language(language)
        reg = self.default_region(region)
        p = validate_page(page)
        cat = (category or "popular_movies").strip().lower()
        ttl = self._list_ttl()

        clean_genre: int | None = None
        if genre_id is not None:
            clean_genre = validate_tmdb_id(genre_id, field_name="genreId")

        allowed_sorts = {
            "popularity.desc",
            "vote_average.desc",
            "primary_release_date.desc",
            "first_air_date.desc",
        }
        safe_sort = sort_by if sort_by in allowed_sorts else "popularity.desc"

        if clean_genre is not None:
            if cat in ("tv", "popular_tv", "trending_tv"):
                raw = self._request_json(
                    "/discover/tv",
                    params={
                        "language": lang,
                        "page": p,
                        "with_genres": clean_genre,
                        "sort_by": safe_sort if safe_sort != "primary_release_date.desc" else "first_air_date.desc",
                    },
                    cache_key=f"discover:tv:{clean_genre}:{safe_sort}:{lang}:{p}",
                    ttl_seconds=ttl,
                    user_key=user_key,
                )
                return normalize_paginated_cards(raw, media_type_override="tv")
            raw = self._request_json(
                "/discover/movie",
                params={
                    "language": lang,
                    "region": reg,
                    "page": p,
                    "with_genres": clean_genre,
                    "sort_by": safe_sort if safe_sort != "first_air_date.desc" else "primary_release_date.desc",
                },
                cache_key=f"discover:movie:{clean_genre}:{safe_sort}:{lang}:{reg}:{p}",
                ttl_seconds=ttl,
                user_key=user_key,
            )
            return normalize_paginated_cards(raw, media_type_override="movie")

        route_map: dict[str, tuple[str, str | None]] = {
            "trending": ("/trending/all/day", None),
            "trending_movies": ("/trending/movie/day", "movie"),
            "trending_tv": ("/trending/tv/day", "tv"),
            "movies": ("/movie/popular", "movie"),
            "popular_movies": ("/movie/popular", "movie"),
            "top_rated": ("/movie/top_rated", "movie"),
            "upcoming": ("/movie/upcoming", "movie"),
            "now_playing": ("/movie/now_playing", "movie"),
            "tv": ("/tv/popular", "tv"),
            "popular_tv": ("/tv/popular", "tv"),
            "top_rated_tv": ("/tv/top_rated", "tv"),
        }
        if cat not in route_map:
            raise TmdbServiceError(f"Unsupported catalog category '{category}'.", status_code=400, code="invalid_category")

        path, override = route_map[cat]
        params: dict[str, Any] = {"language": lang, "page": p}
        if override == "movie":
            params["region"] = reg
        raw = self._request_json(
            path,
            params=params,
            cache_key=f"cat:{cat}:{lang}:{reg}:{p}",
            ttl_seconds=ttl,
            user_key=user_key,
        )
        return normalize_paginated_cards(raw, media_type_override=override)

    def search(
        self,
        user_key: str,
        *,
        query: str,
        media_type: str = "all",
        page: int = 1,
        language: str | None = None,
    ) -> dict[str, Any]:
        clean_q = (query or "").strip()
        if not clean_q:
            raise TmdbServiceError("Please enter a movie or TV series title to search.", status_code=400, code="empty_query")
        if len(clean_q) > 120 or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in clean_q):
            raise TmdbServiceError("Invalid search query.", status_code=400, code="invalid_query")

        lang = self.default_language(language)
        p = validate_page(page)
        mt = (media_type or "all").strip().lower()
        if mt not in ("all", "movie", "tv"):
            mt = "all"

        path = "/search/multi" if mt == "all" else f"/search/{mt}"
        q_hash = urllib.parse.quote(clean_q.lower(), safe="")
        raw = self._request_json(
            path,
            params={"query": clean_q, "language": lang, "page": p, "include_adult": "false"},
            cache_key=f"search:{mt}:{lang}:{p}:{q_hash}",
            ttl_seconds=min(300, self._list_ttl()),
            user_key=user_key,
        )
        return normalize_paginated_cards(raw, media_type_override=None if mt == "all" else mt)

    def get_movie_details(
        self,
        user_key: str,
        tmdb_id: Any,
        *,
        language: str | None = None,
        region: str | None = None,
    ) -> dict[str, Any]:
        clean_id = validate_tmdb_id(tmdb_id, field_name="movieId")
        lang = self.default_language(language)
        reg = self.default_region(region)
        raw = self._request_json(
            f"/movie/{clean_id}",
            params={"language": lang, "append_to_response": "credits,videos,similar,watch/providers"},
            cache_key=f"details:movie:{clean_id}:{lang}:{reg}",
            ttl_seconds=self._details_ttl(),
            user_key=user_key,
        )
        return normalize_movie_details(raw, region=reg)

    def get_tv_details(
        self,
        user_key: str,
        tmdb_id: Any,
        *,
        language: str | None = None,
        region: str | None = None,
    ) -> dict[str, Any]:
        clean_id = validate_tmdb_id(tmdb_id, field_name="tvId")
        lang = self.default_language(language)
        reg = self.default_region(region)
        raw = self._request_json(
            f"/tv/{clean_id}",
            params={"language": lang, "append_to_response": "credits,videos,similar,watch/providers"},
            cache_key=f"details:tv:{clean_id}:{lang}:{reg}",
            ttl_seconds=self._details_ttl(),
            user_key=user_key,
        )
        return normalize_tv_details(raw, region=reg)

    def get_tv_season(
        self,
        user_key: str,
        tmdb_id: Any,
        season_number: Any,
        *,
        language: str | None = None,
    ) -> dict[str, Any]:
        clean_id = validate_tmdb_id(tmdb_id, field_name="tvId")
        try:
            if isinstance(season_number, bool):
                raise ValueError("bool")
            s_num = int(season_number)
        except (TypeError, ValueError) as exc:
            raise TmdbServiceError("Invalid season number.", status_code=400, code="invalid_season") from exc
        if s_num < 0 or s_num > 200:
            raise TmdbServiceError("Season number out of allowed range.", status_code=400, code="invalid_season")

        lang = self.default_language(language)
        raw = self._request_json(
            f"/tv/{clean_id}/season/{s_num}",
            params={"language": lang},
            cache_key=f"season:{clean_id}:{s_num}:{lang}",
            ttl_seconds=self._details_ttl(),
            user_key=user_key,
        )
        return normalize_tv_season(raw, tmdb_id=clean_id)
