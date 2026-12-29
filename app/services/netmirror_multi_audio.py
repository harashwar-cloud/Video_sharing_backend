"""Server 2: NetMirror Multi-Audio HLS variants & stream resolver client (never caches signed streams)."""

from __future__ import annotations

import ipaddress
import os
import threading
import time
import urllib.parse
from typing import Any, Callable
import requests as http_requests

VARIANTS_TTL_SECONDS = 300.0
_DEFAULT_TIMEOUT_SECONDS = 8.0

_variants_lock = threading.Lock()
_variants_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def _is_safe_resolver_base(raw_url: str | None) -> str:
    trimmed = (raw_url or "").strip().rstrip("/")
    if not trimmed:
        return ""
    try:
        parsed = urllib.parse.urlparse(trimmed)
    except ValueError:
        return ""
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip(".").lower()
    if not host or parsed.username is not None or parsed.password is not None:
        return ""
    is_loopback = host in {"127.0.0.1", "localhost", "::1"}
    if scheme == "http" and not is_loopback:
        return ""
    if scheme not in {"http", "https"}:
        return ""
    if not is_loopback:
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
                return ""
        except ValueError:
            if host.endswith(".local") or host.endswith(".internal"):
                return ""
    return f"{scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def get_netmirror_api_base() -> str:
    """Return validated NETMIRROR_STREAM_API_BASE or empty string when unconfigured."""
    return _is_safe_resolver_base(os.getenv("NETMIRROR_STREAM_API_BASE"))


def _resolve_stream_candidate_url(raw: Any, base_url: str) -> str | None:
    if not isinstance(raw, str):
        return None
    trimmed = raw.strip()
    if not trimmed:
        return None
    try:
        joined = urllib.parse.urljoin(f"{base_url.rstrip('/')}/", trimmed) if trimmed.startswith("/") else trimmed
        parsed = urllib.parse.urlparse(joined)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    if parsed.username is not None or parsed.password is not None or not parsed.netloc:
        return None
    return joined


def normalize_languages(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        lang = ""
        if isinstance(item, str):
            lang = item.strip()
        elif isinstance(item, dict):
            cand = item.get("language") or item.get("name") or item.get("label")
            if isinstance(cand, str):
                lang = cand.strip()
        if lang and lang not in seen:
            seen.add(lang)
            out.append(lang)
    return out


def build_playback_candidates(payload: dict[str, Any], base_url: str) -> list[str]:
    """Build ordered fallback stream URLs: selected.url -> proxyUrl -> upstreamProxyUrl."""
    streams = payload.get("streams")
    selected_idx = payload.get("selected")
    chosen_stream_url = None
    if isinstance(streams, list) and streams:
        idx = selected_idx if isinstance(selected_idx, int) and 0 <= selected_idx < len(streams) else 0
        if isinstance(streams[idx], dict):
            chosen_stream_url = streams[idx].get("url")

    ordered_raw = [
        chosen_stream_url,
        payload.get("proxyUrl"),
        payload.get("upstreamProxyUrl"),
    ]
    seen: set[str] = set()
    candidates: list[str] = []
    for raw in ordered_raw:
        resolved = _resolve_stream_candidate_url(raw, base_url)
        if resolved and resolved not in seen:
            seen.add(resolved)
            candidates.append(resolved)
    return candidates


def clear_variants_cache() -> None:
    with _variants_lock:
        _variants_cache.clear()


def fetch_variants(
    tmdb_id: int,
    media_type: str,
    *,
    base_url: str | None = None,
    http_get_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Fetch GET {BASE}/variants?tmdbId=...&type=... (5-minute cache per title)."""
    clean_base = _is_safe_resolver_base(base_url) if base_url is not None else get_netmirror_api_base()
    mt = "tv" if str(media_type).strip().lower() == "tv" else "movie"
    if not clean_base:
        return {
            "configured": False,
            "defaultSubjectId": None,
            "defaultLanguage": None,
            "variants": [],
            "languages": [],
            "error": "NETMIRROR_STREAM_API_BASE is not configured.",
        }

    cache_key = f"{clean_base}:{mt}:{int(tmdb_id)}"
    now = time.monotonic()
    with _variants_lock:
        hit = _variants_cache.get(cache_key)
        if hit and hit[0] > now:
            return hit[1]

    get_fn = http_get_fn or http_requests.get
    url = f"{clean_base}/variants?{urllib.parse.urlencode({'tmdbId': int(tmdb_id), 'type': mt})}"
    try:
        resp = get_fn(url, timeout=_DEFAULT_TIMEOUT_SECONDS, headers={"Accept": "application/json"})
    except Exception as exc:
        return {
            "configured": True,
            "defaultSubjectId": None,
            "defaultLanguage": None,
            "variants": [],
            "languages": [],
            "error": f"Variants resolver request failed: {exc}",
        }

    if resp.status_code == 404:
        empty = {
            "configured": True,
            "defaultSubjectId": None,
            "defaultLanguage": None,
            "variants": [],
            "languages": [],
            "error": None,
        }
        with _variants_lock:
            _variants_cache[cache_key] = (now + VARIANTS_TTL_SECONDS, empty)
        return empty

    if resp.status_code >= 400:
        return {
            "configured": True,
            "defaultSubjectId": None,
            "defaultLanguage": None,
            "variants": [],
            "languages": [],
            "error": f"Variants lookup returned HTTP {resp.status_code}",
        }

    raw = resp.json() if hasattr(resp, "json") else {}
    raw_variants = raw.get("variants") if isinstance(raw, dict) else []
    variants: list[dict[str, Any]] = []
    if isinstance(raw_variants, list):
        for item in raw_variants:
            if not isinstance(item, dict):
                continue
            lang = str(item.get("language") or "").strip()
            if not lang:
                continue
            variants.append(
                {
                    "language": lang,
                    "subjectId": item.get("subjectId"),
                    "detailPath": item.get("detailPath"),
                }
            )
    default_subject_id = raw.get("defaultSubjectId") if isinstance(raw, dict) else None
    default_language = next(
        (v["language"] for v in variants if default_subject_id and v.get("subjectId") == default_subject_id),
        variants[0]["language"] if variants else None,
    )
    languages = normalize_languages(variants)
    result = {
        "configured": True,
        "defaultSubjectId": default_subject_id,
        "defaultLanguage": default_language,
        "variants": variants,
        "languages": languages,
        "error": None,
    }
    with _variants_lock:
        _variants_cache[cache_key] = (now + VARIANTS_TTL_SECONDS, result)
    return result


def resolve_stream(
    tmdb_id: int,
    media_type: str,
    *,
    season: int | None = None,
    episode: int | None = None,
    lang: str | None = None,
    quality: int = 1080,
    base_url: str | None = None,
    http_get_fn: Callable[..., Any] | None = None,
    auto_fallback: bool = True,
) -> dict[str, Any]:
    """
    Resolve fresh GET {BASE}/stream URL on every call (NEVER caches signed expiring URLs).
    Preserves case-sensitive language strings verbatim and handles 404 availableLanguages fallback.
    """
    clean_base = _is_safe_resolver_base(base_url) if base_url is not None else get_netmirror_api_base()
    mt = "tv" if str(media_type).strip().lower() == "tv" else "movie"
    if not clean_base:
        return {
            "ok": False,
            "configured": False,
            "status": 0,
            "reason": "Server 2 multi-audio resolver (NETMIRROR_STREAM_API_BASE) is not configured.",
            "availableLanguages": [],
            "candidates": [],
        }

    get_fn = http_get_fn or http_requests.get

    def _call(target_lang: str | None) -> tuple[int, dict[str, Any]]:
        params: dict[str, Any] = {
            "tmdbId": int(tmdb_id),
            "type": mt,
            "quality": int(quality),
        }
        if mt == "tv":
            if season is not None:
                params["season"] = int(season)
            if episode is not None:
                params["episode"] = int(episode)
        if target_lang and target_lang.strip():
            params["lang"] = target_lang.strip()
        url = f"{clean_base}/stream?{urllib.parse.urlencode(params)}"
        resp = get_fn(
            url,
            timeout=_DEFAULT_TIMEOUT_SECONDS,
            headers={"Accept": "application/json", "Cache-Control": "no-store"},
        )
        try:
            body = resp.json() if hasattr(resp, "json") else {}
        except Exception:
            body = {}
        return int(resp.status_code), body if isinstance(body, dict) else {}

    clean_lang = (lang or "").strip() or None
    try:
        status, body = _call(clean_lang)
    except Exception as exc:
        return {
            "ok": False,
            "configured": True,
            "status": 502,
            "reason": f"Stream resolver request failed: {exc}",
            "availableLanguages": [],
            "candidates": [],
        }

    if (status == 404 or body.get("ok") is False) and auto_fallback:
        avail = normalize_languages(body.get("availableLanguages"))
        fallback_lang = next((l for l in avail if l != clean_lang), avail[0] if avail else None)
        if fallback_lang:
            clean_lang = fallback_lang
            try:
                status, body = _call(fallback_lang)
            except Exception as exc:
                return {
                    "ok": False,
                    "configured": True,
                    "status": 502,
                    "reason": f"Stream fallback request failed: {exc}",
                    "availableLanguages": avail,
                    "candidates": [],
                }

    avail_langs = normalize_languages(body.get("availableLanguages"))
    if status >= 400 or body.get("ok") is False:
        return {
            "ok": False,
            "configured": True,
            "status": status,
            "reason": str(body.get("reason") or f"Stream unavailable (HTTP {status})."),
            "availableLanguages": avail_langs,
            "candidates": [],
        }

    dubs = body.get("dubs") if isinstance(body.get("dubs"), list) else []
    candidates = build_playback_candidates(body, clean_base)
    if not candidates:
        return {
            "ok": False,
            "configured": True,
            "status": 502,
            "reason": "Resolver returned no valid stream or proxy URLs.",
            "availableLanguages": avail_langs or normalize_languages(dubs),
            "candidates": [],
        }

    return {
        "ok": True,
        "configured": True,
        "status": status,
        "language": body.get("language") or clean_lang,
        "availableLanguages": avail_langs or normalize_languages(dubs),
        "dubs": dubs,
        "candidates": candidates,
        "mediaUrl": candidates[0],
        "fallbackUrls": candidates[1:],
    }
