"""Official YouTube IFrame API URL canonicalization and synchronized playback snapshot helpers."""

from __future__ import annotations

import time
import urllib.parse
from typing import Any, Callable
import requests as http_requests

from .external_website_service import (
    ExternalWebsiteValidationError,
    _YOUTUBE_ID_RE,
    _YOUTUBE_PLAYLIST_RE,
    _has_control_chars,
    _parse_positive_int_seconds,
    _sanitize_query_pairs,
)

YOUTUBE_ALLOWED_HOSTS = frozenset(
    {
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "music.youtube.com",
        "youtu.be",
        "www.youtu.be",
        "youtube-nocookie.com",
        "www.youtube-nocookie.com",
    }
)
YOUTUBE_EMBED_ORIGIN = "https://www.youtube-nocookie.com"


class YouTubeValidationError(ValueError):
    """Raised when a submitted YouTube URL or video ID violates domain or safety rules."""


def fetch_youtube_oembed_title(
    canonical_url: str,
    *,
    timeout_seconds: float = 2.0,
    get_fn: Callable[..., Any] | None = None,
) -> str | None:
    """Best-effort official YouTube oEmbed title lookup without failing if offline."""
    requester = get_fn or http_requests.get
    try:
        endpoint = f"https://www.youtube.com/oembed?url={urllib.parse.quote(canonical_url, safe='')}&format=json"
        resp = requester(
            endpoint,
            timeout=timeout_seconds,
            headers={"User-Agent": "Movbee-YouTubeSync/1.0"},
        )
        if int(getattr(resp, "status_code", 0) or 0) != 200:
            return None
        data = resp.json()
        title = str((data or {}).get("title") or "").strip()
        return title[:140] if title else None
    except Exception:
        return None


def parse_youtube_target(
    raw_input: str,
    *,
    custom_title: str | None = None,
    fetch_oembed: bool = False,
    oembed_fn: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """
    Validate and canonicalize an official YouTube video ID, watch/shorts/live/youtu.be/embed URL,
    or playlist URL for per-device IFrame Player API playback without screen sharing.
    """
    candidate = (raw_input or "").strip()
    if not candidate:
        raise YouTubeValidationError("Please enter a YouTube URL or 11-character video ID.")
    if len(candidate) > 2048:
        raise YouTubeValidationError("YouTube URL is too long (maximum 2048 characters).")
    if _has_control_chars(candidate) or any(ch in candidate for ch in (" ", "\t", "\\")):
        raise YouTubeValidationError("YouTube URL contains invalid whitespace or control characters.")

    if _YOUTUBE_ID_RE.fullmatch(candidate):
        candidate = f"https://www.youtube.com/watch?v={candidate}"

    parsed = urllib.parse.urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme != "https":
        raise YouTubeValidationError("Only official HTTPS YouTube URLs are permitted.")
    if parsed.username is not None or parsed.password is not None:
        raise YouTubeValidationError("YouTube URLs must not contain embedded credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise YouTubeValidationError("Invalid port specified in YouTube URL.") from exc
    if port is not None and port != 443:
        raise YouTubeValidationError("Only standard HTTPS port 443 is permitted.")

    host = (parsed.hostname or "").strip(".").lower()
    if host not in YOUTUBE_ALLOWED_HOSTS:
        raise YouTubeValidationError(
            "Only official YouTube domains (youtube.com, youtu.be, youtube-nocookie.com) are supported."
        )

    try:
        query_pairs = _sanitize_query_pairs(parsed.query)
    except ExternalWebsiteValidationError as exc:
        raise YouTubeValidationError(str(exc)) from exc

    query_map = dict(query_pairs)
    segments = [seg for seg in (parsed.path or "/").split("/") if seg]

    video_id: str | None = None
    playlist_id: str | None = None

    if host in ("youtu.be", "www.youtu.be") and segments:
        if _YOUTUBE_ID_RE.fullmatch(segments[0]):
            video_id = segments[0]
    elif segments:
        head = segments[0].lower()
        if head == "watch" and "v" in query_map and _YOUTUBE_ID_RE.fullmatch(query_map["v"]):
            video_id = query_map["v"]
        elif head in ("embed", "shorts", "live", "v") and len(segments) >= 2:
            if head == "embed" and segments[1] == "videoseries" and "list" in query_map:
                if _YOUTUBE_PLAYLIST_RE.fullmatch(query_map["list"]):
                    playlist_id = query_map["list"]
            elif _YOUTUBE_ID_RE.fullmatch(segments[1]):
                video_id = segments[1]
    elif "v" in query_map and _YOUTUBE_ID_RE.fullmatch(query_map["v"]):
        video_id = query_map["v"]

    if "list" in query_map and _YOUTUBE_PLAYLIST_RE.fullmatch(query_map["list"]):
        playlist_id = query_map["list"]

    if not video_id and not playlist_id:
        raise YouTubeValidationError(
            "Could not extract a valid YouTube video or playlist ID from that URL."
        )

    start_sec = _parse_positive_int_seconds(query_map.get("start") or query_map.get("t"))
    if video_id:
        canonical_url = f"https://www.youtube.com/watch?v={video_id}"
        embed_url = f"{YOUTUBE_EMBED_ORIGIN}/embed/{video_id}?enablejsapi=1&rel=0&playsinline=1"
        if playlist_id:
            canonical_url = f"{canonical_url}&list={playlist_id}"
            embed_url = f"{embed_url}&list={playlist_id}"
        if start_sec > 0:
            canonical_url = f"{canonical_url}&t={start_sec}s"
            embed_url = f"{embed_url}&start={start_sec}"
    else:
        canonical_url = f"https://www.youtube.com/playlist?list={playlist_id}"
        embed_url = (
            f"{YOUTUBE_EMBED_ORIGIN}/embed/videoseries?list={playlist_id}&enablejsapi=1&rel=0&playsinline=1"
        )

    clean_title = (custom_title or "").strip()[:140]
    if not clean_title and fetch_oembed:
        lookup = oembed_fn or fetch_youtube_oembed_title
        clean_title = (lookup(canonical_url) or "").strip()[:140]
    if not clean_title:
        clean_title = f"YouTube Video ({video_id})" if video_id else "YouTube Playlist"

    return {
        "videoId": video_id,
        "playlistId": playlist_id,
        "canonicalUrl": canonical_url,
        "embedUrl": embed_url,
        "embedOrigin": YOUTUBE_EMBED_ORIGIN,
        "initialTime": float(start_sec),
        "title": clean_title,
    }


def compute_live_youtube_snapshot(
    yt: dict[str, Any] | None,
    *,
    now_ms: int | None = None,
) -> dict[str, Any] | None:
    """Compute live authoritative YouTube playback timestamp using elapsed time when playing."""
    if not isinstance(yt, dict) or (not yt.get("videoId") and not yt.get("playlistId")):
        return None
    ts_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    base_time = max(0.0, float(yt.get("currentTime") or 0.0))
    playing = bool(yt.get("playing", False))
    rate = float(yt.get("playbackRate") or 1.0)
    if rate <= 0:
        rate = 1.0
    duration = max(0.0, float(yt.get("duration") or 0.0))
    ref_ms = int(yt.get("updatedAtMs") or 0)
    live_time = base_time
    if playing and ref_ms > 0:
        elapsed_s = max(0.0, min(43200.0, (ts_ms - ref_ms) / 1000.0))
        live_time = base_time + (elapsed_s * rate)
    if duration > 0.0:
        live_time = min(duration, live_time)
    return {
        **yt,
        "playing": playing,
        "currentTime": round(max(0.0, live_time), 3),
        "playbackRate": rate,
        "duration": duration,
        "updatedAtMs": ts_ms if playing and ref_ms > 0 else ref_ms,
        "serverTimestamp": ts_ms,
    }
