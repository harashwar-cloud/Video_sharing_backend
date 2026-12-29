"""Allowlisted, privacy-safe external website validation and embeddability checks for Movbee rooms."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable
import requests as http_requests


class ExternalWebsiteValidationError(ValueError):
    """Raised when an external website URL fails allowlist or security validation."""


@dataclass(frozen=True)
class ProviderSpec:
    key: str
    label: str
    domains: tuple[str, ...]
    sync_mode: str
    description: str


BUILTIN_PROVIDERS: tuple[ProviderSpec, ...] = (
    ProviderSpec(
        key="youtube",
        label="YouTube",
        domains=("youtube.com", "youtu.be", "youtube-nocookie.com"),
        sync_mode="sdk_youtube",
        description="Official YouTube embed with IFrame SDK play/pause/seek synchronization.",
    ),
    ProviderSpec(
        key="vimeo",
        label="Vimeo",
        domains=("vimeo.com", "player.vimeo.com"),
        sync_mode="sdk_vimeo",
        description="Official Vimeo embed with Player SDK play/pause/seek synchronization.",
    ),
    ProviderSpec(
        key="dailymotion",
        label="Dailymotion",
        domains=("dailymotion.com", "dai.ly", "geo.dailymotion.com"),
        sync_mode="embed_only",
        description="Official Dailymotion embedded player (independent member playback).",
    ),
    ProviderSpec(
        key="soundcloud",
        label="SoundCloud",
        domains=("soundcloud.com", "w.soundcloud.com"),
        sync_mode="embed_only",
        description="Official SoundCloud audio widget (independent member playback).",
    ),
    ProviderSpec(
        key="archive",
        label="Internet Archive",
        domains=("archive.org",),
        sync_mode="embed_only",
        description="Internet Archive public media and documents.",
    ),
    ProviderSpec(
        key="wikipedia",
        label="Wikipedia",
        domains=("wikipedia.org",),
        sync_mode="embed_only",
        description="Wikipedia encyclopedic articles for collaborative reading.",
    ),
)

_BUILTIN_DOMAIN_INDEX: dict[str, ProviderSpec] = {
    dom: spec for spec in BUILTIN_PROVIDERS for dom in spec.domains
}

_YOUTUBE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")
_YOUTUBE_PLAYLIST_RE = re.compile(r"^[A-Za-z0-9_-]{10,64}$")
_VIMEO_ID_RE = re.compile(r"^[0-9]{4,15}$")
_DAILYMOTION_ID_RE = re.compile(r"^[A-Za-z0-9]{5,20}$")
_ARCHIVE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{2,160}$")

# Sensitive query keys that must never be persisted as shared room state.
_FORBIDDEN_AUTH_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_token",
        "authorization",
        "bearer",
        "code",
        "credential",
        "credentials",
        "id_token",
        "jwt",
        "key",
        "oauth_token",
        "passwd",
        "password",
        "refresh_token",
        "secret",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "sig",
        "signature",
        "state",
        "token",
    }
)

# Tracking query keys stripped when canonicalizing public URLs.
_TRACKING_QUERY_KEYS = frozenset(
    {
        "fbclid",
        "gclid",
        "igshid",
        "mc_cid",
        "mc_eid",
        "si",
        "utm_campaign",
        "utm_content",
        "utm_medium",
        "utm_source",
        "utm_term",
    }
)

_DISALLOWED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home", ".arpa")


def _is_ip_literal(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _normalize_domain_entry(raw_entry: str) -> str | None:
    candidate = (raw_entry or "").strip().lower()
    if not candidate:
        return None
    if "://" in candidate:
        parsed = urllib.parse.urlparse(candidate)
        candidate = (parsed.hostname or "").strip().lower()
    candidate = candidate.lstrip("*.").rstrip(".")
    if (
        not candidate
        or "." not in candidate
        or "/" in candidate
        or ":" in candidate
        or "*" in candidate
        or _is_ip_literal(candidate)
        or candidate == "localhost"
        or any(candidate.endswith(sfx) for sfx in _DISALLOWED_HOST_SUFFIXES)
    ):
        return None
    return candidate


def get_extra_allowed_domains() -> tuple[str, ...]:
    raw = os.getenv("ALLOWED_EXTERNAL_WEBSITE_DOMAINS", "")
    seen: list[str] = []
    for part in raw.split(","):
        dom = _normalize_domain_entry(part)
        if dom and dom not in _BUILTIN_DOMAIN_INDEX and dom not in seen:
            seen.append(dom)
    return tuple(seen)


def get_external_website_allowlist() -> dict[str, Any]:
    extra_domains = get_extra_allowed_domains()
    providers = [
        {
            "key": spec.key,
            "label": spec.label,
            "domains": list(spec.domains),
            "syncMode": spec.sync_mode,
            "supportsPlaybackSync": spec.sync_mode in ("sdk_youtube", "sdk_vimeo"),
            "description": spec.description,
        }
        for spec in BUILTIN_PROVIDERS
    ]
    if extra_domains:
        providers.append(
            {
                "key": "custom",
                "label": "Configured Allowlist",
                "domains": list(extra_domains),
                "syncMode": "embed_only",
                "supportsPlaybackSync": False,
                "description": "Administrator-configured HTTPS domains (independent member view).",
            }
        )
    all_domains = [d for spec in BUILTIN_PROVIDERS for d in spec.domains] + list(extra_domains)
    return {
        "providers": providers,
        "allowedDomains": all_domains,
        "requiresHttps": True,
    }


def _match_allowed_domain(host: str) -> tuple[str, ProviderSpec | None]:
    for dom, spec in _BUILTIN_DOMAIN_INDEX.items():
        if host == dom or host.endswith("." + dom):
            return dom, spec
    for custom_dom in get_extra_allowed_domains():
        if host == custom_dom or host.endswith("." + custom_dom):
            return custom_dom, None
    raise ExternalWebsiteValidationError(
        f"Domain '{host}' is not on the authorized external website allowlist."
    )


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in value)


def _parse_positive_int_seconds(raw_val: str | None) -> int:
    if not raw_val:
        return 0
    clean = raw_val.strip().lower().rstrip("s")
    if clean.isdigit():
        return max(0, int(clean))
    # Support compact YouTube notation like 1m30s
    match = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s?)?", clean)
    if match and any(match.groups()):
        h = int(match.group(1) or 0)
        m = int(match.group(2) or 0)
        s = int(match.group(3) or 0)
        return max(0, h * 3600 + m * 60 + s)
    return 0


def _sanitize_query_pairs(query: str) -> list[tuple[str, str]]:
    clean_pairs: list[tuple[str, str]] = []
    for key, value in urllib.parse.parse_qsl(query, keep_blank_values=False):
        low_key = key.strip().lower()
        if low_key in _FORBIDDEN_AUTH_QUERY_KEYS:
            raise ExternalWebsiteValidationError(
                "External URLs must not contain authentication tokens, secrets, or session parameters."
            )
        if low_key in _TRACKING_QUERY_KEYS:
            continue
        clean_pairs.append((key, value))
    return clean_pairs


def _canonicalize_youtube(parsed: urllib.parse.ParseResult, query_pairs: list[tuple[str, str]]) -> dict[str, Any]:
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    segments = [seg for seg in path.split("/") if seg]
    query_map = dict(query_pairs)

    video_id: str | None = None
    playlist_id: str | None = None

    if host == "youtu.be" and segments:
        candidate = segments[0]
        if _YOUTUBE_ID_RE.fullmatch(candidate):
            video_id = candidate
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

    if not video_id and not playlist_id and "list" in query_map:
        if _YOUTUBE_PLAYLIST_RE.fullmatch(query_map["list"]):
            playlist_id = query_map["list"]

    start_sec = _parse_positive_int_seconds(query_map.get("start") or query_map.get("t"))

    if video_id:
        canonical_url = f"https://www.youtube.com/watch?v={video_id}"
        embed_url = f"https://www.youtube-nocookie.com/embed/{video_id}?enablejsapi=1&rel=0"
        if start_sec > 0:
            canonical_url = f"{canonical_url}&t={start_sec}s"
            embed_url = f"{embed_url}&start={start_sec}"
        return {
            "url": canonical_url,
            "embedUrl": embed_url,
            "syncMode": "sdk_youtube",
            "embedOrigin": "https://www.youtube-nocookie.com",
            "initialTime": start_sec,
        }

    if playlist_id:
        canonical_url = f"https://www.youtube.com/playlist?list={playlist_id}"
        embed_url = f"https://www.youtube-nocookie.com/embed/videoseries?list={playlist_id}&enablejsapi=1&rel=0"
        return {
            "url": canonical_url,
            "embedUrl": embed_url,
            "syncMode": "sdk_youtube",
            "embedOrigin": "https://www.youtube-nocookie.com",
            "initialTime": 0,
        }

    # Generic YouTube page (usually blocked by X-Frame-Options: SAMEORIGIN; handled cleanly by fallback UI)
    encoded_q = urllib.parse.urlencode(query_pairs)
    clean_host = "www.youtube.com" if host == "youtube.com" else host
    canonical_url = urllib.parse.urlunparse(("https", clean_host, path or "/", "", encoded_q, ""))
    return {
        "url": canonical_url,
        "embedUrl": canonical_url,
        "syncMode": "embed_only",
        "embedOrigin": f"https://{clean_host}",
        "initialTime": 0,
    }


def _canonicalize_vimeo(parsed: urllib.parse.ParseResult, query_pairs: list[tuple[str, str]]) -> dict[str, Any]:
    host = (parsed.hostname or "").lower()
    segments = [seg for seg in (parsed.path or "").split("/") if seg]
    video_id: str | None = None

    if host == "player.vimeo.com" and len(segments) >= 2 and segments[0] == "video":
        if _VIMEO_ID_RE.fullmatch(segments[1]):
            video_id = segments[1]
    elif segments:
        # Take final numeric segment from vimeo.com/<id> or vimeo.com/channels/<name>/<id>
        last_seg = segments[-1]
        if _VIMEO_ID_RE.fullmatch(last_seg):
            video_id = last_seg

    if video_id:
        canonical_url = f"https://vimeo.com/{video_id}"
        embed_url = f"https://player.vimeo.com/video/{video_id}?api=1&player_id=movbee_ext"
        return {
            "url": canonical_url,
            "embedUrl": embed_url,
            "syncMode": "sdk_vimeo",
            "embedOrigin": "https://player.vimeo.com",
            "initialTime": 0,
        }

    encoded_q = urllib.parse.urlencode(query_pairs)
    canonical_url = urllib.parse.urlunparse(("https", host, parsed.path or "/", "", encoded_q, ""))
    return {
        "url": canonical_url,
        "embedUrl": canonical_url,
        "syncMode": "embed_only",
        "embedOrigin": f"https://{host}",
        "initialTime": 0,
    }


def _canonicalize_dailymotion(parsed: urllib.parse.ParseResult, query_pairs: list[tuple[str, str]]) -> dict[str, Any]:
    host = (parsed.hostname or "").lower()
    segments = [seg for seg in (parsed.path or "").split("/") if seg]
    query_map = dict(query_pairs)
    video_id: str | None = None

    if host == "dai.ly" and segments and _DAILYMOTION_ID_RE.fullmatch(segments[0]):
        video_id = segments[0]
    elif len(segments) >= 2 and segments[0] == "video" and _DAILYMOTION_ID_RE.fullmatch(segments[1]):
        video_id = segments[1]
    elif len(segments) >= 3 and segments[0] == "embed" and segments[1] == "video" and _DAILYMOTION_ID_RE.fullmatch(segments[2]):
        video_id = segments[2]
    elif "video" in query_map and _DAILYMOTION_ID_RE.fullmatch(query_map["video"]):
        video_id = query_map["video"]

    if video_id:
        return {
            "url": f"https://www.dailymotion.com/video/{video_id}",
            "embedUrl": f"https://www.dailymotion.com/embed/video/{video_id}",
            "syncMode": "embed_only",
            "embedOrigin": "https://www.dailymotion.com",
            "initialTime": 0,
        }

    encoded_q = urllib.parse.urlencode(query_pairs)
    canonical_url = urllib.parse.urlunparse(("https", host, parsed.path or "/", "", encoded_q, ""))
    return {
        "url": canonical_url,
        "embedUrl": canonical_url,
        "syncMode": "embed_only",
        "embedOrigin": f"https://{host}",
        "initialTime": 0,
    }


def _canonicalize_soundcloud(parsed: urllib.parse.ParseResult, query_pairs: list[tuple[str, str]]) -> dict[str, Any]:
    host = (parsed.hostname or "").lower()
    query_map = dict(query_pairs)
    if host == "w.soundcloud.com" and "url" in query_map:
        inner = urllib.parse.urlparse(query_map["url"])
        inner_host = (inner.hostname or "").lower()
        if inner.scheme != "https" or (inner_host != "soundcloud.com" and not inner_host.endswith(".soundcloud.com")):
            raise ExternalWebsiteValidationError(
                "SoundCloud widget target URL must be a valid https://soundcloud.com address."
            )
        canonical_url = urllib.parse.urlunparse(("https", inner_host, inner.path or "/", "", "", ""))
    else:
        canonical_url = urllib.parse.urlunparse(("https", host, parsed.path or "/", "", "", ""))

    encoded_target = urllib.parse.quote(canonical_url, safe="")
    embed_url = (
        f"https://w.soundcloud.com/player/?url={encoded_target}"
        "&auto_play=false&hide_related=true&show_comments=false&show_user=true&show_reposts=false"
    )
    return {
        "url": canonical_url,
        "embedUrl": embed_url,
        "syncMode": "embed_only",
        "embedOrigin": "https://w.soundcloud.com",
        "initialTime": 0,
    }


def _canonicalize_archive(parsed: urllib.parse.ParseResult, query_pairs: list[tuple[str, str]]) -> dict[str, Any]:
    host = (parsed.hostname or "").lower()
    segments = [seg for seg in (parsed.path or "").split("/") if seg]
    if len(segments) >= 2 and segments[0] in ("details", "embed") and _ARCHIVE_ID_RE.fullmatch(segments[1]):
        item_id = segments[1]
        return {
            "url": f"https://archive.org/details/{item_id}",
            "embedUrl": f"https://archive.org/embed/{item_id}",
            "syncMode": "embed_only",
            "embedOrigin": "https://archive.org",
            "initialTime": 0,
        }

    encoded_q = urllib.parse.urlencode(query_pairs)
    canonical_url = urllib.parse.urlunparse(("https", host, parsed.path or "/", "", encoded_q, ""))
    return {
        "url": canonical_url,
        "embedUrl": canonical_url,
        "syncMode": "embed_only",
        "embedOrigin": f"https://{host}",
        "initialTime": 0,
    }


def validate_external_website_url(raw_url: str) -> dict[str, Any]:
    """Validate and normalize a permitted HTTPS external URL for shared room display."""
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ExternalWebsiteValidationError("External website URL is required.")
    if len(candidate) > 2048:
        raise ExternalWebsiteValidationError("External website URL is too long (maximum 2048 characters).")
    if _has_control_chars(candidate):
        raise ExternalWebsiteValidationError("External website URL contains invalid control characters.")
    if any(ch in candidate for ch in (" ", "\t", "\\")):
        raise ExternalWebsiteValidationError("External website URL contains invalid whitespace or backslash characters.")

    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme.lower() != "https":
        raise ExternalWebsiteValidationError(
            "Only HTTPS URLs are allowed for External Website rooms."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ExternalWebsiteValidationError(
            "External website URLs must not contain embedded credentials."
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ExternalWebsiteValidationError("Invalid port specified in external website URL.") from exc
    if port is not None and port != 443:
        raise ExternalWebsiteValidationError(
            "Only standard HTTPS port 443 is permitted for external websites."
        )

    host = (parsed.hostname or "").strip(".").lower()
    if (
        not host
        or _is_ip_literal(host)
        or host == "localhost"
        or any(host.endswith(sfx) for sfx in _DISALLOWED_HOST_SUFFIXES)
    ):
        raise ExternalWebsiteValidationError("Local, private, or raw IP addresses are not allowed.")

    matched_domain, spec = _match_allowed_domain(host)
    query_pairs = _sanitize_query_pairs(parsed.query)

    if spec and spec.key == "youtube":
        normalized = _canonicalize_youtube(parsed, query_pairs)
    elif spec and spec.key == "vimeo":
        normalized = _canonicalize_vimeo(parsed, query_pairs)
    elif spec and spec.key == "dailymotion":
        normalized = _canonicalize_dailymotion(parsed, query_pairs)
    elif spec and spec.key == "soundcloud":
        normalized = _canonicalize_soundcloud(parsed, query_pairs)
    elif spec and spec.key == "archive":
        normalized = _canonicalize_archive(parsed, query_pairs)
    else:
        encoded_q = urllib.parse.urlencode(query_pairs)
        canonical_url = urllib.parse.urlunparse(("https", host, parsed.path or "/", "", encoded_q, ""))
        normalized = {
            "url": canonical_url,
            "embedUrl": canonical_url,
            "syncMode": spec.sync_mode if spec else "embed_only",
            "embedOrigin": f"https://{host}",
            "initialTime": 0,
        }

    provider_key = spec.key if spec else "custom"
    provider_label = spec.label if spec else matched_domain
    sync_mode = normalized["syncMode"]
    return {
        "url": normalized["url"],
        "embedUrl": normalized["embedUrl"],
        "openExternallyUrl": normalized["url"],
        "domain": host,
        "provider": provider_key,
        "providerLabel": provider_label,
        "syncMode": sync_mode,
        "supportsPlaybackSync": sync_mode in ("sdk_youtube", "sdk_vimeo"),
        "embedOrigin": normalized["embedOrigin"],
        "initialTime": int(normalized.get("initialTime") or 0),
    }


def _assert_public_dns_target(host: str, resolver: Callable[..., list[Any]] | None = None) -> None:
    if (
        not host
        or _is_ip_literal(host)
        or host == "localhost"
        or any(host.endswith(sfx) for sfx in _DISALLOWED_HOST_SUFFIXES)
    ):
        raise ExternalWebsiteValidationError("Destination domain failed SSRF host verification.")
    resolve_fn = resolver or socket.getaddrinfo
    try:
        addr_infos = resolve_fn(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OSError(f"DNS lookup unavailable for {host}") from exc

    if not addr_infos:
        raise OSError(f"No public IP resolved for {host}")
    for info in addr_infos:
        sockaddr = info[4]
        ip_str = sockaddr[0].split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or not ip_obj.is_global
        ):
            raise ExternalWebsiteValidationError(
                "Destination domain resolved to a non-public IP address."
            )


def inspect_framing_headers(
    headers: dict[str, str],
    *,
    frontend_origin: str | None = None,
) -> tuple[str, str | None]:
    """Inspect X-Frame-Options and CSP frame-ancestors headers cleanly without bypassing rules."""
    lowered = {str(k).lower(): str(v).strip() for k, v in (headers or {}).items()}
    xfo = lowered.get("x-frame-options", "").strip().lower()
    if xfo:
        if "deny" in xfo:
            return (
                "blocked",
                "This page sends X-Frame-Options: DENY and prohibits embedded viewing inside another site.",
            )
        if "sameorigin" in xfo:
            return (
                "blocked",
                "This page sends X-Frame-Options: SAMEORIGIN and can only be opened directly.",
            )
        if "allow-from" in xfo:
            target = xfo.replace("allow-from", "", 1).strip()
            if not frontend_origin or target != frontend_origin.lower():
                return (
                    "blocked",
                    "This page restricts iframe embedding via X-Frame-Options ALLOW-FROM.",
                )

    csp = lowered.get("content-security-policy", "")
    if csp:
        for directive in csp.split(";"):
            tokens = directive.strip().split()
            if not tokens or tokens[0].lower() != "frame-ancestors":
                continue
            ancestors = [tok.lower() for tok in tokens[1:]]
            if not ancestors or "'none'" in ancestors:
                return (
                    "blocked",
                    "This page's Content-Security-Policy (frame-ancestors 'none') prohibits iframe embedding.",
                )
            if "*" in ancestors:
                return ("supported", None)
            if frontend_origin:
                norm_fe = frontend_origin.rstrip("/").lower()
                allowed = False
                for anc in ancestors:
                    if anc == "'self'":
                        continue
                    clean_anc = anc.rstrip("/")
                    if clean_anc == norm_fe or clean_anc == urllib.parse.urlparse(norm_fe).scheme + ":":
                        allowed = True
                        break
                    if clean_anc.startswith("https://*."):
                        suffix = clean_anc[len("https://*"):]
                        fe_host = (urllib.parse.urlparse(norm_fe).hostname or "").lower()
                        if fe_host.endswith(suffix):
                            allowed = True
                            break
                if not allowed:
                    return (
                        "blocked",
                        "This page's Content-Security-Policy frame-ancestors directive does not permit embedding from Movbee.",
                    )
            elif ancestors == ["'self'"]:
                return (
                    "blocked",
                    "This page sends Content-Security-Policy: frame-ancestors 'self' and only embeds on its own origin.",
                )
            else:
                return (
                    "blocked",
                    "This page restricts which origins may embed it via Content-Security-Policy.",
                )

    return ("supported", None)


def probe_external_website_embeddability(
    embed_url: str,
    *,
    frontend_origin: str | None = None,
    resolver: Callable[..., list[Any]] | None = None,
    request_fn: Callable[..., Any] | None = None,
    timeout_seconds: float = 2.5,
) -> dict[str, Any]:
    """Perform a bounded, SSRF-guarded header pre-check to surface upstream iframe policies cleanly."""
    current_url = embed_url
    do_request = request_fn or http_requests.head
    max_redirects = 2

    for _ in range(max_redirects + 1):
        parsed = urllib.parse.urlparse(current_url)
        host = (parsed.hostname or "").strip(".").lower()
        if parsed.scheme.lower() != "https":
            return {
                "embeddableStatus": "blocked",
                "blockReason": "Only HTTPS targets can be embedded.",
            }
        # Enforce allowlist on every redirect target as well.
        _match_allowed_domain(host)
        _assert_public_dns_target(host, resolver=resolver)

        try:
            resp = do_request(
                current_url,
                timeout=timeout_seconds,
                allow_redirects=False,
                headers={"User-Agent": "Movbee-ExternalEmbedCheck/1.0"},
            )
        except Exception:
            return {"embeddableStatus": "unknown", "blockReason": None}

        status_code = int(getattr(resp, "status_code", 0) or 0)
        headers = dict(getattr(resp, "headers", {}) or {})
        if status_code in (301, 302, 303, 307, 308):
            location = headers.get("Location") or headers.get("location")
            if not location:
                return {"embeddableStatus": "unknown", "blockReason": None}
            next_url = urllib.parse.urljoin(current_url, str(location))
            next_parsed = urllib.parse.urlparse(next_url)
            if next_parsed.scheme.lower() != "https":
                return {
                    "embeddableStatus": "blocked",
                    "blockReason": "Upstream redirect downgraded away from HTTPS.",
                }
            current_url = next_url
            continue

        status, reason = inspect_framing_headers(headers, frontend_origin=frontend_origin)
        if status == "blocked":
            return {"embeddableStatus": "blocked", "blockReason": reason}
        if status_code >= 400 and status_code not in (405,):
            # 405 Method Not Allowed on HEAD is common on valid pages; 401/403/404 are flagged gently.
            if status_code in (401, 403):
                return {
                    "embeddableStatus": "unknown",
                    "blockReason": None,
                }
            if status_code >= 500 or status_code == 404:
                return {
                    "embeddableStatus": "blocked",
                    "blockReason": f"The destination returned HTTP {status_code}. Open the page directly in a new tab instead.",
                }
        return {"embeddableStatus": "supported", "blockReason": None}

    return {"embeddableStatus": "unknown", "blockReason": None}
