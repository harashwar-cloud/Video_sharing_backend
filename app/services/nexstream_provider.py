"""
Isolated NexStream playback-provider adapter (STRICTLY DISABLED BY CONFIGURATION).

Documented supplied upstream routes (retained strictly as architectural documentation only):
- Movie embed route:    /embed/movie/{tmdbId}
- TV embed route:       /embed/tv/{tmdbId}/{season}/{episode}
- Start position param: progress (seconds query parameter)

Documented authentication limitation:
- CodeSpecter/NexStream ONLY documents passing `apikey` directly as a query parameter
  inside the client browser iframe URL (`https://api.codespecters.com/embed/...?apikey=...`).
- No official signed embed token, OAuth token exchange, or backend-only stream resolution API
  exists. Putting `apikey` in an iframe `src` exposes the credential to every viewer browser.
- No verified distributor/copyright authorization or first-party postMessage playback-control SDK
  has been established. Therefore, NexStream MUST remain disabled until a verified, secure
  provider configuration is available.
"""

from __future__ import annotations

import hashlib
import logging
import os
import urllib.parse
from typing import Any, Callable
import requests as http_requests

logger = logging.getLogger("movbee.nexstream")

NEXSTREAM_PROVIDER_ID = "nexstream"
NEXSTREAM_PROVIDER_LABEL = "NexStream (Disabled Placeholder)"
NEXSTREAM_DEFAULT_BASE_URL = "https://api.codespecters.com"
NEXSTREAM_MOVIE_ROUTE_TEMPLATE = "/embed/movie/{tmdbId}"
NEXSTREAM_TV_ROUTE_TEMPLATE = "/embed/tv/{tmdbId}/{season}/{episode}"
NEXSTREAM_PROGRESS_PARAM = "progress"

# Internal non-configurable capability attestation: CodeSpecter/NexStream publishes no verified SDK.
_CONTROL_SDK_VERIFIED_BY_PROVIDER = False

# SHA-256 digest of a known public documentation example key (kept hashed so no literal demo key is stored).
_PUBLIC_DEMO_KEY_SHA256 = "9e1c18a50b02b42dcbd2b8c60b9b1f9afa0a0860a1740282771ffc068da7043a"
_PLACEHOLDER_PREFIXES = (
    "paste_",
    "replace_",
    "your_",
    "changeme",
    "example",
    "dummy",
    "demo",
    "test_placeholder",
)


def is_placeholder_or_demo_nexstream_key(raw_key: str | None) -> bool:
    """Return True if key is missing, malformed, a template placeholder, or a documentation demo key."""
    if not isinstance(raw_key, str):
        return True
    key = raw_key.strip()
    if not key or len(key) < 12 or len(key) > 256:
        return True
    if any(ch.isspace() or ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in key):
        return True
    if (key.startswith("[") and key.endswith("]")) or (key.startswith("{") and key.endswith("}")):
        return True
    lower = key.lower()
    if lower in {"none", "null", "undefined", "false", "true"}:
        return True
    if any(lower.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES):
        return True
    if hashlib.sha256(key.encode("utf-8")).hexdigest() == _PUBLIC_DEMO_KEY_SHA256:
        return True
    return False


def validate_nexstream_base_url(raw_url: str | None) -> tuple[bool, str | None]:
    """Validate that NEXSTREAM_BASE_URL is a clean HTTPS base origin with no embedded credentials."""
    clean = (raw_url or NEXSTREAM_DEFAULT_BASE_URL).strip().rstrip("/")
    if not clean or any(ch.isspace() or ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in clean):
        return False, None
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() != "https" or not parsed.netloc or not parsed.hostname:
        return False, None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False, None
    return True, f"https://{parsed.netloc}{parsed.path}".rstrip("/")


def _parse_bool_env(name: str, default: bool = False) -> bool:
    raw = (os.getenv(name) or "").strip().lower()
    if not raw:
        return default
    return raw == "true"


def is_nexstream_control_sdk_supported() -> bool:
    """Resolve control-SDK capability dynamically; defaults to False and stays False unless verified."""
    enabled_flag = _parse_bool_env("NEXSTREAM_ENABLED", False)
    verified_flag = _parse_bool_env("NEXSTREAM_VERIFIED_AUTHORIZATION", False)
    sdk_env_flag = _parse_bool_env("NEXSTREAM_SUPPORTS_CONTROL_SDK", False)
    return bool(enabled_flag and verified_flag and sdk_env_flag and _CONTROL_SDK_VERIFIED_BY_PROVIDER)


def get_nexstream_public_status() -> dict[str, Any]:
    """Return non-secret configuration state and documented routes for UI diagnostics."""
    enabled_flag = _parse_bool_env("NEXSTREAM_ENABLED", False)
    verified_flag = _parse_bool_env("NEXSTREAM_VERIFIED_AUTHORIZATION", False)
    raw_key = os.getenv("NEXSTREAM_API_KEY") or ""
    has_non_empty_env = bool(raw_key.strip())
    is_invalid_placeholder = has_non_empty_env and is_placeholder_or_demo_nexstream_key(raw_key)
    has_valid_key = has_non_empty_env and not is_invalid_placeholder
    base_url_valid, _ = validate_nexstream_base_url(os.getenv("NEXSTREAM_BASE_URL"))

    # Authorization gate: NEVER active while verification/key/URL/enable flags are unsatisfied.
    active = bool(enabled_flag and verified_flag and has_valid_key and base_url_valid)
    supports_control_sdk = bool(active and is_nexstream_control_sdk_supported())

    disabled_reason: str | None = None
    if not active:
        if not verified_flag:
            disabled_reason = (
                "Disabled until provider content authorization, distribution rights, embedding "
                "permissions, and a backend-safe authentication mechanism are verified. Synchronized "
                "playback controls are unsupported."
            )
        elif not enabled_flag:
            disabled_reason = "NexStream is disabled by configuration (NEXSTREAM_ENABLED=false)."
        elif is_invalid_placeholder:
            disabled_reason = (
                "NexStream API key uses a placeholder or demo value; configure a private valid key."
            )
        elif not has_valid_key:
            disabled_reason = "NexStream API key is missing or invalid (NEXSTREAM_API_KEY)."
        else:
            disabled_reason = "NexStream base URL configuration is invalid."

    return {
        "providerId": NEXSTREAM_PROVIDER_ID,
        "providerLabel": NEXSTREAM_PROVIDER_LABEL,
        "enabled": active,
        "configured": has_valid_key,
        "hasPlaceholderOrDemoKey": is_invalid_placeholder,
        "baseUrlValid": base_url_valid,
        "authorizationVerified": verified_flag,
        "supportsControlSdk": supports_control_sdk,
        "syncSupported": supports_control_sdk,
        "authenticationMechanism": "iframe_query_param",
        "requiresClientExposedApiKey": True,
        "documentedRoutes": {
            "movie": NEXSTREAM_MOVIE_ROUTE_TEMPLATE,
            "tv": NEXSTREAM_TV_ROUTE_TEMPLATE,
            "startPositionParam": NEXSTREAM_PROGRESS_PARAM,
        },
        "disabledReason": disabled_reason,
    }


def validate_nexstream_config_at_startup() -> dict[str, Any]:
    """
    Validate NexStream configuration during FastAPI lifespan startup cleanly
    without failing boot or leaking API keys/URLs in logs.
    """
    status = get_nexstream_public_status()
    enabled_requested = _parse_bool_env("NEXSTREAM_ENABLED", False)
    if not enabled_requested:
        logger.info(
            "NexStream adapter disabled by configuration (NEXSTREAM_ENABLED=false, sdk=%s).",
            status["supportsControlSdk"],
        )
    elif not status["enabled"]:
        logger.warning(
            "NEXSTREAM_ENABLED=true ignored by safety gate (%s).",
            status["disabledReason"] or "unverified provider",
        )
    else:
        logger.info("NexStream adapter verified and configured.")
    return status


def build_documented_nexstream_route_preview(
    *,
    media_type: str,
    tmdb_id: int,
    season: int | None = None,
    episode: int | None = None,
    progress_seconds: float | int = 0,
) -> str:
    """
    Validate inputs strictly and format the relative route pattern WITHOUT base host or API key
    so secrets are never embedded or exposed while disabled.
    """
    mt = (media_type or "").strip().lower()
    if mt not in ("movie", "tv"):
        raise ValueError("media_type must be 'movie' or 'tv'.")

    if isinstance(tmdb_id, bool) or not isinstance(tmdb_id, int) or tmdb_id < 1 or tmdb_id > 999_999_999:
        raise ValueError("tmdb_id must be a positive integer within TMDB range.")

    if mt == "tv":
        s_val = 1 if season is None else season
        e_val = 1 if episode is None else episode
        if isinstance(s_val, bool) or not isinstance(s_val, int) or s_val < 0 or s_val > 200:
            raise ValueError("season must be between 0 and 200.")
        if isinstance(e_val, bool) or not isinstance(e_val, int) or e_val < 1 or e_val > 2000:
            raise ValueError("episode must be between 1 and 2000.")
        route = NEXSTREAM_TV_ROUTE_TEMPLATE.format(tmdbId=tmdb_id, season=s_val, episode=e_val)
    else:
        route = NEXSTREAM_MOVIE_ROUTE_TEMPLATE.format(tmdbId=tmdb_id)

    try:
        prog_num = float(progress_seconds or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("progress_seconds must be numeric.") from exc
    if prog_num < 0 or prog_num > 86400:
        raise ValueError("progress_seconds must be between 0 and 86400.")
    safe_progress = int(prog_num)
    if safe_progress > 0:
        return f"{route}?{NEXSTREAM_PROGRESS_PARAM}={safe_progress}"
    return route


def validate_nexstream_key_server_side(
    *,
    http_head_fn: Callable[..., Any] | None = None,
    timeout_seconds: float = 3.5,
) -> dict[str, Any]:
    """
    Optional server-only key validation utility for future verified rollout.
    Handles missing, placeholder, demo, HTTP 401/403/404/429/5xx, timeout, and connection failures
    cleanly without logging or returning NEXSTREAM_API_KEY or complete URLs.
    Never performs upstream requests while NexStream authorization/activation is disabled.
    """
    status = get_nexstream_public_status()
    if status["hasPlaceholderOrDemoKey"]:
        return {
            "valid": False,
            "expired": False,
            "status": "placeholder_or_demo_key",
            "detail": "NexStream API key cannot use a placeholder or public documentation demo key.",
        }
    if not status["configured"]:
        return {
            "valid": False,
            "expired": False,
            "status": "missing_key",
            "detail": "NEXSTREAM_API_KEY is not configured.",
        }
    if not status["baseUrlValid"]:
        return {
            "valid": False,
            "expired": False,
            "status": "invalid_base_url",
            "detail": "NEXSTREAM_BASE_URL must be a valid HTTPS origin.",
        }
    if not status["enabled"]:
        return {
            "valid": False,
            "expired": False,
            "status": "disabled",
            "detail": status["disabledReason"],
        }

    api_key = (os.getenv("NEXSTREAM_API_KEY") or "").strip()
    _, clean_base = validate_nexstream_base_url(os.getenv("NEXSTREAM_BASE_URL"))
    requester = http_head_fn or http_requests.head
    probe_url = f"{clean_base}/embed/movie/597"

    try:
        resp = requester(
            probe_url,
            params={"apikey": api_key},
            timeout=timeout_seconds,
            allow_redirects=False,
            headers={"User-Agent": "Movbee-ProviderCheck/1.0"},
        )
        code = int(getattr(resp, "status_code", 0) or 0)
        if code in (401, 403):
            logger.warning("NexStream API key expired or rejected with HTTP %s", code)
            return {
                "valid": False,
                "expired": True,
                "status": "key_expired",
                "detail": "Provider API key is expired, restricted, or unauthorized.",
            }
        if code == 404:
            return {
                "valid": False,
                "expired": False,
                "status": "not_found",
                "detail": "Requested provider embed route returned HTTP 404.",
            }
        if code == 429:
            return {
                "valid": False,
                "expired": False,
                "status": "rate_limited",
                "detail": "Provider rate limit reached (HTTP 429).",
            }
        if 500 <= code < 600:
            return {
                "valid": False,
                "expired": False,
                "status": "upstream_server_error",
                "detail": f"Provider server error (HTTP {code}).",
            }
        if 200 <= code < 400:
            return {"valid": True, "expired": False, "status": "ok", "detail": "Provider reachable."}
        return {
            "valid": False,
            "expired": False,
            "status": "upstream_error",
            "detail": f"Provider returned HTTP {code}.",
        }
    except http_requests.Timeout:
        logger.warning("NexStream validation timed out cleanly")
        return {
            "valid": False,
            "expired": False,
            "status": "timeout",
            "detail": "Provider validation request timed out cleanly.",
        }
    except Exception as exc:
        logger.warning("NexStream validation failed cleanly (%s)", type(exc).__name__)
        return {
            "valid": False,
            "expired": False,
            "status": "unreachable",
            "detail": "Unable to reach provider endpoint cleanly.",
        }


class NexStreamProvider:
    """Disabled NexStream adapter enforcing strict authorization, config, and parameter validation."""

    provider_id = NEXSTREAM_PROVIDER_ID
    provider_label = NEXSTREAM_PROVIDER_LABEL

    def resolve(
        self,
        *,
        media_type: str,
        tmdb_id: int,
        season: int | None = None,
        episode: int | None = None,
        progress_seconds: float = 0.0,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        status = get_nexstream_public_status()
        route_preview: str | None = None
        validation_error: str | None = None
        try:
            route_preview = build_documented_nexstream_route_preview(
                media_type=media_type,
                tmdb_id=tmdb_id,
                season=season,
                episode=episode,
                progress_seconds=progress_seconds,
            )
        except ValueError as exc:
            validation_error = str(exc)

        # Keep playback strictly disabled until content authorization AND secure non-exposed auth exist;
        # never emit query-key iframe URLs or assert control-SDK support.
        return {
            "providerId": self.provider_id,
            "providerLabel": self.provider_label,
            "sourceKind": "unavailable",
            "playbackTransport": "none",
            "playable": False,
            "fullTitlePlayback": False,
            "syncSupported": False,
            "supportsControlSdk": False,
            "enabled": False,
            "mediaUrl": None,
            "youtubeVideoId": None,
            "embedOrigin": None,
            "documentedRoutePattern": route_preview,
            "attribution": None,
            "externalUrl": None,
            "unavailableReason": validation_error or status["disabledReason"],
        }
