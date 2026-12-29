"""Dedicated read-through NetMirror availability, framing-header, and URL validation adapter."""

from __future__ import annotations

import socket
import time
import urllib.parse
from typing import Any, Callable
import requests as http_requests

from .external_website_service import (
    ExternalWebsiteValidationError,
    _assert_public_dns_target,
    _has_control_chars,
    _sanitize_query_pairs,
    inspect_framing_headers,
)

NETMIRROR_ALLOWED_HOSTS = frozenset({"netmirror.gold", "www.netmirror.gold"})
NETMIRROR_DEFAULT_URL = "https://netmirror.gold/"


class NetMirrorValidationError(ValueError):
    """Raised when a submitted NetMirror URL violates strict domain or safety rules."""


def validate_netmirror_url(raw_url: str | None) -> dict[str, str]:
    """Validate that the URL strictly targets https://netmirror.gold/ without tokens or credentials."""
    candidate = (raw_url or NETMIRROR_DEFAULT_URL).strip()
    if not candidate:
        candidate = NETMIRROR_DEFAULT_URL
    if len(candidate) > 2048:
        raise NetMirrorValidationError("NetMirror URL is too long (maximum 2048 characters).")
    if _has_control_chars(candidate) or any(ch in candidate for ch in (" ", "\t", "\\")):
        raise NetMirrorValidationError("NetMirror URL contains invalid whitespace or control characters.")

    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme.lower() != "https":
        raise NetMirrorValidationError("Only HTTPS URLs are permitted for NetMirror (https://netmirror.gold/...).")
    if parsed.username is not None or parsed.password is not None:
        raise NetMirrorValidationError("NetMirror URLs must not contain embedded credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise NetMirrorValidationError("Invalid port specified in NetMirror URL.") from exc
    if port is not None and port != 443:
        raise NetMirrorValidationError("Only standard HTTPS port 443 is permitted for NetMirror.")

    host = (parsed.hostname or "").strip(".").lower()
    if host not in NETMIRROR_ALLOWED_HOSTS:
        raise NetMirrorValidationError(
            "Dedicated NetMirror integration only accepts URLs on https://netmirror.gold/."
        )

    try:
        query_pairs = _sanitize_query_pairs(parsed.query)
    except ExternalWebsiteValidationError as exc:
        raise NetMirrorValidationError(str(exc)) from exc

    encoded_query = urllib.parse.urlencode(query_pairs)
    clean_path = parsed.path or "/"
    canonical_url = urllib.parse.urlunparse(("https", host, clean_path, "", encoded_query, ""))
    return {
        "url": canonical_url,
        "domain": host,
    }


def probe_netmirror_availability(
    url: str,
    *,
    frontend_origin: str | None = None,
    resolver: Callable[..., list[Any]] | None = None,
    request_fn: Callable[..., Any] | None = None,
    get_fn: Callable[..., Any] | None = None,
    timeout_seconds: float = 3.5,
) -> dict[str, Any]:
    """
    Truthfully verify DNS, HTTPS reachability, and iframe headers for https://netmirror.gold/.
    Never bypasses DNS failures, X-Frame-Options, CSP frame-ancestors, or upstream protections.
    """
    validated = validate_netmirror_url(url)
    current_url = validated["url"]
    current_host = validated["domain"]
    checked_at_ms = int(time.time() * 1000)

    head_request = request_fn or http_requests.head
    get_request = get_fn or http_requests.get
    headers_req = {"User-Agent": "Movbee-NetMirrorCheck/1.0"}

    for _hop in range(3):
        parsed = urllib.parse.urlparse(current_url)
        host = (parsed.hostname or "").strip(".").lower()
        if parsed.scheme.lower() != "https" or host not in NETMIRROR_ALLOWED_HOSTS:
            return {
                "url": validated["url"],
                "domain": current_host,
                "status": "blocked_by_headers",
                "reachable": False,
                "embeddable": False,
                "dnsResolved": True,
                "httpsReachable": False,
                "httpStatus": None,
                "officialEmbeddingPermitted": False,
                "reason": "NetMirror redirected outside netmirror.gold or away from HTTPS and will not be embedded.",
                "blockReason": "Unsafe or off-domain redirect rejected.",
                "checkedAtMs": checked_at_ms,
            }

        # Step 1: Real DNS + SSRF public IP check (no bypass)
        try:
            _assert_public_dns_target(host, resolver=resolver)
        except ExternalWebsiteValidationError as exc:
            return {
                "url": validated["url"],
                "domain": host,
                "status": "unavailable",
                "reachable": False,
                "embeddable": False,
                "dnsResolved": False,
                "httpsReachable": False,
                "httpStatus": None,
                "officialEmbeddingPermitted": False,
                "reason": str(exc),
                "blockReason": "SSRF / restricted address check failed.",
                "checkedAtMs": checked_at_ms,
            }
        except OSError:
            return {
                "url": validated["url"],
                "domain": host,
                "status": "unavailable",
                "reachable": False,
                "embeddable": False,
                "dnsResolved": False,
                "httpsReachable": False,
                "httpStatus": None,
                "officialEmbeddingPermitted": False,
                "reason": (
                    f"Domain '{host}' could not be resolved via DNS (NXDOMAIN / domain suspended or offline). "
                    "NetMirror cannot be loaded right now."
                ),
                "blockReason": "DNS resolution failed (NXDOMAIN or unreachable DNS).",
                "checkedAtMs": checked_at_ms,
            }

        # Step 2: HTTPS reachability check (HEAD, fallback GET headers if 405 Method Not Allowed)
        try:
            resp = head_request(
                current_url,
                timeout=timeout_seconds,
                allow_redirects=False,
                headers=headers_req,
            )
            status_code = int(getattr(resp, "status_code", 0) or 0)
            if status_code == 405 and request_fn is None:
                resp = get_request(
                    current_url,
                    timeout=timeout_seconds,
                    allow_redirects=False,
                    stream=True,
                    headers=headers_req,
                )
                status_code = int(getattr(resp, "status_code", 0) or 0)
                if hasattr(resp, "close"):
                    resp.close()
        except Exception as exc:
            return {
                "url": validated["url"],
                "domain": host,
                "status": "unavailable",
                "reachable": False,
                "embeddable": False,
                "dnsResolved": True,
                "httpsReachable": False,
                "httpStatus": None,
                "officialEmbeddingPermitted": False,
                "reason": f"HTTPS connection to '{host}' failed or timed out ({type(exc).__name__}).",
                "blockReason": "HTTPS request could not reach NetMirror.",
                "checkedAtMs": checked_at_ms,
            }

        resp_headers = dict(getattr(resp, "headers", {}) or {})
        if status_code in (301, 302, 303, 307, 308):
            location = resp_headers.get("Location") or resp_headers.get("location")
            if not location:
                return {
                    "url": validated["url"],
                    "domain": host,
                    "status": "unavailable",
                    "reachable": False,
                    "embeddable": False,
                    "dnsResolved": True,
                    "httpsReachable": False,
                    "httpStatus": status_code,
                    "officialEmbeddingPermitted": False,
                    "reason": f"NetMirror returned incomplete redirect HTTP {status_code}.",
                    "blockReason": "Incomplete redirect response.",
                    "checkedAtMs": checked_at_ms,
                }
            current_url = urllib.parse.urljoin(current_url, str(location))
            continue

        if status_code >= 400 or status_code == 0:
            return {
                "url": validated["url"],
                "domain": host,
                "status": "unavailable",
                "reachable": False,
                "embeddable": False,
                "dnsResolved": True,
                "httpsReachable": False,
                "httpStatus": status_code or None,
                "officialEmbeddingPermitted": False,
                "reason": (
                    f"NetMirror returned HTTP {status_code} (access restricted, anti-bot protection, or upstream outage)."
                ),
                "blockReason": f"HTTP {status_code} prevents verified embedded playback.",
                "checkedAtMs": checked_at_ms,
            }

        # Step 3: Framing header check (X-Frame-Options & CSP frame-ancestors)
        frame_status, frame_reason = inspect_framing_headers(
            resp_headers,
            frontend_origin=frontend_origin,
        )
        if frame_status == "blocked":
            return {
                "url": current_url,
                "domain": host,
                "status": "blocked_by_headers",
                "reachable": True,
                "embeddable": False,
                "dnsResolved": True,
                "httpsReachable": True,
                "httpStatus": status_code,
                "officialEmbeddingPermitted": False,
                "reason": frame_reason or "NetMirror framing headers prohibit iframe embedding.",
                "blockReason": frame_reason,
                "checkedAtMs": checked_at_ms,
            }

        return {
            "url": current_url,
            "domain": host,
            "status": "available_embeddable",
            "reachable": True,
            "embeddable": True,
            "dnsResolved": True,
            "httpsReachable": True,
            "httpStatus": status_code,
            "officialEmbeddingPermitted": True,
            "reason": (
                f"Verified HTTPS {status_code} reachability on '{host}' with no X-Frame-Options or CSP frame-ancestors block."
            ),
            "blockReason": None,
            "checkedAtMs": checked_at_ms,
        }

    return {
        "url": validated["url"],
        "domain": current_host,
        "status": "unavailable",
        "reachable": False,
        "embeddable": False,
        "dnsResolved": True,
        "httpsReachable": False,
        "httpStatus": None,
        "officialEmbeddingPermitted": False,
        "reason": "Too many redirects while probing NetMirror.",
        "blockReason": "Redirect loop prevented availability verification.",
        "checkedAtMs": checked_at_ms,
    }


from .netmirror_metadata import (  # noqa: E402, F401
    NetMirrorMetadataError,
    clear_netmirror_search_state,
    normalize_search_query,
    normalize_suggest_item,
    resolve_netmirror_metadata_base,
    search_netmirror_metadata,
)
