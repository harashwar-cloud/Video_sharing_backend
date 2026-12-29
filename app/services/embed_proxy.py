"""Ad-stripping embed proxy for online-movie iframes.

Fetches the provider player page server-side, removes ad scripts / ad
iframes / popups, rewrites relative asset URLs to absolute ones, and
returns the cleaned HTML. The frontend iframe loads
``/api/embed-proxy?url=<player-url>`` instead of the raw provider URL,
so ads never load inside the room.
"""

from __future__ import annotations

import os
import re
import urllib.parse

import httpx

from .external_website_service import _has_control_chars
from .nexstream_provider import validate_nexstream_base_url

# Hosts / URL fragments that identify ad / popunder networks.
_AD_PATTERNS = re.compile(
    r"googlesyndication|doubleclick|adnxs|adsystem|popcash|popads|propellerads|"
    r"hilltopads|adsterra|exoclick|trafficjunky|clickadu|adcash|bidvertiser|"
    r"revcontent|taboola|outbrain|mgid|zergnet|pushengage|onesignal|"
    r"exads|vidoom|vidverto|adcash|smartads|adskeeper|ad-maven|"
    r"cdn\.traffic|adserver|/ads?[/\\.]|adn\.",
    re.IGNORECASE,
)

_SCRIPT_RE = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.IGNORECASE | re.DOTALL)
_SCRIPT_SELF_RE = re.compile(r"<script\b[^>]*/\s*>", re.IGNORECASE)
_IFRAME_RE = re.compile(r"<iframe\b[^>]*>.*?</iframe\s*>", re.IGNORECASE | re.DOTALL)
_IFRAME_SELF_RE = re.compile(r"<iframe\b[^>]*/\s*>", re.IGNORECASE)
_LINK_RE = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
_META_REFRESH_RE = re.compile(
    r"<meta\b[^>]*http-equiv\s*=\s*[\"']?refresh[\"']?[^>]*>", re.IGNORECASE
)
_ON_ATTR_RE = re.compile(
    r"\s+on(?:click|load|mouseover|mousedown|mouseup|dblclick|contextmenu|"
    r"touchstart|touchend|auxclick)\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)",
    re.IGNORECASE,
)
_SRC_HREF_RE = re.compile(
    r"((?:src|href|poster)\s*=\s*[\"'])([^\"']+)([\"'])", re.IGNORECASE
)
_BASE_RE = re.compile(r"<base\b[^>]*>", re.IGNORECASE)


def _absolutize(match: re.Match, base: str) -> str:
    prefix, url, quote = match.group(1), match.group(2), match.group(3)
    if url.startswith(("http://", "https://", "data:", "javascript:", "#", "mailto:")):
        return match.group(0)
    return f"{prefix}{urllib.parse.urljoin(base, url)}{quote}"


_HEAD_OPEN_RE = re.compile(r"<head\b[^>]*>", re.IGNORECASE)

_NEXSTREAM_SHIM = (
    "<script>"
    "(function(){"
    "try{"
    "var p=window.location.pathname;"
    "var s=p.replace(/^\\/embed\\/nexstream(?=\\/embed\\/)/i,'');"
    "if(s!==p){window.history.replaceState(null,'',s+window.location.search+window.location.hash);}"
    "}catch(e){}"
    "try{"
    "var of=window.fetch.bind(window);"
    "window.fetch=function(input,init){"
    "if(typeof input==='string'&&/^\\/api\\/(?:movie|tv)\\//i.test(input)){"
    "input='https://api.codespecters.com'+input;"
    "}"
    "return of(input,init);"
    "};"
    "}catch(e){}"
    "})();"
    "</script>"
)

_VIDSRC_SHIM = (
    "<script>"
    "(function(){"
    "try{"
    "var tk=new URLSearchParams(window.location.search).get('token')||'';"
    "var of=window.fetch.bind(window);"
    "window.fetch=function(input,init){"
    "if(typeof input==='string'&&input.indexOf('/vs_src.php')>=0){"
    "var rel=input.replace(/^https?:\\/\\/[^/]+/i,'');"
    "var sep=rel.indexOf('?')>=0?'&':'?';"
    "input='/embed/vidsrc'+rel+(tk&&rel.indexOf('token=')<0?sep+'token='+encodeURIComponent(tk):'');"
    "}"
    "return of(input,init);"
    "};"
    "}catch(e){}"
    "})();"
    "</script>"
)


def _inject_head_shim(html: str, shim: str) -> str:
    if _HEAD_OPEN_RE.search(html):
        return _HEAD_OPEN_RE.sub(lambda m: f"{m.group(0)}\n{shim}", html, count=1)
    return f"{shim}\n{html}"


def strip_ads(html: str, base_url: str, *, provider: str = "") -> str:
    """Remove ad/popunder markup from a fetched player page."""
    html = _BASE_RE.sub("", html)
    html = _META_REFRESH_RE.sub("", html)

    def _keep_script(m: re.Match) -> str:
        block = m.group(0)
        # External ad loader scripts (src= ad host) are always removed.
        src_m = re.search(r"\bsrc\s*=\s*[\"']([^\"']+)[\"']", block, re.IGNORECASE)
        if src_m and _AD_PATTERNS.search(src_m.group(1)):
            return ""
        # Inline scripts: only remove short pure-ad blocks. Player pages
        # (e.g. NexStream) mention ad networks inside their main player
        # script, so a long block must be kept or the player never runs.
        if _AD_PATTERNS.search(block) and len(block) < 3000:
            return ""
        return block

    html = _SCRIPT_RE.sub(_keep_script, html)
    html = _SCRIPT_SELF_RE.sub(
        lambda m: "" if _AD_PATTERNS.search(m.group(0)) else m.group(0), html
    )

    def _keep_iframe(m: re.Match) -> str:
        block = m.group(0)
        return "" if _AD_PATTERNS.search(block) else block

    html = _IFRAME_RE.sub(_keep_iframe, html)
    html = _IFRAME_SELF_RE.sub(
        lambda m: "" if _AD_PATTERNS.search(m.group(0)) else m.group(0), html
    )
    html = _LINK_RE.sub(
        lambda m: "" if _AD_PATTERNS.search(m.group(0)) else m.group(0), html
    )
    html = _ON_ATTR_RE.sub("", html)
    html = _SRC_HREF_RE.sub(lambda m: _absolutize(m, base_url), html)

    # Neutralise popunder calls left in inline handlers / scripts.
    html = re.sub(
        r"window\.open\s*\([^)]*\)\s*;?", "", html, flags=re.IGNORECASE
    )

    host = (urllib.parse.urlparse(base_url).hostname or "").lower()
    if provider == "nexstream" or "codespecters.com" in host:
        nx_ok, nx_base = validate_nexstream_base_url(os.getenv("NEXSTREAM_BASE_URL"))
        nx_origin = nx_base if nx_ok and nx_base else "https://api.codespecters.com"
        shim = _NEXSTREAM_SHIM.replace("https://api.codespecters.com", nx_origin)
        html = _inject_head_shim(html, shim)
    elif provider == "vidsrc" or "vsembed.su" in host:
        html = _inject_head_shim(html, _VIDSRC_SHIM)
    return html


async def fetch_vidsrc_source_json(query: dict[str, str]) -> tuple[int, str, bytes]:
    """Relay same-origin VidSrc /vs_src.php JSON requests server-side."""
    fwd = {k: v for k, v in query.items() if k.lower() != "token"}
    upstream = "https://vsembed.su/vs_src.php"
    if fwd:
        upstream = f"{upstream}?{urllib.parse.urlencode(fwd)}"
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(12.0, connect=5.0),
            follow_redirects=True,
            max_redirects=3,
        ) as client:
            resp = await client.get(
                upstream,
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/126.0 Safari/537.36"
                    ),
                    "Referer": "https://vsembed.su/",
                    "Origin": "https://vsembed.su",
                    "Accept": "application/json,text/plain,*/*",
                },
            )
            ct = resp.headers.get("content-type", "application/json").split(";")[0]
            return resp.status_code, ct, resp.content
    except httpx.HTTPError:
        return 502, "application/json", b'{"error":"upstream unreachable"}'


def is_safe_proxy_url(url: str) -> bool:
    if not url or len(url) > 2048 or _has_control_chars(url):
        return False
    parsed = urllib.parse.urlparse(url)
    return (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and not parsed.username
        and not parsed.password
    )


# Provider base URLs for the path-based proxy. The player JS reads
# window.location.pathname (e.g. /embed/movie/603), so the proxy must be
# served at that exact path — not at /api/embed-proxy?url=...
_PROVIDER_BASES = {
    "vidsrc": "https://vsembed.su",
    "nexstream": "https://api.codespecters.com",
}

_PATH_RE = re.compile(r"^/embed/(movie|tv)/(\d+)(?:/(\d+)/(\d+))?$")


def _get_provider_base(provider: str) -> str | None:
    if provider == "nexstream":
        ok, clean = validate_nexstream_base_url(os.getenv("NEXSTREAM_BASE_URL"))
        return clean if ok and clean else _PROVIDER_BASES["nexstream"]
    return _PROVIDER_BASES.get(provider)


async def fetch_clean_embed_by_path(
    path: str, query: dict[str, str], provider: str
) -> tuple[int, str, str]:
    """Fetch + clean the player at a real embed path (e.g. /embed/movie/603)."""
    match = _PATH_RE.match(path)
    if not match:
        return 400, "text/plain", "Invalid embed path"
    media_type, tmdb_id, season, episode = match.groups()
    if media_type == "movie" and (season or episode):
        return 400, "text/plain", "Invalid embed path for movie"
    if media_type == "tv" and not (season and episode):
        return 400, "text/plain", "Invalid embed path for tv"
    base = _get_provider_base(provider)
    if not base:
        return 400, "text/plain", "Unknown embed provider"
    clean_query = {k: v for k, v in (query or {}).items() if k.lower() != "token"}
    upstream = f"{base}{path}"
    if clean_query:
        upstream = f"{upstream}?{urllib.parse.urlencode(clean_query)}"
    return await fetch_clean_embed(upstream, provider=provider)


async def fetch_clean_embed(url: str, *, provider: str = "") -> tuple[int, str, str]:
    """Return (status, content_type, body) for the ad-stripped page."""
    if not is_safe_proxy_url(url):
        return 400, "text/plain", "Invalid embed URL"
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(15.0, connect=5.0),
            follow_redirects=True,
            max_redirects=5,
        ) as client:
            resp = await client.get(
                url,
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/126.0 Safari/537.36"
                    ),
                    "Accept": "text/html,application/xhtml+xml",
                },
            )
            resp.raise_for_status()
            final_url = str(resp.url)
            content_type = resp.headers.get("content-type", "text/html")
            if "text/html" not in content_type:
                return 502, "text/plain", "Embed URL did not return HTML"
            body = strip_ads(resp.text, final_url, provider=provider)
            return 200, "text/html; charset=utf-8", body
    except httpx.HTTPError:
        return 502, "text/plain", "Embed provider unreachable"
