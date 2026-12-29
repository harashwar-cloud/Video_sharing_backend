"""Pluggable authorized playback-provider interface cleanly separated from TMDB catalog discovery."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from dataclasses import asdict, dataclass
from typing import Any, Protocol

from .external_website_service import (
    _has_control_chars,
    _YOUTUBE_ID_RE,
)
from .netmirror_multi_audio import (
    fetch_variants as fetch_netmirror_variants,
    get_netmirror_api_base,
    resolve_stream as resolve_netmirror_stream,
)
from .netmirror_service import (
    NETMIRROR_DEFAULT_URL,
    probe_netmirror_availability,
)
from .nexstream_provider import NexStreamProvider
from .tmdb_service import JUSTWATCH_ATTRIBUTION_TEXT

YOUTUBE_EMBED_ORIGIN = "https://www.youtube-nocookie.com"
_MEDIA_EXT_RE = re.compile(r"\.(?:mp4|webm|m4v|m3u8|ogv)(?:\?|$)", re.IGNORECASE)


@dataclass(frozen=True)
class ResolvedMovieSource:
    """Normalized playback source contract returned to clients (never contains private secrets)."""

    providerId: str
    providerLabel: str
    sourceKind: str  # "full_licensed" | "public_domain" | "official_trailer" | "external_watch_link" | "unavailable"
    playbackTransport: str  # "html5_video" | "youtube_iframe" | "verified_iframe" | "none"
    playable: bool
    fullTitlePlayback: bool
    syncSupported: bool
    supportsControlSdk: bool
    enabled: bool = True
    mediaUrl: str | None = None
    youtubeVideoId: str | None = None
    embedOrigin: str | None = None
    attribution: str | None = None
    externalUrl: str | None = None
    unavailableReason: str | None = None
    documentedRoutePattern: str | None = None
    qualityLabel: str | None = None
    fallbackUrls: list[str] | None = None
    availableLanguages: list[str] | None = None
    selectedLanguage: str | None = None
    dubs: list[dict[str, Any]] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class MoviePlaybackProvider(Protocol):
    provider_id: str
    provider_label: str

    def resolve(
        self,
        *,
        media_type: str,
        tmdb_id: int,
        season: int | None = None,
        episode: int | None = None,
        progress_seconds: float = 0.0,
        details: dict[str, Any] | None = None,
        frontend_origin: str | None = None,
    ) -> dict[str, Any] | None: ...


def _load_partner_catalog_entries() -> dict[str, dict[str, Any]]:
    """Load explicitly operator-configured authorized streams from ONLINE_MOVIES_PARTNER_CATALOG_JSON."""
    raw = (os.getenv("ONLINE_MOVIES_PARTNER_CATALOG_JSON") or "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except Exception:
        return {}
    entries: dict[str, dict[str, Any]] = {}
    items = parsed if isinstance(parsed, list) else [parsed] if isinstance(parsed, dict) else []
    for row in items:
        if not isinstance(row, dict):
            continue
        mt = str(row.get("mediaType") or "movie").strip().lower()
        try:
            tid = int(row.get("tmdbId") or 0)
        except (TypeError, ValueError):
            continue
        if tid < 1 or mt not in ("movie", "tv"):
            continue
        url = str(row.get("mediaUrl") or "").strip()
        if not url.startswith("https://") or len(url) > 2048 or _has_control_chars(url):
            continue
        u_parsed = urllib.parse.urlparse(url)
        if u_parsed.username or u_parsed.password:
            continue
        if mt == "tv" and row.get("seasonNumber") is not None and row.get("episodeNumber") is not None:
            key = f"tv:{tid}:{int(row['seasonNumber'])}:{int(row['episodeNumber'])}"
        else:
            key = f"{mt}:{tid}"
        entries[key] = {
            "mediaUrl": url,
            "providerLabel": str(row.get("providerLabel") or "Authorized Partner Stream")[:80],
            "sourceKind": str(row.get("sourceKind") or "public_domain")[:40],
            "attribution": str(row.get("attribution") or "").strip()[:240] or None,
            "qualityLabel": str(row.get("qualityLabel") or "").strip()[:40] or None,
        }
    return entries


class MovbeeAuthorizedCatalogProvider:
    """Resolves verified authorized full-title streams (e.g. operator-configured CC0/licensed sources)."""

    provider_id = "movbee_authorized_catalog"
    provider_label = "Movbee Authorized Stream"

    def resolve(
        self,
        *,
        media_type: str,
        tmdb_id: int,
        season: int | None = None,
        episode: int | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any] | None:
        catalog = _load_partner_catalog_entries()
        if not catalog:
            return None
        match = None
        if media_type == "tv" and season is not None and episode is not None:
            match = catalog.get(f"tv:{int(tmdb_id)}:{int(season)}:{int(episode)}")
        if match is None:
            match = catalog.get(f"{media_type}:{int(tmdb_id)}")
        if match is None:
            return None
        return ResolvedMovieSource(
            providerId=self.provider_id,
            providerLabel=match["providerLabel"],
            sourceKind=match["sourceKind"] if match["sourceKind"] in ("full_licensed", "public_domain") else "full_licensed",
            playbackTransport="html5_video",
            playable=True,
            fullTitlePlayback=True,
            syncSupported=True,
            supportsControlSdk=True,
            enabled=True,
            mediaUrl=match["mediaUrl"],
            attribution=match["attribution"],
            qualityLabel=match["qualityLabel"],
        ).to_dict()


class OfficialTrailerYouTubeProvider:
    """Resolves official studio trailers/teasers from TMDB /videos using official YouTube IFrame API."""

    provider_id = "tmdb_official_trailer"
    provider_label = "Official Trailer (YouTube IFrame API)"

    def resolve(
        self,
        *,
        details: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any] | None:
        videos = (details or {}).get("videos") if isinstance(details, dict) else None
        if not isinstance(videos, list) or not videos:
            return None
        chosen = None
        for v in videos:
            if not isinstance(v, dict):
                continue
            if str(v.get("site") or "").lower() == "youtube" and _YOUTUBE_ID_RE.fullmatch(str(v.get("key") or "")):
                chosen = v
                break
        if chosen is None:
            return None
        yt_key = str(chosen["key"])
        return ResolvedMovieSource(
            providerId=self.provider_id,
            providerLabel=f"Official {chosen.get('type') or 'Trailer'} (YouTube)",
            sourceKind="official_trailer",
            playbackTransport="youtube_iframe",
            playable=True,
            fullTitlePlayback=False,
            syncSupported=True,
            supportsControlSdk=True,
            enabled=True,
            mediaUrl=f"https://www.youtube.com/watch?v={yt_key}",
            youtubeVideoId=yt_key,
            embedOrigin=YOUTUBE_EMBED_ORIGIN,
            attribution="Trailer hosted on YouTube via TMDB metadata.",
            qualityLabel=f"{chosen['size']}p" if chosen.get("size") else None,
        ).to_dict()


class NetMirrorOptionalProvider:
    """Optional legacy NetMirror adapter cleanly reporting live DNS/framing status without bypassing."""

    provider_id = "netmirror"
    provider_label = "NetMirror Adapter"

    def resolve(
        self,
        *,
        frontend_origin: str | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any] | None:
        enabled = (os.getenv("ONLINE_MOVIES_ALLOW_NETMIRROR_PROVIDER") or "false").strip().lower() == "true"
        if not enabled:
            return ResolvedMovieSource(
                providerId=self.provider_id,
                providerLabel=self.provider_label,
                sourceKind="unavailable",
                playbackTransport="none",
                playable=False,
                fullTitlePlayback=False,
                syncSupported=False,
                supportsControlSdk=False,
                enabled=False,
                unavailableReason="NetMirror adapter is disabled (domain suspended on DNS NXDOMAIN / EPP client hold).",
            ).to_dict()

        probe = probe_netmirror_availability(NETMIRROR_DEFAULT_URL, frontend_origin=frontend_origin)
        embeddable = bool(probe.get("status") == "available_embeddable" and probe.get("embeddable"))
        return ResolvedMovieSource(
            providerId=self.provider_id,
            providerLabel=self.provider_label,
            sourceKind="full_licensed" if embeddable else "unavailable",
            playbackTransport="verified_iframe" if embeddable else "none",
            playable=embeddable,
            fullTitlePlayback=embeddable,
            syncSupported=False,  # No official NetMirror player control SDK exists
            supportsControlSdk=False,
            enabled=True,
            mediaUrl=probe.get("url") if embeddable else None,
            embedOrigin="https://netmirror.gold" if embeddable else None,
            externalUrl=probe.get("url") if probe.get("httpsReachable") else None,
            unavailableReason=None if embeddable else str(probe.get("reason") or "NetMirror unavailable."),
        ).to_dict()


def _vidsrc_base_url() -> str:
    raw = (os.getenv("ONLINE_MOVIES_VIDSRC_BASE") or "https://vidsrc.sh").strip().rstrip("/")
    return raw or "https://vidsrc.sh"


class VidSrcProvider:
    """VidSrc direct embed provider (never proxies video bytes; optional ds_lang)."""

    provider_id = "vidsrc"
    provider_label = "VidSrc"

    def resolve(
        self,
        *,
        media_type: str,
        tmdb_id: int,
        season: int | None = None,
        episode: int | None = None,
        language: str | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any] | None:
        base_url = _vidsrc_base_url()
        if media_type == "movie":
            url = f"{base_url}/embed/movie/{int(tmdb_id)}"
        elif media_type == "tv" and season is not None and episode is not None:
            url = f"{base_url}/embed/tv/{int(tmdb_id)}/{int(season)}/{int(episode)}"
        else:
            return None
        clean_lang = (language or "").strip()
        if clean_lang:
            url = f"{url}?{urllib.parse.urlencode({'ds_lang': clean_lang})}"
        parsed = urllib.parse.urlparse(base_url)
        embed_origin = (
            f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else base_url
        )
        return ResolvedMovieSource(
            providerId=self.provider_id,
            providerLabel=self.provider_label,
            sourceKind="full_licensed",
            playbackTransport="verified_iframe",
            playable=True,
            fullTitlePlayback=True,
            syncSupported=True,
            supportsControlSdk=True,
            enabled=True,
            mediaUrl=url,
            embedOrigin=embed_origin,
            externalUrl=url,
        ).to_dict()


class NetMirrorMultiAudioProvider:
    """Server 2: NetMirror multi-audio dubbed HLS resolver (/variants + uncached /stream)."""

    provider_id = "netmirror_hls"
    provider_label = "Server 2: NetMirror Multi-Audio (HLS)"

    def resolve(
        self,
        *,
        media_type: str,
        tmdb_id: int,
        season: int | None = None,
        episode: int | None = None,
        language: str | None = None,
        resolve_stream_now: bool = False,
        **_kwargs: Any,
    ) -> dict[str, Any] | None:
        base_url = get_netmirror_api_base()
        if not base_url:
            return ResolvedMovieSource(
                providerId=self.provider_id,
                providerLabel=self.provider_label,
                sourceKind="unavailable",
                playbackTransport="none",
                playable=False,
                fullTitlePlayback=False,
                syncSupported=False,
                supportsControlSdk=False,
                enabled=False,
                unavailableReason="Server 2 multi-audio resolver (NETMIRROR_STREAM_API_BASE) is not configured.",
            ).to_dict()

        if resolve_stream_now:
            res = resolve_netmirror_stream(
                tmdb_id,
                media_type,
                season=season,
                episode=episode,
                lang=language,
                base_url=base_url,
            )
            if not res.get("ok"):
                return ResolvedMovieSource(
                    providerId=self.provider_id,
                    providerLabel=self.provider_label,
                    sourceKind="unavailable",
                    playbackTransport="none",
                    playable=False,
                    fullTitlePlayback=False,
                    syncSupported=False,
                    supportsControlSdk=False,
                    enabled=True,
                    availableLanguages=res.get("availableLanguages") or None,
                    unavailableReason=str(res.get("reason") or "NetMirror HLS stream unavailable."),
                ).to_dict()
            return ResolvedMovieSource(
                providerId=self.provider_id,
                providerLabel=self.provider_label,
                sourceKind="full_licensed",
                playbackTransport="html5_video",
                playable=True,
                fullTitlePlayback=True,
                syncSupported=True,
                supportsControlSdk=True,
                enabled=True,
                mediaUrl=res.get("mediaUrl"),
                fallbackUrls=res.get("fallbackUrls") or [],
                availableLanguages=res.get("availableLanguages") or [],
                selectedLanguage=res.get("language"),
                dubs=res.get("dubs") or [],
                attribution="Server 2 NetMirror Multi-Audio HLS.",
                qualityLabel="1080p HLS",
            ).to_dict()

        variants_info = fetch_netmirror_variants(tmdb_id, media_type, base_url=base_url)
        langs = variants_info.get("languages") or []
        return ResolvedMovieSource(
            providerId=self.provider_id,
            providerLabel=self.provider_label,
            sourceKind="full_licensed" if langs else "unavailable",
            playbackTransport="html5_video" if langs else "none",
            playable=bool(langs),
            fullTitlePlayback=bool(langs),
            syncSupported=bool(langs),
            supportsControlSdk=bool(langs),
            enabled=True,
            availableLanguages=langs,
            selectedLanguage=variants_info.get("defaultLanguage"),
            attribution="Server 2 NetMirror Multi-Audio HLS.",
            unavailableReason=None if langs else (variants_info.get("error") or "No dubbed variants available for this title."),
        ).to_dict()


class PlaybackProviderRegistry:
    """Coordinates authorized source resolution separately from TMDB catalog metadata."""

    def __init__(self) -> None:
        self._authorized = MovbeeAuthorizedCatalogProvider()
        self._trailers = OfficialTrailerYouTubeProvider()
        self._netmirror = NetMirrorOptionalProvider()
        self._netmirror_hls = NetMirrorMultiAudioProvider()
        self._nexstream = NexStreamProvider()
        self._vidsrc = VidSrcProvider()

    def resolve_sources(
        self,
        *,
        media_type: str,
        tmdb_id: int,
        season: int | None = None,
        episode: int | None = None,
        progress_seconds: float = 0.0,
        details: dict[str, Any] | None = None,
        frontend_origin: str | None = None,
        check_optional_netmirror: bool = False,
        language: str | None = None,
        resolve_netmirror_hls_stream: bool = False,
    ) -> dict[str, Any]:
        sources: list[dict[str, Any]] = []

        auth_src = self._authorized.resolve(
            media_type=media_type,
            tmdb_id=tmdb_id,
            season=season,
            episode=episode,
        )
        if auth_src is not None:
            sources.append(auth_src)

        vidsrc_src = self._vidsrc.resolve(
            media_type=media_type,
            tmdb_id=tmdb_id,
            season=season,
            episode=episode,
            language=language,
        )
        if vidsrc_src is not None:
            sources.append(vidsrc_src)

        netmirror_hls_src = self._netmirror_hls.resolve(
            media_type=media_type,
            tmdb_id=tmdb_id,
            season=season,
            episode=episode,
            language=language,
            resolve_stream_now=resolve_netmirror_hls_stream,
        )
        if netmirror_hls_src is not None:
            sources.append(netmirror_hls_src)

        trailer_src = self._trailers.resolve(details=details)
        if trailer_src is not None:
            sources.append(trailer_src)

        if check_optional_netmirror:
            sources.append(self._netmirror.resolve(frontend_origin=frontend_origin))

        # NexStream remains strictly disabled & documented without generating active embeds or leaking secrets.
        sources.append(
            self._nexstream.resolve(
                media_type=media_type,
                tmdb_id=tmdb_id,
                season=season,
                episode=episode,
                progress_seconds=progress_seconds,
                language=language,
            )
        )

        playable_sources = [s for s in sources if s.get("playable")]
        preferred = next(
            (s for s in playable_sources if s.get("fullTitlePlayback")),
            playable_sources[0] if playable_sources else None,
        )

        wp = (details or {}).get("watchProviders") if isinstance(details, dict) else None
        has_external_providers = bool(
            isinstance(wp, dict)
            and any(wp.get(k) for k in ("flatrate", "rent", "buy", "free"))
        )

        return {
            "tmdbId": int(tmdb_id),
            "mediaType": media_type,
            "seasonNumber": season if media_type == "tv" else None,
            "episodeNumber": episode if media_type == "tv" else None,
            "hasAuthorizedFullSource": any(bool(s.get("playable") and s.get("fullTitlePlayback")) for s in sources),
            "hasOfficialTrailer": any(bool(s.get("playable") and s.get("sourceKind") == "official_trailer") for s in sources),
            "preferredSource": preferred,
            "sources": sources,
            "watchProviders": wp or {
                "region": "US",
                "link": None,
                "attribution": JUSTWATCH_ATTRIBUTION_TEXT,
                "flatrate": [],
                "rent": [],
                "buy": [],
                "free": [],
            },
            "hasExternalWatchProviders": has_external_providers,
            "unavailableMessage": (
                None
                if playable_sources
                else (
                    "No authorized in-room streaming source is configured for this title. "
                    + (
                        "Check licensed external platforms below (powered by JustWatch)."
                        if has_external_providers
                        else "Only TMDB catalog metadata is available."
                    )
                )
            ),
        }

    def resolve_provider_by_id(
        self,
        provider_id: str,
        *,
        media_type: str,
        tmdb_id: int,
        season: int | None = None,
        episode: int | None = None,
        progress_seconds: float = 0.0,
        details: dict[str, Any] | None = None,
        frontend_origin: str | None = None,
    ) -> dict[str, Any] | None:
        resolved = self.resolve_sources(
            media_type=media_type,
            tmdb_id=tmdb_id,
            season=season,
            episode=episode,
            progress_seconds=progress_seconds,
            details=details,
            frontend_origin=frontend_origin,
            check_optional_netmirror=(provider_id == "netmirror"),
        )
        for src in resolved["sources"]:
            if src["providerId"] == provider_id:
                return src
        return None
