from __future__ import annotations

from types import SimpleNamespace

from app.services.movie_playback_providers import PlaybackProviderRegistry
from app.services.netmirror_multi_audio import (
    build_playback_candidates,
    clear_variants_cache,
    fetch_variants,
    resolve_stream,
)


def _resp(status_code: int, payload: dict):
    return SimpleNamespace(status_code=status_code, json=lambda: payload)


def test_netmirror_unconfigured_returns_disabled_cleanly(monkeypatch):
    monkeypatch.delenv("NETMIRROR_STREAM_API_BASE", raising=False)
    clear_variants_cache()

    variants = fetch_variants(1396, "tv")
    assert variants["configured"] is False
    assert variants["variants"] == []

    stream = resolve_stream(1396, "tv", season=1, episode=1, lang="Tamil")
    assert stream["ok"] is False
    assert stream["configured"] is False

    registry = PlaybackProviderRegistry()
    sources = registry.resolve_sources(media_type="movie", tmdb_id=700, details={"videos": []})
    nm_hls = next(s for s in sources["sources"] if s["providerId"] == "netmirror_hls")
    assert nm_hls["enabled"] is False
    assert nm_hls["playable"] is False


def test_netmirror_variants_stream_uncached_and_404_fallback(monkeypatch):
    monkeypatch.setenv("NETMIRROR_STREAM_API_BASE", "https://resolver.example.com")
    clear_variants_cache()

    calls: list[str] = []
    seq = 0

    def fake_get(url: str, timeout=8.0, headers=None):
        nonlocal seq
        calls.append(url)
        if "/variants?" in url:
            return _resp(
                200,
                {
                    "defaultSubjectId": "sub_ta",
                    "variants": [
                        {"language": "English", "subjectId": "sub_en"},
                        {"language": "Tamil", "subjectId": "sub_ta"},
                    ],
                },
            )
        if "lang=Malayalam" in url:
            return _resp(
                404,
                {
                    "ok": False,
                    "reason": "Malayalam not available",
                    "availableLanguages": ["Tamil", "Hindi"],
                },
            )
        seq += 1
        return _resp(
            200,
            {
                "ok": True,
                "language": "Tamil",
                "availableLanguages": ["Tamil", "Hindi"],
                "dubs": [{"language": "Tamil"}, {"language": "Hindi"}],
                "selected": 0,
                "streams": [{"url": f"https://cdn.example.net/master-{seq}.m3u8"}],
                "proxyUrl": f"/proxy/seg-{seq}.m3u8",
                "upstreamProxyUrl": f"https://up.example.net/seg-{seq}.m3u8",
            },
        )

    variants = fetch_variants(1396, "tv", http_get_fn=fake_get)
    assert variants["configured"] is True
    assert variants["defaultLanguage"] == "Tamil"
    assert variants["languages"] == ["English", "Tamil"]

    # Second /variants hits 5m cache; /stream NEVER caches and handles 404 fallback automatically
    fetch_variants(1396, "tv", http_get_fn=fake_get)
    res1 = resolve_stream(
        1396,
        "tv",
        season=1,
        episode=1,
        lang="Malayalam",
        http_get_fn=fake_get,
    )
    res2 = resolve_stream(
        1396,
        "tv",
        season=1,
        episode=1,
        lang="Tamil",
        http_get_fn=fake_get,
    )

    assert res1["ok"] is True
    assert res1["language"] == "Tamil"
    assert res1["mediaUrl"] != res2["mediaUrl"]
    assert res1["candidates"] == [
        res1["mediaUrl"],
        "https://resolver.example.com/proxy/seg-1.m3u8",
        "https://up.example.net/seg-1.m3u8",
    ]
    assert sum(1 for c in calls if "/variants?" in c) == 1
    assert sum(1 for c in calls if "/stream?" in c) == 3


def test_build_playback_candidates_order():
    cands = build_playback_candidates(
        {
            "selected": 0,
            "streams": [{"url": "https://cdn.example.net/a.m3u8"}],
            "proxyUrl": "/proxy/a.m3u8",
            "upstreamProxyUrl": "https://backup.example.net/a.m3u8",
        },
        "https://resolver.example.com",
    )
    assert cands == [
        "https://cdn.example.net/a.m3u8",
        "https://resolver.example.com/proxy/a.m3u8",
        "https://backup.example.net/a.m3u8",
    ]
