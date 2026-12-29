from __future__ import annotations

from types import SimpleNamespace

import requests

from app.services.tmdb_service import (
    TMDB_API_BASE_URL,
    TMDB_FALLBACK_API_BASE_URL,
    TmdbService,
    TmdbTtlCache,
)


def test_tmdb_service_fails_over_on_primary_timeout_and_pins_fallback(monkeypatch):
    monkeypatch.setenv("TMDB_READ_ACCESS_TOKEN", "test-token")
    monkeypatch.delenv("TMDB_API_BASE_URL", raising=False)

    seen_urls: list[str] = []

    def fake_get(url: str, **_kwargs):
        seen_urls.append(url)
        if url.startswith(TMDB_API_BASE_URL):
            raise requests.exceptions.ConnectTimeout("primary blocked")
        if url.startswith(TMDB_FALLBACK_API_BASE_URL):
            return SimpleNamespace(
                status_code=200,
                headers={},
                json=lambda: {"genres": [{"id": 28, "name": "Action"}]},
            )
        raise AssertionError(f"Unexpected URL: {url}")

    svc = TmdbService(http_get_fn=fake_get, cache=TmdbTtlCache())

    genres = svc.get_genres("u1")
    assert genres["movie"][0]["name"] == "Action"
    assert seen_urls[0].startswith(TMDB_API_BASE_URL)
    assert seen_urls[1].startswith(TMDB_FALLBACK_API_BASE_URL)

    # Next uncached path must hit pinned fallback directly without touching primary
    svc.search("u1", query="Inception")
    assert seen_urls[-1].startswith(TMDB_FALLBACK_API_BASE_URL)
    assert sum(1 for u in seen_urls if u.startswith(TMDB_API_BASE_URL)) == 1
