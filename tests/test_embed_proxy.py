"""Regression tests for embed_proxy path normalization, token stripping, and reload aliases."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.routes.online_movies import build_online_movies_router  # noqa: E402
from app.services import embed_proxy  # noqa: E402
from app.services.embed_proxy import strip_ads  # noqa: E402
from app.services.movie_playback_providers import PlaybackProviderRegistry  # noqa: E402
from app.services.tmdb_service import TmdbService  # noqa: E402


def test_strip_ads_injects_nexstream_pathname_and_fetch_shim():
    raw_html = (
        "<!DOCTYPE html><html><head><title>NexStream Player</title></head>"
        "<body><script>const parts = window.location.pathname.split('/').filter(Boolean);</script></body></html>"
    )
    cleaned = strip_ads(raw_html, "https://api.codespecters.com/embed/tv/224377/1/1", provider="nexstream")
    assert "replace(/^\\/embed\\/nexstream(?=\\/embed\\/)/i,'')" in cleaned
    assert "window.history.replaceState" in cleaned
    assert "https://api.codespecters.com" in cleaned
    assert cleaned.index("replaceState") < cleaned.index("const parts")


def test_strip_ads_injects_vidsrc_fetch_shim():
    raw_html = (
        "<!DOCTYPE html><html><head><title>Player</title></head>"
        "<body><iframe id='player_iframe' data-api='/vs_src.php?type=movie&id=671'></iframe></body></html>"
    )
    cleaned = strip_ads(raw_html, "https://vsembed.su/embed/movie/671", provider="vidsrc")
    assert "/vs_src.php" in cleaned
    assert "/embed/vidsrc" in cleaned


def test_embed_proxy_routes_strip_user_jwt_and_handle_reload_paths(monkeypatch):
    seen_urls: list[str] = []

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str, headers=None):
            seen_urls.append(url)
            if "vs_src.php" in url:
                return SimpleNamespace(
                    status_code=200,
                    url=url,
                    headers={"content-type": "application/json"},
                    content=b'{"src":"https://cdn.example.invalid/embed/tv/224377/1/1"}',
                )
            return SimpleNamespace(
                status_code=200,
                url=url,
                headers={"content-type": "text/html; charset=utf-8"},
                text="<html><head><title>Player</title></head><body><script>window.open('https://ads.example.com');</script></body></html>",
                raise_for_status=lambda: None,
            )

    monkeypatch.setattr(embed_proxy.httpx, "AsyncClient", FakeAsyncClient)

    app = FastAPI()
    app.include_router(
        build_online_movies_router(
            get_mongo_db_fn=lambda: None,
            get_current_user=lambda: {"username": "tester", "mongoId": "u1"},
            require_room_admin_fn=None,
            ensure_room_member_fn=None,
            serialize_room_fn=None,
            broadcast_room_state_fn=None,
            room_manager=None,
            tmdb_service=TmdbService(http_get_fn=lambda *_a, **_k: None),
            provider_registry=PlaybackProviderRegistry(),
            resolve_frontend_origin_fn=lambda: "http://localhost:5173",
        )
    )

    client = TestClient(app)

    # 1) Primary proxied NexStream TV URL -> must inject shim AND strip ?token= before calling upstream
    r1 = client.get("/embed/nexstream/embed/tv/224377/1/1?apikey=nx_test_key_123456&token=user-secret-jwt")
    assert r1.status_code == 200
    assert "window.history.replaceState" in r1.text
    assert seen_urls[-1].startswith("https://api.codespecters.com/embed/tv/224377/1/1?")
    assert "user-secret-jwt" not in seen_urls[-1]
    assert "apikey=nx_test_key_123456" in seen_urls[-1]

    # 2) Post-replaceState Reload path for TV (/embed/tv/{id}/{s}/{e})
    r2 = client.get("/embed/tv/224377/1/1?apikey=nx_test_key_123456&token=user-secret-jwt")
    assert r2.status_code == 200
    assert "window.history.replaceState" in r2.text
    assert "user-secret-jwt" not in seen_urls[-1]

    # 3) Reload path for Movie without apikey resolves to VidSrc
    r3 = client.get("/embed/movie/671?token=user-secret-jwt")
    assert r3.status_code == 200
    assert seen_urls[-1] == "https://vsembed.su/embed/movie/671"
    assert "/embed/vidsrc" in r3.text

    # 4) VidSrc /embed/vidsrc/vs_src.php JSON relay strips user token cleanly
    r4 = client.get("/embed/vidsrc/vs_src.php?type=tv&id=224377&season=1&episode=1&token=user-secret-jwt")
    assert r4.status_code == 200
    assert "https://cdn.example.invalid/embed/tv/224377/1/1" in r4.text
    assert "user-secret-jwt" not in seen_urls[-1]
