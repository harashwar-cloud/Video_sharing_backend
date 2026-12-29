from __future__ import annotations

import asyncio
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.netmirror_service import (
    NetMirrorMetadataError,
    clear_netmirror_search_state,
    normalize_suggest_item,
    resolve_netmirror_metadata_base,
    search_netmirror_metadata,
)


def _fake_resp(status_code: int, json_data=None, *, raise_json_err: bool = False):
    def _json():
        if raise_json_err:
            raise ValueError("Invalid JSON")
        return json_data

    return SimpleNamespace(status_code=status_code, json=_json)


SAMPLE_FIXTURES = {
    "Interstellar": {
        "results": [
            {
                "imdb_id": "tt0816692",
                "title": "Interstellar",
                "release_date": 2014,
                "type": "feature",
                "vote_average": 8.495,
                "id": 157336,
                "media_type": "movie",
                "backdrop_path": "https://m.media-amazon.com/images/M/MV5BYzdjMDAxZGIt.jpg",
            },
            {
                "imdb_id": "tt26699362",
                "title": "Interstellar Ella",
                "release_date": 2022,
                "type": "TV series",
                "vote_average": 5,
                "id": 212171,
                "media_type": "tv",
                "backdrop_path": "https://m.media-amazon.com/images/M/MV5BMjUy.jpg",
            },
        ]
    },
    "Vikram": {
        "results": [
            {
                "imdb_id": "tt9179430",
                "title": "Vikram",
                "release_date": 2022,
                "type": "feature",
                "vote_average": 7.6,
                "id": 743563,
                "media_type": "movie",
                "backdrop_path": "https://m.media-amazon.com/images/M/MV5BNDEy.jpg",
            }
        ]
    },
    "Inception": {
        "results": [
            {
                "imdb_id": "tt1375666",
                "title": "Inception",
                "release_date": 2010,
                "type": "feature",
                "vote_average": 8.373,
                "id": 27205,
                "media_type": "movie",
                "backdrop_path": "https://m.media-amazon.com/images/M/MV5BMjAx.jpg",
            }
        ]
    },
    "Breaking Bad": {
        "results": [
            {
                "imdb_id": "tt0903747",
                "title": "Breaking Bad",
                "release_date": 2008,
                "type": "TV series",
                "vote_average": 8.963,
                "id": 1396,
                "media_type": "tv",
                "backdrop_path": "https://m.media-amazon.com/images/M/MV5BMzU5.jpg",
            }
        ]
    },
}


@pytest.mark.parametrize(
    ("query", "expected_id", "expected_imdb", "expected_mt"),
    [
        ("Interstellar", 157336, "tt0816692", "movie"),
        ("Vikram", 743563, "tt9179430", "movie"),
        ("Inception", 27205, "tt1375666", "movie"),
        ("Breaking Bad", 1396, "tt0903747", "tv"),
    ],
)
def test_netmirror_metadata_search_verified_queries(
    monkeypatch, query: str, expected_id: int, expected_imdb: str, expected_mt: str
):
    monkeypatch.setenv("NETMIRROR_API_BASE", "https://api2.imdb4.shop")
    clear_netmirror_search_state()
    calls: list[tuple[str, dict]] = []

    async def fake_get(url: str, params: dict):
        calls.append((url, params))
        return _fake_resp(200, SAMPLE_FIXTURES[query])

    res = asyncio.run(search_netmirror_metadata(query, async_get_fn=fake_get, client_key="t1"))
    assert res["provider"] == "netmirror"
    assert res["cached"] is False
    assert res["count"] >= 1
    first = res["results"][0]
    assert first["id"] == expected_id
    assert first["imdb_id"] == expected_imdb
    assert first["media_type"] == expected_mt
    assert first["title"] == query
    assert first["backdrop_path"].startswith("https://")
    assert len(calls) == 1
    assert calls[0][0] == "https://api2.imdb4.shop/suggest.php"
    assert calls[0][1] == {"q": query, "p": 12}

    # 2nd identical query hits TTL cache without another upstream call
    res_cached = asyncio.run(search_netmirror_metadata(query, async_get_fn=fake_get, client_key="t1"))
    assert res_cached["cached"] is True
    assert len(calls) == 1


def test_netmirror_handles_missing_null_fields_dedupe_and_empty_query(monkeypatch):
    monkeypatch.setenv("NETMIRROR_API_BASE", "https://api2.imdb4.shop")
    clear_netmirror_search_state()

    # Empty/whitespace short-circuits cleanly
    empty_res = asyncio.run(search_netmirror_metadata("   ", client_key="t2"))
    assert empty_res["count"] == 0
    assert empty_res["results"] == []

    # Null/partial/unsafe items and duplicate filtering
    async def fake_get(_url: str, _params: dict):
        return _fake_resp(
            200,
            {
                "results": [
                    None,
                    {"title": "", "id": 99},
                    {
                        "id": 157336,
                        "imdb_id": "bad_imdb",
                        "title": "Interstellar",
                        "release_date": None,
                        "vote_average": None,
                        "media_type": None,
                        "type": "feature",
                        "backdrop_path": "javascript:alert(1)",
                    },
                    {
                        "id": 157336,
                        "imdb_id": "tt0816692",
                        "title": "Interstellar",
                        "release_date": 2014,
                        "vote_average": 8.495,
                        "media_type": "movie",
                        "backdrop_path": "http://insecure.example/img.jpg",
                    },
                ]
            },
        )

    res = asyncio.run(search_netmirror_metadata("Interstellar", async_get_fn=fake_get, client_key="t2"))
    assert res["count"] == 1
    assert res["results"][0]["imdb_id"] is None
    assert res["results"][0]["backdrop_path"] is None
    assert res["results"][0]["vote_average"] is None

    # IMDb-only fallback item without numeric id stays valid
    imdb_only = normalize_suggest_item(
        {"imdb_id": "tt1234567", "title": "Solo Item", "type": "TV series", "release_date": "2024-05-01"}
    )
    assert imdb_only is not None
    assert imdb_only["id"] is None
    assert imdb_only["imdb_id"] == "tt1234567"
    assert imdb_only["media_type"] == "tv"
    assert imdb_only["release_date"] == 2024


def test_netmirror_error_handling_timeout_invalid_json_and_rate_limit(monkeypatch):
    monkeypatch.setenv("NETMIRROR_API_BASE", "https://api2.imdb4.shop")
    clear_netmirror_search_state()

    async def timeout_get(_u, _p):
        raise httpx.ReadTimeout("internal socket details should stay hidden")

    with pytest.raises(NetMirrorMetadataError) as exc_to:
        asyncio.run(search_netmirror_metadata("Vikram", async_get_fn=timeout_get, client_key="t3"))
    assert exc_to.value.status_code == 504
    assert "internal socket" not in exc_to.value.detail

    async def bad_json_get(_u, _p):
        return _fake_resp(200, raise_json_err=True)

    with pytest.raises(NetMirrorMetadataError) as exc_bad:
        asyncio.run(search_netmirror_metadata("Inception", async_get_fn=bad_json_get, client_key="t3"))
    assert exc_bad.value.status_code == 502

    monkeypatch.setenv("NETMIRROR_RATE_LIMIT_PER_MIN", "1")
    clear_netmirror_search_state()

    async def ok_get(_u, _p):
        return _fake_resp(200, {"results": []})

    asyncio.run(search_netmirror_metadata("Q1", async_get_fn=ok_get, client_key="rate_user"))
    with pytest.raises(NetMirrorMetadataError) as exc_rl:
        asyncio.run(search_netmirror_metadata("Q2", async_get_fn=ok_get, client_key="rate_user"))
    assert exc_rl.value.status_code == 429


def test_netmirror_fastapi_route_and_base_config_validation(monkeypatch):
    clear_netmirror_search_state()
    monkeypatch.setenv("NETMIRROR_API_BASE", "http://169.254.169.254")
    with pytest.raises(NetMirrorMetadataError):
        resolve_netmirror_metadata_base()

    monkeypatch.setenv("NETMIRROR_API_BASE", "https://api2.imdb4.shop")

    async def fake_route_search(*_args, **_kwargs):
        return {
            "provider": "netmirror",
            "query": "Breaking Bad",
            "mediaType": "all",
            "count": 1,
            "cached": False,
            "results": [normalize_suggest_item(SAMPLE_FIXTURES["Breaking Bad"]["results"][0])],
        }

    monkeypatch.setattr("app.routes.netmirror.search_netmirror_metadata", fake_route_search)
    client = TestClient(app)
    resp = client.get("/api/netmirror/search?q=Breaking+Bad")
    assert resp.status_code == 200
    body = resp.json()
    assert body["provider"] == "netmirror"
    assert body["results"][0]["id"] == 1396
    assert body["results"][0]["imdb_id"] == "tt0903747"
    assert body["results"][0]["media_type"] == "tv"
