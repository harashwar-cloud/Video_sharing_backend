"""Comprehensive tests for Movbee Online Movies: TMDB proxy, NexStream disabled adapter, provider separation, RBAC, and STOMP sync."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.repositories import RoomRepository  # noqa: E402
from app.services.movie_playback_providers import PlaybackProviderRegistry  # noqa: E402
from app.services.nexstream_provider import (  # noqa: E402
    build_documented_nexstream_route_preview,
    get_nexstream_public_status,
    is_nexstream_control_sdk_supported,
    is_placeholder_or_demo_nexstream_key,
    validate_nexstream_base_url,
    validate_nexstream_config_at_startup,
    validate_nexstream_key_server_side,
)
from app.services.tmdb_service import (  # noqa: E402
    TMDB_ATTRIBUTION_TEXT,
    TmdbService,
    TmdbServiceError,
    TmdbTtlCache,
)
from tests.test_repositories import make_mock_db  # noqa: E402


def _stomp_frame(command: str, headers: dict[str, str], body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{command}\n{hdrs}\n\n{body}\x00"


def _recv_until_match(ws, predicate, max_frames: int = 30):
    for _ in range(max_frames):
        raw = ws.receive_text()
        header_part, _, body_part = raw.partition("\n\n")
        cmd = header_part.splitlines()[0] if header_part else ""
        body_text = body_part.rstrip("\x00")
        parsed = None
        if body_text.strip().startswith("{"):
            try:
                parsed = json.loads(body_text)
            except Exception:
                parsed = None
        if predicate(cmd, raw, parsed):
            return cmd, raw, parsed
    raise AssertionError("Did not receive matching STOMP frame within limit")


def _make_stub_tmdb_http():
    calls: list[dict[str, object]] = []

    def stub_get(url: str, params=None, headers=None, timeout=None):
        calls.append({"url": url, "params": dict(params or {}), "headers": dict(headers or {})})
        path = url.replace("https://api.themoviedb.org/3", "")

        def resp(payload, status_code=200, resp_headers=None):
            return SimpleNamespace(
                status_code=status_code,
                headers=resp_headers or {},
                json=lambda: payload,
            )

        if path == "/genre/movie/list":
            return resp({"genres": [{"id": 28, "name": "Action"}, {"id": 878, "name": "Science Fiction"}]})
        if path == "/genre/tv/list":
            return resp({"genres": [{"id": 18, "name": "Drama"}, {"id": 10765, "name": "Sci-Fi & Fantasy"}]})
        if path in ("/trending/all/day", "/trending/movie/day", "/movie/popular", "/movie/top_rated", "/movie/upcoming", "/discover/movie"):
            page = int((params or {}).get("page") or 1)
            return resp(
                {
                    "page": page,
                    "total_pages": 4,
                    "total_results": 80,
                    "results": [
                        {
                            "id": 597,
                            "media_type": "movie",
                            "title": "Public Domain Noir",
                            "original_title": "Public Domain Noir",
                            "overview": "Restored archival print for watch-party synchronization.",
                            "poster_path": "/poster597.jpg",
                            "backdrop_path": "/backdrop597.jpg",
                            "release_date": "1968-10-01",
                            "vote_average": 8.4,
                            "vote_count": 3200,
                            "genre_ids": [28, 878],
                            "popularity": 98.2,
                            "adult": False,
                        },
                        {
                            "id": 700,
                            "media_type": "movie",
                            "title": "Metadata Only Documentary",
                            "original_title": "Metadata Only Documentary",
                            "overview": "Catalog-only TMDB entry without stream or trailer.",
                            "poster_path": "/poster700.jpg",
                            "backdrop_path": "/backdrop700.jpg",
                            "release_date": "2024-03-10",
                            "vote_average": 7.5,
                            "vote_count": 410,
                            "genre_ids": [28],
                            "popularity": 62.1,
                            "adult": False,
                        },
                    ],
                }
            )
        if path in ("/tv/popular", "/tv/top_rated", "/trending/tv/day", "/discover/tv"):
            return resp(
                {
                    "page": 1,
                    "total_pages": 2,
                    "total_results": 30,
                    "results": [
                        {
                            "id": 1399,
                            "media_type": "tv",
                            "name": "Orbital Horizon",
                            "original_name": "Orbital Horizon",
                            "overview": "Serialized sci-fi drama.",
                            "poster_path": "/tv1399.jpg",
                            "backdrop_path": "/tvbd1399.jpg",
                            "first_air_date": "2023-05-12",
                            "vote_average": 8.9,
                            "vote_count": 1900,
                            "genre_ids": [18, 10765],
                            "popularity": 120.0,
                        }
                    ],
                }
            )
        if path in ("/search/multi", "/search/movie", "/search/tv"):
            return resp(
                {
                    "page": 1,
                    "total_pages": 1,
                    "total_results": 1,
                    "results": [
                        {
                            "id": 1399,
                            "media_type": "tv",
                            "name": "Orbital Horizon",
                            "overview": "Serialized sci-fi drama.",
                            "poster_path": "/tv1399.jpg",
                            "backdrop_path": "/tvbd1399.jpg",
                            "first_air_date": "2023-05-12",
                            "vote_average": 8.9,
                            "vote_count": 1900,
                            "genre_ids": [18],
                            "popularity": 120.0,
                        }
                    ],
                }
            )
        if path == "/movie/597":
            return resp(
                {
                    "id": 597,
                    "title": "Public Domain Noir",
                    "tagline": "Restored Classic Cinema",
                    "overview": "Restored archival print for watch-party synchronization.",
                    "poster_path": "/poster597.jpg",
                    "backdrop_path": "/backdrop597.jpg",
                    "release_date": "1968-10-01",
                    "runtime": 96,
                    "status": "Released",
                    "vote_average": 8.4,
                    "vote_count": 3200,
                    "genres": [{"id": 878, "name": "Science Fiction"}],
                    "credits": {"cast": [{"id": 1, "name": "Alice Sterling", "character": "Detective", "profile_path": "/alice.jpg"}]},
                    "videos": {
                        "results": [
                            {
                                "id": "vid1",
                                "name": "Official Trailer",
                                "key": "aqz-KE-bpKQ",
                                "site": "YouTube",
                                "type": "Trailer",
                                "official": True,
                                "size": 1080,
                            }
                        ]
                    },
                    "similar": {"page": 1, "total_pages": 1, "total_results": 0, "results": []},
                    "watch/providers": {
                        "results": {
                            "US": {
                                "link": "https://www.themoviedb.org/movie/597/watch?locale=US",
                                "flatrate": [{"provider_id": 8, "provider_name": "Authorized StreamPlus", "logo_path": "/sp.png", "display_priority": 1}],
                            }
                        }
                    },
                }
            )
        if path == "/movie/700":
            return resp(
                {
                    "id": 700,
                    "title": "Metadata Only Documentary",
                    "overview": "Catalog-only TMDB entry without stream or trailer.",
                    "poster_path": "/poster700.jpg",
                    "backdrop_path": "/backdrop700.jpg",
                    "release_date": "2024-03-10",
                    "runtime": 84,
                    "status": "Released",
                    "vote_average": 7.5,
                    "vote_count": 410,
                    "genres": [{"id": 28, "name": "Action"}],
                    "credits": {"cast": []},
                    "videos": {"results": []},
                    "similar": {"page": 1, "total_pages": 1, "total_results": 0, "results": []},
                    "watch/providers": {"results": {}},
                }
            )
        if path == "/tv/1399":
            return resp(
                {
                    "id": 1399,
                    "name": "Orbital Horizon",
                    "tagline": "Season One",
                    "overview": "Serialized sci-fi drama.",
                    "poster_path": "/tv1399.jpg",
                    "backdrop_path": "/tvbd1399.jpg",
                    "first_air_date": "2023-05-12",
                    "episode_run_time": [48],
                    "number_of_seasons": 1,
                    "number_of_episodes": 2,
                    "status": "Returning Series",
                    "genres": [{"id": 18, "name": "Drama"}],
                    "seasons": [{"id": 91, "season_number": 1, "name": "Season 1", "overview": "Opening arc", "episode_count": 2, "air_date": "2023-05-12", "poster_path": "/s1.jpg"}],
                    "credits": {"cast": []},
                    "videos": {"results": []},
                    "similar": {"page": 1, "total_pages": 1, "total_results": 0, "results": []},
                    "watch/providers": {"results": {}},
                }
            )
        if path == "/tv/1399/season/1":
            return resp(
                {
                    "id": 91,
                    "season_number": 1,
                    "name": "Season 1",
                    "overview": "Opening arc",
                    "air_date": "2023-05-12",
                    "poster_path": "/s1.jpg",
                    "episodes": [
                        {
                            "id": 1001,
                            "episode_number": 1,
                            "season_number": 1,
                            "name": "Departure",
                            "overview": "Crew leaves orbit.",
                            "air_date": "2023-05-12",
                            "runtime": 46,
                            "still_path": "/ep1.jpg",
                            "vote_average": 8.6,
                        },
                        {
                            "id": 1002,
                            "episode_number": 2,
                            "season_number": 1,
                            "name": "Signal in the Dark",
                            "overview": "Deep space beacon detected.",
                            "air_date": "2023-05-19",
                            "runtime": 49,
                            "still_path": "/ep2.jpg",
                            "vote_average": 9.1,
                        },
                    ],
                }
            )
        return resp({"status_message": "Not found"}, status_code=404)

    return stub_get, calls


def _register_and_login(client: TestClient, sent_pins: dict[str, str], username: str) -> str:
    email = f"{username}@example.com"
    assert client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": email,
            "password": "Password!123",
            "confirmPassword": "Password!123",
        },
    ).status_code == 200
    assert client.post(
        "/api/auth/verify-email",
        json={"email": email, "pin": sent_pins[email]},
    ).status_code == 200
    r = client.post("/api/auth/login", json={"username": username, "password": "Password!123"})
    assert r.status_code == 200
    return r.json()["token"]


# ── 1. TMDB Service Unit Tests ──────────────────────────────────────────────


def test_tmdb_auth_errors_caching_and_rate_limiting(monkeypatch):
    monkeypatch.delenv("TMDB_READ_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv("TMDB_API_KEY", raising=False)
    stub_get, calls = _make_stub_tmdb_http()
    svc = TmdbService(http_get_fn=stub_get, cache=TmdbTtlCache())

    # Unconfigured credentials -> 503
    with pytest.raises(TmdbServiceError) as exc_unconf:
        svc.get_home_feed("user1")
    assert exc_unconf.value.status_code == 503

    # Bearer token mode + TTL caching prevents duplicate upstream requests
    monkeypatch.setenv("TMDB_READ_ACCESS_TOKEN", "super-secret-tmdb-v4-bearer-token")
    svc.clear_cache()
    feed1 = svc.get_home_feed("user1")
    assert feed1["featured"]["tmdbId"] == 597
    assert feed1["attribution"] == TMDB_ATTRIBUTION_TEXT
    calls_after_first = len(calls)
    assert calls_after_first == 5
    assert calls[0]["headers"]["Authorization"] == "Bearer super-secret-tmdb-v4-bearer-token"
    assert "api_key" not in calls[0]["params"]

    feed2 = svc.get_home_feed("user1")
    assert feed2["featured"]["tmdbId"] == 597
    assert len(calls) == calls_after_first  # 100% cache hit

    # v3 API key fallback mode when only TMDB_API_KEY is configured
    monkeypatch.delenv("TMDB_READ_ACCESS_TOKEN", raising=False)
    monkeypatch.setenv("TMDB_API_KEY", "secret-v3-key")
    svc.clear_cache()
    page_res = svc.discover("user2", category="popular_movies", page=2)
    assert page_res["page"] == 2
    assert page_res["hasMore"] is True
    assert calls[-1]["params"]["api_key"] == "secret-v3-key"

    # Expired/invalid TMDB upstream credentials (401/403) never echo raw key
    def unauthorized_get(*_a, **_k):
        return SimpleNamespace(status_code=401, headers={}, json=lambda: {"status_message": "Invalid API key"})

    err_svc = TmdbService(http_get_fn=unauthorized_get, cache=TmdbTtlCache())
    with pytest.raises(TmdbServiceError) as exc_auth:
        err_svc.discover("user3", category="trending")
    assert exc_auth.value.status_code == 503
    assert "secret-v3-key" not in exc_auth.value.detail

    # Upstream 429 forwards Retry-After
    def throttled_get(*_a, **_k):
        return SimpleNamespace(status_code=429, headers={"Retry-After": "17"}, json=lambda: {})

    rate_svc = TmdbService(http_get_fn=throttled_get, cache=TmdbTtlCache())
    with pytest.raises(TmdbServiceError) as exc_429:
        rate_svc.search("user4", query="noir")
    assert exc_429.value.status_code == 429
    assert exc_429.value.retry_after == 17

    # Per-user sliding-window limiter
    monkeypatch.setenv("ONLINE_MOVIES_RATE_LIMIT_PER_MIN", "2")
    monkeypatch.setenv("TMDB_READ_ACCESS_TOKEN", "tok")
    limited_svc = TmdbService(http_get_fn=stub_get, cache=TmdbTtlCache())
    limited_svc.search("flood_user", query="alpha")
    limited_svc.search("flood_user", query="beta")
    with pytest.raises(TmdbServiceError) as exc_client_limit:
        limited_svc.search("flood_user", query="gamma")
    assert exc_client_limit.value.status_code == 429


# ── 2. Disabled NexStream & Playback Provider Separation Tests ──────────────


def test_nexstream_remains_disabled_and_never_leaks_api_key(monkeypatch):
    monkeypatch.setenv("NEXSTREAM_API_KEY", "nx-live-secret-999999")
    monkeypatch.setenv("NEXSTREAM_ENABLED", "false")
    monkeypatch.delenv("NEXSTREAM_VERIFIED_AUTHORIZATION", raising=False)

    status = get_nexstream_public_status()
    assert status["enabled"] is False
    assert status["configured"] is True
    assert status["supportsControlSdk"] is False
    assert status["documentedRoutes"]["movie"] == "/embed/movie/{tmdbId}"
    assert status["documentedRoutes"]["tv"] == "/embed/tv/{tmdbId}/{season}/{episode}"
    assert status["documentedRoutes"]["startPositionParam"] == "progress"
    assert "nx-live-secret-999999" not in json.dumps(status)

    # Even if NEXSTREAM_ENABLED=true accidentally, lacking verified authorization keeps it off
    monkeypatch.setenv("NEXSTREAM_ENABLED", "true")
    status_unverified = get_nexstream_public_status()
    assert status_unverified["enabled"] is False
    assert validate_nexstream_key_server_side()["status"] == "disabled"

    route = build_documented_nexstream_route_preview(
        media_type="tv", tmdb_id=1399, season=2, episode=5, progress_seconds=120
    )
    assert route == "/embed/tv/1399/2/5?progress=120"

    # Key expiration check returns sanitized result when enabled in verification mode
    monkeypatch.setenv("NEXSTREAM_VERIFIED_AUTHORIZATION", "true")
    check_expired = validate_nexstream_key_server_side(
        http_head_fn=lambda *_a, **_k: SimpleNamespace(status_code=403)
    )
    assert check_expired["valid"] is False
    assert check_expired["expired"] is True
    assert "nx-live-secret-999999" not in json.dumps(check_expired)


def test_playback_provider_registry_separates_catalog_trailers_authorized_and_netmirror(monkeypatch):
    monkeypatch.delenv("ONLINE_MOVIES_PARTNER_CATALOG_JSON", raising=False)
    monkeypatch.setenv("ONLINE_MOVIES_ALLOW_NETMIRROR_PROVIDER", "false")
    monkeypatch.setenv("NEXSTREAM_ENABLED", "false")
    monkeypatch.setenv("TMDB_READ_ACCESS_TOKEN", "stub-token")
    stub_get, _ = _make_stub_tmdb_http()
    tmdb = TmdbService(http_get_fn=stub_get, cache=TmdbTtlCache())
    registry = PlaybackProviderRegistry()

    # Catalog-only title: no trailer, no authorized source -> non-playable
    meta_only_details = tmdb.get_movie_details("u1", 700)
    meta_only_sources = registry.resolve_sources(media_type="movie", tmdb_id=700, details=meta_only_details)
    assert meta_only_sources["hasAuthorizedFullSource"] is False
    assert meta_only_sources["hasOfficialTrailer"] is False
    assert meta_only_sources["preferredSource"] is None
    assert meta_only_sources["unavailableMessage"]

    # Movie with official TMDB trailer -> official trailer playable (fullTitlePlayback=False!)
    movie_details = tmdb.get_movie_details("u1", 597)
    trailer_sources = registry.resolve_sources(media_type="movie", tmdb_id=597, details=movie_details)
    assert trailer_sources["hasAuthorizedFullSource"] is False
    assert trailer_sources["hasOfficialTrailer"] is True
    assert trailer_sources["preferredSource"]["providerId"] == "tmdb_official_trailer"
    assert trailer_sources["preferredSource"]["youtubeVideoId"] == "aqz-KE-bpKQ"
    assert trailer_sources["preferredSource"]["fullTitlePlayback"] is False
    assert trailer_sources["preferredSource"]["syncSupported"] is True

    # Authorized partner JSON entry for TV S01E02 -> full-title HTML5 synced playback
    monkeypatch.setenv(
        "ONLINE_MOVIES_PARTNER_CATALOG_JSON",
        json.dumps(
            [
                {
                    "mediaType": "tv",
                    "tmdbId": 1399,
                    "seasonNumber": 1,
                    "episodeNumber": 2,
                    "mediaUrl": "https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/BigBuckBunny.mp4",
                    "providerLabel": "Movbee Public Domain Vault",
                    "sourceKind": "public_domain",
                    "qualityLabel": "1080p MP4",
                }
            ]
        ),
    )
    tv_details = tmdb.get_tv_details("u1", 1399)
    monkeypatch.setattr(
        "app.services.movie_playback_providers.probe_netmirror_availability",
        lambda *_a, **_k: {
            "status": "unavailable_dns",
            "embeddable": False,
            "httpsReachable": False,
            "url": "https://netmirror.gold/",
            "reason": "DNS NXDOMAIN hold",
        },
    )
    monkeypatch.setenv("ONLINE_MOVIES_ALLOW_NETMIRROR_PROVIDER", "true")
    ep2_sources = registry.resolve_sources(
        media_type="tv",
        tmdb_id=1399,
        season=1,
        episode=2,
        details=tv_details,
        check_optional_netmirror=True,
    )
    assert ep2_sources["hasAuthorizedFullSource"] is True
    assert ep2_sources["preferredSource"]["providerId"] == "movbee_authorized_catalog"
    assert ep2_sources["preferredSource"]["playbackTransport"] == "html5_video"
    assert ep2_sources["preferredSource"]["fullTitlePlayback"] is True
    nm_entry = next(s for s in ep2_sources["sources"] if s["providerId"] == "netmirror")
    assert nm_entry["playable"] is False
    assert nm_entry["syncSupported"] is False
    nx_entry = next(s for s in ep2_sources["sources"] if s["providerId"] == "nexstream")
    assert nx_entry["playable"] is False
    assert nx_entry["enabled"] is False


# ── 3. End-to-End API, RBAC, Persistence, Late-Join, and STOMP Tests ────────


def test_online_movies_api_rbac_stomp_sync_and_late_join(tmp_path, monkeypatch):
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'online_movies.db'}")
    monkeypatch.setenv("JWT_SECRET", "test-online-movies-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "test-online-movies-otp-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "test-worker-secret")
    monkeypatch.setenv("TMDB_READ_ACCESS_TOKEN", "secret-tmdb-read-token-must-never-leak")
    monkeypatch.setenv("NEXSTREAM_API_KEY", "secret-nexstream-key-must-never-leak")
    monkeypatch.setenv("NEXSTREAM_ENABLED", "false")
    monkeypatch.setenv(
        "ONLINE_MOVIES_PARTNER_CATALOG_JSON",
        json.dumps(
            [
                {
                    "mediaType": "tv",
                    "tmdbId": 1399,
                    "seasonNumber": 1,
                    "episodeNumber": 2,
                    "mediaUrl": "https://cdn.example.org/orbital-s01e02.mp4",
                    "providerLabel": "Authorized Partner Archive",
                    "sourceKind": "full_licensed",
                }
            ]
        ),
    )

    import app.database as db_mod
    import app.main as main_mod
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(
        f"sqlite:///{tmp_path / 'online_movies.db'}",
        connect_args={"check_same_thread": False},
    )
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(db_mod, "engine", engine)
    monkeypatch.setattr(db_mod, "SessionLocal", session_factory)
    monkeypatch.setattr(main_mod, "engine", engine)
    monkeypatch.setattr(main_mod, "SessionLocal", session_factory)
    db_mod.Base.metadata.create_all(bind=engine)

    mock_db = make_mock_db()

    async def fake_connect():
        db_mod._mongo_db = mock_db
        db_mod._mongo_connected = True
        return True

    async def fake_close():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_db)

    sent_pins: dict[str, str] = {}

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_pins[to_email.lower()] = pin

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    stub_get, _ = _make_stub_tmdb_http()
    main_mod.tmdb_service.clear_cache()
    monkeypatch.setattr(main_mod.tmdb_service, "_http_get", stub_get)

    with TestClient(main_mod.app) as client:
        # Unauthenticated catalog requests are rejected
        assert client.get("/api/movies/home").status_code == 401

        admin_tok = _register_and_login(client, sent_pins, "mv_admin")
        viewer_tok = _register_and_login(client, sent_pins, "mv_viewer")
        late_tok = _register_and_login(client, sent_pins, "mv_late")

        admin_hdrs = {"Authorization": f"Bearer {admin_tok}"}
        viewer_hdrs = {"Authorization": f"Bearer {viewer_tok}"}

        # Config + Home + Genres + Discover + Search + Season endpoints work & never leak secrets
        cfg = client.get("/api/movies/config", headers=admin_hdrs)
        assert cfg.status_code == 200
        cfg_json = cfg.json()
        assert cfg_json["tmdbConfigured"] is True
        assert cfg_json["nexstream"]["enabled"] is False
        assert "secret-tmdb-read-token-must-never-leak" not in cfg.text
        assert "secret-nexstream-key-must-never-leak" not in cfg.text

        assert client.get("/api/movies/home", headers=admin_hdrs).status_code == 200
        assert client.get("/api/movies/genres", headers=admin_hdrs).status_code == 200
        disc = client.get("/api/movies/discover?category=popular_movies&genreId=878&page=2", headers=admin_hdrs)
        assert disc.status_code == 200
        assert disc.json()["page"] == 2
        assert client.get("/api/movies/search?q=orbital", headers=admin_hdrs).status_code == 200
        season = client.get("/api/movies/tv/1399/season/1", headers=admin_hdrs)
        assert season.status_code == 200
        assert len(season.json()["episodes"]) == 2

        # Source-resolution route validation + disabled NexStream isolation
        assert client.get("/api/movies/movie/597/sources?season=1", headers=admin_hdrs).status_code == 400
        assert client.get("/api/movies/tv/1399/sources?episode=1", headers=admin_hdrs).status_code == 400
        tv_src_res = client.get("/api/movies/tv/1399/sources?season=1&episode=2", headers=admin_hdrs)
        assert tv_src_res.status_code == 200
        tv_src_json = tv_src_res.json()
        assert "secret-nexstream-key-must-never-leak" not in tv_src_res.text
        nx_src = next(s for s in tv_src_json["sources"] if s["providerId"] == "nexstream")
        assert nx_src["enabled"] is False
        assert nx_src["playable"] is False
        assert nx_src["syncSupported"] is False
        assert nx_src["supportsControlSdk"] is False
        assert nx_src["mediaUrl"] is None

        # Create room & join viewer
        create_res = client.post(
            "/api/rooms",
            json={"name": "Cinema Lounge", "password": "RoomPass!99"},
            headers=admin_hdrs,
        )
        assert create_res.status_code == 200
        room_code = create_res.json()["code"]

        assert (
            client.post(
                f"/api/rooms/join/{room_code}",
                json={"password": "RoomPass!99"},
                headers=viewer_hdrs,
            ).status_code
            == 200
        )

        # Viewer RBAC: cannot select or clear Online Movie
        assert (
            client.put(
                f"/api/rooms/{room_code}/online-movies/select",
                json={"mediaType": "movie", "tmdbId": 597},
                headers=viewer_hdrs,
            ).status_code
            == 403
        )
        assert (
            client.delete(
                f"/api/rooms/{room_code}/online-movies",
                headers=viewer_hdrs,
            ).status_code
            == 403
        )

        # Catalog-only title or disabled NexStream cannot be activated -> 422
        assert (
            client.put(
                f"/api/rooms/{room_code}/online-movies/select",
                json={"mediaType": "movie", "tmdbId": 700},
                headers=admin_hdrs,
            ).status_code
            == 422
        )
        assert (
            client.put(
                f"/api/rooms/{room_code}/online-movies/select",
                json={"mediaType": "movie", "tmdbId": 597, "providerId": "nexstream"},
                headers=admin_hdrs,
            ).status_code
            == 422
        )

        # Admin selects TV series S01E02 (authorized partner stream)
        sel_res = client.put(
            f"/api/rooms/{room_code}/online-movies/select",
            json={"mediaType": "tv", "tmdbId": 1399, "seasonNumber": 1, "episodeNumber": 2},
            headers=admin_hdrs,
        )
        assert sel_res.status_code == 200
        sel_body = sel_res.json()
        assert sel_body["onlineMovieSync"]["tmdbId"] == 1399
        assert sel_body["onlineMovieSync"]["seasonNumber"] == 1
        assert sel_body["onlineMovieSync"]["episodeNumber"] == 2
        assert sel_body["onlineMovieSync"]["episodeTitle"] == "Signal in the Dark"
        assert sel_body["onlineMovieSync"]["syncSupported"] is True
        assert sel_body["onlineMovieSync"]["fullTitlePlayback"] is True
        assert "secret-nexstream-key-must-never-leak" not in sel_res.text

        # Persistence endpoint returns state for viewer
        room_status = client.get(f"/api/rooms/{room_code}/online-movies", headers=viewer_hdrs)
        assert room_status.status_code == 200
        assert room_status.json()["onlineMovieSync"]["episodeTitle"] == "Signal in the Dark"

        # WebSocket STOMP sync: Viewer rejected on MOVIE_PLAY; Admin MOVIE_PLAY/SEEK/PAUSE broadcasts
        with client.websocket_connect("/ws-sync/websocket") as ws_admin, client.websocket_connect("/ws-sync/websocket") as ws_viewer:
            ws_admin.send_text(_stomp_frame("CONNECT", {"accept-version": "1.2", "Authorization": f"Bearer {admin_tok}"}))
            _recv_until_match(ws_admin, lambda cmd, *_: cmd == "CONNECTED")
            ws_viewer.send_text(_stomp_frame("CONNECT", {"accept-version": "1.2", "Authorization": f"Bearer {viewer_tok}"}))
            _recv_until_match(ws_viewer, lambda cmd, *_: cmd == "CONNECTED")

            ws_admin.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-a", "destination": f"/topic/room/{room_code}/sync"}))
            ws_viewer.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-v", "destination": f"/topic/room/{room_code}/sync"}))
            time.sleep(0.05)

            # Viewer attempts MOVIE_PLAY -> STOMP ERROR
            ws_viewer.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps({"action": "MOVIE_PLAY", "currentTime": 12.0, "revision": 1}),
                )
            )
            cmd_err, raw_err, _ = _recv_until_match(ws_viewer, lambda cmd, _raw, _p: cmd == "ERROR")
            assert cmd_err == "ERROR"
            assert "Room Admin" in raw_err

            # Admin sends MOVIE_PLAY
            ws_admin.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps({"action": "MOVIE_PLAY", "currentTime": 15.0, "playbackRate": 1.0, "duration": 180.0, "revision": 1, "operationId": "mv_play_1"}),
                )
            )
            _, _, play_msg = _recv_until_match(ws_viewer, lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "MOVIE_PLAY")
            assert play_msg["playing"] is True
            assert play_msg["currentTime"] == 15.0

            # Admin sends MOVIE_SEEK
            ws_admin.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps({"action": "MOVIE_SEEK", "currentTime": 48.0, "playbackRate": 1.0, "duration": 180.0, "revision": 1, "operationId": "mv_seek_2"}),
                )
            )
            _, _, seek_msg = _recv_until_match(ws_viewer, lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "MOVIE_SEEK")
            assert seek_msg["currentTime"] == 48.0
            assert seek_msg["playing"] is True

            # Late joiner sends SYNC_REQUEST and receives SYNC_STATE with onlineMovieSync
            assert (
                client.post(
                    f"/api/rooms/join/{room_code}",
                    json={"password": "RoomPass!99"},
                    headers={"Authorization": f"Bearer {late_tok}"},
                ).status_code
                == 200
            )
            with client.websocket_connect("/ws-sync/websocket") as ws_late:
                ws_late.send_text(_stomp_frame("CONNECT", {"accept-version": "1.2", "Authorization": f"Bearer {late_tok}"}))
                _recv_until_match(ws_late, lambda cmd, *_: cmd == "CONNECTED")
                ws_late.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-l", "destination": f"/topic/room/{room_code}/sync"}))
                time.sleep(0.05)
                ws_late.send_text(
                    _stomp_frame(
                        "SEND",
                        {"destination": f"/app/room/{room_code}/sync"},
                        json.dumps({"action": "SYNC_REQUEST"}),
                    )
                )
                _, _, sync_state = _recv_until_match(ws_late, lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "SYNC_STATE")
                assert sync_state["onlineMovieSync"]["tmdbId"] == 1399
                assert sync_state["onlineMovieSync"]["playing"] is True
                assert sync_state["onlineMovieSync"]["currentTime"] >= 48.0

            # Admin clears selection while room is active -> onlineMovieSync becomes None & broadcasts MOVIE_CLEAR
            clr_res = client.delete(f"/api/rooms/{room_code}/online-movies", headers=admin_hdrs)
            assert clr_res.status_code == 200
            assert clr_res.json()["onlineMovieSync"] is None
            _, _, clear_msg = _recv_until_match(ws_viewer, lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "MOVIE_CLEAR")
            assert clear_msg["action"] == "MOVIE_CLEAR"


def test_online_movie_sync_blocks_playback_commands_when_sync_supported_false(tmp_path, monkeypatch):
    """Ensure embed-only sources without a verified control SDK cannot falsely synchronize Play/Pause over STOMP."""
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'embed_guard.db'}")
    monkeypatch.setenv("JWT_SECRET", "test-embed-guard-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "test-embed-guard-otp-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "test-worker-secret")

    import asyncio
    import app.database as db_mod
    import app.main as main_mod
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(
        f"sqlite:///{tmp_path / 'embed_guard.db'}",
        connect_args={"check_same_thread": False},
    )
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(db_mod, "engine", engine)
    monkeypatch.setattr(db_mod, "SessionLocal", session_factory)
    monkeypatch.setattr(main_mod, "engine", engine)
    monkeypatch.setattr(main_mod, "SessionLocal", session_factory)
    db_mod.Base.metadata.create_all(bind=engine)

    mock_db = make_mock_db()

    async def fake_connect():
        db_mod._mongo_db = mock_db
        db_mod._mongo_connected = True
        return True

    async def fake_close():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_db)

    sent_pins: dict[str, str] = {}

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_pins[to_email.lower()] = pin

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    with TestClient(main_mod.app) as client:
        admin_tok = _register_and_login(client, sent_pins, "emb_admin")
        create_res = client.post(
            "/api/rooms",
            json={"name": "Embed Guard", "password": "RoomPass!88"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert create_res.status_code == 200
        room_code = create_res.json()["code"]

        asyncio.run(
            RoomRepository(mock_db).set_online_movie_sync(
                room_code,
                {
                    "tmdbId": 597,
                    "mediaType": "movie",
                    "title": "Embed Only Test",
                    "providerId": "verified_embed_no_sdk",
                    "providerLabel": "Embed Only",
                    "sourceKind": "full_licensed",
                    "playbackTransport": "verified_iframe",
                    "syncSupported": False,
                    "supportsControlSdk": False,
                    "fullTitlePlayback": True,
                    "mediaUrl": "https://partner.example.com/embed/597",
                    "playing": False,
                    "currentTime": 0.0,
                    "playbackRate": 1.0,
                },
            )
        )

        with client.websocket_connect("/ws-sync/websocket") as ws_admin:
            ws_admin.send_text(_stomp_frame("CONNECT", {"accept-version": "1.2", "Authorization": f"Bearer {admin_tok}"}))
            _recv_until_match(ws_admin, lambda cmd, *_: cmd == "CONNECTED")
            ws_admin.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-a", "destination": f"/topic/room/{room_code}/sync"}))
            time.sleep(0.05)
            ws_admin.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps({"action": "MOVIE_PLAY", "currentTime": 5.0, "revision": 1}),
                )
            )
            err_cmd, err_raw, _ = _recv_until_match(ws_admin, lambda cmd, *_: cmd == "ERROR")
            assert err_cmd == "ERROR"
            assert "does not support synchronized player controls" in err_raw


def test_nexstream_hardening_placeholders_startup_and_param_validation(monkeypatch, caplog):
    """Verify NexStream startup validation, placeholder/demo key rejection, strict bounds, and zero key logging."""
    import logging
    import requests as http_requests
    from app.services.nexstream_provider import NexStreamProvider

    caplog.set_level(logging.INFO, logger="movbee.nexstream")

    # Reject empty, placeholder, whitespace, and public demo key values
    demo_digest_input = "".join(["nx_", "f5d48731", "96b206b5", "107c7b7b", "3b46c301"])
    for bad_key in ("", "   ", "[PASTE_YOUR_NEXSTREAM_API_KEY_HERE]", "your_api_key", "nx_short", demo_digest_input):
        assert is_placeholder_or_demo_nexstream_key(bad_key) is True

    assert is_placeholder_or_demo_nexstream_key("nx_real_test_key_value_123456") is False

    # Base URL validation
    assert validate_nexstream_base_url("https://api.codespecters.com")[0] is True
    for bad_url in ("http://api.codespecters.com", "https://user:pass@api.codespecters.com", "https://api.codespecters.com?apikey=1"):
        assert validate_nexstream_base_url(bad_url)[0] is False

    # Startup validation rejects placeholder/unverified configs without leaking raw secret
    monkeypatch.setenv("NEXSTREAM_ENABLED", "true")
    monkeypatch.delenv("NEXSTREAM_VERIFIED_AUTHORIZATION", raising=False)
    monkeypatch.setenv("NEXSTREAM_API_KEY", "nx-private-unit-secret-value")
    monkeypatch.setenv("NEXSTREAM_SUPPORTS_CONTROL_SDK", "true")
    startup = validate_nexstream_config_at_startup()
    assert startup["enabled"] is False
    assert startup["supportsControlSdk"] is False
    assert startup["syncSupported"] is False
    assert "nx-private-unit-secret-value" not in caplog.text

    # Placeholder key rejection in status & validator
    monkeypatch.setenv("NEXSTREAM_API_KEY", "[PASTE_YOUR_NEXSTREAM_API_KEY_HERE]")
    assert get_nexstream_public_status()["configured"] is False
    assert validate_nexstream_key_server_side()["status"] == "placeholder_or_demo_key"

    monkeypatch.setenv("NEXSTREAM_API_KEY", "")
    assert validate_nexstream_key_server_side()["status"] == "missing_key"

    # Server-side validator handles invalid base URL & timeout safely without echoing key
    monkeypatch.setenv("NEXSTREAM_API_KEY", "nx-valid-looking-key-for-timeout-check")
    monkeypatch.setenv("NEXSTREAM_BASE_URL", "http://insecure.example.com")
    assert validate_nexstream_key_server_side()["status"] == "invalid_base_url"

    monkeypatch.setenv("NEXSTREAM_BASE_URL", "https://api.codespecters.com")
    monkeypatch.setenv("NEXSTREAM_VERIFIED_AUTHORIZATION", "true")

    def raise_timeout(*_a, **_k):
        raise http_requests.Timeout("timed out")

    timeout_res = validate_nexstream_key_server_side(http_head_fn=raise_timeout)
    assert timeout_res["status"] == "timeout"
    assert "nx-valid-looking-key-for-timeout-check" not in json.dumps(timeout_res)
    assert "nx-valid-looking-key-for-timeout-check" not in caplog.text

    # Strict parameter validation for documented routes
    with pytest.raises(ValueError):
        build_documented_nexstream_route_preview(media_type="anime", tmdb_id=597)
    with pytest.raises(ValueError):
        build_documented_nexstream_route_preview(media_type="movie", tmdb_id=0)
    with pytest.raises(ValueError):
        build_documented_nexstream_route_preview(media_type="tv", tmdb_id=1399, season=1, episode=0)
    with pytest.raises(ValueError):
        build_documented_nexstream_route_preview(media_type="movie", tmdb_id=597, progress_seconds=-10)

    bad_provider_res = NexStreamProvider().resolve(media_type="movie", tmdb_id=-1)
    assert bad_provider_res["playable"] is False
    assert bad_provider_res["mediaUrl"] is None


def test_nexstream_empty_environment_and_http_error_handling(monkeypatch, caplog):
    """Prove empty env cannot activate NexStream, demo keys fail, and HTTP 401/403/404/429/5xx are sanitized."""
    import logging
    from app.services.nexstream_provider import NexStreamProvider

    caplog.set_level(logging.INFO, logger="movbee.nexstream")

    # Empty environment MUST keep all NexStream flags safely False/disabled
    for env_key in (
        "NEXSTREAM_ENABLED",
        "NEXSTREAM_VERIFIED_AUTHORIZATION",
        "NEXSTREAM_SUPPORTS_CONTROL_SDK",
        "NEXSTREAM_API_KEY",
        "NEXSTREAM_BASE_URL",
    ):
        monkeypatch.delenv(env_key, raising=False)

    empty_status = get_nexstream_public_status()
    assert empty_status["enabled"] is False
    assert empty_status["configured"] is False
    assert empty_status["authorizationVerified"] is False
    assert empty_status["supportsControlSdk"] is False
    assert empty_status["syncSupported"] is False
    assert empty_status["requiresClientExposedApiKey"] is True
    assert is_nexstream_control_sdk_supported() is False

    empty_resolved = NexStreamProvider().resolve(media_type="movie", tmdb_id=597)
    assert empty_resolved["enabled"] is False
    assert empty_resolved["playable"] is False
    assert empty_resolved["syncSupported"] is False
    assert empty_resolved["mediaUrl"] is None

    # Public doc DEMO_* keys must be flagged as non-production demo keys
    for demo_sample in ("DEMO_36e97230", "DEMO_36e8abd4"):
        monkeypatch.setenv("NEXSTREAM_API_KEY", demo_sample)
        assert is_placeholder_or_demo_nexstream_key(demo_sample) is True
        assert get_nexstream_public_status()["hasPlaceholderOrDemoKey"] is True
        assert validate_nexstream_key_server_side()["status"] == "placeholder_or_demo_key"

    # Server-side HTTP 401, 403, 404, 429, 503 error sanitization (no leaked key/query URL)
    test_secret = "nx_unit_secret_error_matrix_999"
    monkeypatch.setenv("NEXSTREAM_ENABLED", "true")
    monkeypatch.setenv("NEXSTREAM_VERIFIED_AUTHORIZATION", "true")
    monkeypatch.setenv("NEXSTREAM_API_KEY", test_secret)
    monkeypatch.setenv("NEXSTREAM_BASE_URL", "https://api.codespecters.com")

    expected_map = {
        401: "key_expired",
        403: "key_expired",
        404: "not_found",
        429: "rate_limited",
        503: "upstream_server_error",
    }
    for status_code, expected_status in expected_map.items():
        res = validate_nexstream_key_server_side(
            http_head_fn=lambda *_a, sc=status_code, **_k: SimpleNamespace(status_code=sc)
        )
        assert res["valid"] is False
        assert res["status"] == expected_status
        assert test_secret not in json.dumps(res)
        assert "?apikey=" not in json.dumps(res)
    assert test_secret not in caplog.text
