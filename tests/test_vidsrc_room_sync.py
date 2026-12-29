"""End-to-end backend tests for Server 1 (VidSrc) room sync, Full Control permissions, seek sync, and loading wait barrier."""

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

from app.services.movie_playback_providers import VidSrcProvider  # noqa: E402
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


def _register_and_login(client: TestClient, sent_pins: dict[str, str], username: str) -> str:
    email = f"{username}@example.com"
    pw = "StrongPassword!123"
    assert (
        client.post(
            "/api/auth/register",
            json={"username": username, "email": email, "password": pw, "confirmPassword": pw},
        ).status_code
        == 200
    )
    assert client.post("/api/auth/verify-email", json={"email": email, "pin": sent_pins[email]}).status_code == 200
    login = client.post("/api/auth/login", json={"username": username, "password": pw})
    assert login.status_code == 200
    return login.json()["token"]


@pytest.fixture()
def vidsrc_room_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_vidsrc_sync.db"
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "vidsrc-sync-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "vidsrc-sync-test-otp-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "vidsrc-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("TMDB_READ_ACCESS_TOKEN", "stub-tmdb-token")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import app.database as db_mod
    import app.main as main_mod

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db_mod.engine = engine
    db_mod.SessionLocal = session_factory
    main_mod.engine = engine
    main_mod.SessionLocal = session_factory
    db_mod.Base.metadata.create_all(bind=engine)

    main_mod._clear_user_summary_cache()
    main_mod.reset_security_rate_limiters()
    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.connections.clear()
    main_mod.viewer_ready_db.clear()
    main_mod._online_movie_ready_db.clear()

    mock_mongo_db = make_mock_db()

    async def fake_connect():
        db_mod._mongo_db = mock_mongo_db
        db_mod._mongo_connected = True
        return True

    async def fake_close():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_db", mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_connected", True)

    sent_pins: dict[str, str] = {}

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_pins[to_email.lower()] = pin

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    def stub_tmdb_get(url: str, params=None, headers=None, timeout=None):
        if "/movie/157336" in url:
            return SimpleNamespace(
                status_code=200,
                headers={},
                json=lambda: {
                    "id": 157336,
                    "title": "Interstellar",
                    "original_title": "Interstellar",
                    "overview": "Space exploration",
                    "poster_path": "/poster.jpg",
                    "backdrop_path": "/backdrop.jpg",
                    "release_date": "2014-11-05",
                    "vote_average": 8.5,
                    "vote_count": 20000,
                    "genre_ids": [878],
                    "genres": [{"id": 878, "name": "Science Fiction"}],
                    "runtime": 169,
                    "status": "Released",
                    "popularity": 100.0,
                    "adult": False,
                    "videos": {"results": []},
                    "credits": {"cast": []},
                    "similar": {"results": []},
                    "watch/providers": {"results": {}},
                },
            )
        return SimpleNamespace(status_code=404, headers={}, json=lambda: {})

    main_mod.tmdb_service.clear_cache()
    monkeypatch.setattr(main_mod.tmdb_service, "_http_get", stub_tmdb_get)

    with TestClient(main_mod.app) as client:
        yield client, sent_pins


def test_vidsrc_provider_reports_sync_supported():
    src = VidSrcProvider().resolve(media_type="movie", tmdb_id=157336)
    assert src is not None
    assert src["providerId"] == "vidsrc"
    assert src["syncSupported"] is True
    assert src["supportsControlSdk"] is True


def test_server1_admin_full_control_pause_seek_and_loading_wait_barrier(vidsrc_room_env):
    client, sent_pins = vidsrc_room_env
    admin_tok = _register_and_login(client, sent_pins, "vs_admin")
    ctrl_tok = _register_and_login(client, sent_pins, "vs_ctrl")
    viewer_tok = _register_and_login(client, sent_pins, "vs_viewer")

    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    ctrl_hdr = {"Authorization": f"Bearer {ctrl_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    room_res = client.post(
        "/api/rooms",
        json={"name": "Server 1 Sync Room", "password": "RoomPass!88"},
        headers=admin_hdr,
    )
    assert room_res.status_code == 200
    room_code = room_res.json()["code"]

    assert client.post(f"/api/rooms/join/{room_code}", json={"password": "RoomPass!88"}, headers=ctrl_hdr).status_code == 200
    assert client.post(f"/api/rooms/join/{room_code}", json={"password": "RoomPass!88"}, headers=viewer_hdr).status_code == 200

    # Admin selects Server 1 (vidsrc)
    sel = client.put(
        f"/api/rooms/{room_code}/online-movies/select",
        json={"mediaType": "movie", "tmdbId": 157336, "providerId": "vidsrc"},
        headers=admin_hdr,
    )
    assert sel.status_code == 200
    ms = sel.json()["onlineMovieSync"]
    assert ms["providerId"] == "vidsrc"
    assert ms["syncSupported"] is True

    # Promote vs_ctrl to ROOM_ADMIN (Full Control)
    assert (
        client.post(
            f"/api/rooms/{room_code}/members/vs_ctrl/role",
            json={"roomRole": "ROOM_ADMIN"},
            headers=admin_hdr,
        ).status_code
        == 200
    )

    with (
        client.websocket_connect("/ws-sync/websocket") as ws_admin,
        client.websocket_connect("/ws-sync/websocket") as ws_ctrl,
        client.websocket_connect("/ws-sync/websocket") as ws_viewer,
    ):
        for tok, ws, name in ((admin_tok, ws_admin, "a"), (ctrl_tok, ws_ctrl, "c"), (viewer_tok, ws_viewer, "v")):
            ws.send_text(_stomp_frame("CONNECT", {"accept-version": "1.2", "Authorization": f"Bearer {tok}"}))
            _recv_until_match(ws, lambda cmd, *_: cmd == "CONNECTED")
            ws.send_text(_stomp_frame("SUBSCRIBE", {"id": f"sub-{name}", "destination": f"/topic/room/{room_code}/sync"}))
            ws.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{room_code}/join"}))
        time.sleep(0.05)

        # Viewer without full control cannot pause/seek for everyone
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "MOVIE_PAUSE", "currentTime": 10.0, "revision": 1}),
            )
        )
        err_cmd, _, _ = _recv_until_match(ws_viewer, lambda cmd, *_: cmd == "ERROR")
        assert err_cmd == "ERROR"

        # 1. All 3 report loading -> ready one by one; Admin tries Play while Viewer still loading -> must WAIT
        ws_admin.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "MOVIE_READINESS", "ready": True, "state": "ready", "currentTime": 0, "revision": 1}),
            )
        )
        ws_ctrl.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "MOVIE_READINESS", "ready": True, "state": "ready", "currentTime": 0, "revision": 1}),
            )
        )
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "MOVIE_READINESS", "ready": False, "state": "loading", "currentTime": 0, "revision": 1}),
            )
        )
        _, _, wait1 = _recv_until_match(
            ws_admin, lambda _c, _r, p: isinstance(p, dict) and p.get("type") == "MOVIE_WAIT_STATUS" and p.get("waitingUsers") == ["vs_viewer"]
        )
        assert wait1["allReady"] is False

        # Admin clicks Play while vs_viewer is loading -> pausedForLoading=True, room waits!
        ws_admin.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "MOVIE_PLAY", "currentTime": 0, "duration": 10144, "revision": 1, "operationId": "op_wait_play"}),
            )
        )
        _, _, blocked_pause = _recv_until_match(
            ws_viewer,
            lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "MOVIE_PAUSE" and p.get("pausedForLoading") is True,
        )
        assert blocked_pause["playing"] is False

        # Viewer finishes loading -> server broadcasts MOVIE_WAIT_STATUS allReady=True AND auto-resumes MOVIE_PLAY!
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "MOVIE_READINESS", "ready": True, "state": "ready", "currentTime": 0, "revision": 1}),
            )
        )
        _, _, resumed = _recv_until_match(
            ws_ctrl,
            lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "MOVIE_PLAY" and p.get("resumedFromWait") is True,
        )
        assert resumed["playing"] is True

        # 2. Full Control user (vs_ctrl) seeks duration to 300s while playing -> other users mark seeking/waiting, then resume at 300s!
        ws_ctrl.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "MOVIE_SEEK", "currentTime": 300.0, "playing": True, "duration": 10144, "revision": 1, "operationId": "op_ctrl_seek"}),
            )
        )
        _, _, seek_wait = _recv_until_match(
            ws_viewer,
            lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "MOVIE_SEEK" and p.get("currentTime") == 300.0,
        )
        assert seek_wait["awaitingSeekReady"] is True
        assert seek_wait["playing"] is False

        # Admin & Viewer finish seeking to 300s -> room resumes at 300s
        for ws in (ws_admin, ws_viewer):
            ws.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps({"action": "MOVIE_READINESS", "ready": True, "state": "ready", "currentTime": 300.0, "revision": 1}),
                )
            )
        _, _, seek_resumed = _recv_until_match(
            ws_admin,
            lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "MOVIE_PLAY" and p.get("resumedFromWait") is True and p.get("currentTime") == 300.0,
        )
        assert seek_resumed["playing"] is True

        # 3. Full Control user (vs_ctrl) pauses -> all room members pause at that duration!
        ws_ctrl.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "MOVIE_PAUSE", "currentTime": 312.5, "duration": 10144, "revision": 1, "operationId": "op_ctrl_pause"}),
            )
        )
        _, _, ctrl_pause = _recv_until_match(
            ws_viewer,
            lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "MOVIE_PAUSE" and p.get("currentTime") == 312.5,
        )
        assert ctrl_pause["playing"] is False
        assert ctrl_pause["controllerUsername"] == "vs_ctrl"
