"""Tests for official YouTube IFrame API synchronization adapter, RBAC, MongoDB persistence, and STOMP events."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.youtube_sync_service import (  # noqa: E402
    YouTubeValidationError,
    compute_live_youtube_snapshot,
    parse_youtube_target,
)
from tests.test_repositories import make_mock_db  # noqa: E402


def _stomp_frame(command: str, headers: dict[str, str], body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{command}\n{hdrs}\n\n{body}\x00"


def _recv_until_match(ws, predicate, max_frames: int = 25):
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


# ── Pure Parser & Snapshot Math Tests ────────────────────────────────────────


def test_parse_youtube_target_supports_all_official_forms_and_rejects_unsafe():
    by_id = parse_youtube_target("aqz-KE-bpKQ")
    assert by_id["videoId"] == "aqz-KE-bpKQ"
    assert by_id["canonicalUrl"] == "https://www.youtube.com/watch?v=aqz-KE-bpKQ"
    assert by_id["embedUrl"] == "https://www.youtube-nocookie.com/embed/aqz-KE-bpKQ?enablejsapi=1&rel=0&playsinline=1"
    assert by_id["embedOrigin"] == "https://www.youtube-nocookie.com"

    by_short = parse_youtube_target("https://youtu.be/aqz-KE-bpKQ?t=1m15s&si=track123")
    assert by_short["videoId"] == "aqz-KE-bpKQ"
    assert by_short["initialTime"] == 75.0
    assert "&si=" not in by_short["canonicalUrl"]

    by_shorts = parse_youtube_target("https://www.youtube.com/shorts/dQw4w9WgXcQ")
    assert by_shorts["videoId"] == "dQw4w9WgXcQ"

    by_live = parse_youtube_target("https://m.youtube.com/live/jfKfPfyJRdk")
    assert by_live["videoId"] == "jfKfPfyJRdk"

    by_playlist = parse_youtube_target("https://www.youtube.com/playlist?list=PL1234567890ABCDEF")
    assert by_playlist["videoId"] is None
    assert by_playlist["playlistId"] == "PL1234567890ABCDEF"
    assert "videoseries?list=PL1234567890ABCDEF" in by_playlist["embedUrl"]

    for bad in (
        "",
        "http://www.youtube.com/watch?v=aqz-KE-bpKQ",
        "https://youtube.com.evil.com/watch?v=aqz-KE-bpKQ",
        "https://user:pass@www.youtube.com/watch?v=aqz-KE-bpKQ",
        "https://www.youtube.com:8443/watch?v=aqz-KE-bpKQ",
        "https://www.youtube.com/watch?v=aqz-KE-bpKQ&token=secret",
        "https://www.youtube.com/watch?v=too_short",
        "javascript:alert(1)",
        "https://www.youtube.com/watch?v=aqz-KE-bpKQ\nBadHeader: 1",
    ):
        with pytest.raises(YouTubeValidationError):
            parse_youtube_target(bad)


def test_compute_live_youtube_snapshot_projects_elapsed_time_and_clamps():
    t0 = 1_700_000_000_000
    paused = compute_live_youtube_snapshot(
        {
            "videoId": "aqz-KE-bpKQ",
            "canonicalUrl": "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
            "playing": False,
            "currentTime": 42.0,
            "playbackRate": 1.5,
            "duration": 200.0,
            "updatedAtMs": t0,
        },
        now_ms=t0 + 10_000,
    )
    assert paused is not None
    assert paused["currentTime"] == 42.0

    playing = compute_live_youtube_snapshot(
        {
            "videoId": "aqz-KE-bpKQ",
            "canonicalUrl": "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
            "playing": True,
            "currentTime": 42.0,
            "playbackRate": 1.5,
            "duration": 200.0,
            "updatedAtMs": t0,
        },
        now_ms=t0 + 10_000,
    )
    assert playing is not None
    assert playing["currentTime"] == 57.0

    clamped = compute_live_youtube_snapshot(
        {
            "videoId": "aqz-KE-bpKQ",
            "canonicalUrl": "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
            "playing": True,
            "currentTime": 195.0,
            "playbackRate": 1.0,
            "duration": 200.0,
            "updatedAtMs": t0,
        },
        now_ms=t0 + 30_000,
    )
    assert clamped is not None
    assert clamped["currentTime"] == 200.0


# ── End-to-End API, RBAC, Persistence, and STOMP WebSocket Sync ──────────────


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


def test_youtube_sync_rbac_persistence_controls_late_join_and_clear(tmp_path, monkeypatch):
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'yt_sync.db'}")
    monkeypatch.setenv("JWT_SECRET", "test-youtube-sync-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "test-youtube-sync-otp-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "test-worker-secret")

    import app.database as db_mod
    import app.main as main_mod
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{tmp_path / 'yt_sync.db'}", connect_args={"check_same_thread": False})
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
    monkeypatch.setattr(
        "app.services.youtube_sync_service.fetch_youtube_oembed_title",
        lambda *_a, **_k: "Big Buck Bunny",
    )

    with TestClient(main_mod.app) as client:
        admin_tok = _register_and_login(client, sent_pins, "yt_admin")
        viewer_tok = _register_and_login(client, sent_pins, "yt_viewer")
        late_tok = _register_and_login(client, sent_pins, "yt_late")

        create_res = client.post(
            "/api/rooms",
            json={"name": "YouTube Cinema", "password": "RoomPass!88"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert create_res.status_code == 200
        room_code = create_res.json()["code"]

        assert (
            client.post(
                f"/api/rooms/join/{room_code}",
                json={"password": "RoomPass!88"},
                headers={"Authorization": f"Bearer {viewer_tok}"},
            ).status_code
            == 200
        )

        # Viewer cannot set or delete room YouTube video
        assert (
            client.put(
                f"/api/rooms/{room_code}/youtube",
                json={"url": "https://youtu.be/aqz-KE-bpKQ"},
                headers={"Authorization": f"Bearer {viewer_tok}"},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                f"/api/rooms/{room_code}/youtube",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            ).status_code
            == 403
        )

        # Invalid YouTube URL returns 400
        assert (
            client.put(
                f"/api/rooms/{room_code}/youtube",
                json={"url": "https://example.com/watch?v=123"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            ).status_code
            == 400
        )

        # Admin loads official YouTube video
        load_res = client.put(
            f"/api/rooms/{room_code}/youtube",
            json={"url": "https://youtu.be/aqz-KE-bpKQ?t=15"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert load_res.status_code == 200
        yt = load_res.json()["youtubeSync"]
        assert yt["videoId"] == "aqz-KE-bpKQ"
        assert yt["title"] == "Big Buck Bunny"
        assert yt["currentTime"] == 15.0
        assert yt["playing"] is False
        assert yt["revision"] == 1
        assert yt["syncSeq"] == 1

        # Viewer reads GET /youtube cleanly
        get_res = client.get(
            f"/api/rooms/{room_code}/youtube",
            headers={"Authorization": f"Bearer {viewer_tok}"},
        )
        assert get_res.status_code == 200
        assert get_res.json()["youtubeSync"]["videoId"] == "aqz-KE-bpKQ"

        with client.websocket_connect("/ws-sync/websocket") as ws_admin, client.websocket_connect(
            "/ws-sync/websocket"
        ) as ws_viewer:
            ws_admin.send_text(_stomp_frame("CONNECT", {"Authorization": f"Bearer {admin_tok}"}))
            _recv_until_match(ws_admin, lambda cmd, *_: cmd == "CONNECTED")
            ws_admin.send_text(
                _stomp_frame("SUBSCRIBE", {"id": "sub-a", "destination": f"/topic/room/{room_code}/sync"})
            )

            ws_viewer.send_text(_stomp_frame("CONNECT", {"Authorization": f"Bearer {viewer_tok}"}))
            _recv_until_match(ws_viewer, lambda cmd, *_: cmd == "CONNECTED")
            ws_viewer.send_text(
                _stomp_frame("SUBSCRIBE", {"id": "sub-v", "destination": f"/topic/room/{room_code}/sync"})
            )

            # Viewer attempting YT_PLAY gets STOMP ERROR and cannot mutate state
            ws_viewer.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps({"action": "YT_PLAY", "currentTime": 99.0, "revision": 1}),
                )
            )
            err_cmd, err_raw, _ = _recv_until_match(ws_viewer, lambda cmd, *_: cmd == "ERROR")
            assert err_cmd == "ERROR"
            assert "Room Admin" in err_raw

            # Admin sends YT_PLAY -> Viewer receives monotonic syncSeq=2
            ws_admin.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps(
                        {
                            "action": "YT_PLAY",
                            "currentTime": 15.0,
                            "playbackRate": 1.0,
                            "duration": 596.0,
                            "revision": 1,
                            "operationId": "op_play_1",
                        }
                    ),
                )
            )
            _, _, play_payload = _recv_until_match(
                ws_viewer, lambda _c, _r, d: bool(d and d.get("action") == "YT_PLAY")
            )
            assert play_payload["playing"] is True
            assert play_payload["currentTime"] == 15.0
            assert play_payload["syncSeq"] == 2
            assert play_payload["operationId"] == "op_play_1"

            # Admin sends YT_SEEK -> Viewer receives syncSeq=3
            ws_admin.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps(
                        {
                            "action": "YT_SEEK",
                            "currentTime": 120.0,
                            "playing": True,
                            "playbackRate": 1.25,
                            "duration": 596.0,
                            "revision": 1,
                            "operationId": "op_seek_1",
                        }
                    ),
                )
            )
            _, _, seek_payload = _recv_until_match(
                ws_viewer, lambda _c, _r, d: bool(d and d.get("action") == "YT_SEEK")
            )
            assert seek_payload["currentTime"] == 120.0
            assert seek_payload["playbackRate"] == 1.25
            assert seek_payload["syncSeq"] == 3

            # Stale revision event is safely ignored
            ws_admin.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps(
                        {
                            "action": "YT_PAUSE",
                            "currentTime": 5.0,
                            "revision": 999,
                            "operationId": "op_stale",
                        }
                    ),
                )
            )

            # Admin sends YT_HEARTBEAT while playing -> syncSeq=4 (still playing at 122.5)
            ws_admin.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps(
                        {
                            "action": "YT_HEARTBEAT",
                            "currentTime": 122.5,
                            "playbackRate": 1.25,
                            "duration": 596.0,
                            "revision": 1,
                            "operationId": "op_hb_1",
                        }
                    ),
                )
            )
            _, _, hb_payload = _recv_until_match(
                ws_viewer, lambda _c, _r, d: bool(d and d.get("action") == "YT_HEARTBEAT")
            )
            assert hb_payload["playing"] is True
            assert hb_payload["currentTime"] == 122.5
            assert hb_payload["syncSeq"] == 4

            # Late joiner joins active room and requests SYNC_STATE -> gets live playing YouTube state
            assert (
                client.post(
                    f"/api/rooms/join/{room_code}",
                    json={"password": "RoomPass!88"},
                    headers={"Authorization": f"Bearer {late_tok}"},
                ).status_code
                == 200
            )
            time.sleep(0.08)
            with client.websocket_connect("/ws-sync/websocket") as ws_late:
                ws_late.send_text(_stomp_frame("CONNECT", {"Authorization": f"Bearer {late_tok}"}))
                _recv_until_match(ws_late, lambda cmd, *_: cmd == "CONNECTED")
                ws_late.send_text(
                    _stomp_frame("SUBSCRIBE", {"id": "sub-l", "destination": f"/topic/room/{room_code}/sync"})
                )
                ws_late.send_text(
                    _stomp_frame(
                        "SEND",
                        {"destination": f"/app/room/{room_code}/sync"},
                        json.dumps({"action": "SYNC_REQUEST"}),
                    )
                )
                _, _, sync_state = _recv_until_match(
                    ws_late, lambda _c, _r, d: bool(d and d.get("action") == "SYNC_STATE")
                )
                late_yt = sync_state["youtubeSync"]
                assert late_yt["videoId"] == "aqz-KE-bpKQ"
                assert late_yt["playing"] is True
                assert late_yt["currentTime"] >= 122.5
                assert late_yt["syncSeq"] == 4

            # Admin clears YouTube session cleanly
            del_res = client.delete(
                f"/api/rooms/{room_code}/youtube",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert del_res.status_code == 200
            assert del_res.json()["youtubeSync"] is None
