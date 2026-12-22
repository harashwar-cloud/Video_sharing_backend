"""Comprehensive tests for Movbee Google Drive streaming, HTTP Range proxy optimization, and coordinated room sync."""

from __future__ import annotations

import json
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from tests.test_repositories import make_mock_db  # noqa: E402

TEST_FERNET_KEY = Fernet.generate_key().decode("utf-8")


def _stomp_frame(cmd: str, headers: dict[str, Any], body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{cmd}\n{hdrs}\n\n{body}\x00"


def _parse_stomp_frames(raw: str) -> list[tuple[str, dict[str, str], str]]:
    frames = []
    for chunk in raw.split("\x00"):
        chunk = chunk.lstrip("\r\n")
        if not chunk:
            continue
        head, _, body = chunk.partition("\n\n")
        lines = head.splitlines()
        if not lines:
            continue
        cmd = lines[0].strip()
        hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip()] = v.strip()
        frames.append((cmd, hdrs, body))
    return frames


def _register_and_login(client: TestClient, username: str, password: str = "PassWord!123") -> str:
    email = f"{username}@example.com"
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password, "confirmPassword": password},
    )
    assert reg.status_code == 200, reg.text
    pin = client.sent_pins[email]  # type: ignore[attr-defined]
    ver = client.post("/api/auth/verify-email", json={"email": email, "pin": pin})
    assert ver.status_code == 200, ver.text
    login = client.post("/api/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    return login.json()["token"]


@pytest.fixture()
def playback_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_playback_opt.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "playback-opt-test-jwt-secret-at-least-32b")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "playback-opt-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-drive-client-id.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-drive-client-secret-value")
    monkeypatch.setenv("GOOGLE_REDIRECT_URI", "http://127.0.0.1:8000/api/integrations/google-drive/callback")
    monkeypatch.setenv("GOOGLE_DRIVE_API_KEY", "test-public-drive-api-key")
    monkeypatch.setenv("GOOGLE_TOKEN_ENCRYPTION_KEY", TEST_FERNET_KEY)
    monkeypatch.setenv("FRONTEND_URL", "http://127.0.0.1:5173")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import app.database as db_mod
    import app.main as main_mod
    import app.services.google_drive_service as drive_svc
    from app.services.playback_metrics import playback_metrics

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db_mod.engine = engine
    db_mod.SessionLocal = session_factory
    main_mod.engine = engine
    main_mod.SessionLocal = session_factory
    db_mod.Base.metadata.create_all(bind=engine)

    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.peak_users.clear()
    main_mod.room_manager.latencies.clear()
    main_mod.room_manager.connections.clear()
    main_mod.viewer_ready_db.clear()
    main_mod.room_playback_runtime.clear()
    main_mod._sync_seq_counters.clear()
    main_mod._playback_session_auth_cache.clear()
    main_mod._room_member_auth_cache.clear()
    main_mod._stream_drive_cred_cache.clear()
    main_mod.browser_control_plane.permissions.clear()
    main_mod.browser_control_plane.clients.clear()
    main_mod._clear_user_summary_cache()
    drive_svc.reset_drive_runtime_caches()
    playback_metrics.reset()

    mock_mongo_db = make_mock_db()

    async def fake_connect_to_mongo():
        db_mod._mongo_db = mock_mongo_db
        db_mod._mongo_connected = True
        return True

    async def fake_close_mongo_connection():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect_to_mongo)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close_mongo_connection)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect_to_mongo)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close_mongo_connection)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_db", mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_connected", True)

    sent_pins: dict[str, str] = {}

    async def fake_send_pin(*, to_email: str, username: str, pin: str, expires_minutes: int = 10):
        sent_pins[to_email] = pin

    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    # Synthetic 6 MiB video payload so 4 MiB initial startup slice & 1.5 MiB seek slice are exercised cleanly
    video_bytes = bytearray(b"ftypmp42" * (768 * 1024))  # 6,291,456 bytes
    video_bytes[1600000:1600016] = b"SEEK_TARGET_1600"
    video_bytes[3000000:3000016] = b"SEEK_TARGET_3000"

    stats: dict[str, Any] = {
        "api_metadata_calls": 0,
        "media_range_calls": [],
        "uc_confirm_calls": 0,
        "resolved_cdn_calls": 0,
        "force_no_range_upstream": False,
        "force_upstream_416": False,
    }

    async def _mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)

        if url.startswith("https://oauth2.googleapis.com/token"):
            return httpx.Response(
                200,
                json={"access_token": "oauth_tok_1", "refresh_token": "ref_tok_1", "expires_in": 3600},
            )
        if url.startswith("https://www.googleapis.com/oauth2/v3/userinfo"):
            return httpx.Response(200, json={"email": "opt_host@gmail.com"})

        # Public-web virus-scan HTML flow & resolved direct CDN stream
        if "drive.google.com/file/d/" in url and url.endswith("/view"):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<meta property="og:title" content="BigMovie.mp4 - Google Drive">',
            )
        if "drive.usercontent.google.com/download" in url and "file_id=PUBLIC_VIRUS_SCAN" not in url and qs.get("id", [""])[0] == "PUBLIC_WEB_SCAN":
            if "direct_token=" in url:
                stats["resolved_cdn_calls"] += 1
                rng = request.headers.get("range")
                if stats["force_upstream_416"]:
                    return httpx.Response(416, headers={"content-range": f"bytes */{len(video_bytes)}"})
                if rng:
                    _, spec = rng.split("=", 1)
                    s_str, e_str = spec.split("-", 1)
                    start = int(s_str)
                    end = min(int(e_str), len(video_bytes) - 1) if e_str else len(video_bytes) - 1
                    if start >= len(video_bytes):
                        return httpx.Response(416, headers={"content-range": f"bytes */{len(video_bytes)}"})
                    return httpx.Response(
                        206,
                        headers={
                            "content-type": "video/mp4",
                            "accept-ranges": "bytes",
                            "content-range": f"bytes {start}-{end}/{len(video_bytes)}",
                            "content-length": str(end - start + 1),
                        },
                        content=bytes(video_bytes[start : end + 1]),
                    )
                return httpx.Response(200, headers={"content-type": "video/mp4"}, content=bytes(video_bytes[:65536]))
            return httpx.Response(404, headers={"content-type": "text/html"}, text="Not found")

        if "drive.google.com/uc" in url and qs.get("id", [""])[0] == "PUBLIC_WEB_SCAN":
            stats["uc_confirm_calls"] += 1
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=(
                    '<form id="download-form" action="https://drive.usercontent.google.com/download" method="get">'
                    '<input type="hidden" name="id" value="PUBLIC_WEB_SCAN">'
                    '<input type="hidden" name="export" value="download">'
                    '<input type="hidden" name="direct_token" value="signed_cdn_xyz">'
                    "</form>"
                ),
            )

        if parsed.path.startswith("/drive/v3/files/"):
            file_id = parsed.path.split("/")[-1]
            is_media = qs.get("alt", [None])[0] == "media"
            if not is_media:
                stats["api_metadata_calls"] += 1
                return httpx.Response(
                    200,
                    json={
                        "id": file_id,
                        "name": f"{file_id}.mp4",
                        "mimeType": "video/mp4",
                        "size": str(len(video_bytes)),
                        "capabilities": {"canDownload": True},
                        "videoMediaMetadata": {"width": 1920, "height": 1080, "durationMillis": "180000"},
                        "permissions": [{"type": "anyone", "role": "reader"}],
                    },
                )

            rng = request.headers.get("range")
            stats["media_range_calls"].append({"file_id": file_id, "range": rng})
            if stats["force_upstream_416"]:
                return httpx.Response(416, headers={"content-range": f"bytes */{len(video_bytes)}"})
            if stats["force_no_range_upstream"]:
                return httpx.Response(
                    200,
                    headers={"content-type": "video/mp4", "content-length": str(len(video_bytes))},
                    content=bytes(video_bytes[:32768]),
                )
            if rng and rng.startswith("bytes="):
                s_str, e_str = rng[6:].split("-", 1)
                start = int(s_str)
                end = min(int(e_str), len(video_bytes) - 1) if e_str else len(video_bytes) - 1
                if start >= len(video_bytes):
                    return httpx.Response(416, headers={"content-range": f"bytes */{len(video_bytes)}"})
                return httpx.Response(
                    206,
                    headers={
                        "content-type": "video/mp4",
                        "accept-ranges": "bytes",
                        "content-range": f"bytes {start}-{end}/{len(video_bytes)}",
                        "content-length": str(end - start + 1),
                    },
                    content=bytes(video_bytes[start : end + 1]),
                )
            return httpx.Response(
                200,
                headers={"content-type": "video/mp4", "content-length": str(len(video_bytes))},
                content=bytes(video_bytes),
            )

        return httpx.Response(404, json={"error": "unhandled mock route"})

    mock_transport = httpx.MockTransport(_mock_handler)
    real_async_client = httpx.AsyncClient

    class _PatchedAsyncClient(real_async_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = mock_transport
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(drive_svc.httpx, "AsyncClient", _PatchedAsyncClient)

    client = TestClient(main_mod.app)
    client.sent_pins = sent_pins  # type: ignore[attr-defined]
    yield client, main_mod, mock_mongo_db, stats

    try:
        import asyncio
        asyncio.run(drive_svc.close_drive_stream_clients())
    except Exception:
        pass
    engine.dispose()


def test_streaming_range_cache_public_web_url_reuse_and_416_fallback(playback_env):
    client, _, _, stats = playback_env
    tok = _register_and_login(client, "opt_stream_user")
    hdr = {"Authorization": f"Bearer {tok}"}

    # Connect Drive OAuth for API v3 media tests
    conn = client.post("/api/integrations/google-drive/connect", headers=hdr, json={})
    state = urllib.parse.parse_qs(urllib.parse.urlparse(conn.json()["authorizationUrl"]).query)["state"][0]
    assert client.get(f"/api/integrations/google-drive/callback?code=ok&state={state}&mode=json").status_code == 200

    # 1. Create playback session and test bounded open-ended Range (4 MiB startup slice / 1.5 MiB seek slice instead of downloading 6 MiB)
    pb = client.post(
        "/api/google-drive/playback/create",
        headers=hdr,
        json={"fileId": "FILE_BIG_4MB"},
    ).json()
    stream_url = pb["streamUrl"]
    grant = pb["streamGrant"]

    # HEAD request returns headers cleanly without hitting upstream body
    head_res = client.head(f"{stream_url}?pb={grant}")
    assert head_res.status_code == 200
    assert head_res.headers["accept-ranges"] == "bytes"
    assert head_res.headers["content-length"] == "6291456"

    # Open-ended Range bytes=0- caps initial startup slice at 4,194,304 bytes (4 MiB) to cover large MP4 moov atoms
    open_r = client.get(f"{stream_url}?pb={grant}", headers={"Range": "bytes=0-"})
    assert open_r.status_code == 206
    assert open_r.headers["content-range"] == "bytes 0-4194303/6291456"
    assert len(open_r.content) == 4194304

    # Open-ended seek Range bytes=2097152- (start > 0) stays compact at 1,572,864 bytes (1.5 MiB)
    seek_open = client.get(f"{stream_url}?pb={grant}", headers={"Range": "bytes=2097152-"})
    assert seek_open.status_code == 206
    assert seek_open.headers["content-range"] == "bytes 2097152-3670015/6291456"
    assert len(seek_open.content) == 1572864

    # Rapid forward & backward seeks return exact partial bytes cleanly
    seek_fwd = client.get(f"{stream_url}?pb={grant}", headers={"Range": "bytes=1600000-1600015"})
    assert seek_fwd.status_code == 206
    assert seek_fwd.content == b"SEEK_TARGET_1600"

    seek_back = client.get(f"{stream_url}?pb={grant}", headers={"Range": "bytes=3000000-3000015"})
    assert seek_back.status_code == 206
    assert seek_back.content == b"SEEK_TARGET_3000"

    # Legacy /api/drive/stream/{file_id} also slices open-ended Range requests instead of full-file download
    leg_head = client.head("/api/drive/stream/FILE_BIG_4MB", headers=hdr)
    assert leg_head.status_code == 200
    assert leg_head.headers["accept-ranges"] == "bytes"

    leg_open = client.get("/api/drive/stream/FILE_BIG_4MB", headers={**hdr, "Range": "bytes=0-"})
    assert leg_open.status_code == 206
    assert len(leg_open.content) == 4194304

    leg_seek_open = client.get("/api/drive/stream/FILE_BIG_4MB", headers={**hdr, "Range": "bytes=2097152-"})
    assert leg_seek_open.status_code == 206
    assert len(leg_seek_open.content) == 1572864

    # 2. Unsupported Range upstream (returns 200 on Range request) surfaces Accept-Ranges: none honestly
    stats["force_no_range_upstream"] = True
    fallback_res = client.get(f"{stream_url}?pb={grant}", headers={"Range": "bytes=0-1023"})
    assert fallback_res.status_code == 200
    assert fallback_res.headers["accept-ranges"] == "none"
    stats["force_no_range_upstream"] = False

    # 3. Upstream 416 propagates 416 instead of masking as 502 Bad Gateway
    stats["force_upstream_416"] = True
    up_416 = client.get(f"{stream_url}?pb={grant}", headers={"Range": "bytes=100-200"})
    assert up_416.status_code == 416
    assert "content-range" in up_416.headers
    stats["force_upstream_416"] = False

    # 4. Deleting/releasing session immediately evicts cache and returns 410 Gone
    assert client.delete(f"/api/google-drive/playback/{pb['sessionId']}", headers=hdr).status_code == 200
    assert client.get(f"{stream_url}?pb={grant}", headers={"Range": "bytes=0-63"}).status_code == 410

    # 5. Public-web fallback (no API key / no OAuth) caches resolved CDN URL across seeks (virus-scan form scraped ONCE!)
    client.post("/api/integrations/google-drive/disconnect", headers=hdr)
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("GOOGLE_DRIVE_API_KEY", raising=False)
        pub_pb = client.post(
            "/api/google-drive/playback/create",
            headers=hdr,
            json={"fileId": "PUBLIC_WEB_SCAN", "preferPublic": True},
        )
        assert pub_pb.status_code == 200, pub_pb.text
        pub_data = pub_pb.json()
        assert pub_data["connectionMode"] == "public_web"
        assert stats["uc_confirm_calls"] == 1

        # Perform 3 seeks across the public file -> resolved direct URL cache handles seeks without re-scraping /uc!
        for byte_range, expected in (
            ("bytes=1600000-1600015", b"SEEK_TARGET_1600"),
            ("bytes=3000000-3000015", b"SEEK_TARGET_3000"),
            ("bytes=1600000-1600015", b"SEEK_TARGET_1600"),
        ):
            r = client.get(
                f"{pub_data['streamUrl']}?pb={pub_data['streamGrant']}",
                headers={"Range": byte_range},
            )
            assert r.status_code == 206
            assert r.content == expected
        assert stats["uc_confirm_calls"] == 1
        assert stats["resolved_cdn_calls"] == 4

        # Verify subsequent seeks perform ZERO repeated MongoDB playback_sessions/users queries while session cache is warm
        pb_col = playback_env[2]["playback_sessions"]
        orig_find_one = pb_col.find_one
        db_lookups = 0

        async def _counted_find_one(*args, **kwargs):
            nonlocal db_lookups
            db_lookups += 1
            return await orig_find_one(*args, **kwargs)

        mp.setattr(pb_col, "find_one", _counted_find_one)
        for _ in range(3):
            rr = client.get(
                f"{pub_data['streamUrl']}?pb={pub_data['streamGrant']}",
                headers={"Range": "bytes=1600000-1600015"},
            )
            assert rr.status_code == 206
        assert db_lookups == 0


def test_coordinated_seek_barrier_clock_ping_and_multi_user_convergence(playback_env):
    client, _, _, stats = playback_env
    host_tok = _register_and_login(client, "sync_admin")
    viewer_tok = _register_and_login(client, "sync_watch")
    host_hdr = {"Authorization": f"Bearer {host_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    # Connect host Drive
    c = client.post("/api/integrations/google-drive/connect", headers=host_hdr, json={})
    st = urllib.parse.parse_qs(urllib.parse.urlparse(c.json()["authorizationUrl"]).query)["state"][0]
    assert client.get(f"/api/integrations/google-drive/callback?code=ok&state={st}&mode=json").status_code == 200

    # Create room & join viewer
    room = client.post("/api/rooms", headers=host_hdr, json={"name": "SyncCinema", "password": "RoomPass!1"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers=viewer_hdr, json={"password": "RoomPass!1"}).status_code == 200

    # Selecting Drive video returns hostPlayback directly (0 duplicate probe needed!)
    sel = client.post(
        f"/api/rooms/{code}/drive-video",
        headers=host_hdr,
        json={"fileId": "FILE_PUBLIC_ROOM_1"},
    )
    assert sel.status_code == 200, sel.text
    sel_json = sel.json()
    assert sel_json.get("hostPlayback") and sel_json["hostPlayback"]["sessionId"].startswith("pb_")
    assert stats["api_metadata_calls"] == 1

    with (
        client.websocket_connect("/ws-sync/websocket") as ws_host,
        client.websocket_connect("/ws-sync/websocket") as ws_viewer,
    ):
        for ws, tok, sid in (
            (ws_host, host_tok, "h-sync"),
            (ws_viewer, viewer_tok, "v-sync"),
        ):
            ws.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok}"}))
            assert _parse_stomp_frames(ws.receive_text())[0][0] == "CONNECTED"
            ws.send_text(_stomp_frame("SUBSCRIBE", {"id": sid, "destination": f"/topic/room/{code}/sync"}))
            ws.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}))

        # 1. NTP CLOCK_PING -> CLOCK_PONG unicast ONLY to caller
        client_send = int(time.time() * 1000)
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "CLOCK_PING", "clientSendMs": client_send}),
            )
        )
        pong_frames = _parse_stomp_frames(ws_viewer.receive_text())
        pong = json.loads(pong_frames[0][2])
        assert pong["action"] == "CLOCK_PONG"
        assert pong["clientSendMs"] == client_send
        assert pong["serverRecvMs"] > 1_600_000_000_000

        # 2. Host starts playback -> PLAY broadcast increments revision & operationId
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "PLAY", "currentTime": 10.0, "playbackRate": 1.0, "clientTime": int(time.time() * 1000) - 25}),
            )
        )
        h_play = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        v_play = json.loads(_parse_stomp_frames(ws_viewer.receive_text())[0][2])
        assert h_play["action"] == "PLAY"
        assert v_play["playing"] is True
        assert h_play["operationId"]
        rev_play = h_play["playbackRevision"]

        # 3. Host triggers coordinated seek -> server holds briefly with awaitingSeekAck=True
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps(
                    {
                        "action": "SEEK",
                        "currentTime": 95.5,
                        "coordinatedSeek": True,
                        "wasPlaying": True,
                        "operationId": "op_coord_seek_1",
                    }
                ),
            )
        )
        h_seek = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        v_seek = json.loads(_parse_stomp_frames(ws_viewer.receive_text())[0][2])
        assert h_seek["action"] == "SEEK"
        assert h_seek["awaitingSeekAck"] is True
        assert h_seek["willResume"] is True
        assert h_seek["operationId"] == "op_coord_seek_1"
        assert v_seek["playbackRevision"] > rev_play

        # Outdated SEEK_ACK with wrong operationId is ignored and does NOT trigger premature resume
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps(
                    {
                        "action": "SEEK_ACK",
                        "operationId": "op_stale_old",
                        "playbackRevision": 1,
                        "currentTime": 95.5,
                    }
                ),
            )
        )

        # Valid SEEK_ACK from host + viewer completes coordinated barrier and emits scheduledStartAt resume!
        for ws in (ws_host, ws_viewer):
            ws.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{code}/sync"},
                    json.dumps(
                        {
                            "action": "SEEK_ACK",
                            "operationId": "op_coord_seek_1",
                            "playbackRevision": h_seek["playbackRevision"],
                            "currentTime": 95.5,
                            "seekDurationMs": 85,
                            "bufferedAhead": 6.2,
                        }
                    ),
                )
            )
        resumed_host = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        resumed_viewer = json.loads(_parse_stomp_frames(ws_viewer.receive_text())[0][2])
        assert resumed_host["action"] == "PLAY"
        assert resumed_host["reason"] == "COORDINATED_SEEK_RESUME"
        assert resumed_host["resumeReason"] == "ALL_READY"
        assert resumed_host["operationId"] == "op_coord_seek_1"
        assert resumed_host["scheduledStartAt"] >= resumed_host["serverTimestamp"]
        assert resumed_viewer["currentTime"] == 95.5

        # 4. Viewer BUFFERING telemetry NEVER pauses room playback state; viewer SYNC_REQUEST resyncs live state
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "BUFFERING", "currentTime": 96.0}),
            )
        )
        _ = _parse_stomp_frames(ws_host.receive_text())
        _ = _parse_stomp_frames(ws_viewer.receive_text())

        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "PLAYBACK_METRICS", "driftMs": 42, "lastSeekLatencyMs": 85, "rttMs": 28}),
            )
        )
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "SYNC_REQUEST", "currentTime": 0}),
            )
        )
        sync_state = json.loads(_parse_stomp_frames(ws_viewer.receive_text())[0][2])
        assert sync_state["action"] == "SYNC_STATE"
        assert sync_state["playing"] is True
        assert sync_state["operationId"] == "op_coord_seek_1"
        assert sync_state["playbackRevision"] == resumed_host["playbackRevision"]
        assert sync_state["scheduledStartAt"] == resumed_host["scheduledStartAt"]

        # 5. Late joiner joining while host/room is actively playing receives live playbackState!
        late_tok = _register_and_login(client, "sync_late")
        late_hdr = {"Authorization": f"Bearer {late_tok}"}
        late_join = client.post(
            f"/api/rooms/join/{code}",
            headers=late_hdr,
            json={"password": "RoomPass!1"},
        )
        assert late_join.status_code == 200, late_join.text
        pb_late = late_join.json()["playbackState"]
        assert pb_late["playing"] is True
        assert pb_late["currentTime"] >= 95.5
        assert pb_late["operationId"] == "op_coord_seek_1"
        assert pb_late["playbackRevision"] >= resumed_host["playbackRevision"]

        # 6. Rapid pause + resume + barrier timeout fallback when viewer does not ack within barrier window
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "PAUSE", "currentTime": 102.0}),
            )
        )
        h_pause = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        _ = _parse_stomp_frames(ws_viewer.receive_text())
        assert h_pause["action"] == "PAUSE"
        assert h_pause["playing"] is False

        # 7. Diagnostics endpoint: Admin receives full streaming + participant telemetry; Viewer has participant list redacted
        admin_metrics = client.get(f"/api/rooms/{code}/playback-metrics", headers=host_hdr)
        assert admin_metrics.status_code == 200
        am = admin_metrics.json()
        assert am["room"]["coordinatedSeeks"]["completed"] >= 1
        assert len(am["room"]["participants"]) == 1
        assert am["room"]["participants"][0]["driftMs"] == 42.0

        viewer_metrics = client.get(f"/api/rooms/{code}/playback-metrics", headers=viewer_hdr)
        assert viewer_metrics.status_code == 200
        assert viewer_metrics.json()["room"]["participants"] == []

        # 8. Rapid successive coordinated seeks cancel earlier barriers without stale resume,
        # and barrier timeout resumes safely when a viewer stalls without sending SEEK_ACK
        _, main_mod, _, _ = playback_env
        main_mod.COORDINATED_SEEK_BARRIER_MS = 120
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps(
                    {
                        "action": "SEEK",
                        "currentTime": 120.0,
                        "coordinatedSeek": True,
                        "wasPlaying": True,
                        "operationId": "op_burst_1",
                    }
                ),
            )
        )
        _ = _parse_stomp_frames(ws_host.receive_text())
        _ = _parse_stomp_frames(ws_viewer.receive_text())

        # Immediately issue a newer seek before op_burst_1 completes -> supersedes op_burst_1!
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps(
                    {
                        "action": "SEEK",
                        "currentTime": 155.0,
                        "coordinatedSeek": True,
                        "wasPlaying": True,
                        "operationId": "op_burst_2",
                    }
                ),
            )
        )
        s2 = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        _ = _parse_stomp_frames(ws_viewer.receive_text())
        assert s2["operationId"] == "op_burst_2"

        # Wait past 120ms barrier timeout without viewer acking -> op_burst_2 auto-resumes cleanly (never op_burst_1)
        time.sleep(0.22)
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "SYNC_REQUEST", "currentTime": 0}),
            )
        )
        post_timeout = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        assert post_timeout["action"] == "PLAY"
        assert post_timeout["operationId"] == "op_burst_2"
        assert post_timeout["resumeReason"] == "BARRIER_TIMEOUT"
        assert post_timeout["currentTime"] == 155.0


def test_controller_buffering_preserves_coordinated_seek_barrier(playback_env):
    client, main_mod, _, _ = playback_env
    host_tok = _register_and_login(client, "buf_host")
    viewer_tok = _register_and_login(client, "buf_viewer")
    host_hdr = {"Authorization": f"Bearer {host_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    room = client.post("/api/rooms", headers=host_hdr, json={"name": "BufBarrier", "password": "RoomPass!1"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers=viewer_hdr, json={"password": "RoomPass!1"}).status_code == 200

    main_mod.COORDINATED_SEEK_BARRIER_MS = 2500
    with (
        client.websocket_connect("/ws-sync/websocket") as ws_host,
        client.websocket_connect("/ws-sync/websocket") as ws_viewer,
    ):
        for ws, tok, sid in (
            (ws_host, host_tok, "h-buf"),
            (ws_viewer, viewer_tok, "v-buf"),
        ):
            ws.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok}"}))
            assert _parse_stomp_frames(ws.receive_text())[0][0] == "CONNECTED"
            ws.send_text(_stomp_frame("SUBSCRIBE", {"id": sid, "destination": f"/topic/room/{code}/sync"}))
            ws.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}))

        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps(
                    {
                        "action": "SEEK",
                        "currentTime": 145.0,
                        "coordinatedSeek": True,
                        "wasPlaying": True,
                        "operationId": "op_buf_coord_1",
                    }
                ),
            )
        )
        h_seek = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        _ = _parse_stomp_frames(ws_viewer.receive_text())
        assert h_seek["awaitingSeekAck"] is True
        assert h_seek["operationId"] == "op_buf_coord_1"

        # Controller emitting BUFFERING while barrier is active MUST NOT cancel the barrier or mutate operationId
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "BUFFERING", "currentTime": 145.0}),
            )
        )
        h_buf = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        v_buf = json.loads(_parse_stomp_frames(ws_viewer.receive_text())[0][2])
        assert h_buf["action"] == "BUFFERING"
        assert v_buf["isController"] is True
        assert code in main_mod._room_seek_barriers
        assert main_mod._room_seek_barriers[code]["operationId"] == "op_buf_coord_1"
        assert main_mod.room_playback_runtime[code]["operationId"] == "op_buf_coord_1"

        # Completing SEEK_ACK after controller BUFFERING still resumes the coordinated seek cleanly
        for ws in (ws_host, ws_viewer):
            ws.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{code}/sync"},
                    json.dumps(
                        {
                            "action": "SEEK_ACK",
                            "operationId": "op_buf_coord_1",
                            "playbackRevision": h_seek["playbackRevision"],
                            "currentTime": 145.0,
                            "bufferedAhead": 3.5,
                        }
                    ),
                )
            )
        resumed = json.loads(_parse_stomp_frames(ws_viewer.receive_text())[0][2])
        _ = _parse_stomp_frames(ws_host.receive_text())
        assert resumed["action"] == "PLAY"
        assert resumed["operationId"] == "op_buf_coord_1"
        assert resumed["resumeReason"] == "ALL_READY"
        assert resumed["currentTime"] == 145.0


def test_parse_range_initial_4mib_vs_seek_slice():
    import app.services.google_drive_service as drive_svc

    total = 20 * 1024 * 1024
    assert drive_svc.parse_and_validate_http_range("bytes=0-", total) == (
        0,
        drive_svc._INITIAL_OPEN_RANGE_SLICE_BYTES - 1,
    )
    assert drive_svc.parse_and_validate_http_range("bytes=8388608-", total) == (
        8388608,
        8388608 + drive_svc._OPEN_RANGE_SLICE_BYTES - 1,
    )
    assert drive_svc.parse_and_validate_http_range("bytes=0-", 0) == (
        0,
        drive_svc._INITIAL_OPEN_RANGE_SLICE_BYTES - 1,
    )
    assert drive_svc.parse_and_validate_http_range("bytes=1048576-", 0) == (
        1048576,
        1048576 + drive_svc._OPEN_RANGE_SLICE_BYTES - 1,
    )


def test_public_probe_cache_and_unawaited_probe_failure(monkeypatch):
    import asyncio
    import gc
    import app.services.google_drive_service as drive_svc
    from app.services.playback_metrics import playback_metrics

    drive_svc.reset_drive_runtime_caches()
    playback_metrics.reset()

    calls = 0

    async def fake_probe_impl(*, clean_file_id, access_token=None, api_key=None, http_client=None):
        nonlocal calls
        calls += 1
        if clean_file_id == "FILE_FAIL_NO_WAITER":
            raise drive_svc.DriveNotFoundError("not found")
        return {
            "fileId": clean_file_id,
            "fileName": "Sample.mp4",
            "mimeType": "video/mp4",
            "fileSize": 10_000_000,
            "isPublicAccess": True,
            "supportsRange": True,
            "playbackMethod": "backend_range_stream",
            "connectionMode": "public_api" if not access_token else "oauth",
            "qualities": [{"id": "original", "label": "Original (1080p)", "isOriginal": True}],
        }

    monkeypatch.setattr(drive_svc, "_probe_drive_file_playback_impl", fake_probe_impl)

    async def _run():
        unretrieved_warnings: list[str] = []
        loop = asyncio.get_running_loop()
        orig_handler = loop.get_exception_handler()

        def _capture_handler(ev_loop, context):
            unretrieved_warnings.append(str(context.get("message") or ""))
            if orig_handler:
                orig_handler(ev_loop, context)

        loop.set_exception_handler(_capture_handler)
        try:
            r1 = await drive_svc.probe_drive_file_playback(
                file_id="FILE_CACHE_PUB_01",
                user_rate_key="host_u",
                access_token="host_oauth_tok",
            )
            r2 = await drive_svc.probe_drive_file_playback(
                file_id="FILE_CACHE_PUB_01",
                user_rate_key="viewer_u",
                access_token=None,
                api_key="test-public-key",
            )
            r3 = await drive_svc.probe_drive_file_playback(
                file_id="FILE_CACHE_PUB_01",
                user_rate_key="viewer_web_u",
                access_token=None,
                api_key=None,
            )
            assert calls == 1
            assert r1["connectionMode"] == "oauth"
            assert r2["connectionMode"] == "public_api"
            assert r3["connectionMode"] == "public_web"
            assert r2["isPublicAccess"] is True
            assert playback_metrics.snapshot()["streaming"]["probesCoalesced"] >= 2

            with pytest.raises(drive_svc.DriveNotFoundError):
                await drive_svc.probe_drive_file_playback(
                    file_id="FILE_FAIL_NO_WAITER",
                    user_rate_key="host_u",
                )
            gc.collect()
            await asyncio.sleep(0)
            assert not any("never retrieved" in msg.lower() for msg in unretrieved_warnings)
        finally:
            loop.set_exception_handler(orig_handler)
            drive_svc.reset_drive_runtime_caches()

    asyncio.run(_run())


def test_rapid_consecutive_seek_after_barrier_hold_preserves_playing_intent(playback_env):
    client, main_mod, _, _ = playback_env
    host_tok = _register_and_login(client, "rapid_host")
    viewer_tok = _register_and_login(client, "rapid_viewer")
    host_hdr = {"Authorization": f"Bearer {host_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    room = client.post("/api/rooms", headers=host_hdr, json={"name": "RapidBarrier", "password": "RoomPass!1"}).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers=viewer_hdr, json={"password": "RoomPass!1"}).status_code == 200

    main_mod.COORDINATED_SEEK_BARRIER_MS = 180
    with (
        client.websocket_connect("/ws-sync/websocket") as ws_host,
        client.websocket_connect("/ws-sync/websocket") as ws_viewer,
    ):
        for ws, tok, sid in (
            (ws_host, host_tok, "h-rap"),
            (ws_viewer, viewer_tok, "v-rap"),
        ):
            ws.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok}"}))
            assert _parse_stomp_frames(ws.receive_text())[0][0] == "CONNECTED"
            ws.send_text(_stomp_frame("SUBSCRIBE", {"id": sid, "destination": f"/topic/room/{code}/sync"}))
            ws.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}))

        # 1st coordinated seek holds room temporarily paused with barrier active
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps(
                    {
                        "action": "SEEK",
                        "currentTime": 360.0,
                        "coordinatedSeek": True,
                        "wasPlaying": True,
                        "operationId": "op_rap_1",
                    }
                ),
            )
        )
        s1 = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        _ = _parse_stomp_frames(ws_viewer.receive_text())
        assert s1["awaitingSeekAck"] is True

        # 2nd rapid seek arrives while player was paused by barrier #1 (even sending wasPlaying=False)
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps(
                    {
                        "action": "SEEK",
                        "currentTime": 140.0,
                        "coordinatedSeek": False,
                        "wasPlaying": False,
                        "operationId": "op_rap_2",
                    }
                ),
            )
        )
        s2 = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        _ = _parse_stomp_frames(ws_viewer.receive_text())
        assert s2["operationId"] == "op_rap_2"
        assert s2["awaitingSeekAck"] is True
        assert s2["willResume"] is True

        # After barrier timeout completes, op_rap_2 resumes playback cleanly instead of staying paused forever!
        time.sleep(0.28)
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "SYNC_REQUEST", "currentTime": 0}),
            )
        )
        resumed = json.loads(_parse_stomp_frames(ws_host.receive_text())[0][2])
        assert resumed["action"] == "PLAY"
        assert resumed["operationId"] == "op_rap_2"
        assert resumed["currentTime"] == 140.0
