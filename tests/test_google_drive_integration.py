"""Comprehensive automated tests for Movbee Google Drive OAuth, API v3, Range streaming, privacy, and room sync."""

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

from app.repositories import RoomMembershipRepository, UserRepository  # noqa: E402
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
def drive_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_drive_movbee.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "drive-integration-test-jwt-secret-at-least-32b")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "drive-test-worker-secret")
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

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db_mod.engine = engine
    db_mod.SessionLocal = session_factory
    main_mod.engine = engine
    main_mod.SessionLocal = session_factory
    db_mod.Base.metadata.create_all(bind=engine)

    # Reset in-memory globals
    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.peak_users.clear()
    main_mod.room_manager.latencies.clear()
    main_mod.room_manager.connections.clear()
    main_mod.viewer_ready_db.clear()
    main_mod.browser_control_plane.permissions.clear()
    main_mod.browser_control_plane.clients.clear()
    main_mod._clear_user_summary_cache()
    drive_svc.reset_drive_runtime_caches()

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

    # Synthetic 3MB MP4 payload + HLS master playlist + MKV sample
    mp4_bytes = bytearray(b"ftypmp42" * (384 * 1024))  # 3,145,728 bytes
    mp4_bytes[2097152:2097168] = b"MID_FILE_SEEK_OK"
    hls_master = (
        "#EXTM3U\n"
        "#EXT-X-STREAM-INF:BANDWIDTH=4800000,RESOLUTION=1920x1080\n"
        "1080p/index.m3u8\n"
        "#EXT-X-STREAM-INF:BANDWIDTH=2400000,RESOLUTION=1280x720\n"
        "720p/index.m3u8\n"
    ).encode("utf-8")

    state_bag: dict[str, Any] = {
        "revoked_calls": [],
        "media_requests": [],
        "force_invalid_grant": False,
        "force_quota_exceeded": False,
    }

    async def _mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        auth = request.headers.get("authorization") or ""
        api_key = qs.get("key", [None])[0]

        if url.startswith("https://oauth2.googleapis.com/token"):
            body = urllib.parse.parse_qs(request.content.decode("utf-8"))
            grant_type = (body.get("grant_type") or [""])[0]
            if grant_type == "authorization_code":
                assert (body.get("code_verifier") or [""])[0], "PKCE code_verifier required"
                return httpx.Response(
                    200,
                    json={
                        "access_token": "ya29.host_access_token",
                        "refresh_token": "1//host_refresh_token_secret",
                        "expires_in": 3600,
                        "scope": "https://www.googleapis.com/auth/drive.readonly openid email",
                    },
                )
            if grant_type == "refresh_token":
                if state_bag["force_invalid_grant"]:
                    return httpx.Response(
                        400,
                        json={"error": "invalid_grant", "error_description": "Token has been expired or revoked."},
                    )
                return httpx.Response(
                    200,
                    json={
                        "access_token": "ya29.host_refreshed_access_token",
                        "expires_in": 3600,
                    },
                )
            return httpx.Response(400, json={"error": "unsupported_grant_type"})

        if url.startswith("https://www.googleapis.com/oauth2/v3/userinfo"):
            return httpx.Response(200, json={"email": "owner@example.com", "email_verified": True})

        if url.startswith("https://www.googleapis.com/oauth2/v3/tokeninfo"):
            tok = (qs.get("access_token") or [""])[0]
            if tok == "ya29.gis_valid_token":
                return httpx.Response(
                    200,
                    json={
                        "aud": "test-drive-client-id.apps.googleusercontent.com",
                        "azp": "test-drive-client-id.apps.googleusercontent.com",
                        "scope": "https://www.googleapis.com/auth/drive.readonly openid email",
                        "email": "gis_user@gmail.com",
                        "expires_in": "3600",
                    },
                )
            if tok == "ya29.gis_no_scope":
                return httpx.Response(
                    200,
                    json={
                        "aud": "test-drive-client-id.apps.googleusercontent.com",
                        "scope": "openid email",
                        "email": "gis_user@gmail.com",
                    },
                )
            return httpx.Response(400, json={"error_description": "Invalid Value"})

        if url.startswith("https://drive.google.com/embeddedfolderview") or url.startswith("https://drive.google.com/drive/folders/"):
            fid = (qs.get("id") or [parsed.path.rsplit("/", 1)[-1]])[0]
            if fid == "FOLDER_PUBLIC_NOKEY":
                return httpx.Response(
                    200,
                    text=(
                        "<html><head><title>Public Cinema - Google Drive</title></head><body>"
                        '<div class="flip-entry" id="entry-FILE_PUBLIC_NOKEY_01">'
                        '<a href="https://drive.google.com/file/d/FILE_PUBLIC_NOKEY_01/view">'
                        '<div class="flip-entry-title">PublicNoKeyMovie.mp4</div></a></div>'
                        "</body></html>"
                    ),
                )
            if fid == "FOLDER_CAPTCHA":
                return httpx.Response(200, text="<html><body><div class='g-recaptcha'></div></body></html>")
            if fid == "FOLDER_PRIVATE_NOKEY":
                return httpx.Response(403, text="<html><body>You need permission</body></html>")
            return httpx.Response(404, text="<html><body>Not found</body></html>")

        if url.startswith("https://drive.google.com/file/d/"):
            fid = parsed.path.split("/file/d/", 1)[1].split("/", 1)[0]
            if fid == "FILE_PUBLIC_NOKEY_01":
                return httpx.Response(
                    200,
                    text='<html><head><meta property="og:title" content="PublicNoKeyMovie.mp4"></head><body></body></html>',
                )
            if fid == "FILE_PRIVATE_NOKEY":
                return httpx.Response(403, text="<html><body>Request access</body></html>")
            return httpx.Response(404, text="<html><body>Not found</body></html>")

        if url.startswith("https://drive.usercontent.google.com/download"):
            fid = (qs.get("id") or [""])[0]
            if fid == "FILE_PUBLIC_NOKEY_01":
                range_hdr = request.headers.get("range")
                data = bytes(mp4_bytes)
                if range_hdr and range_hdr.startswith("bytes="):
                    spec = range_hdr[len("bytes="):].split("-", 1)
                    start = int(spec[0]) if spec[0] else 0
                    end = min(int(spec[1]) if spec[1] else len(data) - 1, len(data) - 1)
                    slice_b = data[start : end + 1]
                    return httpx.Response(
                        206,
                        content=slice_b,
                        headers={
                            "content-type": "video/mp4",
                            "content-length": str(len(slice_b)),
                            "content-range": f"bytes {start}-{end}/{len(data)}",
                            "content-disposition": 'attachment; filename="PublicNoKeyMovie.mp4"',
                        },
                    )
                return httpx.Response(200, content=data, headers={"content-type": "video/mp4"})
            return httpx.Response(403, text="<html><body>You need permission</body></html>")

        if url.startswith("https://oauth2.googleapis.com/revoke"):
            state_bag["revoked_calls"].append(request.content.decode("utf-8"))
            return httpx.Response(200, json={})

        if parsed.path.startswith("/drive/v3/files") and parsed.path == "/drive/v3/files":
            q = (qs.get("q") or [""])[0]
            page_token = (qs.get("pageToken") or [None])[0]
            if "FOLDER_PRIVATE_ONLY" in q and auth != "Bearer ya29.host_access_token" and auth != "Bearer ya29.host_refreshed_access_token":
                return httpx.Response(403, json={"error": {"errors": [{"reason": "insufficientFilePermissions"}]}})
            if "FOLDER_EMPTY" in q:
                return httpx.Response(200, json={"files": []})
            if not page_token:
                return httpx.Response(
                    200,
                    json={
                        "files": [
                            {
                                "id": "FILE_PUBLIC_MP4_01",
                                "name": "BigBuckBunny.mp4",
                                "mimeType": "video/mp4",
                                "size": str(len(mp4_bytes)),
                                "modifiedTime": "2026-12-10T10:00:00Z",
                                "thumbnailLink": "https://lh3.googleusercontent.com/thumb01",
                                "videoMediaMetadata": {"width": 1920, "height": 1080, "durationMillis": "120000"},
                            },
                            {
                                "id": "FILE_NOTES_PDF_02",
                                "name": "Readme.pdf",
                                "mimeType": "application/pdf",
                                "size": "2048",
                            },
                        ],
                        "nextPageToken": "PAGE_2_TOKEN",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "files": [
                        {
                            "id": "FILE_PUBLIC_WEBM_03",
                            "name": "Trailer.webm",
                            "mimeType": "video/webm",
                            "size": "1048576",
                            "modifiedTime": "2026-12-11T10:00:00Z",
                            "videoMediaMetadata": {"width": 1280, "height": 720, "durationMillis": "45000"},
                        }
                    ]
                },
            )

        # File metadata or media stream
        if parsed.path.startswith("/drive/v3/files/"):
            file_id = parsed.path.split("/drive/v3/files/", 1)[1].strip("/")
            alt = (qs.get("alt") or [""])[0]

            if state_bag["force_quota_exceeded"]:
                return httpx.Response(429, json={"error": {"errors": [{"reason": "rateLimitExceeded"}]}})

            if file_id == "FILE_PRIVATE_ONLY" and auth not in {
                "Bearer ya29.host_access_token",
                "Bearer ya29.host_refreshed_access_token",
                "Bearer ya29.gis_valid_token",
            }:
                return httpx.Response(403, json={"error": {"message": "Permission denied for private file"}})

            if file_id == "FOLDER_PRIVATE_ONLY":
                if auth not in {"Bearer ya29.host_access_token", "Bearer ya29.host_refreshed_access_token"}:
                    return httpx.Response(403, json={"error": {"errors": [{"reason": "insufficientFilePermissions"}]}})
                return httpx.Response(
                    200,
                    json={"id": file_id, "name": "Private Folder", "mimeType": "application/vnd.google-apps.folder"},
                )

            if file_id in {"FOLDER_PUBLIC_01", "FOLDER_EMPTY"}:
                return httpx.Response(
                    200,
                    json={"id": file_id, "name": file_id, "mimeType": "application/vnd.google-apps.folder"},
                )

            if file_id not in {
                "FILE_PUBLIC_MP4_01",
                "FILE_PRIVATE_ONLY",
                "FILE_MKV_UNSUPPORTED",
                "FILE_HLS_MASTER",
                "FILE_PUBLIC_WEBM_03",
            }:
                return httpx.Response(404, json={"error": {"message": "File not found"}})

            if alt == "media":
                range_hdr = request.headers.get("range")
                state_bag["media_requests"].append({"file_id": file_id, "range": range_hdr, "auth": bool(auth), "key": bool(api_key)})

                if file_id == "FILE_HLS_MASTER":
                    return httpx.Response(200, content=hls_master, headers={"content-type": "application/vnd.apple.mpegurl"})

                data = bytes(mp4_bytes)
                if range_hdr and range_hdr.startswith("bytes="):
                    spec = range_hdr[len("bytes="):].split("-", 1)
                    start = int(spec[0]) if spec[0] else 0
                    end = int(spec[1]) if spec[1] else len(data) - 1
                    if start >= len(data) or end < start:
                        return httpx.Response(416, headers={"content-range": f"bytes */{len(data)}"})
                    end = min(end, len(data) - 1)
                    slice_bytes = data[start : end + 1]
                    return httpx.Response(
                        206,
                        content=slice_bytes,
                        headers={
                            "content-type": "video/mp4",
                            "content-length": str(len(slice_bytes)),
                            "content-range": f"bytes {start}-{end}/{len(data)}",
                        },
                    )
                return httpx.Response(200, content=data, headers={"content-type": "video/mp4"})

            # Metadata GET
            if file_id == "FILE_MKV_UNSUPPORTED":
                return httpx.Response(
                    200,
                    json={
                        "id": file_id,
                        "name": "Movie.mkv",
                        "mimeType": "video/x-matroska",
                        "size": "4096",
                        "webViewLink": f"https://drive.google.com/file/d/{file_id}/view",
                    },
                )
            if file_id == "FILE_HLS_MASTER":
                return httpx.Response(
                    200,
                    json={
                        "id": file_id,
                        "name": "Adaptive.m3u8",
                        "mimeType": "application/vnd.apple.mpegurl",
                        "size": str(len(hls_master)),
                    },
                )
            if file_id == "FILE_PRIVATE_ONLY":
                return httpx.Response(
                    200,
                    json={
                        "id": file_id,
                        "name": "PrivateFilm.mp4",
                        "mimeType": "video/mp4",
                        "size": str(len(mp4_bytes)),
                        "permissions": [{"type": "user", "role": "owner"}],
                        "videoMediaMetadata": {"width": 1920, "height": 1080, "durationMillis": "90000"},
                    },
                )
            return httpx.Response(
                200,
                json={
                    "id": file_id,
                    "name": "BigBuckBunny.mp4",
                    "mimeType": "video/mp4",
                    "size": str(len(mp4_bytes)),
                    "permissions": [{"type": "anyone", "role": "reader"}],
                    "videoMediaMetadata": {"width": 1920, "height": 1080, "durationMillis": "120000"},
                },
            )

        return httpx.Response(404, json={"error": {"message": f"Unhandled mock URL: {url}"}})

    real_async_client = httpx.AsyncClient
    mock_transport = httpx.MockTransport(_mock_handler)

    def _make_mock_client(*args, **kwargs):
        kwargs.pop("transport", None)
        return real_async_client(transport=mock_transport, *args, **kwargs)

    monkeypatch.setattr(drive_svc.httpx, "AsyncClient", _make_mock_client)

    with TestClient(main_mod.app) as client:
        client.sent_pins = sent_pins  # type: ignore[attr-defined]
        yield client, main_mod, mock_mongo_db, drive_svc, state_bag


def test_drive_oauth_pkce_state_security_encryption_revocation_and_disconnect(drive_env, caplog):
    client, _, mock_mongo_db, drive_svc, state_bag = drive_env
    host_token = _register_and_login(client, "drive_host")
    other_token = _register_and_login(client, "drive_other")

    # 1. Start OAuth connect with PKCE + signed single-use state
    res = client.post(
        "/api/integrations/google-drive/connect",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"redirectPath": "/room/ROOM99"},
    )
    assert res.status_code == 200, res.text
    auth_url = res.json()["authorizationUrl"]
    parsed_q = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)
    assert parsed_q["code_challenge_method"] == ["S256"]
    assert "https://www.googleapis.com/auth/drive.readonly" in parsed_q["scope"][0]
    assert parsed_q["access_type"] == ["offline"]
    state = parsed_q["state"][0]

    # 2. Tampered state rejected
    bad_cb = client.get(
        f"/api/integrations/google-drive/callback?code=abc&state={state}tampered&mode=json",
    )
    assert bad_cb.status_code == 401

    # 3. Valid callback connects & encrypts refresh token at rest (plaintext never stored/returned)
    ok_cb = client.get(
        f"/api/integrations/google-drive/callback?code=valid_code_1&state={state}&mode=json",
    )
    assert ok_cb.status_code == 200, ok_cb.text
    cb_data = ok_cb.json()
    assert cb_data["connected"] is True
    assert cb_data["connection"]["googleAccountEmail"] == "owner@example.com"
    assert "refreshToken" not in json.dumps(cb_data)
    assert "1//host_refresh_token_secret" not in json.dumps(cb_data)
    assert "ya29.host_access_token" not in json.dumps(cb_data)

    # Single-use state replay rejected
    replay_cb = client.get(
        f"/api/integrations/google-drive/callback?code=valid_code_1&state={state}&mode=json",
    )
    assert replay_cb.status_code == 401

    # Stored DB document encrypts refresh token
    stored = mock_mongo_db["google_drive_connections"].docs[0]
    assert stored["encryptedRefreshToken"] != "1//host_refresh_token_secret"
    assert "encryptedRefreshToken" in stored

    # Other user does not inherit host connection
    other_status = client.get(
        "/api/integrations/google-drive/status",
        headers={"Authorization": f"Bearer {other_token}"},
    )
    assert other_status.status_code == 200
    assert other_status.json()["connected"] is False

    # 4. Safe redirect preserves internal room path on browser redirect mode
    res2 = client.post(
        "/api/integrations/google-drive/connect",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"redirectPath": "/room/ROOM99"},
    )
    state2 = urllib.parse.parse_qs(urllib.parse.urlparse(res2.json()["authorizationUrl"]).query)["state"][0]
    redir_cb = client.get(
        f"/api/integrations/google-drive/callback?code=valid_code_2&state={state2}",
        follow_redirects=False,
    )
    assert redir_cb.status_code == 302
    assert redir_cb.headers["location"] == "http://127.0.0.1:5173/room/ROOM99?drive=connected"

    # 5. Expired access token + revoked Google refresh token marks status REVOKED and returns clear reconnect error
    drive_svc._access_token_cache.clear()
    state_bag["force_invalid_grant"] = True
    revoked_probe = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"fileId": "FILE_PRIVATE_ONLY"},
    )
    assert revoked_probe.status_code == 401
    rev_msg = (revoked_probe.json().get("message") or revoked_probe.json().get("detail") or "").lower()
    assert "revoked" in rev_msg or "expired" in rev_msg or "reconnect" in rev_msg

    status_after_revoke = client.get(
        "/api/integrations/google-drive/status",
        headers={"Authorization": f"Bearer {host_token}"},
    ).json()
    assert status_after_revoke["connected"] is False
    assert status_after_revoke["connection"]["connectionStatus"] == "REVOKED"
    state_bag["force_invalid_grant"] = False

    # 6. Disconnect calls Google revocation and clears encrypted refresh token
    res3 = client.post(
        "/api/integrations/google-drive/connect",
        headers={"Authorization": f"Bearer {host_token}"},
        json={},
    )
    state3 = urllib.parse.parse_qs(urllib.parse.urlparse(res3.json()["authorizationUrl"]).query)["state"][0]
    client.get(f"/api/integrations/google-drive/callback?code=valid_code_3&state={state3}&mode=json")
    disc = client.post(
        "/api/integrations/google-drive/disconnect",
        headers={"Authorization": f"Bearer {host_token}"},
    )
    assert disc.status_code == 200
    assert disc.json()["disconnected"] is True
    assert len(state_bag["revoked_calls"]) >= 1
    assert mock_mongo_db["google_drive_connections"].docs[0].get("encryptedRefreshToken") is None
    assert "1//host_refresh_token_secret" not in caplog.text


def test_drive_folder_listing_validation_pagination_search_and_permissions(drive_env):
    client, _, _, _, state_bag = drive_env
    user_token = _register_and_login(client, "folder_viewer")

    # 1. Invalid / single-file URLs rejected clearly
    bad_file_url = client.post(
        "/api/google-drive/folders/resolve",
        headers={"Authorization": f"Bearer {user_token}"},
        json={"folderUrl": "https://drive.google.com/file/d/FILE_PUBLIC_MP4_01/view"},
    )
    assert bad_file_url.status_code == 400

    bad_domain = client.post(
        "/api/google-drive/folders/resolve",
        headers={"Authorization": f"Bearer {user_token}"},
        json={"folderUrl": "https://evil.example.com/drive/folders/FOLDER_PUBLIC_01"},
    )
    assert bad_domain.status_code == 400

    # 2. Public folder listing filters out non-video PDF, preserves nextPageToken & metadata
    p1 = client.post(
        "/api/google-drive/folders/resolve",
        headers={"Authorization": f"Bearer {user_token}"},
        json={"folderUrl": "https://drive.google.com/drive/folders/FOLDER_PUBLIC_01?usp=sharing&resourcekey=RK_123"},
    )
    assert p1.status_code == 200, p1.text
    p1_data = p1.json()
    assert p1_data["folderId"] == "FOLDER_PUBLIC_01"
    assert p1_data["resourceKey"] == "RK_123"
    assert p1_data["nextPageToken"] == "PAGE_2_TOKEN"
    assert len(p1_data["videos"]) == 1
    assert p1_data["videos"][0]["fileId"] == "FILE_PUBLIC_MP4_01"
    assert p1_data["videos"][0]["resolution"] == "1920x1080"
    assert p1_data["videos"][0]["durationSeconds"] == 120
    assert p1_data["skippedUnsupportedCount"] == 1

    # 3. Pagination page 2
    p2 = client.get(
        "/api/google-drive/folders/FOLDER_PUBLIC_01/files?pageToken=PAGE_2_TOKEN&search=Trailer&sortBy=name",
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert p2.status_code == 200
    assert len(p2.json()["videos"]) == 1
    assert p2.json()["videos"][0]["fileId"] == "FILE_PUBLIC_WEBM_03"

    # 4. Private folder returns honest 403 without permission
    priv = client.post(
        "/api/google-drive/folders/resolve",
        headers={"Authorization": f"Bearer {user_token}"},
        json={"folderUrl": "https://drive.google.com/drive/folders/FOLDER_PRIVATE_ONLY"},
    )
    assert priv.status_code == 403

    # 5. Empty folder handled cleanly
    empty = client.post(
        "/api/google-drive/folders/resolve",
        headers={"Authorization": f"Bearer {user_token}"},
        json={"folderUrl": "https://drive.google.com/drive/folders/FOLDER_EMPTY"},
    )
    assert empty.status_code == 200
    assert empty.json()["videos"] == []


def test_drive_playback_range_streaming_privacy_containers_adaptive_and_lifecycle(drive_env):
    client, _, mock_mongo_db, _, state_bag = drive_env
    host_token = _register_and_login(client, "pb_host")
    viewer_token = _register_and_login(client, "pb_viewer")

    # Connect host's Google Drive account only (viewer NOT connected)
    res = client.post(
        "/api/integrations/google-drive/connect",
        headers={"Authorization": f"Bearer {host_token}"},
        json={},
    )
    state = urllib.parse.parse_qs(urllib.parse.urlparse(res.json()["authorizationUrl"]).query)["state"][0]
    client.get(f"/api/integrations/google-drive/callback?code=code_ok&state={state}&mode=json")

    # 1. Host creates session for private file -> lightweight 1KB Range probe (not full download!)
    pb_res = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"fileId": "FILE_PRIVATE_ONLY"},
    )
    assert pb_res.status_code == 200, pb_res.text
    pb = pb_res.json()
    session_id = pb["sessionId"]
    assert pb["supportsRange"] is True
    assert pb["adaptiveSupported"] is False
    assert pb["qualities"][0]["label"] == "Original (1080p)"
    assert pb["streamUrl"] == f"/api/google-drive/playback/{session_id}/stream"
    assert pb["manifestUrl"] is None
    assert "token=" not in pb["streamUrl"]
    assert f"movbee_pb_{session_id}" in pb_res.cookies
    assert any(r["range"] == "bytes=0-1023" for r in state_bag["media_requests"])

    # Fixed MP4 does not pretend to have an adaptive manifest
    manifest_reject = client.get(
        f"/api/google-drive/playback/{session_id}/manifest",
        headers={"Authorization": f"Bearer {host_token}"},
    )
    assert manifest_reject.status_code == 400

    # 2. HTTP 206 Partial Content Range seeking (mid-file) via HttpOnly cookie OR Bearer JWT
    range_resp = client.get(
        pb["streamUrl"],
        headers={"Range": "bytes=2097152-2097167"},
    )
    assert range_resp.status_code == 206, range_resp.text
    assert range_resp.headers["accept-ranges"] == "bytes"
    assert range_resp.headers["content-range"] == "bytes 2097152-2097167/3145728"
    assert range_resp.content == b"MID_FILE_SEEK_OK"

    # Invalid Range returns 416
    bad_range = client.get(
        pb["streamUrl"],
        headers={"Authorization": f"Bearer {host_token}", "Range": "bytes=99999999-"},
    )
    assert bad_range.status_code == 416

    # 3. Unauthenticated stream request returns 401
    client.cookies.clear()
    unauth = client.get(pb["streamUrl"], headers={"Range": "bytes=0-63"})
    assert unauth.status_code == 401

    # 4. Cross-user privacy: viewer CANNOT reuse host's session_id
    stolen_attempt = client.get(
        pb["streamUrl"],
        headers={"Authorization": f"Bearer {viewer_token}", "Range": "bytes=0-63"},
    )
    assert stolen_attempt.status_code == 403

    # Viewer requesting private Drive file directly uses viewer's own credentials -> denied (never proxies host token!)
    viewer_priv = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"fileId": "FILE_PRIVATE_ONLY"},
    )
    assert viewer_priv.status_code == 403

    # 5. Manual session release returns 410 on subsequent stream
    rel = client.delete(
        f"/api/google-drive/playback/{session_id}",
        headers={"Authorization": f"Bearer {host_token}"},
    )
    assert rel.status_code == 200
    after_rel = client.get(
        pb["streamUrl"],
        headers={"Authorization": f"Bearer {host_token}", "Range": "bytes=0-63"},
    )
    assert after_rel.status_code == 410

    # 6. Unsupported container (.mkv) returns preview fallback recommendation cleanly
    mkv = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"fileId": "FILE_MKV_UNSUPPORTED"},
    )
    assert mkv.status_code == 200
    assert mkv.json()["playbackMethod"] == "drive_preview_fallback"
    assert "preview" in mkv.json()["previewUrl"]

    # 7. Real HLS .m3u8 master parses variants & serves manifest
    hls = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"fileId": "FILE_HLS_MASTER"},
    )
    assert hls.status_code == 200, hls.text
    hls_data = hls.json()
    assert hls_data["adaptiveSupported"] is True
    assert hls_data["adaptiveManifestType"] == "hls"
    assert any(q["label"] == "1080p" for q in hls_data["qualities"])
    manifest_ok = client.get(
        hls_data["manifestUrl"],
        headers={"Authorization": f"Bearer {host_token}"},
    )
    assert manifest_ok.status_code == 200
    assert "#EXTM3U" in manifest_ok.text

    # 8. Quota / 429 translation
    state_bag["force_quota_exceeded"] = True
    quota_err = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"fileId": "FILE_PUBLIC_MP4_01"},
    )
    assert quota_err.status_code == 429
    state_bag["force_quota_exceeded"] = False


def test_drive_room_selection_kick_revocation_room_closure_and_stomp_sync(drive_env):
    client, _, mock_mongo_db, _, _ = drive_env
    import app.main as main_mod

    host_token = _register_and_login(client, "sync_host")
    viewer_token = _register_and_login(client, "sync_viewer")

    # Upgrade sync_host to ROLE_ADMIN in MongoDB so host can create room cleanly
    for doc in mock_mongo_db["users"].docs:
        if doc["username"] == "sync_host":
            doc["role"] = "ROLE_ADMIN"
    main_mod._clear_user_summary_cache()

    room_res = client.post(
        "/api/rooms",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"name": "Drive Sync Cinema"},
    )
    assert room_res.status_code == 200, room_res.text
    code = room_res.json()["code"]

    # Viewer joins room
    join_res = client.post(
        f"/api/rooms/join/{code}",
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert join_res.status_code == 200, join_res.text

    # Unauthorized viewer cannot select room Drive video
    unauth_select = client.post(
        f"/api/rooms/{code}/drive-video",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"fileId": "FILE_PUBLIC_MP4_01"},
    )
    assert unauth_select.status_code == 403

    # Host selects public Drive video for the room
    sel_res = client.post(
        f"/api/rooms/{code}/drive-video",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"fileId": "FILE_PUBLIC_MP4_01", "preferPublic": True},
    )
    assert sel_res.status_code == 200, sel_res.text
    assert sel_res.json()["room"]["currentVideo"]["source"] == "drive"
    assert sel_res.json()["room"]["currentVideo"]["driveFileId"] == "FILE_PUBLIC_MP4_01"

    # Viewer creates their own room-scoped Drive playback session
    viewer_pb = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"fileId": "FILE_PUBLIC_MP4_01", "roomCode": code, "preferPublic": True},
    )
    assert viewer_pb.status_code == 200
    viewer_stream_url = viewer_pb.json()["streamUrl"]

    # STOMP multi-user sync: host PLAY with 1.25x speed, viewer BUFFERING ignored, late SYNC_REQUEST answered
    with client.websocket_connect("/ws-sync/websocket") as ws_host, client.websocket_connect("/ws-sync/websocket") as ws_viewer:
        ws_host.send_text(_stomp_frame("CONNECT", {"Authorization": f"Bearer {host_token}", "accept-version": "1.2"}))
        assert "CONNECTED" in ws_host.receive_text()
        ws_host.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-h", "destination": f"/topic/room/{code}/sync"}))

        ws_viewer.send_text(_stomp_frame("CONNECT", {"Authorization": f"Bearer {viewer_token}", "accept-version": "1.2"}))
        assert "CONNECTED" in ws_viewer.receive_text()
        ws_viewer.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-v", "destination": f"/topic/room/{code}/sync"}))
        time.sleep(0.05)

        # Viewer sends BUFFERING -> broadcast as informational event, MUST NOT change room playback state to paused
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "PLAY", "currentTime": 42.5, "playbackRate": 1.25}),
            )
        )
        msg_v = _parse_stomp_frames(ws_viewer.receive_text())
        body_v = json.loads(msg_v[0][2])
        assert body_v["action"] == "PLAY"
        assert body_v["currentTime"] == 42.5
        assert body_v["playbackRate"] == 1.25
        assert "serverTimestamp" in body_v
        ws_host.receive_text()  # drain host echo

        # Viewer BUFFERING does not overwrite PLAY/42.5 state
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "BUFFERING", "currentTime": 40.0}),
            )
        )
        ws_viewer.receive_text()
        ws_host.receive_text()

        # Verify persisted room playbackState kept PLAY + 42.5 and runtime tracks 1.25x speed
        room_doc = next(d for d in mock_mongo_db["rooms"].docs if d["code"] == code)
        assert room_doc["playbackState"]["playing"] is True
        assert room_doc["playbackState"]["currentTime"] == 42.5
        assert main_mod.room_playback_runtime[code]["playbackRate"] == 1.25

        # Late joiner SYNC_REQUEST gets SYNC_STATE directly without affecting other participants' timestamps
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "TIME_HEARTBEAT", "currentTime": 245.5, "playing": True, "playbackRate": 1.25}),
            )
        )
        time.sleep(0.05)

        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "SYNC_REQUEST", "currentTime": 0}),
            )
        )
        sync_reply = _parse_stomp_frames(ws_viewer.receive_text())
        sync_body = json.loads(sync_reply[0][2])
        assert sync_body["action"] == "SYNC_STATE"
        assert sync_body["playing"] is True
        assert sync_body["playbackRate"] == 1.25
        assert sync_body["currentTime"] >= 245.5
        assert sync_body["targetUsername"] == "sync_viewer"

    # Kicked viewer immediately loses room Drive stream authorization
    kick_res = client.delete(
        f"/api/rooms/{code}/members/sync_viewer",
        headers={"Authorization": f"Bearer {host_token}"},
    )
    assert kick_res.status_code == 200
    kicked_stream = client.get(
        viewer_stream_url,
        headers={"Authorization": f"Bearer {viewer_token}", "Range": "bytes=0-63"},
    )
    assert kicked_stream.status_code == 403

    # Ending room releases active room playback sessions cleanly (410)
    host_pb = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"fileId": "FILE_PUBLIC_MP4_01", "roomCode": code, "preferPublic": True},
    )
    assert host_pb.status_code == 200
    end_res = client.delete(f"/api/rooms/{code}", headers={"Authorization": f"Bearer {host_token}"})
    assert end_res.status_code == 200
    ended_stream = client.get(
        host_pb.json()["streamUrl"],
        headers={"Authorization": f"Bearer {host_token}", "Range": "bytes=0-63"},
    )
    assert ended_stream.status_code == 410


def test_drive_gis_token_account_chooser_single_file_import_and_header(drive_env, monkeypatch):
    client, _, mock_mongo_db, drive_svc, state_bag = drive_env
    import app.main as main_mod

    # Ensure select_account consent prompt is requested in server-side OAuth URLs too
    u_token = _register_and_login(client, "gis_owner")
    conn_res = client.post(
        "/api/integrations/google-drive/connect",
        headers={"Authorization": f"Bearer {u_token}"},
        json={"redirectPath": "/room/ABCD12"},
    )
    assert conn_res.status_code == 200
    assert "select_account" in urllib.parse.parse_qs(
        urllib.parse.urlparse(conn_res.json()["authorizationUrl"]).query
    )["prompt"][0]

    # Clear API key + Client Secret: public 'Anyone with the link' share folders/videos still work via public_web fallback!
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("GOOGLE_DRIVE_API_KEY", raising=False)

    resolve_public_nokey = client.post(
        "/api/google-drive/folders/resolve",
        headers={"Authorization": f"Bearer {u_token}"},
        json={"folderUrl": "https://drive.google.com/drive/folders/FOLDER_PUBLIC_NOKEY"},
    )
    assert resolve_public_nokey.status_code == 200, resolve_public_nokey.text
    assert resolve_public_nokey.json()["connectionMode"] == "public_web"
    assert resolve_public_nokey.json()["videos"][0]["fileId"] == "FILE_PUBLIC_NOKEY_01"

    # Private / CAPTCHA-gated pages still fail cleanly without bypassing permissions or CAPTCHAs
    priv_nokey = client.post(
        "/api/google-drive/folders/resolve",
        headers={"Authorization": f"Bearer {u_token}"},
        json={"folderUrl": "https://drive.google.com/drive/folders/FOLDER_PRIVATE_NOKEY"},
    )
    assert priv_nokey.status_code == 403

    captcha_nokey = client.post(
        "/api/google-drive/folders/resolve",
        headers={"Authorization": f"Bearer {u_token}"},
        json={"folderUrl": "https://drive.google.com/drive/folders/FOLDER_CAPTCHA"},
    )
    assert captcha_nokey.status_code == 502

    # Single public file metadata + Range 206 stream works without API key or OAuth!
    pb_public = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {u_token}"},
        json={"fileId": "FILE_PUBLIC_NOKEY_01"},
    )
    assert pb_public.status_code == 200, pb_public.text
    assert pb_public.json()["connectionMode"] == "public_web"
    assert pb_public.json()["fileName"] == "PublicNoKeyMovie.mp4"
    stream_nokey = client.get(
        pb_public.json()["streamUrl"],
        headers={"Authorization": f"Bearer {u_token}", "Range": "bytes=2097152-2097167"},
    )
    assert stream_nokey.status_code == 206, stream_nokey.text
    assert stream_nokey.content == b"MID_FILE_SEEK_OK"

    status_before = client.get(
        "/api/integrations/google-drive/status",
        headers={"Authorization": f"Bearer {u_token}"},
    ).json()
    assert status_before["configured"]["oauth"] is False
    assert status_before["configured"]["gisClient"] is True

    # GIS token missing Drive scope is rejected cleanly
    bad_scope = client.post(
        "/api/integrations/google-drive/gis-token",
        headers={"Authorization": f"Bearer {u_token}"},
        json={"accessToken": "ya29.gis_no_scope", "expiresIn": 3600},
    )
    assert bad_scope.status_code == 401
    assert bad_scope.headers.get("x-drive-auth-required") == "true"

    # Valid GIS token succeeds without backend GOOGLE_CLIENT_SECRET, encrypts token, and never exposes plaintext
    ok_gis = client.post(
        "/api/integrations/google-drive/gis-token",
        headers={"Authorization": f"Bearer {u_token}"},
        json={"accessToken": "ya29.gis_valid_token", "expiresIn": 3600},
    )
    assert ok_gis.status_code == 200, ok_gis.text
    gis_json = ok_gis.json()
    assert gis_json["connected"] is True
    assert gis_json["connection"]["googleAccountEmail"] == "gis_user@gmail.com"
    assert gis_json["connection"]["authMode"] == "gis_token"
    assert "ya29.gis_valid_token" not in json.dumps(gis_json)

    stored = next(d for d in mock_mongo_db["google_drive_connections"].docs if d["username"] == "gis_owner")
    assert stored["encryptedSessionToken"] != "ya29.gis_valid_token"

    # Clear memory token cache -> verifies decryption from encryptedSessionToken in MongoDB works for private files!
    drive_svc._access_token_cache.clear()
    meta_priv = client.get(
        "/api/google-drive/files/FILE_PRIVATE_ONLY",
        headers={"Authorization": f"Bearer {u_token}"},
    )
    assert meta_priv.status_code == 200, meta_priv.text
    assert meta_priv.json()["fileName"] == "PrivateFilm.mp4"

    # Admin single-file URL import (/api/drive/folder with /file/d/...) works seamlessly too
    for doc in mock_mongo_db["users"].docs:
        if doc["username"] == "gis_owner":
            doc["role"] = "ROLE_ADMIN"
    main_mod._clear_user_summary_cache()

    imp_single = client.post(
        "/api/drive/folder",
        headers={"Authorization": f"Bearer {u_token}"},
        json={"folderUrl": "https://drive.google.com/file/d/FILE_PRIVATE_ONLY/view?usp=sharing"},
    )
    assert imp_single.status_code == 200, imp_single.text
    assert imp_single.json()["added"] == 1
    assert imp_single.json()["videos"][0]["title"] == "PrivateFilm.mp4"

    # Disconnect revokes GIS session token
    prev_revokes = len(state_bag["revoked_calls"])
    disc = client.post(
        "/api/integrations/google-drive/disconnect",
        headers={"Authorization": f"Bearer {u_token}"},
    )
    assert disc.status_code == 200
    assert disc.json()["connection"]["connected"] is False
    assert len(state_bag["revoked_calls"]) > prev_revokes


def test_cross_origin_stream_grant_and_open_range_chunking(drive_env):
    client, _, _, _, _ = drive_env
    host_token = _register_and_login(client, "grant_host")

    pb_res = client.post(
        "/api/google-drive/playback/create",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"fileId": "FILE_PUBLIC_MP4_01"},
    )
    assert pb_res.status_code == 200, pb_res.text
    pb = pb_res.json()
    grant = pb.get("streamGrant")
    assert grant and "." in grant
    assert "grant_host" not in grant
    assert host_token not in grant
    assert pb["streamUrl"] == f"/api/google-drive/playback/{pb['sessionId']}/stream"

    # Simulate cross-origin <video> request where browser does not attach HttpOnly cookies or Bearer header
    client.cookies.clear()
    ok_range = client.get(
        f"{pb['streamUrl']}?pb={grant}",
        headers={"Range": "bytes=2097152-2097167"},
    )
    assert ok_range.status_code == 206, ok_range.text
    assert ok_range.content == b"MID_FILE_SEEK_OK"

    # Open-ended Range (bytes=0-) streams a valid bounded 206 slice cleanly
    open_range = client.get(
        f"{pb['streamUrl']}?pb={grant}",
        headers={"Range": "bytes=0-"},
    )
    assert open_range.status_code == 206, open_range.text
    assert open_range.headers["content-range"].startswith("bytes 0-")

    # Tampered grant is rejected cleanly with 401
    bad_grant = client.get(
        f"{pb['streamUrl']}?pb={grant}x",
        headers={"Range": "bytes=0-63"},
    )
    assert bad_grant.status_code == 401

    # Releasing session invalidates even a previously issued grant (410 Gone)
    rel = client.delete(
        f"/api/google-drive/playback/{pb['sessionId']}",
        headers={"Authorization": f"Bearer {host_token}"},
    )
    assert rel.status_code == 200
    after_rel = client.get(
        f"{pb['streamUrl']}?pb={grant}",
        headers={"Range": "bytes=0-63"},
    )
    assert after_rel.status_code == 410

