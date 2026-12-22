"""Phase A security, RBAC, streaming containment, OAuth binding, and rate-limit tests."""

from __future__ import annotations

import io
import os
import sys
import urllib.parse
from pathlib import Path

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.init_admin import hash_admin_password  # noqa: E402
from app.repositories import UserRepository  # noqa: E402
from app.services import google_drive_service as drive_svc  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def sec_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase_a_sec.db"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "phase-a-security-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "phase-a-worker-secret")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "phase-a-drive-client.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "phase-a-drive-secret")
    monkeypatch.setenv("GOOGLE_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    monkeypatch.setenv("FRONTEND_URL", "http://127.0.0.1:5173")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import app.database as db_mod
    import app.main as main_mod
    import app.models as models_mod

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(db_mod, "engine", engine)
    monkeypatch.setattr(db_mod, "SessionLocal", session_factory)
    monkeypatch.setattr(main_mod, "engine", engine)
    monkeypatch.setattr(main_mod, "SessionLocal", session_factory)
    monkeypatch.setattr(main_mod, "UPLOAD_DIR", str(upload_dir))
    db_mod.Base.metadata.create_all(bind=engine)

    main_mod._clear_user_summary_cache()
    main_mod.reset_security_rate_limiters()
    drive_svc.reset_drive_runtime_caches()

    mock_mongo_db = make_mock_db()

    async def fake_connect():
        db_mod._mongo_db = mock_mongo_db
        db_mod._mongo_connected = True
        return True

    async def fake_close():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    async def fake_noop(*a, **kw):
        return None

    async def fake_send_pin(**kw):
        return True

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod.browser_control_plane, "start_worker_bridge", fake_noop)
    monkeypatch.setattr(main_mod.browser_control_plane, "stop_worker_bridge", fake_noop)
    monkeypatch.setattr(main_mod, "send_verification_pin_email", fake_send_pin)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, models_mod, mock_mongo_db, upload_dir, tmp_path

    engine.dispose()


async def _seed_user_token(client: TestClient, mock_mongo_db, username: str, role: str) -> str:
    await UserRepository(mock_mongo_db).create_user(
        username=username,
        email=f"{username}@example.com",
        email_verified=True,
        password_hash=hash_admin_password("Strong!Pass1"),
        role=role,
        active=True,
        full_name=username.title(),
    )
    res = client.post("/api/auth/login", json={"username": username, "password": "Strong!Pass1"})
    assert res.status_code == 200
    return res.json()["token"]


@pytest.mark.asyncio
async def test_cross_room_admin_blocked_and_can_manage_participants_rest_parity(sec_env):
    client, _, _, mock_mongo_db, _, _ = sec_env
    tok_host = await _seed_user_token(client, mock_mongo_db, "host_admin", "ROLE_ADMIN")
    tok_other_admin = await _seed_user_token(client, mock_mongo_db, "outsider_admin", "ROLE_ADMIN")
    tok_v1 = await _seed_user_token(client, mock_mongo_db, "viewer_mgr", "ROLE_USER")
    tok_v2 = await _seed_user_token(client, mock_mongo_db, "viewer_target", "ROLE_USER")

    room = client.post(
        "/api/rooms",
        json={"name": "Private Host Room", "password": "HostOnly!99"},
        headers={"Authorization": f"Bearer {tok_host}"},
    ).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", json={"password": "HostOnly!99"}, headers={"Authorization": f"Bearer {tok_v1}"}).status_code == 200
    assert client.post(f"/api/rooms/join/{code}", json={"password": "HostOnly!99"}, headers={"Authorization": f"Bearer {tok_v2}"}).status_code == 200

    # Outsider global ROLE_ADMIN CANNOT view members, update permissions, or kick without joining
    assert client.get(f"/api/rooms/{code}/members", headers={"Authorization": f"Bearer {tok_other_admin}"}).status_code == 403
    assert client.post(
        f"/api/rooms/{code}/members/viewer_target/permissions",
        json={"permissionLevel": "FULL_ACCESS"},
        headers={"Authorization": f"Bearer {tok_other_admin}"},
    ).status_code == 403
    assert client.delete(
        f"/api/rooms/{code}/members/viewer_target",
        headers={"Authorization": f"Bearer {tok_other_admin}"},
    ).status_code == 403

    # Owner grants viewer_mgr FULL_ACCESS + canManageParticipants -> REST DELETE succeeds (matching STOMP kick)
    assert client.post(
        f"/api/rooms/{code}/members/viewer_mgr/permissions",
        json={"permissionLevel": "FULL_ACCESS", "canManageParticipants": True},
        headers={"Authorization": f"Bearer {tok_host}"},
    ).status_code == 200

    assert client.delete(
        f"/api/rooms/{code}/members/viewer_target",
        headers={"Authorization": f"Bearer {tok_v1}"},
    ).status_code == 200


@pytest.mark.asyncio
async def test_video_upload_local_metadata_and_stream_containment_and_range(sec_env):
    client, main_mod, models_mod, mock_mongo_db, _, tmp_path = sec_env
    tok_admin = await _seed_user_token(client, mock_mongo_db, "media_admin", "ROLE_ADMIN")
    tok_user = await _seed_user_token(client, mock_mongo_db, "media_viewer", "ROLE_USER")

    # Unsafe local-metadata filenames rejected
    for bad_name in ("../secret.txt", "../outside.mp4", "sub/clip.mp4", "bad.svg", "C:\\Windows\\win.ini"):
        bad = client.post(
            "/api/videos/local-metadata",
            json={"title": "Bad", "fileName": bad_name, "size": 100, "duration": 5.0},
            headers={"Authorization": f"Bearer {tok_admin}"},
        )
        assert bad.status_code == 400

    # Upload rejects disallowed SVG/HTML files
    bad_up = client.post(
        "/api/videos/upload",
        data={"title": "XSS"},
        files={"file": ("evil.svg", b"<svg onload=alert(1)>", "image/svg+xml")},
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert bad_up.status_code == 400

    # Valid MP4 upload -> full stream 200, valid Range 206, malformed/oob Range 416, nosniff present
    payload = b"0123456789ABCDEF"
    ok_up = client.post(
        "/api/videos/upload",
        data={"title": "Sample Clip"},
        files={"file": ("sample.mp4", io.BytesIO(payload), "video/mp4")},
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert ok_up.status_code == 200
    vid = ok_up.json()["id"]

    full_res = client.get(f"/api/videos/{vid}/stream", headers={"Authorization": f"Bearer {tok_user}"})
    assert full_res.status_code == 200
    assert full_res.content == payload
    assert full_res.headers.get("x-content-type-options") == "nosniff"

    range_res = client.get(
        f"/api/videos/{vid}/stream",
        headers={"Authorization": f"Bearer {tok_user}", "Range": "bytes=4-7"},
    )
    assert range_res.status_code == 206
    assert range_res.content == b"4567"
    assert range_res.headers.get("content-range") == "bytes 4-7/16"

    for invalid_range in ("bytes=bad-value", "bytes=999-1000", "bytes=5-2"):
        r416 = client.get(
            f"/api/videos/{vid}/stream",
            headers={"Authorization": f"Bearer {tok_user}", "Range": invalid_range},
        )
        assert r416.status_code == 416

    # Defense-in-depth: even if DB doc has traversal localPath directly, /stream rejects outside UPLOAD_DIR
    outside_file = tmp_path / "secret_host_file.txt"
    outside_file.write_text("TOP_SECRET", encoding="utf-8")
    from app.repositories import VideoRepository

    evil_doc = await VideoRepository(mock_mongo_db).create_video(
        title="Legacy Bad",
        source="upload",
        local_path=os.path.relpath(outside_file, start=main_mod.UPLOAD_DIR),
        file_size=10,
        duration=1.0,
        content_type="video/mp4",
    )
    evil_id = str(evil_doc["_id"])

    blocked = client.get(f"/api/videos/{evil_id}/stream", headers={"Authorization": f"Bearer {tok_user}"})
    assert blocked.status_code in (400, 403)
    assert "TOP_SECRET" not in blocked.text


@pytest.mark.asyncio
async def test_bcrypt_72_byte_bounds_and_auth_room_rate_limits(sec_env, monkeypatch):
    client, main_mod, _, mock_mongo_db, _, _ = sec_env
    tok_host = await _seed_user_token(client, mock_mongo_db, "rl_host", "ROLE_USER")
    tok_joiner = await _seed_user_token(client, mock_mongo_db, "rl_joiner", "ROLE_USER")

    long_pw = "Aa1!" + ("B" * 80)  # >72 UTF-8 bytes
    reg_long = client.post(
        "/api/auth/register",
        json={
            "fullName": "Long Password",
            "username": "long_pw_u",
            "email": "longpw@example.com",
            "password": long_pw,
            "confirmPassword": long_pw,
        },
    )
    assert reg_long.status_code == 400
    assert client.post("/api/auth/login", json={"username": "rl_host", "password": long_pw}).status_code == 401
    assert client.post("/api/rooms", json={"name": "Long Room", "password": long_pw}, headers={"Authorization": f"Bearer {tok_host}"}).status_code == 400

    # Line above consumed failure #1 for rl_host; 9 more bad attempts return 401 before #11 returns 429
    for _ in range(9):
        r = client.post("/api/auth/login", json={"username": "rl_host", "password": "WrongPassword!"})
        assert r.status_code == 401
    r_locked = client.post("/api/auth/login", json={"username": "rl_host", "password": "WrongPassword!"})
    assert r_locked.status_code == 429
    assert int(r_locked.headers["Retry-After"]) >= 1

    # Email verification PIN attempts rate-limited cleanly at 429
    for _ in range(10):
        vr = client.post("/api/auth/verify-email", json={"email": "rl_otp@example.com", "pin": "000000"})
        assert vr.status_code == 400
    vr_locked = client.post("/api/auth/verify-email", json={"email": "rl_otp@example.com", "pin": "000000"})
    assert vr_locked.status_code == 429

    # Room join password brute-force capped at 10 failures
    room = client.post(
        "/api/rooms",
        json={"name": "Rate Room", "password": "Correct!Room9"},
        headers={"Authorization": f"Bearer {tok_host}"},
    ).json()
    for _ in range(10):
        jr = client.post(
            f"/api/rooms/join/{room['code']}",
            json={"password": "WrongPassword"},
            headers={"Authorization": f"Bearer {tok_joiner}"},
        )
        assert jr.status_code == 403
    jr_locked = client.post(
        f"/api/rooms/join/{room['code']}",
        json={"password": "WrongPassword"},
        headers={"Authorization": f"Bearer {tok_joiner}"},
    )
    assert jr_locked.status_code == 429

    # Untrusted X-Forwarded-For does NOT spoof client IP when TRUST_PROXY_HEADERS is unset
    monkeypatch.delenv("TRUST_PROXY_HEADERS", raising=False)
    monkeypatch.delenv("RENDER", raising=False)
    from starlette.requests import Request as StarletteRequest

    req = StarletteRequest(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"x-forwarded-for", b"198.51.100.1, 203.0.113.9")],
            "client": ("10.0.0.5", 12345),
        }
    )
    assert main_mod._extract_client_ip(req) == "10.0.0.5"
    monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")
    assert main_mod._extract_client_ip(req) == "203.0.113.9"


@pytest.mark.asyncio
async def test_drive_oauth_cookie_csrf_and_gis_aud_and_prod_secrets(sec_env, monkeypatch):
    client, main_mod, _, mock_mongo_db, _, _ = sec_env
    tok_host = await _seed_user_token(client, mock_mongo_db, "oauth_host", "ROLE_USER")

    res = client.post(
        "/api/integrations/google-drive/connect",
        headers={"Authorization": f"Bearer {tok_host}"},
        json={"redirectPath": "/profile"},
    )
    assert res.status_code == 200
    state = urllib.parse.parse_qs(urllib.parse.urlparse(res.json()["authorizationUrl"]).query)["state"][0]

    # A separate browser/session without the HttpOnly initiator cookie CANNOT hijack/consume OAuth state
    with TestClient(main_mod.app) as attacker_client:
        csrf_cb = attacker_client.get(
            f"/api/integrations/google-drive/callback?code=evil_code&state={state}&mode=json",
        )
        assert csrf_cb.status_code == 401

    # Missing GOOGLE_CLIENT_ID on GIS token verifier raises configuration error
    class FakeResp:
        status_code = 200

        def json(self):
            return {"scope": "https://www.googleapis.com/auth/drive.readonly", "email": "u@gmail.com"}

    class FakeHttpClient:
        async def aclose(self):
            pass

        async def get(self, *a, **kw):
            return FakeResp()

    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    with pytest.raises(drive_svc.DriveConfigurationError):
        await drive_svc.verify_and_encrypt_gis_drive_token(
            access_token="ya29.fake_tok",
            user_id="65f000000000000000000001",
            http_client=FakeHttpClient(),
        )

    # Even with GOOGLE_CLIENT_ID configured, Google response omitting aud/azp is rejected
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "expected.apps.googleusercontent.com")
    with pytest.raises(drive_svc.DriveAuthorizationError):
        await drive_svc.verify_and_encrypt_gis_drive_token(
            access_token="ya29.fake_tok",
            user_id="65f000000000000000000001",
            http_client=FakeHttpClient(),
        )

    # Production secret fallback checks
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(drive_svc.DriveConfigurationError):
        drive_svc._state_signing_secret()
    monkeypatch.setattr(main_mod, "JWT_SECRET", main_mod._DEV_JWT_FALLBACK)
    with pytest.raises(RuntimeError):
        main_mod._require_production_jwt_secret()
