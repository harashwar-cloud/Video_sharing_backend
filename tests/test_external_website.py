"""Tests for allowlisted room External Website validation, RBAC, MongoDB persistence, and STOMP SDK sync."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.external_website_service import (  # noqa: E402
    ExternalWebsiteValidationError,
    get_external_website_allowlist,
    inspect_framing_headers,
    probe_external_website_embeddability,
    validate_external_website_url,
)
from tests.test_repositories import make_mock_db  # noqa: E402


def _stomp_frame(command: str, headers: dict[str, str], body: str = "") -> str:
    hdrs = "\n".join(f"{k}:{v}" for k, v in headers.items())
    return f"{command}\n{hdrs}\n\n{body}\x00"


def _recv_until_topic(ws, expected_substring: str, max_frames: int = 20) -> dict:
    for _ in range(max_frames):
        raw = ws.receive_text()
        if expected_substring in raw:
            parts = raw.split("\n\n", 1)
            body = parts[1].rstrip("\x00") if len(parts) > 1 else "{}"
            return json.loads(body)
    raise AssertionError(f"Did not receive frame matching {expected_substring!r}")


def _recv_until_raw(ws, prefix: str, max_frames: int = 20) -> str:
    for _ in range(max_frames):
        raw = ws.receive_text()
        if prefix in raw:
            return raw
    raise AssertionError(f"Did not receive raw frame containing {prefix!r}")


# ── Pure Validation & SSRF / Framing Tests ──────────────────────────────────


def test_validate_official_providers_and_canonical_embeds():
    yt = validate_external_website_url("https://www.youtube.com/watch?v=aqz-KE-bpKQ&t=1m30s&si=track")
    assert yt["provider"] == "youtube"
    assert yt["syncMode"] == "sdk_youtube"
    assert yt["supportsPlaybackSync"] is True
    assert yt["embedOrigin"] == "https://www.youtube-nocookie.com"
    assert yt["embedUrl"] == "https://www.youtube-nocookie.com/embed/aqz-KE-bpKQ?enablejsapi=1&rel=0&start=90"
    assert yt["url"] == "https://www.youtube.com/watch?v=aqz-KE-bpKQ&t=90s"

    short_yt = validate_external_website_url("https://youtu.be/aqz-KE-bpKQ")
    assert short_yt["embedUrl"].startswith("https://www.youtube-nocookie.com/embed/aqz-KE-bpKQ")

    vimeo = validate_external_website_url("https://vimeo.com/76979871")
    assert vimeo["provider"] == "vimeo"
    assert vimeo["syncMode"] == "sdk_vimeo"
    assert vimeo["supportsPlaybackSync"] is True
    assert vimeo["embedUrl"] == "https://player.vimeo.com/video/76979871?api=1&player_id=movbee_ext"

    wiki = validate_external_website_url("https://en.wikipedia.org/wiki/Cinema?utm_source=share")
    assert wiki["provider"] == "wikipedia"
    assert wiki["syncMode"] == "embed_only"
    assert wiki["supportsPlaybackSync"] is False
    assert wiki["url"] == "https://en.wikipedia.org/wiki/Cinema"

    archive = validate_external_website_url("https://archive.org/details/BigBuckBunny_124")
    assert archive["provider"] == "archive"
    assert archive["embedUrl"] == "https://archive.org/embed/BigBuckBunny_124"

    dm = validate_external_website_url("https://dai.ly/x84sh87")
    assert dm["provider"] == "dailymotion"
    assert dm["embedUrl"] == "https://www.dailymotion.com/embed/video/x84sh87"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://en.wikipedia.org/wiki/Cinema",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "https://example.com/some-page",
        "https://youtube.com.evil.com/watch?v=aqz-KE-bpKQ",
        "https://fake-wikipedia.org/wiki/Test",
        "https://user:pass@en.wikipedia.org/wiki/Cinema",
        "https://en.wikipedia.org:8443/wiki/Cinema",
        "https://localhost/wiki/Cinema",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data",
        "https://en.wikipedia.org/wiki/Cinema?token=secret123",
        "https://www.youtube.com/watch?v=aqz-KE-bpKQ&access_token=ya29.secret",
        "https://archive.org/details/item\nInjected: header",
    ],
)
def test_validate_rejects_unsafe_disallowed_or_tokenized_urls(bad_url: str):
    with pytest.raises(ExternalWebsiteValidationError):
        validate_external_website_url(bad_url)


def test_dynamic_extra_allowlist_from_env(monkeypatch):
    monkeypatch.setenv("ALLOWED_EXTERNAL_WEBSITE_DOMAINS", "developer.mozilla.org, localhost, 10.0.0.1, https://docs.python.org")
    allowlist = get_external_website_allowlist()
    assert "developer.mozilla.org" in allowlist["allowedDomains"]
    assert "docs.python.org" in allowlist["allowedDomains"]
    assert "localhost" not in allowlist["allowedDomains"]

    mdn = validate_external_website_url("https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe")
    assert mdn["provider"] == "custom"
    assert mdn["syncMode"] == "embed_only"
    assert mdn["domain"] == "developer.mozilla.org"


def test_inspect_framing_headers_xfo_and_csp():
    status_deny, reason_deny = inspect_framing_headers({"X-Frame-Options": "DENY"})
    assert status_deny == "blocked"
    assert "DENY" in (reason_deny or "")

    status_same, _ = inspect_framing_headers({"X-Frame-Options": "SAMEORIGIN"})
    assert status_same == "blocked"

    status_csp_none, _ = inspect_framing_headers({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"})
    assert status_csp_none == "blocked"

    status_csp_ok, _ = inspect_framing_headers(
        {"Content-Security-Policy": "frame-ancestors https://movbee.vercel.app"},
        frontend_origin="https://movbee.vercel.app",
    )
    assert status_csp_ok == "supported"

    status_csp_mismatch, _ = inspect_framing_headers(
        {"Content-Security-Policy": "frame-ancestors https://other-site.example"},
        frontend_origin="https://movbee.vercel.app",
    )
    assert status_csp_mismatch == "blocked"


def test_probe_ssrf_private_dns_and_redirect_safety():
    def private_resolver(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.12", 443))]

    with pytest.raises(ExternalWebsiteValidationError):
        probe_external_website_embeddability(
            "https://en.wikipedia.org/wiki/Cinema",
            resolver=private_resolver,
            request_fn=lambda *_a, **_kw: SimpleNamespace(status_code=200, headers={}),
        )

    def public_resolver(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    # Redirect to non-allowlisted domain must be rejected cleanly
    with pytest.raises(ExternalWebsiteValidationError):
        probe_external_website_embeddability(
            "https://en.wikipedia.org/wiki/Cinema",
            resolver=public_resolver,
            request_fn=lambda *_a, **_kw: SimpleNamespace(
                status_code=302,
                headers={"Location": "https://evil.example.com/phish"},
            ),
        )

    res_sameorigin = probe_external_website_embeddability(
        "https://www.youtube.com/",
        resolver=public_resolver,
        request_fn=lambda *_a, **_kw: SimpleNamespace(
            status_code=200,
            headers={"X-Frame-Options": "SAMEORIGIN"},
        ),
    )
    assert res_sameorigin["embeddableStatus"] == "blocked"


# ── End-to-End API, MongoDB & STOMP Synchronization Fixture ───────────────────


@pytest.fixture()
def ext_room_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_external_website.db"
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "ext-site-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "ext-site-test-otp-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "ext-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")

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
    main_mod.browser_control_plane.permissions.clear()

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

    # Deterministic offline header probe
    def fake_probe(embed_url: str, *, frontend_origin: str | None = None):
        if embed_url.rstrip("/") == "https://www.youtube.com":
            return {
                "embeddableStatus": "blocked",
                "blockReason": "This page sends X-Frame-Options: SAMEORIGIN and can only be opened directly.",
            }
        return {"embeddableStatus": "supported", "blockReason": None}

    monkeypatch.setattr(main_mod, "probe_external_website_embeddability", fake_probe)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db, sent_pins


def _register_and_login(client: TestClient, sent_pins: dict[str, str], username: str) -> str:
    email = f"{username}@example.com"
    pw = "StrongPassword!123"
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": pw, "confirmPassword": pw},
    )
    assert reg.status_code == 200, reg.text
    ver = client.post("/api/auth/verify-email", json={"email": email, "pin": sent_pins[email]})
    assert ver.status_code == 200, ver.text
    login = client.post("/api/auth/login", json={"username": username, "password": pw})
    assert login.status_code == 200, login.text
    return login.json()["token"]


def test_room_external_website_rbac_persistence_late_join_and_ws_sync(ext_room_env):
    client, _main_mod, _mongo, sent_pins = ext_room_env
    admin_token = _register_and_login(client, sent_pins, "hostuser")
    viewer_token = _register_and_login(client, sent_pins, "vieweruser")
    late_token = _register_and_login(client, sent_pins, "lateuser")

    admin_hdr = {"Authorization": f"Bearer {admin_token}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_token}"}
    late_hdr = {"Authorization": f"Bearer {late_token}"}

    # Allowlist endpoint requires authentication and never exposes secrets
    assert client.get("/api/external-websites/allowlist").status_code == 401
    allow_resp = client.get("/api/external-websites/allowlist", headers=viewer_hdr)
    assert allow_resp.status_code == 200
    assert "wikipedia.org" in allow_resp.json()["allowedDomains"]

    # Create room & join viewer (viewer starts as ROOM_VIEWER; pass room password)
    room_resp = client.post(
        "/api/rooms",
        json={"name": "External Study", "password": "RoomStudy!123"},
        headers=admin_hdr,
    )
    assert room_resp.status_code == 200
    code = room_resp.json()["code"]
    assert room_resp.json()["externalWebsite"] is None

    assert (
        client.post(
            f"/api/rooms/join/{code}",
            json={"password": "RoomStudy!123"},
            headers=viewer_hdr,
        ).status_code
        == 200
    )

    # Disallowed domain rejected with HTTP 400 by backend
    bad_domain = client.put(
        f"/api/rooms/{code}/external-website",
        json={"url": "https://untrusted-domain.example/watch"},
        headers=admin_hdr,
    )
    assert bad_domain.status_code == 400

    # Room Viewer attempting to set external website receives HTTP 403
    viewer_forbidden = client.put(
        f"/api/rooms/{code}/external-website",
        json={"url": "https://en.wikipedia.org/wiki/Cinema"},
        headers=viewer_hdr,
    )
    assert viewer_forbidden.status_code == 403

    # Connect two simultaneous WebSocket clients (Admin & Viewer)
    with (
        client.websocket_connect("/ws-sync/websocket") as ws_admin,
        client.websocket_connect("/ws-sync/websocket") as ws_viewer,
    ):
        ws_admin.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {admin_token}"}))
        assert "CONNECTED" in ws_admin.receive_text()
        ws_viewer.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {viewer_token}"}))
        assert "CONNECTED" in ws_viewer.receive_text()

        ws_admin.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-e-a", "destination": f"/topic/room/{code}/events"}))
        ws_admin.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-s-a", "destination": f"/topic/room/{code}/sync"}))
        ws_viewer.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-e-v", "destination": f"/topic/room/{code}/events"}))
        ws_viewer.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-s-v", "destination": f"/topic/room/{code}/sync"}))

        # Admin shares Wikipedia article -> persisted + broadcast live to Viewer
        wiki_resp = client.put(
            f"/api/rooms/{code}/external-website",
            json={"url": "https://en.wikipedia.org/wiki/Cinema"},
            headers=admin_hdr,
        )
        assert wiki_resp.status_code == 200
        ext = wiki_resp.json()["externalWebsite"]
        assert ext["url"] == "https://en.wikipedia.org/wiki/Cinema"
        assert ext["syncMode"] == "embed_only"
        assert ext["supportsPlaybackSync"] is False
        assert ext["revision"] == 1

        viewer_evt = _recv_until_topic(ws_viewer, "ROOM_EXTERNAL_WEBSITE_UPDATED")
        assert viewer_evt["externalWebsite"]["url"] == "https://en.wikipedia.org/wiki/Cinema"

        # Viewer attempts EXTERNAL_SITE_SYNC -> STOMP ERROR
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "EXTERNAL_SITE_SYNC", "command": "PLAY", "currentTime": 10.0}),
            )
        )
        assert "ERROR" in _recv_until_raw(ws_viewer, "ERROR")

        # Admin attempts EXTERNAL_SITE_SYNC while on embed_only Wikipedia -> rejected cleanly
        ws_admin.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps({"action": "EXTERNAL_SITE_SYNC", "command": "PLAY", "currentTime": 10.0}),
            )
        )
        assert "ERROR" in _recv_until_raw(ws_admin, "ERROR")

        # Admin updates room to official YouTube SDK embed -> revision increments to 2 & broadcast
        yt_resp = client.put(
            f"/api/rooms/{code}/external-website",
            json={"url": "https://www.youtube.com/watch?v=aqz-KE-bpKQ"},
            headers=admin_hdr,
        )
        assert yt_resp.status_code == 200
        yt_ext = yt_resp.json()["externalWebsite"]
        assert yt_ext["syncMode"] == "sdk_youtube"
        assert yt_ext["supportsPlaybackSync"] is True
        assert yt_ext["revision"] == 2
        assert yt_ext["embedUrl"] == "https://www.youtube-nocookie.com/embed/aqz-KE-bpKQ?enablejsapi=1&rel=0"

        viewer_yt_evt = _recv_until_topic(ws_viewer, "https://www.youtube.com/watch?v=aqz-KE-bpKQ")
        assert viewer_yt_evt["externalWebsite"]["revision"] == 2

        # Admin emits official SDK PLAY sync -> broadcast on /sync and stored in MongoDB without altering playbackState
        ws_admin.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{code}/sync"},
                json.dumps(
                    {
                        "action": "EXTERNAL_SITE_SYNC",
                        "command": "PLAY",
                        "playing": True,
                        "currentTime": 42.5,
                        "revision": 2,
                    }
                ),
            )
        )
        viewer_sync = _recv_until_topic(ws_viewer, "EXTERNAL_SITE_SYNC")
        assert viewer_sync["playing"] is True
        assert viewer_sync["currentTime"] == 42.5
        assert viewer_sync["revision"] == 2

        # Late joiner receives current shared URL + SDK sync timestamp via HTTP join
        late_join = client.post(
            f"/api/rooms/join/{code}",
            json={"password": "RoomStudy!123"},
            headers=late_hdr,
        )
        assert late_join.status_code == 200
        late_ext = late_join.json()["externalWebsite"]
        assert late_ext["url"] == "https://www.youtube.com/watch?v=aqz-KE-bpKQ"
        assert late_ext["playing"] is True
        assert late_ext["currentTime"] == 42.5
        # Ensure normal Watch Video playbackState remained untouched
        assert late_join.json()["playbackState"]["currentTime"] == 0.0

        # Blocked framing header response (e.g. youtube.com homepage) propagates embeddableStatus='blocked'
        blocked_resp = client.put(
            f"/api/rooms/{code}/external-website",
            json={"url": "https://www.youtube.com/"},
            headers=admin_hdr,
        )
        assert blocked_resp.status_code == 200
        assert blocked_resp.json()["externalWebsite"]["embeddableStatus"] == "blocked"
        assert "SAMEORIGIN" in blocked_resp.json()["externalWebsite"]["blockReason"]

        # Promoted ROOM_ADMIN can clear external website; Viewer still gets 403
        assert client.delete(f"/api/rooms/{code}/external-website", headers=viewer_hdr).status_code == 403
        promote_resp = client.post(
            f"/api/rooms/{code}/members/vieweruser/role",
            json={"roomRole": "ROOM_ADMIN"},
            headers=admin_hdr,
        )
        assert promote_resp.status_code == 200

        clr_resp = client.delete(f"/api/rooms/{code}/external-website", headers=viewer_hdr)
        assert clr_resp.status_code == 200
        assert clr_resp.json()["externalWebsite"] is None

        # Revoked member returns to 403
        assert (
            client.post(
                f"/api/rooms/{code}/members/vieweruser/role",
                json={"roomRole": "ROOM_VIEWER"},
                headers=admin_hdr,
            ).status_code
            == 200
        )
        assert (
            client.put(
                f"/api/rooms/{code}/external-website",
                json={"url": "https://en.wikipedia.org/wiki/Cinema"},
                headers=viewer_hdr,
            ).status_code
            == 403
        )
