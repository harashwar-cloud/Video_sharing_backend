"""Tests for dedicated NetMirror availability adapter, RBAC endpoints, MongoDB persistence, and STOMP events."""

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

from app.services.netmirror_service import (  # noqa: E402
    NetMirrorValidationError,
    probe_netmirror_availability,
    validate_netmirror_url,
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


# ── Pure NetMirror Adapter & Header Gating Tests ────────────────────────────


def test_validate_netmirror_url_strict_domain_and_safety():
    ok_root = validate_netmirror_url("https://netmirror.gold/")
    assert ok_root == {"url": "https://netmirror.gold/", "domain": "netmirror.gold"}

    ok_www = validate_netmirror_url("https://www.netmirror.gold/home?lang=en&utm_source=test")
    assert ok_www == {"url": "https://www.netmirror.gold/home?lang=en", "domain": "www.netmirror.gold"}

    for bad in (
        "http://netmirror.gold/",
        "https://netmirrors.gold/",
        "https://netmirror.gold.evil.com/",
        "https://example.com/",
        "https://user:pass@netmirror.gold/",
        "https://netmirror.gold:8443/",
        "https://netmirror.gold/?token=secret123",
        "javascript:alert(1)",
    ):
        with pytest.raises(NetMirrorValidationError):
            validate_netmirror_url(bad)


def test_probe_netmirror_availability_truthfully_handles_all_conditions():
    def nxdomain_resolver(*_args, **_kwargs):
        raise socket.gaierror(11001, "getaddrinfo failed")

    res_nx = probe_netmirror_availability("https://netmirror.gold/", resolver=nxdomain_resolver)
    assert res_nx["status"] == "unavailable"
    assert res_nx["dnsResolved"] is False
    assert res_nx["httpsReachable"] is False
    assert res_nx["embeddable"] is False
    assert "NXDOMAIN" in res_nx["reason"]

    def private_resolver(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    res_ssrf = probe_netmirror_availability("https://netmirror.gold/", resolver=private_resolver)
    assert res_ssrf["status"] == "unavailable"
    assert res_ssrf["embeddable"] is False

    def public_resolver(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    # X-Frame-Options: SAMEORIGIN -> blocked_by_headers
    res_xfo = probe_netmirror_availability(
        "https://netmirror.gold/",
        resolver=public_resolver,
        request_fn=lambda *_a, **_k: SimpleNamespace(status_code=200, headers={"X-Frame-Options": "SAMEORIGIN"}),
    )
    assert res_xfo["status"] == "blocked_by_headers"
    assert res_xfo["reachable"] is True
    assert res_xfo["httpsReachable"] is True
    assert res_xfo["embeddable"] is False

    # CSP frame-ancestors 'none' -> blocked_by_headers
    res_csp = probe_netmirror_availability(
        "https://netmirror.gold/",
        resolver=public_resolver,
        request_fn=lambda *_a, **_k: SimpleNamespace(
            status_code=200, headers={"Content-Security-Policy": "frame-ancestors 'none'"}
        ),
    )
    assert res_csp["status"] == "blocked_by_headers"
    assert res_csp["embeddable"] is False

    # Redirect off-domain -> blocked_by_headers without bypassing
    res_redir = probe_netmirror_availability(
        "https://netmirror.gold/",
        resolver=public_resolver,
        request_fn=lambda *_a, **_k: SimpleNamespace(
            status_code=302, headers={"Location": "https://other-mirror.example/watch"}
        ),
    )
    assert res_redir["status"] == "blocked_by_headers"
    assert res_redir["embeddable"] is False

    # Upstream 403/503 anti-bot challenge -> unavailable
    res_403 = probe_netmirror_availability(
        "https://netmirror.gold/",
        resolver=public_resolver,
        request_fn=lambda *_a, **_k: SimpleNamespace(status_code=403, headers={}),
    )
    assert res_403["status"] == "unavailable"
    assert res_403["embeddable"] is False

    # Clean HTTPS 200 with no frame blocks -> available_embeddable
    res_ok = probe_netmirror_availability(
        "https://netmirror.gold/",
        resolver=public_resolver,
        request_fn=lambda *_a, **_k: SimpleNamespace(status_code=200, headers={}),
    )
    assert res_ok["status"] == "available_embeddable"
    assert res_ok["reachable"] is True
    assert res_ok["embeddable"] is True
    assert res_ok["officialEmbeddingPermitted"] is True


# ── API, MongoDB, RBAC, Late Joiner & STOMP Sync Fixture ─────────────────────


@pytest.fixture()
def netmirror_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_netmirror.db"
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "netmirror-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "netmirror-test-otp-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "netmirror-worker-secret")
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

    probe_mode = {"value": "unavailable"}

    def fake_probe(url: str, *, frontend_origin: str | None = None):
        mode = probe_mode["value"]
        if mode == "unavailable":
            return {
                "url": url,
                "domain": "netmirror.gold",
                "status": "unavailable",
                "reachable": False,
                "embeddable": False,
                "dnsResolved": False,
                "httpsReachable": False,
                "httpStatus": None,
                "officialEmbeddingPermitted": False,
                "reason": "Domain 'netmirror.gold' could not be resolved via DNS (NXDOMAIN / offline).",
                "blockReason": "DNS resolution failed.",
                "checkedAtMs": 1798140000000,
            }
        return {
            "url": url,
            "domain": "netmirror.gold",
            "status": "available_embeddable",
            "reachable": True,
            "embeddable": True,
            "dnsResolved": True,
            "httpsReachable": True,
            "httpStatus": 200,
            "officialEmbeddingPermitted": True,
            "reason": "Verified HTTPS 200 with no framing restriction.",
            "blockReason": None,
            "checkedAtMs": 1798140001000,
        }

    monkeypatch.setattr(main_mod, "probe_netmirror_availability", fake_probe)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db, sent_pins, probe_mode


def _register_and_login(client: TestClient, sent_pins: dict[str, str], username: str) -> str:
    email = f"{username}@example.com"
    pw = "StrongPassword!123"
    assert client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": pw, "confirmPassword": pw},
    ).status_code == 200
    assert client.post("/api/auth/verify-email", json={"email": email, "pin": sent_pins[email]}).status_code == 200
    login = client.post("/api/auth/login", json={"username": username, "password": pw})
    assert login.status_code == 200
    return login.json()["token"]


def test_netmirror_room_rbac_sync_persistence_and_late_joiner(netmirror_env):
    client, _main, _mongo, sent_pins, probe_mode = netmirror_env
    admin_tok = _register_and_login(client, sent_pins, "nm_admin")
    viewer_tok = _register_and_login(client, sent_pins, "nm_viewer")
    late_tok = _register_and_login(client, sent_pins, "nm_late")

    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}
    late_hdr = {"Authorization": f"Bearer {late_tok}"}

    room = client.post("/api/rooms", json={"name": "NetMirror Check", "password": "RoomPass!77"}, headers=admin_hdr).json()
    code = room["code"]
    assert room["netmirror"] is None

    assert client.post(f"/api/rooms/join/{code}", json={"password": "RoomPass!77"}, headers=viewer_hdr).status_code == 200

    # Non-NetMirror URL rejected with 400
    assert client.put(
        f"/api/rooms/{code}/netmirror",
        json={"url": "https://example.com/"},
        headers=admin_hdr,
    ).status_code == 400

    # Viewer receives 403 on PUT, POST recheck, and DELETE
    assert client.put(f"/api/rooms/{code}/netmirror", json={"url": "https://netmirror.gold/"}, headers=viewer_hdr).status_code == 403
    assert client.post(f"/api/rooms/{code}/netmirror/recheck", headers=viewer_hdr).status_code == 403
    assert client.delete(f"/api/rooms/{code}/netmirror", headers=viewer_hdr).status_code == 403

    with client.websocket_connect("/ws-sync/websocket") as ws_viewer:
        ws_viewer.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {viewer_tok}"}))
        assert "CONNECTED" in ws_viewer.receive_text()
        ws_viewer.send_text(_stomp_frame("SUBSCRIBE", {"id": "sub-e-v", "destination": f"/topic/room/{code}/events"}))

        # 1. Admin checks while domain unavailable -> persists & broadcasts unavailable truthfully
        r1 = client.put(
            f"/api/rooms/{code}/netmirror",
            json={"url": "https://netmirror.gold/"},
            headers=admin_hdr,
        )
        assert r1.status_code == 200
        nm1 = r1.json()["netmirror"]
        assert nm1["status"] == "unavailable"
        assert nm1["embeddable"] is False
        assert nm1["revision"] == 1

        evt1 = _recv_until_topic(ws_viewer, "ROOM_NETMIRROR_UPDATED")
        assert evt1["netmirror"]["status"] == "unavailable"

        # 2. Switch mocked availability to embeddable + recheck -> revision=2 broadcast
        probe_mode["value"] = "available_embeddable"
        r2 = client.post(f"/api/rooms/{code}/netmirror/recheck", headers=admin_hdr)
        assert r2.status_code == 200
        nm2 = r2.json()["netmirror"]
        assert nm2["status"] == "available_embeddable"
        assert nm2["embeddable"] is True
        assert nm2["revision"] == 2

        evt2 = _recv_until_topic(ws_viewer, "available_embeddable")
        assert evt2["netmirror"]["revision"] == 2

        # 3. Late joiner receives synchronized NetMirror state on HTTP join + GET
        lj = client.post(f"/api/rooms/join/{code}", json={"password": "RoomPass!77"}, headers=late_hdr)
        assert lj.status_code == 200
        assert lj.json()["netmirror"]["status"] == "available_embeddable"
        assert lj.json()["netmirror"]["revision"] == 2

        get_nm = client.get(f"/api/rooms/{code}/netmirror", headers=late_hdr)
        assert get_nm.status_code == 200
        assert get_nm.json()["netmirror"]["url"] == "https://netmirror.gold/"

        # 4. Promoted ROOM_ADMIN can clear, revoked returns to 403
        assert client.post(
            f"/api/rooms/{code}/members/nm_viewer/role",
            json={"roomRole": "ROOM_ADMIN"},
            headers=admin_hdr,
        ).status_code == 200
        clr = client.delete(f"/api/rooms/{code}/netmirror", headers=viewer_hdr)
        assert clr.status_code == 200
        assert clr.json()["netmirror"] is None

        assert client.post(
            f"/api/rooms/{code}/members/nm_viewer/role",
            json={"roomRole": "ROOM_VIEWER"},
            headers=admin_hdr,
        ).status_code == 200
        assert client.put(
            f"/api/rooms/{code}/netmirror",
            json={"url": "https://netmirror.gold/"},
            headers=viewer_hdr,
        ).status_code == 403
