"""Tests for Phase 1 Desktop Handoff Auth Exchange and Server 2 (NetMirror) Room Sync."""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.repositories.base import utc_now  # noqa: E402
from app.services.desktop_handoff import (  # noqa: E402
    DesktopHandoffError,
    sanitize_desktop_redirect_path,
    validate_live_netmirror_sync_url,
)
from tests.test_vidsrc_room_sync import (  # noqa: E402
    _recv_until_match,
    _register_and_login,
    _stomp_frame,
    vidsrc_room_env,
)


def test_desktop_redirect_and_netmirror_url_sanitizers():
    assert sanitize_desktop_redirect_path(None) == "/movies?server=2"
    assert sanitize_desktop_redirect_path("/movies") == "/movies?server=2"
    assert sanitize_desktop_redirect_path("/watch/movie/157336") == "/watch/movie/157336?server=2"
    assert sanitize_desktop_redirect_path("/watch/tv/1396/1/2") == "/watch/tv/1396/1/2?server=2"
    assert sanitize_desktop_redirect_path("/room/abc123?mode=video") == "/room/ABC123?mode=movies&server=2"

    for bad in (
        "https://evil.com/phish",
        "//evil.com/movies",
        "/dashboard",
        "/login",
        "/room/bad$code",
        "/movies?server=2#frag",
        "javascript:alert(1)",
    ):
        with pytest.raises(DesktopHandoffError):
            sanitize_desktop_redirect_path(bad)

    assert validate_live_netmirror_sync_url("https://netmirror.show/movie/127997/?embed=1") == (
        "https://netmirror.show/movie/127997/?embed=1"
    )
    assert validate_live_netmirror_sync_url("https://netmirror.mov/movie/127997/?embed=1") == (
        "https://netmirror.mov/movie/127997/?embed=1"
    )
    assert validate_live_netmirror_sync_url("https://netmirror.fast/") == "https://netmirror.fast/"
    assert validate_live_netmirror_sync_url("https://netmirror.watch/") == "https://netmirror.watch/"
    for bad_nm in (
        "http://netmirror.show/",
        "http://netmirror.mov/",
        "https://netmirror.mov.evil.com/",
        "https://evilnetmirror.show/",
        "https://user:pass@netmirror.mov/",
        "javascript:alert(1)",
    ):
        with pytest.raises(DesktopHandoffError):
            validate_live_netmirror_sync_url(bad_nm)


def test_desktop_handoff_single_use_and_password_room_grant(vidsrc_room_env):
    client, sent_pins = vidsrc_room_env
    import app.database as db_mod
    import app.main as main_mod

    alice_token = _register_and_login(client, sent_pins, "handoff_alice")
    bob_token = _register_and_login(client, sent_pins, "handoff_bob")
    charlie_token = _register_and_login(client, sent_pins, "handoff_charlie")

    # 1. Requires auth to issue handoff code
    assert client.post("/api/auth/desktop-handoff", json={"nextPath": "/movies"}).status_code == 401

    # 2. Standalone /movies handoff exchanges once, stores hash only, and rejects replay
    create_standalone = client.post(
        "/api/auth/desktop-handoff",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={"nextPath": "/movies"},
    )
    assert create_standalone.status_code == 200
    ticket = create_standalone.json()
    assert ticket["redirectPath"] == "/movies?server=2"
    code = ticket["code"]

    mock_db = db_mod.get_mongo_database()
    stored_doc = mock_db["desktop_handoffs"].docs[0]
    assert stored_doc["codeHash"] != code

    exchanged = client.post("/api/auth/desktop-handoff/exchange", json={"code": code})
    assert exchanged.status_code == 200
    ex_body = exchanged.json()
    assert ex_body["username"] == "handoff_alice"
    assert ex_body["redirectPath"] == "/movies?server=2"
    assert ex_body["token"]
    assert ex_body["roomEntryGrant"] is None

    # Replay must fail cleanly with 401
    replayed = client.post("/api/auth/desktop-handoff/exchange", json={"code": code})
    assert replayed.status_code == 401

    # Verify newly issued JWT authenticates /api/auth/me
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {ex_body['token']}"})
    assert me.status_code == 200
    assert me.json()["username"] == "handoff_alice"

    # 3. Expired ticket cannot be consumed
    exp_res = client.post(
        "/api/auth/desktop-handoff",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={"nextPath": "/watch/movie/157336"},
    )
    exp_code = exp_res.json()["code"]
    mock_db["desktop_handoffs"].docs[-1]["expiresAt"] = utc_now() - timedelta(seconds=5)
    assert client.post("/api/auth/desktop-handoff/exchange", json={"code": exp_code}).status_code == 401

    # 4. Password-protected room handoff grants access ONLY to verified active members
    room_res = client.post(
        "/api/rooms",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={"name": "Secret Desktop Room", "password": "RoomPass!99"},
    )
    assert room_res.status_code == 200
    room_code = room_res.json()["code"]

    # Bob joins with password first
    assert (
        client.post(
            f"/api/rooms/join/{room_code}",
            headers={"Authorization": f"Bearer {bob_token}"},
            json={"password": "RoomPass!99"},
        ).status_code
        == 200
    )

    # Bob creates handoff from inside the room -> receives roomEntryGrant -> Desktop joins without prompting password
    bob_handoff = client.post(
        "/api/auth/desktop-handoff",
        headers={"Authorization": f"Bearer {bob_token}"},
        json={"nextPath": f"/room/{room_code}?mode=movies&server=2"},
    )
    assert bob_handoff.status_code == 200
    bob_exchange = client.post("/api/auth/desktop-handoff/exchange", json={"code": bob_handoff.json()["code"]})
    assert bob_exchange.status_code == 200
    bob_ex_data = bob_exchange.json()
    assert bob_ex_data["verifiedRoomCode"] == room_code
    assert bob_ex_data["roomEntryGrant"]

    bob_desktop_join = client.post(
        f"/api/rooms/join/{room_code}",
        headers={"Authorization": f"Bearer {bob_ex_data['token']}"},
        json={"handoffGrant": bob_ex_data["roomEntryGrant"]},
    )
    assert bob_desktop_join.status_code == 200

    # Charlie NEVER joined the room -> no roomEntryGrant, and Bob's grant cannot work for Charlie!
    charlie_handoff = client.post(
        "/api/auth/desktop-handoff",
        headers={"Authorization": f"Bearer {charlie_token}"},
        json={"nextPath": f"/room/{room_code}?mode=movies&server=2"},
    )
    charlie_ex = client.post("/api/auth/desktop-handoff/exchange", json={"code": charlie_handoff.json()["code"]}).json()
    assert charlie_ex["roomEntryGrant"] is None
    assert (
        client.post(
            f"/api/rooms/join/{room_code}",
            headers={"Authorization": f"Bearer {charlie_token}"},
            json={"handoffGrant": bob_ex_data["roomEntryGrant"]},
        ).status_code
        == 403
    )

    # If Bob is kicked before using his desktop room grant, the grant must stop working!
    bob_handoff2 = client.post(
        "/api/auth/desktop-handoff",
        headers={"Authorization": f"Bearer {bob_token}"},
        json={"nextPath": f"/room/{room_code}?mode=movies&server=2"},
    )
    bob_ex2 = client.post("/api/auth/desktop-handoff/exchange", json={"code": bob_handoff2.json()["code"]}).json()
    assert (
        client.delete(
            f"/api/rooms/{room_code}/members/handoff_bob",
            headers={"Authorization": f"Bearer {alice_token}"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/rooms/join/{room_code}",
            headers={"Authorization": f"Bearer {bob_ex2['token']}"},
            json={"handoffGrant": bob_ex2["roomEntryGrant"]},
        ).status_code
        == 403
    )


def test_netmirror_server2_room_sync_rbac_and_wait_barrier(vidsrc_room_env):
    client, sent_pins = vidsrc_room_env
    host_token = _register_and_login(client, sent_pins, "nm_host")
    viewer_token = _register_and_login(client, sent_pins, "nm_viewer")

    room_res = client.post(
        "/api/rooms",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"name": "NetMirror Sync Room", "password": "SyncPass!23"},
    )
    assert room_res.status_code == 200
    room_code = room_res.json()["code"]

    assert (
        client.post(
            f"/api/rooms/join/{room_code}",
            headers={"Authorization": f"Bearer {viewer_token}"},
            json={"password": "SyncPass!23"},
        ).status_code
        == 200
    )

    # Viewer cannot mutate netmirror-sync URL
    assert (
        client.put(
            f"/api/rooms/{room_code}/netmirror-sync",
            headers={"Authorization": f"Bearer {viewer_token}"},
            json={"url": "https://netmirror.mov/movie/127997/?embed=1", "title": "Avengers"},
        ).status_code
        == 403
    )

    # Host sets initial NetMirror URL via REST -> room serializes netmirrorSync
    set_res = client.put(
        f"/api/rooms/{room_code}/netmirror-sync",
        headers={"Authorization": f"Bearer {host_token}"},
        json={"url": "https://netmirror.mov/movie/127997/?embed=1", "title": "Avengers: Doomsday"},
    )
    assert set_res.status_code == 200
    assert set_res.json()["netmirrorSync"]["url"] == "https://netmirror.mov/movie/127997/?embed=1"
    rev = set_res.json()["netmirrorSync"]["revision"]

    with client.websocket_connect("/ws-sync/websocket") as ws_host, client.websocket_connect(
        "/ws-sync/websocket"
    ) as ws_viewer:
        for ws, tok, sub_id in (
            (ws_host, host_token, "sub-h"),
            (ws_viewer, viewer_token, "sub-v"),
        ):
            ws.send_text(_stomp_frame("CONNECT", {"Authorization": f"Bearer {tok}", "accept-version": "1.2"}))
            _recv_until_match(ws, lambda cmd, _raw, _p: cmd == "CONNECTED")
            ws.send_text(_stomp_frame("SUBSCRIBE", {"id": sub_id, "destination": f"/topic/room/{room_code}/sync"}))
            ws.send_text(
                _stomp_frame(
                    "SEND",
                    {"destination": f"/app/room/{room_code}/sync"},
                    json.dumps({"action": "SYNC_REQUEST"}),
                )
            )
            _, _, sync_msg = _recv_until_match(
                ws, lambda _c, _r, p: isinstance(p, dict) and p.get("action") == "SYNC_STATE"
            )
            assert sync_msg["netmirrorSync"]["url"] == "https://netmirror.mov/movie/127997/?embed=1"

        # Viewer sends NETMIRROR_READINESS ready=False (buffering); Host sends ready=True
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "NETMIRROR_READINESS", "ready": True, "state": "ready", "revision": rev}),
            )
        )
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "NETMIRROR_READINESS", "ready": False, "state": "buffering", "revision": rev}),
            )
        )
        _recv_until_match(
            ws_host,
            lambda _c, _r, p: isinstance(p, dict)
            and p.get("type") == "NETMIRROR_WAIT_STATUS"
            and p.get("allReady") is False
            and "nm_viewer" in (p.get("waitingUsers") or []),
        )

        # Viewer tries NETMIRROR_PLAY -> rejected with ERROR
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "NETMIRROR_PLAY", "currentTime": 10.0, "revision": rev}),
            )
        )
        _recv_until_match(ws_viewer, lambda cmd, _r, _p: cmd == "ERROR")

        # Host tries NETMIRROR_PLAY while viewer is buffering -> held in pause for loading!
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "NETMIRROR_PLAY", "currentTime": 25.0, "revision": rev}),
            )
        )
        _, _, paused_msg = _recv_until_match(
            ws_viewer,
            lambda _c, _r, p: isinstance(p, dict)
            and p.get("action") == "NETMIRROR_PAUSE"
            and p.get("pausedForLoading") is True,
        )
        assert paused_msg["currentTime"] == pytest.approx(25.0)

        # Once viewer reports ready=True -> room auto-resumes with NETMIRROR_PLAY!
        ws_viewer.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps({"action": "NETMIRROR_READINESS", "ready": True, "state": "ready", "currentTime": 25.0, "revision": rev}),
            )
        )
        _, _, play_msg = _recv_until_match(
            ws_host,
            lambda _c, _r, p: isinstance(p, dict)
            and p.get("action") == "NETMIRROR_PLAY"
            and p.get("resumedFromWait") is True,
        )
        assert play_msg["playing"] is True
        assert play_msg["currentTime"] == pytest.approx(25.0)

        # Host navigates to another episode/movie via STOMP NETMIRROR_NAVIGATE -> broadcast & revision bumps!
        ws_host.send_text(
            _stomp_frame(
                "SEND",
                {"destination": f"/app/room/{room_code}/sync"},
                json.dumps(
                    {
                        "action": "NETMIRROR_NAVIGATE",
                        "url": "https://netmirror.mov/tv/128295/?embed=1",
                        "title": "Rebel Girl S1",
                    }
                ),
            )
        )
        _, _, nav_msg = _recv_until_match(
            ws_viewer,
            lambda _c, _r, p: isinstance(p, dict)
            and p.get("action") == "NETMIRROR_NAVIGATE"
            and p.get("url") == "https://netmirror.mov/tv/128295/?embed=1",
        )
        assert nav_msg["revision"] > rev

        # Verify cleared cleanly via DELETE while room session is active
        del_res = client.delete(
            f"/api/rooms/{room_code}/netmirror-sync",
            headers={"Authorization": f"Bearer {host_token}"},
        )
        assert del_res.status_code == 200
        assert del_res.json()["netmirrorSync"] is None
