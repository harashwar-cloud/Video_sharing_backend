"""Multi-user Stage 8 tests: live room map, voluntary location privacy, live status counts, and access management."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from tests.test_repositories import make_mock_db


def _stomp_frame(command: str, headers: dict | None = None, body: str = "") -> str:
    hdrs = headers or {}
    lines = [command] + [f"{k}:{v}" for k, v in hdrs.items()]
    return "\n".join(lines) + "\n\n" + body + "\x00"


def _parse_frame(raw: str) -> tuple[str, dict[str, str], str]:
    clean = raw.rstrip("\x00")
    head, _, body = clean.partition("\n\n")
    lines = head.split("\n")
    cmd = lines[0].strip()
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return cmd, headers, body


def _receive_matching_frame(ws, predicate, max_frames: int = 12):
    for _ in range(max_frames):
        cmd, headers, body = _parse_frame(ws.receive_text())
        if predicate(cmd, headers, body):
            return cmd, headers, body
    raise AssertionError("Did not receive expected STOMP frame within limit")


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def map_mongo_env(tmp_path, monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "map-room-secret-key-at-least-32-chars")
    monkeypatch.setenv("ALLOW_TEST_SQLITE_FALLBACK", "1")
    db_file = tmp_path / "map_room_test.db"

    import app.database as db_mod
    import app.main as main_mod
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(db_mod, "engine", engine)
    monkeypatch.setattr(db_mod, "SessionLocal", SessionLocal)
    monkeypatch.setattr(main_mod, "engine", engine)
    monkeypatch.setattr(main_mod, "SessionLocal", SessionLocal)
    db_mod.Base.metadata.create_all(bind=engine)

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
    monkeypatch.setattr(db_mod, "_mongo_db", mock_mongo_db, raising=False)
    monkeypatch.setattr(db_mod, "_mongo_connected", True, raising=False)
    main_mod.room_locations_db.clear()
    main_mod.room_manager.room_members.clear()
    main_mod.room_manager.connections.clear()
    main_mod._clear_user_summary_cache()

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db


async def _create_verified_user_and_login(
    client: TestClient,
    mock_mongo_db,
    username: str,
    role: str = "ROLE_USER",
    full_name: str | None = None,
) -> str:
    from app.main import hash_password
    from app.repositories import UserRepository

    user_repo = UserRepository(mock_mongo_db)
    await user_repo.create_user(
        username=username,
        password_hash=hash_password("StrongPass!1"),
        email=f"{username}@example.com",
        full_name=full_name or f"{username.title()} User",
        role=role,
        active=True,
        email_verified=True,
    )
    res = client.post(
        "/api/auth/login",
        json={"username": username, "password": "StrongPass!1"},
    )
    assert res.status_code == 200, res.text
    return res.json()["token"]


@pytest.mark.asyncio
async def test_voluntary_location_consent_privacy_rounding_and_cross_room_isolation(map_mongo_env):
    client, main_mod, mock_mongo_db = map_mongo_env
    tok_owner_a = await _create_verified_user_and_login(client, mock_mongo_db, "map_owner_a", "ROLE_ADMIN", "Owner Alice")
    tok_viewer_a = await _create_verified_user_and_login(client, mock_mongo_db, "map_viewer_a", "ROLE_USER", "ViewerBob")
    tok_outsider_b = await _create_verified_user_and_login(client, mock_mongo_db, "map_user_b", "ROLE_USER", "Outsider Ben")

    room_a = client.post("/api/rooms", json={"name": "Room Alpha"}, headers=_headers(tok_owner_a)).json()
    room_b = client.post("/api/rooms", json={"name": "Room Beta"}, headers=_headers(tok_outsider_b)).json()
    code_a = room_a["code"]
    code_b = room_b["code"]

    assert client.post(f"/api/rooms/join/{code_a}", headers=_headers(tok_viewer_a)).status_code == 200

    # Empty map state initially; unconsented location push must fail cleanly
    map_init = client.get(f"/api/rooms/{code_a}/map", headers=_headers(tok_owner_a))
    assert map_init.status_code == 200
    assert map_init.json()["locations"] == []
    assert map_init.json()["statusCounts"] == {"activeUsers": 0, "presentInRoom": 2, "sharingLocation": 0}

    assert (
        client.post(
            f"/api/rooms/{code_a}/location",
            json={"latitude": 37.7749, "longitude": -122.4194},
            headers=_headers(tok_viewer_a),
        ).status_code
        == 403
    )

    # Non-member from Room B cannot fetch Room A map or toggle sharing in Room A
    assert client.get(f"/api/rooms/{code_a}/map", headers=_headers(tok_outsider_b)).status_code == 403
    assert (
        client.post(
            f"/api/rooms/{code_a}/location-sharing",
            json={"enabled": True, "latitude": 51.5074, "longitude": -0.1278},
            headers=_headers(tok_outsider_b),
        ).status_code
        == 403
    )

    # Outsider shares in Room B: must NEVER appear in Room A
    assert (
        client.post(
            f"/api/rooms/{code_b}/location-sharing",
            json={"enabled": True, "latitude": 51.5074, "longitude": -0.1278},
            headers=_headers(tok_outsider_b),
        ).status_code
        == 200
    )

    # Viewer A opts in with exact coords -> stored and returned with approximate 2-decimal precision only
    opt_in = client.post(
        f"/api/rooms/{code_a}/location-sharing",
        json={"enabled": True, "latitude": 37.7749, "longitude": -122.4194},
        headers=_headers(tok_viewer_a),
    )
    assert opt_in.status_code == 200
    assert opt_in.json()["statusCounts"]["sharingLocation"] == 1

    # Invalid coordinates rejected cleanly (400)
    assert (
        client.post(
            f"/api/rooms/{code_a}/location",
            json={"latitude": 120.5, "longitude": -122.4},
            headers=_headers(tok_viewer_a),
        ).status_code
        == 400
    )

    map_a = client.get(f"/api/rooms/{code_a}/map", headers=_headers(tok_owner_a)).json()
    assert len(map_a["locations"]) == 1
    loc = map_a["locations"][0]
    assert loc["username"] == "map_viewer_a"
    assert loc["latitude"] == 37.77
    assert loc["longitude"] == -122.42
    assert loc["roomCode"] == code_a
    # Email and secrets must never be exposed in map/member payloads
    raw_dump = json.dumps(map_a)
    assert "@example.com" not in raw_dump
    assert "passwordHash" not in raw_dump

    # Opt-out immediately deletes user's ephemeral location and clears marker
    opt_out = client.post(
        f"/api/rooms/{code_a}/location-sharing",
        json={"enabled": False},
        headers=_headers(tok_viewer_a),
    )
    assert opt_out.status_code == 200
    assert opt_out.json()["locations"] == []
    assert opt_out.json()["statusCounts"]["sharingLocation"] == 0
    assert "map_viewer_a" not in main_mod.room_locations_db.get(code_a, {})


@pytest.mark.asyncio
async def test_multi_user_websocket_counts_disconnect_reconnect_leave_and_remove(map_mongo_env):
    client, main_mod, mock_mongo_db = map_mongo_env
    tok_owner = await _create_verified_user_and_login(client, mock_mongo_db, "ws_owner", "ROLE_ADMIN", "Host User")
    tok_other_admin = await _create_verified_user_and_login(client, mock_mongo_db, "ws_admin2", "ROLE_ADMIN", "Co Admin")
    tok_v1 = await _create_verified_user_and_login(client, mock_mongo_db, "ws_v1", "ROLE_USER", "Viewer One")
    tok_v2 = await _create_verified_user_and_login(client, mock_mongo_db, "ws_v2", "ROLE_USER", "Viewer Two")

    room = client.post("/api/rooms", json={"name": "Live Status Room"}, headers=_headers(tok_owner)).json()
    code = room["code"]
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_other_admin)).status_code == 200
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_v1)).status_code == 200
    assert client.post(f"/api/rooms/join/{code}", headers=_headers(tok_v2)).status_code == 200

    with (
        client.websocket_connect("/ws-sync/websocket") as ws_owner,
        client.websocket_connect("/ws-sync/websocket") as ws_v1,
    ):
        ws_owner.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_owner}"}))
        assert ws_owner.receive_text().startswith("CONNECTED")
        ws_v1.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_v1}"}))
        assert ws_v1.receive_text().startswith("CONNECTED")

        ws_owner.send_text(_stomp_frame("SUBSCRIBE", {"id": "om", "destination": f"/topic/room/{code}/members"}))
        ws_owner.send_text(_stomp_frame("SUBSCRIBE", {"id": "oe", "destination": f"/topic/room/{code}/events"}))
        ws_owner.send_text(_stomp_frame("SUBSCRIBE", {"id": "ol", "destination": f"/topic/room/{code}/location"}))
        ws_v1.send_text(_stomp_frame("SUBSCRIBE", {"id": "v1e", "destination": f"/topic/room/{code}/events"}))
        ws_v1.send_text(_stomp_frame("SUBSCRIBE", {"id": "v1k", "destination": f"/topic/room/{code}/kick/ws_v1"}))

        ws_owner.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}, ""))
        ws_v1.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}, ""))

        # Connect third user temporarily, verify activeUsers=3 / presentInRoom=4, then close WS without leaving
        with client.websocket_connect("/ws-sync/websocket") as ws_v2:
            ws_v2.send_text(_stomp_frame("CONNECT", {"accept-version": "1.1", "Authorization": f"Bearer {tok_v2}"}))
            assert ws_v2.receive_text().startswith("CONNECTED")
            ws_v2.send_text(_stomp_frame("SEND", {"destination": f"/app/room/{code}/join"}, ""))

            _, _, mem_body = _receive_matching_frame(
                ws_owner,
                lambda _c, h, b: h.get("destination", "").endswith("/members")
                and json.loads(b).get("statusCounts", {}).get("activeUsers") == 3,
            )
            counts = json.loads(mem_body)["statusCounts"]
            assert counts == {"activeUsers": 3, "presentInRoom": 4, "sharingLocation": 0}

        # On ws_v2 disconnect, activeUsers drops to 2 while presentInRoom remains 4
        _, _, dc_body = _receive_matching_frame(
            ws_owner,
            lambda _c, h, b: h.get("destination", "").endswith("/events")
            and json.loads(b).get("type") == "ROOM_MEMBER_DISCONNECTED",
        )
        assert json.loads(dc_body)["statusCounts"] == {
            "activeUsers": 2,
            "presentInRoom": 4,
            "sharingLocation": 0,
        }

        # ws_v1 enables location sharing; ws_v2 intentionally leaves room
        assert (
            client.post(
                f"/api/rooms/{code}/location-sharing",
                json={"enabled": True, "latitude": 19.076, "longitude": 72.8777},
                headers=_headers(tok_v1),
            ).status_code
            == 200
        )
        assert client.post(f"/api/rooms/{code}/leave", headers=_headers(tok_v2)).status_code == 200
        _, _, left_body = _receive_matching_frame(
            ws_owner,
            lambda _c, h, b: h.get("destination", "").endswith("/events")
            and json.loads(b).get("type") == "ROOM_MEMBER_LEFT",
        )
        assert json.loads(left_body)["statusCounts"] == {
            "activeUsers": 2,
            "presentInRoom": 3,
            "sharingLocation": 1,
        }

        # Role guards: viewer cannot grant/revoke/remove; owner cannot self-remove or remove another admin
        assert (
            client.delete(f"/api/rooms/{code}/members/ws_admin2", headers=_headers(tok_v1)).status_code == 403
        )
        assert (
            client.delete(f"/api/rooms/{code}/members/ws_owner", headers=_headers(tok_owner)).status_code == 400
        )
        assert (
            client.delete(f"/api/rooms/{code}/members/ws_admin2", headers=_headers(tok_owner)).status_code == 400
        )

        # Owner grants FULL_ACCESS to ws_v1 -> scoped ONLY to this room, cannot access /api/admin dashboard
        grant_res = client.post(
            f"/api/rooms/{code}/members/ws_v1/permissions",
            json={"permissionLevel": "FULL_ACCESS", "canManageParticipants": False},
            headers=_headers(tok_owner),
        )
        assert grant_res.status_code == 200
        assert grant_res.json()["member"]["permissionLevel"] == "FULL_ACCESS"
        assert client.get("/api/admin/permission-history", headers=_headers(tok_v1)).status_code == 403

        # Revoke back to STANDARD
        revoke_res = client.post(
            f"/api/rooms/{code}/members/ws_v1/permissions",
            json={"permissionLevel": "STANDARD", "canManageParticipants": False},
            headers=_headers(tok_owner),
        )
        assert revoke_res.status_code == 200
        assert revoke_res.json()["member"]["permissionLevel"] == "STANDARD"

        # Owner removes ws_v1 -> ws_v1 gets kicked, location cleared immediately, count drops to 2 present / 0 sharing
        rem_res = client.delete(f"/api/rooms/{code}/members/ws_v1", headers=_headers(tok_owner))
        assert rem_res.status_code == 200
        assert rem_res.json()["locations"] == []
        assert rem_res.json()["statusCounts"] == {
            "activeUsers": 1,
            "presentInRoom": 2,
            "sharingLocation": 0,
        }
        _, _, kick_body = _receive_matching_frame(
            ws_v1,
            lambda _c, h, b: h.get("destination", "").endswith("/kick/ws_v1") and b == "kicked",
        )
        assert kick_body == "kicked"

    # Removed user can no longer access room map or members
    assert client.get(f"/api/rooms/{code}/map", headers=_headers(tok_v1)).status_code == 403

    # Ending room clears any remaining locations
    assert client.delete(f"/api/rooms/{code}", headers=_headers(tok_owner)).status_code == 200
    assert code not in main_mod.room_locations_db
