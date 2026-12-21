import asyncio
import json
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from tests.test_phase_a_security import _seed_user_token, sec_env  # noqa: F401,E402


def test_health_reports_on_demand_bridge_and_storage_summary(sec_env):
    client, main_mod, _, _, _, _ = sec_env
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["service"] == "movbee-backend"
    assert body["bridge"]["mode"] == "on_demand"
    assert body["bridge"]["shuttingDown"] is False
    assert body["storage"] == {
        "provider": "local",
        "gcsConfigured": False,
        "signedUploadSupported": False,
    }


def test_cloud_run_env_detection_and_proxy_headers(monkeypatch):
    import app.main as main_mod
    from starlette.requests import Request

    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("PRODUCTION", raising=False)
    monkeypatch.delenv("TRUST_PROXY_HEADERS", raising=False)
    monkeypatch.setenv("K_SERVICE", "movbee-backend-asia")

    assert main_mod._is_production_runtime() is True

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/health",
        "headers": [
            (b"x-forwarded-for", b"1.2.3.4, 203.0.113.55"),
            (b"x-forwarded-proto", b"https"),
        ],
        "client": ("10.0.0.1", 443),
    }
    req = Request(scope)
    assert main_mod._extract_client_ip(req) == "203.0.113.55"
    assert main_mod._is_https_request(req) is True

    monkeypatch.setattr(main_mod, "JWT_SECRET", main_mod._DEV_JWT_FALLBACK)
    with pytest.raises(RuntimeError):
        main_mod._require_production_jwt_secret()


def test_on_demand_bridge_lifecycle_backoff_idle_pause_and_shutdown(monkeypatch):
    from fastapi import HTTPException
    from app.browser_control import BrowserControlPlane, BrowserWSClient

    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.setenv("BROWSER_BRIDGE_MODE", "on_demand")
    monkeypatch.setenv("BROWSER_BRIDGE_IDLE_TIMEOUT_SECONDS", "0.05")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "unit-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:19999")

    # Test exponential backoff bounds cleanly across attempts
    delays = [BrowserControlPlane._compute_reconnect_delay(i) for i in range(6)]
    assert 1.5 <= delays[0] <= 2.5
    assert delays[4] > delays[0]
    assert all(d <= 36.0 for d in delays)

    async def run():
        plane = BrowserControlPlane()
        await plane.prepare_on_demand_bridge()
        assert plane.is_bridge_running() is False

        # On-demand start spawns the 3 worker bridge loops without duplicates
        await plane.ensure_worker_bridge_started(reason="test-ws")
        t1, v1, a1 = plane._worker_task, plane._worker_video_task, plane._worker_audio_task
        assert t1 is not None and v1 is not None and a1 is not None
        assert plane.is_bridge_running() is True

        await plane.ensure_worker_bridge_started(reason="duplicate-check")
        assert plane._worker_task is t1
        assert plane._worker_video_task is v1
        assert plane._worker_audio_task is a1

        # Idle cooldown pauses bridge cleanly when 0 active browser clients remain
        plane._last_demand_at -= 1.0
        plane._schedule_idle_shutdown_if_empty()
        for _ in range(60):
            if not plane.is_bridge_running():
                break
            await asyncio.sleep(0.05)
        assert plane.is_bridge_running() is False
        assert plane._shutting_down is False

        # Demand wakes the bridge right back up seamlessly after idle pause
        await plane.ensure_worker_bridge_started(reason="wake-after-idle")
        assert plane.is_bridge_running() is True

        # Active user sockets receive graceful 1001 close on stop_worker_bridge()
        closed_codes: list[tuple[int, str]] = []

        class DummyWS:
            async def close(self, code: int = 1000, reason: str = ""):
                closed_codes.append((code, reason))

        entry = BrowserWSClient(websocket=DummyWS(), room_code="ABC123", username="alice")
        plane.clients["ABC123"] = {entry}
        await plane.stop_worker_bridge()
        assert plane._shutting_down is True
        assert closed_codes == [(1001, "Server shutting down")]
        assert plane.is_bridge_running() is False

        with pytest.raises(HTTPException) as exc:
            await plane.ensure_worker_bridge_started(reason="after-shutdown")
        assert exc.value.status_code == 503

    asyncio.run(run())


@pytest.mark.asyncio
async def test_local_upload_and_signed_url_fallback_when_gcs_unset(sec_env, monkeypatch):
    client, main_mod, _, mock_mongo_db, upload_dir, _ = sec_env
    monkeypatch.delenv("GCS_BUCKET", raising=False)
    tok_admin = await _seed_user_token(client, mock_mongo_db, "local_vid_admin", "ROLE_ADMIN")

    init_res = client.post(
        "/api/videos/upload-url",
        json={"fileName": "movie.mp4", "contentType": "video/mp4", "fileSize": 128},
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert init_res.status_code == 501

    mp4_bytes = b"\x00\x00\x00\x18ftypmp42" + b"0123456789" * 4
    up_res = client.post(
        "/api/videos/upload",
        data={"title": "Local MP4"},
        files={"file": ("clip.mp4", mp4_bytes, "video/mp4")},
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert up_res.status_code == 200
    vbody = up_res.json()
    assert vbody["storageProvider"] == "local"

    vid = vbody["id"]
    r_full = client.get(f"/api/videos/{vid}/stream", headers={"Authorization": f"Bearer {tok_admin}"})
    assert r_full.status_code == 200
    assert r_full.content == mp4_bytes

    r_range = client.get(
        f"/api/videos/{vid}/stream",
        headers={"Authorization": f"Bearer {tok_admin}", "Range": "bytes=4-11"},
    )
    assert r_range.status_code == 206
    assert r_range.content == mp4_bytes[4:12]
    assert r_range.headers["content-range"] == f"bytes 4-11/{len(mp4_bytes)}"

    r_bad_range = client.get(
        f"/api/videos/{vid}/stream",
        headers={"Authorization": f"Bearer {tok_admin}", "Range": "bytes=9999-10000"},
    )
    assert r_bad_range.status_code == 416

    del_res = client.delete(f"/api/videos/{vid}", headers={"Authorization": f"Bearer {tok_admin}"})
    assert del_res.status_code == 200


@pytest.mark.asyncio
async def test_gcs_signed_url_upload_range_streaming_and_delete(sec_env, monkeypatch):
    import app.main as main_mod
    import app.services.storage_service as storage_svc

    client, _, _, mock_mongo_db, _, _ = sec_env
    monkeypatch.setenv("GCS_BUCKET", "movbee-test-bucket")
    monkeypatch.setenv("GCS_UPLOAD_PREFIX", "uploads-prod")

    fake_gcs_objects: dict[tuple[str, str], tuple[bytes, str]] = {}

    async def fake_sign_url(*, object_key: str, content_type: str, bucket_name: str | None = None, expiration_seconds: int | None = None):
        return f"https://storage.googleapis.com/{bucket_name}/{object_key}?X-Goog-Signature=test"

    async def fake_upload_local(*, local_file_path: str, object_key: str, content_type: str, bucket_name: str | None = None):
        data = Path(local_file_path).read_bytes()
        fake_gcs_objects[(bucket_name or "", object_key)] = (data, content_type)
        return len(data)

    async def fake_inspect(*, object_key: str, bucket_name: str | None = None):
        entry = fake_gcs_objects.get((bucket_name or "", object_key))
        if entry is None:
            raise storage_svc.StorageObjectNotFoundError("not found")
        data, ct = entry
        return {
            "size": len(data),
            "contentType": ct,
            "headerBytes": data[:1024],
            "etag": "etag123",
            "md5Hash": "md5abc",
        }

    async def fake_meta(*, object_key: str, bucket_name: str | None = None):
        entry = fake_gcs_objects.get((bucket_name or "", object_key))
        if entry is None:
            raise storage_svc.StorageObjectNotFoundError("not found")
        return {"size": len(entry[0]), "contentType": entry[1]}

    def fake_iter_chunks(*, object_key: str, bucket_name: str | None = None, start: int = 0, end: int | None = None, chunk_size: int = 65536):
        entry = fake_gcs_objects.get((bucket_name or "", object_key))
        if entry is None:
            raise storage_svc.StorageObjectNotFoundError("not found")
        data = entry[0]
        stop = len(data) - 1 if end is None else end
        slice_bytes = data[start : stop + 1]
        for idx in range(0, len(slice_bytes), chunk_size):
            yield slice_bytes[idx : idx + chunk_size]

    async def fake_delete(*, object_key: str, bucket_name: str | None = None):
        return fake_gcs_objects.pop((bucket_name or "", object_key), None) is not None

    monkeypatch.setattr(main_mod, "generate_gcs_signed_upload_url", fake_sign_url)
    monkeypatch.setattr(main_mod, "upload_local_file_to_gcs", fake_upload_local)
    monkeypatch.setattr(main_mod, "inspect_gcs_object", fake_inspect)
    monkeypatch.setattr(main_mod, "get_gcs_blob_metadata", fake_meta)
    monkeypatch.setattr(main_mod, "iter_gcs_range_chunks", fake_iter_chunks)
    monkeypatch.setattr(main_mod, "delete_gcs_object", fake_delete)

    tok_admin = await _seed_user_token(client, mock_mongo_db, "gcs_admin", "ROLE_ADMIN")
    tok_other_admin = await _seed_user_token(client, mock_mongo_db, "gcs_other", "ROLE_ADMIN")

    # 1. Request signed upload URL
    init_res = client.post(
        "/api/videos/upload-url",
        json={"fileName": "feature.mp4", "contentType": "video/mp4", "fileSize": 1024, "title": "Feature Film"},
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert init_res.status_code == 200
    init_data = init_res.json()
    assert init_data["uploadMode"] == "gcs_signed_url"
    assert init_data["objectKey"].startswith("uploads-prod/")
    assert "X-Goog-Signature=test" in init_data["uploadUrl"]

    # Wrong user cannot complete another admin's upload token
    bad_user_res = client.post(
        "/api/videos/upload-complete",
        json={"uploadToken": init_data["uploadToken"]},
        headers={"Authorization": f"Bearer {tok_other_admin}"},
    )
    assert bad_user_res.status_code == 403

    # Upload invalid PDF content directly to GCS -> rejected & cleaned up!
    fake_gcs_objects[("movbee-test-bucket", init_data["objectKey"])] = (b"%PDF-1.7 fake doc", "video/mp4")
    invalid_res = client.post(
        "/api/videos/upload-complete",
        json={"uploadToken": init_data["uploadToken"]},
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert invalid_res.status_code == 400
    assert ("movbee-test-bucket", init_data["objectKey"]) not in fake_gcs_objects

    # Upload valid MP4 bytes and complete
    valid_bytes = b"\x00\x00\x00\x18ftypisom" + b"ABCDEFGH" * 6
    fake_gcs_objects[("movbee-test-bucket", init_data["objectKey"])] = (valid_bytes, "video/mp4")
    comp_res = client.post(
        "/api/videos/upload-complete",
        json={"uploadToken": init_data["uploadToken"], "title": "Feature Film Final"},
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert comp_res.status_code == 200
    vdoc = comp_res.json()
    assert vdoc["storageProvider"] == "gcs"
    assert vdoc["title"] == "Feature Film Final"

    # Stream full + Range 206 + Range 416 via backend proxy
    vid = vdoc["id"]
    s_full = client.get(f"/api/videos/{vid}/stream", headers={"Authorization": f"Bearer {tok_admin}"})
    assert s_full.status_code == 200
    assert s_full.content == valid_bytes

    s_part = client.get(
        f"/api/videos/{vid}/stream",
        headers={"Authorization": f"Bearer {tok_admin}", "Range": "bytes=4-15"},
    )
    assert s_part.status_code == 206
    assert s_part.content == valid_bytes[4:16]
    assert s_part.headers["content-range"] == f"bytes 4-15/{len(valid_bytes)}"

    # Direct multipart /api/videos/upload also uploads to GCS when GCS_BUCKET is set
    direct_res = client.post(
        "/api/videos/upload",
        data={"title": "Direct Small MP4"},
        files={"file": ("small.mp4", valid_bytes, "video/mp4")},
        headers={"Authorization": f"Bearer {tok_admin}"},
    )
    assert direct_res.status_code == 200
    assert direct_res.json()["storageProvider"] == "gcs"
    assert len(fake_gcs_objects) == 2

    # Deleting removes both Mongo record and GCS object
    del_res = client.delete(f"/api/videos/{vid}", headers={"Authorization": f"Bearer {tok_admin}"})
    assert del_res.status_code == 200
    assert ("movbee-test-bucket", init_data["objectKey"]) not in fake_gcs_objects


def test_stomp_and_drive_pool_clean_shutdown():
    import app.main as main_mod
    import app.services.google_drive_service as drive_svc
    import httpx

    closed_ws: list[tuple[int, str]] = []

    class DummyStompWS:
        async def close(self, code: int = 1000, reason: str = ""):
            closed_ws.append((code, reason))

    async def run():
        ws = DummyStompWS()
        main_mod.room_manager.connections[ws] = main_mod.StompConnection(ws)
        main_mod.room_manager.add_member("RM01", "alice")
        await main_mod.room_manager.close_all_connections(code=1001, reason="Server shutting down")
        assert closed_ws == [(1001, "Server shutting down")]
        assert len(main_mod.room_manager.connections) == 0

        client = httpx.AsyncClient()
        drive_svc._STREAM_CLIENT_POOL[999999] = client
        await drive_svc.close_drive_stream_clients()
        assert client.is_closed
        assert 999999 not in drive_svc._STREAM_CLIENT_POOL

    asyncio.run(run())


@pytest.mark.asyncio
async def test_all_four_websockets_and_on_demand_bridge_wakeup(sec_env, monkeypatch):
    client, main_mod, _, mock_mongo_db, _, _ = sec_env

    async def fake_call_worker(method, path, json_body=None, params=None):
        if path == "/internal/sessions/ensure":
            return {"roomCode": (json_body or {}).get("roomCode"), "tabs": [], "history": []}
        return {"ok": True}

    monkeypatch.setattr(main_mod.browser_control_plane, "call_worker", fake_call_worker)
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.setenv("BROWSER_BRIDGE_MODE", "on_demand")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "unit-test-secret")

    # On-demand mode starts idle on FastAPI startup
    assert main_mod.browser_control_plane.is_bridge_running() is False

    tok_host = await _seed_user_token(client, mock_mongo_db, "ws4_host", "ROLE_ADMIN")
    tok_viewer = await _seed_user_token(client, mock_mongo_db, "ws4_viewer", "ROLE_USER")

    room_res = client.post(
        "/api/rooms",
        json={"name": "Cloud Run 4WS Room"},
        headers={"Authorization": f"Bearer {tok_host}"},
    )
    assert room_res.status_code == 200
    room_data = room_res.json()
    code = room_data["code"]
    gen_pw = room_data["generatedPassword"]

    # Password validation remains intact (no password -> 403; valid generatedPassword -> 200)
    assert client.post(f"/api/rooms/join/{code}", headers={"Authorization": f"Bearer {tok_viewer}"}).status_code == 403
    assert client.post(
        f"/api/rooms/join/{code}",
        json={"password": gen_pw},
        headers={"Authorization": f"Bearer {tok_viewer}"},
    ).status_code == 200

    # 1. /ws-sync/websocket does not prematurely wake browser worker bridge
    with client.websocket_connect("/ws-sync/websocket") as ws_stomp:
        ws_stomp.send_text(f"CONNECT\naccept-version:1.1\nAuthorization:Bearer {tok_viewer}\n\n\x00")
        assert ws_stomp.receive_text().startswith("CONNECTED")
        ws_stomp.send_text(f"SUBSCRIBE\nid:s1\ndestination:/topic/room/{code}/chat\n\n\x00")
        ws_stomp.send_text(f"SEND\ndestination:/app/room/{code}/join\n\n\x00")
    assert main_mod.browser_control_plane.is_bridge_running() is False

    # 2-4. /ws-browser/{code}, /ws-browser/{code}/video, /ws-browser/{code}/audio wake the bridge on demand
    with (
        client.websocket_connect(f"/ws-browser/{code}") as ws_ctrl,
        client.websocket_connect(f"/ws-browser/{code}/video") as ws_vid,
        client.websocket_connect(f"/ws-browser/{code}/audio") as ws_aud,
    ):
        ws_ctrl.send_text(json.dumps({"type": "AUTH", "token": tok_viewer, "mode": "shared", "clientId": "tab-1"}))
        assert json.loads(ws_ctrl.receive_text())["type"] == "AUTH_OK"
        assert json.loads(ws_ctrl.receive_text())["type"] == "STATE"
        assert main_mod.browser_control_plane.is_bridge_running() is True

        ws_vid.send_text(json.dumps({"type": "AUTH", "token": tok_viewer, "mode": "shared", "clientId": "tab-1"}))
        assert json.loads(ws_vid.receive_text())["type"] == "VIDEO_AUTH_OK"

        ws_aud.send_text(json.dumps({"type": "AUTH", "token": tok_viewer, "mode": "shared", "clientId": "tab-1"}))
        assert json.loads(ws_aud.receive_text())["type"] == "AUDIO_AUTH_OK"


def test_gcs_iam_signblob_fallback_without_private_key(monkeypatch):
    import app.services.storage_service as storage_svc

    captured: dict = {}

    class DummyCreds:
        signer = None
        service_account_email = "movbee-sa@proj.iam.gserviceaccount.com"
        token = "ya29.metadata-token"

        def refresh(self, req):
            captured["refreshed"] = True

    class DummyBlob:
        def generate_signed_url(self, **kwargs):
            captured["kwargs"] = kwargs
            return "https://storage.googleapis.com/bucket/videos/x.mp4?X-Goog-Signature=iam"

    class DummyBucket:
        def blob(self, key):
            captured["blob_key"] = key
            return DummyBlob()

    class DummyClient:
        _credentials = DummyCreds()

        def bucket(self, name):
            captured["bucket_name"] = name
            return DummyBucket()

    monkeypatch.setattr(storage_svc, "_get_gcs_client", lambda: DummyClient())
    monkeypatch.delenv("GCS_SERVICE_ACCOUNT_EMAIL", raising=False)

    url = storage_svc._generate_signed_put_url_sync(
        bucket_name="my-bucket",
        object_key="videos/test.mp4",
        content_type="video/mp4",
        expiration_seconds=600,
    )
    assert url.endswith("X-Goog-Signature=iam")
    assert captured["refreshed"] is True
    assert captured["kwargs"]["service_account_email"] == "movbee-sa@proj.iam.gserviceaccount.com"
    assert captured["kwargs"]["access_token"] == "ya29.metadata-token"
    assert captured["kwargs"]["method"] == "PUT"
    assert captured["kwargs"]["version"] == "v4"
