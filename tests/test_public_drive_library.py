"""End-to-end tests for Movbee Public Google Drive Library (backend + URL privacy + Range streaming + Watch Together)."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.init_admin import initialize_first_admin  # noqa: E402
from app.services import google_drive_service as gdrive  # noqa: E402
from app.services import public_drive_service  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


ROOT_FOLDER_ID = "1PublicFolderRootAAAAAAAAA"
SUB_FOLDER_ID = "1SubFolderTrailersBBBBBBBB"
VID_MP4_ID = "1VideoFileMp4CCCCCCCCCCCCC"
VID_WEBM_ID = "1VideoFileWebmDDDDDDDDDDDD"
VID_SUB_MOV_ID = "1VideoFileSubMovEEEEEEEEEE"
IMG_PNG_ID = "1ImageFilePngFFFFFFFFFFFFF"
DOC_PDF_ID = "1DocumentPdfGGGGGGGGGGGGGG"
DOC_XLSX_ID = "1DocumentXlsxHHHHHHHHHHHHH"
OTHER_ZIP_ID = "1OtherZipFileIIIIIIIIIIIII"
SECRET_FOLDER_URL = f"https://drive.google.com/drive/folders/{ROOT_FOLDER_ID}?usp=sharing"

PRIVATE_FOLDER_ID = "1PrivateFolderLockedJJJJJJ"
PUBLIC_WEB_FOLDER_ID = "1PublicWebHtmlFolderKKKKKK"
PUBLIC_WEB_IMG_ID = "1PublicWebImageLLLLLLLLLLL"
PUBLIC_WEB_PDF_ID = "1PublicWebPdfMMMMMMMMMMMMM"
PUBLIC_WEB_VID_ID = "1PublicWebVidNNNNNNNNNNNNN"

ALL_SENSITIVE_STRINGS = (
    ROOT_FOLDER_ID,
    SUB_FOLDER_ID,
    VID_MP4_ID,
    VID_WEBM_ID,
    VID_SUB_MOV_ID,
    IMG_PNG_ID,
    DOC_PDF_ID,
    DOC_XLSX_ID,
    OTHER_ZIP_ID,
    PUBLIC_WEB_FOLDER_ID,
    PUBLIC_WEB_IMG_ID,
    PUBLIC_WEB_PDF_ID,
    PUBLIC_WEB_VID_ID,
    "drive.google.com",
    "docs.google.com",
    "googleapis.com",
    "googleusercontent.com",
    "secret-api-key-should-never-leak",
)


def _assert_no_drive_leak(obj: Any, context: str = "payload") -> None:
    dumped = json.dumps(obj) if not isinstance(obj, str) else obj
    for needle in ALL_SENSITIVE_STRINGS:
        assert needle not in dumped, f"Drive identifier/URL '{needle}' leaked in {context}: {dumped}"


def _build_api_v3_transport(video_bytes: bytes = b"0123456789ABCDEF" * 8) -> httpx.MockTransport:
    """Fake Google Drive API v3 upstream covering multi-page listing, subfolders, range streams, and thumbnails."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        params = dict(request.url.params)
        q = params.get("q", "")

        if path == f"/drive/v3/files/{ROOT_FOLDER_ID}":
            return httpx.Response(
                200,
                json={
                    "id": ROOT_FOLDER_ID,
                    "name": "Festival Showcase",
                    "mimeType": "application/vnd.google-apps.folder",
                    "shared": True,
                },
            )
        if path == f"/drive/v3/files/{PRIVATE_FOLDER_ID}":
            return httpx.Response(403, json={"error": {"message": "Insufficient permissions"}})

        if path == "/drive/v3/files":
            page_token = params.get("pageToken")
            if f"'{ROOT_FOLDER_ID}' in parents" in q:
                if not page_token:
                    return httpx.Response(
                        200,
                        json={
                            "nextPageToken": "page-2-token",
                            "files": [
                                {
                                    "id": SUB_FOLDER_ID,
                                    "name": "Bonus Trailers",
                                    "mimeType": "application/vnd.google-apps.folder",
                                },
                                {
                                    "id": VID_MP4_ID,
                                    "name": "FeatureFilm.mp4",
                                    "mimeType": "video/mp4",
                                    "size": str(len(video_bytes)),
                                    "thumbnailLink": f"https://lh3.googleusercontent.com/thumb/{VID_MP4_ID}",
                                    "videoMediaMetadata": {"width": 1920, "height": 1080, "durationMillis": "125000"},
                                    "capabilities": {"canDownload": True},
                                },
                                {
                                    "id": IMG_PNG_ID,
                                    "name": "Poster.png",
                                    "mimeType": "image/png",
                                    "size": "4096",
                                    "thumbnailLink": f"https://lh3.googleusercontent.com/thumb/{IMG_PNG_ID}",
                                },
                            ],
                        },
                    )
                if page_token == "page-2-token":
                    return httpx.Response(
                        200,
                        json={
                            "nextPageToken": None,
                            "files": [
                                {
                                    "id": VID_WEBM_ID,
                                    "name": "BehindScenes.webm",
                                    "mimeType": "video/webm",
                                    "size": str(len(video_bytes)),
                                    "videoMediaMetadata": {"width": 1280, "height": 720, "durationMillis": "64000"},
                                    "capabilities": {"canDownload": True},
                                },
                                {
                                    "id": DOC_PDF_ID,
                                    "name": "ProgramNotes.pdf",
                                    "mimeType": "application/pdf",
                                    "size": "2048",
                                },
                                {
                                    "id": DOC_XLSX_ID,
                                    "name": "Schedule.xlsx",
                                    "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                    "size": "1024",
                                },
                                {
                                    "id": OTHER_ZIP_ID,
                                    "name": "SubtitlesPack.zip",
                                    "mimeType": "application/zip",
                                    "size": "512",
                                },
                            ],
                        },
                    )
            if f"'{SUB_FOLDER_ID}' in parents" in q:
                return httpx.Response(
                    200,
                    json={
                        "nextPageToken": None,
                        "files": [
                            {
                                "id": VID_SUB_MOV_ID,
                                "name": "Teaser.mov",
                                "mimeType": "video/quicktime",
                                "size": str(len(video_bytes)),
                                "capabilities": {"canDownload": True},
                            }
                        ],
                    },
                )

        # Individual file metadata / stream / thumbnail
        for fid, fname, mime in [
            (VID_MP4_ID, "FeatureFilm.mp4", "video/mp4"),
            (VID_WEBM_ID, "BehindScenes.webm", "video/webm"),
            (VID_SUB_MOV_ID, "Teaser.mov", "video/quicktime"),
        ]:
            if path == f"/drive/v3/files/{fid}":
                if params.get("alt") == "media":
                    rng = request.headers.get("range")
                    if rng and rng.startswith("bytes="):
                        spec = rng[6:]
                        s_str, e_str = spec.split("-", 1)
                        start = int(s_str)
                        end = min(len(video_bytes) - 1, int(e_str)) if e_str else len(video_bytes) - 1
                        sliced = video_bytes[start : end + 1]
                        return httpx.Response(
                            206,
                            content=sliced,
                            headers={
                                "Content-Type": mime,
                                "Content-Range": f"bytes {start}-{end}/{len(video_bytes)}",
                                "Content-Length": str(len(sliced)),
                                "Accept-Ranges": "bytes",
                            },
                        )
                    return httpx.Response(
                        200,
                        content=video_bytes,
                        headers={
                            "Content-Type": mime,
                            "Content-Length": str(len(video_bytes)),
                            "Accept-Ranges": "bytes",
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "id": fid,
                        "name": fname,
                        "mimeType": mime,
                        "size": str(len(video_bytes)),
                        "thumbnailLink": f"https://lh3.googleusercontent.com/thumb/{fid}",
                        "videoMediaMetadata": {"width": 1920, "height": 1080, "durationMillis": "125000"},
                        "capabilities": {"canDownload": True},
                    },
                )

        if path == f"/drive/v3/files/{IMG_PNG_ID}":
            return httpx.Response(
                200,
                json={
                    "id": IMG_PNG_ID,
                    "name": "Poster.png",
                    "mimeType": "image/png",
                    "size": "4096",
                    "thumbnailLink": f"https://lh3.googleusercontent.com/thumb/{IMG_PNG_ID}",
                },
            )

        if request.url.host == "lh3.googleusercontent.com" and path.startswith("/thumb/"):
            return httpx.Response(
                200,
                content=b"\x89PNG\r\n\x1a\nFAKEPNG",
                headers={"Content-Type": "image/png"},
            )

        if request.url.host == "drive.google.com" and path == "/embeddedfolderview":
            if params.get("id") == PUBLIC_WEB_FOLDER_ID:
                html = f"""
                <html><head><title>Community Web Pack - Google Drive</title></head><body>
                  <div class="flip-entry" id="entry-{PUBLIC_WEB_VID_ID}">
                    <img alt="Video"/>
                    <div class="flip-entry-title">CommunityClip.mp4</div>
                  </div>
                  <div class="flip-entry" id="entry-{PUBLIC_WEB_IMG_ID}">
                    <img alt="Image"/>
                    <div class="flip-entry-title">Snapshot.webp</div>
                  </div>
                  <div class="flip-entry" id="entry-{PUBLIC_WEB_PDF_ID}">
                    <img alt="PDF"/>
                    <div class="flip-entry-title">Guide.pdf</div>
                  </div>
                </body></html>
                """
                return httpx.Response(200, text=html, headers={"Content-Type": "text/html"})

        return httpx.Response(404, json={"error": {"message": "Not found"}})

    return httpx.MockTransport(handler)


@pytest.fixture()
def publib_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_public_library.db"
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("GOOGLE_REGISTRATION_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "publib-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("OTP_HASH_SECRET", "publib-test-otp-hmac-secret-key-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "publib-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("GOOGLE_DRIVE_API_KEY", "secret-api-key-should-never-leak")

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

    transport = _build_api_v3_transport()
    real_async_client = httpx.AsyncClient

    class MockAsyncClient(real_async_client):
        def __init__(self, *args, **kwargs):
            kwargs.pop("transport", None)
            super().__init__(*args, transport=transport, **kwargs)

    monkeypatch.setattr(gdrive.httpx, "AsyncClient", MockAsyncClient)
    monkeypatch.setattr(public_drive_service.httpx, "AsyncClient", MockAsyncClient)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db, sent_pins, monkeypatch


def _register_and_login(client: TestClient, sent_pins: dict[str, str], username: str, email: str) -> str:
    reg = client.post(
        "/api/auth/register",
        json={
            "fullName": username.title(),
            "username": username,
            "email": email,
            "password": "Strong!Password1",
            "confirmPassword": "Strong!Password1",
        },
    )
    assert reg.status_code == 200
    ver = client.post("/api/auth/verify-email", json={"email": email, "pin": sent_pins[email.lower()]})
    assert ver.status_code == 200
    login = client.post("/api/auth/login", json={"identifier": email, "password": "Strong!Password1"})
    assert login.status_code == 200
    return login.json()["token"]


@pytest.mark.asyncio
async def test_public_drive_library_full_workflow_categories_privacy_streaming_and_room_isolation(publib_env, caplog):
    client, main_mod, mock_mongo_db, sent_pins, _ = publib_env
    caplog.set_level(logging.INFO)

    tok_owner = _register_and_login(client, sent_pins, "pub_owner", "pubowner@example.com")
    tok_other = _register_and_login(client, sent_pins, "pub_viewer", "pubviewer@example.com")
    await initialize_first_admin(mock_mongo_db, username="pub_team", password="Team!Password1")
    tok_team = client.post("/api/auth/login", json={"identifier": "pub_team", "password": "Team!Password1"}).json()["token"]

    h_owner = {"Authorization": f"Bearer {tok_owner}"}
    h_other = {"Authorization": f"Bearer {tok_other}"}
    h_team = {"Authorization": f"Bearer {tok_team}"}

    # 1. Invalid / SSRF / single-file URLs are rejected
    for bad_url in (
        "not-a-url",
        "http://127.0.0.1:8080/drive/folders/1PublicFolderRootAAAAAAAAA",
        "https://evil.example/drive/folders/1PublicFolderRootAAAAAAAAA",
        f"https://drive.google.com/file/d/{VID_MP4_ID}/view",
        ROOT_FOLDER_ID,  # bare ID rejected cleanly when folder URL is required
    ):
        bad_res = client.post("/api/public-library/collections", json={"folderUrl": bad_url}, headers=h_owner)
        assert bad_res.status_code == 400
        _assert_no_drive_leak(bad_res.json(), "invalid URL error response")

    # 2. Private / inaccessible folder is rejected cleanly
    priv_res = client.post(
        "/api/public-library/collections",
        json={"folderUrl": f"https://drive.google.com/drive/folders/{PRIVATE_FOLDER_ID}"},
        headers=h_owner,
    )
    assert priv_res.status_code == 403
    _assert_no_drive_leak(priv_res.json(), "private folder error response")
    assert len(mock_mongo_db["public_drive_collections"].docs) == 0

    # 3. Valid public folder submits, indexes recursively + across paginated API responses, and never exposes Drive URLs
    caplog.clear()
    create_res = client.post(
        "/api/public-library/collections",
        json={"folderUrl": SECRET_FOLDER_URL},
        headers=h_owner,
    )
    assert create_res.status_code == 201
    created_payload = create_res.json()
    _assert_no_drive_leak(created_payload, "create collection response")

    col = created_payload["collection"]
    col_id = col["id"]
    assert col["name"] == "Festival Showcase"
    assert col["videoCount"] == 3  # MP4 + WebM (page 2) + MOV (subfolder)
    assert col["imageCount"] == 1
    assert col["documentCount"] == 2
    assert col["otherCount"] == 1
    assert col["otherFilesCount"] == 4
    assert col["subfolderCount"] == 1
    assert col["coverThumbnailUrl"] and col["coverThumbnailUrl"].startswith("/api/public-library/items/")
    assert col["isOwner"] is True

    # Ensure logs recorded during submission never leak Drive URLs or API keys
    for rec in caplog.records:
        _assert_no_drive_leak(rec.getMessage(), "application logs")

    # 4. Duplicate submission of the same folder (even with different URL format) returns 409
    dup_res = client.post(
        "/api/public-library/collections",
        json={"folderUrl": f"https://drive.google.com/folderview?id={ROOT_FOLDER_ID}"},
        headers=h_other,
    )
    assert dup_res.status_code == 409
    _assert_no_drive_leak(dup_res.json(), "duplicate error response")

    # 5. Listing shows isOwner=False for another user & preserves privacy
    list_res = client.get("/api/public-library/collections", headers=h_other)
    assert list_res.status_code == 200
    _assert_no_drive_leak(list_res.json(), "collections list")
    assert len(list_res.json()["collections"]) == 1
    assert list_res.json()["collections"][0]["isOwner"] is False

    # 6. Collection details returns categorized items + search filtering without Drive URLs
    details_res = client.get(f"/api/public-library/collections/{col_id}", headers=h_other)
    assert details_res.status_code == 200
    details = details_res.json()
    _assert_no_drive_leak(details, "collection details response")
    items_by_cat = {cat: [it for it in details["items"] if it["category"] == cat] for cat in ("video", "image", "document", "other")}
    assert len(items_by_cat["video"]) == 3
    assert any(v["folderPath"] == "Bonus Trailers" and v["format"] == "MOV" for v in items_by_cat["video"])
    assert len(items_by_cat["image"]) == 1
    assert len(items_by_cat["document"]) == 2
    assert len(items_by_cat["other"]) == 1

    # Search filter inside collection details
    doc_search = client.get(
        f"/api/public-library/collections/{col_id}?category=document&search=Schedule",
        headers=h_other,
    )
    assert doc_search.status_code == 200
    assert [it["name"] for it in doc_search.json()["items"]] == ["Schedule.xlsx"]

    # 7. Movbee player playback session + backend-mediated Range stream + thumbnail proxy (no URL leakage in headers)
    mp4_item = next(v for v in items_by_cat["video"] if v["name"] == "FeatureFilm.mp4")
    mp4_id = mp4_item["id"]
    pb_res = client.post(f"/api/public-library/items/{mp4_id}/playback", headers=h_other)
    assert pb_res.status_code == 200
    pb_payload = pb_res.json()
    _assert_no_drive_leak(pb_payload, "playback session response")
    signed_stream_url = pb_payload["streamUrl"]
    assert signed_stream_url.startswith(f"/api/public-library/items/{mp4_id}/stream?pb=")

    # Unauthenticated stream request rejected; ?pb= request works with 200 and 206 Partial Content Range requests
    assert client.get(f"/api/public-library/items/{mp4_id}/stream").status_code == 401
    full_stream = client.get(signed_stream_url)
    assert full_stream.status_code == 200
    assert full_stream.content == b"0123456789ABCDEF" * 8
    _assert_no_drive_leak(dict(full_stream.headers), "stream response headers")

    partial_stream = client.get(signed_stream_url, headers={"Range": "bytes=4-11"})
    assert partial_stream.status_code == 206
    assert partial_stream.content == b"456789AB"
    assert partial_stream.headers["content-range"] == "bytes 4-11/128"

    oob_stream = client.get(signed_stream_url, headers={"Range": "bytes=9999-10000"})
    assert oob_stream.status_code == 416

    # Thumbnail proxy returns image bytes cleanly without Drive headers/URLs
    thumb_res = client.get(col["coverThumbnailUrl"], headers=h_other)
    assert thumb_res.status_code == 200
    assert thumb_res.headers["content-type"] == "image/png"
    assert thumb_res.content.startswith(b"\x89PNG")
    _assert_no_drive_leak(dict(thumb_res.headers), "thumbnail headers")

    # Reject playback on non-video items cleanly
    pdf_id = items_by_cat["document"][0]["id"]
    assert client.post(f"/api/public-library/items/{pdf_id}/playback", headers=h_other).status_code == 415

    # 8. Watch Together room compatibility preserves URL privacy completely
    room_res = client.post("/api/rooms", json={"name": "Public Screening"}, headers=h_other)
    assert room_res.status_code == 201 or room_res.status_code == 200
    room_code = room_res.json()["code"]
    sel_res = client.post(
        f"/api/rooms/{room_code}/change-video/{mp4_id}",
        headers=h_other,
    )
    assert sel_res.status_code == 200
    room_payload = sel_res.json()
    _assert_no_drive_leak(room_payload, "Watch Together room serialization")
    assert room_payload["currentVideo"]["source"] == "public_library"
    assert room_payload["currentVideo"]["id"] == mp4_id
    # Existing private room /api/videos collection remains completely separate
    assert client.get("/api/videos", headers=h_other).json() == []

    # 9. Ownership enforcement + sync + rename + reporting + moderation removal (without deleting Drive source)
    assert client.patch(f"/api/public-library/collections/{col_id}", json={"name": "Hijack"}, headers=h_other).status_code == 403
    assert client.post(f"/api/public-library/collections/{col_id}/sync", headers=h_other).status_code == 403
    assert client.delete(f"/api/public-library/collections/{col_id}", headers=h_other).status_code == 403

    ren_res = client.patch(f"/api/public-library/collections/{col_id}", json={"name": "Curated Classics"}, headers=h_owner)
    assert ren_res.status_code == 200
    assert ren_res.json()["collection"]["name"] == "Curated Classics"

    sync_res = client.post(f"/api/public-library/collections/{col_id}/sync", headers=h_owner)
    assert sync_res.status_code == 200
    assert sync_res.json()["synced"] is True

    rep_res = client.post(
        f"/api/public-library/collections/{col_id}/report",
        json={"reason": "Broken link check", "details": "Testing moderation queue"},
        headers=h_other,
    )
    assert rep_res.status_code == 200
    assert client.get("/api/admin/public-library/reports", headers=h_other).status_code == 403
    admin_reps = client.get("/api/admin/public-library/reports", headers=h_team)
    assert admin_reps.status_code == 200
    assert len(admin_reps.json()["reports"]) == 1

    del_res = client.delete(f"/api/public-library/collections/{col_id}", headers=h_owner)
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] is True
    assert len(mock_mongo_db["public_drive_collections"].docs) == 0
    assert len(mock_mongo_db["public_drive_items"].docs) == 0


@pytest.mark.asyncio
async def test_public_web_fallback_and_inaccessible_recovery(publib_env, monkeypatch):
    client, main_mod, mock_mongo_db, sent_pins, _ = publib_env
    # Disable GOOGLE_DRIVE_API_KEY to verify public embeddedfolderview fallback parses all categories cleanly
    monkeypatch.delenv("GOOGLE_DRIVE_API_KEY", raising=False)

    tok = _register_and_login(client, sent_pins, "web_user", "webuser@example.com")
    headers = {"Authorization": f"Bearer {tok}"}

    res = client.post(
        "/api/public-library/collections",
        json={"folderUrl": f"https://drive.google.com/drive/folders/{PUBLIC_WEB_FOLDER_ID}"},
        headers=headers,
    )
    assert res.status_code == 201
    payload = res.json()
    _assert_no_drive_leak(payload, "public_web create response")
    col = payload["collection"]
    assert col["name"] == "Community Web Pack"
    assert col["videoCount"] == 1
    assert col["imageCount"] == 1
    assert col["documentCount"] == 1

    # Simulate upstream folder becoming private on sync -> gracefully marked INACCESSIBLE without error leak
    doc = await main_mod.PublicDriveCollectionRepository(mock_mongo_db).get_by_id(col["id"])
    doc["normalizedFolderId"] = PRIVATE_FOLDER_ID
    await mock_mongo_db["public_drive_collections"].update_one(
        {"_id": doc["_id"]},
        {"$set": {"normalizedFolderId": PRIVATE_FOLDER_ID}},
    )
    monkeypatch.setenv("GOOGLE_DRIVE_API_KEY", "secret-api-key-should-never-leak")
    sync_fail = client.post(f"/api/public-library/collections/{col['id']}/sync", headers=headers)
    assert sync_fail.status_code == 200
    assert sync_fail.json()["synced"] is False
    assert sync_fail.json()["collection"]["status"] == "INACCESSIBLE"
    _assert_no_drive_leak(sync_fail.json(), "inaccessible sync recovery response")
