"""Phase B verification tests: MongoDB convergence, runtime indexes, batching, and sync helpers."""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from bson import ObjectId
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.init_admin import hash_admin_password
from app.repositories import ChatMessageRepository, RoomRepository, UserRepository, VideoRepository
from tests.test_repositories import make_mock_db


@pytest.fixture()
def phase_b_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phase_b.db"
    upload_dir = tmp_path / "uploads"
    cache_dir = tmp_path / "cache"
    upload_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "phase-b-convergence-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "phase-b-worker-secret")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "phase-b-drive-client.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "phase-b-drive-secret")
    monkeypatch.setenv("GOOGLE_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    monkeypatch.setenv("FRONTEND_URL", "http://127.0.0.1:5173")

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
    monkeypatch.setattr(main_mod, "CACHE_DIR", str(cache_dir))
    db_mod.Base.metadata.create_all(bind=engine)

    main_mod._clear_user_summary_cache()
    main_mod._close_sync_mongo_client()
    main_mod.reset_security_rate_limiters()
    main_mod.drive_cache_db.clear()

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

    client = TestClient(main_mod.app)
    yield client, main_mod, models_mod, mock_mongo_db, tmp_path
    main_mod._clear_user_summary_cache()
    main_mod._close_sync_mongo_client()
    engine.dispose()


def test_sync_mongo_db_unpacks_two_tuple_and_user_cache_is_bounded(phase_b_env, monkeypatch):
    _, main_mod, _, _, _ = phase_b_env

    # Ensure _get_sync_mongo_db unpacks 2-tuple (uri, db_name) cleanly without ValueError
    captured_calls: list[tuple[tuple, dict]] = []

    class FakeSyncDatabase:
        pass

    class FakeSyncClient:
        def __init__(self, *args, **kwargs):
            captured_calls.append((args, kwargs))
            self.closed = False

        def get_database(self, name, codec_options=None):
            return FakeSyncDatabase()

        def close(self):
            self.closed = True

    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: object())
    monkeypatch.setattr(main_mod, "get_mongo_settings", lambda: ("mongodb+srv://user:pass@cluster.example.net/syncstream", "syncstream"))
    monkeypatch.setattr(main_mod, "MongoClient", FakeSyncClient)

    sync_db = main_mod._get_sync_mongo_db()
    assert isinstance(sync_db, FakeSyncDatabase)
    assert len(captured_calls) == 1
    assert captured_calls[0][1]["serverSelectionTimeoutMS"] == 10000
    assert captured_calls[0][1]["appname"] == "MovbeeBackend"
    main_mod._close_sync_mongo_client()

    # Verify _mongo_user_summary_cache enforces bounded LRU size
    limit = main_mod._MAX_USER_SUMMARY_CACHE_ENTRIES
    for i in range(limit + 80):
        main_mod._cache_user_summary(
            {
                "_id": ObjectId(),
                "username": f"user_{i}",
                "role": "ROLE_USER",
            }
        )
    assert len(main_mod._mongo_user_summary_cache) == limit


@pytest.mark.asyncio
async def test_ensure_runtime_indexes_idempotent_and_conflict_safe():
    from app.init_runtime_indexes import RUNTIME_INDEX_SPECS, ensure_runtime_indexes

    class _FakeAggCursor:
        async def to_list(self, length=5):
            return []

    class _FakeIndexCollection:
        def __init__(self, name: str):
            self.name = name
            self.indexes: dict[str, dict] = {"_id_": {"key": [("_id", 1)]}}
            self.dropped = False

        async def index_information(self):
            return dict(self.indexes)

        async def create_index(self, keys, **kwargs):
            idx_name = kwargs["name"]
            entry = {"key": list(keys)}
            if kwargs.get("unique"):
                entry["unique"] = True
            if "partialFilterExpression" in kwargs:
                entry["partialFilterExpression"] = kwargs["partialFilterExpression"]
            if "expireAfterSeconds" in kwargs:
                entry["expireAfterSeconds"] = kwargs["expireAfterSeconds"]
            self.indexes[idx_name] = entry
            return idx_name

        async def drop_index(self, *args, **kwargs):
            self.dropped = True
            raise AssertionError("drop_index must never be called")

        async def aggregate(self, pipeline):
            return _FakeAggCursor()

    class _FakeIndexDB:
        def __init__(self):
            self.collections: dict[str, _FakeIndexCollection] = {}

        async def list_collection_names(self):
            return list(self.collections.keys())

        async def create_collection(self, name):
            self.collections.setdefault(name, _FakeIndexCollection(name))

        def __getitem__(self, name):
            return self.collections.setdefault(name, _FakeIndexCollection(name))

    fake_db = _FakeIndexDB()

    # Raw dict mocks are safely skipped
    assert await ensure_runtime_indexes(make_mock_db()) == {}

    # Pass 1 creates every spec
    first = await ensure_runtime_indexes(fake_db, raise_on_conflict=True)
    assert len(first) == len(RUNTIME_INDEX_SPECS)
    assert all(status == "created" for status in first.values())

    # Pass 2 skips every existing compatible index
    second = await ensure_runtime_indexes(fake_db, raise_on_conflict=True)
    assert len(second) == len(RUNTIME_INDEX_SPECS)
    assert all(status == "skipped" for status in second.values())

    # Inject incompatible index option -> logs conflict on startup mode, raises in CLI mode, never drops
    fake_db["playback_sessions"].indexes["ttl_playback_sessions_expiresAt"] = {
        "key": [("expiresAt", 1)],
        "expireAfterSeconds": 9999,
    }
    warn_run = await ensure_runtime_indexes(fake_db, raise_on_conflict=False)
    assert warn_run["playback_sessions.ttl_playback_sessions_expiresAt"] == "conflict"
    assert not any(c.dropped for c in fake_db.collections.values())

    with pytest.raises(RuntimeError):
        await ensure_runtime_indexes(fake_db, raise_on_conflict=True)


@pytest.mark.asyncio
async def test_batched_queries_eliminate_n_plus_one_for_rooms_and_members(phase_b_env, monkeypatch):
    client, main_mod, _, mock_mongo_db, _ = phase_b_env
    user_repo = UserRepository(mock_mongo_db)
    video_repo = VideoRepository(mock_mongo_db)

    admin = await user_repo.create_user(
        username="batch_host",
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_ADMIN",
        email="batch_host@example.com",
        email_verified=True,
    )
    tok_host = client.post(
        "/api/auth/login",
        json={"identifier": "batch_host", "password": "Strong!Pass1"},
    ).json()["token"]
    h_host = {"Authorization": f"Bearer {tok_host}"}

    v1 = await video_repo.create_video(title="Batch Movie A", source="upload", local_path="a.mp4")
    v2 = await video_repo.create_video(title="Batch Movie B", source="upload", local_path="b.mp4", legacy_id=505)

    # Create 8 rooms referencing those videos
    codes: list[str] = []
    for i in range(8):
        code = f"BATCH{i}"
        codes.append(code)
        await RoomRepository(mock_mongo_db).create_room(
            code=code,
            name=f"Batch Room {i}",
            creator_id=admin["_id"],
            creator_username=admin["username"],
            creator_role=admin["role"],
            current_video_id=v1["_id"] if i % 2 == 0 else None,
            current_video_legacy_id=505 if i % 2 == 1 else None,
        )

    # Add creator + 12 viewer memberships to BATCH0
    from app.repositories import RoomMembershipRepository

    mem_repo = RoomMembershipRepository(mock_mongo_db)
    room0 = await RoomRepository(mock_mongo_db).get_by_code("BATCH0")
    await mem_repo.upsert_membership(
        room_id=room0["_id"],
        room_code="BATCH0",
        user_id=admin["_id"],
        username=admin["username"],
    )
    for m_idx in range(12):
        viewer = await user_repo.create_user(
            username=f"batch_viewer_{m_idx}",
            password_hash=hash_admin_password("Strong!Pass1"),
            role="ROLE_USER",
            full_name=f"Viewer {m_idx}",
        )
        await mem_repo.upsert_membership(
            room_id=room0["_id"],
            room_code="BATCH0",
            user_id=viewer["_id"],
            username=viewer["username"],
        )

    # Count Mongo calls on users and videos
    counts = {"users": 0, "videos": 0}
    orig_users_find = mock_mongo_db["users"].find
    orig_users_find_one = mock_mongo_db["users"].find_one
    orig_videos_find = mock_mongo_db["videos"].find
    orig_videos_find_one = mock_mongo_db["videos"].find_one

    def counted_users_find(*args, **kwargs):
        counts["users"] += 1
        return orig_users_find(*args, **kwargs)

    async def counted_users_find_one(*args, **kwargs):
        counts["users"] += 1
        return await orig_users_find_one(*args, **kwargs)

    def counted_videos_find(*args, **kwargs):
        counts["videos"] += 1
        return orig_videos_find(*args, **kwargs)

    async def counted_videos_find_one(*args, **kwargs):
        counts["videos"] += 1
        return await orig_videos_find_one(*args, **kwargs)

    monkeypatch.setattr(mock_mongo_db["users"], "find", counted_users_find)
    monkeypatch.setattr(mock_mongo_db["users"], "find_one", counted_users_find_one)
    monkeypatch.setattr(mock_mongo_db["videos"], "find", counted_videos_find)
    monkeypatch.setattr(mock_mongo_db["videos"], "find_one", counted_videos_find_one)

    # 1. GET /api/rooms with 8 rooms: at most 2 user queries (auth + batch) & 2 video queries ($in id + $in legacyId)
    rooms_res = client.get("/api/rooms", headers=h_host)
    assert rooms_res.status_code == 200
    assert len(rooms_res.json()) == 8
    assert counts["users"] <= 2, f"Expected batched user lookup, saw {counts['users']} queries"
    assert counts["videos"] <= 2, f"Expected batched video lookup, saw {counts['videos']} queries"

    # 2. GET /api/rooms/BATCH0/members with 13 members: at most 2 user queries (auth + single $in batch)
    counts["users"] = 0
    members_res = client.get("/api/rooms/BATCH0/members", headers=h_host)
    assert members_res.status_code == 200
    assert len(members_res.json()["members"]) == 13
    assert counts["users"] <= 2, f"Expected batched member roster lookup, saw {counts['users']} queries"


@pytest.mark.asyncio
async def test_video_chat_drive_and_cache_routes_converge_on_mongodb(phase_b_env):
    client, main_mod, models_mod, mock_mongo_db, _ = phase_b_env
    user_repo = UserRepository(mock_mongo_db)

    admin = await user_repo.create_user(
        username="conv_admin",
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_ADMIN",
        email="conv_admin@example.com",
        email_verified=True,
    )
    tok = client.post(
        "/api/auth/login",
        json={"identifier": "conv_admin", "password": "Strong!Pass1"},
    ).json()["token"]
    headers = {"Authorization": f"Bearer {tok}"}

    # 1. Upload, list, get, stream, and delete video strictly in MongoDB
    up = client.post(
        "/api/videos/upload",
        data={"title": "Phase B Upload Clip"},
        files={"file": ("clip.mp4", io.BytesIO(b"ABCDEF123456"), "video/mp4")},
        headers=headers,
    )
    assert up.status_code == 200
    vid = up.json()["id"]
    assert ObjectId.is_valid(vid)

    listed = client.get("/api/videos?search=Phase%20B", headers=headers)
    assert listed.status_code == 200
    assert [v["id"] for v in listed.json()] == [vid]

    fetched = client.get(f"/api/videos/{vid}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["title"] == "Phase B Upload Clip"

    streamed = client.get(f"/api/videos/{vid}/stream", headers=headers)
    assert streamed.status_code == 200
    assert streamed.content == b"ABCDEF123456"

    # Room creation + video selection + chat-history limit ordering (latest N chronologically)
    room_code = client.post("/api/rooms", json={"name": "Conv Room"}, headers=headers).json()["code"]
    assert client.post(f"/api/rooms/{room_code}/change-video/{vid}", headers=headers).status_code == 200
    analytics = client.get(f"/api/rooms/{room_code}/analytics", headers=headers).json()
    assert analytics["currentVideoTitle"] == "Phase B Upload Clip"
    assert analytics["playbackStatus"] == "PAUSED"

    room_doc = await RoomRepository(mock_mongo_db).get_by_code(room_code)
    chat_repo = ChatMessageRepository(mock_mongo_db)
    base_ts = datetime.now(timezone.utc) - timedelta(minutes=5)
    for idx in range(5):
        doc = await chat_repo.create_message(
            room_id=room_doc["_id"],
            room_code=room_code,
            sender="conv_admin",
            content=f"msg-{idx}",
            sender_id=admin["_id"],
        )
        # Ensure distinct strictly ascending timestamps in mock store
        mock_mongo_db["chat_messages"].docs[-1]["timestamp"] = base_ts + timedelta(seconds=idx * 10)
        assert doc["_id"] is not None

    hist = client.get(f"/api/rooms/{room_code}/chat-history?limit=2", headers=headers)
    assert hist.status_code == 200
    assert [m["content"] for m in hist.json()] == ["msg-3", "msg-4"]

    # Non-blocking cache checksum calculation
    cache_path = Path(main_mod._cache_path("sample_drive_file"))
    cache_path.write_bytes(b"CACHE_PAYLOAD")
    cache_res = client.get("/api/drive/cache/sample_drive_file", headers=headers)
    assert cache_res.status_code == 200
    assert cache_res.json()["status"] == "complete"
    assert len(cache_res.json()["checksum"]) == 64

    # Delete video from MongoDB & disk
    assert client.delete(f"/api/videos/{vid}", headers=headers).status_code == 200
    assert client.get(f"/api/videos/{vid}", headers=headers).status_code == 404

    # Confirm zero rows were written to SQLite videos or chat_messages
    with main_mod.db_session() as db:
        assert db.query(models_mod.Video).count() == 0
        assert db.query(models_mod.ChatMessage).count() == 0


@pytest.mark.asyncio
async def test_user_repository_mongodb_filtering_sorting_and_drive_point_lookup(phase_b_env, monkeypatch):
    client, main_mod, models_mod, mock_mongo_db, _ = phase_b_env
    user_repo = UserRepository(mock_mongo_db)

    admin = await user_repo.create_user(
        username="filter_admin",
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_ADMIN",
        email="filter_admin@example.com",
        email_verified=True,
        full_name="Filter Administrator",
    )
    req_pending = await user_repo.create_user(
        username="req_alpha",
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_USER",
        email="req_alpha@example.com",
        full_name="Alice Requester",
    )
    await user_repo.request_admin_access(req_pending["_id"])
    await user_repo.create_user(
        username="plain_beta",
        password_hash=hash_admin_password("Strong!Pass1"),
        role="ROLE_USER",
        full_name="Bob Viewer",
    )

    # list_users filters on username/email/fullName and excludes passwordHash
    matched = await user_repo.list_users(search="Alice", limit=10)
    assert [u["username"] for u in matched] == ["req_alpha"]
    assert all("passwordHash" not in u for u in matched)

    # list_admin_requests handles both PENDING and ALL (when some users have None adminRequestedAt)
    pending = await user_repo.list_admin_requests(status="PENDING")
    assert [u["username"] for u in pending] == ["req_alpha"]
    all_reqs = await user_repo.list_admin_requests(status="ALL")
    assert [u["username"] for u in all_reqs] == ["req_alpha"]

    # Batched get_by_ids / get_by_usernames redact passwordHash by default
    by_ids = await user_repo.get_by_ids([admin["_id"], req_pending["_id"], "not-an-oid"])
    assert set(by_ids.keys()) == {str(admin["_id"]), str(req_pending["_id"])}
    assert all("passwordHash" not in doc for doc in by_ids.values())

    by_names = await user_repo.get_by_usernames(["filter_admin", "plain_beta", ""])
    assert set(by_names.keys()) == {"filter_admin", "plain_beta"}
    assert all("passwordHash" not in doc for doc in by_names.values())

    # POST /api/drive/folder and POST /api/rooms/{code}/drive-video converge on MongoDB VideoRepository
    async def fake_resolve_creds(mongo_db, uid, prefer_public=False):
        return (None, "fake-api-key", "public")

    async def fake_list_folder(**kwargs):
        return {
            "videos": [
                {
                    "fileId": "1AbCdEfGhIjKlMnOpQr",
                    "fileName": "Drive Feature.mp4",
                    "mimeType": "video/mp4",
                    "fileSize": 2048,
                    "durationSeconds": 95.0,
                    "resolution": "1080p",
                }
            ]
        }

    async def fake_probe_drive(**kwargs):
        return {
            "fileId": "1AbCdEfGhIjKlMnOpQr",
            "fileName": "Drive Feature.mp4",
            "mimeType": "video/mp4",
            "fileSize": 2048,
            "durationMillis": 95000,
            "durationSeconds": 95.0,
            "width": 1920,
            "height": 1080,
            "resolution": "1080p",
            "playableInHtml5": True,
            "isAdaptiveManifest": False,
            "supportsRange": True,
            "isPublicAccess": True,
            "playbackMethod": "direct",
        }

    monkeypatch.setattr(main_mod, "_resolve_drive_credentials_for_user", fake_resolve_creds)
    monkeypatch.setattr(main_mod, "list_drive_folder_videos", fake_list_folder)
    monkeypatch.setattr(main_mod, "probe_drive_file_playback", fake_probe_drive)

    tok_admin = client.post(
        "/api/auth/login",
        json={"identifier": "filter_admin", "password": "Strong!Pass1"},
    ).json()["token"]
    h_admin = {"Authorization": f"Bearer {tok_admin}"}

    folder_res = client.post(
        "/api/drive/folder",
        json={"folderUrl": "https://drive.google.com/drive/folders/1FolderAbCdEfGhIjK"},
        headers=h_admin,
    )
    assert folder_res.status_code == 200
    assert folder_res.json()["added"] == 1
    assert len(folder_res.json()["videos"]) == 1

    room_code = client.post("/api/rooms", json={"name": "Drive Conv Room"}, headers=h_admin).json()["code"]
    list_by_source_called = False
    orig_list_by_source = VideoRepository.list_by_source

    async def spy_list_by_source(self, source: str):
        nonlocal list_by_source_called
        list_by_source_called = True
        return await orig_list_by_source(self, source)

    monkeypatch.setattr(VideoRepository, "list_by_source", spy_list_by_source)
    sel_res = client.post(
        f"/api/rooms/{room_code}/drive-video",
        json={"fileId": "1AbCdEfGhIjKlMnOpQr", "preferPublic": True},
        headers=h_admin,
    )
    assert sel_res.status_code == 200
    assert not list_by_source_called, "select_room_drive_video must use indexed get_by_drive_file_id, not list_by_source"
    with main_mod.db_session() as db:
        assert db.query(models_mod.Video).count() == 0
