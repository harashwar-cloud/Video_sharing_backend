"""Isolated unit tests for the asynchronous MongoDB repository layer (in-memory mock)."""

from __future__ import annotations

import copy
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from bson import ObjectId
from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.errors import DuplicateKeyError, WriteError

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.repositories import (  # noqa: E402
    ChatMessageRepository,
    DuplicateResourceError,
    InvalidIdentifierError,
    RoomMembershipRepository,
    RoomRepository,
    UserRepository,
    VideoRepository,
    parse_object_id,
)


def _get_nested(doc: dict[str, Any], dotted_key: str) -> Any:
    cur: Any = doc
    for part in dotted_key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _set_nested(doc: dict[str, Any], dotted_key: str, value: Any) -> None:
    parts = dotted_key.split(".")
    cur = doc
    for part in parts[:-1]:
        if part not in cur or not isinstance(cur[part], dict):
            cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = copy.deepcopy(value)


def _matches_bson_type(val: Any, expected_type: Any) -> bool:
    if expected_type == "string":
        return isinstance(val, str)
    if expected_type == "objectId":
        return isinstance(val, ObjectId)
    if expected_type == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if expected_type == "bool":
        return isinstance(val, bool)
    return True


def _matches_filter(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for key, expected in query.items():
        if key == "$or" and isinstance(expected, list):
            if not any(_matches_filter(doc, sub) for sub in expected):
                return False
            continue
        actual = _get_nested(doc, key)
        if isinstance(expected, dict):
            if "$regex" in expected:
                flags = re.IGNORECASE if "i" in str(expected.get("$options", "")) else 0
                if not isinstance(actual, str) or re.search(expected["$regex"], actual, flags) is None:
                    return False
                continue
            matched = True
            for op, cmp_val in expected.items():
                if op == "$gte" and (actual is None or actual < cmp_val):
                    matched = False
                elif op == "$gt" and (actual is None or actual <= cmp_val):
                    matched = False
                elif op == "$lte" and (actual is None or actual > cmp_val):
                    matched = False
                elif op == "$lt" and (actual is None or actual >= cmp_val):
                    matched = False
                elif op == "$ne" and actual == cmp_val:
                    matched = False
                elif op == "$in" and actual not in cmp_val:
                    matched = False
                elif op == "$nin" and actual in cmp_val:
                    matched = False
                elif op == "$type" and not _matches_bson_type(actual, cmp_val):
                    matched = False
            if not matched:
                return False
        else:
            if actual != expected:
                return False
    return True


def _apply_projection(doc: dict[str, Any], projection: dict[str, int] | None) -> dict[str, Any]:
    if not projection:
        return copy.deepcopy(doc)
    non_id_vals = [v for k, v in projection.items() if k != "_id"]
    if non_id_vals and all(not v for v in non_id_vals):
        out = copy.deepcopy(doc)
        for k, inc in projection.items():
            if not inc and k in out:
                del out[k]
        return out
    out = {}
    if projection.get("_id", 1):
        out["_id"] = doc["_id"]
    for k, inc in projection.items():
        if k != "_id" and inc and k in doc:
            out[k] = copy.deepcopy(doc[k])
    return out


class _InsertResult:
    def __init__(self, inserted_id: ObjectId) -> None:
        self.inserted_id = inserted_id


class _UpdateResult:
    def __init__(self, matched_count: int, modified_count: int) -> None:
        self.matched_count = matched_count
        self.modified_count = modified_count
        self.deleted_count = modified_count


def _sort_key_value(val: Any) -> tuple[int, Any]:
    if val is None:
        return (0, "")
    if isinstance(val, bool):
        return (1, int(val))
    if isinstance(val, (int, float)):
        return (2, float(val))
    if isinstance(val, str):
        return (3, val)
    if isinstance(val, datetime):
        return (4, val if val.tzinfo else val.replace(tzinfo=timezone.utc))
    if isinstance(val, ObjectId):
        return (5, str(val))
    return (6, str(val))


class _AsyncCursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = list(docs)
        self._sort_spec: list[tuple[str, int]] = []
        self._skip: int = 0
        self._limit: int | None = None

    def sort(self, spec: list[tuple[str, int]]) -> "_AsyncCursor":
        self._sort_spec = list(spec)
        return self

    def skip(self, count: int) -> "_AsyncCursor":
        self._skip = max(0, int(count or 0))
        return self

    def limit(self, count: int) -> "_AsyncCursor":
        self._limit = int(count)
        return self

    def __aiter__(self):
        items = list(self._docs)
        for field, direction in reversed(self._sort_spec):
            items.sort(key=lambda d: _sort_key_value(_get_nested(d, field)), reverse=(direction == DESCENDING))
        if self._skip > 0:
            items = items[self._skip :]
        if self._limit is not None and self._limit > 0:
            items = items[: self._limit]
        self._iter = iter(items)
        return self

    async def __anext__(self) -> dict[str, Any]:
        try:
            return next(self._iter)
        except StopIteration as exc:
            raise StopAsyncIteration from exc


class InMemoryAsyncCollection:
    """Minimal AsyncCollection double enforcing unique indexes and atomic updates."""

    def __init__(self, unique_specs: list[tuple[tuple[str, ...], bool]] | None = None) -> None:
        self.docs: list[dict[str, Any]] = []
        # Each entry: (tuple_of_fields, ignore_none)
        self.unique_specs = list(unique_specs or [])

    def _check_unique(self, candidate: dict[str, Any], *, skip_id: ObjectId | None = None) -> None:
        for fields, ignore_none in self.unique_specs:
            vals = tuple(candidate.get(f) for f in fields)
            if ignore_none and any(v is None for v in vals):
                continue
            for existing in self.docs:
                if skip_id is not None and existing.get("_id") == skip_id:
                    continue
                if tuple(existing.get(f) for f in fields) == vals:
                    raise DuplicateKeyError(f"E11000 duplicate key on {fields}")

    @staticmethod
    def _check_operator_conflicts(update: dict[str, Any]) -> None:
        operator_keys: list[set[str]] = []
        for op in ("$set", "$setOnInsert", "$inc"):
            payload = update.get(op)
            if isinstance(payload, dict) and payload:
                operator_keys.append(set(payload.keys()))
        for i, keys_a in enumerate(operator_keys):
            for keys_b in operator_keys[i + 1 :]:
                for ka in keys_a:
                    for kb in keys_b:
                        if ka == kb or ka.startswith(f"{kb}.") or kb.startswith(f"{ka}."):
                            raise WriteError(
                                f"Updating the path '{ka}' would create a conflict at '{kb}'",
                                code=40,
                            )

    async def insert_one(self, doc: dict[str, Any]) -> _InsertResult:
        stored = copy.deepcopy(doc)
        stored.setdefault("_id", ObjectId())
        self._check_unique(stored)
        self.docs.append(stored)
        return _InsertResult(stored["_id"])

    async def find_one(
        self,
        query: dict[str, Any],
        projection: dict[str, int] | None = None,
    ) -> dict[str, Any] | None:
        for doc in self.docs:
            if _matches_filter(doc, query):
                return _apply_projection(doc, projection)
        return None

    def find(
        self,
        query: dict[str, Any],
        projection: dict[str, int] | None = None,
    ) -> _AsyncCursor:
        matched = [_apply_projection(d, projection) for d in self.docs if _matches_filter(d, query)]
        return _AsyncCursor(matched)

    async def count_documents(self, query: dict[str, Any] | None = None) -> int:
        q = query or {}
        return sum(1 for d in self.docs if _matches_filter(d, q))

    async def find_one_and_update(
        self,
        query: dict[str, Any],
        update: dict[str, Any],
        *,
        upsert: bool = False,
        return_document: Any = ReturnDocument.AFTER,
    ) -> dict[str, Any] | None:
        self._check_operator_conflicts(update)
        for idx, doc in enumerate(self.docs):
            if _matches_filter(doc, query):
                before = copy.deepcopy(doc)
                updated = copy.deepcopy(doc)
                for k, v in (update.get("$set") or {}).items():
                    _set_nested(updated, k, v)
                for k, v in (update.get("$inc") or {}).items():
                    cur_num = _get_nested(updated, k)
                    _set_nested(updated, k, (cur_num if isinstance(cur_num, (int, float)) else 0) + v)
                self._check_unique(updated, skip_id=updated["_id"])
                self.docs[idx] = updated
                return copy.deepcopy(before if return_document == ReturnDocument.BEFORE else updated)

        if not upsert:
            return None

        new_doc: dict[str, Any] = {"_id": ObjectId()}
        for k, v in query.items():
            if not isinstance(v, dict):
                _set_nested(new_doc, k, v)
        for k, v in (update.get("$setOnInsert") or {}).items():
            _set_nested(new_doc, k, v)
        for k, v in (update.get("$set") or {}).items():
            _set_nested(new_doc, k, v)
        self._check_unique(new_doc)
        self.docs.append(new_doc)
        return copy.deepcopy(new_doc if return_document == ReturnDocument.AFTER else None)

    async def update_one(self, query: dict[str, Any], update: dict[str, Any]) -> _UpdateResult:
        self._check_operator_conflicts(update)
        for idx, doc in enumerate(self.docs):
            if _matches_filter(doc, query):
                updated = copy.deepcopy(doc)
                for k, v in (update.get("$set") or {}).items():
                    _set_nested(updated, k, v)
                for k, v in (update.get("$inc") or {}).items():
                    cur_num = _get_nested(updated, k)
                    _set_nested(updated, k, (cur_num if isinstance(cur_num, (int, float)) else 0) + v)
                self._check_unique(updated, skip_id=updated["_id"])
                self.docs[idx] = updated
                return _UpdateResult(1, 1)
        return _UpdateResult(0, 0)

    async def update_many(self, query: dict[str, Any], update: dict[str, Any]) -> _UpdateResult:
        self._check_operator_conflicts(update)
        matched = 0
        modified = 0
        for idx, doc in enumerate(self.docs):
            if _matches_filter(doc, query):
                matched += 1
                updated = copy.deepcopy(doc)
                for k, v in (update.get("$set") or {}).items():
                    _set_nested(updated, k, v)
                for k, v in (update.get("$inc") or {}).items():
                    cur_num = _get_nested(updated, k)
                    _set_nested(updated, k, (cur_num if isinstance(cur_num, (int, float)) else 0) + v)
                self._check_unique(updated, skip_id=updated["_id"])
                if updated != doc:
                    modified += 1
                self.docs[idx] = updated
        return _UpdateResult(matched, modified)

    async def find_one_and_delete(self, query: dict[str, Any]) -> dict[str, Any] | None:
        for idx, doc in enumerate(self.docs):
            if _matches_filter(doc, query):
                return self.docs.pop(idx)
        return None

    async def delete_many(self, query: dict[str, Any]) -> _UpdateResult:
        kept: list[dict[str, Any]] = []
        deleted = 0
        for doc in self.docs:
            if _matches_filter(doc, query):
                deleted += 1
            else:
                kept.append(doc)
        self.docs = kept
        return _UpdateResult(deleted, deleted)


def make_mock_db() -> dict[str, InMemoryAsyncCollection]:
    return {
        "users": InMemoryAsyncCollection(
            [(("username",), False), (("legacyId",), True), (("email",), True), (("googleSub",), True)]
        ),
        "videos": InMemoryAsyncCollection([(("legacyId",), True)]),
        "rooms": InMemoryAsyncCollection([(("code",), False), (("legacyId",), True)]),
        "chat_messages": InMemoryAsyncCollection([]),
        "room_memberships": InMemoryAsyncCollection(
            [(("roomCode", "username"), True), (("roomId", "userId"), True)]
        ),
        "email_verifications": InMemoryAsyncCollection([]),
        "otp_records": InMemoryAsyncCollection([]),
        "desktop_handoffs": InMemoryAsyncCollection([(("codeHash",), False)]),
        "admin_authorizations": InMemoryAsyncCollection([]),
        "permission_audit_logs": InMemoryAsyncCollection([]),
        "google_drive_connections": InMemoryAsyncCollection([(("userId",), False)]),
        "google_drive_file_cache": InMemoryAsyncCollection([(("fileId", "ownerUserId"), True)]),
        "playback_sessions": InMemoryAsyncCollection([(("sessionId",), False)]),
        "public_drive_collections": InMemoryAsyncCollection([(("normalizedFolderId",), False)]),
        "public_drive_items": InMemoryAsyncCollection([(("collectionId", "driveFileId"), True)]),
        "public_drive_reports": InMemoryAsyncCollection([]),
    }


@pytest.mark.asyncio
async def test_user_repository_serialization_utc_unique_and_password_redaction():
    db = make_mock_db()
    repo = UserRepository(db)

    created = await repo.create_user(
        username="alice",
        password_hash="$2b$12$fakehashplaceholdervalue1234567890",
        role="admin",
        legacy_id=42,
    )
    assert isinstance(created["_id"], ObjectId)
    assert created["createdAt"].tzinfo == timezone.utc
    assert created["role"] == "ROLE_ADMIN"

    # Serializer converts ObjectId -> str, datetime -> ISO UTC, and NEVER returns passwordHash
    serialized = repo.serialize_user(created)
    assert serialized is not None
    assert serialized["id"] == str(created["_id"])
    assert "passwordHash" not in serialized
    assert "password_hash" not in serialized
    assert datetime.fromisoformat(serialized["createdAt"]).tzinfo is not None

    # Duplicate username raises DuplicateResourceError
    with pytest.raises(DuplicateResourceError):
        await repo.create_user(username="alice", password_hash="$2b$12$otherhashvalue1234567890123")

    # Lookup by id, username, and legacyId works (via get_by_id_or_legacy too)
    assert (await repo.get_by_id(serialized["id"]))["_id"] == created["_id"]
    assert (await repo.get_by_legacy_id(42))["_id"] == created["_id"]
    assert (await repo.get_by_id_or_legacy(serialized["id"]))["_id"] == created["_id"]
    assert (await repo.get_by_id_or_legacy(42))["_id"] == created["_id"]
    assert (await repo.get_by_id_or_legacy("42"))["_id"] == created["_id"]
    assert await repo.get_by_id_or_legacy("bad-user-id") is None
    assert await repo.get_by_id_or_legacy(True) is None

    # Seed upsert is idempotent and does not overwrite existing passwordHash
    seeded = await repo.ensure_seed_user(username="alice", password_hash="should_not_overwrite")
    assert seeded["passwordHash"] == "$2b$12$fakehashplaceholdervalue1234567890"


@pytest.mark.asyncio
async def test_video_repository_crud_legacy_lookup_and_drive_updates():
    db = make_mock_db()
    repo = VideoRepository(db)

    v1 = await repo.create_video(
        title="Big Buck Bunny",
        source="upload",
        local_path="clip.mp4",
        file_size=1024,
        duration=120.5,
        legacy_id=7,
    )
    v2 = await repo.create_video(
        title="Drive Sample",
        source="drive",
        drive_file_id="1AbCdEf",
    )
    assert isinstance(v1["_id"], ObjectId)
    assert v1["uploadDate"].tzinfo == timezone.utc

    s1 = repo.serialize_video(v1)
    assert s1["id"] == str(v1["_id"])
    assert s1["size"] == 1024
    assert s1["fileName"] == "clip.mp4"
    assert datetime.fromisoformat(s1["uploadDate"]).tzinfo is not None

    # ID or legacyId resolution & update_download_url compatibility
    assert (await repo.get_by_id_or_legacy(str(v1["_id"])))["_id"] == v1["_id"]
    assert (await repo.get_by_id_or_legacy(7))["_id"] == v1["_id"]
    assert (await repo.get_by_id_or_legacy("7"))["_id"] == v1["_id"]
    assert await repo.get_by_id_or_legacy("invalid-id") is None
    assert await repo.get_by_id_or_legacy(False) is None

    upd_by_oid = await repo.update_download_url(str(v1["_id"]), "https://example.test/v1")
    assert upd_by_oid is not None and upd_by_oid["downloadUrl"] == "https://example.test/v1"
    upd_by_leg = await repo.update_download_url(7, "https://example.test/v1-legacy")
    assert upd_by_leg is not None and upd_by_leg["downloadUrl"] == "https://example.test/v1-legacy"
    upd_by_leg_str = await repo.update_download_url("7", "https://example.test/v1-legacy-str")
    assert upd_by_leg_str is not None and upd_by_leg_str["downloadUrl"] == "https://example.test/v1-legacy-str"
    with pytest.raises(InvalidIdentifierError):
        await repo.update_download_url("not-valid-video-id", "https://example.test/bad")

    # Case-insensitive title search
    results = await repo.list_videos(search="buck")
    assert [r["_id"] for r in results] == [v1["_id"]]

    # Drive metadata bulk update
    modified = await repo.update_drive_cache_metadata("1AbCdEf", file_size=5555, checksum="abc123")
    assert modified == 1
    refreshed = await repo.get_by_id(v2["_id"])
    assert refreshed["fileSize"] == 5555 and refreshed["checksum"] == "abc123"


@pytest.mark.asyncio
async def test_room_repository_embedded_playback_password_redaction_and_uniques():
    db = make_mock_db()
    user_repo = UserRepository(db)
    video_repo = VideoRepository(db)
    room_repo = RoomRepository(db)

    host = await user_repo.create_user(username="host1", password_hash="$2b$12$hosthash000000000000000")
    vid = await video_repo.create_video(title="Movie", source="upload", local_path="m.mp4")

    room = await room_repo.create_room(
        code="ROOM01",
        name="Protected Room",
        creator_id=host["_id"],
        creator_username=host["username"],
        creator_role=host["role"],
        is_password_protected=True,
        password_hash="$2b$12$secretroomhash00000000000",
    )
    assert isinstance(room["creatorId"], ObjectId)
    assert room["playbackState"]["playing"] is False
    assert room["playbackState"]["currentTime"] == 0.0
    assert room["playbackState"]["lastUpdatedAt"].tzinfo == timezone.utc

    # Duplicate room code raises DuplicateResourceError
    with pytest.raises(DuplicateResourceError):
        await room_repo.create_room(
            code="ROOM01",
            name="Dup Room",
            creator_id=host["_id"],
            creator_username=host["username"],
        )

    # Serializer exposes isPasswordProtected & ObjectId strings, NEVER passwordHash
    ser = room_repo.serialize_room(room, include_playback_state=True)
    assert ser is not None
    assert ser["id"] == str(room["_id"])
    assert ser["creator"]["id"] == str(host["_id"])
    assert ser["isPasswordProtected"] is True
    assert "passwordHash" not in ser
    assert ser["playbackState"]["lastUpdatedById"] == str(host["_id"])

    # PLAY sets playing=True; SEEK preserves playing=True; PAUSE sets playing=False
    await room_repo.update_playback_state("ROOM01", action_type="PLAY", current_time=12.5, updated_by_id=host["_id"])
    after_seek = await room_repo.update_playback_state(
        "ROOM01", action_type="SEEK", current_time=45.0, updated_by_id=host["_id"]
    )
    assert after_seek["playbackState"]["playing"] is True
    assert after_seek["playbackState"]["currentTime"] == 45.0

    # Selecting new video atomically sets currentVideoId and resets playbackState
    reset_room = await room_repo.set_current_video_and_reset_playback(
        "ROOM01", video_id=vid["_id"], updated_by_id=host["_id"]
    )
    assert reset_room["currentVideoId"] == vid["_id"]
    assert reset_room["playbackState"]["playing"] is False
    assert reset_room["playbackState"]["currentTime"] == 0.0
    assert room_repo.is_creator(reset_room, str(host["_id"])) is True


@pytest.mark.asyncio
async def test_membership_upsert_and_chat_chronological_history():
    db = make_mock_db()
    user_repo = UserRepository(db)
    room_repo = RoomRepository(db)
    mem_repo = RoomMembershipRepository(db)
    chat_repo = ChatMessageRepository(db)

    u1 = await user_repo.create_user(username="viewer1", password_hash="$2b$12$viewerhash0000000000000")
    room = await room_repo.create_room(
        code="CHAT99",
        name="Chat Room",
        creator_id=u1["_id"],
        creator_username=u1["username"],
    )

    # Repeated upserts stay single-document idempotent & preserve joinedAt
    m1 = await mem_repo.upsert_membership(
        room_id=room["_id"], room_code="CHAT99", user_id=u1["_id"], username="viewer1"
    )
    joined_at_initial = m1["joinedAt"]
    assert await mem_repo.is_active_member(room_code="CHAT99", username="viewer1") is True

    assert await mem_repo.deactivate_membership(room_code="CHAT99", username="viewer1") is True
    assert await mem_repo.is_active_member(room_code="CHAT99", username="viewer1") is False
    assert await mem_repo.get_active_usernames("CHAT99") == set()

    m2 = await mem_repo.upsert_membership(
        room_id=room["_id"], room_code="CHAT99", user_id=u1["_id"], username="viewer1"
    )
    assert m2["active"] is True
    assert m2["joinedAt"] == joined_at_initial
    assert len(db["room_memberships"].docs) == 1

    # Chat messages preserve chronological order and ObjectId serialization
    c1 = await chat_repo.create_message(
        room_id=room["_id"], room_code="CHAT99", sender="viewer1", content="First", sender_id=u1["_id"]
    )
    c2 = await chat_repo.create_message(
        room_id=room["_id"], room_code="CHAT99", sender="System", content="Notice", msg_type="JOIN"
    )
    history = await chat_repo.list_by_room_code("CHAT99")
    assert [h["_id"] for h in history] == [c1["_id"], c2["_id"]]
    ser_c1 = chat_repo.serialize_message(c1)
    assert ser_c1["id"] == str(c1["_id"])
    assert datetime.fromisoformat(ser_c1["timestamp"]).tzinfo is not None

    with pytest.raises(InvalidIdentifierError):
        parse_object_id("not-an-object-id")


@pytest.mark.asyncio
async def test_membership_upsert_race_retry_and_conflict_protection():
    db = make_mock_db()
    user_repo = UserRepository(db)
    room_repo = RoomRepository(db)
    mem_repo = RoomMembershipRepository(db)

    u1 = await user_repo.create_user(username="race_u1", password_hash="$2b$12$race1hash00000000000000")
    u2 = await user_repo.create_user(username="race_u2", password_hash="$2b$12$race2hash00000000000000")
    room = await room_repo.create_room(
        code="RACE01",
        name="Race Room",
        creator_id=u1["_id"],
        creator_username=u1["username"],
        legacy_id=501,
    )
    assert (await room_repo.get_by_id_or_legacy(501))["_id"] == room["_id"]
    assert (await room_repo.get_by_id_or_legacy(str(room["_id"])))["_id"] == room["_id"]
    assert await room_repo.get_by_id_or_legacy("bad-room-id") is None

    # Inject a single DuplicateKeyError on first find_one_and_update to simulate concurrent insert race
    real_coll = mem_repo.collection
    orig_find_and_upd = real_coll.find_one_and_update
    race_calls = 0

    async def racing_find_one_and_update(query, update, *, upsert=False, return_document=ReturnDocument.AFTER):
        nonlocal race_calls
        race_calls += 1
        if race_calls == 1:
            # Concurrent winner inserts matching row just before DuplicateKeyError fires
            await real_coll.insert_one({
                "roomId": room["_id"],
                "userId": u1["_id"],
                "roomCode": "RACE01",
                "username": "race_u1",
                "active": True,
                "joinedAt": datetime(2026, 1, 1, tzinfo=timezone.utc),
            })
            raise DuplicateKeyError("Simulated concurrent upsert race")
        return await orig_find_and_upd(query, update, upsert=upsert, return_document=return_document)

    real_coll.find_one_and_update = racing_find_one_and_update
    res_race = await mem_repo.upsert_membership(
        room_id=room["_id"], room_code="RACE01", user_id=u1["_id"], username="race_u1"
    )
    assert race_calls == 2
    assert res_race["userId"] == u1["_id"]
    assert res_race["joinedAt"] == datetime(2026, 1, 1, tzinfo=timezone.utc)
    real_coll.find_one_and_update = orig_find_and_upd

    # Same (roomCode, username) for DIFFERENT userId must raise DuplicateResourceError and NOT overwrite u1
    with pytest.raises(DuplicateResourceError):
        await mem_repo.upsert_membership(
            room_id=room["_id"], room_code="RACE01", user_id=u2["_id"], username="race_u1"
        )
    stored = await real_coll.find_one({"roomCode": "RACE01", "username": "race_u1"})
    assert stored["userId"] == u1["_id"]

    # Same (roomId, userId) under DIFFERENT username must hit unique (roomId, userId) -> DuplicateResourceError
    with pytest.raises(DuplicateResourceError):
        await mem_repo.upsert_membership(
            room_id=room["_id"], room_code="RACE01", user_id=u1["_id"], username="other_name"
        )


@pytest.mark.asyncio
async def test_optional_object_id_strict_validation():
    db = make_mock_db()
    user_repo = UserRepository(db)
    room_repo = RoomRepository(db)
    chat_repo = ChatMessageRepository(db)

    host = await user_repo.create_user(username="opt_host", password_hash="$2b$12$opthost0000000000000000")
    room = await room_repo.create_room(
        code="OPT001",
        name="Optional ID Room",
        creator_id=host["_id"],
        creator_username=host["username"],
        current_video_id=None,
    )
    assert room["currentVideoId"] is None

    # Invalid non-empty string on current_video_id raises InvalidIdentifierError
    for bad_val in ("", "malformed-id", "12345"):
        with pytest.raises(InvalidIdentifierError):
            await room_repo.create_room(
                code="OPTBAD",
                name="Bad",
                creator_id=host["_id"],
                creator_username=host["username"],
                current_video_id=bad_val,
            )
        with pytest.raises(InvalidIdentifierError):
            await room_repo.set_current_video_and_reset_playback("OPT001", video_id=None, updated_by_id=bad_val)
        with pytest.raises(InvalidIdentifierError):
            await room_repo.update_playback_state("OPT001", action_type="PLAY", current_time=1.0, updated_by_id=bad_val)
        with pytest.raises(InvalidIdentifierError):
            await chat_repo.create_message(
                room_id=room["_id"], room_code="OPT001", sender="System", content="hi", sender_id=bad_val
            )

    # Valid string ObjectId on optional fields converts properly
    msg = await chat_repo.create_message(
        room_id=room["_id"], room_code="OPT001", sender="opt_host", content="ok", sender_id=str(host["_id"])
    )
    assert msg["senderId"] == host["_id"]


@pytest.mark.asyncio
async def test_ensure_mongo_connected_cooldown_and_recovery(monkeypatch):
    import app.database as db_mod

    attempts = 0

    async def scripted_connect() -> bool:
        nonlocal attempts
        attempts += 1
        db_mod._mongo_last_attempt_ts = 100.0 if attempts == 1 else 200.0
        if attempts == 1:
            db_mod._mongo_connected = False
            db_mod._mongo_db = None
            return False
        db_mod._mongo_db = make_mock_db()
        db_mod._mongo_connected = True
        return True

    fake_clock = {"t": 100.0}
    monkeypatch.setattr(db_mod, "connect_to_mongo", scripted_connect)
    monkeypatch.setattr(db_mod, "get_mongo_settings", lambda: ("mongodb://example.invalid/syncstream", "syncstream"))
    monkeypatch.setattr(db_mod.time, "monotonic", lambda: fake_clock["t"])
    monkeypatch.setattr(db_mod, "_mongo_connected", False)
    monkeypatch.setattr(db_mod, "_mongo_db", None)
    monkeypatch.setattr(db_mod, "_mongo_last_attempt_ts", 0.0)
    monkeypatch.setattr(db_mod, "_mongo_lock_state", None)

    assert await db_mod.ensure_mongo_connected() is False
    assert attempts == 1

    # Within cooldown (< 5s): should NOT spam reconnect attempts
    fake_clock["t"] = 101.0
    assert await db_mod.ensure_mongo_connected() is False
    assert attempts == 1

    # After cooldown (>= 5s): recovers seamlessly
    fake_clock["t"] = 106.0
    assert await db_mod.ensure_mongo_connected() is True
    assert attempts == 2
    assert db_mod.is_mongo_connected() is True

    # Already connected fast-path does not trigger another connect
    assert await db_mod.ensure_mongo_connected() is True
    assert attempts == 2


@pytest.mark.asyncio
async def test_room_membership_upsert_has_no_mongo_operator_conflict():
    db = make_mock_db()
    # Confirm our mock enforces MongoDB WriteError(code=40) on $set / $setOnInsert overlap
    with pytest.raises(WriteError) as conflict_exc:
        await db["room_memberships"].find_one_and_update(
            {"roomCode": "CONFL1", "username": "u1"},
            {"$set": {"chatMuted": False}, "$setOnInsert": {"chatMuted": False}},
            upsert=True,
        )
    assert conflict_exc.value.code == 40

    user_repo = UserRepository(db)
    room_repo = RoomRepository(db)
    mem_repo = RoomMembershipRepository(db)

    creator = await user_repo.create_user(username="host_user", email="host@example.com")
    viewer = await user_repo.create_user(username="viewer_user", email="viewer@example.com")
    room = await room_repo.create_room(
        code="UPST01",
        name="Upsert Check",
        creator_id=creator["_id"],
        creator_username="host_user",
    )

    # 1. Creator initialization with room_role=ROOM_ADMIN and ensure_role=True
    creator_mem = await mem_repo.upsert_membership(
        room_id=room["_id"],
        room_code=room["code"],
        user_id=creator["_id"],
        username=creator["username"],
        room_role="ROOM_ADMIN",
        ensure_role=True,
    )
    assert creator_mem is not None
    assert creator_mem["roomRole"] == "ROOM_ADMIN"
    assert creator_mem["permissionLevel"] == "FULL_ACCESS"
    assert creator_mem["canManageParticipants"] is True
    assert creator_mem["chatMuted"] is False

    # 2. Viewer join (ensure_role=False) + mute preservation + upgrade to ROOM_ADMIN (ensure_role=True)
    viewer_mem = await mem_repo.upsert_membership(
        room_id=room["_id"],
        room_code=room["code"],
        user_id=viewer["_id"],
        username=viewer["username"],
        room_role="ROOM_VIEWER",
        ensure_role=False,
    )
    assert viewer_mem["roomRole"] == "ROOM_VIEWER"
    assert viewer_mem["chatMuted"] is False

    await mem_repo.set_chat_muted(
        room_code=room["code"],
        target_username=viewer["username"],
        muted=True,
        moderated_by=creator["username"],
    )
    rejoined_viewer = await mem_repo.upsert_membership(
        room_id=room["_id"],
        room_code=room["code"],
        user_id=viewer["_id"],
        username=viewer["username"],
        room_role="ROOM_VIEWER",
        ensure_role=False,
    )
    assert rejoined_viewer["chatMuted"] is True

    promoted = await mem_repo.upsert_membership(
        room_id=room["_id"],
        room_code=room["code"],
        user_id=viewer["_id"],
        username=viewer["username"],
        room_role="ROOM_ADMIN",
        ensure_role=True,
    )
    assert promoted["roomRole"] == "ROOM_ADMIN"
    assert promoted["canManageParticipants"] is True
    assert promoted["chatMuted"] is False

    # 3. ensure_role=True with ROOM_VIEWER on fresh insert sets chatMuted=False cleanly
    other = await user_repo.create_user(username="viewer_two", email="v2@example.com")
    viewer_two_mem = await mem_repo.upsert_membership(
        room_id=room["_id"],
        room_code=room["code"],
        user_id=other["_id"],
        username=other["username"],
        room_role="ROOM_VIEWER",
        ensure_role=True,
    )
    assert viewer_two_mem["roomRole"] == "ROOM_VIEWER"
    assert viewer_two_mem["chatMuted"] is False
