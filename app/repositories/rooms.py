"""Async MongoDB repository for 'rooms' (with embedded 1:1 playbackState)."""

from __future__ import annotations

from typing import Any

from bson import ObjectId
from pymongo import DESCENDING, ReturnDocument
from pymongo.errors import DuplicateKeyError

from .base import (
    DuplicateResourceError,
    format_iso_utc,
    parse_object_id,
    parse_optional_object_id,
    resolve_id_or_legacy_filter,
    serialize_id,
    try_parse_object_id,
    utc_now,
)
from .videos import VideoRepository


class RoomRepository:
    """Data-access layer for rooms and embedded playbackState in MongoDB."""

    COLLECTION = "rooms"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db[self.COLLECTION]

    @staticmethod
    def serialize_playback_state(
        playback_state: dict[str, Any] | None,
        *,
        room_code: str = "",
    ) -> dict[str, Any]:
        if playback_state is None:
            return {
                "roomCode": room_code,
                "playing": False,
                "isPlaying": False,
                "currentTime": 0.0,
                "currentPosition": 0.0,
                "playbackRate": 1.0,
                "playbackRevision": 0,
                "operationId": None,
                "scheduledStartAt": None,
                "mediaId": None,
                "lastUpdatedById": None,
                "lastUpdatedAt": None,
            }
        pos = float(playback_state.get("currentTime") or 0.0)
        is_playing = bool(playback_state.get("playing", False))
        return {
            "roomCode": room_code,
            "playing": is_playing,
            "isPlaying": is_playing,
            "currentTime": pos,
            "currentPosition": pos,
            "playbackRate": float(playback_state.get("playbackRate") or 1.0),
            "playbackRevision": int(playback_state.get("playbackRevision") or 0),
            "operationId": playback_state.get("operationId"),
            "scheduledStartAt": playback_state.get("scheduledStartAt"),
            "mediaId": serialize_id(playback_state.get("mediaId")) if playback_state.get("mediaId") is not None else None,
            "lastUpdatedById": serialize_id(playback_state.get("lastUpdatedById")),
            "lastUpdatedAt": format_iso_utc(playback_state.get("lastUpdatedAt")),
        }

    @classmethod
    def serialize_room(
        cls,
        doc: dict[str, Any] | None,
        *,
        current_video_doc: dict[str, Any] | None = None,
        current_video_payload: dict[str, Any] | None = None,
        creator_doc: dict[str, Any] | None = None,
        include_playback_state: bool = False,
    ) -> dict[str, Any] | None:
        """Serialize a room document cleanly without ever exposing passwordHash."""
        if doc is None:
            return None

        creator_snapshot = doc.get("creator") or {}
        if creator_doc is not None:
            creator_username = creator_doc.get("username")
        else:
            creator_username = creator_snapshot.get("username")

        resolved_video = (
            current_video_payload
            if current_video_payload is not None
            else VideoRepository.serialize_video(current_video_doc)
        )

        payload: dict[str, Any] = {
            "id": serialize_id(doc.get("_id")),
            "name": doc["name"],
            "code": doc["code"],
            "currentVideo": resolved_video,
            "creator": {
                "id": serialize_id(doc.get("creatorId")),
                "username": creator_username,
                "role": "ROOM_ADMIN",
            },
            "isPasswordProtected": bool(doc.get("isPasswordProtected", False)),
            "chatLocked": bool(doc.get("chatLocked", False)),
            "active": bool(doc.get("active", True)),
            "createdAt": format_iso_utc(doc.get("createdAt")),
        }
        if include_playback_state:
            payload["playbackState"] = cls.serialize_playback_state(
                doc.get("playbackState"),
                room_code=doc["code"],
            )
        return payload

    async def get_by_id(self, room_id: str | ObjectId) -> dict[str, Any] | None:
        oid = try_parse_object_id(room_id)
        if oid is None:
            return None
        return await self.collection.find_one({"_id": oid})

    async def get_by_code(self, code: str) -> dict[str, Any] | None:
        return await self.collection.find_one({"code": code})

    async def get_by_legacy_id(self, legacy_id: int) -> dict[str, Any] | None:
        return await self.collection.find_one({"legacyId": int(legacy_id)})

    async def get_by_id_or_legacy(self, room_ref: str | int | ObjectId) -> dict[str, Any] | None:
        """Resolve a room by ObjectId or numeric legacyId without ambiguous fallback."""
        query = resolve_id_or_legacy_filter(room_ref)
        if query is None:
            return None
        return await self.collection.find_one(query)

    async def code_exists(self, code: str) -> bool:
        return (await self.collection.find_one({"code": code}, projection={"_id": 1})) is not None

    async def list_rooms(self, *, active_only: bool = False, limit: int = 0) -> list[dict[str, Any]]:
        query: dict[str, Any] = {"active": True} if active_only else {}
        cursor = self.collection.find(query).sort([("createdAt", DESCENDING), ("_id", DESCENDING)])
        if limit > 0:
            cursor = cursor.limit(int(limit))
        return [doc async for doc in cursor]

    async def create_room(
        self,
        *,
        code: str,
        name: str,
        creator_id: str | ObjectId,
        creator_username: str,
        creator_role: str = "ROLE_VIEWER",
        current_video_id: str | ObjectId | None = None,
        current_video_legacy_id: int | None = None,
        is_password_protected: bool = False,
        password_hash: str | None = None,
        active: bool = True,
        legacy_id: int | None = None,
    ) -> dict[str, Any]:
        creator_oid = parse_object_id(creator_id)
        if current_video_id is not None and current_video_legacy_id is not None:
            raise ValueError("Specify either current_video_id or current_video_legacy_id, not both.")
        if current_video_legacy_id is not None:
            if isinstance(current_video_legacy_id, bool) or not isinstance(current_video_legacy_id, int):
                raise ValueError("current_video_legacy_id must be an integer.")
            video_oid = None
            legacy_video_val: int | None = int(current_video_legacy_id)
        else:
            video_oid = parse_optional_object_id(current_video_id, "current_video_id")
            legacy_video_val = None
        now = utc_now()

        doc: dict[str, Any] = {
            "code": code,
            "name": name,
            "creatorId": creator_oid,
            "creator": {
                "username": creator_username,
                "role": creator_role or "ROLE_VIEWER",
            },
            "currentVideoId": video_oid,
            "currentVideoLegacyId": legacy_video_val,
            "isPasswordProtected": bool(is_password_protected),
            "passwordHash": password_hash if is_password_protected else None,
            "chatLocked": False,
            "active": bool(active),
            "createdAt": now,
            "playbackState": {
                "playing": False,
                "currentTime": 0.0,
                "playbackRate": 1.0,
                "playbackRevision": 0,
                "operationId": None,
                "scheduledStartAt": None,
                "mediaId": serialize_id(video_oid) if video_oid is not None else (str(legacy_video_val) if legacy_video_val is not None else None),
                "lastUpdatedById": creator_oid,
                "lastUpdatedAt": now,
            },
        }
        if legacy_id is not None:
            doc["legacyId"] = int(legacy_id)

        try:
            result = await self.collection.insert_one(doc)
        except DuplicateKeyError as exc:
            raise DuplicateResourceError(f"Room code '{code}' already exists.") from exc

        doc["_id"] = result.inserted_id
        return doc

    async def delete_by_id(self, room_id: str | ObjectId) -> dict[str, Any] | None:
        """Delete a single room strictly by ObjectId (used for compensating rollback)."""
        oid = parse_object_id(room_id)
        return await self.collection.find_one_and_delete({"_id": oid})

    async def delete_by_code(self, code: str) -> dict[str, Any] | None:
        """Permanently remove a room session by its public code."""
        return await self.collection.find_one_and_delete({"code": code})

    async def set_active(self, code: str, active: bool) -> dict[str, Any] | None:
        return await self.collection.find_one_and_update(
            {"code": code},
            {"$set": {"active": bool(active)}},
            return_document=ReturnDocument.AFTER,
        )

    async def update_password(
        self,
        code: str,
        *,
        is_password_protected: bool,
        password_hash: str | None,
    ) -> dict[str, Any] | None:
        """Set, reset, or remove room password protection without touching unrelated fields."""
        protected = bool(is_password_protected)
        return await self.collection.find_one_and_update(
            {"code": code},
            {
                "$set": {
                    "isPasswordProtected": protected,
                    "passwordHash": password_hash if protected else None,
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def update_room_settings(
        self,
        code: str,
        *,
        name: str | None = None,
        chat_locked: bool | None = None,
    ) -> dict[str, Any] | None:
        """Update room-level settings (display name, chat lock) without altering ownership."""
        updates: dict[str, Any] = {}
        if name is not None:
            clean_name = name.strip()
            if not clean_name:
                raise ValueError("Room name cannot be empty.")
            updates["name"] = clean_name[:120]
        if chat_locked is not None:
            updates["chatLocked"] = bool(chat_locked)
        if not updates:
            return await self.get_by_code(code)
        updates["updatedAt"] = utc_now()
        return await self.collection.find_one_and_update(
            {"code": code},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )

    async def set_current_video_and_reset_playback(
        self,
        code: str,
        *,
        video_id: str | ObjectId | None = None,
        legacy_video_id: int | None = None,
        updated_by_id: str | ObjectId | None = None,
    ) -> dict[str, Any] | None:
        """Atomically select either a MongoDB or SQLite legacy video and reset embedded playbackState."""
        if video_id is not None and legacy_video_id is not None:
            raise ValueError("Specify either video_id or legacy_video_id, not both.")
        if legacy_video_id is not None:
            if isinstance(legacy_video_id, bool) or not isinstance(legacy_video_id, int):
                raise ValueError("legacy_video_id must be an integer.")
            vid_oid = None
            legacy_video_val: int | None = int(legacy_video_id)
        else:
            vid_oid = parse_optional_object_id(video_id, "video_id")
            legacy_video_val = None
        user_oid = parse_optional_object_id(updated_by_id, "updated_by_id")
        now = utc_now()

        return await self.collection.find_one_and_update(
            {"code": code},
            {
                "$set": {
                    "currentVideoId": vid_oid,
                    "currentVideoLegacyId": legacy_video_val,
                    "currentPublicLibraryItemId": None,
                    "playbackState.playing": False,
                    "playbackState.currentTime": 0.0,
                    "playbackState.playbackRate": 1.0,
                    "playbackState.operationId": None,
                    "playbackState.scheduledStartAt": None,
                    "playbackState.mediaId": (
                        serialize_id(vid_oid)
                        if vid_oid is not None
                        else (str(legacy_video_val) if legacy_video_val is not None else None)
                    ),
                    "playbackState.lastUpdatedById": user_oid,
                    "playbackState.lastUpdatedAt": now,
                },
                "$inc": {"playbackState.playbackRevision": 1},
            },
            return_document=ReturnDocument.AFTER,
        )

    async def set_current_public_library_item_and_reset_playback(
        self,
        code: str,
        *,
        public_item_id: str | ObjectId,
        updated_by_id: str | ObjectId | None = None,
    ) -> dict[str, Any] | None:
        """Select a sanitized Public Drive Library video item for Watch Together playback."""
        item_oid = parse_object_id(public_item_id)
        user_oid = parse_optional_object_id(updated_by_id, "updated_by_id")
        now = utc_now()
        return await self.collection.find_one_and_update(
            {"code": code},
            {
                "$set": {
                    "currentVideoId": None,
                    "currentVideoLegacyId": None,
                    "currentPublicLibraryItemId": item_oid,
                    "playbackState.playing": False,
                    "playbackState.currentTime": 0.0,
                    "playbackState.playbackRate": 1.0,
                    "playbackState.operationId": None,
                    "playbackState.scheduledStartAt": None,
                    "playbackState.mediaId": serialize_id(item_oid),
                    "playbackState.lastUpdatedById": user_oid,
                    "playbackState.lastUpdatedAt": now,
                },
                "$inc": {"playbackState.playbackRevision": 1},
            },
            return_document=ReturnDocument.AFTER,
        )

    async def update_playback_state(
        self,
        code: str,
        *,
        action_type: str,
        current_time: float,
        updated_by_id: str | ObjectId | None,
        playback_rate: float | None = None,
        operation_id: str | None = None,
        scheduled_start_at: int | None = None,
        force_playing: bool | None = None,
        media_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Atomically update embedded playbackState preserving existing playing flag on SEEK/BUFFERING."""
        user_oid = parse_optional_object_id(updated_by_id, "updated_by_id")
        update_fields: dict[str, Any] = {
            "playbackState.currentTime": max(0.0, float(current_time)),
            "playbackState.lastUpdatedById": user_oid,
            "playbackState.lastUpdatedAt": utc_now(),
        }
        if playback_rate is not None:
            update_fields["playbackState.playbackRate"] = max(0.25, min(4.0, float(playback_rate)))
        if operation_id is not None:
            update_fields["playbackState.operationId"] = str(operation_id)[:80]
        if scheduled_start_at is not None:
            update_fields["playbackState.scheduledStartAt"] = int(scheduled_start_at)
        elif action_type in {"PLAY", "PAUSE", "SEEK", "VIDEO_ENDED"}:
            update_fields["playbackState.scheduledStartAt"] = None
        if media_id is not None:
            update_fields["playbackState.mediaId"] = str(media_id)[:120]

        if force_playing is not None:
            update_fields["playbackState.playing"] = bool(force_playing)
        elif action_type in {"PLAY", "SEEK_RESUME"}:
            update_fields["playbackState.playing"] = True
        elif action_type in {"PAUSE", "VIDEO_ENDED", "CHANGE_VIDEO", "VIDEO_SELECTED"}:
            update_fields["playbackState.playing"] = False

        return await self.collection.find_one_and_update(
            {"code": code},
            {
                "$set": update_fields,
                "$inc": {"playbackState.playbackRevision": 1},
            },
            return_document=ReturnDocument.AFTER,
        )

    @staticmethod
    def is_creator(room_doc: dict[str, Any] | None, user_id: str | ObjectId) -> bool:
        if not room_doc:
            return False
        user_oid = try_parse_object_id(user_id)
        if user_oid is None:
            return False
        return room_doc.get("creatorId") == user_oid
