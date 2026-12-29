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
from app.services.youtube_sync_service import compute_live_youtube_snapshot
import time as _time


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
    def serialize_external_website(cls, ext: dict[str, Any] | None) -> dict[str, Any] | None:
        if not isinstance(ext, dict) or not ext.get("url"):
            return None
        return {
            "url": ext.get("url"),
            "embedUrl": ext.get("embedUrl") or ext.get("url"),
            "openExternallyUrl": ext.get("openExternallyUrl") or ext.get("url"),
            "domain": ext.get("domain") or "",
            "provider": ext.get("provider") or "custom",
            "providerLabel": ext.get("providerLabel") or "External Website",
            "title": ext.get("title") or ext.get("providerLabel") or ext.get("domain") or "Shared Website",
            "syncMode": ext.get("syncMode") or "embed_only",
            "supportsPlaybackSync": bool(ext.get("supportsPlaybackSync", False)),
            "embedOrigin": ext.get("embedOrigin") or "",
            "embeddableStatus": ext.get("embeddableStatus") or "unknown",
            "blockReason": ext.get("blockReason"),
            "updatedBy": ext.get("updatedBy"),
            "updatedAt": format_iso_utc(ext.get("updatedAt")),
            "revision": int(ext.get("revision") or 1),
            "playing": bool(ext.get("playing", False)),
            "currentTime": float(ext.get("currentTime") or 0.0),
            "updatedAtMs": int(ext.get("updatedAtMs") or 0),
        }

    @classmethod
    def serialize_netmirror(cls, nm: dict[str, Any] | None) -> dict[str, Any] | None:
        if not isinstance(nm, dict) or not nm.get("url"):
            return None
        return {
            "url": nm.get("url"),
            "domain": nm.get("domain") or "netmirror.gold",
            "status": nm.get("status") or "unavailable",
            "reachable": bool(nm.get("reachable", False)),
            "embeddable": bool(nm.get("embeddable", False)),
            "dnsResolved": bool(nm.get("dnsResolved", False)),
            "httpsReachable": bool(nm.get("httpsReachable", False)),
            "httpStatus": nm.get("httpStatus"),
            "officialEmbeddingPermitted": bool(nm.get("officialEmbeddingPermitted", False)),
            "reason": nm.get("reason") or "",
            "blockReason": nm.get("blockReason"),
            "updatedBy": nm.get("updatedBy"),
            "updatedAt": format_iso_utc(nm.get("updatedAt")),
            "checkedAtMs": int(nm.get("checkedAtMs") or 0),
            "revision": int(nm.get("revision") or 1),
        }

    @classmethod
    def serialize_youtube_sync(
        cls,
        yt: dict[str, Any] | None,
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        live = compute_live_youtube_snapshot(yt, now_ms=now_ms)
        if live is None:
            return None
        return {
            "videoId": live.get("videoId"),
            "playlistId": live.get("playlistId"),
            "canonicalUrl": live.get("canonicalUrl") or "",
            "embedUrl": live.get("embedUrl") or "",
            "embedOrigin": live.get("embedOrigin") or "https://www.youtube-nocookie.com",
            "title": live.get("title") or "YouTube Video",
            "playing": bool(live.get("playing", False)),
            "currentTime": float(live.get("currentTime") or 0.0),
            "playbackRate": float(live.get("playbackRate") or 1.0),
            "duration": float(live.get("duration") or 0.0),
            "updatedBy": live.get("updatedBy"),
            "updatedAt": format_iso_utc(live.get("updatedAt")),
            "updatedAtMs": int(live.get("updatedAtMs") or 0),
            "serverTimestamp": int(live.get("serverTimestamp") or 0),
            "revision": int(live.get("revision") or 1),
            "syncSeq": int(live.get("syncSeq") or 1),
            "operationId": live.get("operationId"),
            "scheduledStartAt": live.get("scheduledStartAt"),
        }

    @classmethod
    def serialize_online_movie_sync(
        cls,
        ms: dict[str, Any] | None,
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        """Serialize room Online Movies selection & synchronized state with live timestamp projection."""
        if not isinstance(ms, dict) or not ms.get("tmdbId"):
            return None
        ts_ms = int(_time.time() * 1000) if now_ms is None else int(now_ms)
        base_time = max(0.0, float(ms.get("currentTime") or 0.0))
        playing = bool(ms.get("playing", False))
        sync_supported = bool(ms.get("syncSupported", False))
        rate = float(ms.get("playbackRate") or 1.0)
        if rate <= 0:
            rate = 1.0
        duration = max(0.0, float(ms.get("duration") or 0.0))
        ref_ms = int(ms.get("updatedAtMs") or 0)

        live_time = base_time
        if playing and sync_supported and ref_ms > 0:
            elapsed_s = max(0.0, min(43200.0, (ts_ms - ref_ms) / 1000.0))
            live_time = base_time + (elapsed_s * rate)
        if duration > 0.0:
            live_time = min(duration, live_time)

        return {
            "tmdbId": int(ms["tmdbId"]),
            "mediaType": ms.get("mediaType") or "movie",
            "title": ms.get("title") or "Selected Title",
            "posterPath": ms.get("posterPath"),
            "backdropPath": ms.get("backdropPath"),
            "seasonNumber": ms.get("seasonNumber"),
            "episodeNumber": ms.get("episodeNumber"),
            "episodeTitle": ms.get("episodeTitle"),
            "providerId": ms.get("providerId") or "",
            "providerLabel": ms.get("providerLabel") or "",
            "sourceKind": ms.get("sourceKind") or "unavailable",
            "playbackTransport": ms.get("playbackTransport") or "none",
            "syncSupported": sync_supported,
            "supportsControlSdk": bool(ms.get("supportsControlSdk", False)),
            "fullTitlePlayback": bool(ms.get("fullTitlePlayback", False)),
            "mediaUrl": ms.get("mediaUrl"),
            "fallbackUrls": ms.get("fallbackUrls") or [],
            "availableLanguages": ms.get("availableLanguages") or [],
            "selectedLanguage": ms.get("selectedLanguage"),
            "dubs": ms.get("dubs") or [],
            "youtubeVideoId": ms.get("youtubeVideoId"),
            "embedOrigin": ms.get("embedOrigin"),
            "attribution": ms.get("attribution"),
            "playing": playing,
            "currentTime": round(max(0.0, live_time), 3),
            "playbackRate": rate,
            "duration": duration,
            "updatedBy": ms.get("updatedBy"),
            "updatedAt": format_iso_utc(ms.get("updatedAt")),
            "updatedAtMs": ts_ms if (playing and sync_supported and ref_ms > 0) else ref_ms,
            "serverTimestamp": ts_ms,
            "revision": int(ms.get("revision") or 1),
            "syncSeq": int(ms.get("syncSeq") or 1),
            "operationId": ms.get("operationId"),
        }

    @classmethod
    def serialize_netmirror_sync(
        cls,
        nm_sync: dict[str, Any] | None,
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        """Serialize Server 2 (NetMirror) live room URL & synchronized playback state."""
        if not isinstance(nm_sync, dict) or not nm_sync.get("url"):
            return None
        ts_ms = int(_time.time() * 1000) if now_ms is None else int(now_ms)
        base_time = max(0.0, float(nm_sync.get("currentTime") or 0.0))
        playing = bool(nm_sync.get("playing", False))
        has_video_control = bool(nm_sync.get("hasVideoControl", True))
        rate = float(nm_sync.get("playbackRate") or 1.0)
        if rate <= 0:
            rate = 1.0
        duration = max(0.0, float(nm_sync.get("duration") or 0.0))
        ref_ms = int(nm_sync.get("updatedAtMs") or 0)

        live_time = base_time
        if playing and has_video_control and ref_ms > 0:
            elapsed_s = max(0.0, min(43200.0, (ts_ms - ref_ms) / 1000.0))
            live_time = base_time + (elapsed_s * rate)
        if duration > 0.0:
            live_time = min(duration, live_time)

        return {
            "url": str(nm_sync["url"]),
            "title": str(nm_sync.get("title") or "NetMirror"),
            "playing": playing,
            "currentTime": round(max(0.0, live_time), 3),
            "playbackRate": rate,
            "duration": duration,
            "hasVideoControl": has_video_control,
            "updatedBy": nm_sync.get("updatedBy"),
            "updatedAt": format_iso_utc(nm_sync.get("updatedAt")),
            "updatedAtMs": ts_ms if (playing and has_video_control and ref_ms > 0) else ref_ms,
            "serverTimestamp": ts_ms,
            "revision": int(nm_sync.get("revision") or 1),
            "syncSeq": int(nm_sync.get("syncSeq") or 1),
            "operationId": nm_sync.get("operationId"),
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
            "externalWebsite": cls.serialize_external_website(doc.get("externalWebsite")),
            "netmirror": cls.serialize_netmirror(doc.get("netmirror")),
            "netmirrorSync": cls.serialize_netmirror_sync(doc.get("netmirrorSync")),
            "youtubeSync": cls.serialize_youtube_sync(doc.get("youtubeSync")),
            "onlineMovieSync": cls.serialize_online_movie_sync(doc.get("onlineMovieSync")),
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

    async def set_external_website(
        self,
        code: str,
        state: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Persist or clear the room's shared external website URL and metadata."""
        now = utc_now()
        if state is None:
            return await self.collection.find_one_and_update(
                {"code": code},
                {"$set": {"externalWebsite": None, "updatedAt": now}},
                return_document=ReturnDocument.AFTER,
            )

        existing = await self.get_by_code(code)
        if existing is None:
            return None
        prev_ext = existing.get("externalWebsite") or {}
        next_revision = max(1, int(prev_ext.get("revision") or 0) + 1)
        stored_state = {
            **state,
            "updatedAt": now,
            "revision": next_revision,
        }
        return await self.collection.find_one_and_update(
            {"code": code},
            {"$set": {"externalWebsite": stored_state, "updatedAt": now}},
            return_document=ReturnDocument.AFTER,
        )

    async def update_external_website_playback(
        self,
        code: str,
        *,
        playing: bool,
        current_time: float,
        updated_by: str,
        updated_at_ms: int,
        expected_revision: int | None = None,
    ) -> dict[str, Any] | None:
        """Update playback state for an official external SDK provider without disturbing room video state."""
        query: dict[str, Any] = {
            "code": code,
            "externalWebsite.url": {"$type": "string"},
        }
        if expected_revision is not None:
            query["externalWebsite.revision"] = int(expected_revision)
        return await self.collection.find_one_and_update(
            query,
            {
                "$set": {
                    "externalWebsite.playing": bool(playing),
                    "externalWebsite.currentTime": max(0.0, float(current_time)),
                    "externalWebsite.updatedBy": updated_by,
                    "externalWebsite.updatedAtMs": int(updated_at_ms),
                    "updatedAt": utc_now(),
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def set_netmirror(
        self,
        code: str,
        state: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Persist or clear the room's synchronized NetMirror availability and URL state."""
        now = utc_now()
        if state is None:
            return await self.collection.find_one_and_update(
                {"code": code},
                {"$set": {"netmirror": None, "updatedAt": now}},
                return_document=ReturnDocument.AFTER,
            )

        existing = await self.get_by_code(code)
        if existing is None:
            return None
        prev_nm = existing.get("netmirror") or {}
        next_revision = max(1, int(prev_nm.get("revision") or 0) + 1)
        stored_state = {
            **state,
            "updatedAt": now,
            "revision": next_revision,
        }
        return await self.collection.find_one_and_update(
            {"code": code},
            {"$set": {"netmirror": stored_state, "updatedAt": now}},
            return_document=ReturnDocument.AFTER,
        )

    async def set_youtube_sync(
        self,
        code: str,
        state: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Persist or clear the room's synchronized official YouTube IFrame state."""
        now = utc_now()
        if state is None:
            return await self.collection.find_one_and_update(
                {"code": code},
                {"$set": {"youtubeSync": None, "updatedAt": now}},
                return_document=ReturnDocument.AFTER,
            )

        existing = await self.get_by_code(code)
        if existing is None:
            return None
        prev_yt = existing.get("youtubeSync") or {}
        next_revision = max(1, int(prev_yt.get("revision") or 0) + 1)
        next_seq = max(1, int(prev_yt.get("syncSeq") or 0) + 1)
        stored_state = {
            **state,
            "updatedAt": now,
            "revision": next_revision,
            "syncSeq": next_seq,
        }
        return await self.collection.find_one_and_update(
            {"code": code},
            {"$set": {"youtubeSync": stored_state, "updatedAt": now}},
            return_document=ReturnDocument.AFTER,
        )

    async def update_youtube_playback(
        self,
        code: str,
        *,
        playing: bool,
        current_time: float,
        playback_rate: float = 1.0,
        duration: float | None = None,
        updated_by: str,
        updated_at_ms: int,
        operation_id: str | None = None,
        scheduled_start_at: int | None = None,
        expected_revision: int | None = None,
    ) -> dict[str, Any] | None:
        """Atomically update official YouTube IFrame playback state with monotonic syncSeq."""
        now = utc_now()
        query: dict[str, Any] = {
            "code": code,
            "youtubeSync.canonicalUrl": {"$type": "string"},
        }
        if expected_revision is not None:
            query["youtubeSync.revision"] = int(expected_revision)

        set_fields: dict[str, Any] = {
            "youtubeSync.playing": bool(playing),
            "youtubeSync.currentTime": max(0.0, float(current_time)),
            "youtubeSync.playbackRate": max(0.25, min(2.0, float(playback_rate or 1.0))),
            "youtubeSync.updatedBy": updated_by,
            "youtubeSync.updatedAt": now,
            "youtubeSync.updatedAtMs": int(updated_at_ms),
            "youtubeSync.operationId": operation_id,
            "youtubeSync.scheduledStartAt": scheduled_start_at,
            "updatedAt": now,
        }
        if duration is not None and duration > 0:
            set_fields["youtubeSync.duration"] = float(duration)

        return await self.collection.find_one_and_update(
            query,
            {
                "$set": set_fields,
                "$inc": {"youtubeSync.syncSeq": 1},
            },
            return_document=ReturnDocument.AFTER,
        )

    async def set_online_movie_sync(
        self,
        code: str,
        state: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Persist or clear the room's selected Online Movie/Episode and sync state."""
        now = utc_now()
        if state is None:
            return await self.collection.find_one_and_update(
                {"code": code},
                {"$set": {"onlineMovieSync": None, "updatedAt": now}},
                return_document=ReturnDocument.AFTER,
            )

        existing = await self.get_by_code(code)
        if existing is None:
            return None
        prev_ms = existing.get("onlineMovieSync") or {}
        next_revision = max(1, int(prev_ms.get("revision") or 0) + 1)
        next_seq = max(1, int(prev_ms.get("syncSeq") or 0) + 1)
        stored_state = {
            **state,
            "updatedAt": now,
            "revision": next_revision,
            "syncSeq": next_seq,
        }
        return await self.collection.find_one_and_update(
            {"code": code},
            {"$set": {"onlineMovieSync": stored_state, "updatedAt": now}},
            return_document=ReturnDocument.AFTER,
        )

    async def update_online_movie_playback(
        self,
        code: str,
        *,
        playing: bool,
        current_time: float,
        playback_rate: float = 1.0,
        duration: float | None = None,
        updated_by: str,
        updated_at_ms: int,
        operation_id: str | None = None,
        expected_revision: int | None = None,
    ) -> dict[str, Any] | None:
        """Atomically update Online Movies playback state with monotonic syncSeq."""
        now = utc_now()
        query: dict[str, Any] = {
            "code": code,
            "onlineMovieSync.tmdbId": {"$type": "number"},
        }
        if expected_revision is not None:
            query["onlineMovieSync.revision"] = int(expected_revision)

        set_fields: dict[str, Any] = {
            "onlineMovieSync.playing": bool(playing),
            "onlineMovieSync.currentTime": max(0.0, float(current_time)),
            "onlineMovieSync.playbackRate": max(0.25, min(2.0, float(playback_rate or 1.0))),
            "onlineMovieSync.updatedBy": updated_by,
            "onlineMovieSync.updatedAt": now,
            "onlineMovieSync.updatedAtMs": int(updated_at_ms),
            "onlineMovieSync.operationId": operation_id,
            "updatedAt": now,
        }
        if duration is not None and duration > 0:
            set_fields["onlineMovieSync.duration"] = float(duration)

        return await self.collection.find_one_and_update(
            query,
            {
                "$set": set_fields,
                "$inc": {"onlineMovieSync.syncSeq": 1},
            },
            return_document=ReturnDocument.AFTER,
        )

    async def set_netmirror_sync(
        self,
        code: str,
        state: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Persist or clear the room's Server 2 (NetMirror) live URL & playback sync state."""
        now = utc_now()
        if state is None:
            return await self.collection.find_one_and_update(
                {"code": code},
                {"$set": {"netmirrorSync": None, "updatedAt": now}},
                return_document=ReturnDocument.AFTER,
            )

        existing = await self.get_by_code(code)
        if existing is None:
            return None
        prev_nm = existing.get("netmirrorSync") or {}
        next_revision = max(1, int(prev_nm.get("revision") or 0) + 1)
        next_seq = max(1, int(prev_nm.get("syncSeq") or 0) + 1)
        stored_state = {
            **state,
            "updatedAt": now,
            "revision": next_revision,
            "syncSeq": next_seq,
        }
        return await self.collection.find_one_and_update(
            {"code": code},
            {"$set": {"netmirrorSync": stored_state, "updatedAt": now}},
            return_document=ReturnDocument.AFTER,
        )

    async def update_netmirror_playback(
        self,
        code: str,
        *,
        playing: bool,
        current_time: float,
        playback_rate: float = 1.0,
        duration: float | None = None,
        has_video_control: bool | None = None,
        updated_by: str,
        updated_at_ms: int,
        operation_id: str | None = None,
        expected_revision: int | None = None,
    ) -> dict[str, Any] | None:
        """Atomically update Server 2 (NetMirror) playback timestamp/state with monotonic syncSeq."""
        now = utc_now()
        query: dict[str, Any] = {
            "code": code,
            "netmirrorSync.url": {"$type": "string"},
        }
        if expected_revision is not None:
            query["netmirrorSync.revision"] = int(expected_revision)

        set_fields: dict[str, Any] = {
            "netmirrorSync.playing": bool(playing),
            "netmirrorSync.currentTime": max(0.0, float(current_time)),
            "netmirrorSync.playbackRate": max(0.25, min(2.0, float(playback_rate or 1.0))),
            "netmirrorSync.updatedBy": updated_by,
            "netmirrorSync.updatedAt": now,
            "netmirrorSync.updatedAtMs": int(updated_at_ms),
            "netmirrorSync.operationId": operation_id,
            "updatedAt": now,
        }
        if has_video_control is not None:
            set_fields["netmirrorSync.hasVideoControl"] = bool(has_video_control)
        if duration is not None and duration > 0:
            set_fields["netmirrorSync.duration"] = float(duration)

        return await self.collection.find_one_and_update(
            query,
            {
                "$set": set_fields,
                "$inc": {"netmirrorSync.syncSeq": 1},
            },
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
