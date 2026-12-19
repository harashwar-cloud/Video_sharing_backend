"""Async MongoDB repository for the 'videos' collection."""

from __future__ import annotations

import re
from typing import Any

from bson import ObjectId
from pymongo import DESCENDING, ReturnDocument
from pymongo.errors import DuplicateKeyError

from .base import (
    DuplicateResourceError,
    InvalidIdentifierError,
    format_iso_utc,
    resolve_id_or_legacy_filter,
    serialize_id,
    try_parse_object_id,
    utc_now,
)


VALID_VIDEO_SOURCES = ("upload", "drive", "local")
VALID_VIDEO_VISIBILITIES = ("workspace", "private", "room")
_DRIVE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_SUPPORTED_VIDEO_EXTS = frozenset(
    {
        "mp4", "m4v", "webm", "mov", "mkv", "avi", "mpg", "mpeg",
        "wmv", "flv", "3gp", "ts", "m2ts", "ogv", "ogg", "m3u8", "mpd",
    }
)
_MANIFEST_MIME_TYPES = frozenset(
    {
        "application/vnd.apple.mpegurl",
        "application/x-mpegurl",
        "audio/mpegurl",
        "application/dash+xml",
    }
)


def is_playable_video_doc(doc: dict[str, Any] | None) -> bool:
    """Reject non-video documents (e.g., .docx, .pdf) even if legacy contentType claimed video/mp4."""
    if not doc:
        return False
    if doc.get("mediaCategory") and str(doc.get("mediaCategory")).lower() != "video":
        return False
    name = str(doc.get("localPath") or doc.get("title") or "").strip().lower()
    if "." in name:
        ext = name.rsplit(".", 1)[-1].split("?", 1)[0].strip()
        if ext and len(ext) <= 8 and ext.isalnum() and ext not in _SUPPORTED_VIDEO_EXTS:
            # Allow multi-word titles containing dots only when the suffix looks like a real file extension
            if doc.get("source") == "drive" or doc.get("localPath"):
                return False
    ct = str(doc.get("contentType") or "").split(";", 1)[0].strip().lower()
    if ct:
        return ct.startswith("video/") or ct in _MANIFEST_MIME_TYPES or ct == "application/ogg" or ct == "application/octet-stream"
    return True


def derive_drive_thumbnail_url(doc: dict[str, Any]) -> str | None:
    stored = doc.get("thumbnailUrl")
    if isinstance(stored, str) and stored.strip().startswith(("https://", "http://", "/api/")):
        return stored.strip()
    if doc.get("source") == "drive":
        fid = str(doc.get("driveFileId") or "").strip()
        if _DRIVE_ID_RE.match(fid):
            return f"https://drive.google.com/thumbnail?id={fid}&sz=w640"
    return None


class VideoRepository:
    """Data-access layer for video metadata stored in MongoDB."""

    COLLECTION = "videos"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db[self.COLLECTION]

    @staticmethod
    def serialize_video(doc: dict[str, Any] | None) -> dict[str, Any] | None:
        """Match Movbee REST API shape for Video objects."""
        if doc is None:
            return None
        playable = is_playable_video_doc(doc)
        return {
            "id": serialize_id(doc.get("_id")),
            "title": doc["title"],
            "description": doc.get("description"),
            "fileName": doc.get("localPath"),
            "contentType": doc.get("contentType") or "application/octet-stream",
            "size": int(doc.get("fileSize") or 0),
            "duration": float(doc.get("duration") or 0.0),
            "thumbnailUrl": derive_drive_thumbnail_url(doc) if playable else None,
            "uploadDate": format_iso_utc(doc.get("uploadDate")),
            "checksum": doc.get("checksum"),
            "downloadUrl": doc.get("downloadUrl"),
            "source": doc["source"],
            "driveFileId": doc.get("driveFileId"),
            "resolution": doc.get("resolution"),
            "ownerUserId": serialize_id(doc.get("ownerUserId")),
            "visibility": doc.get("visibility") or "workspace",
            "roomCode": doc.get("roomCode"),
            "mediaCategory": doc.get("mediaCategory") or ("video" if playable else "document"),
            "isPlayableVideo": playable,
            "storageProvider": doc.get("storageProvider") or ("drive" if doc.get("source") == "drive" else "local"),
        }

    @staticmethod
    def can_user_access_video(
        doc: dict[str, Any] | None,
        *,
        user_id: str | None = None,
        accessible_room_codes: set[str] | None = None,
    ) -> bool:
        if doc is None:
            return False
        vis = str(doc.get("visibility") or "workspace").lower()
        # User-owned imports/uploads are private by default. This also protects
        # legacy records that were incorrectly stored as workspace media while
        # retaining explicit room sharing for an active room.
        source = str(doc.get("source") or "").lower()
        if source in {"drive", "upload", "local"} and doc.get("ownerUserId"):
            owner = serialize_id(doc.get("ownerUserId"))
            if user_id and str(user_id) == owner:
                return True
            if vis != "room":
                return False
        if vis == "workspace":
            return True
        owner = serialize_id(doc.get("ownerUserId"))
        if user_id and owner and str(user_id) == owner:
            return True
        if vis == "room":
            rc = str(doc.get("roomCode") or "").upper()
            return bool(rc and accessible_room_codes and rc in accessible_room_codes)
        return False

    async def create_video(
        self,
        *,
        title: str,
        source: str,
        description: str | None = None,
        drive_file_id: str | None = None,
        local_path: str | None = None,
        file_size: int = 0,
        duration: float = 0.0,
        checksum: str | None = None,
        content_type: str = "video/mp4",
        download_url: str | None = None,
        resolution: str | None = None,
        thumbnail_url: str | None = None,
        owner_user_id: str | ObjectId | None = None,
        visibility: str = "workspace",
        room_code: str | None = None,
        media_category: str = "video",
        legacy_id: int | None = None,
        storage_provider: str | None = None,
        gcs_bucket: str | None = None,
        gcs_object_key: str | None = None,
    ) -> dict[str, Any]:
        if source not in VALID_VIDEO_SOURCES:
            raise ValueError(f"Unsupported video source '{source}'.")
        norm_vis = (visibility or "workspace").strip().lower()
        if norm_vis not in VALID_VIDEO_VISIBILITIES:
            raise ValueError(f"Unsupported video visibility '{visibility}'.")

        doc: dict[str, Any] = {
            "title": title,
            "description": description,
            "source": source,
            "driveFileId": drive_file_id,
            "localPath": local_path,
            "fileSize": max(0, int(file_size)),
            "duration": max(0.0, float(duration)),
            "checksum": checksum,
            "uploadDate": utc_now(),
            "contentType": content_type or "application/octet-stream",
            "downloadUrl": download_url,
            "resolution": resolution,
            "visibility": norm_vis,
            "mediaCategory": media_category or "video",
        }
        if thumbnail_url and str(thumbnail_url).strip():
            doc["thumbnailUrl"] = str(thumbnail_url).strip()
        if owner_user_id is not None:
            owner_oid = try_parse_object_id(owner_user_id)
            doc["ownerUserId"] = owner_oid if owner_oid is not None else str(owner_user_id)
        if room_code:
            doc["roomCode"] = str(room_code).strip().upper()
        if legacy_id is not None:
            doc["legacyId"] = int(legacy_id)
        if storage_provider:
            doc["storageProvider"] = str(storage_provider).strip().lower()
        if gcs_bucket:
            doc["gcsBucket"] = str(gcs_bucket).strip()
        if gcs_object_key:
            doc["gcsObjectKey"] = str(gcs_object_key).strip()

        try:
            result = await self.collection.insert_one(doc)
        except DuplicateKeyError as exc:
            raise DuplicateResourceError("Duplicate video identifier.") from exc

        doc["_id"] = result.inserted_id
        return doc

    async def get_by_id(self, video_id: str | ObjectId) -> dict[str, Any] | None:
        oid = try_parse_object_id(video_id)
        if oid is None:
            return None
        return await self.collection.find_one({"_id": oid})

    async def get_by_legacy_id(self, legacy_id: int) -> dict[str, Any] | None:
        return await self.collection.find_one({"legacyId": int(legacy_id)})

    async def get_by_id_or_legacy(self, video_ref: str | int | ObjectId) -> dict[str, Any] | None:
        """Resolve either an ObjectId string/instance or a legacy numeric SQL id."""
        query = resolve_id_or_legacy_filter(video_ref)
        if query is None:
            return None
        return await self.collection.find_one(query)

    async def list_videos(
        self,
        search: str | None = None,
        *,
        limit: int = 0,
        owner_user_id: str | ObjectId | None = None,
        accessible_room_codes: set[str] | None = None,
        include_unsupported: bool = False,
        workspace_only: bool = False,
    ) -> list[dict[str, Any]]:
        query: dict[str, Any] = {}
        if search:
            query["title"] = {"$regex": re.escape(search), "$options": "i"}
        cursor = self.collection.find(query).sort([("uploadDate", DESCENDING), ("_id", DESCENDING)])
        if limit > 0 and owner_user_id is None and include_unsupported and not workspace_only:
            cursor = cursor.limit(int(limit))
        uid_str = str(owner_user_id) if owner_user_id is not None else None
        out: list[dict[str, Any]] = []
        async for doc in cursor:
            if not include_unsupported and not is_playable_video_doc(doc):
                continue
            if workspace_only:
                if (doc.get("visibility") or "workspace").lower() != "workspace":
                    continue
            elif uid_str is not None or accessible_room_codes is not None:
                if not self.can_user_access_video(
                    doc,
                    user_id=uid_str,
                    accessible_room_codes=accessible_room_codes,
                ):
                    continue
            out.append(doc)
            if limit > 0 and len(out) >= int(limit):
                break
        return out

    async def promote_or_update_drive_metadata(
        self,
        video_id: str | ObjectId,
        *,
        thumbnail_url: str | None = None,
        duration: float | None = None,
        resolution: str | None = None,
        file_size: int | None = None,
        visibility: str | None = None,
    ) -> dict[str, Any] | None:
        oid = try_parse_object_id(video_id)
        if oid is None:
            return None
        updates: dict[str, Any] = {}
        if thumbnail_url:
            updates["thumbnailUrl"] = str(thumbnail_url).strip()
        if duration is not None and float(duration) > 0:
            updates["duration"] = float(duration)
        if resolution:
            updates["resolution"] = resolution
        if file_size is not None and int(file_size) > 0:
            updates["fileSize"] = int(file_size)
        if visibility in VALID_VIDEO_VISIBILITIES:
            updates["visibility"] = visibility
        if not updates:
            return await self.collection.find_one({"_id": oid})
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )

    async def list_by_source(self, source: str) -> list[dict[str, Any]]:
        cursor = self.collection.find({"source": source}).sort([("uploadDate", DESCENDING), ("_id", DESCENDING)])
        return [doc async for doc in cursor]

    async def get_by_drive_file_id(self, drive_file_id: str) -> dict[str, Any] | None:
        clean = (drive_file_id or "").strip()
        if not clean:
            return None
        return await self.collection.find_one({"source": "drive", "driveFileId": clean})

    async def list_by_ids(self, video_ids: list[str | ObjectId]) -> list[dict[str, Any]]:
        oids: list[ObjectId] = []
        seen: set[ObjectId] = set()
        for vid in video_ids:
            oid = try_parse_object_id(vid)
            if oid is not None and oid not in seen:
                seen.add(oid)
                oids.append(oid)
        if not oids:
            return []
        cursor = self.collection.find({"_id": {"$in": oids}})
        return [doc async for doc in cursor]

    async def list_by_legacy_ids(self, legacy_ids: list[int]) -> list[dict[str, Any]]:
        clean_ids: list[int] = []
        seen: set[int] = set()
        for lid in legacy_ids:
            if isinstance(lid, bool):
                continue
            try:
                num = int(lid)
            except (TypeError, ValueError):
                continue
            if num not in seen:
                seen.add(num)
                clean_ids.append(num)
        if not clean_ids:
            return []
        cursor = self.collection.find({"legacyId": {"$in": clean_ids}})
        return [doc async for doc in cursor]

    async def find_drive_file_ids(self) -> set[str]:
        cursor = self.collection.find({"source": "drive"}, projection={"driveFileId": 1})
        return {doc["driveFileId"] async for doc in cursor if doc.get("driveFileId")}

    async def update_download_url(
        self,
        video_id: str | int | ObjectId,
        download_url: str | None,
    ) -> dict[str, Any] | None:
        doc = await self.get_by_id_or_legacy(video_id)
        if doc is None:
            if resolve_id_or_legacy_filter(video_id) is None:
                raise InvalidIdentifierError("Invalid video identifier.")
            return None
        return await self.collection.find_one_and_update(
            {"_id": doc["_id"]},
            {"$set": {"downloadUrl": download_url}},
            return_document=ReturnDocument.AFTER,
        )

    async def update_drive_cache_metadata(
        self,
        drive_file_id: str,
        *,
        file_size: int,
        checksum: str,
    ) -> int:
        result = await self.collection.update_many(
            {"source": "drive", "driveFileId": drive_file_id},
            {"$set": {"fileSize": max(0, int(file_size)), "checksum": checksum}},
        )
        return int(result.modified_count)

    async def delete_video(self, video_id: str | int | ObjectId) -> dict[str, Any] | None:
        query = resolve_id_or_legacy_filter(video_id)
        if query is None:
            return None
        return await self.collection.find_one_and_delete(query)
