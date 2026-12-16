"""Async MongoDB repository for the 'videos' collection."""

from __future__ import annotations

import re
from typing import Any

from bson import ObjectId
from pymongo import ReturnDocument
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
        return {
            "id": serialize_id(doc.get("_id")),
            "title": doc["title"],
            "description": doc.get("description"),
            "fileName": doc.get("localPath"),
            "contentType": doc.get("contentType") or "video/mp4",
            "size": int(doc.get("fileSize") or 0),
            "duration": float(doc.get("duration") or 0.0),
            "thumbnailUrl": None,
            "uploadDate": format_iso_utc(doc.get("uploadDate")),
            "checksum": doc.get("checksum"),
            "downloadUrl": doc.get("downloadUrl"),
            "source": doc["source"],
            "driveFileId": doc.get("driveFileId"),
            "resolution": doc.get("resolution"),
        }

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
        legacy_id: int | None = None,
    ) -> dict[str, Any]:
        if source not in VALID_VIDEO_SOURCES:
            raise ValueError(f"Unsupported video source '{source}'.")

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
            "contentType": content_type or "video/mp4",
            "downloadUrl": download_url,
            "resolution": resolution,
        }
        if legacy_id is not None:
            doc["legacyId"] = int(legacy_id)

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

    async def list_videos(self, search: str | None = None) -> list[dict[str, Any]]:
        query: dict[str, Any] = {}
        if search:
            query["title"] = {"$regex": re.escape(search), "$options": "i"}
        cursor = self.collection.find(query)
        return [doc async for doc in cursor]

    async def list_by_source(self, source: str) -> list[dict[str, Any]]:
        cursor = self.collection.find({"source": source})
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

    async def delete_video(self, video_id: str | ObjectId) -> dict[str, Any] | None:
        oid = try_parse_object_id(video_id)
        if oid is None:
            return None
        return await self.collection.find_one_and_delete({"_id": oid})
