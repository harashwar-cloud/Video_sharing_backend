"""Async MongoDB repositories for Movbee Public Google Drive Library."""

from __future__ import annotations

import re
from typing import Any

from bson import ObjectId
from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.errors import DuplicateKeyError

from .base import (
    DuplicateResourceError,
    format_iso_utc,
    parse_object_id,
    parse_optional_object_id,
    serialize_id,
    try_parse_object_id,
    utc_now,
)

PUBLIC_DRIVE_COLLECTION_STATUSES = ("PUBLIC", "INACCESSIBLE", "SYNC_ERROR")
PUBLIC_DRIVE_CATEGORIES = ("video", "image", "document", "other")
PUBLIC_DRIVE_REPORT_STATUSES = ("OPEN", "RESOLVED", "DISMISSED")


def _get_collection(db: Any, name: str) -> Any:
    if isinstance(db, dict):
        if name not in db:
            # Late-bound lazy in-memory fallback for older test fixtures
            from tests.test_repositories import InMemoryAsyncCollection

            db[name] = InMemoryAsyncCollection([])
        return db[name]
    return db[name]


class PublicDriveCollectionRepository:
    """Stores public Drive folder collections (never exposes Drive folder IDs or raw URLs)."""

    COLLECTION = "public_drive_collections"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = _get_collection(db, self.COLLECTION)

    @staticmethod
    def serialize_collection(
        doc: dict[str, Any] | None,
        *,
        viewer_user_id: str | ObjectId | None = None,
    ) -> dict[str, Any] | None:
        """Serialize a public library collection with strictly opaque Movbee IDs."""
        if doc is None:
            return None
        col_id = serialize_id(doc.get("_id"))
        owner_id = serialize_id(doc.get("ownerUserId"))
        viewer_id_str = serialize_id(viewer_user_id) if viewer_user_id is not None else None
        counts = doc.get("counts") or {}
        videos = int(counts.get("videos", 0) or 0)
        images = int(counts.get("images", 0) or 0)
        documents = int(counts.get("documents", 0) or 0)
        other = int(counts.get("other", 0) or 0)
        subfolders = int(counts.get("subfolders", 0) or 0)
        cover_item_id = serialize_id(doc.get("coverItemId")) if doc.get("coverItemId") else None

        return {
            "id": col_id,
            "name": doc.get("displayName") or "Untitled Collection",
            "ownerDisplayName": doc.get("ownerDisplayName") or doc.get("ownerUsername") or "Movbee User",
            "ownerUsername": doc.get("ownerUsername") or "",
            "isOwner": bool(viewer_id_str and owner_id and viewer_id_str == owner_id),
            "status": (doc.get("status") or "PUBLIC").upper(),
            "statusMessage": doc.get("statusMessage"),
            "videoCount": videos,
            "imageCount": images,
            "documentCount": documents,
            "otherCount": other,
            "otherFilesCount": images + documents + other,
            "totalItems": videos + images + documents + other,
            "subfolderCount": subfolders,
            "coverThumbnailUrl": (
                f"/api/public-library/items/{cover_item_id}/thumbnail" if cover_item_id else None
            ),
            "lastSyncedAt": format_iso_utc(doc.get("lastSyncedAt")),
            "createdAt": format_iso_utc(doc.get("createdAt")),
            "updatedAt": format_iso_utc(doc.get("updatedAt")),
        }

    async def get_by_id(self, collection_id: str | ObjectId) -> dict[str, Any] | None:
        oid = try_parse_object_id(collection_id)
        if oid is None:
            return None
        return await self.collection.find_one({"_id": oid})

    async def get_by_folder_id(self, folder_id: str) -> dict[str, Any] | None:
        clean = (folder_id or "").strip()
        if not clean:
            return None
        return await self.collection.find_one({"normalizedFolderId": clean})

    async def create_collection(
        self,
        *,
        owner_user_id: str | ObjectId,
        owner_username: str,
        owner_display_name: str,
        display_name: str,
        normalized_folder_id: str,
        resource_key: str | None = None,
        status: str = "PUBLIC",
        status_message: str | None = None,
        counts: dict[str, int] | None = None,
        cover_item_id: str | ObjectId | None = None,
    ) -> dict[str, Any]:
        owner_oid = parse_object_id(owner_user_id)
        clean_folder = (normalized_folder_id or "").strip()
        if not clean_folder:
            raise ValueError("normalized_folder_id is required.")

        existing = await self.get_by_folder_id(clean_folder)
        if existing is not None:
            raise DuplicateResourceError("This Google Drive folder is already registered in the Public Drive Library.")

        now = utc_now()
        clean_counts = counts or {}
        doc: dict[str, Any] = {
            "ownerUserId": owner_oid,
            "ownerUsername": owner_username,
            "ownerDisplayName": (owner_display_name or owner_username).strip() or owner_username,
            "displayName": (display_name or "Shared Drive Collection").strip()[:120] or "Shared Drive Collection",
            "normalizedFolderId": clean_folder,
            "resourceKey": (resource_key or "").strip() or None,
            "status": status if status in PUBLIC_DRIVE_COLLECTION_STATUSES else "PUBLIC",
            "statusMessage": status_message,
            "counts": {
                "videos": int(clean_counts.get("videos", 0) or 0),
                "images": int(clean_counts.get("images", 0) or 0),
                "documents": int(clean_counts.get("documents", 0) or 0),
                "other": int(clean_counts.get("other", 0) or 0),
                "subfolders": int(clean_counts.get("subfolders", 0) or 0),
            },
            "coverItemId": parse_optional_object_id(cover_item_id, "cover_item_id"),
            "lastSyncedAt": now,
            "createdAt": now,
            "updatedAt": now,
        }
        try:
            res = await self.collection.insert_one(doc)
        except DuplicateKeyError as exc:
            raise DuplicateResourceError(
                "This Google Drive folder is already registered in the Public Drive Library."
            ) from exc
        doc["_id"] = res.inserted_id
        return doc

    async def update_sync_result(
        self,
        collection_id: str | ObjectId,
        *,
        display_name: str | None = None,
        status: str = "PUBLIC",
        status_message: str | None = None,
        counts: dict[str, int] | None = None,
        cover_item_id: str | ObjectId | None = None,
    ) -> dict[str, Any] | None:
        oid = parse_object_id(collection_id)
        now = utc_now()
        updates: dict[str, Any] = {
            "status": status if status in PUBLIC_DRIVE_COLLECTION_STATUSES else "PUBLIC",
            "statusMessage": status_message,
            "lastSyncedAt": now,
            "updatedAt": now,
        }
        if display_name:
            updates["displayName"] = display_name.strip()[:120]
        if counts is not None:
            updates["counts"] = {
                "videos": int(counts.get("videos", 0) or 0),
                "images": int(counts.get("images", 0) or 0),
                "documents": int(counts.get("documents", 0) or 0),
                "other": int(counts.get("other", 0) or 0),
                "subfolders": int(counts.get("subfolders", 0) or 0),
            }
        if cover_item_id is not None:
            updates["coverItemId"] = parse_optional_object_id(cover_item_id, "cover_item_id")
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )

    async def rename_collection(self, collection_id: str | ObjectId, display_name: str) -> dict[str, Any] | None:
        oid = parse_object_id(collection_id)
        clean_name = (display_name or "").strip()[:120]
        if len(clean_name) < 2:
            raise ValueError("Collection name must be at least 2 characters.")
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {"$set": {"displayName": clean_name, "updatedAt": utc_now()}},
            return_document=ReturnDocument.AFTER,
        )

    async def list_collections(
        self,
        *,
        search: str | None = None,
        owner_user_id: str | ObjectId | None = None,
        limit: int = 24,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        query: dict[str, Any] = {}
        if owner_user_id is not None:
            query["ownerUserId"] = parse_object_id(owner_user_id)
        clean_search = (search or "").strip()
        if clean_search:
            escaped = re.escape(clean_search)
            regex = {"$regex": escaped, "$options": "i"}
            query["$or"] = [
                {"displayName": regex},
                {"ownerDisplayName": regex},
                {"ownerUsername": regex},
            ]

        total = await self.collection.count_documents(query)
        safe_limit = max(1, min(int(limit or 24), 100))
        safe_skip = max(0, int(skip or 0))
        cursor = (
            self.collection.find(query)
            .sort([("lastSyncedAt", DESCENDING), ("createdAt", DESCENDING)])
            .skip(safe_skip)
            .limit(safe_limit)
        )
        docs = [doc async for doc in cursor]
        return docs, int(total)

    async def delete_collection(self, collection_id: str | ObjectId) -> dict[str, Any] | None:
        oid = try_parse_object_id(collection_id)
        if oid is None:
            return None
        return await self.collection.find_one_and_delete({"_id": oid})


class PublicDriveItemRepository:
    """Stores indexed files per public Drive collection (never serializes raw Drive IDs)."""

    COLLECTION = "public_drive_items"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = _get_collection(db, self.COLLECTION)

    @staticmethod
    def serialize_item(
        doc: dict[str, Any] | None,
        *,
        stream_grant: str | None = None,
    ) -> dict[str, Any] | None:
        if doc is None:
            return None
        item_id = serialize_id(doc.get("_id"))
        col_id = serialize_id(doc.get("collectionId"))
        category = (doc.get("category") or "other").lower()
        available = bool(doc.get("available", True))
        is_video = category == "video"
        stream_url = None
        if is_video and available:
            stream_url = f"/api/public-library/items/{item_id}/stream"
            if stream_grant:
                stream_url = f"{stream_url}?pb={stream_grant}"
        thumbnail_url = (
            f"/api/public-library/items/{item_id}/thumbnail"
            if bool(doc.get("hasThumbnail", False))
            else None
        )
        return {
            "id": item_id,
            "collectionId": col_id,
            "name": doc.get("fileName") or "Untitled File",
            "title": doc.get("fileName") or "Untitled File",
            "format": doc.get("formatLabel") or (doc.get("extension") or "").upper() or "FILE",
            "extension": doc.get("extension") or "",
            "mimeType": doc.get("mimeType") or "application/octet-stream",
            "category": category if category in PUBLIC_DRIVE_CATEGORIES else "other",
            "folderPath": doc.get("folderPath") or "",
            "size": int(doc.get("size") or 0),
            "durationSeconds": (
                float(doc["durationSeconds"]) if doc.get("durationSeconds") is not None else None
            ),
            "resolution": doc.get("resolution"),
            "playableInHtml5": bool(doc.get("playableInHtml5", False)),
            "available": available,
            "source": "public_library",
            "mediaCategory": category if category in PUBLIC_DRIVE_CATEGORIES else "other",
            "isPlayableVideo": bool(is_video and available),
            "thumbnailUrl": thumbnail_url,
            "streamUrl": stream_url,
            "downloadUrl": stream_url,
            "updatedAt": format_iso_utc(doc.get("updatedAt")),
        }

    async def get_by_id(self, item_id: str | ObjectId) -> dict[str, Any] | None:
        oid = try_parse_object_id(item_id)
        if oid is None:
            return None
        return await self.collection.find_one({"_id": oid})

    async def sync_collection_items(
        self,
        collection_id: str | ObjectId,
        indexed_items: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Upsert current items by (collectionId, driveFileId) and remove stale entries."""
        col_oid = parse_object_id(collection_id)
        now = utc_now()
        seen_drive_ids: set[str] = set()
        saved_docs: list[dict[str, Any]] = []

        for idx, item in enumerate(indexed_items):
            drive_fid = (item.get("driveFileId") or "").strip()
            if not drive_fid or drive_fid in seen_drive_ids:
                continue
            seen_drive_ids.add(drive_fid)
            category = (item.get("category") or "other").lower()
            if category not in PUBLIC_DRIVE_CATEGORIES:
                category = "other"

            payload = {
                "collectionId": col_oid,
                "driveFileId": drive_fid,
                "driveParentFolderId": (item.get("driveParentFolderId") or "").strip() or None,
                "folderPath": (item.get("folderPath") or "").strip(),
                "fileName": (item.get("fileName") or "Untitled File").strip()[:255],
                "extension": (item.get("extension") or "").strip().lower(),
                "formatLabel": (item.get("formatLabel") or "FILE").strip().upper()[:24],
                "mimeType": (item.get("mimeType") or "application/octet-stream").strip()[:160],
                "category": category,
                "size": max(0, int(item.get("size") or 0)),
                "durationMillis": item.get("durationMillis"),
                "durationSeconds": item.get("durationSeconds"),
                "width": item.get("width"),
                "height": item.get("height"),
                "resolution": item.get("resolution"),
                "playableInHtml5": bool(item.get("playableInHtml5", False)),
                "playbackRecommendation": item.get("playbackRecommendation"),
                "available": bool(item.get("available", True)),
                "hasThumbnail": bool(item.get("hasThumbnail", False)),
                "sortOrder": idx,
                "updatedAt": now,
            }
            doc = await self.collection.find_one_and_update(
                {"collectionId": col_oid, "driveFileId": drive_fid},
                {"$set": payload, "$setOnInsert": {"createdAt": now}},
                upsert=True,
                return_document=ReturnDocument.AFTER,
            )
            if doc is not None:
                saved_docs.append(doc)

        if seen_drive_ids:
            await self.collection.delete_many(
                {"collectionId": col_oid, "driveFileId": {"$nin": list(seen_drive_ids)}}
            )
        else:
            await self.collection.delete_many({"collectionId": col_oid})
        return saved_docs

    async def list_by_collection(
        self,
        collection_id: str | ObjectId,
        *,
        category: str | None = None,
        search: str | None = None,
        limit: int = 100,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        col_oid = try_parse_object_id(collection_id)
        if col_oid is None:
            return [], 0
        query: dict[str, Any] = {"collectionId": col_oid}
        norm_cat = (category or "").strip().lower()
        if norm_cat and norm_cat != "all" and norm_cat in PUBLIC_DRIVE_CATEGORIES:
            query["category"] = norm_cat
        clean_search = (search or "").strip()
        if clean_search:
            escaped = re.escape(clean_search)
            regex = {"$regex": escaped, "$options": "i"}
            query["$or"] = [
                {"fileName": regex},
                {"folderPath": regex},
                {"formatLabel": regex},
            ]
        total = await self.collection.count_documents(query)
        safe_limit = max(1, min(int(limit or 100), 250))
        safe_skip = max(0, int(skip or 0))
        cursor = (
            self.collection.find(query)
            .sort([("sortOrder", ASCENDING), ("fileName", ASCENDING)])
            .skip(safe_skip)
            .limit(safe_limit)
        )
        docs = [doc async for doc in cursor]
        return docs, int(total)

    async def mark_availability(
        self,
        item_id: str | ObjectId,
        *,
        available: bool,
        duration_seconds: float | None = None,
        resolution: str | None = None,
        size: int | None = None,
    ) -> dict[str, Any] | None:
        oid = try_parse_object_id(item_id)
        if oid is None:
            return None
        updates: dict[str, Any] = {"available": bool(available), "updatedAt": utc_now()}
        if duration_seconds is not None and duration_seconds > 0:
            updates["durationSeconds"] = float(duration_seconds)
        if resolution:
            updates["resolution"] = resolution
        if size is not None and size > 0:
            updates["size"] = int(size)
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )

    async def delete_by_collection(self, collection_id: str | ObjectId) -> int:
        col_oid = try_parse_object_id(collection_id)
        if col_oid is None:
            return 0
        res = await self.collection.delete_many({"collectionId": col_oid})
        return int(getattr(res, "deleted_count", getattr(res, "modified_count", 0)) or 0)


class PublicDriveReportRepository:
    """Stores user moderation reports for public collections."""

    COLLECTION = "public_drive_reports"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = _get_collection(db, self.COLLECTION)

    @staticmethod
    def serialize_report(doc: dict[str, Any] | None) -> dict[str, Any] | None:
        if doc is None:
            return None
        return {
            "id": serialize_id(doc.get("_id")),
            "collectionId": serialize_id(doc.get("collectionId")),
            "collectionName": doc.get("collectionName") or "",
            "reporterUsername": doc.get("reporterUsername") or "",
            "reason": doc.get("reason") or "",
            "details": doc.get("details") or "",
            "status": (doc.get("status") or "OPEN").upper(),
            "resolvedByUsername": doc.get("resolvedByUsername"),
            "createdAt": format_iso_utc(doc.get("createdAt")),
            "resolvedAt": format_iso_utc(doc.get("resolvedAt")),
        }

    async def create_report(
        self,
        *,
        collection_id: str | ObjectId,
        collection_name: str,
        reporter_user_id: str | ObjectId,
        reporter_username: str,
        reason: str,
        details: str | None = None,
    ) -> dict[str, Any]:
        col_oid = parse_object_id(collection_id)
        rep_oid = parse_object_id(reporter_user_id)
        now = utc_now()
        doc: dict[str, Any] = {
            "collectionId": col_oid,
            "collectionName": (collection_name or "").strip()[:120],
            "reporterUserId": rep_oid,
            "reporterUsername": reporter_username,
            "reason": (reason or "inappropriate").strip()[:120],
            "details": (details or "").strip()[:500],
            "status": "OPEN",
            "createdAt": now,
        }
        res = await self.collection.insert_one(doc)
        doc["_id"] = res.inserted_id
        return doc

    async def list_reports(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        query: dict[str, Any] = {}
        if status and status.upper() in PUBLIC_DRIVE_REPORT_STATUSES:
            query["status"] = status.upper()
        cursor = (
            self.collection.find(query)
            .sort([("createdAt", DESCENDING)])
            .limit(max(1, min(int(limit or 100), 200)))
        )
        return [doc async for doc in cursor]

    async def resolve_report(
        self,
        report_id: str | ObjectId,
        *,
        status: str,
        resolved_by_username: str,
    ) -> dict[str, Any] | None:
        oid = try_parse_object_id(report_id)
        if oid is None:
            return None
        norm = (status or "RESOLVED").upper()
        if norm not in PUBLIC_DRIVE_REPORT_STATUSES:
            norm = "RESOLVED"
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {
                "$set": {
                    "status": norm,
                    "resolvedByUsername": resolved_by_username,
                    "resolvedAt": utc_now(),
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def delete_by_collection(self, collection_id: str | ObjectId) -> int:
        col_oid = try_parse_object_id(collection_id)
        if col_oid is None:
            return 0
        res = await self.collection.delete_many({"collectionId": col_oid})
        return int(getattr(res, "deleted_count", getattr(res, "modified_count", 0)) or 0)
