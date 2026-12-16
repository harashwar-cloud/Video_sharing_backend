"""Async MongoDB repositories for Google Drive OAuth links, metadata cache, and playback sessions."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from bson import ObjectId
from pymongo import ReturnDocument

from .base import (
    ensure_utc_datetime,
    format_iso_utc,
    parse_object_id,
    serialize_id,
    utc_now,
)

DRIVE_CONNECTION_STATUSES = ("CONNECTED", "EXPIRED", "REVOKED", "DISCONNECTED")
PLAYBACK_METHODS = (
    "direct_authorized_media",
    "backend_range_stream",
    "adaptive_hls",
    "adaptive_dash",
    "drive_preview_fallback",
)
PLAYBACK_SESSION_STATUSES = ("ACTIVE", "EXPIRED", "RELEASED")


class GoogleDriveConnectionRepository:
    """Data-access layer for per-user Google Drive OAuth refresh tokens (encrypted at rest)."""

    COLLECTION = "google_drive_connections"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db.get(self.COLLECTION) if isinstance(db, dict) else db[self.COLLECTION]

    @staticmethod
    def serialize_connection(doc: dict[str, Any] | None) -> dict[str, Any] | None:
        """Return safe connection metadata — NEVER expose encrypted or plaintext tokens."""
        if doc is None:
            return None
        status = (doc.get("connectionStatus") or "DISCONNECTED").upper()
        if status not in DRIVE_CONNECTION_STATUSES:
            status = "DISCONNECTED"
        auth_mode = (doc.get("authMode") or "oauth_refresh").strip()
        session_expires_at = doc.get("sessionExpiresAt")
        has_refresh = bool(doc.get("encryptedRefreshToken"))
        has_session = bool(doc.get("encryptedSessionToken"))
        if auth_mode == "gis_token" and not has_refresh:
            exp_dt = ensure_utc_datetime(session_expires_at) if session_expires_at else None
            if has_session and exp_dt is not None and exp_dt <= utc_now():
                status = "EXPIRED"
                has_token = False
            else:
                has_token = has_session
        else:
            has_token = has_refresh or has_session
        return {
            "id": serialize_id(doc.get("_id")),
            "userId": serialize_id(doc.get("userId")),
            "username": doc.get("username") or "",
            "googleAccountEmail": doc.get("googleAccountEmail") or "",
            "grantedScopes": list(doc.get("grantedScopes") or []),
            "authMode": auth_mode,
            "connectionStatus": status,
            "connected": status == "CONNECTED" and has_token,
            "sessionExpiresAt": format_iso_utc(session_expires_at),
            "createdAt": format_iso_utc(doc.get("createdAt")),
            "updatedAt": format_iso_utc(doc.get("updatedAt")),
        }

    async def get_by_user_id(self, user_id: str | ObjectId) -> dict[str, Any] | None:
        user_oid = parse_object_id(user_id)
        return await self.collection.find_one({"userId": user_oid})

    async def get_by_username(self, username: str) -> dict[str, Any] | None:
        clean = (username or "").strip()
        if not clean:
            return None
        return await self.collection.find_one({"username": clean})

    async def upsert_connection(
        self,
        *,
        user_id: str | ObjectId,
        username: str,
        google_account_email: str,
        encrypted_refresh_token: str | None = None,
        encrypted_session_token: str | None = None,
        auth_mode: str = "oauth_refresh",
        session_expires_at: Any = None,
        granted_scopes: list[str],
        connection_status: str = "CONNECTED",
    ) -> dict[str, Any]:
        user_oid = parse_object_id(user_id)
        now = utc_now()
        updates: dict[str, Any] = {
            "username": username.strip(),
            "googleAccountEmail": (google_account_email or "").strip().lower(),
            "grantedScopes": list(granted_scopes),
            "authMode": auth_mode,
            "connectionStatus": connection_status.upper(),
            "updatedAt": now,
        }
        if encrypted_refresh_token is not None:
            updates["encryptedRefreshToken"] = encrypted_refresh_token
        if encrypted_session_token is not None:
            updates["encryptedSessionToken"] = encrypted_session_token
        elif auth_mode == "oauth_refresh":
            updates["encryptedSessionToken"] = None
        if session_expires_at is not None:
            updates["sessionExpiresAt"] = ensure_utc_datetime(session_expires_at)
        elif auth_mode == "oauth_refresh":
            updates["sessionExpiresAt"] = None

        return await self.collection.find_one_and_update(
            {"userId": user_oid},
            {
                "$set": updates,
                "$setOnInsert": {
                    "userId": user_oid,
                    "createdAt": now,
                },
            },
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )

    async def update_status(
        self,
        user_id: str | ObjectId,
        *,
        status: str,
        clear_token: bool = False,
    ) -> dict[str, Any] | None:
        user_oid = parse_object_id(user_id)
        norm_status = (status or "DISCONNECTED").upper()
        if norm_status not in DRIVE_CONNECTION_STATUSES:
            norm_status = "DISCONNECTED"
        updates: dict[str, Any] = {
            "connectionStatus": norm_status,
            "updatedAt": utc_now(),
        }
        if clear_token:
            updates["encryptedRefreshToken"] = None
            updates["encryptedSessionToken"] = None
            updates["sessionExpiresAt"] = None
            updates["grantedScopes"] = []

        return await self.collection.find_one_and_update(
            {"userId": user_oid},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )


class GoogleDriveFileCacheRepository:
    """Short-lived cache for non-secret Google Drive video file metadata."""

    COLLECTION = "google_drive_file_cache"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db.get(self.COLLECTION) if isinstance(db, dict) else db[self.COLLECTION]

    @staticmethod
    def serialize_file(doc: dict[str, Any] | None) -> dict[str, Any] | None:
        if doc is None:
            return None
        dur_ms = int(doc.get("durationMillis") or 0)
        return {
            "id": serialize_id(doc.get("_id")),
            "fileId": doc["fileId"],
            "ownerUserId": serialize_id(doc.get("ownerUserId")),
            "fileName": doc.get("fileName") or "",
            "mimeType": doc.get("mimeType") or "application/octet-stream",
            "fileSize": int(doc.get("fileSize") or 0),
            "modifiedTime": format_iso_utc(doc.get("modifiedTime")) if doc.get("modifiedTime") else doc.get("modifiedTimeRaw"),
            "thumbnail": doc.get("thumbnail"),
            "parentFolderId": doc.get("parentFolderId"),
            "durationMillis": dur_ms if dur_ms > 0 else None,
            "durationSeconds": round(dur_ms / 1000.0, 2) if dur_ms > 0 else None,
            "width": int(doc["width"]) if doc.get("width") else None,
            "height": int(doc["height"]) if doc.get("height") else None,
            "resolution": doc.get("resolution"),
            "playableInHtml5": bool(doc.get("playableInHtml5", True)),
            "isAdaptiveManifest": bool(doc.get("isAdaptiveManifest", False)),
            "supportsRange": bool(doc.get("supportsRange", False)),
            "isPublicAccess": bool(doc.get("isPublicAccess", False)),
            "playbackRecommendation": doc.get("playbackRecommendation") or "backend_range_stream",
            "compatibilityNote": doc.get("compatibilityNote"),
            "metadataCachedAt": format_iso_utc(doc.get("metadataCachedAt")),
        }

    async def get_fresh_file(
        self,
        *,
        file_id: str,
        owner_user_id: str | ObjectId | None = None,
        max_age_seconds: int = 600,
    ) -> dict[str, Any] | None:
        owner_oid = parse_object_id(owner_user_id) if owner_user_id is not None else None
        query: dict[str, Any] = {"fileId": file_id}
        if owner_oid is not None:
            query["ownerUserId"] = owner_oid
        doc = await self.collection.find_one(query)
        if doc is None:
            return None
        cached_at = ensure_utc_datetime(doc.get("metadataCachedAt"))
        if cached_at is None or (utc_now() - cached_at).total_seconds() > max_age_seconds:
            return None
        return doc

    async def upsert_file_metadata(
        self,
        *,
        file_id: str,
        owner_user_id: str | ObjectId | None,
        file_name: str,
        mime_type: str,
        file_size: int = 0,
        modified_time_raw: str | None = None,
        thumbnail: str | None = None,
        parent_folder_id: str | None = None,
        duration_millis: int | None = None,
        width: int | None = None,
        height: int | None = None,
        resolution: str | None = None,
        playable_in_html5: bool = True,
        is_adaptive_manifest: bool = False,
        supports_range: bool = False,
        is_public_access: bool = False,
        playback_recommendation: str = "backend_range_stream",
        compatibility_note: str | None = None,
    ) -> dict[str, Any]:
        owner_oid = parse_object_id(owner_user_id) if owner_user_id is not None else None
        now = utc_now()
        doc_updates: dict[str, Any] = {
            "fileId": file_id,
            "ownerUserId": owner_oid,
            "fileName": file_name,
            "mimeType": mime_type or "application/octet-stream",
            "fileSize": max(0, int(file_size or 0)),
            "modifiedTimeRaw": modified_time_raw,
            "thumbnail": thumbnail,
            "parentFolderId": parent_folder_id,
            "durationMillis": int(duration_millis) if duration_millis else None,
            "width": int(width) if width else None,
            "height": int(height) if height else None,
            "resolution": resolution,
            "playableInHtml5": bool(playable_in_html5),
            "isAdaptiveManifest": bool(is_adaptive_manifest),
            "supportsRange": bool(supports_range),
            "isPublicAccess": bool(is_public_access),
            "playbackRecommendation": playback_recommendation,
            "compatibilityNote": compatibility_note,
            "metadataCachedAt": now,
        }
        return await self.collection.find_one_and_update(
            {"fileId": file_id, "ownerUserId": owner_oid},
            {"$set": doc_updates},
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )


class PlaybackSessionRepository:
    """Authorized playback session registry (never stores OAuth tokens or private credentials)."""

    COLLECTION = "playback_sessions"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db.get(self.COLLECTION) if isinstance(db, dict) else db[self.COLLECTION]

    @staticmethod
    def _effective_status(doc: dict[str, Any]) -> str:
        raw = (doc.get("sessionStatus") or "ACTIVE").upper()
        if raw == "ACTIVE":
            exp = ensure_utc_datetime(doc.get("expiresAt"))
            if exp is not None and exp <= utc_now():
                return "EXPIRED"
        return raw

    @classmethod
    def serialize_session(cls, doc: dict[str, Any] | None) -> dict[str, Any] | None:
        """Return safe playback descriptor (NEVER returns OAuth tokens or raw private URLs)."""
        if doc is None:
            return None
        status = cls._effective_status(doc)
        method = doc.get("playbackMethod") or "backend_range_stream"
        has_adaptive = bool(doc.get("hasAdaptiveManifest", False))
        return {
            "id": serialize_id(doc.get("_id")),
            "sessionId": doc["sessionId"],
            "roomCode": doc.get("roomCode"),
            "provider": doc.get("provider") or "google_drive",
            "fileId": doc.get("fileId"),
            "fileName": doc.get("fileName") or "",
            "mimeType": doc.get("mimeType") or "video/mp4",
            "fileSize": int(doc.get("fileSize") or 0),
            "durationSeconds": float(doc.get("durationSeconds") or 0.0),
            "resolution": doc.get("resolution"),
            "ownerUserId": serialize_id(doc.get("ownerUserId")),
            "ownerUsername": doc.get("ownerUsername") or "",
            "playbackMethod": method,
            "connectionMode": doc.get("connectionMode") or "oauth",
            "isPublicAccess": bool(doc.get("isPublicAccess", False)),
            "supportsRange": bool(doc.get("supportsRange", False)),
            "adaptiveSupported": has_adaptive,
            "adaptiveManifestType": doc.get("adaptiveManifestType"),
            "qualities": list(doc.get("qualities") or []),
            "directMediaUrl": doc.get("directMediaUrl"),
            "previewUrl": doc.get("previewUrl"),
            "compatibilityWarning": doc.get("compatibilityWarning"),
            "sessionStatus": status,
            "createdAt": format_iso_utc(doc.get("createdAt")),
            "expiresAt": format_iso_utc(doc.get("expiresAt")),
        }

    async def create_session(
        self,
        *,
        session_id: str,
        owner_user_id: str | ObjectId,
        owner_username: str,
        room_code: str | None = None,
        provider: str = "google_drive",
        file_id: str | None = None,
        file_name: str = "",
        mime_type: str = "video/mp4",
        file_size: int = 0,
        duration_seconds: float = 0.0,
        resolution: str | None = None,
        playback_method: str = "backend_range_stream",
        connection_mode: str = "oauth",
        is_public_access: bool = False,
        supports_range: bool = True,
        has_adaptive_manifest: bool = False,
        adaptive_manifest_type: str | None = None,
        qualities: list[dict[str, Any]] | None = None,
        direct_media_url: str | None = None,
        preview_url: str | None = None,
        compatibility_warning: str | None = None,
        ttl_seconds: int = 14400,
    ) -> dict[str, Any]:
        owner_oid = parse_object_id(owner_user_id)
        now = utc_now()
        norm_ttl = max(60, min(int(ttl_seconds or 14400), 86400))
        doc: dict[str, Any] = {
            "sessionId": session_id,
            "roomCode": room_code,
            "provider": provider,
            "fileId": file_id,
            "fileName": file_name,
            "mimeType": mime_type or "video/mp4",
            "fileSize": max(0, int(file_size or 0)),
            "durationSeconds": max(0.0, float(duration_seconds or 0.0)),
            "resolution": resolution,
            "ownerUserId": owner_oid,
            "ownerUsername": owner_username,
            "playbackMethod": playback_method if playback_method in PLAYBACK_METHODS else "backend_range_stream",
            "connectionMode": connection_mode,
            "isPublicAccess": bool(is_public_access),
            "supportsRange": bool(supports_range),
            "hasAdaptiveManifest": bool(has_adaptive_manifest),
            "adaptiveManifestType": adaptive_manifest_type,
            "qualities": list(qualities or []),
            "directMediaUrl": direct_media_url,
            "previewUrl": preview_url,
            "compatibilityWarning": compatibility_warning,
            "sessionStatus": "ACTIVE",
            "createdAt": now,
            "expiresAt": now + timedelta(seconds=norm_ttl),
        }
        result = await self.collection.insert_one(doc)
        doc["_id"] = result.inserted_id
        return doc

    async def get_by_session_id(self, session_id: str) -> dict[str, Any] | None:
        clean = (session_id or "").strip()
        if not clean:
            return None
        return await self.collection.find_one({"sessionId": clean})

    async def mark_status(self, session_id: str, status: str) -> dict[str, Any] | None:
        norm = (status or "RELEASED").upper()
        if norm not in PLAYBACK_SESSION_STATUSES:
            norm = "RELEASED"
        return await self.collection.find_one_and_update(
            {"sessionId": session_id},
            {"$set": {"sessionStatus": norm}},
            return_document=ReturnDocument.AFTER,
        )

    async def release_room_sessions(self, room_code: str) -> int:
        result = await self.collection.update_many(
            {"roomCode": room_code, "sessionStatus": "ACTIVE"},
            {"$set": {"sessionStatus": "RELEASED"}},
        )
        return int(result.modified_count)
