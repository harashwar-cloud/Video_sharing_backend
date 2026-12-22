"""Safe, idempotent startup and CLI MongoDB runtime index initialization.

Creates missing TTL and query indexes across Movbee runtime collections without
dropping or mutating any existing indexes, and without touching production data.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, NamedTuple

from pymongo import ASCENDING, DESCENDING
from pymongo.errors import CollectionInvalid, DuplicateKeyError

from . import database as db_mod
from .init_auth_indexes import ensure_index_safe

logger = logging.getLogger("movbee.indexes")


class RuntimeIndexSpec(NamedTuple):
    collection: str
    name: str
    keys: list[tuple[str, int]]
    unique: bool = False
    partial_filter: dict[str, Any] | None = None
    expire_after_seconds: int | None = None


# Exhaustive, non-destructive runtime index registry aligned with Movbee repositories and queries.
RUNTIME_INDEX_SPECS: tuple[RuntimeIndexSpec, ...] = (
    # users
    RuntimeIndexSpec("users", "ux_users_username", [("username", ASCENDING)], unique=True),
    RuntimeIndexSpec("users", "ix_users_role_active", [("role", ASCENDING), ("active", ASCENDING)]),
    RuntimeIndexSpec(
        "users",
        "ux_users_legacyId",
        [("legacyId", ASCENDING)],
        unique=True,
        partial_filter={"legacyId": {"$type": "number"}},
    ),
    RuntimeIndexSpec(
        "users",
        "ux_users_email",
        [("email", ASCENDING)],
        unique=True,
        partial_filter={"email": {"$type": "string"}},
    ),
    RuntimeIndexSpec(
        "users",
        "ux_users_googleSub",
        [("googleSub", ASCENDING)],
        unique=True,
        partial_filter={"googleSub": {"$type": "string"}},
    ),
    RuntimeIndexSpec(
        "users",
        "ix_users_adminRequestStatus",
        [("adminRequestStatus", ASCENDING), ("adminRequestedAt", DESCENDING)],
        partial_filter={"adminRequestStatus": {"$type": "string"}},
    ),
    RuntimeIndexSpec("users", "ix_users_createdAt_desc", [("createdAt", DESCENDING)]),
    # videos
    RuntimeIndexSpec("videos", "ix_videos_source_driveFileId", [("source", ASCENDING), ("driveFileId", ASCENDING)]),
    RuntimeIndexSpec("videos", "ix_videos_uploadDate_desc", [("uploadDate", DESCENDING)]),
    RuntimeIndexSpec(
        "videos",
        "ux_videos_legacyId",
        [("legacyId", ASCENDING)],
        unique=True,
        partial_filter={"legacyId": {"$type": "number"}},
    ),
    # rooms
    RuntimeIndexSpec("rooms", "ux_rooms_code", [("code", ASCENDING)], unique=True),
    RuntimeIndexSpec("rooms", "ix_rooms_creatorId_active", [("creatorId", ASCENDING), ("active", ASCENDING)]),
    RuntimeIndexSpec(
        "rooms",
        "ix_rooms_active_isPasswordProtected",
        [("active", ASCENDING), ("isPasswordProtected", ASCENDING)],
    ),
    RuntimeIndexSpec("rooms", "ix_rooms_currentVideoId", [("currentVideoId", ASCENDING)]),
    RuntimeIndexSpec("rooms", "ix_rooms_createdAt_desc", [("createdAt", DESCENDING)]),
    RuntimeIndexSpec(
        "rooms",
        "ux_rooms_legacyId",
        [("legacyId", ASCENDING)],
        unique=True,
        partial_filter={"legacyId": {"$type": "number"}},
    ),
    # chat_messages
    RuntimeIndexSpec(
        "chat_messages",
        "ix_chat_roomCode_timestamp",
        [("roomCode", ASCENDING), ("timestamp", ASCENDING), ("_id", ASCENDING)],
    ),
    RuntimeIndexSpec("chat_messages", "ix_chat_roomId_id", [("roomId", ASCENDING), ("_id", ASCENDING)]),
    # room_memberships
    RuntimeIndexSpec(
        "room_memberships",
        "ux_memberships_roomId_userId",
        [("roomId", ASCENDING), ("userId", ASCENDING)],
        unique=True,
        partial_filter={"roomId": {"$type": "objectId"}, "userId": {"$type": "objectId"}},
    ),
    RuntimeIndexSpec(
        "room_memberships",
        "ux_memberships_roomCode_username",
        [("roomCode", ASCENDING), ("username", ASCENDING)],
        unique=True,
        partial_filter={"roomCode": {"$type": "string"}, "username": {"$type": "string"}},
    ),
    RuntimeIndexSpec(
        "room_memberships",
        "ix_memberships_roomCode_active_username",
        [("roomCode", ASCENDING), ("active", ASCENDING), ("username", ASCENDING)],
    ),
    RuntimeIndexSpec(
        "room_memberships",
        "ix_memberships_roomCode_active_roomRole",
        [("roomCode", ASCENDING), ("active", ASCENDING), ("roomRole", ASCENDING)],
    ),
    RuntimeIndexSpec("room_memberships", "ix_memberships_username_active", [("username", ASCENDING), ("active", ASCENDING)]),
    RuntimeIndexSpec("room_memberships", "ix_memberships_userId_active", [("userId", ASCENDING), ("active", ASCENDING)]),
    # email_verifications
    RuntimeIndexSpec(
        "email_verifications",
        "ix_email_verifications_email_createdAt",
        [("email", ASCENDING), ("createdAt", DESCENDING)],
    ),
    RuntimeIndexSpec(
        "email_verifications",
        "ix_email_verifications_ip_createdAt",
        [("requestIp", ASCENDING), ("createdAt", DESCENDING)],
    ),
    RuntimeIndexSpec(
        "email_verifications",
        "ttl_email_verifications_expiresAt",
        [("expiresAt", ASCENDING)],
        expire_after_seconds=0,
    ),
    # otp_records (cleanup TTL is intentionally decoupled from application expiresAt)
    RuntimeIndexSpec(
        "otp_records",
        "ix_otp_records_email_purpose_createdAt",
        [("email", ASCENDING), ("purpose", ASCENDING), ("createdAt", DESCENDING)],
    ),
    RuntimeIndexSpec(
        "otp_records",
        "ix_otp_records_userId_purpose_createdAt",
        [("userId", ASCENDING), ("purpose", ASCENDING), ("createdAt", DESCENDING)],
    ),
    RuntimeIndexSpec(
        "otp_records",
        "ix_otp_records_ip_createdAt",
        [("requestIp", ASCENDING), ("createdAt", DESCENDING)],
    ),
    RuntimeIndexSpec(
        "otp_records",
        "ttl_otp_records_cleanupAt",
        [("cleanupAt", ASCENDING)],
        expire_after_seconds=0,
    ),
    # admin_authorizations
    RuntimeIndexSpec(
        "admin_authorizations",
        "ix_admin_auth_email_status",
        [("email", ASCENDING), ("status", ASCENDING), ("createdAt", DESCENDING)],
    ),
    RuntimeIndexSpec("admin_authorizations", "ix_admin_auth_createdAt_desc", [("createdAt", DESCENDING)]),
    # permission_audit_logs
    RuntimeIndexSpec("permission_audit_logs", "ix_perm_audit_createdAt_desc", [("createdAt", DESCENDING)]),
    RuntimeIndexSpec(
        "permission_audit_logs",
        "ix_perm_audit_roomCode_createdAt",
        [("roomCode", ASCENDING), ("createdAt", DESCENDING)],
    ),
    # google_drive_connections
    RuntimeIndexSpec("google_drive_connections", "ux_gdrive_conn_userId", [("userId", ASCENDING)], unique=True),
    # google_drive_file_cache
    RuntimeIndexSpec(
        "google_drive_file_cache",
        "ux_gdrive_cache_file_owner",
        [("fileId", ASCENDING), ("ownerUserId", ASCENDING)],
        unique=True,
    ),
    RuntimeIndexSpec(
        "google_drive_file_cache",
        "ttl_gdrive_cache_metadataCachedAt",
        [("metadataCachedAt", ASCENDING)],
        expire_after_seconds=3600,
    ),
    # playback_sessions
    RuntimeIndexSpec("playback_sessions", "ux_playback_sessions_sessionId", [("sessionId", ASCENDING)], unique=True),
    RuntimeIndexSpec(
        "playback_sessions",
        "ix_playback_sessions_room_status",
        [("roomCode", ASCENDING), ("sessionStatus", ASCENDING)],
    ),
    RuntimeIndexSpec(
        "playback_sessions",
        "ttl_playback_sessions_expiresAt",
        [("expiresAt", ASCENDING)],
        expire_after_seconds=0,
    ),
    # public_drive_collections
    RuntimeIndexSpec(
        "public_drive_collections",
        "ux_pub_collections_folderId",
        [("normalizedFolderId", ASCENDING)],
        unique=True,
    ),
    RuntimeIndexSpec(
        "public_drive_collections",
        "ix_pub_collections_owner_createdAt",
        [("ownerUserId", ASCENDING), ("createdAt", DESCENDING)],
    ),
    RuntimeIndexSpec(
        "public_drive_collections",
        "ix_pub_collections_status_lastSyncedAt",
        [("status", ASCENDING), ("lastSyncedAt", DESCENDING)],
    ),
    # public_drive_items
    RuntimeIndexSpec(
        "public_drive_items",
        "ux_pub_items_col_fileId",
        [("collectionId", ASCENDING), ("driveFileId", ASCENDING)],
        unique=True,
    ),
    RuntimeIndexSpec(
        "public_drive_items",
        "ix_pub_items_col_cat_order",
        [("collectionId", ASCENDING), ("category", ASCENDING), ("sortOrder", ASCENDING)],
    ),
    # public_drive_reports
    RuntimeIndexSpec(
        "public_drive_reports",
        "ix_pub_reports_status_createdAt",
        [("status", ASCENDING), ("createdAt", DESCENDING)],
    ),
    RuntimeIndexSpec(
        "public_drive_reports",
        "ix_pub_reports_col_createdAt",
        [("collectionId", ASCENDING), ("createdAt", DESCENDING)],
    ),
)


async def _find_unique_key_conflicts(collection: Any, spec: RuntimeIndexSpec) -> int:
    """Detect existing duplicate keys before creating a unique index so errors are actionable."""
    pipeline: list[dict[str, Any]] = []
    if spec.partial_filter:
        pipeline.append({"$match": spec.partial_filter})
    group_id = {field: f"${field}" for field, _ in spec.keys} if len(spec.keys) > 1 else f"${spec.keys[0][0]}"
    pipeline.extend(
        [
            {"$group": {"_id": group_id, "count": {"$sum": 1}}},
            {"$match": {"count": {"$gt": 1}}},
            {"$limit": 5},
        ]
    )
    cursor = await collection.aggregate(pipeline)
    dups = await cursor.to_list(length=5)
    return len(dups)


async def ensure_runtime_indexes(db: Any, *, raise_on_conflict: bool = False) -> dict[str, str]:
    """Ensure all Movbee runtime collections and indexes exist safely and idempotently.

    Skips raw dict test doubles when collection metadata APIs are unavailable.
    Never drops or replaces an existing incompatible index.
    """
    if db is None or isinstance(db, dict) or not hasattr(db, "list_collection_names"):
        return {}

    results: dict[str, str] = {}
    existing_collections = set(await db.list_collection_names())
    index_cache: dict[str, dict[str, Any]] = {}

    for spec in RUNTIME_INDEX_SPECS:
        label = f"{spec.collection}.{spec.name}"
        if spec.collection not in existing_collections:
            try:
                await db.create_collection(spec.collection)
            except CollectionInvalid:
                pass
            except Exception as exc:
                msg = f"Failed ensuring collection '{spec.collection}': {exc}"
                if raise_on_conflict:
                    raise RuntimeError(msg) from exc
                logger.warning(msg)
                results[label] = "error"
                continue
            existing_collections.add(spec.collection)

        col = db[spec.collection]
        if spec.collection not in index_cache:
            index_cache[spec.collection] = await col.index_information()

        if spec.unique and spec.name not in index_cache[spec.collection]:
            try:
                dup_count = await _find_unique_key_conflicts(col, spec)
                if dup_count > 0:
                    msg = (
                        f"Duplicate key values detected on '{spec.collection}' before creating unique index "
                        f"'{spec.name}' (sample conflicts={dup_count}); skipping creation."
                    )
                    if raise_on_conflict:
                        raise RuntimeError(msg)
                    logger.warning(msg)
                    results[label] = "conflict"
                    continue
            except RuntimeError:
                raise
            except Exception as exc:
                logger.warning("Duplicate precheck skipped for %s: %s", label, exc)

        try:
            status = await ensure_index_safe(
                col,
                name=spec.name,
                keys=spec.keys,
                unique=spec.unique,
                partial_filter=spec.partial_filter,
                expire_after_seconds=spec.expire_after_seconds,
            )
            results[label] = status
            if status == "created":
                index_cache[spec.collection] = await col.index_information()
        except (RuntimeError, DuplicateKeyError) as exc:
            msg = f"Index safeguard triggered for {label}: {exc}"
            if raise_on_conflict:
                raise RuntimeError(msg) from exc
            logger.warning(msg)
            results[label] = "conflict"
        except Exception as exc:
            msg = f"Unexpected error ensuring index {label}: {exc}"
            if raise_on_conflict:
                raise RuntimeError(msg) from exc
            logger.warning(msg)
            results[label] = "error"

    return results


async def _run_cli() -> dict[str, str]:
    connected = await db_mod.connect_to_mongo()
    if not connected:
        raise RuntimeError("Failed to connect to MongoDB. Check MONGODB_URI and MONGODB_DATABASE.")
    try:
        db = db_mod.get_mongo_database()
        return await ensure_runtime_indexes(db, raise_on_conflict=True)
    finally:
        await db_mod.close_mongo_connection()


def main() -> int:
    results = asyncio.run(_run_cli())
    for idx_name, status in results.items():
        print(f"[{status.upper()}] {idx_name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
