"""Safe, additive MongoDB index setup for Email Verification & Google Sign-In.

Usage (from Video_sharing_backend_git):
    python -m app.init_auth_indexes

Guarantees:
- Preserves all 19 existing Movbee indexes without dropping or modifying them.
- Checks existing `users` documents for duplicates before creating unique partial indexes.
- Creates `email_verifications` collection (if missing) and TTL/query indexes safely.
- Never prints or logs database connection strings or credentials.
"""

from __future__ import annotations

import asyncio
from typing import Any

from pymongo import ASCENDING, DESCENDING

from . import database as db_mod


def _normalize_key_spec(key_spec: list[tuple[str, int]]) -> list[tuple[str, int]]:
    return [(str(k), int(d)) for k, d in key_spec]


def _normalize_filter_expr(expr: Any) -> Any:
    """Recursively normalize SON/mapping structures so equality checks stay order-independent."""
    if isinstance(expr, dict):
        return {str(k): _normalize_filter_expr(v) for k, v in expr.items()}
    if isinstance(expr, list):
        return [_normalize_filter_expr(v) for v in expr]
    return expr


async def check_user_auth_duplicates(db: Any) -> list[str]:
    """Return a list of duplicate conflicts preventing unique email/googleSub index creation."""
    conflicts: list[str] = []
    users_col = db["users"]

    for field, label in (("email", "ux_users_email"), ("googleSub", "ux_users_googleSub")):
        pipeline = [
            {"$match": {field: {"$type": "string"}}},
            {"$group": {"_id": f"${field}", "count": {"$sum": 1}}},
            {"$match": {"count": {"$gt": 1}}},
            {"$limit": 5},
        ]
        dups = await (await users_col.aggregate(pipeline)).to_list(length=5)
        if dups:
            conflicts.append(f"Duplicate '{field}' values detected before creating '{label}' (count={len(dups)}).")

    return conflicts


async def ensure_index_safe(
    collection: Any,
    *,
    name: str,
    keys: list[tuple[str, int]],
    unique: bool = False,
    partial_filter: dict[str, Any] | None = None,
    expire_after_seconds: int | None = None,
) -> str:
    """Idempotently verify or create a MongoDB index without dropping existing indexes."""
    existing_info = await collection.index_information()
    wanted_keys = _normalize_key_spec(keys)

    if name in existing_info:
        current = existing_info[name]
        cur_keys = _normalize_key_spec(current.get("key") or [])
        cur_unique = bool(current.get("unique", False))
        cur_partial = _normalize_filter_expr(current.get("partialFilterExpression"))
        cur_ttl = current.get("expireAfterSeconds")
        if (
            cur_keys != wanted_keys
            or cur_unique != bool(unique)
            or cur_partial != _normalize_filter_expr(partial_filter)
            or cur_ttl != expire_after_seconds
        ):
            raise RuntimeError(
                f"Existing index '{name}' on '{collection.name}' has incompatible options; refusing to drop or replace it."
            )
        return "skipped"

    kwargs: dict[str, Any] = {"name": name}
    if unique:
        kwargs["unique"] = True
    if partial_filter is not None:
        kwargs["partialFilterExpression"] = partial_filter
    if expire_after_seconds is not None:
        kwargs["expireAfterSeconds"] = int(expire_after_seconds)

    await collection.create_index(keys, **kwargs)
    return "created"


async def ensure_auth_indexes(db: Any) -> dict[str, str]:
    """Create additive indexes for email verification and Google Sign-In safely."""
    existing_collections = set(await db.list_collection_names())
    if "users" not in existing_collections:
        raise RuntimeError("Collection 'users' does not exist in target database.")

    conflicts = await check_user_auth_duplicates(db)
    if conflicts:
        raise RuntimeError(" ".join(conflicts))

    if "email_verifications" not in existing_collections:
        await db.create_collection("email_verifications")

    results: dict[str, str] = {}
    users_col = db["users"]
    ver_col = db["email_verifications"]

    results["users.ux_users_email"] = await ensure_index_safe(
        users_col,
        name="ux_users_email",
        keys=[("email", ASCENDING)],
        unique=True,
        partial_filter={"email": {"$type": "string"}},
    )
    results["users.ux_users_googleSub"] = await ensure_index_safe(
        users_col,
        name="ux_users_googleSub",
        keys=[("googleSub", ASCENDING)],
        unique=True,
        partial_filter={"googleSub": {"$type": "string"}},
    )
    results["email_verifications.ix_email_verifications_email_createdAt"] = await ensure_index_safe(
        ver_col,
        name="ix_email_verifications_email_createdAt",
        keys=[("email", ASCENDING), ("createdAt", DESCENDING)],
    )
    results["email_verifications.ix_email_verifications_ip_createdAt"] = await ensure_index_safe(
        ver_col,
        name="ix_email_verifications_ip_createdAt",
        keys=[("requestIp", ASCENDING), ("createdAt", DESCENDING)],
    )
    results["email_verifications.ttl_email_verifications_expiresAt"] = await ensure_index_safe(
        ver_col,
        name="ttl_email_verifications_expiresAt",
        keys=[("expiresAt", ASCENDING)],
        expire_after_seconds=0,
    )

    if "otp_records" not in existing_collections:
        await db.create_collection("otp_records")
    otp_col = db["otp_records"]
    results["otp_records.ix_otp_records_email_purpose_createdAt"] = await ensure_index_safe(
        otp_col,
        name="ix_otp_records_email_purpose_createdAt",
        keys=[("email", ASCENDING), ("purpose", ASCENDING), ("createdAt", DESCENDING)],
    )
    results["otp_records.ix_otp_records_userId_purpose_createdAt"] = await ensure_index_safe(
        otp_col,
        name="ix_otp_records_userId_purpose_createdAt",
        keys=[("userId", ASCENDING), ("purpose", ASCENDING), ("createdAt", DESCENDING)],
    )
    results["otp_records.ix_otp_records_ip_createdAt"] = await ensure_index_safe(
        otp_col,
        name="ix_otp_records_ip_createdAt",
        keys=[("requestIp", ASCENDING), ("createdAt", DESCENDING)],
    )
    results["otp_records.ttl_otp_records_cleanupAt"] = await ensure_index_safe(
        otp_col,
        name="ttl_otp_records_cleanupAt",
        keys=[("cleanupAt", ASCENDING)],
        expire_after_seconds=0,
    )

    if "admin_authorizations" not in existing_collections:
        await db.create_collection("admin_authorizations")
    admin_auth_col = db["admin_authorizations"]
    results["admin_authorizations.ix_admin_auth_email_status"] = await ensure_index_safe(
        admin_auth_col,
        name="ix_admin_auth_email_status",
        keys=[("email", ASCENDING), ("status", ASCENDING), ("createdAt", DESCENDING)],
    )

    if "permission_audit_logs" not in existing_collections:
        await db.create_collection("permission_audit_logs")
    audit_col = db["permission_audit_logs"]
    results["permission_audit_logs.ix_perm_audit_createdAt_desc"] = await ensure_index_safe(
        audit_col,
        name="ix_perm_audit_createdAt_desc",
        keys=[("createdAt", DESCENDING)],
    )
    results["permission_audit_logs.ix_perm_audit_roomCode_createdAt"] = await ensure_index_safe(
        audit_col,
        name="ix_perm_audit_roomCode_createdAt",
        keys=[("roomCode", ASCENDING), ("createdAt", DESCENDING)],
    )

    if "google_drive_connections" not in existing_collections:
        await db.create_collection("google_drive_connections")
    gdrive_conn_col = db["google_drive_connections"]
    results["google_drive_connections.ux_gdrive_conn_userId"] = await ensure_index_safe(
        gdrive_conn_col,
        name="ux_gdrive_conn_userId",
        keys=[("userId", ASCENDING)],
        unique=True,
    )

    if "google_drive_file_cache" not in existing_collections:
        await db.create_collection("google_drive_file_cache")
    gdrive_cache_col = db["google_drive_file_cache"]
    results["google_drive_file_cache.ux_gdrive_cache_file_owner"] = await ensure_index_safe(
        gdrive_cache_col,
        name="ux_gdrive_cache_file_owner",
        keys=[("fileId", ASCENDING), ("ownerUserId", ASCENDING)],
        unique=True,
    )
    results["google_drive_file_cache.ttl_gdrive_cache_metadataCachedAt"] = await ensure_index_safe(
        gdrive_cache_col,
        name="ttl_gdrive_cache_metadataCachedAt",
        keys=[("metadataCachedAt", ASCENDING)],
        expire_after_seconds=3600,
    )

    if "playback_sessions" not in existing_collections:
        await db.create_collection("playback_sessions")
    pb_col = db["playback_sessions"]
    results["playback_sessions.ux_playback_sessions_sessionId"] = await ensure_index_safe(
        pb_col,
        name="ux_playback_sessions_sessionId",
        keys=[("sessionId", ASCENDING)],
        unique=True,
    )
    results["playback_sessions.ix_playback_sessions_room_status"] = await ensure_index_safe(
        pb_col,
        name="ix_playback_sessions_room_status",
        keys=[("roomCode", ASCENDING), ("sessionStatus", ASCENDING)],
    )
    results["playback_sessions.ttl_playback_sessions_expiresAt"] = await ensure_index_safe(
        pb_col,
        name="ttl_playback_sessions_expiresAt",
        keys=[("expiresAt", ASCENDING)],
        expire_after_seconds=0,
    )

    if "desktop_handoffs" not in existing_collections:
        await db.create_collection("desktop_handoffs")
    handoff_col = db["desktop_handoffs"]
    results["desktop_handoffs.ux_desktop_handoffs_codeHash"] = await ensure_index_safe(
        handoff_col,
        name="ux_desktop_handoffs_codeHash",
        keys=[("codeHash", ASCENDING)],
        unique=True,
    )
    results["desktop_handoffs.ttl_desktop_handoffs_expiresAt"] = await ensure_index_safe(
        handoff_col,
        name="ttl_desktop_handoffs_expiresAt",
        keys=[("expiresAt", ASCENDING)],
        expire_after_seconds=0,
    )
    return results


async def _run_cli() -> dict[str, str]:
    connected = await db_mod.connect_to_mongo()
    if not connected:
        raise RuntimeError("Failed to connect to MongoDB. Check MONGODB_URI and MONGODB_DATABASE.")
    try:
        db = db_mod.get_mongo_database()
        return await ensure_auth_indexes(db)
    finally:
        await db_mod.close_mongo_connection()


def main() -> int:
    results = asyncio.run(_run_cli())
    for idx_name, status in results.items():
        print(f"[{status.upper()}] {idx_name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
