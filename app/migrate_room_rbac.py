"""Idempotent, non-destructive MongoDB migration from global Admin/Viewer roles to room-level RBAC.

Usage (from Video_sharing_backend_git):
    python -m app.migrate_room_rbac --dry-run
    python -m app.migrate_room_rbac --apply
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any

from . import database as db_mod
from .repositories import (
    PERMISSION_FULL_ACCESS,
    PERMISSION_STANDARD,
    ROOM_ROLE_ADMIN,
    ROOM_ROLE_VIEWER,
    RoomMembershipRepository,
    RoomRepository,
    utc_now,
)


async def migrate_room_rbac(db: Any, *, dry_run: bool = True) -> dict[str, Any]:
    """Safely backfill roomRole and normalize non-team user roles without deleting any documents."""
    if db is None:
        raise RuntimeError("MongoDB database connection is unavailable.")

    summary: dict[str, Any] = {
        "dryRun": bool(dry_run),
        "usersScanned": 0,
        "usersNormalizedToStandard": 0,
        "teamAccountsPreserved": 0,
        "roomsScanned": 0,
        "creatorMembershipsInitialized": 0,
        "membershipsScanned": 0,
        "membershipsBackfilled": 0,
        "errors": [],
    }

    now = utc_now()

    # 1. Normalize ordinary non-team accounts to standard ROLE_USER while preserving legacyRole snapshot
    # and never touching authorized Movbee Team accounts (isTeamMember == True).
    users_col = db["users"]
    async for udoc in users_col.find({}):
        summary["usersScanned"] += 1
        is_team = bool(udoc.get("isTeamMember", False))
        current_role = udoc.get("role") or "ROLE_USER"
        if is_team:
            summary["teamAccountsPreserved"] += 1
            continue

        needs_role_update = current_role != "ROLE_USER"
        needs_meta_cleanup = bool(udoc.get("requestedAccountType") or udoc.get("adminRequestStatus"))
        if needs_role_update or needs_meta_cleanup or not udoc.get("accountModel"):
            summary["usersNormalizedToStandard"] += 1
            if not dry_run:
                updates: dict[str, Any] = {
                    "role": "ROLE_USER",
                    "accountModel": "standard",
                    "updatedAt": now,
                }
                if not udoc.get("legacyRole") and current_role:
                    updates["legacyRole"] = current_role
                if udoc.get("adminRequestStatus"):
                    updates["legacyAdminRequestStatus"] = udoc.get("adminRequestStatus")
                    updates["adminRequestStatus"] = None
                if udoc.get("requestedAccountType"):
                    updates["legacyRequestedAccountType"] = udoc.get("requestedAccountType")
                    updates["requestedAccountType"] = None
                await users_col.update_one({"_id": udoc["_id"]}, {"$set": updates})

    # 2. Index active/all rooms and ensure every room creator holds an active ROOM_ADMIN membership
    rooms_col = db["rooms"]
    memberships_col = db["room_memberships"]
    membership_repo = RoomMembershipRepository(db)
    rooms_by_code: dict[str, dict[str, Any]] = {}
    async for rdoc in rooms_col.find({}):
        summary["roomsScanned"] += 1
        code = rdoc.get("code")
        if not code:
            continue
        rooms_by_code[code] = rdoc
        creator_id = rdoc.get("creatorId")
        creator_username = (rdoc.get("creator") or {}).get("username")
        if not creator_id or not creator_username:
            continue

        existing_creator_mem = await membership_repo.get_membership(
            room_code=code, username=creator_username
        )
        if existing_creator_mem is None or (
            existing_creator_mem.get("roomRole") != ROOM_ROLE_ADMIN
            or existing_creator_mem.get("permissionLevel") != PERMISSION_FULL_ACCESS
        ):
            summary["creatorMembershipsInitialized"] += 1
            if not dry_run:
                try:
                    await membership_repo.upsert_membership(
                        room_id=rdoc["_id"],
                        room_code=code,
                        user_id=creator_id,
                        username=creator_username,
                        room_role=ROOM_ROLE_ADMIN,
                        ensure_role=True,
                    )
                except Exception as exc:
                    summary["errors"].append(f"room {code} creator membership: {exc}")

    # 3. Backfill roomRole and chatMuted on all existing room_memberships documents
    async for mdoc in memberships_col.find({}):
        summary["membershipsScanned"] += 1
        room_doc = rooms_by_code.get(mdoc.get("roomCode"))
        is_creator = bool(room_doc and RoomRepository.is_creator(room_doc, mdoc.get("userId")))
        if is_creator:
            target_role = ROOM_ROLE_ADMIN
            target_perm = PERMISSION_FULL_ACCESS
        elif (mdoc.get("roomRole") or "").upper() == ROOM_ROLE_ADMIN or (
            (mdoc.get("permissionLevel") or "").upper() == PERMISSION_FULL_ACCESS
            and bool(mdoc.get("active", True))
        ):
            target_role = ROOM_ROLE_ADMIN
            target_perm = PERMISSION_FULL_ACCESS
        else:
            target_role = ROOM_ROLE_VIEWER
            target_perm = PERMISSION_STANDARD

        if (
            mdoc.get("roomRole") != target_role
            or mdoc.get("permissionLevel") != target_perm
            or "chatMuted" not in mdoc
        ):
            summary["membershipsBackfilled"] += 1
            if not dry_run:
                await memberships_col.update_one(
                    {"_id": mdoc["_id"]},
                    {
                        "$set": {
                            "roomRole": target_role,
                            "permissionLevel": target_perm,
                            "canManageParticipants": target_role == ROOM_ROLE_ADMIN,
                            "chatMuted": bool(mdoc.get("chatMuted", False))
                            if target_role == ROOM_ROLE_VIEWER
                            else False,
                            "updatedAt": now,
                        }
                    },
                )

    return summary


async def _main_async(apply_changes: bool) -> int:
    connected = await db_mod.connect_to_mongo()
    if not connected:
        print("Failed to connect to MongoDB. Check MONGODB_URI and MONGODB_DATABASE.", file=sys.stderr)
        return 1
    try:
        db = db_mod.get_mongo_database()
        report = await migrate_room_rbac(db, dry_run=not apply_changes)
        print(json.dumps(report, indent=2))
        return 0
    finally:
        await db_mod.close_mongo_connection()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Non-destructive Movbee migration from global Admin/Viewer roles to room-level RBAC."
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write migrated fields to MongoDB (default runs in safe read-only --dry-run mode).",
    )
    args = parser.parse_args(argv)
    return asyncio.run(_main_async(args.apply))


if __name__ == "__main__":
    raise SystemExit(main())
