"""Async MongoDB repository for the 'room_memberships' join collection."""

from __future__ import annotations

from typing import Any

from bson import ObjectId
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from .base import (
    DuplicateResourceError,
    format_iso_utc,
    parse_object_id,
    serialize_id,
    utc_now,
)


PERMISSION_STANDARD = "STANDARD"
PERMISSION_FULL_ACCESS = "FULL_ACCESS"

ROOM_ROLE_ADMIN = "ROOM_ADMIN"
ROOM_ROLE_VIEWER = "ROOM_VIEWER"
VALID_ROOM_ROLES: tuple[str, ...] = (ROOM_ROLE_ADMIN, ROOM_ROLE_VIEWER)

ROOM_FULL_ACCESS_CAPABILITIES: tuple[str, ...] = (
    "control_playback",
    "manage_queue",
    "control_shared_browser",
    "manage_participants",
    "moderate_chat",
    "manage_settings",
    "chat",
)


def normalize_room_role_value(value: str | None) -> str:
    """Normalize ROOM_ADMIN / ROOM_VIEWER (and legacy FULL_ACCESS / STANDARD) safely."""
    clean = (value or "").strip().upper()
    if clean in {ROOM_ROLE_ADMIN, "ADMIN", "OWNER", PERMISSION_FULL_ACCESS}:
        return ROOM_ROLE_ADMIN
    if clean in {ROOM_ROLE_VIEWER, "VIEWER", PERMISSION_STANDARD, ""}:
        return ROOM_ROLE_VIEWER
    raise ValueError("Invalid room role. Must be ROOM_ADMIN or ROOM_VIEWER.")


def resolve_effective_room_role(doc: dict[str, Any] | None, *, is_creator: bool = False) -> str:
    """Resolve room-scoped role with zero-downtime compatibility for legacy memberships."""
    if is_creator:
        return ROOM_ROLE_ADMIN
    if doc is None:
        return ROOM_ROLE_VIEWER
    raw_role = (doc.get("roomRole") or "").strip().upper()
    if raw_role in {ROOM_ROLE_ADMIN, "ADMIN", "OWNER", PERMISSION_FULL_ACCESS}:
        return ROOM_ROLE_ADMIN
    if raw_role in {ROOM_ROLE_VIEWER, "VIEWER", PERMISSION_STANDARD}:
        return ROOM_ROLE_VIEWER
    if (doc.get("permissionLevel") or "").strip().upper() == PERMISSION_FULL_ACCESS:
        return ROOM_ROLE_ADMIN
    return ROOM_ROLE_VIEWER


class RoomMembershipRepository:
    """Data-access layer for M:N room memberships with atomic upserts and room permissions."""

    COLLECTION = "room_memberships"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db[self.COLLECTION]

    @staticmethod
    def serialize_membership(
        doc: dict[str, Any] | None,
        *,
        is_creator: bool = False,
    ) -> dict[str, Any] | None:
        if doc is None:
            return None
        room_role = resolve_effective_room_role(doc, is_creator=is_creator)
        is_room_admin = room_role == ROOM_ROLE_ADMIN
        level = PERMISSION_FULL_ACCESS if is_room_admin else PERMISSION_STANDARD
        return {
            "id": serialize_id(doc.get("_id")),
            "roomId": serialize_id(doc.get("roomId")),
            "roomCode": doc["roomCode"],
            "userId": serialize_id(doc.get("userId")),
            "username": doc["username"],
            "active": bool(doc.get("active", True)),
            "connectionStatus": (
                "ACTIVE" if (doc.get("connectionStatus") or "").upper() == "ACTIVE" else "OFFLINE"
            ),
            "locationSharingEnabled": bool(doc.get("locationSharingEnabled", False)),
            "roomRole": room_role,
            "isRoomAdmin": is_room_admin,
            "permissionLevel": level,
            "hasFullAccess": is_room_admin,
            "canManageParticipants": bool(
                is_room_admin
                and (
                    is_creator
                    or doc.get("roomRole") == ROOM_ROLE_ADMIN
                    or doc.get("canManageParticipants", True)
                )
            ),
            "canModerateChat": is_room_admin,
            "canManageSettings": is_room_admin,
            "chatMuted": bool(not is_room_admin and doc.get("chatMuted", False)),
            "grantedBy": doc.get("grantedBy"),
            "grantedAt": format_iso_utc(doc.get("grantedAt")),
            "updatedAt": format_iso_utc(doc.get("updatedAt")),
            "joinedAt": format_iso_utc(doc.get("joinedAt")),
            "lastActivityAt": format_iso_utc(
                doc.get("lastActivityAt") or doc.get("updatedAt") or doc.get("joinedAt")
            ),
        }

    async def upsert_membership(
        self,
        *,
        room_id: str | ObjectId,
        room_code: str,
        user_id: str | ObjectId,
        username: str,
        room_role: str = ROOM_ROLE_VIEWER,
        ensure_role: bool = False,
    ) -> dict[str, Any]:
        """Atomically record or reactivate room membership with race and conflict guards."""
        room_oid = parse_object_id(room_id)
        user_oid = parse_object_id(user_id)
        norm_role = normalize_room_role_value(room_role)
        is_admin_role = norm_role == ROOM_ROLE_ADMIN
        now = utc_now()

        set_fields: dict[str, Any] = {
            "active": True,
            "lastActivityAt": now,
            "updatedAt": now,
        }
        set_on_insert: dict[str, Any] = {
            "roomId": room_oid,
            "userId": user_oid,
            "roomCode": room_code,
            "username": username,
            "locationSharingEnabled": False,
            "connectionStatus": "OFFLINE",
            "joinedAt": now,
        }
        if ensure_role:
            set_fields["roomRole"] = norm_role
            set_fields["permissionLevel"] = (
                PERMISSION_FULL_ACCESS if is_admin_role else PERMISSION_STANDARD
            )
            set_fields["canManageParticipants"] = is_admin_role
            if is_admin_role:
                set_fields["chatMuted"] = False
            else:
                set_on_insert["chatMuted"] = False
        else:
            set_on_insert["roomRole"] = norm_role
            set_on_insert["permissionLevel"] = (
                PERMISSION_FULL_ACCESS if is_admin_role else PERMISSION_STANDARD
            )
            set_on_insert["canManageParticipants"] = is_admin_role
            set_on_insert["chatMuted"] = False

        # MongoDB raises WriteError (code 40) if any path appears in both $set and $setOnInsert.
        for conflicting_key in set_fields:
            set_on_insert.pop(conflicting_key, None)

        for attempt in range(2):
            try:
                doc = await self.collection.find_one_and_update(
                    {"roomCode": room_code, "username": username},
                    {
                        "$set": set_fields,
                        "$setOnInsert": set_on_insert,
                    },
                    upsert=True,
                    return_document=ReturnDocument.AFTER,
                )
            except DuplicateKeyError as exc:
                existing_by_key = await self.collection.find_one(
                    {"roomCode": room_code, "username": username}
                )
                if existing_by_key is not None:
                    if (
                        existing_by_key.get("roomId") != room_oid
                        or existing_by_key.get("userId") != user_oid
                    ):
                        raise DuplicateResourceError(
                            "Existing room membership identifiers conflict with requested roomId/userId."
                        ) from exc
                    if attempt == 0:
                        continue
                raise DuplicateResourceError(
                    "Membership conflicts with an existing (roomId, userId) or (roomCode, username) record."
                ) from exc

            if doc is not None and (
                doc.get("roomId") != room_oid or doc.get("userId") != user_oid
            ):
                raise DuplicateResourceError(
                    "Existing room membership identifiers conflict with requested roomId/userId."
                )
            return doc

        raise DuplicateResourceError("Failed to upsert room membership after duplicate-key retry.")

    async def deactivate_membership(self, *, room_code: str, username: str) -> bool:
        """Mark an existing membership inactive, stop location sharing, and reset room role to viewer."""
        now = utc_now()
        result = await self.collection.update_one(
            {"roomCode": room_code, "username": username},
            {
                "$set": {
                    "active": False,
                    "roomRole": ROOM_ROLE_VIEWER,
                    "permissionLevel": PERMISSION_STANDARD,
                    "canManageParticipants": False,
                    "chatMuted": False,
                    "locationSharingEnabled": False,
                    "connectionStatus": "OFFLINE",
                    "lastActivityAt": now,
                    "updatedAt": now,
                }
            },
        )
        return result.matched_count > 0

    async def set_connection_status(
        self,
        *,
        room_code: str,
        username: str,
        status: str,
    ) -> dict[str, Any] | None:
        """Update real-time WebSocket connection status and lastActivityAt for an active member."""
        norm_status = "ACTIVE" if (status or "").strip().upper() == "ACTIVE" else "OFFLINE"
        now = utc_now()
        return await self.collection.find_one_and_update(
            {"roomCode": room_code, "username": username, "active": True},
            {
                "$set": {
                    "connectionStatus": norm_status,
                    "lastActivityAt": now,
                    "updatedAt": now,
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def set_location_sharing(
        self,
        *,
        room_code: str,
        username: str,
        enabled: bool,
    ) -> dict[str, Any] | None:
        """Persist explicit voluntary room-scoped location sharing consent for an active member."""
        now = utc_now()
        return await self.collection.find_one_and_update(
            {"roomCode": room_code, "username": username, "active": True},
            {
                "$set": {
                    "locationSharingEnabled": bool(enabled),
                    "lastActivityAt": now,
                    "updatedAt": now,
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def mark_activity(self, *, room_code: str, username: str) -> None:
        """Update last room activity timestamp without mutating unrelated fields."""
        now = utc_now()
        await self.collection.update_one(
            {"roomCode": room_code, "username": username, "active": True},
            {"$set": {"lastActivityAt": now}},
        )

    async def clear_room_ephemeral_state(self, room_code: str) -> None:
        """Stop location sharing and mark all room memberships offline when a room session closes."""
        now = utc_now()
        await self.collection.update_many(
            {"roomCode": room_code},
            {
                "$set": {
                    "locationSharingEnabled": False,
                    "connectionStatus": "OFFLINE",
                    "updatedAt": now,
                }
            },
        )

    async def delete_by_room_code(self, room_code: str) -> None:
        """Remove memberships after a room session is permanently destroyed."""
        await self.collection.delete_many({"roomCode": room_code})

    async def get_membership(self, *, room_code: str, username: str) -> dict[str, Any] | None:
        return await self.collection.find_one({"roomCode": room_code, "username": username})

    async def is_active_member(self, *, room_code: str, username: str) -> bool:
        doc = await self.collection.find_one(
            {"roomCode": room_code, "username": username, "active": True},
            projection={"_id": 1},
        )
        return doc is not None

    async def is_room_admin(self, *, room_code: str, username: str) -> bool:
        doc = await self.collection.find_one(
            {
                "roomCode": room_code,
                "username": username,
                "active": True,
                "$or": [
                    {"roomRole": ROOM_ROLE_ADMIN},
                    {"permissionLevel": PERMISSION_FULL_ACCESS},
                ],
            },
            projection={"_id": 1},
        )
        return doc is not None

    async def has_full_access(self, *, room_code: str, username: str) -> bool:
        return await self.is_room_admin(room_code=room_code, username=username)

    async def can_manage_participants(self, *, room_code: str, username: str) -> bool:
        return await self.is_room_admin(room_code=room_code, username=username)

    async def is_chat_muted(self, *, room_code: str, username: str) -> bool:
        doc = await self.collection.find_one(
            {
                "roomCode": room_code,
                "username": username,
                "active": True,
                "chatMuted": True,
                "roomRole": {"$ne": ROOM_ROLE_ADMIN},
            },
            projection={"_id": 1},
        )
        return doc is not None

    async def set_chat_muted(
        self,
        *,
        room_code: str,
        target_username: str,
        muted: bool,
        moderated_by: str,
    ) -> dict[str, Any] | None:
        now = utc_now()
        return await self.collection.find_one_and_update(
            {"roomCode": room_code, "username": target_username, "active": True},
            {
                "$set": {
                    "chatMuted": bool(muted),
                    "chatMutedBy": moderated_by if muted else None,
                    "chatMutedAt": now if muted else None,
                    "updatedAt": now,
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def set_room_role(
        self,
        *,
        room_code: str,
        target_username: str,
        room_role: str,
        granted_by_id: str | ObjectId,
        granted_by_username: str,
        can_manage_participants: bool | None = None,
    ) -> dict[str, Any] | None:
        """Grant or revoke ROOM_ADMIN role on an active membership inside a single room."""
        norm_role = normalize_room_role_value(room_role)
        granter_oid = parse_object_id(granted_by_id)
        now = utc_now()
        if norm_role == ROOM_ROLE_ADMIN:
            allow_participants = True if can_manage_participants is None else bool(can_manage_participants)
            updates: dict[str, Any] = {
                "roomRole": ROOM_ROLE_ADMIN,
                "permissionLevel": PERMISSION_FULL_ACCESS,
                "canManageParticipants": allow_participants,
                "chatMuted": False,
                "chatMutedBy": None,
                "chatMutedAt": None,
                "grantedById": granter_oid,
                "grantedBy": granted_by_username,
                "grantedAt": now,
                "updatedAt": now,
            }
        else:
            updates = {
                "roomRole": ROOM_ROLE_VIEWER,
                "permissionLevel": PERMISSION_STANDARD,
                "canManageParticipants": False,
                "grantedById": None,
                "grantedBy": None,
                "grantedAt": None,
                "updatedAt": now,
            }

        return await self.collection.find_one_and_update(
            {"roomCode": room_code, "username": target_username, "active": True},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )

    async def set_room_permission(
        self,
        *,
        room_code: str,
        target_username: str,
        permission_level: str,
        granted_by_id: str | ObjectId,
        granted_by_username: str,
        can_manage_participants: bool = True,
    ) -> dict[str, Any] | None:
        """Backward-compatible wrapper mapping permissionLevel/roomRole to room_role."""
        norm_role = normalize_room_role_value(permission_level)
        return await self.set_room_role(
            room_code=room_code,
            target_username=target_username,
            room_role=norm_role,
            granted_by_id=granted_by_id,
            granted_by_username=granted_by_username,
            can_manage_participants=can_manage_participants,
        )

    async def get_active_usernames(self, room_code: str) -> set[str]:
        cursor = self.collection.find(
            {"roomCode": room_code, "active": True},
            projection={"username": 1},
        )
        return {doc["username"] async for doc in cursor if doc.get("username")}

    async def list_by_room_code(
        self,
        room_code: str,
        *,
        active_only: bool = True,
    ) -> list[dict[str, Any]]:
        query: dict[str, Any] = {"roomCode": room_code}
        if active_only:
            query["active"] = True
        cursor = self.collection.find(query)
        return [doc async for doc in cursor]

    async def get_user_active_room_codes(self, username: str) -> set[str]:
        clean = (username or "").strip()
        if not clean:
            return set()
        cursor = self.collection.find(
            {"username": clean, "active": True},
            projection={"roomCode": 1},
        )
        return {
            str(doc["roomCode"]).upper()
            async for doc in cursor
            if doc.get("roomCode")
        }
