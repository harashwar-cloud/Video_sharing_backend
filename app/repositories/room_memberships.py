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

ROOM_FULL_ACCESS_CAPABILITIES: tuple[str, ...] = (
    "control_playback",
    "manage_queue",
    "control_shared_browser",
    "manage_participants",
    "chat",
)


class RoomMembershipRepository:
    """Data-access layer for M:N room memberships with atomic upserts and room permissions."""

    COLLECTION = "room_memberships"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db[self.COLLECTION]

    @staticmethod
    def serialize_membership(doc: dict[str, Any] | None) -> dict[str, Any] | None:
        if doc is None:
            return None
        level = (doc.get("permissionLevel") or PERMISSION_STANDARD).upper()
        if level not in {PERMISSION_STANDARD, PERMISSION_FULL_ACCESS}:
            level = PERMISSION_STANDARD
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
            "permissionLevel": level,
            "hasFullAccess": level == PERMISSION_FULL_ACCESS,
            "canManageParticipants": bool(
                level == PERMISSION_FULL_ACCESS and doc.get("canManageParticipants", False)
            ),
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
    ) -> dict[str, Any]:
        """Atomically record or reactivate room membership with race and conflict guards."""
        room_oid = parse_object_id(room_id)
        user_oid = parse_object_id(user_id)
        now = utc_now()

        for attempt in range(2):
            try:
                doc = await self.collection.find_one_and_update(
                    {"roomCode": room_code, "username": username},
                    {
                        "$set": {
                            "active": True,
                            "lastActivityAt": now,
                            "updatedAt": now,
                        },
                        "$setOnInsert": {
                            "roomId": room_oid,
                            "userId": user_oid,
                            "roomCode": room_code,
                            "username": username,
                            "permissionLevel": PERMISSION_STANDARD,
                            "canManageParticipants": False,
                            "locationSharingEnabled": False,
                            "connectionStatus": "OFFLINE",
                            "joinedAt": now,
                        },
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
        """Mark an existing membership inactive, stop location sharing, and revoke elevated permissions."""
        now = utc_now()
        result = await self.collection.update_one(
            {"roomCode": room_code, "username": username},
            {
                "$set": {
                    "active": False,
                    "permissionLevel": PERMISSION_STANDARD,
                    "canManageParticipants": False,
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

    async def has_full_access(self, *, room_code: str, username: str) -> bool:
        doc = await self.collection.find_one(
            {
                "roomCode": room_code,
                "username": username,
                "active": True,
                "permissionLevel": PERMISSION_FULL_ACCESS,
            },
            projection={"_id": 1},
        )
        return doc is not None

    async def can_manage_participants(self, *, room_code: str, username: str) -> bool:
        doc = await self.collection.find_one(
            {
                "roomCode": room_code,
                "username": username,
                "active": True,
                "permissionLevel": PERMISSION_FULL_ACCESS,
                "canManageParticipants": True,
            },
            projection={"_id": 1},
        )
        return doc is not None

    async def set_room_permission(
        self,
        *,
        room_code: str,
        target_username: str,
        permission_level: str,
        granted_by_id: str | ObjectId,
        granted_by_username: str,
        can_manage_participants: bool = False,
    ) -> dict[str, Any] | None:
        """Grant or revoke room-level Full Access on an active membership."""
        norm_level = (permission_level or "").strip().upper()
        if norm_level not in {PERMISSION_STANDARD, PERMISSION_FULL_ACCESS}:
            raise ValueError("Invalid room permission level.")

        granter_oid = parse_object_id(granted_by_id)
        now = utc_now()
        if norm_level == PERMISSION_FULL_ACCESS:
            updates: dict[str, Any] = {
                "permissionLevel": PERMISSION_FULL_ACCESS,
                "canManageParticipants": bool(can_manage_participants),
                "grantedById": granter_oid,
                "grantedBy": granted_by_username,
                "grantedAt": now,
                "updatedAt": now,
            }
        else:
            updates = {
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
