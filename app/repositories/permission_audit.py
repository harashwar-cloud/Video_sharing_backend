"""Async MongoDB repository for role and room permission audit events."""

from __future__ import annotations

from typing import Any

from bson import ObjectId
from pymongo import DESCENDING

from .base import format_iso_utc, serialize_id, try_parse_object_id, utc_now


class PermissionAuditRepository:
    """Append-only audit trail for Admin role changes and Room Full Access updates."""

    COLLECTION = "permission_audit_logs"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db.get(self.COLLECTION) if isinstance(db, dict) else db[self.COLLECTION]

    @staticmethod
    def serialize_event(doc: dict[str, Any] | None) -> dict[str, Any] | None:
        if doc is None:
            return None
        return {
            "id": serialize_id(doc.get("_id")),
            "eventType": doc.get("eventType") or "",
            "actorUserId": serialize_id(doc.get("actorUserId")),
            "actorUsername": doc.get("actorUsername") or "",
            "targetUserId": serialize_id(doc.get("targetUserId")),
            "targetUsername": doc.get("targetUsername"),
            "targetEmail": doc.get("targetEmail"),
            "roomCode": doc.get("roomCode"),
            "permissionLevel": doc.get("permissionLevel"),
            "summary": doc.get("summary") or "",
            "createdAt": format_iso_utc(doc.get("createdAt")),
        }

    async def record_event(
        self,
        *,
        event_type: str,
        actor_username: str,
        summary: str,
        actor_user_id: str | ObjectId | None = None,
        target_user_id: str | ObjectId | None = None,
        target_username: str | None = None,
        target_email: str | None = None,
        room_code: str | None = None,
        permission_level: str | None = None,
    ) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "eventType": event_type,
            "actorUserId": try_parse_object_id(actor_user_id),
            "actorUsername": actor_username,
            "targetUserId": try_parse_object_id(target_user_id),
            "targetUsername": target_username,
            "targetEmail": target_email,
            "roomCode": room_code,
            "permissionLevel": permission_level,
            "summary": summary,
            "createdAt": utc_now(),
        }
        if self.collection is None:
            return doc
        result = await self.collection.insert_one(doc)
        doc["_id"] = result.inserted_id
        return doc

    async def list_recent(
        self,
        *,
        room_code: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        query: dict[str, Any] = {"roomCode": room_code} if room_code else {}
        cursor = (
            self.collection.find(query)
            .sort([("createdAt", DESCENDING)])
            .limit(max(1, min(int(limit), 250)))
        )
        items: list[dict[str, Any]] = []
        async for doc in cursor:
            serialized = self.serialize_event(doc)
            if serialized is not None:
                items.append(serialized)
        return items
