"""Async MongoDB repository for the 'chat_messages' collection."""

from __future__ import annotations

from typing import Any

from bson import ObjectId
from pymongo import ASCENDING, DESCENDING

from .base import (
    format_iso_utc,
    parse_object_id,
    parse_optional_object_id,
    serialize_id,
    try_parse_object_id,
    utc_now,
)


VALID_CHAT_TYPES = ("TEXT", "IMAGE", "JOIN", "LEAVE")


class ChatMessageRepository:
    """Data-access layer for room chat messages stored in MongoDB."""

    COLLECTION = "chat_messages"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db[self.COLLECTION]

    @staticmethod
    def serialize_message(
        doc: dict[str, Any] | None,
        *,
        include_refs: bool = False,
    ) -> dict[str, Any] | None:
        if doc is None:
            return None
        payload: dict[str, Any] = {
            "id": serialize_id(doc.get("_id")),
            "sender": doc["sender"],
            "content": doc["content"],
            "type": doc.get("type") or "TEXT",
            "timestamp": format_iso_utc(doc.get("timestamp")),
        }
        if include_refs:
            payload["roomId"] = serialize_id(doc.get("roomId"))
            payload["roomCode"] = doc.get("roomCode")
            payload["senderId"] = serialize_id(doc.get("senderId"))
        return payload

    async def create_message(
        self,
        *,
        room_id: str | ObjectId,
        room_code: str,
        sender: str,
        content: str,
        msg_type: str = "TEXT",
        sender_id: str | ObjectId | None = None,
        legacy_id: int | None = None,
    ) -> dict[str, Any]:
        if msg_type not in VALID_CHAT_TYPES:
            raise ValueError(f"Unsupported chat message type '{msg_type}'.")

        doc: dict[str, Any] = {
            "roomId": parse_object_id(room_id),
            "roomCode": room_code,
            "senderId": parse_optional_object_id(sender_id, "sender_id"),
            "sender": sender,
            "content": content,
            "type": msg_type,
            "timestamp": utc_now(),
        }
        if legacy_id is not None:
            doc["legacyId"] = int(legacy_id)

        result = await self.collection.insert_one(doc)
        doc["_id"] = result.inserted_id
        return doc

    async def list_by_room_code(
        self,
        room_code: str,
        *,
        limit: int = 0,
    ) -> list[dict[str, Any]]:
        """Fetch room chat history ordered chronologically (matching ix_chat_roomCode_timestamp)."""
        cursor = self.collection.find({"roomCode": room_code}).sort(
            [("timestamp", ASCENDING), ("_id", ASCENDING)]
        )
        if limit > 0:
            cursor = cursor.limit(limit)
        return [doc async for doc in cursor]

    async def list_latest_by_room_code(
        self,
        room_code: str,
        *,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Fetch latest N chat messages via reverse ix_chat_roomCode_timestamp scan, returned chronologically."""
        capped = max(1, min(int(limit), 500))
        cursor = (
            self.collection.find({"roomCode": room_code})
            .sort([("timestamp", DESCENDING), ("_id", DESCENDING)])
            .limit(capped)
        )
        docs = [doc async for doc in cursor]
        docs.reverse()
        return docs

    async def delete_room_message(
        self,
        *,
        room_code: str,
        message_id: str | ObjectId,
    ) -> dict[str, Any] | None:
        """Atomically delete a single chat message scoped strictly to room_code."""
        oid = try_parse_object_id(message_id)
        if oid is None:
            return None
        return await self.collection.find_one_and_delete(
            {"_id": oid, "roomCode": room_code}
        )
