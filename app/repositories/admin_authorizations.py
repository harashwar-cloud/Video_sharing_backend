"""Async MongoDB repository for authorized Admin invitations ('admin_authorizations')."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from bson import ObjectId
from pymongo import DESCENDING, ReturnDocument

from .base import (
    ensure_utc_datetime,
    format_iso_utc,
    parse_object_id,
    serialize_id,
    try_parse_object_id,
    utc_now,
)
from .email_verifications import normalize_email

DEFAULT_ADMIN_INVITE_HOURS = 168  # 7 days


class AdminAuthorizationRepository:
    """Data-access layer for Admin email invitations / authorizations."""

    COLLECTION = "admin_authorizations"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db.get(self.COLLECTION) if isinstance(db, dict) else db[self.COLLECTION]

    @staticmethod
    def _effective_status(doc: dict[str, Any]) -> str:
        raw_status = (doc.get("status") or "PENDING").upper()
        if raw_status == "PENDING":
            exp = ensure_utc_datetime(doc.get("expiresAt"))
            if exp is not None and exp <= utc_now():
                return "EXPIRED"
        return raw_status

    @classmethod
    def serialize_authorization(cls, doc: dict[str, Any] | None) -> dict[str, Any] | None:
        if doc is None:
            return None
        return {
            "id": serialize_id(doc.get("_id")),
            "email": doc.get("email") or "",
            "status": cls._effective_status(doc),
            "invitedById": serialize_id(doc.get("invitedByUserId")),
            "invitedByUsername": doc.get("invitedByUsername") or "",
            "createdAt": format_iso_utc(doc.get("createdAt")),
            "expiresAt": format_iso_utc(doc.get("expiresAt")),
            "acceptedAt": format_iso_utc(doc.get("acceptedAt")),
            "acceptedByUserId": serialize_id(doc.get("acceptedByUserId")),
            "acceptedUsername": doc.get("acceptedUsername"),
            "revokedAt": format_iso_utc(doc.get("revokedAt")),
            "revokedByUsername": doc.get("revokedByUsername"),
        }

    async def create_invitation(
        self,
        *,
        email: str,
        invited_by_id: str | ObjectId,
        invited_by_username: str,
        expires_in_hours: int = DEFAULT_ADMIN_INVITE_HOURS,
    ) -> dict[str, Any]:
        """Create or replace an active Admin invitation for an email address."""
        norm_email = normalize_email(email)
        inviter_oid = parse_object_id(invited_by_id)
        now = utc_now()
        hours = max(1, min(int(expires_in_hours or DEFAULT_ADMIN_INVITE_HOURS), 24 * 30))
        expires_at = now + timedelta(hours=hours)

        # Supersede any prior unexpired pending invite for this email atomically
        await self.collection.update_many(
            {"email": norm_email, "status": "PENDING"},
            {
                "$set": {
                    "status": "REVOKED",
                    "revokedAt": now,
                    "revokedByUsername": invited_by_username,
                    "updatedAt": now,
                }
            },
        )

        doc: dict[str, Any] = {
            "email": norm_email,
            "invitedByUserId": inviter_oid,
            "invitedByUsername": invited_by_username,
            "status": "PENDING",
            "expiresAt": expires_at,
            "createdAt": now,
            "updatedAt": now,
            "acceptedAt": None,
            "acceptedByUserId": None,
            "acceptedUsername": None,
            "revokedAt": None,
            "revokedByUsername": None,
        }
        result = await self.collection.insert_one(doc)
        doc["_id"] = result.inserted_id
        return doc

    async def get_valid_pending_for_email(self, email: str) -> dict[str, Any] | None:
        """Return an active, non-expired Admin invitation for the given email if present."""
        if self.collection is None:
            return None
        norm_email = normalize_email(email)
        if not norm_email:
            return None
        now = utc_now()
        cursor = self.collection.find(
            {"email": norm_email, "status": "PENDING"}
        ).sort([("createdAt", DESCENDING)])
        async for doc in cursor:
            exp = ensure_utc_datetime(doc.get("expiresAt"))
            if exp is None or exp > now:
                return doc
        return None

    async def consume_pending_for_email(
        self,
        *,
        email: str,
        accepted_by_user_id: str | ObjectId,
        accepted_username: str,
    ) -> dict[str, Any] | None:
        """Atomically mark a valid non-expired invitation as ACCEPTED."""
        norm_email = normalize_email(email)
        if not norm_email:
            return None
        pending = await self.get_valid_pending_for_email(norm_email)
        if pending is None:
            return None
        user_oid = parse_object_id(accepted_by_user_id)
        now = utc_now()
        return await self.collection.find_one_and_update(
            {
                "_id": pending["_id"],
                "status": "PENDING",
            },
            {
                "$set": {
                    "status": "ACCEPTED",
                    "acceptedAt": now,
                    "acceptedByUserId": user_oid,
                    "acceptedUsername": accepted_username,
                    "updatedAt": now,
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def revoke_invitation(
        self,
        invitation_id: str | ObjectId,
        *,
        revoked_by_username: str,
    ) -> dict[str, Any] | None:
        oid = try_parse_object_id(invitation_id)
        if oid is None:
            return None
        now = utc_now()
        return await self.collection.find_one_and_update(
            {"_id": oid, "status": "PENDING"},
            {
                "$set": {
                    "status": "REVOKED",
                    "revokedAt": now,
                    "revokedByUsername": revoked_by_username,
                    "updatedAt": now,
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def list_invitations(self, limit: int = 100) -> list[dict[str, Any]]:
        cursor = (
            self.collection.find({})
            .sort([("createdAt", DESCENDING)])
            .limit(max(1, min(int(limit), 250)))
        )
        items: list[dict[str, Any]] = []
        async for doc in cursor:
            serialized = self.serialize_authorization(doc)
            if serialized is not None:
                items.append(serialized)
        return items
