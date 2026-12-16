"""Async MongoDB repository for the 'users' collection."""

from __future__ import annotations

from typing import Any

from bson import ObjectId
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from .base import (
    DuplicateResourceError,
    format_iso_utc,
    parse_object_id,
    resolve_id_or_legacy_filter,
    serialize_id,
    try_parse_object_id,
    utc_now,
)


class UserRepository:
    """Data-access layer for user accounts stored in MongoDB."""

    COLLECTION = "users"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db[self.COLLECTION]

    @staticmethod
    def serialize_user(doc: dict[str, Any] | None) -> dict[str, Any] | None:
        """Serialize a MongoDB user document cleanly without ever exposing passwordHash."""
        if doc is None:
            return None
        email_verified = doc.get("emailVerified")
        payload: dict[str, Any] = {
            "id": serialize_id(doc.get("_id")),
            "username": doc["username"],
            "role": doc.get("role") or "ROLE_VIEWER",
            "active": bool(doc.get("active", True)),
            "createdAt": format_iso_utc(doc.get("createdAt")),
            "authProvider": doc.get("authProvider") or ("google" if doc.get("googleSub") and not doc.get("passwordHash") else "local"),
            "googleLinked": bool(doc.get("googleSub")),
        }
        if doc.get("email"):
            payload["email"] = doc["email"]
        if email_verified is not None:
            payload["emailVerified"] = bool(email_verified)
        if doc.get("displayName"):
            payload["displayName"] = doc["displayName"]
        full_name = doc.get("fullName") or doc.get("displayName")
        if full_name:
            payload["fullName"] = full_name
        if doc.get("requestedAccountType"):
            payload["requestedAccountType"] = doc["requestedAccountType"]
        if doc.get("authorizedBy"):
            payload["authorizedBy"] = doc["authorizedBy"]
        if doc.get("adminRequestStatus"):
            payload["adminRequestStatus"] = doc["adminRequestStatus"]
        if doc.get("adminRequestedAt") is not None:
            payload["adminRequestedAt"] = format_iso_utc(doc.get("adminRequestedAt"))
        if doc.get("adminRequestReviewedAt") is not None:
            payload["adminRequestReviewedAt"] = format_iso_utc(doc.get("adminRequestReviewedAt"))
        if doc.get("adminRequestReviewedBy"):
            payload["adminRequestReviewedBy"] = doc["adminRequestReviewedBy"]
        return payload

    async def get_by_id(self, user_id: str | ObjectId) -> dict[str, Any] | None:
        oid = try_parse_object_id(user_id)
        if oid is None:
            return None
        return await self.collection.find_one({"_id": oid})

    async def get_by_username(self, username: str) -> dict[str, Any] | None:
        return await self.collection.find_one({"username": username})

    async def get_by_email(self, email: str) -> dict[str, Any] | None:
        norm = (email or "").strip().lower()
        if not norm:
            return None
        return await self.collection.find_one({"email": norm})

    async def get_by_username_or_email(self, identifier: str) -> dict[str, Any] | None:
        clean = (identifier or "").strip()
        if not clean:
            return None
        if "@" in clean:
            by_email = await self.get_by_email(clean)
            if by_email is not None:
                return by_email
        return await self.get_by_username(clean)

    async def get_by_google_sub(self, google_sub: str) -> dict[str, Any] | None:
        clean_sub = (google_sub or "").strip()
        if not clean_sub:
            return None
        return await self.collection.find_one({"googleSub": clean_sub})

    async def get_first_admin(self) -> dict[str, Any] | None:
        """Return an existing ROLE_ADMIN user document without passwordHash if present."""
        return await self.collection.find_one({"role": "ROLE_ADMIN"}, {"passwordHash": 0})

    async def admin_exists(self) -> bool:
        """Return True if at least one ROLE_ADMIN account exists."""
        return (await self.collection.find_one({"role": "ROLE_ADMIN"}, {"_id": 1})) is not None

    async def get_by_legacy_id(self, legacy_id: int) -> dict[str, Any] | None:
        return await self.collection.find_one({"legacyId": int(legacy_id)})

    async def get_by_id_or_legacy(self, user_ref: str | int | ObjectId) -> dict[str, Any] | None:
        """Resolve a user by ObjectId or numeric legacyId without ambiguous fallback."""
        query = resolve_id_or_legacy_filter(user_ref)
        if query is None:
            return None
        return await self.collection.find_one(query)

    async def create_user(
        self,
        *,
        username: str,
        password_hash: str | None = None,
        role: str = "ROLE_VIEWER",
        active: bool = True,
        legacy_id: int | None = None,
        email: str | None = None,
        email_verified: bool | None = None,
        auth_provider: str = "local",
        full_name: str | None = None,
        display_name: str | None = None,
        google_sub: str | None = None,
        requested_account_type: str | None = None,
        authorized_by: str | None = None,
    ) -> dict[str, Any]:
        norm_role = role or "ROLE_VIEWER"
        if not norm_role.startswith("ROLE_"):
            norm_role = "ROLE_" + norm_role.upper()

        now = utc_now()
        doc: dict[str, Any] = {
            "username": username,
            "role": norm_role,
            "active": bool(active),
            "authProvider": auth_provider,
            "createdAt": now,
        }
        if password_hash is not None:
            doc["passwordHash"] = password_hash
        if email is not None:
            doc["email"] = email.strip().lower()
        if email_verified is not None:
            doc["emailVerified"] = bool(email_verified)
        clean_full_name = (full_name or display_name or "").strip()
        if clean_full_name:
            doc["fullName"] = clean_full_name
            doc["displayName"] = (display_name or clean_full_name).strip()
        if google_sub:
            doc["googleSub"] = google_sub.strip()
        if legacy_id is not None:
            doc["legacyId"] = int(legacy_id)
        if requested_account_type in {"VIEWER", "ADMIN"}:
            doc["requestedAccountType"] = requested_account_type
        if authorized_by:
            doc["authorizedBy"] = authorized_by

        try:
            result = await self.collection.insert_one(doc)
        except DuplicateKeyError as exc:
            err_msg = str(exc)
            if "email" in err_msg:
                raise DuplicateResourceError("Email is already registered!") from exc
            if "googleSub" in err_msg:
                raise DuplicateResourceError("Google account is already linked to another user!") from exc
            raise DuplicateResourceError("Username is already taken!") from exc

        doc["_id"] = result.inserted_id
        return doc

    async def update_pending_registration(
        self,
        user_id: str | ObjectId,
        *,
        password_hash: str,
        full_name: str | None = None,
        requested_account_type: str | None = None,
    ) -> dict[str, Any] | None:
        """Refresh passwordHash and details on an unverified, inactive email account before retry."""
        oid = parse_object_id(user_id)
        now = utc_now()
        updates: dict[str, Any] = {
            "passwordHash": password_hash,
            "adminRequestStatus": None,
            "adminRequestedAt": None,
            "updatedAt": now,
        }
        if full_name and full_name.strip():
            updates["fullName"] = full_name.strip()
            updates["displayName"] = full_name.strip()
        if requested_account_type in {"ADMIN", "VIEWER"}:
            updates["requestedAccountType"] = requested_account_type
        return await self.collection.find_one_and_update(
            {"_id": oid, "emailVerified": False, "active": False},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )

    async def request_admin_access(self, user_id: str | ObjectId) -> dict[str, Any] | None:
        """Record a pending Admin access request for a non-admin user without elevating role."""
        oid = parse_object_id(user_id)
        existing = await self.collection.find_one({"_id": oid})
        if existing is None:
            return None
        if existing.get("role") == "ROLE_ADMIN":
            return existing
        if existing.get("adminRequestStatus") == "PENDING":
            return existing
        now = utc_now()
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {
                "$set": {
                    "requestedAccountType": "ADMIN",
                    "adminRequestStatus": "PENDING",
                    "adminRequestedAt": now,
                    "adminRequestReviewedAt": None,
                    "adminRequestReviewedBy": None,
                    "updatedAt": now,
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def list_admin_requests(self, status: str | None = "ALL") -> list[dict[str, Any]]:
        """List users with recorded Admin access requests, newest first."""
        clean_status = (status or "ALL").strip().upper()
        if clean_status in {"PENDING", "APPROVED", "REJECTED"}:
            query: dict[str, Any] = {"adminRequestStatus": clean_status}
        else:
            query = {"adminRequestStatus": {"$ne": None}}
        items: list[dict[str, Any]] = []
        async for doc in self.collection.find(query):
            items.append(doc)
        items.sort(
            key=lambda d: str(d.get("adminRequestedAt") or d.get("createdAt") or ""),
            reverse=True,
        )
        serialized: list[dict[str, Any]] = []
        for doc in items:
            s = UserRepository.serialize_user(doc)
            if s is not None:
                serialized.append(s)
        return serialized

    async def review_admin_request(
        self,
        user_id: str | ObjectId,
        *,
        approve: bool,
        reviewer_id: str | ObjectId,
        reviewer_username: str,
    ) -> dict[str, Any] | None:
        """Approve or reject a pending Admin access request. Never allows self-approval."""
        oid = parse_object_id(user_id)
        rev_oid = parse_object_id(reviewer_id)
        if oid == rev_oid:
            raise ValueError("Administrators cannot review their own Admin access request.")

        target = await self.collection.find_one({"_id": oid})
        if target is None:
            return None
        if target.get("username") == reviewer_username:
            raise ValueError("Administrators cannot review their own Admin access request.")
        if target.get("adminRequestStatus") != "PENDING":
            raise ValueError("Admin access request is not pending review.")

        now = utc_now()
        updates: dict[str, Any] = {
            "adminRequestStatus": "APPROVED" if approve else "REJECTED",
            "adminRequestReviewedBy": reviewer_username,
            "adminRequestReviewedAt": now,
            "updatedAt": now,
        }
        if approve:
            updates["role"] = "ROLE_ADMIN"

        return await self.collection.find_one_and_update(
            {"_id": oid, "adminRequestStatus": "PENDING"},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )

    async def list_users(
        self,
        *,
        search: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List registered user accounts cleanly without password hashes."""
        docs: list[dict[str, Any]] = []
        async for doc in self.collection.find({}, {"passwordHash": 0}):
            docs.append(doc)

        clean_search = (search or "").strip().lower()
        if clean_search:
            docs = [
                d
                for d in docs
                if clean_search in (d.get("username") or "").lower()
                or clean_search in (d.get("email") or "").lower()
                or clean_search in (d.get("fullName") or d.get("displayName") or "").lower()
            ]

        docs.sort(key=lambda d: str(d.get("createdAt") or ""), reverse=True)
        limited = docs[: max(1, min(int(limit), 250))]
        result: list[dict[str, Any]] = []
        for doc in limited:
            s = UserRepository.serialize_user(doc)
            if s is not None:
                result.append(s)
        return result

    async def grant_admin_role(
        self,
        user_id: str | ObjectId,
        *,
        granted_by_id: str | ObjectId,
        granted_by_username: str,
    ) -> dict[str, Any] | None:
        """Promote an active verified user to ROLE_ADMIN (authorized Admin action only)."""
        oid = parse_object_id(user_id)
        granter_oid = parse_object_id(granted_by_id)
        if oid == granter_oid:
            raise ValueError("Administrators cannot modify their own role.")
        target = await self.collection.find_one({"_id": oid})
        if target is None:
            return None
        if target.get("username") == granted_by_username:
            raise ValueError("Administrators cannot modify their own role.")
        if target.get("emailVerified") is False or not bool(target.get("active", True)):
            raise ValueError("Only active, verified user accounts can be authorized as Admin.")

        now = utc_now()
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {
                "$set": {
                    "role": "ROLE_ADMIN",
                    "requestedAccountType": "ADMIN",
                    "authorizedBy": granted_by_username,
                    "adminRequestStatus": "APPROVED",
                    "adminRequestReviewedBy": granted_by_username,
                    "adminRequestReviewedAt": now,
                    "updatedAt": now,
                }
            },
            return_document=ReturnDocument.AFTER,
        )

    async def mark_email_verified(
        self,
        user_id: str | ObjectId,
        *,
        granted_role: str | None = None,
        authorized_by: str | None = None,
    ) -> dict[str, Any] | None:
        """Mark an unverified user account as verified and active."""
        oid = parse_object_id(user_id)
        now = utc_now()
        updates: dict[str, Any] = {
            "emailVerified": True,
            "active": True,
            "emailVerifiedAt": now,
            "updatedAt": now,
        }
        if granted_role == "ROLE_ADMIN":
            updates["role"] = "ROLE_ADMIN"
            updates["adminRequestStatus"] = "APPROVED"
            updates["adminRequestReviewedAt"] = now
            if authorized_by:
                updates["authorizedBy"] = authorized_by
                updates["adminRequestReviewedBy"] = authorized_by
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )

    async def link_google_account(
        self,
        user_id: str | ObjectId,
        *,
        google_sub: str,
        email: str,
        display_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Link a verified Google subject to an existing user without altering role or ownership."""
        oid = parse_object_id(user_id)
        now = utc_now()
        updates: dict[str, Any] = {
            "googleSub": google_sub.strip(),
            "email": email.strip().lower(),
            "emailVerified": True,
            "googleLinkedAt": now,
            "updatedAt": now,
        }
        if display_name and display_name.strip():
            updates["displayName"] = display_name.strip()

        try:
            return await self.collection.find_one_and_update(
                {"_id": oid},
                {"$set": updates},
                return_document=ReturnDocument.AFTER,
            )
        except DuplicateKeyError as exc:
            raise DuplicateResourceError("Google account is already linked to another user!") from exc

    async def ensure_seed_user(
        self,
        *,
        username: str,
        password_hash: str,
        role: str = "ROLE_ADMIN",
        active: bool = True,
    ) -> dict[str, Any]:
        """Atomically ensure a seed account exists without overwriting existing credentials."""
        doc = await self.collection.find_one_and_update(
            {"username": username},
            {
                "$setOnInsert": {
                    "username": username,
                    "passwordHash": password_hash,
                    "role": role,
                    "active": bool(active),
                    "createdAt": utc_now(),
                }
            },
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        return doc

    async def set_active(self, user_id: str | ObjectId, active: bool) -> dict[str, Any] | None:
        oid = parse_object_id(user_id)
        return await self.collection.find_one_and_update(
            {"_id": oid},
            {"$set": {"active": bool(active)}},
            return_document=ReturnDocument.AFTER,
        )
