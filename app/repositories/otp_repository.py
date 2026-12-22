"""Async MongoDB repository for the 'otp_records' collection."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from bson import ObjectId
from pymongo import DESCENDING, ReturnDocument

from .base import (
    ensure_utc_datetime,
    parse_object_id,
    try_parse_object_id,
    utc_now,
)


class OtpRepository:
    """Data-access layer for hashed, single-use OTP records in 'otp_records'."""

    COLLECTION = "otp_records"

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db.get(self.COLLECTION) if isinstance(db, dict) else db[self.COLLECTION]

    async def _count_and_latest_by_query(
        self,
        query: dict[str, Any],
    ) -> tuple[int, datetime | None]:
        cursor = self.collection.find(query).sort([("createdAt", DESCENDING)])
        count = 0
        latest_dt: datetime | None = None
        async for doc in cursor:
            count += 1
            if latest_dt is None:
                latest_dt = ensure_utc_datetime(doc.get("createdAt"))
        return count, latest_dt

    async def count_and_latest_for_email(
        self,
        *,
        email: str,
        purpose: str,
        window_seconds: int,
        include_failed: bool = False,
    ) -> tuple[int, datetime | None]:
        """Count OTP dispatches within window_seconds and return latest createdAt timestamp.

        Rate-limit history remains durable even after OTP expiration (ttl cleanup is > window).
        """
        norm_email = (email or "").strip().lower()
        now = utc_now()
        window_start = now - timedelta(seconds=max(1, int(window_seconds)))
        query: dict[str, Any] = {
            "email": norm_email,
            "purpose": purpose,
            "createdAt": {"$gte": window_start},
        }
        if not include_failed:
            query["deliveryStatus"] = {"$ne": "failed"}
        return await self._count_and_latest_by_query(query)

    async def count_and_latest_for_user(
        self,
        *,
        user_id: str | ObjectId,
        purpose: str,
        window_seconds: int,
        include_failed: bool = False,
    ) -> tuple[int, datetime | None]:
        """Count OTP dispatches for a userId within window_seconds across any destination email."""
        user_key = try_parse_object_id(user_id) or str(user_id)
        now = utc_now()
        window_start = now - timedelta(seconds=max(1, int(window_seconds)))
        query: dict[str, Any] = {
            "userId": user_key,
            "purpose": purpose,
            "createdAt": {"$gte": window_start},
        }
        if not include_failed:
            query["deliveryStatus"] = {"$ne": "failed"}
        return await self._count_and_latest_by_query(query)

    async def count_and_latest_for_actor(
        self,
        *,
        email: str,
        purpose: str,
        window_seconds: int,
        user_id: str | ObjectId | None = None,
        include_failed: bool = False,
    ) -> tuple[int, datetime | None]:
        """Count distinct OTP dispatches matching either pending userId OR destination email.

        Using $or deduplicates records matched by both keys while preventing email-change bypasses.
        """
        if user_id is None:
            return await self.count_and_latest_for_email(
                email=email,
                purpose=purpose,
                window_seconds=window_seconds,
                include_failed=include_failed,
            )

        norm_email = (email or "").strip().lower()
        user_key = try_parse_object_id(user_id) or str(user_id)
        now = utc_now()
        window_start = now - timedelta(seconds=max(1, int(window_seconds)))
        query: dict[str, Any] = {
            "$or": [{"email": norm_email}, {"userId": user_key}],
            "purpose": purpose,
            "createdAt": {"$gte": window_start},
        }
        if not include_failed:
            query["deliveryStatus"] = {"$ne": "failed"}
        return await self._count_and_latest_by_query(query)

    async def count_recent_for_ip(
        self,
        *,
        client_ip: str,
        window_seconds: int,
        limit_cap: int,
        include_failed: bool = False,
    ) -> int:
        clean_ip = (client_ip or "").strip()
        if not clean_ip:
            return 0
        now = utc_now()
        window_start = now - timedelta(seconds=max(1, int(window_seconds)))
        query: dict[str, Any] = {
            "requestIp": clean_ip,
            "createdAt": {"$gte": window_start},
        }
        if not include_failed:
            query["deliveryStatus"] = {"$ne": "failed"}
        cursor = self.collection.find(query).sort([("createdAt", DESCENDING)])
        count = 0
        async for _ in cursor:
            count += 1
            if count >= limit_cap:
                break
        return count

    async def invalidate_active_otps(
        self,
        *,
        email: str,
        purpose: str,
        reason: str = "superseded",
    ) -> int:
        """Invalidate all unused, un-invalidated OTPs for (email, purpose) without deleting history."""
        norm_email = (email or "").strip().lower()
        now = utc_now()
        res = await self.collection.update_many(
            {
                "email": norm_email,
                "purpose": purpose,
                "used": False,
                "invalidated": False,
            },
            {
                "$set": {
                    "invalidated": True,
                    "invalidatedAt": now,
                    "invalidatedReason": reason,
                }
            },
        )
        return int(getattr(res, "modified_count", 0) or 0)

    async def create_otp_record(
        self,
        *,
        email: str,
        user_id: str | ObjectId,
        otp_hash: str,
        otp_salt: str,
        purpose: str = "email_verification",
        expiry_seconds: int = 600,
        cleanup_ttl_seconds: int = 7200,
        max_attempts: int = 5,
        provider: str = "resend",
        client_ip: str | None = None,
    ) -> dict[str, Any]:
        """Supersede prior active OTPs and persist a new hashed OTP record cleanly."""
        norm_email = (email or "").strip().lower()
        user_oid = parse_object_id(user_id)
        now = utc_now()
        effective_expiry = max(60, int(expiry_seconds))
        effective_cleanup = max(effective_expiry + 3600, int(cleanup_ttl_seconds))

        await self.invalidate_active_otps(
            email=norm_email,
            purpose=purpose,
            reason="superseded",
        )

        doc: dict[str, Any] = {
            "email": norm_email,
            "userId": user_oid,
            "otpHash": otp_hash,
            "otpSalt": otp_salt,
            "purpose": purpose,
            "provider": provider,
            "providerMessageId": None,
            "deliveryStatus": "pending",
            "deliveryErrorCode": None,
            "requestIp": (client_ip or "").strip(),
            "createdAt": now,
            "expiresAt": now + timedelta(seconds=effective_expiry),
            "cleanupAt": now + timedelta(seconds=effective_cleanup),
            "attempts": 0,
            "maxAttempts": max(1, int(max_attempts)),
            "used": False,
            "invalidated": False,
            "invalidatedAt": None,
            "invalidatedReason": None,
            "verifiedAt": None,
            "consumedAt": None,
        }
        result = await self.collection.insert_one(doc)
        doc["_id"] = result.inserted_id
        return doc

    async def mark_delivery_sent(
        self,
        otp_id: str | ObjectId,
        *,
        provider: str | None = None,
        message_id: str | None = None,
    ) -> None:
        oid = parse_object_id(otp_id)
        updates: dict[str, Any] = {
            "deliveryStatus": "sent",
            "sentAt": utc_now(),
        }
        if provider:
            updates["provider"] = provider
        if message_id:
            updates["providerMessageId"] = str(message_id)[:128]
        await self.collection.update_one({"_id": oid}, {"$set": updates})

    async def mark_delivery_failed(
        self,
        otp_id: str | ObjectId,
        *,
        provider: str | None = None,
        error_code: str | None = None,
    ) -> None:
        oid = parse_object_id(otp_id)
        now = utc_now()
        updates: dict[str, Any] = {
            "deliveryStatus": "failed",
            "invalidated": True,
            "invalidatedAt": now,
            "invalidatedReason": "delivery_failed",
        }
        if provider:
            updates["provider"] = provider
        if error_code:
            updates["deliveryErrorCode"] = str(error_code)[:64]
        await self.collection.update_one({"_id": oid}, {"$set": updates})

    async def get_latest_candidate_for_verification(
        self,
        *,
        email: str,
        purpose: str,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Return (active_record, latest_non_failed_record) for accurate OTP status reporting."""
        norm_email = (email or "").strip().lower()
        active_cursor = (
            self.collection.find(
                {
                    "email": norm_email,
                    "purpose": purpose,
                    "used": False,
                    "invalidated": False,
                    "deliveryStatus": {"$ne": "failed"},
                }
            )
            .sort([("createdAt", DESCENDING)])
            .limit(1)
        )
        active_docs = [doc async for doc in active_cursor]
        if active_docs:
            return active_docs[0], active_docs[0]

        latest_cursor = (
            self.collection.find(
                {
                    "email": norm_email,
                    "purpose": purpose,
                    "deliveryStatus": {"$ne": "failed"},
                }
            )
            .sort([("createdAt", DESCENDING)])
            .limit(1)
        )
        latest_docs = [doc async for doc in latest_cursor]
        return None, (latest_docs[0] if latest_docs else None)

    async def mark_expired(self, otp_id: str | ObjectId) -> None:
        oid = parse_object_id(otp_id)
        await self.collection.update_one(
            {"_id": oid, "used": False, "invalidated": False},
            {
                "$set": {
                    "invalidated": True,
                    "invalidatedAt": utc_now(),
                    "invalidatedReason": "expired",
                }
            },
        )

    async def mark_max_attempts(self, otp_id: str | ObjectId) -> None:
        oid = parse_object_id(otp_id)
        await self.collection.update_one(
            {"_id": oid, "used": False},
            {
                "$set": {
                    "invalidated": True,
                    "invalidatedAt": utc_now(),
                    "invalidatedReason": "max_attempts",
                }
            },
        )

    async def record_failed_attempt(
        self,
        otp_id: str | ObjectId,
        *,
        max_attempts: int,
    ) -> int | None:
        """Atomically increment attempt count when attempts < max_attempts; invalidate on reaching limit."""
        oid = parse_object_id(otp_id)
        updated = await self.collection.find_one_and_update(
            {
                "_id": oid,
                "used": False,
                "invalidated": False,
                "attempts": {"$lt": int(max_attempts)},
            },
            {"$inc": {"attempts": 1}},
            return_document=ReturnDocument.AFTER,
        )
        if updated is None:
            return None
        attempts_now = int(updated.get("attempts", 0))
        if attempts_now >= int(max_attempts):
            await self.mark_max_attempts(oid)
        return attempts_now

    async def consume_atomically(
        self,
        *,
        otp_id: str | ObjectId,
        email: str,
        purpose: str,
        max_attempts: int,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Atomically mark OTP verified and consumed, preventing replay or concurrent double consumption."""
        oid = parse_object_id(otp_id)
        norm_email = (email or "").strip().lower()
        ts = now or utc_now()
        return await self.collection.find_one_and_update(
            {
                "_id": oid,
                "email": norm_email,
                "purpose": purpose,
                "used": False,
                "invalidated": False,
                "expiresAt": {"$gt": ts},
                "attempts": {"$lt": int(max_attempts)},
            },
            {
                "$set": {
                    "used": True,
                    "invalidated": True,
                    "invalidatedAt": ts,
                    "invalidatedReason": "verified",
                    "verifiedAt": ts,
                    "consumedAt": ts,
                }
            },
            return_document=ReturnDocument.AFTER,
        )
