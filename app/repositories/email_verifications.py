"""Async MongoDB repository for email verification PINs, cooldowns, and rate limits."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from bson import ObjectId
from pymongo import DESCENDING, ReturnDocument

from .base import RepositoryError, ensure_utc_datetime, parse_object_id, utc_now

PIN_REGEX = re.compile(r"^\d{6}$")


class VerificationRateLimitError(RepositoryError):
    """Raised when cooldown or per-email/per-IP PIN rate limits are exceeded."""

    def __init__(self, message: str, *, retry_after_seconds: int = 60, code: str = "rate_limit") -> None:
        super().__init__(message)
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        self.code = code


@dataclass(frozen=True)
class PinVerificationOutcome:
    ok: bool
    status: str  # "verified" | "invalid" | "expired" | "max_attempts" | "not_found"
    message: str
    user_id: ObjectId | None = None
    attempts_remaining: int = 0


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def generate_pin() -> str:
    """Generate a cryptographically secure random 6-digit numeric PIN."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_pin(email: str, pin: str, salt: str, secret: str) -> str:
    """Compute keyed HMAC-SHA256 digest of a verification PIN (never stores plaintext)."""
    norm = normalize_email(email)
    msg = f"{salt}:{norm}:{pin}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class EmailVerificationRepository:
    """Data-access layer for single-use hashed email verification PINs."""

    COLLECTION = "email_verifications"
    PIN_TTL_SECONDS = 600
    MAX_ATTEMPTS = 5
    RESEND_COOLDOWN_SECONDS = 60
    EMAIL_RATE_LIMIT_MAX = 5
    IP_RATE_LIMIT_MAX = 15
    RATE_LIMIT_WINDOW_SECONDS = 3600

    def __init__(self, db: Any) -> None:
        self.db = db
        self.collection = db[self.COLLECTION]

    async def check_send_allowed(
        self,
        *,
        email: str,
        client_ip: str | None = None,
        enforce_cooldown: bool = True,
    ) -> None:
        """Enforce resend cooldown and per-email / per-IP hourly caps."""
        norm_email = normalize_email(email)
        now = utc_now()
        window_start = now - timedelta(seconds=self.RATE_LIMIT_WINDOW_SECONDS)

        email_cursor = self.collection.find(
            {
                "email": norm_email,
                "createdAt": {"$gte": window_start},
                "deliveryStatus": {"$ne": "failed"},
            }
        ).sort([("createdAt", DESCENDING)])

        recent_for_email: list[dict[str, Any]] = []
        async for doc in email_cursor:
            recent_for_email.append(doc)

        if enforce_cooldown and recent_for_email:
            latest_dt = ensure_utc_datetime(recent_for_email[0].get("createdAt"))
            if latest_dt is not None:
                elapsed = (now - latest_dt).total_seconds()
                if elapsed < self.RESEND_COOLDOWN_SECONDS:
                    remaining = max(1, int(self.RESEND_COOLDOWN_SECONDS - elapsed + 0.999))
                    raise VerificationRateLimitError(
                        f"Please wait {remaining} seconds before requesting another verification PIN.",
                        retry_after_seconds=remaining,
                        code="cooldown",
                    )

        if len(recent_for_email) >= self.EMAIL_RATE_LIMIT_MAX:
            oldest_dt = ensure_utc_datetime(recent_for_email[-1].get("createdAt"))
            retry_after = 60
            if oldest_dt is not None:
                retry_after = max(1, int(self.RATE_LIMIT_WINDOW_SECONDS - (now - oldest_dt).total_seconds()))
            raise VerificationRateLimitError(
                "Too many verification requests for this email address. Please try again later.",
                retry_after_seconds=retry_after,
                code="email_rate_limit",
            )

        clean_ip = (client_ip or "").strip()
        if clean_ip:
            ip_cursor = self.collection.find(
                {
                    "requestIp": clean_ip,
                    "createdAt": {"$gte": window_start},
                    "deliveryStatus": {"$ne": "failed"},
                }
            ).sort([("createdAt", DESCENDING)])
            ip_count = 0
            async for _ in ip_cursor:
                ip_count += 1
                if ip_count >= self.IP_RATE_LIMIT_MAX:
                    raise VerificationRateLimitError(
                        "Too many verification requests from this network. Please try again later.",
                        retry_after_seconds=300,
                        code="ip_rate_limit",
                    )

    async def create_verification(
        self,
        *,
        email: str,
        user_id: str | ObjectId,
        secret: str,
        client_ip: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        """Invalidate prior unused PINs for email and store a newly hashed 6-digit PIN."""
        norm_email = normalize_email(email)
        user_oid = parse_object_id(user_id)
        now = utc_now()

        await self.collection.update_many(
            {"email": norm_email, "used": False, "invalidated": False},
            {
                "$set": {
                    "invalidated": True,
                    "invalidatedAt": now,
                    "invalidatedReason": "superseded",
                }
            },
        )

        pin = generate_pin()
        salt = secrets.token_hex(16)
        digest = hash_pin(norm_email, pin, salt, secret)

        doc: dict[str, Any] = {
            "email": norm_email,
            "userId": user_oid,
            "pinHash": digest,
            "pinSalt": salt,
            "attempts": 0,
            "maxAttempts": self.MAX_ATTEMPTS,
            "used": False,
            "invalidated": False,
            "deliveryStatus": "pending",
            "requestIp": (client_ip or "").strip(),
            "createdAt": now,
            "expiresAt": now + timedelta(seconds=self.PIN_TTL_SECONDS),
        }
        result = await self.collection.insert_one(doc)
        doc["_id"] = result.inserted_id
        return doc, pin

    async def mark_delivered(self, verification_id: str | ObjectId) -> None:
        oid = parse_object_id(verification_id)
        await self.collection.update_one(
            {"_id": oid},
            {"$set": {"deliveryStatus": "sent", "sentAt": utc_now()}},
        )

    async def mark_delivery_failed(self, verification_id: str | ObjectId) -> None:
        oid = parse_object_id(verification_id)
        await self.collection.update_one(
            {"_id": oid},
            {
                "$set": {
                    "deliveryStatus": "failed",
                    "invalidated": True,
                    "invalidatedAt": utc_now(),
                    "invalidatedReason": "delivery_failed",
                }
            },
        )

    async def verify_pin(
        self,
        *,
        email: str,
        pin: str,
        secret: str,
    ) -> PinVerificationOutcome:
        """Validate a 6-digit PIN, enforce expiry/max-attempts/single-use, and consume atomically."""
        norm_email = normalize_email(email)
        clean_pin = (pin or "").strip()
        if not norm_email or not PIN_REGEX.match(clean_pin):
            return PinVerificationOutcome(
                ok=False,
                status="invalid",
                message="Invalid verification PIN format.",
            )

        cursor = (
            self.collection.find(
                {
                    "email": norm_email,
                    "used": False,
                    "invalidated": False,
                    "deliveryStatus": {"$ne": "failed"},
                }
            )
            .sort([("createdAt", DESCENDING)])
            .limit(1)
        )
        active_records = [doc async for doc in cursor]
        if not active_records:
            return PinVerificationOutcome(
                ok=False,
                status="not_found",
                message="No active verification PIN found. Please request a new PIN.",
            )

        rec = active_records[0]
        now = utc_now()
        expires_at = ensure_utc_datetime(rec.get("expiresAt"))
        if expires_at is None or expires_at <= now:
            await self.collection.update_one(
                {"_id": rec["_id"]},
                {
                    "$set": {
                        "invalidated": True,
                        "invalidatedAt": now,
                        "invalidatedReason": "expired",
                    }
                },
            )
            return PinVerificationOutcome(
                ok=False,
                status="expired",
                message="Verification PIN has expired. Please request a new PIN.",
            )

        max_attempts = int(rec.get("maxAttempts", self.MAX_ATTEMPTS))
        current_attempts = int(rec.get("attempts", 0))
        if current_attempts >= max_attempts:
            await self.collection.update_one(
                {"_id": rec["_id"]},
                {
                    "$set": {
                        "invalidated": True,
                        "invalidatedAt": now,
                        "invalidatedReason": "max_attempts",
                    }
                },
            )
            return PinVerificationOutcome(
                ok=False,
                status="max_attempts",
                message="Maximum verification attempts exceeded. Please request a new PIN.",
                attempts_remaining=0,
            )

        expected = hash_pin(norm_email, clean_pin, rec.get("pinSalt", ""), secret)
        if not hmac.compare_digest(expected, rec.get("pinHash", "")):
            updated = await self.collection.find_one_and_update(
                {"_id": rec["_id"], "used": False, "invalidated": False},
                {"$inc": {"attempts": 1}},
                return_document=ReturnDocument.AFTER,
            )
            new_attempts = int((updated or {}).get("attempts", current_attempts + 1))
            remaining = max(0, max_attempts - new_attempts)
            if new_attempts >= max_attempts:
                await self.collection.update_one(
                    {"_id": rec["_id"]},
                    {
                        "$set": {
                            "invalidated": True,
                            "invalidatedAt": now,
                            "invalidatedReason": "max_attempts",
                        }
                    },
                )
                return PinVerificationOutcome(
                    ok=False,
                    status="max_attempts",
                    message="Maximum verification attempts exceeded. Please request a new PIN.",
                    attempts_remaining=0,
                )
            return PinVerificationOutcome(
                ok=False,
                status="invalid",
                message="Invalid verification PIN. Please check the code and try again.",
                attempts_remaining=remaining,
            )

        consumed = await self.collection.find_one_and_update(
            {"_id": rec["_id"], "used": False, "invalidated": False},
            {
                "$set": {
                    "used": True,
                    "usedAt": now,
                    "invalidated": True,
                    "invalidatedAt": now,
                    "invalidatedReason": "verified",
                }
            },
            return_document=ReturnDocument.AFTER,
        )
        if not consumed:
            return PinVerificationOutcome(
                ok=False,
                status="not_found",
                message="Verification PIN has already been used.",
            )

        return PinVerificationOutcome(
            ok=True,
            status="verified",
            message="Email verified successfully.",
            user_id=consumed.get("userId"),
            attempts_remaining=max(0, max_attempts - current_attempts),
        )
