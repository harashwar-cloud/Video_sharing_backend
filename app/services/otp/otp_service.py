"""High-level orchestration service for Email OTP send, verify, resend, and email updates."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from bson import ObjectId

from app.repositories.admin_authorizations import AdminAuthorizationRepository
from app.repositories.base import DuplicateResourceError
from app.repositories.otp_repository import OtpRepository
from app.repositories.permission_audit import PermissionAuditRepository
from app.repositories.users import UserRepository
from .otp_delivery import (
    EmailConfigurationError,
    EmailDeliveryError,
    EmailDeliveryResult,
    is_production_runtime,
    resolve_configured_email_provider,
    validate_email_provider_config,
)
from .otp_generator import generate_otp, generate_otp_salt
from .otp_hasher import hash_otp, verify_otp_hash
from .otp_rate_limiter import OtpRateLimiter
from .otp_validator import (
    OTP_PURPOSE_EMAIL_VERIFICATION,
    OtpSettings,
    OtpValidationError,
    is_otp_expired,
    mask_email,
    validate_email,
    validate_otp_digits,
    validate_purpose,
)


@dataclass(frozen=True)
class OtpDispatchOutcome:
    email: str
    masked_email: str
    purpose: str
    expires_in_seconds: int
    resend_cooldown_seconds: int
    provider: str
    message_id: str | None = None
    actually_sent: bool = True


@dataclass(frozen=True)
class OtpVerifyOutcome:
    ok: bool
    code: str
    status: str  # "verified" | "invalid" | "expired" | "max_attempts" | "already_used" | "not_found"
    message: str
    attempts_remaining: int = 0
    user: dict[str, Any] | None = None
    granted_role: str | None = None
    admin_request_status: str | None = None


EmailSenderCallable = Callable[..., Awaitable[EmailDeliveryResult | None]]


class OtpService:
    """Modular, testable service managing all Email OTP lifecycles cleanly."""

    def __init__(
        self,
        db: Any,
        *,
        email_sender: EmailSenderCallable | None = None,
        secret: str | bytes | None = None,
        settings: OtpSettings | None = None,
    ) -> None:
        self.db = db
        self.settings = settings or OtpSettings.from_env()
        self.secret = secret
        self.otp_repo = OtpRepository(db)
        self.user_repo = UserRepository(db)
        self.rate_limiter = OtpRateLimiter(self.otp_repo, self.settings)
        self._email_sender = email_sender

    async def _dispatch_via_sender(
        self,
        *,
        to_email: str,
        username: str,
        otp: str,
        expires_minutes: int,
    ) -> EmailDeliveryResult:
        if self._email_sender is None:
            from app.services.email_service import send_verification_pin_email

            res = await send_verification_pin_email(
                to_email=to_email,
                username=username,
                pin=otp,
                expires_minutes=expires_minutes,
            )
        else:
            res = await self._email_sender(
                to_email=to_email,
                username=username,
                pin=otp,
                expires_minutes=expires_minutes,
            )
        if inspect.isawaitable(res):
            res = await res
        if isinstance(res, EmailDeliveryResult):
            return res
        return EmailDeliveryResult(provider=resolve_configured_email_provider(), message_id=None)

    def _validate_provider_if_default_sender(self) -> None:
        """Fail closed before mutating DB or issuing OTPs when using built-in email transport."""
        if self._email_sender is not None:
            return
        validation = validate_email_provider_config(require_strict_resend=is_production_runtime())
        if not validation.ok:
            raise EmailConfigurationError(
                validation.message or "Email delivery configuration is invalid.",
                code=validation.code or "EMAIL_PROVIDER_NOT_CONFIGURED",
            )

    async def send_verification_otp(
        self,
        *,
        email: str,
        user_id: str | ObjectId,
        username: str,
        client_ip: str | None = None,
        purpose: str = OTP_PURPOSE_EMAIL_VERIFICATION,
        enforce_cooldown: bool = True,
        check_rate_limit: bool = True,
    ) -> OtpDispatchOutcome:
        """Generate, hash, persist, and email a 6-digit OTP without returning or logging plaintext."""
        norm_email = validate_email(email)
        clean_purpose = validate_purpose(purpose)

        if check_rate_limit:
            await self.rate_limiter.check_send_allowed(
                email=norm_email,
                purpose=clean_purpose,
                client_ip=client_ip,
                user_id=user_id,
                enforce_cooldown=enforce_cooldown,
            )

        self._validate_provider_if_default_sender()

        otp = generate_otp(6)
        salt = generate_otp_salt(16)
        otp_digest = hash_otp(
            email=norm_email,
            otp=otp,
            salt=salt,
            purpose=clean_purpose,
            secret=self.secret,
        )
        provider_name = resolve_configured_email_provider()

        otp_doc = await self.otp_repo.create_otp_record(
            email=norm_email,
            user_id=user_id,
            otp_hash=otp_digest,
            otp_salt=salt,
            purpose=clean_purpose,
            expiry_seconds=self.settings.expiry_seconds,
            cleanup_ttl_seconds=self.settings.cleanup_ttl_seconds,
            max_attempts=self.settings.max_attempts,
            provider=provider_name,
            client_ip=client_ip,
        )

        try:
            delivery = await self._dispatch_via_sender(
                to_email=norm_email,
                username=username,
                otp=otp,
                expires_minutes=max(1, self.settings.expiry_seconds // 60),
            )
        except (EmailConfigurationError, EmailDeliveryError) as exc:
            await self.otp_repo.mark_delivery_failed(
                otp_doc["_id"],
                provider=provider_name,
                error_code=getattr(exc, "code", None),
            )
            raise

        await self.otp_repo.mark_delivery_sent(
            otp_doc["_id"],
            provider=delivery.provider,
            message_id=delivery.message_id,
        )

        return OtpDispatchOutcome(
            email=norm_email,
            masked_email=mask_email(norm_email),
            purpose=clean_purpose,
            expires_in_seconds=self.settings.expiry_seconds,
            resend_cooldown_seconds=self.settings.resend_cooldown_seconds,
            provider=delivery.provider,
            message_id=delivery.message_id,
            actually_sent=True,
        )

    async def resend_verification_otp(
        self,
        *,
        email: str,
        client_ip: str | None = None,
        purpose: str = OTP_PURPOSE_EMAIL_VERIFICATION,
    ) -> OtpDispatchOutcome:
        """Enforce resend throttling cleanly and dispatch a replacement OTP if account is pending."""
        norm_email = validate_email(email)
        clean_purpose = validate_purpose(purpose)

        user_doc = await self.user_repo.get_by_email(norm_email)
        pending_user_id = (
            user_doc["_id"] if (user_doc is not None and user_doc.get("emailVerified") is False) else None
        )

        await self.rate_limiter.check_send_allowed(
            email=norm_email,
            purpose=clean_purpose,
            client_ip=client_ip,
            user_id=pending_user_id,
            enforce_cooldown=True,
        )

        if not user_doc or user_doc.get("emailVerified") is not False:
            # Neutral anti-enumeration outcome for non-existent or already-verified emails
            return OtpDispatchOutcome(
                email=norm_email,
                masked_email=mask_email(norm_email),
                purpose=clean_purpose,
                expires_in_seconds=self.settings.expiry_seconds,
                resend_cooldown_seconds=self.settings.resend_cooldown_seconds,
                provider=resolve_configured_email_provider(),
                actually_sent=False,
            )

        return await self.send_verification_otp(
            email=norm_email,
            user_id=user_doc["_id"],
            username=user_doc["username"],
            client_ip=client_ip,
            purpose=clean_purpose,
            enforce_cooldown=False,
            check_rate_limit=False,
        )

    async def verify_and_activate(
        self,
        *,
        email: str,
        otp: str,
        client_ip: str | None = None,
        purpose: str = OTP_PURPOSE_EMAIL_VERIFICATION,
    ) -> OtpVerifyOutcome:
        """Validate OTP hash/expiry/attempts, atomically consume OTP, and activate user account."""
        norm_email = validate_email(email)
        clean_purpose = validate_purpose(purpose)

        self.rate_limiter.check_verify_allowed(email=norm_email, client_ip=client_ip)

        try:
            clean_otp = validate_otp_digits(otp)
        except OtpValidationError as exc:
            self.rate_limiter.record_verify_failure(email=norm_email, client_ip=client_ip)
            return OtpVerifyOutcome(
                ok=False,
                code=exc.code,
                status="invalid",
                message="Invalid verification PIN format.",
            )

        active_rec, latest_rec = await self.otp_repo.get_latest_candidate_for_verification(
            email=norm_email,
            purpose=clean_purpose,
        )
        if active_rec is None:
            self.rate_limiter.record_verify_failure(email=norm_email, client_ip=client_ip)
            if latest_rec is not None:
                reason = latest_rec.get("invalidatedReason")
                if reason == "expired" or is_otp_expired(latest_rec.get("expiresAt")):
                    return OtpVerifyOutcome(
                        ok=False,
                        code="OTP_EXPIRED",
                        status="expired",
                        message="Verification PIN has expired. Please request a new PIN.",
                    )
                if reason == "max_attempts":
                    return OtpVerifyOutcome(
                        ok=False,
                        code="OTP_MAX_ATTEMPTS",
                        status="max_attempts",
                        message="Maximum verification attempts exceeded. Please request a new PIN.",
                        attempts_remaining=0,
                    )
                if latest_rec.get("used") is True or latest_rec.get("consumedAt") is not None:
                    return OtpVerifyOutcome(
                        ok=False,
                        code="OTP_ALREADY_USED",
                        status="already_used",
                        message="Verification PIN has already been used.",
                    )
            return OtpVerifyOutcome(
                ok=False,
                code="OTP_NOT_FOUND",
                status="not_found",
                message="No active verification PIN found. Please request a new PIN.",
            )

        if (active_rec.get("purpose") or "").strip().lower() != clean_purpose:
            self.rate_limiter.record_verify_failure(email=norm_email, client_ip=client_ip)
            return OtpVerifyOutcome(
                ok=False,
                code="OTP_PURPOSE_MISMATCH",
                status="invalid",
                message="Verification code purpose mismatch.",
            )

        if is_otp_expired(active_rec.get("expiresAt")):
            await self.otp_repo.mark_expired(active_rec["_id"])
            self.rate_limiter.record_verify_failure(email=norm_email, client_ip=client_ip)
            return OtpVerifyOutcome(
                ok=False,
                code="OTP_EXPIRED",
                status="expired",
                message="Verification PIN has expired. Please request a new PIN.",
            )

        max_attempts = int(active_rec.get("maxAttempts", self.settings.max_attempts))
        current_attempts = int(active_rec.get("attempts", 0))
        if current_attempts >= max_attempts:
            await self.otp_repo.mark_max_attempts(active_rec["_id"])
            self.rate_limiter.record_verify_failure(email=norm_email, client_ip=client_ip)
            return OtpVerifyOutcome(
                ok=False,
                code="OTP_MAX_ATTEMPTS",
                status="max_attempts",
                message="Maximum verification attempts exceeded. Please request a new PIN.",
                attempts_remaining=0,
            )

        matches = verify_otp_hash(
            email=norm_email,
            otp=clean_otp,
            salt=str(active_rec.get("otpSalt") or ""),
            stored_hash=str(active_rec.get("otpHash") or ""),
            purpose=clean_purpose,
            secret=self.secret,
        )
        if not matches:
            self.rate_limiter.record_verify_failure(email=norm_email, client_ip=client_ip)
            new_attempts = await self.otp_repo.record_failed_attempt(
                active_rec["_id"],
                max_attempts=max_attempts,
            )
            if new_attempts is None or new_attempts >= max_attempts:
                return OtpVerifyOutcome(
                    ok=False,
                    code="OTP_MAX_ATTEMPTS",
                    status="max_attempts",
                    message="Maximum verification attempts exceeded. Please request a new PIN.",
                    attempts_remaining=0,
                )
            remaining = max(0, max_attempts - new_attempts)
            return OtpVerifyOutcome(
                ok=False,
                code="OTP_INVALID",
                status="invalid",
                message="Invalid verification PIN. Please check the code and try again.",
                attempts_remaining=remaining,
            )

        consumed = await self.otp_repo.consume_atomically(
            otp_id=active_rec["_id"],
            email=norm_email,
            purpose=clean_purpose,
            max_attempts=max_attempts,
        )
        if consumed is None:
            self.rate_limiter.record_verify_failure(email=norm_email, client_ip=client_ip)
            return OtpVerifyOutcome(
                ok=False,
                code="OTP_ALREADY_USED",
                status="already_used",
                message="Verification PIN has already been used.",
            )

        user_id = consumed.get("userId")
        user_doc = await (
            self.user_repo.get_by_id(user_id) if user_id is not None else self.user_repo.get_by_email(norm_email)
        )
        if not user_doc:
            return OtpVerifyOutcome(
                ok=False,
                code="ACCOUNT_NOT_FOUND",
                status="not_found",
                message="Account not found.",
            )
        if str(user_doc.get("email") or "").strip().lower() != norm_email:
            return OtpVerifyOutcome(
                ok=False,
                code="EMAIL_MISMATCH",
                status="invalid",
                message="Verification email no longer matches pending account.",
            )

        requested_type = (user_doc.get("requestedAccountType") or "VIEWER").upper()
        granted_role: str | None = None
        authorized_by: str | None = None
        if requested_type == "ADMIN":
            invite_doc = await AdminAuthorizationRepository(self.db).consume_pending_for_email(
                email=norm_email,
                accepted_by_user_id=user_doc["_id"],
                accepted_username=user_doc["username"],
            )
            if invite_doc is not None:
                granted_role = "ROLE_ADMIN"
                authorized_by = invite_doc.get("invitedByUsername") or "invite"

        verified_user = await self.user_repo.mark_email_verified(
            user_doc["_id"],
            granted_role=granted_role,
            authorized_by=authorized_by,
        )
        if not verified_user:
            return OtpVerifyOutcome(
                ok=False,
                code="ACTIVATION_FAILED",
                status="invalid",
                message="Unable to activate account.",
            )

        audit_repo = PermissionAuditRepository(self.db)
        if granted_role == "ROLE_ADMIN":
            await audit_repo.record_event(
                event_type="ADMIN_REGISTERED",
                actor_username=verified_user["username"],
                actor_user_id=verified_user["_id"],
                target_user_id=verified_user["_id"],
                target_username=verified_user["username"],
                target_email=norm_email,
                permission_level="ROLE_ADMIN",
                summary=f"{verified_user['username']} activated invited Admin account (invited by {authorized_by}).",
            )
        elif requested_type == "ADMIN" and (verified_user.get("role") or "ROLE_USER") != "ROLE_ADMIN":
            verified_user = await self.user_repo.request_admin_access(verified_user["_id"]) or verified_user
            await audit_repo.record_event(
                event_type="ADMIN_ACCESS_REQUESTED",
                actor_username=verified_user["username"],
                actor_user_id=verified_user["_id"],
                target_user_id=verified_user["_id"],
                target_username=verified_user["username"],
                target_email=norm_email,
                permission_level="PENDING",
                summary=f"{verified_user['username']} requested Admin access upon email verification.",
            )

        self.rate_limiter.reset_verify_failures(email=norm_email, client_ip=client_ip)

        final_role = verified_user.get("role") or "ROLE_USER"
        admin_req_status = verified_user.get("adminRequestStatus")
        if final_role == "ROLE_ADMIN":
            msg = "Your Admin account has been created successfully."
        elif requested_type == "ADMIN" and admin_req_status == "PENDING":
            msg = "Email verified. Standard Viewer access is active while your Admin request awaits administrator approval."
        else:
            msg = "Your account has been created successfully."

        return OtpVerifyOutcome(
            ok=True,
            code="OTP_VERIFIED",
            status="verified",
            message=msg,
            attempts_remaining=max(0, max_attempts - current_attempts),
            user=verified_user,
            granted_role=final_role,
            admin_request_status=admin_req_status,
        )

    async def change_pending_email(
        self,
        *,
        user_id: str | ObjectId,
        current_email: str,
        new_email: str,
        client_ip: str | None = None,
    ) -> OtpDispatchOutcome:
        """Safely change email on an unverified, inactive local registration and send a new OTP."""
        norm_current = validate_email(current_email)
        norm_new = validate_email(new_email)

        user_doc = await self.user_repo.get_by_id(user_id)
        if not user_doc:
            raise OtpValidationError("Pending registration not found.", code="PENDING_REGISTRATION_NOT_FOUND")
        if user_doc.get("emailVerified") is not False or bool(user_doc.get("active", True)):
            raise OtpValidationError(
                "Email can only be changed before verification completes.",
                code="ACCOUNT_ALREADY_VERIFIED",
            )
        if (user_doc.get("authProvider") or "local") == "google":
            raise OtpValidationError(
                "Google Sign-In accounts cannot change registration email here.",
                code="INVALID_ACCOUNT_PROVIDER",
            )
        if str(user_doc.get("email") or "").strip().lower() != norm_current:
            raise OtpValidationError(
                "Pending registration email mismatch.",
                code="PENDING_EMAIL_MISMATCH",
            )

        if norm_new == norm_current:
            return await self.send_verification_otp(
                email=norm_new,
                user_id=user_doc["_id"],
                username=user_doc["username"],
                client_ip=client_ip,
                enforce_cooldown=True,
            )

        existing_target = await self.user_repo.get_by_email(norm_new)
        if existing_target is not None:
            raise DuplicateResourceError("Email is already registered!")

        await self.rate_limiter.check_send_allowed(
            email=norm_new,
            purpose=OTP_PURPOSE_EMAIL_VERIFICATION,
            client_ip=client_ip,
            user_id=user_doc["_id"],
            enforce_cooldown=True,
        )
        self._validate_provider_if_default_sender()

        updated_user = await self.user_repo.update_pending_email(
            user_doc["_id"],
            new_email=norm_new,
        )
        if updated_user is None:
            raise OtpValidationError("Unable to update pending email.", code="PENDING_UPDATE_FAILED")

        await self.otp_repo.invalidate_active_otps(
            email=norm_current,
            purpose=OTP_PURPOSE_EMAIL_VERIFICATION,
            reason="email_changed",
        )

        return await self.send_verification_otp(
            email=norm_new,
            user_id=updated_user["_id"],
            username=updated_user["username"],
            client_ip=client_ip,
            enforce_cooldown=False,
            check_rate_limit=False,
        )
