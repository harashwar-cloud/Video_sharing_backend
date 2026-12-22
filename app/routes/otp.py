"""FastAPI router and shared handlers for Email OTP send, verify, resend, and change-email."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.repositories.base import DuplicateResourceError
from app.services.otp import (
    EmailConfigurationError,
    EmailDeliveryError,
    OTP_PURPOSE_EMAIL_VERIFICATION,
    OtpRateLimitException,
    OtpService,
    OtpValidationError,
    mask_email,
    validate_email,
    validate_purpose,
)
from app.services.registration_policy import (
    build_registration_disabled_response,
    is_registration_enabled,
)


class OtpSendRequest(BaseModel):
    email: str
    purpose: Optional[str] = OTP_PURPOSE_EMAIL_VERIFICATION
    pendingToken: Optional[str] = None
    fullName: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    confirmPassword: Optional[str] = None
    accountType: Optional[str] = "VIEWER"
    role: Optional[str] = None


class OtpVerifyRequest(BaseModel):
    email: str
    otp: Optional[str] = None
    pin: Optional[str] = None
    purpose: Optional[str] = OTP_PURPOSE_EMAIL_VERIFICATION


class OtpResendRequest(BaseModel):
    email: str
    purpose: Optional[str] = OTP_PURPOSE_EMAIL_VERIFICATION


class OtpChangeEmailRequest(BaseModel):
    pendingToken: str
    newEmail: str
    currentEmail: Optional[str] = None


async def execute_otp_verify(
    *,
    email: str,
    code_value: str,
    purpose: Optional[str],
    request: Request,
    get_mongo_db_fn: Callable[[], Any],
    build_otp_service_fn: Callable[[Any], OtpService],
    extract_client_ip_fn: Callable[[Request], str],
    cache_user_summary_fn: Callable[[dict[str, Any]], Any],
) -> JSONResponse | dict[str, Any]:
    try:
        norm_email = validate_email(email)
        clean_purpose = validate_purpose(purpose)
    except OtpValidationError as exc:
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "verified": False,
                "code": exc.code,
                "message": str(exc),
            },
        )

    mongo_db = get_mongo_db_fn()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    client_ip = extract_client_ip_fn(request)
    otp_service = build_otp_service_fn(mongo_db)

    try:
        outcome = await otp_service.verify_and_activate(
            email=norm_email,
            otp=code_value,
            client_ip=client_ip,
            purpose=clean_purpose,
        )
    except OtpRateLimitException as exc:
        return JSONResponse(
            status_code=exc.status_code,
            headers={"Retry-After": str(exc.retry_after_seconds)},
            content={
                "success": False,
                "verified": False,
                "code": exc.code,
                "message": str(exc),
                "retryAfter": exc.retry_after_seconds,
            },
        )

    if not outcome.ok or outcome.user is None:
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "verified": False,
                "code": outcome.code,
                "status": outcome.status,
                "message": outcome.message,
                "attemptsRemaining": outcome.attempts_remaining,
            },
        )

    verified_user = outcome.user
    cache_user_summary_fn(verified_user)
    final_role = outcome.granted_role or verified_user.get("role") or "ROLE_USER"
    effective_type = "ADMIN" if final_role == "ROLE_ADMIN" else "VIEWER"
    return {
        "success": True,
        "verified": True,
        "code": "OTP_VERIFIED",
        "message": outcome.message,
        "username": verified_user["username"],
        "fullName": verified_user.get("fullName"),
        "email": norm_email,
        "maskedEmail": mask_email(norm_email),
        "role": final_role,
        "isTeamMember": bool(verified_user.get("isTeamMember", False)),
        "accountType": effective_type,
        "adminRequestStatus": outcome.admin_request_status,
    }


async def execute_otp_resend(
    *,
    email: str,
    purpose: Optional[str],
    request: Request,
    get_mongo_db_fn: Callable[[], Any],
    build_otp_service_fn: Callable[[Any], OtpService],
    extract_client_ip_fn: Callable[[Request], str],
) -> JSONResponse | dict[str, Any]:
    try:
        norm_email = validate_email(email)
        clean_purpose = validate_purpose(purpose)
    except OtpValidationError as exc:
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "code": exc.code,
                "message": str(exc),
            },
        )

    mongo_db = get_mongo_db_fn()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")

    client_ip = extract_client_ip_fn(request)
    otp_service = build_otp_service_fn(mongo_db)

    try:
        outcome = await otp_service.resend_verification_otp(
            email=norm_email,
            client_ip=client_ip,
            purpose=clean_purpose,
        )
    except OtpRateLimitException as exc:
        return JSONResponse(
            status_code=exc.status_code,
            headers={"Retry-After": str(exc.retry_after_seconds)},
            content={
                "success": False,
                "code": exc.code,
                "message": str(exc),
                "retryAfter": exc.retry_after_seconds,
            },
        )
    except (EmailConfigurationError, EmailDeliveryError) as exc:
        err_payload: dict[str, Any] = {
            "success": False,
            "code": getattr(exc, "code", "OTP_DELIVERY_FAILED"),
            "email": norm_email,
            "maskedEmail": mask_email(norm_email),
            "message": str(exc) or "Failed to send verification code right now. Please try again.",
        }
        retry_after = getattr(exc, "retry_after_seconds", None)
        if retry_after:
            err_payload["retryAfter"] = retry_after
        return JSONResponse(status_code=503, content=err_payload)

    return {
        "success": True,
        "code": "OTP_SENT",
        "message": "If an unverified account exists for this email, a new verification PIN has been sent.",
        "maskedEmail": outcome.masked_email,
        "expiresInSeconds": outcome.expires_in_seconds,
        "resendCooldownSeconds": outcome.resend_cooldown_seconds,
    }


def build_otp_router(
    *,
    get_mongo_db_fn: Callable[[], Any],
    build_otp_service_fn: Callable[[Any], OtpService],
    extract_client_ip_fn: Callable[[Request], str],
    cache_user_summary_fn: Callable[[dict[str, Any]], Any],
    verify_pending_token_fn: Callable[[str], dict[str, Any]],
    create_pending_token_fn: Callable[..., str],
    build_existing_email_response_fn: Callable[[dict[str, Any], str], JSONResponse],
    register_from_payload_fn: Callable[[OtpSendRequest, Request], Awaitable[Any]],
) -> APIRouter:
    router = APIRouter(prefix="/api/auth/otp", tags=["OTP Verification"])

    @router.post("/send")
    async def send_otp(req: OtpSendRequest, request: Request):
        # Full registration payload -> create/update pending registration and dispatch OTP
        if req.username is not None or req.password is not None or req.confirmPassword is not None:
            return await register_from_payload_fn(req, request)

        if not req.pendingToken and not is_registration_enabled():
            return build_registration_disabled_response()

        mongo_db = get_mongo_db_fn()
        if mongo_db is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")

        client_ip = extract_client_ip_fn(request)
        otp_service = build_otp_service_fn(mongo_db)

        if req.pendingToken:
            try:
                claims = verify_pending_token_fn(req.pendingToken)
            except ValueError as exc:
                return JSONResponse(
                    status_code=401,
                    content={"success": False, "code": "INVALID_PENDING_TOKEN", "message": str(exc)},
                )
            try:
                norm_email = validate_email(req.email)
                clean_purpose = validate_purpose(req.purpose)
            except OtpValidationError as exc:
                return JSONResponse(
                    status_code=400,
                    content={"success": False, "code": exc.code, "message": str(exc)},
                )
            token_email = str(claims.get("email") or "").strip().lower()
            if token_email != norm_email:
                return JSONResponse(
                    status_code=400,
                    content={
                        "success": False,
                        "code": "PENDING_EMAIL_MISMATCH",
                        "message": "Email does not match the pending registration session.",
                    },
                )
            user_doc = await otp_service.user_repo.get_by_id(str(claims.get("uid") or ""))
            if (
                not user_doc
                or user_doc.get("emailVerified") is not False
                or bool(user_doc.get("active", True))
                or str(user_doc.get("email") or "").strip().lower() != norm_email
            ):
                return JSONResponse(
                    status_code=400,
                    content={
                        "success": False,
                        "code": "PENDING_REGISTRATION_INVALID",
                        "message": "Pending registration session is no longer valid.",
                    },
                )
            try:
                outcome = await otp_service.send_verification_otp(
                    email=norm_email,
                    user_id=user_doc["_id"],
                    username=user_doc["username"],
                    client_ip=client_ip,
                    purpose=clean_purpose,
                    enforce_cooldown=True,
                )
            except OtpRateLimitException as exc:
                return JSONResponse(
                    status_code=exc.status_code,
                    headers={"Retry-After": str(exc.retry_after_seconds)},
                    content={
                        "success": False,
                        "code": exc.code,
                        "requiresVerification": True,
                        "email": norm_email,
                        "message": str(exc),
                        "retryAfter": exc.retry_after_seconds,
                    },
                )
            except (EmailConfigurationError, EmailDeliveryError) as exc:
                return JSONResponse(
                    status_code=503,
                    content={
                        "success": False,
                        "code": getattr(exc, "code", "OTP_DELIVERY_FAILED"),
                        "requiresVerification": True,
                        "email": norm_email,
                        "maskedEmail": mask_email(norm_email),
                        "pendingToken": req.pendingToken,
                        "message": str(exc) or "Failed to send verification code right now. Please try again.",
                    },
                )

            return {
                "success": True,
                "code": "OTP_SENT",
                "requiresVerification": True,
                "email": outcome.email,
                "maskedEmail": outcome.masked_email,
                "pendingToken": req.pendingToken,
                "expiresInSeconds": outcome.expires_in_seconds,
                "resendCooldownSeconds": outcome.resend_cooldown_seconds,
                "message": "Enter the verification code sent to your email.",
            }

        # Email-only request uses anti-enumeration resend rules
        return await execute_otp_resend(
            email=req.email,
            purpose=req.purpose,
            request=request,
            get_mongo_db_fn=get_mongo_db_fn,
            build_otp_service_fn=build_otp_service_fn,
            extract_client_ip_fn=extract_client_ip_fn,
        )

    @router.post("/verify")
    async def verify_otp(req: OtpVerifyRequest, request: Request):
        code_value = req.otp if req.otp is not None else (req.pin or "")
        return await execute_otp_verify(
            email=req.email,
            code_value=code_value,
            purpose=req.purpose,
            request=request,
            get_mongo_db_fn=get_mongo_db_fn,
            build_otp_service_fn=build_otp_service_fn,
            extract_client_ip_fn=extract_client_ip_fn,
            cache_user_summary_fn=cache_user_summary_fn,
        )

    @router.post("/resend")
    async def resend_otp(req: OtpResendRequest, request: Request):
        return await execute_otp_resend(
            email=req.email,
            purpose=req.purpose,
            request=request,
            get_mongo_db_fn=get_mongo_db_fn,
            build_otp_service_fn=build_otp_service_fn,
            extract_client_ip_fn=extract_client_ip_fn,
        )

    @router.post("/change-email")
    async def change_pending_email(req: OtpChangeEmailRequest, request: Request):
        try:
            claims = verify_pending_token_fn(req.pendingToken)
        except ValueError as exc:
            return JSONResponse(
                status_code=401,
                content={"success": False, "code": "INVALID_PENDING_TOKEN", "message": str(exc)},
            )

        token_email = str(claims.get("email") or "").strip().lower()
        if req.currentEmail and req.currentEmail.strip().lower() != token_email:
            return JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "code": "PENDING_EMAIL_MISMATCH",
                    "message": "Current email does not match your pending registration session.",
                },
            )

        mongo_db = get_mongo_db_fn()
        if mongo_db is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")

        client_ip = extract_client_ip_fn(request)
        otp_service = build_otp_service_fn(mongo_db)

        try:
            outcome = await otp_service.change_pending_email(
                user_id=str(claims.get("uid") or ""),
                current_email=token_email,
                new_email=req.newEmail,
                client_ip=client_ip,
            )
        except OtpValidationError as exc:
            return JSONResponse(
                status_code=400,
                content={"success": False, "code": exc.code, "message": str(exc)},
            )
        except DuplicateResourceError:
            try:
                norm_new = validate_email(req.newEmail)
            except OtpValidationError:
                return JSONResponse(
                    status_code=400,
                    content={"success": False, "code": "EMAIL_ALREADY_REGISTERED", "message": "Email is already registered."},
                )
            existing = await otp_service.user_repo.get_by_email(norm_new)
            if existing is not None:
                return build_existing_email_response_fn(existing, norm_new)
            return JSONResponse(
                status_code=400,
                content={"success": False, "code": "EMAIL_ALREADY_REGISTERED", "message": "Email is already registered."},
            )
        except OtpRateLimitException as exc:
            return JSONResponse(
                status_code=exc.status_code,
                headers={"Retry-After": str(exc.retry_after_seconds)},
                content={
                    "success": False,
                    "code": exc.code,
                    "message": str(exc),
                    "retryAfter": exc.retry_after_seconds,
                },
            )
        except (EmailConfigurationError, EmailDeliveryError) as exc:
            norm_new = req.newEmail.strip().lower()
            refreshed_token = create_pending_token_fn(
                user_id=str(claims.get("uid") or ""),
                email=norm_new,
            )
            return JSONResponse(
                status_code=503,
                content={
                    "success": False,
                    "code": getattr(exc, "code", "OTP_DELIVERY_FAILED"),
                    "requiresVerification": True,
                    "email": norm_new,
                    "maskedEmail": mask_email(norm_new),
                    "pendingToken": refreshed_token,
                    "message": str(exc) or "Failed to send verification code to the new email.",
                },
            )

        new_pending_token = create_pending_token_fn(
            user_id=str(claims.get("uid") or ""),
            email=outcome.email,
        )
        return {
            "success": True,
            "code": "OTP_SENT",
            "requiresVerification": True,
            "email": outcome.email,
            "maskedEmail": outcome.masked_email,
            "pendingToken": new_pending_token,
            "expiresInSeconds": outcome.expires_in_seconds,
            "resendCooldownSeconds": outcome.resend_cooldown_seconds,
            "message": "Updated your verification email and sent a new 6-digit PIN.",
        }

    return router
