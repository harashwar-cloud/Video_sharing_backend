"""Resend HTTPS email delivery and configuration validation for Movbee OTP verification."""

from __future__ import annotations

import html
import logging
import os
import re
from dataclasses import dataclass
from typing import Any

import httpx

from .otp_validator import mask_email

logger = logging.getLogger("Movbee.Email")

RESEND_EMAILS_ENDPOINT = "https://api.resend.com/emails"
CONSUMER_EMAIL_DOMAINS = frozenset(
    {"gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com"}
)
PLACEHOLDER_SENDERS = frozenset(
    {
        "your_new_application_email@gmail.com",
        "replace_with_sender@example.com",
        "noreply@your-verified-domain.example",
    }
)
SANDBOX_RESEND_DOMAINS = frozenset({"resend.dev"})
BASIC_EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]{2,}$")


def _is_valid_resend_api_key(api_key: str) -> bool:
    clean = (api_key or "").strip()
    if len(clean) < 8 or any(ch.isspace() for ch in clean):
        return False
    lowered = clean.lower()
    if any(marker in lowered for marker in ("replace_", "your_", "your-", "changeme", "<your", "placeholder")):
        return False
    return clean.startswith("re_")


class EmailConfigurationError(RuntimeError):
    """Raised when email delivery provider or sender configuration is missing or invalid."""

    def __init__(self, message: str, *, code: str = "EMAIL_PROVIDER_NOT_CONFIGURED") -> None:
        super().__init__(message)
        self.code = code


class EmailDeliveryError(RuntimeError):
    """Raised when email transmission fails transiently or rejects delivery."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "OTP_DELIVERY_FAILED",
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.retry_after_seconds = retry_after_seconds


class EmailProviderAuthError(EmailConfigurationError):
    """Raised when the email provider rejects the configured API key (HTTP 401/403)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="EMAIL_PROVIDER_AUTH_ERROR")


class EmailProviderRateLimitError(EmailDeliveryError):
    """Raised when the upstream email provider returns HTTP 429 rate limiting."""

    def __init__(self, message: str, *, retry_after_seconds: int = 60) -> None:
        super().__init__(
            message,
            code="EMAIL_PROVIDER_RATE_LIMITED",
            retry_after_seconds=retry_after_seconds,
        )


class EmailDeliveryTimeoutError(EmailDeliveryError):
    """Raised when email delivery times out cleanly."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="EMAIL_PROVIDER_TIMEOUT")


@dataclass(frozen=True)
class EmailDeliveryResult:
    provider: str
    message_id: str | None = None


@dataclass(frozen=True)
class EmailProviderValidation:
    ok: bool
    provider: str
    from_email: str | None = None
    code: str | None = None
    message: str | None = None


def is_production_runtime() -> bool:
    return (
        os.getenv("RENDER", "").strip().lower() == "true"
        or os.getenv("ENVIRONMENT", "").strip().lower() == "production"
        or os.getenv("PRODUCTION", "").strip().lower() == "true"
        or os.getenv("VERCEL_ENV", "").strip().lower() == "production"
        or bool(os.getenv("K_SERVICE", "").strip())
    )


def resolve_configured_email_provider() -> str:
    """Resolve active email provider strictly without silent fallback to unreliable transports."""
    explicit = (os.getenv("EMAIL_PROVIDER") or "").strip().lower()
    if explicit:
        return explicit
    if (os.getenv("RESEND_API_KEY") or "").strip():
        return "resend"
    if (os.getenv("BREVO_API_KEY") or "").strip():
        return "brevo"
    if (os.getenv("EMAIL_WEBHOOK_URL") or "").strip():
        return "webhook"
    if is_production_runtime():
        return "resend"
    if (os.getenv("SMTP_HOST") or "").strip():
        return "smtp"
    return "resend"


def validate_resend_sender(from_email: str, *, strict_production: bool = False) -> EmailProviderValidation:
    """Validate sender email address and domain compatibility with Resend HTTPS API."""
    clean = (from_email or "").strip()
    if not clean or clean.lower() in PLACEHOLDER_SENDERS or not BASIC_EMAIL_RE.match(clean):
        return EmailProviderValidation(
            ok=False,
            provider="resend",
            code="EMAIL_SENDER_INVALID",
            message="Email sender address (SMTP_FROM_EMAIL) is missing or invalid.",
        )

    domain = clean.rsplit("@", 1)[-1].lower()
    in_prod = strict_production or is_production_runtime()
    if in_prod and (clean.lower() == "onboarding@resend.dev" or domain in SANDBOX_RESEND_DOMAINS):
        return EmailProviderValidation(
            ok=False,
            provider="resend",
            from_email=clean,
            code="EMAIL_SENDER_DOMAIN_UNVERIFIED",
            message=(
                "Resend sandbox sender 'onboarding@resend.dev' is not allowed in production. "
                "Set SMTP_FROM_EMAIL to an address on your verified Resend sending domain."
            ),
        )

    allow_consumer = (not in_prod) and os.getenv("RESEND_ALLOW_CONSUMER_SENDER", "").strip().lower() == "true"
    if domain in CONSUMER_EMAIL_DOMAINS and not allow_consumer:
        return EmailProviderValidation(
            ok=False,
            provider="resend",
            from_email=clean,
            code="EMAIL_SENDER_DOMAIN_UNVERIFIED",
            message=(
                "Resend cannot send from consumer domains like gmail.com. "
                "Set SMTP_FROM_EMAIL to an address on your verified Resend domain."
            ),
        )
    return EmailProviderValidation(ok=True, provider="resend", from_email=clean)


def validate_email_provider_config(*, require_strict_resend: bool = False) -> EmailProviderValidation:
    """Validate configured email provider credentials and sender settings before dispatch."""
    prod = is_production_runtime()
    explicit_provider = (os.getenv("EMAIL_PROVIDER") or "").strip().lower()

    if prod:
        if explicit_provider != "resend":
            return EmailProviderValidation(
                ok=False,
                provider=explicit_provider or "unset",
                code="EMAIL_PROVIDER_NOT_CONFIGURED",
                message="Production requires EMAIL_PROVIDER=resend.",
            )
        resend_key = (os.getenv("RESEND_API_KEY") or "").strip()
        if not _is_valid_resend_api_key(resend_key):
            return EmailProviderValidation(
                ok=False,
                provider="resend",
                code="EMAIL_PROVIDER_NOT_CONFIGURED",
                message="Production requires a valid RESEND_API_KEY.",
            )
        explicit_from_email = (os.getenv("SMTP_FROM_EMAIL") or "").strip()
        if not explicit_from_email:
            return EmailProviderValidation(
                ok=False,
                provider="resend",
                code="EMAIL_SENDER_INVALID",
                message="Production requires an explicitly configured SMTP_FROM_EMAIL using a verified sending domain.",
            )
        return validate_resend_sender(explicit_from_email, strict_production=True)

    provider = resolve_configured_email_provider()
    from_email = (os.getenv("SMTP_FROM_EMAIL") or os.getenv("SMTP_USERNAME") or "").strip()

    if provider == "resend" or require_strict_resend:
        resend_key = (os.getenv("RESEND_API_KEY") or "").strip()
        if not _is_valid_resend_api_key(resend_key):
            return EmailProviderValidation(
                ok=False,
                provider="resend",
                code="EMAIL_PROVIDER_NOT_CONFIGURED",
                message="Email verification requires a valid RESEND_API_KEY configuration on the server.",
            )
        explicit_from_email = (os.getenv("SMTP_FROM_EMAIL") or "").strip()
        if not explicit_from_email:
            return EmailProviderValidation(
                ok=False,
                provider="resend",
                code="EMAIL_SENDER_INVALID",
                message="Email sender address (SMTP_FROM_EMAIL) must be explicitly configured.",
            )
        return validate_resend_sender(explicit_from_email, strict_production=False)

    if provider == "brevo":
        if not (os.getenv("BREVO_API_KEY") or "").strip():
            return EmailProviderValidation(
                ok=False,
                provider="brevo",
                code="EMAIL_PROVIDER_NOT_CONFIGURED",
                message="Email delivery is missing BREVO_API_KEY.",
            )
        if not from_email:
            return EmailProviderValidation(
                ok=False,
                provider="brevo",
                code="EMAIL_SENDER_INVALID",
                message="Email delivery is missing SMTP_FROM_EMAIL for Brevo.",
            )
        return EmailProviderValidation(ok=True, provider="brevo", from_email=from_email)

    if provider == "webhook":
        if not (os.getenv("EMAIL_WEBHOOK_URL") or "").strip():
            return EmailProviderValidation(
                ok=False,
                provider="webhook",
                code="EMAIL_PROVIDER_NOT_CONFIGURED",
                message="Email delivery is missing EMAIL_WEBHOOK_URL.",
            )
        return EmailProviderValidation(ok=True, provider="webhook", from_email=from_email or "noreply@movbee.app")

    if provider == "smtp":
        host = (os.getenv("SMTP_HOST") or "").strip()
        if not host or not from_email:
            return EmailProviderValidation(
                ok=False,
                provider="smtp",
                code="EMAIL_PROVIDER_NOT_CONFIGURED",
                message="SMTP email delivery requires SMTP_HOST and SMTP_FROM_EMAIL.",
            )
        return EmailProviderValidation(ok=True, provider="smtp", from_email=from_email)

    return EmailProviderValidation(
        ok=False,
        provider=provider,
        code="EMAIL_PROVIDER_UNSUPPORTED",
        message=f"Unsupported EMAIL_PROVIDER '{provider}'. Expected 'resend'.",
    )


def render_otp_verification_email(
    *,
    username: str,
    otp: str,
    expires_minutes: int,
) -> tuple[str, str, str]:
    """Build plain text and HTML bodies for Movbee email OTP verification."""
    subject = "Verify your Movbee email address"
    plain_body = (
        f"Hello {username},\n\n"
        f"Your Movbee email verification PIN is: {otp}\n\n"
        f"This PIN expires in {expires_minutes} minutes and can only be used once.\n\n"
        "Security notice: Never share this PIN with anyone. "
        "If you did not create a Movbee account, you can safely ignore this email.\n\n"
        "— Movbee Team\n"
    )
    safe_user = html.escape(username)
    safe_otp = html.escape(otp)
    html_body = (
        "<html><body style=\"font-family: Arial, sans-serif; color: #0f172a; line-height: 1.5;\">"
        "<div style=\"max-width: 480px; margin: 0 auto; padding: 24px; border: 1px solid #e2e8f0; border-radius: 12px;\">"
        "<h2 style=\"margin-top: 0; color: #be123c;\">Verify your Movbee email</h2>"
        f"<p>Hello <strong>{safe_user}</strong>,</p>"
        "<p>Enter the following six-digit verification PIN to activate your Movbee account:</p>"
        f"<div style=\"font-size: 32px; font-weight: 700; letter-spacing: 6px; padding: 14px 18px; "
        f"background: #f1f5f9; border-radius: 8px; text-align: center; color: #0f172a;\">{safe_otp}</div>"
        f"<p style=\"margin-top: 16px;\">This PIN expires in <strong>{expires_minutes} minutes</strong> and works once.</p>"
        "<p style=\"font-size: 13px; color: #475569;\">"
        "Never share this PIN with anyone. If you did not register for Movbee, you can safely ignore this email."
        "</p>"
        "<p style=\"font-size: 13px; color: #334155; margin-bottom: 0;\">— <strong>Movbee Team</strong></p>"
        "</div></body></html>"
    )
    return subject, plain_body, html_body


async def send_via_resend(
    *,
    to_email: str,
    username: str,
    from_email: str,
    from_name: str,
    subject: str,
    plain_body: str,
    html_body: str,
    api_key: str | None = None,
    http_client_cls: Any = None,
) -> EmailDeliveryResult:
    """Send an email over Resend HTTPS API (port 443) with structured errors and request-ID logging."""
    key = (api_key if api_key is not None else os.getenv("RESEND_API_KEY") or "").strip()
    if not key:
        raise EmailConfigurationError(
            "Email verification requires RESEND_API_KEY configuration on the server.",
            code="EMAIL_PROVIDER_NOT_CONFIGURED",
        )

    sender_address = (from_email or "").strip()
    sender_check = validate_resend_sender(sender_address, strict_production=is_production_runtime())
    if not sender_check.ok:
        raise EmailConfigurationError(
            sender_check.message or "Invalid email sender configuration.",
            code=sender_check.code or "EMAIL_SENDER_INVALID",
        )
    sender_formatted = f"{from_name} <{sender_address}>" if from_name else sender_address

    client_cls = http_client_cls or httpx.AsyncClient
    masked_target = mask_email(to_email)

    try:
        async with client_cls(timeout=10.0) as client:
            resp = await client.post(
                RESEND_EMAILS_ENDPOINT,
                headers={
                    "Authorization": f"Bearer {key}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": sender_formatted,
                    "to": [to_email],
                    "subject": subject,
                    "text": plain_body,
                    "html": html_body,
                },
            )
    except (TimeoutError, httpx.TimeoutException) as exc:
        logger.warning("Resend HTTPS email request timed out (recipient=%s).", masked_target)
        raise EmailDeliveryTimeoutError(
            "Verification email service timed out. Please try again."
        ) from exc
    except Exception as exc:
        logger.warning(
            "Resend HTTPS email request failed (%s, recipient=%s).",
            type(exc).__name__,
            masked_target,
        )
        raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.") from exc

    status_code = int(getattr(resp, "status_code", 0) or 0)
    try:
        payload = resp.json()
    except Exception:
        payload = {}

    if status_code in {200, 201, 202}:
        message_id = str(payload.get("id") or "") if isinstance(payload, dict) else ""
        logger.info(
            "Resend verification email accepted (recipient=%s, message_id=%s).",
            masked_target,
            message_id or "none",
        )
        return EmailDeliveryResult(provider="resend", message_id=message_id or None)

    if status_code in {401, 403}:
        logger.warning("Resend API rejected credentials (HTTP %s, recipient=%s).", status_code, masked_target)
        raise EmailProviderAuthError(
            "Email verification provider rejected server credentials. Please verify RESEND_API_KEY."
        )

    if status_code == 422:
        logger.warning("Resend API rejected email payload or sender domain (HTTP 422, recipient=%s).", masked_target)
        raise EmailConfigurationError(
            "Email sender domain is not verified for delivery. Please configure a verified SMTP_FROM_EMAIL.",
            code="EMAIL_SENDER_DOMAIN_UNVERIFIED",
        )

    if status_code == 429:
        retry_after = 60
        headers = getattr(resp, "headers", None)
        if headers and isinstance(headers, dict):
            raw_ra = str(headers.get("retry-after") or headers.get("Retry-After") or "").strip()
            if raw_ra.isdigit():
                retry_after = max(1, int(raw_ra))
        logger.warning("Resend API rate-limited request (HTTP 429, recipient=%s).", masked_target)
        raise EmailProviderRateLimitError(
            "Email verification service is temporarily busy. Please try again in a moment.",
            retry_after_seconds=retry_after,
        )

    logger.warning("Resend email API returned HTTP %s (recipient=%s).", status_code, masked_target)
    raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.")
