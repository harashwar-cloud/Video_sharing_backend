"""Asynchronous SMTP STARTTLS email delivery service for verification PINs."""

from __future__ import annotations

import asyncio
import html
import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

logger = logging.getLogger("Movbee.Email")


class EmailConfigurationError(RuntimeError):
    """Raised when required SMTP configuration is missing or invalid."""


class EmailDeliveryError(RuntimeError):
    """Raised when SMTP transmission fails."""


def _is_truthy(val: str | None, *, default: bool = True) -> bool:
    if val is None or val.strip() == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _build_verification_message(
    *,
    from_email: str,
    from_name: str,
    to_email: str,
    username: str,
    pin: str,
    expires_minutes: int,
) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = "Verify your Movbee email address"
    msg["From"] = f"{from_name} <{from_email}>" if from_name else from_email
    msg["To"] = to_email

    plain_body = (
        f"Hello {username},\n\n"
        f"Your Movbee email verification PIN is: {pin}\n\n"
        f"This PIN expires in {expires_minutes} minutes and can only be used once.\n\n"
        "Security notice: Never share this PIN with anyone. "
        "If you did not create a Movbee account, you can safely ignore this email.\n\n"
        "— Movbee Team\n"
    )
    safe_user = html.escape(username)
    safe_pin = html.escape(pin)
    html_body = (
        "<html><body style=\"font-family: Arial, sans-serif; color: #0f172a; line-height: 1.5;\">"
        "<div style=\"max-width: 480px; margin: 0 auto; padding: 24px; border: 1px solid #e2e8f0; border-radius: 12px;\">"
        "<h2 style=\"margin-top: 0; color: #1d4ed8;\">Verify your Movbee email</h2>"
        f"<p>Hello <strong>{safe_user}</strong>,</p>"
        "<p>Enter the following six-digit verification PIN to activate your Movbee account:</p>"
        f"<div style=\"font-size: 32px; font-weight: 700; letter-spacing: 6px; padding: 14px 18px; "
        f"background: #f1f5f9; border-radius: 8px; text-align: center; color: #0f172a;\">{safe_pin}</div>"
        f"<p style=\"margin-top: 16px;\">This PIN expires in <strong>{expires_minutes} minutes</strong> and works once.</p>"
        "<p style=\"font-size: 13px; color: #475569;\">"
        "Never share this PIN with anyone. If you did not register for Movbee, you can safely ignore this email."
        "</p>"
        "<p style=\"font-size: 13px; color: #334155; margin-bottom: 0;\">— <strong>Movbee Team</strong></p>"
        "</div></body></html>"
    )

    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")
    return msg


def _send_smtp_sync(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    use_tls: bool,
    message: EmailMessage,
    timeout: float = 15.0,
) -> None:
    tls_context = ssl.create_default_context()
    with smtplib.SMTP(host, port, timeout=timeout) as server:
        server.ehlo()
        if use_tls:
            server.starttls(context=tls_context)
            server.ehlo()
        if username:
            server.login(username, password)
        server.send_message(message)


async def send_verification_pin_email(
    *,
    to_email: str,
    username: str,
    pin: str,
    expires_minutes: int = 10,
) -> None:
    """Deliver a 6-digit verification PIN via configured SMTP STARTTLS without blocking."""
    host = (os.getenv("SMTP_HOST") or "").strip()
    port_raw = (os.getenv("SMTP_PORT") or "587").strip()
    smtp_user = (os.getenv("SMTP_USERNAME") or "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD") or ""
    from_email = (os.getenv("SMTP_FROM_EMAIL") or smtp_user).strip()
    from_name = (os.getenv("SMTP_FROM_NAME") or "Movbee Team").strip()
    use_tls = _is_truthy(os.getenv("SMTP_USE_TLS"), default=True)

    if not host or not from_email:
        raise EmailConfigurationError("Email delivery service is not configured (missing SMTP_HOST or SMTP_FROM_EMAIL).")
    if smtp_user and not smtp_password:
        raise EmailConfigurationError("Email delivery service is missing SMTP_PASSWORD.")

    try:
        port = int(port_raw)
    except ValueError as exc:
        raise EmailConfigurationError("Invalid SMTP_PORT configuration.") from exc

    msg = _build_verification_message(
        from_email=from_email,
        from_name=from_name,
        to_email=to_email,
        username=username,
        pin=pin,
        expires_minutes=expires_minutes,
    )

    try:
        await asyncio.to_thread(
            _send_smtp_sync,
            host=host,
            port=port,
            username=smtp_user,
            password=smtp_password,
            use_tls=use_tls,
            message=msg,
        )
    except Exception as exc:
        # Never log PINs, credentials, or passwords on failure.
        logger.warning("Failed to send verification email via SMTP (%s).", type(exc).__name__)
        raise EmailDeliveryError("Unable to deliver verification email at this time.") from exc
