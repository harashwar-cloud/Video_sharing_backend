"""Asynchronous HTTPS & SMTP email delivery service for Movbee verification PINs."""

from __future__ import annotations

import asyncio
import html
import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

import httpx

logger = logging.getLogger("Movbee.Email")


class EmailConfigurationError(RuntimeError):
    """Raised when required email delivery configuration is missing or invalid."""


class EmailDeliveryError(RuntimeError):
    """Raised when verification email transmission fails."""


def _is_truthy(val: str | None, *, default: bool = True) -> bool:
    if val is None or val.strip() == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _parse_timeout_seconds(raw: str | None, *, default: float = 8.0) -> float:
    try:
        parsed = float((raw or "").strip() or default)
    except ValueError:
        return default
    return max(3.0, min(parsed, 20.0))


def _render_verification_content(
    *,
    username: str,
    pin: str,
    expires_minutes: int,
) -> tuple[str, str, str]:
    subject = "Verify your Movbee email address"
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
        "<h2 style=\"margin-top: 0; color: #be123c;\">Verify your Movbee email</h2>"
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
    return subject, plain_body, html_body


def _build_verification_message(
    *,
    from_email: str,
    from_name: str,
    to_email: str,
    username: str,
    pin: str,
    expires_minutes: int,
) -> EmailMessage:
    subject, plain_body, html_body = _render_verification_content(
        username=username,
        pin=pin,
        expires_minutes=expires_minutes,
    )
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{from_name} <{from_email}>" if from_name else from_email
    msg["To"] = to_email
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
    use_ssl: bool = False,
    message: EmailMessage,
    timeout: float = 8.0,
) -> None:
    tls_context = ssl.create_default_context()
    if use_ssl or port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=tls_context) as server:
            server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(message)
        return

    with smtplib.SMTP(host, port, timeout=timeout) as server:
        server.ehlo()
        if use_tls:
            server.starttls(context=tls_context)
            server.ehlo()
        if username:
            server.login(username, password)
        server.send_message(message)


async def _send_via_https_provider(
    *,
    to_email: str,
    username: str,
    from_email: str,
    from_name: str,
    subject: str,
    plain_body: str,
    html_body: str,
) -> bool:
    """Attempt delivery via configured HTTPS API (port 443) so free hosts blocking SMTP work cleanly.

    Returns True if an HTTPS provider is configured and accepted the message, False if none configured.
    """
    resend_key = (os.getenv("RESEND_API_KEY") or "").strip()
    brevo_key = (os.getenv("BREVO_API_KEY") or "").strip()
    webhook_url = (os.getenv("EMAIL_WEBHOOK_URL") or "").strip()
    webhook_secret = (os.getenv("EMAIL_WEBHOOK_SECRET") or "").strip()

    sender_address = from_email or "onboarding@resend.dev"
    sender_formatted = f"{from_name} <{sender_address}>" if from_name else sender_address

    if resend_key:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    "https://api.resend.com/emails",
                    headers={
                        "Authorization": f"Bearer {resend_key}",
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
            if resp.status_code in {200, 201, 202}:
                return True
            logger.warning("Resend email API returned HTTP %s.", resp.status_code)
            raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.")
        except EmailDeliveryError:
            raise
        except Exception as exc:
            logger.warning("Resend HTTPS email request failed (%s).", type(exc).__name__)
            raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.") from exc

    if brevo_key:
        if not from_email:
            raise EmailConfigurationError("Email delivery service is missing SMTP_FROM_EMAIL for Brevo.")
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    "https://api.brevo.com/v3/smtp/email",
                    headers={
                        "api-key": brevo_key,
                        "Content-Type": "application/json",
                    },
                    json={
                        "sender": {"name": from_name or "Movbee Team", "email": from_email},
                        "to": [{"email": to_email, "name": username}],
                        "subject": subject,
                        "textContent": plain_body,
                        "htmlContent": html_body,
                    },
                )
            if resp.status_code in {200, 201, 202}:
                return True
            logger.warning("Brevo email API returned HTTP %s.", resp.status_code)
            raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.")
        except EmailDeliveryError:
            raise
        except Exception as exc:
            logger.warning("Brevo HTTPS email request failed (%s).", type(exc).__name__)
            raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.") from exc

    if webhook_url:
        headers = {"Content-Type": "application/json"}
        if webhook_secret:
            headers["Authorization"] = f"Bearer {webhook_secret}"
        try:
            async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
                resp = await client.post(
                    webhook_url,
                    headers=headers,
                    json={
                        "toEmail": to_email,
                        "username": username,
                        "fromEmail": from_email,
                        "fromName": from_name or "Movbee Team",
                        "subject": subject,
                        "text": plain_body,
                        "html": html_body,
                        "secret": webhook_secret or None,
                    },
                )
            final_url = str(getattr(resp, "url", "") or "").lower()
            if "accounts.google.com" in final_url:
                logger.warning("Email webhook redirected to Google sign-in; deploy Web App with access='Anyone'.")
                raise EmailConfigurationError(
                    "Email webhook requires public 'Anyone' access in Web App settings."
                )
            if 200 <= resp.status_code < 300:
                try:
                    body_json = resp.json()
                except Exception:
                    body_json = None
                if isinstance(body_json, dict) and (body_json.get("ok") is False or body_json.get("error")):
                    logger.warning("Email webhook rejected request cleanly.")
                    raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.")
                return True
            logger.warning("Email webhook returned HTTP %s.", resp.status_code)
            raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.")
        except (EmailConfigurationError, EmailDeliveryError):
            raise
        except Exception as exc:
            logger.warning("Email webhook delivery failed (%s).", type(exc).__name__)
            raise EmailDeliveryError("Unable to deliver verification email right now. Please try again.") from exc

    return False


async def send_verification_pin_email(
    *,
    to_email: str,
    username: str,
    pin: str,
    expires_minutes: int = 10,
) -> None:
    """Deliver a 6-digit verification PIN via HTTPS provider (if configured) or SMTP without blocking."""
    from_email = (os.getenv("SMTP_FROM_EMAIL") or os.getenv("SMTP_USERNAME") or "").strip()
    from_name = (os.getenv("SMTP_FROM_NAME") or "Movbee Team").strip()
    subject, plain_body, html_body = _render_verification_content(
        username=username,
        pin=pin,
        expires_minutes=expires_minutes,
    )

    if await _send_via_https_provider(
        to_email=to_email,
        username=username,
        from_email=from_email,
        from_name=from_name,
        subject=subject,
        plain_body=plain_body,
        html_body=html_body,
    ):
        return

    host = (os.getenv("SMTP_HOST") or "").strip()
    port_raw = (os.getenv("SMTP_PORT") or "587").strip()
    smtp_user = (os.getenv("SMTP_USERNAME") or "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD") or ""
    use_tls = _is_truthy(os.getenv("SMTP_USE_TLS"), default=True)
    use_ssl = _is_truthy(os.getenv("SMTP_USE_SSL"), default=False)
    smtp_timeout = _parse_timeout_seconds(os.getenv("SMTP_TIMEOUT_SECONDS"), default=8.0)

    if not host or not from_email:
        raise EmailConfigurationError(
            "Email delivery is not configured on the server. Try Continue with Google or configure an email provider."
        )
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
        await asyncio.wait_for(
            asyncio.to_thread(
                _send_smtp_sync,
                host=host,
                port=port,
                username=smtp_user,
                password=smtp_password,
                use_tls=use_tls,
                use_ssl=use_ssl,
                message=msg,
                timeout=smtp_timeout,
            ),
            timeout=smtp_timeout + 2.0,
        )
    except (TimeoutError, asyncio.TimeoutError, OSError) as exc:
        logger.warning(
            "Failed to send verification email via SMTP %s:%d (%s). On hosts that block outbound SMTP ports (e.g. Render Free Tier), configure RESEND_API_KEY, BREVO_API_KEY, or EMAIL_WEBHOOK_URL.",
            host,
            port,
            type(exc).__name__,
        )
        raise EmailDeliveryError(
            "Verification email service timed out. Try Continue with Google or configure an HTTPS email API."
        ) from exc
    except Exception as exc:
        # Never log PINs, credentials, or passwords on failure.
        logger.warning("Failed to send verification email via SMTP (%s).", type(exc).__name__)
        raise EmailDeliveryError("Unable to deliver verification email at this time.") from exc
