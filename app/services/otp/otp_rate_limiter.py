"""Backend OTP rate-limiting independent of OTP expiry TTL cleanup."""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict, deque
from typing import Any

from app.repositories.base import utc_now
from app.repositories.otp_repository import OtpRepository
from .otp_validator import OtpSettings


class OtpRateLimitException(Exception):
    """Base structured rate-limit exception for OTP send/resend/verify operations."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "OTP_RATE_LIMIT",
        retry_after_seconds: int = 60,
        status_code: int = 429,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        self.status_code = int(status_code)


class OtpCooldownError(OtpRateLimitException):
    """Raised when resend cooldown has not yet elapsed."""

    def __init__(self, message: str, *, retry_after_seconds: int = 60) -> None:
        super().__init__(
            message,
            code="OTP_COOLDOWN",
            retry_after_seconds=retry_after_seconds,
            status_code=429,
        )


class _InMemoryWindowLimiter:
    """Bounded in-memory flood guard supplementing durable MongoDB rate-limit checks."""

    def __init__(self, *, max_attempts: int, window_seconds: int, max_keys: int = 4096) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.window_seconds = max(1, int(window_seconds))
        self.max_keys = max(100, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def check(self, key: str) -> int:
        if not key:
            return 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                return 0
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._buckets.pop(key, None)
                return 0
            self._buckets.move_to_end(key)
            if len(dq) >= self.max_attempts:
                return max(1, int(math.ceil(dq[0] + self.window_seconds - now)))
            return 0

    def record(self, key: str) -> int:
        if not key:
            return 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                while len(self._buckets) >= self.max_keys:
                    self._buckets.popitem(last=False)
                dq = deque()
                self._buckets[key] = dq
            else:
                self._buckets.move_to_end(key)
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.max_attempts:
                return max(1, int(math.ceil(dq[0] + self.window_seconds - now)))
            return 0

    def reset(self, key: str) -> None:
        if not key:
            return
        with self._lock:
            self._buckets.pop(key, None)


_VERIFY_EMAIL_FLOOD = _InMemoryWindowLimiter(max_attempts=10, window_seconds=600)
_VERIFY_IP_FLOOD = _InMemoryWindowLimiter(max_attempts=60, window_seconds=600)


def reset_otp_verify_limiters() -> None:
    _VERIFY_EMAIL_FLOOD._buckets.clear()
    _VERIFY_IP_FLOOD._buckets.clear()


class OtpRateLimiter:
    """Enforces resend cooldown, hourly send quotas, IP flood limits, and verify attempt throttling."""

    def __init__(self, repo: OtpRepository, settings: OtpSettings) -> None:
        self.repo = repo
        self.settings = settings

    async def check_send_allowed(
        self,
        *,
        email: str,
        purpose: str,
        client_ip: str | None = None,
        user_id: Any = None,
        enforce_cooldown: bool = True,
    ) -> None:
        """Enforce cooldown and hourly quotas from durable otp_records history.

        When user_id is provided, counts dispatches across both destination email and
        pending account userId so repeated email changes cannot reset cooldowns or
        bypass the hourly quota. Failed deliveries ('deliveryStatus == failed') are
        excluded from per-account/email quota while still bounded by IP burst caps.
        """
        now = utc_now()
        window_seconds = self.settings.rate_limit_window_seconds
        sent_count, latest_dt = await self.repo.count_and_latest_for_actor(
            email=email,
            purpose=purpose,
            window_seconds=window_seconds,
            user_id=user_id,
            include_failed=False,
        )

        if enforce_cooldown and latest_dt is not None:
            elapsed = (now - latest_dt).total_seconds()
            if elapsed < self.settings.resend_cooldown_seconds:
                remaining = max(1, int(self.settings.resend_cooldown_seconds - elapsed + 0.999))
                raise OtpCooldownError(
                    f"Please wait {remaining} seconds before requesting another verification code.",
                    retry_after_seconds=remaining,
                )

        if sent_count >= self.settings.max_resends_per_hour:
            raise OtpRateLimitException(
                "Maximum hourly verification code limit reached for this email. Please try again later.",
                code="OTP_RATE_LIMIT",
                retry_after_seconds=300,
            )

        clean_ip = (client_ip or "").strip()
        if clean_ip:
            ip_sent = await self.repo.count_recent_for_ip(
                client_ip=clean_ip,
                window_seconds=window_seconds,
                limit_cap=self.settings.ip_rate_limit_max,
                include_failed=False,
            )
            if ip_sent >= self.settings.ip_rate_limit_max:
                raise OtpRateLimitException(
                    "Too many verification requests from this network. Please try again later.",
                    code="OTP_IP_RATE_LIMIT",
                    retry_after_seconds=300,
                )

            ip_total_cap = max(self.settings.ip_rate_limit_max * 3, 30)
            ip_total = await self.repo.count_recent_for_ip(
                client_ip=clean_ip,
                window_seconds=window_seconds,
                limit_cap=ip_total_cap,
                include_failed=True,
            )
            if ip_total >= ip_total_cap:
                raise OtpRateLimitException(
                    "Too many verification attempts from this network. Please try again later.",
                    code="OTP_IP_RATE_LIMIT",
                    retry_after_seconds=300,
                )

    def check_verify_allowed(self, *, email: str, client_ip: str | None = None) -> None:
        clean_ip = (client_ip or "").strip()
        rate_key = f"{clean_ip}:{email}"
        retry_after = max(_VERIFY_EMAIL_FLOOD.check(rate_key), _VERIFY_IP_FLOOD.check(clean_ip))
        if retry_after > 0:
            raise OtpRateLimitException(
                "Too many verification attempts. Please wait and try again.",
                code="OTP_VERIFY_RATE_LIMIT",
                retry_after_seconds=retry_after,
            )

    def record_verify_failure(self, *, email: str, client_ip: str | None = None) -> None:
        clean_ip = (client_ip or "").strip()
        rate_key = f"{clean_ip}:{email}"
        _VERIFY_EMAIL_FLOOD.record(rate_key)
        _VERIFY_IP_FLOOD.record(clean_ip)

    def reset_verify_failures(self, *, email: str, client_ip: str | None = None) -> None:
        clean_ip = (client_ip or "").strip()
        rate_key = f"{clean_ip}:{email}"
        _VERIFY_EMAIL_FLOOD.reset(rate_key)
