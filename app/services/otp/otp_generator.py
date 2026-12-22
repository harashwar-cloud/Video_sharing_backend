"""Cryptographically secure numeric OTP and salt generators."""

from __future__ import annotations

import secrets


def generate_otp(length: int = 6) -> str:
    """Generate a cryptographically secure numeric OTP preserving leading zeroes."""
    if length < 4 or length > 12:
        raise ValueError("OTP length must be between 4 and 12 digits.")
    upper_bound = 10 ** int(length)
    return f"{secrets.randbelow(upper_bound):0{int(length)}d}"


def generate_otp_salt(num_bytes: int = 16) -> str:
    """Generate a cryptographically random hex salt for per-OTP HMAC hashing."""
    return secrets.token_hex(max(8, int(num_bytes)))
