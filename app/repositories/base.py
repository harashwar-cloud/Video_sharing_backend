"""Shared ObjectId, UTC datetime, validation, and exception helpers for MongoDB repositories."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId


class RepositoryError(Exception):
    """Base error raised by MongoDB repository operations."""


class DuplicateResourceError(RepositoryError):
    """Raised when a MongoDB unique index rejects a duplicate key."""


class InvalidIdentifierError(RepositoryError, ValueError):
    """Raised when a string cannot be parsed as a valid BSON ObjectId."""


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def ensure_utc_datetime(value: datetime | str | None) -> datetime | None:
    """Normalize a datetime or ISO-8601 string into a timezone-aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise TypeError(f"Expected datetime or ISO string, got {type(value).__name__}")

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_iso_utc(value: datetime | str | None) -> str | None:
    """Convert BSON datetime (or ISO string) to an ISO-8601 UTC string for API JSON."""
    if value is None:
        return None
    dt = ensure_utc_datetime(value)
    return dt.isoformat() if dt is not None else None


def parse_object_id(value: str | ObjectId) -> ObjectId:
    """Parse a 24-char hex string or ObjectId into a BSON ObjectId."""
    if isinstance(value, ObjectId):
        return value
    if not isinstance(value, str) or not ObjectId.is_valid(value):
        raise InvalidIdentifierError("Invalid ObjectId identifier.")
    try:
        return ObjectId(value)
    except InvalidId as exc:
        raise InvalidIdentifierError("Invalid ObjectId identifier.") from exc


def try_parse_object_id(value: str | ObjectId | None) -> ObjectId | None:
    """Attempt to convert a value to ObjectId, returning None if invalid or None."""
    if value is None:
        return None
    if isinstance(value, ObjectId):
        return value
    if isinstance(value, str) and ObjectId.is_valid(value):
        return ObjectId(value)
    return None


def parse_optional_object_id(value: str | ObjectId | None, field_name: str = "identifier") -> ObjectId | None:
    """Return None when omitted, ObjectId when valid, or raise InvalidIdentifierError."""
    if value is None:
        return None
    if isinstance(value, ObjectId):
        return value
    if isinstance(value, str) and ObjectId.is_valid(value):
        return ObjectId(value)
    raise InvalidIdentifierError(f"Invalid ObjectId for '{field_name}'.")


def resolve_id_or_legacy_filter(ref: str | int | ObjectId | None) -> dict[str, Any] | None:
    """Build a strict query filter for either ObjectId (_id) or numeric legacyId."""
    if ref is None or isinstance(ref, bool):
        return None
    if isinstance(ref, ObjectId):
        return {"_id": ref}
    if isinstance(ref, int):
        return {"legacyId": ref} if ref >= 0 else None
    if isinstance(ref, str):
        if ObjectId.is_valid(ref):
            return {"_id": ObjectId(ref)}
        if ref.isascii() and ref.isdigit():
            return {"legacyId": int(ref)}
    return None


def serialize_id(value: Any) -> str | None:
    """Serialize a BSON ObjectId (or fallback value) into a string for JSON responses."""
    if value is None:
        return None
    return str(value)
