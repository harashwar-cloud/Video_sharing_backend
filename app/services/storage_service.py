"""Optional Google Cloud Storage backend for persistent uploaded media."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import posixpath
import threading
import time
from datetime import timedelta
from typing import Any, Iterator

import google.auth
from google.auth.transport import requests as google_auth_requests

try:
    from google.api_core.exceptions import NotFound as GcsNotFound
    from google.cloud import storage as gcs_storage
except ImportError:  # pragma: no cover - optional at import time until installed
    GcsNotFound = Exception  # type: ignore[misc,assignment]
    gcs_storage = None  # type: ignore[assignment]

logger = logging.getLogger("movbee.storage")

_GCS_CLIENT_LOCK = threading.Lock()
_GCS_CLIENT: Any = None


class StorageConfigurationError(RuntimeError):
    """Raised when Google Cloud Storage is requested without valid configuration."""


class StorageObjectNotFoundError(FileNotFoundError):
    """Raised when the referenced object does not exist in GCS."""


class StorageUpstreamError(RuntimeError):
    """Raised when a GCS operation fails unexpectedly."""


def get_gcs_bucket() -> str:
    return os.getenv("GCS_BUCKET", "").strip()


def is_gcs_enabled() -> bool:
    return bool(get_gcs_bucket())


def get_gcs_upload_prefix() -> str:
    raw = os.getenv("GCS_UPLOAD_PREFIX", "videos").strip().strip("/")
    if not raw or ".." in raw.split("/"):
        return "videos"
    return raw


def get_gcs_signed_url_expiration_seconds() -> int:
    raw = os.getenv("GCS_SIGNED_URL_EXPIRATION_SECONDS", "900").strip()
    try:
        val = int(raw)
    except ValueError:
        val = 900
    return max(60, min(3600, val))


def get_storage_health_summary() -> dict[str, Any]:
    return {
        "provider": "gcs" if is_gcs_enabled() else "local",
        "gcsConfigured": is_gcs_enabled(),
        "signedUploadSupported": is_gcs_enabled(),
    }


def build_gcs_object_key(filename: str) -> str:
    clean_name = os.path.basename((filename or "").strip())
    if not clean_name or clean_name in {".", ".."} or "\x00" in clean_name:
        raise ValueError("Invalid object filename.")
    prefix = get_gcs_upload_prefix()
    return posixpath.join(prefix, clean_name) if prefix else clean_name


def _get_gcs_client():
    global _GCS_CLIENT
    if gcs_storage is None:
        raise StorageConfigurationError("google-cloud-storage package is not installed.")
    with _GCS_CLIENT_LOCK:
        if _GCS_CLIENT is None:
            _GCS_CLIENT = gcs_storage.Client()
        return _GCS_CLIENT


def _reset_gcs_client_cache() -> None:
    global _GCS_CLIENT
    with _GCS_CLIENT_LOCK:
        _GCS_CLIENT = None


def _generate_signed_put_url_sync(
    *,
    bucket_name: str,
    object_key: str,
    content_type: str,
    expiration_seconds: int,
) -> str:
    client = _get_gcs_client()
    bucket = client.bucket(bucket_name)
    blob = bucket.blob(object_key)
    expiration = timedelta(seconds=expiration_seconds)

    creds = getattr(client, "_credentials", None)
    if creds is not None and getattr(creds, "signer", None) is not None:
        return blob.generate_signed_url(
            version="v4",
            expiration=expiration,
            method="PUT",
            content_type=content_type,
        )

    # On Cloud Run, Application Default Credentials use GCE/Metadata IAM signBlob
    if creds is None:
        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/devstorage.read_write"])
    auth_req = google_auth_requests.Request()
    creds.refresh(auth_req)
    sa_email = os.getenv("GCS_SERVICE_ACCOUNT_EMAIL", "").strip() or getattr(creds, "service_account_email", None)
    if not sa_email or not getattr(creds, "token", None):
        raise StorageConfigurationError(
            "Unable to sign Google Cloud Storage URL: configure service account credentials or GCS_SERVICE_ACCOUNT_EMAIL."
        )
    return blob.generate_signed_url(
        version="v4",
        expiration=expiration,
        method="PUT",
        content_type=content_type,
        service_account_email=sa_email,
        access_token=creds.token,
    )


async def generate_gcs_signed_upload_url(
    *,
    object_key: str,
    content_type: str,
    bucket_name: str | None = None,
    expiration_seconds: int | None = None,
) -> str:
    target_bucket = (bucket_name or get_gcs_bucket()).strip()
    if not target_bucket:
        raise StorageConfigurationError("GCS_BUCKET is not configured.")
    exp = expiration_seconds if expiration_seconds is not None else get_gcs_signed_url_expiration_seconds()
    return await asyncio.to_thread(
        _generate_signed_put_url_sync,
        bucket_name=target_bucket,
        object_key=object_key,
        content_type=content_type,
        expiration_seconds=exp,
    )


def _upload_local_file_sync(
    *,
    bucket_name: str,
    object_key: str,
    local_file_path: str,
    content_type: str,
) -> int:
    client = _get_gcs_client()
    blob = client.bucket(bucket_name).blob(object_key)
    blob.upload_from_filename(local_file_path, content_type=content_type, timeout=300)
    blob.reload()
    return int(blob.size or os.path.getsize(local_file_path))


async def upload_local_file_to_gcs(
    *,
    local_file_path: str,
    object_key: str,
    content_type: str,
    bucket_name: str | None = None,
) -> int:
    target_bucket = (bucket_name or get_gcs_bucket()).strip()
    if not target_bucket:
        raise StorageConfigurationError("GCS_BUCKET is not configured.")
    return await asyncio.to_thread(
        _upload_local_file_sync,
        bucket_name=target_bucket,
        object_key=object_key,
        local_file_path=local_file_path,
        content_type=content_type,
    )


def _inspect_gcs_object_sync(*, bucket_name: str, object_key: str) -> dict[str, Any]:
    client = _get_gcs_client()
    blob = client.bucket(bucket_name).blob(object_key)
    try:
        blob.reload()
    except GcsNotFound as exc:
        raise StorageObjectNotFoundError(f"GCS object '{object_key}' not found.") from exc
    if not blob.exists():
        raise StorageObjectNotFoundError(f"GCS object '{object_key}' not found.")
    size = int(blob.size or 0)
    header_bytes = b""
    if size > 0:
        end_byte = min(1023, size - 1)
        header_bytes = blob.download_as_bytes(start=0, end=end_byte)
    return {
        "size": size,
        "contentType": blob.content_type or "application/octet-stream",
        "headerBytes": header_bytes,
        "etag": blob.etag,
        "md5Hash": blob.md5_hash,
    }


async def inspect_gcs_object(*, object_key: str, bucket_name: str | None = None) -> dict[str, Any]:
    target_bucket = (bucket_name or get_gcs_bucket()).strip()
    if not target_bucket:
        raise StorageConfigurationError("GCS_BUCKET is not configured.")
    return await asyncio.to_thread(
        _inspect_gcs_object_sync,
        bucket_name=target_bucket,
        object_key=object_key,
    )


def _get_gcs_metadata_sync(*, bucket_name: str, object_key: str) -> dict[str, Any]:
    client = _get_gcs_client()
    blob = client.bucket(bucket_name).blob(object_key)
    try:
        blob.reload()
    except GcsNotFound as exc:
        raise StorageObjectNotFoundError(f"GCS object '{object_key}' not found.") from exc
    return {
        "size": int(blob.size or 0),
        "contentType": blob.content_type or "application/octet-stream",
    }


async def get_gcs_blob_metadata(*, object_key: str, bucket_name: str | None = None) -> dict[str, Any]:
    target_bucket = (bucket_name or get_gcs_bucket()).strip()
    if not target_bucket:
        raise StorageConfigurationError("GCS_BUCKET is not configured.")
    return await asyncio.to_thread(
        _get_gcs_metadata_sync,
        bucket_name=target_bucket,
        object_key=object_key,
    )


def _delete_gcs_object_sync(*, bucket_name: str, object_key: str) -> bool:
    client = _get_gcs_client()
    blob = client.bucket(bucket_name).blob(object_key)
    try:
        blob.delete()
        return True
    except GcsNotFound:
        return False


async def delete_gcs_object(*, object_key: str, bucket_name: str | None = None) -> bool:
    target_bucket = (bucket_name or get_gcs_bucket()).strip()
    if not target_bucket:
        return False
    return await asyncio.to_thread(
        _delete_gcs_object_sync,
        bucket_name=target_bucket,
        object_key=object_key,
    )


def iter_gcs_range_chunks(
    *,
    object_key: str,
    bucket_name: str | None = None,
    start: int = 0,
    end: int | None = None,
    chunk_size: int = 65536,
) -> Iterator[bytes]:
    """Stream exact byte ranges from Google Cloud Storage without buffering the entire file."""
    target_bucket = (bucket_name or get_gcs_bucket()).strip()
    if not target_bucket:
        raise StorageConfigurationError("GCS_BUCKET is not configured.")
    client = _get_gcs_client()
    blob = client.bucket(target_bucket).blob(object_key)
    remaining = (end - start + 1) if end is not None else None
    try:
        with blob.open("rb") as stream:
            if start > 0:
                stream.seek(start)
            while True:
                to_read = chunk_size if remaining is None else min(chunk_size, remaining)
                if to_read <= 0:
                    break
                chunk = stream.read(to_read)
                if not chunk:
                    break
                yield chunk
                if remaining is not None:
                    remaining -= len(chunk)
    except GcsNotFound as exc:
        raise StorageObjectNotFoundError(f"GCS object '{object_key}' not found.") from exc


def sign_gcs_upload_token(payload: dict[str, Any], secret_key: bytes) -> str:
    """Create a short-lived HMAC-SHA256 upload reservation token bound to uploader and objectKey."""
    import base64

    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_body = base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")
    sig = hmac.new(secret_key, b64_body.encode("ascii"), hashlib.sha256).digest()
    b64_sig = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{b64_body}.{b64_sig}"


def verify_gcs_upload_token(token: str, secret_key: bytes) -> dict[str, Any]:
    import base64

    parts = (token or "").strip().split(".")
    if len(parts) != 2:
        raise ValueError("Invalid upload reservation token.")
    b64_body, b64_sig = parts
    expected = hmac.new(secret_key, b64_body.encode("ascii"), hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(b64_sig, expected_b64):
        raise ValueError("Invalid upload reservation signature.")
    pad = "=" * (4 - (len(b64_body) % 4))
    claims = json.loads(base64.urlsafe_b64decode(b64_body + pad).decode("utf-8"))
    if int(claims.get("exp") or 0) < int(time.time()):
        raise ValueError("Upload reservation token has expired.")
    return claims
