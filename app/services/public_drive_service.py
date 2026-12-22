"""Backend service for Movbee Public Google Drive Library indexing, probing, thumbnails, and Range streaming.

All Google Drive identifiers and upstream URLs remain strictly inside the backend.
Never logs API keys, Drive folder IDs, Drive file IDs, or upstream Drive URLs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html as html_lib
import logging
import os
import re
import time
import urllib.parse
from collections import deque
from typing import Any, AsyncIterator
from urllib.parse import urlparse

import httpx

from . import google_drive_service as gdrive

logger = logging.getLogger("movbee.public_library")

MAX_INDEX_DEPTH = 3
MAX_INDEX_FOLDERS = 25
MAX_INDEX_ITEMS = 500
MAX_PAGES_PER_FOLDER = 10
DEFAULT_STREAM_GRANT_TTL_SECONDS = 14400

VIDEO_EXTENSIONS = set(gdrive.SUPPORTED_VIDEO_EXTENSIONS)
IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "webp", "gif", "bmp", "avif", "heic", "heif"}
DOCUMENT_EXTENSIONS = {
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "txt",
    "csv",
    "rtf",
    "odt",
    "ods",
    "odp",
    "md",
}

_EXT_TO_MIME = {
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "webp": "image/webp",
    "gif": "image/gif",
    "bmp": "image/bmp",
    "avif": "image/avif",
    "heic": "image/heic",
    "heif": "image/heif",
    "pdf": "application/pdf",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xls": "application/vnd.ms-excel",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt": "application/vnd.ms-powerpoint",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "txt": "text/plain",
    "csv": "text/csv",
    "rtf": "application/rtf",
    "odt": "application/vnd.oasis.opendocument.text",
    "ods": "application/vnd.oasis.opendocument.spreadsheet",
    "odp": "application/vnd.oasis.opendocument.presentation",
    "md": "text/markdown",
    "zip": "application/zip",
    "rar": "application/vnd.rar",
    "7z": "application/x-7z-compressed",
    "mp3": "audio/mpeg",
    "wav": "audio/wav",
    "ogg": "audio/ogg",
    "flac": "audio/flac",
    "m4a": "audio/mp4",
    "json": "application/json",
    "srt": "application/x-subrip",
    "vtt": "text/vtt",
}


class PublicDriveError(Exception):
    status_code = 400


class PublicDriveValidationError(PublicDriveError):
    status_code = 400


class PublicDriveAccessError(PublicDriveError):
    status_code = 403


class PublicDriveNotFoundError(PublicDriveError):
    status_code = 404


class PublicDriveRateLimitError(PublicDriveError):
    status_code = 429


class PublicDriveUpstreamError(PublicDriveError):
    status_code = 502


def sanitize_public_drive_error_message(raw: str | Exception) -> str:
    """Strip any URLs, API keys, or Drive file/folder IDs from user-facing messages and logs."""
    msg = str(raw or "").strip()
    if not msg:
        return "Unable to access this public Google Drive collection."
    msg = re.sub(r"https?://\S+", "[external-link]", msg, flags=re.IGNORECASE)
    msg = re.sub(r"(?:drive|docs|googleapis|googleusercontent)\.com\S*", "[external-service]", msg, flags=re.IGNORECASE)
    msg = re.sub(r"key=[^&\s]+", "key=[redacted]", msg, flags=re.IGNORECASE)
    msg = re.sub(r"\b(?:1[0-9A-Za-z_-]{18,}|0[A-Za-z0-9_-]{18,})\b", "[redacted-id]", msg)
    return msg


def validate_public_drive_folder_url(folder_url: str) -> tuple[str, str | None]:
    """Validate strictly that input is an HTTPS/HTTP Google Drive folder URL (blocks SSRF & arbitrary URLs)."""
    raw = (folder_url or "").strip()
    if not raw:
        raise PublicDriveValidationError("Please paste a public Google Drive folder link.")
    if len(raw) > 1024:
        raise PublicDriveValidationError("Google Drive folder link is too long.")

    try:
        parsed = urlparse(raw)
    except Exception as exc:
        raise PublicDriveValidationError("Enter a valid Google Drive folder URL.") from exc

    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"} or host not in {"drive.google.com", "docs.google.com"}:
        raise PublicDriveValidationError(
            "Only standard Google Drive folder URLs are supported."
        )
    if "/file/" in (parsed.path or "").lower():
        raise PublicDriveValidationError(
            "Single-file links are not supported here. Submit a public Google Drive folder link."
        )

    try:
        return gdrive.parse_drive_folder_input(raw)
    except gdrive.DriveValidationError as exc:
        raise PublicDriveValidationError(sanitize_public_drive_error_message(exc)) from exc


def categorize_drive_item(
    *,
    file_id: str,
    name: str,
    mime_type: str | None = None,
    size: int = 0,
    folder_path: str = "",
    parent_folder_id: str | None = None,
    video_meta: dict[str, Any] | None = None,
    has_thumbnail: bool = False,
    can_download: bool = True,
) -> dict[str, Any] | None:
    """Categorize a non-folder Drive entry cleanly into video, image, document, or other."""
    clean_name = (name or "Untitled File").strip() or "Untitled File"
    norm_mime = (mime_type or "").split(";", 1)[0].strip().lower()
    ext = clean_name.rsplit(".", 1)[-1].lower() if "." in clean_name else ""

    if norm_mime == "application/vnd.google-apps.folder":
        return None
    if norm_mime == "application/vnd.google-apps.shortcut":
        return None

    # Google native Docs/Sheets/Slides (not directly streamable binary files, but index as documents)
    google_doc_formats = {
        "application/vnd.google-apps.document": "DOC",
        "application/vnd.google-apps.spreadsheet": "SHEET",
        "application/vnd.google-apps.presentation": "SLIDE",
        "application/vnd.google-apps.drawing": "DRAWING",
    }
    if norm_mime in google_doc_formats:
        return {
            "driveFileId": file_id,
            "driveParentFolderId": parent_folder_id,
            "folderPath": folder_path,
            "fileName": clean_name,
            "extension": ext,
            "formatLabel": google_doc_formats[norm_mime],
            "mimeType": norm_mime,
            "category": "document",
            "size": max(0, int(size or 0)),
            "playableInHtml5": False,
            "available": True,
            "hasThumbnail": bool(has_thumbnail),
        }

    # Check Video first
    video_info = gdrive.classify_drive_video_metadata(
        {
            "name": clean_name,
            "mimeType": norm_mime or gdrive._guess_video_mime_from_name(clean_name),
            "videoMediaMetadata": video_meta or {},
        }
    )
    if ext in VIDEO_EXTENSIONS or (
        norm_mime.startswith("video/")
        and ext not in IMAGE_EXTENSIONS
        and ext not in DOCUMENT_EXTENSIONS
        and ext not in gdrive.DISALLOWED_NON_VIDEO_EXTENSIONS
    ):
        resolved_mime = norm_mime if norm_mime.startswith("video/") else gdrive._guess_video_mime_from_name(clean_name)
        return {
            "driveFileId": file_id,
            "driveParentFolderId": parent_folder_id,
            "folderPath": folder_path,
            "fileName": clean_name,
            "extension": ext,
            "formatLabel": (ext or "VIDEO").upper(),
            "mimeType": resolved_mime,
            "category": "video",
            "size": max(0, int(size or 0)),
            "durationMillis": video_info.get("durationMillis"),
            "durationSeconds": video_info.get("durationSeconds"),
            "width": video_info.get("width"),
            "height": video_info.get("height"),
            "resolution": video_info.get("resolution"),
            "playableInHtml5": bool(video_info.get("playableInHtml5", ext in gdrive.HTML5_SAFE_EXTENSIONS)),
            "playbackRecommendation": video_info.get("playbackRecommendation"),
            "available": bool(can_download),
            "hasThumbnail": bool(has_thumbnail or True),
        }

    # Check Images (exclude svg from inline image proxy category for XSS defense-in-depth)
    if ext in IMAGE_EXTENSIONS or (norm_mime.startswith("image/") and ext != "svg" and "svg" not in norm_mime):
        resolved_mime = norm_mime if norm_mime.startswith("image/") else _EXT_TO_MIME.get(ext, "image/jpeg")
        return {
            "driveFileId": file_id,
            "driveParentFolderId": parent_folder_id,
            "folderPath": folder_path,
            "fileName": clean_name,
            "extension": ext,
            "formatLabel": (ext or "IMAGE").upper(),
            "mimeType": resolved_mime,
            "category": "image",
            "size": max(0, int(size or 0)),
            "playableInHtml5": False,
            "available": bool(can_download),
            "hasThumbnail": bool(has_thumbnail or True),
        }

    # Check Documents
    if ext in DOCUMENT_EXTENSIONS or norm_mime in {
        "application/pdf",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.ms-excel",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.ms-powerpoint",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "text/plain",
        "text/csv",
        "text/markdown",
        "application/rtf",
    }:
        resolved_mime = norm_mime or _EXT_TO_MIME.get(ext, "application/pdf")
        return {
            "driveFileId": file_id,
            "driveParentFolderId": parent_folder_id,
            "folderPath": folder_path,
            "fileName": clean_name,
            "extension": ext,
            "formatLabel": (ext or "DOC").upper(),
            "mimeType": resolved_mime,
            "category": "document",
            "size": max(0, int(size or 0)),
            "playableInHtml5": False,
            "available": bool(can_download),
            "hasThumbnail": bool(has_thumbnail),
        }

    # Remaining other files
    resolved_mime = norm_mime or _EXT_TO_MIME.get(ext, "application/octet-stream")
    return {
        "driveFileId": file_id,
        "driveParentFolderId": parent_folder_id,
        "folderPath": folder_path,
        "fileName": clean_name,
        "extension": ext,
        "formatLabel": (ext or "FILE").upper(),
        "mimeType": resolved_mime,
        "category": "other",
        "size": max(0, int(size or 0)),
        "playableInHtml5": False,
        "available": bool(can_download),
        "hasThumbnail": bool(has_thumbnail),
    }


def _parse_public_folder_all_entries(
    folder_id: str,
    html_text: str,
    *,
    folder_path: str = "",
) -> tuple[str | None, list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse ALL public folder items (subfolders + videos + images + documents + other) from public HTML."""
    folder_name: str | None = None
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    if title_m:
        cleaned = re.sub(
            r"\s*-\s*Google\s+Drive\s*$",
            "",
            html_lib.unescape(title_m.group(1)).strip(),
            flags=re.IGNORECASE,
        )
        if cleaned and "google drive" not in cleaned.lower():
            folder_name = cleaned

    folders: list[dict[str, Any]] = []
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = {folder_id}

    # Strategy 1: embeddedfolderview .flip-entry cards
    entry_blocks = re.split(r'(?=<div[^>]+class="[^"]*\bflip-entry\b(?!-)[^"]*")', html_text)
    for block in entry_blocks:
        id_m = re.search(r'id="entry-([A-Za-z0-9_-]{8,128})"', block)
        title_entry_m = re.search(r'class="flip-entry-title"[^>]*>(.*?)</div>', block, re.DOTALL)
        if not id_m or not title_entry_m:
            continue
        item_id = id_m.group(1)
        if item_id in seen_ids:
            continue
        item_name = html_lib.unescape(re.sub(r"<[^>]+>", "", title_entry_m.group(1))).strip()
        if not item_name:
            continue
        alt_m = re.search(r'alt="([^"]*)"', block)
        alt_text = (alt_m.group(1) if alt_m else "").lower()
        is_subfolder = "/folders/" in block or "folder" in alt_text
        seen_ids.add(item_id)
        if is_subfolder:
            folders.append({"folderId": item_id, "name": item_name})
            continue

        guessed_mime = ""
        if "pdf" in alt_text and "." not in item_name:
            guessed_mime = "application/pdf"
        elif "document" in alt_text and "." not in item_name:
            guessed_mime = "application/vnd.google-apps.document"
        elif "spreadsheet" in alt_text and "." not in item_name:
            guessed_mime = "application/vnd.google-apps.spreadsheet"
        elif "presentation" in alt_text and "." not in item_name:
            guessed_mime = "application/vnd.google-apps.presentation"
        elif "image" in alt_text and "." not in item_name:
            guessed_mime = "image/jpeg"
        elif "video" in alt_text and "." not in item_name:
            guessed_mime = "video/mp4"

        cat_item = categorize_drive_item(
            file_id=item_id,
            name=item_name,
            mime_type=guessed_mime,
            size=0,
            folder_path=folder_path,
            parent_folder_id=folder_id,
            has_thumbnail=bool(
                guessed_mime.startswith(("video/", "image/"))
                or item_name.rsplit(".", 1)[-1].lower() in (VIDEO_EXTENSIONS | IMAGE_EXTENSIONS)
            ),
        )
        if cat_item is not None:
            items.append(cat_item)

    # Strategy 2: fallback script extraction over /drive/folders/ HTML for any file extension
    if not folders and not items:
        all_exts = sorted(VIDEO_EXTENSIONS | IMAGE_EXTENSIONS | DOCUMENT_EXTENSIONS | {"zip", "mp3", "wav", "txt"})
        ext_pattern = "|".join(all_exts)
        drive_id_re = r'((?:1[0-9A-Za-z_-]|0[A-Za-z0-9_-])[a-zA-Z0-9_-]{18,53})'
        name_re = rf'"([^"<>]+\.(?:{ext_pattern}))"'
        seen_names: set[str] = set()

        for nm in re.finditer(name_re, html_text, re.IGNORECASE):
            raw_name = html_lib.unescape(nm.group(1).split("/")[-1]).strip()
            if not raw_name or raw_name in seen_names:
                continue
            window = html_text[nm.start() : min(len(html_text), nm.end() + 2000)]
            id_m = re.search(drive_id_re, window)
            if not id_m:
                continue
            fid = id_m.group(1)
            if fid in seen_ids:
                continue
            seen_ids.add(fid)
            seen_names.add(raw_name)
            cat_item = categorize_drive_item(
                file_id=fid,
                name=raw_name,
                mime_type="",
                size=0,
                folder_path=folder_path,
                parent_folder_id=folder_id,
                has_thumbnail=raw_name.rsplit(".", 1)[-1].lower() in (VIDEO_EXTENSIONS | IMAGE_EXTENSIONS),
            )
            if cat_item is not None:
                items.append(cat_item)

    return folder_name, folders, items


def _translate_drive_error(exc: Exception) -> PublicDriveError:
    if isinstance(exc, PublicDriveError):
        return exc
    if isinstance(exc, gdrive.DriveValidationError):
        return PublicDriveValidationError(sanitize_public_drive_error_message(exc))
    if isinstance(exc, (gdrive.DriveAuthorizationError, gdrive.DriveAccessDeniedError)):
        return PublicDriveAccessError(
            "This Google Drive folder or file is private or restricts public viewer access. Ensure sharing is set to 'Anyone with the link can view'."
        )
    if isinstance(exc, gdrive.DriveNotFoundError):
        return PublicDriveNotFoundError(
            "The Google Drive folder or file could not be found or is no longer shared publicly."
        )
    if isinstance(exc, gdrive.DriveRateLimitError):
        return PublicDriveRateLimitError(
            "Google Drive temporarily rate-limited public requests. Please wait a moment and try again."
        )
    return PublicDriveUpstreamError(sanitize_public_drive_error_message(exc))


async def index_public_drive_folder(
    *,
    folder_id: str,
    resource_key: str | None = None,
    api_key: str | None = None,
    max_depth: int = MAX_INDEX_DEPTH,
    max_folders: int = MAX_INDEX_FOLDERS,
    max_items: int = MAX_INDEX_ITEMS,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Recursively index a publicly accessible Google Drive folder (strictly without user OAuth tokens)."""
    clean_root_id = gdrive.parse_drive_folder_input(folder_id)[0]
    cfg_api_key = api_key if api_key is not None else gdrive.get_drive_oauth_config().api_key
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0, follow_redirects=True)

    try:
        items: list[dict[str, Any]] = []
        root_name: str | None = None
        visited_folders: set[str] = {clean_root_id}
        subfolder_count = 0
        truncated = False
        queue: deque[tuple[str, str, int]] = deque([(clean_root_id, "", 0)])

        while queue:
            cur_id, cur_path, cur_depth = queue.popleft()
            is_root = cur_depth == 0 and cur_id == clean_root_id

            if cfg_api_key:
                headers, base_params, anonymous = gdrive._build_drive_headers_and_params(
                    access_token=None,
                    api_key=cfg_api_key,
                    resource_key=resource_key if is_root else None,
                    folder_id=cur_id,
                )
                try:
                    if is_root:
                        folder_resp = await gdrive._drive_get_with_retry(
                            client,
                            f"{gdrive.GOOGLE_DRIVE_API_BASE}/files/{cur_id}",
                            headers=headers,
                            params={
                                **base_params,
                                "fields": "id,name,mimeType,driveId,shared",
                                "supportsAllDrives": "true",
                                "includeItemsFromAllDrives": "true",
                            },
                            context="folder",
                            anonymous=anonymous,
                        )
                        folder_meta = folder_resp.json()
                        if folder_meta.get("mimeType") != "application/vnd.google-apps.folder":
                            raise PublicDriveValidationError(
                                "The provided Google Drive link does not point to a folder."
                            )
                        root_name = folder_meta.get("name") or "Public Drive Collection"

                    page_token: str | None = None
                    pages = 0
                    while pages < MAX_PAGES_PER_FOLDER:
                        pages += 1
                        list_params: dict[str, Any] = {
                            **base_params,
                            "q": f"'{cur_id}' in parents and trashed = false",
                            "fields": (
                                "nextPageToken,"
                                "files(id,name,mimeType,size,modifiedTime,thumbnailLink,parents,"
                                "videoMediaMetadata(width,height,durationMillis),capabilities(canDownload))"
                            ),
                            "pageSize": 100,
                            "orderBy": "folder,name",
                            "supportsAllDrives": "true",
                            "includeItemsFromAllDrives": "true",
                        }
                        if page_token:
                            list_params["pageToken"] = page_token
                        files_resp = await gdrive._drive_get_with_retry(
                            client,
                            f"{gdrive.GOOGLE_DRIVE_API_BASE}/files",
                            headers=headers,
                            params=list_params,
                            context="folder",
                            anonymous=anonymous,
                        )
                        raw_payload = files_resp.json()
                        for raw_item in raw_payload.get("files") or []:
                            item_id = (raw_item.get("id") or "").strip()
                            item_name = raw_item.get("name") or "Untitled File"
                            if not item_id:
                                continue
                            if raw_item.get("mimeType") == "application/vnd.google-apps.folder":
                                subfolder_count += 1
                                if (
                                    item_id not in visited_folders
                                    and cur_depth < max_depth
                                    and len(visited_folders) < max_folders
                                ):
                                    visited_folders.add(item_id)
                                    sub_path = f"{cur_path}/{item_name}" if cur_path else item_name
                                    queue.append((item_id, sub_path, cur_depth + 1))
                                continue

                            cat_item = categorize_drive_item(
                                file_id=item_id,
                                name=item_name,
                                mime_type=raw_item.get("mimeType"),
                                size=int(raw_item.get("size") or 0),
                                folder_path=cur_path,
                                parent_folder_id=cur_id,
                                video_meta=raw_item.get("videoMediaMetadata") or {},
                                has_thumbnail=bool(raw_item.get("thumbnailLink")),
                                can_download=bool((raw_item.get("capabilities") or {}).get("canDownload", True)),
                            )
                            if cat_item is not None:
                                items.append(cat_item)
                                if len(items) >= max_items:
                                    truncated = True
                                    break
                        if truncated:
                            break
                        page_token = raw_payload.get("nextPageToken")
                        if not page_token:
                            break
                except Exception as exc:
                    if is_root:
                        raise _translate_drive_error(exc) from exc
                    # Inaccessible nested subfolder does not abort an otherwise accessible collection
                    continue
            else:
                rk_qs = f"&resourcekey={urllib.parse.quote(resource_key)}" if (is_root and resource_key) else ""
                rk_only = f"?resourcekey={urllib.parse.quote(resource_key)}" if (is_root and resource_key) else ""
                candidate_urls = [
                    f"https://drive.google.com/embeddedfolderview?id={cur_id}{rk_qs}",
                    f"https://drive.google.com/drive/folders/{cur_id}{rk_only}",
                ]
                parsed_name: str | None = None
                parsed_folders: list[dict[str, Any]] = []
                parsed_items: list[dict[str, Any]] = []
                last_err: Exception | None = None

                for target_url in candidate_urls:
                    try:
                        resp = await client.get(target_url, headers=gdrive._PUBLIC_WEB_HEADERS, follow_redirects=True)
                        if resp.status_code == 404:
                            last_err = gdrive.DriveNotFoundError("Public Google Drive folder not found or private.")
                            continue
                        gdrive._check_public_web_response(resp.status_code, str(resp.url), resp.text, context="folder")
                        p_name, p_folders, p_items = _parse_public_folder_all_entries(
                            cur_id, resp.text, folder_path=cur_path
                        )
                        if p_name and not parsed_name:
                            parsed_name = p_name
                        if p_folders or p_items:
                            parsed_folders = p_folders
                            parsed_items = p_items
                            last_err = None
                            break
                        # Accessible empty folder page
                        last_err = None
                    except (httpx.TimeoutException, httpx.TransportError) as exc:
                        last_err = gdrive.DriveUpstreamError("Network interruption while contacting Google Drive.")
                        if is_root:
                            raise _translate_drive_error(last_err) from exc
                    except Exception as exc:
                        last_err = exc
                        if is_root and isinstance(exc, (gdrive.DriveAccessDeniedError, gdrive.DriveRateLimitError)):
                            raise _translate_drive_error(exc) from exc

                if is_root and last_err is not None and not parsed_folders and not parsed_items and parsed_name is None:
                    raise _translate_drive_error(last_err)

                if is_root:
                    root_name = parsed_name or "Public Drive Collection"

                for sf in parsed_folders:
                    subfolder_count += 1
                    sf_id = sf["folderId"]
                    sf_name = sf["name"]
                    if sf_id not in visited_folders and cur_depth < max_depth and len(visited_folders) < max_folders:
                        visited_folders.add(sf_id)
                        sub_path = f"{cur_path}/{sf_name}" if cur_path else sf_name
                        queue.append((sf_id, sub_path, cur_depth + 1))

                for it in parsed_items:
                    items.append(it)
                    if len(items) >= max_items:
                        truncated = True
                        break

            if truncated:
                break

        counts = {
            "videos": sum(1 for i in items if i["category"] == "video"),
            "images": sum(1 for i in items if i["category"] == "image"),
            "documents": sum(1 for i in items if i["category"] == "document"),
            "other": sum(1 for i in items if i["category"] == "other"),
            "subfolders": subfolder_count,
        }
        return {
            "folderName": root_name or "Public Drive Collection",
            "items": items,
            "counts": counts,
            "truncated": truncated,
        }
    finally:
        if owns_client:
            await client.aclose()


def _resolve_public_stream_secret() -> bytes:
    configured = (
        os.getenv("PUBLIC_LIBRARY_STREAM_SECRET", "").strip()
        or os.getenv("JWT_SECRET", "").strip()
        or "movbee-dev-public-library-stream-secret"
    )
    return hashlib.sha256(f"movbee-public-library:{configured}".encode("utf-8")).digest()


def sign_public_stream_grant(*, item_id: str, user_id: str, ttl_seconds: int = DEFAULT_STREAM_GRANT_TTL_SECONDS) -> str:
    """Create an opaque signed token bound to (item_id, user_id) without any Drive identifiers."""
    exp = int(time.time()) + max(60, min(int(ttl_seconds), 86400))
    payload = f"pub|{item_id}|{user_id}|{exp}".encode("utf-8")
    sig = hmac.new(_resolve_public_stream_secret(), payload, hashlib.sha256).hexdigest()
    raw = f"{payload.decode('utf-8')}|{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def verify_public_stream_grant(token: str, *, item_id: str) -> str | None:
    """Verify opaque stream grant and return the bound user_id if valid and unexpired."""
    if not token or not item_id:
        return None
    try:
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        parts = decoded.split("|")
        if len(parts) != 5 or parts[0] != "pub":
            return None
        _, tok_item_id, user_id, exp_str, sig = parts
        if tok_item_id != item_id or not user_id:
            return None
        if int(exp_str) < int(time.time()):
            return None
        expected = hmac.new(
            _resolve_public_stream_secret(),
            f"pub|{tok_item_id}|{user_id}|{exp_str}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        return user_id
    except Exception:
        return None


async def probe_public_drive_item(
    *,
    drive_file_id: str,
    api_key: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Probe availability and technical metadata for a public Drive file without returning Drive IDs or URLs."""
    cfg_key = api_key if api_key is not None else gdrive.get_drive_oauth_config().api_key
    try:
        probed = await gdrive.probe_drive_file_playback(
            file_id=drive_file_id,
            user_rate_key="public-library-probe",
            access_token=None,
            api_key=cfg_key,
            http_client=http_client,
        )
    except Exception as exc:
        raise _translate_drive_error(exc) from exc

    return {
        "fileName": probed.get("fileName"),
        "mimeType": probed.get("mimeType"),
        "fileSize": int(probed.get("fileSize") or 0),
        "durationSeconds": float(probed.get("durationSeconds") or 0.0),
        "resolution": probed.get("resolution"),
        "playableInHtml5": bool(probed.get("playableInHtml5", True)),
        "supportsRange": bool(probed.get("supportsRange", False)),
    }


async def stream_public_drive_item(
    *,
    drive_file_id: str,
    range_header: str | None = None,
    api_key: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[int, dict[str, str], AsyncIterator[bytes]]:
    """Stream media chunk-by-chunk from Google Drive via Movbee without exposing Drive URLs."""
    cfg_key = api_key if api_key is not None else gdrive.get_drive_oauth_config().api_key
    try:
        return await gdrive.stream_drive_file_range(
            file_id=drive_file_id,
            access_token=None,
            api_key=cfg_key,
            range_header=range_header,
            http_client=http_client,
        )
    except Exception as exc:
        raise _translate_drive_error(exc) from exc


async def fetch_public_drive_item_thumbnail(
    *,
    drive_file_id: str,
    api_key: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[str, bytes]:
    """Fetch bounded thumbnail bytes safely without exposing upstream Drive URLs or file IDs."""
    cfg_key = api_key if api_key is not None else gdrive.get_drive_oauth_config().api_key
    try:
        return await gdrive.fetch_drive_thumbnail(
            file_id=drive_file_id,
            access_token=None,
            api_key=cfg_key,
            http_client=http_client,
        )
    except Exception as exc:
        raise _translate_drive_error(exc) from exc
