"""FastAPI router and rate-limited endpoints for Movbee Public Google Drive Library."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import Any, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel

from app.services.playback_metrics import playback_metrics

from app.repositories import (
    DuplicateResourceError,
    PublicDriveCollectionRepository,
    PublicDriveItemRepository,
    PublicDriveReportRepository,
)
from app.services.google_drive_service import (
    DriveValidationError,
    parse_and_validate_http_range,
)
from app.services.public_drive_service import (
    PublicDriveAccessError,
    PublicDriveError,
    PublicDriveNotFoundError,
    fetch_public_drive_item_thumbnail,
    index_public_drive_folder,
    probe_public_drive_item,
    sanitize_public_drive_error_message,
    sign_public_stream_grant,
    stream_public_drive_item,
    validate_public_drive_folder_url,
    verify_public_stream_grant,
)


class CreatePublicCollectionRequest(BaseModel):
    folderUrl: str
    name: Optional[str] = None


class RenamePublicCollectionRequest(BaseModel):
    name: str


class ReportPublicCollectionRequest(BaseModel):
    reason: str
    details: Optional[str] = None


class ResolvePublicReportRequest(BaseModel):
    status: str = "RESOLVED"
    removeCollection: bool = False


def _pick_cover_item_id(saved_items: list[dict[str, Any]]) -> Any:
    """Choose an opaque item _id with thumbnail preference (video first, then image)."""
    for doc in saved_items:
        if doc.get("category") == "video" and doc.get("hasThumbnail"):
            return doc.get("_id")
    for doc in saved_items:
        if doc.get("category") == "image" and doc.get("hasThumbnail"):
            return doc.get("_id")
    return None


def _require_mongo(get_mongo_db_fn: Callable[[], Any]):
    mongo_db = get_mongo_db_fn()
    if mongo_db is None:
        raise HTTPException(status_code=503, detail="Database is unavailable.")
    return mongo_db


def _can_manage_collection(collection_doc: dict[str, Any], user: dict[str, Any]) -> bool:
    is_owner = str(collection_doc.get("ownerUserId") or "") == str(user.get("mongoId") or "")
    is_team = bool(user.get("role") == "ROLE_ADMIN" and user.get("isTeamMember"))
    return is_owner or is_team


def _translate_error(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, PublicDriveError):
        return HTTPException(status_code=exc.status_code, detail=sanitize_public_drive_error_message(exc))
    if isinstance(exc, DuplicateResourceError):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=sanitize_public_drive_error_message(exc))
    return HTTPException(status_code=502, detail="Unable to complete request for public Drive collection.")


def build_public_library_router(
    *,
    get_mongo_db_fn: Callable[[], Any],
    get_current_user: Callable[..., Awaitable[dict[str, Any]]],
    require_team_member: Callable[..., Awaitable[dict[str, Any]]],
    verify_jwt_fn: Callable[[str], str],
    get_user_by_username_fn: Callable[[Any, str], Awaitable[dict[str, Any] | None]],
    write_rate_limiter: Any,
    read_rate_limiter: Any,
    extract_client_ip_fn: Callable[[Request], str],
) -> APIRouter:
    router = APIRouter(tags=["Public Drive Library"])
    # Short-TTL cache keyed by (id(mongo_db), item_id) -> (driveFileId, totalSize, mimeType, collectionId, expiresMono)
    _stream_item_cache: dict[tuple[int, str], tuple[str, int, str, str, float]] = {}

    def _evict_item_cache(item_id: str | None = None, *, collection_id: str | None = None) -> None:
        if item_id:
            for k in [k for k in _stream_item_cache if k[1] == item_id]:
                _stream_item_cache.pop(k, None)
        if collection_id:
            for k, v in list(_stream_item_cache.items()):
                if v[3] == collection_id:
                    _stream_item_cache.pop(k, None)

    def _check_write_limit(request: Request, user: dict[str, Any]) -> None:
        if write_rate_limiter is None:
            return
        ip = extract_client_ip_fn(request)
        key = f"pub_write:{user['mongoId']}:{ip}"
        retry = write_rate_limiter.check(key)
        if retry > 0:
            raise HTTPException(
                status_code=429,
                detail="Too many public library requests. Please wait a moment and try again.",
                headers={"Retry-After": str(retry)},
            )
        write_rate_limiter.record_failure(key)

    def _check_read_limit(request: Request, subject: str) -> None:
        if read_rate_limiter is None:
            return
        ip = extract_client_ip_fn(request)
        key = f"pub_read:{subject}:{ip}"
        retry = read_rate_limiter.check(key)
        if retry > 0:
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Please wait a moment and try again.",
                headers={"Retry-After": str(retry)},
            )
        read_rate_limiter.record_failure(key)

    async def _authorize_media_access(
        *,
        item_id: str,
        pb: Optional[str],
        authorization: Optional[str],
        mongo_db: Any,
    ) -> str:
        """Accept either Bearer JWT or signed ?pb= stream grant bound to item_id."""
        if pb:
            uid = verify_public_stream_grant(pb, item_id=item_id)
            if uid:
                return uid
        if authorization and authorization.startswith("Bearer "):
            token = authorization[len("Bearer ") :]
            try:
                username = verify_jwt_fn(token)
            except HTTPException:
                username = ""
            if username:
                udoc = await get_user_by_username_fn(mongo_db, username)
                if udoc and bool(udoc.get("active", True)):
                    return str(udoc["_id"])
        raise HTTPException(status_code=401, detail="Authentication required to access media.")

    @router.get("/api/public-library/collections")
    async def list_public_collections(
        request: Request,
        search: Optional[str] = Query(default=None, max_length=120),
        mineOnly: bool = Query(default=False),
        page: int = Query(default=1, ge=1, le=500),
        pageSize: int = Query(default=24, ge=1, le=60),
        user: dict = Depends(get_current_user),
    ):
        _check_read_limit(request, str(user["mongoId"]))
        mongo_db = _require_mongo(get_mongo_db_fn)
        col_repo = PublicDriveCollectionRepository(mongo_db)
        skip = (page - 1) * pageSize
        docs, total = await col_repo.list_collections(
            search=search,
            owner_user_id=user["mongoId"] if mineOnly else None,
            limit=pageSize,
            skip=skip,
        )
        return {
            "collections": [
                col_repo.serialize_collection(doc, viewer_user_id=user["mongoId"])
                for doc in docs
            ],
            "total": total,
            "page": page,
            "pageSize": pageSize,
            "hasMore": (skip + len(docs)) < total,
        }

    @router.post("/api/public-library/collections", status_code=201)
    async def create_public_collection(
        req: CreatePublicCollectionRequest,
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        _check_write_limit(request, user)
        mongo_db = _require_mongo(get_mongo_db_fn)
        col_repo = PublicDriveCollectionRepository(mongo_db)
        item_repo = PublicDriveItemRepository(mongo_db)

        try:
            folder_id, resource_key = validate_public_drive_folder_url(req.folderUrl)
        except Exception as exc:
            raise _translate_error(exc) from exc

        existing = await col_repo.get_by_folder_id(folder_id)
        if existing is not None:
            raise HTTPException(
                status_code=409,
                detail="This Google Drive folder has already been added to the Public Drive Library.",
            )

        try:
            indexed = await index_public_drive_folder(
                folder_id=folder_id,
                resource_key=resource_key,
            )
        except Exception as exc:
            raise _translate_error(exc) from exc

        custom_name = (req.name or "").strip()[:120]
        display_name = custom_name or indexed.get("folderName") or "Public Drive Collection"
        if len(display_name) < 2:
            display_name = "Public Drive Collection"

        try:
            col_doc = await col_repo.create_collection(
                owner_user_id=user["mongoId"],
                owner_username=user["username"],
                owner_display_name=user.get("fullName") or user["username"],
                display_name=display_name,
                normalized_folder_id=folder_id,
                resource_key=resource_key,
                status="PUBLIC",
                status_message=(
                    "Collection indexed up to safe item limit."
                    if indexed.get("truncated")
                    else None
                ),
                counts=indexed.get("counts"),
            )
        except DuplicateResourceError as exc:
            raise HTTPException(
                status_code=409,
                detail="This Google Drive folder has already been added to the Public Drive Library.",
            ) from exc

        saved_items = await item_repo.sync_collection_items(
            col_doc["_id"], indexed.get("items") or []
        )
        _evict_item_cache(collection_id=str(col_doc["_id"]))
        cover_id = _pick_cover_item_id(saved_items)
        if cover_id is not None:
            col_doc = (
                await col_repo.update_sync_result(
                    col_doc["_id"],
                    counts=indexed.get("counts"),
                    cover_item_id=cover_id,
                    status="PUBLIC",
                    status_message=col_doc.get("statusMessage"),
                )
                or col_doc
            )

        return {
            "collection": col_repo.serialize_collection(col_doc, viewer_user_id=user["mongoId"]),
            "truncated": bool(indexed.get("truncated", False)),
        }

    @router.get("/api/public-library/collections/{collection_id}")
    async def get_public_collection_details(
        collection_id: str,
        request: Request,
        category: Optional[str] = Query(default="all"),
        search: Optional[str] = Query(default=None, max_length=120),
        page: int = Query(default=1, ge=1, le=500),
        pageSize: int = Query(default=100, ge=1, le=250),
        user: dict = Depends(get_current_user),
    ):
        _check_read_limit(request, str(user["mongoId"]))
        mongo_db = _require_mongo(get_mongo_db_fn)
        col_repo = PublicDriveCollectionRepository(mongo_db)
        item_repo = PublicDriveItemRepository(mongo_db)

        col_doc = await col_repo.get_by_id(collection_id)
        if not col_doc:
            raise HTTPException(status_code=404, detail="Public collection not found.")

        skip = (page - 1) * pageSize
        item_docs, total = await item_repo.list_by_collection(
            collection_id,
            category=category,
            search=search,
            limit=pageSize,
            skip=skip,
        )
        serialized_items = []
        for idoc in item_docs:
            grant = (
                sign_public_stream_grant(
                    item_id=str(idoc["_id"]),
                    user_id=str(user["mongoId"]),
                )
                if idoc.get("category") == "video" and idoc.get("available", True)
                else None
            )
            serialized_items.append(item_repo.serialize_item(idoc, stream_grant=grant))

        return {
            "collection": col_repo.serialize_collection(col_doc, viewer_user_id=user["mongoId"]),
            "items": serialized_items,
            "total": total,
            "page": page,
            "pageSize": pageSize,
            "hasMore": (skip + len(item_docs)) < total,
        }

    @router.post("/api/public-library/collections/{collection_id}/sync")
    async def sync_public_collection(
        collection_id: str,
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        _check_write_limit(request, user)
        mongo_db = _require_mongo(get_mongo_db_fn)
        col_repo = PublicDriveCollectionRepository(mongo_db)
        item_repo = PublicDriveItemRepository(mongo_db)

        col_doc = await col_repo.get_by_id(collection_id)
        if not col_doc:
            raise HTTPException(status_code=404, detail="Public collection not found.")
        if not _can_manage_collection(col_doc, user):
            raise HTTPException(
                status_code=403,
                detail="Only the collection owner can refresh or synchronize this collection.",
            )

        try:
            indexed = await index_public_drive_folder(
                folder_id=col_doc["normalizedFolderId"],
                resource_key=col_doc.get("resourceKey"),
            )
        except (PublicDriveAccessError, PublicDriveNotFoundError) as exc:
            safe_msg = sanitize_public_drive_error_message(exc)
            updated = await col_repo.update_sync_result(
                col_doc["_id"],
                status="INACCESSIBLE",
                status_message=safe_msg,
            )
            return {
                "collection": col_repo.serialize_collection(updated, viewer_user_id=user["mongoId"]),
                "synced": False,
                "message": safe_msg,
            }
        except Exception as exc:
            raise _translate_error(exc) from exc

        saved_items = await item_repo.sync_collection_items(
            col_doc["_id"], indexed.get("items") or []
        )
        _evict_item_cache(collection_id=str(col_doc["_id"]))
        cover_id = _pick_cover_item_id(saved_items)
        updated = await col_repo.update_sync_result(
            col_doc["_id"],
            status="PUBLIC",
            status_message=(
                "Collection indexed up to safe item limit."
                if indexed.get("truncated")
                else None
            ),
            counts=indexed.get("counts"),
            cover_item_id=cover_id,
        )
        return {
            "collection": col_repo.serialize_collection(updated, viewer_user_id=user["mongoId"]),
            "synced": True,
            "message": "Collection synchronized cleanly.",
        }

    @router.patch("/api/public-library/collections/{collection_id}")
    async def rename_public_collection(
        collection_id: str,
        req: RenamePublicCollectionRequest,
        user: dict = Depends(get_current_user),
    ):
        mongo_db = _require_mongo(get_mongo_db_fn)
        col_repo = PublicDriveCollectionRepository(mongo_db)

        col_doc = await col_repo.get_by_id(collection_id)
        if not col_doc:
            raise HTTPException(status_code=404, detail="Public collection not found.")
        if not _can_manage_collection(col_doc, user):
            raise HTTPException(
                status_code=403,
                detail="Only the collection owner can rename this collection.",
            )
        try:
            updated = await col_repo.rename_collection(collection_id, req.name)
        except Exception as exc:
            raise _translate_error(exc) from exc
        return {
            "collection": col_repo.serialize_collection(updated, viewer_user_id=user["mongoId"])
        }

    @router.delete("/api/public-library/collections/{collection_id}")
    async def delete_public_collection(
        collection_id: str,
        user: dict = Depends(get_current_user),
    ):
        mongo_db = _require_mongo(get_mongo_db_fn)
        col_repo = PublicDriveCollectionRepository(mongo_db)
        item_repo = PublicDriveItemRepository(mongo_db)
        report_repo = PublicDriveReportRepository(mongo_db)

        col_doc = await col_repo.get_by_id(collection_id)
        if not col_doc:
            raise HTTPException(status_code=404, detail="Public collection not found.")
        if not _can_manage_collection(col_doc, user):
            raise HTTPException(
                status_code=403,
                detail="Only the collection owner can remove this collection from Movbee.",
            )

        deleted_items = await item_repo.delete_by_collection(collection_id)
        _evict_item_cache(collection_id=str(col_doc["_id"]))
        await report_repo.delete_by_collection(collection_id)
        await col_repo.delete_collection(collection_id)
        return {
            "deleted": True,
            "collectionId": collection_id,
            "removedItems": deleted_items,
            "message": "Collection removed from Movbee. Your original Google Drive folder is unchanged.",
        }

    @router.post("/api/public-library/collections/{collection_id}/report")
    async def report_public_collection(
        collection_id: str,
        req: ReportPublicCollectionRequest,
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        _check_write_limit(request, user)
        mongo_db = _require_mongo(get_mongo_db_fn)
        col_repo = PublicDriveCollectionRepository(mongo_db)
        report_repo = PublicDriveReportRepository(mongo_db)

        col_doc = await col_repo.get_by_id(collection_id)
        if not col_doc:
            raise HTTPException(status_code=404, detail="Public collection not found.")
        reason = (req.reason or "").strip()
        if len(reason) < 2:
            raise HTTPException(status_code=400, detail="Please specify a reason for reporting.")

        report = await report_repo.create_report(
            collection_id=col_doc["_id"],
            collection_name=col_doc.get("displayName") or "Untitled Collection",
            reporter_user_id=user["mongoId"],
            reporter_username=user["username"],
            reason=reason,
            details=req.details,
        )
        return {
            "submitted": True,
            "report": report_repo.serialize_report(report),
        }

    @router.post("/api/public-library/items/{item_id}/playback")
    async def create_public_item_playback_session(
        item_id: str,
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        _check_read_limit(request, str(user["mongoId"]))
        mongo_db = _require_mongo(get_mongo_db_fn)
        item_repo = PublicDriveItemRepository(mongo_db)
        col_repo = PublicDriveCollectionRepository(mongo_db)

        item_doc = await item_repo.get_by_id(item_id)
        if not item_doc:
            raise HTTPException(status_code=404, detail="Media item not found.")
        if item_doc.get("category") != "video":
            raise HTTPException(status_code=415, detail="Only video files can be opened in the Movbee player.")

        col_doc = await col_repo.get_by_id(item_doc["collectionId"])
        if not col_doc:
            raise HTTPException(status_code=404, detail="Parent collection not found.")

        try:
            probed = await probe_public_drive_item(drive_file_id=item_doc["driveFileId"])
        except (PublicDriveAccessError, PublicDriveNotFoundError) as exc:
            await item_repo.mark_availability(item_id, available=False)
            _evict_item_cache(item_id)
            raise HTTPException(status_code=exc.status_code, detail=sanitize_public_drive_error_message(exc)) from exc
        except Exception as exc:
            raise _translate_error(exc) from exc

        updated_item = (
            await item_repo.mark_availability(
                item_id,
                available=True,
                duration_seconds=probed.get("durationSeconds"),
                resolution=probed.get("resolution"),
                size=probed.get("fileSize"),
            )
            or item_doc
        )
        _evict_item_cache(item_id)
        grant = sign_public_stream_grant(
            item_id=str(updated_item["_id"]),
            user_id=str(user["mongoId"]),
        )
        serialized = item_repo.serialize_item(updated_item, stream_grant=grant)
        return {
            "item": serialized,
            "streamUrl": serialized["streamUrl"],
            "thumbnailUrl": serialized.get("thumbnailUrl"),
            "supportsRange": bool(probed.get("supportsRange", True)),
            "playableInHtml5": bool(probed.get("playableInHtml5", True)),
            "playbackNote": (
                None
                if probed.get("playableInHtml5", True)
                else "This video container may have limited HTML5 codec support in some browsers."
            ),
        }

    async def _resolve_stream_item(item_id: str, mongo_db: Any) -> tuple[str, int, str]:
        cache_key = (id(mongo_db), item_id)
        cached = _stream_item_cache.get(cache_key)
        now_m = time.monotonic()
        if cached and cached[4] > now_m:
            return cached[0], cached[1], cached[2]

        item_repo = PublicDriveItemRepository(mongo_db)
        item_doc = await item_repo.get_by_id(item_id)
        if not item_doc or item_doc.get("category") != "video":
            raise HTTPException(status_code=404, detail="Video stream not found.")
        if not bool(item_doc.get("available", True)):
            raise HTTPException(
                status_code=403,
                detail="This file is currently unavailable or no longer publicly shared.",
            )
        drive_file_id = str(item_doc["driveFileId"])
        total_size = int(item_doc.get("size") or 0)
        mime_type = str(item_doc.get("mimeType") or "video/mp4")
        if len(_stream_item_cache) > 1000:
            _stream_item_cache.clear()
        _stream_item_cache[cache_key] = (
            drive_file_id,
            total_size,
            mime_type,
            str(item_doc.get("collectionId") or ""),
            now_m + 20.0,
        )
        return drive_file_id, total_size, mime_type

    @router.head("/api/public-library/items/{item_id}/stream")
    async def head_public_library_item(
        item_id: str,
        request: Request,
        pb: Optional[str] = Query(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        mongo_db = _require_mongo(get_mongo_db_fn)
        caller_uid = await _authorize_media_access(
            item_id=item_id,
            pb=pb,
            authorization=authorization,
            mongo_db=mongo_db,
        )
        _check_read_limit(request, caller_uid)
        _, total_size, mime_type = await _resolve_stream_item(item_id, mongo_db)
        headers = {
            "Accept-Ranges": "bytes",
            "Content-Type": mime_type,
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff",
        }
        if total_size > 0:
            headers["Content-Length"] = str(total_size)
        return Response(status_code=200, headers=headers)

    @router.get("/api/public-library/items/{item_id}/stream")
    async def stream_public_library_item(
        item_id: str,
        request: Request,
        pb: Optional[str] = Query(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        mongo_db = _require_mongo(get_mongo_db_fn)
        caller_uid = await _authorize_media_access(
            item_id=item_id,
            pb=pb,
            authorization=authorization,
            mongo_db=mongo_db,
        )
        _check_read_limit(request, caller_uid)
        drive_file_id, total_size, _ = await _resolve_stream_item(item_id, mongo_db)

        range_header = request.headers.get("range")
        forwarded_range: Optional[str] = None
        if range_header:
            try:
                parsed = parse_and_validate_http_range(range_header, total_size)
                if parsed is None:
                    raise DriveValidationError("Empty or invalid Range.")
                start, end = parsed
                forwarded_range = f"bytes={start}-{end}"
            except DriveValidationError as exc:
                playback_metrics.record_range_response(
                    status_code=416,
                    had_range_header=True,
                )
                headers = {
                    "Accept-Ranges": "bytes",
                    **({"Content-Range": f"bytes */{total_size}"} if total_size > 0 else {}),
                }
                raise HTTPException(status_code=416, detail=str(exc), headers=headers) from exc

        try:
            status_code, out_headers, byte_iter = await stream_public_drive_item(
                drive_file_id=drive_file_id,
                range_header=forwarded_range,
            )
            return StreamingResponse(byte_iter, status_code=status_code, headers=out_headers)
        except HTTPException:
            raise
        except (PublicDriveAccessError, PublicDriveNotFoundError) as exc:
            await PublicDriveItemRepository(mongo_db).mark_availability(item_id, available=False)
            _evict_item_cache(item_id)
            raise HTTPException(status_code=exc.status_code, detail=sanitize_public_drive_error_message(exc)) from exc
        except Exception as exc:
            raise _translate_error(exc) from exc

    @router.get("/api/public-library/items/{item_id}/thumbnail")
    async def get_public_library_item_thumbnail(
        item_id: str,
        request: Request,
        pb: Optional[str] = Query(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        mongo_db = _require_mongo(get_mongo_db_fn)
        await _authorize_media_access(
            item_id=item_id,
            pb=pb,
            authorization=authorization,
            mongo_db=mongo_db,
        )
        item_repo = PublicDriveItemRepository(mongo_db)
        item_doc = await item_repo.get_by_id(item_id)
        if not item_doc:
            raise HTTPException(status_code=404, detail="Thumbnail not found.")
        try:
            content_type, image_bytes = await fetch_public_drive_item_thumbnail(
                drive_file_id=item_doc["driveFileId"]
            )
            return Response(
                content=image_bytes,
                media_type=content_type,
                headers={
                    "Cache-Control": "private, max-age=3600",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'",
                },
            )
        except Exception as exc:
            raise _translate_error(exc) from exc

    @router.get("/api/admin/public-library/reports")
    async def list_public_library_reports(
        status: Optional[str] = Query(default=None),
        user: dict = Depends(require_team_member),
    ):
        mongo_db = _require_mongo(get_mongo_db_fn)
        report_repo = PublicDriveReportRepository(mongo_db)
        docs = await report_repo.list_reports(status=status)
        return {
            "reports": [report_repo.serialize_report(doc) for doc in docs],
        }

    @router.post("/api/admin/public-library/reports/{report_id}/resolve")
    async def resolve_public_library_report(
        report_id: str,
        req: ResolvePublicReportRequest,
        user: dict = Depends(require_team_member),
    ):
        mongo_db = _require_mongo(get_mongo_db_fn)
        report_repo = PublicDriveReportRepository(mongo_db)
        col_repo = PublicDriveCollectionRepository(mongo_db)
        item_repo = PublicDriveItemRepository(mongo_db)

        updated = await report_repo.resolve_report(
            report_id,
            status=req.status,
            resolved_by_username=user["username"],
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Report not found.")

        removed_collection = False
        if req.removeCollection and updated.get("collectionId"):
            col_id = str(updated["collectionId"])
            _evict_item_cache(collection_id=col_id)
            await item_repo.delete_by_collection(col_id)
            deleted = await col_repo.delete_collection(col_id)
            removed_collection = deleted is not None

        return {
            "report": report_repo.serialize_report(updated),
            "removedCollection": removed_collection,
        }

    return router
