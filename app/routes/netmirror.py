"""FastAPI router for NetMirror Metadata Search (Server 2)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request

from app.services.netmirror_service import (
    NetMirrorMetadataError,
    search_netmirror_metadata,
)


def _client_rate_key(request: Request) -> str:
    fwd = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    host = fwd or (request.client.host if request.client else "unknown")
    return f"nm_search:{host}"


def build_netmirror_router() -> APIRouter:
    """Create the /api/netmirror/* metadata search router."""
    router = APIRouter(tags=["NetMirror Metadata"])

    @router.get("/api/netmirror/search")
    async def search_netmirror(
        request: Request,
        q: str = Query(default="", max_length=160),
        mediaType: str = Query(default="all"),
        limit: int = Query(default=12, ge=1, le=30),
        p: Optional[int] = Query(default=None, ge=1, le=30),
    ):
        resolved_limit = p if p is not None else limit
        try:
            return await search_netmirror_metadata(
                q,
                limit=resolved_limit,
                media_type=mediaType,
                client_key=_client_rate_key(request),
            )
        except NetMirrorMetadataError as exc:
            headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
            raise HTTPException(
                status_code=exc.status_code,
                detail=exc.detail,
                headers=headers,
            ) from exc

    return router
