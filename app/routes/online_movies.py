"""FastAPI router for Movbee Online Movies (TMDB catalog proxy + authorized room playback providers)."""

from __future__ import annotations

import secrets
import time
from collections.abc import Awaitable, Callable
from typing import Any, Optional

import anyio
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from app.repositories import PermissionAuditRepository, RoomRepository
from app.services.embed_proxy import (
    fetch_clean_embed,
    fetch_clean_embed_by_path,
    fetch_vidsrc_source_json,
)
from app.services.netmirror_multi_audio import fetch_variants as fetch_netmirror_variants
from app.services.nexstream_provider import get_nexstream_public_status
from app.services.tmdb_service import TmdbService, TmdbServiceError, validate_tmdb_id


class RoomOnlineMovieSelectRequest(BaseModel):
    mediaType: str
    tmdbId: int
    seasonNumber: Optional[int] = None
    episodeNumber: Optional[int] = None
    providerId: Optional[str] = None
    progressSeconds: float = 0.0
    language: Optional[str] = None


def _translate_tmdb_error(exc: TmdbServiceError) -> HTTPException:
    headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
    return HTTPException(status_code=exc.status_code, detail=exc.detail, headers=headers)


def build_online_movies_router(
    *,
    get_mongo_db_fn: Callable[[], Any],
    get_current_user: Callable[..., Awaitable[dict[str, Any]]],
    require_room_admin_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    ensure_room_member_fn: Callable[[str, str, Optional[str]], Awaitable[dict[str, Any]]],
    serialize_room_fn: Callable[..., Awaitable[Optional[dict[str, Any]]]],
    broadcast_room_state_fn: Callable[..., Awaitable[None]],
    room_manager: Any,
    tmdb_service: TmdbService,
    provider_registry: Any,
    resolve_frontend_origin_fn: Callable[[], Optional[str]],
    on_online_movie_changed_fn: Optional[Callable[[str, Optional[dict[str, Any]]], Any]] = None,
) -> APIRouter:
    """Create the /api/movies and /api/rooms/{code}/online-movies API router."""
    router = APIRouter(tags=["Online Movies"])

    @router.get("/embed/{provider}/embed/{media_type}/{tmdb_id}")
    async def embed_proxy_movie(
        provider: str,
        media_type: str,
        tmdb_id: int,
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        from fastapi.responses import Response as _Response

        status, content_type, body = await fetch_clean_embed_by_path(
            f"/embed/{media_type}/{tmdb_id}",
            {k: v for k, v in request.query_params.items() if k.lower() != "token"},
            provider,
        )
        return _Response(
            content=body,
            status_code=status,
            media_type=content_type.split(";")[0],
            headers={
                "Cache-Control": "private, max-age=60",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/embed/{provider}/embed/{media_type}/{tmdb_id}/{season}/{episode}")
    async def embed_proxy_tv(
        provider: str,
        media_type: str,
        tmdb_id: int,
        season: int,
        episode: int,
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        from fastapi.responses import Response as _Response

        status, content_type, body = await fetch_clean_embed_by_path(
            f"/embed/{media_type}/{tmdb_id}/{season}/{episode}",
            {k: v for k, v in request.query_params.items() if k.lower() != "token"},
            provider,
        )
        return _Response(
            content=body,
            status_code=status,
            media_type=content_type.split(";")[0],
            headers={
                "Cache-Control": "private, max-age=60",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/embed/vidsrc/vs_src.php")
    async def embed_proxy_vidsrc_json(
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        from fastapi.responses import Response as _Response

        status, content_type, body = await fetch_vidsrc_source_json(
            dict(request.query_params)
        )
        return _Response(
            content=body,
            status_code=status,
            media_type=content_type,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/embed/movie/{tmdb_id}")
    async def embed_proxy_movie_reload(
        tmdb_id: int,
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        from fastapi.responses import Response as _Response

        q = {k: v for k, v in request.query_params.items() if k.lower() != "token"}
        provider = "nexstream" if (q.get("apikey") or q.get("api_key")) else "vidsrc"
        status, content_type, body = await fetch_clean_embed_by_path(
            f"/embed/movie/{tmdb_id}",
            q,
            provider,
        )
        return _Response(
            content=body,
            status_code=status,
            media_type=content_type.split(";")[0],
            headers={
                "Cache-Control": "private, max-age=60",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/embed/tv/{tmdb_id}/{season}/{episode}")
    async def embed_proxy_tv_reload(
        tmdb_id: int,
        season: int,
        episode: int,
        request: Request,
        user: dict = Depends(get_current_user),
    ):
        from fastapi.responses import Response as _Response

        q = {k: v for k, v in request.query_params.items() if k.lower() != "token"}
        provider = "nexstream" if (q.get("apikey") or q.get("api_key")) else "vidsrc"
        status, content_type, body = await fetch_clean_embed_by_path(
            f"/embed/tv/{tmdb_id}/{season}/{episode}",
            q,
            provider,
        )
        return _Response(
            content=body,
            status_code=status,
            media_type=content_type.split(";")[0],
            headers={
                "Cache-Control": "private, max-age=60",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/api/movies/config")
    async def get_online_movies_config(user: dict = Depends(get_current_user)):
        cfg = tmdb_service.get_config()
        cfg["nexstream"] = get_nexstream_public_status()
        return cfg

    @router.get("/api/movies/genres")
    async def get_online_movie_genres(
        language: Optional[str] = Query(default=None),
        user: dict = Depends(get_current_user),
    ):
        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            return await anyio.to_thread.run_sync(
                lambda: tmdb_service.get_genres(user_key, language=language)
            )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

    @router.get("/api/movies/home")
    async def get_online_movies_home(
        language: Optional[str] = Query(default=None),
        region: Optional[str] = Query(default=None),
        user: dict = Depends(get_current_user),
    ):
        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            return await anyio.to_thread.run_sync(
                lambda: tmdb_service.get_home_feed(user_key, language=language, region=region)
            )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

    @router.get("/api/movies/discover")
    async def discover_online_movies(
        category: str = Query(default="popular_movies"),
        genreId: Optional[int] = Query(default=None),
        sortBy: str = Query(default="popularity.desc"),
        page: int = Query(default=1, ge=1, le=500),
        language: Optional[str] = Query(default=None),
        region: Optional[str] = Query(default=None),
        user: dict = Depends(get_current_user),
    ):
        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            return await anyio.to_thread.run_sync(
                lambda: tmdb_service.discover(
                    user_key,
                    category=category,
                    genre_id=genreId,
                    sort_by=sortBy,
                    page=page,
                    language=language,
                    region=region,
                )
            )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

    @router.get("/api/movies/search")
    async def search_online_movies(
        q: str = Query(default=""),
        mediaType: str = Query(default="all"),
        page: int = Query(default=1, ge=1, le=500),
        language: Optional[str] = Query(default=None),
        user: dict = Depends(get_current_user),
    ):
        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            return await anyio.to_thread.run_sync(
                lambda: tmdb_service.search(
                    user_key,
                    query=q,
                    media_type=mediaType,
                    page=page,
                    language=language,
                )
            )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

    @router.get("/api/movies/movie/{tmdb_id}")
    async def get_online_movie_details(
        tmdb_id: int,
        language: Optional[str] = Query(default=None),
        region: Optional[str] = Query(default=None),
        user: dict = Depends(get_current_user),
    ):
        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            return await anyio.to_thread.run_sync(
                lambda: tmdb_service.get_movie_details(
                    user_key, tmdb_id, language=language, region=region
                )
            )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

    @router.get("/api/movies/tv/{tmdb_id}")
    async def get_online_tv_details(
        tmdb_id: int,
        language: Optional[str] = Query(default=None),
        region: Optional[str] = Query(default=None),
        user: dict = Depends(get_current_user),
    ):
        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            return await anyio.to_thread.run_sync(
                lambda: tmdb_service.get_tv_details(
                    user_key, tmdb_id, language=language, region=region
                )
            )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

    @router.get("/api/movies/tv/{tmdb_id}/season/{season_number}")
    async def get_online_tv_season(
        tmdb_id: int,
        season_number: int,
        language: Optional[str] = Query(default=None),
        user: dict = Depends(get_current_user),
    ):
        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            return await anyio.to_thread.run_sync(
                lambda: tmdb_service.get_tv_season(
                    user_key, tmdb_id, season_number, language=language
                )
            )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

    @router.get("/api/movies/{media_type}/{tmdb_id}/variants")
    async def get_online_movie_variants(
        media_type: str,
        tmdb_id: int,
        user: dict = Depends(get_current_user),
    ):
        mt = media_type.strip().lower()
        if mt not in ("movie", "tv"):
            raise HTTPException(status_code=400, detail="mediaType must be 'movie' or 'tv'.")
        try:
            tmdb_id = validate_tmdb_id(tmdb_id, field_name="movieId" if mt == "movie" else "tvId")
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc
        return await anyio.to_thread.run_sync(lambda: fetch_netmirror_variants(tmdb_id, mt))

    @router.get("/api/movies/{media_type}/{tmdb_id}/sources")
    async def resolve_online_movie_sources(
        media_type: str,
        tmdb_id: int,
        season: Optional[int] = Query(default=None, ge=0, le=200),
        episode: Optional[int] = Query(default=None, ge=1, le=2000),
        progress: float = Query(default=0.0, ge=0.0, le=86400.0),
        includeNetmirror: bool = Query(default=False),
        user: dict = Depends(get_current_user),
    ):
        mt = media_type.strip().lower()
        if mt not in ("movie", "tv"):
            raise HTTPException(status_code=400, detail="mediaType must be 'movie' or 'tv'.")
        try:
            tmdb_id = validate_tmdb_id(tmdb_id, field_name="movieId" if mt == "movie" else "tvId")
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc
        if mt == "movie" and (season is not None or episode is not None):
            raise HTTPException(status_code=400, detail="season and episode parameters are only valid for TV series.")
        if mt == "tv" and episode is not None and season is None:
            raise HTTPException(status_code=400, detail="season parameter is required when episode is specified.")

        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            details = await anyio.to_thread.run_sync(
                lambda: (
                    tmdb_service.get_tv_details(user_key, tmdb_id)
                    if mt == "tv"
                    else tmdb_service.get_movie_details(user_key, tmdb_id)
                )
            )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

        frontend_origin = resolve_frontend_origin_fn()
        return await anyio.to_thread.run_sync(
            lambda: provider_registry.resolve_sources(
                media_type=mt,
                tmdb_id=tmdb_id,
                season=season,
                episode=episode,
                progress_seconds=progress,
                details=details,
                frontend_origin=frontend_origin,
                check_optional_netmirror=includeNetmirror,
            )
        )

    @router.get("/api/rooms/{code}/online-movies")
    async def get_room_online_movie_status(
        code: str,
        user: dict = Depends(get_current_user),
    ):
        room_doc = await ensure_room_member_fn(code, user["username"], user.get("mongoId"))
        return {
            "roomCode": room_doc["code"],
            "onlineMovieSync": RoomRepository.serialize_online_movie_sync(
                room_doc.get("onlineMovieSync")
            ),
        }

    @router.put("/api/rooms/{code}/online-movies/select")
    async def select_room_online_movie(
        code: str,
        req: RoomOnlineMovieSelectRequest,
        user: dict = Depends(get_current_user),
    ):
        room_doc = await require_room_admin_fn(code, user)
        mongo_db = get_mongo_db_fn()
        if mongo_db is None:
            raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

        mt = (req.mediaType or "").strip().lower()
        if mt not in ("movie", "tv"):
            raise HTTPException(status_code=400, detail="mediaType must be 'movie' or 'tv'.")

        user_key = str(user.get("mongoId") or user.get("username") or "user")
        try:
            details = await anyio.to_thread.run_sync(
                lambda: (
                    tmdb_service.get_tv_details(user_key, req.tmdbId)
                    if mt == "tv"
                    else tmdb_service.get_movie_details(user_key, req.tmdbId)
                )
            )
            season_info = None
            if mt == "tv" and req.seasonNumber is not None:
                season_info = await anyio.to_thread.run_sync(
                    lambda: tmdb_service.get_tv_season(user_key, req.tmdbId, req.seasonNumber)
                )
        except TmdbServiceError as exc:
            raise _translate_tmdb_error(exc) from exc

        episode_title: str | None = None
        if mt == "tv" and req.episodeNumber is not None and isinstance(season_info, dict):
            ep_match = next(
                (ep for ep in (season_info.get("episodes") or []) if ep.get("episodeNumber") == req.episodeNumber),
                None,
            )
            if ep_match:
                episode_title = ep_match.get("name")

        frontend_origin = resolve_frontend_origin_fn()
        resolved_bundle = await anyio.to_thread.run_sync(
            lambda: provider_registry.resolve_sources(
                media_type=mt,
                tmdb_id=req.tmdbId,
                season=req.seasonNumber,
                episode=req.episodeNumber,
                progress_seconds=max(0.0, float(req.progressSeconds or 0.0)),
                details=details,
                frontend_origin=frontend_origin,
                check_optional_netmirror=(req.providerId == "netmirror"),
                language=req.language,
                resolve_netmirror_hls_stream=(req.providerId == "netmirror_hls"),
            )
        )

        chosen_source = None
        if req.providerId:
            chosen_source = next(
                (s for s in resolved_bundle["sources"] if s["providerId"] == req.providerId),
                None,
            )
            if chosen_source is None:
                raise HTTPException(status_code=400, detail=f"Unknown playback provider '{req.providerId}'.")
        else:
            chosen_source = resolved_bundle.get("preferredSource")

        if not chosen_source or not chosen_source.get("playable"):
            reason = (
                (chosen_source or {}).get("unavailableReason")
                or resolved_bundle.get("unavailableMessage")
                or "No verified authorized playback source is available for that selection."
            )
            raise HTTPException(status_code=422, detail=reason)

        now_ms = int(time.time() * 1000)
        op_id = f"mv_load_{secrets.token_hex(6)}"
        safe_pos = max(0.0, min(43200.0, float(req.progressSeconds or 0.0)))

        sync_payload = {
            "tmdbId": int(req.tmdbId),
            "mediaType": mt,
            "title": details["title"],
            "posterPath": details.get("posterPath"),
            "backdropPath": details.get("backdropPath"),
            "seasonNumber": req.seasonNumber if mt == "tv" else None,
            "episodeNumber": req.episodeNumber if mt == "tv" else None,
            "episodeTitle": episode_title,
            "providerId": chosen_source["providerId"],
            "providerLabel": chosen_source["providerLabel"],
            "sourceKind": chosen_source["sourceKind"],
            "playbackTransport": chosen_source["playbackTransport"],
            "syncSupported": bool(chosen_source.get("syncSupported", False)),
            "supportsControlSdk": bool(chosen_source.get("supportsControlSdk", False)),
            "fullTitlePlayback": bool(chosen_source.get("fullTitlePlayback", False)),
            "mediaUrl": chosen_source.get("mediaUrl"),
            "fallbackUrls": chosen_source.get("fallbackUrls") or [],
            "availableLanguages": chosen_source.get("availableLanguages") or [],
            "selectedLanguage": chosen_source.get("selectedLanguage"),
            "dubs": chosen_source.get("dubs") or [],
            "youtubeVideoId": chosen_source.get("youtubeVideoId"),
            "embedOrigin": chosen_source.get("embedOrigin"),
            "attribution": chosen_source.get("attribution"),
            "playing": False,
            "currentTime": safe_pos,
            "playbackRate": 1.0,
            "duration": 0.0,
            "updatedBy": user["username"],
            "updatedAtMs": now_ms,
            "operationId": op_id,
        }

        updated_room = await RoomRepository(mongo_db).set_online_movie_sync(
            room_doc["code"], sync_payload
        )
        if not updated_room:
            raise HTTPException(status_code=404, detail="Room not found")
        if on_online_movie_changed_fn is not None:
            on_online_movie_changed_fn(updated_room["code"], updated_room.get("onlineMovieSync"))

        await PermissionAuditRepository(mongo_db).record_event(
            event_type="ROOM_ONLINE_MOVIE_UPDATED",
            actor_username=user["username"],
            actor_user_id=user["mongoId"],
            room_code=updated_room["code"],
            permission_level="ROOM_ADMIN",
            summary=f"{user['username']} selected TMDB {mt}:{req.tmdbId} ({chosen_source['providerId']}) in room {updated_room['code']}.",
        )
        serialized = await serialize_room_fn(
            updated_room,
            mongo_db,
            include_playback_state=True,
            viewer_username=user["username"],
            viewer_user_id=user["mongoId"],
        )
        om_serialized = serialized.get("onlineMovieSync") if serialized else None
        await broadcast_room_state_fn(
            updated_room,
            mongo_db,
            event_type="ROOM_ONLINE_MOVIE_UPDATED",
            actor_username=user["username"],
            message=f"Online Movies updated to {details['title']} by {user['username']}.",
            extra={"onlineMovieSync": om_serialized},
        )
        if om_serialized is not None:
            import json
            await room_manager.broadcast(
                f"/topic/room/{updated_room['code']}/sync",
                json.dumps(
                    {
                        "action": "MOVIE_LOAD",
                        **om_serialized,
                        "sender": user["username"],
                        "controllerUsername": user["username"],
                        "isController": True,
                        "roomCode": updated_room["code"],
                        "serverTimestamp": now_ms,
                    }
                ),
            )
        return serialized

    @router.delete("/api/rooms/{code}/online-movies")
    async def clear_room_online_movie(
        code: str,
        user: dict = Depends(get_current_user),
    ):
        room_doc = await require_room_admin_fn(code, user)
        mongo_db = get_mongo_db_fn()
        if mongo_db is None:
            raise HTTPException(status_code=503, detail="MongoDB room database is unavailable")

        updated_room = await RoomRepository(mongo_db).set_online_movie_sync(
            room_doc["code"], None
        )
        if not updated_room:
            raise HTTPException(status_code=404, detail="Room not found")
        if on_online_movie_changed_fn is not None:
            on_online_movie_changed_fn(updated_room["code"], None)

        await PermissionAuditRepository(mongo_db).record_event(
            event_type="ROOM_ONLINE_MOVIE_UPDATED",
            actor_username=user["username"],
            actor_user_id=user["mongoId"],
            room_code=updated_room["code"],
            permission_level="ROOM_ADMIN",
            summary=f"{user['username']} cleared Online Movies selection in room {updated_room['code']}.",
        )
        serialized = await serialize_room_fn(
            updated_room,
            mongo_db,
            include_playback_state=True,
            viewer_username=user["username"],
            viewer_user_id=user["mongoId"],
        )
        await broadcast_room_state_fn(
            updated_room,
            mongo_db,
            event_type="ROOM_ONLINE_MOVIE_UPDATED",
            actor_username=user["username"],
            message=f"Online Movies player cleared by {user['username']}.",
            extra={"onlineMovieSync": None},
        )
        import json
        await room_manager.broadcast(
            f"/topic/room/{updated_room['code']}/sync",
            json.dumps(
                {
                    "action": "MOVIE_CLEAR",
                    "sender": user["username"],
                    "controllerUsername": user["username"],
                    "isController": True,
                    "roomCode": updated_room["code"],
                    "serverTimestamp": int(time.time() * 1000),
                }
            ),
        )
        return serialized

    return router
