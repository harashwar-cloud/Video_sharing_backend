import asyncio
import json
import logging
import os
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import httpx
import websockets
from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

logger = logging.getLogger("syncstream.browser")

BROWSER_WORKER_URL = os.getenv("BROWSER_WORKER_URL", "http://127.0.0.1:8090").rstrip("/")
BROWSER_WORKER_SECRET = os.getenv("BROWSER_WORKER_SECRET", "").strip()


def get_worker_url() -> str:
    return os.getenv("BROWSER_WORKER_URL", BROWSER_WORKER_URL).rstrip("/")


def get_worker_secret() -> str:
    return os.getenv("BROWSER_WORKER_SECRET", BROWSER_WORKER_SECRET).strip()


def worker_headers() -> dict[str, str]:
    secret = get_worker_secret()
    if not secret:
        raise HTTPException(
            status_code=503,
            detail="Browser worker secret is not configured on backend.",
        )
    return {"X-Worker-Secret": secret}


@dataclass
class RoomBrowserPermissions:
    room_code: str
    host_username: str
    controller_username: str
    download_allowed_users: set[str] = field(default_factory=set)
    shared_login_enabled: bool = False
    ad_blocking_enabled: bool = True
    tracker_protection_enabled: bool = True
    popup_blocking_enabled: bool = True
    compatibility_mode: str = "standard"

    def to_dict(self) -> dict[str, Any]:
        return {
            "roomCode": self.room_code,
            "hostUsername": self.host_username,
            "controllerUsername": self.controller_username,
            "downloadAllowedUsers": sorted(self.download_allowed_users),
            "sharedLoginEnabled": self.shared_login_enabled,
            "adBlockingEnabled": self.ad_blocking_enabled,
            "trackerProtectionEnabled": self.tracker_protection_enabled,
            "popupBlockingEnabled": self.popup_blocking_enabled,
            "compatibilityMode": self.compatibility_mode,
        }


@dataclass(eq=False)
class BrowserWSClient:
    websocket: WebSocket
    room_code: str
    username: str
    mode: str = "shared"  # "shared" or "private"
    control_queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=256))
    latest_frame: Optional[str] = None
    notify_event: asyncio.Event = field(default_factory=asyncio.Event)
    sender_task: Optional[asyncio.Task] = None
    dropped_frames: int = 0

    def start_sender(self) -> None:
        if self.sender_task is None:
            self.sender_task = asyncio.create_task(self._sender_loop())

    async def stop_sender(self) -> None:
        if self.sender_task:
            self.sender_task.cancel()
            try:
                await self.sender_task
            except asyncio.CancelledError:
                pass
            self.sender_task = None

    def enqueue_control(self, payload_text: str) -> None:
        if self.control_queue.full():
            try:
                self.control_queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            self.control_queue.put_nowait(payload_text)
        except asyncio.QueueFull:
            pass
        self.notify_event.set()

    def enqueue_frame(self, frame_text: str) -> None:
        if self.latest_frame is not None:
            self.dropped_frames += 1
        self.latest_frame = frame_text
        self.notify_event.set()

    async def _sender_loop(self) -> None:
        try:
            while True:
                await self.notify_event.wait()
                self.notify_event.clear()

                # Always drain reliable control events before sending the latest frame
                while not self.control_queue.empty():
                    msg_text = self.control_queue.get_nowait()
                    await self.websocket.send_text(msg_text)

                if self.latest_frame is not None:
                    frame_text = self.latest_frame
                    self.latest_frame = None
                    await self.websocket.send_text(frame_text)

                # Re-check in case new items arrived while awaiting send_text
                if not self.control_queue.empty() or self.latest_frame is not None:
                    self.notify_event.set()
        except asyncio.CancelledError:
            pass
        except Exception:
            pass


@dataclass(eq=False)
class BrowserAudioClient:
    websocket: WebSocket
    room_code: str
    username: str
    mode: str = "shared"  # "shared" or "private"
    audio_queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=32))
    sender_task: Optional[asyncio.Task] = None
    dropped_packets: int = 0

    def start_sender(self) -> None:
        if self.sender_task is None:
            self.sender_task = asyncio.create_task(self._sender_loop())

    async def stop_sender(self) -> None:
        if self.sender_task:
            self.sender_task.cancel()
            try:
                await self.sender_task
            except asyncio.CancelledError:
                pass
            self.sender_task = None

    def clear_queue(self) -> None:
        while not self.audio_queue.empty():
            try:
                self.audio_queue.get_nowait()
            except asyncio.QueueEmpty:
                break

    def enqueue_audio(self, packet: bytes) -> None:
        if self.audio_queue.full():
            try:
                self.audio_queue.get_nowait()
                self.dropped_packets += 1
            except asyncio.QueueEmpty:
                pass
        try:
            self.audio_queue.put_nowait(packet)
        except asyncio.QueueFull:
            self.dropped_packets += 1

    async def _sender_loop(self) -> None:
        try:
            while True:
                packet = await self.audio_queue.get()
                await self.websocket.send_bytes(packet)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass


class BrowserControlPlane:
    """
    Authoritative room-level browser control plane inside FastAPI.
    Enforces JWT, room membership, host/controller/download permissions,
    and bridges frames/events from the isolated local Browser Worker.
    """

    def __init__(self):
        self.permissions: dict[str, RoomBrowserPermissions] = {}
        self.clients: dict[str, set[BrowserWSClient]] = {}
        self.audio_clients: dict[str, set[BrowserAudioClient]] = {}
        self._worker_task: Optional[asyncio.Task] = None
        self._worker_audio_task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self._http_client: Optional[httpx.AsyncClient] = None
        self._http_client_lock: Optional[asyncio.Lock] = None

    def _build_http_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=25.0,
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )

    async def _ensure_http_client(self) -> httpx.AsyncClient:
        if self._stop_event.is_set():
            raise HTTPException(
                status_code=503,
                detail="Browser control plane is shutting down.",
            )
        client = self._http_client
        if client is not None and not client.is_closed:
            return client

        if self._http_client_lock is None:
            self._http_client_lock = asyncio.Lock()
        async with self._http_client_lock:
            if self._stop_event.is_set():
                raise HTTPException(
                    status_code=503,
                    detail="Browser control plane is shutting down.",
                )
            client = self._http_client
            if client is None or client.is_closed:
                try:
                    client = self._build_http_client()
                except Exception as exc:
                    logger.warning(f"Failed to initialize worker HTTP client: {exc}")
                    raise HTTPException(
                        status_code=503,
                        detail="Failed to initialize browser worker HTTP client.",
                    )
                self._http_client = client
            return client

    def get_or_init_permissions(self, room_code: str, host_username: str) -> RoomBrowserPermissions:
        perms = self.permissions.get(room_code)
        if not perms:
            perms = RoomBrowserPermissions(
                room_code=room_code,
                host_username=host_username,
                controller_username=host_username,
                download_allowed_users={host_username},
            )
            self.permissions[room_code] = perms
        else:
            # Always keep host synced with actual room creator
            perms.host_username = host_username
            perms.download_allowed_users.add(host_username)
        return perms

    async def start_worker_bridge(self) -> None:
        self._stop_event.clear()
        self._http_client_lock = asyncio.Lock()
        try:
            if self._http_client is None or self._http_client.is_closed:
                self._http_client = self._build_http_client()
        except Exception as exc:
            logger.warning(f"Failed to initialize persistent worker HTTP client on startup: {exc}")
            self._http_client = None
        if self._worker_task is None:
            self._worker_task = asyncio.create_task(self._worker_events_loop())
        if self._worker_audio_task is None:
            self._worker_audio_task = asyncio.create_task(self._worker_audio_loop())

    async def stop_worker_bridge(self) -> None:
        self._stop_event.set()
        if self._worker_task:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
            self._worker_task = None
        if self._worker_audio_task:
            self._worker_audio_task.cancel()
            try:
                await self._worker_audio_task
            except asyncio.CancelledError:
                pass
            self._worker_audio_task = None
        client = self._http_client
        self._http_client = None
        self._http_client_lock = None
        if client is not None and not client.is_closed:
            try:
                await client.aclose()
            except Exception as exc:
                logger.warning(f"Failed to close worker HTTP client cleanly: {exc}")

    async def _worker_events_loop(self) -> None:
        while not self._stop_event.is_set():
            secret = get_worker_secret()
            if not secret:
                await asyncio.sleep(2.0)
                continue
            worker_http = get_worker_url()
            ws_url = worker_http.replace("https://", "wss://").replace("http://", "ws://") + "/internal/events"
            try:
                async with websockets.connect(
                    ws_url,
                    additional_headers={"X-Worker-Secret": secret},
                    ping_interval=15,
                    ping_timeout=10,
                ) as ws:
                    logger.info("Connected to local browser worker event stream.")
                    await self.broadcast_worker_status(connected=True)
                    while not self._stop_event.is_set():
                        raw = await ws.recv()
                        msg = json.loads(raw)
                        await self._route_worker_event(msg, raw_text=raw if isinstance(raw, str) else None)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning(f"Browser worker event bridge disconnected: {exc}")
                await self.broadcast_worker_status(connected=False, message="Browser worker disconnected; reconnecting...")
                await asyncio.sleep(2.0)

    async def _worker_audio_loop(self) -> None:
        while not self._stop_event.is_set():
            secret = get_worker_secret()
            if not secret:
                await asyncio.sleep(2.0)
                continue
            worker_http = get_worker_url()
            ws_url = worker_http.replace("https://", "wss://").replace("http://", "ws://") + "/internal/audio"
            try:
                async with websockets.connect(
                    ws_url,
                    additional_headers={"X-Worker-Secret": secret},
                    ping_interval=15,
                    ping_timeout=10,
                ) as ws:
                    logger.info("Connected to local browser worker audio stream.")
                    while not self._stop_event.is_set():
                        raw = await ws.recv()
                        if not isinstance(raw, (bytes, bytearray)) or len(raw) < 2:
                            continue
                        (hdr_len,) = struct.unpack("!H", raw[:2])
                        if len(raw) < 2 + hdr_len:
                            continue
                        meta = json.loads(raw[2 : 2 + hdr_len].decode("utf-8"))
                        opus_bytes = bytes(raw[2 + hdr_len :])
                        await self._route_worker_audio(meta, opus_bytes)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug(f"Browser worker audio bridge disconnected: {exc}")
                await asyncio.sleep(2.0)

    async def _route_worker_audio(self, meta: dict, opus_bytes: bytes) -> None:
        room_code = meta.get("roomCode")
        if not room_code:
            return
        room_audio_clients = self.audio_clients.get(room_code)
        if not room_audio_clients:
            return
        is_private = bool(meta.get("isPrivate", False))
        owner_username = meta.get("ownerUsername", "")
        msg_type = 2 if meta.get("reset") else 1
        seq = int(meta.get("seq", 0)) & 0xFFFFFFFF
        ts_ms = float(meta.get("tsMs", 0.0))
        packet = struct.pack("!BId", msg_type, seq, ts_ms) + opus_bytes

        for client in list(room_audio_clients):
            if is_private:
                if client.username != owner_username or client.mode != "private":
                    continue
            else:
                if client.mode != "shared":
                    continue
            if client.sender_task is not None:
                client.enqueue_audio(packet)
            else:
                try:
                    await client.websocket.send_bytes(packet)
                except Exception:
                    pass

    async def broadcast_worker_status(self, connected: bool, message: str = "") -> None:
        payload = json.dumps({
            "type": "WORKER_STATUS",
            "connected": connected,
            "message": message,
        })
        for room_clients in list(self.clients.values()):
            for client in list(room_clients):
                if client.sender_task is not None:
                    client.enqueue_control(payload)
                else:
                    try:
                        await client.websocket.send_text(payload)
                    except Exception:
                        pass

    async def _route_worker_event(self, msg: dict, raw_text: Optional[str] = None) -> None:
        room_code = msg.get("roomCode")
        if not room_code:
            return
        is_private = bool(msg.get("isPrivate", False))
        owner_username = msg.get("ownerUsername", "")
        msg_type = msg.get("type", "")

        room_clients = self.clients.get(room_code)
        if not room_clients:
            return

        # Enrich shared STATE with authoritative room permissions
        if msg_type == "STATE" and not is_private:
            perms = self.permissions.get(room_code)
            if perms:
                msg["permissions"] = perms.to_dict()
            encoded = json.dumps(msg)
        elif msg_type == "FRAME" and raw_text is not None:
            # Forward worker's pre-serialized JSON frame directly without re-encoding
            encoded = raw_text
        else:
            encoded = json.dumps(msg)

        for client in list(room_clients):
            if is_private:
                # Strict isolation: private events ONLY go to that user's private view
                if client.username != owner_username or client.mode != "private":
                    continue
            else:
                if client.mode != "shared":
                    continue
                # Download ready tokens only sent to the actor who initiated and is authorized
                if msg_type == "DOWNLOAD_EVENT" and msg.get("status") == "ready":
                    if client.username != msg.get("actor"):
                        continue

            if client.sender_task is not None:
                if msg_type == "FRAME":
                    client.enqueue_frame(encoded)
                else:
                    client.enqueue_control(encoded)
            else:
                try:
                    await client.websocket.send_text(encoded)
                except Exception:
                    pass

    async def broadcast_permissions(self, room_code: str) -> None:
        perms = self.permissions.get(room_code)
        room_clients = self.clients.get(room_code)
        if not perms or not room_clients:
            return
        payload = json.dumps({
            "type": "PERMISSIONS_UPDATE",
            "permissions": perms.to_dict(),
        })
        for client in list(room_clients):
            if client.sender_task is not None:
                client.enqueue_control(payload)
            else:
                try:
                    await client.websocket.send_text(payload)
                except Exception:
                    pass

    async def handle_user_disconnected(self, room_code: str, username: str) -> None:
        perms = self.permissions.get(room_code)
        if perms and perms.controller_username == username and username != perms.host_username:
            perms.controller_username = perms.host_username
            await self.broadcast_permissions(room_code)

    async def handle_user_kicked(self, room_code: str, username: str) -> None:
        perms = self.permissions.get(room_code)
        if perms:
            perms.download_allowed_users.discard(username)
            if perms.controller_username == username:
                perms.controller_username = perms.host_username
            await self._sync_download_perms_to_worker(room_code, perms)
            await self.broadcast_permissions(room_code)

        # Close kicked user's browser websockets and private session
        room_clients = self.clients.get(room_code, set())
        for client in list(room_clients):
            if client.username == username:
                room_clients.discard(client)
                await client.stop_sender()
                try:
                    await client.websocket.close(code=1008)
                except Exception:
                    pass
        room_audio_clients = self.audio_clients.get(room_code, set())
        for aclient in list(room_audio_clients):
            if aclient.username == username:
                room_audio_clients.discard(aclient)
                await aclient.stop_sender()
                try:
                    await aclient.websocket.close(code=1008)
                except Exception:
                    pass
        try:
            await self.call_worker(
                "DELETE",
                f"/internal/sessions/{room_code}",
                params={"isPrivate": "true", "username": username},
            )
        except Exception:
            pass

    async def close_room(self, room_code: str) -> None:
        self.permissions.pop(room_code, None)
        room_clients = self.clients.pop(room_code, set())
        for client in list(room_clients):
            await client.stop_sender()
            try:
                await client.websocket.close(code=1000)
            except Exception:
                pass
        room_audio_clients = self.audio_clients.pop(room_code, set())
        for aclient in list(room_audio_clients):
            await aclient.stop_sender()
            try:
                await aclient.websocket.close(code=1000)
            except Exception:
                pass
        try:
            await self.call_worker("DELETE", f"/internal/sessions/{room_code}")
        except Exception:
            pass

    async def _sync_download_perms_to_worker(self, room_code: str, perms: RoomBrowserPermissions) -> None:
        await self.call_worker(
            "POST",
            f"/internal/rooms/{room_code}/download-permissions",
            json_body={
                "hostUsername": perms.host_username,
                "downloadAllowedUsers": sorted(perms.download_allowed_users),
            },
        )

    async def call_worker(
        self,
        method: str,
        path: str,
        json_body: Optional[dict] = None,
        params: Optional[dict] = None,
    ) -> dict[str, Any]:
        url = f"{get_worker_url()}{path}"
        headers = worker_headers()
        client = await self._ensure_http_client()
        if client.is_closed:
            raise HTTPException(
                status_code=503,
                detail="Browser worker HTTP client is closed.",
            )
        try:
            resp = await client.request(method, url, headers=headers, json=json_body, params=params)
        except httpx.ConnectError:
            raise HTTPException(
                status_code=503,
                detail="Local Browser Worker is offline. Start browser_worker/worker_app.py to use Shared Browser.",
            )
        except httpx.TimeoutException:
            raise HTTPException(status_code=504, detail="Browser worker timed out.")
        except RuntimeError as exc:
            if "closed" in str(exc).lower():
                raise HTTPException(
                    status_code=503,
                    detail="Browser worker HTTP client is closed.",
                )
            raise

        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise HTTPException(status_code=resp.status_code, detail=detail)

        return resp.json()


class ControlGrantRequest(BaseModel):
    targetUsername: str


class DownloadPermissionRequest(BaseModel):
    targetUsername: str
    allowed: bool


class BrowserPolicyRequest(BaseModel):
    isPrivate: bool = False
    adBlockingEnabled: Optional[bool] = None
    trackerProtectionEnabled: Optional[bool] = None
    popupBlockingEnabled: Optional[bool] = None
    compatibilityMode: Optional[str] = None
    sharedLoginEnabled: Optional[bool] = None


class BrowserActionHttpRequest(BaseModel):
    isPrivate: bool = False
    action: str
    tabId: Optional[str] = None
    url: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    x: Optional[float] = None
    y: Optional[float] = None
    button: Optional[str] = None
    clickCount: Optional[int] = None
    deltaX: Optional[float] = None
    deltaY: Optional[float] = None
    key: Optional[str] = None
    text: Optional[str] = None


def build_browser_router(
    control_plane: BrowserControlPlane,
    get_current_user: Callable,
    verify_jwt_fn: Callable[[str], str],
    db_session_ctx: Callable,
    ensure_room_membership_fn: Callable,
    require_room_creator_fn: Callable,
    get_active_members_fn: Callable[[Any, str], set[str]],
) -> APIRouter:
    router = APIRouter()

    @router.post("/api/rooms/{code}/browser/session")
    async def ensure_browser_session(
        code: str,
        isPrivate: bool = Query(False),
        user: dict = Depends(get_current_user),
    ):
        with db_session_ctx() as db:
            room = ensure_room_membership_fn(db, code, user["username"])
            host_username = room.creator.username

        perms = control_plane.get_or_init_permissions(code, host_username)
        await control_plane._sync_download_perms_to_worker(code, perms)

        state = await control_plane.call_worker(
            "POST",
            "/internal/sessions/ensure",
            json_body={
                "roomCode": code,
                "hostUsername": host_username,
                "isPrivate": isPrivate,
                "username": user["username"] if isPrivate else "",
            },
        )
        if not isPrivate:
            state["permissions"] = perms.to_dict()
        return state

    @router.get("/api/rooms/{code}/browser/permissions")
    async def get_browser_permissions(code: str, user: dict = Depends(get_current_user)):
        with db_session_ctx() as db:
            room = ensure_room_membership_fn(db, code, user["username"])
            host_username = room.creator.username
        perms = control_plane.get_or_init_permissions(code, host_username)
        return perms.to_dict()

    @router.post("/api/rooms/{code}/browser/control/grant")
    async def grant_browser_control(
        code: str,
        req: ControlGrantRequest,
        user: dict = Depends(get_current_user),
    ):
        with db_session_ctx() as db:
            room = require_room_creator_fn(db, code, user)
            host_username = room.creator.username
            members = get_active_members_fn(db, code)

        target = req.targetUsername.strip()
        if target not in members and target != host_username:
            raise HTTPException(status_code=400, detail="Target user is not an active member of this room.")

        perms = control_plane.get_or_init_permissions(code, host_username)
        perms.controller_username = target
        await control_plane.broadcast_permissions(code)
        return perms.to_dict()

    @router.post("/api/rooms/{code}/browser/control/revoke")
    async def revoke_browser_control(code: str, user: dict = Depends(get_current_user)):
        with db_session_ctx() as db:
            room = require_room_creator_fn(db, code, user)
            host_username = room.creator.username

        perms = control_plane.get_or_init_permissions(code, host_username)
        perms.controller_username = host_username
        await control_plane.broadcast_permissions(code)
        return perms.to_dict()

    @router.post("/api/rooms/{code}/browser/downloads/permission")
    async def set_download_permission(
        code: str,
        req: DownloadPermissionRequest,
        user: dict = Depends(get_current_user),
    ):
        with db_session_ctx() as db:
            room = require_room_creator_fn(db, code, user)
            host_username = room.creator.username
            members = get_active_members_fn(db, code)

        target = req.targetUsername.strip()
        if target == host_username:
            raise HTTPException(status_code=400, detail="Host always retains download permission.")
        if target not in members:
            raise HTTPException(status_code=400, detail="Target user is not an active member of this room.")

        perms = control_plane.get_or_init_permissions(code, host_username)
        if req.allowed:
            perms.download_allowed_users.add(target)
        else:
            perms.download_allowed_users.discard(target)

        await control_plane._sync_download_perms_to_worker(code, perms)
        await control_plane.broadcast_permissions(code)
        return perms.to_dict()

    @router.post("/api/rooms/{code}/browser/policy")
    async def update_browser_policy(
        code: str,
        req: BrowserPolicyRequest,
        user: dict = Depends(get_current_user),
    ):
        with db_session_ctx() as db:
            if req.isPrivate:
                room = ensure_room_membership_fn(db, code, user["username"])
            else:
                room = require_room_creator_fn(db, code, user)
            host_username = room.creator.username

        perms = control_plane.get_or_init_permissions(code, host_username)
        policy_dict = {
            k: v
            for k, v in req.model_dump().items()
            if k != "isPrivate" and v is not None
        }

        if not req.isPrivate:
            if "adBlockingEnabled" in policy_dict:
                perms.ad_blocking_enabled = bool(policy_dict["adBlockingEnabled"])
            if "trackerProtectionEnabled" in policy_dict:
                perms.tracker_protection_enabled = bool(policy_dict["trackerProtectionEnabled"])
            if "popupBlockingEnabled" in policy_dict:
                perms.popup_blocking_enabled = bool(policy_dict["popupBlockingEnabled"])
            if "compatibilityMode" in policy_dict and policy_dict["compatibilityMode"] in ("standard", "relaxed"):
                perms.compatibility_mode = policy_dict["compatibilityMode"]
            if "sharedLoginEnabled" in policy_dict:
                perms.shared_login_enabled = bool(policy_dict["sharedLoginEnabled"])

        state = await control_plane.call_worker(
            "POST",
            "/internal/sessions/policy",
            json_body={
                "roomCode": code,
                "isPrivate": req.isPrivate,
                "username": user["username"] if req.isPrivate else "",
                "policy": policy_dict,
            },
        )
        if not req.isPrivate:
            state["permissions"] = perms.to_dict()
            await control_plane.broadcast_permissions(code)
        return state

    @router.post("/api/rooms/{code}/browser/history/clear")
    async def clear_shared_history(code: str, user: dict = Depends(get_current_user)):
        with db_session_ctx() as db:
            room = require_room_creator_fn(db, code, user)
            host_username = room.creator.username

        perms = control_plane.get_or_init_permissions(code, host_username)
        state = await control_plane.call_worker(
            "POST",
            "/internal/sessions/history/clear",
            params={"roomCode": code},
        )
        state["permissions"] = perms.to_dict()
        return state

    @router.post("/api/rooms/{code}/browser/action")
    async def perform_browser_action(
        code: str,
        req: BrowserActionHttpRequest,
        user: dict = Depends(get_current_user),
    ):
        with db_session_ctx() as db:
            room = ensure_room_membership_fn(db, code, user["username"])
            host_username = room.creator.username

        perms = control_plane.get_or_init_permissions(code, host_username)
        if not req.isPrivate and perms.controller_username != user["username"]:
            raise HTTPException(
                status_code=403,
                detail=f"Browser is currently controlled by {perms.controller_username}.",
            )

        payload = {k: v for k, v in req.model_dump().items() if k != "isPrivate" and v is not None}
        res = await control_plane.call_worker(
            "POST",
            "/internal/sessions/action",
            json_body={
                "roomCode": code,
                "hostUsername": host_username,
                "isPrivate": req.isPrivate,
                "username": user["username"] if req.isPrivate else "",
                "actor": user["username"],
                "payload": payload,
            },
        )
        if not req.isPrivate and isinstance(res.get("state"), dict):
            res["state"]["permissions"] = perms.to_dict()
        return res

    @router.get("/api/rooms/{code}/browser/downloads/{download_id}")
    async def download_browser_file(
        code: str,
        download_id: str,
        user: dict = Depends(get_current_user),
    ):
        with db_session_ctx() as db:
            room = ensure_room_membership_fn(db, code, user["username"])
            host_username = room.creator.username

        perms = control_plane.get_or_init_permissions(code, host_username)
        if user["username"] != host_username and user["username"] not in perms.download_allowed_users:
            raise HTTPException(status_code=403, detail="Unauthorized: Host has not granted download permission.")

        worker_url = f"{get_worker_url()}/internal/downloads/{download_id}"
        headers = worker_headers()

        client = httpx.AsyncClient(timeout=60.0)
        req = client.build_request(
            "GET",
            worker_url,
            headers=headers,
            params={"roomCode": code, "username": user["username"]},
        )
        resp = await client.send(req, stream=True)
        if resp.status_code != 200:
            detail = (await resp.aread()).decode("utf-8", errors="ignore")
            await resp.aclose()
            await client.aclose()
            raise HTTPException(status_code=resp.status_code, detail=detail or "Download unavailable or expired.")

        out_headers = {}
        if "content-disposition" in resp.headers:
            out_headers["Content-Disposition"] = resp.headers["content-disposition"]
        if "content-length" in resp.headers:
            out_headers["Content-Length"] = resp.headers["content-length"]
        media_type = resp.headers.get("content-type", "application/octet-stream")

        async def iter_and_close():
            try:
                async for chunk in resp.aiter_bytes():
                    yield chunk
            finally:
                await resp.aclose()
                await client.aclose()

        return StreamingResponse(iter_and_close(), media_type=media_type, headers=out_headers)

    @router.websocket("/ws-browser/{code}")
    async def browser_websocket(websocket: WebSocket, code: str):
        await websocket.accept()
        client_entry: Optional[BrowserWSClient] = None
        try:
            # First message MUST be AUTH with valid JWT + room membership
            raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=8.0)
            auth_msg = json.loads(raw_auth)
            if auth_msg.get("type") != "AUTH" or not auth_msg.get("token"):
                await websocket.send_text(json.dumps({"type": "ERROR", "message": "Authentication required"}))
                await websocket.close(code=1008)
                return

            username = verify_jwt_fn(auth_msg["token"])
            with db_session_ctx() as db:
                room = ensure_room_membership_fn(db, code, username)
                host_username = room.creator.username

            mode = "private" if auth_msg.get("mode") == "private" else "shared"
            perms = control_plane.get_or_init_permissions(code, host_username)

            client_entry = BrowserWSClient(
                websocket=websocket,
                room_code=code,
                username=username,
                mode=mode,
            )
            control_plane.clients.setdefault(code, set()).add(client_entry)

            await websocket.send_text(json.dumps({
                "type": "AUTH_OK",
                "username": username,
                "mode": mode,
                "permissions": perms.to_dict(),
            }))
            client_entry.start_sender()

            # Send initial session snapshot + trigger single frame
            try:
                await control_plane._sync_download_perms_to_worker(code, perms)
                state = await control_plane.call_worker(
                    "POST",
                    "/internal/sessions/ensure",
                    json_body={
                        "roomCode": code,
                        "hostUsername": host_username,
                        "isPrivate": mode == "private",
                        "username": username if mode == "private" else "",
                    },
                )
                if mode == "shared":
                    state["permissions"] = perms.to_dict()
                client_entry.enqueue_control(json.dumps({"type": "STATE", **state}))
            except HTTPException as exc:
                client_entry.enqueue_control(json.dumps({
                    "type": "WORKER_STATUS",
                    "connected": False,
                    "message": exc.detail,
                }))

            MAX_ACTION_QUEUE_SIZE = 100
            action_queue: list[tuple[bool, dict]] = []
            action_event = asyncio.Event()

            async def _action_worker() -> None:
                while True:
                    await action_event.wait()
                    action_event.clear()
                    while action_queue:
                        req_private, req_payload = action_queue.pop(0)
                        try:
                            await control_plane.call_worker(
                                "POST",
                                "/internal/sessions/action",
                                json_body={
                                    "roomCode": code,
                                    "hostUsername": host_username,
                                    "isPrivate": req_private,
                                    "username": username if req_private else "",
                                    "actor": username,
                                    "payload": req_payload,
                                },
                            )
                        except HTTPException as exc:
                            client_entry.enqueue_control(json.dumps({"type": "ERROR", "message": exc.detail}))

            action_worker_task = asyncio.create_task(_action_worker())

            while True:
                raw = await websocket.receive_text()
                msg = json.loads(raw)
                msg_type = msg.get("type")

                if msg_type == "SET_MODE":
                    new_mode = "private" if msg.get("mode") == "private" else "shared"
                    client_entry.mode = new_mode
                    client_entry.latest_frame = None
                    try:
                        state = await control_plane.call_worker(
                            "POST",
                            "/internal/sessions/ensure",
                            json_body={
                                "roomCode": code,
                                "hostUsername": host_username,
                                "isPrivate": new_mode == "private",
                                "username": username if new_mode == "private" else "",
                            },
                        )
                        if new_mode == "shared":
                            state["permissions"] = perms.to_dict()
                        client_entry.enqueue_control(json.dumps({"type": "STATE", **state}))
                    except HTTPException as exc:
                        client_entry.enqueue_control(json.dumps({"type": "ERROR", "message": exc.detail}))
                    continue

                if msg_type == "ACTION":
                    is_private = client_entry.mode == "private"
                    with db_session_ctx() as db:
                        ensure_room_membership_fn(db, code, username)

                    if not is_private and perms.controller_username != username:
                        client_entry.enqueue_control(json.dumps({
                            "type": "ERROR",
                            "message": f"Control denied: {perms.controller_username} currently controls the browser.",
                        }))
                        continue

                    action_payload = dict(msg.get("payload") or {})
                    act_name = action_payload.get("action")
                    if action_queue and action_queue[-1][0] == is_private:
                        prev_payload = action_queue[-1][1]
                        prev_name = prev_payload.get("action")
                        if act_name == "mouse_move" and prev_name == "mouse_move":
                            prev_payload["x"] = action_payload.get("x", 0)
                            prev_payload["y"] = action_payload.get("y", 0)
                            action_event.set()
                            continue
                        if act_name == "wheel" and prev_name == "wheel":
                            prev_payload["deltaX"] = float(prev_payload.get("deltaX", 0)) + float(action_payload.get("deltaX", 0))
                            prev_payload["deltaY"] = float(prev_payload.get("deltaY", 0)) + float(action_payload.get("deltaY", 0))
                            action_event.set()
                            continue
                        if act_name == "type_text" and prev_name == "type_text":
                            prev_payload["text"] = str(prev_payload.get("text", "")) + str(action_payload.get("text", ""))
                            action_event.set()
                            continue

                    if len(action_queue) >= MAX_ACTION_QUEUE_SIZE:
                        drop_idx = next(
                            (i for i, (_, p) in enumerate(action_queue) if p.get("action") in ("mouse_move", "wheel")),
                            None,
                        )
                        if drop_idx is not None:
                            action_queue.pop(drop_idx)
                    action_queue.append((is_private, action_payload))
                    action_event.set()
                    continue

        except asyncio.TimeoutError:
            try:
                await websocket.close(code=1008)
            except Exception:
                pass
        except WebSocketDisconnect:
            pass
        except HTTPException as exc:
            try:
                await websocket.send_text(json.dumps({"type": "ERROR", "message": exc.detail}))
                await websocket.close(code=1008)
            except Exception:
                pass
        except Exception as exc:
            try:
                await websocket.send_text(json.dumps({"type": "ERROR", "message": str(exc)}))
                await websocket.close(code=1008)
            except Exception:
                pass
        finally:
            if "action_worker_task" in locals() and action_worker_task:
                action_worker_task.cancel()
            if "action_queue" in locals():
                action_queue.clear()
            if client_entry:
                await client_entry.stop_sender()
                room_set = control_plane.clients.get(code)
                if room_set:
                    room_set.discard(client_entry)
                # Only revert control if user has no remaining shared browser WS in this room
                still_connected = any(
                    c.username == client_entry.username
                    for c in (control_plane.clients.get(code) or set())
                )
                if not still_connected:
                    await control_plane.handle_user_disconnected(code, client_entry.username)

    @router.websocket("/ws-browser/{code}/audio")
    async def browser_audio_websocket(websocket: WebSocket, code: str):
        await websocket.accept()
        audio_entry: Optional[BrowserAudioClient] = None
        try:
            raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=8.0)
            auth_msg = json.loads(raw_auth)
            if auth_msg.get("type") != "AUTH" or not auth_msg.get("token"):
                await websocket.send_text(json.dumps({"type": "ERROR", "message": "Authentication required"}))
                await websocket.close(code=1008)
                return

            username = verify_jwt_fn(auth_msg["token"])
            with db_session_ctx() as db:
                ensure_room_membership_fn(db, code, username)

            mode = "private" if auth_msg.get("mode") == "private" else "shared"
            audio_entry = BrowserAudioClient(
                websocket=websocket,
                room_code=code,
                username=username,
                mode=mode,
            )
            control_plane.audio_clients.setdefault(code, set()).add(audio_entry)
            await websocket.send_text(json.dumps({
                "type": "AUDIO_AUTH_OK",
                "username": username,
                "mode": mode,
            }))
            audio_entry.start_sender()

            while True:
                raw = await websocket.receive_text()
                msg = json.loads(raw)
                if msg.get("type") == "SET_MODE":
                    new_mode = "private" if msg.get("mode") == "private" else "shared"
                    audio_entry.mode = new_mode
                    audio_entry.clear_queue()
                    audio_entry.enqueue_audio(struct.pack("!BId", 2, 0, 0.0))
        except asyncio.TimeoutError:
            try:
                await websocket.close(code=1008)
            except Exception:
                pass
        except WebSocketDisconnect:
            pass
        except HTTPException as exc:
            try:
                await websocket.send_text(json.dumps({"type": "ERROR", "message": exc.detail}))
                await websocket.close(code=1008)
            except Exception:
                pass
        except Exception as exc:
            try:
                await websocket.send_text(json.dumps({"type": "ERROR", "message": str(exc)}))
                await websocket.close(code=1008)
            except Exception:
                pass
        finally:
            if audio_entry:
                await audio_entry.stop_sender()
                room_set = control_plane.audio_clients.get(code)
                if room_set:
                    room_set.discard(audio_entry)

    return router
