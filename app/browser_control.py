import asyncio
import base64
from collections import deque
import json
import logging
import math
import os
import random
import struct
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional, Union

import httpx
import websockets
from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

logger = logging.getLogger("movbee.browser")

BROWSER_WORKER_URL = os.getenv("BROWSER_WORKER_URL", "http://127.0.0.1:8090").rstrip("/")
BROWSER_WORKER_SECRET = os.getenv("BROWSER_WORKER_SECRET", "").strip()


def get_worker_url() -> str:
    return os.getenv("BROWSER_WORKER_URL", BROWSER_WORKER_URL).rstrip("/")


def get_worker_secret() -> str:
    return os.getenv("BROWSER_WORKER_SECRET", BROWSER_WORKER_SECRET).strip()


def is_vercel_runtime() -> bool:
    return os.getenv("VERCEL", "").strip() == "1"


def get_bridge_mode() -> str:
    raw = os.getenv("BROWSER_BRIDGE_MODE", "on_demand").strip().lower()
    return raw if raw in {"on_demand", "eager"} else "on_demand"


def get_bridge_idle_timeout_seconds() -> float:
    raw = os.getenv("BROWSER_BRIDGE_IDLE_TIMEOUT_SECONDS", "60").strip()
    try:
        val = float(raw)
    except ValueError:
        return 60.0
    return max(0.0, val)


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
    full_access_users: set[str] = field(default_factory=set)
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
            "fullAccessUsers": sorted(self.full_access_users),
            "sharedLoginEnabled": self.shared_login_enabled,
            "adBlockingEnabled": self.ad_blocking_enabled,
            "trackerProtectionEnabled": self.tracker_protection_enabled,
            "popupBlockingEnabled": self.popup_blocking_enabled,
            "compatibilityMode": self.compatibility_mode,
        }


VIDEO_FRAME_MAGIC = b"SV"
VIDEO_FRAME_VERSION = 1
VIDEO_FRAME_HDR_STRUCT = struct.Struct("!2sBBHHdIBBB")
VIDEO_FRAME_HDR_SIZE = VIDEO_FRAME_HDR_STRUCT.size  # 23 bytes
VIDEO_FRAME_MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
VIDEO_FRAME_MAX_PACKET_BYTES = VIDEO_FRAME_MAX_PAYLOAD_BYTES + 1024


def _unpack_binary_video_frame(
    raw_packet: bytes,
) -> Optional[tuple[str, bool, str, str, str, int, int, float, int]]:
    if not isinstance(raw_packet, (bytes, bytearray)):
        return None
    pkt_len = len(raw_packet)
    if pkt_len < VIDEO_FRAME_HDR_SIZE or pkt_len > VIDEO_FRAME_MAX_PACKET_BYTES:
        return None
    magic, version, flags, width, height, ts_ms, payload_len, room_len, owner_len, tab_len = (
        VIDEO_FRAME_HDR_STRUCT.unpack_from(raw_packet, 0)
    )
    if magic != VIDEO_FRAME_MAGIC or version != VIDEO_FRAME_VERSION:
        return None
    if flags & 0xF0:
        return None
    fmt_code = (flags >> 1) & 0x03
    if fmt_code not in (0, 1):
        return None
    if width < 1 or width > 4096 or height < 1 or height > 4096:
        return None
    if not math.isfinite(ts_ms) or ts_ms < 0.0:
        return None
    if payload_len < 1 or payload_len > VIDEO_FRAME_MAX_PAYLOAD_BYTES:
        return None
    if room_len < 1 or tab_len < 1:
        return None
    hdr_end = VIDEO_FRAME_HDR_SIZE + room_len + owner_len + tab_len
    if hdr_end + payload_len != pkt_len:
        return None
    off = VIDEO_FRAME_HDR_SIZE
    try:
        room_code = bytes(raw_packet[off : off + room_len]).decode("utf-8")
        off += room_len
        owner_username = bytes(raw_packet[off : off + owner_len]).decode("utf-8") if owner_len else ""
        off += owner_len
        tab_id = bytes(raw_packet[off : off + tab_len]).decode("utf-8")
    except UnicodeDecodeError:
        return None
    is_private = bool(flags & 1)
    is_youtube = bool(flags & 8) and not is_private
    if is_private and not owner_username:
        return None
    fmt_str = "webp" if fmt_code == 1 else "jpeg"
    return room_code, is_private, is_youtube, owner_username, tab_id, fmt_str, width, height, ts_ms, hdr_end


def parse_binary_video_frame(raw_packet: bytes) -> Optional[tuple[str, bool, str, bytes]]:
    unpacked = _unpack_binary_video_frame(raw_packet)
    if unpacked is None:
        return None
    room_code, is_private, _is_yt, owner_username, _tab, _fmt, _w, _h, _ts, _hdr_end = unpacked
    return room_code, is_private, owner_username, bytes(raw_packet)


def binary_video_frame_to_legacy_json(raw_packet: bytes) -> Optional[str]:
    """Convert an SV v1 binary frame to a legacy JSON FRAME payload for pre-Priority-3 control sockets."""
    unpacked = _unpack_binary_video_frame(raw_packet)
    if unpacked is None:
        return None
    room_code, is_private, is_youtube, owner_username, tab_id, fmt_str, width, height, ts_ms, hdr_end = unpacked
    b64_data = base64.b64encode(memoryview(raw_packet)[hdr_end:]).decode("ascii")
    return json.dumps({
        "type": "FRAME",
        "roomCode": room_code,
        "isPrivate": is_private,
        "isYouTube": is_youtube,
        "ownerUsername": owner_username,
        "tabId": tab_id,
        "format": fmt_str,
        "width": width,
        "height": height,
        "timestampMs": ts_ms,
        "data": b64_data,
    })


def _normalize_mode(raw_val: object) -> str:
    if raw_val == "private":
        return "private"
    if raw_val == "youtube":
        return "youtube"
    return "shared"


def _parse_client_id(raw_val: object) -> Optional[str]:
    if not isinstance(raw_val, str):
        return None
    cleaned = raw_val.strip()
    if not cleaned:
        return None
    return cleaned[:128]


def _is_video_already_delivered(
    client: "BrowserWSClient",
    delivered_client_keys: set[tuple[str, str, str]],
    delivered_legacy_keys: set[tuple[str, str]],
) -> bool:
    if client.client_id is not None:
        return (client.username, client.mode, client.client_id) in delivered_client_keys
    return (client.username, client.mode) in delivered_legacy_keys


async def _evict_same_client_sockets(
    room_set: set["BrowserWSClient"],
    new_entry: "BrowserWSClient",
) -> None:
    """Close any prior socket in the same pool for (username, client_id) to prevent duplicate delivery on rapid reconnect."""
    if not new_entry.client_id:
        return
    for existing in list(room_set):
        if (
            existing is not new_entry
            and existing.username == new_entry.username
            and existing.client_id == new_entry.client_id
        ):
            room_set.discard(existing)
            await existing.stop_sender()
            try:
                await existing.websocket.close(code=1000)
            except Exception:
                pass


@dataclass(eq=False)
class BrowserWSClient:
    websocket: WebSocket
    room_code: str
    username: str
    mode: str = "shared"  # "shared" or "private"
    client_id: Optional[str] = None
    supports_binary_video: bool = True
    control_queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=256))
    latest_frame: Optional[Union[str, bytes]] = None
    notify_event: asyncio.Event = field(default_factory=asyncio.Event)
    sender_task: Optional[asyncio.Task] = None
    dropped_frames: int = 0
    alive: bool = True
    telemetry_max_w: int = 1280
    telemetry_decode_ms: float = 0.0
    telemetry_dropped: int = 0
    telemetry_hidden: bool = False
    telemetry_at: float = 0.0

    def start_sender(self) -> None:
        self.alive = True
        if self.sender_task is None:
            self.sender_task = asyncio.create_task(self._sender_loop())

    async def stop_sender(self) -> None:
        self.alive = False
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

    def enqueue_frame(self, frame_payload: Union[str, bytes]) -> None:
        if self.latest_frame is not None:
            self.dropped_frames += 1
        self.latest_frame = frame_payload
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
                    frame_payload = self.latest_frame
                    self.latest_frame = None
                    if isinstance(frame_payload, (bytes, bytearray)):
                        await self.websocket.send_bytes(bytes(frame_payload))
                    else:
                        await self.websocket.send_text(frame_payload)

                # Re-check in case new items arrived while awaiting send_text
                if not self.control_queue.empty() or self.latest_frame is not None:
                    self.notify_event.set()
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        finally:
            self.alive = False


@dataclass(eq=False)
class BrowserAudioClient:
    websocket: WebSocket
    room_code: str
    username: str
    mode: str = "shared"  # "shared" or "private"
    client_id: Optional[str] = None
    audio_queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=48))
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
        self.video_clients: dict[str, set[BrowserWSClient]] = {}
        self.audio_clients: dict[str, set[BrowserAudioClient]] = {}
        self._worker_task: Optional[asyncio.Task] = None
        self._worker_video_task: Optional[asyncio.Task] = None
        self._worker_audio_task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self._http_client: Optional[httpx.AsyncClient] = None
        self._http_client_lock: Optional[asyncio.Lock] = None
        self._worker_events_ws = None
        self._worker_video_ws = None
        self._pending_ws_actions: dict[str, asyncio.Future] = {}
        self.invalid_binary_frames: int = 0
        self.video_frames_forwarded: int = 0
        self.video_bytes_forwarded: int = 0
        self._last_adapt_sent_at: dict[tuple[str, bool, str], float] = {}
        self._last_be_video_drops: dict[tuple[str, bool, str], int] = {}
        self._last_viewer_presence: dict[tuple[str, str, str], int] = {}
        self._shutting_down: bool = False
        self._bridge_lock_state: Optional[tuple[asyncio.AbstractEventLoop, asyncio.Lock]] = None
        self._idle_shutdown_task: Optional[asyncio.Task] = None
        self._last_demand_at: float = 0.0
        self._events_gen: int = 0
        self._video_gen: int = 0
        self._audio_gen: int = 0
        self.worker_events_connected: bool = False
        self.worker_video_connected: bool = False
        self.worker_audio_connected: bool = False
        self.worker_events_last_msg_at: Optional[float] = None
        self.worker_video_last_frame_at: Optional[float] = None
        self.worker_audio_last_pkt_at: Optional[float] = None
        self.worker_reconnect_attempts: dict[str, int] = {"events": 0, "video": 0, "audio": 0}
        self.worker_last_error: dict[str, Optional[str]] = {"events": None, "video": None, "audio": None}

    def _get_bridge_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._bridge_lock_state is None or self._bridge_lock_state[0] is not loop:
            self._bridge_lock_state = (loop, asyncio.Lock())
        return self._bridge_lock_state[1]

    @staticmethod
    def _compute_reconnect_delay(attempt: int, *, base: float = 2.0, cap: float = 30.0) -> float:
        exp_delay = min(cap, base * (2 ** min(max(attempt, 0), 5)))
        jittered = exp_delay * random.uniform(0.8, 1.2)
        return max(0.5, min(cap * 1.2, jittered))

    async def _wait_retry_or_stop(self, delay: float) -> bool:
        stop_ev = self._stop_event
        if stop_ev.is_set():
            return True
        try:
            await asyncio.wait_for(stop_ev.wait(), timeout=delay)
            return True
        except asyncio.TimeoutError:
            return False
        except RuntimeError:
            # Event bound to a previous event loop across isolated test runs
            await asyncio.sleep(min(delay, 0.05))
            return False

    def has_active_browser_clients(self) -> bool:
        return bool(
            any(self.clients.values())
            or any(self.video_clients.values())
            or any(self.audio_clients.values())
        )

    def is_bridge_running(self) -> bool:
        return any(
            task is not None and not task.done()
            for task in (self._worker_task, self._worker_video_task, self._worker_audio_task)
        )

    def get_bridge_health(self) -> dict[str, Any]:
        serverless = is_vercel_runtime()
        return {
            "configured": bool(get_worker_secret()),
            "mode": "serverless" if serverless else get_bridge_mode(),
            "serverlessMode": serverless,
            "backgroundLoopsSupported": not serverless,
            "bridgeActive": self.is_bridge_running(),
            "shuttingDown": self._shutting_down,
            "eventsConnected": self.worker_events_connected,
            "videoConnected": self.worker_video_connected,
            "audioConnected": self.worker_audio_connected,
            "activeControlClients": sum(len(v) for v in self.clients.values()),
            "activeVideoClients": sum(len(v) for v in self.video_clients.values()),
            "activeAudioClients": sum(len(v) for v in self.audio_clients.values()),
            "videoFramesForwarded": self.video_frames_forwarded,
            "invalidBinaryFrames": self.invalid_binary_frames,
            "reconnectAttempts": dict(self.worker_reconnect_attempts),
        }

    def _cancel_idle_shutdown_task(self) -> None:
        task = self._idle_shutdown_task
        self._idle_shutdown_task = None
        if task is not None and not task.done():
            task.cancel()

    def _mark_demand(self) -> None:
        self._last_demand_at = time.monotonic()
        self._cancel_idle_shutdown_task()

    async def sync_viewer_presence(
        self,
        room_code: str,
        mode: str = "shared",
        owner_username: str = "",
        force: bool = False,
    ) -> None:
        ws = self._worker_events_ws
        if ws is None:
            return
        norm_mode = _normalize_mode(mode)
        owner = owner_username if norm_mode == "private" else ""
        key = (room_code, norm_mode, owner)
        visible_count = sum(
            1
            for c in (self.clients.get(room_code) or set())
            if getattr(c, "mode", "shared") == norm_mode
            and (norm_mode != "private" or c.username == owner)
            and not getattr(c, "telemetry_hidden", False)
        )
        prev = self._last_viewer_presence.get(key)
        self._last_viewer_presence[key] = visible_count
        should_emit = (
            force
            or prev is None
            or (prev == 0 and visible_count > 0)
            or (prev > 0 and visible_count == 0)
        )
        if not should_emit:
            return
        try:
            await ws.send(json.dumps({
                "type": "VIEWER_PRESENCE",
                "roomCode": room_code,
                "mode": norm_mode,
                "isPrivate": norm_mode == "private",
                "isYouTube": norm_mode == "youtube",
                "ownerUsername": owner,
                "visibleCount": visible_count,
            }))
        except Exception:
            pass

    async def _maybe_send_adapt_hint(
        self,
        room_code: str,
        is_private: bool,
        owner_username: str = "",
        force: bool = False,
        is_youtube: bool = False,
    ) -> None:
        ws = self._worker_events_ws
        if ws is None:
            return
        now = time.monotonic()
        expected_mode = "private" if is_private else ("youtube" if is_youtube else "shared")
        key = (room_code, expected_mode, owner_username if is_private else "")
        if not force and (now - self._last_adapt_sent_at.get(key, 0.0)) < 1.8:
            return
        self._last_adapt_sent_at[key] = now

        room_clients = self.clients.get(room_code) or set()
        active_max_w = 1280
        max_decode_ms = 0.0
        max_client_drops = 0
        for c in list(room_clients):
            if c.mode != expected_mode or (is_private and c.username != owner_username):
                continue
            if c.telemetry_at > 0.0 and (now - c.telemetry_at) <= 8.0 and not c.telemetry_hidden:
                if c.telemetry_max_w < active_max_w:
                    active_max_w = c.telemetry_max_w
                if c.telemetry_decode_ms > max_decode_ms:
                    max_decode_ms = c.telemetry_decode_ms
                if c.telemetry_dropped > max_client_drops:
                    max_client_drops = c.telemetry_dropped

        total_be_drops = 0
        for vc in list(self.video_clients.get(room_code) or set()):
            if vc.mode == expected_mode and (not is_private or vc.username == owner_username):
                total_be_drops += vc.dropped_frames
        prev_be = self._last_be_video_drops.get(key, total_be_drops)
        self._last_be_video_drops[key] = total_be_drops
        be_delta = max(0, total_be_drops - prev_be)

        try:
            await ws.send(json.dumps({
                "type": "ADAPT_HINT",
                "roomCode": room_code,
                "isPrivate": is_private,
                "isYouTube": is_youtube and not is_private,
                "ownerUsername": owner_username if is_private else "",
                "maxWidth": active_max_w,
                "decodeAvgMs": round(max_decode_ms, 2),
                "droppedRate": max_client_drops,
                "beDroppedDelta": be_delta,
            }))
        except Exception:
            pass

    def _build_http_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=httpx.Timeout(25.0, connect=3.0),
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

    async def prepare_on_demand_bridge(self) -> None:
        """Initialize bridge lifecycle state without spawning idle loops at startup."""
        self._shutting_down = False
        self._stop_event = asyncio.Event()
        self._cancel_idle_shutdown_task()
        if self._http_client_lock is None:
            self._http_client_lock = asyncio.Lock()

    async def _ensure_bridge_tasks_started(self) -> None:
        async with self._get_bridge_lock():
            if self._shutting_down or self._stop_event.is_set():
                return
            if self._worker_task is None or self._worker_task.done():
                self._worker_task = asyncio.create_task(self._worker_events_loop())
            if self._worker_video_task is None or self._worker_video_task.done():
                self._worker_video_task = asyncio.create_task(self._worker_video_loop())
            if self._worker_audio_task is None or self._worker_audio_task.done():
                self._worker_audio_task = asyncio.create_task(self._worker_audio_loop())

    async def ensure_worker_bridge_started(self, *, reason: str = "demand") -> None:
        """Start the 3 worker bridge loops on demand when browser activity begins."""
        if self._shutting_down or self._stop_event.is_set():
            raise HTTPException(
                status_code=503,
                detail="Browser control plane is shutting down.",
            )
        self._mark_demand()
        if is_vercel_runtime():
            # Vercel serverless functions cannot maintain perpetual background WebSocket loops.
            return
        was_running = self.is_bridge_running()
        await self._ensure_bridge_tasks_started()
        if not was_running:
            logger.info("Started on-demand browser worker bridge (reason=%s).", reason)

    def _schedule_idle_shutdown_if_empty(self) -> None:
        if self._shutting_down or get_bridge_mode() != "on_demand":
            return
        if self.has_active_browser_clients() or not self.is_bridge_running():
            return
        idle_timeout = get_bridge_idle_timeout_seconds()
        if idle_timeout <= 0.0:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._cancel_idle_shutdown_task()
        scheduled_at = self._last_demand_at

        async def _idle_watchdog() -> None:
            try:
                await asyncio.sleep(idle_timeout)
                if self._shutting_down or self.has_active_browser_clients():
                    return
                if self._last_demand_at > scheduled_at:
                    return
                await self._pause_idle_bridge()
            except asyncio.CancelledError:
                return

        self._idle_shutdown_task = loop.create_task(_idle_watchdog())

    async def _pause_idle_bridge(self) -> None:
        """Pause worker bridge tasks during idle periods so request-based CPU can throttle cleanly."""
        running_loop = asyncio.get_running_loop()
        async with self._get_bridge_lock():
            if self._shutting_down or self.has_active_browser_clients():
                return
            self._stop_event.set()
            for attr in ("_worker_task", "_worker_video_task", "_worker_audio_task"):
                task = getattr(self, attr)
                if task is not None:
                    task.cancel()
                    if task.get_loop() is running_loop:
                        try:
                            await task
                        except asyncio.CancelledError:
                            pass
                    setattr(self, attr, None)
            self.worker_events_connected = False
            self.worker_video_connected = False
            self.worker_audio_connected = False
            client = self._http_client
            self._http_client = None
            if client is not None and not client.is_closed:
                try:
                    await client.aclose()
                except Exception:
                    pass
            # Reset stop_event because this was an idle pause, not process shutdown
            if not self._shutting_down:
                self._stop_event = asyncio.Event()
            logger.info("Paused idle browser worker bridge loops cleanly.")

    async def start_worker_bridge(self) -> None:
        self._shutting_down = False
        self._stop_event = asyncio.Event()
        self._mark_demand()
        self._http_client_lock = asyncio.Lock()
        try:
            if self._http_client is None or self._http_client.is_closed:
                self._http_client = self._build_http_client()
        except Exception as exc:
            logger.warning(f"Failed to initialize persistent worker HTTP client on startup: {exc}")
            self._http_client = None
        await self._ensure_bridge_tasks_started()

    async def stop_worker_bridge(self) -> None:
        running_loop = asyncio.get_running_loop()
        self._shutting_down = True
        self._stop_event.set()
        idle_task = self._idle_shutdown_task
        self._idle_shutdown_task = None
        if idle_task is not None and not idle_task.done():
            idle_task.cancel()
            if idle_task.get_loop() is running_loop:
                try:
                    await idle_task
                except asyncio.CancelledError:
                    pass
        for attr in ("_worker_task", "_worker_video_task", "_worker_audio_task"):
            task = getattr(self, attr)
            if task is not None:
                task.cancel()
                if task.get_loop() is running_loop:
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                setattr(self, attr, None)
        self.worker_events_connected = False
        self.worker_video_connected = False
        self.worker_audio_connected = False

        # Close active browser control/video/audio WebSocket sessions gracefully on SIGTERM
        for pool in (self.clients, self.video_clients, self.audio_clients):
            for room_code in list(pool.keys()):
                room_set = pool.pop(room_code, set())
                for member in list(room_set):
                    await member.stop_sender()
                    try:
                        await member.websocket.close(code=1001, reason="Server shutting down")
                    except Exception:
                        pass

        client = self._http_client
        self._http_client = None
        self._http_client_lock = None
        if client is not None and not client.is_closed:
            try:
                await client.aclose()
            except Exception as exc:
                logger.warning(f"Failed to close worker HTTP client cleanly: {exc}")

    async def _worker_events_loop(self) -> None:
        self._events_gen += 1
        my_gen = self._events_gen
        attempt = 0
        had_connected_once = False
        while not self._stop_event.is_set() and self._events_gen == my_gen:
            # Preserve test-injected FakeWorkerWS doubles without overwriting
            if self._worker_events_ws is not None and not self.worker_events_connected:
                if await self._wait_retry_or_stop(2.0):
                    break
                continue
            secret = get_worker_secret()
            if not secret:
                delay = self._compute_reconnect_delay(attempt)
                attempt += 1
                if await self._wait_retry_or_stop(delay):
                    break
                continue
            worker_http = get_worker_url()
            ws_url = worker_http.replace("https://", "wss://").replace("http://", "ws://") + "/internal/events"
            connected_at = 0.0
            try:
                try:
                    async with websockets.connect(
                        ws_url,
                        additional_headers={"X-Worker-Secret": secret},
                        ping_interval=15,
                        ping_timeout=10,
                    ) as ws:
                        self._worker_events_ws = ws
                        self.worker_events_connected = True
                        self.worker_reconnect_attempts["events"] = 0
                        self.worker_last_error["events"] = None
                        attempt = 0
                        had_connected_once = True
                        connected_at = time.monotonic()
                        logger.info("Connected to browser worker event stream.")
                        await self.broadcast_worker_status(connected=True)
                        while not self._stop_event.is_set() and self._events_gen == my_gen:
                            raw = await ws.recv()
                            self.worker_events_last_msg_at = time.monotonic()
                            if isinstance(raw, (bytes, bytearray)):
                                await self._route_worker_binary_frame(bytes(raw))
                                continue
                            msg = json.loads(raw)
                            if msg.get("type") == "ACTION_ACK":
                                aid = msg.get("actionId")
                                fut = self._pending_ws_actions.pop(aid, None) if aid else None
                                if fut is not None and not fut.done():
                                    fut.set_result(msg)
                                continue
                            await self._route_worker_event(msg, raw_text=raw if isinstance(raw, str) else None)
                finally:
                    if self._events_gen == my_gen:
                        if self.worker_events_connected or isinstance(self._worker_events_ws, websockets.ClientConnection):
                            self._worker_events_ws = None
                        self.worker_events_connected = False
                    for aid, fut in list(self._pending_ws_actions.items()):
                        self._pending_ws_actions.pop(aid, None)
                        if not fut.done():
                            fut.set_exception(ConnectionError("Browser worker event bridge disconnected"))
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.worker_last_error["events"] = str(exc)
                if connected_at and (time.monotonic() - connected_at) >= 5.0:
                    attempt = 0
                attempt += 1
                self.worker_reconnect_attempts["events"] = attempt
                delay = self._compute_reconnect_delay(attempt - 1)
                logger.warning(
                    "Browser worker event bridge disconnected (%s); retrying in %.1fs (attempt=%d).",
                    exc,
                    delay,
                    attempt,
                )
                if had_connected_once:
                    await self.broadcast_worker_status(
                        connected=False,
                        message="Browser worker disconnected; reconnecting...",
                    )
                if await self._wait_retry_or_stop(delay):
                    break

    async def _worker_video_loop(self) -> None:
        self._video_gen += 1
        my_gen = self._video_gen
        attempt = 0
        while not self._stop_event.is_set() and self._video_gen == my_gen:
            secret = get_worker_secret()
            if not secret:
                delay = self._compute_reconnect_delay(attempt)
                attempt += 1
                if await self._wait_retry_or_stop(delay):
                    break
                continue
            worker_http = get_worker_url()
            ws_url = worker_http.replace("https://", "wss://").replace("http://", "ws://") + "/internal/video"
            connected_at = 0.0
            try:
                try:
                    async with websockets.connect(
                        ws_url,
                        additional_headers={"X-Worker-Secret": secret},
                        ping_interval=15,
                        ping_timeout=10,
                    ) as ws:
                        self._worker_video_ws = ws
                        self.worker_video_connected = True
                        self.worker_reconnect_attempts["video"] = 0
                        self.worker_last_error["video"] = None
                        attempt = 0
                        connected_at = time.monotonic()
                        logger.info("Connected to browser worker dedicated video stream.")
                        while not self._stop_event.is_set() and self._video_gen == my_gen:
                            raw = await ws.recv()
                            self.worker_video_last_frame_at = time.monotonic()
                            if isinstance(raw, (bytes, bytearray)):
                                await self._route_worker_binary_frame(bytes(raw))
                            elif isinstance(raw, str):
                                try:
                                    msg = json.loads(raw)
                                    await self._route_worker_event(msg, raw_text=raw)
                                except Exception:
                                    pass
                finally:
                    if self._video_gen == my_gen:
                        self._worker_video_ws = None
                        self.worker_video_connected = False
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.worker_last_error["video"] = str(exc)
                if connected_at and (time.monotonic() - connected_at) >= 5.0:
                    attempt = 0
                attempt += 1
                self.worker_reconnect_attempts["video"] = attempt
                delay = self._compute_reconnect_delay(attempt - 1)
                logger.debug("Browser worker video bridge disconnected (%s); retrying in %.1fs.", exc, delay)
                if await self._wait_retry_or_stop(delay):
                    break

    async def _reset_connected_audio_clients(self) -> None:
        reset_pkt = struct.pack("!BId", 2, 0, 0.0)
        for room_clients in list(self.audio_clients.values()):
            for client in list(room_clients):
                client.clear_queue()
                if client.sender_task is not None:
                    client.enqueue_audio(reset_pkt)
                else:
                    try:
                        await client.websocket.send_bytes(reset_pkt)
                    except Exception:
                        pass

    async def _worker_audio_loop(self) -> None:
        self._audio_gen += 1
        my_gen = self._audio_gen
        had_connection = False
        attempt = 0
        while not self._stop_event.is_set() and self._audio_gen == my_gen:
            secret = get_worker_secret()
            if not secret:
                delay = self._compute_reconnect_delay(attempt)
                attempt += 1
                if await self._wait_retry_or_stop(delay):
                    break
                continue
            worker_http = get_worker_url()
            ws_url = worker_http.replace("https://", "wss://").replace("http://", "ws://") + "/internal/audio"
            connected_at = 0.0
            try:
                try:
                    async with websockets.connect(
                        ws_url,
                        additional_headers={"X-Worker-Secret": secret},
                        ping_interval=15,
                        ping_timeout=10,
                    ) as ws:
                        self.worker_audio_connected = True
                        self.worker_reconnect_attempts["audio"] = 0
                        self.worker_last_error["audio"] = None
                        attempt = 0
                        connected_at = time.monotonic()
                        logger.info("Connected to browser worker audio stream.")
                        if had_connection:
                            await self._reset_connected_audio_clients()
                        had_connection = True
                        while not self._stop_event.is_set() and self._audio_gen == my_gen:
                            raw = await ws.recv()
                            self.worker_audio_last_pkt_at = time.monotonic()
                            if not isinstance(raw, (bytes, bytearray)) or len(raw) < 2:
                                continue
                            (hdr_len,) = struct.unpack("!H", raw[:2])
                            if hdr_len == 0xFFFF and len(raw) >= 18:
                                ver, flags, seq, ts_ms, room_len, owner_len = struct.unpack("!BBIdBB", raw[2:18])
                                off = 18
                                if ver != 1 or len(raw) < off + room_len + owner_len:
                                    continue
                                room_code = bytes(raw[off : off + room_len]).decode("utf-8")
                                off += room_len
                                owner_username = bytes(raw[off : off + owner_len]).decode("utf-8") if owner_len else ""
                                off += owner_len
                                await self._route_worker_audio_fields(
                                    room_code=room_code,
                                    is_private=bool(flags & 1),
                                    owner_username=owner_username,
                                    is_reset=bool(flags & 2),
                                    seq=seq,
                                    ts_ms=ts_ms,
                                    opus_bytes=bytes(raw[off:]),
                                    is_youtube=bool(flags & 4),
                                )
                            else:
                                if len(raw) < 2 + hdr_len:
                                    continue
                                meta = json.loads(raw[2 : 2 + hdr_len].decode("utf-8"))
                                opus_bytes = bytes(raw[2 + hdr_len :])
                                await self._route_worker_audio(meta, opus_bytes)
                finally:
                    if self._audio_gen == my_gen:
                        self.worker_audio_connected = False
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.worker_last_error["audio"] = str(exc)
                if connected_at and (time.monotonic() - connected_at) >= 5.0:
                    attempt = 0
                attempt += 1
                self.worker_reconnect_attempts["audio"] = attempt
                delay = self._compute_reconnect_delay(attempt - 1)
                logger.debug("Browser worker audio bridge disconnected (%s); retrying in %.1fs.", exc, delay)
                if await self._wait_retry_or_stop(delay):
                    break

    async def _route_worker_audio_fields(
        self,
        *,
        room_code: str,
        is_private: bool,
        owner_username: str,
        is_reset: bool,
        seq: int,
        ts_ms: float,
        opus_bytes: bytes,
        is_youtube: bool = False,
    ) -> None:
        if not room_code:
            return
        room_audio_clients = self.audio_clients.get(room_code)
        if not room_audio_clients:
            return
        msg_type = 2 if is_reset else 1
        packet = struct.pack("!BId", msg_type, seq & 0xFFFFFFFF, float(ts_ms)) + opus_bytes
        expected_mode = "private" if is_private else ("youtube" if is_youtube else "shared")

        for client in list(room_audio_clients):
            if client.mode != expected_mode or (is_private and client.username != owner_username):
                continue
            if client.sender_task is not None:
                client.enqueue_audio(packet)
            else:
                try:
                    await client.websocket.send_bytes(packet)
                except Exception:
                    pass

    async def _route_worker_audio(self, meta: dict, opus_bytes: bytes) -> None:
        await self._route_worker_audio_fields(
            room_code=meta.get("roomCode", ""),
            is_private=bool(meta.get("isPrivate", False)),
            owner_username=meta.get("ownerUsername", ""),
            is_reset=bool(meta.get("reset", False)),
            seq=int(meta.get("seq", 0)),
            ts_ms=float(meta.get("tsMs", 0.0)),
            opus_bytes=opus_bytes,
            is_youtube=bool(meta.get("isYouTube", False)),
        )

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

    async def _route_worker_binary_frame(self, raw_packet: bytes) -> None:
        unpacked = _unpack_binary_video_frame(raw_packet)
        if unpacked is None:
            self.invalid_binary_frames += 1
            return
        room_code, is_private, is_youtube, owner_username, _t, _f, _w, _h, _ts, _he = unpacked
        frame_bytes = bytes(raw_packet)
        expected_mode = "private" if is_private else ("youtube" if is_youtube else "shared")
        self.video_frames_forwarded += 1
        self.video_bytes_forwarded += len(raw_packet)

        delivered_client_keys: set[tuple[str, str, str]] = set()
        delivered_legacy_keys: set[tuple[str, str]] = set()
        room_video_clients = self.video_clients.get(room_code)
        if room_video_clients:
            for vclient in list(room_video_clients):
                if not vclient.alive:
                    continue
                if vclient.mode != expected_mode or (is_private and vclient.username != owner_username):
                    continue
                if vclient.client_id is not None:
                    delivered_client_keys.add((vclient.username, vclient.mode, vclient.client_id))
                else:
                    delivered_legacy_keys.add((vclient.username, vclient.mode))
                if vclient.sender_task is not None:
                    vclient.enqueue_frame(frame_bytes)
                else:
                    try:
                        await vclient.websocket.send_bytes(frame_bytes)
                    except Exception:
                        vclient.alive = False

        room_clients = self.clients.get(room_code)
        if not room_clients:
            return
        legacy_json_checked = False
        legacy_json_payload: Optional[str] = None
        for client in list(room_clients):
            if client.mode != expected_mode or (is_private and client.username != owner_username):
                continue
            if _is_video_already_delivered(client, delivered_client_keys, delivered_legacy_keys):
                continue
            payload_to_send: Union[str, bytes]
            if client.supports_binary_video:
                payload_to_send = frame_bytes
            else:
                if not legacy_json_checked:
                    legacy_json_checked = True
                    legacy_json_payload = binary_video_frame_to_legacy_json(frame_bytes)
                if legacy_json_payload is None:
                    continue
                payload_to_send = legacy_json_payload
            if client.sender_task is not None:
                client.enqueue_frame(payload_to_send)
            else:
                try:
                    if isinstance(payload_to_send, (bytes, bytearray)):
                        await client.websocket.send_bytes(bytes(payload_to_send))
                    else:
                        await client.websocket.send_text(payload_to_send)
                except Exception:
                    pass

    async def _route_worker_event(self, msg: dict, raw_text: Optional[str] = None) -> None:
        room_code = msg.get("roomCode")
        if not room_code:
            return
        is_private = bool(msg.get("isPrivate", False))
        is_youtube = bool(msg.get("isYouTube", False)) and not is_private
        expected_mode = "private" if is_private else ("youtube" if is_youtube else "shared")
        owner_username = msg.get("ownerUsername", "")
        msg_type = msg.get("type", "")

        # Enrich shared/youtube STATE with authoritative room permissions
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

        delivered_client_keys: set[tuple[str, str, str]] = set()
        delivered_legacy_keys: set[tuple[str, str]] = set()
        if msg_type == "FRAME":
            room_video_clients = self.video_clients.get(room_code)
            if room_video_clients:
                for vclient in list(room_video_clients):
                    if not vclient.alive:
                        continue
                    if vclient.mode != expected_mode or (is_private and vclient.username != owner_username):
                        continue
                    if vclient.client_id is not None:
                        delivered_client_keys.add((vclient.username, vclient.mode, vclient.client_id))
                    else:
                        delivered_legacy_keys.add((vclient.username, vclient.mode))
                    if vclient.sender_task is not None:
                        vclient.enqueue_frame(encoded)
                    else:
                        try:
                            await vclient.websocket.send_text(encoded)
                        except Exception:
                            vclient.alive = False

        room_clients = self.clients.get(room_code)
        if not room_clients:
            return

        for client in list(room_clients):
            if client.mode != expected_mode or (is_private and client.username != owner_username):
                continue
            if not is_private:
                # Download ready tokens only sent to the actor who initiated and is authorized
                if msg_type == "DOWNLOAD_EVENT" and msg.get("status") == "ready":
                    if client.username != msg.get("actor"):
                        continue

            if msg_type == "FRAME" and _is_video_already_delivered(
                client, delivered_client_keys, delivered_legacy_keys
            ):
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

    async def set_full_access_user(
        self,
        room_code: str,
        host_username: str,
        target_username: str,
        enabled: bool,
    ) -> None:
        perms = self.get_or_init_permissions(room_code, host_username)
        if enabled:
            perms.full_access_users.add(target_username)
        else:
            perms.full_access_users.discard(target_username)
            if perms.controller_username == target_username and target_username != perms.host_username:
                perms.controller_username = perms.host_username
        await self.broadcast_permissions(room_code)

    async def handle_user_kicked(self, room_code: str, username: str) -> None:
        perms = self.permissions.get(room_code)
        if perms:
            perms.download_allowed_users.discard(username)
            perms.full_access_users.discard(username)
            if perms.controller_username == username:
                perms.controller_username = perms.host_username
            try:
                await self._sync_download_perms_to_worker(room_code, perms)
            except Exception:
                pass
            await self.broadcast_permissions(room_code)

        # Close kicked user's browser, video, and audio websockets and private session
        for pool in (self.clients, self.video_clients, self.audio_clients):
            room_set = pool.get(room_code, set())
            for member in list(room_set):
                if member.username == username:
                    room_set.discard(member)
                    await member.stop_sender()
                    try:
                        await member.websocket.close(code=1008)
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
        for pool in (self.clients, self.video_clients, self.audio_clients):
            room_set = pool.pop(room_code, set())
            for member in list(room_set):
                await member.stop_sender()
                try:
                    await member.websocket.close(code=1000)
                except Exception:
                    pass
        try:
            await asyncio.wait_for(
                self.call_worker("DELETE", f"/internal/sessions/{room_code}"),
                timeout=1.5,
            )
        except Exception:
            pass
        self._schedule_idle_shutdown_if_empty()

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

    async def dispatch_action(
        self,
        *,
        room_code: str,
        host_username: str,
        is_private: bool,
        is_youtube: bool = False,
        username: str,
        actor: str,
        payload: dict[str, Any],
        wait_for_ack: Optional[bool] = None,
        queue_wait_ms: Optional[float] = None,
        client_sent_at_ms: Optional[float] = None,
    ) -> dict[str, Any]:
        action_id = uuid.uuid4().hex
        act_name = str(payload.get("action") or "")
        expect_ack = True if wait_for_ack is None else bool(wait_for_ack)
        ws = self._worker_events_ws
        if ws is not None:
            loop = asyncio.get_running_loop()
            t_send = time.perf_counter()
            ws_envelope: dict[str, Any] = {
                "type": "ACTION",
                "actionId": action_id,
                "roomCode": room_code,
                "hostUsername": host_username,
                "isPrivate": is_private,
                "isYouTube": is_youtube and not is_private,
                "username": username,
                "actor": actor,
                "payload": payload,
            }
            if not expect_ack:
                ws_envelope["noAck"] = True
                try:
                    await ws.send(json.dumps(ws_envelope))
                    send_ms = (time.perf_counter() - t_send) * 1000.0
                    self._log_action_perf(
                        room_code=room_code,
                        action=act_name,
                        transport="ws_no_ack",
                        queue_wait_ms=queue_wait_ms,
                        ack_rtt_ms=send_ms,
                        worker_exec_ms=None,
                        client_sent_at_ms=client_sent_at_ms,
                    )
                    return {"ok": True, "actionId": action_id, "noAck": True}
                except (ConnectionError, websockets.WebSocketException):
                    pass
                except Exception:
                    pass
            else:
                fut: asyncio.Future = loop.create_future()
                self._pending_ws_actions[action_id] = fut
                try:
                    await ws.send(json.dumps(ws_envelope))
                    ack = await asyncio.wait_for(fut, timeout=25.0)
                    ack_rtt_ms = (time.perf_counter() - t_send) * 1000.0
                    self._log_action_perf(
                        room_code=room_code,
                        action=act_name,
                        transport="ws_ack",
                        queue_wait_ms=queue_wait_ms,
                        ack_rtt_ms=ack_rtt_ms,
                        worker_exec_ms=ack.get("execMs"),
                        client_sent_at_ms=client_sent_at_ms,
                    )
                    if ack.get("ok"):
                        return ack
                    raise HTTPException(
                        status_code=int(ack.get("status") or 400),
                        detail=ack.get("error") or "Browser action failed",
                    )
                except HTTPException:
                    raise
                except (ConnectionError, asyncio.TimeoutError, websockets.WebSocketException):
                    pass
                except Exception:
                    pass
                finally:
                    self._pending_ws_actions.pop(action_id, None)

        if expect_ack or ws is not None:
            if not self._shutting_down:
                self._mark_demand()
        t_http = time.perf_counter()
        res = await self.call_worker(
            "POST",
            "/internal/sessions/action",
            json_body={
                "roomCode": room_code,
                "hostUsername": host_username,
                "isPrivate": is_private,
                "isYouTube": is_youtube and not is_private,
                "username": username,
                "actor": actor,
                "payload": payload,
                "actionId": action_id,
                "includeState": False,
            },
        )
        self._log_action_perf(
            room_code=room_code,
            action=act_name,
            transport="http_fallback",
            queue_wait_ms=queue_wait_ms,
            ack_rtt_ms=(time.perf_counter() - t_http) * 1000.0,
            worker_exec_ms=None,
            client_sent_at_ms=client_sent_at_ms,
        )
        return res

    @staticmethod
    def _log_action_perf(
        *,
        room_code: str,
        action: str,
        transport: str,
        queue_wait_ms: Optional[float],
        ack_rtt_ms: Optional[float],
        worker_exec_ms: Any,
        client_sent_at_ms: Optional[float],
    ) -> None:
        q_ms = round(queue_wait_ms, 2) if queue_wait_ms is not None else None
        rtt_ms = round(ack_rtt_ms, 2) if ack_rtt_ms is not None else None
        is_slow = (rtt_ms is not None and rtt_ms >= 100.0) or (q_ms is not None and q_ms >= 25.0)
        log_fn = logger.info if is_slow else logger.debug
        log_fn(
            "[PerfAction] room=%s action=%s transport=%s clientSentAtMs=%s queueWaitMs=%s ackRttMs=%s workerExecMs=%s",
            room_code,
            action,
            transport,
            client_sent_at_ms,
            q_ms,
            rtt_ms,
            worker_exec_ms,
        )


class ControlGrantRequest(BaseModel):
    targetUsername: str


class DownloadPermissionRequest(BaseModel):
    targetUsername: str
    allowed: bool


class BrowserPolicyRequest(BaseModel):
    isPrivate: bool = False
    isYouTube: bool = False
    adBlockingEnabled: Optional[bool] = None
    trackerProtectionEnabled: Optional[bool] = None
    popupBlockingEnabled: Optional[bool] = None
    compatibilityMode: Optional[str] = None
    sharedLoginEnabled: Optional[bool] = None


class BrowserActionHttpRequest(BaseModel):
    isPrivate: bool = False
    isYouTube: bool = False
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
    ensure_room_membership_fn: Callable[[str, str], Awaitable[Any]],
    require_room_creator_fn: Callable[[str, dict], Awaitable[Any]],
    get_active_members_fn: Callable[[str], Awaitable[set[str]]],
    has_room_full_access_fn: Optional[Callable[[str, str], Awaitable[bool]]] = None,
) -> APIRouter:
    router = APIRouter()

    def _extract_host_username(room_obj: Any) -> str:
        if isinstance(room_obj, dict):
            return str((room_obj.get("creator") or {}).get("username") or "")
        creator = getattr(room_obj, "creator", None)
        return str(getattr(creator, "username", "") or "")

    @router.post("/api/rooms/{code}/browser/session")
    async def ensure_browser_session(
        code: str,
        isPrivate: bool = Query(False),
        isYouTube: bool = Query(False),
        user: dict = Depends(get_current_user),
    ):
        room = await ensure_room_membership_fn(code, user["username"])
        host_username = _extract_host_username(room)

        eff_youtube = bool(isYouTube and not isPrivate)
        perms = control_plane.get_or_init_permissions(code, host_username)
        await control_plane.ensure_worker_bridge_started(reason="http:ensure_session")
        await control_plane._sync_download_perms_to_worker(code, perms)

        state = await control_plane.call_worker(
            "POST",
            "/internal/sessions/ensure",
            json_body={
                "roomCode": code,
                "hostUsername": host_username,
                "isPrivate": isPrivate,
                "isYouTube": eff_youtube,
                "username": user["username"] if isPrivate else "",
                "downloadAllowedUsers": sorted(perms.download_allowed_users),
            },
        )
        if not isPrivate:
            state["permissions"] = perms.to_dict()
        return state

    @router.delete("/api/rooms/{code}/browser/session")
    async def close_browser_session(
        code: str,
        isPrivate: bool = Query(False),
        isYouTube: bool = Query(False),
        user: dict = Depends(get_current_user),
    ):
        if isPrivate:
            await ensure_room_membership_fn(code, user["username"])
        else:
            await require_room_creator_fn(code, user)

        eff_youtube = bool(isYouTube and not isPrivate)
        target_mode = "private" if isPrivate else ("youtube" if eff_youtube else "shared")
        target_user = user["username"] if isPrivate else ""
        control_plane._last_viewer_presence.pop((code, target_mode, target_user), None)
        for pool in (control_plane.clients, control_plane.video_clients, control_plane.audio_clients):
            room_set = pool.get(code)
            if not room_set:
                continue
            for member in list(room_set):
                if getattr(member, "mode", "shared") == target_mode and (not isPrivate or member.username == target_user):
                    room_set.discard(member)
                    await member.stop_sender()
                    try:
                        await member.websocket.close(code=1000)
                    except Exception:
                        pass

        res = await control_plane.call_worker(
            "DELETE",
            f"/internal/sessions/{code}",
            params={
                "isPrivate": "true" if isPrivate else "false",
                "isYouTube": "true" if eff_youtube else "false",
                "username": target_user,
            },
        )
        control_plane._schedule_idle_shutdown_if_empty()
        return res

    @router.get("/api/rooms/{code}/browser/permissions")
    async def get_browser_permissions(code: str, user: dict = Depends(get_current_user)):
        room = await ensure_room_membership_fn(code, user["username"])
        host_username = _extract_host_username(room)
        perms = control_plane.get_or_init_permissions(code, host_username)
        return perms.to_dict()

    @router.post("/api/rooms/{code}/browser/control/grant")
    async def grant_browser_control(
        code: str,
        req: ControlGrantRequest,
        user: dict = Depends(get_current_user),
    ):
        room = await require_room_creator_fn(code, user)
        host_username = _extract_host_username(room)
        members = await get_active_members_fn(code)

        target = req.targetUsername.strip()
        if target not in members and target != host_username:
            raise HTTPException(status_code=400, detail="Target user is not an active member of this room.")

        perms = control_plane.get_or_init_permissions(code, host_username)
        perms.controller_username = target
        await control_plane.broadcast_permissions(code)
        return perms.to_dict()

    @router.post("/api/rooms/{code}/browser/control/revoke")
    async def revoke_browser_control(code: str, user: dict = Depends(get_current_user)):
        room = await require_room_creator_fn(code, user)
        host_username = _extract_host_username(room)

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
        room = await require_room_creator_fn(code, user)
        host_username = _extract_host_username(room)
        members = await get_active_members_fn(code)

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

        await control_plane.ensure_worker_bridge_started(reason="http:download_permission")
        await control_plane._sync_download_perms_to_worker(code, perms)
        await control_plane.broadcast_permissions(code)
        return perms.to_dict()

    @router.post("/api/rooms/{code}/browser/policy")
    async def update_browser_policy(
        code: str,
        req: BrowserPolicyRequest,
        user: dict = Depends(get_current_user),
    ):
        if req.isPrivate:
            room = await ensure_room_membership_fn(code, user["username"])
        else:
            room = await require_room_creator_fn(code, user)
        host_username = _extract_host_username(room)

        eff_youtube = bool(req.isYouTube and not req.isPrivate)
        perms = control_plane.get_or_init_permissions(code, host_username)
        policy_dict = {
            k: v
            for k, v in req.model_dump().items()
            if k not in ("isPrivate", "isYouTube") and v is not None
        }

        if not req.isPrivate and not eff_youtube:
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

        await control_plane.ensure_worker_bridge_started(reason="http:policy")
        state = await control_plane.call_worker(
            "POST",
            "/internal/sessions/policy",
            json_body={
                "roomCode": code,
                "isPrivate": req.isPrivate,
                "isYouTube": eff_youtube,
                "username": user["username"] if req.isPrivate else "",
                "policy": policy_dict,
            },
        )
        if not req.isPrivate:
            state["permissions"] = perms.to_dict()
            if not eff_youtube:
                await control_plane.broadcast_permissions(code)
        return state

    @router.post("/api/rooms/{code}/browser/history/clear")
    async def clear_shared_history(
        code: str,
        isYouTube: bool = Query(False),
        user: dict = Depends(get_current_user),
    ):
        room = await require_room_creator_fn(code, user)
        host_username = _extract_host_username(room)

        perms = control_plane.get_or_init_permissions(code, host_username)
        await control_plane.ensure_worker_bridge_started(reason="http:clear_history")
        state = await control_plane.call_worker(
            "POST",
            "/internal/sessions/history/clear",
            params={"roomCode": code, "isYouTube": "true" if isYouTube else "false"},
        )
        state["permissions"] = perms.to_dict()
        return state

    @router.post("/api/rooms/{code}/browser/action")
    async def perform_browser_action(
        code: str,
        req: BrowserActionHttpRequest,
        user: dict = Depends(get_current_user),
    ):
        room = await ensure_room_membership_fn(code, user["username"])
        host_username = _extract_host_username(room)

        eff_youtube = bool(req.isYouTube and not req.isPrivate)
        perms = control_plane.get_or_init_permissions(code, host_username)
        has_http_full_access = (
            user["username"] in perms.full_access_users
            or (
                has_room_full_access_fn is not None
                and await has_room_full_access_fn(code, user["username"])
            )
        )
        if not req.isPrivate and perms.controller_username != user["username"] and not has_http_full_access:
            raise HTTPException(
                status_code=403,
                detail=f"Browser is currently controlled by {perms.controller_username}.",
            )

        payload = {k: v for k, v in req.model_dump().items() if k not in ("isPrivate", "isYouTube") and v is not None}
        await control_plane.ensure_worker_bridge_started(reason="http:action")
        res = await control_plane.call_worker(
            "POST",
            "/internal/sessions/action",
            json_body={
                "roomCode": code,
                "hostUsername": host_username,
                "isPrivate": req.isPrivate,
                "isYouTube": eff_youtube,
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
        room = await ensure_room_membership_fn(code, user["username"])
        host_username = _extract_host_username(room)

        perms = control_plane.get_or_init_permissions(code, host_username)
        if user["username"] != host_username and user["username"] not in perms.download_allowed_users:
            raise HTTPException(status_code=403, detail="Unauthorized: Host has not granted download permission.")

        worker_url = f"{get_worker_url()}/internal/downloads/{download_id}"
        headers = worker_headers()

        client = httpx.AsyncClient(timeout=60.0)
        try:
            req = client.build_request(
                "GET",
                worker_url,
                headers=headers,
                params={"roomCode": code, "username": user["username"]},
            )
            resp = await client.send(req, stream=True)
        except Exception as exc:
            await client.aclose()
            raise HTTPException(status_code=502, detail=f"Failed to fetch download from worker: {exc}")
        if resp.status_code != 200:
            try:
                detail = (await resp.aread()).decode("utf-8", errors="ignore")
            finally:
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
        if "token" in websocket.query_params:
            await websocket.send_text(json.dumps({"type": "ERROR", "message": "Authentication tokens are not permitted in WebSocket URLs."}))
            await websocket.close(code=1008)
            return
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
            room = await ensure_room_membership_fn(code, username)
            host_username = _extract_host_username(room)

            mode = _normalize_mode(auth_msg.get("mode"))
            client_id = _parse_client_id(auth_msg.get("clientId"))
            supports_binary_video = bool(auth_msg.get("binaryVideo")) or (client_id is not None)
            perms = control_plane.get_or_init_permissions(code, host_username)
            if username != host_username and has_room_full_access_fn is not None:
                if await has_room_full_access_fn(code, username):
                    perms.full_access_users.add(username)
                else:
                    perms.full_access_users.discard(username)

            room_ctrl_set = control_plane.clients.setdefault(code, set())
            client_entry = BrowserWSClient(
                websocket=websocket,
                room_code=code,
                username=username,
                mode=mode,
                client_id=client_id,
                supports_binary_video=supports_binary_video,
            )
            room_ctrl_set.add(client_entry)
            await _evict_same_client_sockets(room_ctrl_set, client_entry)

            auth_ok_payload: dict[str, Any] = {
                "type": "AUTH_OK",
                "username": username,
                "mode": mode,
                "permissions": perms.to_dict(),
            }
            if client_id is not None:
                auth_ok_payload["clientId"] = client_id
            await websocket.send_text(json.dumps(auth_ok_payload))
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
                        "isYouTube": mode == "youtube",
                        "username": username if mode == "private" else "",
                        "downloadAllowedUsers": sorted(perms.download_allowed_users),
                    },
                )
                if mode in ("shared", "youtube"):
                    state["permissions"] = perms.to_dict()
                client_entry.enqueue_control(json.dumps({"type": "STATE", **state}))
                await control_plane.sync_viewer_presence(
                    room_code=code,
                    mode=mode,
                    owner_username=username if mode == "private" else "",
                )
            except HTTPException as exc:
                client_entry.enqueue_control(json.dumps({
                    "type": "WORKER_STATUS",
                    "connected": False,
                    "message": exc.detail,
                }))
            await control_plane.ensure_worker_bridge_started(reason=f"ws:control:{code}")

            MAX_ACTION_QUEUE_SIZE = 100
            _NON_BLOCKING_NAV_ACTIONS = {"navigate", "reload", "back", "forward"}
            # Tuple: (mode, payload, enqueued_perf_s, client_sent_at_ms)
            action_queue: deque[tuple[str, dict, float, Optional[float]]] = deque()
            action_event = asyncio.Event()
            bg_dispatch_tasks: set[asyncio.Task] = set()

            async def _dispatch_one(
                req_mode: str,
                req_payload: dict,
                queue_wait_ms: float,
                client_sent_at_ms: Optional[float],
            ) -> None:
                act_name = req_payload.get("action")
                req_private = req_mode == "private"
                req_youtube = req_mode == "youtube"
                try:
                    await control_plane.dispatch_action(
                        room_code=code,
                        host_username=host_username,
                        is_private=req_private,
                        is_youtube=req_youtube,
                        username=username if req_private else "",
                        actor=username,
                        payload=req_payload,
                        wait_for_ack=(act_name != "mouse_move"),
                        queue_wait_ms=queue_wait_ms,
                        client_sent_at_ms=client_sent_at_ms,
                    )
                except HTTPException as exc:
                    client_entry.enqueue_control(json.dumps({"type": "ERROR", "message": exc.detail}))

            async def _action_worker() -> None:
                while True:
                    await action_event.wait()
                    action_event.clear()
                    while action_queue:
                        req_mode, req_payload, enqueued_at, client_sent_at_ms = action_queue.popleft()
                        queue_wait_ms = (time.perf_counter() - enqueued_at) * 1000.0
                        act_name = req_payload.get("action")
                        if act_name in _NON_BLOCKING_NAV_ACTIONS:
                            t = asyncio.create_task(
                                _dispatch_one(req_mode, req_payload, queue_wait_ms, client_sent_at_ms)
                            )
                            bg_dispatch_tasks.add(t)
                            t.add_done_callback(bg_dispatch_tasks.discard)
                            continue
                        await _dispatch_one(req_mode, req_payload, queue_wait_ms, client_sent_at_ms)

            action_worker_task = asyncio.create_task(_action_worker())

            while True:
                raw = await websocket.receive_text()
                msg = json.loads(raw)
                msg_type = msg.get("type")

                if msg_type == "SET_MODE":
                    old_mode = client_entry.mode
                    new_mode = _normalize_mode(msg.get("mode"))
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
                                "isYouTube": new_mode == "youtube",
                                "username": username if new_mode == "private" else "",
                                "downloadAllowedUsers": sorted(perms.download_allowed_users),
                            },
                        )
                        if new_mode in ("shared", "youtube"):
                            state["permissions"] = perms.to_dict()
                        client_entry.enqueue_control(json.dumps({"type": "STATE", **state}))
                        if old_mode != new_mode:
                            await control_plane.sync_viewer_presence(
                                room_code=code,
                                mode=old_mode,
                                owner_username=username if old_mode == "private" else "",
                            )
                        await control_plane.sync_viewer_presence(
                            room_code=code,
                            mode=new_mode,
                            owner_username=username if new_mode == "private" else "",
                        )
                    except HTTPException as exc:
                        client_entry.enqueue_control(json.dumps({"type": "ERROR", "message": exc.detail}))
                    continue

                if msg_type == "CLIENT_TELEMETRY":
                    is_private = client_entry.mode == "private"
                    is_youtube = client_entry.mode == "youtube"
                    try:
                        raw_w = int(msg.get("maxWidth", 1280))
                    except Exception:
                        raw_w = 1280
                    try:
                        raw_dec = float(msg.get("decodeAvgMs", 0.0))
                    except Exception:
                        raw_dec = 0.0
                    try:
                        raw_drp = int(msg.get("dropped", 0))
                    except Exception:
                        raw_drp = 0
                    client_entry.telemetry_max_w = max(320, min(1280, raw_w))
                    client_entry.telemetry_decode_ms = max(0.0, min(1000.0, raw_dec))
                    client_entry.telemetry_dropped = max(0, min(1000, raw_drp))
                    client_entry.telemetry_hidden = bool(msg.get("hidden", False))
                    client_entry.telemetry_at = time.monotonic()
                    await control_plane._maybe_send_adapt_hint(
                        room_code=code,
                        is_private=is_private,
                        is_youtube=is_youtube,
                        owner_username=username if is_private else "",
                    )
                    await control_plane.sync_viewer_presence(
                        room_code=code,
                        mode=client_entry.mode,
                        owner_username=username if is_private else "",
                    )
                    continue

                if msg_type == "ACTION":
                    cur_mode = client_entry.mode
                    is_private = cur_mode == "private"
                    await ensure_room_membership_fn(code, username)

                    has_ws_full_access = (
                        username in perms.full_access_users
                        or (
                            has_room_full_access_fn is not None
                            and await has_room_full_access_fn(code, username)
                        )
                    )
                    if not is_private and perms.controller_username != username and not has_ws_full_access:
                        client_entry.enqueue_control(json.dumps({
                            "type": "ERROR",
                            "message": f"Control denied: {perms.controller_username} currently controls the browser.",
                        }))
                        continue

                    action_payload = dict(msg.get("payload") or {})
                    act_name = action_payload.get("action")
                    raw_sent_at = msg.get("clientSentAtMs")
                    client_sent_at_ms = float(raw_sent_at) if isinstance(raw_sent_at, (int, float)) else None
                    now_perf = time.perf_counter()

                    if action_queue and action_queue[-1][0] == cur_mode:
                        prev_mode, prev_payload, _prev_enq, _prev_cs = action_queue[-1]
                        prev_name = prev_payload.get("action")
                        if act_name == "mouse_move" and prev_name == "mouse_move":
                            prev_payload["x"] = action_payload.get("x", 0)
                            prev_payload["y"] = action_payload.get("y", 0)
                            action_queue[-1] = (prev_mode, prev_payload, now_perf, client_sent_at_ms)
                            action_event.set()
                            continue
                        if act_name == "wheel" and prev_name == "wheel":
                            prev_payload["deltaX"] = float(prev_payload.get("deltaX", 0)) + float(action_payload.get("deltaX", 0))
                            prev_payload["deltaY"] = float(prev_payload.get("deltaY", 0)) + float(action_payload.get("deltaY", 0))
                            action_queue[-1] = (prev_mode, prev_payload, now_perf, client_sent_at_ms)
                            action_event.set()
                            continue
                        if act_name == "type_text" and prev_name == "type_text":
                            prev_payload["text"] = str(prev_payload.get("text", "")) + str(action_payload.get("text", ""))
                            action_queue[-1] = (prev_mode, prev_payload, now_perf, client_sent_at_ms)
                            action_event.set()
                            continue

                    if len(action_queue) >= MAX_ACTION_QUEUE_SIZE:
                        drop_idx = next(
                            (i for i, item in enumerate(action_queue) if item[1].get("action") == "mouse_move"),
                            None,
                        )
                        if drop_idx is None:
                            drop_idx = next(
                                (i for i, item in enumerate(action_queue) if item[1].get("action") == "wheel"),
                                None,
                            )
                        if drop_idx is not None:
                            del action_queue[drop_idx]
                        elif action_queue:
                            action_queue.popleft()
                    action_queue.append((cur_mode, action_payload, now_perf, client_sent_at_ms))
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
            if "bg_dispatch_tasks" in locals():
                for t in list(bg_dispatch_tasks):
                    t.cancel()
                bg_dispatch_tasks.clear()
            if "action_queue" in locals():
                action_queue.clear()
            if client_entry:
                await client_entry.stop_sender()
                room_set = control_plane.clients.get(code)
                if room_set:
                    room_set.discard(client_entry)
                    if not room_set:
                        control_plane.clients.pop(code, None)
                # Only revert control if user has no remaining shared browser WS in this room
                still_connected = any(
                    c.username == client_entry.username
                    for c in (control_plane.clients.get(code) or set())
                )
                await control_plane._maybe_send_adapt_hint(
                    room_code=code,
                    is_private=(client_entry.mode == "private"),
                    is_youtube=(client_entry.mode == "youtube"),
                    owner_username=client_entry.username if client_entry.mode == "private" else "",
                    force=True,
                )
                await control_plane.sync_viewer_presence(
                    room_code=code,
                    mode=client_entry.mode,
                    owner_username=client_entry.username if client_entry.mode == "private" else "",
                )
                if not still_connected:
                    await control_plane.handle_user_disconnected(code, client_entry.username)
                control_plane._schedule_idle_shutdown_if_empty()

    @router.websocket("/ws-browser/{code}/video")
    async def browser_video_websocket(websocket: WebSocket, code: str):
        await websocket.accept()
        if "token" in websocket.query_params:
            await websocket.send_text(json.dumps({"type": "ERROR", "message": "Authentication tokens are not permitted in WebSocket URLs."}))
            await websocket.close(code=1008)
            return
        video_entry: Optional[BrowserWSClient] = None
        try:
            raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=8.0)
            auth_msg = json.loads(raw_auth)
            if auth_msg.get("type") != "AUTH" or not auth_msg.get("token"):
                await websocket.send_text(json.dumps({"type": "ERROR", "message": "Authentication required"}))
                await websocket.close(code=1008)
                return

            username = verify_jwt_fn(auth_msg["token"])
            await ensure_room_membership_fn(code, username)

            mode = _normalize_mode(auth_msg.get("mode"))
            client_id = _parse_client_id(auth_msg.get("clientId"))
            room_vid_set = control_plane.video_clients.setdefault(code, set())
            video_entry = BrowserWSClient(
                websocket=websocket,
                room_code=code,
                username=username,
                mode=mode,
                client_id=client_id,
            )
            room_vid_set.add(video_entry)
            await _evict_same_client_sockets(room_vid_set, video_entry)
            video_auth_payload: dict[str, Any] = {
                "type": "VIDEO_AUTH_OK",
                "username": username,
                "mode": mode,
            }
            if client_id is not None:
                video_auth_payload["clientId"] = client_id
            await websocket.send_text(json.dumps(video_auth_payload))
            video_entry.start_sender()
            await control_plane.ensure_worker_bridge_started(reason=f"ws:video:{code}")

            while True:
                raw = await websocket.receive_text()
                msg = json.loads(raw)
                if msg.get("type") == "SET_MODE":
                    await ensure_room_membership_fn(code, username)
                    new_mode = _normalize_mode(msg.get("mode"))
                    video_entry.mode = new_mode
                    video_entry.latest_frame = None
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
            if video_entry:
                await video_entry.stop_sender()
                room_set = control_plane.video_clients.get(code)
                if room_set:
                    room_set.discard(video_entry)
                    if not room_set:
                        control_plane.video_clients.pop(code, None)
                control_plane._schedule_idle_shutdown_if_empty()

    @router.websocket("/ws-browser/{code}/audio")
    async def browser_audio_websocket(websocket: WebSocket, code: str):
        await websocket.accept()
        if "token" in websocket.query_params:
            await websocket.send_text(json.dumps({"type": "ERROR", "message": "Authentication tokens are not permitted in WebSocket URLs."}))
            await websocket.close(code=1008)
            return
        audio_entry: Optional[BrowserAudioClient] = None
        try:
            raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=8.0)
            auth_msg = json.loads(raw_auth)
            if auth_msg.get("type") != "AUTH" or not auth_msg.get("token"):
                await websocket.send_text(json.dumps({"type": "ERROR", "message": "Authentication required"}))
                await websocket.close(code=1008)
                return

            username = verify_jwt_fn(auth_msg["token"])
            await ensure_room_membership_fn(code, username)

            mode = _normalize_mode(auth_msg.get("mode"))
            client_id = _parse_client_id(auth_msg.get("clientId"))
            room_aud_set = control_plane.audio_clients.setdefault(code, set())
            audio_entry = BrowserAudioClient(
                websocket=websocket,
                room_code=code,
                username=username,
                mode=mode,
                client_id=client_id,
            )
            room_aud_set.add(audio_entry)
            await _evict_same_client_sockets(room_aud_set, audio_entry)
            audio_auth_payload: dict[str, Any] = {
                "type": "AUDIO_AUTH_OK",
                "username": username,
                "mode": mode,
            }
            if client_id is not None:
                audio_auth_payload["clientId"] = client_id
            await websocket.send_text(json.dumps(audio_auth_payload))
            audio_entry.start_sender()
            await control_plane.ensure_worker_bridge_started(reason=f"ws:audio:{code}")

            while True:
                raw = await websocket.receive_text()
                msg = json.loads(raw)
                if msg.get("type") == "SET_MODE":
                    await ensure_room_membership_fn(code, username)
                    new_mode = _normalize_mode(msg.get("mode"))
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
                    if not room_set:
                        control_plane.audio_clients.pop(code, None)
                control_plane._schedule_idle_shutdown_if_empty()

    return router
