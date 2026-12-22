"""Internal non-PII playback, streaming, HTTP Range, and synchronization diagnostics."""

from __future__ import annotations

import math
import time
from collections import deque
from typing import Any


class PlaybackMetricsRegistry:
    """In-memory diagnostic tracker (never stores URLs, file IDs, tokens, or user secrets)."""

    def __init__(self, *, max_samples: int = 200) -> None:
        self._max_samples = max_samples
        self._reset_state()

    def _reset_state(self) -> None:
        self._range_total = 0
        self._range_206 = 0
        self._range_200 = 0
        self._range_416 = 0
        self._range_fallback_200 = 0
        self._range_errors = 0
        self._upstream_open_ms: deque[float] = deque(maxlen=self._max_samples)
        self._probes_total = 0
        self._probes_coalesced = 0
        self._room_sync_latencies: dict[str, deque[int]] = {}
        self._room_seek_barriers: dict[str, dict[str, Any]] = {}
        self._room_client_metrics: dict[str, dict[str, dict[str, Any]]] = {}

    def reset(self) -> None:
        self._reset_state()

    def record_probe(self, *, coalesced: bool = False) -> None:
        self._probes_total += 1
        if coalesced:
            self._probes_coalesced += 1

    def record_range_response(
        self,
        *,
        status_code: int,
        had_range_header: bool,
        open_latency_ms: float | None = None,
        errored: bool = False,
    ) -> None:
        self._range_total += 1
        if errored or status_code >= 500:
            self._range_errors += 1
        elif status_code == 206:
            self._range_206 += 1
        elif status_code == 416:
            self._range_416 += 1
        elif status_code == 200:
            self._range_200 += 1
            if had_range_header:
                self._range_fallback_200 += 1
        if open_latency_ms is not None and math.isfinite(open_latency_ms) and open_latency_ms >= 0:
            self._upstream_open_ms.append(float(open_latency_ms))

    def record_ws_latency(self, room_code: str, latency_ms: int) -> None:
        if latency_ms < 0 or latency_ms > 120000:
            return
        q = self._room_sync_latencies.setdefault(room_code, deque(maxlen=self._max_samples))
        q.append(int(latency_ms))

    def record_seek_barrier(
        self,
        room_code: str,
        *,
        completed: bool,
        timed_out: bool,
        duration_ms: float,
    ) -> None:
        entry = self._room_seek_barriers.setdefault(
            room_code,
            {"started": 0, "completed": 0, "timedOut": 0, "durationsMs": deque(maxlen=100)},
        )
        entry["started"] += 1
        if completed:
            entry["completed"] += 1
        if timed_out:
            entry["timedOut"] += 1
        if math.isfinite(duration_ms) and duration_ms >= 0:
            entry["durationsMs"].append(float(duration_ms))

    def record_client_telemetry(
        self,
        room_code: str,
        username: str,
        payload: dict[str, Any],
    ) -> None:
        if not room_code or not username:
            return
        room_map = self._room_client_metrics.setdefault(room_code, {})
        existing = room_map.get(username, {})
        clean: dict[str, Any] = {
            "username": username,
            "updatedAtMs": int(time.time() * 1000),
        }
        numeric_fields = (
            "startupDelayMs",
            "timeToFirstFrameMs",
            "lastSeekLatencyMs",
            "seekCompletionMs",
            "resumeAfterSeekMs",
            "bufferingCount",
            "totalBufferingMs",
            "bufferedAheadSeconds",
            "driftMs",
            "clockOffsetMs",
            "rttMs",
            "recoveryCount",
            "rangeErrorCount",
        )
        for key in numeric_fields:
            raw = payload.get(key)
            if isinstance(raw, (int, float)) and not isinstance(raw, bool) and math.isfinite(raw):
                clean[key] = round(float(raw), 2)
            elif key in existing:
                clean[key] = existing[key]
        room_map[username] = clean

    def clear_room(self, room_code: str) -> None:
        self._room_sync_latencies.pop(room_code, None)
        self._room_seek_barriers.pop(room_code, None)
        self._room_client_metrics.pop(room_code, None)

    def remove_member(self, room_code: str, username: str) -> None:
        room_map = self._room_client_metrics.get(room_code)
        if room_map is not None:
            room_map.pop(username, None)

    def snapshot(self, room_code: str | None = None) -> dict[str, Any]:
        open_samples = list(self._upstream_open_ms)
        avg_open = round(sum(open_samples) / len(open_samples), 1) if open_samples else 0.0
        range_ok = self._range_206 + self._range_200
        success_rate = round((range_ok / self._range_total) * 100.0, 1) if self._range_total > 0 else 100.0

        data: dict[str, Any] = {
            "streaming": {
                "rangeRequestsTotal": self._range_total,
                "http206Count": self._range_206,
                "http200Count": self._range_200,
                "http416Count": self._range_416,
                "upstreamRangeFallbackCount": self._range_fallback_200,
                "streamErrors": self._range_errors,
                "rangeSuccessRatePct": success_rate,
                "avgUpstreamOpenMs": avg_open,
                "probesTotal": self._probes_total,
                "probesCoalesced": self._probes_coalesced,
            }
        }
        if room_code:
            ws_samples = sorted(self._room_sync_latencies.get(room_code, ()))
            avg_ws = round(sum(ws_samples) / len(ws_samples), 1) if ws_samples else 0.0
            p95_ws = ws_samples[int(0.95 * (len(ws_samples) - 1))] if ws_samples else 0

            barrier = self._room_seek_barriers.get(room_code) or {}
            b_durs = list(barrier.get("durationsMs") or ())
            avg_barrier = round(sum(b_durs) / len(b_durs), 1) if b_durs else 0.0

            participants = list((self._room_client_metrics.get(room_code) or {}).values())
            drifts = [abs(p["driftMs"]) for p in participants if isinstance(p.get("driftMs"), (int, float))]
            data["room"] = {
                "roomCode": room_code,
                "wsEventLatency": {
                    "samples": len(ws_samples),
                    "avgMs": avg_ws,
                    "p95Ms": p95_ws,
                },
                "coordinatedSeeks": {
                    "started": int(barrier.get("started", 0)),
                    "completed": int(barrier.get("completed", 0)),
                    "timedOut": int(barrier.get("timedOut", 0)),
                    "avgBarrierMs": avg_barrier,
                },
                "participantSummary": {
                    "reportedCount": len(participants),
                    "avgAbsDriftMs": round(sum(drifts) / len(drifts), 1) if drifts else 0.0,
                    "maxAbsDriftMs": round(max(drifts), 1) if drifts else 0.0,
                },
                "participants": participants,
            }
        return data


playback_metrics = PlaybackMetricsRegistry()
