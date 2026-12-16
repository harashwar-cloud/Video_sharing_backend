import asyncio
import pytest

MAX_ACTION_QUEUE_SIZE = 100


def enqueue_coalesced_action(
    action_queue: list[tuple[bool, dict]],
    is_private: bool,
    action_payload: dict,
    max_size: int = MAX_ACTION_QUEUE_SIZE,
) -> None:
    """Append an action to the per-connection queue, coalescing adjacent high-frequency events."""
    payload = dict(action_payload or {})
    act_name = payload.get("action")
    if action_queue and action_queue[-1][0] == is_private:
        prev_payload = action_queue[-1][1]
        prev_name = prev_payload.get("action")
        if act_name == "mouse_move" and prev_name == "mouse_move":
            prev_payload["x"] = payload.get("x", 0)
            prev_payload["y"] = payload.get("y", 0)
            return
        if act_name == "wheel" and prev_name == "wheel":
            prev_payload["deltaX"] = float(prev_payload.get("deltaX", 0)) + float(payload.get("deltaX", 0))
            prev_payload["deltaY"] = float(prev_payload.get("deltaY", 0)) + float(payload.get("deltaY", 0))
            return
        if act_name == "type_text" and prev_name == "type_text":
            prev_payload["text"] = str(prev_payload.get("text", "")) + str(payload.get("text", ""))
            return
    if len(action_queue) >= max_size:
        action_queue.pop(0)
    action_queue.append((is_private, payload))


def test_type_text_concatenation_preserves_order():
    q: list[tuple[bool, dict]] = []
    for ch in "youtube":
        enqueue_coalesced_action(q, False, {"action": "type_text", "text": ch})
    assert len(q) == 1
    assert q[0] == (False, {"action": "type_text", "text": "youtube"})


def test_wheel_coalescing_preserves_total_distance():
    q: list[tuple[bool, dict]] = []
    enqueue_coalesced_action(q, False, {"action": "wheel", "deltaX": 0, "deltaY": 120})
    enqueue_coalesced_action(q, False, {"action": "wheel", "deltaX": 15, "deltaY": 80})
    enqueue_coalesced_action(q, False, {"action": "wheel", "deltaX": -5, "deltaY": 50})
    assert len(q) == 1
    assert q[0] == (False, {"action": "wheel", "deltaX": 10.0, "deltaY": 250.0})


def test_mouse_move_coalescing_does_not_interfere_with_click():
    q: list[tuple[bool, dict]] = []
    enqueue_coalesced_action(q, False, {"action": "mouse_move", "x": 10, "y": 20})
    enqueue_coalesced_action(q, False, {"action": "mouse_move", "x": 50, "y": 60})
    enqueue_coalesced_action(q, False, {"action": "click", "x": 50, "y": 60, "button": "left"})
    enqueue_coalesced_action(q, False, {"action": "mouse_move", "x": 100, "y": 120})
    assert [item[1]["action"] for item in q] == ["mouse_move", "click", "mouse_move"]
    assert q[0][1] == {"action": "mouse_move", "x": 50, "y": 60}
    assert q[1][1] == {"action": "click", "x": 50, "y": 60, "button": "left"}


def test_ordering_preserved_across_mixed_events():
    q: list[tuple[bool, dict]] = []
    enqueue_coalesced_action(q, False, {"action": "type_text", "text": "a"})
    enqueue_coalesced_action(q, False, {"action": "type_text", "text": "b"})
    enqueue_coalesced_action(q, False, {"action": "key_press", "key": "Enter"})
    enqueue_coalesced_action(q, False, {"action": "navigate", "url": "https://youtube.com"})
    enqueue_coalesced_action(q, False, {"action": "type_text", "text": "c"})
    assert [item[1]["action"] for item in q] == ["type_text", "key_press", "navigate", "type_text"]
    assert q[0][1]["text"] == "ab"
    assert q[3][1]["text"] == "c"


def test_queue_overflow_bounds_size():
    q: list[tuple[bool, dict]] = []
    for i in range(150):
        enqueue_coalesced_action(q, False, {"action": "key_press", "key": f"K{i}"})
    assert len(q) == MAX_ACTION_QUEUE_SIZE
    assert q[0][1]["key"] == "K50"
    assert q[-1][1]["key"] == "K149"


def test_worker_cancellation_and_queue_cleanup():
    async def _run():
        q: list[tuple[bool, dict]] = [(False, {"action": "click", "x": 1, "y": 2})]
        ev = asyncio.Event()
        dispatched: list[dict] = []

        async def worker():
            while True:
                await ev.wait()
                ev.clear()
                while q:
                    _, p = q.pop(0)
                    dispatched.append(p)

        task = asyncio.create_task(worker())
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        q.clear()
        assert q == []
        assert dispatched == []

    loop = asyncio.SelectorEventLoop()
    try:
        loop.run_until_complete(_run())
    finally:
        loop.close()


def test_membership_revocation_blocks_immediately():
    is_member = True

    def ensure_membership():
        if not is_member:
            raise PermissionError("Removed from room")

    q: list[tuple[bool, dict]] = []
    ensure_membership()
    enqueue_coalesced_action(q, False, {"action": "click", "x": 10, "y": 10})
    assert len(q) == 1

    is_member = False
    with pytest.raises(PermissionError):
        ensure_membership()
    assert len(q) == 1


def test_control_plane_dispatch_ws_and_http_fallback_same_action_id():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from app.browser_control import BrowserControlPlane

    async def _run():
        cp = BrowserControlPlane()
        sent_ws = []
        called_http = []

        class FakeWS:
            async def send(self, text: str):
                import json
                msg = json.loads(text)
                sent_ws.append(msg)
                # Resolve ACK immediately on next tick
                fut = cp._pending_ws_actions.get(msg["actionId"])
                if fut and not fut.done():
                    fut.set_result({"type": "ACTION_ACK", "actionId": msg["actionId"], "ok": True, "status": 200})

        cp._worker_events_ws = FakeWS()
        res1 = await cp.dispatch_action(
            room_code="R1",
            host_username="host",
            is_private=False,
            username="",
            actor="host",
            payload={"action": "click", "x": 10, "y": 20},
        )
        assert res1["ok"] is True
        assert len(sent_ws) == 1
        assert sent_ws[0]["actionId"]

        # Simulate WS disconnect mid-send -> HTTP fallback must reuse same actionId and includeState=False
        class BrokenWS:
            async def send(self, _text: str):
                raise ConnectionError("ws dropped")

        async def fake_call_worker(method: str, path: str, json_body=None, params=None):
            called_http.append((method, path, json_body))
            return {"result": {"ok": True}}

        cp._worker_events_ws = BrokenWS()
        cp.call_worker = fake_call_worker
        res2 = await cp.dispatch_action(
            room_code="R1",
            host_username="host",
            is_private=False,
            username="",
            actor="host",
            payload={"action": "type_text", "text": "hi"},
        )
        assert res2["result"]["ok"] is True
        assert len(called_http) == 1
        assert called_http[0][2]["actionId"]
        assert called_http[0][2]["includeState"] is False

    loop = asyncio.SelectorEventLoop()
    try:
        loop.run_until_complete(_run())
    finally:
        loop.close()


def test_mouse_move_no_ack_dispatch_preserves_order_without_blocking_click():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from app.browser_control import BrowserControlPlane

    async def _run():
        cp = BrowserControlPlane()
        sent_ws = []

        class FakeWS:
            async def send(self, text: str):
                import json
                msg = json.loads(text)
                sent_ws.append(msg)
                # Only acknowledge actions that expect an ACK; mouse_move skips pending map
                if not msg.get("noAck"):
                    fut = cp._pending_ws_actions.get(msg["actionId"])
                    if fut and not fut.done():
                        fut.set_result({
                            "type": "ACTION_ACK",
                            "actionId": msg["actionId"],
                            "ok": True,
                            "status": 200,
                            "execMs": 1.5,
                        })

        cp._worker_events_ws = FakeWS()
        res_move = await asyncio.wait_for(
            cp.dispatch_action(
                room_code="R1",
                host_username="host",
                is_private=False,
                username="",
                actor="host",
                payload={"action": "mouse_move", "x": 120, "y": 240},
                wait_for_ack=False,
                queue_wait_ms=0.2,
                client_sent_at_ms=1700000000000.0,
            ),
            timeout=1.0,
        )
        assert res_move["ok"] is True and res_move["noAck"] is True
        assert cp._pending_ws_actions == {}

        res_click = await cp.dispatch_action(
            room_code="R1",
            host_username="host",
            is_private=False,
            username="",
            actor="host",
            payload={"action": "click", "x": 120, "y": 240, "button": "left", "clickCount": 1},
            wait_for_ack=True,
            queue_wait_ms=0.1,
            client_sent_at_ms=1700000000010.0,
        )
        assert res_click["ok"] is True
        assert [m["payload"]["action"] for m in sent_ws] == ["mouse_move", "click"]
        assert sent_ws[0]["noAck"] is True
        assert "noAck" not in sent_ws[1]

    loop = asyncio.SelectorEventLoop()
    try:
        loop.run_until_complete(_run())
    finally:
        loop.close()
