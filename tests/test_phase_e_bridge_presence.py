import json
import sys
from pathlib import Path

import httpx

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from tests.test_security_and_browser import register_and_login, test_env  # noqa: F401,E402


def test_viewer_presence_transitions_on_auth_hidden_set_mode_and_disconnect(test_env):
    client, main_mod = test_env
    tok_host = register_and_login(client, "pres_host", "hostpw")
    tok_viewer = register_and_login(client, "pres_viewer", "viewpw")

    r_create = client.post(
        "/api/rooms",
        headers={"Authorization": f"Bearer {tok_host}"},
        json={"name": "Presence Room"},
    )
    assert r_create.status_code == 200
    code = r_create.json()["code"]

    r_join = client.post(
        f"/api/rooms/join/{code}",
        headers={"Authorization": f"Bearer {tok_viewer}"},
    )
    assert r_join.status_code == 200

    # Grant viewer download access so we also verify ensure payload propagates downloadAllowedUsers
    client.post(
        f"/api/rooms/{code}/browser/downloads/permission",
        headers={"Authorization": f"Bearer {tok_host}"},
        json={"targetUsername": "pres_viewer", "allowed": True},
    )

    ensure_payloads: list[dict] = []
    orig_call_worker = main_mod.browser_control_plane.call_worker

    async def spy_call_worker(method, path, json_body=None, params=None):
        if path == "/internal/sessions/ensure" and isinstance(json_body, dict):
            ensure_payloads.append(json_body)
        return await orig_call_worker(method, path, json_body=json_body, params=params)

    main_mod.browser_control_plane.call_worker = spy_call_worker

    sent_events: list[dict] = []

    class FakeWorkerWS:
        async def send(self, text: str):
            msg = json.loads(text)
            if msg.get("type") == "VIEWER_PRESENCE":
                sent_events.append(msg)

    orig_ws = main_mod.browser_control_plane._worker_events_ws
    main_mod.browser_control_plane._worker_events_ws = FakeWorkerWS()
    main_mod.browser_control_plane._last_viewer_presence.clear()

    try:
        with client.websocket_connect(f"/ws-browser/{code}") as ws_host:
            ws_host.send_text(json.dumps({"type": "AUTH", "token": tok_host, "mode": "shared", "clientId": "tab-h"}))
            assert json.loads(ws_host.receive_text())["type"] == "AUTH_OK"
            assert json.loads(ws_host.receive_text())["type"] == "STATE"
            assert sent_events[-1] == {
                "type": "VIEWER_PRESENCE",
                "roomCode": code,
                "mode": "shared",
                "isPrivate": False,
                "isYouTube": False,
                "ownerUsername": "",
                "visibleCount": 1,
            }
            assert "pres_viewer" in ensure_payloads[-1].get("downloadAllowedUsers", [])

            # Connecting second visible viewer does NOT emit a redundant transition
            before_second = len(sent_events)
            with client.websocket_connect(f"/ws-browser/{code}") as ws_viewer:
                ws_viewer.send_text(json.dumps({"type": "AUTH", "token": tok_viewer, "mode": "shared", "clientId": "tab-v"}))
                assert json.loads(ws_viewer.receive_text())["type"] == "AUTH_OK"
                assert json.loads(ws_viewer.receive_text())["type"] == "STATE"
                assert len(sent_events) == before_second

                # Hiding one viewer while another stays visible keeps visible_count=1 -> no transition
                ws_host.send_text(json.dumps({"type": "CLIENT_TELEMETRY", "maxWidth": 960, "hidden": True}))
                ws_viewer.send_text(json.dumps({"type": "CLIENT_TELEMETRY", "maxWidth": 960, "hidden": False}))
                assert len(sent_events) == before_second

                # Hiding the last visible viewer transitions 1 -> 0
                ws_viewer.send_text(json.dumps({"type": "CLIENT_TELEMETRY", "maxWidth": 960, "hidden": True}))
                # Send ping/SET_MODE or small roundtrip? FastAPI executes synchronously per WS frame
                ws_host.send_text(json.dumps({"type": "CLIENT_TELEMETRY", "maxWidth": 960, "hidden": True}))
                assert sent_events[-1]["mode"] == "shared"
                assert sent_events[-1]["visibleCount"] == 0

                # Restoring visibility transitions 0 -> 1
                ws_host.send_text(json.dumps({"type": "CLIENT_TELEMETRY", "maxWidth": 960, "hidden": False}))
                assert sent_events[-1]["mode"] == "shared"
                assert sent_events[-1]["visibleCount"] == 1

                # Switching host from shared -> youtube transitions shared 1 -> 0 and youtube -> 1
                ws_host.send_text(json.dumps({"type": "SET_MODE", "mode": "youtube"}))
                assert json.loads(ws_host.receive_text())["type"] == "STATE"
                recent_pair = sent_events[-2:]
                assert {e["mode"]: e["visibleCount"] for e in recent_pair} == {"shared": 0, "youtube": 1}

        # Disconnecting last youtube client transitions youtube 1 -> 0
        assert sent_events[-1]["mode"] == "youtube"
        assert sent_events[-1]["visibleCount"] == 0
    finally:
        main_mod.browser_control_plane._worker_events_ws = orig_ws
        main_mod.browser_control_plane.call_worker = orig_call_worker
        main_mod.browser_control_plane._last_viewer_presence.clear()


def test_download_browser_file_closes_httpx_client_on_send_error(test_env, monkeypatch):
    client, main_mod = test_env
    tok_host = register_and_login(client, "dl_host", "hostpw")
    r_create = client.post(
        "/api/rooms",
        headers={"Authorization": f"Bearer {tok_host}"},
        json={"name": "Download Leak Test"},
    )
    code = r_create.json()["code"]

    closed_flags: list[bool] = []

    class BrokenAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        def build_request(self, method, url, **kwargs):
            return httpx.Request(method, url, **kwargs)

        async def send(self, req, stream=False):
            raise httpx.ConnectError("worker unreachable", request=req)

        async def aclose(self):
            closed_flags.append(True)

    import app.browser_control as bc_mod

    monkeypatch.setattr(bc_mod.httpx, "AsyncClient", BrokenAsyncClient)

    res = client.get(
        f"/api/rooms/{code}/browser/downloads/dl-missing",
        headers={"Authorization": f"Bearer {tok_host}"},
    )
    assert res.status_code == 502
    assert closed_flags == [True]
