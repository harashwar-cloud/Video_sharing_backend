import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _run_render_probe(env_overrides: dict[str, str], code: str) -> dict:
    env = os.environ.copy()
    for key in (
        "RENDER",
        "VERCEL",
        "VERCEL_ENV",
        "K_SERVICE",
        "UPLOAD_DIR",
        "CACHE_DIR",
        "DATABASE_URL",
        "MONGODB_URI",
        "ENVIRONMENT",
        "PRODUCTION",
        "TRUST_PROXY_HEADERS",
        "JWT_SECRET",
        "OTP_HASH_SECRET",
        "EMAIL_PROVIDER",
        "RESEND_API_KEY",
        "SMTP_FROM_EMAIL",
    ):
        env.pop(key, None)
    env.update(env_overrides)

    script = (
        "import json, os; "
        "import app.database as db_mod, app.main as main_mod; "
        "from fastapi.testclient import TestClient; "
        + code
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert proc.returncode == 0, f"Probe failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    last_line = [ln for ln in proc.stdout.splitlines() if ln.strip()][-1]
    return json.loads(last_line)


def test_render_blueprint_yaml_valid_and_safe():
    blueprint_path = BACKEND_DIR / "render.yaml"
    assert blueprint_path.is_file()
    data = yaml.safe_load(blueprint_path.read_text(encoding="utf-8"))
    services = data.get("services") or []
    assert len(services) == 1
    svc = services[0]
    assert svc["type"] == "web"
    assert svc["name"] == "movbee-backend"
    assert svc["runtime"] == "python"
    assert svc["numInstances"] == 1
    assert svc["healthCheckPath"] == "/health"
    assert "app.main:app" in svc["startCommand"]
    assert "${PORT:-10000}" in svc["startCommand"]
    assert "--proxy-headers" in svc["startCommand"]
    assert "--ws-ping-interval" in svc["startCommand"]

    env_map = {e["key"]: e for e in svc["envVars"]}
    assert env_map["PYTHON_VERSION"]["value"] == "3.11.9"
    assert env_map["BROWSER_BRIDGE_MODE"]["value"] == "on_demand"
    assert env_map["JWT_SECRET"]["generateValue"] is True
    assert env_map["MONGODB_URI"]["sync"] is False


def test_render_runtime_health_cache_pool_and_routes():
    code = """
def _collect_paths(route_list):
    found = []
    for r in route_list:
        orig_router = getattr(r, "original_router", None)
        nested = getattr(r, "routes", None) or (getattr(orig_router, "routes", None) if orig_router else None)
        if nested:
            found.extend(_collect_paths(nested))
        elif getattr(r, "path", None):
            found.append(r.path)
    return found

with TestClient(main_mod.app) as client:
    r_health = client.get("/health")
    r_docs = client.get("/docs")
    r_openapi = client.get("/openapi.json")
    ws_paths = sorted(p for p in _collect_paths(main_mod.app.routes) if p and p.startswith("/ws-"))
    print(json.dumps({
        "is_render": main_mod._is_render_runtime(),
        "is_prod": main_mod._is_production_runtime(),
        "cache_dir": main_mod.CACHE_DIR,
        "upload_dir": main_mod.UPLOAD_DIR,
        "mongo_kwargs": db_mod._mongo_client_kwargs("mongodb+srv://user:pass@cluster.example/db"),
        "health_status": r_health.status_code,
        "health": r_health.json(),
        "docs_status": r_docs.status_code,
        "openapi_status": r_openapi.status_code,
        "http_ops": sum(len(v) for v in r_openapi.json().get("paths", {}).values()),
        "ws_paths": ws_paths,
    }))
"""
    res = _run_render_probe(
        {
            "RENDER": "true",
            "MONGODB_URI": "",
            "JWT_SECRET": "render-test-jwt-secret-key-at-least-32-chars",
            "OTP_HASH_SECRET": "render-test-otp-hash-secret-key-32-bytes-long",
            "EMAIL_PROVIDER": "resend",
            "RESEND_API_KEY": "re_render_test_key_123456",
            "SMTP_FROM_EMAIL": "noreply@movbee.example",
        },
        code,
    )

    assert res["is_render"] is True
    assert res["is_prod"] is True
    assert os.path.basename(res["cache_dir"]) == "movbee_cache"
    assert res["upload_dir"] == str((BACKEND_DIR / "app" / "uploads").resolve())
    assert res["mongo_kwargs"]["maxPoolSize"] == 25
    assert res["health_status"] == 200
    assert res["health"]["runtime"] == "render"
    assert res["health"]["ephemeralFilesystem"] is True
    assert res["health"]["bridge"]["mode"] == "on_demand"
    assert res["health"]["bridge"]["backgroundLoopsSupported"] is True
    assert res["docs_status"] == 200
    assert res["openapi_status"] == 200
    assert res["http_ops"] >= 74
    assert res["ws_paths"] == [
        "/ws-browser/{code}",
        "/ws-browser/{code}/audio",
        "/ws-browser/{code}/video",
        "/ws-sync/websocket",
    ]


def test_render_persistent_disk_upload_dir_sets_non_ephemeral_flag(tmp_path):
    disk_uploads = tmp_path / "render_disk_uploads"
    code = """
with TestClient(main_mod.app) as client:
    r = client.get("/health")
    print(json.dumps({"upload_dir": main_mod.UPLOAD_DIR, "health": r.json()}))
"""
    res = _run_render_probe(
        {
            "RENDER": "true",
            "MONGODB_URI": "",
            "JWT_SECRET": "render-test-jwt-secret-key-at-least-32-chars",
            "OTP_HASH_SECRET": "render-test-otp-hash-secret-key-32-bytes-long",
            "EMAIL_PROVIDER": "resend",
            "RESEND_API_KEY": "re_render_test_key_123456",
            "SMTP_FROM_EMAIL": "noreply@movbee.example",
            "UPLOAD_DIR": str(disk_uploads),
        },
        code,
    )
    assert res["upload_dir"] == str(disk_uploads.resolve())
    assert disk_uploads.is_dir()
    assert res["health"]["runtime"] == "render"
    assert res["health"]["ephemeralFilesystem"] is False


def test_render_proxy_ip_resolution_and_missing_secret_guard(monkeypatch):
    import app.main as main_mod
    from starlette.requests import Request

    monkeypatch.setenv("RENDER", "true")
    monkeypatch.delenv("TRUST_PROXY_HEADERS", raising=False)
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/health",
        "headers": [(b"x-forwarded-for", b"10.0.0.5, 203.0.113.88")],
        "client": ("127.0.0.1", 10000),
    }
    assert main_mod._extract_client_ip(Request(scope)) == "203.0.113.88"

    monkeypatch.setattr(main_mod, "JWT_SECRET", main_mod._DEV_JWT_FALLBACK)
    with pytest.raises(RuntimeError):
        main_mod._require_production_jwt_secret()
