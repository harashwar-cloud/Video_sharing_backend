import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _run_fresh_import_probe(env_overrides: dict[str, str], extra_code: str) -> dict:
    env = os.environ.copy()
    for key in (
        "VERCEL",
        "VERCEL_ENV",
        "K_SERVICE",
        "UPLOAD_DIR",
        "CACHE_DIR",
        "DATABASE_URL",
        "MONGODB_URI",
        "RUN_STARTUP_INDEX_CHECK",
        "ENVIRONMENT",
        "PRODUCTION",
        "RENDER",
    ):
        env.pop(key, None)
    env.update(env_overrides)

    script = (
        "import json, os, sys; "
        "import app.database as db_mod, app.main as main_mod; "
        "from fastapi.testclient import TestClient; "
        + extra_code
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


def test_vercel_import_paths_health_docs_openapi_and_sqlite_isolation():
    probe_code = """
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
    r_mongo = client.get("/health/mongodb")
    openapi_data = r_openapi.json()
    route_paths = _collect_paths(main_mod.app.routes)
    ws_paths = sorted(p for p in route_paths if p and p.startswith("/ws-"))
    print(json.dumps({
        "upload_dir": main_mod.UPLOAD_DIR,
        "cache_dir": main_mod.CACHE_DIR,
        "database_url": db_mod.DATABASE_URL,
        "mongo_kwargs": db_mod._mongo_client_kwargs("mongodb+srv://user:pass@cluster.example/db"),
        "health_status": r_health.status_code,
        "health_body": r_health.json(),
        "docs_status": r_docs.status_code,
        "docs_html": "swagger" in r_docs.text.lower() or "openapi" in r_docs.text.lower(),
        "openapi_status": r_openapi.status_code,
        "http_ops": sum(len(v) for v in openapi_data.get("paths", {}).values()),
        "ws_paths": ws_paths,
        "mongodb_status": r_mongo.status_code,
        "mongodb_error": r_mongo.json().get("error"),
    }))
"""
    res = _run_fresh_import_probe(
        {
            "VERCEL": "1",
            "VERCEL_ENV": "preview",
            "MONGODB_URI": "",
            # Even if DATABASE_URL was copied as relative sqlite:///./syncstream.db, VERCEL=1 redirects to /tmp
            "DATABASE_URL": "sqlite:///./syncstream.db",
        },
        probe_code,
    )

    assert os.path.basename(res["upload_dir"]) == "movbee_uploads"
    assert os.path.basename(res["cache_dir"]) == "movbee_cache"
    assert not res["upload_dir"].startswith(str(BACKEND_DIR))
    assert not res["cache_dir"].startswith(str(BACKEND_DIR))
    assert os.path.isdir(res["upload_dir"])
    assert os.path.isdir(res["cache_dir"])

    assert res["database_url"].startswith("sqlite:///")
    assert "movbee_syncstream.db" in res["database_url"]
    assert res["mongo_kwargs"]["maxPoolSize"] == 10
    assert res["mongo_kwargs"]["serverSelectionTimeoutMS"] == 5000

    assert res["health_status"] == 200
    assert res["health_body"]["status"] == "ok"
    assert res["health_body"]["runtime"] == "vercel"
    assert res["health_body"]["ephemeralFilesystem"] is True
    assert res["health_body"]["bridge"]["serverlessMode"] is True
    assert res["health_body"]["bridge"]["backgroundLoopsSupported"] is False

    assert res["docs_status"] == 200 and res["docs_html"] is True
    assert res["openapi_status"] == 200
    assert res["http_ops"] >= 74
    assert res["ws_paths"] == [
        "/ws-browser/{code}",
        "/ws-browser/{code}/audio",
        "/ws-browser/{code}/video",
        "/ws-sync/websocket",
    ]
    assert res["mongodb_status"] == 503
    assert "MONGODB_URI" in (res["mongodb_error"] or "")


def test_vercel_respects_explicit_upload_and_cache_env_overrides(tmp_path):
    custom_up = tmp_path / "custom_uploads"
    custom_cache = tmp_path / "custom_cache"
    probe_code = """
print(json.dumps({
    "upload_dir": main_mod.UPLOAD_DIR,
    "cache_dir": main_mod.CACHE_DIR,
}))
"""
    res = _run_fresh_import_probe(
        {
            "VERCEL": "1",
            "UPLOAD_DIR": str(custom_up),
            "CACHE_DIR": str(custom_cache),
        },
        probe_code,
    )
    assert res["upload_dir"] == str(custom_up.resolve())
    assert res["cache_dir"] == str(custom_cache.resolve())
    assert custom_up.is_dir()
    assert custom_cache.is_dir()


def test_local_and_cloud_run_directory_defaults_preserved():
    code = """
print(json.dumps({
    "upload_dir": main_mod.UPLOAD_DIR,
    "cache_dir": main_mod.CACHE_DIR,
    "database_url": db_mod.DATABASE_URL,
    "is_prod": main_mod._is_production_runtime(),
}))
"""
    local_res = _run_fresh_import_probe({}, code)
    assert local_res["upload_dir"] == str((BACKEND_DIR / "app" / "uploads").resolve())
    assert local_res["cache_dir"] == str((BACKEND_DIR / "app" / "cache").resolve())
    assert local_res["database_url"] == "sqlite:///./syncstream.db"
    assert local_res["is_prod"] is False

    cloud_run_res = _run_fresh_import_probe({"K_SERVICE": "movbee-backend"}, code)
    assert cloud_run_res["upload_dir"] == str((BACKEND_DIR / "app" / "uploads").resolve())
    assert os.path.basename(cloud_run_res["cache_dir"]) == "movbee_cache"
    assert cloud_run_res["is_prod"] is True


def test_vercel_upload_path_traversal_protection_and_serverless_bridge(tmp_path, monkeypatch):
    import app.main as main_mod
    from starlette.requests import Request
    from app.browser_control import BrowserControlPlane

    vercel_tmp_uploads = tmp_path / "movbee_uploads"
    vercel_tmp_uploads.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(main_mod, "UPLOAD_DIR", str(vercel_tmp_uploads))
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")

    # Safe filename resolves strictly under configured temporary upload dir
    safe_path = main_mod._safe_resolve_upload_path("clip-123.mp4")
    assert Path(safe_path).parent == vercel_tmp_uploads.resolve()

    # Path traversal and unsafe paths remain blocked on Vercel
    for bad_path in ("../etc/passwd", "/tmp/other.mp4", "C:drive.mp4", "sub\x00file.mp4", "."):
        with pytest.raises(HTTPException):
            main_mod._safe_resolve_upload_path(bad_path)

    # Production VERCEL_ENV enforces custom JWT_SECRET and trusts X-Forwarded-For
    assert main_mod._is_production_runtime() is True
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/health",
        "headers": [(b"x-forwarded-for", b"10.0.0.2, 198.51.100.77")],
        "client": ("127.0.0.1", 80),
    }
    assert main_mod._extract_client_ip(Request(scope)) == "198.51.100.77"

    monkeypatch.setattr(main_mod, "JWT_SECRET", main_mod._DEV_JWT_FALLBACK)
    with pytest.raises(RuntimeError):
        main_mod._require_production_jwt_secret()

    # BrowserControlPlane does not launch endless background loops on Vercel serverless
    async def check_bridge():
        plane = BrowserControlPlane()
        await plane.prepare_on_demand_bridge()
        await plane.ensure_worker_bridge_started(reason="vercel-serverless-test")
        assert plane.is_bridge_running() is False

    asyncio.run(check_bridge())
