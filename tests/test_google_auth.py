"""Tests for Google Sign-In (Gmail + Workspace, Cases A/B/C/D, safe linking) and additive auth indexes."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.init_auth_indexes import ensure_auth_indexes  # noqa: E402
from app.repositories import UserRepository  # noqa: E402
from app.services import google_auth_service  # noqa: E402
from tests.test_repositories import make_mock_db  # noqa: E402


@pytest.fixture()
def google_auth_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_google_auth.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "google-auth-test-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("BROWSER_WORKER_SECRET", "google-auth-test-worker-secret")
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:18999")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "1234567890-testclient.apps.googleusercontent.com")
    monkeypatch.setenv("REGISTRATION_ENABLED", "true")

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import app.database as db_mod
    import app.main as main_mod

    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db_mod.engine = engine
    db_mod.SessionLocal = session_factory
    main_mod.engine = engine
    main_mod.SessionLocal = session_factory
    db_mod.Base.metadata.create_all(bind=engine)
    main_mod._clear_user_summary_cache()

    mock_mongo_db = make_mock_db()

    async def fake_connect_to_mongo():
        db_mod._mongo_db = mock_mongo_db
        db_mod._mongo_connected = True
        return True

    async def fake_close_mongo_connection():
        db_mod._mongo_db = None
        db_mod._mongo_connected = False

    monkeypatch.setattr(db_mod, "connect_to_mongo", fake_connect_to_mongo)
    monkeypatch.setattr(db_mod, "close_mongo_connection", fake_close_mongo_connection)
    monkeypatch.setattr(db_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(main_mod, "connect_to_mongo", fake_connect_to_mongo)
    monkeypatch.setattr(main_mod, "close_mongo_connection", fake_close_mongo_connection)
    monkeypatch.setattr(main_mod, "get_mongo_database", lambda: mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_db", mock_mongo_db)
    monkeypatch.setattr(db_mod, "_mongo_connected", True)

    with TestClient(main_mod.app) as client:
        yield client, main_mod, mock_mongo_db


def test_google_signin_gmail_and_workspace_cases_a_and_b(google_auth_env, monkeypatch):
    client, main_mod, mock_mongo_db = google_auth_env

    token_map = {
        "tok-gmail": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "google-sub-gmail-1",
            "email": "Personal.User@Gmail.com",
            "email_verified": True,
            "name": "Personal Gmail User",
        },
        "tok-workspace": {
            "iss": "accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "google-sub-ws-1",
            "email": "alex@acme-corp.org",
            "email_verified": True,
            "name": "Alex Workspace",
            "hd": "acme-corp.org",
        },
    }

    def fake_verify_oauth2_token(cred, req, audience=None):
        if cred not in token_map:
            raise ValueError("Invalid token")
        claims = token_map[cred]
        if audience != claims["aud"]:
            raise ValueError("Audience mismatch")
        return claims

    monkeypatch.setattr(google_auth_service.google_id_token, "verify_oauth2_token", fake_verify_oauth2_token)

    # Case A (personal Gmail) -> creates ROLE_USER, emailVerified=True, returns SyncStream JWT
    r1 = client.post("/api/auth/google", json={"credential": "tok-gmail"})
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["tokenType"] == "Bearer"
    assert b1["role"] == "ROLE_USER"
    assert main_mod.verify_jwt(b1["token"]) == b1["username"]

    # Case A (Google Workspace) -> NO domain block, NO admin elevation (always ROLE_USER)
    r2 = client.post("/api/auth/google", json={"credential": "tok-workspace"})
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["role"] == "ROLE_USER"
    assert len(mock_mongo_db["users"].docs) == 2

    # Case B (returning Google user) -> matches sub, creates NO duplicate account
    r3 = client.post("/api/auth/google", json={"credential": "tok-gmail"})
    assert r3.status_code == 200
    assert r3.json()["username"] == b1["username"]
    assert len(mock_mongo_db["users"].docs) == 2


@pytest.mark.asyncio
async def test_google_signin_case_c_explicit_link_preserves_user_and_case_d_admin_role(google_auth_env, monkeypatch):
    client, main_mod, mock_mongo_db = google_auth_env
    repo = UserRepository(mock_mongo_db)

    # Create an existing verified local ROLE_ADMIN user who owns a room
    admin_doc = await repo.create_user(
        username="ops_admin",
        email="ops.admin@company.com",
        email_verified=True,
        password_hash=main_mod.hash_password("AdminSecret!99"),
        role="ROLE_ADMIN",
        active=True,
    )
    admin_id = admin_doc["_id"]

    # Create room owned by ops_admin before Google link
    tok_admin_pw = client.post(
        "/api/auth/login", json={"identifier": "ops.admin@company.com", "password": "AdminSecret!99"}
    ).json()["token"]
    room_res = client.post(
        "/api/rooms",
        json={"name": "Admin Protected Room", "password": "RoomPass!1"},
        headers={"Authorization": f"Bearer {tok_admin_pw}"},
    )
    assert room_res.status_code == 200
    room_code = room_res.json()["code"]

    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: {
            "iss": "https://accounts.google.com",
            "aud": audience,
            "sub": "google-sub-admin-1",
            "email": "ops.admin@company.com",
            "email_verified": True,
            "name": "Ops Admin",
            "hd": "company.com",
        },
    )

    # First Google sign-in does NOT silently merge or issue JWT -> requires password link confirmation
    challenge_res = client.post("/api/auth/google", json={"credential": "tok-admin"})
    assert challenge_res.status_code == 200
    challenge = challenge_res.json()
    assert challenge["requiresAccountLink"] is True
    assert "token" not in challenge
    link_token = challenge["linkToken"]

    # Purpose-scoped linkToken MUST be rejected if presented as a Bearer auth token
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {link_token}"}).status_code == 401

    # Wrong SyncStream password rejected
    bad_link = client.post(
        "/api/auth/google/link",
        json={"linkToken": link_token, "password": "WrongPassword"},
    )
    assert bad_link.status_code == 401

    # Correct SyncStream password completes link, preserves _id, ROLE_ADMIN, username & owned room
    ok_link = client.post(
        "/api/auth/google/link",
        json={"linkToken": link_token, "password": "AdminSecret!99"},
    )
    assert ok_link.status_code == 200
    link_body = ok_link.json()
    assert link_body["username"] == "ops_admin"
    assert link_body["role"] == "ROLE_ADMIN"
    assert len(mock_mongo_db["users"].docs) == 1
    assert mock_mongo_db["users"].docs[0]["_id"] == admin_id
    assert mock_mongo_db["users"].docs[0]["googleSub"] == "google-sub-admin-1"

    # Subsequent Google sign-in succeeds directly while preserving ROLE_ADMIN & room creator privilege
    relogin = client.post("/api/auth/google", json={"credential": "tok-admin"})
    assert relogin.status_code == 200
    assert relogin.json()["role"] == "ROLE_ADMIN"
    del_room = client.delete(
        f"/api/rooms/{room_code}",
        headers={"Authorization": f"Bearer {relogin.json()['token']}"},
    )
    assert del_room.status_code == 200


@pytest.mark.asyncio
async def test_google_token_validation_failures_and_inactive_rejection(google_auth_env, monkeypatch):
    client, _, mock_mongo_db = google_auth_env
    repo = UserRepository(mock_mongo_db)

    # Unverified email claim rejected
    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: {
            "iss": "https://accounts.google.com",
            "aud": audience,
            "sub": "sub-unverified",
            "email": "unverified@gmail.com",
            "email_verified": False,
        },
    )
    assert client.post("/api/auth/google", json={"credential": "tok-unverified"}).status_code == 401

    # Untrusted issuer rejected
    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: {
            "iss": "https://evil.example.com",
            "aud": audience,
            "sub": "sub-bad-iss",
            "email": "x@gmail.com",
            "email_verified": True,
        },
    )
    assert client.post("/api/auth/google", json={"credential": "tok-bad-iss"}).status_code == 401

    # Inactive Google user rejected
    await repo.create_user(
        username="inactive_guser",
        email="inactive@gmail.com",
        email_verified=True,
        auth_provider="google",
        google_sub="sub-inactive-1",
        active=False,
        role="ROLE_USER",
    )
    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: {
            "iss": "https://accounts.google.com",
            "aud": audience,
            "sub": "sub-inactive-1",
            "email": "inactive@gmail.com",
            "email_verified": True,
        },
    )
    assert client.post("/api/auth/google", json={"credential": "tok-inactive"}).status_code == 401

    # Missing GOOGLE_CLIENT_ID -> 503
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    assert client.post("/api/auth/google", json={"credential": "tok-anything"}).status_code == 503

    # Google JWKS transport error -> 503 meaningful configuration/network message
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "1234567890-testclient.apps.googleusercontent.com")
    from google.auth import exceptions as g_exc

    def _raise_transport(cred, req, audience=None):
        raise g_exc.TransportError("network unreachable")

    monkeypatch.setattr(google_auth_service.google_id_token, "verify_oauth2_token", _raise_transport)
    res_transport = client.post("/api/auth/google", json={"credential": "tok-anything"})
    assert res_transport.status_code == 503
    assert "Google verification servers" in res_transport.json()["message"]


@pytest.mark.asyncio
async def test_init_auth_indexes_is_idempotent_and_rejects_conflicts():
    class _AggCursor:
        def __init__(self, items):
            self._items = items

        async def to_list(self, length=None):
            return list(self._items)

    class _IndexCol:
        def __init__(self, name, *, duplicates=None):
            self.name = name
            self._duplicates = duplicates or []
            self._indexes = {}

        async def aggregate(self, pipeline):
            return _AggCursor(self._duplicates)

        async def index_information(self):
            return dict(self._indexes)

        async def create_index(self, keys, **kwargs):
            self._indexes[kwargs["name"]] = {
                "key": list(keys),
                "unique": bool(kwargs.get("unique", False)),
                "partialFilterExpression": kwargs.get("partialFilterExpression"),
                "expireAfterSeconds": kwargs.get("expireAfterSeconds"),
            }

    class _FakeDb:
        def __init__(self, cols):
            self.cols = cols

        async def list_collection_names(self):
            return list(self.cols.keys())

        async def create_collection(self, name):
            self.cols[name] = _IndexCol(name)

        def __getitem__(self, name):
            return self.cols[name]

    db = _FakeDb({"users": _IndexCol("users")})
    first = await ensure_auth_indexes(db)
    assert first["users.ux_users_email"] == "created"
    assert first["users.ux_users_googleSub"] == "created"
    assert first["email_verifications.ttl_email_verifications_expiresAt"] == "created"

    # Re-run is idempotent and skips cleanly without dropping
    second = await ensure_auth_indexes(db)
    assert all(status == "skipped" for status in second.values())

    # Duplicate email conflict aborts cleanly before index creation
    conflict_db = _FakeDb({"users": _IndexCol("users", duplicates=[{"_id": "dup@example.com", "count": 2}])})
    with pytest.raises(RuntimeError, match="Duplicate 'email'"):
        await ensure_auth_indexes(conflict_db)


@pytest.mark.asyncio
async def test_google_registration_account_type_viewer_admin_pending_and_link_preservation(
    google_auth_env, monkeypatch
):
    client, main_mod, mock_mongo_db = google_auth_env
    repo = UserRepository(mock_mongo_db)

    claims_by_tok = {
        "tok-viewer": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-g-viewer",
            "email": "g_viewer@gmail.com",
            "email_verified": True,
            "name": "Google Viewer",
        },
        "tok-req-admin": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-g-admin-req",
            "email": "g_admin_req@workspace.org",
            "email_verified": True,
            "name": "Google Admin Applicant",
        },
        "tok-link-local": {
            "iss": "https://accounts.google.com",
            "aud": "1234567890-testclient.apps.googleusercontent.com",
            "sub": "sub-g-link-req",
            "email": "local_applicant@example.com",
            "email_verified": True,
            "name": "Local Applicant",
        },
    }

    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: claims_by_tok[cred],
    )

    # 1. Invalid accountType rejected with 400
    assert (
        client.post(
            "/api/auth/google",
            json={"credential": "tok-viewer", "accountType": "ROOT"},
        ).status_code
        == 400
    )

    # 2. Direct Viewer registration via Google
    res_v = client.post(
        "/api/auth/google",
        json={"credential": "tok-viewer", "accountType": "VIEWER"},
    )
    assert res_v.status_code == 200
    assert res_v.json()["role"] == "ROLE_USER"
    assert res_v.json()["requestedAccountType"] == "VIEWER"
    assert res_v.json()["adminRequestStatus"] is None

    # Existing Google Viewer selecting ADMIN on re-registration preserves existing ROLE_USER
    res_v_retry = client.post(
        "/api/auth/google",
        json={"credential": "tok-viewer", "accountType": "ADMIN"},
    )
    assert res_v_retry.status_code == 200
    assert res_v_retry.json()["role"] == "ROLE_USER"
    assert res_v_retry.json()["isNewUser"] is False

    # 3. Uninvited Google Admin registration -> creates ROLE_USER + adminRequestStatus=PENDING until approved/invited
    res_a = client.post(
        "/api/auth/google",
        json={"credential": "tok-req-admin", "accountType": "ADMIN"},
    )
    assert res_a.status_code == 200
    assert res_a.json()["role"] == "ROLE_USER"
    assert res_a.json()["adminRequestStatus"] == "PENDING"
    assert res_a.json()["isNewUser"] is True

    # Invited Google Admin registration consumes invitation -> receives ROLE_ADMIN directly
    from app.init_admin import initialize_first_admin
    from app.repositories import AdminAuthorizationRepository

    inviter = await initialize_first_admin(mock_mongo_db, username="g_root_admin", password="Root!Password1")
    await AdminAuthorizationRepository(mock_mongo_db).create_invitation(
        email="invited_google@workspace.org",
        invited_by_id=inviter["id"],
        invited_by_username=inviter["username"],
    )
    claims_by_tok["tok-invited-admin"] = {
        "iss": "https://accounts.google.com",
        "aud": "1234567890-testclient.apps.googleusercontent.com",
        "sub": "sub-g-invited-admin",
        "email": "invited_google@workspace.org",
        "email_verified": True,
        "name": "Invited Google Admin",
    }
    res_invited = client.post(
        "/api/auth/google",
        json={"credential": "tok-invited-admin", "accountType": "ADMIN"},
    )
    assert res_invited.status_code == 200
    assert res_invited.json()["role"] == "ROLE_ADMIN"
    assert res_invited.json()["isNewUser"] is True

    # Returning Google Admin login without expectedRole automatically authenticates as ROLE_ADMIN
    auto_admin = client.post("/api/auth/google", json={"credential": "tok-invited-admin"})
    assert auto_admin.status_code == 200
    assert auto_admin.json()["role"] == "ROLE_ADMIN"

    # Existing Admin signing in with accountType=VIEWER NEVER downgrades ROLE_ADMIN
    keep_admin = client.post(
        "/api/auth/google",
        json={"credential": "tok-invited-admin", "accountType": "VIEWER"},
    )
    assert keep_admin.status_code == 200
    assert keep_admin.json()["role"] == "ROLE_ADMIN"

    # 4. Existing local Viewer linking Google preserves existing ROLE_USER
    await repo.create_user(
        username="local_applicant",
        email="local_applicant@example.com",
        email_verified=True,
        password_hash=main_mod.hash_password("Local!Pass123"),
        role="ROLE_USER",
        active=True,
    )
    link_challenge = client.post(
        "/api/auth/google",
        json={"credential": "tok-link-local", "accountType": "ADMIN"},
    )
    assert link_challenge.status_code == 200
    ch = link_challenge.json()
    assert ch["requiresAccountLink"] is True

    completed = client.post(
        "/api/auth/google/link",
        json={"linkToken": ch["linkToken"], "password": "Local!Pass123"},
    )
    assert completed.status_code == 200
    assert completed.json()["role"] == "ROLE_USER"


@pytest.mark.asyncio
async def test_google_signin_blocks_unverified_local_account_with_verification_recovery(
    google_auth_env, monkeypatch
):
    client, main_mod, mock_mongo_db = google_auth_env
    repo = UserRepository(mock_mongo_db)

    # Create an unverified local account holding the email
    await repo.create_user(
        username="unverified_local",
        email="pending.google.link@example.com",
        email_verified=False,
        password_hash=main_mod.hash_password("LocalPass!99"),
        role="ROLE_USER",
        active=False,
        auth_provider="local",
    )

    monkeypatch.setattr(
        google_auth_service.google_id_token,
        "verify_oauth2_token",
        lambda cred, req, audience=None: {
            "iss": "https://accounts.google.com",
            "aud": audience,
            "sub": "sub-unverified-local-link",
            "email": "pending.google.link@example.com",
            "email_verified": True,
            "name": "Pending Local User",
        },
    )

    # Google Sign-In MUST NOT auto-link or bypass email PIN verification
    res = client.post("/api/auth/google", json={"credential": "tok-pending-link"})
    assert res.status_code == 403
    body = res.json()
    assert body["code"] == "EMAIL_VERIFICATION_REQUIRED"
    assert body["action"] == "VERIFY_EMAIL"
    assert body["requiresVerification"] is True
    assert body["email"] == "pending.google.link@example.com"
    assert "token" not in body

    stored = await repo.get_by_email("pending.google.link@example.com")
    assert stored is not None
    assert stored.get("googleSub") is None
    assert stored.get("emailVerified") is False

