"""Controlled first-admin initialization utility for MongoDB-backed Movbee.

Usage (from Video_sharing_backend_git):
    python -m app.init_admin --username <admin_username>

Prompts securely for the password via stdin (or reads it from an explicit
operator-specified environment variable passed with --password-env) and refuses
to run if any ROLE_ADMIN user already exists or if the target username is taken.
Never contains hardcoded credentials and never touches SQLite databases.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from typing import Any, Optional

import bcrypt

from . import database as db_mod
from .repositories import DuplicateResourceError, UserRepository


class AdminAlreadyExistsError(RuntimeError):
    """Raised when attempting to initialize a first admin while an admin already exists."""


def hash_admin_password(password: str) -> str:
    """Hash an operator-supplied password with bcrypt."""
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


async def initialize_first_admin(
    db: Any,
    *,
    username: str,
    password: str,
) -> dict[str, Any]:
    """Create the initial ROLE_ADMIN account in MongoDB when no admin exists yet."""
    if db is None:
        raise RuntimeError("MongoDB database connection is unavailable.")

    clean_username = (username or "").strip()
    if not clean_username:
        raise ValueError("An explicit non-empty admin username is required.")
    if not password or not password.strip():
        raise ValueError("An explicit non-empty admin password is required.")

    repo = UserRepository(db)
    if await repo.admin_exists():
        raise AdminAlreadyExistsError(
            "An admin account already exists in MongoDB; refusing to create another admin."
        )

    existing_user = await repo.get_by_username(clean_username)
    if existing_user is not None:
        raise DuplicateResourceError(
            f"Account '{clean_username}' already exists; refusing to overwrite existing account."
        )

    password_hash = hash_admin_password(password)
    created = await repo.create_user(
        username=clean_username,
        password_hash=password_hash,
        role="ROLE_ADMIN",
        active=True,
        is_team_member=True,
    )
    serialized = UserRepository.serialize_user(created)
    if serialized is None:
        raise RuntimeError("Failed to serialize created admin account.")
    return serialized


async def _run_cli(username: str, password: str) -> dict[str, Any]:
    connected = await db_mod.connect_to_mongo()
    if not connected:
        raise RuntimeError("Failed to connect to MongoDB. Check MONGODB_URI and MONGODB_DATABASE.")
    try:
        db = db_mod.get_mongo_database()
        return await initialize_first_admin(db, username=username, password=password)
    finally:
        await db_mod.close_mongo_connection()


async def _run_grant_team(username: str) -> dict[str, Any]:
    connected = await db_mod.connect_to_mongo()
    if not connected:
        raise RuntimeError("Failed to connect to MongoDB. Check MONGODB_URI and MONGODB_DATABASE.")
    try:
        db = db_mod.get_mongo_database()
        updated = await UserRepository(db).grant_team_member(username)
        if updated is None:
            raise LookupError(f"User '{username}' not found.")
        serialized = UserRepository.serialize_user(updated)
        if serialized is None:
            raise RuntimeError("Failed to serialize updated team account.")
        return serialized
    finally:
        await db_mod.close_mongo_connection()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.init_admin",
        description="Safely initialize the first Movbee ROLE_ADMIN / team user in MongoDB.",
    )
    parser.add_argument(
        "--username",
        default=None,
        help="Explicit username for the first ROLE_ADMIN account (no default).",
    )
    parser.add_argument(
        "--password-env",
        default=None,
        help="Optional name of an environment variable holding the operator-provided password.",
    )
    parser.add_argument(
        "--grant-team",
        default=None,
        help="Grant Movbee internal team privileges (isTeamMember=true) to an existing active ROLE_ADMIN username.",
    )
    args = parser.parse_args(argv)

    if args.grant_team:
        try:
            updated = asyncio.run(_run_grant_team(args.grant_team))
        except (LookupError, ValueError, RuntimeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(
            f"Granted team privileges: id={updated['id']} username={updated['username']} "
            f"role={updated['role']} isTeamMember={updated.get('isTeamMember')}"
        )
        return 0

    if not args.username:
        print("ERROR: Either --username or --grant-team is required.", file=sys.stderr)
        return 2

    if args.password_env:
        password = os.environ.get(args.password_env, "")
        if not password or not password.strip():
            print(
                f"ERROR: Environment variable '{args.password_env}' is empty or unset.",
                file=sys.stderr,
            )
            return 2
    else:
        password = getpass.getpass("First admin password: ")
        confirm = getpass.getpass("Confirm admin password: ")
        if password != confirm:
            print("ERROR: Passwords do not match.", file=sys.stderr)
            return 2

    try:
        created = asyncio.run(_run_cli(args.username, password))
    except (AdminAlreadyExistsError, DuplicateResourceError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"Initialized first admin account: id={created['id']} username={created['username']} "
        f"role={created['role']} active={created['active']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
