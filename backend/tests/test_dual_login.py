"""Tests for dual username/email login, registration usernames, user uniqueness, and audit logs."""

import json

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

# isort: split
from app.api import deps
from app.api.v1.endpoints import auth, database, users
from app.core import security
from app.db.base import Base
from app.db.session import get_db
from app.models import SecurityAuditLog, User

TEST_PASSWORD = "CorrectHorse!Battery99"
WRONG_PASSWORD = "SuperSecretWrongPassword!88"


@pytest.fixture
async def auth_env(mock_settings, monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    hashed = security.get_password_hash(TEST_PASSWORD)
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with sessions() as db:
            db.add_all(
                [
                    User(
                        id="admin-1",
                        email="admin@example.org",
                        username="SysAdmin",
                        full_name="System Admin",
                        hashed_password=hashed,
                        role="admin",
                        is_superuser=True,
                        is_active=True,
                    ),
                    User(
                        id="alice-1",
                        email="alice@example.org",
                        username="Alice_Dev",
                        full_name="Alice Developer",
                        hashed_password=hashed,
                        role="member",
                        is_superuser=False,
                        is_active=True,
                    ),
                    User(
                        id="disabled-1",
                        email="disabled@example.org",
                        username="Disabled_User",
                        full_name="Disabled User",
                        hashed_password=hashed,
                        role="member",
                        is_superuser=False,
                        is_active=False,
                    ),
                ]
            )
            await db.commit()

        async def test_db():
            async with sessions() as db:
                yield db

        auth.reset_login_rate_limiter()
        monkeypatch.setattr(deps, "settings", mock_settings)
        monkeypatch.setattr(auth, "settings", mock_settings)
        app = FastAPI()
        app.include_router(auth.router, prefix="/auth")
        app.include_router(users.router, prefix="/users")
        app.include_router(database.router, prefix="/database")
        app.dependency_overrides[get_db] = test_db

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("203.0.113.10", 54321)),
            base_url="http://test",
        ) as client:
            yield {"client": client, "sessions": sessions}
    finally:
        auth.reset_login_rate_limiter()
        await engine.dispose()


def _bearer(user_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {security.create_access_token(user_id)}"}


async def _audit_logs(sessions) -> list[SecurityAuditLog]:
    async with sessions() as db:
        return list(
            (await db.scalars(select(SecurityAuditLog).order_by(SecurityAuditLog.created_at))).all()
        )


@pytest.mark.parametrize(
    "identifier",
    ["Alice_Dev", "  alice_dev  ", "ALICE_DEV", "alice@example.org", "  ALICE@EXAMPLE.ORG  "],
)
async def test_login_accepts_username_or_email_case_insensitive(auth_env, identifier):
    client, sessions = auth_env["client"], auth_env["sessions"]
    response = await client.post(
        "/auth/login",
        data={"username": identifier, "password": TEST_PASSWORD},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["token_type"] == "bearer"
    assert payload["access_token"]

    me = await client.get(
        "/users/me", headers={"Authorization": f"Bearer {payload['access_token']}"}
    )
    assert me.status_code == 200
    assert me.json()["id"] == "alice-1"
    assert me.json()["username"] == "Alice_Dev"

    logs = await _audit_logs(sessions)
    assert len(logs) == 1
    assert logs[0].action == "auth.login"
    assert logs[0].status == "success"
    assert logs[0].actor_id == "alice-1"
    assert logs[0].actor_email == "alice@example.org"
    assert logs[0].ip_address == "203.0.113.10"


async def test_wrong_password_logs_failure_without_plaintext_password(auth_env):
    client, sessions = auth_env["client"], auth_env["sessions"]
    response = await client.post(
        "/auth/login",
        data={"username": "alice_dev", "password": WRONG_PASSWORD},
    )
    assert response.status_code == 400

    logs = await _audit_logs(sessions)
    assert len(logs) == 1
    entry = logs[0]
    assert entry.action == "auth.login"
    assert entry.status == "failure"
    assert entry.actor_id == "alice-1"
    assert entry.actor_email == "alice@example.org"
    assert entry.ip_address == "203.0.113.10"
    assert WRONG_PASSWORD not in entry.summary
    assert WRONG_PASSWORD not in (entry.actor_email or "")
    assert WRONG_PASSWORD not in json.dumps(entry.details or {})


async def test_unknown_identifier_and_disabled_user_log_failures_without_password(auth_env):
    client, sessions = auth_env["client"], auth_env["sessions"]
    missing = await client.post(
        "/auth/login",
        data={"username": "NoSuchUser", "password": WRONG_PASSWORD},
    )
    assert missing.status_code == 400

    disabled = await client.post(
        "/auth/login",
        data={"username": "disabled_user", "password": TEST_PASSWORD},
    )
    assert disabled.status_code == 400

    logs = await _audit_logs(sessions)
    assert len(logs) == 2
    assert logs[0].action == "auth.login"
    assert logs[0].status == "failure"
    assert logs[0].actor_id is None
    assert logs[0].actor_email == "nosuchuser"
    assert WRONG_PASSWORD not in json.dumps(logs[0].details or {})

    assert logs[1].action == "auth.login"
    assert logs[1].status == "failure"
    assert logs[1].actor_id == "disabled-1"
    assert (logs[1].details or {}).get("reason") == "account_disabled"
    assert TEST_PASSWORD not in json.dumps(logs[1].details or {})


async def test_register_valid_blank_and_duplicate_username(auth_env):
    client, sessions = auth_env["client"], auth_env["sessions"]

    created = await client.post(
        "/auth/register",
        json={
            "email": "bob@example.org",
            "password": TEST_PASSWORD,
            "full_name": "Bob",
            "username": "  Bob.Dev-1  ",
        },
    )
    assert created.status_code == 200, created.text
    assert created.json()["username"] == "Bob.Dev-1"

    blank = await client.post(
        "/auth/register",
        json={
            "email": "carol@example.org",
            "password": TEST_PASSWORD,
            "full_name": "Carol",
            "username": "   ",
        },
    )
    assert blank.status_code == 200, blank.text
    assert blank.json()["username"] is None

    duplicate = await client.post(
        "/auth/register",
        json={
            "email": "other@example.org",
            "password": TEST_PASSWORD,
            "full_name": "Other",
            "username": "ALICE_DEV",
        },
    )
    assert duplicate.status_code == 400
    assert duplicate.json()["detail"] == "该用户名已被使用"

    logs = await _audit_logs(sessions)
    assert [entry.action for entry in logs] == ["auth.register", "auth.register"]
    assert logs[0].details == {"username": "Bob.Dev-1"}
    assert TEST_PASSWORD not in json.dumps(logs[0].details or {})


@pytest.mark.parametrize("bad_username", ["ab", "a" * 33, "bad name", "bad@name", "user/1"])
async def test_register_rejects_invalid_username(auth_env, bad_username):
    client = auth_env["client"]
    response = await client.post(
        "/auth/register",
        json={
            "email": "invalid@example.org",
            "password": TEST_PASSWORD,
            "full_name": "Invalid",
            "username": bad_username,
        },
    )
    assert response.status_code == 422


async def test_users_username_uniqueness_search_and_audit_events(auth_env):
    client, sessions = auth_env["client"], auth_env["sessions"]
    admin_headers = _bearer("admin-1")
    alice_headers = _bearer("alice-1")

    # Duplicate username rejected on admin create (case-insensitive).
    dup_create = await client.post(
        "/users/",
        headers=admin_headers,
        json={
            "email": "new@example.org",
            "password": TEST_PASSWORD,
            "full_name": "New User",
            "username": "alice_dev",
        },
    )
    assert dup_create.status_code == 400
    assert dup_create.json()["detail"] == "该用户名已被使用"

    # Unique username succeeds and logs user.create without password.
    created = await client.post(
        "/users/",
        headers=admin_headers,
        json={
            "email": "dana@example.org",
            "password": TEST_PASSWORD,
            "full_name": "Dana",
            "username": "Dana.QA",
        },
    )
    assert created.status_code == 200, created.text
    dana_id = created.json()["id"]
    assert created.json()["username"] == "Dana.QA"

    # Duplicate username rejected on admin update and self-update.
    dup_admin_update = await client.put(
        f"/users/{dana_id}",
        headers=admin_headers,
        json={"username": "ALICE_DEV"},
    )
    assert dup_admin_update.status_code == 400

    dup_self_update = await client.put(
        "/users/me",
        headers=alice_headers,
        json={"username": "dana.qa"},
    )
    assert dup_self_update.status_code == 400

    # Self-update to a fresh username succeeds and logs user.update.
    self_update = await client.put(
        "/users/me",
        headers=alice_headers,
        json={"username": "Alice_Updated"},
    )
    assert self_update.status_code == 200
    assert self_update.json()["username"] == "Alice_Updated"

    # Admin search matches username.
    found = await client.get("/users/", headers=admin_headers, params={"search": "alice_updated"})
    assert found.status_code == 200
    assert found.json()["total"] == 1
    assert [u["id"] for u in found.json()["users"]] == ["alice-1"]

    logs = await _audit_logs(sessions)
    assert [entry.action for entry in logs] == ["user.create", "user.update"]
    assert TEST_PASSWORD not in json.dumps(logs[0].details or {})
    assert logs[1].actor_id == "alice-1"
    assert (logs[1].details or {}).get("self_service") is True


async def test_retention_endpoints_require_admin_and_validate_bounds(auth_env):
    client = auth_env["client"]
    member_headers = _bearer("alice-1")
    admin_headers = _bearer("admin-1")

    for path in ("/database/retention/preview", "/database/retention/execute"):
        denied = await client.post(path, headers=member_headers, json={})
        assert denied.status_code == 403

    invalid = await client.post(
        "/database/retention/preview",
        headers=admin_headers,
        json={"task_days": 3},
    )
    assert invalid.status_code == 422

    preview = await client.post(
        "/database/retention/preview",
        headers=admin_headers,
        json={"task_days": 90, "recycle_bin_days": 30, "audit_log_days": 180},
    )
    assert preview.status_code == 200
    assert preview.json()["total"] == 0
