"""Tests for team governance: audit logging, retention service, and bootstrap username."""

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr, ValidationError
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.core.security import create_access_token
from app.db import init_db as bootstrap
from app.db.base import Base
from app.db.session import get_db
from app.models import (
    AgentCheckpoint,
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditIssue,
    AuditSastSignal,
    AuditSlice,
    AuditTask,
    Project,
    ProjectMember,
    SecurityAuditLog,
    User,
)
from app.schemas.user import UserCreate, UserUpdate, normalize_username
from app.services import zip_storage
from app.services.audit_log_service import record_audit_event
from app.services.retention_service import execute_retention, preview_retention


@pytest.fixture
async def gov_sessions(tmp_path, monkeypatch):
    monkeypatch.setattr(zip_storage.settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        yield sessions, engine
    finally:
        await engine.dispose()


def test_normalize_username_and_schemas():
    assert normalize_username(None) is None
    assert normalize_username("   ") is None
    assert normalize_username(" Alice_01.a-b ") == "Alice_01.a-b"

    for bad in ("ab", "a" * 33, "bad user", "user@name", "中文名"):
        with pytest.raises(ValueError):
            normalize_username(bad)

    created = UserCreate(
        email="alice@example.org",
        password="secret-password",
        full_name="Alice",
        username=" Alice_01 ",
    )
    assert created.username == "Alice_01"

    empty_update = UserUpdate(username="   ")
    assert empty_update.username is None

    with pytest.raises(ValidationError):
        UserUpdate(username="x")


async def test_record_audit_event_redacts_secrets_and_sensitive_keys(gov_sessions):
    sessions, _ = gov_sessions
    raw_key = "sk-supersecret1234567890"
    raw_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturevalue"
    long_summary = f"Changed config password=hunter2 token={raw_key} " + ("a" * 600)
    long_resource_id = "r" * 200

    async with sessions() as db:
        admin = User(
            id="admin-1",
            email="admin@example.org",
            full_name="Admin",
            hashed_password="h",
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        db.add(admin)
        await db.commit()

        entry = await record_audit_event(
            db,
            action="config.update",
            resource_type="config",
            summary=long_summary,
            actor=admin,
            resource_id=long_resource_id,
            status="success",
            ip_address="198.51.100.7",
            details={
                "provider": "openai",
                "password": "plain-password",
                "passwd": "p",
                "access_token": "tok-123",
                "client_secret": "sec-123",
                "api_key": raw_key,
                "apikey": "ak-123",
                "hashed_password": "bcrypt-hash",
                "authorization": f"Bearer {raw_jwt}",
                "set-cookie": "session=abc",
                "private_key": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
                "source_code": "print('secret')",
                "file_content": "secret body",
                "nested": {
                    "note": f"bearer {raw_jwt}",
                    "items": [
                        {"token": "nested-tok", "label": "safe"},
                        f"key={raw_key}",
                    ],
                },
                "count": 3,
            },
            commit=True,
        )

    async with sessions() as db:
        saved = await db.get(SecurityAuditLog, entry.id)
        assert saved is not None
        assert saved.actor_id == "admin-1"
        assert saved.actor_email == "admin@example.org"
        assert len(saved.summary) == 512
        assert len(saved.resource_id) == 128
        assert raw_key not in saved.summary
        assert "hunter2" not in saved.summary
        assert "[REDACTED]" in saved.summary

        details = saved.details
        for sensitive_key in (
            "password",
            "passwd",
            "access_token",
            "client_secret",
            "api_key",
            "apikey",
            "hashed_password",
            "authorization",
            "set-cookie",
            "private_key",
            "source_code",
            "file_content",
        ):
            assert details[sensitive_key] == "[REDACTED]", sensitive_key

        assert details["provider"] == "openai"
        assert details["count"] == 3
        assert raw_jwt not in details["nested"]["note"]
        assert details["nested"]["items"][0] == {"token": "[REDACTED]", "label": "safe"}
        assert raw_key not in details["nested"]["items"][1]


async def test_audit_logs_endpoint_auth_and_filters(gov_sessions, mock_settings, monkeypatch):
    sessions, _ = gov_sessions
    now = datetime.now(UTC)

    async with sessions() as db:
        db.add_all(
            [
                User(
                    id="sys-admin",
                    email="admin@example.org",
                    full_name="Admin",
                    hashed_password="h",
                    role="admin",
                    is_superuser=True,
                    is_active=True,
                ),
                User(
                    id="member-1",
                    email="member@example.org",
                    full_name="Member",
                    hashed_password="h",
                    role="member",
                    is_superuser=False,
                    is_active=True,
                ),
                SecurityAuditLog(
                    id="l-1",
                    actor_id="sys-admin",
                    actor_email="admin@example.org",
                    action="auth.login",
                    resource_type="user",
                    resource_id="sys-admin",
                    status="success",
                    summary="Admin signed in",
                    created_at=now - timedelta(hours=1),
                ),
                SecurityAuditLog(
                    id="l-2",
                    actor_id=None,
                    actor_email="alice@example.org",
                    action="auth.login",
                    resource_type="user",
                    resource_id="alice-id",
                    status="failure",
                    summary="Invalid password attempt",
                    created_at=now - timedelta(days=2),
                ),
                SecurityAuditLog(
                    id="l-3",
                    actor_id="sys-admin",
                    actor_email="admin@example.org",
                    action="project.delete",
                    resource_type="project",
                    resource_id="proj-42",
                    status="success",
                    summary="Soft-deleted legacy repo",
                    created_at=now - timedelta(days=45),
                ),
            ]
        )
        await db.commit()

    async def override_db():
        async with sessions() as db:
            yield db

    monkeypatch.setattr(deps, "settings", mock_settings)
    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")
    app.dependency_overrides[get_db] = override_db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        unauth = await client.get("/api/v1/audit-logs/")
        assert unauth.status_code == 401

        member_resp = await client.get(
            "/api/v1/audit-logs/",
            headers={"Authorization": f"Bearer {create_access_token('member-1')}"},
        )
        assert member_resp.status_code == 403

        admin_headers = {"Authorization": f"Bearer {create_access_token('sys-admin')}"}
        all_resp = await client.get("/api/v1/audit-logs/", headers=admin_headers)
        assert all_resp.status_code == 200
        body = all_resp.json()
        assert body["total"] == 3
        assert [item["id"] for item in body["items"]] == ["l-1", "l-2", "l-3"]

        filtered = await client.get(
            "/api/v1/audit-logs/",
            params={"action": "auth.login", "status": "failure", "search": "alice", "days": 7},
            headers=admin_headers,
        )
        assert filtered.status_code == 200
        assert filtered.json()["total"] == 1
        assert filtered.json()["items"][0]["id"] == "l-2"

        paged = await client.get(
            "/api/v1/audit-logs/",
            params={"skip": 1, "limit": 1},
            headers=admin_headers,
        )
        assert paged.status_code == 200
        assert paged.json()["total"] == 3
        assert paged.json()["skip"] == 1
        assert paged.json()["limit"] == 1
        assert [item["id"] for item in paged.json()["items"]] == ["l-2"]


async def test_retention_preview_and_execute(gov_sessions, tmp_path):
    sessions, engine = gov_sessions
    now = datetime.now(UTC)
    old_task_ts = now - timedelta(days=120)
    recent_task_ts = now - timedelta(days=10)
    old_project_ts = now - timedelta(days=45)
    recent_project_ts = now - timedelta(days=5)
    old_log_ts = now - timedelta(days=200)
    recent_log_ts = now - timedelta(days=5)

    # Save real zip attachments for active and expired soft-deleted projects.
    src_zip = tmp_path / "dummy.zip"
    src_zip.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    await zip_storage.save_project_zip("proj-active", str(src_zip), "active.zip", "owner-1")
    await zip_storage.save_project_zip("proj-expired", str(src_zip), "expired.zip", "owner-1")

    async with sessions() as db:
        owner = User(
            id="owner-1",
            email="owner@example.org",
            full_name="Owner",
            hashed_password="h",
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        db.add(owner)
        db.add_all(
            [
                Project(
                    id="proj-active",
                    name="Active",
                    source_type="zip",
                    owner_id="owner-1",
                    is_active=True,
                    created_at=old_project_ts,
                    updated_at=old_project_ts,
                ),
                Project(
                    id="proj-expired",
                    name="Expired Bin",
                    source_type="zip",
                    owner_id="owner-1",
                    is_active=False,
                    created_at=old_project_ts,
                    updated_at=old_project_ts,
                ),
                Project(
                    id="proj-recent-bin",
                    name="Recent Bin",
                    source_type="repository",
                    owner_id="owner-1",
                    is_active=False,
                    created_at=old_project_ts,
                    updated_at=recent_project_ts,
                ),
                ProjectMember(project_id="proj-expired", user_id="owner-1", role="owner"),
            ]
        )

        # Audit tasks: 4 expired terminal (keep recent + active running), plus 1 recent inside expired project.
        for status in ("completed", "failed", "cancelled", "canceled"):
            tid = f"at-old-{status}"
            db.add(
                AuditTask(
                    id=tid,
                    project_id="proj-active",
                    created_by="owner-1",
                    task_type="repository",
                    status=status,
                    created_at=old_task_ts,
                    completed_at=old_task_ts,
                )
            )
            db.add(
                AuditIssue(
                    id=f"issue-{status}",
                    task_id=tid,
                    file_path="a.py",
                    issue_type="security",
                    severity="high",
                    status="open",
                )
            )
        db.add_all(
            [
                AuditTask(
                    id="at-old-running",
                    project_id="proj-active",
                    created_by="owner-1",
                    task_type="repository",
                    status="running",
                    created_at=old_task_ts,
                ),
                AuditTask(
                    id="at-recent-done",
                    project_id="proj-active",
                    created_by="owner-1",
                    task_type="repository",
                    status="completed",
                    created_at=recent_task_ts,
                    completed_at=recent_task_ts,
                ),
                AuditTask(
                    id="at-in-expired-proj-old",
                    project_id="proj-expired",
                    created_by="owner-1",
                    task_type="zip",
                    status="completed",
                    created_at=old_task_ts,
                    completed_at=old_task_ts,
                ),
                AuditTask(
                    id="at-in-expired-proj-recent",
                    project_id="proj-expired",
                    created_by="owner-1",
                    task_type="zip",
                    status="completed",
                    created_at=recent_task_ts,
                    completed_at=recent_task_ts,
                ),
            ]
        )

        # Agent tasks: expired terminal with full child tree + keep running/paused/recent.
        for status in ("completed", "failed", "cancelled", "canceled"):
            ag_id = f"ag-old-{status}"
            db.add(
                AgentTask(
                    id=ag_id,
                    project_id="proj-active",
                    created_by="owner-1",
                    status=status,
                    created_at=old_task_ts,
                    updated_at=old_task_ts,
                    completed_at=old_task_ts,
                )
            )
        await db.flush()
        slice_obj = AuditSlice(
            id="sl-1",
            task_id="ag-old-completed",
            slice_key="k",
            slice_type="module",
            title="t",
            target_files=["a.py"],
        )
        sig_obj = AuditSastSignal(
            id="sig-1",
            task_id="ag-old-completed",
            tool_name="semgrep",
            rule_id="r1",
            severity="medium",
            file_path="a.py",
            line_start=1,
            message="msg",
        )
        db.add_all(
            [
                slice_obj,
                sig_obj,
                AgentFinding(
                    id="af-1",
                    task_id="ag-old-completed",
                    slice_id="sl-1",
                    signal_id="sig-1",
                    title="Finding",
                    vulnerability_type="other",
                    severity="low",
                    file_path="a.py",
                    line_start=1,
                ),
                AgentEvent(
                    id="ae-1",
                    task_id="ag-old-completed",
                    event_type="progress",
                    message="m",
                ),
                AgentTreeNode(
                    id="an-1",
                    task_id="ag-old-completed",
                    agent_id="root",
                    agent_name="Root",
                    agent_type="agent",
                    slice_id="sl-1",
                ),
                AgentCheckpoint(
                    id="ac-1",
                    task_id="ag-old-completed",
                    agent_id="root",
                    agent_name="Root",
                    agent_type="agent",
                    status="completed",
                    iteration=1,
                    state_data="{}",
                    checkpoint_type="final",
                ),
                AuditBlackboardNote(
                    id="bn-1",
                    task_id="ag-old-completed",
                    note_type="note",
                    note_key="k",
                    payload={},
                ),
                AgentTask(
                    id="ag-old-running",
                    project_id="proj-active",
                    created_by="owner-1",
                    status="running",
                    created_at=old_task_ts,
                    updated_at=old_task_ts,
                ),
                AgentTask(
                    id="ag-recent-done",
                    project_id="proj-active",
                    created_by="owner-1",
                    status="completed",
                    created_at=recent_task_ts,
                    updated_at=recent_task_ts,
                    completed_at=recent_task_ts,
                ),
            ]
        )

        db.add_all(
            [
                SecurityAuditLog(
                    id="log-old",
                    action="auth.login",
                    resource_type="user",
                    status="success",
                    summary="Old log",
                    created_at=old_log_ts,
                ),
                SecurityAuditLog(
                    id="log-recent",
                    action="auth.login",
                    resource_type="user",
                    status="success",
                    summary="Recent log",
                    created_at=recent_log_ts,
                ),
            ]
        )
        await db.commit()

        preview = await preview_retention(db, task_days=90, recycle_bin_days=30, audit_log_days=180)
        assert preview == {
            "audit_tasks": 5,
            "agent_tasks": 4,
            "recycle_bin_projects": 1,
            "audit_logs": 1,
            "total": 11,
            "thresholds": {"task_days": 90, "recycle_bin_days": 30, "audit_log_days": 180},
        }
        # Confirm preview is read-only.
        assert await db.get(Project, "proj-expired") is not None
        assert await db.get(SecurityAuditLog, "log-old") is not None

        result = await execute_retention(
            db,
            task_days=90,
            recycle_bin_days=30,
            audit_log_days=180,
            actor=owner,
            ip_address="127.0.0.1",
        )
        assert result["deleted"] == {
            "audit_tasks": 5,
            "agent_tasks": 4,
            "recycle_bin_projects": 1,
            "audit_logs": 1,
        }
        assert result["total_deleted"] == 11

    assert not zip_storage.get_project_zip_path("proj-expired").exists()
    assert not zip_storage.get_project_zip_meta_path("proj-expired").exists()
    assert zip_storage.get_project_zip_path("proj-active").exists()

    async with sessions() as db:
        assert set((await db.scalars(select(Project.id))).all()) == {
            "proj-active",
            "proj-recent-bin",
        }
        assert set((await db.scalars(select(AuditTask.id))).all()) == {
            "at-old-running",
            "at-recent-done",
        }
        assert set((await db.scalars(select(AgentTask.id))).all()) == {
            "ag-old-running",
            "ag-recent-done",
        }
        logs = (await db.scalars(select(SecurityAuditLog).order_by(SecurityAuditLog.id))).all()
        assert {log.action for log in logs} == {"auth.login", "retention.run"}
        run_log = next(log for log in logs if log.action == "retention.run")
        assert run_log.actor_id == "owner-1"
        assert run_log.ip_address == "127.0.0.1"
        assert run_log.details["total_deleted"] == 11

    async with engine.connect() as conn:
        assert (await conn.exec_driver_sql("PRAGMA foreign_key_check")).all() == []


async def test_ensure_admin_sets_and_backfills_bootstrap_username(gov_sessions, monkeypatch):
    sessions, _ = gov_sessions

    def set_bootstrap(email=None, password=None, username=None):
        monkeypatch.setattr(bootstrap.settings, "BOOTSTRAP_ADMIN_EMAIL", email)
        monkeypatch.setattr(
            bootstrap.settings,
            "BOOTSTRAP_ADMIN_PASSWORD",
            SecretStr(password) if password is not None else None,
        )
        monkeypatch.setattr(bootstrap.settings, "BOOTSTRAP_ADMIN_USERNAME", username)

    # Invalid username rejected cleanly before mutating DB.
    set_bootstrap("admin@example.org", "strong-bootstrap-password", "bad name!")
    async with sessions() as db:
        with pytest.raises(RuntimeError):
            await bootstrap.ensure_admin(db)

    # Conflict with existing user username when creating new admin.
    async with sessions() as db:
        db.add(
            User(
                id="member-x",
                email="member@example.org",
                username="Taken_User",
                full_name="Member",
                hashed_password="h",
                role="member",
                is_superuser=False,
                is_active=True,
            )
        )
        await db.commit()

    set_bootstrap("admin@example.org", "strong-bootstrap-password", "taken_user")
    async with sessions() as db:
        with pytest.raises(RuntimeError, match="用户名已被占用"):
            await bootstrap.ensure_admin(db)

    # New bootstrap admin receives configured username.
    set_bootstrap("admin@example.org", "strong-bootstrap-password", "Sec_Admin")
    async with sessions() as db:
        await bootstrap.ensure_admin(db)
    async with sessions() as db:
        admin = await db.scalar(select(User).where(User.email == "admin@example.org"))
        assert admin is not None and admin.username == "Sec_Admin"

        # Existing non-null username is never overwritten.
        set_bootstrap(username="Different_Name")
    async with sessions() as db:
        await bootstrap.ensure_admin(db)
    async with sessions() as db:
        admin = await db.scalar(select(User).where(User.email == "admin@example.org"))
        assert admin is not None and admin.username == "Sec_Admin"

        # Reset username to None; taken username does NOT overwrite or raise.
        admin.username = None
        await db.commit()
    set_bootstrap(username="taken_user")
    async with sessions() as db:
        await bootstrap.ensure_admin(db)
    async with sessions() as db:
        admin = await db.scalar(select(User).where(User.email == "admin@example.org"))
        assert admin is not None and admin.username is None

    # Unused username backfills existing admin whose username is None.
    set_bootstrap(username="Root.Admin")
    async with sessions() as db:
        await bootstrap.ensure_admin(db)
    async with sessions() as db:
        admin = await db.scalar(select(User).where(User.email == "admin@example.org"))
        assert admin is not None and admin.username == "Root.Admin"
