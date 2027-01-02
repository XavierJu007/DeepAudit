"""ShadowLens v34.0 Wave 19b Shard 2 comprehensive route coverage tests.

Exercises deterministic async handler and FastAPI route branches across:
- app/api/v1/endpoints/agent_tasks_routes/lifecycle.py
- app/api/v1/endpoints/agent_tasks_routes/findings_and_diff.py
- app/api/v1/endpoints/agent_tasks_routes/verification_and_patches.py
- app/api/v1/endpoints/agent_tasks_routes/exports_and_streams.py
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, Response
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import agent_tasks
from app.api.v1.endpoints.agent_tasks_routes import (
    exports_and_streams,
    findings_and_diff,
    lifecycle,
    verification_and_patches,
)
from app.core.encryption import encrypt_sensitive_data
from app.core.permissions import ProjectPermission
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentCheckpoint,
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditSastSignal,
    AuditSlice,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.audit_log import SecurityAuditLog
from app.models.finding_review import FindingReview
from app.models.project import Project, ProjectMember
from app.models.prompt_template import PromptTemplate
from app.models.user import User
from app.models.user_config import UserConfig
from app.models.v31_intelligence import AuditRegressionSnapshot
from app.services.audit_engine import incremental_audit, patch_auto_verifier
from app.services.audit_engine.blind_repro.verdict_and_enrichment import BlindReproResult
from app.services.audit_engine.blind_reproducer import LiveVerificationConfig
from app.services.audit_engine.ensemble import EnsembleConfig
from app.services.audit_engine.patch_verify.diff_normalization import (
    PATCH_VERIFIED,
    PatchVerificationOutcome,
)
from app.services.audit_engine.pipeline import _steering_callback_var
from app.services.audit_engine.runtime.events import RuntimeEvent, TaskEventBus
from app.services.finding_diff import compute_finding_fingerprint
from app.services.nornelle_stream_hub import nornelle_stream_hub
from app.services.report_generator import ReportGenerator
from app.services.suppression_store import upsert_suppression

_FAKE_SECRET = "sk-1234567890abcdef1234567890abcdef"


@dataclass
class _CovEnv:
    app: FastAPI
    sessions: async_sessionmaker[AsyncSession]
    tmp_path: Path
    owner: User
    member: User
    viewer: User
    admin: User
    outsider: User
    project: Project
    other_project: Project
    inactive_project: Project

    def client(self, user_id: str | None = None) -> httpx.AsyncClient:
        hdrs = {"Authorization": f"Bearer {create_access_token(user_id)}"} if user_id else {}
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="http://test",
            headers=hdrs,
        )


def _make_request(headers: dict[str, str] | None = None) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()
    ]
    scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/",
        "headers": raw_headers,
    }
    return Request(scope)


def _task_create(**kwargs: Any) -> lifecycle.AgentTaskCreate:
    return lifecycle.AgentTaskCreate.model_validate(kwargs)


def _make_sample_workspace(root: Path) -> tuple[Path, str, str]:
    """Create a real minimal Python project on disk and return (root, valid_diff, shifted_diff)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "requirements.txt").write_text("flask==3.0.3\nrequests==2.32.3\n", encoding="utf-8")
    (root / "app.py").write_text(
        "import sqlite3\n"
        "\n"
        "def get_user(conn, user_id):\n"
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "    return conn.execute(query).fetchall()\n"
        "\n"
        "def helper():\n"
        "    return 1\n",
        encoding="utf-8",
    )
    (root / "extra.py").write_text("def extra():\n    return 'old'\n", encoding="utf-8")
    valid_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -2,5 +2,5 @@\n"
        " \n"
        " def get_user(conn, user_id):\n"
        '-    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "-    return conn.execute(query).fetchall()\n"
        '+    query = "SELECT * FROM users WHERE id = ?"\n'
        "+    return conn.execute(query, (user_id,)).fetchall()\n"
        " \n"
    )
    shifted_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -40,5 +40,5 @@\n"
        " # stale context line that does not exist in app.py\n"
        " def get_user(conn, user_id):\n"
        '-    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "-    return conn.execute(query).fetchall()\n"
        '+    query = "SELECT * FROM users WHERE id = ?"\n'
        "+    return conn.execute(query, (user_id,)).fetchall()\n"
        " \n"
    )
    return root, valid_diff, shifted_diff


async def _collect_streaming_bytes(resp: Any) -> bytes:
    parts: list[bytes] = []
    async for chunk in resp.body_iterator:
        if isinstance(chunk, bytes):
            parts.append(chunk)
        else:
            parts.append(str(chunk).encode("utf-8"))
    return b"".join(parts)


@pytest.fixture
async def cov_env(
    tmp_path: Path,
    mock_settings: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[_CovEnv]:
    """Isolated SQLite in-memory DB, stores, and FastAPI router for route coverage."""
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(tmp_path / "security_memory"))
    monkeypatch.delenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", raising=False)
    monkeypatch.setattr(deps, "settings", mock_settings)

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_fk(connection: Any, _record: Any) -> None:
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    for mod in (
        agent_tasks,
        lifecycle,
        findings_and_diff,
        verification_and_patches,
        exports_and_streams,
    ):
        monkeypatch.setattr(mod, "async_session_factory", sessions)

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        owner = User(
            id="u-owner",
            email="owner@example.org",
            full_name="Owner User",
            hashed_password="x",
            role="member",
            is_active=True,
        )
        member = User(
            id="u-member",
            email="member@example.org",
            full_name="Member User",
            hashed_password="x",
            role="member",
            is_active=True,
        )
        viewer = User(
            id="u-viewer",
            email="viewer@example.org",
            full_name=None,
            hashed_password="x",
            role="member",
            is_active=True,
        )
        admin = User(
            id="u-admin",
            email="admin@example.org",
            full_name="System Admin",
            hashed_password="x",
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        outsider = User(
            id="u-outsider",
            email="outsider@example.org",
            full_name="Outsider",
            hashed_password="x",
            role="member",
            is_active=True,
        )
        project = Project(
            id="proj-main",
            name="ShadowLens Target",
            source_type="zip",
            owner_id=owner.id,
            is_active=True,
        )
        other_project = Project(
            id="proj-other",
            name="Other Project",
            source_type="zip",
            owner_id=outsider.id,
            is_active=True,
        )
        inactive_project = Project(
            id="proj-inactive",
            name="Archived Project",
            source_type="zip",
            owner_id=owner.id,
            is_active=False,
        )
        async with sessions() as db:
            db.add_all(
                [
                    owner,
                    member,
                    viewer,
                    admin,
                    outsider,
                    project,
                    other_project,
                    inactive_project,
                    ProjectMember(project_id=project.id, user_id=member.id, role="member"),
                    ProjectMember(project_id=project.id, user_id=viewer.id, role="viewer"),
                ]
            )
            await db.commit()

        app = FastAPI()
        app.include_router(api_router, prefix="/api/v1")

        async def _override_db() -> AsyncIterator[AsyncSession]:
            async with sessions() as db:
                yield db

        app.dependency_overrides[get_db] = _override_db

        yield _CovEnv(
            app=app,
            sessions=sessions,
            tmp_path=tmp_path,
            owner=owner,
            member=member,
            viewer=viewer,
            admin=admin,
            outsider=outsider,
            project=project,
            other_project=other_project,
            inactive_project=inactive_project,
        )
    finally:
        await engine.dispose()


# ===========================================================================
# 1. lifecycle.py: helpers, schema validators, execution, and task lifecycle
# ===========================================================================


def test_lifecycle_domain_inference_role_models_path_norm_and_schemas(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # _infer_audit_domain normal import path
    assert lifecycle._infer_audit_domain(name="Code Quality Review") == "quality"

    # _infer_audit_domain ImportError fallback covers all keyword branches
    with monkeypatch.context() as mp:
        mp.setitem(sys.modules, "app.services.audit_engine.audit_domain", None)
        assert lifecycle._infer_audit_domain(name="", content="代码质量审计模板") == "quality"
        assert lifecycle._infer_audit_domain(name="Performance Optimization") == "performance"
        assert lifecycle._infer_audit_domain(name="Security Audit Guide") == "security"
        assert lifecycle._infer_audit_domain(name="默认代码审计") == "all"
        assert lifecycle._infer_audit_domain(name="   ", content="unmatched text") == "security"

    # _validate_task_role_models: None, valid camel/snake fields, empty values, errors
    assert lifecycle._validate_task_role_models(None) is None
    validated = lifecycle._validate_task_role_models(
        {
            "hunter": {
                "provider": "openai",
                "model": "gpt-4o",
                "baseUrl": "https://api.openai.com/v1",
                "apiKey": _FAKE_SECRET,
                "reasoningEffort": "high",
            },
            "critic": {
                "provider": "",
                "model": "",
                "base_url": "",
                "api_key": None,
                "reasoning_effort": "",
            },
        }
    )
    assert validated is not None
    assert validated["hunter"]["provider"] == "openai"
    assert validated["hunter"]["model"] == "gpt-4o"
    assert validated["hunter"]["reasoningEffort"] == "high"
    assert validated["critic"] == {
        "provider": "",
        "model": "",
        "baseUrl": "",
        "apiKey": "",
        "reasoningEffort": "",
    }

    with pytest.raises(ValueError, match="不支持的角色模型路由键"):
        lifecycle._validate_task_role_models({"unknown_role": {"model": "gpt-4o"}})
    with pytest.raises(ValueError, match="必须是对象"):
        lifecycle._validate_task_role_models({"hunter": cast(Any, "not-a-dict")})
    with pytest.raises(ValueError, match="无效的推理强度"):
        lifecycle._validate_task_role_models({"hunter": {"reasoningEffort": "ultra"}})

    # _encrypt_task_role_models encrypts both apiKey and api_key, keeps blanks untouched
    enc = lifecycle._encrypt_task_role_models(
        {
            "hunter": {"apiKey": f"  {_FAKE_SECRET}  ", "model": "gpt-4o"},
            "critic": {"api_key": "secret-2", "apiKey": "   "},
        }
    )
    assert enc["hunter"]["apiKey"] != _FAKE_SECRET
    assert enc["critic"]["api_key"] != "secret-2"
    assert enc["critic"]["apiKey"] == "   "

    # _normalize_expand_file_path: valid & all invalid cases
    assert lifecycle._normalize_expand_file_path("src\\api\\routes.py") == "src/api/routes.py"
    for bad in (
        cast(Any, 123),
        "",
        "   ",
        "a\x00b.py",
        "a\nb.py",
        "/etc/passwd",
        "\\windows\\system32",
        "C:foo.py",
        "C:\\Windows\\win.ini",
        "../secret.py",
        "a/../b.py",
        ".",
        "./.",
    ):
        with pytest.raises(HTTPException) as exc_info:
            lifecycle._normalize_expand_file_path(bad)
        assert exc_info.value.status_code == 400

    # AgentTaskCreate validators: audit_profile=None -> deep, role_models, ensemble_config
    req = _task_create(
        project_id="proj-main",
        audit_profile=None,
        role_models={"hunter": {"model": "gpt-4o", "apiKey": _FAKE_SECRET}},
        ensemble_config=EnsembleConfig(pass_count=3),
    )
    assert req.audit_profile == "deep"
    assert req.role_models is not None and req.role_models["hunter"]["model"] == "gpt-4o"
    assert req.ensemble_config is not None and req.ensemble_config.pass_count == 3

    # AgentTaskResponse validators: defaults, secret stripping, _normalize_legacy_partial
    now = datetime.now(UTC)
    resp_partial_slices = lifecycle.AgentTaskResponse.model_validate(
        {
            "id": "t-leg-1",
            "project_id": "proj-main",
            "status": AgentTaskStatus.COMPLETED,
            "engine_version": "v2",
            "audit_domain": None,
            "dual_critic_high_severity": None,
            "force_full_reaudit": None,
            "slices_total": 5,
            "slices_completed": 2,
            "repo_stats": {"slices_skipped_scope": 1},
            "progress_percentage": 100.0,
            "role_models": {"hunter": {"model": "gpt-4o", "apiKey": _FAKE_SECRET}},
            "ensemble_config": {"pass_count": 3},
            "live_verification": {
                "mode": "external_staging",
                "staging_url": "https://staging.example.com",
                "staging_credentials": {"api_key": "must-not-leak"},
            },
            "created_at": now,
        }
    )
    assert resp_partial_slices.status == AgentTaskStatus.PARTIAL
    assert resp_partial_slices.progress_percentage == 50.0
    assert resp_partial_slices.dual_critic_high_severity is True
    assert resp_partial_slices.force_full_reaudit is False
    assert _FAKE_SECRET not in json.dumps(resp_partial_slices.role_models)
    assert "must-not-leak" not in json.dumps(resp_partial_slices.live_verification)

    resp_partial_zero_slices = lifecycle.AgentTaskResponse.model_validate(
        {
            "id": "t-leg-2",
            "project_id": "proj-main",
            "status": AgentTaskStatus.COMPLETED,
            "engine_version": "v2",
            "slices_total": 0,
            "slices_completed": 0,
            "progress_percentage": 100.0,
            "attack_surface_summary": {"interruption_reasons": ["budget_exhausted"]},
            "created_at": now,
        }
    )
    assert resp_partial_zero_slices.status == AgentTaskStatus.PARTIAL
    assert resp_partial_zero_slices.progress_percentage == 95.0

    # AgentFindingResponse._strip_finding_metadata_secrets with dict + blind_repro and None
    f_resp_with_meta = lifecycle.AgentFindingResponse(
        id="f-1",
        task_id="t-1",
        vulnerability_type="xss",
        severity="high",
        title="XSS",
        finding_metadata={
            "token": _FAKE_SECRET,
            "blind_repro": {"staging_credentials": {"api_key": _FAKE_SECRET}, "verdict": "ok"},
        },
        created_at=now,
    )
    assert f_resp_with_meta.finding_metadata is not None
    assert _FAKE_SECRET not in json.dumps(f_resp_with_meta.finding_metadata)

    f_resp_no_meta = lifecycle.AgentFindingResponse(
        id="f-2",
        task_id="t-1",
        vulnerability_type="xss",
        severity="low",
        title="XSS",
        finding_metadata=None,
        created_at=now,
    )
    assert f_resp_no_meta.finding_metadata is None


async def test_lifecycle_serialization_tree_workspace_and_executor(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # _get_project_root forwards to load_project_workspace and builds default cancel_check
    captured_loader: dict[str, Any] = {}

    async def _fake_load_workspace(
        project: Project,
        task_id: str,
        **kwargs: Any,
    ) -> tuple[str, str]:
        captured_loader["project_id"] = project.id
        captured_loader["task_id"] = task_id
        captured_loader["cancelled"] = kwargs["cancel_check"]()
        captured_loader["ssh"] = kwargs["ssh_private_key"]
        return str(cov_env.tmp_path), "tree-fp-1"

    monkeypatch.setattr(agent_tasks, "load_project_workspace", _fake_load_workspace)
    loaded = await lifecycle._get_project_root(cov_env.project, "t-load", with_fingerprint=True)
    assert loaded == (str(cov_env.tmp_path), "tree-fp-1")
    assert captured_loader["cancelled"] is False

    # _run_agent_task forwards workspace_loader partial & scheduled_run_id
    worker_calls: list[dict[str, Any]] = []

    async def _fake_run_v2(
        task_id: str,
        session_factory: Any,
        *,
        workspace_loader: Any,
        resume: bool,
        checkpoint_id: str | None,
        scheduled_run_id: str,
    ) -> None:
        worker_calls.append(
            {
                "task_id": task_id,
                "has_factory": session_factory is not None,
                "workspace_loader": workspace_loader,
                "resume": resume,
                "checkpoint_id": checkpoint_id,
                "run_id": scheduled_run_id,
            }
        )

    monkeypatch.setattr(lifecycle, "run_v2_task_worker", _fake_run_v2)
    tok = lifecycle._scheduled_run_id.set("run-fixed-1")
    try:
        await lifecycle._run_agent_task("t-run", 60.0, resume=True, checkpoint_id="cp-9")
    finally:
        lifecycle._scheduled_run_id.reset(tok)
    assert worker_calls[-1]["run_id"] == "run-fixed-1"
    assert worker_calls[-1]["resume"] is True
    assert worker_calls[-1]["checkpoint_id"] == "cp-9"

    # _execute_agent_task: missing task, terminal task, normal completion with steering callback,
    # deterministic timeout path, and CancelledError path (strictly event-driven).
    t_term = AgentTask(
        id="t-exec-term",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    t_ok = AgentTask(
        id="t-exec-ok",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.PENDING,
        timeout_seconds=120,
    )
    t_timeout = AgentTask(
        id="t-exec-timeout",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.RUNNING,
        timeout_seconds=45,
    )
    t_cancel = AgentTask(
        id="t-exec-cancel",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.RUNNING,
        timeout_seconds=45,
    )
    async with cov_env.sessions() as db:
        db.add_all([t_term, t_ok, t_timeout, t_cancel])
        await db.commit()

    # Missing & terminal return immediately without invoking _run_agent_task.
    run_invocations: list[tuple[str, bool, str | None]] = []

    async def _normal_runner(
        task_id: str,
        timeout_seconds: float | None,
        *,
        resume: bool = False,
        checkpoint_id: str | None = None,
    ) -> None:
        del timeout_seconds
        run_invocations.append((task_id, resume, checkpoint_id))
        cb_entry = _steering_callback_var.get()
        assert cb_entry is not None
        cb_task_id, cb_fn = cb_entry
        assert cb_task_id == task_id
        events = await cb_fn("hunting")
        assert events == []

    with monkeypatch.context() as mp:
        mp.setattr(agent_tasks, "_run_agent_task", _normal_runner)
        await lifecycle._execute_agent_task("nonexistent-task")
        await lifecycle._execute_agent_task(t_term.id)
        assert run_invocations == []

        await lifecycle._execute_agent_task(t_ok.id, resume=True, checkpoint_id="cp-1")
        assert run_invocations == [(t_ok.id, True, "cp-1")]
        assert lifecycle._scheduled_run_id.get() is None
        assert _steering_callback_var.get() is None

    # Deterministic timeout path: worker blocks on an Event; fake asyncio.wait returns empty done set.
    async def _blocking_runner(
        _task_id: str,
        _timeout: float | None,
        *,
        resume: bool = False,
        checkpoint_id: str | None = None,
    ) -> None:
        del resume, checkpoint_id
        await asyncio.Event().wait()

    async def _fake_locked_run_task(
        db: AsyncSession,
        task_id: str,
        _run_id: str,
    ) -> AgentTask | None:
        return await db.get(AgentTask, task_id)

    async def _wait_timeout(
        tasks: tuple[asyncio.Task[Any], ...],
        timeout: float | None = None,
    ) -> tuple[set[asyncio.Task[Any]], set[asyncio.Task[Any]]]:
        del timeout
        return set(), set(tasks)

    with monkeypatch.context() as mp:
        mp.setattr(agent_tasks, "_run_agent_task", _blocking_runner)
        mp.setattr(lifecycle, "locked_run_task", _fake_locked_run_task)
        mp.setattr(asyncio, "wait", _wait_timeout)
        await lifecycle._execute_agent_task(t_timeout.id)

    async with cov_env.sessions() as db:
        timed_out = await db.get(AgentTask, t_timeout.id)
        assert timed_out is not None
        assert timed_out.status == AgentTaskStatus.FAILED
        assert timed_out.error_message == "任务执行超过 45 秒上限"
        assert timed_out.completed_at is not None

    # CancelledError path: fake asyncio.wait raises CancelledError; worker cancelled cleanly.
    async def _wait_cancelled(
        tasks: tuple[asyncio.Task[Any], ...],
        timeout: float | None = None,
    ) -> tuple[set[asyncio.Task[Any]], set[asyncio.Task[Any]]]:
        del tasks, timeout
        raise asyncio.CancelledError

    with monkeypatch.context() as mp:
        mp.setattr(agent_tasks, "_run_agent_task", _blocking_runner)
        mp.setattr(asyncio, "wait", _wait_cancelled)
        await lifecycle._execute_agent_task(t_cancel.id)

    # _get_authorized_task 404, allow_creator_member=True, and allow_creator_member=False
    async with cov_env.sessions() as db:
        with pytest.raises(HTTPException) as not_found:
            await lifecycle._get_authorized_task(db, "missing-id", cov_env.owner)
        assert not_found.value.status_code == 404

        got_task, got_proj = await lifecycle._get_authorized_task(
            db, t_term.id, cov_env.owner, allow_creator_member=True
        )
        assert got_task.id == t_term.id and got_proj.id == cov_env.project.id

        with pytest.raises(HTTPException) as forbidden_mut:
            await lifecycle._get_authorized_task(
                db, t_term.id, cov_env.viewer, allow_creator_member=True
            )
        assert forbidden_mut.value.status_code == 403

        got_view, _ = await lifecycle._get_authorized_task(
            db, t_term.id, cov_env.viewer, permission=ProjectPermission.VIEW
        )
        assert got_view.id == t_term.id

    # _require_private_staging_allowed branches
    lifecycle._require_private_staging_allowed(False, cov_env.owner)
    lifecycle._require_private_staging_allowed(True, cov_env.admin)
    with pytest.raises(HTTPException) as priv_err:
        lifecycle._require_private_staging_allowed(True, cov_env.owner)
    assert priv_err.value.status_code == 403
    with monkeypatch.context() as mp:
        mp.setenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", "1")
        lifecycle._require_private_staging_allowed(True, cov_env.owner)

    # _task_tree_hash & _stage_task_workspace (with SSH key decryption)
    ssh_proj = Project(
        id="proj-ssh-stage",
        name="SSH Stage",
        source_type="repository",
        repository_url="git@github.com:org/repo.git",
        owner_id=cov_env.owner.id,
    )
    ssh_task = AgentTask(
        id="t-ssh-stage",
        project_id=ssh_proj.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        commit_sha="deadbeef1234",
        audit_plan={"source_fingerprint": "fp-override-99"},
    )
    async with cov_env.sessions() as db:
        db.add_all(
            [
                ssh_proj,
                ssh_task,
                UserConfig(
                    user_id=cov_env.owner.id,
                    llm_config=json.dumps({}),
                    other_config=json.dumps(
                        {"sshPrivateKey": encrypt_sensitive_data("PRIVATE-SSH-PEM")}
                    ),
                ),
            ]
        )
        await db.commit()

    assert lifecycle._task_tree_hash(ssh_task) == "fp-override-99"
    assert lifecycle._task_tree_hash(t_term) is None
    staged = await lifecycle._stage_task_workspace(ssh_proj, ssh_task, cov_env.owner, "ws-1")
    assert staged == cov_env.tmp_path
    assert captured_loader["ssh"] == "PRIVATE-SSH-PEM"

    # _serialize_finding all JSON string / invalid JSON / suppression / artifact / framework_caveat paths
    f_json_ok = AgentFinding(
        id="f-ser-1",
        task_id=t_term.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="JSON fields",
        file_path="a.py",
        poc_steps=cast(Any, json.dumps(["step 1", "step 2"])),
        evidence_chain=cast(Any, json.dumps([{"node": "source"}])),
        counter_evidence=cast(Any, json.dumps([{"note": "none"}])),
        dataflow_path=cast(Any, json.dumps([{"file": "a.py", "line": 1}])),
        verification_tier=VerificationTier.TIER_B_SCRIPT,
        finding_metadata={
            "suppression": {"active": True, "stale": True},
            "verification_artifact": {"expected_observation": "HTTP 500 leak"},
            "ensemble_meta": {"votes": 2, "passes": 3},
            "domain_metrics": {"cyclomatic": 18},
            "issue_domain": "quality",
        },
        verification_result={"framework_caveat": True, "blind_repro": {"verdict": "inconclusive"}},
    )
    ser_ok = lifecycle._serialize_finding(f_json_ok, active_suppression_map={})
    assert ser_ok.poc_steps == ["step 1", "step 2"]
    assert ser_ok.evidence_chain == [{"node": "source"}]
    assert ser_ok.counter_evidence == [{"note": "none"}]
    assert ser_ok.dataflow_path == [{"file": "a.py", "line": 1}]
    assert ser_ok.expected_observation == "HTTP 500 leak"
    assert ser_ok.framework_caveat is True
    assert ser_ok.suppressed is False
    assert ser_ok.finding_metadata is not None and "suppression" not in ser_ok.finding_metadata
    assert ser_ok.issue_domain == "quality"
    assert ser_ok.blind_repro == {"verdict": "inconclusive"}

    f_json_bad = AgentFinding(
        id="f-ser-2",
        task_id=t_term.id,
        vulnerability_type="xss",
        severity="medium",
        title="Bad JSON fields",
        file_path="b.py",
        poc_steps=cast(Any, "plain-step-not-json"),
        evidence_chain=cast(Any, "{bad-json"),
        counter_evidence=cast(Any, "{bad-json"),
        dataflow_path=cast(Any, "{bad-json"),
        verification_tier=VerificationTier.TIER_B_SCRIPT,
        finding_metadata={"expected_observation": "alert(1)", "framework_caveat": False},
    )
    fp_bad = compute_finding_fingerprint(f_json_bad)
    ser_bad = lifecycle._serialize_finding(
        f_json_bad,
        active_suppression_map={fp_bad: {"status": "accepted_risk", "reason": "ok"}},
    )
    assert ser_bad.poc_steps == ["plain-step-not-json"]
    assert ser_bad.evidence_chain is None
    assert ser_bad.counter_evidence is None
    assert ser_bad.dataflow_path is None
    assert ser_bad.expected_observation == "alert(1)"
    assert ser_bad.framework_caveat is False
    assert ser_bad.suppressed is True
    assert ser_bad.suppression_rule == {"status": "accepted_risk", "reason": "ok"}

    # _serialize_event & _build_tree_response (including self-parent cycle & error status)
    ev_row = AgentEvent(
        id="ev-s1",
        task_id=t_term.id,
        event_type="tool_call",
        agent_id="ag-1",
        phase="hunting",
        message="read file",
        payload={"path": "a.py"},
        event_metadata={"agent_role": "hunter"},
        sequence=3,
    )
    ser_ev = lifecycle._serialize_event(ev_row)
    assert ser_ev.agent_role == "hunter"
    assert ser_ev.payload == {"path": "a.py"}

    tree_resp = lifecycle._build_tree_response(
        t_term.id,
        [
            AgentTreeNode(
                id="n1",
                task_id=t_term.id,
                agent_id="ag-self",
                agent_name="SelfRoot",
                agent_type="orchestrator",
                parent_agent_id="ag-self",
                status="completed",
                findings_count=1,
            ),
            AgentTreeNode(
                id="n2",
                task_id=t_term.id,
                agent_id="ag-child",
                agent_name="Hunter",
                agent_type="hunter",
                parent_agent_id="ag-self",
                status="error",
                findings_count=2,
            ),
        ],
    )
    assert tree_resp.root_agent_id == "ag-self"
    assert tree_resp.completed_agents == 1
    assert tree_resp.failed_agents == 1
    assert tree_resp.total_findings == 3
    assert len(tree_resp.nodes) == 1 and len(tree_resp.nodes[0].children) == 1


async def test_lifecycle_create_list_get_start_cancel_control_and_delete(
    cov_env: _CovEnv,
    public_git_dns: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del public_git_dns
    scheduled: list[tuple[Any, tuple[Any, ...], dict[str, Any]]] = []

    async def _noop_execute(*_a: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(agent_tasks, "_execute_agent_task", _noop_execute)

    # Seed prompt templates: inactive, other user's private, system quality (zh/en).
    tmpl_inactive = PromptTemplate(
        id="tpl-inactive",
        name="Disabled",
        is_system=True,
        is_active=False,
    )
    tmpl_foreign = PromptTemplate(
        id="tpl-foreign",
        name="Outsider Template",
        is_system=False,
        is_active=True,
        created_by=cov_env.outsider.id,
    )
    tmpl_sys = PromptTemplate(
        id="tpl-sys-qual",
        name="代码质量审计",
        content_zh="执行代码质量审计",
        content_en="Run performance optimization audit",
        is_system=True,
        is_active=True,
    )
    async with cov_env.sessions() as db:
        db.add_all([tmpl_inactive, tmpl_foreign, tmpl_sys])
        await db.commit()

    async with cov_env.sessions() as db:
        bg = BackgroundTasks()
        # 1. Invalid branch_name -> 400
        with pytest.raises(HTTPException) as bad_branch:
            await lifecycle.create_agent_task(
                _task_create(project_id=cov_env.project.id, branch_name="--bad;rm"),
                bg,
                db=db,
                current_user=cov_env.owner,
                http_request=_make_request(),
            )
        assert bad_branch.value.status_code == 400

        # 2. Prompt template missing / inactive -> 404
        for tpl_id in ("missing-tpl", tmpl_inactive.id):
            with pytest.raises(HTTPException) as tpl_404:
                await lifecycle.create_agent_task(
                    _task_create(project_id=cov_env.project.id, prompt_template_id=tpl_id),
                    bg,
                    db=db,
                    current_user=cov_env.owner,
                    http_request=_make_request(),
                )
            assert tpl_404.value.status_code == 404

        # 3. Foreign non-system prompt template -> 403
        with pytest.raises(HTTPException) as tpl_403:
            await lifecycle.create_agent_task(
                _task_create(project_id=cov_env.project.id, prompt_template_id=tmpl_foreign.id),
                bg,
                db=db,
                current_user=cov_env.owner,
                http_request=_make_request(),
            )
        assert tpl_403.value.status_code == 403

        # 4. Full ensemble create with role_models, auto_dual_proof, force_full_reaudit,
        #    dual_critic_high_severity=False, system template (zh inference), live_verification.
        created_ens = await lifecycle.create_agent_task(
            _task_create(
                project_id=cov_env.project.id,
                name="Ensemble Task",
                audit_profile="ensemble",
                auto_dual_proof=True,
                force_full_reaudit=True,
                dual_critic_high_severity=False,
                diff_base="  main  ",
                branch_name="feature/auth",
                prompt_template_id=tmpl_sys.id,
                role_models={"hunter": {"provider": "openai", "model": "gpt-4o", "apiKey": "k-1"}},
                live_verification=LiveVerificationConfig(
                    mode="external_staging",
                    staging_url="https://staging.example.com",
                    allow_private_staging=False,
                ),
            ),
            bg,
            db=db,
            current_user=cov_env.owner,
            http_request=_make_request({"Accept-Language": "zh-CN,zh;q=0.9"}),
        )
        assert created_ens.diff_base == "main"
        assert created_ens.audit_plan is not None
        assert created_ens.audit_plan["audit_domain"] == "quality"
        assert created_ens.audit_plan["auto_dual_proof"] is True
        assert created_ens.audit_plan["force_full_reaudit"] is True
        assert created_ens.audit_plan["dual_critic_high_severity"] is False
        assert "ensemble_config" in created_ens.audit_plan
        assert "role_models" in created_ens.audit_plan
        assert created_ens.agent_config is not None
        assert "live_verification" in created_ens.agent_config
        assert len(bg.tasks) == 1

        # 5. Deep profile with explicit ensemble_config + explicit audit_domain + Accept-Language en
        bg2 = BackgroundTasks()
        created_deep = await lifecycle.create_agent_task(
            _task_create(
                project_id=cov_env.project.id,
                audit_profile="deep",
                audit_domain="performance",
                ensemble_config=EnsembleConfig(pass_count=3),
            ),
            bg2,
            db=db,
            current_user=cov_env.owner,
            http_request=_make_request({"Accept-Language": "en-US"}),
        )
        assert created_deep.audit_plan is not None
        assert created_deep.audit_plan["audit_domain"] == "performance"
        assert "ensemble_config" in created_deep.audit_plan

        # 6. Default security domain when no template & no audit_domain
        bg3 = BackgroundTasks()
        created_plain = await lifecycle.create_agent_task(
            _task_create(project_id=cov_env.project.id),
            bg3,
            db=db,
            current_user=cov_env.owner,
            http_request=_make_request(),
        )
        assert created_plain.audit_plan is not None
        assert created_plain.audit_plan["audit_domain"] == "security"

        # Seed orchestrator node + findings (critical/high/medium/low + suppressed + rejected_fp)
        # plus an inactive project task to verify list_agent_tasks filtering & _task_responses.
        f_crit = AgentFinding(
            id="lf-crit",
            task_id=created_ens.id,
            vulnerability_type="rce",
            severity="critical",
            title="RCE",
            file_path="rce.py",
            is_verified=True,
        )
        f_high_sup = AgentFinding(
            id="lf-sup",
            task_id=created_ens.id,
            vulnerability_type="xss",
            severity="high",
            title="Suppressed XSS",
            file_path="xss.py",
        )
        f_med = AgentFinding(
            id="lf-med",
            task_id=created_ens.id,
            vulnerability_type="idor",
            severity="medium",
            title="IDOR",
            file_path="idor.py",
        )
        f_low = AgentFinding(
            id="lf-low",
            task_id=created_ens.id,
            vulnerability_type="info",
            severity="low",
            title="Low",
            file_path="low.py",
        )
        f_rej = AgentFinding(
            id="lf-rej",
            task_id=created_ens.id,
            vulnerability_type="ssrf",
            severity="high",
            title="Rejected",
            file_path="ssrf.py",
            critic_verdict=CriticVerdict.REJECTED_FP,
        )
        orch_node = AgentTreeNode(
            id="orch-node-1",
            task_id=created_ens.id,
            agent_id="orchestrator",
            agent_name="Orchestrator",
            agent_type="orchestrator",
            duration_ms=4321,
        )
        inactive_task = AgentTask(
            id="t-inactive-proj",
            project_id=cov_env.inactive_project.id,
            created_by=cov_env.owner.id,
            status=AgentTaskStatus.PENDING,
        )
        db.add_all([f_crit, f_high_sup, f_med, f_low, f_rej, orch_node, inactive_task])
        await db.commit()

        upsert_suppression(
            cov_env.project.id,
            fingerprint=compute_finding_fingerprint(f_high_sup),
            status="accepted_risk",
            reason="Known",
            created_by=cov_env.owner.id,
        )

        # list_agent_tasks excludes inactive project and projects findings & duration
        listed = await lifecycle.list_agent_tasks(
            project_id=cov_env.project.id,
            status=AgentTaskStatus.PENDING,
            skip=0,
            limit=20,
            db=db,
            current_user=cov_env.owner,
            scope="all",
        )
        listed_ids = {item.id for item in listed}
        assert created_ens.id in listed_ids
        assert inactive_task.id not in listed_ids
        ens_resp = next(item for item in listed if item.id == created_ens.id)
        assert ens_resp.active_duration_ms == 4321
        assert ens_resp.suppressed_findings_count == 1
        assert ens_resp.findings_count == 3
        assert ens_resp.verified_count == 1
        assert ens_resp.critical_count == 1
        assert ens_resp.medium_count == 1
        assert ens_resp.low_count == 1

        got_single = await lifecycle.get_agent_task(
            created_ens.id, db=db, current_user=cov_env.owner
        )
        assert got_single.id == created_ens.id

        # start_agent_task: v1 -> 400, already running -> message, completed -> 400, pending -> starts
        t_v1 = AgentTask(
            id="t-start-v1",
            project_id=cov_env.project.id,
            created_by=cov_env.owner.id,
            engine_version="v1",
            status=AgentTaskStatus.PENDING,
        )
        t_run = AgentTask(
            id="t-start-running",
            project_id=cov_env.project.id,
            created_by=cov_env.owner.id,
            engine_version="v2",
            status=AgentTaskStatus.RUNNING,
        )
        t_done = AgentTask(
            id="t-start-done",
            project_id=cov_env.project.id,
            created_by=cov_env.owner.id,
            engine_version="v2",
            status=AgentTaskStatus.COMPLETED,
        )
        db.add_all([t_v1, t_run, t_done])
        await db.commit()

        with pytest.raises(HTTPException) as v1_err:
            await lifecycle.start_agent_task(
                t_v1.id, BackgroundTasks(), db=db, current_user=cov_env.owner
            )
        assert v1_err.value.status_code == 400

        already = await lifecycle.start_agent_task(
            t_run.id, BackgroundTasks(), db=db, current_user=cov_env.owner
        )
        assert already["message"] == "任务已在运行中"

        with pytest.raises(HTTPException) as done_err:
            await lifecycle.start_agent_task(
                t_done.id, BackgroundTasks(), db=db, current_user=cov_env.owner
            )
        assert done_err.value.status_code == 400

        bg_start = BackgroundTasks()
        started = await lifecycle.start_agent_task(
            created_plain.id, bg_start, db=db, current_user=cov_env.owner
        )
        assert started == {"message": "任务已启动", "task_id": created_plain.id}
        assert len(bg_start.tasks) == 1

        # cancel_agent_task: active with cancel event -> sets event + audit log; terminal -> no-op
        cancel_ev = asyncio.Event()
        agent_tasks._cancel_events[t_run.id] = cancel_ev
        try:
            res_cancel = await lifecycle.cancel_agent_task(
                t_run.id, db=db, current_user=cov_env.owner
            )
            assert res_cancel["task_id"] == t_run.id
            assert cancel_ev.is_set()
        finally:
            agent_tasks._cancel_events.pop(t_run.id, None)

        res_cancel_term = await lifecycle.cancel_agent_task(
            t_done.id, db=db, current_user=cov_env.owner
        )
        assert res_cancel_term["task_id"] == t_done.id

        # create_agent_task_control & list_agent_task_controls
        with pytest.raises(HTTPException) as bad_ctrl:
            await lifecycle.create_agent_task_control(
                created_ens.id,
                lifecycle.TaskControlRequest(action="INVALID_ACT"),
                db=db,
                current_user=cov_env.owner,
            )
        assert bad_ctrl.value.status_code == 400

        steer_ev = await lifecycle.create_agent_task_control(
            created_ens.id,
            lifecycle.TaskControlRequest(
                action="steer", directive="focus auth", engine="hunter", reason="operator hint"
            ),
            db=db,
            current_user=cov_env.owner,
        )
        assert steer_ev.action == "STEER"
        assert steer_ev.payload is not None and steer_ev.payload["directive"] == "focus auth"

        ctrl_cancel_ev = asyncio.Event()
        agent_tasks._cancel_events[created_ens.id] = ctrl_cancel_ev
        try:
            c_ev = await lifecycle.create_agent_task_control(
                created_ens.id,
                lifecycle.TaskControlRequest(action="CANCEL", reason="stop now"),
                db=db,
                current_user=cov_env.owner,
            )
            assert c_ev.action == "CANCEL"
            assert ctrl_cancel_ev.is_set()
        finally:
            agent_tasks._cancel_events.pop(created_ens.id, None)

        ctrl_list = await lifecycle.list_agent_task_controls(
            created_ens.id, limit=50, db=db, current_user=cov_env.viewer
        )
        assert [c.action for c in ctrl_list] == ["CANCEL", "STEER"] or {
            c.action for c in ctrl_list
        } == {"STEER", "CANCEL"}

        # delete_agent_task removes task from DB
        del_resp = await lifecycle.delete_agent_task(
            created_deep.id, db=db, current_user=cov_env.owner
        )
        assert del_resp == {"message": "任务已删除", "task_id": created_deep.id}
        assert await db.get(AgentTask, created_deep.id) is None
    assert scheduled == []


async def test_lifecycle_resume_and_expand_slices_all_branches(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop_execute(*_a: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(agent_tasks, "_execute_agent_task", _noop_execute)

    t_v1 = AgentTask(
        id="t-res-v1",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v1",
        status=AgentTaskStatus.FAILED,
    )
    t_running = AgentTask(
        id="t-res-running",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.RUNNING,
    )
    t_pending_plain = AgentTask(
        id="t-res-pending",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.PENDING,
    )
    t_completed_full = AgentTask(
        id="t-res-comp-full",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.COMPLETED,
        slices_total=2,
        slices_completed=2,
    )
    t_completed_incomplete = AgentTask(
        id="t-res-comp-inc",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.COMPLETED,
        slices_total=3,
        slices_completed=1,
        tokens_used=2000,
        token_budget=5000,
    )
    t_partial_budget = AgentTask(
        id="t-res-partial-b",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.PARTIAL,
        token_budget=10000,
        error_message="Token 预算已耗尽，剩余切片未执行",
    )
    t_failed_timeout = AgentTask(
        id="t-res-failed-to",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.FAILED,
        timeout_seconds=60,
        error_message="任务执行超过 60 秒上限",
    )
    t_expand = AgentTask(
        id="t-exp-main",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.COMPLETED,
        slices_total=3,
        slices_completed=1,
        repo_stats={"slices_skipped_scope": 2},
    )
    cp_ok = AgentCheckpoint(
        id="cp-res-1",
        task_id=t_completed_incomplete.id,
        agent_id="orchestrator",
        agent_name="Orchestrator",
        agent_type="orchestrator",
        state_data="{}",
        status="paused",
    )
    t_race = AgentTask(
        id="t-res-race",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.FAILED,
    )
    t_exp_race = AgentTask(
        id="t-exp-race",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        engine_version="v2",
        status=AgentTaskStatus.COMPLETED,
    )
    sl_scope_1 = AuditSlice(
        id="sl-exp-1",
        task_id=t_expand.id,
        slice_key="scope-key-1",
        slice_type="module",
        title="Skipped Scope 1",
        priority="P1",
        status="skipped_scope",
    )
    sl_scope_2 = AuditSlice(
        id="sl-exp-2",
        task_id=t_expand.id,
        slice_key="scope-key-2",
        slice_type="module",
        title="Skipped Scope 2",
        priority="P2",
        status="skipped_scope",
    )
    sl_budget = AuditSlice(
        id="sl-exp-3",
        task_id=t_expand.id,
        slice_key="budget-key-3",
        slice_type="module",
        title="Skipped Budget 3",
        priority="P1",
        status="skipped_budget",
    )
    async with cov_env.sessions() as db:
        db.add_all(
            [
                t_v1,
                t_running,
                t_pending_plain,
                t_completed_full,
                t_completed_incomplete,
                t_partial_budget,
                t_failed_timeout,
                t_expand,
                t_race,
                t_exp_race,
            ]
        )
        await db.flush()
        db.add_all([cp_ok, sl_scope_1, sl_scope_2, sl_budget])
        await db.commit()

    async with cov_env.sessions() as db:
        # resume_agent_task error guards
        with pytest.raises(HTTPException) as e_v1:
            await lifecycle.resume_agent_task(
                t_v1.id, BackgroundTasks(), None, db=db, current_user=cov_env.owner
            )
        assert e_v1.value.status_code == 400

        with pytest.raises(HTTPException) as e_run:
            await lifecycle.resume_agent_task(
                t_running.id, BackgroundTasks(), None, db=db, current_user=cov_env.owner
            )
        assert e_run.value.status_code == 409

        with pytest.raises(HTTPException) as e_full:
            await lifecycle.resume_agent_task(
                t_completed_full.id, BackgroundTasks(), None, db=db, current_user=cov_env.owner
            )
        assert e_full.value.status_code == 400

        with pytest.raises(HTTPException) as e_pend:
            await lifecycle.resume_agent_task(
                t_pending_plain.id, BackgroundTasks(), None, db=db, current_user=cov_env.owner
            )
        assert e_pend.value.status_code == 400

        with pytest.raises(HTTPException) as e_cp:
            await lifecycle.resume_agent_task(
                t_completed_incomplete.id,
                BackgroundTasks(),
                lifecycle.AgentTaskResumeRequest(checkpoint_id="missing-cp"),
                db=db,
                current_user=cov_env.owner,
            )
        assert e_cp.value.status_code == 404

        # Resume incomplete completed task with valid checkpoint + additional_token_budget + explicit timeout
        bg_res1 = BackgroundTasks()
        r1 = await lifecycle.resume_agent_task(
            t_completed_incomplete.id,
            bg_res1,
            lifecycle.AgentTaskResumeRequest(
                checkpoint_id=cp_ok.id,
                additional_token_budget=4000,
                timeout_seconds=300,
            ),
            db=db,
            current_user=cov_env.owner,
        )
        assert r1["token_budget"] == 6000
        assert len(bg_res1.tasks) == 1

        # Resume partial budget-exhausted task clears budget to None automatically
        r2 = await lifecycle.resume_agent_task(
            t_partial_budget.id,
            BackgroundTasks(),
            None,
            db=db,
            current_user=cov_env.owner,
        )
        assert r2["token_budget"] is None

        # Resume failed timed-out task clears timeout_seconds and honors explicit token_budget=0 -> None
        r3 = await lifecycle.resume_agent_task(
            t_failed_timeout.id,
            BackgroundTasks(),
            lifecycle.AgentTaskResumeRequest(token_budget=0),
            db=db,
            current_user=cov_env.owner,
        )
        assert r3["token_budget"] is None
        refreshed_to = await db.get(AgentTask, t_failed_timeout.id)
        assert refreshed_to is not None and refreshed_to.timeout_seconds is None

        # expand_agent_task_slices error guards
        with pytest.raises(HTTPException) as exp_v1:
            await lifecycle.expand_agent_task_slices(
                t_v1.id,
                lifecycle.ExpandSlicesRequest(file_paths=["a.py"]),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.owner,
            )
        assert exp_v1.value.status_code == 400

        with pytest.raises(HTTPException) as exp_run:
            await lifecycle.expand_agent_task_slices(
                t_running.id,
                lifecycle.ExpandSlicesRequest(file_paths=["a.py"]),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.owner,
            )
        assert exp_run.value.status_code == 409

        with pytest.raises(HTTPException) as exp_pend:
            await lifecycle.expand_agent_task_slices(
                t_pending_plain.id,
                lifecycle.ExpandSlicesRequest(file_paths=["a.py"]),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.owner,
            )
        assert exp_pend.value.status_code == 400

        with pytest.raises(HTTPException) as exp_empty:
            await lifecycle.expand_agent_task_slices(
                t_expand.id,
                lifecycle.ExpandSlicesRequest(),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.owner,
            )
        assert exp_empty.value.status_code == 400

        with pytest.raises(HTTPException) as exp_nomatch:
            await lifecycle.expand_agent_task_slices(
                t_expand.id,
                lifecycle.ExpandSlicesRequest(slice_ids=["does-not-match"]),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.owner,
            )
        assert exp_nomatch.value.status_code == 400

        # Promote 1 skipped_scope by id + 1 skipped_budget by slice_key + add 3 focused file_paths
        bg_exp = BackgroundTasks()
        exp_resp = await lifecycle.expand_agent_task_slices(
            t_expand.id,
            lifecycle.ExpandSlicesRequest(
                slice_ids=[sl_scope_1.id, sl_budget.slice_key],
                file_paths=["src/auth.py", "src/db.py", "src/views.py"],
            ),
            bg_exp,
            db=db,
            current_user=cov_env.owner,
        )
        assert exp_resp.status == AgentTaskStatus.RUNNING
        assert sl_scope_1.id in exp_resp.expanded_slice_ids
        assert sl_budget.slice_key in exp_resp.expanded_slice_ids
        assert len(exp_resp.expanded_slice_ids) == 3
        assert len(bg_exp.tasks) == 1

        refreshed_exp = await db.get(AgentTask, t_expand.id)
        assert refreshed_exp is not None
        assert refreshed_exp.slices_total == 4
        assert (refreshed_exp.repo_stats or {}).get("slices_skipped_scope") == 1

        # Concurrent status transition (UPDATE rowcount == 0) -> 409 on both resume & expand
        class _ZeroRowResult:
            rowcount = 0

        real_exec = db.execute

        async def _zero_on_update(stmt: Any, *args: Any, **kwargs: Any) -> Any:
            if getattr(stmt, "is_update", False):
                return _ZeroRowResult()
            return await real_exec(stmt, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(db, "execute", _zero_on_update)
            with pytest.raises(HTTPException) as res_race:
                await lifecycle.resume_agent_task(
                    t_race.id, BackgroundTasks(), None, db=db, current_user=cov_env.owner
                )
            assert res_race.value.status_code == 409

            with pytest.raises(HTTPException) as exp_race:
                await lifecycle.expand_agent_task_slices(
                    t_exp_race.id,
                    lifecycle.ExpandSlicesRequest(file_paths=["src/only.py"]),
                    BackgroundTasks(),
                    db=db,
                    current_user=cov_env.owner,
                )
            assert exp_race.value.status_code == 409


# ===========================================================================
# 2. findings_and_diff.py: list/get/localize, triage/memory/reviews, diff/cmp
# ===========================================================================


async def test_findings_list_get_and_localize_all_branches(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)
    task = AgentTask(
        id="task-fd-list",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        commit_sha="abc12345",
    )
    other_task = AgentTask(
        id="task-fd-other",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    f_crit = AgentFinding(
        id="fd-crit",
        task_id=task.id,
        vulnerability_type="command_injection",
        severity="critical",
        title="RCE",
        file_path="runner.py",
        code_snippet="os.system(x)",
        is_verified=True,
        verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
        critic_verdict=CriticVerdict.ACCEPTED,
        created_at=t0 - timedelta(minutes=2),
    )
    f_high_1 = AgentFinding(
        id="fd-high-1",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi 1",
        file_path="a.py",
        code_snippet="execute(1)",
        critic_verdict=CriticVerdict.ACCEPTED,
        created_at=t0,
    )
    f_high_2 = AgentFinding(
        id="fd-high-2",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi 2",
        file_path="b.py",
        code_snippet="execute(2)",
        critic_verdict=CriticVerdict.ACCEPTED,
        created_at=t0,
    )
    f_sup = AgentFinding(
        id="fd-med-sup",
        task_id=task.id,
        vulnerability_type="xss",
        severity="medium",
        title="Suppressed XSS",
        file_path="v.py",
        code_snippet="html",
        critic_verdict=CriticVerdict.ACCEPTED,
        created_at=t0,
    )
    f_rej = AgentFinding(
        id="fd-rej",
        task_id=task.id,
        vulnerability_type="ssrf",
        severity="high",
        title="Rejected SSRF",
        file_path="c.py",
        code_snippet="get(u)",
        critic_verdict=CriticVerdict.REJECTED_FP,
        created_at=t0,
    )
    async with cov_env.sessions() as db:
        db.add_all([task, other_task, f_crit, f_high_1, f_high_2, f_sup, f_rej])
        await db.commit()

    upsert_suppression(
        cov_env.project.id,
        fingerprint=compute_finding_fingerprint(f_sup),
        status="accepted_risk",
        reason="Internal only",
        created_by=cov_env.owner.id,
    )

    async with cov_env.sessions() as db:
        # Default excludes rejected_fp and orders sev_rank, created_at desc, id desc
        all_active = await findings_and_diff.list_agent_findings(
            task.id, skip=0, limit=200, db=db, current_user=cov_env.viewer
        )
        assert [x.id for x in all_active] == ["fd-crit", "fd-high-2", "fd-high-1", "fd-med-sup"]

        # include_suppressed=False filters in Python and applies skip/limit
        nosup = await findings_and_diff.list_agent_findings(
            task.id,
            include_suppressed=False,
            skip=1,
            limit=2,
            db=db,
            current_user=cov_env.viewer,
        )
        assert [x.id for x in nosup] == ["fd-high-2", "fd-high-1"]

        # All filter arguments exercised
        filtered = await findings_and_diff.list_agent_findings(
            task.id,
            severity="CRITICAL",
            vulnerability_type="command_injection",
            is_verified=True,
            verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
            critic_verdict=CriticVerdict.ACCEPTED,
            skip=0,
            limit=50,
            db=db,
            current_user=cov_env.viewer,
        )
        assert [x.id for x in filtered] == ["fd-crit"]

        # Explicit critic_verdict=REJECTED_FP returns rejected finding
        only_rej = await findings_and_diff.list_agent_findings(
            task.id,
            critic_verdict=CriticVerdict.REJECTED_FP,
            skip=0,
            limit=50,
            db=db,
            current_user=cov_env.viewer,
        )
        assert [x.id for x in only_rej] == ["fd-rej"]

        # get_agent_finding 200 and 404 (wrong task / missing)
        got = await findings_and_diff.get_agent_finding(
            task.id, f_sup.id, db=db, current_user=cov_env.viewer
        )
        assert got.suppressed is True
        with pytest.raises(HTTPException) as e_wrong:
            await findings_and_diff.get_agent_finding(
                other_task.id, f_sup.id, db=db, current_user=cov_env.viewer
            )
        assert e_wrong.value.status_code == 404

        # localize_agent_findings: RBAC 403, empty + locale fallback, translated > 0, skipped, error 400
        with pytest.raises(HTTPException) as e_forbid:
            await findings_and_diff.localize_agent_findings(
                task.id,
                lifecycle.FindingLocalizeRequest(),
                _make_request(),
                db=db,
                current_user=cov_env.viewer,
            )
        assert e_forbid.value.status_code == 403

        empty_en = await findings_and_diff.localize_agent_findings(
            task.id,
            lifecycle.FindingLocalizeRequest(finding_ids=["missing"]),
            _make_request({"Accept-Language": "en-US,en;q=0.9"}),
            db=db,
            current_user=cov_env.member,
        )
        assert empty_en.locale == "en-US" and empty_en.findings == []

        empty_default = await findings_and_diff.localize_agent_findings(
            task.id,
            lifecycle.FindingLocalizeRequest(finding_ids=["missing"]),
            _make_request(),
            db=db,
            current_user=cov_env.member,
        )
        assert empty_default.locale == "zh-CN"

        async def _fake_loc(
            rows: list[AgentFinding], _llm: Any, *, target_locale: str, force: bool
        ) -> tuple[int, int]:
            assert target_locale == "zh-CN" and force is True
            for row in rows:
                meta = dict(row.finding_metadata or {})
                meta["translations"] = {"zh": {"title": "命令注入"}}
                row.finding_metadata = meta
            return len(rows), 0

        monkeypatch.setattr(findings_and_diff, "localize_findings_with_llm", _fake_loc)
        loc_ok = await findings_and_diff.localize_agent_findings(
            task.id,
            lifecycle.FindingLocalizeRequest(locale="zh", finding_ids=[f_crit.id], force=True),
            _make_request(),
            db=db,
            current_user=cov_env.member,
        )
        assert loc_ok.translated_count == 1
        assert loc_ok.findings[0].translations == {"zh": {"title": "命令注入"}}

        async def _noop_loc(
            rows: list[AgentFinding], _llm: Any, *, target_locale: str, force: bool
        ) -> tuple[int, int]:
            del target_locale, force
            return 0, len(rows)

        monkeypatch.setattr(findings_and_diff, "localize_findings_with_llm", _noop_loc)
        loc_skip = await findings_and_diff.localize_agent_findings(
            task.id,
            lifecycle.FindingLocalizeRequest(locale="zh", finding_ids=[f_crit.id]),
            _make_request(),
            db=db,
            current_user=cov_env.member,
        )
        assert loc_skip.translated_count == 0 and loc_skip.skipped_count == 1

        async def _boom_loc(*_a: Any, **_kw: Any) -> tuple[int, int]:
            raise RuntimeError(f"LLM failed {_FAKE_SECRET}")

        monkeypatch.setattr(findings_and_diff, "localize_findings_with_llm", _boom_loc)
        with pytest.raises(HTTPException) as loc_err:
            await findings_and_diff.localize_agent_findings(
                task.id,
                lifecycle.FindingLocalizeRequest(locale="en", finding_ids=[f_crit.id]),
                _make_request(),
                db=db,
                current_user=cov_env.member,
            )
        assert loc_err.value.status_code == 400


async def test_findings_triage_update_memory_and_reviews(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = AgentTask(
        id="task-fd-triage",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        commit_sha="deadbeef01",
    )
    other_task = AgentTask(
        id="task-fd-triage-other",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    finding = AgentFinding(
        id="fd-tri-1",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="Raw SQL",
        file_path="dao.py",
        line_start=42,
        code_snippet='db.execute(f"SELECT * FROM t WHERE id={uid}")',
        fix_code="--- a/dao.py\n+++ b/dao.py\n@@ -1 +1 @@\n-old\n+new\n",
        status=FindingStatus.NEW,
    )
    async with cov_env.sessions() as db:
        db.add_all([task, other_task, finding])
        await db.commit()

    published: list[tuple[str, str, dict[str, Any]]] = []
    writebacks: list[dict[str, Any]] = []

    async def _noop_bg(_tid: str, _fid: str, _uid: str) -> None:
        return None

    orig_wb = nornelle_stream_hub.record_verifypack_writeback

    def _capture_wb(**kwargs: Any) -> Any:
        writebacks.append(kwargs)
        return orig_wb(**kwargs)

    monkeypatch.setattr(agent_tasks, "_background_verify_finding_patch", _noop_bg)
    monkeypatch.setattr(
        agent_tasks,
        "publish_nornelle_event_sync_or_async",
        lambda pid, ev, payload: published.append((pid, ev, payload)),
    )
    monkeypatch.setattr(nornelle_stream_hub, "record_verifypack_writeback", _capture_wb)

    async with cov_env.sessions() as db:
        # 404 wrong task & 400 invalid status
        with pytest.raises(HTTPException) as e404:
            await findings_and_diff.update_agent_finding(
                other_task.id,
                finding.id,
                lifecycle.FindingUpdateRequest(status="confirmed"),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.member,
            )
        assert e404.value.status_code == 404

        with pytest.raises(HTTPException) as e400:
            await findings_and_diff.update_agent_finding(
                task.id,
                finding.id,
                lifecycle.FindingUpdateRequest(status="invalid_status"),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.member,
            )
        assert e400.value.status_code == 400

        # 1. Nornelle confirmed auto-promotes tier_a_live_verified, redacts PoC, writes back
        r1 = await findings_and_diff.update_agent_finding(
            task.id,
            finding.id,
            lifecycle.FindingUpdateRequest(
                status="confirmed",
                external_source="Nornelle",
                verifypack_id="vp-1",
                verifypack_summary=f"Used {_FAKE_SECRET}",
                poc_code=f"curl -H 'Authorization: Bearer {_FAKE_SECRET}' http://x",
                poc_output=f"leaked={_FAKE_SECRET}",
                note="Verified",
            ),
            BackgroundTasks(),
            db=db,
            current_user=cov_env.member,
        )
        assert r1.verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED
        assert r1.is_verified is True and r1.has_poc is True
        assert _FAKE_SECRET not in (r1.poc_code or "")
        assert _FAKE_SECRET not in (r1.poc_output or "")
        assert len(writebacks) == 1
        assert published[-1][1] == "finding_feedback"

        # 2. Verified with explicit tier_b_script + triage_reason/note + trigger_patch_verify
        bg_patch = BackgroundTasks()
        r2 = await findings_and_diff.update_agent_finding(
            task.id,
            finding.id,
            lifecycle.FindingUpdateRequest(
                status="verified",
                verification_tier="tier_b_script",
                triage_reason="confirmed_sqli",
                triage_note="Needs binding",
                trigger_patch_verify=True,
            ),
            bg_patch,
            db=db,
            current_user=cov_env.member,
        )
        assert r2.verification_tier == "tier_b_script"
        assert len(bg_patch.tasks) == 1

        # 3. false_positive with remember_fp & baseline suppression
        r3 = await findings_and_diff.update_agent_finding(
            task.id,
            finding.id,
            lifecycle.FindingUpdateRequest(
                status="false_positive",
                remember_fp=True,
                memory_days=30,
                apply_to_project_baseline=True,
                suppression_reason="Dead path",
                suppression_expires_at="2099-12-31T00:00:00Z",
                note="FP",
            ),
            BackgroundTasks(),
            db=db,
            current_user=cov_env.member,
        )
        assert r3.is_verified is False and r3.suppressed is True

        # 4. Invalid suppression_expires_at -> 400
        with pytest.raises(HTTPException) as bad_sup:
            await findings_and_diff.update_agent_finding(
                task.id,
                finding.id,
                lifecycle.FindingUpdateRequest(
                    status="false_positive",
                    apply_to_project_baseline=True,
                    suppression_expires_at="not-a-date",
                ),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.member,
            )
        assert bad_sup.value.status_code == 400

        # 5. Non-fatal ProjectSecurityMemory error + unchanged status without note skips review
        class _BrokenMem:
            def record_triage_feedback(self, *_a: Any, **_kw: Any) -> None:
                raise RuntimeError("disk busy")

        with monkeypatch.context() as mp:
            mp.setattr(agent_tasks, "ProjectSecurityMemory", _BrokenMem)
            r4 = await findings_and_diff.update_agent_finding(
                task.id,
                finding.id,
                lifecycle.FindingUpdateRequest(status="rejected_fp"),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.member,
            )
            assert r4.status == "rejected_fp"
            r5 = await findings_and_diff.update_agent_finding(
                task.id,
                finding.id,
                lifecycle.FindingUpdateRequest(status="rejected_fp"),
                BackgroundTasks(),
                db=db,
                current_user=cov_env.member,
            )
            assert r5.status == "rejected_fp"

        # get_task_security_memory & list_agent_finding_reviews (including email fallback & 404)
        mem = await findings_and_diff.get_task_security_memory(
            task.id, db=db, current_user=cov_env.viewer
        )
        assert mem["project_id"] == cov_env.project.id
        assert len(mem["items"]) >= 1

        db.add(
            FindingReview(
                id="rev-viewer-email",
                finding_kind="agent_finding",
                finding_id=finding.id,
                task_id=task.id,
                project_id=cov_env.project.id,
                reviewer_id=cov_env.viewer.id,
                from_status="rejected_fp",
                to_status="closed",
                note="checked",
            )
        )
        await db.commit()

        revs = await findings_and_diff.list_agent_finding_reviews(
            task.id, finding.id, db=db, current_user=cov_env.viewer
        )
        assert any(r.reviewer_name == "viewer@example.org" for r in revs)

        with pytest.raises(HTTPException) as rev_404:
            await findings_and_diff.list_agent_finding_reviews(
                other_task.id, finding.id, db=db, current_user=cov_env.viewer
            )
        assert rev_404.value.status_code == 404


async def test_findings_diff_compare_and_project_regressions(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # _safe_json_obj & _sarif_content_disposition branches
    assert findings_and_diff._safe_json_obj(None) == {}
    assert findings_and_diff._safe_json_obj('{"a": 1}') == {"a": 1}
    assert findings_and_diff._safe_json_obj("[1, 2]") == {}
    assert findings_and_diff._safe_json_obj("{broken") == {}
    assert (
        findings_and_diff._sarif_content_disposition("report.sarif")
        == 'attachment; filename="report.sarif"'
    )
    assert findings_and_diff._sarif_content_disposition("报告 1.sarif").startswith(
        "attachment; filename*=UTF-8''"
    )

    t_base = datetime(2026, 4, 1, 12, 0, 0, tzinfo=UTC)
    t_target = datetime(2026, 4, 2, 12, 0, 0, tzinfo=UTC)
    base_a = AgentTask(
        id="cmp-base-a",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        created_at=t_base,
    )
    base_z = AgentTask(
        id="cmp-base-z",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        created_at=t_base,
    )
    target = AgentTask(
        id="cmp-target",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        created_at=t_target,
        repo_stats={
            "impact_cone": {"changed_files": ["auth.py"], "impacted_files": ["auth.py"]},
            "incremental_summary": {"reusable_slices": 3, "impacted_slices": 1},
        },
    )
    solo = AgentTask(
        id="cmp-solo",
        project_id=cov_env.other_project.id,
        created_by=cov_env.outsider.id,
        status=AgentTaskStatus.COMPLETED,
        created_at=t_base,
    )
    fb_persisted = AgentFinding(
        id="cfb-1",
        task_id=base_z.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi",
        file_path="auth.py",
        code_snippet="cur.execute(q)",
    )
    fb_fixed = AgentFinding(
        id="cfb-2",
        task_id=base_z.id,
        vulnerability_type="xss",
        severity="medium",
        title="Old XSS",
        file_path="old.py",
        code_snippet="render(x)",
    )
    ft_persisted = AgentFinding(
        id="cft-1",
        task_id=target.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi",
        file_path="auth.py",
        code_snippet="cur.execute(q)",
    )
    ft_reopened = AgentFinding(
        id="cft-2",
        task_id=target.id,
        vulnerability_type="ssrf",
        severity="critical",
        title="Reopened SSRF",
        file_path="fetch.py",
        code_snippet="httpx.get(u)",
    )
    ft_sup_fp = AgentFinding(
        id="cft-3",
        task_id=target.id,
        vulnerability_type="path_traversal",
        severity="medium",
        title="Suppressed FP",
        file_path="files.py",
        code_snippet="open(p)",
        status=FindingStatus.FALSE_POSITIVE,
    )
    ft_plain_fp = AgentFinding(
        id="cft-4",
        task_id=target.id,
        vulnerability_type="other",
        severity="low",
        title="Plain FP",
        file_path="misc.py",
        code_snippet="noop()",
        status=FindingStatus.FALSE_POSITIVE,
    )
    reopened_fp = compute_finding_fingerprint(ft_reopened)
    sup_fp = compute_finding_fingerprint(ft_sup_fp)
    prior_snap = AuditRegressionSnapshot(
        id="snap-prior-1",
        project_id=cov_env.project.id,
        base_task_id=base_a.id,
        target_task_id=base_z.id,
        fixed_count=1,
        summary_json='{"note": "prior"}',
        diff_payload_json=json.dumps({"fixed": [{"fingerprint": reopened_fp}]}),
        created_at=t_base,
    )
    async with cov_env.sessions() as db:
        db.add_all(
            [
                base_a,
                base_z,
                target,
                solo,
                fb_persisted,
                fb_fixed,
                ft_persisted,
                ft_reopened,
                ft_sup_fp,
                ft_plain_fp,
                prior_snap,
            ]
        )
        await db.commit()

    upsert_suppression(
        cov_env.project.id,
        fingerprint=sup_fp,
        status="false_positive",
        reason="Tracked",
        created_by=cov_env.owner.id,
    )

    async with cov_env.sessions() as db:
        # Auto-baseline diff picks base_z (id desc tie-break), preserves suppressed FP
        diff_auto = await findings_and_diff.get_agent_task_diff(
            target.id, baseline_task_id=None, db=db, current_user=cov_env.viewer
        )
        assert diff_auto["baseline_task_id"] == base_z.id
        assert "baseline_diff" in diff_auto

        # Explicit baseline & 404 cross-project baseline
        diff_exp = await findings_and_diff.get_agent_task_diff(
            target.id, baseline_task_id=base_a.id, db=db, current_user=cov_env.viewer
        )
        assert diff_exp["baseline_task_id"] == base_a.id

        with pytest.raises(HTTPException) as bad_base:
            await findings_and_diff.get_agent_task_diff(
                target.id, baseline_task_id=solo.id, db=db, current_user=cov_env.viewer
            )
        assert bad_base.value.status_code == 404

        # Solo diff with no baseline
        diff_solo = await findings_and_diff.get_agent_task_diff(
            solo.id, baseline_task_id=None, db=db, current_user=cov_env.outsider
        )
        assert diff_solo["baseline_task_id"] is None

        # compare_agent_tasks: VIEWER ok with persist=False, 403 with persist=True, 404 cross-proj
        cmp_ro = await findings_and_diff.compare_agent_tasks(
            target.id, base_z.id, persist=False, db=db, current_user=cov_env.viewer
        )
        assert cmp_ro["summary"]["reopened_count"] == 1
        assert cmp_ro["summary"]["fixed_count"] == 1

        with pytest.raises(HTTPException) as cmp_403:
            await findings_and_diff.compare_agent_tasks(
                target.id, base_z.id, persist=True, db=db, current_user=cov_env.viewer
            )
        assert cmp_403.value.status_code == 403

        with pytest.raises(HTTPException) as cmp_404:
            await findings_and_diff.compare_agent_tasks(
                target.id, solo.id, persist=False, db=db, current_user=cov_env.viewer
            )
        assert cmp_404.value.status_code == 404

        # compare_agent_tasks with persist=True as member creates snapshot
        cmp_saved = await findings_and_diff.compare_agent_tasks(
            target.id, base_z.id, persist=True, db=db, current_user=cov_env.member
        )
        assert isinstance(cmp_saved["snapshot_id"], str)

        # list_project_regressions returns persisted snapshots
        regs = await findings_and_diff.list_project_regressions(
            cov_env.project.id, skip=0, limit=10, db=db, current_user=cov_env.viewer
        )
        assert regs["total"] == 2
        assert len(regs["items"]) == 2

        # Non-fatal persist error (and rollback error) yields snapshot_id=None
        async def _fail_persist(*_a: Any, **_kw: Any) -> Any:
            raise RuntimeError("disk full")

        async def _fail_rollback() -> None:
            raise RuntimeError("rollback failed")

        with monkeypatch.context() as mp:
            mp.setattr(incremental_audit, "persist_regression_snapshot", _fail_persist)
            mp.setattr(db, "rollback", _fail_rollback)
            cmp_err = await findings_and_diff.compare_agent_tasks(
                target.id, base_z.id, persist=True, db=db, current_user=cov_env.member
            )
            assert cmp_err["snapshot_id"] is None

        # Non-fatal prior_snaps lookup error falls back to empty prior_fixed_fps
        real_execute = db.execute
        call_num = 0

        async def _flaky_prior_execute(*args: Any, **kwargs: Any) -> Any:
            nonlocal call_num
            call_num += 1
            if call_num == 3:
                raise RuntimeError("snapshot table locked")
            return await real_execute(*args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(db, "execute", _flaky_prior_execute)
            cmp_no_prior = await findings_and_diff.compare_agent_tasks(
                target.id, base_z.id, persist=False, db=db, current_user=cov_env.viewer
            )
            assert cmp_no_prior["summary"]["reopened_count"] == 0


# ===========================================================================
# 3. verification_and_patches.py: blind repro, patch verify, chains, distill
# ===========================================================================


async def test_blind_reproduce_all_validation_and_execution_paths(
    cov_env: _CovEnv,
    public_git_dns: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del public_git_dns
    repo_proj = Project(
        id="proj-vp-ssh",
        name="SSH Target",
        source_type="repository",
        repository_url="git@github.com:org/app.git",
        owner_id=cov_env.owner.id,
    )
    t_dis = AgentTask(
        id="t-br-dis",
        project_id=repo_proj.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    t_bad = AgentTask(
        id="t-br-bad",
        project_id=repo_proj.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        agent_config={"live_verification": {"mode": "invalid_mode"}},
    )
    t_priv = AgentTask(
        id="t-br-priv",
        project_id=repo_proj.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        agent_config={
            "live_verification": {
                "mode": "external_staging",
                "staging_url": "https://staging-a.example.com",
                "allow_private_staging": True,
                "staging_credentials": {"api_key": encrypt_sensitive_data("tok-a")},
            }
        },
        audit_plan={"output_language": "en", "role_models": {}},
    )
    f_dis = AgentFinding(
        id="f-br-dis",
        task_id=t_dis.id,
        vulnerability_type="idor",
        severity="high",
        title="IDOR",
        file_path="api.py",
    )
    f_bad = AgentFinding(
        id="f-br-bad",
        task_id=t_bad.id,
        vulnerability_type="idor",
        severity="high",
        title="IDOR",
        file_path="api.py",
    )
    f_priv = AgentFinding(
        id="f-br-priv",
        task_id=t_priv.id,
        vulnerability_type="idor",
        severity="high",
        title="IDOR",
        file_path="api.py",
    )
    async with cov_env.sessions() as db:
        db.add_all(
            [
                repo_proj,
                ProjectMember(project_id=repo_proj.id, user_id=cov_env.viewer.id, role="viewer"),
                t_dis,
                t_bad,
                t_priv,
                f_dis,
                f_bad,
                f_priv,
                UserConfig(
                    user_id=cov_env.owner.id,
                    llm_config=json.dumps({}),
                    other_config=json.dumps({"sshPrivateKey": encrypt_sensitive_data("SSH-KEY")}),
                ),
            ]
        )
        await db.commit()

    cleaned: list[str] = []
    seen_calls: list[dict[str, Any]] = []

    async def _fake_root(_proj: Any, _tid: str, **kwargs: Any) -> tuple[str, str]:
        assert kwargs["ssh_private_key"] == "SSH-KEY"
        return str(cov_env.tmp_path), "fp-1"

    async def _fake_repro(
        finding_row: AgentFinding,
        *,
        config: Any,
        llm_service: Any,
        task_id: str,
        project_root: Path | None,
        output_language: str | None,
    ) -> BlindReproResult:
        del llm_service, task_id
        seen_calls.append(
            {
                "fid": finding_row.id,
                "config": config,
                "root": project_root,
                "lang": output_language,
            }
        )
        return BlindReproResult(
            verdict="live_reproduced",
            mode=config.mode,
            target_origin=config.staging_url,
            attempts=1,
            enrichment_used=project_root is not None,
            evidence_summary="Victim payload leaked",
        )

    monkeypatch.setattr(agent_tasks, "_get_project_root", _fake_root)
    monkeypatch.setattr(agent_tasks, "run_single_finding_blind_reproduction", _fake_repro)
    monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda wid: cleaned.append(wid))

    async with cov_env.sessions() as db:
        # 404 wrong task finding
        with pytest.raises(HTTPException) as e404:
            await verification_and_patches.blind_reproduce_agent_finding(
                t_dis.id, f_bad.id, None, db=db, current_user=cov_env.owner
            )
        assert e404.value.status_code == 404

        # 400 invalid stored config
        with pytest.raises(HTTPException) as e_bad:
            await verification_and_patches.blind_reproduce_agent_finding(
                t_bad.id, f_bad.id, None, db=db, current_user=cov_env.owner
            )
        assert e_bad.value.status_code == 400

        # 400 disabled mode
        with pytest.raises(HTTPException) as e_dis:
            await verification_and_patches.blind_reproduce_agent_finding(
                t_dis.id, f_dis.id, None, db=db, current_user=cov_env.owner
            )
        assert e_dis.value.status_code == 400

        # 400 invalid merged config (external_staging without staging_url)
        with pytest.raises(HTTPException) as e_val:
            await verification_and_patches.blind_reproduce_agent_finding(
                t_dis.id,
                f_dis.id,
                lifecycle.BlindReproduceRequest(mode="external_staging"),
                db=db,
                current_user=cov_env.owner,
            )
        assert e_val.value.status_code == 400

        # 403 non-admin allow_private_staging in body & stored config
        with pytest.raises(HTTPException) as e_priv_body:
            await verification_and_patches.blind_reproduce_agent_finding(
                t_dis.id,
                f_dis.id,
                lifecycle.BlindReproduceRequest(
                    mode="external_staging",
                    staging_url="http://127.0.0.1:8080",
                    allow_private_staging=True,
                ),
                db=db,
                current_user=cov_env.owner,
            )
        assert e_priv_body.value.status_code == 403

        with pytest.raises(HTTPException) as e_priv_stored:
            await verification_and_patches.blind_reproduce_agent_finding(
                t_priv.id,
                f_priv.id,
                lifecycle.BlindReproduceRequest(),
                db=db,
                current_user=cov_env.owner,
            )
        assert e_priv_stored.value.status_code == 403

        # Success with URL change (strips inherited creds) + enable_enrichment_retry (loads SSH ws)
        ok = await verification_and_patches.blind_reproduce_agent_finding(
            t_priv.id,
            f_priv.id,
            lifecycle.BlindReproduceRequest(
                staging_url="https://staging-b.example.com",
                allow_private_staging=False,
                enable_enrichment_retry=True,
            ),
            db=db,
            current_user=cov_env.owner,
        )
        assert ok.verdict == "live_reproduced"
        assert ok.is_verified is True
        assert ok.verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED
        assert seen_calls[-1]["config"].staging_credentials is None
        assert seen_calls[-1]["root"] == cov_env.tmp_path
        assert len(cleaned) == 1

        # managed_stack workspace load failure -> non-fatal project_root=None
        async def _broken_root(*_a: Any, **_kw: Any) -> str:
            raise RuntimeError(f"clone failed {_FAKE_SECRET}")

        monkeypatch.setattr(agent_tasks, "_get_project_root", _broken_root)
        ms = await verification_and_patches.blind_reproduce_agent_finding(
            t_dis.id,
            f_dis.id,
            lifecycle.BlindReproduceRequest(mode="managed_stack"),
            db=db,
            current_user=cov_env.owner,
        )
        assert ms.verdict == "live_reproduced"
        assert seen_calls[-1]["root"] is None
        assert len(cleaned) == 2

        # Verify audit log written
        logs = (
            (
                await db.execute(
                    select(SecurityAuditLog).where(
                        SecurityAuditLog.action == "finding.blind_reproduce"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(logs) == 2


async def test_verify_patch_sync_background_and_outcome_helper(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_dir, valid_diff, _ = _make_sample_workspace(cov_env.tmp_path / "patch_ws")
    task = AgentTask(
        id="t-vp-patch",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    f_ok = AgentFinding(
        id="f-vp-ok",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="SQLi",
        file_path="app.py",
        fix_code=valid_diff,
    )
    f_empty = AgentFinding(
        id="f-vp-empty",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="high",
        title="Empty diff",
        file_path="app.py",
        fix_code="",
    )
    f_ephemeral = AgentFinding(
        id="f-vp-eph",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="medium",
        title="Ephemeral",
        file_path="app.py",
        fix_code=valid_diff,
    )
    async with cov_env.sessions() as db:
        db.add_all([task, f_ok, f_empty, f_ephemeral])
        await db.commit()

    # _apply_patch_verification_outcome minimal & full dicts
    verification_and_patches._apply_patch_verification_outcome(f_empty, {"patch_status": ""})
    assert isinstance(f_empty.finding_metadata, dict)
    assert "patch_status" not in f_empty.finding_metadata

    cleaned: list[str] = []
    monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda wid: cleaned.append(wid))

    async with cov_env.sessions() as db:
        # 404 missing finding
        with pytest.raises(HTTPException) as e404:
            await verification_and_patches.verify_agent_finding_patch(
                task.id, "missing", None, db=db, current_user=cov_env.owner
            )
        assert e404.value.status_code == 404

        # Stage failure -> 400 redacted + cleanup called
        async def _fail_stage(*_a: Any, **_kw: Any) -> Path:
            raise RuntimeError(f"clone err {_FAKE_SECRET}")

        monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _fail_stage)
        with pytest.raises(HTTPException) as e_stage:
            await verification_and_patches.verify_agent_finding_patch(
                task.id, f_ok.id, None, db=db, current_user=cov_env.owner
            )
        assert e_stage.value.status_code == 400
        assert _FAKE_SECRET not in str(e_stage.value.detail)
        assert len(cleaned) == 1

        # Stage succeeds -> real verify_single_finding_patch rejects shell command
        async def _ok_stage(*_a: Any, **_kw: Any) -> Path:
            return ws_dir

        monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _ok_stage)
        rej = await verification_and_patches.verify_agent_finding_patch(
            task.id,
            f_ok.id,
            lifecycle.VerifyPatchRequest(test_command=["sh", "-c", "id"], timeout_seconds=30),
            db=db,
            current_user=cov_env.owner,
        )
        assert rej["patch_status"] == "patch_failed"

        # Verified patch outcome persists full metadata & verification_result
        def _fake_verified(*_a: Any, **_kw: Any) -> PatchVerificationOutcome:
            return PatchVerificationOutcome(
                finding_id=f_ok.id,
                patch_status=PATCH_VERIFIED,
                before_exploit_succeeded=True,
                after_exploit_blocked=True,
                tests_passed=True,
                duration_ms=17,
                summary_excerpt="  Clean apply and pass  ",
                language="python",
                applied_diff_sha256="deadbeefsha",
                repaired=True,
            )

        monkeypatch.setattr(agent_tasks, "verify_single_finding_patch", _fake_verified)
        res_ok = await verification_and_patches.verify_agent_finding_patch(
            task.id, f_ok.id, None, db=db, current_user=cov_env.owner
        )
        assert res_ok["patch_status"] == PATCH_VERIFIED
        f_db = await db.get(AgentFinding, f_ok.id)
        assert f_db is not None
        assert isinstance(f_db.finding_metadata, dict)
        assert f_db.finding_metadata["patch_summary"] == "Clean apply and pass"
        assert f_db.finding_metadata["applied_diff_sha256"] == "deadbeefsha"

    # Background patch verification: missing task, empty fix_code, full success, vanished mid-run, crash
    published: list[tuple[str, str, dict[str, Any]]] = []
    monkeypatch.setattr(
        agent_tasks,
        "publish_nornelle_event_sync_or_async",
        lambda pid, ev, payload: published.append((pid, ev, payload)),
    )
    await verification_and_patches._background_verify_finding_patch(
        "missing-task", f_ok.id, cov_env.owner.id
    )
    await verification_and_patches._background_verify_finding_patch(
        task.id, f_empty.id, cov_env.owner.id
    )
    await verification_and_patches._background_verify_finding_patch(
        task.id, f_ok.id, cov_env.owner.id
    )
    assert len(published) == 1 and published[0][1] == "patch_verification_completed"

    async def _stage_and_delete(*_a: Any, **_kw: Any) -> Path:
        async with cov_env.sessions() as inner_db:
            row = await inner_db.get(AgentFinding, f_ephemeral.id)
            if row is not None:
                await inner_db.delete(row)
                await inner_db.commit()
        return ws_dir

    with monkeypatch.context() as mp:
        mp.setattr(agent_tasks, "_stage_task_workspace", _stage_and_delete)
        await verification_and_patches._background_verify_finding_patch(
            task.id, f_ephemeral.id, cov_env.owner.id
        )
    assert len(published) == 1

    before_clean = len(cleaned)
    monkeypatch.setattr(
        agent_tasks,
        "verify_single_finding_patch",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("crash")),
    )
    await verification_and_patches._background_verify_finding_patch(
        task.id, f_ok.id, cov_env.owner.id
    )
    assert len(cleaned) == before_clean + 1


async def test_verify_composite_chain_live_and_distill_rule(
    cov_env: _CovEnv,
    public_git_dns: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del public_git_dns
    chain_entry = {"chain_id": "chain-1", "title": "Auth -> RCE", "steps": ["cand-1"]}
    t_empty = AgentTask(
        id="t-ch-empty",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    t_bad = AgentTask(
        id="t-ch-bad",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        attack_surface_summary={"composed_attack_chains": [dict(chain_entry)]},
        agent_config={"live_verification": {"mode": "bogus"}},
    )
    t_dis = AgentTask(
        id="t-ch-dis",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        attack_surface_summary={"composed_attack_chains": [dict(chain_entry)]},
    )
    t_main = AgentTask(
        id="t-ch-main",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        attack_surface_summary={"framework_truth": {"framework": "fastapi"}},
        repo_stats={"composed_attack_chains": [dict(chain_entry)]},
        agent_config={
            "live_verification": {
                "mode": "external_staging",
                "staging_url": "https://staging-old.example.com",
                "role_credentials": {
                    "user_a": {"headers": {"Authorization": encrypt_sensitive_data("Bearer tok")}}
                },
            }
        },
    )
    f_chain = AgentFinding(
        id="f-ch-1",
        task_id=t_main.id,
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="critical",
        title="SQLi in search",
        file_path="app/search.py",
        function_name="search_items",
        code_snippet='cursor.execute("SELECT * FROM items WHERE q=" + q)',
        finding_metadata={"candidate_id": "cand-1"},
    )
    async with cov_env.sessions() as db:
        db.add_all([t_empty, t_bad, t_dis, t_main, f_chain])
        await db.commit()

    async with cov_env.sessions() as db:
        # 404 no chains / unknown chain_id; 400 invalid stored / merged / disabled; 403 private staging
        for tid, cid, body, expected_status in (
            (t_empty.id, "chain-1", None, 404),
            (t_main.id, "unknown", None, 404),
            (t_bad.id, "chain-1", None, 400),
            (t_dis.id, "chain-1", None, 400),
            (
                t_main.id,
                "chain-1",
                lifecycle.ChainVerifyLiveRequest(allow_private_staging=True),
                403,
            ),
            (
                t_main.id,
                "chain-1",
                lifecycle.ChainVerifyLiveRequest(
                    mode="external_staging", staging_url="ftp://bad.example.com"
                ),
                400,
            ),
        ):
            with pytest.raises(HTTPException) as exc:
                await verification_and_patches.verify_composite_chain_live(
                    tid, cid, body, db=db, current_user=cov_env.owner
                )
            assert exc.value.status_code == expected_status

        # External staging: transport ValueError -> 400
        class _BadTransport:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                raise ValueError(f"blocked {_FAKE_SECRET}")

        monkeypatch.setattr(agent_tasks, "ExternalStagingHttpTransport", _BadTransport)
        with pytest.raises(HTTPException) as e_tr:
            await verification_and_patches.verify_composite_chain_live(
                t_main.id,
                "chain-1",
                lifecycle.ChainVerifyLiveRequest(),
                db=db,
                current_user=cov_env.owner,
            )
        assert e_tr.value.status_code == 400
        assert _FAKE_SECRET not in str(e_tr.value.detail)

        # External staging success (with role_credentials failure fallback & URL change stripping creds)
        class _FakeExtTransport:
            def __init__(self, url: str, *, allow_private_staging: bool = False) -> None:
                self.url = url
                self.allow_private_staging = allow_private_staging

            async def __aenter__(self) -> _FakeExtTransport:
                return self

            async def __aexit__(self, *_a: Any) -> None:
                return None

        async def _fake_chain_verify(
            chain: dict[str, Any],
            findings_by_id: dict[str, dict[str, Any]],
            _transport: Any,
            *,
            sessions: Any,
            max_steps: int,
        ) -> dict[str, Any]:
            assert "cand-1" in findings_by_id
            assert max_steps == 4
            return {
                **chain,
                "live_verified": True,
                "verification_status": "live_confirmed",
                "evidence_summary": f"Bearer {_FAKE_SECRET}",
                "staging_credentials": {"api_key": "strip-me"},
                "sessions_seen": sessions is not None,
            }

        monkeypatch.setattr(agent_tasks, "ExternalStagingHttpTransport", _FakeExtTransport)
        monkeypatch.setattr(
            agent_tasks, "run_composite_chain_live_verification", _fake_chain_verify
        )
        monkeypatch.setattr(
            agent_tasks,
            "provision_multirole_sessions",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("login unavailable")),
        )
        ext_res = await verification_and_patches.verify_composite_chain_live(
            t_main.id,
            "chain-1",
            lifecycle.ChainVerifyLiveRequest(max_steps=4),
            db=db,
            current_user=cov_env.owner,
        )
        assert ext_res["live_verified"] is True
        assert _FAKE_SECRET not in json.dumps(ext_res)
        assert "staging_credentials" not in ext_res

        # Changed staging_url clears role_credentials
        ext_changed = await verification_and_patches.verify_composite_chain_live(
            t_main.id,
            "chain-1",
            lifecycle.ChainVerifyLiveRequest(
                staging_url="https://staging-new.example.com", max_steps=4
            ),
            db=db,
            current_user=cov_env.owner,
        )
        assert ext_changed["sessions_seen"] is False

        # Managed stack paths: stage fail -> 400, no blueprint -> 400, start fail -> 400, success -> 200
        cleaned: list[str] = []
        closed: list[str] = []
        monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda wid: cleaned.append(wid))

        async def _fail_stage(*_a: Any, **_kw: Any) -> Path:
            raise RuntimeError("stage failed")

        monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _fail_stage)
        with pytest.raises(HTTPException) as ms_stage_err:
            await verification_and_patches.verify_composite_chain_live(
                t_main.id,
                "chain-1",
                lifecycle.ChainVerifyLiveRequest(mode="managed_stack"),
                db=db,
                current_user=cov_env.owner,
            )
        assert ms_stage_err.value.status_code == 400

        async def _ok_stage(*_a: Any, **_kw: Any) -> Path:
            return cov_env.tmp_path

        monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _ok_stage)
        monkeypatch.setattr(agent_tasks, "detect_stack_blueprint", lambda *_a, **_kw: None)
        with pytest.raises(HTTPException) as ms_bp_err:
            await verification_and_patches.verify_composite_chain_live(
                t_main.id,
                "chain-1",
                lifecycle.ChainVerifyLiveRequest(mode="managed_stack"),
                db=db,
                current_user=cov_env.owner,
            )
        assert ms_bp_err.value.status_code == 400

        monkeypatch.setattr(
            agent_tasks, "detect_stack_blueprint", lambda *_a, **_kw: {"kind": "py"}
        )

        class _FailingStack:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass

            async def start(self) -> None:
                raise RuntimeError("start error")

            async def close(self) -> None:
                closed.append("failed")

        monkeypatch.setattr(agent_tasks, "ManagedLiveStack", _FailingStack)
        with pytest.raises(HTTPException) as ms_start_err:
            await verification_and_patches.verify_composite_chain_live(
                t_main.id,
                "chain-1",
                lifecycle.ChainVerifyLiveRequest(mode="managed_stack"),
                db=db,
                current_user=cov_env.owner,
            )
        assert ms_start_err.value.status_code == 400
        assert closed == ["failed"]

        class _WorkingStack:
            def __init__(self, *_a: Any, **_kw: Any) -> None:
                pass

            async def start(self) -> None:
                return None

            async def close(self) -> None:
                closed.append("worked")

        monkeypatch.setattr(agent_tasks, "ManagedLiveStack", _WorkingStack)
        monkeypatch.setattr(agent_tasks, "ManagedStackHttpTransport", lambda st: st)
        monkeypatch.setattr(verification_and_patches, "extract_route_matrix", lambda _root: [])
        ms_ok = await verification_and_patches.verify_composite_chain_live(
            t_main.id,
            "chain-1",
            lifecycle.ChainVerifyLiveRequest(mode="managed_stack", max_steps=4),
            db=db,
            current_user=cov_env.owner,
        )
        assert ms_ok["live_verified"] is True
        assert closed == ["failed", "worked"]
        assert len(cleaned) == 4

        # distill_agent_finding_rule: non-admin 403, missing finding 404, real YAML write, ValueError 400
        with pytest.raises(HTTPException) as dis_403:
            await verification_and_patches.distill_agent_finding_rule(
                t_main.id,
                f_chain.id,
                lifecycle.DistillRuleRequest(verdict="confirmed"),
                db=db,
                current_user=cov_env.owner,
            )
        assert dis_403.value.status_code == 403

        monkeypatch.setattr(agent_tasks, "_REPO_ROOT", cov_env.tmp_path)
        with pytest.raises(HTTPException) as dis_404:
            await verification_and_patches.distill_agent_finding_rule(
                t_main.id,
                "missing-finding",
                lifecycle.DistillRuleRequest(verdict="confirmed"),
                db=db,
                current_user=cov_env.admin,
            )
        assert dis_404.value.status_code == 404

        distilled = await verification_and_patches.distill_agent_finding_rule(
            t_main.id,
            f_chain.id,
            lifecycle.DistillRuleRequest(verdict="confirmed", triage_reason="Real SQLi sink"),
            db=db,
            current_user=cov_env.admin,
        )
        assert distilled["rule_id"]
        assert (cov_env.tmp_path / distilled["relative_path"]).is_file()

        monkeypatch.setattr(
            verification_and_patches,
            "distill_finding_to_private_pack",
            lambda *_a, **_kw: (_ for _ in ()).throw(ValueError(f"bad {_FAKE_SECRET}")),
        )
        with pytest.raises(HTTPException) as dis_400:
            await verification_and_patches.distill_agent_finding_rule(
                t_main.id,
                f_chain.id,
                lifecycle.DistillRuleRequest(verdict="false_positive"),
                db=db,
                current_user=cov_env.admin,
            )
        assert dis_400.value.status_code == 400
        assert _FAKE_SECRET not in str(dis_400.value.detail)


# ===========================================================================
# 4. exports_and_streams.py: ops queries, SSE streams, SARIF, reports, patches
# ===========================================================================


async def test_exports_slices_signals_blackboard_tree_events_summary_checkpoints(
    cov_env: _CovEnv,
) -> None:
    t0 = datetime(2026, 5, 10, 8, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(seconds=90)
    task = AgentTask(
        id="task-ops-9999",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        security_score=84.0,
        quality_score=76.0,
        total_files=10,
        indexed_files=10,
        analyzed_files=8,
        files_with_findings=2,
        total_chunks=25,
        false_positive_count=1,
        started_at=t0,
        completed_at=t1,
        audit_plan={"audit_domain": "quality"},
    )
    other_task = AgentTask(
        id="task-ops-other",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    async with cov_env.sessions() as db:
        db.add_all([task, other_task])
        await db.flush()
        db.add_all(
            [
                AuditSlice(
                    id="s-skip",
                    task_id=task.id,
                    slice_key="k1",
                    slice_type="module",
                    title="Skipped",
                    priority="P0",
                    status="skipped_scope",
                    created_at=t0,
                ),
                AuditSlice(
                    id="s-run-p1",
                    task_id=task.id,
                    slice_key="k2",
                    slice_type="module",
                    title="Run P1",
                    priority="P1",
                    status="running",
                    created_at=t0,
                ),
                AuditSlice(
                    id="s-run-p0",
                    task_id=task.id,
                    slice_key="k3",
                    slice_type="module",
                    title="Run P0",
                    priority="P0",
                    status="running",
                    created_at=t1,
                ),
                AuditSlice(
                    id="s-comp",
                    task_id=task.id,
                    slice_key="k4",
                    slice_type="module",
                    title="Done",
                    priority="P2",
                    status="completed",
                    created_at=t0,
                ),
                AuditSastSignal(
                    id="sig-b",
                    task_id=task.id,
                    tool_name="semgrep",
                    rule_id="r2",
                    severity="HIGH",
                    file_path="b.py",
                    message="m2",
                    triage_status="pending",
                    created_at=t0,
                ),
                AuditSastSignal(
                    id="sig-a",
                    task_id=task.id,
                    tool_name="semgrep",
                    rule_id="r1",
                    severity="high",
                    file_path="a.py",
                    message="m1",
                    triage_status="pending",
                    created_at=t0,
                ),
                AuditBlackboardNote(
                    id="bb-1",
                    task_id=task.id,
                    note_type="architecture",
                    note_key="a1",
                    payload={"text": "first"},
                    created_at=t0,
                ),
                AuditBlackboardNote(
                    id="bb-2",
                    task_id=task.id,
                    note_type="hypothesis",
                    note_key="h1",
                    payload={"text": "second"},
                    created_at=t1,
                ),
                AgentTreeNode(
                    id="tn-1",
                    task_id=task.id,
                    agent_id="ag-root",
                    agent_name="Orchestrator",
                    agent_type="orchestrator",
                    depth=0,
                    status="completed",
                    findings_count=1,
                    created_at=t0,
                ),
                AgentTreeNode(
                    id="tn-2",
                    task_id=task.id,
                    agent_id="ag-child",
                    agent_name="Hunter",
                    agent_type="hunter",
                    parent_agent_id="ag-root",
                    depth=1,
                    status="running",
                    findings_count=2,
                    created_at=t1,
                ),
                AgentEvent(
                    id="ev-1",
                    task_id=task.id,
                    event_type="task_start",
                    agent_id="ag-root",
                    message="started",
                    sequence=1,
                    created_at=t0,
                ),
                AgentEvent(
                    id="ev-2a",
                    task_id=task.id,
                    event_type="thinking",
                    agent_id="ag-root",
                    message="step 2a",
                    sequence=2,
                    created_at=t0,
                ),
                AgentEvent(
                    id="ev-2b",
                    task_id=task.id,
                    event_type="thinking",
                    agent_id="ag-child",
                    message="step 2b",
                    sequence=2,
                    created_at=t0,
                ),
                AgentEvent(
                    id="ev-3",
                    task_id=task.id,
                    event_type="progress",
                    agent_id="ag-child",
                    message="step 3",
                    sequence=3,
                    created_at=t1,
                ),
                AgentFinding(
                    id="fs-1",
                    task_id=task.id,
                    vulnerability_type="sql_injection",
                    severity="critical",
                    title="Critical SQLi",
                    file_path="a.py",
                    is_verified=True,
                ),
                AgentFinding(
                    id="fs-2",
                    task_id=task.id,
                    vulnerability_type="sql_injection",
                    severity="low",
                    title="Low SQLi",
                    file_path="b.py",
                    is_verified=False,
                ),
                AgentFinding(
                    id="fs-rej",
                    task_id=task.id,
                    vulnerability_type="xss",
                    severity="high",
                    title="Rejected",
                    file_path="c.py",
                    critic_verdict=CriticVerdict.REJECTED_FP,
                ),
                AgentCheckpoint(
                    id="cp-1",
                    task_id=task.id,
                    agent_id="ag-root",
                    agent_name="Orchestrator",
                    agent_type="orchestrator",
                    state_data=json.dumps({"api_key": _FAKE_SECRET, "step": 1}),
                    status="completed",
                    checkpoint_metadata={"token": "secret-val"},
                    created_at=t0,
                ),
                AgentCheckpoint(
                    id="cp-2",
                    task_id=task.id,
                    agent_id="ag-root",
                    agent_name="Orchestrator",
                    agent_type="orchestrator",
                    state_data=json.dumps([1, 2, 3]),
                    status="running",
                    created_at=t0,
                ),
                AgentCheckpoint(
                    id="cp-3",
                    task_id=task.id,
                    agent_id="ag-child",
                    agent_name="Hunter",
                    agent_type="hunter",
                    state_data="{bad-json",
                    status="failed",
                    created_at=t1,
                ),
            ]
        )
        await db.commit()

    async with cov_env.sessions() as db:
        slices = await exports_and_streams.list_agent_slices(
            task.id, db=db, current_user=cov_env.viewer
        )
        assert [s.id for s in slices] == ["s-run-p0", "s-run-p1", "s-comp", "s-skip"]

        sigs = await exports_and_streams.list_agent_signals(
            task.id,
            tool_name="semgrep",
            triage_status="pending",
            severity="high",
            skip=0,
            limit=50,
            db=db,
            current_user=cov_env.viewer,
        )
        assert [s.id for s in sigs] == ["sig-a", "sig-b"]

        bb_all = await exports_and_streams.list_agent_blackboard(
            task.id, note_type=None, db=db, current_user=cov_env.viewer
        )
        assert [n.id for n in bb_all] == ["bb-1", "bb-2"]
        bb_hyp = await exports_and_streams.list_agent_blackboard(
            task.id, note_type="hypothesis", db=db, current_user=cov_env.viewer
        )
        assert [n.id for n in bb_hyp] == ["bb-2"]

        tree = await exports_and_streams.get_agent_tree(task.id, db=db, current_user=cov_env.viewer)
        assert tree.root_agent_id == "ag-root" and tree.total_findings == 3

        resp_fwd = Response()
        evs_fwd = await exports_and_streams.list_agent_events(
            task.id,
            resp_fwd,
            after_sequence=1,
            before_sequence=None,
            limit=100,
            db=db,
            current_user=cov_env.viewer,
        )
        assert resp_fwd.headers["X-Total-Count"] == "4"
        assert len(evs_fwd) == 3

        resp_back = Response()
        evs_back = await exports_and_streams.list_agent_events(
            task.id,
            resp_back,
            after_sequence=0,
            before_sequence=3,
            limit=2,
            db=db,
            current_user=cov_env.viewer,
        )
        assert [e.id for e in evs_back] == ["ev-2a", "ev-2b"]

        exp_json = await exports_and_streams.export_agent_events(
            task.id, format="json", agent_id="ag-child", db=db, current_user=cov_env.viewer
        )
        exp_json_text = (await _collect_streaming_bytes(exp_json)).decode("utf-8")
        assert "step 2b" in exp_json_text and "started" not in exp_json_text

        exp_md = await exports_and_streams.export_agent_events(
            task.id, format="markdown", agent_id=None, db=db, current_user=cov_env.viewer
        )
        exp_md_text = (await _collect_streaming_bytes(exp_md)).decode("utf-8")
        assert "step 3" in exp_md_text

        summary = await exports_and_streams.get_agent_task_summary(
            task.id, db=db, current_user=cov_env.viewer
        )
        assert summary.duration_seconds == 90.0
        assert summary.statistics["findings_count"] == 2
        assert summary.vulnerability_types["sql_injection"] == {"total": 2, "verified": 1}

        cps = await exports_and_streams.list_agent_checkpoints(
            task.id, agent_id="ag-root", limit=50, db=db, current_user=cov_env.viewer
        )
        assert [c.id for c in cps] == ["cp-2", "cp-1"]

        d1 = await exports_and_streams.get_agent_checkpoint(
            task.id, "cp-1", db=db, current_user=cov_env.viewer
        )
        assert _FAKE_SECRET not in json.dumps(d1.state_data)
        assert d1.state_data["step"] == 1
        assert d1.metadata is not None and "secret-val" not in json.dumps(d1.metadata)

        d2 = await exports_and_streams.get_agent_checkpoint(
            task.id, "cp-2", db=db, current_user=cov_env.viewer
        )
        assert d2.state_data == {"value": [1, 2, 3]}

        d3 = await exports_and_streams.get_agent_checkpoint(
            task.id, "cp-3", db=db, current_user=cov_env.viewer
        )
        assert d3.state_data == {"raw": "{bad-json"}

        with pytest.raises(HTTPException) as cp_404:
            await exports_and_streams.get_agent_checkpoint(
                other_task.id, "cp-1", db=db, current_user=cov_env.viewer
            )
        assert cp_404.value.status_code == 404


async def test_exports_sse_stream_replay_live_heartbeat_and_cancellation(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t_empty = AgentTask(
        id="sse-empty",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    t_replay = AgentTask(
        id="sse-replay",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    t_nobus = AgentTask(
        id="sse-nobus",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    t_live = AgentTask(
        id="sse-live",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    t_cancel = AgentTask(
        id="sse-cancel",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    t_vanish = AgentTask(
        id="sse-vanish",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    async with cov_env.sessions() as db:
        db.add_all(
            [
                t_empty,
                t_replay,
                t_nobus,
                t_live,
                t_cancel,
                t_vanish,
                AgentEvent(id="sr-1", task_id=t_replay.id, event_type="task_start", sequence=1),
                AgentEvent(id="sr-2a", task_id=t_replay.id, event_type="progress", sequence=2),
                AgentEvent(id="sr-2b", task_id=t_replay.id, event_type="progress", sequence=2),
                AgentEvent(id="sr-3", task_id=t_replay.id, event_type="task_error", sequence=3),
                AgentEvent(id="sr-4", task_id=t_replay.id, event_type="task_complete", sequence=4),
                AgentEvent(id="sn-1", task_id=t_nobus.id, event_type="task_error", sequence=1),
                AgentEvent(id="sl-1", task_id=t_live.id, event_type="task_start", sequence=1),
            ]
        )
        await db.commit()

    monkeypatch.setattr(agent_tasks, "_EVENT_REPLAY_BATCH_SIZE", 2)

    async with cov_env.sessions() as db:
        r_empty = await exports_and_streams.stream_agent_events(
            t_empty.id, after_sequence=0, db=db, current_user=cov_env.viewer
        )
    empty_txt = (await _collect_streaming_bytes(r_empty)).decode("utf-8")
    assert "event: task_end\n" in empty_txt

    async with cov_env.sessions() as db:
        r_replay = await exports_and_streams.stream_agent_events(
            t_replay.id, after_sequence=0, db=db, current_user=cov_env.viewer
        )
    replay_txt = (await _collect_streaming_bytes(r_replay)).decode("utf-8")
    assert "event: task_start\n" in replay_txt
    assert "event: task_error\n" not in replay_txt
    assert "event: task_complete\n" in replay_txt
    assert "event: task_end\n" not in replay_txt

    async with cov_env.sessions() as db:
        r_nobus = await exports_and_streams.stream_agent_events(
            t_nobus.id, after_sequence=0, db=db, current_user=cov_env.viewer
        )
    assert await _collect_streaming_bytes(r_nobus) == b""

    # Vanished task before snapshot -> empty stream
    async with cov_env.sessions() as db:
        r_vanish = await exports_and_streams.stream_agent_events(
            t_vanish.id, after_sequence=0, db=db, current_user=cov_env.owner
        )
    async with cov_env.sessions() as db:
        row = await db.get(AgentTask, t_vanish.id)
        if row is not None:
            await db.delete(row)
            await db.commit()
    assert await _collect_streaming_bytes(r_vanish) == b""

    # Live bus: dedup, live frame, heartbeat continue, heartbeat teardown
    live_bus = TaskEventBus(t_live.id)
    bus_map: dict[str, TaskEventBus | None] = {t_live.id: live_bus}
    monkeypatch.setattr(exports_and_streams, "get_task_bus", lambda tid: bus_map.get(tid))

    wait_calls = 0
    real_wait_for = asyncio.wait_for

    async def _det_wait_for(coro: Any, timeout: float | None = None) -> Any:
        nonlocal wait_calls
        wait_calls += 1
        if wait_calls == 3:
            coro.close()
            raise TimeoutError
        if wait_calls >= 4:
            coro.close()
            bus_map[t_live.id] = None
            raise TimeoutError
        return await real_wait_for(coro, timeout=2.0)

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "wait_for", _det_wait_for)
        async with cov_env.sessions() as db:
            live_resp = await exports_and_streams.stream_agent_events(
                t_live.id, after_sequence=0, db=db, current_user=cov_env.owner
            )
        aiter = live_resp.body_iterator.__aiter__()
        first = await aiter.__anext__()
        assert "event: task_start" in str(first)
        q = next(iter(live_bus._subscribers))
        q.put_nowait(
            RuntimeEvent(
                task_id=t_live.id,
                agent_id="a1",
                agent_role="hunter",
                phase="hunting",
                event_type="progress",
                message="dup-seq",
                sequence=1,
            )
        )
        q.put_nowait(
            RuntimeEvent(
                task_id=t_live.id,
                agent_id="a1",
                agent_role="hunter",
                phase="hunting",
                event_type="progress",
                message="fresh-live",
                sequence=2,
            )
        )
        rest = [str(first)] + [str(c) async for c in aiter]
    joined = "".join(rest)
    assert "dup-seq" not in joined and "fresh-live" in joined and "event: heartbeat\n" in joined
    assert len(live_bus._subscribers) == 0

    # Live terminal event stops stream cleanly
    term_bus = TaskEventBus(t_live.id)
    bus_map[t_live.id] = term_bus
    async with cov_env.sessions() as db:
        term_resp = await exports_and_streams.stream_agent_events(
            t_live.id, after_sequence=0, db=db, current_user=cov_env.owner
        )
    t_iter = term_resp.body_iterator.__aiter__()
    await t_iter.__anext__()
    next(iter(term_bus._subscribers)).put_nowait(
        RuntimeEvent(
            task_id=t_live.id,
            agent_id="a1",
            agent_role="orchestrator",
            phase="reporting",
            event_type="task_complete",
            message="done",
            sequence=5,
        )
    )
    term_frame = str(await t_iter.__anext__())
    assert "event: task_complete\n" in term_frame
    with pytest.raises(StopAsyncIteration):
        await t_iter.__anext__()
    assert len(term_bus._subscribers) == 0

    # Cancellation mid-stream unsubscribes deterministically via Event synchronization.
    cancel_bus = TaskEventBus(t_cancel.id)
    bus_map[t_cancel.id] = cancel_bus
    waiting_on_queue = asyncio.Event()

    async def _signal_wait_for(coro: Any, timeout: float | None = None) -> Any:
        waiting_on_queue.set()
        return await real_wait_for(coro, timeout=timeout)

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "wait_for", _signal_wait_for)
        async with cov_env.sessions() as db:
            cancel_resp = await exports_and_streams.stream_agent_events(
                t_cancel.id, after_sequence=0, db=db, current_user=cov_env.owner
            )

        async def _consume() -> None:
            async for _chunk in cancel_resp.body_iterator:
                pass

        consumer = asyncio.create_task(_consume())
        await real_wait_for(waiting_on_queue.wait(), timeout=2.0)
        assert len(cancel_bus._subscribers) == 1
        consumer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await consumer
    assert len(cancel_bus._subscribers) == 0


async def test_exports_sarif_all_reports_and_bundle_patch_helpers(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_dir, valid_diff, shifted_diff = _make_sample_workspace(cov_env.tmp_path / "exp_ws")
    extra_diff = (
        "--- a/extra.py\n"
        "+++ b/extra.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def extra():\n"
        "-    return 'old'\n"
        "+    return 'new'\n"
    )
    second_app_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -6,3 +6,3 @@\n"
        " \n"
        " def helper():\n"
        "-    return 1\n"
        "+    return 2\n"
    )
    unapplicable_diff = (
        "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-missing_symbol()\n+fixed_symbol()\n"
    )
    task = AgentTask(
        id="task exp;9",
        project_id=cov_env.project.id,
        created_by=cov_env.owner.id,
        status=AgentTaskStatus.COMPLETED,
        security_score=88.0,
        quality_score=80.0,
        analyzed_files=2,
        total_files=2,
        audit_plan={"audit_domain": "security"},
    )
    f_active = AgentFinding(
        id="ex-active",
        task_id=task.id,
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        title="SQLi in get_user",
        description="Unsanitized interpolation",
        file_path="app.py",
        line_start=4,
        code_snippet='query = f"SELECT * FROM users WHERE id = {user_id}"',
        fix_code=shifted_diff,
        finding_metadata={"patch_status": "patch_verified"},
    )
    f_extra = AgentFinding(
        id="ex-extra",
        task_id=task.id,
        vulnerability_type="xss",
        severity="medium",
        title="Extra patch",
        file_path="extra.py",
        fix_code=extra_diff,
        finding_metadata={"patch_status": "patch_failed"},
    )
    f_no_status = AgentFinding(
        id="ex-nostatus",
        task_id=task.id,
        vulnerability_type="other",
        severity="low",
        title="Second non-conflicting patch on app.py",
        file_path="app.py",
        fix_code=second_app_diff,
    )
    f_conflict = AgentFinding(
        id="ex-conflict",
        task_id=task.id,
        vulnerability_type="sql_injection",
        severity="medium",
        title="Conflicting patch",
        file_path="app.py",
        fix_code=valid_diff,
    )
    f_sup = AgentFinding(
        id="ex-sup",
        task_id=task.id,
        vulnerability_type="xss",
        severity="low",
        title="Suppressed",
        file_path="app.py",
        code_snippet="import sqlite3",
        status=FindingStatus.FALSE_POSITIVE,
    )
    f_rej = AgentFinding(
        id="ex-rej",
        task_id=task.id,
        vulnerability_type="other",
        severity="low",
        title="Critic FP",
        file_path="app.py",
        critic_verdict=CriticVerdict.REJECTED_FP,
    )
    async with cov_env.sessions() as db:
        db.add_all([task, f_active, f_extra, f_no_status, f_conflict, f_sup, f_rej])
        await db.commit()

    upsert_suppression(
        cov_env.project.id,
        fingerprint=compute_finding_fingerprint(f_sup),
        status="false_positive",
        reason="Acceptable helper",
        created_by=cov_env.owner.id,
    )

    cleaned: list[str] = []
    monkeypatch.setattr(agent_tasks, "cleanup_workspace", lambda wid: cleaned.append(wid))

    async def _fake_ws_root(*_a: Any, **_kw: Any) -> str:
        return str(ws_dir)

    monkeypatch.setattr(agent_tasks, "_get_project_root", _fake_ws_root)

    async with cov_env.sessions() as db:
        # SARIF export
        sarif_resp = await exports_and_streams.export_agent_task_sarif(
            task.id, db=db, current_user=cov_env.viewer
        )
        assert sarif_resp.media_type == "application/sarif+json"
        assert sarif_resp.headers["Content-Disposition"].startswith("attachment; filename*=UTF-8''")
        sarif_doc = json.loads(bytes(sarif_resp.body).decode("utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"][0]["results"]) == 5

        # JSON report
        rep_json = await exports_and_streams.generate_audit_report(
            task.id, format="json", locale="en", db=db, current_user=cov_env.viewer
        )
        assert rep_json["report_metadata"]["project_name"] == cov_env.project.name

        # Markdown report
        rep_md = await exports_and_streams.generate_audit_report(
            task.id, format="markdown", locale="en", db=db, current_user=cov_env.viewer
        )
        assert "SQLi in get_user" in bytes(rep_md.body).decode("utf-8")

        # HTML report
        rep_html = await exports_and_streams.generate_audit_report(
            task.id, format="html", locale="zh", db=db, current_user=cov_env.viewer
        )
        assert "Content-Security-Policy" in rep_html.headers
        assert rep_html.headers["X-Content-Type-Options"] == "nosniff"

        # Slides report
        rep_slides = await exports_and_streams.generate_audit_report(
            task.id, format="slides", locale="en", db=db, current_user=cov_env.viewer
        )
        assert "Content-Security-Policy" in rep_slides.headers

        # CSV report
        rep_csv = await exports_and_streams.generate_audit_report(
            task.id, format="csv", locale="en", db=db, current_user=cov_env.viewer
        )
        csv_rows = list(
            csv.reader(io.StringIO(bytes(rep_csv.body).decode("utf-8").lstrip("\ufeff")))
        )
        assert len(csv_rows) >= 5

        # PDF report (stub WeasyPrint renderer)
        monkeypatch.setattr(
            ReportGenerator,
            "_render_pdf",
            classmethod(lambda _cls, ctx, **_kw: b"%PDF-1.4\n" + ctx["title"].encode("utf-8")),
        )
        rep_pdf = await exports_and_streams.generate_audit_report(
            task.id, format="pdf", locale="en", db=db, current_user=cov_env.viewer
        )
        assert bytes(rep_pdf.body).startswith(b"%PDF-1.4\n")

        # Bundle with PDF enabled (tests verified + unverified(patch_failed) + unverified(not_run)
        # + second patch on already-copied app.py + skipped conflicting patch!)
        rep_bundle_pdf = await exports_and_streams.generate_audit_report(
            task.id, format="bundle", locale="en", db=db, current_user=cov_env.viewer
        )
        with zipfile.ZipFile(io.BytesIO(bytes(rep_bundle_pdf.body))) as zf:
            names = set(zf.namelist())
            assert any(n.endswith(".pdf") for n in names)
            patch_member = next(n for n in names if n.endswith("07_fixes.patch"))
            patch_content = zf.read(patch_member).decode("utf-8")
            assert "# Verified patches: 1 | Unverified patches: 2" in patch_content
            assert "unverified (patch_failed)" in patch_content
            assert "unverified (not_run)" in patch_content
            assert exports_and_streams._passes_strict_git_apply_check(ws_dir, patch_content)

        # Bundle when WeasyPrint raises OSError -> gracefully omits PDF
        monkeypatch.setattr(
            ReportGenerator,
            "_render_pdf",
            classmethod(lambda _cls, *_a, **_kw: (_ for _ in ()).throw(OSError("no libgobject"))),
        )
        rep_bundle_nopdf = await exports_and_streams.generate_audit_report(
            task.id, format="bundle", locale="en", db=db, current_user=cov_env.viewer
        )
        with zipfile.ZipFile(io.BytesIO(bytes(rep_bundle_nopdf.body))) as zf:
            assert not any(n.endswith(".pdf") for n in zf.namelist())

    # Direct edge cases for _run_git_apply, _reanchor_patch_to_workspace, _build_bundle_patch_text
    with monkeypatch.context() as mp:
        mp.setattr(shutil, "which", lambda _name: None)
        assert exports_and_streams._run_git_apply(ws_dir, valid_diff, check_only=True) is False

    with monkeypatch.context() as mp:
        mp.setattr(
            subprocess,
            "run",
            lambda *_a, **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(["git"], 10)),
        )
        assert exports_and_streams._run_git_apply(ws_dir, valid_diff, check_only=True) is False

    real_unlink = os.unlink
    leaked_paths: list[str] = []

    def _fail_unlink(path: Any) -> None:
        leaked_paths.append(str(path))
        raise OSError("busy")

    with monkeypatch.context() as mp:
        mp.setattr(os, "unlink", _fail_unlink)
        assert (
            exports_and_streams._run_git_apply(ws_dir, valid_diff.rstrip("\n"), check_only=True)
            is True
        )
    for leaked in leaked_paths:
        if os.path.exists(leaked):
            real_unlink(leaked)

    assert (
        exports_and_streams._passes_strict_git_apply_check(cov_env.tmp_path / "nope", valid_diff)
        is False
    )
    assert exports_and_streams._reanchor_patch_to_workspace(ws_dir, "no-file-headers") is None
    assert (
        exports_and_streams._reanchor_patch_to_workspace(cov_env.tmp_path / "nope", shifted_diff)
        is None
    )
    assert exports_and_streams._reanchor_patch_to_workspace(ws_dir, unapplicable_diff) is None
    assert (
        exports_and_streams._reanchor_patch_to_workspace(
            ws_dir, "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"
        )
        is None
    )
    assert (
        exports_and_streams._reanchor_patch_to_workspace(
            ws_dir, "--- a/missing.py\n+++ b/missing.py\n@@ -1 +1 @@\n-a\n+b\n"
        )
        is None
    )
    with monkeypatch.context() as mp:
        mp.setattr(patch_auto_verifier, "_build_exact_workspace_diff", lambda *_a, **_kw: None)
        assert exports_and_streams._reanchor_patch_to_workspace(ws_dir, shifted_diff) is None

    # _build_bundle_patch_text: empty, invalid, unapplicable, bad cumulative apply, traversal stage fail
    assert exports_and_streams._build_bundle_patch_text([{"id": "1", "fix_code": ""}]) == ""
    assert exports_and_streams._build_bundle_patch_text([{"id": "1", "fix_code": "bad"}]) == ""
    assert (
        exports_and_streams._build_bundle_patch_text(
            [{"id": "f-bad", "fix_code": unapplicable_diff}], workspace_root=ws_dir
        )
        == ""
    )

    # Symlink escape under workspace triggers _safe_resolve_under_root ValueError in both
    # _reanchor_patch_to_workspace and _build_bundle_patch_text.
    outside_target = cov_env.tmp_path / "outside_secret.py"
    outside_target.write_text("SECRET = 1\n", encoding="utf-8")
    symlink_file = ws_dir / "escape_link.py"
    symlink_file.symlink_to(outside_target)
    symlink_diff = (
        "--- a/escape_link.py\n+++ b/escape_link.py\n@@ -9,1 +9,1 @@\n-SECRET = 1\n+SECRET = 2\n"
    )
    assert exports_and_streams._reanchor_patch_to_workspace(ws_dir, symlink_diff) is None
    with monkeypatch.context() as mp:
        mp.setattr(agent_tasks, "_reanchor_patch_to_workspace", lambda _root, _patch: symlink_diff)
        assert (
            exports_and_streams._build_bundle_patch_text(
                [{"id": "f-sym", "fix_code": valid_diff}], workspace_root=ws_dir
            )
            == ""
        )

    real_run_git_apply = exports_and_streams._run_git_apply

    def _fail_apply_not_check(cwd: Path, patch_text: str, *, check_only: bool = False) -> bool:
        if not check_only:
            return False
        return real_run_git_apply(cwd, patch_text, check_only=True)

    with monkeypatch.context() as mp:
        mp.setattr(exports_and_streams, "_run_git_apply", _fail_apply_not_check)
        assert (
            exports_and_streams._build_bundle_patch_text(
                [{"id": "f-apply-fail", "fix_code": valid_diff}], workspace_root=ws_dir
            )
            == ""
        )

    plain = exports_and_streams._build_bundle_patch_text([{"id": "f1", "fix_code": valid_diff}])
    assert "--- a/app.py" in plain and "# Verified patches:" not in plain

    # _build_bundle_workspace_artifacts & _try_build_bundle_sbom branches
    no_src = Project(
        id="p-nosrc",
        name="NoSrc",
        source_type="repository",
        repository_url="",
        owner_id=cov_env.owner.id,
    )
    sbom_none, fallback_patch = await exports_and_streams._build_bundle_workspace_artifacts(
        no_src, task, cov_env.owner, [{"id": "f1", "fix_code": valid_diff}], None
    )
    assert sbom_none is None and "--- a/app.py" in fallback_patch
    assert await exports_and_streams._try_build_bundle_sbom(no_src, task, cov_env.owner) is None

    repo_proj = Project(
        id="p-repo-sbom",
        name="RepoSBOM",
        source_type="repository",
        repository_url="https://github.com/org/demo.git",
        owner_id=cov_env.owner.id,
    )

    async def _stage_ok(*_a: Any, **_kw: Any) -> Path:
        return ws_dir

    monkeypatch.setattr(agent_tasks, "_stage_task_workspace", _stage_ok)
    r_sbom, r_patch = await exports_and_streams._build_bundle_workspace_artifacts(
        repo_proj, task, cov_env.owner, [{"id": "f1", "fix_code": valid_diff}], None
    )
    assert r_sbom is not None and r_sbom["bomFormat"] == "CycloneDX"
    assert "--- a/app.py" in r_patch
    assert (
        await exports_and_streams._try_build_bundle_sbom(repo_proj, task, cov_env.owner) is not None
    )

    from app.services import sbom_service

    with monkeypatch.context() as mp:
        mp.setattr(
            sbom_service,
            "generate_cyclonedx_sbom",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("sbom boom")),
        )
        sb_err, p_ok = await exports_and_streams._build_bundle_workspace_artifacts(
            cov_env.project, task, cov_env.owner, [{"id": "f1", "fix_code": valid_diff}], None
        )
        assert sb_err is None and "--- a/app.py" in p_ok
        assert (
            await exports_and_streams._try_build_bundle_sbom(cov_env.project, task, cov_env.owner)
            is None
        )

    async def _fail_ws(*_a: Any, **_kw: Any) -> str:
        raise RuntimeError("zip gone")

    monkeypatch.setattr(agent_tasks, "_get_project_root", _fail_ws)
    sb_ws_err, p_ws_err = await exports_and_streams._build_bundle_workspace_artifacts(
        cov_env.project, task, cov_env.owner, [{"id": "f1", "fix_code": valid_diff}], None
    )
    assert sb_ws_err is None and "--- a/app.py" in p_ws_err


async def test_fastapi_router_wiring_smoke(
    cov_env: _CovEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify real FastAPI HTTP routing, auth dependency wiring, and response serialization."""

    async def _noop_execute(*_a: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(agent_tasks, "_execute_agent_task", _noop_execute)

    async with cov_env.client(cov_env.owner.id) as client:
        r_create = await client.post(
            "/api/v1/agent-tasks/",
            json={"project_id": cov_env.project.id, "name": "HTTP Smoke Task"},
        )
        assert r_create.status_code == 200
        tid = r_create.json()["id"]

        r_get = await client.get(f"/api/v1/agent-tasks/{tid}")
        assert r_get.status_code == 200
        assert r_get.json()["name"] == "HTTP Smoke Task"

        r_findings = await client.get(f"/api/v1/agent-tasks/{tid}/findings")
        assert r_findings.status_code == 200
        assert r_findings.json() == []

        r_summary = await client.get(f"/api/v1/agent-tasks/{tid}/summary")
        assert r_summary.status_code == 200
        assert r_summary.json()["task_id"] == tid

    # Unauthenticated request rejected with 401/403
    async with cov_env.client() as anon:
        r_unauth = await anon.get("/api/v1/agent-tasks/")
        assert r_unauth.status_code in {401, 403}
