"""Tests for v11 Wave 11A: role model routing, ProjectSecurityMemory, skipped_scope guards, and expand-slices."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks
from app.api.v1.endpoints import config as config_api
from app.core.encryption import encrypt_sensitive_data, encryption_service
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentCheckpoint,
    AgentTask,
    AgentTaskStatus,
)
from app.models.agent_task import AuditSlice as AuditSliceRow
from app.models.audit_log import SecurityAuditLog
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_engine import persistence, semantic_cache
from app.services.audit_engine.blackboard.models import AuditSlice
from app.services.audit_engine.pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditUsage,
    build_role_llm_overrides,
)
from app.services.audit_engine.project_security_memory import (
    ProjectSecurityMemory,
    _default_db_path,
)
from app.services.audit_engine.runtime.gateway import ModelRole
from app.services.llm import LLMService


async def _build_test_app(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="owner@example.com",
        hashed_password="x",
        full_name="Owner",
        role="admin",
        is_active=True,
    )
    outsider = User(
        id=str(uuid4()),
        email="outsider@example.com",
        hashed_password="x",
        full_name="Outsider",
        role="member",
        is_active=True,
    )
    project = Project(
        id=str(uuid4()),
        name="ShadowLens v11 Demo",
        description="Test repository",
        source_type="zip",
        owner_id=owner.id,
        is_active=True,
    )
    async with session_factory() as db:
        db.add_all([owner, outsider, project])
        await db.commit()

    current_user_holder = {"user": owner}

    app = FastAPI()
    app.include_router(config_api.router, prefix="/api/v1/config")
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def override_db():
        async with session_factory() as db:
            yield db

    async def override_user():
        return current_user_holder["user"]

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = override_user

    scheduled: list[tuple[str, bool, str | None]] = []

    async def fake_execute(
        task_id: str, *, resume: bool = False, checkpoint_id: str | None = None
    ) -> None:
        scheduled.append((task_id, resume, checkpoint_id))

    monkeypatch.setattr(agent_tasks, "_execute_agent_task", fake_execute)
    monkeypatch.setattr(agent_tasks, "async_session_factory", session_factory)

    return {
        "engine": engine,
        "session_factory": session_factory,
        "app": app,
        "owner": owner,
        "outsider": outsider,
        "project": project,
        "set_user": lambda u: current_user_holder.__setitem__("user", u),
        "scheduled": scheduled,
    }


def _make_slice(slice_id: str, status: str, priority: str = "P0") -> AuditSlice:
    return AuditSlice(
        slice_id=slice_id,
        slice_type="entrypoint_module",
        title=f"Slice {slice_id}",
        priority=priority,
        target_files=[f"src/{slice_id}.py"],
        entry_points=[f"src/{slice_id}.py:1"],
        status=status,
    )


def _make_snapshot(
    task_id: str,
    *,
    status: str,
    slices: list[AuditSlice],
    nodes: list[AgentTreeNodeRecord] | None = None,
    repo_stats: dict | None = None,
) -> AuditPipelineResult:
    return AuditPipelineResult(
        task_id=task_id,
        phase="reporting" if status == "completed" else "hunting",
        status=status,  # type: ignore[arg-type]
        repo_stats=repo_stats if repo_stats is not None else {},
        blackboard_notes={},
        slices=slices,
        signals=[],
        findings=[],
        agent_nodes=nodes or [],
        coverage=AuditCoverage(
            slices_total=len(slices),
            slices_completed=sum(1 for s in slices if s.status == "completed"),
            slices_skipped_budget=sum(1 for s in slices if s.status == "skipped_budget"),
        ),
        usage=AuditUsage(cost_usd=0.0),
        warnings=[],
    )


# ---------------------------------------------------------------------------
# 1. ProjectSecurityMemory
# ---------------------------------------------------------------------------


def test_project_security_memory_default_path_beside_semantic_cache(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("SHADOWLENS_PROJECT_MEMORY_DIR", raising=False)
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path))
    mem_path = _default_db_path()
    sem_path = semantic_cache._default_db_path()
    assert mem_path.parent == sem_path.parent
    assert mem_path.name == "project_security_memory.sqlite"


def test_project_security_memory_hit_miss_stats_and_purge(tmp_path: Path):
    db_file = tmp_path / "project_security_memory.sqlite"
    memory = ProjectSecurityMemory(db_file)

    # Reading stats on a non-existent DB must not create the file.
    initial_stats = memory.get_project_memory_stats("proj-a")
    assert initial_stats["entries"] == 0
    assert initial_stats["projects"] == 0
    assert initial_stats["files"] == 0
    assert initial_stats["size_bytes"] == 0
    assert not db_file.exists()

    written_a = memory.record_verified_summaries(
        "proj-a",
        [
            {
                "file_sha256": "sha-auth-v1",
                "symbol_key": "src/auth.py::verify_token",
                "file_path": "src/auth.py",
                "signature": "def verify_token(tok: str) -> User",
                "function_summary": {
                    "tainted_params_to_sink": [],
                    "auth_checks": ["jwt.decode"],
                    "sanitizers": ["hmac.compare_digest"],
                },
                "defenses": [{"name": "JWTAuth", "category": "auth"}],
            },
            {
                "file_sha256": "sha-db-v1",
                "symbol_key": "src/db.py::run_query",
                "file_path": "./src/db.py",
                "signature": "def run_query(sql: str)",
                "function_summary_json": json.dumps({"sinks_reached": ["cursor.execute"]}),
                "defenses_json": json.dumps([{"name": "ORM", "category": "orm"}]),
            },
            # Missing required keys -> skipped cleanly
            {"file_path": "src/ignored.py"},
        ],
        core_version="v11.0",
    )
    assert written_a == 2

    written_b = memory.record_verified_summaries(
        "proj-b",
        [
            {
                "file_sha256": "sha-auth-v1",
                "symbol_key": "src/auth.py::verify_token",
                "file_path": "src/auth.py",
                "signature": "def verify_token(tok: str)",
                "function_summary": {"auth_checks": ["other_project_auth"]},
            }
        ],
    )
    assert written_b == 1

    # Hit on identical SHA for proj-a
    hits = memory.lookup_reusable_summaries(
        "proj-a",
        {"src/auth.py": "sha-auth-v1", "src/db.py": "sha-db-v1"},
    )
    assert set(hits) == {"src/auth.py::verify_token", "src/db.py::run_query"}
    auth_hit = hits["src/auth.py::verify_token"]
    assert auth_hit["file_path"] == "src/auth.py"
    assert auth_hit["signature"] == "def verify_token(tok: str) -> User"
    assert auth_hit["function_summary"]["auth_checks"] == ["jwt.decode"]
    assert auth_hit["defenses"] == [{"name": "JWTAuth", "category": "auth"}]
    assert auth_hit["core_version"] == "v11.0"
    assert json.loads(auth_hit["function_summary_json"])["auth_checks"] == ["jwt.decode"]

    # Miss when file SHA changes (src/auth.py modified -> sha-auth-v2)
    partial_hits = memory.lookup_reusable_summaries(
        "proj-a",
        {"src/auth.py": "sha-auth-v2", "src/db.py": "sha-db-v1"},
    )
    assert list(partial_hits) == ["src/db.py::run_query"]

    # Stats scoped by project and global
    stats_a = memory.get_project_memory_stats("proj-a")
    assert stats_a["entries"] == 2
    assert stats_a["projects"] == 1
    assert stats_a["files"] == 2
    assert stats_a["size_bytes"] > 0
    assert stats_a["latest_verified_at"] is not None

    stats_all = memory.get_project_memory_stats()
    assert stats_all["entries"] == 3
    assert stats_all["projects"] == 2

    # Purge single project leaves other project intact
    deleted_a = memory.purge_project_memory("proj-a")
    assert deleted_a == 2
    assert memory.lookup_reusable_summaries("proj-a", {"src/db.py": "sha-db-v1"}) == {}
    b_hits = memory.lookup_reusable_summaries("proj-b", {"src/auth.py": "sha-auth-v1"})
    assert list(b_hits) == ["src/auth.py::verify_token"]

    # Purge all remaining
    deleted_all = memory.purge_project_memory()
    assert deleted_all == 1
    assert memory.get_project_memory_stats()["entries"] == 0


# ---------------------------------------------------------------------------
# 2. config.py roleModels encryption/round-trip & v11 toggles
# ---------------------------------------------------------------------------


async def test_config_role_models_encryption_roundtrip_and_v11_flags(monkeypatch):
    env = await _build_test_app(monkeypatch)
    try:
        transport = httpx.ASGITransport(app=env["app"])
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Default response exposes v11 defaults
            defaults_resp = await client.get("/api/v1/config/me")
            assert defaults_resp.status_code == 200, defaults_resp.text
            def_llm = defaults_resp.json()["llmConfig"]
            assert def_llm["roleModels"] == {}
            assert def_llm["dualCriticHighSeverity"] is True
            assert def_llm["enableProjectSecurityMemory"] is True

            hunter_key = "sk-hunter-role-secret-111"
            secondary_key = "sk-critic-secondary-secret-999"

            put_resp = await client.put(
                "/api/v1/config/me",
                json={
                    "llmConfig": {
                        "llmProvider": "openai",
                        "llmModel": "gpt-4o-mini",
                        "roleModels": {
                            "hunter": {
                                "provider": "deepseek",
                                "model": "deepseek-chat",
                                "apiKey": hunter_key,
                            },
                            "critic_secondary": {
                                "provider": "claude",
                                "model": "claude-sonnet-4",
                                "baseUrl": "https://api.anthropic.com/v1",
                                "apiKey": secondary_key,
                            },
                            "copilot": {"model": "gpt-4o"},
                        },
                        "dualCriticHighSeverity": False,
                        "enableProjectSecurityMemory": False,
                    }
                },
            )
            assert put_resp.status_code == 200, put_resp.text
            put_llm = put_resp.json()["llmConfig"]
            assert put_llm["dualCriticHighSeverity"] is False
            assert put_llm["enableProjectSecurityMemory"] is False
            assert put_llm["roleModels"]["critic_secondary"]["model"] == "claude-sonnet-4"
            assert put_llm["roleModels"]["critic_secondary"]["apiKey"] == secondary_key

            # Raw DB row MUST store Fernet ciphertext, NEVER plaintext API keys
            async with env["session_factory"]() as db:
                row = (
                    await db.execute(
                        select(UserConfig).where(UserConfig.user_id == env["owner"].id)
                    )
                ).scalar_one()
                assert hunter_key not in row.llm_config
                assert secondary_key not in row.llm_config
                raw_saved = json.loads(row.llm_config)
                enc_hunter = raw_saved["roleModels"]["hunter"]["apiKey"]
                enc_secondary = raw_saved["roleModels"]["critic_secondary"]["apiKey"]
                assert encryption_service.is_encrypted(enc_hunter)
                assert encryption_service.is_encrypted(enc_secondary)

                # Audit log must never leak per-role API keys
                logs = (await db.execute(select(SecurityAuditLog))).scalars().all()
                serialized_logs = json.dumps([item.details for item in logs], ensure_ascii=False)
                assert hunter_key not in serialized_logs
                assert secondary_key not in serialized_logs

            # Partial PUT unrelated field preserves encrypted roleModels & booleans
            partial_resp = await client.put(
                "/api/v1/config/me",
                json={"llmConfig": {"maxRetries": 2}},
            )
            assert partial_resp.status_code == 200
            get_resp = await client.get("/api/v1/config/me")
            assert get_resp.status_code == 200
            fetched_llm = get_resp.json()["llmConfig"]
            assert fetched_llm["maxRetries"] == 2
            assert fetched_llm["dualCriticHighSeverity"] is False
            assert fetched_llm["enableProjectSecurityMemory"] is False
            assert fetched_llm["roleModels"]["hunter"]["apiKey"] == hunter_key
            assert fetched_llm["roleModels"]["critic_secondary"]["apiKey"] == secondary_key

            # Confirm still encrypted in DB after partial update
            async with env["session_factory"]() as db:
                row = (
                    await db.execute(
                        select(UserConfig).where(UserConfig.user_id == env["owner"].id)
                    )
                ).scalar_one()
                assert hunter_key not in row.llm_config
                assert secondary_key not in row.llm_config

            # Invalid role key and untrusted metadata endpoint are rejected
            bad_role = await client.put(
                "/api/v1/config/me",
                json={"llmConfig": {"roleModels": {"unknown_role": {"model": "gpt-4o"}}}},
            )
            assert bad_role.status_code == 422
            bad_url = await client.put(
                "/api/v1/config/me",
                json={
                    "llmConfig": {
                        "roleModels": {
                            "hunter": {
                                "model": "gpt-4o",
                                "baseUrl": "http://169.254.169.254/latest",
                            }
                        }
                    }
                },
            )
            assert bad_url.status_code == 422
    finally:
        await env["engine"].dispose()


# ---------------------------------------------------------------------------
# 3. persistence.py skipped_scope guards & role_overrides / secondary_critic_llm
# ---------------------------------------------------------------------------


def test_should_auto_resume_partial_ignores_skipped_scope():
    cancel = asyncio.Event()

    # Only completed + skipped_scope slices -> MUST NOT trigger auto-resume
    res_scope_only = _make_snapshot(
        "t-scope",
        status="partial",
        slices=[
            _make_slice("s-p0", "completed", "P0"),
            _make_slice("s-p2-dto", "skipped_scope", "P2"),
            _make_slice("s-p2-vo", "skipped_scope", "P2"),
        ],
    )
    should, count, sig = persistence._should_auto_resume_partial(
        res_scope_only,
        cancel_event=cancel,
        auto_resume_enabled=True,
        auto_resume_rounds=0,
        max_rounds=3,
    )
    assert (should, count, sig) == (False, 0, ())

    # Failed slice alongside skipped_scope -> resumes ONLY the failed slice, never skipped_scope
    res_mixed = _make_snapshot(
        "t-mixed",
        status="partial",
        slices=[
            _make_slice("s-p0", "completed", "P0"),
            _make_slice("s-p1-err", "failed", "P1"),
            _make_slice("s-p2-dto", "skipped_scope", "P2"),
        ],
        nodes=[
            AgentTreeNodeRecord(
                agent_id="hunter-1",
                role="hunter",
                name="H1",
                status="failed",
                slice_id="s-p1-err",
                result_summary="等待模型输出超时",
            )
        ],
    )
    should2, count2, sig2 = persistence._should_auto_resume_partial(
        res_mixed,
        cancel_event=cancel,
        auto_resume_enabled=True,
        auto_resume_rounds=0,
        max_rounds=3,
    )
    assert should2 is True
    assert count2 == 1
    assert sig2 == ("slice:s-p1-err",)


async def test_sync_pipeline_state_and_response_keep_completed_with_skipped_scope(monkeypatch):
    env = await _build_test_app(monkeypatch)
    try:
        task_id = str(uuid4())
        async with env["session_factory"]() as db:
            db.add(
                AgentTask(
                    id=task_id,
                    project_id=env["project"].id,
                    created_by=env["owner"].id,
                    engine_version="v2",
                    audit_profile="standard",
                    status=AgentTaskStatus.RUNNING,
                )
            )
            await db.commit()

        snap = _make_snapshot(
            task_id,
            status="completed",
            slices=[
                _make_slice("s-p0", "completed", "P0"),
                _make_slice("s-p1", "completed", "P1"),
                _make_slice("s-p2-a", "skipped_scope", "P2"),
                _make_slice("s-p2-b", "skipped_scope", "P2"),
            ],
            repo_stats={"total_files": 20, "languages": {"java": 20}},
        )
        await persistence.sync_pipeline_state(env["session_factory"], task_id, snap)

        async with env["session_factory"]() as db:
            row = await db.get(AgentTask, task_id)
            assert row.status == AgentTaskStatus.COMPLETED
            assert row.slices_total == 4
            assert row.slices_completed == 2
            assert row.repo_stats["slices_skipped_scope"] == 2
            resp = agent_tasks.AgentTaskResponse.model_validate(row)
            assert resp.status == AgentTaskStatus.COMPLETED
            assert resp.progress_percentage == 100.0

        # Genuinely incomplete active slices MUST still normalize completed -> partial
        incomplete_resp = agent_tasks.AgentTaskResponse(
            id="incomplete-1",
            project_id=env["project"].id,
            status=AgentTaskStatus.COMPLETED,
            engine_version="v2",
            slices_total=4,
            slices_completed=1,
            repo_stats={"slices_skipped_scope": 2},
            progress_percentage=100.0,
            created_at=datetime.now(UTC),
        )
        assert incomplete_resp.status == AgentTaskStatus.PARTIAL
        assert incomplete_resp.progress_percentage == 50.0
    finally:
        await env["engine"].dispose()


def test_build_role_llm_overrides_only_when_configured():
    base_llm = LLMService(
        user_config={
            "llmConfig": {
                "llmProvider": "openai",
                "llmModel": "gpt-4o-mini",
                "llmApiKey": "sk-primary-key",
                "llmBaseUrl": "https://api.openai.com/v1",
            }
        }
    )

    # Empty or apiKey-only overrides -> single-model default untouched
    overrides_empty, sec_empty = build_role_llm_overrides(base_llm, role_models={})
    assert overrides_empty == {}
    assert sec_empty is None

    overrides_key_only, sec_key_only = build_role_llm_overrides(
        base_llm,
        role_models={
            "hunter": {"apiKey": "sk-unused-without-model"},
            "critic_secondary": {"apiKey": "sk-unused-sec"},
        },
    )
    assert overrides_key_only == {}
    assert sec_key_only is None

    # Configured overrides build per-role LLMServices and switch provider cleanly
    overrides, secondary = build_role_llm_overrides(
        base_llm,
        role_models={
            "hunter": {"model": "gpt-4.1-mini"},
            "critic_secondary": {
                "provider": "claude",
                "model": "claude-sonnet-4",
                "apiKey": "sk-claude-sec",
            },
        },
    )
    assert set(overrides) == {ModelRole.HUNTER}
    assert overrides[ModelRole.HUNTER].config.provider.value == "openai"
    assert overrides[ModelRole.HUNTER].config.model == "gpt-4.1-mini"
    assert overrides[ModelRole.HUNTER].config.api_key == "sk-primary-key"
    assert overrides[ModelRole.HUNTER]._masking_scope is base_llm._masking_scope

    assert secondary is not None
    assert secondary.config.provider.value == "claude"
    assert secondary.config.model == "claude-sonnet-4"
    assert secondary.config.api_key == "sk-claude-sec"
    assert secondary.config.base_url != "https://api.openai.com/v1"
    assert secondary._masking_scope is base_llm._masking_scope


async def test_worker_merges_role_models_and_preserves_v11_audit_plan(tmp_path: Path, monkeypatch):
    env = await _build_test_app(monkeypatch)
    try:
        user_hunter_key = "sk-user-hunter-secret"
        task_sec_key = "sk-task-secondary-secret"
        async with env["session_factory"]() as db:
            db.add(
                UserConfig(
                    user_id=env["owner"].id,
                    llm_config=json.dumps(
                        {
                            "llmProvider": "openai",
                            "llmModel": "gpt-4o-mini",
                            "llmApiKey": encrypt_sensitive_data("sk-primary"),
                            "dualCriticHighSeverity": True,
                            "enableProjectSecurityMemory": True,
                            "roleModels": {
                                "hunter": {
                                    "provider": "deepseek",
                                    "model": "deepseek-chat",
                                    "apiKey": encrypt_sensitive_data(user_hunter_key),
                                },
                                "critic": {"model": "gpt-4o"},
                            },
                        }
                    ),
                    other_config="{}",
                )
            )
            task_id = str(uuid4())
            db.add(
                AgentTask(
                    id=task_id,
                    project_id=env["project"].id,
                    created_by=env["owner"].id,
                    engine_version="v2",
                    status=AgentTaskStatus.PENDING,
                    audit_plan={
                        "auto_resume": False,
                        "dual_critic_high_severity": False,
                        "force_full_reaudit": True,
                        "role_models": {
                            "critic_secondary": {
                                "provider": "claude",
                                "model": "claude-sonnet-4",
                                "apiKey": encrypt_sensitive_data(task_sec_key),
                            }
                        },
                    },
                )
            )
            await db.commit()

        seen_cfgs: list[AuditPipelineConfig] = []

        class _CaptureProvider:
            async def run(self, cfg, llm, *, event_bus, cancel_event, on_state_sync, on_checkpoint):
                seen_cfgs.append(cfg)
                return _make_snapshot(
                    cfg.task_id,
                    status="completed",
                    slices=[_make_slice("s1", "completed")],
                )

        monkeypatch.setattr(
            persistence, "get_audit_engine_provider", lambda **_kw: _CaptureProvider()
        )
        monkeypatch.setattr(persistence, "persist_checkpoint", AsyncMock())
        monkeypatch.setattr(persistence, "persist_runtime_event", AsyncMock())
        monkeypatch.setattr(persistence, "resolve_git_commit_sha", lambda _root: None)

        await persistence.run_v2_task_worker(
            task_id, env["session_factory"], workspace_loader=AsyncMock(return_value=tmp_path)
        )

        assert len(seen_cfgs) == 1
        cfg = seen_cfgs[0]
        assert cfg.project_id == env["project"].id
        assert cfg.dual_critic_high_severity is False
        assert cfg.enable_project_security_memory is True
        assert cfg.force_full_reaudit is True
        assert cfg.role_overrides is not None
        assert set(cfg.role_overrides) == {ModelRole.HUNTER, ModelRole.CRITIC}
        assert cfg.role_overrides[ModelRole.HUNTER].config.model == "deepseek-chat"
        assert cfg.role_overrides[ModelRole.HUNTER].config.api_key == user_hunter_key
        assert cfg.secondary_critic_llm is not None
        assert cfg.secondary_critic_llm.config.model == "claude-sonnet-4"
        assert cfg.secondary_critic_llm.config.api_key == task_sec_key
        # Sanitized config.role_models must not carry plaintext API keys
        assert cfg.role_models is not None
        assert "apiKey" not in cfg.role_models.get("hunter", {})
        assert "apiKey" not in cfg.role_models.get("critic_secondary", {})

        # Persisted audit_plan retains encrypted role_models and v11 flags across resume
        async with env["session_factory"]() as db:
            row = await db.get(AgentTask, task_id)
            plan = row.audit_plan or {}
            assert plan["dual_critic_high_severity"] is False
            assert plan["enable_project_security_memory"] is True
            assert plan["force_full_reaudit"] is True
            raw_plan_json = json.dumps(plan)
            assert user_hunter_key not in raw_plan_json
            assert task_sec_key not in raw_plan_json
            assert encryption_service.is_encrypted(plan["role_models"]["hunter"]["apiKey"])
            assert encryption_service.is_encrypted(
                plan["role_models"]["critic_secondary"]["apiKey"]
            )
    finally:
        await env["engine"].dispose()


# ---------------------------------------------------------------------------
# 4. POST /agent-tasks/ v11 fields & POST /agent-tasks/{task_id}/expand-slices
# ---------------------------------------------------------------------------


async def test_create_task_encrypts_role_models_and_exposes_v11_flags(monkeypatch):
    env = await _build_test_app(monkeypatch)
    try:
        transport = httpx.ASGITransport(app=env["app"])
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            secret = "sk-per-task-critic-secret"
            resp = await client.post(
                "/api/v1/agent-tasks/",
                json={
                    "project_id": env["project"].id,
                    "name": "v11 Routing Task",
                    "dual_critic_high_severity": False,
                    "force_full_reaudit": True,
                    "role_models": {
                        "critic_secondary": {
                            "provider": "openai",
                            "model": "gpt-4o",
                            "apiKey": secret,
                        }
                    },
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["dual_critic_high_severity"] is False
            assert data["force_full_reaudit"] is True
            assert data["role_models"]["critic_secondary"]["model"] == "gpt-4o"
            assert "apiKey" not in data["role_models"]["critic_secondary"]
            assert secret not in resp.text

            async with env["session_factory"]() as db:
                row = await db.get(AgentTask, data["id"])
                stored_plan = row.audit_plan or {}
                assert secret not in json.dumps(stored_plan)
                assert encryption_service.is_encrypted(
                    stored_plan["role_models"]["critic_secondary"]["apiKey"]
                )
    finally:
        await env["engine"].dispose()


async def test_expand_slices_promotes_skipped_scope_rejects_traversal_and_enforces_rbac(
    monkeypatch,
):
    env = await _build_test_app(monkeypatch)
    try:
        task_id = str(uuid4())
        slice_p0_id = str(uuid4())
        slice_scope_1_id = str(uuid4())
        slice_scope_2_id = str(uuid4())
        slice_budget_id = str(uuid4())

        async with env["session_factory"]() as db:
            db.add(
                AgentTask(
                    id=task_id,
                    project_id=env["project"].id,
                    created_by=env["owner"].id,
                    engine_version="v2",
                    audit_profile="standard",
                    status=AgentTaskStatus.COMPLETED,
                    slices_total=4,
                    slices_completed=1,
                    repo_stats={"slices_skipped_scope": 2},
                    audit_plan={"auto_resume": True},
                )
            )
            db.add_all(
                [
                    AuditSliceRow(
                        id=slice_p0_id,
                        task_id=task_id,
                        slice_key="s-p0",
                        slice_type="entrypoint_module",
                        title="Core Controller",
                        priority="P0",
                        target_files=["src/core.py"],
                        entry_points=["src/core.py:1"],
                        signal_ids=[],
                        status="completed",
                    ),
                    AuditSliceRow(
                        id=slice_scope_1_id,
                        task_id=task_id,
                        slice_key="s-p2-1",
                        slice_type="entrypoint_module",
                        title="P2 Admin Utils",
                        priority="P2",
                        target_files=["src/admin_utils.py"],
                        entry_points=[],
                        signal_ids=[],
                        status="skipped_scope",
                    ),
                    AuditSliceRow(
                        id=slice_scope_2_id,
                        task_id=task_id,
                        slice_key="s-p2-2",
                        slice_type="entrypoint_module",
                        title="P2 DTOs",
                        priority="P2",
                        target_files=["src/dto.py"],
                        entry_points=[],
                        signal_ids=[],
                        status="skipped_scope",
                    ),
                    AuditSliceRow(
                        id=slice_budget_id,
                        task_id=task_id,
                        slice_key="s-budget-1",
                        slice_type="sink_family",
                        title="Budget Deferred",
                        priority="P1",
                        target_files=["src/report.py"],
                        entry_points=[],
                        signal_ids=[],
                        status="skipped_budget",
                    ),
                ]
            )
            db.add(
                AgentCheckpoint(
                    id=str(uuid4()),
                    task_id=task_id,
                    agent_id="orchestrator",
                    agent_name="Audit orchestrator",
                    agent_type="orchestrator",
                    status="completed",
                    checkpoint_type="final",
                    checkpoint_name="completed",
                    state_data=json.dumps(
                        {
                            "version": 2,
                            "phase": "reporting",
                            "status": "completed",
                            "architect_completed": True,
                            "baseline_completed": True,
                            "blackboard": {
                                "task_id": task_id,
                                "slices": {
                                    "s-p0": _make_slice("s-p0", "completed", "P0").model_dump(),
                                    "s-p2-1": _make_slice(
                                        "s-p2-1", "skipped_scope", "P2"
                                    ).model_dump(),
                                    "s-p2-2": _make_slice(
                                        "s-p2-2", "skipped_scope", "P2"
                                    ).model_dump(),
                                    "s-budget-1": _make_slice(
                                        "s-budget-1", "skipped_budget", "P1"
                                    ).model_dump(),
                                },
                                "signals": {},
                                "findings": {},
                            },
                            "nodes": {},
                            "slice_checkpoints": {},
                        }
                    ),
                )
            )
            await db.commit()

        transport = httpx.ASGITransport(app=env["app"])
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # RBAC: outsider without SCAN permission gets 403
            env["set_user"](env["outsider"])
            forbidden = await client.post(
                f"/api/v1/agent-tasks/{task_id}/expand-slices",
                json={"slice_ids": [slice_scope_1_id]},
            )
            assert forbidden.status_code == 403
            env["set_user"](env["owner"])

            # Path traversal and absolute paths rejected with 400
            for bad_path in (
                "../secrets.env",
                "src/../../etc/passwd",
                "/etc/passwd",
                "\\etc\\passwd",
                "C:\\Windows\\win.ini",
                "src/..\\outside.py",
                ".",
                "..",
            ):
                bad_resp = await client.post(
                    f"/api/v1/agent-tasks/{task_id}/expand-slices",
                    json={"file_paths": [bad_path]},
                )
                assert bad_resp.status_code == 400, (
                    f"Expected 400 for {bad_path!r}, got {bad_resp.status_code}"
                )

            # Promote 1 skipped_scope (by id) + 1 skipped_budget (by slice_key) + 1 focused file_path
            ok_resp = await client.post(
                f"/api/v1/agent-tasks/{task_id}/expand-slices",
                json={
                    "slice_ids": [slice_scope_1_id, "s-budget-1"],
                    "file_paths": ["./src/admin/export.py"],
                },
            )
            assert ok_resp.status_code == 200, ok_resp.text
            payload = ok_resp.json()
            assert payload["task_id"] == task_id
            assert payload["status"] == AgentTaskStatus.RUNNING
            assert len(payload["expanded_slice_ids"]) == 3
            assert slice_scope_1_id in payload["expanded_slice_ids"]
            assert "s-budget-1" in payload["expanded_slice_ids"]

            # Background checkpoint resume scheduled
            assert env["scheduled"] == [(task_id, True, None)]

            # Second call while running returns 409
            conflict = await client.post(
                f"/api/v1/agent-tasks/{task_id}/expand-slices",
                json={"slice_ids": [slice_scope_2_id]},
            )
            assert conflict.status_code == 409

        # Verify DB slice statuses and task.audit_plan
        async with env["session_factory"]() as db:
            task_row = await db.get(AgentTask, task_id)
            assert task_row.status == AgentTaskStatus.RUNNING
            assert task_row.audit_plan["expand_requested"] is True
            assert task_row.audit_plan["resume_requested"] is True
            assert task_row.slices_total == 5
            assert task_row.repo_stats["slices_skipped_scope"] == 1

            rows = {
                r.slice_key: r
                for r in (
                    await db.scalars(select(AuditSliceRow).where(AuditSliceRow.task_id == task_id))
                ).all()
            }
            assert rows["s-p0"].status == "completed"
            assert rows["s-p2-1"].status == "pending"
            assert rows["s-p2-2"].status == "skipped_scope"
            assert rows["s-budget-1"].status == "pending"
            expand_rows = [r for k, r in rows.items() if k.startswith("expand-")]
            assert len(expand_rows) == 1
            assert expand_rows[0].slice_type == "variant_expansion"
            assert expand_rows[0].target_files == ["src/admin/export.py"]
            assert expand_rows[0].status == "pending"

        # Verify load_resume_state reconciles promoted/new slices to pending while keeping untouched skipped_scope
        resume_state = await persistence.load_resume_state(env["session_factory"], task_id)
        assert resume_state is not None
        board_slices = resume_state["blackboard"]["slices"]
        assert board_slices["s-p0"]["status"] == "completed"
        assert board_slices["s-p2-1"]["status"] == "pending"
        assert board_slices["s-p2-2"]["status"] == "skipped_scope"
        assert board_slices["s-budget-1"]["status"] == "pending"
        new_keys = [k for k in board_slices if k.startswith("expand-")]
        assert len(new_keys) == 1
        assert board_slices[new_keys[0]]["status"] == "pending"
        assert board_slices[new_keys[0]]["target_files"] == ["src/admin/export.py"]
    finally:
        await env["engine"].dispose()


async def test_memory_refreshes_board_when_callee_summary_hash_changes(tmp_path: Path):
    from types import SimpleNamespace

    from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
    from app.services.audit_engine.blackboard import AuditBlackboard
    from app.services.audit_engine.call_chain_engine import CompositionalSummaryRecord

    stale_hydrated = CompositionalSummaryRecord(
        symbol_key="app/routes.py:handler",
        file_path="app/routes.py",
        line_start=1,
        line_end=10,
        signature="def handler()",
        content_sha256="caller-sha-same",
        callee_summary_sha256="callee-sha-old",
        auth_checks=["require_admin"],
        tier="memory",
    )
    fresh_stale_callee = CompositionalSummaryRecord(
        symbol_key="app/routes.py:handler",
        file_path="app/routes.py",
        line_start=1,
        line_end=10,
        signature="def handler()",
        content_sha256="caller-sha-same",
        callee_summary_sha256="callee-sha-new",
        auth_checks=[],
        sinks_reached=["execute_sql"],
        tier="heuristic",
    )

    stable_hydrated = CompositionalSummaryRecord(
        symbol_key="app/util.py:helper",
        file_path="app/util.py",
        line_start=1,
        line_end=8,
        signature="def helper()",
        content_sha256="helper-sha-same",
        callee_summary_sha256="helper-callee-same",
        sanitizers=["escape_html"],
        tier="memory",
    )
    fresh_stable = CompositionalSummaryRecord(
        symbol_key="app/util.py:helper",
        file_path="app/util.py",
        line_start=1,
        line_end=8,
        signature="def helper()",
        content_sha256="helper-sha-same",
        callee_summary_sha256="helper-callee-same",
        sanitizers=[],
        tier="heuristic",
    )

    class _FakeGraph:
        def discover_builtin_sinks(self):
            return []

        def trace_multi_hop_chains(self, *_args, **_kwargs):
            return [
                SimpleNamespace(chain_id="c-1", hop_count=2, to_dict=lambda: {"chain_id": "c-1"})
            ]

        def compute_compositional_summaries(self, *_args, **_kwargs):
            return {
                stale_hydrated.symbol_key: fresh_stale_callee,
                stable_hydrated.symbol_key: fresh_stable,
            }

    orch = object.__new__(AuditOrchestrator)
    orch.root = tmp_path
    orch.config = AuditPipelineConfig(project_root=tmp_path, enable_llm_summaries=False)
    orch.recon_model = {"entrypoints": [], "offline_hits": []}
    orch.board = AuditBlackboard("t-mem-test", tmp_path)
    orch.repo_stats = {}
    orch.call_supergraph = _FakeGraph()
    orch.call_chains = []
    orch.compositional_summaries = {
        stale_hydrated.symbol_key: stale_hydrated,
        stable_hydrated.symbol_key: stable_hydrated,
    }
    orch.budget_limited = False
    orch.cancel = asyncio.Event()
    orch.sandbox = None
    orch.baseline_completed = True

    await orch.board.put_function_summary(
        stale_hydrated.to_blackboard_summary(author_agent_id="project-security-memory")
    )
    await orch.board.put_function_summary(
        stable_hydrated.to_blackboard_summary(author_agent_id="project-security-memory")
    )

    await orch._refresh_call_chains_and_summaries(allow_llm_summaries=False)

    # Stale callee hash -> refreshed both on orchestrator and blackboard
    refreshed = await orch.board.get_function_summary(stale_hydrated.symbol_key)
    assert refreshed is not None
    assert refreshed.auth_checks == []
    assert "execute_sql" in refreshed.sinks_reached
    assert orch.compositional_summaries[stale_hydrated.symbol_key].callee_summary_sha256 == (
        "callee-sha-new"
    )

    # Matching (content_sha256, callee_summary_sha256) -> hydrated memory preserved
    preserved = await orch.board.get_function_summary(stable_hydrated.symbol_key)
    assert preserved is not None
    assert preserved.author_agent_id == "project-security-memory"
    assert preserved.sanitizes == ["escape_html"]
