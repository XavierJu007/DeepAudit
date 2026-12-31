"""Integration tests for v28 orchestrator, persistence, score, and triage-memory wiring."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents.orchestrator import (
    AuditOrchestrator,
    _LoopBoundRepairLLM,
)
from app.services.audit_engine.blackboard import AuditBlackboard, AuditSlice, CandidateFinding
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_VERIFIED,
    PatchVerificationOutcome,
)
from app.services.audit_engine.persistence import sync_pipeline_state
from app.services.audit_engine.pipeline import (
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditUsage,
)
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory


class _AsyncChatLLM:
    config = SimpleNamespace(provider="openai", model="repair-stub")

    def __init__(self) -> None:
        self.calls: list[list[dict[str, Any]]] = []

    async def chat_completion(self, messages: list[dict[str, Any]], **_kwargs: Any) -> Any:
        self.calls.append(messages)
        return SimpleNamespace(content="")


class _SyncCompleteOnlyLLM:
    config = SimpleNamespace(provider="openai", model="complete-only-stub")

    def complete(self, _messages: Any) -> Any:
        return SimpleNamespace(content="")


def _make_orch(
    tmp_path: Path,
    llm_service: Any | None = None,
    **cfg_overrides: Any,
) -> AuditOrchestrator:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    cfg = AuditPipelineConfig(
        project_root=repo,
        task_id=cfg_overrides.pop("task_id", "v28-wiring-task"),
        use_sandbox=cfg_overrides.pop("use_sandbox", True),
        verification_level=cfg_overrides.pop("verification_level", "sandbox"),
        **cfg_overrides,
    )
    orch = AuditOrchestrator(cfg, llm_service or _AsyncChatLLM())  # type: ignore[arg-type]
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir(exist_ok=True)
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)
    orch.status = "running"
    return orch


def _sample_patch_finding(
    fid: str = "f-rb-1",
    *,
    tier: str = "tier_b_script",
    with_poc: bool = True,
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=fid,
        author_agent_id="h1",
        title="Auth bypass",
        vulnerability_type="broken_access_control",
        cwe_id="CWE-287",
        severity="high",
        file_path="auth.py",
        line_start=1,
        line_end=2,
        critic_verdict="accepted",
        verification_tier=tier,  # type: ignore[arg-type]
        fix_diff=(
            "--- a/auth.py\n"
            "+++ b/auth.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def check(tok):\n"
            "-    return True\n"
            "+    return tok == 'ok'\n"
        ),
        poc_script="print('VULN_CONFIRMED')\n" if with_poc else None,
    )


@pytest.mark.asyncio
async def test_script_red_blue_forwards_llm_service_and_max_repair_rounds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    llm = _AsyncChatLLM()
    orch = _make_orch(tmp_path, llm_service=llm)
    await orch.board.add_finding(_sample_patch_finding())

    captured: dict[str, Any] = {}

    def _fake_auto_verify(*_args: Any, **kwargs: Any) -> dict[str, PatchVerificationOutcome]:
        captured.update(kwargs)
        return {}

    monkeypatch.setattr(orch_mod, "auto_verify_top_patches", _fake_auto_verify)
    await orch._run_auto_patch_verification()

    assert captured["allow_script_red_blue"] is True
    assert captured["max_repair_rounds"] == 1
    assert isinstance(captured["llm_service"], _LoopBoundRepairLLM)
    assert captured["llm_service"]._llm is llm

    # Non-chat_completion adapter is forwarded directly without _LoopBoundRepairLLM mismatch.
    complete_llm = _SyncCompleteOnlyLLM()
    orch2 = _make_orch(tmp_path / "alt", llm_service=complete_llm, task_id="v28-complete-task")
    await orch2.board.add_finding(_sample_patch_finding("f-rb-2"))
    captured.clear()
    await orch2._run_auto_patch_verification()

    assert captured["allow_script_red_blue"] is True
    assert captured["max_repair_rounds"] == 1
    assert captured["llm_service"] is complete_llm


@pytest.mark.asyncio
async def test_managed_stack_auto_patch_forwards_llm_service_and_max_repair_rounds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    llm = _AsyncChatLLM()
    orch = _make_orch(
        tmp_path,
        llm_service=llm,
        live_verification={"mode": "managed_stack"},
    )
    orch._baseline_had_sandbox = True
    orch.repo_stats["blind_live_reproduction"] = {
        "mode": "managed_stack",
        "attempted": 1,
        "live_reproduced": 1,
    }
    await orch.board.add_finding(
        _sample_patch_finding("f-live-1", tier="tier_a_live_verified", with_poc=False)
    )

    captured: dict[str, Any] = {}

    def _fake_auto_verify(*_args: Any, **kwargs: Any) -> dict[str, PatchVerificationOutcome]:
        captured.update(kwargs)
        return {}

    monkeypatch.setattr(orch_mod, "auto_verify_top_patches", _fake_auto_verify)
    await orch._run_auto_patch_verification()

    assert captured["max_repair_rounds"] == 1
    assert isinstance(captured["llm_service"], _LoopBoundRepairLLM)
    assert captured["llm_service"]._llm is llm


@pytest.mark.asyncio
async def test_patch_verification_fields_persist_on_board_db_and_findings_api(
    tmp_path: Path,
) -> None:
    orch = _make_orch(tmp_path)
    cand = _sample_patch_finding("f-pv-roundtrip")
    await orch.board.add_finding(cand)

    repaired_diff = (
        "--- a/auth.py\n"
        "+++ b/auth.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def check(tok):\n"
        "-    return True\n"
        "+    return tok == 'verified-secret-check'\n"
    )
    diff_sha = "a" * 64
    outcome = PatchVerificationOutcome(
        finding_id="f-pv-roundtrip",
        patch_status=PATCH_VERIFIED,
        before_exploit_succeeded=True,
        after_exploit_blocked=True,
        tests_passed=True,
        duration_ms=42,
        summary_excerpt="Repaired diff applied cleanly and blocked PoC",
        language="python",
        applied_diff=repaired_diff,
        applied_diff_sha256=diff_sha,
        repaired=True,
    )
    await orch._record_patch_verification_outcomes({"f-pv-roundtrip": outcome})

    board_finding = await orch.board.get_finding("f-pv-roundtrip")
    assert board_finding is not None
    assert board_finding.fix_diff == repaired_diff
    assert board_finding.verification_artifact is not None
    assert board_finding.verification_artifact["patch_status"] == PATCH_VERIFIED
    assert (
        board_finding.verification_artifact["patch_summary"]
        == "Repaired diff applied cleanly and blocked PoC"
    )
    assert board_finding.verification_artifact["patch_repaired"] is True
    assert board_finding.verification_artifact["applied_diff_sha256"] == diff_sha
    assert board_finding.verification_artifact["patch_verification"]["patch_status"] == (
        PATCH_VERIFIED
    )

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
    project = Project(id=str(uuid4()), name="V28 PV", source_type="zip", owner_id=owner.id)
    task = AgentTask(
        id="v28-wiring-task",
        project_id=project.id,
        created_by=owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    async with session_factory() as db:
        db.add_all([owner, project, task])
        await db.commit()

    snap = AuditPipelineResult(
        task_id=task.id,
        phase="reporting",
        status="completed",
        blackboard_notes={},
        slices=[
            AuditSlice(
                slice_id="s1",
                slice_type="entrypoint_module",
                title="auth",
                priority="P1",
                target_files=["auth.py"],
                status="completed",
            )
        ],
        signals=[],
        findings=[board_finding],
        coverage=AuditCoverage(slices_total=1, slices_completed=1),
        usage=AuditUsage(),
        agent_nodes=[],
        warnings=[],
        repo_stats=orch.repo_stats,
    )
    await sync_pipeline_state(session_factory, task.id, snap)

    async with session_factory() as db:
        db_finding = (
            await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id))
        ).scalar_one()
        assert db_finding.finding_metadata["patch_status"] == PATCH_VERIFIED
        assert (
            db_finding.finding_metadata["patch_summary"]
            == "Repaired diff applied cleanly and blocked PoC"
        )
        assert db_finding.finding_metadata["patch_repaired"] is True
        assert db_finding.finding_metadata["applied_diff_sha256"] == diff_sha
        assert db_finding.finding_metadata["patch_verification"]["patch_status"] == PATCH_VERIFIED

    # GET /api/v1/agent-tasks/{tid}/findings exposes persisted patch metadata fields.
    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def override_db():
        async with session_factory() as db:
            yield db

    async def override_user():
        return owner

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = override_user

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get(f"/api/v1/agent-tasks/{task.id}/findings")
        assert resp.status_code == 200
        items = resp.json()
        assert len(items) == 1
        meta = items[0]["finding_metadata"]
        assert meta["patch_status"] == PATCH_VERIFIED
        assert meta["patch_summary"] == "Repaired diff applied cleanly and blocked PoC"
        assert meta["patch_repaired"] is True
        assert meta["applied_diff_sha256"] == diff_sha

    # Subsequent sync without repo_stats["patch_verification"] or verification_artifact preserves fields.
    stripped = board_finding.model_copy(update={"verification_artifact": None})
    snap_later = snap.model_copy(update={"findings": [stripped], "repo_stats": {}})
    await sync_pipeline_state(session_factory, task.id, snap_later)
    async with session_factory() as db:
        db_finding = (
            await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id))
        ).scalar_one()
        assert db_finding.finding_metadata["patch_status"] == PATCH_VERIFIED
        assert db_finding.finding_metadata["patch_repaired"] is True
        assert db_finding.finding_metadata["applied_diff_sha256"] == diff_sha

    # Artifact-only fallback when repo_stats["patch_verification"] is absent also persists all fields.
    task2 = AgentTask(
        id="v28-artifact-fallback-task",
        project_id=project.id,
        created_by=owner.id,
        status=AgentTaskStatus.RUNNING,
    )
    async with session_factory() as db:
        db.add(task2)
        await db.commit()
    snap_fallback = snap.model_copy(update={"task_id": task2.id, "repo_stats": {}})
    await sync_pipeline_state(session_factory, task2.id, snap_fallback)
    async with session_factory() as db:
        db_f2 = (
            await db.execute(select(AgentFinding).where(AgentFinding.task_id == task2.id))
        ).scalar_one()
        assert db_f2.finding_metadata["patch_status"] == PATCH_VERIFIED
        assert db_f2.finding_metadata["patch_repaired"] is True
        assert db_f2.finding_metadata["applied_diff_sha256"] == diff_sha

    await engine.dispose()


def test_headline_security_score_penalizes_unresolved_high_critical_needs_review(
    tmp_path: Path,
) -> None:
    orch = _make_orch(tmp_path)
    orch.status = "completed"

    # Clean repo: 0 active findings -> 100.
    clean = orch._refresh_live_confirmation_gate([], slices_completed=1)
    assert clean["headline_security_score"] == 100
    assert clean["needs_review_penalty"] == 0

    def _static_finding(fid: str, severity: str, verdict: str = "accepted") -> dict[str, Any]:
        return {
            "finding_id": fid,
            "severity": severity,
            "critic_verdict": verdict,
            "verification_tier": "tier_c_static",
            "verification_status": "needs_review",
        }

    # Rejected false positives do not penalize.
    only_fp = orch._refresh_live_confirmation_gate(
        [_static_finding("fp-1", "critical", verdict="rejected_fp")],
        slices_completed=1,
    )
    assert only_fp["headline_security_score"] == 100
    assert only_fp["needs_review_penalty"] == 0

    # Three unresolved High needs_review findings with zero live confirmed -> 100 - 30 = 70.
    three_high = orch._refresh_live_confirmation_gate(
        [_static_finding(f"h-{i}", "high") for i in range(3)],
        slices_completed=1,
    )
    assert three_high["live_confirmed_count"] == 0
    assert three_high["high_critical_needs_review_count"] == 3
    assert three_high["needs_review_penalty"] == 30
    assert three_high["headline_security_score"] == 70

    # Three unresolved Critical needs_review findings -> bounded at penalty 40 -> score 60.
    three_crit = orch._refresh_live_confirmation_gate(
        [_static_finding(f"c-{i}", "critical") for i in range(3)],
        slices_completed=1,
    )
    assert three_crit["needs_review_penalty"] == 40
    assert three_crit["headline_security_score"] == 60

    # When live_confirmed_count > 0, existing confirmed-only scoring stays intact (85).
    mixed = orch._refresh_live_confirmation_gate(
        [
            {
                "finding_id": "live-1",
                "severity": "high",
                "critic_verdict": "accepted",
                "verification_tier": "tier_a_live_verified",
                "verification_status": "live_confirmed",
            },
            _static_finding("h-static", "high"),
            _static_finding("c-static", "critical"),
        ],
        slices_completed=1,
    )
    assert mixed["live_confirmed_count"] == 1
    assert mixed["high_critical_needs_review_count"] == 2
    assert mixed["needs_review_penalty"] == 0
    assert mixed["headline_security_score"] == 85


@pytest.mark.asyncio
async def test_human_review_syncs_triage_memory_and_is_non_fatal_on_io_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(tmp_path / "mem"))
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
    project = Project(id=str(uuid4()), name="V28 Memory", source_type="zip", owner_id=owner.id)
    task = AgentTask(
        id=str(uuid4()),
        project_id=project.id,
        created_by=owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    finding = AgentFinding(
        id=str(uuid4()),
        task_id=task.id,
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        title="SQLi check",
        file_path="app/db.py",
        line_start=10,
        line_end=10,
        function_name="fetch_user",
        status=FindingStatus.NEW,
        verification_tier=VerificationTier.TIER_C_STATIC,
        critic_verdict=CriticVerdict.ACCEPTED,
        finding_metadata={"candidate_id": "f-1"},
    )
    async with session_factory() as db:
        db.add_all([owner, project, task, finding])
        await db.commit()

    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def override_db():
        async with session_factory() as db:
            yield db

    async def override_user():
        return owner

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = override_user

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Human false_positive review writes to ProjectSecurityMemory.
        fp_resp = await client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={"status": "false_positive", "triage_reason": "parameterized"},
        )
        assert fp_resp.status_code == 200
        entries = ProjectSecurityMemory().list_triage_memory(project.id)
        assert len(entries) == 1
        assert entries[0]["verdict"] == "false_positive"
        assert "FALSE_POSITIVE" in ProjectSecurityMemory().format_triage_memory_digest(project.id)

        # 2. Human confirmed review updates ProjectSecurityMemory.
        conf_resp = await client.patch(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
            json={"status": "confirmed", "triage_reason": "verified_repro"},
        )
        assert conf_resp.status_code == 200
        entries2 = ProjectSecurityMemory().list_triage_memory(project.id)
        assert len(entries2) == 1
        assert entries2[0]["verdict"] == "confirmed"

        # 3. I/O failure in ProjectSecurityMemory does not break HTTP response or leak secrets.
        secret = "sk-proj-TriageMemorySecret9999"

        def _boom(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
            raise OSError(f"disk full token={secret}")

        monkeypatch.setattr(ProjectSecurityMemory, "record_triage_feedback", _boom)
        with caplog.at_level(logging.WARNING):
            err_resp = await client.patch(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}",
                json={"status": "false_positive", "triage_reason": "io_failure_case"},
            )
        assert err_resp.status_code == 200
        assert err_resp.json()["status"] == "false_positive"
        assert "Non-fatal triage memory write failure" in caplog.text
        assert secret not in caplog.text

    await engine.dispose()
