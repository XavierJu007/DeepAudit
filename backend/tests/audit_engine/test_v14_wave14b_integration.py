"""Integration tests for ShadowLens v14 Wave 14B wiring and persistence mirror."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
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
from app.services.audit_engine.agents.prompts import (
    CRITIC_SKEPTIC_ADDENDUM,
    CRITIC_SYSTEM_PROMPT,
    HUNTER_SYSTEM_PROMPTS,
)
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    EvidenceStep,
    SastSignal,
)
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.persistence import sync_pipeline_state
from app.services.audit_engine.pipeline import (
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditUsage,
)
from app.services.audit_engine.recon_model import build_recon_model, format_recon_prompt_context
from app.services.llm import LLMConfig, LLMProvider, LLMService


class _StubLLM(LLMService):
    def __init__(self, model: str = "stub-model"):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", model, max_tokens=128)


def _ev(path: str, line: int = 1, role: str = "sink", snippet: str = "x = 1") -> EvidenceStep:
    return EvidenceStep(
        step=1,
        role=role,
        file_path=path,
        line_start=line,
        line_end=line,
        symbol="handler",
        code_snippet=snippet,
        explanation="grounded line",
    )


def test_models_and_prompts_support_second_order_and_business_logic():
    so_slice = AuditSlice(
        slice_id="so-1",
        slice_type="second_order",
        title="2nd-order SQLi",
        priority="P0",
        target_files=["a.py", "b.py"],
    )
    bl_slice = AuditSlice(
        slice_id="bl-1",
        slice_type="business_logic",
        title="Mass assignment review",
        priority="P1",
        target_files=["orders.py"],
    )
    assert so_slice.slice_type == "second_order"
    assert bl_slice.slice_type == "business_logic"

    so_prompt = HUNTER_SYSTEM_PROMPTS["second_order"]
    assert "external_writable" in so_prompt
    assert "server_only_storage_facts" in so_prompt

    bl_prompt = HUNTER_SYSTEM_PROMPTS["business_logic"].lower()
    for term in ("mass assignment", "toctou", "state-machine", "numeric", "frontend-only"):
        assert term in bl_prompt

    for critic_prompt in (CRITIC_SYSTEM_PROMPT, CRITIC_SKEPTIC_ADDENDUM):
        assert "server_only_storage_facts" in critic_prompt
        assert "framework_truth_digest" in critic_prompt


def test_slicer_emits_wave14b_second_order_and_business_logic_slices(tmp_path: Path):
    files = {
        "src/writer.py": "def create_job(req):\n    return req\n",
        "src/reader.py": "def run_job():\n    return 1\n",
        "src/orders.py": "def update_order(req):\n    return req\n",
        "web/Admin.vue": "<template><div v-if='isAdmin'>x</div></template>\n",
        "src/admin.py": "def delete_user(uid):\n    return uid\n",
        "web/Feed.tsx": "export function Feed(){ return <div/> }\n",
        "src/comments.py": "def list_comments():\n    return []\n",
        "src/misc.py": "def helper():\n    return 42\n",
        "tests/test_ignored.py": "def test_x():\n    assert True\n",
    }
    for rel, content in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    misc_signal = SastSignal(
        signal_id="sig-misc",
        tool_name="semgrep",
        rule_id="rule-misc",
        cwe_id="CWE-200",
        severity="medium",
        file_path="src/misc.py",
        line_start=1,
        line_end=1,
        message="misc medium finding",
        cluster_key="CWE-200:src/misc.py",
    )

    with CodeIndex(tmp_path) as index:
        index.build()
        baseline_slices = RiskWeightedSlicer("standard").plan(index, [misc_signal])
        assert all(s.slice_type not in {"second_order", "business_logic"} for s in baseline_slices)

        slices = RiskWeightedSlicer("standard").plan(
            index,
            [misc_signal],
            second_order_seeds=[
                {
                    "slice_id": "so-job",
                    "slice_type": "call_chain",
                    "title": "Second-order job invoke",
                    "priority": "P0",
                    "target_files": ["src/writer.py", "src/reader.py", "tests/test_ignored.py"],
                    "entry_points": ["POST /api/jobs"],
                }
            ],
            business_logic_seeds=[
                {
                    "slice_type": "business_logic",
                    "title": "Business logic review: src/orders.py",
                    "priority": "P1",
                    "target_files": ["src/orders.py"],
                    "entry_points": ["POST /api/orders"],
                }
            ],
            fullstack_seeds=[
                {
                    "kind": "frontend_only_authz_gap",
                    "slice_type": "entrypoint_module",
                    "title": "Frontend-only authz gap: DELETE /api/admin/users",
                    "priority": "P0",
                    "target_files": ["web/Admin.vue", "src/admin.py"],
                    "entry_points": ["DELETE /api/admin/users"],
                },
                {
                    "kind": "stored_dom_xss_candidate",
                    "slice_type": "call_chain",
                    "title": "Stored DOM XSS: GET /api/comments",
                    "priority": "P1",
                    "target_files": ["web/Feed.tsx", "src/comments.py"],
                    "entry_points": ["GET /api/comments"],
                },
            ],
        )

    by_id = {s.slice_id: s for s in slices}
    assert by_id["so-job"].slice_type == "second_order"
    assert by_id["so-job"].priority == "P0"
    assert by_id["so-job"].target_files == ["src/reader.py", "src/writer.py"]

    bl_slices = [s for s in slices if s.slice_type == "business_logic"]
    assert {tuple(s.target_files) for s in bl_slices} == {
        ("src/orders.py",),
        ("src/admin.py", "web/Admin.vue"),
    }
    admin_slice = next(s for s in bl_slices if "src/admin.py" in s.target_files)
    assert admin_slice.priority == "P0"

    so_slices = [s for s in slices if s.slice_type == "second_order"]
    assert {tuple(s.target_files) for s in so_slices} == {
        ("src/reader.py", "src/writer.py"),
        ("src/comments.py", "web/Feed.tsx"),
    }

    # Generic misc file remains separate from Wave 14B slices (never coalesced into them)
    # and sorts after prioritized P0/P1 Wave 14B slices.
    misc_idx, misc_slice = next(
        (i, s) for i, s in enumerate(slices) if "src/misc.py" in s.target_files
    )
    assert misc_slice.slice_type not in {"second_order", "business_logic"}
    assert misc_slice.target_files == ["src/misc.py"]
    wave_indices = [
        i for i, s in enumerate(slices) if s.slice_type in {"second_order", "business_logic"}
    ]
    assert max(wave_indices) < misc_idx


@pytest.mark.asyncio
async def test_phase0_wave14b_wiring_no_double_scan_and_critic_counter_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.services.audit_engine.agents import orchestrator as orchestrator_mod
    from app.services.audit_engine.agents.orchestrator import AuditOrchestrator

    # Mini polyglot repo exercising all 4 Wave 14B analyzers.
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "parser.py").write_text(
        "import yaml\n\ndef parse_body(raw):\n    return yaml.load(raw)\n",
        encoding="utf-8",
    )
    (app_dir / "orders.py").write_text(
        """
from fastapi import APIRouter
router = APIRouter()

@router.post("/api/orders")
def create_order(payload: dict):
    item = Order(**payload)
    return item
""".lstrip(),
        encoding="utf-8",
    )
    (app_dir / "admin.py").write_text(
        """
from fastapi import APIRouter
router = APIRouter()

@router.delete("/api/admin/users/{uid}")
def delete_user(uid: int):
    return {"deleted": uid}
""".lstrip(),
        encoding="utf-8",
    )
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    (web_dir / "AdminPanel.tsx").write_text(
        """
export function AdminPanel({ isAdmin, uid }: { isAdmin: boolean; uid: number }) {
  if (!isAdmin) return null;
  return <button onClick={() => fetch(`/api/admin/users/${uid}`, { method: "DELETE" })}>Del</button>;
}
""".lstrip(),
        encoding="utf-8",
    )
    # Server-only session storage + external-writable 2nd-order chain.
    java_dir = tmp_path / "src/main/java/com/acme"
    java_dir.mkdir(parents=True)
    (java_dir / "SysUserOnlineDao.java").write_text(
        """
package com.acme;
public class SysUserOnlineDao {
    public void saveSession(String sid, String payload) {
        jdbc.update("INSERT INTO sys_user_online(session_id, session_data) VALUES (?, ?)", sid, payload);
    }
    public Object readSession(String sid) {
        byte[] data = jdbc.queryForObject("SELECT session_data FROM sys_user_online WHERE session_id = ?", byte[].class, sid);
        return new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(data)).readObject();
    }
}
""".lstrip(),
        encoding="utf-8",
    )

    config = AuditPipelineConfig(project_root=tmp_path, use_sandbox=False, enable_verifier=False)
    orch = AuditOrchestrator(config, _StubLLM())
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(config.task_id, orch.task_dir)

    route_matrix = {
        "frameworks": ["FastAPI"],
        "routes": [
            {
                "file_path": "app/admin.py",
                "line": 4,
                "method": "DELETE",
                "path": "/api/admin/users/{uid}",
                "guard_status": "missing_guard",
                "guards": [],
            },
            {
                "file_path": "app/orders.py",
                "line": 4,
                "method": "POST",
                "path": "/api/orders",
                "guard_status": "authenticated_only",
                "guards": ["auth"],
            },
        ],
    }

    extract_calls = 0
    orig_extract = orchestrator_mod.extract_route_matrix

    def _counting_extract(root, *args, **kwargs):
        nonlocal extract_calls
        extract_calls += 1
        return orig_extract(root, *args, **kwargs)

    biz_calls = 0
    orig_biz = orchestrator_mod.analyze_business_logic_anomalies

    def _counting_biz(*args, **kwargs):
        nonlocal biz_calls
        biz_calls += 1
        return orig_biz(*args, **kwargs)

    monkeypatch.setattr(orchestrator_mod, "extract_route_matrix", _counting_extract)
    monkeypatch.setattr(orchestrator_mod, "analyze_business_logic_anomalies", _counting_biz)

    with CodeIndex(tmp_path) as index:
        index.build()
        orch.recon_model = build_recon_model(tmp_path, code_index=index, route_matrix=route_matrix)
    assert extract_calls == 0  # build_recon_model reused precomputed route_matrix.

    await orch._run_wave14b_analyzers(route_matrix)
    assert biz_calls == 0  # _run_wave14b_analyzers reused recon_model["business_logic_anomalies"].

    for key in (
        "second_order_bridges",
        "business_logic_hypotheses",
        "gadget_reachability",
        "fullstack_gaps",
    ):
        assert key in orch.repo_stats
        assert str(tmp_path) not in json.dumps(orch.repo_stats[key])

    assert orch.repo_stats["second_order_bridges"]["server_only_storage_facts"]
    assert any(
        f["target_name"] == "sys_user_online"
        for f in orch.repo_stats["second_order_bridges"]["server_only_storage_facts"]
    )
    assert orch.repo_stats["gadget_reachability"]["summary"]["gadget_chain_reachable"] >= 1
    assert orch.repo_stats["fullstack_gaps"]["summary"]["frontend_only_authz_gaps"] >= 1

    # format_recon_prompt_context exposes Server-Only Storage Facts cleanly.
    prompt_ctx = format_recon_prompt_context(orch.recon_model, max_chars=4500)
    assert "Server-Only Storage Facts" in prompt_ctx
    assert "sys_user_online" in prompt_ctx

    # _plan_slices forwards all Wave 14B seed lists to slicer.plan.
    captured_kwargs: dict = {}

    class _FakeIndex:
        async def read_in_thread(self, fn, *args, **kwargs):
            captured_kwargs.update(kwargs)
            return []

    orch.index = _FakeIndex()
    await orch._plan_slices(await orch.board.to_snapshot())
    assert "second_order_seeds" in captured_kwargs
    assert "business_logic_seeds" in captured_kwargs
    assert captured_kwargs["fullstack_seeds"]

    # Both single Critic and batch Critic tasks include server_only_storage_facts.
    seen_tasks: list[dict] = []

    async def fake_agent(role, name, system_prompt, task, **kwargs):
        seen_tasks.append(task)

    monkeypatch.setattr(orch, "_agent", fake_agent)
    monkeypatch.setattr(orch, "_should_use_dual_critic", lambda _f: False)
    monkeypatch.setattr(orch, "_should_arbitrate", lambda _f, _s: (False, ""))
    monkeypatch.setattr(orch, "_gateway_for_adaptive_role", lambda *a, **kw: orch.gateway)
    monkeypatch.setattr(orch.board, "render_prompt_digest", AsyncMock(return_value="digest"))

    f1 = CandidateFinding(
        finding_id="f-so-1",
        author_agent_id="hunter-1",
        title="Second-order deserialization of session_data",
        vulnerability_type="deserialization",
        cwe_id="CWE-502",
        severity="high",
        file_path="src/main/java/com/acme/SysUserOnlineDao.java",
        line_start=7,
        line_end=7,
        summary="Reads sys_user_online.session_data into ObjectInputStream.",
        hard_gate_passed=True,
        evidence_chain=[_ev("src/main/java/com/acme/SysUserOnlineDao.java", 7)],
    )
    f2 = CandidateFinding(
        finding_id="f-so-2",
        author_agent_id="hunter-1",
        title="Another session_data claim",
        vulnerability_type="deserialization",
        cwe_id="CWE-502",
        severity="medium",
        file_path="src/main/java/com/acme/SysUserOnlineDao.java",
        line_start=7,
        line_end=7,
        summary="Reads session_data.",
        hard_gate_passed=True,
        evidence_chain=[_ev("src/main/java/com/acme/SysUserOnlineDao.java", 7)],
    )
    await orch.board.add_finding(f1)
    await orch.board.add_finding(f2)

    await orch._review_one(f1.model_dump(), verify=False, candidate_tests={})
    await orch._review_critic_batch([f1.model_dump(), f2.model_dump()], candidate_tests={})
    # v24 review_batcher always isolates high-severity security findings even with dual-critic off:
    # 1 direct _review_one(f1) + 2 isolated batch calls ([f1], [f2]).
    assert len(seen_tasks) == 3
    for task_payload in seen_tasks:
        assert any(
            fact["target_name"] == "sys_user_online"
            for fact in task_payload["server_only_storage_facts"]
        )


@pytest.mark.asyncio
async def test_persistence_mirrors_wave14_stats_and_live_confirmation_gate(tmp_path: Path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'wave14b.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with session_factory() as db:
        user = User(
            id=str(uuid4()),
            email="wave14b@example.com",
            hashed_password="x",
            full_name="Tester",
            role="admin",
            is_active=True,
        )
        project = Project(
            id=str(uuid4()),
            name="Wave14B Project",
            owner_id=user.id,
            source_type="zip",
        )
        task = AgentTask(
            id=str(uuid4()),
            project_id=project.id,
            created_by=user.id,
            name="Wave 14B Audit",
            status=AgentTaskStatus.RUNNING,
            current_phase="reporting",
        )
        db.add_all([user, project, task])
        await db.commit()
        task_id = task.id

    ev_chain = [_ev("app/api.py", 12, role="sink", snippet="exec(x)")]
    f_high_static = CandidateFinding(
        finding_id="f-high-static",
        author_agent_id="h1",
        title="Static high finding",
        vulnerability_type="command_injection",
        cwe_id="CWE-78",
        severity="high",
        file_path="app/api.py",
        line_start=12,
        line_end=12,
        hard_gate_passed=True,
        critic_verdict=CriticVerdict.ACCEPTED,
        verification_tier=VerificationTier.TIER_C_STATIC,
        verification_status="confirmed",
        evidence_chain=ev_chain,
    )
    f_crit_tier_b = CandidateFinding(
        finding_id="f-crit-tier-b",
        author_agent_id="h1",
        title="Tier-B critical finding",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="critical",
        file_path="app/db.py",
        line_start=20,
        line_end=20,
        hard_gate_passed=True,
        critic_verdict=CriticVerdict.ACCEPTED,
        verification_tier=VerificationTier.TIER_B_SCRIPT,
        verification_status="confirmed",
        evidence_chain=ev_chain,
    )
    f_high_live = CandidateFinding(
        finding_id="f-high-live",
        author_agent_id="h1",
        title="Live-verified high finding",
        vulnerability_type="ssrf",
        cwe_id="CWE-918",
        severity="high",
        file_path="app/fetch.py",
        line_start=8,
        line_end=8,
        hard_gate_passed=True,
        critic_verdict=CriticVerdict.ACCEPTED,
        verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
        verification_status="live_confirmed",
        evidence_chain=ev_chain,
    )
    f_med_static = CandidateFinding(
        finding_id="f-med-static",
        author_agent_id="h1",
        title="Medium static finding",
        vulnerability_type="xss",
        cwe_id="CWE-79",
        severity="medium",
        file_path="app/view.py",
        line_start=5,
        line_end=5,
        hard_gate_passed=True,
        critic_verdict=CriticVerdict.ACCEPTED,
        verification_tier=VerificationTier.TIER_C_STATIC,
        verification_status="confirmed",
        evidence_chain=ev_chain,
    )
    f_fp = CandidateFinding(
        finding_id="f-fp",
        author_agent_id="h1",
        title="Rejected FP",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="app/safe.py",
        line_start=3,
        line_end=3,
        hard_gate_passed=True,
        critic_verdict=CriticVerdict.REJECTED_FP,
        verification_tier=VerificationTier.UNVERIFIED,
    )

    repo_stats = {
        "languages": {"python": 5},
        "framework_truth": {"feature_flags": {"gen.allowOverwrite": {"enabled": False}}},
        "second_order_bridges": {"summary": {"second_order_chains": 1}},
        "business_logic_hypotheses": {"summary": {"anomalies_count": 2}},
        "gadget_reachability": {"summary": {"gadget_chain_reachable": 1}},
        "fullstack_gaps": {"summary": {"frontend_only_authz_gaps": 1}},
        "live_confirmation_gate": {
            "live_confirmed_count": 2,
            "high_critical_needs_review_count": 2,
            "finding_states": {
                "f-high-static": "needs_review",
                "f-crit-tier-b": "needs_review",
                "f-high-live": "confirmed",
                "f-med-static": "confirmed",
                "f-fp": "rejected_fp",
            },
            "finding_is_verified": {
                "f-high-static": False,
                "f-crit-tier-b": False,
                "f-high-live": True,
                "f-med-static": True,
                "f-fp": False,
            },
        },
    }
    snapshot = AuditPipelineResult(
        task_id=task_id,
        phase="reporting",
        status="completed",
        repo_stats=repo_stats,
        blackboard_notes={},
        slices=[],
        signals=[],
        findings=[f_high_static, f_crit_tier_b, f_high_live, f_med_static, f_fp],
        agent_nodes=[],
        coverage=AuditCoverage(findings_confirmed=4, findings_rejected_fp=1),
        usage=AuditUsage(),
        security_score=60.0,
        warnings=["sample warning"],
    )
    await sync_pipeline_state(session_factory, task_id, snapshot)

    async with session_factory() as db:
        db_task = await db.get(AgentTask, task_id)
        summary = db_task.attack_surface_summary
        assert summary["languages"] == {"python": 5}
        assert summary["warnings"] == ["sample warning"]
        assert "entrypoints_count" in summary and "defenses_count" in summary
        for key in (
            "framework_truth",
            "second_order_bridges",
            "business_logic_hypotheses",
            "gadget_reachability",
            "fullstack_gaps",
            "live_confirmation_gate",
        ):
            assert summary[key] == repo_stats[key]

        rows = (
            (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id)))
            .scalars()
            .all()
        )
        by_cid = {r.finding_metadata["candidate_id"]: r for r in rows}

        assert by_cid["f-high-static"].is_verified is False
        assert by_cid["f-high-static"].finding_metadata["confirmation_state"] == "needs_review"
        assert by_cid["f-high-static"].status == FindingStatus.NEEDS_REVIEW
        assert by_cid["f-high-static"].verification_tier == VerificationTier.TIER_C_STATIC
        assert by_cid["f-high-static"].critic_verdict == CriticVerdict.ACCEPTED
        assert len(by_cid["f-high-static"].evidence_chain) == 1

        assert by_cid["f-crit-tier-b"].is_verified is False
        assert by_cid["f-crit-tier-b"].finding_metadata["confirmation_state"] == "needs_review"
        assert by_cid["f-crit-tier-b"].status == FindingStatus.NEEDS_REVIEW
        assert by_cid["f-crit-tier-b"].verification_tier == VerificationTier.TIER_B_SCRIPT

        assert by_cid["f-high-live"].is_verified is True
        assert by_cid["f-high-live"].finding_metadata["confirmation_state"] == "confirmed"
        assert by_cid["f-high-live"].status == FindingStatus.VERIFIED

        assert by_cid["f-med-static"].is_verified is True
        assert by_cid["f-med-static"].finding_metadata["confirmation_state"] == "confirmed"

        assert by_cid["f-fp"].is_verified is False
        assert by_cid["f-fp"].finding_metadata["confirmation_state"] == "rejected_fp"
        assert by_cid["f-fp"].status == FindingStatus.FALSE_POSITIVE

        assert db_task.verified_count == 2

    # Phase 4.5 live verification upgrade flips confirmation_state and verified_count cleanly.
    upgraded = f_high_static.model_copy(
        update={
            "verification_tier": VerificationTier.TIER_A_LIVE_VERIFIED,
            "verification_status": "live_confirmed",
        }
    )
    repo_stats_upgraded = {
        **repo_stats,
        "live_confirmation_gate": {
            **repo_stats["live_confirmation_gate"],
            "live_confirmed_count": 3,
            "high_critical_needs_review_count": 1,
            "finding_states": {
                **repo_stats["live_confirmation_gate"]["finding_states"],
                "f-high-static": "confirmed",
            },
            "finding_is_verified": {
                **repo_stats["live_confirmation_gate"]["finding_is_verified"],
                "f-high-static": True,
            },
        },
    }
    await sync_pipeline_state(
        session_factory,
        task_id,
        snapshot.model_copy(
            update={
                "repo_stats": repo_stats_upgraded,
                "findings": [upgraded, f_crit_tier_b, f_high_live, f_med_static, f_fp],
            }
        ),
    )

    async with session_factory() as db:
        db_task = await db.get(AgentTask, task_id)
        rows = (
            (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id)))
            .scalars()
            .all()
        )
        by_cid = {r.finding_metadata["candidate_id"]: r for r in rows}
        assert by_cid["f-high-static"].is_verified is True
        assert by_cid["f-high-static"].finding_metadata["confirmation_state"] == "confirmed"
        assert by_cid["f-high-static"].status == FindingStatus.VERIFIED
        assert db_task.verified_count == 3

    await engine.dispose()
