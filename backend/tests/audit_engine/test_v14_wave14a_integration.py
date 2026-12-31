"""Focused integration tests for ShadowLens v14 Wave 14A orchestrator and diff wiring."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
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
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.agents.orchestrator import (
    AuditOrchestrator,
    _evaluate_finding_confirmation,
    _extract_truth_anomalies,
)
from app.services.audit_engine.attack_chain_composer import is_chain_live_confirmed
from app.services.audit_engine.blackboard import AuditBlackboard, AuditSlice, CandidateFinding
from app.services.audit_engine.blackboard.models import EvidenceStep
from app.services.audit_engine.framework_truth import (
    FilterRule,
    FrameworkTruthTable,
    SqlBindingSite,
    extract_framework_truth,
)
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.runtime.gateway import ModelRole
from app.services.llm import LLMConfig, LLMProvider, LLMService


class _TagLLM(LLMService):
    def __init__(self, model: str, respond=None):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", model, max_tokens=128)
        self.model_tag = model
        self.respond = respond
        self.calls: list[dict] = []

    async def chat_completion_stream(self, messages, **options):
        task = json.loads(messages[1]["content"])
        self.calls.append({"model": self.model_tag, "task": task, "options": options})
        actions = await self.respond(messages, task) if self.respond else []
        yield {
            "type": "done",
            "content": "",
            "finish_reason": "tool_calls",
            "tool_calls": [
                {
                    "id": f"call-{i}",
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)},
                }
                for i, (name, args) in enumerate(actions)
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }


def _make_java_repo(tmp_path: Path) -> str:
    secret_pwd = "Sup3rS3cretDruidPwd!"
    cfg_dir = tmp_path / "src/main/resources"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "application.yml").write_text(
        f"""
spring:
  datasource:
    druid:
      stat-view-servlet:
        enabled: true
        login-username: admin
        login-password: {secret_pwd}
gen:
  allowOverwrite: false
""".lstrip(),
        encoding="utf-8",
    )
    mapper_dir = cfg_dir / "mapper"
    mapper_dir.mkdir(parents=True)
    (mapper_dir / "UserMapper.xml").write_text(
        """
<mapper namespace="com.acme.UserMapper">
  <select id="findUsers" resultType="map">
    SELECT * FROM users ORDER BY ${orderBy}
  </select>
</mapper>
""".lstrip(),
        encoding="utf-8",
    )
    java_dir = tmp_path / "src/main/java/com/acme"
    java_dir.mkdir(parents=True)
    (java_dir / "ShiroConfig.java").write_text(
        """
package com.acme;
public class ShiroConfig {
    public void configure() {
        ShiroFilterFactoryBean bean = new ShiroFilterFactoryBean();
        filterChainDefinitionMap.put("/static/**", "anon");
        filterChainDefinitionMap.put("/api/open/**", "anon");
        filterChainDefinitionMap.put("/**", "authc");
    }
}
""".lstrip(),
        encoding="utf-8",
    )
    (java_dir / "UserMapper.java").write_text(
        """
package com.acme;
public interface UserMapper {
    java.util.List<Object> findUsers(String orderBy);
}
""".lstrip(),
        encoding="utf-8",
    )
    return secret_pwd


def test_extract_truth_anomalies_filters_noise_and_flags_real_anomalies():
    table = FrameworkTruthTable(
        frameworks=["shiro", "express"],
        sql_binding_sites=[
            SqlBindingSite("mappers/UserMapper.xml", 4, "interpolated", "ORDER BY ${col}"),
            SqlBindingSite("mappers/SafeMapper.xml", 4, "parameterized", "WHERE id = #{id}"),
        ],
        feature_flags={
            "druid.statViewServlet.enabled": {
                "enabled": True,
                "kind": "feature",
                "file_path": "resources/application.yml",
                "line_start": 5,
            },
            "csrf.enabled": {
                "enabled": True,
                "kind": "defense",
                "file_path": "resources/security.yml",
                "line_start": 2,
            },
        },
        filter_rules=[
            FilterRule("/static/**", "anon", False, "ShiroConfig.java", 10, "shiro"),
            FilterRule("/api/open/**", "anon", False, "ShiroConfig.java", 11, "shiro"),
            FilterRule("/**", "authc", True, "ShiroConfig.java", 12, "shiro"),
            FilterRule("/**", "helmet()", False, "web/app.js", 3, "express"),
        ],
    )
    anomalies = _extract_truth_anomalies(table)
    assert anomalies == [
        "ShiroConfig.java",
        "mappers/UserMapper.xml",
        "resources/application.yml",
    ]


@pytest.mark.asyncio
async def test_phase0_truth_wiring_hard_gate_slicer_prefetch_and_prompts(tmp_path: Path):
    secret_pwd = _make_java_repo(tmp_path)
    truth = extract_framework_truth(tmp_path)
    assert secret_pwd not in json.dumps(truth.to_public_dict())

    config = AuditPipelineConfig(project_root=tmp_path, use_sandbox=False, enable_verifier=False)
    llm = _TagLLM("base-model")
    orch = AuditOrchestrator(config, llm)
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(config.task_id, orch.task_dir)
    orch.framework_truth = truth
    orch.repo_stats["framework_truth"] = truth.to_public_dict()
    orch.hard_gate.framework_truth = truth
    orch.recon_model = {
        "routes": [
            {
                "file_path": "src/main/java/com/acme/UserMapper.java",
                "line": 3,
                "method": "GET",
                "path": "/api/users",
                "auth_status": "authenticated",
            }
        ]
    }
    orch.intelligence = None
    orch.call_supergraph = None

    # HardGate blocks a finding contradicting gen.allowOverwrite=false.
    contradicted = CandidateFinding(
        finding_id="f-bad-flag",
        author_agent_id="hunter-1",
        title="allowOverwrite enabled by default",
        vulnerability_type="misconfiguration",
        cwe_id="CWE-73",
        severity="high",
        file_path="src/main/resources/application.yml",
        line_start=7,
        line_end=8,
        summary="gen.allowOverwrite is true by default allowing arbitrary overwrite.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="src/main/resources/application.yml",
                line_start=7,
                line_end=8,
                code_snippet="gen:\n  allowOverwrite: false",
                explanation="Config entry",
            )
        ],
    )
    passed, errors, _ = orch.hard_gate.validate_aligned(contradicted)
    assert passed is False
    assert any("Framework truth conflict" in err for err in errors)
    assert secret_pwd not in json.dumps(errors)

    # _plan_slices forwards truth_anomalies to slicer.plan.
    captured_plan_kwargs: dict = {}

    class _FakeIndex:
        def file_paths(self) -> list[str]:
            return []

        async def read_in_thread(self, fn, *args, **kwargs):
            captured_plan_kwargs.update(kwargs)
            return []

    orch.index = _FakeIndex()
    await orch._plan_slices(await orch.board.to_snapshot())
    assert "src/main/resources/mapper/UserMapper.xml" in captured_plan_kwargs["truth_anomalies"]
    assert "src/main/java/com/acme/ShiroConfig.java" in captured_plan_kwargs["truth_anomalies"]

    # _build_hunter_task passes framework_truth, route_matrix, and repo_root into prefetch.
    slice_ = AuditSlice(
        slice_id="s-mapper",
        slice_type="entrypoint_module",
        title="UserMapper",
        priority="P0",
        target_files=["src/main/java/com/acme/UserMapper.java"],
    )
    hunter_task, _, _ = await orch._build_hunter_task(await orch.board.to_snapshot(), slice_)
    prefetch = hunter_task["prefetch_packet"]
    assert prefetch["relevant_config_facts"]
    assert prefetch["active_guards"]
    assert prefetch["route_authz_rows"]
    assert prefetch["direct_callee_snippets"]
    assert secret_pwd not in json.dumps(hunter_task)

    # Architect and Critic prompts receive secret-redacted framework_truth_digest.
    seen_prompt_tasks: list[dict] = []

    async def fake_agent(role, name, system_prompt, task, **kwargs):
        seen_prompt_tasks.append({"role": role, "task": task})

    orch._agent = fake_agent  # type: ignore[method-assign]
    orch._plan_slices = AsyncMock()  # type: ignore[method-assign]
    orch._save_orchestrator_checkpoint = AsyncMock()  # type: ignore[method-assign]
    orch._maybe_run_hybrid_joern = AsyncMock()  # type: ignore[method-assign]
    orch.repo_stats["languages"] = {"java": 2}
    await orch._architect()
    assert seen_prompt_tasks[-1]["role"] == ModelRole.ARCHITECT
    assert "Framework Ground-Truth" in seen_prompt_tasks[-1]["task"]["framework_truth_digest"]
    assert secret_pwd not in seen_prompt_tasks[-1]["task"]["framework_truth_digest"]

    f_dict = contradicted.model_dump()
    f_dict["hard_gate_passed"] = True
    await orch.board.add_finding(CandidateFinding.model_validate(f_dict))
    await orch._review_one(f_dict, verify=False, candidate_tests={})
    assert seen_prompt_tasks[-1]["role"] == ModelRole.CRITIC
    assert "Framework Ground-Truth" in seen_prompt_tasks[-1]["task"]["framework_truth_digest"]
    assert secret_pwd not in seen_prompt_tasks[-1]["task"]["framework_truth_digest"]


@pytest.mark.asyncio
async def test_zero_tolerance_live_confirmation_gate_and_static_chains(tmp_path: Path):
    (tmp_path / "app.py").write_text("def handle(x):\n    return x\n", encoding="utf-8")
    (tmp_path / "live.py").write_text("def handle_live(y):\n    return y\n", encoding="utf-8")
    config = AuditPipelineConfig(project_root=tmp_path, use_sandbox=False, enable_verifier=False)
    orch = AuditOrchestrator(config, _TagLLM("base-model"))
    orch.task_dir = tmp_path / ".task"
    orch.task_dir.mkdir()
    orch.board = AuditBlackboard(config.task_id, orch.task_dir)
    orch.status = "completed"

    static_high = CandidateFinding(
        finding_id="f-static-high",
        author_agent_id="h1",
        title="Static SQLi",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="app.py",
        line_start=1,
        line_end=1,
        reachability="external_proven",
        caller_checked=True,
        defense_checked=True,
        hard_gate_passed=True,
        critic_verdict="accepted",
        verification_tier="tier_c_static",
        verification_status="confirmed",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="app.py",
                line_start=1,
                line_end=1,
                code_snippet="def handle(x):",
                explanation="Evidence",
            )
        ],
    )
    tier_b_crit = static_high.model_copy(
        update={
            "finding_id": "f-tier-b-crit",
            "title": "Tier B Auth Bypass",
            "vulnerability_type": "auth_bypass",
            "cwe_id": "CWE-287",
            "severity": "critical",
            "verification_tier": "tier_b_script",
            "verification_status": "confirmed",
        }
    )
    live_high = static_high.model_copy(
        update={
            "finding_id": "f-live-high",
            "title": "Live SQLi",
            "severity": "high",
            "file_path": "live.py",
            "line_start": 1,
            "line_end": 1,
            "verification_tier": "tier_a_live_verified",
            "verification_status": "live_confirmed",
            "evidence_chain": [
                EvidenceStep(
                    step=1,
                    role="sink",
                    file_path="live.py",
                    line_start=1,
                    line_end=1,
                    code_snippet="def handle_live(y):",
                    explanation="Live evidence",
                )
            ],
        }
    )
    await orch.board.add_finding(static_high)
    await orch.board.add_finding(tier_b_crit)
    await orch.board.add_finding(live_high)
    await orch.board.add_slice(
        AuditSlice(
            slice_id="s1",
            slice_type="entrypoint_module",
            title="app",
            priority="P1",
            target_files=["app.py"],
            status="completed",
        )
    )

    assert _evaluate_finding_confirmation(static_high.model_dump()) == ("needs_review", False)
    assert _evaluate_finding_confirmation(tier_b_crit.model_dump()) == ("needs_review", False)
    assert _evaluate_finding_confirmation(live_high.model_dump()) == ("confirmed", True)

    await orch._postprocess_findings()
    snap = await orch._snapshot()
    gate = snap.repo_stats["live_confirmation_gate"]
    assert gate["finding_states"]["f-static-high"] == "needs_review"
    assert gate["finding_is_verified"]["f-static-high"] is False
    assert gate["finding_states"]["f-tier-b-crit"] == "needs_review"
    assert gate["finding_is_verified"]["f-tier-b-crit"] is False
    assert gate["finding_states"]["f-live-high"] == "confirmed"
    assert gate["finding_is_verified"]["f-live-high"] is True
    assert gate["live_confirmed_count"] == 1
    assert gate["high_critical_needs_review_count"] == 2
    assert gate["headline_security_score"] == 85  # Only live_high (-15) deducted!

    # Recall preserved: findings remain intact with original tier, verdict, and evidence.
    by_id = {f.finding_id: f for f in snap.findings}
    assert by_id["f-static-high"].verification_tier == "tier_c_static"
    assert by_id["f-static-high"].critic_verdict == "accepted"
    assert by_id["f-static-high"].evidence_chain

    # Any emitted composed attack chains stay static_hypothesis and do not inflate confirmed counts.
    chains = snap.repo_stats.get("composed_attack_chains") or []
    assert all(not is_chain_live_confirmed(c) for c in chains)
    assert gate["live_confirmed_chains_count"] == 0
    assert gate["static_hypothesis_chains_count"] == len(chains)

    # Upgrading a finding to tier_a_live_verified in Phase 4.5 flips gate state in final snapshot.
    upgraded = await orch.board.get_finding("f-static-high")
    assert upgraded is not None
    upgraded.verification_tier = "tier_a_live_verified"
    upgraded.verification_status = "live_confirmed"
    await orch.board.add_finding(upgraded)
    snap2 = await orch._snapshot()
    gate2 = snap2.repo_stats["live_confirmation_gate"]
    assert gate2["finding_states"]["f-static-high"] == "confirmed"
    assert gate2["live_confirmed_count"] == 2
    assert gate2["high_critical_needs_review_count"] == 1
    assert gate2["headline_security_score"] == 70


def test_adaptive_role_llm_routing_selection(tmp_path: Path):
    config = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        role_models={
            "hunter_fast": {"model": "fast-hunter"},
            "hunter_deep": {"model": "deep-hunter"},
            "critic_fast": {"model": "fast-critic"},
            "critic_deep": {"model": "deep-critic"},
        },
    )
    base = _TagLLM("default-model")
    orch = AuditOrchestrator(config, base)

    gw_fast_h = orch._gateway_for_adaptive_role(
        ModelRole.HUNTER, slice_priority="P2", slice_type="entrypoint_module", hop_count=1
    )
    gw_deep_h = orch._gateway_for_adaptive_role(
        ModelRole.HUNTER, slice_priority="P0", slice_type="call_chain", hop_count=3
    )
    gw_fast_c = orch._gateway_for_adaptive_role(ModelRole.CRITIC, severity="medium")
    gw_deep_c = orch._gateway_for_adaptive_role(ModelRole.CRITIC, severity="high")
    gw_arb_c = orch._gateway_for_adaptive_role(
        ModelRole.CRITIC, severity="medium", critic_disagreement=True
    )

    assert gw_fast_h.for_role(ModelRole.HUNTER).config.model == "fast-hunter"
    assert gw_deep_h.for_role(ModelRole.HUNTER).config.model == "deep-hunter"
    assert gw_fast_c.for_role(ModelRole.CRITIC).config.model == "fast-critic"
    assert gw_deep_c.for_role(ModelRole.CRITIC).config.model == "deep-critic"
    assert gw_arb_c.for_role(ModelRole.CRITIC).config.model == "deep-critic"


@pytest.mark.asyncio
async def test_agent_tasks_diff_includes_baseline_diff_and_impact_cone():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="diff-owner@example.com",
        hashed_password="x",
        full_name="Owner",
        role="admin",
        is_active=True,
    )
    project = Project(
        id=str(uuid4()),
        name="Diff Demo",
        description="Test repo",
        source_type="zip",
        owner_id=owner.id,
        is_active=True,
    )
    base_task = AgentTask(
        id="t-base",
        project_id=project.id,
        created_by=owner.id,
        status=AgentTaskStatus.COMPLETED,
    )
    curr_task = AgentTask(
        id="t-curr",
        project_id=project.id,
        created_by=owner.id,
        status=AgentTaskStatus.COMPLETED,
        repo_stats={"impact_cone": {"impacted_files": ["app/in_cone.py"]}},
    )
    async with session_factory() as db:
        db.add_all(
            [
                owner,
                project,
                base_task,
                curr_task,
                AgentFinding(
                    id="bf-1",
                    task_id="t-base",
                    vulnerability_type="sql_injection",
                    cwe_id="CWE-89",
                    severity="medium",
                    title="Persistent escalated SQLi",
                    file_path="app/in_cone.py",
                    line_start=10,
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_C_STATIC,
                ),
                AgentFinding(
                    id="bf-fixed",
                    task_id="t-base",
                    vulnerability_type="xss",
                    cwe_id="CWE-79",
                    severity="low",
                    title="Fixed XSS",
                    file_path="app/old.py",
                    line_start=5,
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_C_STATIC,
                ),
                AgentFinding(
                    id="cf-1",
                    task_id="t-curr",
                    vulnerability_type="sql_injection",
                    cwe_id="CWE-89",
                    severity="high",
                    title="Persistent escalated SQLi",
                    file_path="app/in_cone.py",
                    line_start=10,
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_C_STATIC,
                ),
                AgentFinding(
                    id="cf-in",
                    task_id="t-curr",
                    vulnerability_type="ssrf",
                    cwe_id="CWE-918",
                    severity="high",
                    title="New SSRF in cone",
                    file_path="app/in_cone.py",
                    line_start=20,
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_C_STATIC,
                ),
                AgentFinding(
                    id="cf-out",
                    task_id="t-curr",
                    vulnerability_type="path_traversal",
                    cwe_id="CWE-22",
                    severity="medium",
                    title="New traversal outside cone",
                    file_path="app/outside.py",
                    line_start=8,
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_C_STATIC,
                ),
            ]
        )
        await db.commit()

    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def override_db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = lambda: owner

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(
                "/api/v1/agent-tasks/t-curr/diff",
                params={"baseline_task_id": "t-base"},
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["baseline_task_id"] == "t-base"
            assert data["summary"]["persistent_count"] == 1
            assert data["summary"]["new_count"] == 2
            assert data["summary"]["fixed_count"] == 1
            bd = data["baseline_diff"]
            assert bd["summary"] == {
                "new_in_diff": 1,
                "out_of_cone_new": 1,
                "fixed_since_baseline": 1,
                "persistent": 1,
                "regressed": 1,
            }
            assert [f["id"] for f in bd["new_in_diff"]] == ["cf-in"]
            assert [f["id"] for f in bd["out_of_cone_new"]] == ["cf-out"]
            assert [f["id"] for f in bd["fixed_since_baseline"]] == ["bf-fixed"]
            assert [f["id"] for f in bd["regressed"]] == ["cf-1"]
    finally:
        await engine.dispose()
