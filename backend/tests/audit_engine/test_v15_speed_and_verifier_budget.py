"""Unit tests for ShadowLens v15 empirical speed & Verifier stability optimizations."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services.audit_engine import live_authz_prober
from app.services.audit_engine.agents import orchestrator as orch_mod
from app.services.audit_engine.agents.orchestrator import (
    AuditOrchestrator,
    _evaluate_finding_confirmation,
    _should_fast_path_low_info_verifier,
)
from app.services.audit_engine.agents.prompts import (
    HUNTER_SYSTEM_PROMPTS,
    VERIFIER_SYSTEM_PROMPT,
)
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    CandidateFinding,
    EvidenceStep,
)
from app.services.audit_engine.extensions.pack_loader import (
    ALLOWED_PROMPT_ROLES,
    ExternalPack,
    PackSettings,
    load_external_pack,
)
from app.services.audit_engine.framework_truth import (
    ConfigFact,
    FrameworkTruthTable,
    _check_credential_conflicts,
    _digest_value,
    _is_scope_relevant,
    _unique_config_basenames,
)
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_VERIFIED,
    PatchVerificationOutcome,
)
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.review_batcher import group_findings_for_critic
from app.services.audit_engine.runtime import (
    AgentConfig,
    AgentRunner,
    ContextManager,
    ModelRole,
    TaskEventBus,
)
from app.services.audit_engine.runtime.tool_protocol import ToolExecutionResult
from app.services.audit_engine.sandbox import live_stack_deployer
from app.services.audit_engine.second_order_bridge import build_second_order_bridges
from app.services.llm import LLMConfig, LLMProvider, LLMService


class _StubLLM(LLMService):
    def __init__(self, model: str = "stub-model"):
        super().__init__()
        self._config = LLMConfig(LLMProvider.OPENAI, "unused", model, max_tokens=128)


def _step(
    step: int,
    file_path: str,
    role: str = "sink",
    line: int = 1,
    snippet: str = "x = 1",
) -> EvidenceStep:
    return EvidenceStep(
        step=step,
        role=role,
        file_path=file_path,
        line_start=line,
        line_end=line,
        symbol="fn",
        code_snippet=snippet,
        explanation=f"Step {step}",
    )


def _finding(
    finding_id: str,
    severity: str,
    *,
    file_path: str = "app/handler.py",
    critic_verdict: str | None = "accepted",
    verification_tier: str = "unverified",
    verification_status: str | None = None,
    evidence_chain: list[EvidenceStep] | None = None,
    hard_gate_passed: bool = True,
) -> CandidateFinding:
    chain = evidence_chain or [
        _step(1, file_path, role="source", line=1),
        _step(2, file_path, role="sink", line=2),
    ]
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title=f"Finding {finding_id}",
        vulnerability_type="exposure",
        cwe_id="CWE-200",
        severity=severity,
        file_path=file_path,
        line_start=chain[-1].line_start,
        line_end=chain[-1].line_end,
        symbol_name=f"fn_{finding_id}",
        summary=f"Summary {finding_id}",
        evidence_chain=chain,
        hard_gate_passed=hard_gate_passed,
        critic_verdict=critic_verdict,
        verification_tier=verification_tier,
        verification_status=verification_status,
    )


def _make_orchestrator(
    tmp_path: Path,
    *,
    dual_critic_high_severity: bool = False,
    enable_verifier: bool = True,
    external_pack: ExternalPack | None = None,
) -> AuditOrchestrator:
    config = AuditPipelineConfig(
        task_id="task-v15",
        project_root=tmp_path,
        use_sandbox=False,
        enable_verifier=enable_verifier,
        dual_critic_high_severity=dual_critic_high_severity,
    )
    orch = AuditOrchestrator(config, _StubLLM())
    orch.task_dir = tmp_path
    orch.board = AuditBlackboard(config.task_id, tmp_path)
    orch.slices = []
    orch.index = AsyncMock()
    orch.index.file_paths = lambda: []
    if external_pack is not None:
        orch.external_pack = external_pack
    return orch


# ---------------------------------------------------------------------------
# 1. Low/Info Verifier fast-path
# ---------------------------------------------------------------------------


def test_should_fast_path_low_info_verifier_predicate():
    assert _should_fast_path_low_info_verifier({"severity": "low", "critic_verdict": "accepted"})
    assert _should_fast_path_low_info_verifier({"severity": "INFO", "critic_verdict": "downgraded"})
    assert not _should_fast_path_low_info_verifier(
        {"severity": "medium", "critic_verdict": "accepted"}
    )
    assert not _should_fast_path_low_info_verifier(
        {"severity": "high", "critic_verdict": "accepted"}
    )
    assert not _should_fast_path_low_info_verifier(
        {"severity": "critical", "critic_verdict": "accepted"}
    )
    assert not _should_fast_path_low_info_verifier(
        {"severity": "low", "critic_verdict": "rejected_fp"}
    )
    assert not _should_fast_path_low_info_verifier({"severity": "low", "critic_verdict": None})
    assert not _should_fast_path_low_info_verifier(
        {"severity": "low", "critic_verdict": "accepted", "verification_status": "confirmed"}
    )
    assert not _should_fast_path_low_info_verifier(
        {"severity": "info", "critic_verdict": "accepted", "verification_status": "inconclusive"}
    )


async def test_review_verify_fast_paths_low_info_without_sandbox_or_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    orch = _make_orchestrator(tmp_path)
    low_f = _finding("f-low", "low")
    info_f = _finding("f-info", "info", critic_verdict="downgraded")
    await orch.board.add_finding(low_f)
    await orch.board.add_finding(info_f)
    orch.finding_checkpoints[("verifier", "f-low")] = {"stale": True}

    ensure_sandbox = AsyncMock()
    run_agent = AsyncMock()
    save_ckpt = AsyncMock()
    monkeypatch.setattr(orch, "_ensure_verification_sandbox", ensure_sandbox)
    monkeypatch.setattr(orch, "_agent", run_agent)
    monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", save_ckpt)

    await orch._review(verify=True)

    ensure_sandbox.assert_not_awaited()
    run_agent.assert_not_awaited()
    save_ckpt.assert_awaited_once_with("review", "verify_finding")
    assert ("verifier", "f-low") not in orch.finding_checkpoints

    for fid in ("f-low", "f-info"):
        stored = await orch.board.get_finding(fid)
        assert stored is not None
        assert stored.verification_tier == "tier_c_static"
        assert stored.verification_status == "confirmed"
        assert stored.poc_output is None
        assert _evaluate_finding_confirmation(stored.model_dump()) == ("confirmed", True)


async def test_review_verify_mixed_batch_skips_low_info_and_verifies_high_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    orch = _make_orchestrator(tmp_path)
    low_f = _finding("f-low", "low")
    high_f = _finding(
        "f-high",
        "high",
        evidence_chain=[
            _step(1, "app/routes.py", role="source", line=1),
            _step(2, "app/service.py", role="propagator", line=5),
            _step(3, "app/db.py", role="sink", line=9),
        ],
    )
    await orch.board.add_finding(low_f)
    await orch.board.add_finding(high_f)

    ensure_sandbox = AsyncMock()
    agent_calls: list[tuple] = []

    async def fake_agent(role, name, prompt, task, **kwargs):
        agent_calls.append((role, name, kwargs))

    monkeypatch.setattr(orch, "_ensure_verification_sandbox", ensure_sandbox)
    monkeypatch.setattr(orch, "_agent", fake_agent)
    monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", AsyncMock())

    await orch._review(verify=True)

    ensure_sandbox.assert_awaited_once()
    assert len(agent_calls) == 1
    role, _name, kwargs = agent_calls[0]
    assert role == ModelRole.VERIFIER
    assert kwargs["finding_ids"] == ["f-high"]
    assert kwargs["iterations"] == 18
    assert kwargs["max_extension_iterations"] == 4

    # Low finding is statically confirmed; high finding still requires live confirmation gate.
    stored_low = await orch.board.get_finding("f-low")
    stored_high = await orch.board.get_finding("f-high")
    assert stored_low is not None and stored_high is not None
    assert _evaluate_finding_confirmation(stored_low.model_dump()) == ("confirmed", True)
    assert _evaluate_finding_confirmation(stored_high.model_dump()) == ("needs_review", False)


async def test_review_one_direct_verify_fast_paths_low_info(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    orch = _make_orchestrator(tmp_path)
    low_f = _finding("f-low-direct", "low")
    await orch.board.add_finding(low_f)
    run_agent = AsyncMock()
    monkeypatch.setattr(orch, "_agent", run_agent)

    updated = await orch._review_one(low_f.model_dump(), verify=True, candidate_tests={})

    run_agent.assert_not_awaited()
    assert updated is not None
    assert updated["verification_tier"] == "tier_c_static"
    assert updated["verification_status"] == "confirmed"
    assert updated["poc_output"] is None


async def test_streaming_critic_worker_fast_paths_low_info_without_verifier_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    orch = _make_orchestrator(tmp_path)
    low_f = _finding("f-stream-low", "low", file_path="app.py", critic_verdict=None)
    await orch.board.add_finding(low_f)

    verifier_calls: list[str] = []

    async def fake_review_one(finding, *, verify, candidate_tests):
        if verify:
            verifier_calls.append(finding["finding_id"])
            return finding
        stored = await orch.board.get_finding(finding["finding_id"])
        assert stored is not None
        stored.critic_verdict = "accepted"
        return (await orch.board.add_finding(stored)).model_dump()

    monkeypatch.setattr(orch, "_review_one", fake_review_one)
    monkeypatch.setattr(orch, "_ensure_verification_sandbox", AsyncMock())
    monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", AsyncMock())

    await orch._hunters(streaming=True)

    assert verifier_calls == []
    stored = await orch.board.get_finding("f-stream-low")
    assert stored is not None
    assert stored.verification_tier == "tier_c_static"
    assert stored.verification_status == "confirmed"
    assert stored.poc_output is None


# ---------------------------------------------------------------------------
# 2. Adaptive Verifier budget (14 / 18 + 4) & offline-dep prompt fast-fail
# ---------------------------------------------------------------------------


def test_verifier_iteration_budget_adaptive_rules(tmp_path: Path):
    orch = _make_orchestrator(tmp_path)
    two_step_same_file = [
        _step(1, "app.py", role="source", line=1),
        _step(2, "app.py", role="sink", line=2),
    ]
    three_step_same_file = [
        _step(1, "app.py", role="source", line=1),
        _step(2, "app.py", role="propagator", line=3),
        _step(3, "app.py", role="sink", line=5),
    ]
    two_file_chain = [
        _step(1, "routes.py", role="source", line=1),
        _step(2, "db.py", role="sink", line=4),
    ]

    assert orch._verifier_iteration_budget(
        _finding("m1", "medium", evidence_chain=two_step_same_file).model_dump()
    ) == (14, 4)
    assert orch._verifier_iteration_budget(
        _finding("m2", "medium", evidence_chain=three_step_same_file).model_dump()
    ) == (14, 4)
    assert orch._verifier_iteration_budget(
        _finding("h1", "high", evidence_chain=two_step_same_file).model_dump()
    ) == (14, 4)
    assert orch._verifier_iteration_budget(
        _finding("h2", "high", evidence_chain=three_step_same_file).model_dump()
    ) == (18, 4)
    assert orch._verifier_iteration_budget(
        _finding("c1", "critical", evidence_chain=two_file_chain).model_dump()
    ) == (18, 4)


def test_verifier_prompt_contains_offline_dep_fast_fail_guidance():
    prompt = VERIFIER_SYSTEM_PROMPT
    for signature in (
        "Cannot find module",
        "no required module provides",
        "Non-resolvable parent POM",
        "ModuleNotFoundError",
    ):
        assert signature in prompt
    assert "tier_b_script" in prompt
    assert "tier_c_static" in prompt
    assert "reproduction_steps" in prompt
    assert "poc_script" in prompt
    assert "ManagedLiveStack" in prompt
    assert "omit `poc_output`" in prompt


# ---------------------------------------------------------------------------
# 3. Dual-Critic scope discipline (critical/high only)
# ---------------------------------------------------------------------------


def test_should_use_dual_critic_strictly_high_and_critical_only(tmp_path: Path):
    orch_enabled = _make_orchestrator(tmp_path, dual_critic_high_severity=True)
    assert orch_enabled._should_use_dual_critic({"severity": "critical"}) is True
    assert orch_enabled._should_use_dual_critic({"severity": "HIGH"}) is True
    for sev in ("medium", "low", "info", "", None):
        assert orch_enabled._should_use_dual_critic({"severity": sev}) is False

    orch_disabled = _make_orchestrator(tmp_path, dual_critic_high_severity=False)
    for sev in ("critical", "high", "medium", "low", "info"):
        assert orch_disabled._should_use_dual_critic({"severity": sev}) is False


async def test_dual_critic_spawns_only_for_critical_high_in_mixed_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    orch = _make_orchestrator(tmp_path, dual_critic_high_severity=True)
    items = [
        _finding("f-crit", "critical", file_path="a.py", critic_verdict=None),
        _finding("f-high", "high", file_path="a.py", critic_verdict=None),
        _finding("f-med", "medium", file_path="a.py", critic_verdict=None),
        _finding("f-low", "low", file_path="a.py", critic_verdict=None),
        _finding("f-info", "info", file_path="a.py", critic_verdict=None),
    ]
    for item in items:
        await orch.board.add_finding(item)

    dual_calls: list[str] = []
    single_calls: list[list[str]] = []

    async def fake_dual(finding, task, live_board, base_prompt):
        dual_calls.append(finding["finding_id"])
        return finding

    async def fake_agent(role, name, prompt, task, **kwargs):
        assert role == ModelRole.CRITIC
        single_calls.append(list(kwargs["finding_ids"]))

    monkeypatch.setattr(orch, "_run_dual_critic", fake_dual)
    monkeypatch.setattr(orch, "_agent", fake_agent)
    monkeypatch.setattr(orch, "_save_orchestrator_checkpoint", AsyncMock())

    # Batcher isolates critical/high singletons and batches medium/low/info together.
    batches = group_findings_for_critic(
        [i.model_dump() for i in items],
        dual_critic_high_severity=True,
        max_batch_size=4,
    )
    assert len(batches) == 3
    await orch._review(verify=False)
    assert sorted(dual_calls) == ["f-crit", "f-high"]
    # _review orders batchable findings by severity descending (med > low > info).
    assert single_calls == [["f-med", "f-low", "f-info"]]

    # Even if a mixed batch reaches _review_critic_batch directly, dual-critic stays high/critical only.
    dual_calls.clear()
    single_calls.clear()
    await orch._review_critic_batch([i.model_dump() for i in items], candidate_tests={})
    assert sorted(dual_calls) == ["f-crit", "f-high"]
    assert sorted(fid for ids in single_calls for fid in ids) == ["f-info", "f-low", "f-med"]


# ---------------------------------------------------------------------------
# 4. External hunter prompt fallback for Wave 14A/14B slice types
# ---------------------------------------------------------------------------


def test_resolve_hunter_prompt_inherits_external_override_for_v14_slice_types(tmp_path: Path):
    pack_dir = tmp_path / "ext_pack"
    (pack_dir / "prompts").mkdir(parents=True)
    (pack_dir / "pack.yaml").write_text(
        """
pack_id: v15-test-pack
version: "1.0.0"
prompts:
  hunter.entrypoint_module:
    file: prompts/hunter.md
    mode: append
""",
        encoding="utf-8",
    )
    (pack_dir / "prompts" / "hunter.md").write_text("ORG_SENTINEL_GUIDANCE", encoding="utf-8")
    pack = load_external_pack(
        PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=True)
    )
    orch = _make_orchestrator(tmp_path, external_pack=pack)

    for slice_type in ("entrypoint_module", "business_logic", "second_order", "call_chain"):
        base = HUNTER_SYSTEM_PROMPTS[slice_type]
        resolved = orch._resolve_hunter_prompt(slice_type, base)
        assert resolved.is_external is True
        assert resolved.content.startswith(base)
        assert "ORG_SENTINEL_GUIDANCE" in resolved.content

    # Explicitly selectable role omitted from pack.yaml stays built-in.
    sast_resolved = orch._resolve_hunter_prompt(
        "sast_cluster", HUNTER_SYSTEM_PROMPTS["sast_cluster"]
    )
    assert sast_resolved.is_external is False
    assert sast_resolved.content == HUNTER_SYSTEM_PROMPTS["sast_cluster"]

    # Inert pack leaves all slice types untouched.
    inert_orch = _make_orchestrator(tmp_path, external_pack=ExternalPack.inert())
    bl_inert = inert_orch._resolve_hunter_prompt(
        "business_logic", HUNTER_SYSTEM_PROMPTS["business_logic"]
    )
    assert bl_inert.is_external is False
    assert bl_inert.content == HUNTER_SYSTEM_PROMPTS["business_logic"]

    # Sanity check: exported module reference stays valid for monkeypatch users.
    assert orch_mod._VERIFIER_BASE_ITERATIONS == 14
    assert orch_mod._VERIFIER_HIGH_MULTIHOP_ITERATIONS == 18
    assert orch_mod._VERIFIER_EXTENSION_ITERATIONS == 4


# ---------------------------------------------------------------------------
# 5. Wave 2 audit fixes (H4, M3, M4, M5, M13 wiring, L3, L4, L5)
# ---------------------------------------------------------------------------


@dataclass
class _SGNode:
    file_path: str
    name: str
    qualified_name: str
    line_start: int
    line_end: int
    is_entrypoint: bool = False


@dataclass
class _SGEdge:
    src_id: str
    dst_id: str


class _MiniSupergraph:
    def __init__(self) -> None:
        self.symbols: dict[str, _SGNode] = {}
        self.by_file: dict[str, list[str]] = {}
        self.in_edges: dict[str, list[_SGEdge]] = {}

    def add_symbol(self, sid: str, node: _SGNode) -> None:
        self.symbols[sid] = node
        self.by_file.setdefault(node.file_path, []).append(sid)
        self.in_edges.setdefault(sid, [])

    def add_edge(self, src_id: str, dst_id: str) -> None:
        self.in_edges.setdefault(dst_id, []).append(_SGEdge(src_id=src_id, dst_id=dst_id))


def _write_repo_file(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def test_h4_mybatis_xml_uses_supergraph_lazy_fallback_and_no_table_bleed(tmp_path: Path):
    _write_repo_file(
        tmp_path,
        "src/main/resources/mapper/SysJobMapper.xml",
        """<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="com.app.mapper.SysJobMapper">
  <insert id="insertViaSupergraph">
    INSERT INTO sys_job (invoke_target) VALUES (#{invokeTarget})
  </insert>
  <insert id="insertViaFallback">
    INSERT INTO sys_job (invoke_target) VALUES (#{invokeTarget})
  </insert>
  <insert id="insertBgOnly">
    INSERT INTO sys_job (invoke_target) VALUES (#{invokeTarget})
  </insert>
  <insert id="insertOrphan">
    INSERT INTO sys_job (invoke_target) VALUES (#{invokeTarget})
  </insert>
</mapper>
""",
    )
    # Unrelated Java write on the same table sys_job must NOT taint internal/orphan XML writes.
    _write_repo_file(
        tmp_path,
        "src/main/java/com/app/controller/JobController.java",
        """package com.app.controller;
public class JobController {
    private SysJobGateway jobGateway;
    private JdbcTemplate jdbcTemplate;
    @PostMapping("/jobs/java")
    public void saveDirect(String target) {
        jdbcTemplate.update("INSERT INTO sys_job (invoke_target) VALUES (?)", target);
    }
    @PostMapping("/jobs/fallback")
    public void saveFallback(SysJob job) {
        jobGateway.insertViaFallback(job);
    }
    @PostMapping("/jobs/sg")
    public void saveSupergraph(SysJob job) {
        jobGateway.insertViaSupergraph(job);
    }
}
""",
    )
    _write_repo_file(
        tmp_path,
        "src/main/java/com/app/internal/AsyncFactory.java",
        """package com.app.internal;
public class AsyncFactory {
    private SysJobGateway jobGateway;
    public void recordJob(SysJob job) {
        jobGateway.insertBgOnly(job);
    }
}
""",
    )

    sg = _MiniSupergraph()
    sg.add_symbol(
        "ctrl_sg",
        _SGNode(
            "src/main/java/com/app/controller/JobController.java",
            "saveSupergraph",
            "com.app.controller.JobController.saveSupergraph",
            13,
            16,
            is_entrypoint=True,
        ),
    )
    sg.add_symbol(
        "mapper_sg",
        _SGNode(
            "src/main/java/com/app/mapper/SysJobMapper.java",
            "insertViaSupergraph",
            "com.app.mapper.SysJobMapper.insertViaSupergraph",
            4,
            4,
        ),
    )
    sg.add_edge("ctrl_sg", "mapper_sg")
    sg.add_symbol(
        "bg_fn",
        _SGNode(
            "src/main/java/com/app/internal/AsyncFactory.java",
            "recordJob",
            "com.app.internal.AsyncFactory.recordJob",
            4,
            6,
        ),
    )
    sg.add_symbol(
        "mapper_bg",
        _SGNode(
            "src/main/java/com/app/mapper/SysJobMapper.java",
            "insertBgOnly",
            "com.app.mapper.SysJobMapper.insertBgOnly",
            6,
            6,
        ),
    )
    sg.add_edge("bg_fn", "mapper_bg")

    route_matrix = {
        "routes": [
            {
                "method": "POST",
                "path": "/jobs/java",
                "file_path": "src/main/java/com/app/controller/JobController.java",
                "line": 5,
                "handler": "saveDirect",
            },
            {
                "method": "POST",
                "path": "/jobs/fallback",
                "file_path": "src/main/java/com/app/controller/JobController.java",
                "line": 9,
                "handler": "saveFallback",
            },
            {
                "method": "POST",
                "path": "/jobs/sg",
                "file_path": "src/main/java/com/app/controller/JobController.java",
                "line": 13,
                "handler": "saveSupergraph",
            },
        ]
    }
    report = build_second_order_bridges(tmp_path, route_matrix=route_matrix, call_supergraph=sg)
    by_sym = {w.symbol: w for w in report.writes if w.file_path.endswith("SysJobMapper.xml")}

    assert by_sym["SysJobMapper.insertViaSupergraph"].external_writable is True
    assert by_sym["SysJobMapper.insertViaSupergraph"].writer_routes == ["POST /jobs/sg"]
    assert by_sym["SysJobMapper.insertViaFallback"].external_writable is True
    assert by_sym["SysJobMapper.insertViaFallback"].writer_routes == ["POST /jobs/fallback"]
    assert by_sym["SysJobMapper.insertBgOnly"].external_writable is False
    assert by_sym["SysJobMapper.insertBgOnly"].writer_routes == []
    assert by_sym["SysJobMapper.insertOrphan"].external_writable is False
    assert by_sym["SysJobMapper.insertOrphan"].writer_routes == []


def test_m3_accept_turn_nudges_during_extension_iterations():
    cfg = AgentConfig(
        agent_id="a-m3",
        task_id="t-m3",
        role=ModelRole.HUNTER,
        name="Hunter",
        system_prompt="sys",
        max_iterations=5,
        max_extension_iterations=4,
        stall_limit=3,
        require_terminal_tool=True,
    )
    runner = AgentRunner(
        cfg,
        SimpleNamespace(budget=SimpleNamespace()),  # type: ignore[arg-type]
        TaskEventBus("t-m3"),
        context=ContextManager("sys", "user"),
    )
    runner._state.extensions_used = 2
    runner._state.iterations = (
        5  # _accept_turn increments to 6: past max (5), below effective cap (7)
    )

    runner._accept_turn({"content": "Not done yet", "tool_calls": []})
    assert runner._state.terminal is False
    assert runner._state.iterations == 6
    assert runner._state.text_nudges == 1
    assert "calling" in runner.context.messages[-1]["content"]

    runner._accept_turn({"content": "Final summary", "tool_calls": []})  # increments to 7 == 5 + 2
    assert runner._state.iterations == 7
    assert runner._state.terminal is True


async def test_l3_seen_cross_file_hops_retains_up_to_512_entries():
    cfg = AgentConfig(
        agent_id="a-l3",
        task_id="t-l3",
        role=ModelRole.VERIFIER,
        name="Verifier",
        system_prompt="sys",
        max_iterations=18,
        max_extension_iterations=4,
    )
    runner = AgentRunner(
        cfg,
        SimpleNamespace(budget=SimpleNamespace()),  # type: ignore[arg-type]
        TaskEventBus("t-l3"),
        context=ContextManager("sys", "user"),
    )
    runner._state.iterations = 17
    paths = [f"pkg/mod_{i:03d}.py" for i in range(120)]
    for batch_idx in range(3):
        chunk = paths[batch_idx * 40 : (batch_idx + 1) * 40]
        call = {"id": f"c{batch_idx}", "function": {"name": "trace_call_chain", "arguments": "{}"}}
        runner._state.pending = [call]
        payload = {"results": [{"file_path": p} for p in chunk]}
        await runner._record(call, ToolExecutionResult(content=json.dumps(payload)))

    assert len(runner._state.seen_cross_file_hops) == 120
    assert runner._state.extensions_used == 2

    # Re-observing entries beyond index 64 must NOT trigger another extension.
    call_repeat = {"id": "c_repeat", "function": {"name": "trace_call_chain", "arguments": "{}"}}
    runner._state.pending = [call_repeat]
    runner._state.iterations = 19
    repeat_payload = {"results": [{"file_path": p} for p in paths[80:]]}
    await runner._record(call_repeat, ToolExecutionResult(content=json.dumps(repeat_payload)))
    assert runner._state.extensions_used == 2

    # Cap is enforced at 512 matching seen_read_calls.
    for batch_idx in range(12):
        chunk = [f"extra/file_{batch_idx:02d}_{i:02d}.py" for i in range(40)]
        call_extra = {
            "id": f"e{batch_idx}",
            "function": {"name": "trace_call_chain", "arguments": "{}"},
        }
        runner._state.pending = [call_extra]
        payload = {"results": [{"file_path": p} for p in chunk]}
        await runner._record(call_extra, ToolExecutionResult(content=json.dumps(payload)))
    assert len(runner._state.seen_cross_file_hops) == 512


def _cred_fact(key: str, value: str, file_path: str, line: int, *, is_secret: bool) -> ConfigFact:
    return ConfigFact(
        key=key,
        value_masked="***" if is_secret else value,
        value_hash=_digest_value(value, ""),
        is_secret=is_secret,
        file_path=file_path,
        line_start=line,
        framework="spring_boot",
    )


def test_m4_m5_credential_scope_relevance_and_unique_basename_boundary():
    table = FrameworkTruthTable(
        config_facts=[
            _cred_fact(
                "svc_a.druid.loginUsername", "admin", "svc-a/application.yml", 1, is_secret=False
            ),
            _cred_fact(
                "svc_a.druid.loginPassword",
                "alpha-pass",
                "svc-a/application.yml",
                2,
                is_secret=True,
            ),
            _cred_fact(
                "svc_b.druid.loginUsername", "admin", "svc-b/application.yml", 1, is_secret=False
            ),
            _cred_fact(
                "svc_b.druid.loginPassword", "beta-pass", "svc-b/application.yml", 2, is_secret=True
            ),
            _cred_fact(
                "unique.druid.loginPassword", "gamma-pass", "only/special.yml", 1, is_secret=True
            ),
        ]
    )
    unique_names = _unique_config_basenames(table)
    assert "application.yml" not in unique_names
    assert "special.yml" in unique_names

    # M5: Normalized repo-relative match works; non-unique basename & missing '/' boundary do not.
    assert _is_scope_relevant(
        "svc_a.druid", "svc-a/application.yml", r".\svc-a\application.yml", "", unique_names
    )
    assert not _is_scope_relevant(
        "svc_b.druid", "svc-b/application.yml", "svc-a/application.yml", "", unique_names
    )
    assert not _is_scope_relevant(
        "unique.druid", "only/special.yml", "other/my-special.yml", "", unique_names
    )
    assert _is_scope_relevant(
        "unique.druid", "only/special.yml", "other/special.yml", "", unique_names
    )

    # M4: Same username ('admin') across svc-a and svc-b must NOT flag svc-b when claim is scoped to svc-a.
    claim = "Default login credential admin:alpha-pass exposed on svc-a."
    no_conflict = _check_credential_conflicts(claim, claim.lower(), "svc-a/application.yml", table)
    assert no_conflict == []

    bad_claim = "Default login credential admin:wrong-pass exposed on svc-a."
    conflicts = _check_credential_conflicts(
        bad_claim, bad_claim.lower(), "svc-a/application.yml", table
    )
    assert len(conflicts) == 1
    assert conflicts[0].file_path == "svc-a/application.yml"


async def test_m13_orchestrator_wires_live_authz_prober_fix_code_and_sessions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    assert orch_mod.provision_multirole_sessions is live_authz_prober.provision_multirole_sessions
    assert (
        orch_mod.provision_multirole_sessions
        is not live_stack_deployer.provision_multirole_sessions
    )

    orch = _make_orchestrator(tmp_path)
    orch._baseline_had_sandbox = True
    orch.config.live_verification = {"mode": "managed_stack"}
    orch.repo_stats["blind_live_reproduction"] = {"mode": "managed_stack", "attempted": 1}
    sentinel_sessions = object()
    orch._live_sessions = sentinel_sessions

    unified_diff = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    snapshot = {
        "findings": {
            "f-fix-code": {
                "finding_id": "f-fix-code",
                "severity": "high",
                "verification_tier": "tier_a_live_verified",
                "critic_verdict": "accepted",
                "fix_diff": "",
                "fix_code": unified_diff,
            },
            "f-non-diff": {
                "finding_id": "f-non-diff",
                "severity": "high",
                "verification_tier": "tier_a_live_verified",
                "critic_verdict": "accepted",
                "fix_diff": "",
                "fix_code": "return sanitize(x)",
            },
        }
    }
    monkeypatch.setattr(orch.board, "to_snapshot", AsyncMock(return_value=snapshot))

    seen: dict[str, object] = {}

    def fake_auto_verify(findings, repo_root, *, max_auto=5, **kwargs):
        seen["ids"] = [f["finding_id"] for f in findings]
        seen["max_auto"] = max_auto
        seen["sessions"] = kwargs.get("sessions")
        return {
            "f-fix-code": PatchVerificationOutcome(
                finding_id="f-fix-code",
                patch_status=PATCH_VERIFIED,
                before_exploit_succeeded=True,
                after_exploit_blocked=True,
                tests_passed=True,
                summary_excerpt="ok",
            )
        }

    monkeypatch.setattr(orch_mod, "auto_verify_top_patches", fake_auto_verify)
    await orch._run_auto_patch_verification()

    assert seen["ids"] == ["f-fix-code"]
    assert seen["max_auto"] == 3
    assert seen["sessions"] is sentinel_sessions


async def test_l4_review_one_fast_paths_low_info_before_digest_and_packet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    orch = _make_orchestrator(tmp_path)
    low_f = _finding("f-low-l4", "low")
    await orch.board.add_finding(low_f)

    render_digest = AsyncMock(side_effect=AssertionError("render_prompt_digest must not run"))
    packet = AsyncMock(side_effect=AssertionError("_packet must not run"))
    monkeypatch.setattr(orch.board, "render_prompt_digest", render_digest)
    monkeypatch.setattr(orch, "_packet", packet)

    updated = await orch._review_one(low_f.model_dump(), verify=True, candidate_tests={})
    assert updated is not None
    assert updated["verification_tier"] == "tier_c_static"
    assert updated["verification_status"] == "confirmed"
    render_digest.assert_not_awaited()
    packet.assert_not_awaited()


def test_l5_pack_loader_allows_v14_hunter_roles_directly(tmp_path: Path):
    for role in ("hunter.call_chain", "hunter.second_order", "hunter.business_logic"):
        assert role in ALLOWED_PROMPT_ROLES

    pack_dir = tmp_path / "v15_role_pack"
    (pack_dir / "prompts").mkdir(parents=True)
    (pack_dir / "pack.yaml").write_text(
        """
pack_id: v15-roles-pack
version: "1.0.0"
prompts:
  hunter.call_chain:
    file: prompts/call_chain.md
    mode: append
  hunter.second_order:
    file: prompts/second_order.md
    mode: append
  hunter.business_logic:
    file: prompts/business_logic.md
    mode: append
""",
        encoding="utf-8",
    )
    for stem in ("call_chain", "second_order", "business_logic"):
        (pack_dir / "prompts" / f"{stem}.md").write_text(f"CUSTOM_{stem.upper()}", encoding="utf-8")

    pack = load_external_pack(
        PackSettings(SHADOWLENS_PACK_DIR=str(pack_dir), SHADOWLENS_PACK_FAIL_CLOSED=True)
    )
    orch = _make_orchestrator(tmp_path, external_pack=pack)
    for slice_type in ("call_chain", "second_order", "business_logic"):
        resolved = orch._resolve_hunter_prompt(slice_type, HUNTER_SYSTEM_PROMPTS[slice_type])
        assert resolved.is_external is True
        assert f"CUSTOM_{slice_type.upper()}" in resolved.content
