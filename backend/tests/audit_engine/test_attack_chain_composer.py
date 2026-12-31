"""Tests for AttackChainComposer, orchestrator guards/budgets/arbitration, and redundant read loop guard."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel, Field

from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.attack_chain_composer import (
    classify_capability_primitive,
    compose_attack_chains,
)
from app.services.audit_engine.blackboard import AuditBlackboard, AuditSlice, CandidateFinding
from app.services.audit_engine.blackboard.models import EvidenceStep
from app.services.audit_engine.call_chain_engine import TracedCallChain
from app.services.audit_engine.pipeline import AuditPipelineConfig
from app.services.audit_engine.runtime import (
    AgentConfig,
    AgentRunner,
    BaseAuditTool,
    LLMGateway,
    TaskEventBus,
    ToolExecutionResult,
)
from app.services.llm.types import LLMConfig, LLMProvider


def _make_finding(**overrides) -> CandidateFinding:
    base = {
        "finding_id": "f-1",
        "author_agent_id": "hunter-1",
        "title": "Sample vulnerability",
        "vulnerability_type": "sql_injection",
        "cwe_id": "CWE-89",
        "severity": "high",
        "file_path": "src/app/service.py",
        "line_start": 10,
        "line_end": 12,
        "symbol_name": "run_query",
        "summary": "Unsanitized SQL query",
        "hard_gate_passed": True,
        "critic_verdict": "accepted",
        "verification_tier": "tier_c_static",
        "verification_status": "static_reviewed",
        "evidence_chain": [],
    }
    base.update(overrides)
    return CandidateFinding(**base)


def test_compose_sqli_to_rce_sharing_sys_job_supported_and_confirmed():
    sqli = _make_finding(
        finding_id="f-sqli",
        title="SQL injection in SysJobMapper",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="mod-system/src/main/java/com/example/system/SysJobMapper.java",
        line_start=42,
        line_end=45,
        symbol_name="updateJob",
        summary="Unparameterized SQL UPDATE sys_job SET invoke_target = ...",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="mod-system/src/main/java/com/example/system/SysJobMapper.java",
                line_start=42,
                line_end=45,
                symbol="updateJob",
                code_snippet='stmt.executeUpdate("UPDATE sys_job SET invoke_target = \'" + val + "\'");',
                explanation="Writes attacker-controlled target string into sys_job table.",
            )
        ],
    )
    rce = _make_finding(
        finding_id="f-rce",
        title="Unsafe reflection execution in Quartz JobInvokeUtil",
        vulnerability_type="unsafe_reflection",
        cwe_id="CWE-470",
        severity="high",
        file_path="mod-quartz/src/main/java/com/example/quartz/JobInvokeUtil.java",
        line_start=88,
        line_end=92,
        symbol_name="invokeMethod",
        summary="Loads invoke_target from sys_job and invokes via Class.forName().getMethod().invoke().",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="mod-quartz/src/main/java/com/example/quartz/JobInvokeUtil.java",
                line_start=88,
                line_end=92,
                symbol="invokeMethod",
                code_snippet="Class.forName(beanName).getMethod(methodName).invoke(bean);",
                explanation="Executes reflective method read from sys_job row.",
            )
        ],
    )

    chains = compose_attack_chains([sqli, rce], output_language="en-US")
    assert len(chains) == 1
    chain = chains[0]
    assert chain["chain_id"] == "comp-001"
    assert chain["chain_confidence"] == "supported"
    assert chain["composite_severity"] == "critical"
    assert chain["primitives"] == ["db_write_sqli", "code_exec_rce"]
    assert chain["finding_ids"] == ["f-sqli", "f-rce"]
    assert "sys_job" in chain["shared_assets"]
    assert chain["unproven_assumptions"] == []
    assert [s["step"] for s in chain["steps"]] == [1, 2]
    assert chain["steps"][0]["evidence_refs"] == [
        "mod-system/src/main/java/com/example/system/SysJobMapper.java:42"
    ]
    # Individual severities are never mutated.
    assert sqli.severity == "high"
    assert rce.severity == "high"
    assert [s["severity"] for s in chain["steps"]] == ["high", "high"]

    # When both findings are dynamically verified, chain confidence becomes "confirmed".
    sqli_dyn = sqli.model_copy(
        update={"verification_tier": "tier_a_poc", "verification_status": "confirmed"}
    )
    rce_dyn = rce.model_copy(
        update={"verification_tier": "tier_b_script", "verification_status": "confirmed"}
    )
    confirmed_chains = compose_attack_chains([sqli_dyn, rce_dyn], output_language="zh-CN")
    assert len(confirmed_chains) == 1
    assert confirmed_chains[0]["chain_confidence"] == "confirmed"
    assert "sys_job" in confirmed_chains[0]["shared_assets"]
    assert "高置信组合攻击链" in confirmed_chains[0]["narrative"]


def test_compose_file_write_to_rce_without_shared_asset_is_candidate_and_preserves_severities():
    file_write = _make_finding(
        finding_id="f-write",
        title="Unrestricted avatar upload write",
        vulnerability_type="file_upload",
        cwe_id="CWE-434",
        severity="medium",
        file_path="src/avatars/uploader.py",
        line_start=20,
        line_end=24,
        symbol_name="save_avatar",
        summary="Saves uploaded file without extension check.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="src/avatars/uploader.py",
                line_start=22,
                line_end=22,
                symbol="save_avatar",
                code_snippet="open(dest_path, 'wb').write(raw_bytes)",
                explanation="Writes uploaded content to disk.",
            )
        ],
    )
    rce = _make_finding(
        finding_id="f-exec",
        title="Command injection in diagnostics tool",
        vulnerability_type="command_injection",
        cwe_id="CWE-78",
        severity="high",
        file_path="src/diagnostics/runner.py",
        line_start=50,
        line_end=53,
        symbol_name="run_diag",
        summary="Runs host diagnostics command.",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="src/diagnostics/runner.py",
                line_start=52,
                line_end=52,
                symbol="run_diag",
                code_snippet="subprocess.run(cmd, shell=True)",
                explanation="Executes shell command.",
            )
        ],
    )
    snapshot_before = (deepcopy(file_write.model_dump()), deepcopy(rce.model_dump()))

    chains = compose_attack_chains([file_write, rce], output_language="en-US")
    assert len(chains) == 1
    chain = chains[0]
    assert chain["chain_confidence"] == "candidate"
    assert chain["shared_assets"] == []
    assert len(chain["unproven_assumptions"]) >= 1
    assert "f-write" in chain["unproven_assumptions"][0]
    assert "f-exec" in chain["unproven_assumptions"][0]
    # Candidate chains do NOT inflate composite_severity beyond max individual severity,
    # and NEVER mutate individual finding severities.
    assert chain["composite_severity"] == "high"
    assert file_write.model_dump() == snapshot_before[0]
    assert rce.model_dump() == snapshot_before[1]
    assert [s["severity"] for s in chain["steps"]] == ["medium", "high"]


def test_compose_excludes_rejected_fp_duplicates_and_caps_at_12():
    fp_auth = _make_finding(
        finding_id="f-fp",
        title="Auth bypass (rejected FP)",
        vulnerability_type="auth_bypass",
        cwe_id="CWE-287",
        severity="critical",
        file_path="src/auth/login.py",
        line_start=10,
        line_end=15,
        critic_verdict="rejected_fp",
    )
    dup_a = _make_finding(
        finding_id="f-dup-a",
        title="SQLi in billing query",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="src/billing/repo.py",
        line_start=30,
        line_end=35,
        summary="UPDATE sys_job SET x = y",
    )
    dup_b = _make_finding(
        finding_id="f-dup-b",
        title="Duplicate RCE label on same line range",
        vulnerability_type="code_injection",
        cwe_id="CWE-94",
        severity="medium",
        file_path="src/billing/repo.py",
        line_start=32,
        line_end=34,
        summary="Same lines as dup_a referencing sys_job",
    )
    chains = compose_attack_chains([fp_auth, dup_a, dup_b])
    assert chains == []

    # Verify 3-hop chain and max_chains=12 cap.
    many_findings = [
        _make_finding(
            finding_id=f"f-auth-{i}",
            title=f"Auth bypass {i}",
            vulnerability_type="auth_bypass",
            cwe_id="CWE-287",
            severity="high",
            file_path=f"billing/auth_{i}.py",
            line_start=10 + i,
            line_end=10 + i,
            summary="Bypass on /admin/jobs endpoint",
        )
        for i in range(5)
    ] + [
        _make_finding(
            finding_id=f"f-rce-{j}",
            title=f"RCE {j}",
            vulnerability_type="command_injection",
            cwe_id="CWE-78",
            severity="high",
            file_path=f"billing/exec_{j}.py",
            line_start=40 + j,
            line_end=40 + j,
            summary="Exec on /admin/jobs endpoint",
        )
        for j in range(5)
    ]
    capped = compose_attack_chains(many_findings)
    assert len(capped) == 12
    assert [c["chain_id"] for c in capped] == [f"comp-{i:03d}" for i in range(1, 13)]
    assert (
        classify_capability_primitive({"cwe_id": "CWE-22", "title": "Arbitrary file download"})
        == "file_read_ssrf"
    )
    assert (
        classify_capability_primitive({"cwe_id": "CWE-22", "title": "Arbitrary file upload write"})
        == "file_write"
    )


async def test_auto_dual_proof_guard_skips_static_curl_templates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    board = AuditBlackboard("t-dp-guard", tmp_path)
    curl_template = (
        "curl -X POST 'http://<TARGET_HOST>/api/job' "
        "-H 'Cookie: <SESSION_COOKIE>' -d 'target=<PARAM_VALUE>'"
    )
    py_poc = "print('SHADOWLENS_VULN_CONFIRMED')\n"
    fix_diff = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-old\n+new\n"

    # 1. tier_c_static with curl template -> MUST be skipped.
    await board.add_finding(
        _make_finding(
            finding_id="f-static-curl",
            verification_tier="tier_c_static",
            verification_status="confirmed",
            poc_script=curl_template,
            fix_diff=fix_diff,
            verification_artifact={
                "kind": "static_request_template",
                "not_executed": True,
                "format": "curl",
                "curl_command": curl_template,
                "http_raw": None,
                "expected_observation": "HTTP 200",
                "evidence_refs": ["app.py:10"],
                "sandbox_provenance": None,
            },
        )
    )
    # 2. unverified with script -> MUST be skipped.
    await board.add_finding(
        _make_finding(
            finding_id="f-unverified",
            file_path="src/app/other.py",
            line_start=20,
            verification_tier="unverified",
            verification_status="confirmed",
            poc_script=py_poc,
            fix_diff=fix_diff,
        )
    )
    # 3. tier_a_poc marked not_executed=True -> MUST be skipped.
    await board.add_finding(
        _make_finding(
            finding_id="f-not-exec",
            file_path="src/app/third.py",
            line_start=30,
            verification_tier="tier_a_poc",
            verification_status="confirmed",
            poc_script=py_poc,
            fix_diff=fix_diff,
            verification_artifact={
                "kind": "sandbox_executed",
                "not_executed": True,
                "format": "script",
                "curl_command": None,
                "http_raw": None,
                "expected_observation": None,
                "evidence_refs": ["src/app/third.py:30"],
                "sandbox_provenance": None,
            },
        )
    )
    # 4. Genuine dynamic tier_a_poc -> MUST run.
    await board.add_finding(
        _make_finding(
            finding_id="f-dynamic-real",
            file_path="src/app/real.py",
            line_start=40,
            verification_tier="tier_a_poc",
            verification_status="confirmed",
            poc_script=py_poc,
            fix_diff=fix_diff,
            verification_artifact={
                "kind": "sandbox_executed",
                "not_executed": False,
                "format": "script",
                "curl_command": None,
                "http_raw": None,
                "expected_observation": None,
                "evidence_refs": ["src/app/real.py:40"],
                "sandbox_provenance": {"tool": "sandbox_exec"},
            },
        )
    )

    executed_scripts: list[str] = []

    def _fake_dual_proof(root, patch_text, poc_script, poc_language="python"):
        del root, patch_text, poc_language
        executed_scripts.append(poc_script)
        from app.services.patch_verification_service import (
            OUTCOME_VERIFIED_FIX,
            POC_AFTER_BLOCKED,
            POC_BEFORE_VULNERABLE,
            DualProofResult,
        )

        return DualProofResult(
            outcome=OUTCOME_VERIFIED_FIX,
            poc_before_outcome=POC_BEFORE_VULNERABLE,
            poc_after_outcome=POC_AFTER_BLOCKED,
            duration_ms=5,
            summary="ok",
        )

    monkeypatch.setattr(
        "app.services.patch_verification_service.run_dual_proof_verification",
        _fake_dual_proof,
    )

    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = AuditPipelineConfig(project_root=tmp_path, auto_dual_proof=True)
    orch.root = tmp_path
    orch.sandbox = object()
    orch.board = board
    orch.repo_stats = {}

    await orch._run_auto_dual_proof()
    assert executed_scripts == [py_poc]
    summary = orch.repo_stats["dual_proof_summary"]
    assert summary["attempted"] == 1
    assert [r["finding_id"] for r in summary["results"]] == ["f-dynamic-real"]


class _LookupArgs(BaseModel):
    file_path: str = Field(min_length=1)


class _DummyTool(BaseAuditTool[_LookupArgs]):
    args_model = _LookupArgs
    description = "Dummy tool"

    def __init__(self, name: str, fn, *, read_only: bool = True):
        self.name = name
        self.execute = fn
        self.read_only = read_only

    async def execute(self, args: _LookupArgs) -> ToolExecutionResult:
        raise AssertionError("overridden")


async def test_loop_redundant_read_only_detector_emits_hint_and_prevents_endless_loop():
    class _OscillatingService:
        def __init__(self, turns):
            self.config = LLMConfig(LLMProvider.OPENAI, "k", "gpt-4", max_tokens=128)
            self._turns = iter(turns)
            self.seen_messages: list[list[dict]] = []

        async def chat_completion_stream(self, messages, **options):
            del options
            self.seen_messages.append(deepcopy(messages))
            yield next(self._turns)

    def _call(cid: str, name: str, path: str) -> dict:
        return {
            "id": cid,
            "type": "function",
            "function": {"name": name, "arguments": json.dumps({"file_path": path})},
        }

    def _turn(*calls: dict) -> dict:
        return {
            "type": "done",
            "content": "",
            "tool_calls": list(calls),
            "finish_reason": "tool_calls",
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }

    # Case 1: Turn 0 read(A), Turn 1 read(B), Turn 2 read(A) [#1], Turn 3 read(B) [#2],
    # Turn 4 read(A) [#3 -> emits hint], Turn 5 completes slice.
    turns_recover = [
        _turn(_call("c0", "read_code", "a.py")),
        _turn(_call("c1", "read_code", "b.py")),
        _turn(_call("c2", "read_code", "a.py")),
        _turn(_call("c3", "read_code", "b.py")),
        _turn(_call("c4", "read_code", "a.py")),
        _turn(_call("c5", "complete_slice", "done")),
    ]
    svc1 = _OscillatingService(turns_recover)
    read_tool = _DummyTool(
        "read_code",
        AsyncMock(return_value=ToolExecutionResult(content="def foo(): pass")),
        read_only=True,
    )
    finish_tool = _DummyTool(
        "complete_slice",
        AsyncMock(return_value=ToolExecutionResult(content="done", terminal=True)),
        read_only=False,
    )
    runner1 = AgentRunner(
        AgentConfig(
            agent_id="h1",
            task_id="t1",
            role="hunter",
            name="Hunter 1",
            system_prompt="Audit.",
            max_iterations=15,
            require_terminal_tool=True,
        ),
        LLMGateway(svc1),
        TaskEventBus("t1"),
        [read_tool, finish_tool],
    )
    res1 = await runner1.run("Audit slice")
    assert res1.status == "completed"
    # Hint must appear right before Turn 5 (after 3rd consecutive redundant read turn).
    turn5_last_msg = svc1.seen_messages[5][-1]
    assert turn5_last_msg["role"] == "user"
    assert "repeated read-only" in turn5_last_msg["content"]
    assert "complete_slice" in turn5_last_msg["content"]
    # No hint on earlier turns.
    for idx in range(5):
        assert "repeated read-only" not in svc1.seen_messages[idx][-1]["content"]

    # Case 1b: A new read-only call resets the redundant streak so no hint is emitted.
    turns_reset = [
        _turn(_call("c0", "read_code", "a.py")),
        _turn(_call("c1", "read_code", "b.py")),
        _turn(_call("c2", "read_code", "a.py")),  # redundant #1
        _turn(_call("c3", "read_code", "b.py")),  # redundant #2
        _turn(_call("c4", "read_code", "c.py")),  # NEW call -> resets streak
        _turn(_call("c5", "read_code", "a.py")),  # redundant #1
        _turn(_call("c6", "complete_slice", "done")),
    ]
    svc_reset = _OscillatingService(turns_reset)
    runner_reset = AgentRunner(
        AgentConfig(
            agent_id="h-reset",
            task_id="t-reset",
            role="hunter",
            name="Hunter Reset",
            system_prompt="Audit.",
            max_iterations=15,
            require_terminal_tool=True,
        ),
        LLMGateway(svc_reset),
        TaskEventBus("t-reset"),
        [read_tool, finish_tool],
    )
    res_reset = await runner_reset.run("Audit slice")
    assert res_reset.status == "completed"
    for msgs in svc_reset.seen_messages:
        assert "repeated read-only" not in msgs[-1]["content"]

    # Case 2: Endless oscillation without calling a new tool must abort instead of burning 20 turns.
    turns_forever = [
        _turn(_call("c0", "read_code", "a.py")),
        _turn(_call("c1", "read_code", "b.py")),
        *(_turn(_call(f"r{i}", "read_code", "a.py" if i % 2 == 0 else "b.py")) for i in range(15)),
    ]
    svc2 = _OscillatingService(turns_forever)
    runner2 = AgentRunner(
        AgentConfig(
            agent_id="h2",
            task_id="t2",
            role="hunter",
            name="Hunter 2",
            system_prompt="Audit.",
            max_iterations=20,
            stall_limit=3,
            require_terminal_tool=True,
        ),
        LLMGateway(svc2),
        TaskEventBus("t2"),
        [read_tool, finish_tool],
    )
    res2 = await runner2.run("Audit slice")
    assert res2.status == "failed"
    assert "stalled" in (res2.error or "").lower()
    assert res2.iterations < 10


def test_should_arbitrate_downgrade_with_unbroken_chain_and_max_3_cap(tmp_path: Path):
    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = AuditPipelineConfig(project_root=tmp_path, enable_arbitration=True)
    orch._arbitrations = []
    unbroken_chain = TracedCallChain(
        chain_id="chain-1",
        entrypoint_id="ep1",
        entrypoint_label="Controller.add",
        entrypoint_file="src/Controller.java",
        sink_id="sk1",
        sink_label="Sink.invoke",
        sink_file="src/Sink.java",
        sink_line=40,
        hops=[{"file_path": "src/Controller.java", "line": 10, "symbol": "add"}],
        files=["src/Controller.java", "src/Sink.java"],
        edge_kinds=["direct", "di_binding"],
        guards_along_chain=[],
        hop_count=3,
        cwe_id="CWE-470",
        pattern_id="reflection",
        severity="critical",
    )
    ambiguous_chain = TracedCallChain(
        chain_id="chain-amb",
        entrypoint_id="ep2",
        entrypoint_label="Controller.other",
        entrypoint_file="src/Controller.java",
        sink_id="sk2",
        sink_label="Other.invoke",
        sink_file="src/Other.java",
        sink_line=20,
        hops=[{"file_path": "src/Controller.java", "line": 15, "symbol": "other"}],
        files=["src/Controller.java", "src/Other.java"],
        edge_kinds=["direct", "ambiguous_candidate"],
        guards_along_chain=[],
        hop_count=2,
        cwe_id="CWE-470",
        pattern_id="reflection",
        severity="high",
    )
    orch.call_chains = [unbroken_chain, ambiguous_chain]
    empty_snap = {"signals": {}}

    # Critical -> medium (>=2 tier drop) + unbroken traced chain -> triggers arbitration.
    finding_crit_drop = {
        "finding_id": "f1",
        "hard_gate_passed": True,
        "critic_verdict": "downgraded",
        "original_severity": "critical",
        "severity": "medium",
        "file_path": "src/Sink.java",
        "line_start": 42,
    }
    should, reason = orch._should_arbitrate(finding_crit_drop, empty_snap)
    assert should is True
    assert "chain-1" in reason

    # High -> low (>=2 tier drop) + unbroken traced chain -> triggers arbitration.
    finding_high_drop = {
        **finding_crit_drop,
        "original_severity": "high",
        "severity": "low",
    }
    should2, _ = orch._should_arbitrate(finding_high_drop, empty_snap)
    assert should2 is True

    # 1-tier downgrade (high -> medium) -> does NOT trigger.
    finding_one_tier = {
        **finding_crit_drop,
        "original_severity": "high",
        "severity": "medium",
    }
    assert orch._should_arbitrate(finding_one_tier, empty_snap) == (False, "")

    # Ambiguous chain edge -> does NOT trigger downgrade arbitration.
    finding_ambiguous = {
        **finding_crit_drop,
        "file_path": "src/Other.java",
        "line_start": 20,
    }
    assert orch._should_arbitrate(finding_ambiguous, empty_snap) == (False, "")

    # Task-level max 3 cap blocks further arbitrations.
    orch._arbitrations = [{"finding_id": f"a{i}"} for i in range(3)]
    assert orch._should_arbitrate(finding_crit_drop, empty_snap) == (False, "")


async def test_adaptive_hunter_iteration_budget(tmp_path: Path):
    def _make_orch(profile: str, max_override: int | None = None) -> AuditOrchestrator:
        orch = AuditOrchestrator.__new__(AuditOrchestrator)
        orch.config = AuditPipelineConfig(
            project_root=tmp_path,
            audit_profile=profile,
            max_hunter_iterations=max_override,
        )
        orch.board = AuditBlackboard(f"t-{profile}", tmp_path / profile)
        orch.shared_context_prefix = ""
        orch.recon_model = None
        orch.call_supergraph = None
        orch.compositional_summaries = {}
        orch.steering_directives = []
        orch.call_chains = [
            TracedCallChain(
                chain_id=f"c-{i}",
                entrypoint_id=f"ep-{i}",
                entrypoint_label=f"ep-{i}",
                entrypoint_file="f0.py",
                sink_id=f"sk-{i}",
                sink_label=f"sk-{i}",
                sink_file=f"f{i}.py",
                sink_line=10,
                hops=[],
                files=["f0.py", f"f{i}.py"],
                edge_kinds=["direct"],
                guards_along_chain=[],
                hop_count=3,
            )
            for i in range(4)
        ]
        return orch

    small_slice = AuditSlice(
        slice_id="s-small",
        slice_type="entrypoint_module",
        title="Small",
        priority="P1",
        target_files=["other.py"],
        signal_ids=[],
    )
    heavy_slice = AuditSlice(
        slice_id="s-heavy",
        slice_type="call_chain",
        title="Heavy",
        priority="P0",
        target_files=[f"f{i}.py" for i in range(9)],
        signal_ids=["sig-1", "sig-2", "sig-3"],
    )
    snap = {"signals": {}}

    orch_std = _make_orch("standard")
    _, it_small, ext_small = await orch_std._build_hunter_task(snap, small_slice)
    assert (it_small, ext_small) == (10, 0)
    _, it_heavy, ext_heavy = await orch_std._build_hunter_task(snap, heavy_slice)
    assert (it_heavy, ext_heavy) == (18, 6)

    orch_deep = _make_orch("deep")
    _, it_deep_small, ext_deep_small = await orch_deep._build_hunter_task(snap, small_slice)
    assert (it_deep_small, ext_deep_small) == (15, 0)
    _, it_deep_heavy, ext_deep_heavy = await orch_deep._build_hunter_task(snap, heavy_slice)
    assert (it_deep_heavy, ext_deep_heavy) == (22, 6)

    orch_quick = _make_orch("quick")
    _, it_q, ext_q = await orch_quick._build_hunter_task(snap, heavy_slice)
    assert (it_q, ext_q) == (4, 0)

    orch_override = _make_orch("standard", max_override=7)
    _, it_o, ext_o = await orch_override._build_hunter_task(snap, heavy_slice)
    assert (it_o, ext_o) == (7, 0)


async def test_postprocess_synthesizes_static_template_and_composes_attack_chains(tmp_path: Path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "job_mapper.py").write_text(
        'def update_job(val):\n    db.execute("UPDATE sys_job SET target=" + val)\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "job_runner.py").write_text(
        "import subprocess\ndef run_sys_job(cmd):\n    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )

    board = AuditBlackboard("t-post", tmp_path / "board")
    await board.add_finding(
        _make_finding(
            finding_id="f-sqli",
            title="SQLi updating sys_job",
            vulnerability_type="sql_injection",
            cwe_id="CWE-89",
            severity="high",
            reachability="external_proven",
            file_path="src/job_mapper.py",
            line_start=2,
            line_end=2,
            symbol_name="update_job",
            summary="SQLi writes to sys_job table.",
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="sink",
                    file_path="src/job_mapper.py",
                    line_start=2,
                    line_end=2,
                    symbol="update_job",
                    code_snippet='    db.execute("UPDATE sys_job SET target=" + val)',
                    explanation="SQL sink writing sys_job.",
                )
            ],
        )
    )
    await board.add_finding(
        _make_finding(
            finding_id="f-rce",
            title="Command exec on sys_job",
            vulnerability_type="command_injection",
            cwe_id="CWE-78",
            severity="high",
            reachability="external_proven",
            file_path="src/job_runner.py",
            line_start=3,
            line_end=3,
            symbol_name="run_sys_job",
            summary="Executes command loaded from sys_job.",
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="sink",
                    file_path="src/job_runner.py",
                    line_start=3,
                    line_end=3,
                    symbol="run_sys_job",
                    code_snippet="    subprocess.run(cmd, shell=True)",
                    explanation="Executes sys_job payload.",
                )
            ],
        )
    )

    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = AuditPipelineConfig(project_root=tmp_path, output_language="en-US")
    orch.root = tmp_path
    orch.board = board
    orch.status = "completed"
    orch.repo_stats = {}
    orch.recon_model = {
        "entrypoints": [
            {
                "file_path": "src/job_mapper.py",
                "line": 1,
                "symbol": "POST /api/jobs/update",
                "kind": "route",
            }
        ],
        "route_anomalies": [],
    }

    await orch._postprocess_findings()

    snap = await board.to_snapshot()
    f_sqli = snap["findings"]["f-sqli"]
    assert f_sqli["poc_output"] is None
    assert f_sqli["verification_artifact"] is not None
    assert f_sqli["verification_artifact"]["kind"] == "static_request_template"
    assert f_sqli["verification_artifact"]["not_executed"] is True
    assert f_sqli["poc_script"] and "curl" in f_sqli["poc_script"]
    assert f_sqli["reproduction_steps"]
    assert f_sqli["expected_observation"]

    f_rce = snap["findings"]["f-rce"]
    assert f_rce["poc_output"] is None
    assert f_rce["poc_script"] is None
    assert f_rce["reproduction_steps"]
    assert f_rce["verification_artifact"]["not_executed"] is True

    chains = orch.repo_stats.get("composed_attack_chains") or []
    assert len(chains) == 1
    assert chains[0]["chain_confidence"] == "supported"
    assert "sys_job" in chains[0]["shared_assets"]


def test_compose_3_hop_chain_subsumes_same_confidence_2_hop_subchains():
    auth = _make_finding(
        finding_id="f-auth",
        title="Admin auth bypass on /admin/jobs",
        vulnerability_type="auth_bypass",
        cwe_id="CWE-287",
        severity="high",
        file_path="src/auth/guard.py",
        line_start=12,
        line_end=15,
        summary="Missing auth check for GET /admin/jobs/list",
    )
    sqli = _make_finding(
        finding_id="f-sqli",
        title="SQLi on /admin/jobs writing sys_job",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="src/jobs/mapper.py",
        line_start=25,
        line_end=28,
        summary="POST /admin/jobs/update executes UPDATE sys_job SET target=...",
    )
    rce = _make_finding(
        finding_id="f-rce",
        title="Quartz reflection on sys_job",
        vulnerability_type="unsafe_reflection",
        cwe_id="CWE-470",
        severity="high",
        file_path="src/quartz/runner.py",
        line_start=40,
        line_end=44,
        summary="Reads sys_job row and invokes method reflectively.",
    )
    chains = compose_attack_chains([auth, sqli, rce], output_language="en-US")
    assert len(chains) == 1
    assert chains[0]["finding_ids"] == ["f-auth", "f-sqli", "f-rce"]
    assert chains[0]["primitives"] == ["auth_bypass", "db_write_sqli", "code_exec_rce"]
    assert chains[0]["chain_confidence"] == "supported"
    assert chains[0]["composite_severity"] == "critical"
    assert {"/admin/jobs", "sys_job"}.issubset(set(chains[0]["shared_assets"]))
