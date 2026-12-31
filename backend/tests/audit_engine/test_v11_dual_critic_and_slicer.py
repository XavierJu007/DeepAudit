"""Tests for v11 Wave 11A: skipped_scope slicing, High-Severity Dual-Critic, and ProjectSecurityMemory."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

from app.services.audit_engine import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.agents import orchestrator, prompts
from app.services.audit_engine.agents.slicer import RiskWeightedSlicer
from app.services.audit_engine.blackboard import AuditSlice, SastSignal
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.llm import LLMConfig, LLMProvider, LLMService


def _tool_call(name: str, **args) -> tuple[str, dict]:
    return name, args


def _submit(kind: str, **payload) -> tuple[str, dict]:
    if kind == "candidate_finding":
        return "submit_candidate_finding", payload
    if kind == "slice_complete":
        return "complete_slice", payload
    if kind == "arbitration":
        return "submit_arbitration", payload
    return "submit_artifact", {"artifact_type": kind, "payload": payload}


def _plan(slices: list[dict] | None = None, defenses: list[dict] | None = None) -> tuple[str, dict]:
    return _submit(
        "architecture_plan",
        defense_primitives=defenses or [],
        taint_spec={},
        entry_points=[],
        slices=slices or [],
        summary="Mapped architecture.",
    )


class _ScriptedLLM(LLMService):
    def __init__(self, script, *, model: str = "gpt-4o-mini"):
        self._config = LLMConfig(
            provider=LLMProvider.OPENAI,
            api_key="test-key",
            model=model,
            timeout=10,
            max_tokens=4096,
        )
        self._user_config = {}
        self.script = script
        self.requests: list[tuple[str, dict, int]] = []
        self._seq = 0

    async def chat_completion_stream(self, messages, **options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"])
        turn = sum(1 for m in messages if m["role"] == "assistant")
        self.requests.append((system, task, turn))
        calls = await self.script(system, task, turn, messages)
        formatted = []
        for name, args in calls:
            self._seq += 1
            formatted.append(
                {
                    "id": f"call-{self._seq}",
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)},
                }
            )
        yield {
            "type": "done",
            "content": "",
            "finish_reason": "tool_calls",
            "tool_calls": formatted,
            "usage": {
                "prompt_tokens": 12,
                "completion_tokens": 4,
                "total_tokens": 16,
                "cost_usd": 0.001,
            },
        }


def _make_vuln_repo(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(
        "import os\n"
        "def run_cmd(user_cmd):\n"
        "    return os.system(user_cmd)\n"
        "def run_cmd_two(arg):\n"
        "    return os.popen(arg)\n"
        "def helper_info(val):\n"
        "    return str(val)\n",
        encoding="utf-8",
    )
    return tmp_path


def _cmd_finding(
    finding_id: str,
    slice_id: str,
    *,
    severity: str = "high",
    line: int = 3,
    src_line: int = 2,
    src_code: str = "def run_cmd(user_cmd):",
    sink_code: str = "    return os.system(user_cmd)",
    symbol: str = "run_cmd",
    vuln_type: str = "command_injection",
    cwe_id: str = "CWE-78",
) -> dict:
    return {
        "finding_id": finding_id,
        "slice_id": slice_id,
        "title": f"Finding {finding_id}",
        "vulnerability_type": vuln_type,
        "cwe_id": cwe_id,
        "severity": severity,
        "reachability": "external_proven",
        "file_path": "app.py",
        "line_start": line,
        "line_end": line,
        "symbol_name": symbol,
        "summary": "Unsanitized user input reaches command sink.",
        "evidence_chain": [
            {
                "step": 1,
                "role": "source",
                "file_path": "app.py",
                "line_start": src_line,
                "line_end": src_line,
                "symbol": symbol,
                "code_snippet": src_code,
                "explanation": "External input enters handler.",
            },
            {
                "step": 2,
                "role": "sink",
                "file_path": "app.py",
                "line_start": line,
                "line_end": line,
                "symbol": symbol,
                "code_snippet": sink_code,
                "explanation": "Passed directly to shell execution.",
            },
        ],
    }


# ---------------------------------------------------------------------------
# 1. skipped_scope in slicer, resume restoration, and terminal completion
# ---------------------------------------------------------------------------


def test_standard_profile_marks_p2_as_skipped_scope_and_preserves_cap_budget(tmp_path: Path):
    (tmp_path / "api").mkdir()
    (tmp_path / "dto").mkdir()
    (tmp_path / "api" / "orders.py").write_text(
        "def order_handler(request):\n    return request\n", encoding="utf-8"
    )
    (tmp_path / "api" / "users.py").write_text(
        "def user_handler(request):\n    return request\n", encoding="utf-8"
    )
    (tmp_path / "dto" / "item_dto.py").write_text(
        "class ItemDTO:\n    name: str = ''\n", encoding="utf-8"
    )
    (tmp_path / "dto" / "meta_dto.py").write_text(
        "class MetaDTO:\n    tag: str = ''\n", encoding="utf-8"
    )

    p2_signals = [
        SastSignal(
            signal_id="sig-low-1",
            tool_name="bandit",
            rule_id="B101",
            cwe_id="CWE-703",
            severity="low",
            file_path="dto/item_dto.py",
            line_start=1,
            line_end=1,
            message="Low info note",
            cluster_key="CWE-703:dto/item_dto.py",
        ),
        SastSignal(
            signal_id="sig-low-2",
            tool_name="bandit",
            rule_id="B101",
            cwe_id="CWE-703",
            severity="low",
            file_path="dto/meta_dto.py",
            line_start=1,
            line_end=1,
            message="Low info note",
            cluster_key="CWE-703:dto/meta_dto.py",
        ),
    ]
    recon = {
        "entrypoints": [
            {"file_path": "api/orders.py", "line": 1, "symbol": "order_handler"},
            {"file_path": "api/users.py", "line": 1, "symbol": "user_handler"},
        ],
        "route_anomalies": [],
        "candidate_paths": [],
        "offline_hits": [],
    }
    proposals = [
        AuditSlice(
            slice_id="p0-orders",
            slice_type="entrypoint_module",
            title="Orders API",
            priority="P0",
            target_files=["api/orders.py"],
        ),
        AuditSlice(
            slice_id="p1-users",
            slice_type="entrypoint_module",
            title="Users API",
            priority="P1",
            target_files=["api/users.py"],
        ),
        AuditSlice(
            slice_id="p2-dto",
            slice_type="entrypoint_module",
            title="DTO models",
            priority="P2",
            target_files=["dto/item_dto.py", "dto/meta_dto.py"],
        ),
    ]

    with CodeIndex(tmp_path) as index:
        index.build()
        standard_slices = RiskWeightedSlicer("standard").plan(
            index, p2_signals, proposals, recon_model=recon
        )
        by_id = {s.slice_id: s for s in standard_slices}
        assert by_id["p0-orders"].status == "pending"
        assert by_id["p1-users"].status == "pending"
        assert by_id["p2-dto"].status == "skipped_scope"
        assert all(s.status != "skipped_budget" for s in standard_slices)

        # Cap=1 overflows active P1 to skipped_budget while keeping P2 as skipped_scope.
        capped_slices = RiskWeightedSlicer("standard", max_slices=1).plan(
            index, p2_signals, proposals, recon_model=recon
        )
        capped_by_id = {s.slice_id: s for s in capped_slices}
        assert capped_by_id["p0-orders"].status == "pending"
        assert capped_by_id["p1-users"].status == "skipped_budget"
        assert capped_by_id["p2-dto"].status == "skipped_scope"


async def test_standard_profile_skipped_scope_completes_and_never_requeues_on_resume(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "cache"))
    (tmp_path / "api.py").write_text("def handle(req):\n    return req\n", encoding="utf-8")
    (tmp_path / "dto.py").write_text("class Payload:\n    value = 1\n", encoding="utf-8")

    executed_slices: list[str] = []

    async def script(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "p0-api",
                            "slice_type": "entrypoint_module",
                            "title": "API",
                            "priority": "P0",
                            "target_files": ["api.py"],
                        },
                        {
                            "slice_id": "p2-dto",
                            "slice_type": "entrypoint_module",
                            "title": "DTO",
                            "priority": "P2",
                            "target_files": ["dto.py"],
                        },
                    ]
                )
            ]
        sid = task["slice"]["slice_id"]
        executed_slices.append(sid)
        return [_submit("slice_complete", slice_id=sid, summary="Clean.")]

    checkpoints: list[dict] = []

    async def save_ckpt(record: dict):
        checkpoints.append(record)

    config = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="standard",
        use_sandbox=False,
        use_offline_vuln_db=True,
        enable_verifier=False,
    )
    result = await run_standalone_audit(config, _ScriptedLLM(script), on_checkpoint=save_ckpt)

    assert result.status == "completed", (result.error, result.warnings)
    assert executed_slices == ["p0-api"]
    statuses = {s.slice_id: s.status for s in result.slices}
    assert statuses["p0-api"] == "completed"
    assert statuses["p2-dto"] == "skipped_scope"
    assert result.coverage.slices_skipped_budget == 0
    assert result.repo_stats["slices_skipped_scope"] == 1

    # Resume from the saved checkpoint: skipped_scope MUST NOT be auto-promoted to pending!
    final_state = next(
        r["state_data"] for r in reversed(checkpoints) if r["agent_id"] == "orchestrator"
    )
    resume_executed: list[str] = []

    async def resume_script(system, task, turn, messages):
        resume_executed.append(task.get("slice", {}).get("slice_id", "other"))
        return [_submit("slice_complete", slice_id=task["slice"]["slice_id"], summary="Done.")]

    resumed = await run_standalone_audit(
        config.model_copy(update={"resume_state": final_state, "automatic_resume": True}),
        _ScriptedLLM(resume_script),
    )
    assert resumed.status == "completed"
    assert resume_executed == []
    resumed_statuses = {s.slice_id: s.status for s in resumed.slices}
    assert resumed_statuses["p2-dto"] == "skipped_scope"
    assert resumed.coverage.slices_skipped_budget == 0
    assert resumed.repo_stats["slices_skipped_scope"] == 1


async def test_restore_resume_slices_preserves_skipped_scope_while_reopening_budget_and_failed(
    tmp_path: Path,
):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    board = {
        "task_id": "resume-scope-check",
        "slices": {
            "done": {
                "slice_id": "done",
                "title": "Done",
                "status": "completed",
                "priority": "P0",
                "slice_type": "entrypoint_module",
                "target_files": ["a.py"],
            },
            "failed-p1": {
                "slice_id": "failed-p1",
                "title": "Failed",
                "status": "failed",
                "priority": "P1",
                "slice_type": "entrypoint_module",
                "target_files": ["a.py"],
            },
            "budget-p1": {
                "slice_id": "budget-p1",
                "title": "Budget",
                "status": "skipped_budget",
                "priority": "P1",
                "slice_type": "entrypoint_module",
                "target_files": ["a.py"],
            },
            "scope-p2": {
                "slice_id": "scope-p2",
                "title": "Scope P2",
                "status": "skipped_scope",
                "priority": "P2",
                "slice_type": "entrypoint_module",
                "target_files": ["a.py"],
            },
        },
    }
    config = AuditPipelineConfig(
        task_id=board["task_id"],
        project_root=tmp_path,
        audit_profile="standard",
        use_sandbox=False,
        enable_verifier=False,
        resume_state={
            "version": 2,
            "blackboard": board,
            "architect_completed": True,
            "baseline_completed": True,
        },
    )
    ran: list[str] = []

    async def script(system, task, turn, messages):
        sid = task["slice"]["slice_id"]
        ran.append(sid)
        return [_submit("slice_complete", slice_id=sid, summary="Recovered.")]

    result = await run_standalone_audit(config, _ScriptedLLM(script))
    assert result.status == "completed"
    assert set(ran) == {"failed-p1", "budget-p1"}
    statuses = {s.slice_id: s.status for s in result.slices}
    assert statuses["scope-p2"] == "skipped_scope"
    assert statuses["failed-p1"] == "completed"
    assert statuses["budget-p1"] == "completed"
    assert result.repo_stats["slices_skipped_scope"] == 1


# ---------------------------------------------------------------------------
# 2. High-Severity Dual-Critic Consensus & Arbiter Escalation
# ---------------------------------------------------------------------------


async def test_dual_critic_consensus_runs_concurrently_with_secondary_llm_and_skips_arbiter(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "cache"))
    _make_vuln_repo(tmp_path)

    primary_entered = asyncio.Event()
    secondary_entered = asyncio.Event()
    concurrent_overlap = False
    arbiter_calls: list[str] = []
    secondary_prompts: list[str] = []

    async def primary_script(system, task, turn, messages):
        nonlocal concurrent_overlap
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s1",
                            "slice_type": "entrypoint_module",
                            "title": "App",
                            "priority": "P0",
                            "target_files": ["app.py"],
                        }
                    ]
                )
            ]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            sid = task["slice"]["slice_id"]
            return [
                _submit("candidate_finding", **_cmd_finding("f-accept", sid, severity="high")),
                _submit(
                    "candidate_finding",
                    **_cmd_finding(
                        "f-reject",
                        sid,
                        severity="critical",
                        line=5,
                        src_line=4,
                        src_code="def run_cmd_two(arg):",
                        sink_code="    return os.popen(arg)",
                        symbol="run_cmd_two",
                        vuln_type="os_command_injection",
                    ),
                ),
                _submit(
                    "candidate_finding",
                    **_cmd_finding(
                        "f-med",
                        sid,
                        severity="medium",
                        line=7,
                        src_line=6,
                        src_code="def helper_info(val):",
                        sink_code="    return str(val)",
                        symbol="helper_info",
                        vuln_type="info_exposure",
                        cwe_id="CWE-200",
                    ),
                ),
                _submit("slice_complete", slice_id=sid, summary="Submitted 3 findings."),
            ]
        if system.startswith("You are a fresh-context security Arbiter"):
            arbiter_calls.append(task["finding_id"])
            return [_submit("arbitration", decision="accept_override", reasoning="Arbiter.")]
        assert system == prompts.CRITIC_SYSTEM_PROMPT
        fid = task["finding_ids"][0]
        if fid == "f-accept":
            primary_entered.set()
            await asyncio.wait_for(secondary_entered.wait(), timeout=2.0)
            concurrent_overlap = True
            return [
                _submit(
                    "critic_review",
                    finding_id=fid,
                    verdict="accepted",
                    confidence=0.92,
                    reachability="external_proven",
                    caller_checked=True,
                    defense_checked=True,
                    reasoning="Primary confirmed exploitable os.system sink.",
                )
            ]
        if fid == "f-reject":
            return [
                _submit(
                    "critic_review",
                    finding_id=fid,
                    verdict="rejected_fp",
                    confidence=0.9,
                    reachability="unreachable_or_guarded",
                    caller_checked=True,
                    defense_checked=True,
                    reasoning="Primary saw upstream allowlist.",
                    counter_evidence=[
                        {"file_path": "app.py", "line_start": 4, "evidence": "Allowlisted."}
                    ],
                )
            ]
        # f-med is medium severity -> single critic only
        return [
            _submit(
                "critic_review",
                finding_id=fid,
                verdict="accepted",
                confidence=0.8,
                reasoning="Single critic reviewed medium finding.",
            )
        ]

    async def secondary_script(system, task, turn, messages):
        secondary_prompts.append(system)
        assert "Orthogonal Defense & Sanitizer Skeptic Review" in system
        fid = task["finding_ids"][0]
        if fid == "f-accept":
            secondary_entered.set()
            await asyncio.wait_for(primary_entered.wait(), timeout=2.0)
            return [
                _submit(
                    "critic_review",
                    finding_id=fid,
                    verdict="accepted",
                    confidence=0.88,
                    reachability="external_proven",
                    caller_checked=True,
                    defense_checked=True,
                    reasoning="Skeptic verified no upstream sanitizer protects os.system.",
                )
            ]
        return [
            _submit(
                "critic_review",
                finding_id=fid,
                verdict="rejected_fp",
                confidence=0.95,
                reachability="unreachable_or_guarded",
                caller_checked=True,
                defense_checked=True,
                reasoning="Skeptic confirmed strict allowlist.",
                counter_evidence=[
                    {"file_path": "app.py", "line_start": 5, "evidence": "Safe allowlist."}
                ],
            )
        ]

    secondary_llm = _ScriptedLLM(secondary_script, model="claude-sonnet-4")
    config = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        streaming_pipeline=False,
        dual_critic_high_severity=True,
        secondary_critic_llm=secondary_llm,
    )
    result = await run_standalone_audit(config, _ScriptedLLM(primary_script))

    assert result.status == "completed", (result.error, result.warnings)
    assert concurrent_overlap is True
    assert len(secondary_prompts) == 2  # f-accept (high) + f-reject (critical), NOT f-med (medium)
    assert arbiter_calls == []  # Consensus skips Arbiter!

    by_id = {f.finding_id: f for f in result.findings}
    assert by_id["f-accept"].critic_verdict == "accepted"
    assert "[Dual-Critic Consensus]" in (by_id["f-accept"].critic_reasoning or "")
    assert by_id["f-reject"].critic_verdict == "rejected_fp"
    assert "[Dual-Critic Consensus]" in (by_id["f-reject"].critic_reasoning or "")
    assert by_id["f-med"].critic_verdict == "accepted"
    assert "[Dual-Critic" not in (by_id["f-med"].critic_reasoning or "")

    decisions = {d["finding_id"]: d for d in result.repo_stats["dual_critic_decisions"]}
    assert set(decisions) == {"f-accept", "f-reject"}
    assert decisions["f-accept"] == {
        "finding_id": "f-accept",
        "primary_verdict": "accepted",
        "secondary_verdict": "accepted",
        "primary_severity": "high",
        "secondary_severity": "high",
        "consensus": True,
        "escalated_to_arbiter": False,
    }
    assert decisions["f-reject"]["consensus"] is True
    assert decisions["f-reject"]["escalated_to_arbiter"] is False


async def test_dual_critic_disagreements_escalate_to_arbiter_even_beyond_standard_cap(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "cache"))
    _make_vuln_repo(tmp_path)

    arbiter_calls: list[tuple[str, str]] = []

    async def script(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s1",
                            "slice_type": "entrypoint_module",
                            "title": "App",
                            "priority": "P0",
                            "target_files": ["app.py"],
                        }
                    ]
                )
            ]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            sid = task["slice"]["slice_id"]
            return [
                _submit("candidate_finding", **_cmd_finding("f-split", sid, severity="high")),
                _submit(
                    "candidate_finding",
                    **_cmd_finding(
                        "f-tier-split",
                        sid,
                        severity="critical",
                        line=5,
                        src_line=4,
                        src_code="def run_cmd_two(arg):",
                        sink_code="    return os.popen(arg)",
                        symbol="run_cmd_two",
                        vuln_type="os_command_injection",
                    ),
                ),
                _submit("slice_complete", slice_id=sid, summary="Done."),
            ]
        if system.startswith("You are a fresh-context security Arbiter"):
            fid = task["finding_id"]
            arbiter_calls.append((fid, task["deterministic_support"]))
            if fid == "f-split":
                return [
                    _submit(
                        "arbitration",
                        decision="uphold_rejection",
                        reasoning="Skeptic counter-evidence confirmed middleware blocks payload.",
                    )
                ]
            return [
                _submit(
                    "arbitration",
                    decision="downgrade_override",
                    calibrated_severity="high",
                    reasoning="Authenticated impact justifies high severity.",
                )
            ]

        fid = task["finding_ids"][0]
        is_skeptic = "Orthogonal Defense & Sanitizer Skeptic Review" in system
        if fid == "f-split":
            if not is_skeptic:
                return [
                    _submit(
                        "critic_review",
                        finding_id=fid,
                        verdict="accepted",
                        confidence=0.9,
                        reachability="external_proven",
                        caller_checked=True,
                        defense_checked=True,
                        reasoning="Primary accepted finding.",
                    )
                ]
            return [
                _submit(
                    "critic_review",
                    finding_id=fid,
                    verdict="rejected_fp",
                    confidence=0.88,
                    reachability="unreachable_or_guarded",
                    caller_checked=True,
                    defense_checked=True,
                    reasoning="Skeptic found upstream firewall.",
                    counter_evidence=[
                        {"file_path": "app.py", "line_start": 2, "evidence": "Guarded by WAF."}
                    ],
                )
            ]
        # f-tier-split: both accepted, but >=2-tier severity split (critical vs medium)
        return [
            _submit(
                "critic_review",
                finding_id=fid,
                verdict="accepted",
                calibrated_severity="medium" if is_skeptic else "critical",
                confidence=0.85,
                reachability="external_proven",
                caller_checked=True,
                defense_checked=True,
                reasoning="Skeptic rated medium." if is_skeptic else "Primary rated critical.",
            )
        ]

    config = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        streaming_pipeline=False,
        dual_critic_high_severity=True,
    )
    orch = orchestrator.AuditOrchestrator(config, _ScriptedLLM(script))
    # Pre-fill standard arbitration cap (_MAX_ARBITRATIONS = 3): Dual-Critic must NOT be blocked!
    orch._arbitrations = [
        {"finding_id": f"std-{i}", "decision": "accept_override"} for i in range(3)
    ]

    result = await orch.run()
    assert result.status == "completed", (result.error, result.warnings)
    # _review prioritizes by severity descending (critical f-tier-split before high f-split).
    assert [fid for fid, _ in arbiter_calls] == ["f-tier-split", "f-split"]

    by_id = {f.finding_id: f for f in result.findings}
    assert by_id["f-split"].critic_verdict == "rejected_fp"
    assert "[Dual-Critic Disagreement]" in (by_id["f-split"].critic_reasoning or "")
    assert any(ev.get("evidence") == "Guarded by WAF." for ev in by_id["f-split"].counter_evidence)
    assert by_id["f-tier-split"].critic_verdict == "downgraded"
    assert by_id["f-tier-split"].severity == "high"

    decisions = {d["finding_id"]: d for d in result.repo_stats["dual_critic_decisions"]}
    assert decisions["f-split"] == {
        "finding_id": "f-split",
        "primary_verdict": "accepted",
        "secondary_verdict": "rejected_fp",
        "primary_severity": "high",
        "secondary_severity": "high",
        "consensus": False,
        "escalated_to_arbiter": True,
    }
    assert decisions["f-tier-split"] == {
        "finding_id": "f-tier-split",
        "primary_verdict": "accepted",
        "secondary_verdict": "accepted",
        "primary_severity": "critical",
        "secondary_severity": "medium",
        "consensus": False,
        "escalated_to_arbiter": True,
    }


async def test_dual_critic_both_downgraded_keeps_lower_severity_without_arbiter(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "cache"))
    _make_vuln_repo(tmp_path)

    arbiter_called = False

    async def script(system, task, turn, messages):
        nonlocal arbiter_called
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s1",
                            "slice_type": "entrypoint_module",
                            "title": "App",
                            "priority": "P0",
                            "target_files": ["app.py"],
                        }
                    ]
                )
            ]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            sid = task["slice"]["slice_id"]
            return [
                _submit("candidate_finding", **_cmd_finding("f-down", sid, severity="critical")),
                _submit("slice_complete", slice_id=sid, summary="Done."),
            ]
        if system.startswith("You are a fresh-context security Arbiter"):
            arbiter_called = True
            return [_submit("arbitration", decision="accept_override", reasoning="Unexpected.")]
        is_skeptic = "Orthogonal Defense & Sanitizer Skeptic Review" in system
        return [
            _submit(
                "critic_review",
                finding_id="f-down",
                verdict="downgraded",
                calibrated_severity="medium" if is_skeptic else "high",
                confidence=0.8,
                reachability="external_proven",
                caller_checked=True,
                defense_checked=True,
                reasoning="Lowered severity.",
            )
        ]

    config = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        streaming_pipeline=False,
        dual_critic_high_severity=True,
    )
    result = await run_standalone_audit(config, _ScriptedLLM(script))
    assert result.status == "completed"
    assert arbiter_called is False
    (finding,) = result.findings
    assert finding.critic_verdict == "downgraded"
    assert finding.severity == "medium"
    assert result.repo_stats["dual_critic_decisions"][0]["consensus"] is True
    assert result.repo_stats["dual_critic_decisions"][0]["escalated_to_arbiter"] is False


async def test_single_critic_path_untouched_when_dual_critic_disabled(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "cache"))
    _make_vuln_repo(tmp_path)

    seen_critic_prompts: list[str] = []

    async def script(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s1",
                            "slice_type": "entrypoint_module",
                            "title": "App",
                            "priority": "P0",
                            "target_files": ["app.py"],
                        }
                    ]
                )
            ]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            sid = task["slice"]["slice_id"]
            return [
                _submit("candidate_finding", **_cmd_finding("f-high", sid, severity="high")),
                _submit("slice_complete", slice_id=sid, summary="Done."),
            ]
        seen_critic_prompts.append(system)
        assert system == prompts.CRITIC_SYSTEM_PROMPT
        return [
            _submit(
                "critic_review",
                finding_id="f-high",
                verdict="accepted",
                confidence=0.9,
                reachability="external_proven",
                caller_checked=True,
                defense_checked=True,
                reasoning="Single critic accepted.",
            )
        ]

    config = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        streaming_pipeline=False,
        dual_critic_high_severity=False,
    )
    result = await run_standalone_audit(config, _ScriptedLLM(script))
    assert result.status == "completed"
    assert len(seen_critic_prompts) == 1
    assert "dual_critic_decisions" not in result.repo_stats
    assert [n.role for n in result.agent_nodes if n.role == "critic"] == ["critic"]


# ---------------------------------------------------------------------------
# 3. ProjectSecurityMemory hydration, force_full_reaudit bypass, & resilience
# ---------------------------------------------------------------------------


async def test_project_security_memory_hydrates_on_second_run_and_honors_force_full_reaudit(
    tmp_path: Path, monkeypatch
):
    mem_dir = tmp_path / "memory_store"
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(mem_dir))
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(mem_dir))
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "service.py").write_text(
        "def safe_lookup(user_id):\n    return int(user_id)\n", encoding="utf-8"
    )

    seen_digests: list[str] = []

    async def first_run_script(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s-svc",
                            "slice_type": "entrypoint_module",
                            "title": "Service",
                            "priority": "P0",
                            "target_files": ["service.py"],
                        }
                    ]
                )
            ]
        sid = task["slice"]["slice_id"]
        if turn == 0:
            return [
                _tool_call(
                    "blackboard_ops",
                    action="record_function_summary",
                    function_summary={
                        "symbol_key": "service.safe_lookup",
                        "file_path": "service.py",
                        "signature": "safe_lookup(user_id)",
                        "taint_propagation": "Coerces user_id to strict int.",
                        "sanitizes": ["SQL arguments"],
                    },
                )
            ]
        return [_submit("slice_complete", slice_id=sid, summary="Verified safe helper.")]

    cfg_run1 = AuditPipelineConfig(
        project_root=repo,
        project_id="proj-v11-mem",
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        enable_project_security_memory=True,
        force_full_reaudit=False,
    )
    res1 = await run_standalone_audit(cfg_run1, _ScriptedLLM(first_run_script))
    assert res1.status == "completed", (res1.error, res1.warnings)
    assert res1.repo_stats["memory_cache_hits"] == 0
    assert res1.repo_stats["memory_reused_files"] == 0
    assert res1.repo_stats.get("memory_persisted_entries", 0) >= 1

    # Run 2 on unchanged repo: hydrates cached summary from ProjectSecurityMemory!
    async def second_run_script(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s-svc",
                            "slice_type": "entrypoint_module",
                            "title": "Service",
                            "priority": "P0",
                            "target_files": ["service.py"],
                        }
                    ]
                )
            ]
        seen_digests.append(task.get("blackboard_digest", ""))
        return [_submit("slice_complete", slice_id=task["slice"]["slice_id"], summary="Done.")]

    cfg_run2 = AuditPipelineConfig(
        project_root=repo,
        project_id="proj-v11-mem",
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        enable_project_security_memory=True,
        force_full_reaudit=False,
    )
    res2 = await run_standalone_audit(cfg_run2, _ScriptedLLM(second_run_script))
    assert res2.status == "completed"
    assert res2.repo_stats["memory_cache_hits"] >= 1
    assert res2.repo_stats["memory_reused_files"] == 1
    assert "service.safe_lookup" in res2.blackboard_notes["function_summaries"]
    assert any("service.safe_lookup" in digest for digest in seen_digests)

    # Run 3 with force_full_reaudit=True: MUST bypass cache hydration!
    cfg_run3 = AuditPipelineConfig(
        project_root=repo,
        project_id="proj-v11-mem",
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        enable_project_security_memory=True,
        force_full_reaudit=True,
    )
    res3 = await run_standalone_audit(cfg_run3, _ScriptedLLM(second_run_script))
    assert res3.status == "completed"
    assert res3.repo_stats["memory_cache_hits"] == 0
    assert res3.repo_stats["memory_reused_files"] == 0
    assert "service.safe_lookup" not in res3.blackboard_notes["function_summaries"]

    # Run 4 with modified file content: SHA-256 mismatch invalidates cached entry!
    (repo / "service.py").write_text(
        "def safe_lookup(user_id):\n    return str(user_id)\n", encoding="utf-8"
    )
    res4 = await run_standalone_audit(cfg_run2, _ScriptedLLM(second_run_script))
    assert res4.status == "completed"
    assert res4.repo_stats["memory_cache_hits"] == 0
    assert res4.repo_stats["memory_reused_files"] == 0


async def test_project_security_memory_sqlite_error_never_blocks_audit(tmp_path: Path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    def _boom(*_a, **_kw):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(ProjectSecurityMemory, "lookup_reusable_summaries", _boom)
    monkeypatch.setattr(ProjectSecurityMemory, "record_verified_summaries", _boom)

    async def script(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s1",
                            "slice_type": "entrypoint_module",
                            "title": "App",
                            "priority": "P0",
                            "target_files": ["app.py"],
                        }
                    ]
                )
            ]
        if turn == 0:
            return [
                _tool_call(
                    "blackboard_ops",
                    action="record_function_summary",
                    function_summary={
                        "symbol_key": "app.ok",
                        "file_path": "app.py",
                        "signature": "ok()",
                        "taint_propagation": "Returns constant.",
                    },
                )
            ]
        return [_submit("slice_complete", slice_id="s1", summary="Done.")]

    cfg = AuditPipelineConfig(
        project_root=repo,
        project_id="proj-locked",
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        enable_project_security_memory=True,
    )
    res = await run_standalone_audit(cfg, _ScriptedLLM(script))
    assert res.status == "completed"
    assert any("Project security memory" in w for w in res.warnings)
