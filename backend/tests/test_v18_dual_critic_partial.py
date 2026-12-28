"""Tests for ShadowLens v18: Dual-Critic sibling superseded marking & partial reconciliation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.audit_engine.agents.budget import AuditGateway
from app.services.audit_engine.agents.orchestrator import _FAILED_ATTEMPTS, AuditOrchestrator
from app.services.audit_engine.agents.prompts import CRITIC_SYSTEM_PROMPT
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    EvidenceStep,
)
from app.services.audit_engine.pipeline import AgentTreeNodeRecord, AuditPipelineConfig
from app.services.audit_engine.runtime import TaskEventBus, TokenBudget
from app.services.llm import LLMConfig, LLMProvider, LLMService


class _ScriptedCriticLLM(LLMService):
    def __init__(self, script) -> None:
        self._config = LLMConfig(
            provider=LLMProvider.OPENAI,
            api_key="test-key",
            model="gpt-4o-mini",
            timeout=10,
            max_tokens=2048,
        )
        self._user_config = {}
        self.script = script

    async def chat_completion_stream(self, messages, **options):
        response = self.script(messages)
        yield response


def _no_tool_done() -> dict[str, Any]:
    return {
        "type": "done",
        "content": "incomplete",
        "finish_reason": "length",
        "tool_calls": [],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
    }


def _submit_critic_done(finding_id: str, verdict: str = "accepted") -> dict[str, Any]:
    return {
        "type": "done",
        "content": "",
        "finish_reason": "tool_calls",
        "tool_calls": [
            {
                "id": "call-critic-1",
                "type": "function",
                "function": {
                    "name": "submit_artifact",
                    "arguments": json.dumps(
                        {
                            "artifact_type": "critic_review",
                            "payload": {
                                "finding_id": finding_id,
                                "verdict": verdict,
                                "confidence": 0.9,
                                "reasoning": "Verified vulnerability.",
                                "caller_checked": True,
                                "defense_checked": True,
                                "reachability": "external_proven",
                            },
                        }
                    ),
                },
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }


def _cand(
    finding_id: str,
    *,
    critic_verdict: str | None = None,
    severity: str = "high",
    hard_gate_passed: bool = True,
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title=f"Finding {finding_id}",
        vulnerability_type="broken_access_control",
        cwe_id="CWE-862",
        severity=severity,
        file_path="handler.go",
        line_start=42,
        line_end=42,
        hard_gate_passed=hard_gate_passed,
        critic_verdict=critic_verdict,
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="sink",
                file_path="handler.go",
                line_start=42,
                line_end=42,
                symbol="Handle",
                code_snippet="allow(req)",
                explanation="Missing authorization check.",
            )
        ],
    )


def _slice(slice_id: str, status: str = "completed", agent_id: str = "hunter-1") -> AuditSlice:
    return AuditSlice(
        slice_id=slice_id,
        slice_type="entrypoint_module",
        title=slice_id,
        priority="P1",
        target_files=["handler.go"],
        status=status,
        assigned_agent_id=agent_id,
    )


def _node(
    agent_id: str,
    role: str,
    status: str,
    *,
    slice_id: str | None = None,
    finding_ids: list[str] | None = None,
) -> AgentTreeNodeRecord:
    return AgentTreeNodeRecord(
        agent_id=agent_id,
        role=role,
        name=agent_id,
        slice_id=slice_id,
        status=status,
        checkpoint_state={
            "version": 1,
            "task_id": "t-v18",
            "agent_id": agent_id,
            "role": role,
            "status": status,
            "slice_id": slice_id,
            "finding_ids": list(finding_ids or ()),
        },
    )


def _make_orch(
    tmp_path: Path,
    llm: LLMService | None = None,
    *,
    audit_profile: str = "standard",
) -> AuditOrchestrator:
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        task_id="t-v18",
        audit_profile=audit_profile,
        dual_critic_high_severity=True,
        streaming_pipeline=False,
    )
    orch = AuditOrchestrator.__new__(AuditOrchestrator)
    orch.config = cfg
    orch.root = tmp_path
    orch.task_dir = tmp_path / "task"
    orch.task_dir.mkdir(exist_ok=True)
    orch.board = AuditBlackboard(cfg.task_id, orch.task_dir)
    orch.cancel = asyncio.Event()
    orch.budget = TokenBudget(hard_token_cap=100_000)
    active_llm = llm or _ScriptedCriticLLM(lambda _msgs: _no_tool_done())
    orch.gateway = AuditGateway(active_llm, orch.budget, cancel_event=orch.cancel)
    orch.bus = TaskEventBus(cfg.task_id)
    orch.root_node = AgentTreeNodeRecord(agent_id="orchestrator", role="orchestrator", name="root")
    orch.nodes = {"orchestrator": orch.root_node}
    orch.slices = []
    orch.phase = "critic"
    orch.status = "running"
    orch.partial = False
    orch.budget_limited = False
    orch.repo_stats = {}
    orch.warnings = []
    orch.intelligence = None
    orch.hard_gate = None
    orch.sandbox = None
    orch.custom_rules = None
    orch.taint_backend = None
    orch.taint_ready = False
    orch.in_scope_files = None
    orch.call_supergraph = None
    orch.tool_memo = None
    orch.on_checkpoint = None
    orch.on_state_sync = None
    orch.on_steering_check = None
    orch.external_pack = SimpleNamespace(warnings=[])
    orch._used_streaming = False
    orch._secondary_critic_llm = None
    orch._localize_prompt = lambda p: p
    orch._gateway_for_adaptive_role = lambda *_a, **_kw: orch.gateway
    orch._should_arbitrate = lambda *_a, **_kw: (False, "")

    async def _warn(msg: str) -> None:
        orch.warnings.append(msg)

    async def _noop(*_a, **_kw) -> None:
        return None

    orch._warn = _warn
    orch._event = _noop
    orch._poll_steering = _noop
    orch._baseline = _noop
    orch._architect = _noop
    orch._hunters = _noop
    orch._review = _noop
    return orch


@pytest.mark.asyncio
async def test_dual_critic_skeptic_fails_primary_succeeds_supersedes_skeptic(
    tmp_path: Path,
) -> None:
    def _script(messages: list[dict[str, Any]]) -> dict[str, Any]:
        is_skeptic = "Orthogonal Defense & Sanitizer Skeptic Review" in messages[0]["content"]
        return _no_tool_done() if is_skeptic else _submit_critic_done("f-skep", verdict="accepted")

    orch = _make_orch(tmp_path, _ScriptedCriticLLM(_script))
    await orch.board.add_slice(_slice("s1"))
    cand = _cand("f-skep")
    await orch.board.add_finding(cand)
    snap = await orch.board.to_snapshot()

    updated = await orch._run_dual_critic(
        cand.model_dump(), {"finding_ids": ["f-skep"]}, snap, CRITIC_SYSTEM_PROMPT
    )

    primary = next(
        n for aid, n in orch.nodes.items() if aid.startswith("critic-") and "skeptic" not in aid
    )
    secondary = next(n for aid, n in orch.nodes.items() if aid.startswith("critic-skeptic-"))
    assert updated is not None
    assert updated["critic_verdict"] == "accepted"
    assert primary.status == "completed"
    assert secondary.status == "superseded"
    assert secondary.checkpoint_state["status"] == "superseded"
    assert secondary.checkpoint_state["finding_ids"] == ["f-skep"]
    assert orch.partial is False
    assert orch._has_unrecovered_partial_work(await orch.board.to_snapshot()) is False

    orch.partial = True
    await orch._phases(None, None)
    assert orch.partial is False
    assert orch.status == "completed"


@pytest.mark.asyncio
async def test_dual_critic_primary_fails_skeptic_succeeds_supersedes_primary(
    tmp_path: Path,
) -> None:
    def _script(messages: list[dict[str, Any]]) -> dict[str, Any]:
        is_skeptic = "Orthogonal Defense & Sanitizer Skeptic Review" in messages[0]["content"]
        return _submit_critic_done("f-prim", verdict="downgraded") if is_skeptic else _no_tool_done()

    orch = _make_orch(tmp_path, _ScriptedCriticLLM(_script))
    await orch.board.add_slice(_slice("s1"))
    cand = _cand("f-prim")
    await orch.board.add_finding(cand)
    snap = await orch.board.to_snapshot()

    updated = await orch._run_dual_critic(
        cand.model_dump(), {"finding_ids": ["f-prim"]}, snap, CRITIC_SYSTEM_PROMPT
    )

    primary = next(
        n for aid, n in orch.nodes.items() if aid.startswith("critic-") and "skeptic" not in aid
    )
    secondary = next(n for aid, n in orch.nodes.items() if aid.startswith("critic-skeptic-"))
    assert updated is not None
    assert updated["critic_verdict"] == "downgraded"
    assert primary.status == "superseded"
    assert primary.checkpoint_state["status"] == "superseded"
    assert primary.checkpoint_state["finding_ids"] == ["f-prim"]
    assert secondary.status == "completed"
    assert orch._has_unrecovered_partial_work(await orch.board.to_snapshot()) is False


@pytest.mark.asyncio
async def test_dual_critic_both_fail_retry_succeeds_supersedes_both_initial_nodes(
    tmp_path: Path,
) -> None:
    orch_ref: list[AuditOrchestrator] = []

    def _script(_messages: list[dict[str, Any]]) -> dict[str, Any]:
        if orch_ref and any(aid.startswith("critic-retry-") for aid in orch_ref[0].nodes):
            return _submit_critic_done("f-retry", verdict="accepted")
        return _no_tool_done()

    orch = _make_orch(tmp_path, _ScriptedCriticLLM(_script))
    orch_ref.append(orch)
    await orch.board.add_slice(_slice("s1"))
    cand = _cand("f-retry")
    await orch.board.add_finding(cand)
    snap = await orch.board.to_snapshot()

    updated = await orch._run_dual_critic(
        cand.model_dump(), {"finding_ids": ["f-retry"]}, snap, CRITIC_SYSTEM_PROMPT
    )

    primary = next(
        n
        for aid, n in orch.nodes.items()
        if aid.startswith("critic-") and not aid.startswith(("critic-skeptic-", "critic-retry-"))
    )
    secondary = next(n for aid, n in orch.nodes.items() if aid.startswith("critic-skeptic-"))
    retry = next(n for aid, n in orch.nodes.items() if aid.startswith("critic-retry-"))
    assert updated is not None
    assert updated["critic_verdict"] == "accepted"
    assert primary.status == "superseded"
    assert primary.checkpoint_state["status"] == "superseded"
    assert secondary.status == "superseded"
    assert secondary.checkpoint_state["status"] == "superseded"
    assert retry.status == "completed"
    assert orch.partial is False
    assert orch._has_unrecovered_partial_work(await orch.board.to_snapshot()) is False

    await orch._phases(None, None)
    assert orch.status == "completed"


@pytest.mark.asyncio
async def test_dual_critic_both_fail_and_retry_fails_stays_partial(tmp_path: Path) -> None:
    orch = _make_orch(tmp_path, _ScriptedCriticLLM(lambda _msgs: _no_tool_done()))
    await orch.board.add_slice(_slice("s1"))
    cand = _cand("f-fail")
    await orch.board.add_finding(cand)
    snap = await orch.board.to_snapshot()

    updated = await orch._run_dual_critic(
        cand.model_dump(), {"finding_ids": ["f-fail"]}, snap, CRITIC_SYSTEM_PROMPT
    )

    critic_nodes = [n for aid, n in orch.nodes.items() if aid.startswith("critic")]
    assert len(critic_nodes) == 3
    assert all(n.status in _FAILED_ATTEMPTS for n in critic_nodes)
    assert updated is None
    assert orch.partial is True
    final_board = await orch.board.to_snapshot()
    assert final_board["findings"]["f-fail"]["critic_verdict"] is None
    assert orch._has_unrecovered_partial_work(final_board) is True

    await orch._phases(None, None)
    assert orch.partial is True
    assert orch.status == "partial"


@pytest.mark.asyncio
async def test_phases_clears_sticky_partial_after_recovered_streaming_verifier(
    tmp_path: Path,
) -> None:
    orch = _make_orch(tmp_path)
    await orch.board.add_slice(_slice("s-active", status="completed"))
    await orch.board.add_slice(_slice("s-scope", status="skipped_scope", agent_id=None))
    await orch.board.add_finding(_cand("f-1", critic_verdict="accepted"))
    orch.nodes["hunter-1"] = _node("hunter-1", "hunter", "completed", slice_id="s-active")
    orch.nodes["verifier-1"] = _node(
        "verifier-1", "verifier", "max_iterations", finding_ids=["f-1"]
    )
    orch.nodes["verifier-2"] = _node("verifier-2", "verifier", "completed", finding_ids=["f-1"])
    orch.partial = True

    await orch._phases(None, None)

    assert orch.nodes["verifier-1"].status == "superseded"
    assert orch.partial is False
    assert orch.status == "completed"


@pytest.mark.asyncio
async def test_phases_preserves_partial_when_budget_limited_or_cancelled(tmp_path: Path) -> None:
    for mode in ("budget", "cancel"):
        orch = _make_orch(tmp_path)
        await orch.board.add_slice(_slice("s-active", status="completed"))
        await orch.board.add_finding(_cand("f-1", critic_verdict="accepted"))
        orch.partial = True
        if mode == "budget":
            orch.budget_limited = True
        else:
            orch.cancel.set()

        await orch._phases(None, None)

        assert orch.partial is True
        assert orch.status == ("budget_exhausted" if mode == "budget" else "cancelled")


@pytest.mark.asyncio
async def test_has_unrecovered_partial_work_keeps_partial_for_real_failures(tmp_path: Path) -> None:
    # 1. Later verifier failure after an earlier completion MUST NOT be superseded.
    orch = _make_orch(tmp_path)
    await orch.board.add_slice(_slice("s1"))
    await orch.board.add_finding(_cand("f-1", critic_verdict="accepted"))
    orch.nodes["verifier-1"] = _node("verifier-1", "verifier", "completed", finding_ids=["f-1"])
    orch.nodes["verifier-2"] = _node("verifier-2", "verifier", "failed", finding_ids=["f-1"])
    orch.partial = True
    await orch._phases(None, None)
    assert orch.nodes["verifier-2"].status == "failed"
    assert orch.status == "partial"

    # 2. Failed hunter slice keeps partial.
    orch2 = _make_orch(tmp_path)
    await orch2.board.add_slice(_slice("s1", status="failed"))
    orch2.partial = True
    await orch2._phases(None, None)
    assert orch2.status == "partial"

    # 3. Failed architect node keeps partial even when all slices completed.
    orch3 = _make_orch(tmp_path)
    await orch3.board.add_slice(_slice("s1", status="completed"))
    orch3.nodes["architect-1"] = _node("architect-1", "architect", "max_iterations")
    orch3.partial = True
    await orch3._phases(None, None)
    assert orch3.nodes["architect-1"].status == "max_iterations"
    assert orch3.status == "partial"

    # 4. Unreviewed hard-gate-passed finding in non-quick profile keeps partial.
    orch4 = _make_orch(tmp_path, audit_profile="standard")
    await orch4.board.add_slice(_slice("s1", status="completed"))
    await orch4.board.add_finding(_cand("f-unreviewed", critic_verdict=None, hard_gate_passed=True))
    orch4.partial = True
    await orch4._phases(None, None)
    assert orch4.status == "partial"

    # 5. skipped_budget slice keeps partial.
    orch5 = _make_orch(tmp_path, audit_profile="standard")
    await orch5.board.add_slice(_slice("s1", status="skipped_budget", agent_id=None))
    orch5.partial = True
    await orch5._phases(None, None)
    assert orch5.status == "partial"

    # 6. Quick profile skips critic phase, so unreviewed findings do not block completion.
    orch6 = _make_orch(tmp_path, audit_profile="quick")
    await orch6.board.add_slice(_slice("s1", status="completed"))
    await orch6.board.add_finding(_cand("f-quick", critic_verdict=None))
    assert orch6._has_unrecovered_partial_work(await orch6.board.to_snapshot()) is False


@pytest.mark.asyncio
async def test_dual_critic_superseded_sibling_does_not_mask_later_failed_critic(
    tmp_path: Path,
) -> None:
    def _script(messages: list[dict[str, Any]]) -> dict[str, Any]:
        is_skeptic = "Orthogonal Defense & Sanitizer Skeptic Review" in messages[0]["content"]
        return _no_tool_done() if is_skeptic else _submit_critic_done("f-1", verdict="accepted")

    orch = _make_orch(tmp_path, _ScriptedCriticLLM(_script))
    await orch.board.add_slice(_slice("s1"))
    cand1 = _cand("f-1")
    await orch.board.add_finding(cand1)
    await orch.board.add_finding(_cand("f-2", critic_verdict="accepted"))
    snap = await orch.board.to_snapshot()

    await orch._run_dual_critic(
        cand1.model_dump(), {"finding_ids": ["f-1"]}, snap, CRITIC_SYSTEM_PROMPT
    )
    orch.nodes["critic-99"] = _node("critic-99", "critic", "failed", finding_ids=["f-2"])

    assert orch._has_unrecovered_partial_work(await orch.board.to_snapshot()) is True
    assert orch.nodes["critic-99"].status == "failed"


@pytest.mark.asyncio
async def test_has_unrecovered_partial_work_ignores_ungated_findings(tmp_path: Path) -> None:
    orch = _make_orch(tmp_path, audit_profile="standard")
    await orch.board.add_slice(_slice("s1", status="completed"))
    await orch.board.add_finding(_cand("f-ungated", critic_verdict=None, hard_gate_passed=False))
    orch.partial = True

    assert orch._has_unrecovered_partial_work(await orch.board.to_snapshot()) is False
    await orch._phases(None, None)
    assert orch.partial is False
    assert orch.status == "completed"
