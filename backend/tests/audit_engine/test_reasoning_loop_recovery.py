"""Regression tests for reasoning-loop/empty-reply recovery and review-phase auto-resume."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import litellm
from sqlalchemy import create_engine, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.agent_task import AgentTask, AgentTaskStatus
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine import persistence
from app.services.audit_engine.agents import prompts
from app.services.audit_engine.agents.orchestrator import AuditOrchestrator
from app.services.audit_engine.blackboard import AuditBlackboard, CandidateFinding, EvidenceStep
from app.services.audit_engine.intelligence import (
    CodeIndex,
    CodeIntelligenceService,
    LSPBridge,
)
from app.services.audit_engine.pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditSlice,
    AuditUsage,
)
from app.services.audit_engine.runtime import ModelRole
from app.services.audit_engine.runtime.gateway import is_context_poisoning_error
from app.services.llm.adapters.litellm_adapter import LiteLLMAdapter
from app.services.llm.types import LLMConfig, LLMMessage, LLMProvider, LLMRequest


def _make_config() -> LLMConfig:
    return LLMConfig(
        provider=LLMProvider.OPENAI_COMPATIBLE,
        model="nvidia-spark/qwen4-35b-a3b",
        api_key="test-key",
        base_url="https://api.openai.com/v1",
    )


def _make_request() -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role="user", content="audit this code")])


async def test_litellm_stream_classifies_reasoning_loop_over_api_connection_error(monkeypatch):
    adapter = LiteLLMAdapter(_make_config())
    loop_msg = (
        "这条回复已停止：模型的推理陷入了循环，最近 128 行和句子在重复同一段 9 行的内容，至少四遍；"
        "请重新提问，或在 设置 › 模型 › 回复 › 停止循环的回复 中关闭这项检查 "
        "(502: you can retry your request) Original exception: APIConnectionError\n"
        "Give Feedback / Get Help: https://github.com/BerriAI/litellm/issues/new\n"
        "LiteLLM.Info: debug"
    )
    exc = litellm.exceptions.APIConnectionError(
        message=loop_msg, llm_provider="openai", model="nvidia-spark/qwen4-35b-a3b"
    )
    monkeypatch.setattr(adapter, "_validate_request_config", lambda: True)
    monkeypatch.setattr(adapter, "_request_client", lambda: None)
    monkeypatch.setattr(litellm, "acompletion", AsyncMock(side_effect=exc))

    chunks = [chunk async for chunk in adapter.stream_complete(_make_request())]
    assert len(chunks) == 1
    err = chunks[0]
    assert err["type"] == "error"
    assert err["error_type"] == "reasoning_loop"
    assert "模型推理陷入复读循环被网关中止" in err["user_message"]
    assert "重复同一段 9 行" in err["user_message"]
    assert "Give Feedback" not in err["user_message"]
    assert "Original exception" not in err["user_message"]
    assert "无法连接到 API 服务" not in err["user_message"]


async def test_litellm_stream_classifies_empty_reasoning_reply(monkeypatch):
    adapter = LiteLLMAdapter(_make_config())
    msg = (
        "NVIDIA-SPARK: an empty reply (the model answered nothing; try again) — "
        "cut at its length, the whole output spent on reasoning (the request's limit was 16384 tokens)"
    )
    monkeypatch.setattr(adapter, "_validate_request_config", lambda: True)
    monkeypatch.setattr(adapter, "_request_client", lambda: None)
    monkeypatch.setattr(litellm, "acompletion", AsyncMock(side_effect=RuntimeError(msg)))

    chunks = [chunk async for chunk in adapter.stream_complete(_make_request())]
    err = chunks[0]
    assert err["error_type"] == "empty_reasoning_reply"
    assert "模型输出全部消耗在推理过程导致空回复" in err["user_message"]
    assert "16384" in err["user_message"]


async def test_litellm_stream_preserves_sanitized_unknown_error_and_fatal_auth(monkeypatch):
    adapter = LiteLLMAdapter(_make_config())
    monkeypatch.setattr(adapter, "_validate_request_config", lambda: True)
    monkeypatch.setattr(adapter, "_request_client", lambda: None)

    monkeypatch.setattr(
        litellm,
        "acompletion",
        AsyncMock(
            side_effect=RuntimeError(
                "Upstream exploded with Bearer secret-token-value and sk-abc123456789\n"
                "LiteLLM.Info: ignore me\nProvider List: https://docs.litellm.ai"
            )
        ),
    )
    err = [c async for c in adapter.stream_complete(_make_request())][0]
    assert err["error_type"] == "unknown"
    assert err["user_message"].startswith("LLM 调用失败：")
    assert "secret-token-value" not in err["user_message"]
    assert "sk-abc123456789" not in err["user_message"]
    assert "LiteLLM.Info" not in err["user_message"]

    auth_exc = litellm.exceptions.AuthenticationError(
        message="Invalid API key", llm_provider="openai", model="nvidia-spark/qwen4-35b-a3b"
    )
    monkeypatch.setattr(litellm, "acompletion", AsyncMock(side_effect=auth_exc))
    auth_err = [c async for c in adapter.stream_complete(_make_request())][0]
    assert auth_err["error_type"] == "authentication"


def test_is_context_poisoning_error_controls():
    assert is_context_poisoning_error("reasoning_loop")
    assert is_context_poisoning_error("empty_reasoning_reply")
    assert is_context_poisoning_error("模型推理陷入复读循环被网关中止")
    assert is_context_poisoning_error("模型的推理陷入了循环，重复同一段 9 行")
    assert is_context_poisoning_error("the whole output spent on reasoning")
    assert is_context_poisoning_error("Model returned an empty final answer")
    assert is_context_poisoning_error("Incomplete model turn (length)")
    assert is_context_poisoning_error("Agent stalled on repeated tool calls")
    assert is_context_poisoning_error("Agent stalled on redundant read-only tool calls")

    assert not is_context_poisoning_error("等待模型输出超时")
    assert not is_context_poisoning_error("HTTP 403 Forbidden")
    assert not is_context_poisoning_error("无法连接到 API 服务，请检查网络连接")
    assert not is_context_poisoning_error(None)
    assert not is_context_poisoning_error("")


class _RecordingCriticLLM:
    def __init__(self, script):
        self.config = _make_config()
        self._script = list(script)
        self.calls: list[dict] = []

    def get_agent_timeout_config(self):
        return {"sub_agent_timeout": 0, "tool_timeout": 10}

    async def chat_completion_stream(
        self, messages, *, tools=None, temperature=None, max_tokens=None, **extra
    ):
        self.calls.append(
            {
                "messages": list(messages),
                "temperature": temperature,
                "max_tokens": max_tokens,
                "reasoning_effort": extra.get("reasoning_effort"),
            }
        )
        action = self._script.pop(0)
        if action["kind"] == "error":
            yield {
                "type": "error",
                "error_type": action["error_type"],
                "error": action["message"],
                "user_message": action["message"],
            }
            return
        yield {
            "type": "done",
            "content": "",
            "tool_calls": [
                {
                    "id": f"call-{len(self.calls)}",
                    "type": "function",
                    "function": {
                        "name": action.get("tool_name", "submit_artifact"),
                        "arguments": json.dumps(
                            action.get("arguments", action.get("artifact", {})),
                            ensure_ascii=False,
                        ),
                    },
                }
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
            "finish_reason": "tool_calls",
        }


def _critic_artifact(finding_id: str) -> dict:
    return {
        "artifact_type": "critic_review",
        "payload": {
            "finding_id": finding_id,
            "verdict": "accepted",
            "confidence": 0.9,
            "reasoning": "Verified in source.",
            "caller_checked": True,
            "defense_checked": True,
            "reachability": "external_proven",
        },
    }


async def _setup_orchestrator(tmp_path: Path, llm, *, automatic_resume: bool = False):
    (tmp_path / "app.py").write_text("def sink(x):\n    return eval(x)\n", encoding="utf-8")
    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        audit_profile="standard",
        use_sandbox=False,
        use_offline_vuln_db=False,
        output_language="zh-CN",
        audit_temperature=0.1,
        max_auto_retries=1,
        auto_retry_backoff_seconds=0.0,
        automatic_resume=automatic_resume,
        streaming_pipeline=False,
    )
    orch = AuditOrchestrator(cfg, llm)
    orch.task_dir = tmp_path
    orch.board = AuditBlackboard(cfg.task_id, tmp_path)
    await orch.board.add_finding(
        CandidateFinding(
            finding_id="f-1",
            author_agent_id="hunter-1",
            title="Eval injection",
            vulnerability_type="code_injection",
            cwe_id="CWE-95",
            severity="high",
            file_path="app.py",
            line_start=2,
            line_end=2,
            summary="eval",
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="app.py",
                    line_start=1,
                    line_end=1,
                    code_snippet="def sink(x):",
                    explanation="src",
                ),
                EvidenceStep(
                    step=2,
                    role="sink",
                    file_path="app.py",
                    line_start=2,
                    line_end=2,
                    code_snippet="    return eval(x)",
                    explanation="sink",
                ),
            ],
            hard_gate_passed=True,
        )
    )
    orch.index = CodeIndex(tmp_path, tmp_path / "idx.sqlite")
    orch.intelligence = CodeIntelligenceService(
        orch.index, None, lsp=LSPBridge(None, primary_languages=[]), exclude_patterns=()
    )
    return orch


def _poisoned_checkpoint(task_id: str, error_text: str, status: str = "failed") -> dict:
    return {
        "version": 1,
        "task_id": task_id,
        "agent_id": "critic-84",
        "role": "critic",
        "status": status,
        "auto_retry_count": 1,
        "slice_id": None,
        "finding_ids": ["f-1"],
        "budget": {"hard_token_cap": None, "calls": {}},
        "context": {
            "messages": [
                {"role": "system", "content": prompts.CRITIC_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps({"finding_id": "f-1"})},
                {"role": "assistant", "content": "POISONED_TURN_14_LOOP"},
                {"role": "user", "content": "OLD_HISTORY_MARKER"},
            ],
            "artifacts": {},
            "protected": [],
            "summaries": {},
        },
        "state": {
            "iterations": 14,
            "tool_calls": 20,
            "duration_ms": 1000,
            "pending": [],
            "submitted_artifacts": [],
            "in_flight_write": None,
            "retryable": True,
            "error": error_text,
            "seen_read_calls": [],
            "repeats": 0,
            "last_signature": "",
            "text_nudges": 0,
            "terminal": False,
            "wrap_up_sent": False,
            "extensions_used": 0,
        },
    }


async def test_in_turn_loop_recovery_preserves_context_with_low_effort_and_jitter(tmp_path: Path):
    loop_msg = (
        "模型推理陷入复读循环被网关中止：这条回复已停止：模型的推理陷入了循环，"
        "重复同一段 9 行 (502: you can retry your request)"
    )
    llm = _RecordingCriticLLM(
        [
            {
                "kind": "done",
                "tool_name": "read_code",
                "arguments": {"file_path": "app.py", "start_line": 1, "end_line": 2},
            },
            {
                "kind": "error",
                "error_type": "reasoning_loop",
                "message": loop_msg,
            },
            {"kind": "done", "artifact": _critic_artifact("f-1")},
        ]
    )
    orch = await _setup_orchestrator(tmp_path, llm)
    try:
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
        )
        assert len(llm.calls) == 3
        assert llm.calls[1]["temperature"] == 0.1
        assert llm.calls[1]["reasoning_effort"] is None
        assert llm.calls[2]["temperature"] == 0.3
        assert llm.calls[2]["reasoning_effort"] == "low"
        retry_rendered = json.dumps(llm.calls[2]["messages"], ensure_ascii=False)
        assert "return eval(x)" in retry_rendered
        assert "repetition loop" in llm.calls[2]["messages"][-1]["content"]
        assert "系统恢复提示" not in retry_rendered
        assert orch.nodes["critic-1"].status == "completed"
    finally:
        orch.index.close()


async def test_in_node_retry_depoisons_context_and_bumps_temperature(tmp_path: Path):
    loop_err = {
        "kind": "error",
        "error_type": "reasoning_loop",
        "message": "模型推理陷入复读循环被网关中止：重复同一段 9 行",
    }
    llm = _RecordingCriticLLM(
        [
            loop_err,
            loop_err,
            {"kind": "done", "artifact": _critic_artifact("f-1")},
        ]
    )
    orch = await _setup_orchestrator(tmp_path, llm)
    try:
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
        )
        assert len(llm.calls) == 3
        assert llm.calls[0]["temperature"] == 0.1
        assert llm.calls[0]["reasoning_effort"] is None
        assert llm.calls[1]["temperature"] == 0.3
        assert llm.calls[1]["reasoning_effort"] == "low"
        assert llm.calls[2]["temperature"] == 0.25
        assert llm.calls[2]["reasoning_effort"] == "low"
        retry_msgs = llm.calls[2]["messages"]
        assert len(retry_msgs) == 3
        assert "系统恢复提示" in retry_msgs[-1]["content"]
        assert orch.nodes["critic-1"].status == "completed"
        assert any("清空脏上下文" in w for w in orch.warnings)
    finally:
        orch.index.close()


async def test_in_node_poisoning_retry_escalates_second_depoisoned_attempt(tmp_path: Path):
    loop_err = {
        "kind": "error",
        "error_type": "reasoning_loop",
        "message": "模型推理陷入复读循环被网关中止：重复同一段 9 行",
    }
    llm = _RecordingCriticLLM(
        [
            loop_err,
            loop_err,
            loop_err,
            loop_err,
            {"kind": "done", "artifact": _critic_artifact("f-1")},
        ]
    )
    orch = await _setup_orchestrator(tmp_path, llm)
    try:
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
        )
        assert len(llm.calls) == 5
        assert llm.calls[2]["temperature"] == 0.25
        assert llm.calls[2]["reasoning_effort"] == "low"
        assert llm.calls[4]["temperature"] == 0.4
        assert llm.calls[4]["reasoning_effort"] == "low"
        assert orch.nodes["critic-1"].status == "completed"
        assert any("(2/2)" in w for w in orch.warnings)
    finally:
        orch.index.close()


async def test_automatic_resume_retries_poisoning_checkpoint_up_to_cap(tmp_path: Path):
    llm = _RecordingCriticLLM([{"kind": "done", "artifact": _critic_artifact("f-1")}])
    orch = await _setup_orchestrator(tmp_path, llm, automatic_resume=True)
    try:
        ckpt_count_2 = {
            **_poisoned_checkpoint(orch.config.task_id, "模型推理陷入复读循环被网关中止"),
            "auto_retry_count": 2,
        }
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt_count_2,
        )
        assert len(llm.calls) == 1
        assert llm.calls[0]["reasoning_effort"] == "low"
        assert llm.calls[0]["temperature"] == 0.55
        assert orch.nodes["critic-84"].status == "completed"

        ckpt_count_3 = {
            **_poisoned_checkpoint(orch.config.task_id, "模型推理陷入复读循环被网关中止"),
            "auto_retry_count": 3,
        }
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1 capped",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt_count_3,
        )
        assert len(llm.calls) == 1
        assert orch.partial is True

        orch.partial = False
        ckpt_timeout = {
            **_poisoned_checkpoint(orch.config.task_id, "等待模型输出超时"),
            "auto_retry_count": 1,
        }
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1 timeout",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt_timeout,
        )
        assert len(llm.calls) == 1
        assert orch.partial is True

        orch.partial = False
        ckpt_non_retryable = _poisoned_checkpoint(
            orch.config.task_id, "模型推理陷入复读循环被网关中止"
        )
        ckpt_non_retryable["state"]["retryable"] = False
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1 non-retryable",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt_non_retryable,
        )
        assert len(llm.calls) == 1
        assert orch.partial is True

        orch.partial = False
        orch.config = orch.config.model_copy(update={"max_auto_retries": 0})
        ckpt_retries_disabled = {
            **_poisoned_checkpoint(orch.config.task_id, "模型推理陷入复读循环被网关中止"),
            "auto_retry_count": 1,
        }
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1 retries disabled",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt_retries_disabled,
        )
        assert len(llm.calls) == 1
        assert orch.partial is True
    finally:
        orch.index.close()


async def test_manual_resume_from_poisoned_checkpoint_resets_context(tmp_path: Path):
    llm = _RecordingCriticLLM([{"kind": "done", "artifact": _critic_artifact("f-1")}])
    orch = await _setup_orchestrator(tmp_path, llm, automatic_resume=False)
    try:
        ckpt = _poisoned_checkpoint(orch.config.task_id, "模型推理陷入复读循环被网关中止")
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt,
        )
        assert len(llm.calls) == 1
        assert llm.calls[0]["reasoning_effort"] == "low"
        assert llm.calls[0]["temperature"] == 0.25
        rendered = json.dumps(llm.calls[0]["messages"], ensure_ascii=False)
        assert "POISONED_TURN_14_LOOP" not in rendered
        assert "OLD_HISTORY_MARKER" not in rendered
        assert "系统恢复提示" in rendered
        assert orch.nodes["critic-84"].status == "completed"
    finally:
        orch.index.close()


async def test_manual_resume_from_timeout_checkpoint_keeps_history(tmp_path: Path):
    llm = _RecordingCriticLLM([{"kind": "done", "artifact": _critic_artifact("f-1")}])
    orch = await _setup_orchestrator(tmp_path, llm, automatic_resume=False)
    try:
        ckpt = _poisoned_checkpoint(orch.config.task_id, "等待模型输出超时")
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt,
        )
        assert len(llm.calls) == 1
        assert llm.calls[0]["temperature"] == 0.1
        rendered = json.dumps(llm.calls[0]["messages"], ensure_ascii=False)
        assert "POISONED_TURN_14_LOOP" in rendered
        assert "系统恢复提示" not in rendered
        assert orch.nodes["critic-84"].status == "completed"
    finally:
        orch.index.close()


async def test_resume_from_stalled_checkpoint_bumps_temperature_and_keeps_history(tmp_path: Path):
    llm = _RecordingCriticLLM(
        [
            {"kind": "done", "artifact": _critic_artifact("f-1")},
            {"kind": "done", "artifact": _critic_artifact("f-1")},
            {"kind": "done", "artifact": _critic_artifact("f-1")},
        ]
    )
    orch = await _setup_orchestrator(tmp_path, llm, automatic_resume=False)
    try:
        # Empty submitted_artifacts -> resets poisoned history via execute_fresh_depoisoned
        orch.config = orch.config.model_copy(update={"audit_temperature": 0.0})
        ckpt_empty = _poisoned_checkpoint(orch.config.task_id, "Agent stalled on repeated tool calls")
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1 stalled empty artifacts",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt_empty,
        )
        assert len(llm.calls) == 1
        assert llm.calls[0]["temperature"] == 0.15
        assert llm.calls[0]["reasoning_effort"] == "low"
        rendered_empty = json.dumps(llm.calls[0]["messages"], ensure_ascii=False)
        assert "POISONED_TURN_14_LOOP" not in rendered_empty
        assert "系统恢复提示" in rendered_empty

        # Non-empty submitted_artifacts -> preserves history and bumps temperature
        ckpt_with_art = _poisoned_checkpoint(
            orch.config.task_id, "Agent stalled on repeated tool calls"
        )
        ckpt_with_art["state"]["submitted_artifacts"] = [{"artifact_type": "finding", "finding_id": "f-0"}]
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1 stalled zero temp",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt_with_art,
        )
        assert len(llm.calls) == 2
        assert llm.calls[1]["temperature"] == 0.15
        rendered_kept = json.dumps(llm.calls[1]["messages"], ensure_ascii=False)
        assert "POISONED_TURN_14_LOOP" in rendered_kept
        assert "stalled on repeated identical tool calls" in rendered_kept

        orch.config = orch.config.model_copy(update={"audit_temperature": 0.1})
        await orch._agent(
            ModelRole.CRITIC,
            "Review f-1 stalled nonzero temp",
            prompts.CRITIC_SYSTEM_PROMPT,
            {"finding_id": "f-1"},
            finding_ids=("f-1",),
            resume_checkpoint=ckpt_with_art,
        )
        assert len(llm.calls) == 3
        assert llm.calls[2]["temperature"] == 0.25
        assert orch.nodes["critic-84"].status == "completed"
    finally:
        orch.index.close()


def _make_finding(
    finding_id: str,
    *,
    hard_gate_passed: bool = True,
    critic_verdict: str | None = None,
    verification_status: str | None = None,
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        author_agent_id="hunter-1",
        title=f"Finding {finding_id}",
        vulnerability_type="xss",
        severity="medium",
        hard_gate_passed=hard_gate_passed,
        critic_verdict=critic_verdict,
        verification_status=verification_status,
    )


def _make_result(
    task_id: str,
    status: str,
    slices: list[AuditSlice],
    findings: list[CandidateFinding],
    nodes: list[AgentTreeNodeRecord],
) -> AuditPipelineResult:
    return AuditPipelineResult(
        task_id=task_id,
        phase="critic",
        status=status,
        repo_stats={},
        blackboard_notes={},
        slices=slices,
        signals=[],
        findings=findings,
        agent_nodes=nodes,
        coverage=AuditCoverage(),
        usage=AuditUsage(cost_usd=0.0),
        warnings=[],
    )


def test_should_auto_resume_partial_includes_critic_and_failed_verifier_signatures():
    done_slice = AuditSlice(
        slice_id="s1", slice_type="sink_family", priority="P0", title="S1", status="completed"
    )
    cancel = asyncio.Event()

    # 58/58 completed slices + 1 unreviewed critic finding
    res_critic = _make_result(
        "t1",
        "partial",
        [done_slice],
        [_make_finding("f-xss", hard_gate_passed=True, critic_verdict=None)],
        [
            AgentTreeNodeRecord(
                agent_id="critic-84",
                role="critic",
                name="Review f-xss",
                status="failed",
                result_summary="模型推理陷入复读循环被网关中止",
            )
        ],
    )
    assert persistence._should_auto_resume_partial(
        res_critic,
        cancel_event=cancel,
        auto_resume_enabled=True,
        auto_resume_rounds=0,
        max_rounds=3,
    ) == (True, 1, ("critic:f-xss",))

    # Failed verifier node + unverified accepted finding
    res_verifier = _make_result(
        "t1",
        "partial",
        [done_slice],
        [
            _make_finding(
                "f-ver",
                hard_gate_passed=True,
                critic_verdict="accepted",
                verification_status="unverified",
            )
        ],
        [
            AgentTreeNodeRecord(
                agent_id="verifier-9",
                role="verifier",
                name="Verify f-ver",
                status="failed",
                result_summary="等待模型输出超时",
            )
        ],
    )
    assert persistence._should_auto_resume_partial(
        res_verifier,
        cancel_event=cancel,
        auto_resume_enabled=True,
        auto_resume_rounds=0,
        max_rounds=3,
    ) == (True, 1, ("verifier:f-ver",))

    # Without a failed verifier node, unverified accepted finding alone must NOT trigger resume
    res_quick = _make_result(
        "t1",
        "partial",
        [done_slice],
        [
            _make_finding(
                "f-ok",
                hard_gate_passed=True,
                critic_verdict="accepted",
                verification_status="unverified",
            )
        ],
        [],
    )
    assert persistence._should_auto_resume_partial(
        res_quick,
        cancel_event=cancel,
        auto_resume_enabled=True,
        auto_resume_rounds=0,
        max_rounds=3,
    ) == (False, 0, ())


async def _setup_db(tmp_path: Path):
    from app.db.base import Base

    db_file = tmp_path / "loop_recovery.sqlite"
    sync_engine = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(sync_engine)
    sync_engine.dispose()
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as db:
        db.add(User(id="u1", username="owner", email="owner@example.test", hashed_password="x"))
        db.add(Project(id="p1", name="proj", source_type="zip", owner_id="u1", is_active=True))
        db.add(
            AgentTask(
                id="t-review",
                project_id="p1",
                created_by="u1",
                engine_version="v2",
                status=AgentTaskStatus.PENDING,
                audit_plan={"auto_resume": True},
            )
        )
        await db.commit()
    return engine, factory


async def test_worker_stall_guard_tracks_critic_progress_and_stops_on_zero_progress(
    tmp_path: Path, monkeypatch
):
    engine, factory = await _setup_db(tmp_path)
    try:
        done_slice = AuditSlice(
            slice_id="s1", slice_type="sink_family", priority="P0", title="S1", status="completed"
        )
        rounds = [
            # Round 1: 2 pending critics
            _make_result(
                "t-review",
                "partial",
                [done_slice],
                [_make_finding("f1"), _make_finding("f2")],
                [
                    AgentTreeNodeRecord(
                        agent_id="c1",
                        role="critic",
                        name="C1",
                        status="failed",
                        result_summary="reasoning_loop",
                    )
                ],
            ),
            # Round 2: f1 reviewed -> real progress even though slice count is still 1/1
            _make_result(
                "t-review",
                "partial",
                [done_slice],
                [_make_finding("f1", critic_verdict="accepted"), _make_finding("f2")],
                [
                    AgentTreeNodeRecord(
                        agent_id="c2",
                        role="critic",
                        name="C2",
                        status="failed",
                        result_summary="reasoning_loop",
                    )
                ],
            ),
            # Round 3: stuck on f2 (stall 1)
            _make_result(
                "t-review",
                "partial",
                [done_slice],
                [_make_finding("f1", critic_verdict="accepted"), _make_finding("f2")],
                [
                    AgentTreeNodeRecord(
                        agent_id="c2",
                        role="critic",
                        name="C2",
                        status="failed",
                        result_summary="reasoning_loop",
                    )
                ],
            ),
            # Round 4: still stuck on f2 (stall 2 -> stop)
            _make_result(
                "t-review",
                "partial",
                [done_slice],
                [_make_finding("f1", critic_verdict="accepted"), _make_finding("f2")],
                [
                    AgentTreeNodeRecord(
                        agent_id="c2",
                        role="critic",
                        name="C2",
                        status="failed",
                        result_summary="reasoning_loop",
                    )
                ],
            ),
        ]
        calls = 0

        class _FakeProvider:
            async def run(self, cfg, llm, *, event_bus, cancel_event, on_state_sync, on_checkpoint):
                nonlocal calls
                res = rounds[calls]
                calls += 1
                await on_state_sync(res)
                await on_checkpoint(
                    {
                        "agent_id": "orchestrator",
                        "agent_name": "Audit orchestrator",
                        "agent_type": "orchestrator",
                        "status": res.status,
                        "checkpoint_type": "phase",
                        "checkpoint_name": "test",
                        "state_data": {
                            "blackboard": {
                                "task_id": "t-review",
                                "slices": {},
                                "findings": {},
                                "signals": {},
                            },
                            "nodes": {
                                "orchestrator": AgentTreeNodeRecord(
                                    agent_id="orchestrator",
                                    role="orchestrator",
                                    name="Audit orchestrator",
                                    status=res.status,
                                ).model_dump()
                            },
                            "slice_checkpoints": {},
                        },
                    }
                )
                return res

        async def _fake_persist_ckpt(sf, tid, record, *, snapshot=None, run_id=None):
            if snapshot is not None:
                async with sf() as db:
                    row = await db.get(AgentTask, tid)
                    if row is not None:
                        row.status = snapshot.status
                        await db.commit()

        monkeypatch.setattr(persistence, "get_audit_engine_provider", lambda **_kw: _FakeProvider())
        monkeypatch.setattr(persistence, "load_resume_state", AsyncMock(return_value={"nodes": {}}))
        monkeypatch.setattr(persistence, "persist_checkpoint", _fake_persist_ckpt)
        monkeypatch.setattr(persistence, "persist_runtime_event", AsyncMock())
        monkeypatch.setattr(persistence, "resolve_git_commit_sha", lambda _root: None)

        await persistence.run_v2_task_worker(
            "t-review", factory, workspace_loader=AsyncMock(return_value=tmp_path)
        )
        # Round 1 -> resume (round 1), Round 2 (progress!) -> resume (round 2),
        # Round 3 (first stall on f2, stalled_rounds=1) -> resume (round 3),
        # Round 4 (second stall on f2, stalled_rounds=2) -> break!
        assert calls == 4
        async with factory() as db:
            row = (
                await db.execute(select(AgentTask).where(AgentTask.id == "t-review"))
            ).scalar_one()
            assert row.status == AgentTaskStatus.PARTIAL
            assert (row.audit_plan or {}).get("auto_resume_rounds") == 3
    finally:
        await engine.dispose()
