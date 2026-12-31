"""Wave 12A tests: sandbox_exec timeout clamps, recoverable resume, phase-scoped sandbox,
slice memory wiring, and Critic batching wiring.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel, Field

from app.services.audit_engine import AuditPipelineConfig, run_standalone_audit
from app.services.audit_engine.agents import orchestrator, prompts
from app.services.audit_engine.blackboard import (
    AuditBlackboard,
    CandidateFinding,
    EvidenceStep,
    HardGateValidator,
)
from app.services.audit_engine.intelligence import CodeIndex, CodeIntelligenceService, LSPBridge
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.audit_engine.runtime import (
    AgentConfig,
    AgentRunner,
    BaseAuditTool,
    LLMGateway,
    ModelRole,
    TaskEventBus,
    ToolExecutionResult,
)
from app.services.audit_engine.runtime.tool_protocol import ToolSpec
from app.services.audit_engine.sandbox import ExecResult
from app.services.audit_engine.tools import AuditToolContext
from app.services.audit_engine.tools.blackboard import BlackboardOpsTool
from app.services.audit_engine.tools.rules import RunCustomRuleTool
from app.services.audit_engine.tools.sandbox import SandboxExecTool, SandboxHttpTool
from app.services.llm import LLMConfig, LLMProvider, LLMService

FIX_DIFF = "@@ -2 +2 @@\n-    return eval(user_input)\n+    return str(user_input)"


class _DummyArgs(BaseModel):
    value: int = Field(default=1, ge=0)


class _TighterTool(BaseAuditTool[_DummyArgs]):
    name = "tighter_tool"
    description = "Tool with tighter specialized ceiling"
    args_model = _DummyArgs
    timeout_seconds = 15.0

    async def execute(self, args: _DummyArgs) -> ToolExecutionResult:
        return ToolExecutionResult(content=str(args.value))


class _DefaultTimeoutTool(BaseAuditTool[_DummyArgs]):
    name = "default_tool"
    description = "Tool inheriting default 60s timeout"
    args_model = _DummyArgs

    async def execute(self, args: _DummyArgs) -> ToolExecutionResult:
        return ToolExecutionResult(content=str(args.value))


class _ConfigurableTool(BaseAuditTool[_DummyArgs]):
    args_model = _DummyArgs
    description = "Configurable test tool"

    def __init__(
        self,
        name: str,
        fn,
        *,
        read_only: bool = True,
        requires_write_barrier: bool | None = None,
        timeout_seconds: float = 60.0,
    ):
        self.name = name
        self._fn = fn
        self.read_only = read_only
        self.requires_write_barrier = requires_write_barrier
        self.timeout_seconds = timeout_seconds

    async def execute(self, args: _DummyArgs) -> ToolExecutionResult:
        return await self._fn(args)


class _ScriptedLoopService:
    def __init__(self, *turns):
        self.config = LLMConfig(LLMProvider.OPENAI, "test-key", "gpt-4o-mini", max_tokens=256)
        self._turns = iter(turns)
        self.requests: list[list[dict]] = []

    async def chat_completion_stream(self, messages, **options):
        self.requests.append(json.loads(json.dumps(messages)))
        reply = next(self._turns)
        if callable(reply):
            reply = reply(messages)
        yield reply


def _turn(*calls, text: str = ""):
    return {
        "type": "done",
        "content": text,
        "tool_calls": list(calls),
        "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
        "finish_reason": "tool_calls" if calls else "stop",
    }


def _call(call_id: str, name: str, arguments: dict | str | None = None) -> dict:
    raw = (
        "{}"
        if arguments is None
        else (
            arguments if isinstance(arguments, str) else json.dumps(arguments, ensure_ascii=False)
        )
    )
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": raw},
    }


def _tool_ctx(tmp_path: Path, sandbox, *, timeout: float = 60.0) -> AuditToolContext:
    (tmp_path / "app.py").write_text(
        "def run(user_input):\n    return eval(user_input)\n", encoding="utf-8"
    )
    index = CodeIndex(tmp_path, tmp_path / "idx.sqlite")
    index.build()
    intel = CodeIntelligenceService(index, sandbox, lsp=LSPBridge(sandbox, primary_languages=[]))
    return AuditToolContext(
        task_id="t-v12",
        agent_id="verifier-1",
        role="verifier",
        project_root=tmp_path,
        intelligence=intel,
        blackboard=AuditBlackboard("t-v12", tmp_path),
        hard_gate=HardGateValidator(tmp_path),
        sandbox=sandbox,
        tool_timeout_seconds=timeout,
    )


class _ScriptedPipelineLLM(LLMService):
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
        self.requests: list[tuple[str, dict, int, list[dict]]] = []
        self._seq = 0

    async def chat_completion_stream(self, messages, **options):
        system = messages[0]["content"]
        task = json.loads(messages[1]["content"])
        turn = sum(1 for m in messages if m["role"] == "assistant")
        self.requests.append((system, task, turn, json.loads(json.dumps(messages))))
        calls = await self.script(system, task, turn, messages)
        formatted = []
        for name, args in calls:
            self._seq += 1
            formatted.append(
                {
                    "id": f"call-{self._seq}",
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)},
                }
            )
        yield {
            "type": "done",
            "content": "",
            "finish_reason": "tool_calls",
            "tool_calls": formatted,
            "usage": {"prompt_tokens": 12, "completion_tokens": 4, "total_tokens": 16},
        }


def _submit(kind: str, **payload) -> tuple[str, dict]:
    if kind == "candidate_finding":
        return "submit_candidate_finding", payload
    if kind == "slice_complete":
        return "complete_slice", payload
    return "submit_artifact", {"artifact_type": kind, "payload": payload}


def _plan(slices: list[dict] | None = None) -> tuple[str, dict]:
    return _submit(
        "architecture_plan",
        defense_primitives=[],
        taint_spec={},
        entry_points=[],
        slices=slices or [],
        summary="Architecture mapped.",
    )


def _make_finding_payload(
    finding_id: str,
    slice_id: str,
    *,
    file_path: str = "app.py",
    severity: str = "medium",
    line: int = 2,
    src_line: int = 1,
    src_code: str = "def run(user_input):",
    sink_code: str = "    return eval(user_input)",
    symbol: str = "run",
    vuln_type: str = "code_injection",
    cwe_id: str = "CWE-95",
) -> dict:
    return {
        "finding_id": finding_id,
        "slice_id": slice_id,
        "title": f"Finding {finding_id}",
        "vulnerability_type": vuln_type,
        "cwe_id": cwe_id,
        "severity": severity,
        "reachability": "external_proven",
        "file_path": file_path,
        "line_start": line,
        "line_end": line,
        "symbol_name": symbol,
        "summary": f"Issue {finding_id}",
        "evidence_chain": [
            {
                "step": 1,
                "role": "source",
                "file_path": file_path,
                "line_start": src_line,
                "line_end": src_line,
                "symbol": symbol,
                "code_snippet": src_code,
                "explanation": "External input enters handler.",
            },
            {
                "step": 2,
                "role": "sink",
                "file_path": file_path,
                "line_start": line,
                "line_end": line,
                "symbol": symbol,
                "code_snippet": sink_code,
                "explanation": "Unsanitized value reaches sink.",
            },
        ],
    }


# ---------------------------------------------------------------------------
# 1. ToolSpec.set_timeout & uses_write_barrier
# ---------------------------------------------------------------------------


def test_tool_set_timeout_preserves_higher_floors_and_clamps_tighter_ceilings(tmp_path: Path):
    ctx = _tool_ctx(tmp_path, sandbox=None, timeout=60.0)
    try:
        sb_exec = SandboxExecTool(ctx)
        sb_http = SandboxHttpTool(ctx)
        custom_rule = RunCustomRuleTool(ctx)

        assert ToolSpec.timeout_seconds == 60.0
        assert sb_exec.timeout_seconds == 130.0
        assert sb_http.timeout_seconds == 65.0
        assert custom_rule.timeout_seconds == 135.0

        # Ephemeral sandbox tools explicitly opt out of write barriers while staying non-read-only.
        assert sb_exec.read_only is False
        assert sb_exec.requires_write_barrier is False
        assert sb_exec.uses_write_barrier is False
        assert sb_http.read_only is False
        assert sb_http.requires_write_barrier is False
        assert sb_http.uses_write_barrier is False

        # BlackboardOpsTool still requires write barrier.
        bb_tool = BlackboardOpsTool(ctx)
        assert bb_tool.read_only is False
        assert bb_tool.uses_write_barrier is True

        # Higher global timeout raises high-floor tools cleanly.
        sb_exec.set_timeout(200.0)
        assert sb_exec.timeout_seconds == 200.0

        # Tighter tool stays clamped to its ceiling; default-timeout tool follows global.
        tighter = _TighterTool()
        tighter.set_timeout(60.0)
        assert tighter.timeout_seconds == 15.0
        tighter.set_timeout(5.0)
        assert tighter.timeout_seconds == 5.0

        default_tool = _DefaultTimeoutTool()
        default_tool.set_timeout(7.0)
        assert default_tool.timeout_seconds == 7.0
        default_tool.set_timeout(90.0)
        assert default_tool.timeout_seconds == 90.0
    finally:
        ctx.intelligence.index.close()


# ---------------------------------------------------------------------------
# 2. Inner sandbox.exec / sandbox_http timeout clamping
# ---------------------------------------------------------------------------


async def test_sandbox_exec_and_http_clamp_inner_timeouts_below_outer_budget(tmp_path: Path):
    exec_mock = AsyncMock(
        return_value=ExecResult(
            exit_code=0,
            stdout='{"status": 200, "headers": {}, "body": "ok"}\n',
            stderr="",
            duration_ms=5,
            timed_out=False,
            truncated=False,
        )
    )
    sandbox = SimpleNamespace(write_work_file=AsyncMock(), exec=exec_mock)
    ctx = _tool_ctx(tmp_path, sandbox=sandbox, timeout=60.0)
    try:
        sb_exec = SandboxExecTool(ctx)
        assert sb_exec.timeout_seconds == 130.0

        # Default 130s outer timeout with max 120s arg -> clamped to 118.0s (<= outer - 12s).
        res = await sb_exec.run({"command": ["echo", "hi"], "timeout": 120.0})
        assert not res.is_error
        passed_timeout = exec_mock.await_args.kwargs["timeout"]
        assert passed_timeout == 118.0
        assert passed_timeout <= sb_exec.timeout_seconds - 12.0

        # Tightened outer timeout (20s) clamps 30s request down to 8.0s.
        sb_exec.timeout_seconds = 20.0
        await sb_exec.run({"command": ["echo", "hi"], "timeout": 30.0})
        assert exec_mock.await_args.kwargs["timeout"] == 8.0

        # SandboxHttpTool clamps inner HTTP timeout <= outer - 10s and exec timeout below outer.
        sb_http = SandboxHttpTool(ctx)
        assert sb_http.timeout_seconds == 65.0
        http_res = await sb_http.run(
            {"method": "GET", "path": "/health", "port": 8080, "timeout": 60.0}
        )
        assert not http_res.is_error
        probe_cmd = exec_mock.await_args.args[0]
        probe_cfg = json.loads(probe_cmd[-1])
        assert probe_cfg["timeout"] == 55.0
        assert probe_cfg["timeout"] <= sb_http.timeout_seconds - 10.0
        assert exec_mock.await_args.kwargs["timeout"] <= sb_http.timeout_seconds - 8.0
    finally:
        ctx.intelligence.index.close()


# ---------------------------------------------------------------------------
# 3. Ephemeral sandbox timeout is recoverable & 2 consecutive timeouts emit tier_c_static hint
# ---------------------------------------------------------------------------


async def test_sandbox_exec_timeout_returns_recoverable_json_and_two_timeouts_emit_static_hint():
    async def hang_exec(args):
        await asyncio.sleep(5.0)
        return ToolExecutionResult(content="unreachable")

    async def ok_submit(args):
        return ToolExecutionResult(
            content=json.dumps({"verification_tier": "tier_c_static"}),
            artifact={"artifact_type": "verification_record", "finding_id": "f-tls"},
            terminal=True,
        )

    sb_exec = _ConfigurableTool(
        "sandbox_exec",
        hang_exec,
        read_only=False,
        requires_write_barrier=False,
        timeout_seconds=0.02,
    )
    submit_tool = _ConfigurableTool(
        "submit_artifact",
        ok_submit,
        read_only=False,
        requires_write_barrier=None,
    )

    service = _ScriptedLoopService(
        _turn(_call("sb-1", "sandbox_exec", {"value": 1})),
        _turn(_call("sb-2", "sandbox_exec", {"value": 2})),
        _turn(_call("sub-1", "submit_artifact", {"value": 3})),
    )
    runner = AgentRunner(
        AgentConfig(
            agent_id="verifier-tls",
            task_id="t-tls",
            role=ModelRole.VERIFIER,
            name="Verify f-tls",
            system_prompt=prompts.VERIFIER_SYSTEM_PROMPT,
            max_iterations=8,
            require_terminal_tool=True,
        ),
        LLMGateway(service),
        TaskEventBus("t-tls"),
        [sb_exec, submit_tool],
    )
    result = await runner.run("Verify TLS finding")
    assert result.status == "completed", result.error
    assert result.error is None
    assert result.checkpoint["state"]["in_flight_write"] is None
    assert result.checkpoint["state"]["sandbox_timeouts"] == 2
    assert len(result.submitted_artifacts) == 1

    # Inspect both tool results fed back to the LLM.
    first_tool_msg = service.requests[1][-1]
    first_payload = json.loads(first_tool_msg["content"])
    assert first_payload["error"] == "timeout"
    assert first_payload["timed_out"] is True
    assert first_payload["consecutive_timeouts"] == 1
    assert "--network none" in first_payload["hint"]

    second_tool_msg = service.requests[2][-1]
    second_payload = json.loads(second_tool_msg["content"])
    assert second_payload["error"] == "timeout"
    assert second_payload["timed_out"] is True
    assert second_payload["consecutive_timeouts"] == 2
    assert "tier_c_static" in second_payload["hint"]
    assert "--network none" in second_payload["hint"]
    assert "curl" in second_payload["hint"].lower() or "burp" in second_payload["hint"].lower()


async def test_sandbox_exec_non_timeout_resets_consecutive_timeout_counter():
    calls = 0

    async def flaky_exec(args):
        nonlocal calls
        calls += 1
        if calls in (1, 3):
            return ToolExecutionResult(
                content=json.dumps(
                    {"exit_code": 124, "timed_out": True, "stdout": "", "stderr": ""}
                ),
                is_error=False,
            )
        return ToolExecutionResult(
            content=json.dumps({"exit_code": 0, "timed_out": False, "stdout": "ok", "stderr": ""}),
            is_error=False,
        )

    sb_exec = _ConfigurableTool(
        "sandbox_exec", flaky_exec, read_only=False, requires_write_barrier=False
    )
    service = _ScriptedLoopService(
        _turn(_call("c1", "sandbox_exec", {"value": 1})),
        _turn(_call("c2", "sandbox_exec", {"value": 2})),
        _turn(_call("c3", "sandbox_exec", {"value": 3})),
        _turn(text="done"),
    )
    runner = AgentRunner(
        AgentConfig(
            agent_id="verifier-reset",
            task_id="t-reset",
            role=ModelRole.VERIFIER,
            name="Verify reset",
            system_prompt="Verify.",
        ),
        LLMGateway(service),
        TaskEventBus("t-reset"),
        [sb_exec],
    )
    result = await runner.run("Verify")
    assert result.status == "completed"
    # Counter went 1 -> 0 -> 1, so the 3rd call must report consecutive_timeouts == 1 (not 2).
    third_payload = json.loads(service.requests[3][-1]["content"])
    assert third_payload["consecutive_timeouts"] == 1
    assert result.checkpoint["state"]["sandbox_timeouts"] == 1


# ---------------------------------------------------------------------------
# 4. Blackboard write tools STILL enforce in_flight_write barrier
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool_name", ["submit_artifact", "blackboard_ops"])
async def test_blackboard_write_tools_still_enforce_in_flight_write_barrier(tool_name: str):
    async def hang_write(args):
        await asyncio.sleep(5.0)
        return ToolExecutionResult(content="unreachable")

    write_tool = _ConfigurableTool(
        tool_name,
        hang_write,
        read_only=False,
        requires_write_barrier=None,
        timeout_seconds=0.02,
    )
    args = (
        {"action": "record_defense", "value": 1} if tool_name == "blackboard_ops" else {"value": 1}
    )
    service = _ScriptedLoopService(_turn(_call("w-1", tool_name, args)))
    runner = AgentRunner(
        AgentConfig(
            agent_id="agent-w",
            task_id="t-barrier",
            role=ModelRole.CRITIC,
            name="Barrier check",
            system_prompt="Review.",
        ),
        LLMGateway(service),
        TaskEventBus("t-barrier"),
        [write_tool],
    )
    failed = await runner.run("Review")
    assert failed.status == "failed"
    assert f"Unconfirmed outcome for {tool_name} (w-1)" in (failed.error or "")
    assert failed.checkpoint["state"]["in_flight_write"] == "w-1"

    # Automatic resume (skip_interrupted_write=False) MUST STILL refuse to replay/skip it.
    resumed = await runner.resume_from_checkpoint(failed.checkpoint, skip_interrupted_write=False)
    assert resumed.status == "failed"
    assert "unconfirmed" in (resumed.error or "").lower()


# ---------------------------------------------------------------------------
# 5. Historical stuck 83/83 sandbox_exec checkpoint auto-depoisons cleanly
# ---------------------------------------------------------------------------


def _stuck_83_checkpoint(task_id: str, finding_id: str = "f-tls-83") -> dict:
    call_id = "chatcmpl-tool-96fb23409843827c"
    return {
        "version": 1,
        "task_id": task_id,
        "agent_id": "verifier-83",
        "role": "verifier",
        "status": "failed",
        "auto_retry_count": 1,
        "slice_id": None,
        "finding_ids": [finding_id],
        "budget": {"hard_token_cap": None, "calls": {}},
        "context": {
            "messages": [
                {"role": "system", "content": prompts.VERIFIER_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "finding_ids": [finding_id],
                            "candidate_test_files": [],
                            "sandbox_available": True,
                            "sandbox_tests_available": True,
                        }
                    ),
                },
                {
                    "role": "assistant",
                    "content": "Testing TLS certificate validation in sandbox.",
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": "sandbox_exec",
                                "arguments": json.dumps(
                                    {
                                        "script_language": "python",
                                        "script_content": "import ssl, socket; socket.create_connection(('example.com', 443))",
                                        "timeout": 60.0,
                                    }
                                ),
                            },
                        }
                    ],
                },
            ],
            "artifacts": {},
            "protected": [],
            "summaries": {},
        },
        "state": {
            "iterations": 3,
            "tool_calls": 4,
            "duration_ms": 62000,
            "pending": [
                {
                    "id": call_id,
                    "type": "function",
                    "function": {
                        "name": "sandbox_exec",
                        "arguments": json.dumps(
                            {
                                "script_language": "python",
                                "script_content": "import ssl, socket; socket.create_connection(('example.com', 443))",
                                "timeout": 60.0,
                            }
                        ),
                    },
                }
            ],
            "submitted_artifacts": [],
            "in_flight_write": call_id,
            "retryable": False,
            "error": (
                f"Unconfirmed outcome for sandbox_exec ({call_id}): "
                '{"error": "timeout", "message": "sandbox_exec exceeded its time limit."}'
            ),
            "seen_read_calls": [],
            "repeats": 0,
            "last_signature": "",
            "text_nudges": 0,
            "terminal": False,
            "wrap_up_sent": False,
            "extensions_used": 0,
        },
    }


@pytest.mark.parametrize("automatic_resume", [True, False], ids=["auto_resume", "manual_resume"])
async def test_historical_stuck_83_sandbox_exec_checkpoint_recovers_cleanly(
    tmp_path: Path, automatic_resume: bool
):
    (tmp_path / "tls_client.py").write_text(
        "import ssl\n"
        "def connect(host):\n"
        "    ctx = ssl._create_unverified_context()\n"
        "    return ctx\n",
        encoding="utf-8",
    )

    seen_recovery_messages: list[str] = []

    async def script(system, task, turn, messages):
        assert system == prompts.VERIFIER_SYSTEM_PROMPT
        assert "--network none" in system
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        assert tool_msgs, "Expected auto-depoisoned recovery tool result"
        last_tool = json.loads(tool_msgs[-1]["content"])
        seen_recovery_messages.append(tool_msgs[-1]["content"])
        assert last_tool["error"] == "timeout"
        assert last_tool["timed_out"] is True
        assert last_tool["recovered_from_checkpoint"] is True
        assert "--network none" in last_tool["message"]
        return [
            _submit(
                "verification_record",
                finding_id="f-tls-83",
                verification_tier="tier_c_static",
                verification_status="confirmed",
                poc_script="curl -vk https://<TARGET_HOST>/",
                reproduction_steps=["Inspect ssl._create_unverified_context() in tls_client.py:3."],
                expected_observation="Client accepts untrusted/MITM certificates without verification.",
                remediation_guide="Use ssl.create_default_context() with certificate verification enabled.",
                fix_diff="@@ -3 +3 @@\n-    ctx = ssl._create_unverified_context()\n+    ctx = ssl.create_default_context()",
            )
        ]

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        task_id=f"task-83-{automatic_resume}",
        audit_profile="standard",
        use_sandbox=False,
        use_offline_vuln_db=False,
        automatic_resume=automatic_resume,
        streaming_pipeline=False,
    )
    orch = orchestrator.AuditOrchestrator(cfg, _ScriptedPipelineLLM(script))
    orch.task_dir = tmp_path
    orch.board = AuditBlackboard(cfg.task_id, tmp_path)
    await orch.board.add_finding(
        CandidateFinding(
            finding_id="f-tls-83",
            author_agent_id="hunter-1",
            title="Improper TLS certificate validation",
            vulnerability_type="improper_cert_validation",
            cwe_id="CWE-295",
            severity="high",
            file_path="tls_client.py",
            line_start=3,
            line_end=3,
            summary="Uses ssl._create_unverified_context()",
            evidence_chain=[
                EvidenceStep(
                    step=1,
                    role="source",
                    file_path="tls_client.py",
                    line_start=2,
                    line_end=2,
                    code_snippet="def connect(host):",
                    explanation="Caller passes host.",
                ),
                EvidenceStep(
                    step=2,
                    role="sink",
                    file_path="tls_client.py",
                    line_start=3,
                    line_end=3,
                    code_snippet="    ctx = ssl._create_unverified_context()",
                    explanation="Disables TLS certificate verification.",
                ),
            ],
            hard_gate_passed=True,
            critic_verdict="accepted",
        )
    )
    orch.index = CodeIndex(tmp_path, tmp_path / "idx.sqlite")
    orch.index.build()
    orch.intelligence = CodeIntelligenceService(
        orch.index, None, lsp=LSPBridge(None, primary_languages=[]), exclude_patterns=()
    )
    try:
        stuck_ckpt = _stuck_83_checkpoint(cfg.task_id, "f-tls-83")
        await orch._agent(
            ModelRole.VERIFIER,
            "Verify f-tls-83",
            prompts.VERIFIER_SYSTEM_PROMPT,
            {
                "finding_ids": ["f-tls-83"],
                "candidate_test_files": [],
                "sandbox_available": False,
                "sandbox_tests_available": False,
            },
            finding_ids=("f-tls-83",),
            resume_checkpoint=stuck_ckpt,
        )
        assert orch.partial is False
        assert orch.nodes["verifier-83"].status == "completed"
        assert len(seen_recovery_messages) == 1
        stored = await orch.board.get_finding("f-tls-83")
        assert stored is not None
        assert stored.verification_tier == "tier_c_static"
        assert stored.verification_status == "confirmed"
        assert stored.poc_output is None
    finally:
        orch.index.close()


# ---------------------------------------------------------------------------
# 6. Phase-scoped owned sandbox closes after Baseline and re-starts lazily for Verification
# ---------------------------------------------------------------------------


async def test_phase_scoped_owned_sandbox_closes_after_baseline_and_restarts_for_verification(
    tmp_path: Path, monkeypatch
):
    (tmp_path / "app.py").write_text(
        "def run(user_input):\n    return eval(user_input)\n", encoding="utf-8"
    )
    lifecycle: list[str] = []
    phase_sandbox_state: dict[str, tuple[bool, bool]] = {}

    class TrackingSandbox:
        def __init__(self, spec):
            self.spec = spec
            self.active = False
            self.start_count = 0
            self.close_count = 0
            self.work: dict[str, bytes] = {}

        async def start(self, project_root):
            self.root = Path(project_root)
            self.active = True
            self.start_count += 1
            lifecycle.append("start")

        async def close(self):
            if self.active:
                self.active = False
            self.close_count += 1
            lifecycle.append("close")

        async def write_work_file(self, path, value):
            self.work[path] = value.encode() if isinstance(value, str) else value

        async def read_work_file(self, path):
            return self.work[path]

        async def exec(self, cmd, **options):
            if cmd[0] == "python3" and "/work/" in " ".join(cmd):
                return ExecResult(
                    exit_code=0,
                    stdout="DYNAMIC_OK\n",
                    stderr="",
                    duration_ms=5,
                    timed_out=False,
                    truncated=False,
                )
            return ExecResult(
                exit_code=0,
                stdout="",
                stderr="",
                duration_ms=2,
                timed_out=False,
                truncated=False,
            )

    created: list[TrackingSandbox] = []

    def make_box(spec):
        box = TrackingSandbox(spec)
        created.append(box)
        return box

    monkeypatch.setattr(orchestrator, "PersistentSandbox", make_box)

    orch_ref: list[orchestrator.AuditOrchestrator] = []

    async def script(system, task, turn, messages):
        orch = orch_ref[0]
        box = created[0]
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            phase_sandbox_state["architect"] = (orch.sandbox is not None, box.active)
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
            phase_sandbox_state["hunting"] = (orch.sandbox is not None, box.active)
            return [
                _submit(
                    "candidate_finding", **_make_finding_payload("f-eval", "s1", severity="high")
                ),
                _submit("slice_complete", slice_id="s1", summary="Found eval."),
            ]
        if system == prompts.CRITIC_SYSTEM_PROMPT:
            phase_sandbox_state["critic"] = (orch.sandbox is not None, box.active)
            return [
                _submit(
                    "critic_review",
                    finding_id="f-eval",
                    verdict="accepted",
                    confidence=0.95,
                    reachability="external_proven",
                    caller_checked=True,
                    defense_checked=True,
                    reasoning="Confirmed eval.",
                )
            ]
        assert system == prompts.VERIFIER_SYSTEM_PROMPT
        phase_sandbox_state["verification"] = (orch.sandbox is not None, box.active)
        if turn == 0:
            return [
                (
                    "sandbox_exec",
                    {
                        "script_language": "python",
                        "script_content": "print('DYNAMIC_OK')",
                        "script_name": "verify_eval",
                    },
                )
            ]
        return [
            _submit(
                "verification_record",
                finding_id="f-eval",
                verification_tier="tier_b_script",
                verification_status="confirmed",
                remediation_guide="Remove eval.",
                fix_diff=FIX_DIFF,
            )
        ]

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=True,
        use_offline_vuln_db=False,
        verification_level="sandbox",
        streaming_pipeline=False,
    )
    orch = orchestrator.AuditOrchestrator(cfg, _ScriptedPipelineLLM(script))
    orch_ref.append(orch)
    result = await orch.run()
    assert result.status == "completed", (result.error, result.warnings)

    assert len(created) == 1
    box = created[0]
    # Sandbox was closed after Baseline -> inactive through Architect/Hunting/Critic ->
    # lazily restarted for Verification -> closed in finally!
    assert phase_sandbox_state["architect"] == (False, False)
    assert phase_sandbox_state["hunting"] == (False, False)
    assert phase_sandbox_state["critic"] == (False, False)
    assert phase_sandbox_state["verification"] == (True, True)
    assert box.start_count == 2
    assert box.close_count >= 2
    assert box.active is False
    assert orch.sandbox is None
    assert lifecycle[:4] == ["start", "close", "start", "close"]


async def test_injected_sandbox_is_not_closed_by_phase_scoped_lifecycle(tmp_path: Path):
    (tmp_path / "app.py").write_text(
        "def run(user_input):\n    return eval(user_input)\n", encoding="utf-8"
    )
    injected = SimpleNamespace(
        closed=False,
        close=AsyncMock(),
        exec=AsyncMock(
            return_value=ExecResult(
                exit_code=0, stdout="", stderr="", duration_ms=1, timed_out=False, truncated=False
            )
        ),
        write_work_file=AsyncMock(),
        read_work_file=AsyncMock(return_value=b""),
    )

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
        return [_submit("slice_complete", slice_id="s1", summary="Clean.")]

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=True,
        use_offline_vuln_db=False,
        enable_verifier=False,
        streaming_pipeline=False,
    )
    orch = orchestrator.AuditOrchestrator(cfg, _ScriptedPipelineLLM(script))
    orch.sandbox = injected
    result = await orch.run()
    assert result.status == "completed", (result.error, result.warnings)
    assert orch._owns_sandbox is False
    assert orch.sandbox is injected
    injected.close.assert_not_awaited()


# ---------------------------------------------------------------------------
# 7. End-to-end Slice Memory & Critic Batching wiring in Orchestrator
# ---------------------------------------------------------------------------


async def test_orchestrator_slice_memory_reuses_unchanged_slice_and_invalidates_on_change(
    tmp_path: Path, monkeypatch
):
    mem_dir = tmp_path / "mem"
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(mem_dir))
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(mem_dir))
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def run(user_input):\n    return eval(user_input)\n", encoding="utf-8"
    )
    (repo / "auth.py").write_text("def require_auth(req):\n    return True\n", encoding="utf-8")

    hunter_runs: list[str] = []

    async def script(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s-eval",
                            "slice_type": "entrypoint_module",
                            "title": "Eval slice",
                            "priority": "P0",
                            "target_files": ["app.py"],
                        }
                    ]
                )
            ]
        if system in prompts.HUNTER_SYSTEM_PROMPTS.values():
            sid = task["slice"]["slice_id"]
            hunter_runs.append(sid)
            if sid == "s-eval":
                return [
                    _submit(
                        "candidate_finding",
                        **_make_finding_payload("f-mem-1", sid, severity="medium"),
                    ),
                    _submit("slice_complete", slice_id=sid, summary="Found eval in app.py."),
                ]
            return [_submit("slice_complete", slice_id=sid, summary="Checked auth middleware.")]
        assert system == prompts.CRITIC_SYSTEM_PROMPT
        return [
            _submit(
                "critic_review",
                finding_id=fid,
                verdict="accepted",
                confidence=0.9,
                reachability="external_proven",
                caller_checked=True,
                defense_checked=True,
                reasoning="Confirmed.",
            )
            for fid in task["finding_ids"]
        ]

    base_cfg = AuditPipelineConfig(
        project_root=repo,
        project_id="proj-slice-mem",
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        enable_project_security_memory=True,
        force_full_reaudit=False,
        streaming_pipeline=False,
    )
    # Run 1 (cold): runs Hunters and persists verified slices into slice_audit_memory.
    res1 = await run_standalone_audit(base_cfg, _ScriptedPipelineLLM(script))
    assert res1.status == "completed", (res1.error, res1.warnings)
    assert "s-eval" in hunter_runs
    total_slices = len(hunter_runs)
    assert total_slices >= 1
    assert res1.repo_stats["slices_skipped_memory"] == 0
    assert ProjectSecurityMemory().get_stats("proj-slice-mem")["slice_entries"] == total_slices

    # Run 2 (warm, unchanged): skips LLM Hunters, restores validated hard_gate_passed finding!
    hunter_runs.clear()
    res2 = await run_standalone_audit(base_cfg, _ScriptedPipelineLLM(script))
    assert res2.status == "completed", (res2.error, res2.warnings)
    assert hunter_runs == []
    assert res2.repo_stats["slices_skipped_memory"] == total_slices
    assert len(res2.findings) == 1
    assert res2.findings[0].finding_id == "f-mem-1"
    assert res2.findings[0].hard_gate_passed is True
    assert res2.findings[0].critic_verdict == "accepted"

    # Run 3 (sibling auth middleware changed): invalidates s-eval fingerprint even though app.py is unchanged!
    (repo / "auth.py").write_text(
        "def require_auth(req):\n    return req.user is not None\n", encoding="utf-8"
    )
    hunter_runs.clear()
    res3 = await run_standalone_audit(base_cfg, _ScriptedPipelineLLM(script))
    assert res3.status == "completed"
    assert "s-eval" in hunter_runs
    assert res3.repo_stats["slices_skipped_memory"] == 0

    # Run 4 (force_full_reaudit=True): bypasses slice memory even when unchanged.
    hunter_runs.clear()
    res4 = await run_standalone_audit(
        base_cfg.model_copy(update={"force_full_reaudit": True}),
        _ScriptedPipelineLLM(script),
    )
    assert res4.status == "completed"
    assert "s-eval" in hunter_runs
    assert res4.repo_stats["slices_skipped_memory"] == 0


async def test_orchestrator_slice_memory_skips_persisting_failed_slices(
    tmp_path: Path, monkeypatch
):
    mem_dir = tmp_path / "mem_fail"
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(mem_dir))
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(mem_dir))
    repo = tmp_path / "repo_fail"
    repo.mkdir()
    (repo / "app.py").write_text("def run(x):\n    return x\n", encoding="utf-8")

    async def failing_script(system, task, turn, messages):
        if system == prompts.ARCHITECT_SYSTEM_PROMPT:
            return [
                _plan(
                    [
                        {
                            "slice_id": "s-fail",
                            "slice_type": "entrypoint_module",
                            "title": "Failing slice",
                            "priority": "P0",
                            "target_files": ["app.py"],
                        }
                    ]
                )
            ]
        raise ConnectionError("hunter crashed mid-slice")

    cfg = AuditPipelineConfig(
        project_root=repo,
        project_id="proj-fail-slice",
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        max_auto_retries=0,
        streaming_pipeline=False,
    )
    res = await run_standalone_audit(cfg, _ScriptedPipelineLLM(failing_script))
    assert res.status == "partial"
    assert ProjectSecurityMemory().get_stats("proj-fail-slice")["slice_entries"] == 0


async def test_orchestrator_slice_memory_preserves_dotdir_target_paths(tmp_path: Path, monkeypatch):
    mem_dir = tmp_path / "mem_dot"
    monkeypatch.setenv("SHADOWLENS_PROJECT_MEMORY_DIR", str(mem_dir))
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(mem_dir))
    repo = tmp_path / "repo_dot"
    wf_dir = repo / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text("name: CI\non: push\n", encoding="utf-8")
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    cfg = AuditPipelineConfig(
        project_root=repo,
        project_id="proj-dotdir",
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        streaming_pipeline=False,
    )
    orch = orchestrator.AuditOrchestrator(cfg, _ScriptedPipelineLLM(lambda *a: []))
    orch.task_dir = tmp_path
    orch.board = AuditBlackboard(cfg.task_id, tmp_path)
    orch.index = CodeIndex(repo, tmp_path / "dot_idx.sqlite")
    orch.index.build()
    try:
        from app.services.audit_engine.blackboard import AuditSlice

        dot_slice = AuditSlice(
            slice_id="s-dot-ci",
            slice_type="entrypoint_module",
            title="Workflow CI",
            priority="P1",
            target_files=["./.github/workflows/ci.yml"],
        )
        sm, fp = await orch._compute_slice_memory_fingerprint(dot_slice)
        assert sm is not None and fp is not None
        assert ".github/workflows/ci.yml" in orch._scope_file_hashes
        assert "github/workflows/ci.yml" not in orch._scope_file_hashes
    finally:
        orch.index.close()


async def test_orchestrator_non_streaming_critic_batches_same_file_medium_low_and_isolates_high(
    tmp_path: Path,
):
    (tmp_path / "app.py").write_text(
        "def f_high(x):\n"
        "    return eval(x)\n"
        "def f_m1(a):\n"
        "    return str(a)\n"
        "def f_m2(b):\n"
        "    return repr(b)\n"
        "def f_low(c):\n"
        "    return format(c)\n",
        encoding="utf-8",
    )
    critic_batches_seen: list[tuple[list[str], bool]] = []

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
            return [
                _submit(
                    "candidate_finding",
                    **_make_finding_payload(
                        "f-high",
                        "s1",
                        severity="high",
                        src_line=1,
                        line=2,
                        src_code="def f_high(x):",
                        sink_code="    return eval(x)",
                        symbol="f_high",
                    ),
                ),
                _submit(
                    "candidate_finding",
                    **_make_finding_payload(
                        "f-m1",
                        "s1",
                        severity="medium",
                        src_line=3,
                        line=4,
                        src_code="def f_m1(a):",
                        sink_code="    return str(a)",
                        symbol="f_m1",
                        vuln_type="info_exposure",
                        cwe_id="CWE-200",
                    ),
                ),
                _submit(
                    "candidate_finding",
                    **_make_finding_payload(
                        "f-m2",
                        "s1",
                        severity="medium",
                        src_line=5,
                        line=6,
                        src_code="def f_m2(b):",
                        sink_code="    return repr(b)",
                        symbol="f_m2",
                        vuln_type="log_injection",
                        cwe_id="CWE-117",
                    ),
                ),
                _submit(
                    "candidate_finding",
                    **_make_finding_payload(
                        "f-low",
                        "s1",
                        severity="low",
                        src_line=7,
                        line=8,
                        src_code="def f_low(c):",
                        sink_code="    return format(c)",
                        symbol="f_low",
                        vuln_type="format_string",
                        cwe_id="CWE-134",
                    ),
                ),
                _submit("slice_complete", slice_id="s1", summary="Submitted 4 findings."),
            ]
        is_skeptic = "Orthogonal Defense & Sanitizer Skeptic Review" in system
        critic_batches_seen.append((list(task["finding_ids"]), is_skeptic))
        return [
            _submit(
                "critic_review",
                finding_id=fid,
                verdict="accepted",
                confidence=0.9,
                reachability="external_proven",
                caller_checked=True,
                defense_checked=True,
                reasoning=f"Confirmed {fid}.",
            )
            for fid in task["finding_ids"]
        ]

    cfg = AuditPipelineConfig(
        project_root=tmp_path,
        use_sandbox=False,
        use_offline_vuln_db=False,
        enable_verifier=False,
        streaming_pipeline=False,
        dual_critic_high_severity=True,
    )
    result = await run_standalone_audit(cfg, _ScriptedPipelineLLM(script))
    assert result.status == "completed", (result.error, result.warnings)

    # High finding gets Dual-Critic isolation (primary + skeptic singleton batches);
    # the 3 same-file medium/low findings share ONE batched Critic review!
    high_batches = [b for b, _ in critic_batches_seen if "f-high" in b]
    assert high_batches == [["f-high"], ["f-high"]]
    assert any(is_skep for b, is_skep in critic_batches_seen if b == ["f-high"])

    non_high_batches = [b for b, _ in critic_batches_seen if "f-high" not in b]
    assert len(non_high_batches) == 1
    assert set(non_high_batches[0]) == {"f-low", "f-m1", "f-m2"}

    assert {f.finding_id: f.critic_verdict for f in result.findings} == {
        "f-high": "accepted",
        "f-m1": "accepted",
        "f-m2": "accepted",
        "f-low": "accepted",
    }
