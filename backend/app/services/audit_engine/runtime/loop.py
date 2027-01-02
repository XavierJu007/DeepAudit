"""Task-scoped native function-calling loop for source review."""

import asyncio
import hashlib
import json
from collections.abc import Awaitable, Callable, Iterable
from contextlib import aclosing
from itertools import takewhile
from time import monotonic
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from ..evidence_prefetch import READ_ONLY_MEMO_TOOLS
from .context import ContextManager
from .events import EventType, RuntimeEvent, TaskEventBus
from .gateway import BudgetExhaustedError, LLMGateway, ModelRole, is_recoverable_error
from .tool_protocol import BaseAuditTool, ToolExecutionResult

RunStatus = Literal["completed", "failed", "cancelled", "budget_exhausted", "max_iterations"]
_EPHEMERAL_SANDBOX_TOOLS = frozenset({"sandbox_exec", "sandbox_http"})
_REASONING_TRUNCATION_NUDGE = (
    "Reasoning hit the single-turn output limit. Do not deliberate further; "
    "emit your final tool call immediately."
)
_REASONING_LOOP_NUDGE = (
    "Your previous reasoning entered a repetition loop and was aborted by the gateway. "
    "Keep reasoning brief without repeating yourself, and emit your next tool call or "
    "final submission immediately."
)
_REASONING_LOOP_MARKERS = (
    "reasoning_loop",
    "reasoning loop",
    "repetitive reasoning",
    "looping response",
    "推理陷入",
    "复读循环",
    "重复同一段",
    "停止循环的回复",
)


def _is_reasoning_only_truncation(chunk: dict[str, Any]) -> bool:
    return (
        chunk.get("finish_reason") == "length"
        and not (chunk.get("content") or "").strip()
        and not (chunk.get("tool_calls") or [])
    )


def _is_reasoning_loop_error(error_type: str | None, raw_err: str, message: str) -> bool:
    if error_type == "reasoning_loop":
        return True
    haystack = f"{raw_err}\n{message}".lower()
    return any(marker in haystack for marker in _REASONING_LOOP_MARKERS)


def _is_reasoning_exhaustion_error(message: str, error_type: str | None = None) -> bool:
    if error_type == "empty_reasoning_reply":
        return True
    low = (message or "").lower()
    if not low:
        return False
    if any(marker in low for marker in ("spent on reasoning", "消耗在推理", "reasoning loop")):
        return True
    return "empty reply" in low and ("length" in low or "reasoning" in low)


class AgentConfig(BaseModel):
    agent_id: str
    task_id: str
    role: ModelRole
    name: str
    system_prompt: str
    max_iterations: int = Field(default=50, ge=1)
    max_extension_iterations: int = Field(default=0, ge=0, le=6)
    max_tool_concurrency: int = Field(default=6, ge=1)
    timeout_seconds: float | None = Field(default=1800, gt=0)
    stall_limit: int = Field(default=3, ge=1)
    require_terminal_tool: bool = False
    temperature: float | None = None
    reasoning_effort: str | None = None
    max_tokens: int | None = Field(default=None, ge=1)
    tool_memo: Any | None = None

    @field_validator("timeout_seconds", mode="before")
    @classmethod
    def _unlimited_timeout(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            value = float(stripped)
        return None if value == 0 else value


class AgentRunResult(BaseModel):
    agent_id: str
    role: ModelRole
    status: RunStatus
    final_text: str
    submitted_artifacts: list[dict[str, Any]]
    iterations: int
    tool_calls: int
    tokens_prompt: int
    tokens_completion: int
    tokens_cached: int
    cost_usd: float
    duration_ms: int
    error: str | None
    checkpoint: dict[str, Any]


class _RunState(BaseModel):
    iterations: int = 0
    tool_calls: int = 0
    submitted_artifacts: list[dict[str, Any]] = Field(default_factory=list)
    final_text: str = ""
    error: str | None = None
    retryable: bool = True
    pending: list[dict[str, Any]] = Field(default_factory=list)
    in_flight_write: str | None = None
    last_signature: str = ""
    repeats: int = 0
    text_nudges: int = 0
    wrap_up_sent: bool = False
    terminal: bool = False
    duration_ms: int = 0
    extensions_used: int = 0
    seen_cross_file_hops: list[str] = Field(default_factory=list)
    seen_read_calls: list[str] = Field(default_factory=list)
    redundant_read_turns: int = 0
    redundant_hint_sent: bool = False
    sandbox_timeouts: int = 0


def _is_ephemeral_sandbox_timeout(
    result: ToolExecutionResult,
) -> tuple[bool, dict[str, Any] | None]:
    parsed: dict[str, Any] | None = None
    try:
        loaded = json.loads(result.content)
        if isinstance(loaded, dict):
            parsed = loaded
    except (TypeError, ValueError):
        parsed = None
    if result.outcome_unknown:
        return True, parsed
    if parsed is not None:
        if parsed.get("timed_out") is True or parsed.get("error") == "timeout":
            return True, parsed
        if result.is_error:
            msg = f"{parsed.get('error', '')} {parsed.get('message', '')}".lower()
            if "timeout" in msg or "timed out" in msg or "time limit" in msg:
                return True, parsed
    elif result.is_error:
        lowered = result.content.lower()
        if "timeout" in lowered or "timed out" in lowered or "time limit" in lowered:
            return True, None
    return False, parsed


def _extract_cross_file_paths(content: str) -> set[str]:
    paths: set[str] = set()
    try:
        parsed = json.loads(content)
    except ValueError:
        return paths

    def walk(obj: Any, depth: int = 0) -> None:
        if depth > 6 or len(paths) >= 64:
            return
        if isinstance(obj, dict):
            fp = obj.get("file_path")
            if isinstance(fp, str) and fp:
                paths.add(fp)
            for key in ("nodes", "results", "incoming", "outgoing", "root"):
                if key in obj:
                    walk(obj[key], depth + 1)
        elif isinstance(obj, list):
            for item in obj[:40]:
                walk(item, depth + 1)

    walk(parsed)
    return paths


def blackboard_arguments(call: dict[str, Any]) -> dict[str, Any]:
    function = call["function"]
    if function["name"] != "blackboard_ops":
        return {}
    args = function.get("arguments")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except (ValueError, RecursionError):
            return {}
    return args if isinstance(args, dict) else {}


def _preview_tool_args(raw: object) -> object:
    if raw is None:
        return None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
            rendered = json.dumps(parsed, ensure_ascii=False)
            if len(rendered) <= 2000:
                return parsed
            return rendered[:2000] + " ... (truncated)"
        except ValueError:
            return text[:2000] + (" ... (truncated)" if len(text) > 2000 else "")
    rendered = json.dumps(raw, ensure_ascii=False, default=str)
    return raw if len(rendered) <= 2000 else rendered[:2000] + " ... (truncated)"


def _preview_tool_output(text: str | None, limit: int = 2000) -> str:
    if not text:
        return ""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... ({len(text) - limit} chars truncated)"


class AgentRunner:
    def __init__(
        self,
        config: AgentConfig,
        gateway: LLMGateway,
        event_bus: TaskEventBus,
        tools: Iterable[BaseAuditTool[Any]] = (),
        *,
        context: ContextManager | None = None,
        cancel_event: asyncio.Event | None = None,
        phase: str = "audit",
        on_checkpoint: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ):
        if event_bus.task_id != config.task_id:
            raise ValueError("The event bus must belong to this task")
        self.config = config
        self.gateway = gateway
        self.event_bus = event_bus
        self.context = context
        self.cancel_event = cancel_event if cancel_event is not None else asyncio.Event()
        self.phase = phase
        self._on_checkpoint = on_checkpoint
        self._tools: dict[str, BaseAuditTool[Any]] = {}
        self._pending_tools: dict[tuple[str, str], BaseAuditTool[Any]] = {}
        for tool in tools:
            if tool.name in self._tools:
                raise ValueError(f"Duplicate tool name: {tool.name}")
            self._tools[tool.name] = tool
        self._semaphore = asyncio.Semaphore(config.max_tool_concurrency)
        self._state = _RunState()
        self._status = "running"
        self._started: float | None = None

    @property
    def checkpoint(self) -> dict[str, Any]:
        state = self._state.model_dump(mode="json")
        if self._started is not None:
            state["duration_ms"] += int((monotonic() - self._started) * 1000)
        return {
            "version": 1,
            "task_id": self.config.task_id,
            "agent_id": self.config.agent_id,
            "role": self.config.role.value,
            "status": self._status,
            "state": state,
            "context": self.context.snapshot() if self.context is not None else None,
            "budget": self.gateway.budget.snapshot(agent_id=self.config.agent_id),
        }

    async def _save(self) -> None:
        if self._on_checkpoint is not None:
            await self._on_checkpoint(self.checkpoint)

    async def _emit(self, kind: EventType, message: str = "", **payload: Any) -> None:
        await self.event_bus.publish(
            RuntimeEvent(
                task_id=self.config.task_id,
                agent_id=self.config.agent_id,
                agent_role=self.config.role.value,
                phase=self.phase,
                event_type=kind,
                message=message,
                payload=payload,
            )
        )

    async def resume_from_checkpoint(
        self,
        checkpoint: dict[str, Any],
        *,
        cancel_event: asyncio.Event | None = None,
        allow_cap_increase: bool = False,
        wrap_up: bool = False,
        skip_interrupted_write: bool = False,
        pending_tools: Iterable[BaseAuditTool[Any]] = (),
    ) -> AgentRunResult:
        if self._started is not None:
            raise RuntimeError("Agent is already running")
        if (
            checkpoint["version"] != 1
            or checkpoint["task_id"] != self.config.task_id
            or checkpoint["agent_id"] != self.config.agent_id
            or checkpoint["role"] != self.config.role.value
        ):
            raise ValueError("Checkpoint version or agent identity mismatch")
        self._state = _RunState.model_validate(checkpoint["state"])
        if self.context is None:
            self.context = ContextManager(self.config.system_prompt, "")
        self.context.restore(checkpoint["context"])
        self.gateway.budget.restore(checkpoint["budget"], allow_cap_increase=allow_cap_increase)
        state = self._state
        stalled = (
            state.repeats >= self.config.stall_limit or "stalled" in (state.error or "").lower()
        )
        truncated = "length" in (state.error or "").lower()
        state.repeats = 0
        state.last_signature = ""
        state.redundant_read_turns = 0
        state.redundant_hint_sent = False
        if state.in_flight_write and state.pending:
            call = state.pending[0]
            call_name = call["function"]["name"]
            if call["id"] == state.in_flight_write:
                if call_name in _EPHEMERAL_SANDBOX_TOOLS:
                    state.sandbox_timeouts += 1
                    recovery = json.dumps(
                        {
                            "error": "timeout",
                            "timed_out": True,
                            "recovered_from_checkpoint": True,
                            "message": (
                                f"Previous ephemeral {call_name} call timed out or was interrupted "
                                "inside the --network none sandbox and has been cleared."
                            ),
                            "hint": (
                                "Do not retry blocking network/TLS/service commands inside "
                                "--network none. Use short explicit timeouts (<=10s) on 127.0.0.1, "
                                "inspect/invoke the real local module directly, or submit "
                                "verification_tier='tier_c_static' with a concrete static "
                                "curl/Burp PoC template (no poc_output)."
                            ),
                        },
                        ensure_ascii=False,
                    )
                    await self.context.append_tool_result(
                        call_name,
                        call["id"],
                        recovery,
                        preserve=True,
                    )
                    state.pending.pop(0)
                    state.in_flight_write = None
                elif skip_interrupted_write:
                    await self.context.append_tool_result(
                        call_name,
                        call["id"],
                        "Interrupted write with unknown outcome. Do not replay this call. Check the blackboard before continuing.",
                        preserve=True,
                    )
                    state.pending.pop(0)
                    state.in_flight_write = None
        # Retired tool declarations may finish calls already journaled by an older worker.
        # Only those call IDs can use them. New model turns see the current schemas.
        self._pending_tools = {
            (call["id"], tool.name): tool
            for tool in pending_tools
            for call in state.pending
            if call["function"]["name"] == tool.name
        }
        if stalled and not state.pending:
            self.context.messages.append(
                {
                    "role": "user",
                    "content": "Your previous attempt stalled on repeated identical tool calls. Do NOT repeat the same "
                    "tool call or arguments. Inspect the validation errors carefully, change your arguments "
                    f"or tool, or finish your assignment by calling {self._terminal_tool}.",
                }
            )
        elif truncated and not state.pending:
            self.context.messages.append(
                {
                    "role": "user",
                    "content": "Your previous response exceeded the single-turn output token limit and was truncated. "
                    f"Keep your reasoning brief and emit ONE concise tool call now (e.g. call {self._terminal_tool}).",
                }
            )
        elif wrap_up and not state.pending:
            state.wrap_up_sent = True
            self.context.messages.append(
                {
                    "role": "user",
                    "content": f"Call {self._terminal_tool} now using the evidence already gathered.",
                }
            )
        return await self.run(cancel_event=cancel_event)

    async def run(
        self, initial_task_msg: str = "", *, cancel_event: asyncio.Event | None = None
    ) -> AgentRunResult:
        if self._started is not None:
            raise RuntimeError("Agent is already running")
        if self.context is None:
            self.context = ContextManager(self.config.system_prompt, initial_task_msg)
        if self._tools:
            self._tools.setdefault("read_artifact", self.context.artifact_reader)
        event = cancel_event if cancel_event is not None else self.cancel_event
        self._started = monotonic()
        self._status = "running"
        state = self._state
        state.error = None
        state.retryable = True
        deadline = (
            asyncio.get_running_loop().time()
            + self.config.timeout_seconds
            - state.duration_ms / 1000
            if self.config.timeout_seconds is not None
            else None
        )
        try:
            try:
                status = await self._run_until_cancelled(event, deadline)
            except BudgetExhaustedError as exc:
                status, state.error = "budget_exhausted", str(exc)
            except Exception as exc:
                status, state.error = "failed", str(exc)
                state.retryable = is_recoverable_error(exc)
            self._status = status
            saved_ok = False
            grace_timeout = (
                min(5.0, max(0.5, float(self.config.timeout_seconds or 5.0)))
                if deadline is not None
                else None
            )
            save_deadline = (
                max(deadline, asyncio.get_running_loop().time() + grace_timeout)
                if deadline is not None and grace_timeout is not None
                else None
            )
            try:
                async with asyncio.timeout_at(save_deadline):
                    await self._save()
                    saved_ok = True
                    await self._emit(
                        "agent_error" if state.error else "agent_complete",
                        state.error or status,
                        status=status,
                    )
            except TimeoutError:
                if not saved_ok or status not in {"completed", "budget_exhausted"}:
                    status, state.error = "failed", state.error or "Agent time limit exceeded"
            except Exception as exc:
                if not saved_ok or status not in {"completed", "budget_exhausted"}:
                    status, state.error = "failed", state.error or str(exc)
        except asyncio.CancelledError:
            self._status = "cancelled"
            raise
        finally:
            state.duration_ms += int((monotonic() - self._started) * 1000)
            self._started = None

        self._status = status
        usage = self.gateway.budget.usage_for(self.config.agent_id)
        return AgentRunResult(
            agent_id=self.config.agent_id,
            role=self.config.role,
            status=status,
            final_text=state.final_text,
            submitted_artifacts=state.submitted_artifacts,
            iterations=state.iterations,
            tool_calls=state.tool_calls,
            tokens_prompt=usage.prompt_tokens,
            tokens_completion=usage.completion_tokens,
            tokens_cached=usage.cached_tokens,
            cost_usd=usage.cost_usd,
            duration_ms=state.duration_ms,
            error=state.error,
            checkpoint=self.checkpoint,
        )

    async def _run_until_cancelled(self, event: asyncio.Event, deadline: float | None) -> RunStatus:
        if event.is_set():
            return "cancelled"
        if deadline is not None and asyncio.get_running_loop().time() >= deadline:
            raise TimeoutError("Agent time limit exceeded")
        work = asyncio.create_task(self._drive(event))
        cancellation = asyncio.create_task(event.wait())
        try:
            wait_timeout = (
                deadline - asyncio.get_running_loop().time() if deadline is not None else None
            )
            done, _ = await asyncio.wait(
                (work, cancellation),
                return_when=asyncio.FIRST_COMPLETED,
                timeout=wait_timeout,
            )
            if work in done:
                return work.result()
            if event.is_set():
                return "cancelled"
            raise TimeoutError("Agent time limit exceeded")
        finally:
            work.cancel()
            cancellation.cancel()
            await asyncio.gather(work, cancellation, return_exceptions=True)

    @property
    def _terminal_tool(self) -> str:
        return "complete_slice" if "complete_slice" in self._tools else "submit_artifact"

    @property
    def _active_context(self) -> ContextManager:
        # run() and restore() install the context before any driving method executes.
        assert self.context is not None, "AgentRunner context is installed by run()/restore()"
        return self.context

    def _read_only(self, call: dict[str, Any]) -> bool:
        name = call["function"]["name"]
        if name == "blackboard_ops":
            return blackboard_arguments(call).get("action") in (
                "read_digest",
                "get_function_summary",
            )
        tool = self._tools.get(name)
        return name not in {
            "submit_artifact",
            "submit_candidate_finding",
            "complete_slice",
            "sandbox_exec",
            "sandbox_http",
        } and (tool is None or tool.read_only)

    def _requires_write_barrier(self, call: dict[str, Any]) -> bool:
        name = call["function"]["name"]
        if name in _EPHEMERAL_SANDBOX_TOOLS:
            return False
        if name == "blackboard_ops" and self._read_only(call):
            return False
        tool = self._tools.get(name) or self._pending_tools.get((call["id"], name))
        if tool is not None:
            return tool.uses_write_barrier
        return not self._read_only(call)

    def _canonical_call_key(self, call: dict[str, Any]) -> str:
        fn = call["function"]
        args = fn.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                pass
        return json.dumps(
            [fn["name"], args], sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )

    def _signature(self, calls: list[dict[str, Any]]) -> str:
        batch = []
        for call in calls:
            fn = call["function"]
            args = fn.get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    pass
            batch.append(json.dumps([fn["name"], args], sort_keys=True, ensure_ascii=False))
        if all(self._read_only(call) for call in calls):
            batch.sort()
        return hashlib.sha256(json.dumps(batch).encode()).hexdigest()

    async def _drive(self, cancel: asyncio.Event) -> RunStatus:
        await self._save()
        await self._emit("agent_start", self.config.name)
        state = self._state
        schemas = [self._tools[name].to_openai_schema() for name in sorted(self._tools)]
        wrap_up_turns = 3 if self.config.max_iterations >= 8 else 2
        while True:
            if cancel.is_set():
                return "cancelled"
            if state.in_flight_write is not None:
                raise RuntimeError(
                    f"Interrupted write {state.in_flight_write} has an unconfirmed outcome"
                )
            if state.pending:
                if state.repeats >= self.config.stall_limit and state.repeats > 1:
                    await self._skip_pending("Repeated identical calls without progress")
                    await self._emit("warning", "Repeated identical tool calls")
                    raise RuntimeError("Agent stalled on repeated tool calls")
                if state.redundant_read_turns >= 3 + self.config.stall_limit:
                    await self._skip_pending("Repeated redundant read-only calls without progress")
                    await self._emit("warning", "Repeated redundant read-only tool calls")
                    raise RuntimeError("Agent stalled on redundant read-only tool calls")
                await self._dispatch(cancel)
                if (
                    not state.pending
                    and not state.terminal
                    and not cancel.is_set()
                    and state.redundant_read_turns == 3
                    and not state.redundant_hint_sent
                ):
                    state.redundant_hint_sent = True
                    self._active_context.messages.append(
                        {
                            "role": "user",
                            "content": (
                                "[SYSTEM NOTICE] Your last 3 turns only repeated read-only tool calls "
                                "on already-inspected code. Stop re-reading inspected snippets; either "
                                f"read a new caller/callee or submit your final artifact now via {self._terminal_tool}."
                            ),
                        }
                    )
                continue
            if state.terminal:
                return "completed"
            effective_cap = self.config.max_iterations + state.extensions_used
            if state.iterations >= effective_cap:
                return "max_iterations"
            if (
                self.config.require_terminal_tool
                and effective_cap >= 4
                and state.iterations == effective_cap - wrap_up_turns
                and not state.wrap_up_sent
            ):
                state.wrap_up_sent = True
                self._active_context.messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"[SYSTEM NOTICE] Only {wrap_up_turns} iterations remain for this agent. "
                            f"Finish any outstanding submissions and call {self._terminal_tool} "
                            "with your required terminal result."
                        ),
                    }
                )

            self.gateway.budget.check()
            model = self.gateway.for_role(self.config.role).config.model
            await self._active_context.compact(model=model, tools=schemas)
            if cancel.is_set():
                return "cancelled"
            retry_nudge: str | None = None
            retry_temp: float | None = None
            for attempt in range(2):
                stream_kwargs: dict[str, Any] = {}
                if state.text_nudges > 0 and schemas:
                    stream_kwargs["tool_choice"] = "required"
                effective_effort = "low" if attempt == 1 else self.config.reasoning_effort
                if effective_effort is not None:
                    stream_kwargs["reasoning_effort"] = effective_effort
                effective_temp = (
                    retry_temp
                    if attempt == 1 and retry_temp is not None
                    else self.config.temperature
                )
                request_messages = (
                    [*self._active_context.messages, {"role": "user", "content": retry_nudge}]
                    if attempt == 1 and retry_nudge
                    else self._active_context.messages
                )
                retry_low_effort = False
                stream = self.gateway.stream(
                    self.config.role,
                    self.config.agent_id,
                    request_messages,
                    tools=schemas,
                    temperature=effective_temp,
                    max_tokens=self.config.max_tokens,
                    **stream_kwargs,
                )
                async with aclosing(stream):
                    async for chunk in stream:
                        kind = chunk["type"]
                        if kind in ("reasoning", "token"):
                            event_type: EventType = (
                                "reasoning_delta" if kind == "reasoning" else "thinking_delta"
                            )
                            await self._emit(event_type, chunk["content"], content=chunk["content"])
                        elif kind == "error":
                            message = (
                                chunk.get("user_message")
                                or chunk.get("error")
                                or "Model request failed"
                            )
                            raw_err = str(chunk.get("error") or "")
                            error_type = chunk.get("error_type")
                            if attempt == 0:
                                is_loop = _is_reasoning_loop_error(error_type, raw_err, message)
                                is_exhaustion = _is_reasoning_exhaustion_error(
                                    raw_err, error_type
                                ) or _is_reasoning_exhaustion_error(message, error_type)
                                if is_loop or is_exhaustion:
                                    self.gateway.budget.check()
                                    if is_loop:
                                        base_temp = (
                                            self.config.temperature
                                            if self.config.temperature is not None
                                            else 0.1
                                        )
                                        retry_temp = round(min(0.7, base_temp + 0.2), 2)
                                        retry_nudge = _REASONING_LOOP_NUDGE
                                        await self._emit(
                                            "warning",
                                            "Model reasoning entered a repetition loop; retrying turn with low reasoning effort and temperature jitter",
                                        )
                                    else:
                                        retry_temp = None
                                        retry_nudge = _REASONING_TRUNCATION_NUDGE
                                        await self._emit(
                                            "warning",
                                            "Reasoning hit the single-turn output limit; retrying with low effort",
                                        )
                                    retry_low_effort = True
                                    break
                            if error_type in {
                                "authentication",
                                "quota_exceeded",
                                "configuration",
                            } or not is_recoverable_error(raw_err or message):
                                raise ValueError(message)
                            raise RuntimeError(message)
                        elif kind == "done":
                            if attempt == 0 and _is_reasoning_only_truncation(chunk):
                                self.gateway.budget.check()
                                reasoning_text = (chunk.get("reasoning_content") or "").strip()
                                if reasoning_text:
                                    await self._emit(
                                        "thinking",
                                        _preview_tool_output(reasoning_text, 6000),
                                        channel="reasoning",
                                        content=_preview_tool_output(reasoning_text, 6000),
                                    )
                                await self._emit(
                                    "warning",
                                    "Reasoning hit the single-turn output limit; retrying with low effort",
                                )
                                retry_temp = None
                                retry_nudge = _REASONING_TRUNCATION_NUDGE
                                retry_low_effort = True
                                break
                            self._accept_turn(chunk)
                            reasoning_text = (chunk.get("reasoning_content") or "").strip()
                            output_text = (chunk.get("content") or "").strip()
                            if reasoning_text:
                                await self._emit(
                                    "thinking",
                                    _preview_tool_output(reasoning_text, 6000),
                                    channel="reasoning",
                                    content=_preview_tool_output(reasoning_text, 6000),
                                )
                            if output_text:
                                await self._emit(
                                    "thinking",
                                    _preview_tool_output(output_text, 6000),
                                    channel="thinking",
                                    content=_preview_tool_output(output_text, 6000),
                                )
                if not retry_low_effort:
                    break
                if cancel.is_set():
                    return "cancelled"
            await self._save()

    def _accept_turn(self, chunk: dict[str, Any]) -> None:
        state = self._state
        state.iterations += 1
        if chunk.get("finish_reason") in {"length", "content_filter"}:
            self.gateway.budget.check()
            raise RuntimeError(f"Incomplete model turn ({chunk['finish_reason']})")
        calls = chunk.get("tool_calls") or []
        text = chunk.get("content") or ""
        message = {"role": "assistant", "content": text}
        if chunk.get("reasoning_content"):
            message["reasoning_content"] = chunk["reasoning_content"]
        if calls:
            ids = [call.get("id") for call in calls]
            if not all(ids) or len(set(ids)) != len(ids):
                raise ValueError("Model returned missing or duplicate tool call IDs")
            signature = self._signature(calls)
            state.repeats = state.repeats + 1 if signature == state.last_signature else 1
            state.last_signature = signature
            if all(self._read_only(call) for call in calls):
                seen = set(state.seen_read_calls)
                keys = [self._canonical_call_key(call) for call in calls]
                if keys and all(key in seen for key in keys):
                    state.redundant_read_turns += 1
                else:
                    state.redundant_read_turns = 0
                    state.redundant_hint_sent = False
            else:
                state.redundant_read_turns = 0
                state.redundant_hint_sent = False
            state.text_nudges = 0
            message["tool_calls"] = calls
            state.pending = list(calls)
        else:
            if not text.strip():
                raise RuntimeError("Model returned an empty final answer")
            if (
                self.config.require_terminal_tool
                and state.text_nudges < self.config.stall_limit
                and state.iterations < (self.config.max_iterations + state.extensions_used)
            ):
                state.text_nudges += 1
                state.final_text = text
                self._active_context.messages.append(message)
                self._active_context.messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Continue using tools and complete your assignment by calling "
                            f"{self._terminal_tool} with the required structured payload."
                        ),
                    }
                )
                return
            state.terminal = True
        state.final_text = text
        self._active_context.messages.append(message)

    async def _execute(self, call: dict[str, Any]) -> tuple[ToolExecutionResult, int]:
        fn = call["function"]
        fn_name = fn["name"]
        raw_args = fn.get("arguments", "{}")
        tool = self._tools.get(fn_name) or self._pending_tools.pop((call["id"], fn_name), None)
        started = monotonic()
        if tool is None:
            return (
                ToolExecutionResult.failure(
                    "unknown_tool", "Choose a declared tool.", tool=fn_name
                ),
                0,
            )
        memo = self.config.tool_memo
        if memo is not None and fn_name in READ_ONLY_MEMO_TOOLS:
            cached = memo.get(fn_name, raw_args)
            if cached is not None:
                return cached, 0
        async with self._semaphore:
            result = await tool.run(raw_args)
        if (
            memo is not None
            and fn_name in READ_ONLY_MEMO_TOOLS
            and not result.is_error
            and not result.outcome_unknown
        ):
            memo.set(fn_name, raw_args, result)
        return result, round((monotonic() - started) * 1000)

    async def _dispatch(self, cancel: asyncio.Event) -> None:
        state = self._state
        await self._emit("tool_batch_start", count=len(state.pending))
        while state.pending and not cancel.is_set():
            if state.terminal:
                await self._skip_pending("Terminal result already submitted")
                return
            reads = list(takewhile(self._read_only, state.pending))
            group = reads or state.pending[:1]
            for call in group:
                fn = call["function"]
                await self._emit(
                    "tool_call",
                    fn["name"],
                    call_id=call["id"],
                    tool_name=fn["name"],
                    arguments=_preview_tool_args(fn.get("arguments")),
                )
            if cancel.is_set():
                return
            if not reads and self._requires_write_barrier(group[0]):
                # Persist intent before a side effect. An ambiguous interrupted write must not be retried.
                state.in_flight_write = group[0]["id"]
                await self._save()
                if cancel.is_set():
                    state.in_flight_write = None
                    return
            results = await asyncio.gather(*(self._execute(call) for call in group))
            for call, (result, duration_ms) in zip(group, results, strict=True):
                await self._record(call, result, duration_ms=duration_ms)

    async def _record(
        self, call: dict[str, Any], result: ToolExecutionResult, *, duration_ms: int = 0
    ) -> None:
        state = self._state
        name = call["function"]["name"]
        if state.in_flight_write and result.outcome_unknown:
            raise RuntimeError(f"Unconfirmed outcome for {name} ({call['id']}): {result.content}")
        if name in _EPHEMERAL_SANDBOX_TOOLS:
            is_timeout, parsed_sandbox = _is_ephemeral_sandbox_timeout(result)
            if is_timeout:
                state.sandbox_timeouts += 1
                base_msg = (
                    str(parsed_sandbox.get("message") or "").strip()
                    if isinstance(parsed_sandbox, dict)
                    else ""
                ) or f"{name} timed out inside the network-isolated (--network none) sandbox."
                if state.sandbox_timeouts >= 2:
                    hint = (
                        "[SYSTEM HINT] Consecutive sandbox timeouts detected inside the "
                        "--network none sandbox. Stop retrying blocking network/TLS/service "
                        "commands and submit verification_tier='tier_c_static' via submit_artifact "
                        "with a concrete static curl/Burp PoC template (using placeholders, no poc_output)."
                    )
                else:
                    hint = (
                        "The sandbox runs with --network none. Avoid dialing external hosts or "
                        "blocking sockets; use short explicit timeouts (<=10s) on 127.0.0.1, "
                        "inspect/invoke the real local module directly, or submit tier_c_static "
                        "with a concrete static curl/Burp PoC template."
                    )
                recovery_payload: dict[str, Any] = {
                    "error": "timeout",
                    "timed_out": True,
                    "message": base_msg,
                    "consecutive_timeouts": state.sandbox_timeouts,
                    "hint": hint,
                }
                if isinstance(parsed_sandbox, dict):
                    for extra_key in ("exit_code", "stdout", "stderr", "duration_ms"):
                        if extra_key in parsed_sandbox and parsed_sandbox[extra_key] not in (
                            None,
                            "",
                        ):
                            recovery_payload[extra_key] = parsed_sandbox[extra_key]
                result = ToolExecutionResult(
                    content=json.dumps(recovery_payload, ensure_ascii=False),
                    is_error=True,
                    outcome_unknown=False,
                )
            else:
                state.sandbox_timeouts = 0
        artifact = result.artifact if not result.is_error else None
        note = result.note if not result.is_error else None
        content = result.content
        if artifact is not None or note is not None:
            content = json.dumps(
                {"result": content, "artifact": artifact, "note": note}, ensure_ascii=False
            )
        if state.repeats >= 2 and len(state.pending) == 1 and not result.terminal:
            content = (
                f"{content}\n\n[SYSTEM WARNING: Identical tool call repeated ({state.repeats}/"
                f"{self.config.stall_limit}). Repeating the same arguments again will abort this agent. "
                f"Change your arguments, fix any validation error above, or call {self._terminal_tool}.]"
            )
        await self._active_context.append_tool_result(
            name,
            call["id"],
            content,
            preserve=not self._read_only(call) or artifact is not None or note is not None,
        )
        state.tool_calls += 1
        state.pending.pop(0)
        state.in_flight_write = None
        if self._read_only(call) and not result.is_error:
            key = self._canonical_call_key(call)
            if key not in state.seen_read_calls:
                if len(state.seen_read_calls) >= 512:
                    state.seen_read_calls.pop(0)
                state.seen_read_calls.append(key)
        if (
            self.config.max_extension_iterations > 0
            and name in {"trace_call_chain", "symbol_nav"}
            and not result.is_error
        ):
            found = _extract_cross_file_paths(result.content)
            known = set(state.seen_cross_file_hops)
            new_paths = sorted(found - known)
            if new_paths:
                state.seen_cross_file_hops = sorted(known | set(new_paths))[:512]
                cap_bonus = min(6, self.config.max_extension_iterations)
                effective_cap = self.config.max_iterations + state.extensions_used
                if state.iterations >= effective_cap - 2 and state.extensions_used < cap_bonus:
                    state.extensions_used = min(cap_bonus, state.extensions_used + 2)
                    state.wrap_up_sent = False
        if artifact is not None:
            state.submitted_artifacts.append(artifact)
        if result.terminal and not result.is_error:
            state.terminal = True
            state.final_text = result.content
        await self._save()
        await self._emit(
            "tool_result",
            name,
            call_id=call["id"],
            tool_name=name,
            is_error=result.is_error,
            duration_ms=duration_ms,
            output=_preview_tool_output(result.content, 2000),
        )
        if artifact is not None:
            extra = {
                k: artifact.get(k)
                for k in (
                    "artifact_type",
                    "finding_id",
                    "title",
                    "severity",
                    "cwe_id",
                    "file_path",
                    "line_start",
                    "verdict",
                    "verification_tier",
                    "verification_status",
                    "reasoning",
                )
                if artifact.get(k) is not None
            }
            await self._emit("artifact_submitted", name, artifact=artifact, **extra)
        if note is not None:
            await self._emit("note_recorded", name, note=note)

    async def _skip_pending(self, reason: str) -> None:
        while self._state.pending:
            call = self._state.pending[0]
            await self._active_context.append_tool_result(
                call["function"]["name"], call["id"], reason
            )
            self._state.pending.pop(0)
