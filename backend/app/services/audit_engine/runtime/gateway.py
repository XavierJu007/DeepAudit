"""Task-local model routing and accounting. Reservations are atomic on the task's event loop."""

import asyncio
import re
from collections.abc import AsyncGenerator
from contextlib import aclosing
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from app.services.llm import LLMService
from app.services.llm.tokenizer import TokenEstimator
from app.services.llm.types import FatalLLMError, llm_error_status


class ModelRole(StrEnum):
    ORCHESTRATOR = "orchestrator"
    ARCHITECT = "architect"
    HUNTER = "hunter"
    CRITIC = "critic"
    VERIFIER = "verifier"


class BudgetExhaustedError(RuntimeError):
    pass


# Approximate USD per 1M tokens: (input_rate, cached_input_rate, output_rate).
_MODEL_PRICING_PER_1M: tuple[tuple[str, tuple[float, float, float]], ...] = (
    ("gpt-4o-mini", (0.15, 0.075, 0.60)),
    ("gpt-4o", (2.50, 1.25, 10.00)),
    ("gpt-4.1-mini", (0.40, 0.10, 1.60)),
    ("gpt-4.1-nano", (0.10, 0.025, 0.40)),
    ("gpt-4.1", (2.00, 0.50, 8.00)),
    ("gpt-4-turbo", (10.00, 5.00, 30.00)),
    ("gpt-4", (30.00, 15.00, 60.00)),
    ("o3-mini", (1.10, 0.55, 4.40)),
    ("o4-mini", (1.10, 0.275, 4.40)),
    ("o1-mini", (1.10, 0.55, 4.40)),
    ("o1", (15.00, 7.50, 60.00)),
    ("claude-3-5-haiku", (0.80, 0.08, 4.00)),
    ("claude-3-5-sonnet", (3.00, 0.30, 15.00)),
    ("claude-3-7-sonnet", (3.00, 0.30, 15.00)),
    ("claude-sonnet-4", (3.00, 0.30, 15.00)),
    ("claude-opus-4", (15.00, 1.50, 75.00)),
    ("gemini-2.5-flash", (0.15, 0.0375, 0.60)),
    ("gemini-2.5-pro", (1.25, 0.3125, 10.00)),
    ("gemini-2.0-flash", (0.10, 0.025, 0.40)),
    ("deepseek-reasoner", (0.55, 0.14, 2.19)),
    ("deepseek-chat", (0.27, 0.07, 1.10)),
    ("deepseek-v3", (0.27, 0.07, 1.10)),
    ("deepseek-v4", (0.27, 0.07, 1.10)),
)


def estimate_usage_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
) -> float | None:
    """Estimate USD cost for known model families; return None when pricing is unknown."""
    if not model:
        return None
    normalized = model.strip().lower().rsplit("/", 1)[-1]
    rates = next(
        (pricing for prefix, pricing in _MODEL_PRICING_PER_1M if normalized.startswith(prefix)),
        None,
    )
    if rates is None:
        return None
    input_rate, cached_rate, output_rate = rates
    prompt = max(0, prompt_tokens)
    cached = min(max(0, cached_tokens), prompt)
    uncached = prompt - cached
    completion = max(0, completion_tokens)
    return round(
        (uncached * input_rate + cached * cached_rate + completion * output_rate) / 1_000_000.0,
        8,
    )


def is_recoverable_error(error: BaseException | str) -> bool:
    if isinstance(error, BaseExceptionGroup):
        return all(is_recoverable_error(e) for e in error.exceptions)
    if isinstance(
        error,
        (
            asyncio.CancelledError,
            BudgetExhaustedError,
            ValueError,
            FileNotFoundError,
            PermissionError,
        ),
    ):
        return False
    return llm_error_status(error) not in (401, 402, 403) and not re.search(
        r"\b(401|402|403|unauthorized|forbidden|authentication)\b|permission denied|invalid api key|"
        r"api key (?:无效|未)|认证失败|无访问权限|配额已用尽|预算已耗尽|"
        r"token budget|项目 ZIP 文件不存在|无效的(?:仓库|分支)|仓库不存在|关联项目不存在",
        str(error),
        re.IGNORECASE,
    )


_CONTEXT_POISONING_ERROR_RE = re.compile(
    r"reasoning_loop|empty_reasoning_reply|"
    r"推理陷入(?:复读|了)循环|重复同一段|停止循环的回复|"
    r"repetitive\s+reasoning|reasoning\s+loop|looping\s+response|"
    r"全部消耗在推理过程|whole\s+output\s+spent\s+on\s+reasoning|"
    r"empty\s+reply|Model returned an empty final answer|Incomplete model turn \(length\)|"
    r"Agent stalled on repeated tool calls|Agent stalled on redundant read-only tool calls",
    re.IGNORECASE,
)


def is_context_poisoning_error(error: BaseException | str | None) -> bool:
    """Return True when replaying the same conversation checkpoint is likely to re-trigger the same loop or empty reply."""
    if not error:
        return False
    return bool(_CONTEXT_POISONING_ERROR_RE.search(str(error)))


class TokenTotals(BaseModel):
    prompt_tokens: int = Field(default=0, ge=0)
    cached_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    reasoning_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0)

    def add(self, usage: "TokenTotals") -> None:
        self.prompt_tokens += usage.prompt_tokens
        self.cached_tokens += usage.cached_tokens
        self.completion_tokens += usage.completion_tokens
        self.reasoning_tokens += usage.reasoning_tokens
        self.total_tokens += max(usage.total_tokens, usage.prompt_tokens + usage.completion_tokens)
        self.cost_usd += usage.cost_usd


class _ModelCall(BaseModel):
    agent_id: str
    usage: TokenTotals
    settled: bool = False


class TokenBudget:
    """Reserve before dispatch. Cached and reasoning tokens are subsets of billed tokens."""

    def __init__(self, hard_token_cap: int | None = None):
        if hard_token_cap is not None and hard_token_cap < 0:
            raise ValueError("hard_token_cap must be nonnegative")
        self.hard_token_cap = hard_token_cap
        self._calls: dict[str, _ModelCall] = {}

    @property
    def usage(self) -> TokenTotals:
        return self.usage_for()

    def usage_for(self, agent_id: str | None = None) -> TokenTotals:
        total = TokenTotals()
        for call in self._calls.values():
            if call.settled and (agent_id is None or call.agent_id == agent_id):
                total.add(call.usage)
        return total

    def _remaining(self) -> int | None:
        if self.hard_token_cap is None:
            return None
        return self.hard_token_cap - sum(call.usage.total_tokens for call in self._calls.values())

    def check(self) -> None:
        remaining = self._remaining()
        if remaining is not None and remaining <= 0:
            raise BudgetExhaustedError("Task token budget exhausted")

    def reserve(self, agent_id: str, prompt: int, output_limit: int) -> tuple[str, int]:
        remaining = self._remaining()
        if remaining is not None:
            output_limit = min(output_limit, remaining - prompt)
        if output_limit < 1:
            raise BudgetExhaustedError("Task token budget cannot fit the prompt and a completion")
        call_id = uuid4().hex
        self._calls[call_id] = _ModelCall(
            agent_id=agent_id,
            usage=TokenTotals(
                prompt_tokens=prompt,
                completion_tokens=output_limit,
                total_tokens=prompt + output_limit,
            ),
        )
        return call_id, output_limit

    def settle(self, call_id: str, usage: TokenTotals) -> None:
        usage.total_tokens = max(usage.total_tokens, usage.prompt_tokens + usage.completion_tokens)
        self._calls[call_id].usage = usage
        self._calls[call_id].settled = True

    def release(self, call_id: str) -> None:
        self._calls.pop(call_id, None)

    def snapshot(self, agent_id: str | None = None) -> dict[str, Any]:
        return {
            "hard_token_cap": self.hard_token_cap,
            "calls": {
                key: call.model_dump()
                for key, call in self._calls.items()
                if agent_id is None or call.agent_id == agent_id
            },
        }

    def restore(self, snapshot: dict[str, Any], *, allow_cap_increase: bool = False) -> None:
        # An overlapping checkpoint may contain a sibling's in-flight reservation.
        # Keep that capacity reserved until a settled record for the same call arrives.
        cap = snapshot["hard_token_cap"]
        if cap is not None and not allow_cap_increase:
            self.hard_token_cap = (
                cap if self.hard_token_cap is None else min(cap, self.hard_token_cap)
            )
        for key, raw in snapshot["calls"].items():
            if key not in self._calls or not self._calls[key].settled:
                self._calls[key] = _ModelCall.model_validate(raw)


class LLMGateway:
    def __init__(
        self,
        service: LLMService,
        budget: TokenBudget | None = None,
        role_overrides: dict[ModelRole, LLMService] | None = None,
        cancel_event: asyncio.Event | None = None,
    ):
        self.service = service
        self.budget = budget if budget is not None else TokenBudget()
        self._overrides = dict(role_overrides or {})
        self._cancel_event = cancel_event
        self.fatal_error: FatalLLMError | None = None

    def _check_cancelled(self) -> None:
        if self._cancel_event is not None and self._cancel_event.is_set():
            raise asyncio.CancelledError

    def for_role(self, role: ModelRole) -> LLMService:
        return self._overrides.get(role, self.service)

    async def stream(
        self,
        role: ModelRole,
        agent_id: str,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        self._check_cancelled()
        if self.fatal_error is not None:
            raise self.fatal_error
        service = self.for_role(role)
        config = service.config
        prompt = TokenEstimator.estimate_messages_tokens(messages, config.model, tools)
        requested_limit = (
            config.output_token_limit(max_tokens)
            if reasoning_effort is None
            else config.output_token_limit(max_tokens, reasoning_effort)
        )
        self._check_cancelled()
        call_id, limit = self.budget.reserve(agent_id, prompt, requested_limit)
        settled = False
        dispatched = False
        # A cancelled or broken connection can still have been billed by the provider.
        unmetered_output = limit if self.budget.hard_token_cap is not None else 0
        usage = TokenTotals(prompt_tokens=prompt, completion_tokens=unmetered_output)
        streamed_content: list[str] = []
        streamed_reasoning: list[str] = []
        try:
            self._check_cancelled()
            dispatched = True
            extra: dict[str, Any] = {}
            if tool_choice is not None:
                extra["tool_choice"] = tool_choice
            if reasoning_effort is not None:
                extra["reasoning_effort"] = reasoning_effort
            stream = service.chat_completion_stream(
                messages, tools=tools or None, temperature=temperature, max_tokens=limit, **extra
            )
            async with aclosing(stream):
                async for chunk in stream:
                    if chunk["type"] in ("done", "error"):
                        raw = chunk.get("usage")
                        if raw and any(
                            raw.get(k)
                            for k in ("prompt_tokens", "completion_tokens", "total_tokens")
                        ):
                            usage = TokenTotals.model_validate(
                                {k: v for k, v in raw.items() if v is not None}
                            )
                            self.budget.settle(call_id, usage)
                            settled = True
                        elif chunk["type"] == "done":
                            message = {
                                "content": chunk.get("content", ""),
                                "tool_calls": chunk.get("tool_calls"),
                                "reasoning_content": chunk.get("reasoning_content"),
                            }
                            completion = TokenEstimator.estimate_messages_tokens(
                                [message], config.model
                            )
                            usage = TokenTotals(prompt_tokens=prompt, completion_tokens=completion)
                            self.budget.settle(call_id, usage)
                            settled = True
                        else:
                            accumulated = str(chunk.get("accumulated") or "")
                            if not accumulated and streamed_content:
                                accumulated = "".join(streamed_content)
                            reasoning_acc = str(chunk.get("reasoning_content") or "")
                            if not reasoning_acc and streamed_reasoning:
                                reasoning_acc = "".join(streamed_reasoning)
                            has_partial_output = bool(accumulated or reasoning_acc)
                            err_type = str(chunk.get("error_type") or "").strip().lower()
                            pre_gen_rejection = err_type in {
                                "rate_limit",
                                "connection",
                                "authentication",
                                "permission_denied",
                                "configuration",
                                "quota_exceeded",
                            } or chunk.get("status_code") in {401, 402, 403, 429}
                            if not has_partial_output and pre_gen_rejection:
                                self.budget.release(call_id)
                                settled = True
                            else:
                                completion = (
                                    TokenEstimator.estimate_messages_tokens(
                                        [
                                            {
                                                "content": accumulated,
                                                "reasoning_content": reasoning_acc or None,
                                            }
                                        ],
                                        config.model,
                                    )
                                    if has_partial_output
                                    else 0
                                )
                                usage = TokenTotals(
                                    prompt_tokens=prompt,
                                    completion_tokens=completion,
                                )
                                self.budget.settle(call_id, usage)
                                settled = True
                        if chunk["type"] == "error":
                            # Older adapters supplied a category without the HTTP status.
                            status = chunk.get("status_code")
                            if status is None or status == 429:
                                status = {
                                    "authentication": 401,
                                    "quota_exceeded": 402,
                                    "permission_denied": 403,
                                }.get(str(chunk.get("error_type") or ""), status)
                            fatal = FatalLLMError.from_provider(
                                chunk.get("user_message") or chunk.get("error") or "",
                                config,
                                status_code=status,
                                api_response=chunk.get("api_response") or chunk.get("error"),
                            )
                            if fatal is not None:
                                # Stop new reservations even while this stream is closing.
                                self.fatal_error = self.fatal_error or fatal
                                raise self.fatal_error
                        if (
                            self.budget.hard_token_cap is not None
                            and self.budget.usage.total_tokens > self.budget.hard_token_cap
                        ):
                            raise BudgetExhaustedError(
                                "Provider usage exceeded the task token budget"
                            )
                        if (
                            chunk["type"] == "done"
                            and chunk.get("finish_reason") == "length"
                            and limit < requested_limit
                        ):
                            raise BudgetExhaustedError(
                                "Task token budget cannot fit a full completion"
                            )
                        yield chunk
                        return
                    if chunk["type"] == "token" and chunk.get("content"):
                        streamed_content.append(str(chunk["content"]))
                    elif chunk["type"] == "reasoning" and chunk.get("content"):
                        streamed_reasoning.append(str(chunk["content"]))
                    yield chunk
                raise RuntimeError("Model stream ended without a terminal event")
        except Exception as exc:
            fatal = self.fatal_error or FatalLLMError.from_provider(exc, config)
            if fatal is None:
                raise
            self.fatal_error = fatal
            raise fatal from None
        finally:
            if not settled:
                if dispatched:
                    self.budget.settle(call_id, usage)
                else:
                    self.budget.release(call_id)
