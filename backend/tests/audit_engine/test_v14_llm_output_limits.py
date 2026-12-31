"""Tests for v14 LLM output token limits, low-effort truncation retry, model metadata, and context window config."""

from __future__ import annotations

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1.endpoints import config as api
from app.db.base import Base
from app.models.user import User
from app.services.audit_engine.runtime import (
    AgentConfig,
    AgentRunner,
    BudgetExhaustedError,
    LLMGateway,
    ModelRole,
    TaskEventBus,
    TokenBudget,
)
from app.services.llm import model_discovery
from app.services.llm.service import LLMService
from app.services.llm.types import LLMConfig, LLMProvider, set_runtime_allowed_endpoints


def _cfg(provider: LLMProvider = LLMProvider.OPENAI_COMPATIBLE, **kwargs) -> LLMConfig:
    return LLMConfig(provider, "local-test", "test-model", **kwargs)


@pytest.mark.parametrize("provider", list(LLMProvider))
def test_v14_output_token_limit_floors(provider: LLMProvider):
    expected_floor = {
        LLMProvider.OLLAMA: 8192,
        LLMProvider.DEEPSEEK: 16384,
        LLMProvider.OPENAI_COMPATIBLE: 65536,
    }.get(provider, 32768)
    assert _cfg(provider, max_tokens=4096).output_token_limit() == expected_floor
    assert (
        _cfg(provider, max_tokens=4096, reasoning_effort="none").output_token_limit()
        == expected_floor
    )
    assert (
        _cfg(provider, max_tokens=4096, reasoning_effort="high").output_token_limit(effort="none")
        == expected_floor
    )
    assert _cfg(provider, max_tokens=4096, reasoning_effort="high").output_token_limit() == 65536
    assert _cfg(provider, max_tokens=4096).output_token_limit(effort="low") == 65536
    assert _cfg(provider, max_tokens=131072, reasoning_effort="high").output_token_limit() == 131072
    assert (
        _cfg(provider, max_tokens=4096, reasoning_effort="high").output_token_limit(requested=512)
        == 512
    )
    if provider == LLMProvider.OPENAI_COMPATIBLE:
        assert (
            _cfg(LLMProvider.OPENAI_COMPATIBLE, max_tokens=262144).output_token_limit() == 262144
        )
        assert (
            _cfg(
                LLMProvider.OPENAI_COMPATIBLE, max_tokens=262144, reasoning_effort="high"
            ).output_token_limit()
            == 262144
        )


async def test_gateway_forwards_reasoning_effort_and_preserves_legacy_fakes():
    seen: list[dict] = []

    class RecordingService:
        def __init__(self, cfg: LLMConfig):
            self.config = cfg

        async def chat_completion_stream(self, messages, **kwargs):
            seen.append({"messages": deepcopy(messages), **kwargs})
            yield {"type": "done", "content": "ok", "tool_calls": [], "finish_reason": "stop"}

    gw = LLMGateway(RecordingService(_cfg(LLMProvider.OLLAMA, max_tokens=4096)))
    chunks = [
        c async for c in gw.stream(ModelRole.HUNTER, "h1", [{"role": "user", "content": "hi"}])
    ]
    assert chunks[-1]["content"] == "ok"
    assert "reasoning_effort" not in seen[0]
    assert seen[0]["max_tokens"] == 8192

    chunks = [
        c
        async for c in gw.stream(
            ModelRole.HUNTER,
            "h1",
            [{"role": "user", "content": "hi"}],
            reasoning_effort="low",
        )
    ]
    assert chunks[-1]["content"] == "ok"
    assert seen[1]["reasoning_effort"] == "low"
    assert seen[1]["max_tokens"] == 65536

    class OneArgLimitService:
        config = SimpleNamespace(model="gpt-4o-mini", output_token_limit=lambda _m=None: 256)

        async def chat_completion_stream(self, _messages, **_kwargs):
            yield {"type": "done", "content": "legacy", "tool_calls": [], "finish_reason": "stop"}

    legacy_gw = LLMGateway(OneArgLimitService())
    legacy_chunks = [
        c
        async for c in legacy_gw.stream(ModelRole.HUNTER, "h2", [{"role": "user", "content": "hi"}])
    ]
    assert legacy_chunks[-1]["content"] == "legacy"


class _ScriptedStreamService:
    def __init__(self, *replies, cfg: LLMConfig | None = None):
        self.config = cfg or _cfg(
            LLMProvider.OPENAI_COMPATIBLE, max_tokens=4096, reasoning_effort="high"
        )
        self._replies = list(replies)
        self.calls: list[dict] = []

    async def chat_completion_stream(self, messages, **kwargs):
        self.calls.append({"messages": deepcopy(messages), **kwargs})
        reply = self._replies.pop(0)
        for chunk in reply if isinstance(reply, list) else [reply]:
            yield chunk


def _agent_cfg(**overrides) -> AgentConfig:
    return AgentConfig(
        task_id="t-v14",
        agent_id="a-v14",
        role=ModelRole.HUNTER,
        name="Hunter",
        system_prompt="Audit.",
        **overrides,
    )


async def test_loop_retries_once_with_low_effort_on_reasoning_only_truncation():
    service = _ScriptedStreamService(
        {
            "type": "done",
            "content": "   ",
            "reasoning_content": "deliberating forever",
            "tool_calls": [],
            "finish_reason": "length",
        },
        {
            "type": "done",
            "content": "Final answer.",
            "tool_calls": [],
            "finish_reason": "stop",
        },
    )
    events = []

    async def sink(event):
        events.append(event)

    runner = AgentRunner(_agent_cfg(), LLMGateway(service), TaskEventBus("t-v14", sink=sink))
    result = await runner.run("Start")

    assert result.status == "completed"
    assert result.final_text == "Final answer."
    assert result.iterations == 1
    assert len(service.calls) == 2
    assert "reasoning_effort" not in service.calls[0]
    assert service.calls[1]["reasoning_effort"] == "low"
    assert service.calls[1]["messages"][-1] == {
        "role": "user",
        "content": (
            "Reasoning hit the single-turn output limit. Do not deliberate further; "
            "emit your final tool call immediately."
        ),
    }
    assert not any(
        m["role"] == "assistant" and not (m.get("content") or "").strip()
        for m in service.calls[1]["messages"]
    )
    assert any(e.event_type == "warning" for e in events)


async def test_loop_fails_if_low_effort_retry_also_truncates():
    service = _ScriptedStreamService(
        {
            "type": "done",
            "content": "",
            "reasoning_content": "loop 1",
            "tool_calls": [],
            "finish_reason": "length",
        },
        {
            "type": "done",
            "content": "",
            "reasoning_content": "loop 2",
            "tool_calls": [],
            "finish_reason": "length",
        },
    )
    runner = AgentRunner(_agent_cfg(), LLMGateway(service), TaskEventBus("t-v14"))
    result = await runner.run("Start")

    assert result.status == "failed"
    assert result.error == "Incomplete model turn (length)"
    assert len(service.calls) == 2
    assert service.calls[1]["reasoning_effort"] == "low"


@pytest.mark.parametrize(
    "chunk",
    [
        {"type": "done", "content": "partial output", "tool_calls": [], "finish_reason": "length"},
        {
            "type": "done",
            "content": "",
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "read", "arguments": "{"}}
            ],
            "finish_reason": "length",
        },
        {"type": "done", "content": "", "tool_calls": [], "finish_reason": "content_filter"},
    ],
)
async def test_loop_does_not_retry_non_reasoning_truncation_or_content_filter(chunk):
    service = _ScriptedStreamService(chunk)
    runner = AgentRunner(_agent_cfg(), LLMGateway(service), TaskEventBus("t-v14"))
    result = await runner.run("Start")

    assert result.status == "failed"
    assert f"Incomplete model turn ({chunk['finish_reason']})" == result.error
    assert len(service.calls) == 1


async def test_loop_allows_one_retry_per_turn_and_respects_budget():
    from pydantic import BaseModel

    from app.services.audit_engine.runtime import BaseAuditTool, ToolExecutionResult

    class EmptyArgs(BaseModel):
        pass

    class PingTool(BaseAuditTool[EmptyArgs]):
        name = "ping"
        description = "ping"
        args_model = EmptyArgs
        read_only = True

        async def execute(self, _args):
            return ToolExecutionResult(content="pong")

    service = _ScriptedStreamService(
        {
            "type": "done",
            "content": "",
            "reasoning_content": "t1a",
            "tool_calls": [],
            "finish_reason": "length",
        },
        {
            "type": "done",
            "content": "",
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "ping", "arguments": "{}"}}
            ],
            "finish_reason": "tool_calls",
        },
        {
            "type": "done",
            "content": "",
            "reasoning_content": "t2a",
            "tool_calls": [],
            "finish_reason": "length",
        },
        {"type": "done", "content": "done", "tool_calls": [], "finish_reason": "stop"},
    )
    runner = AgentRunner(_agent_cfg(), LLMGateway(service), TaskEventBus("t-v14"), [PingTool()])
    result = await runner.run("Start")
    assert result.status == "completed"
    assert result.iterations == 2
    assert [c.get("reasoning_effort") for c in service.calls] == [None, "low", None, "low"]

    # Budget exhausted after truncated turn must fail with BudgetExhaustedError without retrying.
    exhausted_budget = TokenBudget(hard_token_cap=500)
    exhausted_service = _ScriptedStreamService(
        {
            "type": "done",
            "content": "",
            "reasoning_content": "too big",
            "tool_calls": [],
            "finish_reason": "length",
            "usage": {"prompt_tokens": 200, "completion_tokens": 300, "total_tokens": 500},
        },
        cfg=_cfg(LLMProvider.OPENAI_COMPATIBLE, max_tokens=200),
    )
    gw = LLMGateway(exhausted_service, budget=exhausted_budget)
    runner2 = AgentRunner(_agent_cfg(max_tokens=200), gw, TaskEventBus("t-v14"))
    res2 = await runner2.run("Start")
    assert res2.status == "budget_exhausted"
    assert len(exhausted_service.calls) == 1
    with pytest.raises(BudgetExhaustedError):
        exhausted_budget.check()


async def test_model_discovery_extracts_metadata_and_forwards_in_endpoint(monkeypatch):
    relay = "http://192.168.1.88:4000/v1"
    set_runtime_allowed_endpoints([relay])
    try:

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "gpt-6.2-astra",
                            "context_window": 1048576,
                            "max_output_tokens": 262144,
                            "reasoning": True,
                            "reasoning_levels": ["none", "low", "high", "xhigh"],
                        },
                        {
                            "id": "openrouter-model",
                            "top_provider": {
                                "context_length": 200000,
                                "max_completion_tokens": 65536,
                            },
                            "supported_parameters": ["tools", "reasoning"],
                        },
                        {
                            "id": "plain-model",
                            "context_length": -5,
                            "max_output_tokens": True,
                        },
                    ]
                },
            )

        monkeypatch.setattr(
            model_discovery,
            "model_http_client",
            lambda _base, _timeout: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )
        cfg = LLMConfig(LLMProvider.OPENAI_COMPATIBLE, "sk-test", "gpt-6.2-astra", base_url=relay)
        res = await model_discovery.fetch_provider_models(cfg)
        assert res.success is True
        assert res.models == ["gpt-6.2-astra", "openrouter-model", "plain-model"]
        assert res.model_metadata == {
            "gpt-6.2-astra": {
                "context_window": 1048576,
                "max_output_tokens": 262144,
                "reasoning": True,
                "reasoning_levels": ["none", "low", "high", "xhigh"],
            },
            "openrouter-model": {
                "context_window": 200000,
                "max_output_tokens": 65536,
                "reasoning": True,
            },
        }

        db = AsyncMock()
        db.execute.return_value = MagicMock()
        db.execute.return_value.scalar_one_or_none.return_value = None
        monkeypatch.setattr(api, "fetch_provider_models", AsyncMock(return_value=res))
        resp = await api.fetch_llm_models_endpoint(
            api.LLMModelsFetchRequest(
                provider="openai_compatible", apiKey="sk-test", baseUrl=relay
            ),
            db=db,
            current_user=SimpleNamespace(id="u1"),
        )
        assert resp.models == res.models
        assert resp.model_metadata == res.model_metadata
        assert api.LLMModelsFetchResponse(success=True, message="ok").model_metadata == {}
    finally:
        set_runtime_allowed_endpoints(())


async def test_llm_context_window_persistence_and_service_forwarding():
    with pytest.raises(ValidationError):
        api.LLMConfigSchema(llmContextWindow=0)
    with pytest.raises(ValidationError):
        api.LLMConfigSchema(llmContextWindow=-1024)
    assert api.LLMConfigSchema(llmContextWindow="").llmContextWindow is None

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            user = User(
                id="u-ctx",
                email="ctx@example.com",
                hashed_password="x",
                full_name="Ctx",
                role="member",
                is_active=True,
            )
            db.add(user)
            await db.commit()

            r1 = await api.update_my_config(
                api.UserConfigRequest(llmConfig=api.LLMConfigSchema(llmContextWindow=262144)),
                db,
                user,
            )
            assert r1.llmConfig["llmContextWindow"] == 262144

            # Partial update to another field keeps llmContextWindow intact.
            r2 = await api.update_my_config(
                api.UserConfigRequest(llmConfig=api.LLMConfigSchema(llmMaxTokens=65536)),
                db,
                user,
            )
            assert r2.llmConfig["llmContextWindow"] == 262144
            assert r2.llmConfig["llmMaxTokens"] == 65536

            # Empty string / null clears llmContextWindow.
            r3 = await api.update_my_config(
                api.UserConfigRequest(llmConfig=api.LLMConfigSchema(llmContextWindow="")),
                db,
                user,
            )
            assert r3.llmConfig["llmContextWindow"] is None
    finally:
        await engine.dispose()

    assert LLMService({"llmConfig": {"llmContextWindow": 262144}}).config.context_window == 262144
    assert LLMService({"llmConfig": {"llmContextWindow": ""}}).config.context_window is None
    assert LLMService({"llmConfig": {}}).config.context_window is None


async def test_provider_reasoning_exhaustion_error_retries_once_with_low_effort():
    err_msg = (
        "NVIDIA-SPARK: an empty reply (the model answered nothing; try again) "
        "— cut at its length, the whole output spent on reasoning"
    )
    # 1. Retry once with reasoning_effort="low" and succeed.
    svc = _ScriptedStreamService(
        {"type": "error", "error": err_msg, "error_type": "transient"},
        {
            "type": "done",
            "content": "Recovered after low-effort retry.",
            "tool_calls": [],
            "finish_reason": "stop",
        },
    )
    runner = AgentRunner(_agent_cfg(), LLMGateway(svc), TaskEventBus("t-v14"))
    res = await runner.run("Start")
    assert res.status == "completed"
    assert len(svc.calls) == 2
    assert "reasoning_effort" not in svc.calls[0]
    assert svc.calls[1]["reasoning_effort"] == "low"

    # 2. Repeating the same error on attempt 1 fails cleanly without infinite retry.
    svc_repeat = _ScriptedStreamService(
        {"type": "error", "error": err_msg, "error_type": "transient"},
        {"type": "error", "error": err_msg, "error_type": "transient"},
    )
    runner_repeat = AgentRunner(_agent_cfg(), LLMGateway(svc_repeat), TaskEventBus("t-v14"))
    res_repeat = await runner_repeat.run("Start")
    assert res_repeat.status == "failed"
    assert len(svc_repeat.calls) == 2

    # 3. Unrelated auth / network errors do NOT trigger low-effort retry.
    svc_auth = _ScriptedStreamService(
        {
            "type": "error",
            "error": "401 Unauthorized invalid api key",
            "error_type": "authentication",
        }
    )
    runner_auth = AgentRunner(_agent_cfg(), LLMGateway(svc_auth), TaskEventBus("t-v14"))
    res_auth = await runner_auth.run("Start")
    assert res_auth.status == "failed"
    assert len(svc_auth.calls) == 1


def test_litellm_adapter_preserves_reasoning_effort_on_openai_compatible():
    import litellm

    from app.services.llm.adapters.litellm_adapter import LiteLLMAdapter
    from app.services.llm.types import LLMMessage, LLMRequest

    adapter = LiteLLMAdapter(
        LLMConfig(
            LLMProvider.OPENAI_COMPATIBLE,
            "k",
            "nvidia-spark/qwen4-35b-a3b",
            base_url="https://example.invalid/v1",
            max_tokens=262144,
        )
    )
    kwargs = adapter._request_kwargs(
        LLMRequest([LLMMessage("user", "hi")], reasoning_effort="low")
    )
    assert kwargs["reasoning_effort"] == "low"
    assert kwargs["allowed_openai_params"] == ["reasoning_effort"]
    assert kwargs["max_tokens"] == 262144

    optional_kwargs = {
        k: v
        for k, v in kwargs.items()
        if k not in {"model", "messages", "api_key", "api_base", "timeout"}
    }
    params = litellm.get_optional_params(
        model="nvidia-spark/qwen4-35b-a3b",
        custom_llm_provider="openai",
        drop_params=True,
        **optional_kwargs,
    )
    assert params["reasoning_effort"] == "low"

    kwargs_no_effort = adapter._request_kwargs(LLMRequest([LLMMessage("user", "hi")]))
    assert "reasoning_effort" not in kwargs_no_effort
    assert "allowed_openai_params" not in kwargs_no_effort

    openai_adapter = LiteLLMAdapter(
        LLMConfig(LLMProvider.OPENAI, "k", "o3-mini", max_tokens=262144)
    )
    openai_kwargs = openai_adapter._request_kwargs(
        LLMRequest([LLMMessage("user", "hi")], reasoning_effort="low")
    )
    assert openai_kwargs["reasoning_effort"] == "low"
    assert "allowed_openai_params" not in openai_kwargs

    openai_relay_adapter = LiteLLMAdapter(
        LLMConfig(
            LLMProvider.OPENAI,
            "k",
            "nvidia-spark/qwen4-35b-a3b",
            base_url="https://relay.example.invalid/v1",
            max_tokens=262144,
        )
    )
    openai_relay_kwargs = openai_relay_adapter._request_kwargs(
        LLMRequest([LLMMessage("user", "hi")], reasoning_effort="low")
    )
    assert openai_relay_kwargs["reasoning_effort"] == "low"
    assert openai_relay_kwargs["allowed_openai_params"] == ["reasoning_effort"]


async def test_loop_recovers_in_turn_on_reasoning_loop_without_polluting_context():
    from pydantic import BaseModel

    from app.services.audit_engine.runtime import BaseAuditTool, ToolExecutionResult

    class EmptyArgs(BaseModel):
        pass

    class PingTool(BaseAuditTool[EmptyArgs]):
        name = "ping"
        description = "ping"
        args_model = EmptyArgs
        read_only = True

        async def execute(self, _args):
            return ToolExecutionResult(content="PRIOR_TOOL_OUTPUT")

    loop_msg = (
        "模型推理陷入复读循环被网关中止：这条回复已停止：模型的推理陷入了循环，"
        "重复同一段 9 行 (502: you can retry your request)"
    )
    svc = _ScriptedStreamService(
        {
            "type": "done",
            "content": "",
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "ping", "arguments": "{}"}}
            ],
            "finish_reason": "tool_calls",
        },
        {
            "type": "error",
            "error_type": "reasoning_loop",
            "error": loop_msg,
            "user_message": loop_msg,
        },
        {
            "type": "done",
            "content": "Recovered from loop.",
            "tool_calls": [],
            "finish_reason": "stop",
        },
    )
    events = []

    async def sink(event):
        events.append(event)

    runner = AgentRunner(
        _agent_cfg(temperature=0.1),
        LLMGateway(svc),
        TaskEventBus("t-v14", sink=sink),
        [PingTool()],
    )
    result = await runner.run("Start")

    assert result.status == "completed"
    assert result.final_text == "Recovered from loop."
    assert len(svc.calls) == 3
    assert svc.calls[1]["temperature"] == 0.1
    assert "reasoning_effort" not in svc.calls[1]
    assert svc.calls[2]["temperature"] == 0.3
    assert svc.calls[2]["reasoning_effort"] == "low"
    assert any(
        m.get("role") == "tool" and "PRIOR_TOOL_OUTPUT" in str(m.get("content"))
        for m in svc.calls[2]["messages"]
    )
    assert "repetition loop" in svc.calls[2]["messages"][-1]["content"]
    assert not any(
        "repetition loop" in str(m.get("content")) for m in runner.context.messages
    )
    assert any(
        e.event_type == "warning" and "repetition loop" in e.message for e in events
    )
