"""ShadowLens v18 tests: bounded exponential-backoff retry in blind_reproducer."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.services.audit_engine.blind_reproducer import (
    _chat_completion_with_retry,
    _is_transient_blind_llm_error,
    _run_single_blind_attempt,
    enrich_finding_report_for_repro,
)
from app.services.llm.types import LLMError


class APIConnectionError(Exception):
    pass


class InternalServerError(Exception):
    pass


class ServiceUnavailableError(Exception):
    pass


class ReadTimeout(Exception):
    pass


class RemoteProtocolError(Exception):
    pass


class _FakeTransport:
    base_url = "http://127.0.0.1:18080"

    async def probe_http(self, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("probe_http should not be called in LLM retry tests")


class _SequenceLLM:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        temperature: float,
        max_tokens: int,
        tools: list[dict[str, Any]] | None = None,
    ) -> Any:
        self.calls.append(
            {
                "messages": list(messages),
                "temperature": temperature,
                "max_tokens": max_tokens,
                "tools": tools,
            }
        )
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class _StrictNoToolsLLM:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        temperature: float,
        max_tokens: int,
    ) -> Any:
        self.calls.append(
            {
                "messages": list(messages),
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
        )
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


@pytest.fixture
def fake_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    delays: list[float] = []

    async def _sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", _sleep)
    return delays


@pytest.mark.parametrize(
    "exc",
    [
        asyncio.CancelledError(),
        KeyboardInterrupt(),
        TypeError("wrong type"),
        ValueError("invalid json"),
        KeyError("missing"),
        RuntimeError("HTTP 400 Bad Request"),
        RuntimeError("error (401)"),
        RuntimeError("status 403 forbidden"),
        RuntimeError("status:401 unauthorized"),
        RuntimeError("404 Not Found"),
        RuntimeError("422 Unprocessable Entity"),
        RuntimeError("invalid_api_key"),
        RuntimeError("authentication_error"),
        RuntimeError("permission_denied"),
        LLMError("API认证失败", status_code=401),
        LLMError("API认证失败", status_code=401, original_error=TimeoutError("wrapped")),
        LLMError("账户余额不足", status_code=402),
        RuntimeError("unexpected failure at 01:25:401"),
        RuntimeError("no known transient marker here"),
    ],
)
def test_is_transient_error_rejects_permanent_and_non_retryable(exc: BaseException) -> None:
    assert _is_transient_blind_llm_error(exc) is False


@pytest.mark.parametrize(
    "exc",
    [
        TimeoutError("timed out"),
        TimeoutError(),
        ConnectionError("lost"),
        httpx.ReadTimeout("read timed out"),
        httpx.RemoteProtocolError("server disconnected"),
        APIConnectionError("boom"),
        InternalServerError("boom"),
        ServiceUnavailableError("boom"),
        ReadTimeout(""),
        RemoteProtocolError(""),
        RuntimeError("LiteLLM (openai_compatible) API调用失败: API服务异常 (500/502)"),
        RuntimeError("HTTP 429 rate limit exceeded"),
        RuntimeError("503 Service Unavailable"),
        RuntimeError("504 Gateway Timeout"),
        RuntimeError("upstream overloaded"),
        RuntimeError("connection lost"),
        RuntimeError("broken pipe"),
        RuntimeError("connection reset by peer"),
        RuntimeError("API服务异常 (502) at 01:25:401"),
        RuntimeError("connection lost to 127.0.0.1:403"),
        LLMError("API服务异常 (502)", status_code=502),
        LLMError("请求超时 (60s)", status_code=None),
        LLMError("无法连接到 API 服务", status_code=None),
        LLMError("API 调用频率超限", status_code=None),
        LLMError("API调用频率超限", status_code=None),
        LLMError("API 错误", status_code=None, original_error=ConnectionResetError("boom")),
        RuntimeError("reasoning_loop"),
        RuntimeError("Incomplete model turn (length)"),
    ],
)
def test_is_transient_error_accepts_transient_and_poisoning(exc: BaseException) -> None:
    assert _is_transient_blind_llm_error(exc) is True


@pytest.mark.asyncio
async def test_retry_recovers_500_then_502_with_backoff_and_redacted_logs(
    fake_sleep: list[float],
    caplog: pytest.LogCaptureFixture,
) -> None:
    llm = _SequenceLLM(
        [
            LLMError("LiteLLM (openai_compatible) API调用失败: API服务异常 (500)", status_code=500),
            RuntimeError("LiteLLM (openai_compatible) API调用失败: API服务异常 (502)"),
            {"content": "ok"},
        ]
    )
    caplog.set_level(logging.WARNING)
    result = await _chat_completion_with_retry(
        llm,
        messages=[{"role": "user", "content": "TOP_SECRET_PROMPT_MARKER"}],
        temperature=0.0,
        max_tokens=128,
        tools=[{"type": "function", "function": {"name": "noop"}}],
    )
    assert result == {"content": "ok"}
    assert len(llm.calls) == 3
    assert fake_sleep == [2.0, 4.0]
    assert [c["temperature"] for c in llm.calls] == [0.0, 0.0, 0.0]
    assert "TOP_SECRET_PROMPT_MARKER" not in caplog.text
    assert len(caplog.records) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc",
    [
        RuntimeError("HTTP 401 Unauthorized"),
        LLMError("API认证失败", status_code=401, original_error=TimeoutError("wrapped")),
        RuntimeError("status 403 permission_denied"),
        RuntimeError("HTTP 400 Bad Request"),
        ValueError("bad input"),
        asyncio.CancelledError(),
    ],
)
async def test_retry_fails_immediately_for_non_transient_errors(
    fake_sleep: list[float],
    exc: BaseException,
) -> None:
    llm = _SequenceLLM([exc, {"content": "should_not_reach"}])
    with pytest.raises(type(exc)):
        await _chat_completion_with_retry(
            llm,
            messages=[{"role": "user", "content": "hi"}],
            temperature=0.0,
            max_tokens=64,
        )
    assert len(llm.calls) == 1
    assert fake_sleep == []


@pytest.mark.asyncio
async def test_retry_context_poisoning_bumps_temperature(fake_sleep: list[float]) -> None:
    llm = _SequenceLLM(
        [
            RuntimeError("reasoning_loop detected"),
            RuntimeError("Incomplete model turn (length)"),
            {"content": "recovered"},
        ]
    )
    result = await _chat_completion_with_retry(
        llm,
        messages=[{"role": "user", "content": "probe"}],
        temperature=0.0,
        max_tokens=256,
    )
    assert result == {"content": "recovered"}
    assert [c["temperature"] for c in llm.calls] == [0.0, 0.15, 0.3]
    assert fake_sleep == [2.0, 4.0]


@pytest.mark.asyncio
async def test_retry_omits_tools_kwarg_when_none(fake_sleep: list[float]) -> None:
    llm = _StrictNoToolsLLM([RuntimeError("502 Bad Gateway"), {"content": "ok"}])
    result = await _chat_completion_with_retry(
        llm,
        messages=[{"role": "user", "content": "hi"}],
        temperature=0.0,
        max_tokens=64,
        tools=None,
    )
    assert result == {"content": "ok"}
    assert len(llm.calls) == 2
    assert fake_sleep == [2.0]


@pytest.mark.asyncio
async def test_run_single_blind_attempt_retries_and_falls_back_to_env_error(
    fake_sleep: list[float],
) -> None:
    verdict_turn = {
        "content": json.dumps(
            {
                "action": "verdict",
                "verdict": "report_incomplete",
                "evidence_summary": "Need route path",
                "missing_info": ["exact route"],
            }
        )
    }
    llm_recover = _SequenceLLM(
        [
            RuntimeError("API服务异常 (500)"),
            RuntimeError("API服务异常 (502)"),
            verdict_turn,
        ]
    )
    verdict, summary, missing, _reason, transcript = await _run_single_blind_attempt(
        blind_brief={"title": "Test finding"},
        transport=_FakeTransport(),  # type: ignore[arg-type]
        llm_service=llm_recover,
        max_steps=2,
        canary_token="sl_canary_test",
    )
    assert verdict == "report_incomplete"
    assert summary == "Need route path"
    assert missing == ["exact route"]
    assert transcript == []
    assert len(llm_recover.calls) == 3
    assert fake_sleep == [2.0, 4.0]

    fake_sleep.clear()
    llm_exhaust = _SequenceLLM(
        [
            RuntimeError("API服务异常 (502)"),
            RuntimeError("API服务异常 (502)"),
            RuntimeError("API服务异常 (502)"),
            RuntimeError("API服务异常 (502)"),
        ]
    )
    verdict, summary, missing, reason, transcript = await _run_single_blind_attempt(
        blind_brief={"title": "Test finding"},
        transport=_FakeTransport(),  # type: ignore[arg-type]
        llm_service=llm_exhaust,
        max_steps=2,
        canary_token="sl_canary_test",
    )
    assert verdict == "env_error"
    assert "Blind reproducer LLM call failed:" in summary
    assert "502" in summary
    assert missing == []
    assert reason is None
    assert transcript == []
    assert len(llm_exhaust.calls) == 4
    assert fake_sleep == [2.0, 4.0, 8.0]


@pytest.mark.asyncio
async def test_enrich_finding_report_retries_transient_502_without_tools(
    tmp_path: Path,
    fake_sleep: list[float],
) -> None:
    src = tmp_path / "app.py"
    src.write_text("def login():\n    return 'ok'\n", encoding="utf-8")
    finding = {
        "title": "Auth bypass",
        "severity": "high",
        "summary": "Missing auth check",
        "file_path": "app.py",
    }

    llm_ok = _StrictNoToolsLLM(
        [
            RuntimeError("API服务异常 (502)"),
            {
                "content": json.dumps(
                    {
                        "poc_script": "curl /login",
                        "reproduction_steps": ["Send POST /login"],
                        "expected_observation": "HTTP 200 with session",
                        "attack_preconditions": [],
                    }
                )
            },
        ]
    )
    enriched = await enrich_finding_report_for_repro(finding, tmp_path, llm_ok)
    assert enriched == {
        "poc_script": "curl /login",
        "reproduction_steps": ["Send POST /login"],
        "expected_observation": "HTTP 200 with session",
    }
    assert len(llm_ok.calls) == 2
    assert fake_sleep == [2.0]

    fake_sleep.clear()
    llm_fail = _StrictNoToolsLLM(
        [
            RuntimeError("API服务异常 (502)"),
            RuntimeError("API服务异常 (502)"),
            RuntimeError("API服务异常 (502)"),
            RuntimeError("API服务异常 (502)"),
        ]
    )
    assert await enrich_finding_report_for_repro(finding, tmp_path, llm_fail) == {}
    assert len(llm_fail.calls) == 4
    assert fake_sleep == [2.0, 4.0, 8.0]
