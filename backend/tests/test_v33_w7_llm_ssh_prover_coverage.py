"""ShadowLens v33.0 Wave 7 coverage tests for LLM service, Git SSH, symbolic prover, and auth/logic rules."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import time
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from app.models.audit_rule import AuditRule, AuditRuleSet
from app.models.prompt_template import PromptTemplate
from app.services import git_ssh_service as ssh_mod
from app.services.audit_engine.symbolic_constraint_prover import (
    extract_path_constraints,
    prove_code_path_constraints,
)
from app.services.audit_engine.symbolic_prover.models import (
    _MAX_PATTERN_LEN,
    _MAX_QUANTIFIER,
    _MAX_RE_DEPTH,
    ConstraintPredicate,
    _UnsupportedConstraint,
)
from app.services.audit_engine.symbolic_prover.multilang_extractor import (
    _extract_multilang_constraints,
)
from app.services.audit_engine.symbolic_prover.regex_engine import (
    _branch_is_strictly_anchored,
    _eval_parsed_regex,
    _matches_node_positions,
    _node_allows_char,
    _parse_regex_predicate,
    _regex_is_strictly_anchored,
    _RegexParser,
    _split_top_level_alt_spans,
)
from app.services.audit_engine.vuln_db.semantic_rules import scan_semantic_rules
from app.services.llm import service as llm_service_mod
from app.services.llm.service import (
    LLMService,
    OutputLimitError,
    _clean_api_key,
    _cross_file_prompt_block,
    _usage_dict,
)
from app.services.llm.types import (
    DEFAULT_BASE_URLS,
    LLMError,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    LLMUsage,
    set_runtime_allowed_endpoints,
)
from app.services.masking import MaskingScope
from app.services.masking import policy as masking_policy_mod

FAKE_OPENAI_KEY = "sk-proj-Wave7SecretOpenAIKey1234567890abcdef"
FAKE_ANTHROPIC_KEY = "sk-ant-api03-Wave7SecretAnthropicKey1234567890"
FAKE_HEADER_SECRET = "Bearer wave7-super-secret-header-token-9999"


class _StubAdapter:
    """Adapter boundary stub recording outbound requests and returning scripted responses."""

    def __init__(
        self,
        responses: list[LLMResponse | Exception] | None = None,
        stream_chunks: list[dict[str, Any]] | None = None,
    ) -> None:
        self.requests: list[LLMRequest] = []
        self._responses = list(responses or [])
        self._stream_chunks = list(stream_chunks or [])

    async def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def stream_complete(self, request: LLMRequest) -> AsyncGenerator[dict[str, Any], None]:
        self.requests.append(request)
        for chunk in self._stream_chunks:
            yield chunk


def _make_llm_service(
    llm_config: dict[str, Any] | None = None,
    other_config: dict[str, Any] | None = None,
    adapter: _StubAdapter | None = None,
    scope: MaskingScope | None = None,
) -> LLMService:
    cfg: dict[str, Any] = {
        "llmConfig": {
            "llmProvider": "openai",
            "llmApiKey": "sk-test-provider-credential-123456",
            "llmModel": "gpt-4o-mini",
            **(llm_config or {}),
        }
    }
    if other_config is not None:
        cfg["otherConfig"] = other_config
    svc = LLMService(cfg, masking_scope=scope)
    if adapter is not None:
        svc.adapter_factory = lambda _cfg: adapter
    return svc


# ===========================================================================
# 1. LLMService (app/services/llm/service.py)
# ===========================================================================


class TestLLMServiceHelpersAndConfig:
    def test_clean_api_key_rejects_placeholders_and_masks(self) -> None:
        assert _clean_api_key(None) == ""
        assert _clean_api_key("  your-api-key-here  ") == ""
        assert _clean_api_key("sk-your-custom-key") == ""
        assert _clean_api_key("sk-abc***xyz") == ""
        assert _clean_api_key("  real-token-value  ") == "real-token-value"

    def test_usage_dict_handles_none_and_computes_total(self) -> None:
        assert _usage_dict(None) == {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cached_tokens": 0,
            "total_tokens": 0,
        }
        usage = LLMUsage(prompt_tokens=12, completion_tokens=8, total_tokens=0, cached_tokens=3)
        assert _usage_dict(usage) == {
            "prompt_tokens": 12,
            "completion_tokens": 8,
            "cached_tokens": 3,
            "total_tokens": 20,
        }

    def test_cross_file_prompt_block_bilingual_and_blank(self) -> None:
        assert _cross_file_prompt_block(None, True) == ""
        assert _cross_file_prompt_block("   ", False) == ""
        zh = _cross_file_prompt_block("caller.py:10 -> sink()", True)
        en = _cross_file_prompt_block("caller.py:10 -> sink()", False)
        assert "【跨文件上下文" in zh and "caller.py:10 -> sink()" in zh
        assert "[Cross-File Context" in en and "caller.py:10 -> sink()" in en

    def test_config_priority_custom_unowned_endpoint_never_leaks_env_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        set_runtime_allowed_endpoints(["https://proxy.example.org/v1"])
        monkeypatch.setattr(llm_service_mod.settings, "LLM_PROVIDER", "openai")
        monkeypatch.setattr(llm_service_mod.settings, "LLM_API_KEY", "sk-env-secret-should-not-leak")
        monkeypatch.setattr(llm_service_mod.settings, "OPENAI_API_KEY", "sk-openai-env-secret")
        monkeypatch.setattr(llm_service_mod.settings, "LLM_BASE_URL", "")
        monkeypatch.setattr(llm_service_mod.settings, "OPENAI_BASE_URL", None)

        custom_svc = LLMService(
            {
                "llmConfig": {
                    "llmProvider": "custom",
                    "llmBaseUrl": "https://proxy.example.org/v1/",
                    "llmApiKey": "",
                    "llmModel": "my-model",
                    "llmTimeout": 500,
                    "llmTemperature": 0.7,
                    "llmTopP": "0.85",
                    "llmMaxTokens": 2048,
                    "llmContextWindow": "32768",
                    "llmReasoningEffort": "high",
                    "llmCustomHeaders": {"X-Trace": "wave7"},
                }
            }
        )
        cfg = custom_svc.config
        assert cfg.provider == LLMProvider.OPENAI_COMPATIBLE
        assert cfg.api_key == ""
        assert cfg.base_url == "https://proxy.example.org/v1"
        assert cfg.timeout == 1  # floor of 1s from 500ms
        assert cfg.temperature == 0.7
        assert cfg.top_p == 0.85
        assert cfg.max_tokens == 2048
        assert cfg.context_window == 32768
        assert cfg.reasoning_effort == "high"
        assert cfg.custom_headers == {"X-Trace": "wave7"}

    def test_config_ollama_fallback_env_keys_and_provider_base_urls(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(llm_service_mod.settings, "LLM_PROVIDER", "deepseek")
        monkeypatch.setattr(llm_service_mod.settings, "LLM_API_KEY", "sk-generic-deepseek")
        monkeypatch.setattr(llm_service_mod.settings, "OPENROUTER_API_KEY", "sk-or-settings")
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-env")
        monkeypatch.setattr(llm_service_mod.settings, "OPENAI_BASE_URL", "https://api.openai.com/v1")
        monkeypatch.setattr(llm_service_mod.settings, "OLLAMA_BASE_URL", "http://localhost:11434/v1")
        monkeypatch.setattr(llm_service_mod.settings, "LLM_TOP_P", 0.9)

        ollama_svc = LLMService(
            {
                "llmConfig": {
                    "llmProvider": "ollama",
                    "ollamaBaseUrl": "http://localhost:11434/v1",
                    "llmTopP": "",
                    "llmContextWindow": "",
                }
            }
        )
        assert ollama_svc.config.api_key == "ollama"
        assert ollama_svc.config.base_url == "http://localhost:11434/v1"
        assert ollama_svc.config.top_p == 0.9
        assert ollama_svc.config.context_window is None
        assert ollama_svc._get_provider_api_key_from_user_config(
            LLMProvider.OLLAMA, {"ollamaApiKey": "should-ignore"}
        ) is None
        assert ollama_svc._get_provider_api_key_from_user_config(
            LLMProvider.OPENAI, {"openaiApiKey": "sk-user-openai"}
        ) == "sk-user-openai"
        assert ollama_svc._get_provider_base_url(LLMProvider.OPENAI) == "https://api.openai.com/v1"
        assert ollama_svc._get_provider_base_url(LLMProvider.OLLAMA) == "http://localhost:11434/v1"
        assert ollama_svc._get_provider_base_url(LLMProvider.CLAUDE) is None
        assert ollama_svc._restore_tool_calls(None) is None
        assert ollama_svc._restore_tool_calls([{"id": "x"}]) == [{"id": "x"}]

        assert LLMService.env_api_key(LLMProvider.DEEPSEEK) == "sk-generic-deepseek"
        assert LLMService.env_api_key(LLMProvider.OPENROUTER) == "sk-or-env"

    def test_timeout_config_and_output_language(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(llm_service_mod.settings, "OUTPUT_LANGUAGE", "en-US")
        svc = LLMService(
            {
                "llmConfig": {
                    "llmFirstTokenTimeout": 120,
                    "llmStreamTimeout": 90,
                    "agentTimeout": "0",
                    "subAgentTimeout": "",
                    "toolTimeout": 0,
                },
                "otherConfig": "not-a-dict",
            }
        )
        timeouts = svc.get_agent_timeout_config()
        assert timeouts["llm_first_token_timeout"] == 120
        assert timeouts["llm_stream_timeout"] == 90
        assert timeouts["agent_timeout"] == 0
        assert timeouts["tool_timeout"] >= 1
        assert svc._get_output_language() == "en-US"

        svc_zh = LLMService({"otherConfig": {"outputLanguage": "zh-CN"}})
        assert svc_zh._get_output_language() == "zh-CN"


class TestLLMServiceMaskingAndCompletions:
    async def test_masking_disabled_with_local_bypass_and_enabled_tool_call_restore(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(masking_policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", True)
        monkeypatch.setattr(masking_policy_mod.settings, "SHADOWLENS_MASKING_MODE", "default")
        bypass_adapter = _StubAdapter(
            responses=[LLMResponse(content=f"echo {FAKE_OPENAI_KEY}", finish_reason="stop")]
        )
        bypass_svc = _make_llm_service(
            llm_config={
                "llmProvider": "ollama",
                "llmBaseUrl": "http://localhost:11434/v1",
                "llmModel": "qwen3-8b",
            },
            other_config={"maskingConfig": {"enabled": False}},
            adapter=bypass_adapter,
        )
        raw_out = await bypass_svc.chat_completion_raw(
            [{"role": "user", "content": FAKE_OPENAI_KEY}]
        )
        assert bypass_adapter.requests[0].messages[0].content == FAKE_OPENAI_KEY
        assert raw_out["content"] == f"echo {FAKE_OPENAI_KEY}"
        assert raw_out["usage"] == {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

        # Enabled masking restores content, reasoning_content, and tool_calls JSON arguments.
        seen_masked: list[str] = []

        class EchoPlaceholderAdapter:
            async def complete(self, request: LLMRequest) -> LLMResponse:
                msg = request.messages[0].content or ""
                seen_masked.append(msg)
                return LLMResponse(
                    content=f"found {msg}",
                    reasoning_content=f"reason {msg}",
                    finish_reason="tool_calls",
                    usage=LLMUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
                    tool_calls=[
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "report",
                                "arguments": json.dumps({"token": msg}),
                            },
                        },
                        {"id": "call_2", "function": {"name": "noop"}},
                        "non-dict-passthrough",  # type: ignore[list-item]
                    ],
                )

        svc = _make_llm_service(
            llm_config={"llmBaseUrl": DEFAULT_BASE_URLS[LLMProvider.OPENAI]}
        )
        svc.adapter_factory = lambda _cfg: EchoPlaceholderAdapter()
        res = await svc.chat_completion([{"role": "user", "content": FAKE_ANTHROPIC_KEY}])
        assert FAKE_ANTHROPIC_KEY not in seen_masked[0]
        assert res["content"] == f"found {FAKE_ANTHROPIC_KEY}"
        assert res["reasoning_content"] == f"reason {FAKE_ANTHROPIC_KEY}"
        assert json.loads(res["tool_calls"][0]["function"]["arguments"])["token"] == FAKE_ANTHROPIC_KEY
        assert res["tool_calls"][1] == {"id": "call_2", "function": {"name": "noop"}}
        assert res["tool_calls"][2] == "non-dict-passthrough"
        assert res["usage"]["total_tokens"] == 15

    async def test_native_only_provider_rejects_tools_and_streams_in_chunks(self) -> None:
        svc = _make_llm_service(
            llm_config={"llmProvider": "baidu", "llmModel": "ernie-4.5"}
        )
        with pytest.raises(LLMError, match="Native tool calling is unavailable"):
            await svc.chat_completion(
                [{"role": "user", "content": "hi"}],
                tools=[{"type": "function", "function": {"name": "f"}}],
            )
        with pytest.raises(LLMError, match="Native tool calling is unavailable"):
            await svc.chat_completion([{"role": "tool", "content": "res"}])

        long_content = "A" * 45
        adapter = _StubAdapter(
            responses=[
                LLMResponse(
                    content=long_content,
                    reasoning_content="thoughts",
                    finish_reason="stop",
                    usage=LLMUsage(prompt_tokens=3, completion_tokens=9, total_tokens=12),
                )
            ]
        )
        svc.adapter_factory = lambda _cfg: adapter
        events = [ev async for ev in svc.chat_completion_stream([{"role": "user", "content": "go"}])]
        token_events = [ev for ev in events if ev["type"] == "token"]
        assert [ev["content"] for ev in token_events] == ["A" * 20, "A" * 20, "A" * 5]
        assert events[-1]["type"] == "done"
        assert events[-1]["content"] == long_content
        assert events[-1]["reasoning_content"] == "thoughts"
        assert events[-1]["usage"]["total_tokens"] == 12

    async def test_stream_restores_split_placeholders_and_redacts_error_chunks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(masking_policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", True)
        passthrough_adapter = _StubAdapter(
            stream_chunks=[
                {"type": "token", "content": "plain", "accumulated": "plain"},
                {"type": "done", "content": "plain", "finish_reason": "stop"},
            ]
        )
        passthrough_svc = _make_llm_service(
            llm_config={"llmProvider": "ollama", "llmBaseUrl": "http://localhost:11434/v1"},
            other_config={"maskingConfig": {"enabled": False}},
            adapter=passthrough_adapter,
        )
        plain_events = [
            ev async for ev in passthrough_svc.chat_completion_stream([{"role": "user", "content": "x"}])
        ]
        assert plain_events[0]["content"] == "plain"
        assert plain_events[1]["type"] == "done"

        # Active masking with placeholder split across chunks, error redaction, and done flush.
        api_key = "sk-stream-api-key-super-secret-0001"
        scope = MaskingScope()

        class SplitStreamAdapter:
            async def stream_complete(
                self, request: LLMRequest
            ) -> AsyncGenerator[dict[str, Any], None]:
                # Read the real placeholder produced by LLMService._mask_request().
                ph = (request.messages[0].content or "").strip()
                mid = len(ph) // 2
                yield {"type": "reasoning", "content": ph[:mid]}
                yield {"type": "reasoning", "content": ph[mid:] + " ok"}
                yield {"type": "token", "content": ph[:mid]}
                yield {"type": "token", "content": ph[mid:]}
                yield {"type": "tool_call_delta", "index": 0, "delta": "{}"}
                yield {"type": "heartbeat"}
                yield {
                    "type": "error",
                    "error": f"upstream failed with {api_key}",
                    "user_message": f"bad header {FAKE_HEADER_SECRET}",
                    "api_response": f"body {api_key} {FAKE_HEADER_SECRET}",
                    "accumulated": "LEAKED_PLACEHOLDER",
                }
                yield {"type": "token", "content": ph[:3]}  # buffered tail flushed on done
                yield {"type": "reasoning", "content": ph[:3]}  # buffered reasoning tail flushed on done
                yield {
                    "type": "done",
                    "content": "",
                    "reasoning_content": "",
                    "tool_calls": [
                        {
                            "id": "tc1",
                            "function": {"name": "fn", "arguments": json.dumps({"k": ph})},
                        }
                    ],
                }

        svc = _make_llm_service(
            llm_config={
                "llmApiKey": api_key,
                "llmCustomHeaders": {"Authorization": FAKE_HEADER_SECRET},
            },
            scope=scope,
        )
        svc.adapter_factory = lambda _cfg: SplitStreamAdapter()
        events = [
            ev async for ev in svc.chat_completion_stream([{"role": "user", "content": FAKE_OPENAI_KEY}])
        ]
        err = next(ev for ev in events if ev["type"] == "error")
        assert api_key not in err["error"]
        assert FAKE_HEADER_SECRET not in err["user_message"]
        assert api_key not in err["api_response"]
        assert FAKE_HEADER_SECRET not in err["api_response"]
        assert err["accumulated"] == FAKE_OPENAI_KEY
        assert any(ev["type"] == "tool_call_delta" for ev in events)
        assert any(ev["type"] == "heartbeat" for ev in events)
        done = events[-1]
        assert done["type"] == "done"
        assert done["content"].startswith(FAKE_OPENAI_KEY)
        assert json.loads(done["tool_calls"][0]["function"]["arguments"])["k"] == FAKE_OPENAI_KEY
        assert FAKE_OPENAI_KEY in done["reasoning_content"]

    async def test_analyze_code_custom_prompt_and_critic_review(self) -> None:
        valid_payload = json.dumps(
            {
                "issues": [{"type": "security", "severity": "high", "title": "SQLi"}],
                "quality_score": 40,
            }
        )
        adapter = _StubAdapter(
            responses=[
                LLMResponse(
                    content=valid_payload,
                    finish_reason="stop",
                    usage=LLMUsage(prompt_tokens=20, completion_tokens=10, total_tokens=30),
                ),
                LLMResponse(content=valid_payload, finish_reason="length"),
                LLMResponse(content="   ", finish_reason="stop"),
                LLMResponse(content=valid_payload, finish_reason="stop"),
                LLMResponse(content=valid_payload, finish_reason="length"),
                LLMResponse(content="", finish_reason="stop"),
                LLMResponse(
                    content=json.dumps(
                        {
                            "verdict": "bogus_verdict",
                            "reachability": "bogus_reach",
                            "counter_evidence": ["file.py:3", "  ", ""],
                            "fix_code": "  safe_call()  ",
                            "suggestion": "   ",
                        }
                    ),
                    finish_reason="stop",
                    usage=LLMUsage(prompt_tokens=5, completion_tokens=5, total_tokens=10),
                ),
                LLMResponse(
                    content=json.dumps(
                        {
                            "verdict": "rejected_fp",
                            "reachability": "unreachable_or_guarded",
                            "counter_evidence": "guard.py:12",
                            "fix_code": "",
                            "suggestion": "Keep guard",
                        }
                    ),
                    finish_reason="stop",
                ),
                LLMResponse(content="  ", finish_reason="stop"),
            ]
        )
        svc = _make_llm_service(other_config={"outputLanguage": "en-US"}, adapter=adapter)

        res = await svc.analyze_code("x = 1", "python", cross_file_context="caller.py:1")
        assert len(res["issues"]) == 1
        assert res["_usage"]["total_tokens"] == 30
        assert "Programming Language: python" in adapter.requests[0].messages[1].content
        assert "[Cross-File Context" in adapter.requests[0].messages[1].content

        with pytest.raises(OutputLimitError):
            await svc.analyze_code("x = 1", "python")
        with pytest.raises(Exception, match="LLM返回空响应"):
            await svc.analyze_code("x = 1", "python")

        rules = [
            {
                "rule_code": "SEC01",
                "name": "No SQLi",
                "description": "Use params",
                "category": "security",
                "custom_prompt": "Check execute()",
                "enabled": True,
            },
            {
                "rule_code": "STY01",
                "name": "Disabled",
                "category": "style",
                "enabled": False,
            },
        ]
        custom_res = await svc.analyze_code_with_custom_prompt(
            "cur.execute(q)",
            "python",
            "Custom system",
            rules=rules,
            output_language="zh",
            cross_file_context="views.py:9",
        )
        assert custom_res["issues"][0]["title"] == "SQLi"
        sys_msg = adapter.requests[3].messages[0].content
        assert "只审计以下类别的问题：安全漏洞" in sys_msg
        assert "Disabled" not in sys_msg
        assert "【跨文件上下文" in adapter.requests[3].messages[1].content

        with pytest.raises(OutputLimitError):
            await svc.analyze_code_with_custom_prompt(
                "x = 1", "python", "sys", rules=rules, output_language="en"
            )
        with pytest.raises(Exception, match="LLM返回空响应"):
            await svc.analyze_code_with_custom_prompt(
                "x = 1", "python", "sys", output_language="en"
            )

        critic1 = await svc.review_issue_with_context(
            file_path="a.py",
            issue={"title": "XSS", "type": "security", "severity": "high", "line": 4},
            code_snippet="return html",
            cross_file_context="app.py:2",
            output_language="zh",
        )
        assert critic1["verdict"] == "needs_review"
        assert critic1["reachability"] == "internal_unproven"
        assert critic1["counter_evidence"] == ["file.py:3"]
        assert critic1["fix_code"] == "safe_call()"
        assert critic1["suggestion"] is None

        critic2 = await svc.review_issue_with_context(
            file_path="a.py",
            issue={"title": "XSS"},
            code_snippet="return escape(html)",
            cross_file_context="",
            output_language="en",
        )
        assert critic2["verdict"] == "rejected_fp"
        assert critic2["reachability"] == "unreachable_or_guarded"
        assert critic2["counter_evidence"] == ["guard.py:12"]
        assert critic2["fix_code"] is None
        assert critic2["suggestion"] == "Keep guard"

        with pytest.raises(ValueError, match="空响应"):
            await svc.review_issue_with_context(
                file_path="a.py",
                issue={"title": "XSS"},
                code_snippet="x",
                cross_file_context="",
            )

    async def test_analyze_code_with_rules_and_prepare_from_real_db(
        self, rbac_sessions: Any
    ) -> None:
        async with rbac_sessions() as db:
            tpl = PromptTemplate(
                id="tpl-default",
                name="Default Sys",
                template_type="system",
                content_zh="中文默认模板",
                content_en="English default template",
                is_default=True,
                is_active=True,
            )
            tpl_explicit = PromptTemplate(
                id="tpl-explicit",
                name="Explicit",
                template_type="system",
                content_zh="指定模板",
                content_en="Explicit EN",
                is_default=False,
                is_active=True,
            )
            rs = AuditRuleSet(id="rs-1", name="Sec Rules", language="python")
            rs.rules = [
                AuditRule(
                    rule_code="S1",
                    name="R1",
                    description="D1",
                    category="security",
                    severity="high",
                    enabled=True,
                ),
                AuditRule(
                    rule_code="S2",
                    name="R2",
                    description="D2",
                    category="style",
                    severity="low",
                    enabled=False,
                ),
            ]
            db.add_all([tpl, tpl_explicit, rs])
            await db.commit()

            payload = json.dumps({"issues": [], "quality_score": 100})
            adapter = _StubAdapter(
                responses=[
                    LLMResponse(content=payload),
                    LLMResponse(content=payload),
                    LLMResponse(content=payload),
                    LLMResponse(content=payload),
                ]
            )
            svc = _make_llm_service(other_config={"outputLanguage": "zh-CN"}, adapter=adapter)

            # Explicit template + rule set + cross_file_context
            r1 = await svc.analyze_code_with_rules(
                "x = 1",
                "python",
                rule_set_id="rs-1",
                prompt_template_id="tpl-explicit",
                db_session=db,
                cross_file_context="main.py:1",
            )
            assert r1["quality_score"] == 100
            assert "指定模板" in adapter.requests[0].messages[0].content

            # Default template fallback
            await svc.analyze_code_with_rules("x = 2", "python", db_session=db)
            assert "中文默认模板" in adapter.requests[1].messages[0].content

            # Rules without template uses built-in system prompt
            await svc.analyze_code_with_rules(
                "x = 3",
                "python",
                rule_set_id="rs-1",
                db_session=db,
                use_default_template=False,
            )
            assert "代码审计助手" in adapter.requests[2].messages[0].content
            assert "[S1]" in adapter.requests[0].messages[0].content
            assert "[S2]" not in adapter.requests[0].messages[0].content

            # No template and no rules falls back to analyze_code
            analyzer = await svc.prepare_code_analysis(db, use_default_template=False)
            assert analyzer == svc.analyze_code
            await analyzer("x = 4", "python")
            assert len(adapter.requests) == 4


class TestLLMServiceJsonParsing:
    def test_parse_json_all_recovery_stages_and_error_redaction(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        api_key = "sk-json-log-redact-secret-9999"
        svc = _make_llm_service(
            llm_config={
                "llmApiKey": api_key,
                "llmCustomHeaders": {"X-Api-Secret": FAKE_HEADER_SECRET},
            }
        )
        _ = svc.config  # materialize self._config for redaction

        with pytest.raises(ValueError, match="为空"):
            svc._parse_json("   ")

        # 1. Direct JSON
        assert svc._parse_json('{"issues": []}') == {"issues": []}
        # 2. BOM + trailing comma + unescaped newline in string
        assert svc._parse_json('\ufeff{"issues": [{"title": "line1\nline2",},]}')["issues"][0][
            "title"
        ] == "line1\nline2"
        # 3. Markdown block
        assert svc._parse_json('note\n```json\n{"issues": [{"id": 1}]}\n```\n')["issues"] == [
            {"id": 1}
        ]
        # 4. Smart extraction with braces & escapes inside string
        extracted = svc._parse_json('prefix {"issues": [{"code": "a{\\"}b"}]} suffix')
        assert extracted["issues"][0]["code"] == 'a{"}b'
        # 5. Truncated JSON repaired by closing brackets/braces
        assert svc._parse_json('{"issues": [{"title": "cut"}')["issues"] == [{"title": "cut"}]
        # 6. Aggressive fix with single-quoted keys, control chars outside strings, and escapes
        assert svc._parse_json('{\x01 \'issues\': [{"a": "x\\n",},]}')["issues"] == [{"a": "x\n"}]
        # 7. json_repair library fallback (also covers missing closing brace)
        assert svc._parse_json("{issues: [{title: unquoted_value}]}")["issues"][0]["title"] == "unquoted_value"
        assert svc._repair_json_with_library('{"issues": [{"title": "cut"')["issues"] == [
            {"title": "cut"}
        ]

        # Helper edge cases
        with pytest.raises(ValueError, match="No JSON object"):
            svc._extract_json_object("no braces")
        with pytest.raises(ValueError, match="Incomplete JSON"):
            svc._extract_json_object("{unclosed")
        with pytest.raises(ValueError, match="Cannot fix truncated"):
            svc._fix_truncated_json("no braces")
        with pytest.raises(ValueError, match="No JSON object"):
            svc._repair_json_with_library("plain text")
        with pytest.raises(ValueError, match="No markdown code block"):
            svc._extract_from_markdown("no fenced block")
        monkeypatch.setattr(llm_service_mod, "repair_json", lambda *a, **kw: ["not-a-dict"])
        with pytest.raises(ValueError, match="unexpected type"):
            svc._repair_json_with_library("{}")
        monkeypatch.setattr(llm_service_mod, "JSON_REPAIR_AVAILABLE", False)
        with pytest.raises(ValueError, match="not available"):
            svc._repair_json_with_library('{"issues": []}')

        # All attempts fail: sensitive values must be redacted from logs
        with caplog.at_level("ERROR"):
            with pytest.raises(ValueError, match="无法解析LLM响应"):
                svc._parse_json(f"total garbage {api_key} {FAKE_HEADER_SECRET}")
        assert api_key not in caplog.text
        assert FAKE_HEADER_SECRET not in caplog.text


# ===========================================================================
# 2. Git SSH Service (app/services/git_ssh_service.py)
# ===========================================================================


class TestGitSSHValidationAndFiles:
    @pytest.mark.parametrize("branch", ["main", "feat/x-1.2", "release_2027/v1"])
    def test_valid_branch_names(self, branch: str) -> None:
        assert ssh_mod.is_valid_branch_name(branch) is True

    @pytest.mark.parametrize(
        "branch",
        [
            "",
            ".hidden",
            "-upload-pack=evil",
            "HEAD",
            "main.",
            "a..b",
            "a/b.lock",
            "a/.hidden",
            "a//b",
            "a b",
            "a~1",
            "a^2",
            "a:b",
            "a?b",
            "a*b",
            "a[0]",
            "a\\b",
            "a/",
        ],
    )
    def test_invalid_branch_names(self, branch: str) -> None:
        assert ssh_mod.is_valid_branch_name(branch) is False

    def test_ssh_config_dir_known_hosts_and_clear(
        self, tmp_path: Path, mock_settings: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ssh_dir = tmp_path / "ssh_cfg"
        monkeypatch.setattr(mock_settings, "SSH_CONFIG_PATH", str(ssh_dir))
        resolved_dir = Path(ssh_mod.get_ssh_config_dir())
        assert resolved_dir.is_dir()
        assert stat.S_IMODE(resolved_dir.stat().st_mode) == 0o700

        kh = Path(ssh_mod.get_known_hosts_file())
        assert kh.is_file()
        assert stat.S_IMODE(kh.stat().st_mode) == 0o600

        kh.write_text("github.com ssh-ed25519 AAAAC3...\n", encoding="utf-8")
        assert ssh_mod.clear_known_hosts() is True
        assert kh.read_text(encoding="utf-8") == ""

        def _boom() -> str:
            raise OSError("disk full")

        monkeypatch.setattr(ssh_mod, "get_known_hosts_file", _boom)
        assert ssh_mod.clear_known_hosts() is False

    def test_set_secure_file_permissions_unix_and_windows_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        f = tmp_path / "id_test"
        f.write_text("key", encoding="utf-8")
        f.chmod(0o644)
        ssh_mod.set_secure_file_permissions(str(f))
        assert stat.S_IMODE(f.stat().st_mode) == 0o600

        # Simulate Windows icacls success and failure fallback.
        calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        monkeypatch.setattr(ssh_mod.sys, "platform", "win32")
        monkeypatch.setattr(
            ssh_mod.shutil, "which", lambda name: f"C:\\Windows\\System32\\{name}.exe"
        )
        monkeypatch.setattr(ssh_mod.subprocess, "run", _fake_run)
        monkeypatch.setenv("USERNAME", "alice")
        ssh_mod.set_secure_file_permissions(str(f))
        assert len(calls) == 2
        assert "/inheritance:r" in calls[0]
        assert "alice:(F)" in calls[1][-1]

        def _fail_run(*args: Any, **kwargs: Any) -> Any:
            raise subprocess.CalledProcessError(1, "icacls")

        f.chmod(0o644)
        monkeypatch.setattr(ssh_mod.subprocess, "run", _fail_run)
        ssh_mod.set_secure_file_permissions(str(f))
        assert stat.S_IMODE(f.stat().st_mode) == 0o600

        # Inner chmod failure in Windows fallback is swallowed without crashing.
        monkeypatch.setattr(
            ssh_mod.os, "chmod", MagicMock(side_effect=OSError("unsupported"))
        )
        ssh_mod.set_secure_file_permissions(str(f))

    def test_ssh_key_service_rsa_ed25519_fingerprint_and_verify(self) -> None:
        ed_priv, ed_pub = ssh_mod.SSHKeyService.generate_ed25519_key()
        rsa_priv, rsa_pub = ssh_mod.SSHKeyService.generate_rsa_key(key_size=2048)

        assert "BEGIN OPENSSH PRIVATE KEY" in ed_priv
        assert ed_pub.startswith("ssh-ed25519 ")
        assert "BEGIN RSA PRIVATE KEY" in rsa_priv
        assert rsa_pub.startswith("ssh-rsa ")

        expected_fp = (
            "SHA256:"
            + base64.b64encode(hashlib.sha256(base64.b64decode(ed_pub.split()[1])).digest())
            .decode("utf-8")
            .rstrip("=")
        )
        assert ssh_mod.SSHKeyService.get_public_key_fingerprint(ed_pub) == expected_fp
        assert ssh_mod.SSHKeyService.get_public_key_fingerprint("invalid-single-token") is None
        assert ssh_mod.SSHKeyService.get_public_key_fingerprint("ssh-ed25519 !!!notbase64!!!") is None

        assert ssh_mod.SSHKeyService.verify_key_pair(ed_priv, ed_pub + " user@host") is True
        assert ssh_mod.SSHKeyService.verify_key_pair(rsa_priv, rsa_pub) is True
        assert ssh_mod.SSHKeyService.verify_key_pair(ed_priv, rsa_pub) is False
        assert ssh_mod.SSHKeyService.verify_key_pair("not a key", ed_pub) is False
        assert ssh_mod.SSHKeyService.verify_key_pair(ed_priv, "ssh-ed25519") is False

    def test_read_checkout_files_filters_symlinks_size_excludes_and_cancel(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "src").mkdir()
        good = tmp_path / "src" / "app.py"
        good.write_text("print('ok')\n", encoding="utf-8")
        big = tmp_path / "src" / "big.py"
        big.write_text("x" * 100, encoding="utf-8")
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "lib.js").write_text("module.exports = {}", encoding="utf-8")
        (tmp_path / "bin.png").write_bytes(b"\x89PNG\r\n")
        outside = tmp_path.parent / f"outside_{os.getpid()}.py"
        outside.write_text("SECRET", encoding="utf-8")
        try:
            (tmp_path / "link.py").symlink_to(outside)
            files = ssh_mod.read_checkout_files(
                str(tmp_path), ["node_modules/"], max_file_size=50
            )
            assert [f["path"] for f in files] == ["src/app.py"]
            assert files[0]["content"] == "print('ok')\n"
        finally:
            outside.unlink(missing_ok=True)

        # Unreadable file raising OSError is skipped cleanly.
        orig_read_text = Path.read_text

        def _flaky_read(self: Path, *args: Any, **kwargs: Any) -> str:
            if self.name == "app.py":
                raise OSError("permission denied")
            return orig_read_text(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _flaky_read)
        assert ssh_mod.read_checkout_files(str(tmp_path), ["node_modules/"], max_file_size=50) == []
        monkeypatch.setattr(Path, "read_text", orig_read_text)

        with pytest.raises(asyncio.CancelledError):
            ssh_mod.read_checkout_files(str(tmp_path), None, cancel_check=lambda: True)


class TestGitSSHTransportAndOperations:
    def test_ssh_host_options_and_key_environment_cleanup(
        self, tmp_path: Path, mock_settings: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mock_settings, "SSH_CONFIG_PATH", str(tmp_path / "ssh"))
        assert ssh_mod._ssh_host_options("github.com", 22, "140.82.121.4") == [
            "-o",
            "HostName=140.82.121.4",
            "-o",
            "HostKeyAlias=github.com",
        ]
        assert ssh_mod._ssh_host_options("git.example.com", 2222, "93.184.216.34") == [
            "-o",
            "HostName=93.184.216.34",
            "-o",
            "HostKeyAlias=[git.example.com]:2222",
        ]

        captured_key_path: Path | None = None
        with ssh_mod.ssh_key_environment("PRIVATE_KEY_BODY") as env:
            cmd = env["GIT_SSH_COMMAND"]
            assert "StrictHostKeyChecking=accept-new" in cmd
            assert "PreferredAuthentications=publickey" in cmd
            assert "IdentitiesOnly=yes" in cmd
            parts = cmd.split()
            captured_key_path = Path(parts[parts.index("-i") + 1])
            assert captured_key_path.read_text(encoding="utf-8") == "PRIVATE_KEY_BODY"
            assert stat.S_IMODE(captured_key_path.stat().st_mode) == 0o600
        assert captured_key_path is not None and not captured_key_path.exists()

    def test_run_git_remote_pins_https_ssh_git_and_handles_cancel_timeout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: list[tuple[list[str], dict[str, str]]] = []

        def _fake_run(
            args: list[str], env: dict[str, str], **kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            captured.append((list(args), dict(env)))
            return subprocess.CompletedProcess(args, 0, "ok", "")

        def _resolve_v4(host: str, port: int, **kwargs: Any) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        monkeypatch.setattr(socket, "getaddrinfo", _resolve_v4)
        monkeypatch.setattr(ssh_mod.subprocess, "run", _fake_run)

        ssh_mod.run_git_remote(
            ["git", "ls-remote"], "https://example.org/org/repo.git", env=None, timeout=10
        )
        https_args, https_env = captured[-1]
        assert https_env["GIT_ALLOW_PROTOCOL"] == "https"
        assert "http.proxy=" in https_args
        assert "http.followRedirects=false" in https_args
        assert "http.curloptResolve=example.org:443:93.184.216.34" in https_args
        assert https_args[-2:] == ["--", "https://example.org/org/repo.git"]

        ssh_mod.run_git_clone(
            ["git", "clone", "--", "ssh://git@example.org:2222/org/repo.git", "/tmp/out"],
            env={"GIT_SSH_COMMAND": "ssh -i /k"},
            timeout=10,
        )
        ssh_args, ssh_env = captured[-1]
        assert ssh_env["GIT_ALLOW_PROTOCOL"] == "ssh"
        assert "HostName=93.184.216.34" in ssh_env["GIT_SSH_COMMAND"]
        assert "HostKeyAlias=[example.org]:2222" in ssh_env["GIT_SSH_COMMAND"]
        assert ssh_args.count("--") == 1

        ssh_mod.run_git_remote(
            ["git", "ls-remote"], "git://example.org/org/repo.git", env={}, timeout=10
        )
        git_args, git_env = captured[-1]
        assert git_env["GIT_ALLOW_PROTOCOL"] == "git"
        assert git_env["GIT_OVERRIDE_VIRTUAL_HOST"] == "example.org"
        assert git_args[-1] == "git://93.184.216.34:9418/org/repo.git"

        # Real Popen execution, timeout, and cancellation process-group cleanup.
        ok = ssh_mod.run_git_remote(
            [sys.executable, "-c", "import sys; print(sys.argv[-1])"],
            "git@example.org:org/repo.git",
            env={},
            timeout=5,
            cancel_check=lambda: False,
        )
        assert ok.returncode == 0
        assert "git@example.org:org/repo.git" in ok.stdout

        with pytest.raises(subprocess.TimeoutExpired):
            ssh_mod.run_git_remote(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                "git@example.org:org/repo.git",
                env={},
                timeout=0.15,
                cancel_check=lambda: False,
            )

        start = time.monotonic()

        def _cancel_after_tick() -> bool:
            return (time.monotonic() - start) > 0.05

        with pytest.raises(asyncio.CancelledError):
            ssh_mod.run_git_remote(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                "git@example.org:org/repo.git",
                env={},
                timeout=5,
                cancel_check=_cancel_after_tick,
            )

    def test_clone_repo_and_get_files_via_ssh(
        self,
        tmp_path: Path,
        mock_settings: Any,
        monkeypatch: pytest.MonkeyPatch,
        public_git_dns: None,
    ) -> None:
        monkeypatch.setattr(mock_settings, "SSH_CONFIG_PATH", str(tmp_path / "ssh"))
        assert ssh_mod.GitSSHOperations.is_ssh_url("git@github.com:a/b.git") is True
        assert ssh_mod.GitSSHOperations.is_ssh_url("SSH://git@github.com/a/b.git") is True
        assert ssh_mod.GitSSHOperations.is_ssh_url("https://github.com/a/b.git") is False

        # Reject invalid branch name and non-SSH URLs / private hosts.
        bad_branch = ssh_mod.GitSSHOperations.clone_repo_with_ssh(
            "git@github.com:a/b.git", "KEY", str(tmp_path / "d"), branch="--upload-pack=id"
        )
        assert bad_branch["success"] is False and "无效的分支名" in bad_branch["message"]

        bad_scheme = ssh_mod.GitSSHOperations.clone_repo_with_ssh(
            "https://github.com/a/b.git", "KEY", str(tmp_path / "d")
        )
        assert bad_scheme["success"] is False and "克隆失败" in bad_scheme["message"]

        def _clone_ok(cmd: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
            target = Path(cmd[-1])
            target.mkdir(parents=True, exist_ok=True)
            (target / "main.py").write_text("x = 1\n", encoding="utf-8")
            assert "--branch" in cmd and "dev" in cmd
            return subprocess.CompletedProcess(list(cmd), 0, "", "")

        monkeypatch.setattr(ssh_mod, "run_git_clone", _clone_ok)
        files = ssh_mod.GitSSHOperations.get_repo_files_via_ssh(
            "git@github.com:a/b.git", "KEY", branch="dev"
        )
        assert files == [{"path": "main.py", "content": "x = 1\n", "size": 6}]

        monkeypatch.setattr(
            ssh_mod,
            "run_git_clone",
            lambda cmd, **kw: subprocess.CompletedProcess(list(cmd), 128, "", "fatal: denied"),
        )
        with pytest.raises(Exception, match="fatal: denied"):
            ssh_mod.GitSSHOperations.get_repo_files_via_ssh("git@github.com:a/b.git", "KEY")

        monkeypatch.setattr(
            ssh_mod,
            "run_git_clone",
            MagicMock(side_effect=subprocess.TimeoutExpired("git", 10)),
        )
        timeout_res = ssh_mod.GitSSHOperations.clone_repo_with_ssh(
            "git@github.com:a/b.git", "KEY", str(tmp_path / "d")
        )
        assert timeout_res["success"] is False and "超时" in timeout_res["message"]

    @pytest.mark.parametrize(
        ("stderr", "expected_ok", "msg_fragment"),
        [
            ("Hi alice! You've successfully authenticated", True, "验证成功"),
            ("Welcome to GitLab, @alice!", True, "验证成功"),
            ("Welcome to CodeUp, @alice!", True, "验证成功"),
            ("Welcome to GitLab without handle", False, "验证失败"),
            ("Hi anonymous! deploy key", True, "未关联用户账户"),
            ("Permission denied (publickey).", False, "权限被拒绝"),
            ("ssh: connect to host port 22: Connection refused", False, "连接被拒绝"),
            ("No route to host", False, "无法连接到主机"),
            ("", False, "未收到任何响应"),
            ("Some unexpected banner", False, "验证失败"),
        ],
    )
    def test_test_ssh_key_classifications_pinning_and_error_scrubbing(
        self,
        tmp_path: Path,
        mock_settings: Any,
        monkeypatch: pytest.MonkeyPatch,
        public_git_dns: None,
        stderr: str,
        expected_ok: bool,
        msg_fragment: str,
    ) -> None:
        monkeypatch.setattr(mock_settings, "SSH_CONFIG_PATH", str(tmp_path / "ssh"))
        recorded_cmds: list[list[str]] = []

        def _fake_ssh(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            recorded_cmds.append(cmd)
            key_path = Path(cmd[cmd.index("-i") + 1])
            assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
            return subprocess.CompletedProcess(cmd, 1, "", stderr)

        monkeypatch.setattr(ssh_mod.subprocess, "run", _fake_ssh)
        res = ssh_mod.GitSSHOperations.test_ssh_key("git@github.com:org/repo.git", "PRIV_KEY")
        assert res["success"] is expected_ok
        assert msg_fragment in res["message"]
        cmd = recorded_cmds[0]
        assert "HostName=93.184.216.34" in cmd
        assert "HostKeyAlias=github.com" in cmd
        assert "StrictHostKeyChecking=accept-new" in cmd
        assert "IdentitiesOnly=yes" in cmd
        assert cmd[-2:] == ["--", "git@github.com"]
        assert not Path(cmd[cmd.index("-i") + 1]).exists()

    def test_test_ssh_key_timeout_and_exception_scrubbing(
        self,
        tmp_path: Path,
        mock_settings: Any,
        monkeypatch: pytest.MonkeyPatch,
        public_git_dns: None,
    ) -> None:
        monkeypatch.setattr(mock_settings, "SSH_CONFIG_PATH", str(tmp_path / "ssh"))

        # Without username in ssh:// URL, destination omits user@.
        seen_dest: list[str] = []

        def _capture_no_user(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            seen_dest.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 1, "", "successfully authenticated")

        monkeypatch.setattr(ssh_mod.subprocess, "run", _capture_no_user)
        assert ssh_mod.GitSSHOperations.test_ssh_key("ssh://github.com/org/repo.git", "K")["success"]
        assert seen_dest == ["github.com"]

        monkeypatch.setattr(
            ssh_mod.subprocess,
            "run",
            MagicMock(side_effect=subprocess.TimeoutExpired("ssh", 10)),
        )
        t_res = ssh_mod.GitSSHOperations.test_ssh_key("git@github.com:org/repo.git", "K")
        assert t_res["success"] is False and "超时" in t_res["message"]

        monkeypatch.setattr(
            ssh_mod.subprocess,
            "run",
            MagicMock(side_effect=OSError("/etc/private/leak")),
        )
        e_res = ssh_mod.GitSSHOperations.test_ssh_key("git@github.com:org/repo.git", "K")
        assert e_res == {"success": False, "message": "测试失败，请稍后重试", "output": ""}


# ===========================================================================
# 3. Symbolic Prover: multilang_extractor & regex_engine
# ===========================================================================


class TestMultilangExtractor:
    def test_js_ts_java_go_php_guards_and_transforms(self) -> None:
        js_code = (
            'if (name.length < 20 && !name.startsWith("adm") && !name.endsWith(".sh") '
            '&& !name.includes("..")) { '
            'name = name.replace("../", ""); '
            'name = name.replaceAll(";", ""); '
            'if (/^[a-z0-9_]+$/.test(name) && /^a|b$/.test(name)) { run(name); } }'
        )
        cs = extract_path_constraints(js_code, language="javascript")
        kinds = {p.kind for p in cs.predicates}
        assert {"len_lt", "not_prefix", "not_suffix", "not_contains", "regex_fullmatch", "regex_search"} <= kinds
        assert [t.kind for t in cs.transforms] == ["replace_once", "replace_all"]
        assert cs.var_name == "name"
        assert cs.var_type == "string"

        # Non-JS replace() is replace_all; Java Pattern.matches vs matcher().find().
        java_code = (
            's = s.replace("..", "");\n'
            'if (Pattern.matches("[a-z]+", s) && Pattern.compile("^[a-z]+$").matcher(s).matches() '
            '&& Pattern.compile("admin").matcher(s).find()) {}'
        )
        jcs = _extract_multilang_constraints(java_code, language="java", var_name=None)
        assert [t.kind for t in jcs.transforms] == ["replace_all"]
        assert [p.kind for p in jcs.predicates] == ["regex_fullmatch", "regex_match", "regex_search"]

        # Go HasPrefix / HasSuffix / Contains / Replace(count=1 vs -1) / MatchString anchors.
        go_code = (
            'if strings.HasPrefix(p, "/app") && strings.HasSuffix(p, ".txt") && '
            'strings.Contains(p, "ok") { '
            'p = strings.Replace(p, "..", "", 1); '
            'p = strings.Replace(p, ";", "", -1); '
            'ok1, _ := regexp.MatchString(`^[a-z]+$`, p); '
            'ok2, _ := regexp.MatchString(`(?m)^[a-z]+$`, p); '
            'ok3, _ := regexp.MatchString(`^a|b$`, p); }'
        )
        gcs = _extract_multilang_constraints(go_code, language="go", var_name="p")
        assert {p.kind for p in gcs.predicates} >= {
            "prefix",
            "suffix",
            "contains",
            "regex_fullmatch",
            "regex_search",
        }
        assert [t.kind for t in gcs.transforms] == ["replace_once", "replace_all"]
        assert sum(1 for p in gcs.predicates if p.kind == "regex_fullmatch") == 1

        # PHP strlen / str_starts_with / str_replace / preg_match with D, m, \A..\z, alternation.
        php_code = (
            'if (strlen($u) === 8 && str_starts_with($u, "id_")) { '
            '$u = str_replace(";", "", $u); '
            'preg_match(\'/\\A[a-z]+\\z/\', $u); '
            'preg_match(\'/^[a-z]+$/D\', $u); '
            'preg_match(\'/^[a-z]+$/Dm\', $u); '
            'preg_match(\'/^a|b$/D\', $u); }'
        )
        pcs = _extract_multilang_constraints(php_code, language="php", var_name=None)
        assert pcs.var_name == "$u"
        assert [p.kind for p in pcs.predicates if p.kind.startswith("regex_")] == [
            "regex_fullmatch",
            "regex_fullmatch",
            "regex_search",
            "regex_search",
        ]
        assert [t.kind for t in pcs.transforms] == ["replace_all"]

    def test_multilang_numeric_ssa_and_mixed_mode(self) -> None:
        pure_int = "total = price * qty\ntotal = total + 5\nif (total >= 0 && total < 100) {}"
        ics = _extract_multilang_constraints(pure_int, language="javascript", var_name=None)
        assert ics.var_type == "int"
        assert "total" in ics.numeric_vars and "total__ssa1" in ics.numeric_vars
        assert [t.kind for t in ics.transforms] == ["int_expr_assign", "int_expr_assign"]
        assert [p.var for p in ics.predicates if p.kind == "int_cmp"] == [
            "total__ssa1",
            "total__ssa1",
        ]

        mixed = 'if (len(s) <= 10) {}\ncount = count + 1\nif (count > 0 && other > 2) {}'
        mcs = _extract_multilang_constraints(mixed, language="go", var_name=None)
        assert mcs.var_type == "mixed"
        # Unassigned variable `other` is ignored when string predicates already exist.
        assert [p.var for p in mcs.predicates if p.kind == "int_cmp"] == ["count__ssa1"]

        # Pure comparison without assignment registers numeric_vars directly.
        cmp_only = _extract_multilang_constraints("if (limit > 5) {}", language="go", var_name=None)
        assert cmp_only.var_type == "int" and cmp_only.numeric_vars == ["limit"]

        # Empty snippet preserves default var_name "x".
        empty = _extract_multilang_constraints("// nothing", language="go", var_name=None)
        assert empty.var_name == "x" and empty.var_type == "string"

        # End-to-end proof via multilang extractor catches unanchored JS regex bypass.
        proof = prove_code_path_constraints(
            "if (/^[a-z]+$/m.test(x)) { exec(x); }",
            "command_injection",
            language="javascript",
            force_fallback=True,
        )
        assert proof.status == "sat_bypass_proven"


class TestRegexEngine:
    def test_split_top_level_alt_spans_handles_classes_escapes_and_groups(self) -> None:
        assert _split_top_level_alt_spans(r"abc\|def", 0, 8) is None
        assert _split_top_level_alt_spans(r"[a|b](?:c|d)", 0, 12) is None
        assert _split_top_level_alt_spans(r"[]a|b][^]|c]", 0, 12) is None
        pat = r"^foo$|^bar$"
        assert _split_top_level_alt_spans(pat, 0, len(pat)) == [(0, 5), (6, 11)]

    def test_parser_flags_escapes_classes_quantifiers_and_error_bounds(self) -> None:
        parsed = _RegexParser(
            r"(?ims)^[\d\w\s\n\r\t\x41\]a-f]+(?:\D\W\S\.\x42){1,3}?|end\z",
            multiline=False,
            ignorecase=False,
            dotall=False,
            strict_dollar=False,
        ).parse()
        assert parsed.multiline and parsed.ignorecase and parsed.dotall and not parsed.strict_dollar
        assert parsed.node[0] == "alt"
        assert parsed.node[1][0][2] == ""
        assert parsed.node[1][1][2] == "z"

        # Escaped trailing '$' is literal, not an end anchor.
        esc_dollar = _RegexParser(
            r"^abc\$", multiline=False, ignorecase=False, dotall=False, strict_dollar=True
        ).parse()
        assert esc_dollar.end_anchor == ""

        # Empty branch in alternation, non-quantifier '{abc}', unbounded '{2,}', exact '{3}'.
        empty_alt = _RegexParser(
            r"a||b", multiline=False, ignorecase=False, dotall=False, strict_dollar=False
        ).parse()
        assert ("anchored", "", "", ("empty",)) in empty_alt.node[1]
        assert _eval_parsed_regex(empty_alt, "regex_fullmatch", "") is True
        lit_brace = _RegexParser(
            r"a{abc}", multiline=False, ignorecase=False, dotall=False, strict_dollar=False
        ).parse()
        assert _eval_parsed_regex(lit_brace, "regex_fullmatch", "a{abc}") is True
        q_parsed = _RegexParser(
            r"a{2,}b{3}c??", multiline=False, ignorecase=False, dotall=False, strict_dollar=False
        ).parse()
        assert _eval_parsed_regex(q_parsed, "regex_fullmatch", "aabbb") is True
        assert _eval_parsed_regex(q_parsed, "regex_fullmatch", "abbb") is False

        # All bounded parser rejection cases.
        invalid_patterns = [
            "a" * (_MAX_PATTERN_LEN + 1),
            "(" * (_MAX_RE_DEPTH + 2) + "a" + ")" * (_MAX_RE_DEPTH + 2),
            "a" * 300,
            "(?<=a)b",
            "(?x)a",
            "a^b",
            "a$b",
            "(unclosed",
            "extra)",
            "a\\1",
            "a\\b",
            "a\\",
            "a\\xZZ",
            "[unclosed",
            "[a\\",
            "[z-a]",
            "[a-\\d]",
            "[\\xGG]",
            "[]",
            "[^]",
            "a|)",
            f"a{{{_MAX_QUANTIFIER + 1}}}",
            "a{5,2}",
            f"a{{1,{_MAX_QUANTIFIER + 1}}}",
        ]
        for pat in invalid_patterns:
            with pytest.raises(_UnsupportedConstraint):
                _RegexParser(
                    pat, multiline=False, ignorecase=False, dotall=False, strict_dollar=False
                ).parse()

        # Non-top-level alternation, dot, character-class escapes, and unclosed inline flag prefix.
        grouped = _RegexParser(
            r"(a|b).*?\d\w\s\n\r\t",
            multiline=False,
            ignorecase=False,
            dotall=False,
            strict_dollar=False,
        ).parse()
        assert _eval_parsed_regex(grouped, "regex_fullmatch", "ax9Z \n\r\t") is True
        assert _eval_parsed_regex(grouped, "regex_fullmatch", "a\n9Z \n\r\t") is False
        assert _eval_parsed_regex(grouped, "regex_match", "bx0_\t\n\r\ttrailing") is True
        with pytest.raises(_UnsupportedConstraint):
            _RegexParser(
                "(?ia", multiline=False, ignorecase=False, dotall=False, strict_dollar=False
            ).parse()

        # Node budget exhaustion inside legal max length (256 chars -> 257+ AST nodes).
        with pytest.raises(_UnsupportedConstraint):
            _RegexParser(
                "a+" * 128, multiline=False, ignorecase=False, dotall=False, strict_dollar=False
            ).parse()

    def test_node_allows_char_strict_anchors_and_eval_modes(self) -> None:
        assert _node_allows_char(("empty",), "a", False) is False
        assert _node_allows_char(("lit", "a"), "A", True) is True
        assert _node_allows_char(("dot", False), "\n", False) is False
        assert _node_allows_char(("dot", True), "\n", False) is True
        assert _node_allows_char(("class", False, (("a", "z"),)), "Q", True) is True
        assert _node_allows_char(("class", True, (("0", "9"),)), "5", False) is False
        assert _node_allows_char(("seq", (("lit", "x"), ("lit", "y"))), "y", False) is True
        assert _node_allows_char(("alt", (("lit", "x"), ("lit", "y"))), "x", False) is True
        assert _node_allows_char(("rep", ("lit", "x"), 1, 2), "x", False) is True
        assert _node_allows_char(("anchored", "^", "$", ("lit", "z")), "z", False) is True
        assert _node_allows_char(("unknown_tag",), "!", False) is True

        # Strict anchoring differences across JS, Python, PHP /D, and mixed top-level alt.
        js_pred = ConstraintPredicate("p1", "regex_search", "x", r"^[a-z]+$")
        js_parsed = _parse_regex_predicate(js_pred, "javascript")
        assert _regex_is_strictly_anchored(js_parsed, "regex_search") is True
        assert _eval_parsed_regex(js_parsed, "regex_search", "abc\n") is False

        py_parsed = _parse_regex_predicate(js_pred, "python")
        assert _regex_is_strictly_anchored(py_parsed, "regex_search") is False
        assert _eval_parsed_regex(py_parsed, "regex_search", "abc\n") is True

        php_d = _parse_regex_predicate(
            ConstraintPredicate("p2", "regex_search", "x", r"^[a-z]+$", flags="D"), "php"
        )
        assert _regex_is_strictly_anchored(php_d, "regex_search") is True
        assert _eval_parsed_regex(php_d, "regex_search", "abc\n") is False

        alt_strict = _parse_regex_predicate(
            ConstraintPredicate("p3", "regex_search", "x", r"^foo$|\Abar\z"), "javascript"
        )
        assert _regex_is_strictly_anchored(alt_strict, "regex_search") is True
        alt_mixed = _parse_regex_predicate(
            ConstraintPredicate("p4", "regex_search", "x", r"^foo$|bar"), "javascript"
        )
        assert _regex_is_strictly_anchored(alt_mixed, "regex_search") is False
        assert _eval_parsed_regex(alt_mixed, "regex_search", "zzzbarzzz") is True

        # Multiline ^/$ and \A / \Z / \z anchor semantics.
        ml = _parse_regex_predicate(
            ConstraintPredicate("p5", "regex_search", "x", r"^ok$", flags="m"), "javascript"
        )
        assert _regex_is_strictly_anchored(ml, "regex_search") is False
        assert _eval_parsed_regex(ml, "regex_search", "bad\nok\nnext") is True
        assert _eval_parsed_regex(ml, "regex_match", "bad\nok") is True

        z_cap = _parse_regex_predicate(
            ConstraintPredicate("p6", "regex_search", "x", r"\Aok\Z"), "python"
        )
        assert _eval_parsed_regex(z_cap, "regex_search", "ok\n") is True
        assert _eval_parsed_regex(z_cap, "regex_search", "ok\n\n") is False

        z_low = _parse_regex_predicate(
            ConstraintPredicate("p7", "regex_search", "x", r"\Aok\z"), "python"
        )
        assert _eval_parsed_regex(z_low, "regex_search", "ok\n") is False
        assert _eval_parsed_regex(z_low, "regex_search", "ok") is True

        assert _regex_is_strictly_anchored(js_parsed, "regex_fullmatch") is True
        assert _regex_is_strictly_anchored(ml, "regex_fullmatch") is False
        assert _branch_is_strictly_anchored("^", "$", js_parsed, "regex_fullmatch") is True
        no_end = _parse_regex_predicate(
            ConstraintPredicate("p8", "regex_search", "x", r"^ok"), "python"
        )
        assert _regex_is_strictly_anchored(no_end, "regex_search") is False

    def test_nfa_avoids_redos_and_enforces_step_limit(self) -> None:
        evil = _RegexParser(
            r"^(a+)+b$", multiline=False, ignorecase=False, dotall=False, strict_dollar=True
        ).parse()
        start = time.monotonic()
        assert _eval_parsed_regex(evil, "regex_fullmatch", "a" * 30 + "c") is False
        assert (time.monotonic() - start) < 0.5

        # Direct NFA edge cases: empty-matching rep terminates via `nxt -= cur`, unknown tag, step limit.
        empty_rep = ("rep", ("empty",), 0, None)
        assert _matches_node_positions(empty_rep, "abc", 0, False, [0]) == {0}
        assert _matches_node_positions(("anchored", "^", "$", ("lit", "a")), "a", 0, False, [0]) == {1}
        assert _matches_node_positions(("unknown",), "a", 0, False, [0]) == set()
        assert _matches_node_positions(("seq", (("lit", "x"), ("lit", "y"))), "a", 0, False, [0]) == set()
        with pytest.raises(_UnsupportedConstraint, match="step limit"):
            _matches_node_positions(("lit", "a"), "a", 0, False, [4096])


# ===========================================================================
# 4. auth_and_logic semantic rules (via scan_semantic_rules facade)
# ===========================================================================


def _rule_ids(hits: list[dict[str, Any]]) -> set[str]:
    return {h["rule_id"] for h in hits}


class TestAuthAndLogicRules:
    def test_oauth_positive_and_negative_controls(self) -> None:
        vuln_py = '''
def oauth_callback(request):
    code = request.args["code"]
    token = fetch_token(code=code)
    url = "https://idp.example/auth?response_type=code&client_id=1"
    redirect_uri = request.args["redirect_uri"]
    if redirect_uri.startswith("https://app.example"):
        return redirect(redirect_uri)
    return redirect(redirect_uri)
'''
        hits = scan_semantic_rules("app/oauth.py", vuln_py, "python")
        ids = _rule_ids(hits)
        assert "sem-oauth-state-missing" in ids
        assert "sem-oauth-redirect-uri-unsafe" in ids

        safe_py = '''
ALLOWED_REDIRECT_URIS = {"https://app.example/cb"}

def helper_route(request):
    return redirect(other_target)

def oauth_callback(request):
    return "noop"

def oauth_callback_ok(request):
    state = request.args["state"]
    if not verify_state(request.session, state):
        raise ValueError("bad state")
    token = fetch_token(code=request.args["code"])
    url = "https://idp.example/auth?response_type=code&client_id=1"
    params = {"state": state}
    redirect_uri = request.args["redirect_uri"]
    if redirect_uri in ALLOWED_REDIRECT_URIS:
        return redirect(redirect_uri)
'''
        assert scan_semantic_rules("app/oauth_safe.py", safe_py, "python") == []

        safe_cb_with_state = '''
def oauth_callback(request):
    if not verify_state(request.session, request.args["state"]):
        return "bad"
    return fetch_token(code=request.args["code"])
'''
        assert scan_semantic_rules("app/oauth_state_ok.py", safe_cb_with_state, "python") == []

    def test_saml_signature_and_xxe_multilang(self) -> None:
        py_vuln = '''
import xml.etree.ElementTree as ET
import lxml.etree
from defusedxml import ElementTree as SafeET

def handle_saml(saml_response):
    cfg = {"wantAssertionsSigned": False, "strict": False}
    doc = ET.fromstring(saml_response)
    doc2 = lxml.etree.fromstring(saml_response)
    return defusedxml.ElementTree.fromstring(saml_response)

def validate_signature(xml): return True
'''
        hits = scan_semantic_rules("app/saml.py", py_vuln, "python")
        ids = _rule_ids(hits)
        assert "sem-saml-signature-disabled" in ids
        assert "sem-saml-xxe-parser" in ids
        # Safe defusedxml line is NOT flagged.
        assert all("defusedxml.ElementTree.fromstring" not in h["snippet"] for h in hits)

        py_safe = '''
import lxml.etree
def parse_saml(saml_response):
    parser = lxml.etree.XMLParser(resolve_entities=False, no_network=True)
    return parser
'''
        assert scan_semantic_rules("app/saml_safe.py", py_safe, "python") == []

        java_vuln = '''
public class SamlHandler {
    public void parse(String samlResponse) {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setExpandEntityReferences(false);
    }
}
'''
        java_safe = '''
public class SamlHandlerSafe {
    public void parse(String samlResponse) {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    }
}
'''
        assert "sem-saml-xxe-parser" in _rule_ids(
            scan_semantic_rules("Saml.java", java_vuln, "java")
        )
        assert scan_semantic_rules("SamlSafe.java", java_safe, "java") == []

        js_vuln = 'const samlOpts = { noent: true, dtdload: true };'
        php_vuln = '$doc = simplexml_load_string($samlResponse, "SimpleXMLElement", LIBXML_NOENT);'
        assert "sem-saml-xxe-parser" in _rule_ids(scan_semantic_rules("saml.js", js_vuln, "javascript"))
        assert "sem-saml-xxe-parser" in _rule_ids(scan_semantic_rules("saml.php", php_vuln, "php"))

    def test_multi_tenant_isolation_multilang_and_negative_controls(self) -> None:
        py_vuln = '''
def get_order_django(order_id, tenant_id):
    return Order.objects.get(id=order_id)



def get_order_django_safe(order_id, tenant_id):
    b = Tenant.objects.get(id=tenant_id)
    c = Order.objects.get(name="demo")
    d = Order.objects.get(id=order_id, tenant_id=tenant_id)
    return d



def get_order_sa(session, order_id, tenant_id):
    return session.query(Order).filter_by(id=order_id).first()



def get_order_sa_safe(session, order_id, tenant_id):
    f = session.query(Tenant).filter_by(id=tenant_id).first()
    g = session.query(Order).filter_by(name="demo").first()
    h = session.query(Order).filter_by(id=order_id).filter_by(tenant_id=tenant_id).first()
    return h



def get_order_sql(tenant_id):
    return "UPDATE orders SET status = 'x' WHERE id = ?"



def get_order_sql_safe(tenant_id):
    sql_self = "UPDATE tenants SET name = 'x' WHERE id = ?"
    sql_no_id = "UPDATE orders SET status = 'x' WHERE name = ?"
    sql_safe = "UPDATE orders SET status = 'x' WHERE id = ? AND tenant_id = ?"
    return sql_safe
'''
        py_hits = scan_semantic_rules("app/orders.py", py_vuln, "python")
        assert _rule_ids(py_hits) == {"sem-missing-tenant-scope"}
        assert {h["line"] for h in py_hits} == {3, 16, 29}

        js_vuln = '''
async function handler(req) {
    const tenantId = req.tenantId;
    const a = await Order.findById(req.params.id);
    const b = await Tenant.findById(tenantId);
    const c = await Order.update({ where: { id: req.params.id }, data: { ok: true } });
    const d = await Order.update({ where: { name: "x" }, data: { ok: true } });
    const e = await Order.update({ where: { id: req.params.id, tenantId }, data: { ok: true } });
    return a;
}
async function handlerSafe(req) {
    const tenantId = req.tenantId;
    const a = await Order.findById(req.params.id);
    if (a.tenantId !== tenantId) throw new Error("forbidden");
    return a;
}
'''
        js_hits = scan_semantic_rules("orders.ts", js_vuln, "typescript")
        assert [h["line"] for h in js_hits] == [4, 6]

        java_vuln = '''
public class OrderSvc {
    public void run(Long id, Long tenantId) {
        orderRepository.findById(id);
        tenantRepository.findById(tenantId);
    }




    public void runSafe(Long id, Long tenantId) {
        var order = orderRepository.findById(id);
        assert_tenant(order, tenantId);
    }
}
'''
        java_hits = scan_semantic_rules("OrderSvc.java", java_vuln, "java")
        assert [h["line"] for h in java_hits] == [4]

        go_vuln = '''
func getOrder(db *gorm.DB, id, tenantID string) {
    db.Where("id = ?", id).First(&o)
}


func getOrderSafe(db *gorm.DB, id, tenantID string) {
    db.Where("tenant_id = ?", tenantID).
        Where("id = ?", id).First(&o)
}
'''
        go_hits = scan_semantic_rules("orders.go", go_vuln, "go")
        assert [h["line"] for h in go_hits] == [3]

    def test_mass_assignment_spring_drf_and_js(self) -> None:
        java_vuln = '''
@Entity
public class Account { String role; }

@RestController
public class AccountController {
    public void copyBad(AccountDto dto, Account acc) {
        BeanUtils.copyProperties(dto, acc);
    }
    public void copySafe(AccountDto dto, Account acc) {
        BeanUtils.copyProperties(dto, acc, "role", "isAdmin");
    }
    public void bindBad(@RequestBody Account acc) {}
    public void bindSafe(@RequestBody AccountDto dto) {}
    public void bindRaw(@RequestBody String payload) {}
    public void modelBad(@ModelAttribute Account acc) {}
}
'''
        java_hits = scan_semantic_rules("AccountController.java", java_vuln, "java")
        assert _rule_ids(java_hits) == {"sem-mass-assignment-spring"}
        assert {h["line"] for h in java_hits} == {8, 13, 16}

        java_safe_binder = '''
public class SafeForm {
    @InitBinder void init(WebDataBinder b) { b.setAllowedFields("name"); }
    public void update(@ModelAttribute ProfileForm f) {}
}
'''
        assert scan_semantic_rules("SafeForm.java", java_safe_binder, "java") == []

        py_drf_vuln = '''
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = "__all__"
'''
        py_drf_safe = '''
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = "__all__"
        read_only_fields = ("role", "is_staff")
'''
        assert _rule_ids(scan_semantic_rules("ser.py", py_drf_vuln, "python")) == {
            "sem-mass-assignment-drf"
        }
        assert scan_semantic_rules("ser_safe.py", py_drf_safe, "python") == []

        js_vuln = '''
app.post("/u", async (req, res) => {
    await User.create(req.body);
    await User.create({ name: "static" });
    await User.create(pick(req.body, ["name"]));
    await Widget.create(req.body);
    Object.assign(target, req.body);
    Object.assign(target, _.pick(req.body, ["name"]));
    this.user.data = { ...base, ...req.body };
    const picked = pick({ ...base, ...req.body }, ["name"]);
    const safeObj = { ...other, ...req.body };
});
'''
        # Note: `target` triggers because no sensitive ctx is absent? Wait: `role` isn't in file,
        # so `User.create(req.body)` and `this.user.data = { ...base, ...req.body }` match!
        js_hits = scan_semantic_rules("users.js", js_vuln, "javascript")
        assert _rule_ids(js_hits) == {"sem-mass-assignment-js"}
        assert {h["line"] for h in js_hits} == {3, 9}
