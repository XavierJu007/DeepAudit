"""ShadowLens v33.0 Wave 2 regression tests for LLM, masking, MCP, and utils P1 fixes."""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import io
import json
import os
import threading
import time
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import litellm
import pytest
from pydantic import ValidationError

from app.core.encryption import SENSITIVE_OTHER_FIELDS, encrypt_config
from app.mcp import protocol as mcp_protocol
from app.mcp import tools as mcp_tools
from app.services.llm import model_discovery
from app.services.llm.adapters.baidu_adapter import BaiduAdapter
from app.services.llm.adapters.litellm_adapter import LiteLLMAdapter
from app.services.llm.base_adapter import BaseLLMAdapter
from app.services.llm.service import LLMService
from app.services.llm.types import (
    DEFAULT_BASE_URLS,
    LLMConfig,
    LLMError,
    LLMMessage,
    LLMProvider,
    LLMRequest,
    LLMResponse,
)
from app.services.masking import (
    ExtraMaskPattern,
    MaskingPolicy,
    MaskingScope,
    mask_messages,
    mask_text,
    preview_masking,
    resolve_effective_policy,
)
from app.services.masking import policy as policy_mod
from app.utils import git_transport, repo_utils
from app.utils.async_utils import prepare_in_thread
from app.utils.redaction import redact_secrets

FAKE_ANTHROPIC_KEY = "sk-ant-api03-TestAnthropicSecretKey1234567890"
FAKE_OPENAI_KEY = "sk-proj-TestOpenAISecretKey1234567890abcdef"
FAKE_GOOGLE_KEY = "AIzaSyDummyGoogleApiKey1234567890abcdef"


@pytest.fixture(autouse=True)
def _reset_masking_env(monkeypatch):
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "default")
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", False)
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", False)
    monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_CUSTOM_REGEX", False)


# ---------------------------------------------------------------------------
# w1-core-3 P1-1: reasoning_content, multimodal content, and tool_calls JSON
# ---------------------------------------------------------------------------


class TestMaskingReasoningAndToolCalls:
    def test_mask_messages_masks_reasoning_content_on_dict_and_dataclass(self):
        policy = MaskingPolicy()
        scope = MaskingScope()
        secret_pwd = "MyRealPassword!99"
        dict_msg = {
            "role": "assistant",
            "content": "clean",
            "reasoning_content": f"found {FAKE_ANTHROPIC_KEY} and password='{secret_pwd}'",
            "reasoning": f"openrouter {FAKE_OPENAI_KEY}",
        }
        dc_msg = LLMMessage(
            role="assistant",
            content="clean",
            reasoning_content=f"thinking about {FAKE_ANTHROPIC_KEY} password='{secret_pwd}'",
        )

        masked, count = mask_messages([dict_msg, dc_msg], policy, scope, forced_secrets=True)
        assert count >= 5
        assert FAKE_ANTHROPIC_KEY not in masked[0]["reasoning_content"]
        assert secret_pwd not in masked[0]["reasoning_content"]
        assert FAKE_OPENAI_KEY not in masked[0]["reasoning"]
        assert FAKE_ANTHROPIC_KEY not in masked[1].reasoning_content
        assert secret_pwd not in masked[1].reasoning_content
        assert scope.restore_text(masked[0]["reasoning_content"]) == dict_msg["reasoning_content"]
        assert scope.restore_text(masked[1].reasoning_content) == dc_msg.reasoning_content

    async def test_multi_turn_llm_service_remasks_restored_reasoning_content(self):
        service = LLMService(
            {
                "llmConfig": {
                    "llmProvider": "openai",
                    "llmApiKey": "provider-key",
                    "llmModel": "gpt-4o-mini",
                }
            }
        )
        seen_turn2_reasoning: list[str] = []

        class FakeAdapter:
            async def complete(self, request: LLMRequest) -> LLMResponse:
                if len(request.messages) == 1:
                    placeholder = request.messages[0].content.strip()
                    return LLMResponse(
                        content="ok",
                        reasoning_content=f"inspecting {placeholder}",
                    )
                seen_turn2_reasoning.append(request.messages[1].reasoning_content or "")
                return LLMResponse(content="done")

        service.adapter_factory = lambda _cfg: FakeAdapter()
        turn1 = await service.chat_completion([{"role": "user", "content": FAKE_ANTHROPIC_KEY}])
        assert FAKE_ANTHROPIC_KEY in (turn1["reasoning_content"] or "")

        await service.chat_completion(
            [
                {"role": "user", "content": FAKE_ANTHROPIC_KEY},
                {
                    "role": "assistant",
                    "content": turn1["content"],
                    "reasoning_content": turn1["reasoning_content"],
                },
                {"role": "user", "content": "continue"},
            ]
        )
        assert seen_turn2_reasoning
        assert FAKE_ANTHROPIC_KEY not in seen_turn2_reasoning[0]

    def test_mask_messages_masks_multimodal_content_blocks(self):
        policy = MaskingPolicy()
        scope = MaskingScope()
        msg = {
            "role": "user",
            "content": [
                {"type": "text", "text": f"key={FAKE_OPENAI_KEY}"},
                {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
            ],
        }
        masked, count = mask_messages([msg], policy, scope)
        assert count == 1
        assert FAKE_OPENAI_KEY not in masked[0]["content"][0]["text"]
        assert scope.restore_text(masked[0]["content"][0]["text"]) == f"key={FAKE_OPENAI_KEY}"

    def test_tool_calls_json_masks_key_context_secrets_and_roundtrips(self):
        policy = MaskingPolicy()
        scope = MaskingScope()
        raw_payload = {
            "password": "SuperSecretPassword123!",
            "api_key": "internal_key_99887766",
            "vendor_api_key": FAKE_ANTHROPIC_KEY,
            "session_id": "sess_abcdef0123456789",
            "headers": {"Cookie": "sid=cookie_secret_val"},
            "empty_password": "",
            "dummy_password": "None",
            "note": "ordinary benign text",
        }
        tool_calls = [
            {
                "id": "tc-1",
                "type": "function",
                "function": {
                    "name": "http_request",
                    "arguments": json.dumps(raw_payload),
                },
            }
        ]
        masked_msgs, count = mask_messages(
            [{"role": "assistant", "content": "", "tool_calls": tool_calls}],
            policy,
            scope,
            forced_secrets=True,
        )
        assert count == 5
        masked_args_str = masked_msgs[0]["tool_calls"][0]["function"]["arguments"]
        masked_args = json.loads(masked_args_str)
        assert masked_args["password"] != raw_payload["password"]
        assert masked_args["api_key"] != raw_payload["api_key"]
        assert masked_args["vendor_api_key"].startswith("{{ANTHROPIC_KEY_")
        assert masked_args["session_id"] != raw_payload["session_id"]
        assert masked_args["headers"]["Cookie"] != raw_payload["headers"]["Cookie"]
        assert masked_args["empty_password"] == ""
        assert masked_args["dummy_password"] == "None"
        assert masked_args["note"] == "ordinary benign text"

        restored = json.loads(scope.restore_json_string(masked_args_str))
        assert restored == raw_payload

        # Re-masking already-masked tool_calls must not double-wrap placeholders.
        remasked_msgs, count2 = mask_messages(masked_msgs, policy, scope, forced_secrets=True)
        assert count2 == 0
        assert (
            remasked_msgs[0]["tool_calls"][0]["function"]["arguments"] == masked_args_str
        )


# ---------------------------------------------------------------------------
# w1-core-3 P1-2: SHADOWLENS_MASKING_FORCE_PII enforcement
# ---------------------------------------------------------------------------


class TestForcePIIEnforcement:
    def test_force_pii_under_default_mode_overrides_user_disabled_and_local_bypass(
        self, monkeypatch
    ):
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "default")
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", True)
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS", True)

        policy, enforcement, forced_secrets = resolve_effective_policy(
            {"enabled": False, "personal": False, "skipTrustedLocal": True, "allow": ["*"]},
            base_url="http://localhost:11434/v1",
        )
        assert enforcement.force_pii is True
        assert policy.enabled is True
        assert policy.personal is True

        sample = "email: alice@example.com phone: 13800138000"
        scope = MaskingScope()
        masked, hits = mask_text(sample, policy, scope, forced_secrets=forced_secrets)
        assert "alice@example.com" not in masked
        assert "13800138000" not in masked
        assert {"EMAIL", "PHONE"} <= {h.kind for h in hits}
        assert scope.restore_text(masked) == sample

        # Known PII span across turns also cannot be bypassed by allow: ["*"].
        known_masked, known_hits = mask_text(
            "repeat alice@example.com", policy, scope, forced_secrets=forced_secrets
        )
        assert "alice@example.com" not in known_masked
        assert known_hits

    def test_force_mode_and_force_pii_block_allow_wildcard_in_preview_and_service(
        self, monkeypatch
    ):
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_MODE", "force")
        monkeypatch.setattr(policy_mod.settings, "SHADOWLENS_MASKING_FORCE_PII", True)

        sample = f"key={FAKE_OPENAI_KEY} email=alice@example.com phone=13800138000"
        res = preview_masking(sample, {"enabled": False, "allow": ["*"]})
        assert FAKE_OPENAI_KEY not in res.masked
        assert "alice@example.com" not in res.masked
        assert "13800138000" not in res.masked
        assert res.roundtrip_ok is True


# ---------------------------------------------------------------------------
# w1-core-3 P1-3: ReDoS in default masking rules & custom regex guard
# ---------------------------------------------------------------------------


class TestMaskingReDoSFixes:
    @pytest.mark.parametrize(
        "payload",
        [
            'password = "' + "\\" * 60 + "x\n",
            'api_key = "' + "\\" * 60 + "x\n",
            'session_id = "' + "\\" * 60 + "x\n",
            '"cookie": "' + "\\" * 60 + "x\n",
            '-H "cookie: ' + "\\" * 60 + "x\n",
            "https://example.com\n" + "a." * 20000,
        ],
    )
    def test_default_masking_rules_no_catastrophic_backtracking(self, payload):
        started = time.perf_counter()
        res = preview_masking(payload, None)
        elapsed = time.perf_counter() - started
        assert res.roundtrip_ok is True
        assert elapsed < 0.25, f"ReDoS regression: took {elapsed:.3f}s"

    def test_valid_quoted_escapes_and_long_url_schemes_still_mask(self):
        sample = (
            'password = "abc\\"def"\n'
            'DATABASE_URL="postgresql+asyncpg://admin:SuperPass123@db.internal:5432/app"\n'
            '-H "Cookie: sid=mysecretcookie123"\n'
        )
        res = preview_masking(sample, None)
        assert "SuperPass123" not in res.masked
        assert "mysecretcookie123" not in res.masked
        assert 'abc\\"def' not in res.masked
        assert res.roundtrip_ok is True

    @pytest.mark.parametrize(
        "bad_pattern",
        ["(a|a)+$", "(a|aa)+$", "((a|b))+$", r"\w+\w+\w+\w+\w+!", r".*.*foo", r"[a-z]+[a-z]+"],
    )
    def test_custom_regex_guard_rejects_redos_alternation_and_adjacent_quantifiers(
        self, bad_pattern
    ):
        with pytest.raises(ValidationError, match="nested quantifiers"):
            ExtraMaskPattern(kind="bad_redos", pattern=bad_pattern)

    @pytest.mark.parametrize("good_pattern", [r"EMP-\d{6}", r"(?:foo|bar)-\d{4}", r"[A-Z]+_[0-9]+"])
    def test_custom_regex_guard_keeps_safe_patterns(self, good_pattern):
        item = ExtraMaskPattern(kind="good_pat", pattern=good_pattern)
        assert item.pattern == good_pattern


# ---------------------------------------------------------------------------
# w1-core-3 P1-4: LiteLLM exception MRO & BaseLLMAdapter unconditional redaction
# ---------------------------------------------------------------------------


class _DummyAdapter(BaseLLMAdapter):
    async def complete(self, request: LLMRequest) -> LLMResponse:
        return LLMResponse(content="")


class TestLLMExceptionMROAndRedaction:
    async def test_bad_request_error_mro_caught_and_redacts_secret(self, monkeypatch):
        secret = "MY_CUSTOM_SECRET_VALUE_9999"
        cfg = LLMConfig(
            provider=LLMProvider.GEMINI,
            api_key=secret,
            model="gemini-2.5-flash",
            custom_headers={"X-Tenant-Secret": "HEADER_SECRET_777"},
        )
        adapter = LiteLLMAdapter(cfg)
        err = litellm.exceptions.BadRequestError(
            message=f"Bad request to https://generativelanguage.googleapis.com/v1beta?key={secret} hdr=HEADER_SECRET_777",
            model="gemini-2.5-flash",
            llm_provider="gemini",
        )
        monkeypatch.setattr(litellm, "acompletion", AsyncMock(side_effect=err))
        monkeypatch.setattr(adapter, "_request_client", lambda: None)

        with pytest.raises(LLMError) as exc_info:
            await adapter.complete(LLMRequest([LLMMessage("user", "hi")]))

        caught = exc_info.value
        assert caught.status_code == 400
        assert caught.api_response is not None
        assert secret not in str(caught)
        assert secret not in caught.api_response
        assert "HEADER_SECRET_777" not in str(caught)
        assert "HEADER_SECRET_777" not in caught.api_response

    async def test_internal_server_error_reasoning_loop_classified_without_retries(
        self, monkeypatch
    ):
        cfg = LLMConfig(provider=LLMProvider.OPENAI, api_key="sk-test-key", model="gpt-4o-mini")
        adapter = LiteLLMAdapter(cfg)
        calls = 0

        async def fail_once(**_kwargs):
            nonlocal calls
            calls += 1
            raise litellm.exceptions.InternalServerError(
                message="Gateway aborted due to repetitive reasoning loop",
                model="gpt-4o-mini",
                llm_provider="openai",
            )

        monkeypatch.setattr(litellm, "acompletion", fail_once)
        monkeypatch.setattr(adapter, "_request_client", lambda: None)

        with pytest.raises(LLMError) as exc_info:
            await adapter.complete(LLMRequest([LLMMessage("user", "hi")]))

        assert calls == 1
        assert getattr(exc_info.value, "error_type", None) == "reasoning_loop"

    @pytest.mark.parametrize("status_code", [None, 400, 404, 422, 500])
    def test_base_adapter_handle_error_redacts_secrets_for_all_statuses(self, status_code):
        secret = "OPAQUE_CUSTOM_KEY_884422"
        header_secret = "CUSTOM_HDR_SECRET_3311"
        adapter = _DummyAdapter(
            LLMConfig(
                provider=LLMProvider.OPENAI,
                api_key=secret,
                model="gpt-4o-mini",
                custom_headers={"X-Secret": header_secret},
            )
        )
        raw_err = RuntimeError(f"upstream error ?key={secret} x={header_secret}")
        if status_code is not None:
            raw_err.status_code = status_code  # type: ignore[attr-defined]

        with pytest.raises(LLMError) as exc_info:
            adapter.handle_error(
                raw_err,
                context="call failed",
                api_response=f"body leaked {secret} and {header_secret}",
            )

        assert secret not in str(exc_info.value)
        assert header_secret not in str(exc_info.value)
        assert secret not in (exc_info.value.api_response or "")
        assert header_secret not in (exc_info.value.api_response or "")

    def test_baidu_adapter_handle_error_redacts_access_token_and_split_secret(self):
        adapter = BaiduAdapter(
            LLMConfig(
                provider=LLMProvider.BAIDU,
                api_key="baidu_ak_111:baidu_sk_222",
                model="ernie-4.5",
            )
        )
        adapter._access_token = "baidu_oauth_access_tok_999"
        with pytest.raises(LLMError) as exc_info:
            adapter.handle_error(
                RuntimeError("failed with baidu_oauth_access_tok_999 and baidu_sk_222"),
                api_response="resp baidu_oauth_access_tok_999",
            )
        assert "baidu_oauth_access_tok_999" not in str(exc_info.value)
        assert "baidu_sk_222" not in str(exc_info.value)
        assert "baidu_oauth_access_tok_999" not in (exc_info.value.api_response or "")


# ---------------------------------------------------------------------------
# w1-core-3 P1-5: Bounded error read / gzip-bomb defense in model_discovery
# ---------------------------------------------------------------------------


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    def __init__(self, payload: bytes, chunk_size: int = 1024) -> None:
        self._payload = payload
        self._chunk_size = chunk_size
        self.bytes_yielded = 0

    async def __aiter__(self):
        for i in range(0, len(self._payload), self._chunk_size):
            chunk = self._payload[i : i + self._chunk_size]
            self.bytes_yielded += len(chunk)
            yield chunk

    async def aclose(self) -> None:
        return None


class TestModelDiscoveryBoundedReads:
    async def test_gzip_bomb_400_error_response_is_bounded(self, monkeypatch):
        bomb = gzip.compress(b"E" * (10 * 1024 * 1024))
        stream = _ChunkedAsyncStream(bomb, chunk_size=1024)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                400,
                headers={"content-encoding": "gzip"},
                stream=stream,
            )

        monkeypatch.setattr(
            model_discovery,
            "model_http_client",
            lambda _base, _timeout: httpx.AsyncClient(
                transport=httpx.MockTransport(handler), follow_redirects=False
            ),
        )
        cfg = LLMConfig(LLMProvider.OPENAI, "sk-test-key", "gpt-4o-mini")
        started = time.perf_counter()
        res = await model_discovery.fetch_provider_models(cfg)
        elapsed = time.perf_counter() - started

        assert res.success is False
        assert "HTTP 400" in res.message
        assert stream.bytes_yielded < len(bomb)
        assert elapsed < 0.5

    async def test_gzip_200_valid_json_succeeds_and_oversized_200_gzip_bomb_rejected(
        self, monkeypatch
    ):
        valid_gz = gzip.compress(json.dumps({"data": [{"id": "gpt-4o-mini"}]}).encode())
        bomb_gz = gzip.compress(b'{"data": ["' + b"x" * (4 * 1024 * 1024) + b'"]}')
        mode = {"bomb": False}

        def handler(_request: httpx.Request) -> httpx.Response:
            payload = bomb_gz if mode["bomb"] else valid_gz
            return httpx.Response(
                200,
                headers={"content-encoding": "gzip"},
                stream=_ChunkedAsyncStream(payload, chunk_size=1024),
            )

        monkeypatch.setattr(
            model_discovery,
            "model_http_client",
            lambda _base, _timeout: httpx.AsyncClient(
                transport=httpx.MockTransport(handler), follow_redirects=False
            ),
        )
        cfg = LLMConfig(LLMProvider.OPENAI, "sk-test-key", "gpt-4o-mini")
        ok = await model_discovery.fetch_provider_models(cfg)
        assert ok.success is True
        assert ok.models == ["gpt-4o-mini"]

        mode["bomb"] = True
        too_big = await model_discovery.fetch_provider_models(cfg)
        assert too_big.success is False
        assert "2 MB" in too_big.message


# ---------------------------------------------------------------------------
# w1-core-3 P1-6: Non-OpenAI streaming httpx.Response cleanup on timeout/cancel
# ---------------------------------------------------------------------------


class _HangingSSEStream(httpx.AsyncByteStream):
    def __init__(self, first_frames: list[bytes]) -> None:
        self._first_frames = first_frames
        self.closed = False

    async def __aiter__(self):
        for frame in self._first_frames:
            yield frame
        await asyncio.Event().wait()

    async def aclose(self) -> None:
        self.closed = True


class TestNonOpenAIStreamResponseCleanup:
    @pytest.mark.parametrize("mode", ["timeout", "cancel"])
    @pytest.mark.parametrize(
        ("provider", "model", "first_frames"),
        [
            (
                LLMProvider.CLAUDE,
                "claude-sonnet-4-5",
                [
                    b'event: message_start\ndata: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","model":"claude-sonnet-4-5","content":[],"usage":{"input_tokens":1,"output_tokens":0}}}\n\n',
                    b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}\n\n',
                ],
            ),
            (
                LLMProvider.GEMINI,
                "gemini-2.5-flash",
                [
                    b'data: {"candidates":[{"content":{"parts":[{"text":"hi"}],"role":"model"}}]}\n\n',
                ],
            ),
        ],
    )
    async def test_non_openai_stream_closes_httpx_response_on_timeout_and_cancel(
        self, monkeypatch, mode, provider, model, first_frames
    ):
        streams: list[_HangingSSEStream] = []
        responses: list[httpx.Response] = []

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            st = _HangingSSEStream(first_frames)
            streams.append(st)
            resp = httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                request=request,
                stream=st,
            )
            responses.append(resp)
            return resp

        from litellm.llms.custom_httpx.aiohttp_transport import LiteLLMAiohttpTransport

        monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle_async_request)
        monkeypatch.setattr(
            LiteLLMAiohttpTransport, "handle_async_request", handle_async_request
        )

        cfg = LLMConfig(
            provider=provider,
            api_key="sk-test-key",
            model=model,
            llm_first_token_timeout=2.0,
            llm_stream_timeout=0.05 if mode == "timeout" else 5.0,
        )
        adapter = LiteLLMAdapter(cfg)
        req = LLMRequest([LLMMessage("user", "hello")])
        try:
            if mode == "timeout":
                events = [ev async for ev in adapter.stream_complete(req)]
                assert events[-1]["type"] == "error"
                assert events[-1]["error_type"] == "timeout"
            else:
                gen = adapter.stream_complete(req)
                first_ev = await anext(gen)
                assert first_ev["type"] == "token"

                async def consume_rest():
                    async for _ in gen:
                        pass

                task = asyncio.create_task(consume_rest())
                await asyncio.sleep(0.02)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                await gen.aclose()
        finally:
            await adapter.close()

        assert streams and responses
        assert all(st.closed for st in streams)
        assert all(resp.is_closed for resp in responses)


# ---------------------------------------------------------------------------
# w1-core-3 P1-7: Ollama and /v1-suffixed Claude URL assembly
# ---------------------------------------------------------------------------


class TestOllamaAndClaudeURLs:
    async def test_default_ollama_and_claude_v1_do_not_hit_404_urls(self, monkeypatch):
        seen_urls: list[str] = []

        async def fake_send(self, request: httpx.Request, *args, **kwargs) -> httpx.Response:
            seen_urls.append(str(request.url))
            if "anthropic" in str(request.url) or request.url.path.endswith("/messages"):
                return httpx.Response(
                    200,
                    request=request,
                    json={
                        "id": "msg_1",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-sonnet-4-5",
                        "content": [{"type": "text", "text": "ok"}],
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 1, "output_tokens": 1},
                    },
                )
            return httpx.Response(
                200,
                request=request,
                json={
                    "id": "chatcmpl-1",
                    "object": "chat.completion",
                    "created": 1,
                    "model": "llama3",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "ok"},
                            "finish_reason": "stop",
                        }
                    ],
                },
            )

        monkeypatch.setattr(httpx.AsyncClient, "send", fake_send)

        # 1. Default Ollama via LLMService (base_url = http://localhost:11434/v1)
        ollama_cfg = LLMService(
            {"llmConfig": {"llmProvider": "ollama", "llmModel": "llama3"}}
        ).config
        ollama_adapter = LiteLLMAdapter(ollama_cfg)
        assert await ollama_adapter.validate_config() is True
        res = await ollama_adapter._send_request(LLMRequest([LLMMessage("user", "hi")]))
        assert res.content == "ok"
        assert seen_urls[-1] == "http://localhost:11434/v1/chat/completions"
        await ollama_adapter.close()

        # 2. Claude with DEFAULT_BASE_URLS[CLAUDE] (https://api.anthropic.com/v1)
        claude_cfg = LLMService(
            {
                "llmConfig": {
                    "llmProvider": "claude",
                    "llmApiKey": "sk-ant-test",
                    "llmModel": "claude-sonnet-4-5",
                    "llmBaseUrl": DEFAULT_BASE_URLS[LLMProvider.CLAUDE],
                }
            }
        ).config
        claude_adapter = LiteLLMAdapter(claude_cfg)
        assert await claude_adapter.validate_config() is True
        res_c = await claude_adapter._send_request(LLMRequest([LLMMessage("user", "hi")]))
        assert res_c.content == "ok"
        assert seen_urls[-1] == "https://api.anthropic.com/v1/messages"
        await claude_adapter.close()

        # 3. Custom Claude relay with /v1 suffix
        claude_relay = LiteLLMAdapter(
            LLMConfig(
                provider=LLMProvider.CLAUDE,
                api_key="sk-ant-test",
                model="claude-sonnet-4-5",
                base_url="https://relay.example.com/anthropic/v1",
            )
        )
        res_r = await claude_relay._send_request(LLMRequest([LLMMessage("user", "hi")]))
        assert res_r.content == "ok"
        assert seen_urls[-1] == "https://relay.example.com/anthropic/v1/messages"
        await claude_relay.close()


# ---------------------------------------------------------------------------
# w1-core-4 P1-1: parse_repository_url() API path traversal
# ---------------------------------------------------------------------------


class TestParseRepositoryUrlTraversal:
    @pytest.mark.parametrize(
        ("repo_type", "url"),
        [
            ("github", "https://github.com/../../user"),
            ("github", "https://github.com/../user"),
            ("github", "https://github.com/a/..%2f..%2fuser"),
            ("github", "https://github.com/a/%252e%252e"),
            ("github", "https://github.com/org/repo/tree/main"),
            ("github", "https://github.com/org/repo?tab=readme"),
            ("github", "https://github.com/org/repo#section"),
            ("github", "https://github.com/org/repo;param=1"),
            ("github", "https://github.com/org//repo"),
            ("gitea", "https://gitea.example.com/../../admin"),
            ("gitea", "https://gitea.example.com/a/..%2f..%2fadmin%2fusers"),
            ("gitea", "https://gitea.example.com/org/repo/extra"),
            ("gitlab", "https://gitlab.example.com/../../admin"),
            ("gitlab", "https://gitlab.example.com/group/..%2fadmin"),
            ("gitlab", "https://gitlab.example.com/group/%252e%252e/repo"),
            ("gitlab", "https://gitlab.example.com/group/repo?x=1"),
        ],
    )
    def test_rejects_traversal_and_malformed_repo_urls(self, monkeypatch, repo_type, url):
        monkeypatch.setattr(repo_utils.settings, "GITEA_ORIGIN", "https://gitea.example.com")
        monkeypatch.setattr(repo_utils.settings, "GITLAB_ORIGIN", "https://gitlab.example.com")
        with pytest.raises(ValueError):
            repo_utils.parse_repository_url(url, repo_type)

    def test_accepts_valid_github_gitea_and_gitlab_subgroup_urls(self, monkeypatch):
        monkeypatch.setattr(repo_utils.settings, "GITEA_ORIGIN", "https://gitea.example.com")
        monkeypatch.setattr(repo_utils.settings, "GITLAB_ORIGIN", "https://gitlab.example.com")

        gh = repo_utils.parse_repository_url("https://github.com/acme-org/my_repo.git", "github")
        assert (gh["owner"], gh["repo"]) == ("acme-org", "my_repo")

        gt = repo_utils.parse_repository_url("https://gitea.example.com/org/app", "gitea")
        assert (gt["owner"], gt["repo"]) == ("org", "app")

        gl = repo_utils.parse_repository_url(
            "https://gitlab.example.com/group/sub-group/service.git", "gitlab"
        )
        assert (gl["owner"], gl["repo"], gl["project_path"]) == (
            "group/sub-group",
            "service",
            "group/sub-group/service",
        )

    def test_validate_git_url_rejects_dot_traversal(self, public_git_dns):
        assert not git_transport.validate_git_url("https://github.com/../../user", "github")
        assert not git_transport.validate_git_url(
            "https://github.com/a/..%2f..%2fuser", "github"
        )


# ---------------------------------------------------------------------------
# w1-core-4 P1-2: redact_secrets AIza & sanitize_mcp_payload content_base64
# ---------------------------------------------------------------------------


class TestRedactionAIzaAndBase64Preservation:
    def test_aiza_is_case_sensitive_and_does_not_corrupt_base64_or_identifiers(self):
        assert redact_secrets(f"key={FAKE_GOOGLE_KEY}") == "key=[REDACTED]"
        assert redact_secrets("aiza_helper = 1") == "aiza_helper = 1"

        b64 = "JVBERi0xLjQK+aiza" + "AAAA" * 100
        assert redact_secrets(b64) == b64

    def test_sanitize_mcp_payload_preserves_opaque_base64_and_redacts_other_fields(self):
        # Construct Base64 containing "+aiza", "+sk-", and "/root" patterns.
        raw_bytes = b"%PDF-1.4\n" + os.urandom(64 * 1024)
        b64 = base64.b64encode(raw_bytes).decode("ascii")
        crafted_b64 = "JVBERi0xLjQK+aizaAAAA+sk-proj-fake+AIzaSyFakeKey12345678901234567890"
        payload = {
            "content_base64": crafted_b64,
            "base64_preview": b64,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "leaked_token": FAKE_OPENAI_KEY,
            "host_file": "/Users/alice/secret/app.py",
        }
        sanitized = mcp_protocol.sanitize_mcp_payload(payload)
        assert sanitized["content_base64"] == crafted_b64
        assert sanitized["base64_preview"] == b64
        decoded = base64.b64decode(sanitized["base64_preview"], validate=True)
        assert hashlib.sha256(decoded).hexdigest() == payload["sha256"]
        assert FAKE_OPENAI_KEY not in sanitized["leaked_token"]
        assert "/Users/alice" not in sanitized["host_file"]

    def test_build_tool_response_already_sanitized_skips_second_pass(self, monkeypatch):
        calls = 0
        orig = mcp_protocol.sanitize_mcp_payload

        def counted(val):
            nonlocal calls
            calls += 1
            return orig(val)

        monkeypatch.setattr(mcp_protocol, "sanitize_mcp_payload", counted)
        res = mcp_protocol.build_tool_response({"ok": True}, already_sanitized=True)
        assert res["structuredContent"]["ok"] is True
        assert calls == 0


# ---------------------------------------------------------------------------
# w1-core-4 P1-3: _strip_host_paths boundary check (HOME=/root)
# ---------------------------------------------------------------------------


class TestStripHostPathsBoundary:
    def test_home_root_preserves_repo_paths_routes_urls_xml_and_diffs(self, monkeypatch):
        monkeypatch.setattr(Path, "home", lambda: Path("/root"))

        preserved_samples = [
            "src/root/index.ts",
            "app/routes/root_handler.py",
            "/api/v1/root",
            "<root><a>1</a></root>",
            "https://example.com/root/admin",
            "--- a/src/root/index.ts\n+++ b/src/root/index.ts",
        ]
        for sample in preserved_samples:
            assert mcp_protocol.sanitize_mcp_text(sample) == sample

        assert mcp_protocol.sanitize_mcp_text("err /root/.ssh/id_rsa") == "err [HOST_PATH]"
        assert mcp_protocol.sanitize_mcp_text("err /root/.cache/pip") == "err [HOST_PATH]"
        assert mcp_protocol.sanitize_mcp_text("err /root/workspace/app.py") == "err [HOST_PATH]"
        assert mcp_protocol.sanitize_mcp_text("err /root/tmp/work") == "err [HOST_PATH]"

    def test_custom_multi_segment_home_is_stripped_with_boundary(self, monkeypatch):
        monkeypatch.setattr(Path, "home", lambda: Path("/var/lib/shadowlens"))
        assert (
            mcp_protocol.sanitize_mcp_text("failed at /var/lib/shadowlens/data/x.db")
            == "failed at [HOST_PATH]"
        )
        assert (
            mcp_protocol.sanitize_mcp_text("repo/var/lib/shadowlens/file.py")
            == "repo/var/lib/shadowlens/file.py"
        )


# ---------------------------------------------------------------------------
# w1-core-4 P1-4: _open_zip_workspace, _exec_get_route_matrix, prepare_in_thread
# ---------------------------------------------------------------------------


class TestAsyncThreadJoiningAndZipCleanup:
    async def test_prepare_in_thread_joins_worker_under_repeated_cancellation(self):
        started = threading.Event()
        finished = threading.Event()

        def slow_work(*, cancel_check):
            started.set()
            while not cancel_check():
                time.sleep(0.005)
            time.sleep(0.06)
            finished.set()
            return "done"

        task = asyncio.create_task(prepare_in_thread(slow_work))
        await asyncio.to_thread(started.wait, 2.0)
        task.cancel()
        await asyncio.sleep(0.02)
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task
        assert finished.is_set()

    async def test_open_zip_workspace_cancel_joins_thread_and_cleans_tempdir(
        self, monkeypatch, tmp_path
    ):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for idx in range(5):
                zf.writestr(f"repo/file_{idx}.py", "x = 1\n" * 20)
        zip_bytes = buf.getvalue()

        created_dirs: list[Path] = []
        orig_mkdtemp = mcp_tools.tempfile.mkdtemp

        def tracking_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, dir=str(tmp_path), **kwargs)
            created_dirs.append(Path(d))
            return d

        monkeypatch.setattr(mcp_tools.tempfile, "mkdtemp", tracking_mkdtemp)

        extract_started = threading.Event()
        extract_errors: list[BaseException] = []
        archive_closed_before_done = False

        class TrackedBytesIO(io.BytesIO):
            def close(self):
                nonlocal archive_closed_before_done
                if extract_started.is_set() and not worker_done.is_set():
                    archive_closed_before_done = True
                super().close()

        worker_done = threading.Event()

        @asynccontextmanager
        async def fake_open_zip(_pid, _owner):
            f = TrackedBytesIO(zip_bytes)
            try:
                yield f
            finally:
                f.close()

        orig_extract = mcp_tools.extract_zip

        def slow_extract(zf, dest_dir, *, cancel_check=None):
            extract_started.set()
            try:
                for _ in range(40):
                    if cancel_check and cancel_check():
                        raise asyncio.CancelledError("cancelled")
                    time.sleep(0.01)
                orig_extract(zf, dest_dir, cancel_check=cancel_check)
            except BaseException as exc:
                if not isinstance(exc, asyncio.CancelledError):
                    extract_errors.append(exc)
                raise
            finally:
                worker_done.set()

        monkeypatch.setattr(mcp_tools, "open_project_zip", fake_open_zip)
        monkeypatch.setattr(mcp_tools, "extract_zip", slow_extract)

        project = SimpleNamespace(id="proj-1", owner_id="u1", source_type="zip")

        async def use_ws():
            async with mcp_tools._open_zip_workspace(project) as opened:
                return opened

        task = asyncio.create_task(use_ws())
        await asyncio.to_thread(extract_started.wait, 2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert worker_done.is_set()
        assert not archive_closed_before_done
        assert not extract_errors
        assert created_dirs and all(not d.exists() for d in created_dirs)

    async def test_exec_get_route_matrix_repo_cancel_joins_worker_before_cleanup(
        self, monkeypatch, tmp_path
    ):
        ws_dir = tmp_path / "ws"
        ws_dir.mkdir()
        started = threading.Event()
        worker_done = threading.Event()
        cleaned_before_done = False

        def slow_extract(_path):
            started.set()
            time.sleep(0.08)
            worker_done.set()
            return {"frameworks": [], "routes": [], "summary": {"total_routes": 0}}

        def fake_cleanup(_temp_id):
            nonlocal cleaned_before_done
            if not worker_done.is_set():
                cleaned_before_done = True

        from app.services.audit_engine import route_matrix as rm_svc
        from app.services.audit_engine import workspace_loader

        monkeypatch.setattr(rm_svc, "extract_route_matrix", slow_extract)
        monkeypatch.setattr(workspace_loader, "cleanup_workspace", fake_cleanup)
        monkeypatch.setattr(
            workspace_loader,
            "load_project_workspace",
            AsyncMock(return_value=str(ws_dir)),
        )
        monkeypatch.setattr(mcp_tools, "validate_git_url", lambda *_a, **_kw: True)

        project = SimpleNamespace(
            id="proj-repo",
            owner_id="u1",
            source_type="repository",
            repository_type="github",
            repository_url="https://github.com/org/repo",
            default_branch="main",
        )
        monkeypatch.setattr(mcp_tools, "_require_permission", AsyncMock(return_value=project))

        db = AsyncMock()
        db.scalar.return_value = None
        user = SimpleNamespace(id="u1", role="member", is_superuser=False, is_active=True)

        task = asyncio.create_task(
            mcp_tools._exec_get_route_matrix({"project_id": "proj-repo"}, db, user)
        )
        await asyncio.to_thread(started.wait, 2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert worker_done.is_set()
        assert not cleaned_before_done


# ---------------------------------------------------------------------------
# w1-core-4 P1-5: PAT exposure in list_projects & error scrubbing in route_matrix
# ---------------------------------------------------------------------------


class TestMCPPatStrippingAndRouteMatrixErrorScrubbing:
    async def test_list_projects_strips_single_part_pat_and_basic_userinfo(self):
        pat = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
        p1 = SimpleNamespace(
            id="p1",
            name="Gitea PAT Repo",
            description="",
            source_type="repository",
            repository_type="gitea",
            repository_url=f"https://{pat}@gitea.example.com/org/repo.git",
            default_branch="main",
            owner_id="owner-1",
            created_at=None,
            updated_at=None,
        )
        p2 = SimpleNamespace(
            id="p2",
            name="SSH Repo",
            description="",
            source_type="repository",
            repository_type="github",
            repository_url="git@github.com:org/repo.git",
            default_branch="main",
            owner_id="owner-1",
            created_at=None,
            updated_at=None,
        )

        db = AsyncMock()
        db.scalar.return_value = 2
        res_projects = MagicMock()
        res_projects.scalars.return_value.all.return_value = [p1, p2]
        res_roles = [("p1", "viewer"), ("p2", "viewer")]
        db.execute.side_effect = [res_projects, res_roles]

        viewer = SimpleNamespace(id="viewer-1", role="member", is_superuser=False, is_active=True)
        out = await mcp_tools._exec_list_projects({}, db, viewer)
        sanitized = mcp_protocol.sanitize_mcp_payload(out)

        urls = {p["id"]: p["repository_url"] for p in sanitized["projects"]}
        assert urls["p1"] == "https://gitea.example.com/org/repo.git"
        assert pat not in json.dumps(sanitized)
        assert urls["p2"] == "git@github.com:org/repo.git"

    async def test_get_route_matrix_scrubs_tokens_pat_and_tmp_workspace_on_error(
        self, monkeypatch
    ):
        from app.services.audit_engine import workspace_loader

        gitea_tok = "gitea_super_secret_token_998877"
        inline_pat = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
        encrypted = encrypt_config({"giteaToken": gitea_tok}, SENSITIVE_OTHER_FIELDS)

        project = SimpleNamespace(
            id="proj-gitea",
            owner_id="u1",
            source_type="repository",
            repository_type="gitea",
            repository_url=f"https://{inline_pat}@gitea.example.com/org/repo.git",
            default_branch="main",
        )
        monkeypatch.setattr(mcp_tools, "_require_permission", AsyncMock(return_value=project))
        monkeypatch.setattr(mcp_tools, "validate_git_url", lambda *_a, **_kw: True)
        monkeypatch.setattr(workspace_loader, "cleanup_workspace", lambda _tid: None)

        async def boom(_proj, temp_id, **_kwargs):
            raise RuntimeError(
                f"clone failed in /tmp/deepaudit_workspaces/{temp_id} with {gitea_tok} and {inline_pat}"
            )

        monkeypatch.setattr(workspace_loader, "load_project_workspace", boom)

        db = AsyncMock()
        db.scalar.return_value = SimpleNamespace(other_config=json.dumps(encrypted))
        user = SimpleNamespace(id="u1", role="member", is_superuser=False, is_active=True)

        with pytest.raises(mcp_protocol.MCPError) as exc_info:
            await mcp_tools._exec_get_route_matrix({"project_id": "proj-gitea"}, db, user)

        msg = exc_info.value.message
        assert gitea_tok not in msg
        assert inline_pat not in msg
        assert "/tmp/" not in msg
        assert "mcp-rm-" not in msg
