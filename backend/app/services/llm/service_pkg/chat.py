"""Chat completion and streaming mixin for ``LLMService``."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import aclosing
from dataclasses import asdict
from typing import Any

from app.services.llm.factory import NATIVE_ONLY_PROVIDERS
from app.services.llm.types import LLMError, LLMMessage, LLMRequest, LLMUsage
from app.services.masking import StreamRestorer
from app.utils.redaction import redact_secrets

from .contracts import _LLMServiceHostMixin
from .helpers import _ls_attr


class LLMChatMixin(_LLMServiceHostMixin):
    """Handles native chat completions, raw completions, and masked streaming."""

    def _chat_request(
        self,
        messages: list[dict[str, Any]],
        temperature: float | None,
        max_tokens: int | None,
        tools: list[dict[str, Any]] | None,
        tool_choice: Any | None,
        parallel_tool_calls: bool | None,
        reasoning_effort: str | None,
        extra_body: dict[str, Any] | None,
    ) -> LLMRequest:
        native_only = _ls_attr("NATIVE_ONLY_PROVIDERS", NATIVE_ONLY_PROVIDERS)
        if self.config.provider in native_only and (
            tools or any(m.get("tool_calls") or m["role"] == "tool" for m in messages)
        ):
            raise LLMError(
                "Native tool calling is unavailable for this adapter", self.config.provider
            )
        return LLMRequest(
            messages=[LLMMessage.from_dict(m) for m in messages],
            temperature=temperature if temperature is not None else self.config.temperature,
            max_tokens=self.config.output_token_limit(max_tokens, reasoning_effort),
            tools=tools,
            tool_choice=tool_choice,
            parallel_tool_calls=parallel_tool_calls,
            reasoning_effort=reasoning_effort or self.config.reasoning_effort,
            extra_body=extra_body,
        )

    async def chat_completion(
        self,
        messages: list[dict[str, Any]],
        temperature: float | None = None,
        max_tokens: int | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any | None = None,
        parallel_tool_calls: bool | None = None,
        reasoning_effort: str | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Complete one native chat turn, including any requested function calls."""
        request = self._chat_request(
            messages,
            temperature,
            max_tokens,
            tools,
            tool_choice,
            parallel_tool_calls,
            reasoning_effort,
            extra_body,
        )
        request, masking_active = self._mask_request(request)
        response = self._restore_response(
            await self.adapter_factory(self.config).complete(request), masking_active
        )
        result: dict[str, Any] = {
            "content": response.content,
            "finish_reason": response.finish_reason,
            "usage": asdict(response.usage or LLMUsage(0, 0, 0)),
        }
        if response.tool_calls:
            result["tool_calls"] = response.tool_calls
        if response.reasoning_content is not None:
            result["reasoning_content"] = response.reasoning_content
        return result

    async def chat_completion_raw(
        self,
        messages: list[dict[str, str]],
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """
        🔥 Agent 使用的原始聊天完成接口（兼容旧接口）

        Args:
            messages: 消息列表，格式为 [{"role": "user", "content": "..."}]
            temperature: 温度参数（None 时使用用户配置）
            max_tokens: 最大token数（None 时使用用户配置）

        Returns:
            包含 content 和 usage 的字典
        """
        actual_temperature = temperature if temperature is not None else self.config.temperature
        actual_max_tokens = self.config.output_token_limit(max_tokens)

        llm_messages = [LLMMessage(role=msg["role"], content=msg["content"]) for msg in messages]

        request = LLMRequest(
            messages=llm_messages,
            temperature=actual_temperature,
            max_tokens=actual_max_tokens,
        )

        adapter = self.adapter_factory(self.config)
        request, masking_active = self._mask_request(request)
        response = self._restore_response(await adapter.complete(request), masking_active)

        return {
            "content": response.content,
            "usage": {
                "prompt_tokens": response.usage.prompt_tokens if response.usage else 0,
                "completion_tokens": response.usage.completion_tokens if response.usage else 0,
                "total_tokens": response.usage.total_tokens if response.usage else 0,
            },
        }

    async def chat_completion_stream(
        self,
        messages: list[dict[str, Any]],
        temperature: float | None = None,
        max_tokens: int | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any | None = None,
        parallel_tool_calls: bool | None = None,
        reasoning_effort: str | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        request = self._chat_request(
            messages,
            temperature,
            max_tokens,
            tools,
            tool_choice,
            parallel_tool_calls,
            reasoning_effort,
            extra_body,
        )
        adapter = self.adapter_factory(self.config)
        request, masking_active = self._mask_request(request)
        native_only = _ls_attr("NATIVE_ONLY_PROVIDERS", NATIVE_ONLY_PROVIDERS)
        if self.config.provider in native_only:
            response = self._restore_response(await adapter.complete(request), masking_active)
            content = response.content or ""
            for i in range(0, len(content), 20):
                yield {
                    "type": "token",
                    "content": content[i : i + 20],
                    "accumulated": content[: i + 20],
                }
            yield {
                "type": "done",
                "content": content,
                "finish_reason": response.finish_reason or "stop",
                "usage": asdict(response.usage) if response.usage else None,
                "reasoning_content": response.reasoning_content,
                "tool_calls": response.tool_calls or [],
            }
        else:
            active_restore = masking_active and self._masking_scope.count > 0
            secrets = (self.config.api_key, *self.config.custom_headers.values())
            restorer_cls = _ls_attr("StreamRestorer", StreamRestorer)
            redact_fn = _ls_attr("redact_secrets", redact_secrets)
            content_restorer = restorer_cls(self._masking_scope)
            reasoning_restorer = restorer_cls(self._masking_scope)
            accumulated_content = ""
            accumulated_reasoning = ""
            async with aclosing(adapter.stream_complete(request)) as stream:
                async for chunk in stream:
                    chunk_type = chunk.get("type")
                    if chunk_type == "error":
                        redacted = dict(chunk)
                        for key in ("error", "user_message", "api_response"):
                            if isinstance(redacted.get(key), str):
                                redacted[key] = redact_fn(redacted[key], *secrets)
                        if active_restore and "accumulated" in redacted:
                            redacted["accumulated"] = accumulated_content
                        yield redacted
                        continue
                    if not active_restore:
                        yield chunk
                        continue
                    if chunk_type == "token":
                        emitted = content_restorer.feed(chunk.get("content") or "")
                        if emitted:
                            accumulated_content += emitted
                            yield {
                                **chunk,
                                "content": emitted,
                                "accumulated": accumulated_content,
                            }
                    elif chunk_type == "reasoning":
                        emitted = reasoning_restorer.feed(chunk.get("content") or "")
                        if emitted:
                            accumulated_reasoning += emitted
                            yield {
                                **chunk,
                                "content": emitted,
                                "accumulated": accumulated_reasoning,
                            }
                    elif chunk_type == "tool_call_delta":
                        yield chunk
                    elif chunk_type == "done":
                        reasoning_tail = reasoning_restorer.flush()
                        if reasoning_tail:
                            accumulated_reasoning += reasoning_tail
                            yield {
                                "type": "reasoning",
                                "content": reasoning_tail,
                                "accumulated": accumulated_reasoning,
                            }
                        content_tail = content_restorer.flush()
                        if content_tail:
                            accumulated_content += content_tail
                            yield {
                                "type": "token",
                                "content": content_tail,
                                "accumulated": accumulated_content,
                            }
                        raw_content = chunk.get("content")
                        raw_reasoning = chunk.get("reasoning_content")
                        yield {
                            **chunk,
                            "content": (
                                self._masking_scope.restore_text(raw_content)
                                if raw_content
                                else accumulated_content
                            ),
                            "reasoning_content": (
                                self._masking_scope.restore_text(raw_reasoning)
                                if raw_reasoning
                                else (accumulated_reasoning if raw_reasoning is not None else None)
                            ),
                            "tool_calls": self._restore_tool_calls(chunk.get("tool_calls")),
                        }
                    else:
                        yield chunk


__all__ = ["LLMChatMixin"]
