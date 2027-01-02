"""Typing-only host contract shared by ``LLMService`` mixins."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.services.llm.base_adapter import BaseLLMAdapter
    from app.services.llm.types import LLMConfig, LLMProvider, LLMRequest, LLMResponse
    from app.services.masking import MaskingPolicy, MaskingScope


class _LLMServiceHostMixin:
    """Declares attributes and cross-mixin hooks for static type checking."""

    if TYPE_CHECKING:
        _config: LLMConfig | None
        _user_config: dict[str, Any]
        _masking_scope: MaskingScope
        adapter_factory: Callable[[LLMConfig], BaseLLMAdapter]

        @property
        def config(self) -> LLMConfig: ...

        def get_agent_timeout_config(self) -> dict[str, int]: ...

        @staticmethod
        def _get_provider_api_key_from_user_config(
            provider: LLMProvider, user_llm_config: dict[str, Any]
        ) -> str | None: ...

        @staticmethod
        def _get_provider_api_key(provider: LLMProvider) -> str | None: ...

        @classmethod
        def env_api_key(cls, provider: LLMProvider) -> str: ...

        def _get_provider_base_url(self, provider: LLMProvider) -> str | None: ...

        @staticmethod
        def _parse_provider(provider_str: str) -> LLMProvider: ...

        def _get_output_language(self) -> str: ...

        def _resolve_masking(self) -> tuple[MaskingPolicy, bool]: ...

        def _mask_request(self, request: LLMRequest) -> tuple[LLMRequest, bool]: ...

        def _restore_tool_calls(
            self, tool_calls: list[dict[str, Any]] | None
        ) -> list[dict[str, Any]] | None: ...

        def _restore_response(self, response: LLMResponse, active: bool) -> LLMResponse: ...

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
        ) -> LLMRequest: ...

        def _parse_json(self, text: str, required_key: str = "issues") -> dict[str, Any]: ...

        def _extract_from_markdown(self, text: str) -> dict[str, Any]: ...

        def _extract_json_object(self, text: str) -> dict[str, Any]: ...

        def _fix_truncated_json(self, text: str) -> dict[str, Any]: ...

        def _repair_json_with_library(self, text: str) -> dict[str, Any]: ...


__all__ = ["_LLMServiceHostMixin"]
