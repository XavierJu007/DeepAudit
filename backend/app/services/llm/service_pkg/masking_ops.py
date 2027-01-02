"""Request masking and response restoration mixin for ``LLMService``."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from app.services.llm.types import LLMRequest, LLMResponse
from app.services.masking import (
    MaskingPolicy,
    mask_messages,
    resolve_effective_policy,
)

from .contracts import _LLMServiceHostMixin
from .helpers import _ls_attr


class LLMMaskingMixin(_LLMServiceHostMixin):
    """Applies outbound masking policies and restores placeholders in responses."""

    def _resolve_masking(self) -> tuple[MaskingPolicy, bool]:
        raw_config = self._user_config.get("otherConfig", {}).get("maskingConfig")
        resolve_fn = _ls_attr("resolve_effective_policy", resolve_effective_policy)
        policy, _enforcement, forced_secrets = resolve_fn(raw_config, base_url=self.config.base_url)
        return policy, forced_secrets

    def _mask_request(self, request: LLMRequest) -> tuple[LLMRequest, bool]:
        policy, forced_secrets = self._resolve_masking()
        if not policy.enabled:
            return request, False
        mask_fn = _ls_attr("mask_messages", mask_messages)
        masked_messages, _count = mask_fn(
            request.messages,
            policy,
            self._masking_scope,
            forced_secrets=forced_secrets,
            forced_pii=policy._forced_pii,
        )
        return replace(request, messages=masked_messages), True

    def _restore_tool_calls(
        self, tool_calls: list[dict[str, Any]] | None
    ) -> list[dict[str, Any]] | None:
        if not tool_calls or self._masking_scope.count == 0:
            return tool_calls
        restored: list[dict[str, Any]] = []
        for call in tool_calls:
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                restored.append(
                    {
                        **call,
                        "function": {
                            **fn,
                            "arguments": self._masking_scope.restore_json_string(fn["arguments"]),
                        },
                    }
                )
            else:
                restored.append(call)
        return restored

    def _restore_response(self, response: LLMResponse, active: bool) -> LLMResponse:
        if not active or self._masking_scope.count == 0:
            return response
        return replace(
            response,
            content=(
                self._masking_scope.restore_text(response.content)
                if response.content
                else response.content
            ),
            reasoning_content=(
                self._masking_scope.restore_text(response.reasoning_content)
                if response.reasoning_content
                else response.reasoning_content
            ),
            tool_calls=self._restore_tool_calls(response.tool_calls),
        )


__all__ = ["LLMMaskingMixin"]
