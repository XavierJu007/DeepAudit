"""
LLM服务 - 代码分析核心服务
支持中英文双语输出

Thin backward-compatible facade composing cohesive mixins from
:mod:`app.services.llm.service_pkg`.
"""

import json
import logging
import os
import re
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import aclosing
from dataclasses import asdict, replace
from functools import partial
from typing import Any, Protocol

from app.core.config import settings
from app.services.masking import (
    MaskingPolicy,
    MaskingScope,
    StreamRestorer,
    mask_messages,
    resolve_effective_policy,
)
from app.utils.redaction import redact_secrets

from .base_adapter import BaseLLMAdapter
from .factory import NATIVE_ONLY_PROVIDERS, LLMFactory
from .service_pkg import (
    JSON_REPAIR_AVAILABLE,
    CodeAnalyzer,
    LLMAnalysisMixin,
    LLMChatMixin,
    LLMConfigMixin,
    LLMJsonParserMixin,
    LLMMaskingMixin,
    OutputLimitError,
    _clean_api_key,
    _cross_file_prompt_block,
    _usage_dict,
    logger,
    repair_json,
)
from .types import (
    DEFAULT_BASE_URLS,
    DEFAULT_MODELS,
    LLMConfig,
    LLMError,
    LLMMessage,
    LLMProvider,
    LLMRequest,
    LLMResponse,
    LLMUsage,
    operator_endpoints,
)


class LLMService(
    LLMConfigMixin,
    LLMMaskingMixin,
    LLMJsonParserMixin,
    LLMChatMixin,
    LLMAnalysisMixin,
):
    """LLM服务类"""

    def __init__(
        self,
        user_config: dict[str, Any] | None = None,
        masking_scope: MaskingScope | None = None,
    ):
        """
        初始化LLM服务

        Args:
            user_config: 用户配置字典，包含llmConfig字段
            masking_scope: 可选的跨调用脱敏映射作用域；默认每个实例新建独立作用域
        """
        self._config: LLMConfig | None = None
        self._user_config = user_config or {}
        self._masking_scope = masking_scope if masking_scope is not None else MaskingScope()
        self.adapter_factory: Callable[[LLMConfig], BaseLLMAdapter] = LLMFactory.create_adapter


# 全局服务实例
llm_service = LLMService()

__all__ = [
    "Any",
    "AsyncGenerator",
    "Awaitable",
    "BaseLLMAdapter",
    "Callable",
    "CodeAnalyzer",
    "DEFAULT_BASE_URLS",
    "DEFAULT_MODELS",
    "JSON_REPAIR_AVAILABLE",
    "LLMConfig",
    "LLMError",
    "LLMFactory",
    "LLMMessage",
    "LLMProvider",
    "LLMRequest",
    "LLMResponse",
    "LLMService",
    "LLMUsage",
    "MaskingPolicy",
    "MaskingScope",
    "NATIVE_ONLY_PROVIDERS",
    "OutputLimitError",
    "Protocol",
    "StreamRestorer",
    "_clean_api_key",
    "_cross_file_prompt_block",
    "_usage_dict",
    "aclosing",
    "asdict",
    "json",
    "llm_service",
    "logger",
    "logging",
    "mask_messages",
    "operator_endpoints",
    "os",
    "partial",
    "re",
    "redact_secrets",
    "repair_json",
    "replace",
    "resolve_effective_policy",
    "settings",
]
