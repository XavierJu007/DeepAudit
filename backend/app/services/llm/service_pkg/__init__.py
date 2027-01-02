"""Decomposed cohesive package backing ``app.services.llm.service``."""

from __future__ import annotations

from .analysis import LLMAnalysisMixin
from .chat import LLMChatMixin
from .config import LLMConfigMixin
from .contracts import _LLMServiceHostMixin
from .helpers import (
    _FACADE_MODULE,
    JSON_REPAIR_AVAILABLE,
    CodeAnalyzer,
    OutputLimitError,
    _clean_api_key,
    _cross_file_prompt_block,
    _ls_attr,
    _usage_dict,
    logger,
    repair_json,
)
from .json_parser import LLMJsonParserMixin
from .masking_ops import LLMMaskingMixin
from .prompts import (
    _build_analysis_system_prompt,
    _build_code_user_prompt,
    _build_critic_prompts,
    _build_custom_analysis_system_prompt,
)

__all__ = [
    "_FACADE_MODULE",
    "JSON_REPAIR_AVAILABLE",
    "CodeAnalyzer",
    "LLMAnalysisMixin",
    "LLMChatMixin",
    "LLMConfigMixin",
    "LLMJsonParserMixin",
    "LLMMaskingMixin",
    "OutputLimitError",
    "_LLMServiceHostMixin",
    "_build_analysis_system_prompt",
    "_build_code_user_prompt",
    "_build_critic_prompts",
    "_build_custom_analysis_system_prompt",
    "_clean_api_key",
    "_cross_file_prompt_block",
    "_ls_attr",
    "_usage_dict",
    "logger",
    "repair_json",
]
