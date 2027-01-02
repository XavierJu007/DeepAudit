"""Shared helpers, facade lookup, logging, and core types for ``LLMService``."""

from __future__ import annotations

import logging
import sys
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from app.services.llm.types import LLMUsage

_FACADE_MODULE = "app.services.llm.service"

# Preserve the original module logger name so caplog filters on
# ``app.services.llm.service`` keep capturing records after decomposition.
logger = logging.getLogger(_FACADE_MODULE)

repair_json: Callable[..., Any] | None
try:
    from json_repair import repair_json as _repair_json

    repair_json = _repair_json
    JSON_REPAIR_AVAILABLE = True
except ImportError:
    repair_json = None
    JSON_REPAIR_AVAILABLE = False


def _ls_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``app.services.llm.service`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


def _clean_api_key(value: str | None) -> str:
    key = (value or "").strip()
    if key.lower() == "your-api-key-here" or key.lower().startswith("sk-your-") or "***" in key:
        return ""
    return key


def _usage_dict(usage: LLMUsage | None) -> dict[str, int]:
    if usage is None:
        return {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cached_tokens": 0,
            "total_tokens": 0,
        }
    prompt = int(getattr(usage, "prompt_tokens", 0) or 0)
    completion = int(getattr(usage, "completion_tokens", 0) or 0)
    cached = int(getattr(usage, "cached_tokens", 0) or 0)
    total = int(getattr(usage, "total_tokens", 0) or (prompt + completion))
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "cached_tokens": cached,
        "total_tokens": total,
    }


def _cross_file_prompt_block(cross_file_context: str | None, is_chinese: bool) -> str:
    ctx = (cross_file_context or "").strip()
    if not ctx:
        return ""
    if is_chinese:
        return (
            "\n\n【跨文件上下文（调用方与防御机制）】\n"
            "请勿仅凭局部代码片段将问题直接报告为已确认的高危/严重漏洞！必须结合下方跨文件调用方与项目级防御机制评估可达性，"
            "并在每个安全问题中填写 reachability、counter_evidence 与 fix_code：\n"
            f"{ctx}\n"
        )
    return (
        "\n\n[Cross-File Context (Callers & Defenses)]\n"
        "Do NOT report isolated local snippets as confirmed high/critical vulnerabilities without checking the callers and defenses below. "
        "Populate reachability, counter_evidence, and fix_code for every security issue:\n"
        f"{ctx}\n"
    )


class OutputLimitError(ValueError):
    """The provider exhausted its output budget before finishing the report."""


class CodeAnalyzer(Protocol):
    """Typed callable contract returned by ``LLMService.prepare_code_analysis``."""

    def __call__(
        self,
        code: str,
        language: str,
        *,
        cross_file_context: str | None = None,
    ) -> Awaitable[dict[str, Any]]: ...


__all__ = [
    "_FACADE_MODULE",
    "JSON_REPAIR_AVAILABLE",
    "CodeAnalyzer",
    "OutputLimitError",
    "_clean_api_key",
    "_cross_file_prompt_block",
    "_ls_attr",
    "_usage_dict",
    "logger",
    "repair_json",
]
