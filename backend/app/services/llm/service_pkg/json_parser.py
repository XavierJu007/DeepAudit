"""Resilient JSON extraction and repair mixin for ``LLMService``."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

from app.utils.redaction import redact_secrets

from .contracts import _LLMServiceHostMixin
from .helpers import JSON_REPAIR_AVAILABLE, _ls_attr, logger, repair_json


class LLMJsonParserMixin(_LLMServiceHostMixin):
    """Parses structured JSON objects out of potentially noisy LLM text output."""

    def _parse_json(self, text: str, required_key: str = "issues") -> dict[str, Any]:
        """从LLM响应中解析JSON（增强版）"""
        log = _ls_attr("logger", logger)

        if not text or not text.strip():
            log.error("LLM响应内容为空，无法解析JSON")
            raise ValueError("LLM响应内容为空")

        def clean_text(s: str) -> str:
            """清理文本中的控制字符"""
            return (
                s.replace("\ufeff", "")
                .replace("\u200b", "")
                .replace("\u200c", "")
                .replace("\u200d", "")
            )

        def fix_json_format(s: str) -> str:
            """修复常见的JSON格式问题"""
            s = s.strip()
            s = re.sub(r",(\s*[}\]])", r"\1", s)
            s = re.sub(r':\s*"([^"]*)\n([^"]*)"', r': "\1\\n\2"', s)
            return s

        def aggressive_fix_json(s: str) -> str:
            """激进的JSON修复：尝试修复更多格式问题"""
            s = clean_text(s)
            s = s.strip()

            start_idx = s.find("{")
            if start_idx == -1:
                raise ValueError("No JSON object found")

            last_brace = s.rfind("}")
            if last_brace > start_idx:
                s = s[start_idx : last_brace + 1]

            s = re.sub(r",(\s*[}\]])", r"\1", s)
            s = re.sub(r"'(\w+)'\s*:", r'"\1":', s)
            lines = []
            in_string = False
            escape_next = False
            for char in s:
                if escape_next:
                    escape_next = False
                    lines.append(char)
                    continue
                if char == "\\":
                    escape_next = True
                    lines.append(char)
                    continue
                if char == '"':
                    in_string = not in_string
                    lines.append(char)
                    continue
                if not in_string and ord(char) < 32 and char not in ["\n", "\t", "\r"]:
                    continue
                lines.append(char)
            return "".join(lines)

        attempts: list[Callable[[], Any]] = [
            lambda: json.loads(text),
            lambda: json.loads(fix_json_format(clean_text(text))),
            lambda: self._extract_from_markdown(text),
            lambda: self._extract_json_object(clean_text(text)),
            lambda: self._fix_truncated_json(clean_text(text)),
            lambda: json.loads(aggressive_fix_json(text)),
            lambda: self._repair_json_with_library(text),
        ]

        last_error: Exception | None = None
        for i, attempt in enumerate(attempts):
            try:
                result = attempt()
                if isinstance(result, dict) and (
                    (required_key == "issues" and isinstance(result.get("issues"), list))
                    or (required_key != "issues" and required_key in result)
                ):
                    if i > 0:
                        log.info(f"✅ JSON解析成功（方法 {i + 1}/{len(attempts)}）")
                    return result
            except Exception as e:
                last_error = e
                if i == 0:
                    log.debug(f"直接解析失败，尝试其他方法... {e}")

        secrets = (
            (self._config.api_key, *self._config.custom_headers.values()) if self._config else ()
        )
        redact_fn = _ls_attr("redact_secrets", redact_secrets)
        safe_text = redact_fn(text, *secrets)
        log.error("❌ 无法解析LLM响应为JSON")
        log.error(f"原始内容长度: {len(text)} 字符")
        log.error(f"原始内容（前500字符）: {safe_text[:500]}")
        log.error(
            f"原始内容（后500字符）: {safe_text[-500:] if len(safe_text) > 500 else safe_text}"
        )
        if last_error:
            log.error(f"最后错误: {type(last_error).__name__}: {str(last_error)}")
        raise ValueError(
            f"无法解析LLM响应为有效的JSON格式: {str(last_error) if last_error else '未知错误'}"
        )

    def _extract_from_markdown(self, text: str) -> dict[str, Any]:
        """从markdown代码块提取JSON"""
        match = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", text)
        if match:
            parsed = json.loads(match.group(1))
            if isinstance(parsed, dict):
                return parsed
        raise ValueError("No markdown code block found")

    def _extract_json_object(self, text: str) -> dict[str, Any]:
        """智能提取JSON对象"""
        start_idx = text.find("{")
        if start_idx == -1:
            raise ValueError("No JSON object found")

        brace_count = 0
        bracket_count = 0
        in_string = False
        escape_next = False
        end_idx = -1

        for i in range(start_idx, len(text)):
            char = text[i]

            if escape_next:
                escape_next = False
                continue

            if char == "\\":
                escape_next = True
                continue

            if char == '"' and not escape_next:
                in_string = not in_string
                continue

            if not in_string:
                if char == "{":
                    brace_count += 1
                elif char == "}":
                    brace_count -= 1
                    if brace_count == 0 and bracket_count == 0:
                        end_idx = i + 1
                        break
                elif char == "[":
                    bracket_count += 1
                elif char == "]":
                    bracket_count -= 1

        if end_idx == -1:
            last_brace = text.rfind("}")
            if last_brace > start_idx:
                end_idx = last_brace + 1
            else:
                raise ValueError("Incomplete JSON object")

        json_str = text[start_idx:end_idx]
        json_str = re.sub(r",(\s*[}\]])", r"\1", json_str)
        open_braces = json_str.count("{") - json_str.count("}")
        open_brackets = json_str.count("[") - json_str.count("]")
        if open_braces > 0:
            json_str += "}" * open_braces
        if open_brackets > 0:
            json_str += "]" * open_brackets

        parsed = json.loads(json_str)
        if not isinstance(parsed, dict):
            raise ValueError("Expected JSON object")
        return parsed

    def _fix_truncated_json(self, text: str) -> dict[str, Any]:
        """修复截断的JSON"""
        start_idx = text.find("{")
        if start_idx == -1:
            raise ValueError("Cannot fix truncated JSON")

        json_str = text[start_idx:]

        open_braces = json_str.count("{")
        close_braces = json_str.count("}")
        open_brackets = json_str.count("[")
        close_brackets = json_str.count("]")

        json_str += "]" * max(0, open_brackets - close_brackets)
        json_str += "}" * max(0, open_braces - close_braces)

        json_str = re.sub(r",(\s*[}\]])", r"\1", json_str)
        parsed = json.loads(json_str)
        if not isinstance(parsed, dict):
            raise ValueError("Expected JSON object")
        return parsed

    def _repair_json_with_library(self, text: str) -> dict[str, Any]:
        """使用 json-repair 库修复损坏的 JSON（兜底方案）"""
        available = _ls_attr("JSON_REPAIR_AVAILABLE", JSON_REPAIR_AVAILABLE)
        repair_fn = _ls_attr("repair_json", repair_json)
        if not available or repair_fn is None:
            raise ValueError("json-repair library not available")

        start_idx = text.find("{")
        if start_idx == -1:
            raise ValueError("No JSON object found for repair")

        end_idx = text.rfind("}")
        if end_idx > start_idx:
            json_str = text[start_idx : end_idx + 1]
        else:
            json_str = text[start_idx:]

        repaired = repair_fn(json_str, return_objects=True)

        if isinstance(repaired, dict):
            _ls_attr("logger", logger).info("✅ json-repair 库成功修复 JSON")
            return repaired

        raise ValueError(f"json-repair returned unexpected type: {type(repaired)}")


__all__ = ["LLMJsonParserMixin"]
