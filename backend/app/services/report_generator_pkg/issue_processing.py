"""Issue normalization, HTML escaping, and secret redaction for PDF reports."""

from __future__ import annotations

import html
from collections.abc import Callable
from typing import Any

from markupsafe import Markup

from app.utils.redaction import redact_secrets

from . import _rg_attr

_SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SEVERITY_LABELS: dict[str, str] = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}


def escape_html(text: Any) -> Markup | None:
    """安全转义 HTML 特殊字符"""
    if text is None:
        return None
    html_mod = _rg_attr("html", html)
    markup_cls = _rg_attr("Markup", Markup)
    return markup_cls(html_mod.escape(str(text)))


def process_issues(
    issues: list[dict[str, Any]],
    *,
    escape_fn: Callable[[Any], Markup | None] | None = None,
) -> list[dict[str, Any]]:
    """Sort, normalize, redact secrets, and HTML-escape finding dicts for template rendering."""
    esc = escape_fn if escape_fn is not None else escape_html
    redact = _rg_attr("redact_secrets", redact_secrets)

    processed: list[dict[str, Any]] = []
    sorted_issues = sorted(
        issues, key=lambda x: _SEVERITY_ORDER.get(x.get("severity", "low"), 4)
    )

    for i in sorted_issues:
        item = i.copy()
        item["severity"] = item.get("severity", "low")
        item["severity_label"] = _SEVERITY_LABELS.get(item["severity"], "UNKNOWN")
        item["line"] = (
            item.get("line_start")
            if item.get("line_start") is not None
            else (item.get("line_number") or item.get("line"))
        )
        line_end = item.get("line_end")
        if item["line"] is not None and line_end is not None and line_end != item["line"]:
            item["line_range"] = f"{item['line']}-{line_end}"
        elif item["line"] is not None:
            item["line_range"] = str(item["line"])
        else:
            item["line_range"] = None
        raw_status = item.get("status")
        item["status"] = esc(redact(str(raw_status))) if raw_status else None

        # 确保代码片段存在 (处理可能的字段名差异)
        code = item.get("code_snippet") or item.get("code") or item.get("context")
        if isinstance(code, list):
            code = "\n".join(code)
        item["code_snippet"] = esc(redact(str(code))) if code else None

        # 确保 description 不为 None
        desc = item.get("description")
        if not desc or desc == "None":
            desc = item.get("title", "")  # 如果没有描述，使用标题
        item["description"] = esc(redact(str(desc))) if desc is not None else None

        # 确保 suggestion 不为 None
        suggestion = item.get("suggestion")
        if suggestion == "None" or suggestion is None:
            item["suggestion"] = None
        else:
            item["suggestion"] = esc(redact(str(suggestion)))

        # 转义标题和文件路径
        title = item.get("title", "")
        item["title"] = esc(redact(str(title))) if title is not None else None
        item["file_path"] = esc(item.get("file_path"))

        # v2 扩展字段（可选，向后兼容）
        item["critic_verdict"] = esc(item.get("critic_verdict"))
        critic_reasoning = item.get("critic_reasoning")
        item["critic_reasoning"] = (
            esc(redact(str(critic_reasoning))) if critic_reasoning is not None else None
        )
        fix_code = item.get("fix_code")
        item["fix_code"] = esc(redact(str(fix_code))) if fix_code else None
        raw_ce = item.get("counter_evidence") or []
        ce_list: list[Markup | None] = []
        if isinstance(raw_ce, list):
            for entry in raw_ce:
                if isinstance(entry, str) and entry.strip():
                    ce_list.append(esc(redact(entry.strip())))
                elif isinstance(entry, dict):
                    reason = (
                        entry.get("reason") or entry.get("evidence") or entry.get("detail") or ""
                    )
                    loc = entry.get("location") or entry.get("file_path") or ""
                    text = f"{loc}: {reason}" if loc and reason else (reason or str(entry))
                    ce_list.append(esc(redact(text)))
        item["counter_evidence_list"] = ce_list
        raw_chain = item.get("evidence_chain") or []
        escaped_chain: list[dict[str, Markup | None]] = []
        if isinstance(raw_chain, list):
            for step in raw_chain:
                if isinstance(step, dict):
                    explanation = step.get("explanation", "")
                    step_code = step.get("code_snippet")
                    escaped_chain.append(
                        {
                            "step": esc(step.get("step", "")),
                            "role": esc(step.get("role", "propagator")),
                            "file_path": esc(step.get("file_path", "")),
                            "line_start": esc(step.get("line_start", "")),
                            "symbol": esc(step.get("symbol")),
                            "explanation": (
                                esc(redact(str(explanation))) if explanation is not None else None
                            ),
                            "code_snippet": (
                                esc(redact(str(step_code))) if step_code is not None else None
                            ),
                        }
                    )
        item["evidence_chain"] = escaped_chain

        processed.append(item)
    return processed


__all__ = ["escape_html", "process_issues"]
