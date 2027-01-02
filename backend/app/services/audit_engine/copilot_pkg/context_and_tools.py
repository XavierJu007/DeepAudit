"""Tool JSON schemas, grounded context digest, and fence-safe tool output serialization."""

from __future__ import annotations

import json
from typing import Any

from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AuditBlackboardNote,
    CriticVerdict,
)

from ..prompt_defense import wrap_untrusted_code
from . import _copilot_attr
from .constants import _FENCED_BLOCK_RE, _MAX_TOOL_OUTPUT_CHARS


def _copilot_tools_schema(*, allow_sandbox: bool, promote_findings: bool) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = [
        {
            "type": "function",
            "function": {
                "name": "read_code",
                "description": "Read numbered source lines from a repository-relative file path.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                        "start_line": {"type": "integer", "minimum": 1, "default": 1},
                        "end_line": {"type": "integer", "minimum": 1, "default": 120},
                    },
                    "required": ["file_path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_code",
                "description": "Search repository source files for a literal string or regex pattern.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "is_regex": {"type": "boolean", "default": False},
                        "max_results": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 40,
                            "default": 20,
                        },
                    },
                    "required": ["query"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "trace_call_chain",
                "description": "Trace incoming/outgoing cross-file call chains for a symbol.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "symbol_name": {"type": "string"},
                        "file_path": {"type": "string"},
                        "direction": {
                            "type": "string",
                            "enum": ["incoming", "outgoing", "both"],
                            "default": "both",
                        },
                        "max_hops": {"type": "integer", "minimum": 1, "maximum": 6, "default": 4},
                    },
                    "required": ["symbol_name"],
                },
            },
        },
    ]
    if allow_sandbox:
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": "sandbox_verify",
                    "description": (
                        "Run a verification script inside an isolated --network none Docker sandbox "
                        "with /workspace mounted read-only."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "script_content": {"type": "string"},
                            "script_language": {
                                "type": "string",
                                "enum": ["python", "node", "go", "sh"],
                                "default": "python",
                            },
                            "timeout": {
                                "type": "number",
                                "minimum": 1,
                                "maximum": 30,
                                "default": 20,
                            },
                        },
                        "required": ["script_content"],
                    },
                },
            }
        )
    if promote_findings:
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": "propose_finding",
                    "description": (
                        "Propose a newly discovered vulnerability for HardGate verification and "
                        "promotion into task findings. All file paths, line numbers, and code_snippet "
                        "values must verbatim-match the actual repository source."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "vulnerability_type": {"type": "string"},
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low", "info"],
                            },
                            "file_path": {"type": "string"},
                            "line_start": {"type": "integer", "minimum": 1},
                            "line_end": {"type": "integer", "minimum": 1},
                            "summary": {"type": "string"},
                            "cwe_id": {"type": "string"},
                            "symbol_name": {"type": "string"},
                            "remediation_guide": {"type": "string"},
                            "fix_diff": {"type": "string"},
                            "evidence_chain": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "step": {"type": "integer", "minimum": 1},
                                        "role": {
                                            "type": "string",
                                            "enum": [
                                                "source",
                                                "propagator",
                                                "sanitizer_bypass",
                                                "sink",
                                            ],
                                        },
                                        "file_path": {"type": "string"},
                                        "line_start": {"type": "integer", "minimum": 1},
                                        "line_end": {"type": "integer", "minimum": 1},
                                        "symbol": {"type": "string"},
                                        "code_snippet": {"type": "string"},
                                        "explanation": {"type": "string"},
                                    },
                                    "required": [
                                        "step",
                                        "role",
                                        "file_path",
                                        "line_start",
                                        "line_end",
                                        "code_snippet",
                                        "explanation",
                                    ],
                                },
                            },
                        },
                        "required": [
                            "title",
                            "vulnerability_type",
                            "severity",
                            "file_path",
                            "line_start",
                            "line_end",
                            "summary",
                            "evidence_chain",
                        ],
                    },
                },
            }
        )
    return tools


def _build_context_digest(
    *,
    task: AgentTask,
    findings: list[AgentFinding],
    notes: list[AuditBlackboardNote],
    focused_finding: AgentFinding | None,
    focused_excerpt: str | None,
    focused_file_path: str | None,
) -> str:
    wrap_fn = _copilot_attr("wrap_untrusted_code", wrap_untrusted_code)
    sections: list[str] = [
        f"Task ID: {task.id} | Status: {task.status} | Engine: {task.engine_mode}",
    ]
    if isinstance(task.repo_stats, dict):
        langs = task.repo_stats.get("languages")
        if langs:
            sections.append(f"Languages: {json.dumps(langs, ensure_ascii=False)}")
        project_map = task.repo_stats.get("project_map")
        if isinstance(project_map, dict) and project_map.get("system_overview"):
            sections.append(f"Architecture Overview: {str(project_map['system_overview'])[:600]}")

    active = [f for f in findings if f.critic_verdict != CriticVerdict.REJECTED_FP]
    if active:
        finding_lines = [
            f"- [{f.severity}] ({f.id[:8]}) {f.title} @ {f.file_path or '?'}:{f.line_start or '?'} ({f.vulnerability_type})"
            for f in active[:25]
        ]
        sections.append("Existing Active Findings:\n" + "\n".join(finding_lines))

    if notes:
        note_lines = [
            f"- [{n.note_type}] {n.note_key}: {json.dumps(n.payload, ensure_ascii=False)[:240]}"
            for n in notes[:15]
        ]
        sections.append(
            "Blackboard Notes (Defenses / Summaries / Taint Spec):\n" + "\n".join(note_lines)
        )

    if focused_finding is not None:
        raw_snippet = (focused_finding.code_snippet or "")[:1000]
        framed_snippet = (
            wrap_fn(
                raw_snippet,
                label=f"finding_snippet:{focused_finding.file_path or 'source'}",
                file_path=focused_finding.file_path or "",
            )
            if raw_snippet.strip()
            else raw_snippet
        )
        sections.append(
            "Focused Finding Context:\n"
            + json.dumps(
                {
                    "id": focused_finding.id,
                    "title": focused_finding.title,
                    "severity": focused_finding.severity,
                    "vulnerability_type": focused_finding.vulnerability_type,
                    "cwe_id": focused_finding.cwe_id,
                    "file_path": focused_finding.file_path,
                    "line_start": focused_finding.line_start,
                    "line_end": focused_finding.line_end,
                    "code_snippet": framed_snippet,
                    "description": (focused_finding.description or "")[:1000],
                    "verification_tier": focused_finding.verification_tier,
                },
                ensure_ascii=False,
            )
        )

    if focused_file_path and focused_excerpt:
        framed_excerpt = wrap_fn(
            focused_excerpt,
            label=f"focused_source:{focused_file_path}",
            file_path=focused_file_path,
        )
        sections.append(f"Focused Source ({focused_file_path}):\n{framed_excerpt}")

    return "\n\n".join(sections)


def _clip_tool_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 20:
        return text[: max(0, limit)]
    return text[: limit - 16].rstrip() + "\n... [truncated]"


def _serialize_tool_output(
    tool_out: dict[str, Any], max_chars: int = _MAX_TOOL_OUTPUT_CHARS
) -> str:
    """Serialize tool output within ``max_chars`` while keeping valid JSON and intact fences."""
    clip_fn = _copilot_attr("_clip_tool_text", _clip_tool_text)
    encoded = json.dumps(tool_out, ensure_ascii=False)
    if len(encoded) <= max_chars:
        return encoded

    payload: dict[str, Any] = dict(tool_out)
    for list_key in ("matches", "edges", "nodes"):
        items = payload.get(list_key)
        if isinstance(items, list) and items:
            trimmed = list(items)
            payload[list_key] = trimmed
            payload["truncated"] = True
            while trimmed and len(json.dumps(payload, ensure_ascii=False)) > max_chars:
                trimmed.pop()
            if len(json.dumps(payload, ensure_ascii=False)) <= max_chars:
                return json.dumps(payload, ensure_ascii=False)

    for str_key in ("content", "stdout", "stderr", "message", "summary", "error"):
        val = payload.get(str_key)
        if not isinstance(val, str) or not val:
            continue
        fenced_m = _FENCED_BLOCK_RE.search(val)
        if fenced_m is not None:
            prefix = val[: fenced_m.start()] + fenced_m.group(1)
            inner = fenced_m.group(3)
            suffix = fenced_m.group(4)
            lo, hi = 0, len(inner)
            best = prefix + suffix
            while lo <= hi:
                mid = (lo + hi) // 2
                clipped = clip_fn(inner, mid)
                payload[str_key] = prefix + clipped + suffix
                if len(json.dumps(payload, ensure_ascii=False)) <= max_chars:
                    best = payload[str_key]
                    lo = mid + 1
                else:
                    hi = mid - 1
            payload[str_key] = best
        else:
            lo, hi = 0, len(val)
            best_plain = ""
            while lo <= hi:
                mid = (lo + hi) // 2
                payload[str_key] = clip_fn(val, mid)
                if len(json.dumps(payload, ensure_ascii=False)) <= max_chars:
                    best_plain = payload[str_key]
                    lo = mid + 1
                else:
                    hi = mid - 1
            payload[str_key] = best_plain
        encoded = json.dumps(payload, ensure_ascii=False)
        if len(encoded) <= max_chars:
            return encoded

    return json.dumps(
        {"error": "Tool output exceeded budget", "truncated": True}, ensure_ascii=False
    )


__all__ = [
    "_build_context_digest",
    "_clip_tool_text",
    "_copilot_tools_schema",
    "_serialize_tool_output",
]
