"""Core data models, constants, normalization, and redaction helpers for sanitizer proof."""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from app.utils.redaction import redact_secrets

from . import _sbp_attr

Verdict = Literal["bypassable", "sound", "inconclusive"]

_MAX_SURVIVING_PAYLOADS = 10
_MAX_FIELD_CHARS = 240
_MAX_REASONING_CHARS = 1000
_MAX_STDOUT_BYTES = 65_536
_CONCRETE_TIMEOUT_SEC = 1.5

_PYTHON_LANGS = frozenset({"python", "py", "python3"})

_SINK_KIND_ALIASES: dict[str, str] = {
    "path": "path_traversal",
    "path_io": "path_traversal",
    "path_traversal": "path_traversal",
    "file": "path_traversal",
    "lfi": "path_traversal",
    "sql": "sql_injection",
    "sqli": "sql_injection",
    "sql_exec": "sql_injection",
    "sql_injection": "sql_injection",
    "xss": "xss",
    "html": "xss",
    "dom_xss": "xss",
    "ssrf": "ssrf",
    "cmd": "command_injection",
    "cmd_exec": "command_injection",
    "command": "command_injection",
    "command_injection": "command_injection",
    "rce": "command_injection",
    "code_eval": "command_injection",
    "el": "command_injection",
    "redirect": "open_redirect",
    "open_redirect": "open_redirect",
    "url_redirect": "open_redirect",
    "regex": "regex_validation",
    "regex_validation": "regex_validation",
    "allowlist": "regex_validation",
    "ssti": "ssti",
    "template": "ssti",
}

_HOST_PATH_RE = re.compile(
    r"(?:/Users/[^\s'\"/:,]+|/home/[^\s'\"/:,]+|/private/var/folders/[^\s'\":,]+|"
    r"/var/folders/[^\s'\":,]+|[A-Za-z]:\\Users\\[^\s'\"\\:,]+)"
)


@dataclass(slots=True, frozen=True)
class SanitizerProof:
    """Result of evaluating a sanitizer snippet statically and in an isolated sandbox."""

    verdict: Verdict
    sink_kind: str
    function_name: str
    file_path: str
    line: int
    static_assessment: dict[str, Any]
    surviving_payloads: list[dict[str, str]]
    tested_payloads_count: int
    confidence: float
    reasoning: str
    symbolic_proof: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "sink_kind": self.sink_kind,
            "function_name": self.function_name,
            "file_path": self.file_path,
            "line": self.line,
            "static_assessment": dict(self.static_assessment),
            "surviving_payloads": [dict(item) for item in self.surviving_payloads],
            "tested_payloads_count": self.tested_payloads_count,
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "symbolic_proof": (
                dict(self.symbolic_proof) if self.symbolic_proof is not None else None
            ),
        }


def _normalize_sink_kind(sink_kind: str) -> str:
    key = (sink_kind or "").strip().lower()
    aliases = _sbp_attr("_SINK_KIND_ALIASES", _SINK_KIND_ALIASES)
    return aliases.get(key, key or "regex_validation")


def _redact_and_cap(value: str, max_chars: int = _MAX_FIELD_CHARS) -> str:
    effective_cap = (
        _sbp_attr("_MAX_FIELD_CHARS", _MAX_FIELD_CHARS)
        if max_chars == _MAX_FIELD_CHARS
        else max_chars
    )
    redact_fn = _sbp_attr("redact_secrets", redact_secrets)
    path_cls = _sbp_attr("Path", Path)
    os_mod = _sbp_attr("os", os)
    host_re = _sbp_attr("_HOST_PATH_RE", _HOST_PATH_RE)

    text = redact_fn(value or "")
    for prefix in (str(path_cls.home()), os_mod.getcwd()):
        if prefix and len(prefix) > 1 and prefix in text:
            text = text.replace(prefix, "[HOST_PATH]")
    text = host_re.sub("[HOST_PATH]", text)
    text = text.replace("\x00", "\\x00")
    if len(text) > effective_cap:
        return text[: effective_cap - 14] + "...[truncated]"
    return text


def _is_python_candidate(snippet: str, lang: str | None) -> bool:
    if lang is not None and lang.strip():
        return lang.strip().lower() in _sbp_attr("_PYTHON_LANGS", _PYTHON_LANGS)
    ast_mod = _sbp_attr("ast", ast)
    try:
        ast_mod.parse(snippet)
        return True
    except (SyntaxError, ValueError, RecursionError):
        return False
