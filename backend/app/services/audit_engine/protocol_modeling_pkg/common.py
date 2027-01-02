"""Shared helpers for modern protocol and AI/MCP static security modeling."""

from __future__ import annotations

import ast
import hashlib
import os
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from app.utils.redaction import redact_secrets

from . import _pm_attr
from .constants import (
    _ID_ARG_RE,
    _INVISIBLE_UNICODE_RE,
    _MAX_EVIDENCE_CHARS,
    _MAX_FILE_BYTES,
    _MODEL_SUFFIXES,
    _POISONING_PATTERNS,
    _SECRET_FILE_RE,
    _SINK_PATTERNS,
    _SKIP_DIRS,
    _TEST_FILE_RE,
)


def empty_modern_protocols() -> dict[str, Any]:
    """Return an empty modern protocols modeling payload."""
    return {
        "graphql": {
            "schemas": [],
            "resolvers": [],
            "introspection_enabled": False,
            "query_limits_configured": False,
            "limit_markers": [],
        },
        "websocket": {
            "endpoints": [],
            "message_handlers": [],
        },
        "grpc": {
            "services": [],
            "servers": [],
        },
        "ai_mcp": {
            "llm_calls": [],
            "mcp_servers": [],
            "mcp_tools": [],
        },
        "findings": [],
        "summary_counts": {
            "graphql_schemas": 0,
            "graphql_resolvers": 0,
            "websocket_endpoints": 0,
            "websocket_handlers": 0,
            "grpc_services": 0,
            "grpc_servers": 0,
            "llm_calls": 0,
            "mcp_servers": 0,
            "mcp_tools": 0,
            "total_findings": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        },
    }


def detect_tool_description_poisoning(description: str) -> list[str]:
    """Return matched poisoning pattern labels for an MCP tool description."""
    if not description:
        return []
    invisible_re = _pm_attr("_INVISIBLE_UNICODE_RE", _INVISIBLE_UNICODE_RE)
    poisoning_patterns = _pm_attr("_POISONING_PATTERNS", _POISONING_PATTERNS)
    hits: list[str] = []
    if invisible_re.search(description):
        hits.append("invisible_unicode")
    for label, pattern in poisoning_patterns:
        if pattern.search(description):
            hits.append(label)
    return hits


def _safe_evidence(text: str) -> str:
    redact_fn = _pm_attr("redact_secrets", redact_secrets)
    max_chars = _pm_attr("_MAX_EVIDENCE_CHARS", _MAX_EVIDENCE_CHARS)
    cleaned = " ".join(redact_fn(text).split())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


def _finding_id(protocol: str, rule_id: str, file_path: str, line: int, title: str) -> str:
    raw = f"{protocol}|{rule_id}|{file_path}|{line}|{title}"
    return f"{rule_id}-{hashlib.sha256(raw.encode()).hexdigest()[:10]}"


def _add_finding(
    findings: list[dict[str, Any]],
    seen: set[str],
    *,
    protocol: str,
    rule_id: str,
    severity: str,
    title: str,
    file_path: str,
    line: int,
    evidence: str,
    remediation: str,
    cwe: str,
) -> None:
    finding_id_fn = _pm_attr("_finding_id", _finding_id)
    safe_evidence_fn = _pm_attr("_safe_evidence", _safe_evidence)
    fid = finding_id_fn(protocol, rule_id, file_path, line, title)
    if fid in seen:
        return
    seen.add(fid)
    findings.append(
        {
            "id": fid,
            "protocol": protocol,
            "rule_id": rule_id,
            "severity": severity,
            "title": title,
            "file_path": file_path,
            "line": max(1, int(line)),
            "evidence": safe_evidence_fn(evidence),
            "remediation": remediation,
            "cwe": cwe,
        }
    )


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _window(lines: list[str], line_no: int, *, before: int = 2, after: int = 18) -> str:
    lo = max(0, line_no - 1 - before)
    hi = min(len(lines), line_no - 1 + after)
    return "\n".join(lines[lo:hi])


def _extract_brace_block(text: str, open_idx: int) -> tuple[str, int]:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx], idx
    return text[open_idx + 1 :], len(text) - 1


def _is_id_arg(name: str) -> bool:
    clean = name.strip().lstrip("*")
    if not clean or clean in {"self", "cls", "info", "ctx", "context", "req", "res", "root", "parent"}:
        return False
    id_arg_re = _pm_attr("_ID_ARG_RE", _ID_ARG_RE)
    return bool(id_arg_re.match(clean))


def _detect_capabilities(code: str) -> list[str]:
    sink_patterns = _pm_attr("_SINK_PATTERNS", _SINK_PATTERNS)
    return [name for name, pat in sink_patterns.items() if pat.search(code)]


def _collect_files(project_root: Path, max_files: int) -> list[tuple[str, Path]]:
    root = project_root.resolve()
    if not root.is_dir():
        return []
    skip_dirs = _pm_attr("_SKIP_DIRS", _SKIP_DIRS)
    test_file_re = _pm_attr("_TEST_FILE_RE", _TEST_FILE_RE)
    secret_file_re = _pm_attr("_SECRET_FILE_RE", _SECRET_FILE_RE)
    model_suffixes = _pm_attr("_MODEL_SUFFIXES", _MODEL_SUFFIXES)
    max_file_bytes = _pm_attr("_MAX_FILE_BYTES", _MAX_FILE_BYTES)
    collected: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if len(collected) >= max_files:
                return collected
            if test_file_re.match(fname) or secret_file_re.match(fname):
                continue
            suffix = PurePosixPath(fname).suffix.lower()
            if suffix not in model_suffixes:
                continue
            full = Path(dirpath) / fname
            try:
                if full.is_symlink():
                    resolved = full.resolve()
                    if not resolved.is_relative_to(root) or not resolved.is_file():
                        continue
                    size = resolved.stat().st_size
                else:
                    st = full.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    size = st.st_size
                if size > max_file_bytes:
                    continue
                rel = full.relative_to(root).as_posix()
            except OSError:
                continue
            collected.append((rel, full))
    return collected


def _py_dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _py_const_str(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""
