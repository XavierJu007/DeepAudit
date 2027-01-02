"""Shared constants, validation, serialization, and triage-identity helpers."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from app.utils.redaction import redact_secrets

from ..impact_cone import _canonical_cwe_or_type, _clean_rel_path, _norm_symbol
from ..vuln_db.iac_secrets import redact_secret_text

DEFAULT_CORE_VERSION = "v11"
_SQLITE_TIMEOUT_SECONDS = 15.0
_BUSY_TIMEOUT_MS = 15000
_REQUIRED_TABLES: frozenset[str] = frozenset(
    {"project_security_memory", "slice_audit_memory", "triage_memories"}
)
_QUERY_BATCH_SIZE = 400
_VALID_TRIAGE_VERDICTS: frozenset[str] = frozenset({"confirmed", "false_positive"})
_WS_RE = re.compile(r"\s+")
_EXTRA_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    ((?<![a-z0-9_])(?:[a-z0-9]+[-_])+(?:pass(?:word|wd)?|secret|token|api[-_]?key|private[-_]?key|access[-_]?key)
      \b\s*(?::=|[=:]))\s*
    (?:"(?:\\.|[^"\\])*" | '(?:\\.|[^'\\])*' | `(?:\\.|[^`\\])*` | [^\s,;&}"'\]]+)
    """
)
_MAX_SIGNATURE_CHARS = 240
_MAX_TRIAGE_TEXT_CHARS = 1000
_MAX_SQLITE_INT = (1 << 63) - 1
_TRIAGE_SELECT_COLS = """
    id,
    project_id,
    fingerprint,
    cwe_id,
    file_path,
    symbol_name,
    verdict,
    triage_reason,
    note,
    code_signature,
    created_at,
    updated_at
"""
_ENTRY_ID_RE = re.compile(r"^[0-9]+$")


def _validate_safe_project_id(project_id: str) -> str:
    if not isinstance(project_id, str):
        raise ValueError("Invalid project_id")
    pid = project_id.strip()
    if (
        not pid
        or pid != project_id
        or pid in {".", ".."}
        or ".." in pid
        or any(ch in "/\\:" or ord(ch) < 32 or ord(ch) == 127 for ch in pid)
    ):
        raise ValueError("Invalid project_id")
    return pid


def _validate_safe_entry_id(entry_id: int | str) -> int:
    if isinstance(entry_id, bool):
        raise ValueError("Invalid entry_id")
    if isinstance(entry_id, int):
        if entry_id <= 0:
            raise ValueError("Invalid entry_id")
        return entry_id
    if not isinstance(entry_id, str) or not _ENTRY_ID_RE.fullmatch(entry_id):
        raise ValueError("Invalid entry_id")
    parsed = int(entry_id)
    if parsed <= 0 or parsed > _MAX_SQLITE_INT:
        raise ValueError("Invalid entry_id")
    return parsed


def _default_db_path() -> Path:
    configured = (
        os.getenv("SHADOWLENS_PROJECT_MEMORY_DIR", "").strip()
        or os.getenv("SHADOWLENS_SEMANTIC_CACHE_DIR", "").strip()
    )
    base = Path(configured) if configured else (Path(__file__).resolve().parents[5] / "data")
    return base / "project_security_memory.sqlite"


def _normalize_rel_path(path: str | None) -> str:
    cleaned = str(path or "").replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _serialize_json_field(raw: Any, *, default: Any) -> str:
    if isinstance(raw, str):
        text = raw.strip()
        if text:
            try:
                parsed = json.loads(text)
            except (TypeError, ValueError):
                parsed = default
            return json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return json.dumps(default, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    value = default if raw is None else raw
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _extract_summary_json(entry: dict[str, Any]) -> str:
    if "function_summary" in entry and entry["function_summary"] is not None:
        return _serialize_json_field(entry["function_summary"], default={})
    if "function_summary_json" in entry and entry["function_summary_json"] is not None:
        return _serialize_json_field(entry["function_summary_json"], default={})
    excluded = {
        "project_id",
        "file_sha256",
        "defenses",
        "defenses_json",
        "core_version",
        "verified_at",
    }
    inferred = {k: v for k, v in entry.items() if k not in excluded}
    return _serialize_json_field(inferred, default={})


def _extract_defenses_json(entry: dict[str, Any]) -> str:
    if "defenses" in entry and entry["defenses"] is not None:
        return _serialize_json_field(entry["defenses"], default=[])
    if "defenses_json" in entry and entry["defenses_json"] is not None:
        return _serialize_json_field(entry["defenses_json"], default=[])
    return "[]"


def _normalize_triage_verdict(verdict: str) -> str:
    norm = str(verdict or "").strip().lower()
    if norm not in _VALID_TRIAGE_VERDICTS:
        raise ValueError(
            f"Invalid triage verdict {verdict!r}; expected 'confirmed' or 'false_positive'"
        )
    return norm


def _clean_triage_text(value: Any, *, max_len: int = _MAX_TRIAGE_TEXT_CHARS) -> str:
    text = str(value or "").replace("\x00", "").encode("utf-8", "replace").decode("utf-8").strip()
    if not text:
        return ""
    cleaned = redact_secrets(redact_secret_text(text))
    return _EXTRA_SECRET_ASSIGN_RE.sub(r"\1[REDACTED]", cleaned)[:max_len]


def _extract_code_signature(finding: Mapping[str, Any]) -> str:
    raw = finding.get("code_signature") or finding.get("code_snippet")
    if not (isinstance(raw, str) and raw.strip()):
        chain = finding.get("evidence_chain")
        if isinstance(chain, list):
            for step in reversed(chain):
                if isinstance(step, Mapping):
                    snippet = step.get("code_snippet")
                    if isinstance(snippet, str) and snippet.strip():
                        raw = snippet
                        break
    if not (isinstance(raw, str) and raw.strip()):
        raw = finding.get("code_context")
    if not isinstance(raw, str) or not raw.strip():
        return ""
    collapsed = _WS_RE.sub(" ", raw.replace("\x00", "")).strip()
    return _clean_triage_text(collapsed, max_len=_MAX_SIGNATURE_CHARS)


def _extract_triage_identity(finding: Mapping[str, Any]) -> tuple[str, str, str, str, str]:
    fingerprint = (
        str(finding.get("fingerprint") or "")
        .replace("\x00", "")
        .encode("utf-8", "replace")
        .decode("utf-8")
        .strip()
    )
    cwe_key = _canonical_cwe_or_type(finding)
    raw_path = finding.get("file_path")
    file_path = (
        _clean_rel_path(str(raw_path or "").encode("utf-8", "replace").decode("utf-8"))
        if raw_path is not None
        else ""
    )
    raw_symbol = (
        str(finding.get("symbol_name") or finding.get("symbol") or "")
        .replace("\x00", "")
        .encode("utf-8", "replace")
        .decode("utf-8")
        .strip()
    )
    norm_symbol = _norm_symbol(raw_symbol)
    return fingerprint, cwe_key, file_path, raw_symbol, norm_symbol


def _triage_row_to_dict(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "id": int(row[0]),
        "project_id": str(row[1]),
        "fingerprint": str(row[2] or ""),
        "cwe_id": str(row[3] or ""),
        "file_path": str(row[4] or ""),
        "symbol_name": str(row[5] or ""),
        "verdict": str(row[6]),
        "triage_reason": str(row[7] or ""),
        "note": str(row[8] or ""),
        "code_signature": str(row[9] or ""),
        "created_at": float(row[10] or 0.0),
        "updated_at": float(row[11] or 0.0),
    }
