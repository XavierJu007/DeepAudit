"""Privacy-redacted IDE diagnostics exporter (LSP Diagnostics/CodeActions & VS Code matcher)."""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Iterable, Mapping
from typing import Any, Literal

from app.services.audit_engine.audit_domain import classify_finding_domain
from app.services.finding_diff import (
    get_field,
    normalize_cwe,
    normalize_rel_path,
    normalize_severity,
)
from app.utils.redaction import redact_secrets

LSP_SCHEMA = "shadowlens.lsp_diagnostics.v1"
VSCODE_MATCHER_SCHEMA = "shadowlens.vscode_matcher.v1"

_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_NON_SLUG_RE = re.compile(r"[^a-z0-9]+")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_EXCLUDED_STATUSES: frozenset[str] = frozenset(
    {"false_positive", "accepted_risk", "wont_fix", "rejected_fp"}
)
_SEVERITY_TO_LSP: dict[str, int] = {
    "critical": 1,  # Error
    "high": 1,  # Error
    "medium": 2,  # Warning
    "low": 3,  # Information
    "info": 4,  # Hint
}
_SEVERITY_TO_VSCODE: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "info",
    "info": "info",
}
_VSCODE_PROBLEM_MATCHER: dict[str, Any] = {
    "owner": "shadowlens",
    "fileLocation": ["relative", "${workspaceFolder}"],
    "pattern": {
        "regexp": r"^(.+):(\d+):(\d+):\s+(error|warning|info)\s+\[([^\]]+)\]\s+(.*)$",
        "file": 1,
        "line": 2,
        "column": 3,
        "severity": 4,
        "code": 5,
        "message": 6,
    },
}


def _positive_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value
    return None


def _safe_rel_path(raw: Any) -> str:
    if not raw:
        return ""
    text = str(raw).strip().replace("\\", "/")
    if not text or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return ""
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if text.startswith("/") or _URI_SCHEME_RE.match(text):
        return ""
    norm = normalize_rel_path(text)
    if not norm or norm == ".." or norm.startswith("../") or "/../" in norm:
        return ""
    if _URI_SCHEME_RE.match(norm):
        return ""
    return norm


def _path_to_file_uri(rel_path: str) -> str:
    if not rel_path:
        return ""
    encoded = urllib.parse.quote(rel_path, safe="/-._~")
    return f"file:///{encoded}"


def _extract_meta(item: Any, key: str) -> Any:
    direct = get_field(item, key)
    if direct is not None:
        return direct
    va = get_field(item, "verification_artifact")
    if isinstance(va, Mapping) and va.get(key) is not None:
        return va.get(key)
    meta = get_field(item, "finding_metadata")
    if isinstance(meta, Mapping):
        return meta.get(key)
    return None


def _is_suppressed(item: Any) -> bool:
    if get_field(item, "suppressed") is True:
        return True
    raw_status = get_field(item, "status")
    status = str(getattr(raw_status, "value", raw_status) or "").strip().lower()
    if status in _EXCLUDED_STATUSES:
        return True
    raw_verdict = get_field(item, "critic_verdict")
    verdict = str(getattr(raw_verdict, "value", raw_verdict) or "").strip().lower()
    return verdict == "rejected_fp"


def _parse_sequence_field(raw: Any) -> list[Any]:
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped.startswith("["):
            return []
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return []
        return parsed if isinstance(parsed, list) else []
    if isinstance(raw, list | tuple):
        return list(raw)
    return []


def _extract_code(item: Any) -> str:
    cwe_norm = normalize_cwe(get_field(item, "cwe_id"))
    if cwe_norm:
        return cwe_norm.upper()
    raw_rule = (
        get_field(item, "rule_id")
        or get_field(item, "rule")
        or get_field(item, "vulnerability_type")
        or get_field(item, "issue_type")
        or get_field(item, "category")
    )
    rule_text = str(raw_rule or "").strip()
    if rule_text.lower().startswith("shadowlens/"):
        rule_text = rule_text[len("shadowlens/") :]
    slug = _NON_SLUG_RE.sub("-", rule_text.lower()).strip("-")
    if slug:
        return f"shadowlens/{slug}"
    return "shadowlens/security-finding"


def _extract_proof_tier(item: Any) -> str | None:
    raw = _extract_meta(item, "proof_tier") or _extract_meta(item, "verification_tier")
    if raw is None:
        return None
    text = str(getattr(raw, "value", raw) or "").strip()
    return text or None


def _build_message(item: Any, code: str) -> str:
    title = str(get_field(item, "title") or get_field(item, "message") or code).strip()
    description = str(get_field(item, "description") or "").strip()
    if description and description != title:
        return f"{title}: {description}"
    return title


def _build_lsp_range(item: Any) -> dict[str, dict[str, int]]:
    start_line_1 = _positive_int(get_field(item, "line_start") or get_field(item, "line_number") or get_field(item, "line")) or 1
    end_line_1 = _positive_int(get_field(item, "line_end")) or start_line_1
    if end_line_1 < start_line_1:
        end_line_1 = start_line_1

    start_col_1 = _positive_int(
        get_field(item, "column_start") or get_field(item, "column_number") or get_field(item, "col")
    ) or 1
    end_col_1 = _positive_int(get_field(item, "column_end"))
    if end_col_1 is None:
        end_col_1 = start_col_1
    elif end_line_1 == start_line_1 and end_col_1 < start_col_1:
        end_col_1 = start_col_1

    return {
        "start": {"line": start_line_1 - 1, "character": start_col_1 - 1},
        "end": {"line": end_line_1 - 1, "character": end_col_1 - 1},
    }


def _build_related_information(item: Any, fallback_uri: str) -> list[dict[str, Any]]:
    raw_steps = (
        _extract_meta(item, "step_locations")
        or _extract_meta(item, "evidence_chain")
        or _extract_meta(item, "dataflow_path")
        or _extract_meta(item, "hops")
    )
    entries = _parse_sequence_field(raw_steps)
    related: list[dict[str, Any]] = []
    total = len(entries)
    for idx, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            continue
        rel_file = _safe_rel_path(entry.get("file") or entry.get("file_path"))
        uri = _path_to_file_uri(rel_file) if rel_file else fallback_uri
        if not uri:
            continue
        line_1 = _positive_int(entry.get("line") or entry.get("line_start")) or 1
        col_1 = _positive_int(entry.get("column") or entry.get("column_start")) or 1
        role = str(entry.get("role") or "").strip() or (
            "source" if idx == 0 else ("sink" if idx == total - 1 else "propagator")
        )
        parts = [f"step {idx + 1}: {role}"]
        symbol = str(entry.get("symbol") or entry.get("name") or entry.get("symbol_id") or "").strip()
        if symbol:
            parts.append(symbol)
        access_path = str(entry.get("access_path") or "").strip()
        if access_path:
            parts.append(f"access_path={access_path}")
        dispatch_kind = str(entry.get("dispatch_kind") or entry.get("edge_kind") or "").strip()
        if dispatch_kind:
            parts.append(f"dispatch_kind={dispatch_kind}")
        snippet = str(entry.get("snippet") or entry.get("code_snippet") or "").strip()
        if snippet:
            parts.append(snippet.replace("\r", " ").replace("\n", " "))
        pos = {"line": line_1 - 1, "character": col_1 - 1}
        related.append(
            {
                "location": {
                    "uri": uri,
                    "range": {"start": pos, "end": dict(pos)},
                },
                "message": " | ".join(parts),
            }
        )
    return related


def _extract_verified_patch_diff(item: Any) -> str | None:
    pv = _extract_meta(item, "patch_verification")
    vr = get_field(item, "verification_result")
    if not isinstance(pv, Mapping) and isinstance(vr, Mapping):
        cand_pv = vr.get("patch_verification")
        if isinstance(cand_pv, Mapping):
            pv = cand_pv
    if not isinstance(pv, Mapping):
        return None
    pv_status = str(pv.get("patch_status") or pv.get("status") or "").strip().lower()
    if pv_status != "patch_verified":
        return None
    for candidate in (
        pv.get("applied_diff"),
        pv.get("fix_diff"),
        get_field(item, "fix_diff"),
        get_field(item, "fix_code"),
    ):
        if isinstance(candidate, str) and "@@ " in candidate:
            return candidate
    return None


def _strip_diff_prefix(raw_header_path: str) -> str:
    token = raw_header_path.strip().split("\t", 1)[0].strip()
    if not token or token == "/dev/null":
        return ""
    if token.startswith(("a/", "b/")):
        token = token[2:]
    return _safe_rel_path(token)


def _flush_hunk_span(
    edits: list[dict[str, Any]],
    *,
    span_start: int | None,
    removed_count: int,
    added_lines: list[str],
) -> None:
    if span_start is None:
        return
    edits.append(
        {
            "range": {
                "start": {"line": span_start, "character": 0},
                "end": {"line": span_start + removed_count, "character": 0},
            },
            "newText": "".join(f"{line}\n" for line in added_lines),
        }
    )


def _parse_unified_diff_to_changes(patch_text: str, *, fallback_rel_path: str) -> dict[str, list[dict[str, Any]]]:
    normalized = patch_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    changes: dict[str, list[dict[str, Any]]] = {}

    current_old_path = ""
    current_rel_path = fallback_rel_path
    in_hunk = False
    orig_line = 0
    old_remaining = 0
    new_remaining = 0
    span_start: int | None = None
    removed_count = 0
    added_lines: list[str] = []

    def _flush() -> None:
        nonlocal span_start, removed_count, added_lines
        if span_start is None or not current_rel_path:
            span_start = None
            removed_count = 0
            added_lines = []
            return
        uri = _path_to_file_uri(current_rel_path)
        _flush_hunk_span(
            changes.setdefault(uri, []),
            span_start=span_start,
            removed_count=removed_count,
            added_lines=added_lines,
        )
        span_start = None
        removed_count = 0
        added_lines = []

    for idx, line in enumerate(lines):
        if in_hunk:
            is_new_file = line.startswith("diff --git ") or (
                line.startswith("--- ")
                and idx + 1 < len(lines)
                and lines[idx + 1].startswith("+++ ")
            )
            if (old_remaining == 0 and new_remaining == 0) or is_new_file:
                _flush()
                in_hunk = False
                if line.startswith("diff --git "):
                    current_old_path = ""
                    current_rel_path = ""

        if not in_hunk:
            if line.startswith("--- "):
                current_old_path = _strip_diff_prefix(line[4:])
                continue
            if line.startswith("+++ "):
                raw_new = line[4:].strip().split("\t", 1)[0].strip()
                if raw_new == "/dev/null":
                    current_rel_path = current_old_path
                else:
                    current_rel_path = _strip_diff_prefix(raw_new)
                continue
            hunk_match = _HUNK_HEADER_RE.match(line)
            if hunk_match:
                old_start = int(hunk_match.group(1))
                old_count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
                new_count = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
                orig_line = max(old_start, 0) if old_count == 0 else max(old_start - 1, 0)
                old_remaining = old_count
                new_remaining = new_count
                in_hunk = True
                continue
            continue

        if line.startswith("\\"):
            continue
        if line.startswith("@@ ") and _HUNK_HEADER_RE.match(line):
            _flush()
            hunk_match = _HUNK_HEADER_RE.match(line)
            assert hunk_match is not None
            old_start = int(hunk_match.group(1))
            old_count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            new_count = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
            orig_line = max(old_start, 0) if old_count == 0 else max(old_start - 1, 0)
            old_remaining = old_count
            new_remaining = new_count
            continue
        if line.startswith(" "):
            _flush()
            orig_line += 1
            old_remaining = max(old_remaining - 1, 0)
            new_remaining = max(new_remaining - 1, 0)
        elif line == "" and old_remaining > 0 and new_remaining > 0:
            _flush()
            orig_line += 1
            old_remaining -= 1
            new_remaining -= 1
        elif line.startswith("-"):
            if span_start is None:
                span_start = orig_line
            removed_count += 1
            orig_line += 1
            old_remaining = max(old_remaining - 1, 0)
        elif line.startswith("+"):
            if span_start is None:
                span_start = orig_line
            added_lines.append(line[1:])
            new_remaining = max(new_remaining - 1, 0)
        elif line == "" and old_remaining == 0 and new_remaining == 0:
            _flush()
            in_hunk = False

    _flush()
    return {uri: edits for uri, edits in changes.items() if edits}


def _redact_mapping(value: Mapping[Any, Any]) -> dict[str, Any]:
    return {
        (redact_secrets(k) if isinstance(k, str) else k): _redact_tree(v)
        for k, v in value.items()
    }


def _redact_tree(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, Mapping):
        return _redact_mapping(value)
    if isinstance(value, list | tuple):
        return [_redact_tree(v) for v in value]
    return value


def _export_lsp(
    findings: Iterable[Any],
    *,
    task_id: str | None,
    source_name: str,
) -> dict[str, Any]:
    diagnostics: list[dict[str, Any]] = []
    diagnostics_by_uri: dict[str, list[dict[str, Any]]] = {}
    code_actions: list[dict[str, Any]] = []
    counts = {"error": 0, "warning": 0, "info": 0, "hint": 0, "with_related_info": 0, "with_quickfix": 0}
    sev_count_key = {1: "error", 2: "warning", 3: "info", 4: "hint"}

    for item in findings:
        if _is_suppressed(item):
            continue
        rel_path = _safe_rel_path(get_field(item, "file_path"))
        uri = _path_to_file_uri(rel_path)
        if not uri:
            continue

        severity_label = normalize_severity(get_field(item, "severity"))
        lsp_severity = _SEVERITY_TO_LSP[severity_label]
        code = _extract_code(item)
        message = _build_message(item, code)
        lsp_range = _build_lsp_range(item)
        related = _build_related_information(item, uri)
        proof_tier = _extract_proof_tier(item)
        raw_domain = _extract_meta(item, "issue_domain")
        issue_domain = classify_finding_domain(
            {
                **({"issue_domain": raw_domain} if raw_domain is not None else {}),
                "vulnerability_type": get_field(item, "vulnerability_type") or get_field(item, "category") or "",
            }
        )
        finding_id = str(get_field(item, "id") or get_field(item, "finding_id") or "").strip() or None
        verified_diff = _extract_verified_patch_diff(item)

        diag_data: dict[str, Any] = {
            "severity_label": severity_label,
            "issue_domain": issue_domain,
        }
        if finding_id:
            diag_data["finding_id"] = finding_id
        if proof_tier:
            diag_data["proof_tier"] = proof_tier
        cwe_norm = normalize_cwe(get_field(item, "cwe_id"))
        if cwe_norm:
            diag_data["cwe_id"] = cwe_norm.upper()
        if verified_diff is not None:
            diag_data["patch_status"] = "patch_verified"

        diagnostic: dict[str, Any] = {
            "uri": uri,
            "range": lsp_range,
            "severity": lsp_severity,
            "code": code,
            "source": source_name,
            "message": message,
            "relatedInformation": related,
            "data": diag_data,
        }
        diagnostics.append(diagnostic)

        # Standard textDocument/publishDiagnostics payload omits duplicate `uri` inside entry.
        pub_diag = {k: v for k, v in diagnostic.items() if k != "uri"}
        diagnostics_by_uri.setdefault(uri, []).append(pub_diag)

        counts[sev_count_key[lsp_severity]] += 1
        if related:
            counts["with_related_info"] += 1

        if verified_diff is not None:
            changes = _parse_unified_diff_to_changes(verified_diff, fallback_rel_path=rel_path)
            if changes:
                short_title = str(get_field(item, "title") or code).strip()
                if len(short_title) > 120:
                    short_title = short_title[:117] + "..."
                code_actions.append(
                    {
                        "title": f"{source_name}: Apply verified fix for {short_title}",
                        "kind": "quickfix",
                        "isPreferred": True,
                        "diagnostics": [pub_diag],
                        "edit": {"changes": changes},
                    }
                )
                counts["with_quickfix"] += 1

    return _redact_mapping(
        {
            "schema": LSP_SCHEMA,
            "format": "lsp",
            "task_id": task_id,
            "source": source_name,
            "total_findings": len(diagnostics),
            "summary": counts,
            "diagnostics": diagnostics,
            "diagnostics_by_uri": diagnostics_by_uri,
            "code_actions": code_actions,
        }
    )


def _export_vscode_matcher(
    findings: Iterable[Any],
    *,
    task_id: str | None,
    source_name: str,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for item in findings:
        if _is_suppressed(item):
            continue
        rel_path = _safe_rel_path(get_field(item, "file_path"))
        if not rel_path:
            continue
        line_1 = _positive_int(
            get_field(item, "line_start") or get_field(item, "line_number") or get_field(item, "line")
        ) or 1
        col_1 = _positive_int(
            get_field(item, "column_start") or get_field(item, "column_number") or get_field(item, "col")
        ) or 1
        severity_label = normalize_severity(get_field(item, "severity"))
        code = _extract_code(item)
        message = _build_message(item, code).replace("\r", " ").replace("\n", " ")
        entries.append(
            {
                "file": rel_path,
                "line": line_1,
                "col": col_1,
                "severity": _SEVERITY_TO_VSCODE[severity_label],
                "code": code,
                "message": message,
                "proof_tier": _extract_proof_tier(item),
            }
        )

    return _redact_mapping(
        {
            "schema": VSCODE_MATCHER_SCHEMA,
            "format": "vscode_matcher",
            "task_id": task_id,
            "source": source_name,
            "total_entries": len(entries),
            "entries": entries,
            "problem_matcher": _VSCODE_PROBLEM_MATCHER,
        }
    )


def export_ide_diagnostics(
    findings: Iterable[Any],
    *,
    format: Literal["lsp", "vscode_matcher"] = "lsp",
    task_id: str | None = None,
    source_name: str = "ShadowLens",
) -> dict[str, Any]:
    """Export findings as redacted LSP Diagnostics/CodeActions or VS Code problem matcher entries."""
    fmt = str(format or "").strip().lower()
    if fmt == "lsp":
        return _export_lsp(findings, task_id=task_id, source_name=source_name)
    if fmt == "vscode_matcher":
        return _export_vscode_matcher(findings, task_id=task_id, source_name=source_name)
    raise ValueError(
        f"Unsupported IDE diagnostics format: {format!r} (expected 'lsp' or 'vscode_matcher')."
    )
