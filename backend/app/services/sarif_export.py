"""Privacy-redacted SARIF 2.1.0 exporter for audit and agent findings."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any, Literal

from app.services.audit_engine.audit_domain import classify_finding_domain
from app.services.finding_diff import (
    compute_finding_fingerprint,
    get_field,
    normalize_cwe,
    normalize_rel_path,
    normalize_severity,
)
from app.utils.redaction import redact_secrets

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_VERSION = "2.1.0"
_INFORMATION_URI = "https://github.com/XavierJu007/DeepAudit"
_NON_SLUG_RE = re.compile(r"[^a-z0-9]+")

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _positive_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value
    return None


def _extract_meta(item: Any, key: str) -> Any:
    direct = get_field(item, key)
    if direct is not None:
        return direct
    meta = get_field(item, "finding_metadata")
    if isinstance(meta, Mapping):
        return meta.get(key)
    return None


def _rule_id_and_label(item: Any, kind: Literal["audit", "agent"]) -> tuple[str, str, str]:
    category = (
        get_field(item, "vulnerability_type") if kind == "agent" else get_field(item, "issue_type")
    ) or get_field(item, "category")
    cwe_norm = normalize_cwe(get_field(item, "cwe_id"))
    raw_label = str(category).strip() if category else (cwe_norm.upper() if cwe_norm else "")
    slug = _NON_SLUG_RE.sub("-", raw_label.lower()).strip("-") or "security-finding"
    return f"shadowlens/{slug}", raw_label or "Security finding", cwe_norm


def _parse_context_region(raw_context: Any) -> dict[str, Any] | None:
    if not raw_context:
        return None
    if isinstance(raw_context, str):
        try:
            parsed = json.loads(raw_context)
        except ValueError:
            return None
    elif isinstance(raw_context, Mapping):
        parsed = raw_context
    else:
        return None

    if not isinstance(parsed, Mapping):
        return None

    lines = parsed.get("lines")
    text_lines: list[str] = []
    first_line: int | None = None
    if isinstance(lines, list):
        for entry in lines:
            if isinstance(entry, Mapping):
                if first_line is None:
                    first_line = _positive_int(entry.get("line"))
                text_lines.append(str(entry.get("text", "")))

    start_line = _positive_int(parsed.get("start_line")) or first_line
    if start_line is None:
        return None

    region: dict[str, Any] = {"startLine": start_line}
    end_line = _positive_int(parsed.get("end_line"))
    if end_line is not None and end_line >= start_line:
        region["endLine"] = end_line
    elif text_lines:
        region["endLine"] = start_line + len(text_lines) - 1

    if text_lines:
        region["snippet"] = {"text": "\n".join(text_lines)}
    return region


def _build_region(item: Any, kind: Literal["audit", "agent"]) -> dict[str, Any] | None:
    start_line = _positive_int(
        get_field(item, "line_start") if kind == "agent" else get_field(item, "line_number")
    )
    end_line = _positive_int(get_field(item, "line_end"))
    start_col = _positive_int(
        get_field(item, "column_start") if kind == "agent" else get_field(item, "column_number")
    )
    end_col = _positive_int(get_field(item, "column_end")) if kind == "agent" else None
    snippet = get_field(item, "code_snippet")
    snippet_text = str(snippet) if snippet else ""

    if start_line is None and end_line is None and not snippet_text:
        return None

    region: dict[str, Any] = {"startLine": start_line or 1}
    if end_line is not None and end_line >= region["startLine"]:
        region["endLine"] = end_line
    if start_col is not None:
        region["startColumn"] = start_col
    if end_col is not None and (start_col is None or end_col >= start_col):
        region["endColumn"] = end_col
    if snippet_text:
        region["snippet"] = {"text": snippet_text}
    return region


def _redact_tree(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, Mapping):
        return {
            redact_secrets(k) if isinstance(k, str) else k: _redact_tree(v)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [_redact_tree(v) for v in value]
    return value


def export_task_sarif(
    task: Any,
    items: Iterable[Any],
    *,
    kind: Literal["audit", "agent"],
    tool_version: str = "4.0.5",
    suppressed_map: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Export audit issues or agent findings as a redacted SARIF 2.1.0 document."""
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    results: list[dict[str, Any]] = []

    for item in items:
        rule_id, rule_label, cwe_norm = _rule_id_and_label(item, kind)
        severity = normalize_severity(get_field(item, "severity"))
        level = _SEVERITY_TO_LEVEL[severity]

        title = str(get_field(item, "title") or get_field(item, "message") or rule_label).strip()
        description = str(get_field(item, "description") or "").strip()
        message_text = f"{title}: {description}" if description and description != title else title

        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            tags = ["security", "shadowlens"]
            rule_props: dict[str, Any] = {"tags": tags, "precision": "medium"}
            if cwe_norm:
                tags.append(f"external/cwe/{cwe_norm}")
                rule_props["cwe"] = cwe_norm.upper()
            rules.append(
                {
                    "id": rule_id,
                    "shortDescription": {"text": rule_label},
                    "fullDescription": {"text": description or title or rule_label},
                    "defaultConfiguration": {"level": level},
                    "properties": rule_props,
                }
            )

        rel_path = normalize_rel_path(get_field(item, "file_path"))
        category = (
            get_field(item, "vulnerability_type")
            if kind == "agent"
            else get_field(item, "issue_type")
        ) or get_field(item, "category")
        raw_issue_domain = _extract_meta(item, "issue_domain")
        issue_domain = classify_finding_domain(
            {
                **({"issue_domain": raw_issue_domain} if raw_issue_domain is not None else {}),
                "vulnerability_type": category or "",
            }
        )
        fp_item = {
            "file_path": rel_path,
            "category": category,
            "cwe_id": get_field(item, "cwe_id"),
            "code_snippet": get_field(item, "code_snippet"),
            "title": title,
        }
        fingerprint = compute_finding_fingerprint(fp_item)

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message_text},
            "partialFingerprints": {"primaryLocationLineHash": fingerprint},
            "properties": {
                "severity": severity,
                "issue_domain": issue_domain,
                "grounding_status": _extract_meta(item, "grounding_status"),
                "critic_verdict": get_field(item, "critic_verdict"),
                "counter_evidence": get_field(item, "counter_evidence"),
                "reachability": _extract_meta(item, "reachability"),
                "verification_tier": get_field(item, "verification_tier"),
            },
        }
        if suppressed_map and fingerprint in suppressed_map:
            rule = suppressed_map[fingerprint]
            justification = str(
                rule.get("reason") or rule.get("status") or "Suppressed by project rule"
            ).strip()
            result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": justification,
                }
            ]

        region = _build_region(item, kind)
        context_region = _parse_context_region(get_field(item, "code_context"))
        if rel_path:
            phys_loc: dict[str, Any] = {"artifactLocation": {"uri": rel_path}}
            if region is not None:
                phys_loc["region"] = region
            if context_region is not None:
                phys_loc["contextRegion"] = context_region
            result["locations"] = [{"physicalLocation": phys_loc}]

        fix_code = get_field(item, "fix_code")
        if isinstance(fix_code, str) and fix_code.strip() and rel_path:
            fix_desc = str(
                get_field(item, "fix_description") or get_field(item, "suggestion") or ""
            ).strip()
            deleted_region: dict[str, Any] = {
                "startLine": region["startLine"] if region is not None else 1
            }
            if region is not None and "endLine" in region:
                deleted_region["endLine"] = region["endLine"]
            desc_text = f"{fix_desc}\n\n{fix_code}" if fix_desc else fix_code
            result["fixes"] = [
                {
                    "description": {"text": desc_text},
                    "artifactChanges": [
                        {
                            "artifactLocation": {"uri": rel_path},
                            "replacements": [
                                {
                                    "deletedRegion": deleted_region,
                                    "insertedContent": {"text": fix_code},
                                }
                            ],
                        }
                    ],
                }
            ]

        results.append(result)

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "ShadowLens",
                "version": tool_version,
                "informationUri": _INFORMATION_URI,
                "rules": rules,
            }
        },
        "results": results,
    }
    task_id = get_field(task, "id")
    if task_id:
        run["automationDetails"] = {"id": f"shadowlens/{kind}/{task_id}"}

    sarif_doc = {
        "$schema": _SARIF_SCHEMA,
        "version": _SARIF_VERSION,
        "runs": [run],
    }
    return _redact_tree(sarif_doc)
