"""Privacy-redacted SARIF 2.1.0 exporter for audit and agent findings."""

from __future__ import annotations

import json
import math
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
from app.utils.redaction import _CREDENTIAL_KEY, _REDACTED, redact_secrets

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_VERSION = "2.1.0"
_INFORMATION_URI = "https://github.com/XavierJu007/DeepAudit"
_NON_SLUG_RE = re.compile(r"[^a-z0-9]+")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _safe_sarif_rel_path(raw: Any) -> str:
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
    va = get_field(item, "verification_artifact")
    if isinstance(va, Mapping) and va.get(key) is not None:
        return va.get(key)
    meta = get_field(item, "finding_metadata")
    if isinstance(meta, Mapping):
        return meta.get(key)
    return None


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


def _extract_step_locations(item: Any) -> list[dict[str, Any]]:
    raw_steps = (
        _extract_meta(item, "step_locations")
        or _extract_meta(item, "evidence_chain")
        or _extract_meta(item, "dataflow_path")
        or _extract_meta(item, "hops")
    )
    steps: list[dict[str, Any]] = []
    for entry in _parse_sequence_field(raw_steps):
        if not isinstance(entry, Mapping):
            continue
        rel_file = _safe_sarif_rel_path(entry.get("file") or entry.get("file_path"))
        line = _positive_int(entry.get("line") or entry.get("line_start"))
        symbol = str(entry.get("symbol") or entry.get("name") or entry.get("symbol_id") or "").strip()
        role = str(entry.get("role") or "").strip()
        access_path = str(entry.get("access_path") or "").strip()
        dispatch_kind = str(entry.get("dispatch_kind") or entry.get("edge_kind") or "").strip()
        snippet = str(entry.get("snippet") or entry.get("code_snippet") or "")
        if not (rel_file or symbol or role):
            continue
        steps.append(
            {
                "file": rel_file,
                "line": line,
                "symbol": symbol,
                "role": role,
                "access_path": access_path,
                "dispatch_kind": dispatch_kind,
                "snippet": snippet,
            }
        )
    return steps


def _build_code_flows(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    if not steps:
        return None
    thread_locations: list[dict[str, Any]] = []
    total = len(steps)
    for idx, step in enumerate(steps):
        role = step["role"] or (
            "source" if idx == 0 else ("sink" if idx == total - 1 else "propagator")
        )
        msg_parts = [role]
        if step["symbol"]:
            msg_parts.append(step["symbol"])
        if step["access_path"]:
            msg_parts.append(f"access_path={step['access_path']}")
        if step["dispatch_kind"]:
            msg_parts.append(f"dispatch_kind={step['dispatch_kind']}")
        location_obj: dict[str, Any] = {"message": {"text": " | ".join(msg_parts)}}
        if step["file"]:
            phys: dict[str, Any] = {"artifactLocation": {"uri": step["file"]}}
            if step["line"] is not None or step["snippet"]:
                reg: dict[str, Any] = {"startLine": step["line"] or 1}
                if step["snippet"]:
                    reg["snippet"] = {"text": step["snippet"]}
                phys["region"] = reg
            location_obj["physicalLocation"] = phys
        thread_locations.append({"location": location_obj, "nestingLevel": 0})
    if not thread_locations:
        return None
    return [{"threadFlows": [{"locations": thread_locations}]}]


def _extract_verified_fix_payload(item: Any) -> tuple[str | None, str, bool]:
    pv = _extract_meta(item, "patch_verification")
    vr = get_field(item, "verification_result")
    if not isinstance(pv, Mapping) and isinstance(vr, Mapping):
        cand_pv = vr.get("patch_verification")
        if isinstance(cand_pv, Mapping):
            pv = cand_pv
    if isinstance(pv, Mapping):
        pv_status = str(pv.get("patch_status") or pv.get("status") or "").strip().lower()
        applied_diff = pv.get("applied_diff") or pv.get("fix_diff")
        if pv_status == "patch_verified" and isinstance(applied_diff, str) and applied_diff.strip():
            return applied_diff.strip(), "Verified patch unified diff", True
        if pv_status:
            return None, "", False
    fix_diff = get_field(item, "fix_diff")
    if isinstance(fix_diff, str) and fix_diff.strip():
        return fix_diff.strip(), "", False
    fix_code = get_field(item, "fix_code")
    if isinstance(fix_code, str) and fix_code.strip():
        return fix_code, "", False
    return None, "", False


_V31_PROOF_KEYS: tuple[str, ...] = (
    "oast_proof",
    "symbolic_proof",
    "native_crash_proof",
    "redos_proof",
    "browser_proof",
    "fuzz_proof",
    "topology_proof",
)


def _extract_v31_proof_properties(item: Any) -> dict[str, Any]:
    proofs: dict[str, Any] = {}
    for key in _V31_PROOF_KEYS:
        val = _extract_meta(item, key)
        if key == "browser_proof" and val is None:
            val = _extract_meta(item, "browser_live_proof")
        if isinstance(val, Mapping):
            proofs[key] = dict(val)
    return proofs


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


def _redact_mapping(
    value: Mapping[Any, Any], *, parent_key: str | None = None
) -> dict[str, Any]:
    name = value.get("name")
    sensitive_header = isinstance(name, str) and bool(_CREDENTIAL_KEY.search(name))
    out: dict[Any, Any] = {}
    for k, v in value.items():
        clean_k = redact_secrets(k) if isinstance(k, str) else k
        is_oast_canary = (
            parent_key == "oast_proof" and isinstance(k, str) and k.lower() == "token"
        )
        if is_oast_canary:
            out[clean_k] = _redact_tree(v)
        elif (isinstance(k, str) and _CREDENTIAL_KEY.search(k)) or (
            k == "value" and sensitive_header
        ):
            out[clean_k] = _REDACTED
        else:
            out[clean_k] = _redact_tree(v, parent_key=k if isinstance(k, str) else None)
    return out


def _redact_tree(value: Any, *, parent_key: str | None = None) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return _redact_mapping(value, parent_key=parent_key)
    if isinstance(value, list | tuple):
        if len(value) == 2 and isinstance(value[0], str) and _CREDENTIAL_KEY.search(value[0]):
            return [redact_secrets(value[0]), _REDACTED]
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

        rel_path = _safe_sarif_rel_path(get_field(item, "file_path"))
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

        v31_proofs = _extract_v31_proof_properties(item)
        props: dict[str, Any] = {
            "severity": severity,
            "issue_domain": issue_domain,
            "grounding_status": _extract_meta(item, "grounding_status"),
            "critic_verdict": get_field(item, "critic_verdict"),
            "counter_evidence": get_field(item, "counter_evidence"),
            "reachability": _extract_meta(item, "reachability"),
            "verification_tier": get_field(item, "verification_tier"),
        }
        props.update(v31_proofs)

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message_text},
            "partialFingerprints": {"primaryLocationLineHash": fingerprint},
            "properties": props,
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

        code_flows = _build_code_flows(_extract_step_locations(item))
        if code_flows is not None:
            result["codeFlows"] = code_flows

        fix_payload, verified_label, is_fix_verified = _extract_verified_fix_payload(item)
        if fix_payload and rel_path:
            fix_desc = str(
                get_field(item, "fix_description") or get_field(item, "suggestion") or verified_label
            ).strip()
            deleted_region: dict[str, Any] = {
                "startLine": region["startLine"] if region is not None else 1
            }
            if region is not None and "endLine" in region:
                deleted_region["endLine"] = region["endLine"]
            desc_text = f"{fix_desc}\n\n{fix_payload}" if fix_desc else fix_payload
            result["fixes"] = [
                {
                    "description": {"text": desc_text},
                    "properties": {"patch_verified": is_fix_verified},
                    "artifactChanges": [
                        {
                            "artifactLocation": {"uri": rel_path},
                            "replacements": [
                                {
                                    "deletedRegion": deleted_region,
                                    "insertedContent": {"text": fix_payload},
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
    return _redact_mapping(sarif_doc)
