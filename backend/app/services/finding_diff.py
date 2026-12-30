"""Structural finding fingerprinting and baseline-vs-current diffing."""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections import defaultdict, deque
from collections.abc import Collection, Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from app.services.audit_engine.audit_domain import (
    ISSUE_DOMAINS,
    classify_finding_domain,
    normalize_audit_domain,
    normalize_issue_domain,
)
from app.utils.redaction import redact_secrets

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

_LINE_PREFIX_RE = re.compile(r"^\s*(?:\d+\s*\|\s?|\d+\s*->\s?|L?\d+\s*:\s+)")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/|<!--.*?-->", re.S)
_LINE_COMMENT_RE = re.compile(r"(?:(?<!:)//[^\r\n]*|(?:^|[ \t])#[^\r\n]*)", re.M)
_WHITESPACE_RE = re.compile(r"\s+")
_SLUG_RE = re.compile(r"[\s-]+")
_CWE_RE = re.compile(r"(?:cwe[-_\s]*)?(\d+)", re.I)


def get_field(item: Any, key: str, default: Any = None) -> Any:
    """Read a field from a Mapping or ORM object."""
    if isinstance(item, Mapping):
        return item.get(key, default)
    return getattr(item, key, default)


def normalize_rel_path(path: str | None) -> str:
    """Normalize a file path to a clean POSIX relative path."""
    if not path:
        return ""
    norm = str(path).replace("\\", "/").strip()
    if not norm:
        return ""
    norm = norm.removeprefix("/workspace/")
    norm = posixpath.normpath(norm)
    while norm.startswith("./"):
        norm = norm[2:]
    if norm == ".":
        return ""
    return norm.lstrip("/")


def normalize_severity(severity: str | None) -> str:
    """Normalize severity to lowercase, defaulting missing/unknown values to info."""
    if not severity:
        return "info"
    value = str(severity).strip().lower()
    return value if value in SEVERITIES else "info"


def normalize_cwe(cwe_id: str | None) -> str:
    """Normalize CWE identifiers (e.g. 'CWE-89', '89') to 'cwe-89'."""
    if not cwe_id:
        return ""
    text = str(cwe_id).strip()
    match = _CWE_RE.fullmatch(text)
    if match:
        return f"cwe-{match.group(1)}"
    return _SLUG_RE.sub("-", text.lower()).strip("-")


def _normalize_category(value: str | None) -> str:
    if not value:
        return ""
    return _SLUG_RE.sub("_", str(value).strip().lower()).strip("_")


def _normalize_code_signature(snippet: str | None) -> str:
    if not snippet:
        return ""
    text = _BLOCK_COMMENT_RE.sub(" ", snippet)
    text = _LINE_COMMENT_RE.sub("", text)
    lines = text.splitlines()
    non_empty = [line for line in lines if line.strip()]
    if non_empty and all(_LINE_PREFIX_RE.match(line) for line in non_empty):
        lines = [_LINE_PREFIX_RE.sub("", line, count=1) for line in lines]
    return _WHITESPACE_RE.sub(" ", "\n".join(lines)).strip()


def _redact_optional(text: Any) -> str | None:
    if text is None:
        return None
    value = str(text)
    return redact_secrets(value) if value else None


def _extract_metadata_field(item: Any, key: str) -> Any:
    direct = get_field(item, key)
    if direct is not None:
        return direct
    meta = get_field(item, "finding_metadata")
    if isinstance(meta, Mapping):
        return meta.get(key)
    return None


def compute_finding_fingerprint(item: Mapping[str, Any]) -> str:
    """Compute a line-shift-stable SHA-256 fingerprint (32 hex chars)."""
    rel_path = normalize_rel_path(get_field(item, "file_path")).lower()
    raw_category = (
        get_field(item, "category")
        or get_field(item, "vulnerability_type")
        or get_field(item, "issue_type")
    )
    category = _normalize_category(raw_category)
    cwe = normalize_cwe(get_field(item, "cwe_id"))

    raw_snippet = _redact_optional(get_field(item, "code_snippet"))
    signature = _normalize_code_signature(raw_snippet)
    if not signature:
        fallback = (
            _redact_optional(get_field(item, "title"))
            or _redact_optional(get_field(item, "message"))
            or _redact_optional(get_field(item, "description"))
            or ""
        )
        signature = _WHITESPACE_RE.sub(" ", fallback).strip().lower()

    payload = "|".join((rel_path, category, cwe, signature))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _resolve_issue_domain(item: Any, category: str | None) -> str:
    raw = _extract_metadata_field(item, "issue_domain")
    if raw is not None and str(raw).strip():
        return normalize_issue_domain(raw)
    return classify_finding_domain({"vulnerability_type": category or ""})


def normalize_audit_issue(issue: Any) -> dict[str, Any]:
    """Convert an AuditIssue ORM row or dict into the uniform diff summary dict."""
    raw_title = (
        get_field(issue, "title")
        or get_field(issue, "message")
        or get_field(issue, "issue_type")
        or ""
    )
    title = redact_secrets(str(raw_title)) if raw_title else ""
    snippet = _redact_optional(get_field(issue, "code_snippet"))
    category = get_field(issue, "issue_type") or get_field(issue, "category")
    cwe_id = get_field(issue, "cwe_id")
    file_path = normalize_rel_path(get_field(issue, "file_path"))

    summary: dict[str, Any] = {
        "id": get_field(issue, "id"),
        "title": title,
        "severity": normalize_severity(get_field(issue, "severity")),
        "category": category,
        "cwe_id": cwe_id,
        "file_path": file_path,
        "line_start": get_field(issue, "line_number"),
        "line_end": get_field(issue, "line_end"),
        "status": get_field(issue, "status"),
        "grounding_status": get_field(issue, "grounding_status"),
        "critic_verdict": get_field(issue, "critic_verdict"),
        "code_snippet": snippet,
        "issue_domain": _resolve_issue_domain(issue, category),
    }
    summary["fingerprint"] = compute_finding_fingerprint(summary)
    return summary


def normalize_agent_finding(finding: Any) -> dict[str, Any]:
    """Convert an AgentFinding ORM row or dict into the uniform diff summary dict."""
    raw_title = (
        get_field(finding, "title")
        or get_field(finding, "description")
        or get_field(finding, "vulnerability_type")
        or ""
    )
    title = redact_secrets(str(raw_title)) if raw_title else ""
    snippet = _redact_optional(get_field(finding, "code_snippet"))
    category = get_field(finding, "vulnerability_type") or get_field(finding, "category")
    cwe_id = get_field(finding, "cwe_id")
    file_path = normalize_rel_path(get_field(finding, "file_path"))

    summary: dict[str, Any] = {
        "id": get_field(finding, "id"),
        "title": title,
        "severity": normalize_severity(get_field(finding, "severity")),
        "category": category,
        "cwe_id": cwe_id,
        "file_path": file_path,
        "line_start": get_field(finding, "line_start"),
        "line_end": get_field(finding, "line_end"),
        "status": get_field(finding, "status"),
        "grounding_status": _extract_metadata_field(finding, "grounding_status"),
        "critic_verdict": get_field(finding, "critic_verdict"),
        "code_snippet": snippet,
        "issue_domain": _resolve_issue_domain(finding, category),
    }
    summary["fingerprint"] = compute_finding_fingerprint(summary)
    return summary


def _coerce_summary(item: Any) -> dict[str, Any]:
    if isinstance(item, Mapping) and "fingerprint" in item:
        out = dict(item)
        if not out.get("issue_domain"):
            out["issue_domain"] = _resolve_issue_domain(out, out.get("category"))
        else:
            out["issue_domain"] = normalize_issue_domain(out["issue_domain"])
        return out
    if isinstance(item, Mapping):
        if "issue_type" in item and "vulnerability_type" not in item:
            return normalize_audit_issue(item)
        return normalize_agent_finding(item)
    if hasattr(item, "issue_type") and not hasattr(item, "vulnerability_type"):
        return normalize_audit_issue(item)
    return normalize_agent_finding(item)


def _empty_severity_counts() -> dict[str, int]:
    return dict.fromkeys(SEVERITIES, 0)


def _empty_domain_counts() -> dict[str, int]:
    return dict.fromkeys(ISSUE_DOMAINS, 0)


def compute_task_diff(
    baseline_items: Iterable[Any],
    current_items: Iterable[Any],
    *,
    baseline_task_id: str | None = None,
    current_task_id: str | None = None,
    suppressed_fingerprints: Collection[str] | None = None,
) -> dict[str, Any]:
    """Diff current findings against baseline using duplicate-safe multiset matching."""
    suppressed_set = (
        {str(fp).strip() for fp in suppressed_fingerprints if fp and str(fp).strip()}
        if suppressed_fingerprints
        else set()
    )

    baseline_buckets: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    baseline_total = 0
    for raw in baseline_items:
        item = _coerce_summary(raw)
        baseline_buckets[item["fingerprint"]].append(item)
        baseline_total += 1

    persistent_findings: list[dict[str, Any]] = []
    new_findings: list[dict[str, Any]] = []
    suppressed_findings: list[dict[str, Any]] = []
    current_total = 0
    for raw in current_items:
        item = _coerce_summary(raw)
        current_total += 1
        bucket = baseline_buckets.get(item["fingerprint"])
        matched_baseline = bool(bucket)
        if matched_baseline:
            bucket.popleft()
        if item["fingerprint"] in suppressed_set:
            suppressed_findings.append(item)
        elif matched_baseline:
            persistent_findings.append(item)
        else:
            new_findings.append(item)

    fixed_findings = [item for bucket in baseline_buckets.values() for item in bucket]

    by_severity_new = _empty_severity_counts()
    for item in new_findings:
        by_severity_new[normalize_severity(item.get("severity"))] += 1

    by_severity_fixed = _empty_severity_counts()
    for item in fixed_findings:
        by_severity_fixed[normalize_severity(item.get("severity"))] += 1

    by_domain = _empty_domain_counts()
    for item in (*new_findings, *persistent_findings):
        by_domain[normalize_issue_domain(item.get("issue_domain"))] += 1

    return {
        "baseline_task_id": baseline_task_id,
        "current_task_id": current_task_id,
        "summary": {
            "baseline_total": baseline_total,
            "current_total": current_total,
            "new_count": len(new_findings),
            "fixed_count": len(fixed_findings),
            "persistent_count": len(persistent_findings),
            "suppressed_count": len(suppressed_findings),
            "by_severity_new": by_severity_new,
            "by_severity_fixed": by_severity_fixed,
            "by_domain": by_domain,
        },
        "new_findings": new_findings,
        "fixed_findings": fixed_findings,
        "persistent_findings": persistent_findings,
        "suppressed": suppressed_findings,
    }


def _parse_sort_ts(value: Any) -> tuple[float, str | None]:
    if isinstance(value, datetime):
        dt = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        return dt.timestamp(), dt.isoformat().replace("+00:00", "Z")
    if isinstance(value, str) and value.strip():
        text = value.strip()
        iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError:
            return 0.0, text
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        dt = dt.astimezone(UTC)
        return dt.timestamp(), dt.isoformat().replace("+00:00", "Z")
    return 0.0, None


def compute_project_health_trend(
    task_records: Iterable[Any],
    *,
    suppressed_fingerprints: Collection[str] | None = None,
) -> list[dict[str, Any]]:
    """Build chronological project health trend points across tasks."""
    global_suppressed = (
        {str(fp).strip() for fp in suppressed_fingerprints if fp and str(fp).strip()}
        if suppressed_fingerprints
        else set()
    )

    indexed: list[tuple[tuple[float, str], dict[str, Any]]] = []
    for record in task_records:
        task_id = str(get_field(record, "task_id") or get_field(record, "id") or "")
        sort_ts, created_iso = _parse_sort_ts(get_field(record, "created_at"))
        plan = get_field(record, "audit_plan")
        raw_domain = get_field(record, "audit_domain") or (
            plan.get("audit_domain") if isinstance(plan, Mapping) else None
        )
        audit_domain = normalize_audit_domain(raw_domain)
        status = str(get_field(record, "status") or "")

        findings = get_field(record, "findings")
        if findings is not None:
            rec_suppressed = get_field(record, "suppressed_fingerprints")
            active_suppressed = (
                global_suppressed
                | {str(fp).strip() for fp in rec_suppressed if fp and str(fp).strip()}
                if rec_suppressed
                else global_suppressed
            )
            by_severity = _empty_severity_counts()
            by_domain = _empty_domain_counts()
            active_count = 0
            suppressed_count = 0
            for raw_finding in findings:
                item = _coerce_summary(raw_finding)
                if item["fingerprint"] in active_suppressed:
                    suppressed_count += 1
                    continue
                active_count += 1
                by_severity[normalize_severity(item.get("severity"))] += 1
                by_domain[normalize_issue_domain(item.get("issue_domain"))] += 1
        else:
            raw_sev = get_field(record, "by_severity")
            by_severity = _empty_severity_counts()
            if isinstance(raw_sev, Mapping):
                for key, val in raw_sev.items():
                    norm_key = normalize_severity(str(key))
                    by_severity[norm_key] += int(val or 0)
            raw_dom = get_field(record, "by_domain")
            by_domain = _empty_domain_counts()
            if isinstance(raw_dom, Mapping):
                for key, val in raw_dom.items():
                    norm_dom = normalize_issue_domain(str(key))
                    by_domain[norm_dom] += int(val or 0)
            raw_active = get_field(record, "active_count")
            active_count = int(raw_active) if raw_active is not None else sum(by_severity.values())
            suppressed_count = int(get_field(record, "suppressed_count") or 0)

        indexed.append(
            (
                (sort_ts, task_id),
                {
                    "task_id": task_id,
                    "created_at": created_iso,
                    "audit_domain": audit_domain,
                    "status": status,
                    "active_count": active_count,
                    "suppressed_count": suppressed_count,
                    "by_severity": by_severity,
                    "by_domain": by_domain,
                },
            )
        )

    indexed.sort(key=lambda pair: pair[0])
    return [point for _, point in indexed]
