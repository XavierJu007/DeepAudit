"""CWE/OWASP inference, severity/domain normalization, priority roadmap, and score helpers."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from app.services.audit_engine.audit_domain import (
    ISSUE_DOMAINS,
    classify_finding_domain,
    normalize_issue_domain,
)

from . import _resolve_asset_attr
from .constants import (
    _CWE_RE,
    _CWE_TO_OWASP,
    _SEVERITY_RANK,
    _UNCATEGORIZED_OWASP,
    _VULN_TYPE_PLURAL_TOKENS,
    _VULN_TYPE_PREFIX_TOKENS,
    _VULN_TYPE_TO_CWE,
    SEVERITY_ORDER,
)
from .escaping_and_i18n import safe_redact


def normalize_cwe_id(cwe_id: str | None) -> str | None:
    """Normalize arbitrary CWE strings such as 'cwe-089' or '89' to 'CWE-89'."""
    if not cwe_id or not isinstance(cwe_id, str):
        return None
    raw = cwe_id.strip()
    if not raw:
        return None
    match = _resolve_asset_attr("_CWE_RE", _CWE_RE).search(raw)
    if not match:
        return None
    digits = match.group(1)
    if len(digits) > 9:
        return None
    num = int(digits)
    if num <= 0:
        return None
    return f"CWE-{num}"


@lru_cache(maxsize=128)
def _vuln_token_pattern(token: str) -> re.Pattern[str]:
    escaped = re.escape(token)
    if token in _VULN_TYPE_PREFIX_TOKENS:
        return re.compile(rf"(?<![a-z0-9]){escaped}")
    if token in _VULN_TYPE_PLURAL_TOKENS:
        return re.compile(rf"(?<![a-z0-9]){escaped}s?(?![a-z0-9])")
    return re.compile(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])")


def infer_cwe(finding: Mapping[str, Any]) -> str | None:
    explicit = _resolve_asset_attr("normalize_cwe_id", normalize_cwe_id)(finding.get("cwe_id"))
    if explicit:
        return explicit
    vuln_map = _resolve_asset_attr("_VULN_TYPE_TO_CWE", _VULN_TYPE_TO_CWE)
    token_pattern_fn = _resolve_asset_attr("_vuln_token_pattern", _vuln_token_pattern)
    for field in ("vulnerability_type", "issue_type", "title"):
        text = str(finding.get(field) or "").strip().lower()
        if not text:
            continue
        for token, cwe in vuln_map:
            if token_pattern_fn(token).search(text):
                return cwe
    return None


def map_cwe_to_owasp(cwe_id: str | None) -> tuple[str, str]:
    """Map a CWE identifier to its OWASP Top 10 (2021) `(id, name)` tuple."""
    norm = _resolve_asset_attr("normalize_cwe_id", normalize_cwe_id)(cwe_id)
    uncategorized = _resolve_asset_attr("_UNCATEGORIZED_OWASP", _UNCATEGORIZED_OWASP)
    if not norm:
        return uncategorized
    return _resolve_asset_attr("_CWE_TO_OWASP", _CWE_TO_OWASP).get(norm, uncategorized)


def norm_severity(value: Any) -> str:
    sev = str(value or "info").strip().lower()
    if sev in _resolve_asset_attr("_SEVERITY_RANK", _SEVERITY_RANK):
        return sev
    if sev in {"error", "severe"}:
        return "high"
    if sev in {"warn", "warning", "moderate"}:
        return "medium"
    return "info"


def extract_issue_domain(finding: Mapping[str, Any]) -> str:
    meta = finding.get("finding_metadata")
    raw_domain = finding.get("issue_domain") or (
        meta.get("issue_domain") if isinstance(meta, Mapping) else None
    )
    domains = _resolve_asset_attr("ISSUE_DOMAINS", ISSUE_DOMAINS)
    if isinstance(raw_domain, str) and raw_domain.strip().lower() in domains:
        return raw_domain.strip().lower()
    return _resolve_asset_attr("classify_finding_domain", classify_finding_domain)(
        {
            "vulnerability_type": finding.get("vulnerability_type")
            or finding.get("issue_type")
            or finding.get("category")
            or ""
        }
    )


def extract_domain_metrics(finding: Mapping[str, Any]) -> dict[str, Any]:
    raw = finding.get("domain_metrics")
    if not isinstance(raw, Mapping):
        meta = finding.get("finding_metadata")
        raw = meta.get("domain_metrics") if isinstance(meta, Mapping) else None
    if not isinstance(raw, Mapping):
        return {}
    return {str(k): v for k, v in raw.items() if v is not None}


def extract_suppression_info(finding: Mapping[str, Any]) -> dict[str, str]:
    rule = finding.get("suppression_rule")
    if not isinstance(rule, Mapping):
        meta = finding.get("finding_metadata")
        sup = meta.get("suppression") if isinstance(meta, Mapping) else None
        rule = sup if isinstance(sup, Mapping) else {}
    redact_fn = _resolve_asset_attr("safe_redact", safe_redact)
    status = str(rule.get("status") or finding.get("status") or "suppressed").strip()
    reason = redact_fn(rule.get("reason") or finding.get("suppression_reason") or "").strip()
    expires_at = str(rule.get("expires_at") or finding.get("suppression_expires_at") or "").strip()
    return {
        "status": redact_fn(status),
        "reason": reason,
        "expires_at": redact_fn(expires_at),
    }


def _extract_verification_status(finding: Mapping[str, Any]) -> str:
    for source in (
        finding,
        finding.get("verification_result"),
        finding.get("finding_metadata"),
    ):
        if isinstance(source, Mapping):
            val = source.get("verification_status")
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
    return ""


def _extract_reachability(finding: Mapping[str, Any]) -> str:
    for source in (finding, finding.get("finding_metadata")):
        if isinstance(source, Mapping):
            val = source.get("reachability")
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
    return ""


def resolve_finding_priority(finding: Mapping[str, Any]) -> str:
    """Group finding into P0 (immediate), P1 (hardening), or P2 (tech debt)."""
    sev = _resolve_asset_attr("norm_severity", norm_severity)(finding.get("severity"))
    tier = str(finding.get("verification_tier") or "").strip().lower()
    v_status = _resolve_asset_attr("_extract_verification_status", _extract_verification_status)(
        finding
    )
    reach = _resolve_asset_attr("_extract_reachability", _extract_reachability)(finding)
    if (
        sev == "critical"
        or tier == "tier_a_live_verified"
        or v_status == "live_confirmed"
        or reach == "reachable_confirmed"
    ):
        return "P0"
    if sev == "high":
        return "P1"
    return "P2"


def build_remediation_roadmap(
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Partition findings into P0/P1/P2 roadmap buckets sorted by severity."""
    buckets: dict[str, list[dict[str, Any]]] = {"P0": [], "P1": [], "P2": []}
    resolve_prio_fn = _resolve_asset_attr("resolve_finding_priority", resolve_finding_priority)
    norm_sev_fn = _resolve_asset_attr("norm_severity", norm_severity)
    sev_rank = _resolve_asset_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    for idx, item in enumerate(findings):
        priority = item.get("priority") or resolve_prio_fn(item)
        bucket = priority if priority in buckets else "P2"
        entry = dict(item)
        entry.setdefault("index", idx)
        entry["priority"] = bucket
        buckets[bucket].append(entry)
    for bucket in buckets.values():
        bucket.sort(key=lambda f: (sev_rank.get(norm_sev_fn(f.get("severity")), 9), f["index"]))
    return buckets


def build_domain_severity_matrix(
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, dict[str, int]]:
    """Count active findings by issue_domain x severity."""
    domains = _resolve_asset_attr("ISSUE_DOMAINS", ISSUE_DOMAINS)
    sev_order = _resolve_asset_attr("SEVERITY_ORDER", SEVERITY_ORDER)
    matrix: dict[str, dict[str, int]] = {dom: dict.fromkeys(sev_order, 0) for dom in domains}
    extract_dom_fn = _resolve_asset_attr("extract_issue_domain", extract_issue_domain)
    norm_dom_fn = _resolve_asset_attr("normalize_issue_domain", normalize_issue_domain)
    norm_sev_fn = _resolve_asset_attr("norm_severity", norm_severity)
    for finding in findings:
        dom = finding.get("issue_domain") or extract_dom_fn(finding)
        dom_key = norm_dom_fn(dom, "security")
        sev = norm_sev_fn(finding.get("severity"))
        matrix[dom_key][sev] += 1
    return matrix


def extract_score_value(task: Mapping[str, Any]) -> float | None:
    raw = task.get("security_score")
    if raw is None:
        raw = task.get("quality_score")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    val = float(raw)
    if not math.isfinite(val):
        return None
    return max(0.0, min(100.0, val))


def resolve_generated_timestamp(task: Mapping[str, Any]) -> str:
    redact_fn = _resolve_asset_attr("safe_redact", safe_redact)
    dt_cls = _resolve_asset_attr("datetime", datetime)
    for key in ("generated_at", "completed_at"):
        val = task.get(key)
        if isinstance(val, datetime):
            dt = val.replace(tzinfo=UTC) if val.tzinfo is None else val.astimezone(UTC)
            return dt.isoformat()
        if isinstance(val, str) and val.strip():
            return redact_fn(val.strip())
    return dt_cls.now(UTC).isoformat()
