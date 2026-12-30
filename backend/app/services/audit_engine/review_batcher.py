"""Critic finding batcher: domain-aware tiered batching for Critic reviews."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .audit_domain import classify_finding_domain, normalize_audit_domain

_ISOLATED_SEVERITIES = frozenset({"critical", "high"})
_BATCHABLE_SEVERITIES = frozenset({"medium", "low", "info"})
_NON_SECURITY_DOMAINS = frozenset({"quality", "performance"})
_EXPLICIT_DOMAINS = frozenset({"security", "quality", "performance"})


def _normalize_file_key(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def effective_finding_domain(
    finding: Mapping[str, Any],
    *,
    audit_domain: str = "security",
) -> str:
    """Resolve a finding's effective issue domain without guessing over explicit values."""
    raw_issue = finding.get("issue_domain")
    normalized_issue = (
        normalize_audit_domain(raw_issue, "")  # type: ignore[arg-type]
        if raw_issue is not None
        else ""
    )
    if normalized_issue in _EXPLICIT_DOMAINS:
        return normalized_issue
    normalized_audit = normalize_audit_domain(audit_domain, "security")
    if normalized_audit in _NON_SECURITY_DOMAINS:
        return normalized_audit
    return classify_finding_domain(dict(finding))


def group_findings_for_critic(
    findings: list[dict[str, Any]],
    *,
    dual_critic_high_severity: bool = True,
    max_batch_size: int = 4,
    audit_domain: str = "security",
) -> list[list[dict[str, Any]]]:
    """Group findings into Critic review batches.

    For ``security`` findings, every ``critical``/``high`` finding (and any finding
    without a valid slice/file key) remains isolated as a singleton so Dual-Critic
    and arbitration stay intact, while ``medium``/``low``/``info`` findings are
    grouped by ``slice_id`` (falling back to normalized ``file_path``) up to
    ``max_batch_size``.

    For ``quality`` and ``performance`` findings, findings of any severity are
    grouped by ``slice_id`` (falling back to normalized ``file_path``) up to
    ``max_batch_size``.
    """
    if not findings:
        return []
    limit = max(1, int(max_batch_size))
    # High/Critical security findings are always isolated into singletons (required for
    # Dual-Critic and preserved even when dual_critic_high_severity is disabled).
    _ = dual_critic_high_severity

    batches: list[list[dict[str, Any]]] = []
    open_batches: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        domain = effective_finding_domain(finding, audit_domain=audit_domain)
        severity = str(finding.get("severity") or "").strip().lower()
        slice_key = str(finding.get("slice_id") or "").strip()
        file_key = _normalize_file_key(finding.get("file_path"))
        group_id = ("slice", slice_key) if slice_key else ("file", file_key)

        if domain not in _NON_SECURITY_DOMAINS and (
            severity in _ISOLATED_SEVERITIES
            or severity not in _BATCHABLE_SEVERITIES
            or not group_id[1]
        ):
            batches.append([finding])
            continue

        if not group_id[1]:
            batches.append([finding])
            continue

        bucket_key = (domain, group_id[0], group_id[1])
        current = open_batches.get(bucket_key)
        if current is None or len(current) >= limit:
            current = [finding]
            batches.append(current)
            open_batches[bucket_key] = current
        else:
            current.append(finding)

    return batches


__all__ = ["effective_finding_domain", "group_findings_for_critic"]
