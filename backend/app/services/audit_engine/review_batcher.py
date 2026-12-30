"""Critic finding batcher: domain-aware tiered batching for Critic reviews."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .audit_domain import classify_finding_domain, normalize_audit_domain

_ISOLATED_SEVERITIES = frozenset({"critical", "high"})
_BATCHABLE_SEVERITIES = frozenset({"medium", "low", "info"})
_NON_SECURITY_DOMAINS = frozenset({"quality", "performance"})
_EXPLICIT_DOMAINS = frozenset({"security", "quality", "performance"})
_SMALL_REPO_BUCKET = "__small_repo__"

_COMPLEX_DUAL_CRITIC_RE = re.compile(
    r"(?<![a-z])(?:"
    r"idor|bola|bfla|authz|authorization|auth[_ -]?bypass|authentication[_ -]?bypass|"
    r"access[_ -]?control|privilege(?:[_ -]?escalation)?|priv[_ -]?esc|privesc|"
    r"business[_ -]?logic|logic[_ -]?flaw|race[_ -]?condition|toctou|"
    r"crypto(?:graphic)?|weak[_ -]?(?:hash|cipher|crypto)|insecure[_ -]?random|"
    r"jwt|signature|mass[_ -]?assignment|tenant[_ -]?isolation|ownership|missing[_ -]?owner"
    r")(?![a-z])",
    re.I,
)
_COMPLEX_DUAL_CRITIC_CWES = frozenset(
    {
        "CWE-250",
        "CWE-269",
        "CWE-284",
        "CWE-285",
        "CWE-287",
        "CWE-306",
        "CWE-326",
        "CWE-327",
        "CWE-328",
        "CWE-330",
        "CWE-347",
        "CWE-362",
        "CWE-367",
        "CWE-639",
        "CWE-732",
        "CWE-798",
        "CWE-840",
        "CWE-841",
        "CWE-862",
        "CWE-863",
        "CWE-915",
    }
)
_DIRECT_SINK_RE = re.compile(
    r"(?<![a-z])(?:"
    r"sqli|sql[_ -]?injection|nosql[_ -]?injection|"
    r"cmdi|command[_ -]?injection|cmd[_ -]?injection|os[_ -]?command|code[_ -]?injection|code[_ -]?eval|rce|"
    r"ssrf|server[_ -]?side[_ -]?request[_ -]?forgery|"
    r"xss|cross[_ -]?site[_ -]?scripting|"
    r"path[_ -]?traversal|directory[_ -]?traversal|lfi|zip[_ -]?slip|arbitrary[_ -]?file|"
    r"ssti|template[_ -]?injection|server[_ -]?side[_ -]?template|"
    r"xxe|xml[_ -]?external[_ -]?entity|"
    r"deserializ\w*|pickle|yaml[_ -]?load"
    r")(?![a-z])",
    re.I,
)
_DIRECT_SINK_CWES = frozenset(
    {
        "CWE-22",
        "CWE-23",
        "CWE-36",
        "CWE-73",
        "CWE-77",
        "CWE-78",
        "CWE-79",
        "CWE-80",
        "CWE-89",
        "CWE-94",
        "CWE-95",
        "CWE-502",
        "CWE-564",
        "CWE-611",
        "CWE-918",
        "CWE-1336",
    }
)
_DETERMINISTIC_ORIGIN_TOKENS = frozenset(
    {"sast", "call_chain", "taint", "tree_sitter", "semgrep", "codeql", "joern"}
)


def _normalize_file_key(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _top_level_module_key(file_key: str) -> str:
    if not file_key:
        return ""
    parts = [part for part in file_key.split("/") if part and part != "."]
    if not parts:
        return ""
    return parts[0] if len(parts) > 1 else file_key


def _has_nonempty_anchor(raw: Any) -> bool:
    if isinstance(raw, str):
        return bool(raw.strip())
    if isinstance(raw, (list, tuple, set, frozenset)):
        return any(str(item).strip() for item in raw if item is not None)
    return False


def _is_deterministic_origin(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    origin = raw.strip().lower()
    if not origin or "llm" in origin or "unverified" in origin:
        return False
    return (
        "deterministic" in origin
        or "ast" in origin
        or origin in _DETERMINISTIC_ORIGIN_TOKENS
    )


def _has_deterministic_phase0_grounding(finding: Mapping[str, Any]) -> bool:
    if _has_nonempty_anchor(finding.get("sast_signal_ids")):
        return True
    if _has_nonempty_anchor(finding.get("signal_id")):
        return True
    if isinstance(finding.get("call_chain_id"), str) and finding["call_chain_id"].strip():
        return True
    chain = finding.get("evidence_chain")
    if not isinstance(chain, (list, tuple)):
        return False
    anchored_hops: set[tuple[str, int]] = set()
    for step in chain:
        if not isinstance(step, Mapping):
            continue
        if step.get("disk_anchored") is False:
            continue
        file_path = _normalize_file_key(step.get("file_path"))
        if not file_path:
            continue
        try:
            line_start = int(step.get("line_start") or 0)
        except (TypeError, ValueError):
            continue
        if line_start < 1:
            continue
        has_snippet = isinstance(step.get("code_snippet"), str) and bool(
            step["code_snippet"].strip()
        )
        if step.get("disk_anchored") is not True and not has_snippet:
            continue
        origin = step.get("origin") or step.get("source_origin") or step.get("evidence_origin")
        if _is_deterministic_origin(origin):
            anchored_hops.add((file_path, line_start))
            if len(anchored_hops) >= 2:
                return True
    return False


def should_use_adaptive_dual_critic(
    finding: Mapping[str, Any],
    *,
    dual_critic_high_severity: bool,
    audit_domain: str = "security",
) -> bool:
    """Return True when a High/Critical security finding needs the adversarial Skeptic pass.

    Non-security domains, non-High/Critical findings, and disabled dual-critic mode return False.
    Direct dataflow/sink findings (SQLi/CMDi/SSRF/XSS/Path Traversal/SSTI/XXE/Deserialization)
    with strong deterministic Phase-0 anchors skip the redundant Skeptic LLM so single Critic +
    Verifier dual-proof handles them. Authz/IDOR/business-logic/access-control/privilege-escalation/
    crypto/race-condition findings and any unanchored or non-sink High/Critical finding return True.
    """
    if not dual_critic_high_severity:
        return False
    domain = effective_finding_domain(finding, audit_domain=audit_domain)
    if domain in _NON_SECURITY_DOMAINS:
        return False
    severity = str(finding.get("severity") or "").strip().lower()
    if severity not in _ISOLATED_SEVERITIES:
        return False

    vuln_type = str(finding.get("vulnerability_type") or "")
    title = str(finding.get("title") or "")
    cwe_id = str(finding.get("cwe_id") or "").strip().upper()
    text = f"{vuln_type} {title}"
    if cwe_id in _COMPLEX_DUAL_CRITIC_CWES or _COMPLEX_DUAL_CRITIC_RE.search(text):
        return True
    is_direct_sink = cwe_id in _DIRECT_SINK_CWES or bool(_DIRECT_SINK_RE.search(text))
    if is_direct_sink and _has_deterministic_phase0_grounding(finding):
        return False
    return True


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
    batch_across_slices: bool = False,
) -> list[list[dict[str, Any]]]:
    """Group findings into Critic review batches.

    For ``security`` findings, every ``critical``/``high`` finding (and any finding
    without a valid slice/file key) remains isolated as a singleton so Dual-Critic
    and arbitration stay intact, while ``medium``/``low``/``info`` findings are
    grouped by ``slice_id`` (falling back to normalized ``file_path`` when
    ``batch_across_slices=False``, or a shared ``"__small_repo__"`` bucket across
    sibling slices when ``batch_across_slices=True``) up to ``max_batch_size``.

    For ``quality`` and ``performance`` findings, findings of any severity are
    grouped by ``slice_id`` (falling back to normalized ``file_path``, or top-level
    directory/module when ``batch_across_slices=True``) up to ``max_batch_size``.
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
        has_anchor_key = bool(slice_key or file_key)

        if domain not in _NON_SECURITY_DOMAINS:
            if (
                severity in _ISOLATED_SEVERITIES
                or severity not in _BATCHABLE_SEVERITIES
                or not has_anchor_key
            ):
                batches.append([finding])
                continue
            if batch_across_slices:
                group_id = ("shared", _SMALL_REPO_BUCKET)
            else:
                group_id = ("slice", slice_key) if slice_key else ("file", file_key)
        else:
            if not has_anchor_key:
                batches.append([finding])
                continue
            if slice_key:
                group_id = ("slice", slice_key)
            elif batch_across_slices:
                group_id = ("module", _top_level_module_key(file_key))
            else:
                group_id = ("file", file_key)

        bucket_key = (domain, group_id[0], group_id[1])
        current = open_batches.get(bucket_key)
        if current is None or len(current) >= limit:
            current = [finding]
            batches.append(current)
            open_batches[bucket_key] = current
        else:
            current.append(finding)

    return batches


__all__ = [
    "effective_finding_domain",
    "group_findings_for_critic",
    "should_use_adaptive_dual_critic",
]
