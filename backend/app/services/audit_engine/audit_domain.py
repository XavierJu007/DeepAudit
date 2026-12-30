"""Shared audit domain taxonomy, normalization, template inference, and classification."""

from __future__ import annotations

import re
from typing import Any, Literal

AuditDomain = Literal["security", "quality", "performance", "all"]
IssueDomain = Literal["security", "quality", "performance"]

AUDIT_DOMAINS: tuple[AuditDomain, ...] = ("security", "quality", "performance", "all")
ISSUE_DOMAINS: tuple[IssueDomain, ...] = ("security", "quality", "performance")

_QUALITY_TEMPLATE_NAME_RE = re.compile(
    r"代码质量|code\s+quality|quality\s+audit|maintainability",
    re.I,
)
_PERF_TEMPLATE_NAME_RE = re.compile(
    r"性能优化|运行效率|performance\s+optimization|performance\s+audit|\bperformance\b",
    re.I,
)
_SECURITY_TEMPLATE_NAME_RE = re.compile(
    r"安全专项|安全审计|security\s+audit|security\s+focus|\bowasp\b|\bsecurity\b",
    re.I,
)
_ALL_TEMPLATE_NAME_RE = re.compile(
    r"默认代码审计|default\s+code\s+audit|comprehensive|综合(?:审计|全维度)?",
    re.I,
)

_QUALITY_TEMPLATE_CONTENT_RE = re.compile(
    r"代码质量审计专家|code\s+quality\s+audit\s+expert|【代码规范】|【code\s+standards】",
    re.I,
)
_PERF_TEMPLATE_CONTENT_RE = re.compile(
    r"性能优化专家|performance\s+optimization\s+expert|【数据库性能】|【database\s+performance】",
    re.I,
)
_SECURITY_TEMPLATE_CONTENT_RE = re.compile(
    r"安全审计专家|security\s+audit\s+expert|【注入类漏洞】|【injection\s+vulnerabilities】",
    re.I,
)
_CONTENT_HAS_SECURITY_RE = re.compile(r"安全漏洞|security\s+vulnerabilities", re.I)
_CONTENT_HAS_PERF_RE = re.compile(r"性能问题|performance\s+issues", re.I)
_CONTENT_HAS_QUALITY_RE = re.compile(
    r"代码质量|可维护性|编码规范|code\s+quality|maintainability|coding\s+standards",
    re.I,
)

_SECURITY_TYPE_RE = re.compile(
    r"\b(?:sql_?injection|sqli|xss|cross[_ -]site[_ -]scripting|ssrf|rce|csrf|xxe|idor|ssti|"
    r"jndi|ldap_?injection|command_?injection|code_?injection|code_?eval|path_?traversal|"
    r"deserializ\w*|auth_?bypass|broken_?auth|hardcoded_?secret|privilege_?escalation|"
    r"buffer_?overflow|zip_?slip|mass_?assignment|open_?redirect)\b",
    re.I,
)
_PERF_TYPE_RE = re.compile(
    r"n_?plus_?one|n\+1|io_in_loop|blocking_in_async|blocking_async|blocking_io|"
    r"regex_in_loop|redos|catastrophic_backtracking|unbounded_query|missing_limit|"
    r"full_table_scan|io_under_lock|lock_contention|quadratic|o\(n\^?2\)|"
    r"loop_string_concat|unbounded_cache|listener_leak|timer_leak|"
    r"\b(?:performance|slow_query|latency|throughput|bottleneck)\b",
    re.I,
)
_QUALITY_TYPE_RE = re.compile(
    r"cyclomatic|cognitive_complexity|high_cognitive|oversized_function|god_class|"
    r"long_parameter|deep_nesting|duplicate_code|code_clone|swallowed_exception|"
    r"ignored_error|empty_catch|resource_leak|unclosed_resource|circular_dependency|"
    r"circular_import|unreachable_code|dead_code|code_quality|maintainability|"
    r"code_smell|tech_debt|refactoring|\bcomplexity\b",
    re.I,
)


def normalize_audit_domain(raw: Any, default: AuditDomain = "security") -> AuditDomain:
    """Normalize an arbitrary value to a canonical AuditDomain."""
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        if cleaned in AUDIT_DOMAINS:
            return cleaned  # type: ignore[return-value]
    return default


def normalize_issue_domain(raw: Any, default: IssueDomain = "security") -> IssueDomain:
    """Normalize an arbitrary value to a canonical IssueDomain."""
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        if cleaned in ISSUE_DOMAINS:
            return cleaned  # type: ignore[return-value]
    return default


def domain_includes(audit_domain: str, issue_domain: str) -> bool:
    """Return True when audit_domain covers issue_domain."""
    resolved_audit = normalize_audit_domain(audit_domain, "security")
    resolved_issue = normalize_issue_domain(issue_domain, "security")
    return resolved_audit == "all" or resolved_audit == resolved_issue


def infer_domain_from_prompt_template(
    name: str | None = None,
    content: str | None = None,
) -> AuditDomain:
    """Infer audit domain from a prompt template's name and content.

    Matches the built-in presets in ``init_templates.py`` and defaults to
    ``"security"`` for empty or unrecognized templates to preserve compatibility.
    """
    name_text = (name or "").strip()
    if name_text:
        if _QUALITY_TEMPLATE_NAME_RE.search(name_text):
            return "quality"
        if _PERF_TEMPLATE_NAME_RE.search(name_text):
            return "performance"
        if _SECURITY_TEMPLATE_NAME_RE.search(name_text):
            return "security"
        if _ALL_TEMPLATE_NAME_RE.search(name_text):
            return "all"

    content_text = (content or "").strip()
    if content_text:
        if _QUALITY_TEMPLATE_CONTENT_RE.search(content_text):
            return "quality"
        if _PERF_TEMPLATE_CONTENT_RE.search(content_text):
            return "performance"
        if _SECURITY_TEMPLATE_CONTENT_RE.search(content_text):
            return "security"
        has_sec = bool(_CONTENT_HAS_SECURITY_RE.search(content_text))
        has_perf = bool(_CONTENT_HAS_PERF_RE.search(content_text))
        has_qual = bool(_CONTENT_HAS_QUALITY_RE.search(content_text))
        if has_sec and has_perf and has_qual:
            return "all"
        if has_qual and not has_sec and not has_perf:
            return "quality"
        if has_perf and not has_sec and not has_qual:
            return "performance"

    return "security"


def classify_finding_domain(
    finding: Any,
    *,
    default_domain: IssueDomain = "security",
) -> IssueDomain:
    """Classify a finding dict or model into security, quality, or performance.

    Explicit ``issue_domain`` takes precedence. For Pydantic models where
    ``issue_domain`` was left at its default (not in ``model_fields_set``),
    classification falls through to ``vulnerability_type`` keywords.
    """
    explicit_set = False
    raw_domain: Any = None
    if isinstance(finding, dict):
        if "issue_domain" in finding and finding["issue_domain"] is not None:
            raw_domain = finding["issue_domain"]
            explicit_set = True
        vuln_type = finding.get("vulnerability_type") or ""
    else:
        fields_set = getattr(finding, "model_fields_set", None)
        raw_domain = getattr(finding, "issue_domain", None)
        if raw_domain is not None and (
            fields_set is None or "issue_domain" in fields_set or raw_domain != "security"
        ):
            explicit_set = True
        vuln_type = getattr(finding, "vulnerability_type", None) or ""

    if explicit_set and isinstance(raw_domain, str):
        cleaned = raw_domain.strip().lower()
        if cleaned in ISSUE_DOMAINS:
            return cleaned  # type: ignore[return-value]

    vuln_text = str(vuln_type).strip()
    if vuln_text:
        if _SECURITY_TYPE_RE.search(vuln_text):
            return "security"
        if _PERF_TYPE_RE.search(vuln_text):
            return "performance"
        if _QUALITY_TYPE_RE.search(vuln_text):
            return "quality"

    return default_domain


__all__ = [
    "AUDIT_DOMAINS",
    "AuditDomain",
    "ISSUE_DOMAINS",
    "IssueDomain",
    "classify_finding_domain",
    "domain_includes",
    "infer_domain_from_prompt_template",
    "normalize_audit_domain",
    "normalize_issue_domain",
]
