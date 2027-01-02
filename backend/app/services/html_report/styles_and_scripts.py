"""Constants, OWASP/CWE mappings, locale/i18n helpers, CSS/JS assets, and core escaping."""

from __future__ import annotations

import html
import json
import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, TypedDict

from app.services.audit_engine.audit_domain import (
    ISSUE_DOMAINS,
    classify_finding_domain,
    normalize_audit_domain,
    normalize_issue_domain,
)
from app.services.audit_engine.poc_template_synthesizer import extract_curl_and_http
from app.utils.redaction import redact_secrets

from . import _hr_attr

HTML_REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "img-src data:; font-src data:;"
)

_CANONICAL_TIER_FILTERS: tuple[str, ...] = (
    "tier_a_live_verified",
    "nornelle_verified",
    "browser_live_proof",
    "patch_verified",
    "unverified",
)
_UNIFIED_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# Official OWASP Top 10 (2021) category names
OWASP_2021_CATEGORIES: dict[str, str] = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}

_UNCATEGORIZED_OWASP = ("A00:2021", "Uncategorized")

_CWE_TO_OWASP: dict[str, tuple[str, str]] = {}


def _register_owasp(category_id: str, cwe_numbers: Sequence[int]) -> None:
    entry = (category_id, OWASP_2021_CATEGORIES[category_id])
    for num in cwe_numbers:
        _CWE_TO_OWASP[f"CWE-{num}"] = entry


_register_owasp(
    "A01:2021",
    (
        22, 23, 35, 36, 59, 73, 200, 201, 219, 264, 275, 276, 284, 285,
        352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552, 566, 601,
        639, 651, 668, 706, 732, 862, 863, 913, 922, 1275,
    ),
)
_register_owasp(
    "A02:2021",
    (
        261, 296, 310, 311, 312, 319, 321, 322, 323, 324, 325, 326, 327,
        328, 329, 330, 331, 335, 336, 337, 338, 340, 523, 720, 757, 759,
        760, 780, 818, 916,
    ),
)
_register_owasp(
    "A03:2021",
    (
        20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95,
        96, 97, 98, 99, 100, 113, 116, 134, 138, 184, 470, 471, 564, 610,
        617, 643, 644, 652, 917, 1236, 1321, 1336,
    ),
)
_register_owasp(
    "A04:2021",
    (
        119, 120, 125, 183, 190, 209, 213, 235, 256, 257, 266, 269, 313,
        316, 362, 367, 400, 416, 419, 434, 444, 451, 472, 476, 501, 522,
        525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 770, 787,
        789, 799, 807, 840, 841, 927, 1021, 1173, 1333,
    ),
)
_register_owasp(
    "A05:2021",
    (
        2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614,
        756, 776, 942, 1004, 1032, 1174, 1188,
    ),
)
_register_owasp("A06:2021", (937, 1035, 1104))
_register_owasp(
    "A07:2021",
    (
        255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307,
        346, 384, 521, 613, 620, 640, 798, 940, 1216,
    ),
)
_register_owasp("A08:2021", (345, 347, 353, 426, 427, 494, 502, 565, 784, 829, 830, 915))
_register_owasp("A09:2021", (117, 223, 532, 778))
_register_owasp("A10:2021", (918,))

# Official MITRE CWE Top 25 Most Dangerous Software Weaknesses (2024)
CWE_TOP_25_2024: dict[str, tuple[int, str]] = {
    "CWE-79": (1, "Cross-site Scripting (XSS)"),
    "CWE-787": (2, "Out-of-bounds Write"),
    "CWE-89": (3, "SQL Injection"),
    "CWE-352": (4, "Cross-Site Request Forgery (CSRF)"),
    "CWE-22": (5, "Path Traversal"),
    "CWE-125": (6, "Out-of-bounds Read"),
    "CWE-78": (7, "OS Command Injection"),
    "CWE-416": (8, "Use After Free"),
    "CWE-862": (9, "Missing Authorization"),
    "CWE-434": (10, "Unrestricted Upload of File with Dangerous Type"),
    "CWE-94": (11, "Code Injection"),
    "CWE-20": (12, "Improper Input Validation"),
    "CWE-77": (13, "Command Injection"),
    "CWE-287": (14, "Improper Authentication"),
    "CWE-269": (15, "Improper Privilege Management"),
    "CWE-502": (16, "Deserialization of Untrusted Data"),
    "CWE-200": (17, "Exposure of Sensitive Information"),
    "CWE-863": (18, "Incorrect Authorization"),
    "CWE-918": (19, "Server-Side Request Forgery (SSRF)"),
    "CWE-119": (20, "Improper Restriction of Operations within Memory Buffer"),
    "CWE-476": (21, "NULL Pointer Dereference"),
    "CWE-798": (22, "Use of Hard-coded Credentials"),
    "CWE-190": (23, "Integer Overflow or Wraparound"),
    "CWE-400": (24, "Uncontrolled Resource Consumption"),
    "CWE-306": (25, "Missing Authentication for Critical Function"),
}

_CWE_RE = re.compile(r"(?:cwe[-\s]*)?0*(\d+)", re.IGNORECASE)

_VULN_TYPE_TO_CWE: tuple[tuple[str, str], ...] = (
    ("sql_injection", "CWE-89"),
    ("sqli", "CWE-89"),
    ("command_injection", "CWE-78"),
    ("cmd_injection", "CWE-78"),
    ("os_command", "CWE-78"),
    ("rce", "CWE-94"),
    ("code_injection", "CWE-94"),
    ("xss", "CWE-79"),
    ("cross_site_scripting", "CWE-79"),
    ("path_traversal", "CWE-22"),
    ("lfi", "CWE-22"),
    ("directory_traversal", "CWE-22"),
    ("ssrf", "CWE-918"),
    ("csrf", "CWE-352"),
    ("xxe", "CWE-611"),
    ("deserial", "CWE-502"),
    ("pickle", "CWE-502"),
    ("upload", "CWE-434"),
    ("idor", "CWE-639"),
    ("broken_access", "CWE-862"),
    ("missing_authz", "CWE-862"),
    ("missing_auth", "CWE-306"),
    ("auth_bypass", "CWE-287"),
    ("hardcoded", "CWE-798"),
    ("secret", "CWE-798"),
    ("credential", "CWE-798"),
    ("prototype_pollution", "CWE-1321"),
    ("mass_assignment", "CWE-915"),
    ("open_redirect", "CWE-601"),
    ("race_condition", "CWE-362"),
    ("cors", "CWE-942"),
    ("jwt", "CWE-347"),
    ("crypto", "CWE-327"),
    ("weak_hash", "CWE-328"),
    ("md5", "CWE-328"),
    ("sha1", "CWE-328"),
    ("buffer_overflow", "CWE-120"),
    ("use_after_free", "CWE-416"),
    ("null_pointer", "CWE-476"),
    ("integer_overflow", "CWE-190"),
)

SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

_EDGE_COLORS: dict[str, tuple[str, bool]] = {
    "entrypoint": ("#c2410c", False),
    "source": ("#c2410c", False),
    "direct": ("#78716c", False),
    "propagator": ("#78716c", False),
    "polymorphic_impl": ("#7c3aed", False),
    "polymorphic": ("#7c3aed", False),
    "di_binding": ("#0284c7", False),
    "di": ("#0284c7", False),
    "middleware": ("#b45309", False),
    "event_topic": ("#047857", False),
    "async_task": ("#047857", False),
    "async": ("#047857", False),
    "callback": ("#047857", False),
    "sanitizer_bypass": ("#d97706", False),
    "ambiguous_candidate": ("#64748b", True),
    "sink": ("#be123c", False),
}

_DOMAIN_TITLES: dict[str, dict[str, tuple[str, str]]] = {
    "html": {
        "security": ("ShadowLens 安全审计报告", "ShadowLens Security Audit Report"),
        "quality": ("ShadowLens 代码质量审计报告", "ShadowLens Code Quality Audit Report"),
        "performance": ("ShadowLens 性能审计报告", "ShadowLens Performance Audit Report"),
        "all": ("ShadowLens 全维度代码审计报告", "ShadowLens Full-Spectrum Audit Report"),
    },
    "pdf": {
        "security": ("Agent 白盒安全审计报告", "Agent White-Box Security Audit Report"),
        "quality": ("Agent 代码质量审计报告", "Agent Code Quality Audit Report"),
        "performance": ("Agent 性能瓶颈审计报告", "Agent Performance Audit Report"),
        "all": ("Agent 全维度代码审计报告", "Agent Full-Spectrum Audit Report"),
    },
    "slides": {
        "security": ("安全审计高层简报", "Security Audit Executive Brief"),
        "quality": ("代码质量高层简报", "Code Quality Executive Brief"),
        "performance": ("性能审计高层简报", "Performance Audit Executive Brief"),
        "all": ("全维度代码审计高层简报", "Full-Spectrum Audit Executive Brief"),
    },
}

_DOMAIN_LABELS_EN = {"security": "Security", "quality": "Quality", "performance": "Performance"}
_DOMAIN_LABELS_ZH = {"security": "安全", "quality": "质量", "performance": "性能"}

_SCORE_HEX = {
    "good": "#15803d",
    "fair": "#a16207",
    "warn": "#c2410c",
    "bad": "#b42318",
    "empty": "#a8a29e",
}


def is_english_locale(locale: str) -> bool:
    return (locale or "").strip().lower().startswith("en")


def domain_display_title(audit_domain: str, locale: str, *, format_kind: str = "html") -> str:
    norm = normalize_audit_domain(audit_domain, "security")
    bucket = _DOMAIN_TITLES.get(format_kind, _DOMAIN_TITLES["html"])
    zh, en = bucket.get(norm, bucket["security"])
    return en if _hr_attr('is_english_locale', is_english_locale)(locale) else zh


def domain_label(domain: str, locale: str) -> str:
    norm = normalize_issue_domain(domain, "security")
    return (_DOMAIN_LABELS_EN if _hr_attr('is_english_locale', is_english_locale)(locale) else _DOMAIN_LABELS_ZH)[norm]


def normalize_cwe_id(cwe_id: str | None) -> str | None:
    """Normalize arbitrary CWE strings such as 'cwe-089' or '89' to 'CWE-89'."""
    if not cwe_id or not isinstance(cwe_id, str):
        return None
    raw = cwe_id.strip()
    if not raw:
        return None
    match = _CWE_RE.search(raw)
    if not match:
        return None
    num = int(match.group(1))
    if num <= 0:
        return None
    return f"CWE-{num}"


_VULN_TYPE_PREFIX_TOKENS: frozenset[str] = frozenset({"deserial", "crypto"})
_VULN_TYPE_PLURAL_TOKENS: frozenset[str] = frozenset({"secret", "credential"})


@lru_cache(maxsize=128)
def _vuln_token_pattern(token: str) -> re.Pattern[str]:
    escaped = re.escape(token)
    if token in _VULN_TYPE_PREFIX_TOKENS:
        return re.compile(rf"(?<![a-z0-9]){escaped}")
    if token in _VULN_TYPE_PLURAL_TOKENS:
        return re.compile(rf"(?<![a-z0-9]){escaped}s?(?![a-z0-9])")
    return re.compile(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])")


def infer_cwe(finding: Mapping[str, Any]) -> str | None:
    norm_cwe_fn: Callable[[str | None], str | None] = _hr_attr(
        "normalize_cwe_id", normalize_cwe_id
    )
    explicit = norm_cwe_fn(finding.get("cwe_id"))
    if explicit:
        return explicit
    for field in ("vulnerability_type", "issue_type", "title"):
        text = str(finding.get(field) or "").strip().lower()
        if not text:
            continue
        for token, cwe in _VULN_TYPE_TO_CWE:
            if _vuln_token_pattern(token).search(text):
                return cwe
    return None


def map_cwe_to_owasp(cwe_id: str | None) -> tuple[str, str]:
    """Map a CWE identifier to its OWASP Top 10 (2021) `(id, name)` tuple."""
    norm = _hr_attr('normalize_cwe_id', normalize_cwe_id)(cwe_id)
    if not norm:
        return _UNCATEGORIZED_OWASP
    return _CWE_TO_OWASP.get(norm, _UNCATEGORIZED_OWASP)


def norm_severity(value: Any) -> str:
    sev = str(value or "info").strip().lower()
    if sev in _SEVERITY_RANK:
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
    if isinstance(raw_domain, str) and raw_domain.strip().lower() in ISSUE_DOMAINS:
        return raw_domain.strip().lower()
    return classify_finding_domain(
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
    status = str(rule.get("status") or finding.get("status") or "suppressed").strip()
    reason = _hr_attr('safe_redact', safe_redact)(rule.get("reason") or finding.get("suppression_reason") or "").strip()
    expires_at = str(rule.get("expires_at") or finding.get("suppression_expires_at") or "").strip()
    return {
        "status": _hr_attr('safe_redact', safe_redact)(status),
        "reason": reason,
        "expires_at": _hr_attr('safe_redact', safe_redact)(expires_at),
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
    sev = _hr_attr('norm_severity', norm_severity)(finding.get("severity"))
    tier = str(finding.get("verification_tier") or "").strip().lower()
    v_status = _hr_attr('_extract_verification_status', _extract_verification_status)(finding)
    reach = _hr_attr('_extract_reachability', _extract_reachability)(finding)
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
    for idx, item in enumerate(findings):
        priority = item.get("priority") or _hr_attr('resolve_finding_priority', resolve_finding_priority)(item)
        bucket = priority if priority in buckets else "P2"
        entry = dict(item)
        entry.setdefault("index", idx)
        entry["priority"] = bucket
        buckets[bucket].append(entry)
    for bucket in buckets.values():
        bucket.sort(key=lambda f: (_SEVERITY_RANK.get(_hr_attr('norm_severity', norm_severity)(f.get("severity")), 9), f["index"]))
    return buckets


def build_domain_severity_matrix(
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, dict[str, int]]:
    """Count active findings by issue_domain x severity."""
    matrix: dict[str, dict[str, int]] = {
        dom: dict.fromkeys(SEVERITY_ORDER, 0) for dom in ISSUE_DOMAINS
    }
    for finding in findings:
        dom = finding.get("issue_domain") or _hr_attr('extract_issue_domain', extract_issue_domain)(finding)
        dom_key = normalize_issue_domain(dom, "security")
        sev = _hr_attr('norm_severity', norm_severity)(finding.get("severity"))
        matrix[dom_key][sev] += 1
    return matrix


def extract_score_value(task: Mapping[str, Any]) -> float | None:
    raw = task.get("security_score")
    if raw is None:
        raw = task.get("quality_score")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    return max(0.0, min(100.0, float(raw)))


def resolve_generated_timestamp(task: Mapping[str, Any]) -> str:
    for key in ("generated_at", "completed_at"):
        val = task.get(key)
        if isinstance(val, datetime):
            dt = val.replace(tzinfo=UTC) if val.tzinfo is None else val.astimezone(UTC)
            return dt.isoformat()
        if isinstance(val, str) and val.strip():
            redact_fn: Callable[[Any], str] = _hr_attr("safe_redact", safe_redact)
            return redact_fn(val.strip())
    return datetime.now(UTC).isoformat()


def extract_reachable_sca_summary(
    repo_stats: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """Normalize reachable SCA payload from recon_model or analyze_reachable_sca."""
    if not isinstance(repo_stats, Mapping):
        return None
    raw = repo_stats.get("reachable_sca")
    if not isinstance(raw, Mapping):
        recon = repo_stats.get("recon_model")
        raw = recon.get("reachable_sca") if isinstance(recon, Mapping) else None
    if not isinstance(raw, Mapping):
        return None

    items = raw.get("top_reachable_cves")
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        items = raw.get("findings")
    cve_list = [dict(c) for c in (items or ()) if isinstance(c, Mapping)]
    raw_summary = raw.get("summary")
    summary: Mapping[str, Any] = raw_summary if isinstance(raw_summary, Mapping) else {}

    rc_raw = summary.get("reachable_confirmed")
    reachable = int(
        rc_raw
        if rc_raw is not None
        else sum(1 for c in cve_list if str(c.get("reachability")) == "reachable_confirmed")
    )
    imported_raw = summary.get("imported_only")
    imported = int(
        imported_raw
        if imported_raw is not None
        else sum(1 for c in cve_list if str(c.get("reachability")) == "imported_only")
    )
    unreachable_raw = summary.get("unreachable_dependency")
    unreachable = int(
        unreachable_raw
        if unreachable_raw is not None
        else sum(1 for c in cve_list if str(c.get("reachability")) == "unreachable_dependency")
    )
    total_vulns_raw = summary.get("total_vulnerabilities")
    total_vulns = int(
        total_vulns_raw
        if total_vulns_raw is not None
        else max(len(cve_list), reachable + imported + unreachable)
    )
    total_deps = int(summary.get("total_dependencies") or 0)
    noise_raw = summary.get("noise_reduction_pct")
    noise_pct = float(
        noise_raw
        if noise_raw is not None
        else (round((unreachable / total_vulns) * 100.0, 1) if total_vulns else 0.0)
    )
    return {
        "total_dependencies": total_deps,
        "total_vulnerabilities": total_vulns,
        "reachable_confirmed": reachable,
        "imported_only": imported,
        "unreachable_dependency": unreachable,
        "noise_reduction_pct": noise_pct,
        "cves": cve_list[:15],
    }


def extract_hotspots_data(
    repo_stats: Mapping[str, Any] | None,
    findings: Sequence[Mapping[str, Any]],
    audit_domain: str,
) -> tuple[str, list[tuple[str, float]], dict[str, Any]]:
    """Return `(kind, [(label, score)], metrics_summary)` for quality/performance hotspots."""
    stats = repo_stats if isinstance(repo_stats, Mapping) else {}
    raw_recon = stats.get("recon_model")
    recon: Mapping[str, Any] = raw_recon if isinstance(raw_recon, Mapping) else {}
    norm_domain = normalize_audit_domain(audit_domain, "security")

    candidate_keys: tuple[tuple[str, str], ...]
    if norm_domain == "performance":
        candidate_keys = (("performance_hotspots", "performance"), ("quality_hotspots", "quality"))
    elif norm_domain == "quality":
        candidate_keys = (("quality_hotspots", "quality"), ("performance_hotspots", "performance"))
    else:
        candidate_keys = (("quality_hotspots", "quality"), ("performance_hotspots", "performance"))

    for key, kind in candidate_keys:
        for source in (stats, recon):
            payload = source.get(key)
            if not isinstance(payload, Mapping):
                continue
            raw_hotspots = payload.get("hotspots")
            raw_metrics = payload.get("metrics_summary")
            metrics = dict(raw_metrics) if isinstance(raw_metrics, Mapping) else {}
            bars: list[tuple[str, float]] = []
            if isinstance(raw_hotspots, Mapping):
                bars = [
                    (_hr_attr('safe_redact', safe_redact)(path), max(0.0, min(100.0, float(score))))
                    for path, score in raw_hotspots.items()
                    if isinstance(score, (int, float)) and not isinstance(score, bool)
                ]
            elif isinstance(raw_hotspots, Sequence) and not isinstance(raw_hotspots, (str, bytes)):
                for entry in raw_hotspots:
                    if isinstance(entry, Mapping):
                        lbl = str(entry.get("file_path") or entry.get("name") or entry.get("label") or "")
                        sc = entry.get("score")
                        if lbl and isinstance(sc, (int, float)) and not isinstance(sc, bool):
                            bars.append((_hr_attr('safe_redact', safe_redact)(lbl), max(0.0, min(100.0, float(sc)))))
            bars.sort(key=lambda kv: (-kv[1], kv[0]))
            if bars or metrics:
                return kind, bars[:8], metrics

    # Fallback: aggregate active findings by file_path for pure quality/performance views.
    weights = {"critical": 35.0, "high": 22.0, "medium": 12.0, "low": 6.0, "info": 2.0}
    file_scores: defaultdict[str, float] = defaultdict(float)
    domain_filter = norm_domain if norm_domain in {"quality", "performance"} else None
    for f in findings:
        f_dom = f.get("issue_domain") or _hr_attr('extract_issue_domain', extract_issue_domain)(f)
        if domain_filter and f_dom != domain_filter:
            continue
        fp = _hr_attr('safe_redact', safe_redact)(f.get("file_path") or "")
        if fp:
            file_scores[fp] += weights.get(_hr_attr('norm_severity', norm_severity)(f.get("severity")), 5.0)
    fallback_bars = [
        (fp, round(min(100.0, score), 1))
        for fp, score in sorted(file_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    ]
    return (domain_filter or "quality"), fallback_bars, {}


def extract_poc_commands(finding: Mapping[str, Any]) -> tuple[str, str]:
    """Extract redacted `(curl_command, burp_http)` from security finding PoC fields."""
    explicit_curl = finding.get("curl_command") or finding.get("poc_curl") or ""
    explicit_burp = (
        finding.get("burp_http") or finding.get("raw_http") or finding.get("http_request") or ""
    )
    poc_blob = str(finding.get("poc_code") or finding.get("poc_script") or "")
    parsed_curl, parsed_http = extract_curl_and_http(poc_blob) if poc_blob.strip() else (None, None)
    curl = _hr_attr('safe_redact', safe_redact)(explicit_curl or parsed_curl or "").strip()
    burp = _hr_attr('safe_redact', safe_redact)(explicit_burp or parsed_http or "").strip()
    return curl, burp


def _extract_dual_proof_outcome(
    finding: Mapping[str, Any],
    dp_by_id: Mapping[str, str] | None = None,
) -> str | None:
    for key in ("dual_proof_outcome", "patch_verification_outcome", "verification_status"):
        val = finding.get(key)
        if isinstance(val, str) and val.strip().upper() == "VERIFIED_FIX":
            return "VERIFIED_FIX"
    ver_result = finding.get("verification_result")
    if isinstance(ver_result, Mapping):
        for key in ("outcome", "dual_proof_outcome", "status"):
            val = ver_result.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().upper()
    meta = finding.get("finding_metadata")
    if isinstance(meta, Mapping):
        val = meta.get("dual_proof_outcome")
        if isinstance(val, str) and val.strip():
            return val.strip().upper()
    if dp_by_id:
        for id_key in ("id", "finding_id", "candidate_id"):
            fid = finding.get(id_key)
            if isinstance(fid, str) and fid in dp_by_id:
                return dp_by_id[fid]
    return None


def _build_dual_proof_index(repo_stats: Mapping[str, Any] | None) -> dict[str, str]:
    if not isinstance(repo_stats, Mapping):
        return {}
    summary = repo_stats.get("dual_proof_summary")
    if not isinstance(summary, Mapping):
        return {}
    results = summary.get("results")
    if not isinstance(results, Sequence) or isinstance(results, (str, bytes)):
        return {}
    index: dict[str, str] = {}
    for item in results:
        if isinstance(item, Mapping):
            fid = item.get("finding_id")
            outcome = item.get("outcome")
            if isinstance(fid, str) and isinstance(outcome, str) and outcome.strip():
                index[fid] = outcome.strip().upper()
    return index


def _build_patch_verification_index(repo_stats: Mapping[str, Any] | None) -> dict[str, str]:
    if not isinstance(repo_stats, Mapping):
        return {}
    pv_map = repo_stats.get("patch_verification")
    if not isinstance(pv_map, Mapping):
        return {}
    index: dict[str, str] = {}
    for fid, entry in pv_map.items():
        if not isinstance(fid, str) or not fid.strip():
            continue
        raw_status = ""
        if isinstance(entry, Mapping):
            raw_status = str(entry.get("patch_status") or "").strip().lower()
        elif isinstance(entry, str):
            raw_status = entry.strip().lower()
        if raw_status:
            index[fid] = _hr_attr('safe_redact', safe_redact)(raw_status)
    return index


def extract_patch_status(
    finding: Mapping[str, Any],
    repo_stats: Mapping[str, Any] | None = None,
    *,
    pv_by_id: Mapping[str, str] | None = None,
) -> str:
    """Resolve redacted patch verification status from finding metadata or repo_stats."""
    redact_fn: Callable[[Any], str] = _hr_attr("safe_redact", safe_redact)
    direct = finding.get("patch_status")
    if isinstance(direct, str) and direct.strip():
        return redact_fn(direct.strip().lower())
    for container_key in ("finding_metadata", "verification_result"):
        container = finding.get(container_key)
        if isinstance(container, Mapping):
            pv = container.get("patch_verification")
            if isinstance(pv, Mapping):
                st = pv.get("patch_status")
                if isinstance(st, str) and st.strip():
                    return redact_fn(st.strip().lower())
            direct_nested = container.get("patch_status")
            if isinstance(direct_nested, str) and direct_nested.strip():
                return redact_fn(direct_nested.strip().lower())
    va = finding.get("verification_artifact")
    if isinstance(va, Mapping):
        pv = va.get("patch_verification")
        if (
            isinstance(pv, Mapping)
            and isinstance(pv.get("patch_status"), str)
            and pv["patch_status"].strip()
        ):
            return redact_fn(pv["patch_status"].strip().lower())
        st = va.get("patch_status")
        if isinstance(st, str) and st.strip():
            return redact_fn(st.strip().lower())
    lookup = pv_by_id if pv_by_id is not None else _hr_attr('_build_patch_verification_index', _build_patch_verification_index)(repo_stats)
    if lookup:
        for id_key in ("id", "finding_id", "candidate_id"):
            fid = finding.get(id_key)
            if isinstance(fid, str) and fid in lookup:
                return lookup[fid]
    return ""


def _patch_status_badge_class(patch_status: str) -> str:
    st = (patch_status or "").strip().lower()
    if st == "patch_verified":
        return "patch-verified"
    if st in {
        "patch_failed",
        "patch_apply_error",
        "tests_failed",
        "patch_tests_failed",
        "still_vulnerable",
    }:
        return "patch-failed"
    return "patch-inconclusive"


class _CweTop25Hit(TypedDict):
    cwe_id: str
    rank: int
    label: str
    count: int


def build_compliance_matrix(
    findings: Sequence[Mapping[str, Any]],
    *,
    repo_stats: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute OWASP Top 10 (2021), CWE Top 25 (2024), severity, and Dual-Proof counts."""
    owasp_counts: dict[str, int] = dict.fromkeys(OWASP_2021_CATEGORIES, 0)
    severity_counts: dict[str, int] = dict.fromkeys(SEVERITY_ORDER, 0)
    cwe_counts: dict[str, int] = {}
    dual_proof_verified = 0
    dp_by_id = _hr_attr('_build_dual_proof_index', _build_dual_proof_index)(repo_stats)

    for finding in findings:
        sev = _hr_attr('norm_severity', norm_severity)(finding.get("severity"))
        severity_counts[sev] += 1

        if _hr_attr('extract_issue_domain', extract_issue_domain)(finding) == "security":
            cwe = _hr_attr('infer_cwe', infer_cwe)(finding)
            owasp_id, _ = _hr_attr('map_cwe_to_owasp', map_cwe_to_owasp)(cwe)
            owasp_counts[owasp_id] = owasp_counts.get(owasp_id, 0) + 1

            if cwe and cwe in CWE_TOP_25_2024:
                cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1

        if _hr_attr('_extract_dual_proof_outcome', _extract_dual_proof_outcome)(finding, dp_by_id) == "VERIFIED_FIX":
            dual_proof_verified += 1

    cwe_hits: list[_CweTop25Hit] = [
        {
            "cwe_id": cwe,
            "rank": CWE_TOP_25_2024[cwe][0],
            "label": CWE_TOP_25_2024[cwe][1],
            "count": count,
        }
        for cwe, count in cwe_counts.items()
    ]
    cwe_top25_hits = sorted(cwe_hits, key=lambda item: item["rank"])

    if dual_proof_verified == 0 and isinstance(repo_stats, Mapping):
        dp_summary = repo_stats.get("dual_proof_summary")
        if isinstance(dp_summary, Mapping):
            raw_count = dp_summary.get("verified_fix")
            if isinstance(raw_count, int) and raw_count > 0:
                dual_proof_verified = raw_count

    return {
        "owasp_counts": owasp_counts,
        "cwe_top25_hits": cwe_top25_hits,
        "severity_counts": severity_counts,
        "dual_proof_verified_count": dual_proof_verified,
    }


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def safe_redact(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    return redact_secrets(text) if text else ""


def safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for inline <script type='application/json'> embedding."""
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("</", "<\\/")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _truncate(text: str, limit: int) -> str:
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    return clean[: max(1, limit - 1)] + "…"


def _parse_json_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw.strip().startswith("["):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def _i18n(locale: str, audit_domain: str) -> dict[str, str]:
    title = _hr_attr('domain_display_title', domain_display_title)(audit_domain, locale, format_kind="html")
    if _hr_attr('is_english_locale', is_english_locale)(locale):
        return {
            "lang": "en",
            "title": title,
            "subtitle": "Offline Publication-Grade Interactive Audit Report",
            "theme_dark": "Obsidian Dark",
            "theme_light": "Light Paper",
            "btn_print": "Print / PDF",
            "nav_overview": "Overview",
            "nav_roadmap": "Roadmap",
            "nav_analysis": "Analysis",
            "nav_findings": "Findings",
            "nav_suppressed": "Suppressed",
            "meta_task": "Task ID",
            "meta_project": "Project",
            "meta_engine": "Engine",
            "meta_domain": "Domain",
            "meta_status": "Status",
            "meta_branch": "Branch / Ref",
            "meta_score": "Score",
            "meta_files": "Files Analyzed",
            "meta_generated": "Generated (UTC)",
            "kpi_total": "Active Findings",
            "kpi_dual_proof": "Dual-Proof Verified",
            "kpi_top25": "CWE Top 25 Hits",
            "kpi_iac": "IaC Findings",
            "kpi_secrets": "Secret Findings",
            "kpi_suppressed": "Suppressed",
            "sec_posture": "Risk Posture & Distribution",
            "matrix_heading": "Severity × Domain Matrix",
            "owasp_heading": "OWASP Top 10 (2021) Distribution",
            "cwe_top25_heading": "CWE Top 25 (2024) Hits",
            "hotspot_quality_heading": "Quality Hotspots",
            "hotspot_perf_heading": "Performance Hotspots",
            "no_top25": "No CWE Top 25 (2024) weaknesses matched.",
            "no_hotspots": "No hotspot scores recorded for this run.",
            "sec_sca": "Reachable SCA Noise Reduction",
            "sca_deps": "Dependencies",
            "sca_total": "Total CVEs",
            "sca_reachable": "Reachable Confirmed",
            "sca_imported": "Imported Only",
            "sca_unreachable": "Unreachable",
            "sca_reduction": "Noise Reduction",
            "sec_roadmap": "Phased Remediation Roadmap",
            "p0_title": "P0 · Immediate Containment",
            "p0_sub": "Critical, live_confirmed, or reachable_confirmed CVEs",
            "p1_title": "P1 · Core Hardening",
            "p1_sub": "High-severity items requiring scheduled remediation",
            "p2_title": "P2 · Technical Debt",
            "p2_sub": "Medium, low, and informational improvements",
            "roadmap_empty": "None in this phase.",
            "sec_coverage": "Coverage Ledger",
            "cov_registered": "Registered",
            "cov_analyzed": "First-Party Analyzed",
            "cov_pending": "Pending",
            "cov_deferred": "Deferred (Budget)",
            "cov_skipped": "Skipped (gen/vendor/test/asset)",
            "sec_attack_paths": "Multi-Hop Attack Paths (Call Chains)",
            "sec_findings": "Findings",
            "filter_search": "Search title, file, CWE, code...",
            "filter_domain": "All Domains",
            "filter_severity": "All Severities",
            "filter_tier": "All Verification Tiers",
            "filter_owasp": "All OWASP Categories",
            "filter_cwe": "All CWEs",
            "filter_reset": "Clear Filters",
            "expand_all": "Expand All",
            "collapse_all": "Collapse All",
            "lbl_showing": "Showing",
            "lbl_of": "/",
            "lbl_findings_unit": "findings",
            "rm_col_p0": "P0",
            "rm_col_p1": "P1",
            "rm_col_p2": "P2",
            "rm_col_live_rate": "Live-Verified Rate",
            "rm_col_patch_rate": "Patch-Verified Rate",
            "rm_col_browser": "Browser Live Proof",
            "rm_col_nornelle": "Nornelle Verified",
            "lbl_nornelle_verifypack": "Nornelle VerifyPack",
            "lbl_browser_live_proof": "Browser Live Proof",
            "lbl_sanitizer_bypass": "Sanitizer Bypass Proven",
            "lbl_sanitizer_sound": "Sanitizer Sound",
            "lbl_sanitizer_inconclusive": "Sanitizer Inconclusive",
            "lbl_sanitizer_evidence": "Sanitizer Bypass Evidence",
            "lbl_surviving_payloads": "Surviving Payloads",
            "lbl_external_verify": "External Verification",
            "lbl_browser_evidence": "Browser Live Proof Evidence",
            "copy_poc": "Copy PoC",
            "no_findings": "No active findings recorded for this task.",
            "no_match": "No findings match the active filters.",
            "lbl_description": "Description & Analysis",
            "lbl_preconditions": "Attack Preconditions",
            "lbl_critic": "Critic Review",
            "lbl_evidence": "Attack-Path Evidence Chain",
            "lbl_snippet": "Code Snippet",
            "lbl_diff": "Suggested Patch / Diff",
            "lbl_remediation": "Remediation",
            "lbl_ai_explain": "AI Explanation",
            "lbl_metrics": "Domain Metrics",
            "lbl_poc": "Verification Request / PoC",
            "lbl_verified_fix": "VERIFIED_FIX",
            "copy_loc": "Copy Location",
            "copy_patch": "Copy Patch",
            "copy_curl": "Copy cURL",
            "copy_burp": "Copy Burp HTTP",
            "copied": "Copied",
            "sec_suppressed": "Suppressed Findings Appendix",
            "suppressed_note": "Excluded from active counts, roadmap, and compliance distributions.",
            "col_title": "Finding",
            "col_domain": "Domain",
            "col_severity": "Severity",
            "col_location": "Location",
            "col_status": "Status",
            "col_reason": "Reason",
            "col_expires": "Expires",
            "no_expiry": "No expiry",
        }
    return {
        "lang": "zh-CN",
        "title": title,
        "subtitle": "离线出版级交互式审计报告",
        "theme_dark": "曜石暗色",
        "theme_light": "纸感浅色",
        "btn_print": "打印 / PDF",
        "nav_overview": "总览",
        "nav_roadmap": "路线图",
        "nav_analysis": "分布分析",
        "nav_findings": "发现明细",
        "nav_suppressed": "已忽略附录",
        "meta_task": "任务 ID",
        "meta_project": "项目",
        "meta_engine": "引擎",
        "meta_domain": "审计维度",
        "meta_status": "状态",
        "meta_branch": "分支 / 提交",
        "meta_score": "评分",
        "meta_files": "已分析文件",
        "meta_generated": "导出时间 (UTC)",
        "kpi_total": "有效发现",
        "kpi_dual_proof": "Dual-Proof 已验证",
        "kpi_top25": "CWE Top 25 命中",
        "kpi_iac": "IaC 配置发现",
        "kpi_secrets": "密钥泄露发现",
        "kpi_suppressed": "已忽略项",
        "sec_posture": "风险态势与维度分布",
        "matrix_heading": "严重度 × 维度矩阵",
        "owasp_heading": "OWASP Top 10 (2021) 分布",
        "cwe_top25_heading": "CWE Top 25 (2024) 命中清单",
        "hotspot_quality_heading": "代码质量热点",
        "hotspot_perf_heading": "性能瓶颈热点",
        "no_top25": "未命中 CWE Top 25 (2024) 弱点。",
        "no_hotspots": "本次运行暂无热点评分记录。",
        "sec_sca": "可达性 SCA 降噪分析",
        "sca_deps": "依赖总数",
        "sca_total": "CVE 总数",
        "sca_reachable": "确认可达",
        "sca_imported": "仅导入",
        "sca_unreachable": "不可达",
        "sca_reduction": "噪音削减率",
        "sec_roadmap": "分阶段修复路线图",
        "p0_title": "P0 · 立即止血",
        "p0_sub": "Critical、实境确认或可达 CVE",
        "p1_title": "P1 · 核心加固",
        "p1_sub": "High 高危项，纳入近期排期",
        "p2_title": "P2 · 技术债务",
        "p2_sub": "Medium / Low / Info 持续改进",
        "roadmap_empty": "该阶段暂无发现。",
        "sec_coverage": "覆盖账本 (Coverage Ledger)",
        "cov_registered": "登记文件",
        "cov_analyzed": "一方代码已分析",
        "cov_pending": "待分析",
        "cov_deferred": "预算延后",
        "cov_skipped": "跳过 (生成/依赖/测试/资源)",
        "sec_attack_paths": "多跳攻击路径 (Call Chains)",
        "sec_findings": "发现与问题清单",
        "filter_search": "搜索标题、文件、CWE、代码...",
        "filter_domain": "全部维度",
        "filter_severity": "全部严重度",
        "filter_tier": "全部验证层级",
        "filter_owasp": "全部 OWASP 分类",
        "filter_cwe": "全部 CWE",
        "filter_reset": "清除筛选",
        "expand_all": "全部展开",
        "collapse_all": "全部折叠",
        "lbl_showing": "显示",
        "lbl_of": "/",
        "lbl_findings_unit": "项",
        "rm_col_p0": "P0",
        "rm_col_p1": "P1",
        "rm_col_p2": "P2",
        "rm_col_live_rate": "实境验证率",
        "rm_col_patch_rate": "补丁验证率",
        "rm_col_browser": "浏览器实证数",
        "rm_col_nornelle": "Nornelle 验证数",
        "lbl_nornelle_verifypack": "Nornelle VerifyPack",
        "lbl_browser_live_proof": "Browser Live Proof",
        "lbl_sanitizer_bypass": "Sanitizer Bypass Proven",
        "lbl_sanitizer_sound": "Sanitizer Sound",
        "lbl_sanitizer_inconclusive": "Sanitizer Inconclusive",
        "lbl_sanitizer_evidence": "消毒器绕过证据",
        "lbl_surviving_payloads": "存活 Payload",
        "lbl_external_verify": "外部验证证据",
        "lbl_browser_evidence": "浏览器实境证明",
        "copy_poc": "复制 PoC",
        "no_findings": "此任务暂无有效发现记录。",
        "no_match": "当前筛选条件下没有匹配项。",
        "lbl_description": "描述与分析",
        "lbl_preconditions": "利用前提",
        "lbl_critic": "Critic 复核",
        "lbl_evidence": "攻击路径证据链",
        "lbl_snippet": "代码片段",
        "lbl_diff": "修复补丁 / Diff",
        "lbl_remediation": "修复建议",
        "lbl_ai_explain": "AI 解释",
        "lbl_metrics": "维度量化指标",
        "lbl_poc": "验证请求 / PoC",
        "lbl_verified_fix": "VERIFIED_FIX",
        "copy_loc": "复制位置",
        "copy_patch": "复制补丁",
        "copy_curl": "复制 cURL",
        "copy_burp": "复制 Burp HTTP",
        "copied": "已复制",
        "sec_suppressed": "已忽略发现附录",
        "suppressed_note": "以下项已排除出有效计数、路线图与合规统计。",
        "col_title": "发现项",
        "col_domain": "维度",
        "col_severity": "严重度",
        "col_location": "位置",
        "col_status": "状态",
        "col_reason": "原因",
        "col_expires": "到期时间",
        "no_expiry": "长期有效",
    }


REPORT_CSS = """:root {
  --bg: #faf9f7;
  --surface: #ffffff;
  --surface-subtle: #f2f0eb;
  --rule: #e4e0d8;
  --rule-strong: #c7c0b3;
  --ink: #181715;
  --ink-secondary: #4d4840;
  --muted: #767067;
  --accent: #c2410c;
  --crit: #b42318;
  --high: #c2410c;
  --med: #a16207;
  --low: #1d4ed8;
  --info: #57534e;
  --verified: #15803d;
  --diff-add-bg: #eefbf2;
  --diff-add-ink: #166534;
  --diff-del-bg: #fef2f2;
  --diff-del-ink: #991b1b;
  --diff-hunk-ink: #1d4ed8;
  --dag-bg: #faf9f7;
}
html[data-theme="dark"] {
  --bg: #0f0e0d;
  --surface: #171513;
  --surface-subtle: #201d19;
  --rule: #2d2924;
  --rule-strong: #494238;
  --ink: #f3efe8;
  --ink-secondary: #c9c1b4;
  --muted: #989083;
  --accent: #f97316;
  --crit: #f87171;
  --high: #fb923c;
  --med: #fbbf24;
  --low: #60a5fa;
  --info: #a8a29e;
  --verified: #4ade80;
  --diff-add-bg: #102418;
  --diff-add-ink: #86efac;
  --diff-del-bg: #2a1214;
  --diff-del-ink: #fca5a5;
  --diff-hunk-ink: #60a5fa;
  --dag-bg: #1b1815;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0; padding: 0;
  background: var(--bg); color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif;
  line-height: 1.6; font-size: 14px;
  -webkit-font-smoothing: antialiased;
}
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-variant-numeric: tabular-nums; }
.shell { max-width: 1120px; margin: 0 auto; padding: 0 32px 88px; }
.topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 18px 0; border-bottom: 1px solid var(--rule);
}
.brand { display: inline-flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: 0.04em; font-size: 13px; color: var(--ink); }
.topbar-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.ghost-btn, .copy-btn {
  background: transparent; color: var(--ink-secondary);
  border: 1px solid var(--rule-strong); border-radius: 3px;
  padding: 5px 11px; font-size: 12px; font-family: inherit; cursor: pointer;
  transition: border-color 0.15s, color 0.15s;
}
.ghost-btn:hover, .copy-btn:hover { border-color: var(--accent); color: var(--accent); }
.hero {
  padding: 44px 0 34px; border-bottom: 1px solid var(--rule);
  display: grid; grid-template-columns: 1fr auto; gap: 36px; align-items: center;
}
@media (max-width: 780px) { .hero { grid-template-columns: 1fr; } }
.eyebrow {
  font-size: 11px; font-weight: 600; letter-spacing: 0.14em;
  text-transform: uppercase; color: var(--accent); margin-bottom: 10px;
}
.hero h1 {
  margin: 0 0 8px; font-size: 32px; font-weight: 700; letter-spacing: -0.025em;
  line-height: 1.15; color: var(--ink);
}
.hero .subtitle { margin: 0 0 22px; color: var(--muted); font-size: 15px; }
.hero-meta {
  display: flex; flex-wrap: wrap; gap: 6px 20px; font-size: 12.5px; color: var(--ink-secondary);
}
.hero-meta strong { color: var(--muted); font-weight: 500; margin-right: 4px; }
.score-gauge { display: block; flex-shrink: 0; }
.kpi-row {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
  gap: 20px; padding: 26px 0; border-bottom: 1px solid var(--rule);
}
.kpi-item { display: flex; flex-direction: column; gap: 3px; }
.kpi-label { font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
.kpi-value { font-size: 24px; font-weight: 700; color: var(--ink); line-height: 1.2; }
.tone-crit { color: var(--crit); }
.tone-med { color: var(--med); }
.tone-verified { color: var(--verified); }
.tone-muted { color: var(--muted); }
.toc-sticky {
  position: sticky; top: 0; z-index: 20;
  background: var(--bg); border-bottom: 1px solid var(--rule);
  padding: 10px 0; display: flex; flex-wrap: wrap; gap: 18px; align-items: center;
  font-size: 12.5px;
}
.toc-sticky a { color: var(--ink-secondary); text-decoration: none; font-weight: 500; }
.toc-sticky a:hover { color: var(--accent); }
.section { padding: 40px 0 8px; border-bottom: 1px solid var(--rule); }
.section:last-of-type { border-bottom: none; }
.section-title {
  margin: 0 0 20px; font-size: 13px; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.1em; color: var(--ink);
}
.sub-heading {
  margin: 0 0 12px; font-size: 11px; font-weight: 600;
  text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted);
}
.posture-grid { display: grid; grid-template-columns: 1fr 1.15fr; gap: 40px; align-items: start; padding-bottom: 28px; }
@media (max-width: 860px) { .posture-grid { grid-template-columns: 1fr; gap: 28px; } }
.matrix-svg, .hbar-svg { display: block; max-width: 100%; height: auto; }
.owasp-row {
  display: grid; grid-template-columns: 74px 1fr 100px 28px;
  gap: 8px; align-items: center; padding: 3.5px 0; font-size: 12px; color: var(--muted);
}
.owasp-hit { color: var(--ink); font-weight: 500; }
.owasp-bar-track { height: 6px; background: var(--surface-subtle); border-radius: 1.5px; overflow: hidden; }
.owasp-bar-fill { height: 100%; background: var(--accent); }
.owasp-count { text-align: right; font-weight: 600; }
.subtle-summary { margin: 14px 0 0; font-size: 12px; color: var(--ink-secondary); }
.sca-strip {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 16px; margin-bottom: 16px;
}
.sca-hero { display: block; font-size: 28px; font-weight: 700; color: var(--verified); line-height: 1.15; }
.stacked-bar { display: flex; height: 8px; background: var(--surface-subtle); border-radius: 2px; overflow: hidden; margin-bottom: 20px; }
.seg-reach { background: var(--crit); }
.seg-imp { background: var(--med); }
.seg-unreach { background: var(--rule-strong); }
.clean-table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-bottom: 20px; }
.clean-table th {
  text-align: left; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em;
  color: var(--muted); padding: 8px 10px 8px 0; border-bottom: 1px solid var(--rule-strong);
}
.clean-table td { padding: 9px 10px 9px 0; border-bottom: 1px solid var(--rule); color: var(--ink-secondary); vertical-align: top; }
.roadmap-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 28px; padding-bottom: 28px; }
@media (max-width: 820px) { .roadmap-grid { grid-template-columns: 1fr; } }
.roadmap-col { border-top: 2px solid var(--rule-strong); padding-top: 14px; }
.phase-p0 { border-top-color: var(--crit); }
.phase-p1 { border-top-color: var(--high); }
.phase-p2 { border-top-color: var(--low); }
.roadmap-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
.roadmap-head h3 { margin: 0; font-size: 13.5px; font-weight: 700; color: var(--ink); }
.roadmap-count { font-size: 18px; font-weight: 700; color: var(--ink); }
.roadmap-sub { margin: 4px 0 12px; font-size: 12px; color: var(--muted); }
.roadmap-list { list-style: none; margin: 0; padding: 0; }
.roadmap-list li { border-top: 1px solid var(--rule); }
.roadmap-link {
  display: grid; grid-template-columns: 16px 1fr; gap: 4px 8px;
  padding: 8px 0; text-decoration: none; color: var(--ink); font-size: 12.5px;
}
.roadmap-link:hover .roadmap-item-title { color: var(--accent); }
.roadmap-loc { grid-column: 2; font-size: 11px; color: var(--muted); word-break: break-all; }
.chain-item { padding: 14px 0 22px; border-bottom: 1px solid var(--rule); }
.chain-item:last-child { border-bottom: none; }
.chain-head { display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; margin-bottom: 8px; font-size: 12.5px; }
.chain-route { color: var(--ink); font-weight: 600; }
.dag-scroll { overflow-x: auto; padding: 6px 0; }
.dag-svg { display: block; max-width: none; height: auto; }
.dag-node-bg { fill: var(--dag-bg); }
.dag-node-title { fill: var(--ink); }
.dag-node-loc { fill: var(--muted); }
.toolbar {
  display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
  padding: 12px 0 18px; border-bottom: 1px solid var(--rule); margin-bottom: 4px;
}
.toolbar input, .toolbar select, .toolbar button {
  background: var(--surface); color: var(--ink);
  border: 1px solid var(--rule-strong); border-radius: 3px;
  padding: 6px 10px; font-size: 12.5px; font-family: inherit;
}
.toolbar input { flex: 1 1 200px; min-width: 170px; }
.toolbar button { cursor: pointer; }
.toolbar button:hover { border-color: var(--accent); color: var(--accent); }
.match-counter { margin-left: auto; font-size: 12px; color: var(--muted); }
.finding-card { border-bottom: 1px solid var(--rule); padding: 4px 0 4px 16px; border-left: 2.5px solid var(--rule-strong); margin: 18px 0; }
.finding-card[hidden] { display: none; }
.sev-border-critical { border-left-color: var(--crit); }
.sev-border-high { border-left-color: var(--high); }
.sev-border-medium { border-left-color: var(--med); }
.sev-border-low { border-left-color: var(--low); }
.sev-border-info { border-left-color: var(--info); }
.finding-head { list-style: none; padding: 10px 0; cursor: pointer; display: block; }
.finding-head::-webkit-details-marker { display: none; }
.finding-title-row { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 16px; align-items: baseline; }
.finding-title { font-weight: 700; font-size: 16px; letter-spacing: -0.01em; color: var(--ink); }
.finding-loc { font-size: 12px; color: var(--muted); word-break: break-all; }
.meta-line { margin-top: 4px; font-size: 11.5px; color: var(--muted); letter-spacing: 0.02em; }
.meta-tok { color: var(--ink-secondary); }
.sev-text { font-weight: 700; font-size: 11px; letter-spacing: 0.05em; }
.sev-critical { color: var(--crit); }
.sev-high { color: var(--high); }
.sev-medium { color: var(--med); }
.sev-low { color: var(--low); }
.sev-info { color: var(--info); }
.verified-text { color: var(--verified); font-weight: 700; }
.patch-badge { padding: 1px 6px; border-radius: 3px; font-weight: 600; font-size: 11px; }
.patch-verified { color: var(--verified); border: 1px solid var(--verified); }
.patch-failed { color: #b42318; border: 1px solid #b42318; }
.patch-inconclusive { color: var(--ink-secondary); border: 1px solid var(--rule); }
.pill-badge { padding: 1px 6px; border-radius: 3px; font-weight: 600; font-size: 11px; display: inline-block; }
.pill-nornelle { color: #7c3aed; border: 1px solid #7c3aed; background: rgba(124, 58, 237, 0.08); }
.pill-browser { color: #0369a1; border: 1px solid #0369a1; background: rgba(3, 105, 161, 0.08); }
.pill-sanitizer-bypass { color: #b45309; border: 1px solid #d97706; background: rgba(217, 119, 6, 0.12); }
.pill-sanitizer-sound { color: var(--verified); border: 1px solid var(--verified); background: rgba(21, 128, 61, 0.08); }
.pill-sanitizer-inconclusive { color: var(--ink-secondary); border: 1px solid var(--rule-strong); }
.pill-oast-verified { color: #0f766e; border: 1px solid #0f766e; background: rgba(15, 118, 110, 0.1); }
.pill-oast-proto { color: #0e7490; border: 1px solid #0e7490; background: rgba(14, 116, 144, 0.08); }
.pill-native { color: #b91c1c; border: 1px solid #b91c1c; background: rgba(185, 28, 28, 0.08); }
.pill-redos { color: #c2410c; border: 1px solid #c2410c; background: rgba(194, 65, 12, 0.1); }
.pill-access { color: #4338ca; border: 1px solid #6366f1; background: rgba(99, 102, 241, 0.08); }
.pill-dispatch { color: #6d28d9; border: 1px solid #8b5cf6; background: rgba(139, 92, 246, 0.08); }
.proof-card { margin-top: 14px; padding: 12px 14px; border: 1px solid var(--rule-strong); border-radius: 4px; background: var(--surface); }
.proof-card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; font-size: 12.5px; }
.proof-kv { display: flex; flex-wrap: wrap; gap: 6px 18px; font-size: 12px; color: var(--ink-secondary); margin-bottom: 8px; }
.proof-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }
.proof-sub { margin-top: 8px; font-size: 12px; }
.oast-timeline { list-style: none; margin: 8px 0 0; padding: 0; display: flex; flex-direction: column; gap: 4px; font-size: 12px; }
.oast-event { padding: 4px 8px; border-left: 2px solid #0f766e; background: var(--surface-subtle); }
.redos-sparkline-svg { display: block; max-width: 100%; height: auto; margin-top: 8px; }
.regression-banner { margin: 18px 0 0; padding: 14px 18px; border: 1px solid var(--rule-strong); border-left: 3px solid var(--accent); border-radius: 4px; background: var(--surface); }
.regression-banner-title { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.1em; color: var(--accent); margin-bottom: 10px; }
.regression-banner-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 14px; }
html[data-theme="dark"] .pill-oast-verified { color: #5eead4; border-color: #14b8a6; background: rgba(20, 184, 166, 0.16); }
html[data-theme="dark"] .pill-access { color: #a5b4fc; border-color: #818cf8; background: rgba(129, 140, 248, 0.16); }
html[data-theme="dark"] .pill-dispatch { color: #c4b5fd; border-color: #a78bfa; background: rgba(167, 139, 250, 0.16); }
html[data-theme="dark"] .pill-native { color: #fca5a5; border-color: #f87171; background: rgba(248, 113, 113, 0.16); }
html[data-theme="dark"] .pill-redos { color: #fdba74; border-color: #fb923c; background: rgba(251, 146, 60, 0.16); }
html[data-theme="dark"] .pill-nornelle { color: #c4b5fd; border-color: #8b5cf6; background: rgba(139, 92, 246, 0.16); }
html[data-theme="dark"] .pill-browser { color: #7dd3fc; border-color: #38bdf8; background: rgba(56, 189, 248, 0.16); }
html[data-theme="dark"] .pill-sanitizer-bypass { color: #fcd34d; border-color: #f59e0b; background: rgba(245, 158, 11, 0.18); }
.roadmap-summary-table { margin-bottom: 24px; }
.roadmap-summary-table td { font-size: 15px; font-weight: 700; }
.diff-sbs-wrap { margin: 8px 0 0; overflow-x: auto; border: 1px solid var(--rule); border-radius: 3px; background: var(--surface-subtle); }
.diff-sbs-table { width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 12px; line-height: 1.45; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.diff-col-ln { width: 44px; }
.diff-col-code { width: calc(50% - 44px); }
.diff-sbs-table td { padding: 1px 6px; vertical-align: top; border-bottom: 1px solid rgba(128, 128, 128, 0.12); }
.diff-ln { text-align: right; color: var(--muted); user-select: none; border-right: 1px solid var(--rule); background: var(--surface-subtle); }
.diff-ln-add { color: var(--diff-add-ink); background: var(--diff-add-bg); }
.diff-ln-del { color: var(--diff-del-ink); background: var(--diff-del-bg); }
.diff-code { white-space: pre; overflow-x: auto; color: var(--ink); border-right: 1px solid var(--rule); }
.diff-code code { font-family: inherit; }
.diff-ctx { background: var(--surface); }
.diff-empty { background: var(--surface-subtle); }
.diff-hunk-row td, .diff-meta-row td { padding: 3px 8px; background: var(--surface-subtle); border-right: none; }
.finding-body { padding: 6px 0 18px; }
.action-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.detail-block { margin-top: 14px; }
.detail-block h4 {
  margin: 0 0 5px; font-size: 10.5px; font-weight: 600;
  text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted);
}
.detail-block p { margin: 0; white-space: pre-wrap; word-break: break-word; color: var(--ink-secondary); font-size: 13.5px; max-width: 78ch; }
.metrics-strip { display: flex; flex-wrap: wrap; gap: 10px 24px; padding: 10px 0; border-top: 1px solid var(--rule); border-bottom: 1px solid var(--rule); }
.metric-pair { display: flex; gap: 8px; align-items: baseline; font-size: 12.5px; }
.metric-k { color: var(--muted); }
.metric-v { color: var(--ink); font-weight: 600; }
.sub-details { margin-top: 14px; border-top: 1px solid var(--rule); padding-top: 10px; }
.sub-details summary { cursor: pointer; font-size: 12px; font-weight: 600; color: var(--ink-secondary); }
.code-block, .diff-block {
  margin: 8px 0 0; padding: 12px 14px; background: var(--surface-subtle);
  border-radius: 3px; overflow-x: auto; font-size: 12px; line-height: 1.5;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  white-space: pre; color: var(--ink);
}
.diff-line { display: block; padding: 0 4px; }
.diff-add { background: var(--diff-add-bg); color: var(--diff-add-ink); }
.diff-del { background: var(--diff-del-bg); color: var(--diff-del-ink); }
.diff-hunk { color: var(--diff-hunk-ink); font-weight: 600; }
.diff-meta { color: var(--muted); font-weight: 600; }
.ev-list { list-style: none; padding: 0; margin: 10px 0 0; display: flex; flex-direction: column; gap: 10px; }
.ev-step { border-top: 1px dashed var(--rule); padding-top: 8px; }
.ev-step-head { display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; font-size: 12px; color: var(--ink-secondary); }
.ev-role { color: var(--accent); font-weight: 600; }
.muted-note { color: var(--muted); font-size: 12px; margin: 6px 0; }
.appendix-summary { cursor: pointer; list-style: none; }
.appendix-summary::-webkit-details-marker { display: none; }
.empty-state { padding: 28px 0; text-align: center; color: var(--muted); border-top: 1px dashed var(--rule-strong); border-bottom: 1px dashed var(--rule-strong); margin: 16px 0; }
@media print {
  html, html[data-theme="dark"] {
    --bg: #ffffff; --surface: #ffffff; --surface-subtle: #f5f5f3;
    --rule: #d9d9d4; --rule-strong: #9e9e98;
    --ink: #111111; --ink-secondary: #333330; --muted: #5a5a55;
    --accent: #9a3412; --crit: #991b1b; --high: #9a3412; --med: #854d0e;
    --low: #1e40af; --verified: #166534;
    --diff-add-bg: #ecfdf3; --diff-add-ink: #14532d;
    --diff-del-bg: #fef2f2; --diff-del-ink: #7f1d1d; --diff-hunk-ink: #1e40af;
    --dag-bg: #fafaf8;
  }
  .topbar-actions, .toc-sticky, .toolbar, .action-bar { display: none !important; }
  .shell { max-width: none; padding: 0; }
  .finding-card { break-inside: avoid; page-break-inside: avoid; }
  .finding-card[hidden] { display: block !important; }
  details > * { display: block !important; }
  .code-block, .diff-block { white-space: pre-wrap; word-break: break-word; }
  .diff-code { white-space: pre-wrap; word-break: break-word; }
  .dag-scroll { break-inside: avoid; page-break-inside: avoid; }
  .dag-node-bg { fill: #fafaf8 !important; stroke: #333330 !important; }
  .dag-node-title { fill: #111111 !important; }
  .dag-node-loc { fill: #444440 !important; }
  .pill-nornelle { color: #5b21b6 !important; border-color: #5b21b6 !important; }
  .pill-browser { color: #075985 !important; border-color: #075985 !important; }
  .pill-sanitizer-bypass { color: #92400e !important; border-color: #92400e !important; }
}"""


REPORT_JS = """(function () {
  "use strict";
  var dataEl = document.getElementById("shadowlens-data");
  if (!dataEl) return;
  var payload;
  try {
    payload = JSON.parse(dataEl.textContent || "{}");
  } catch (_err) {
    return;
  }
  var findings = Array.isArray(payload.findings) ? payload.findings : [];
  var labels = payload.labels || {};
  var root = document.documentElement;
  var themeBtn = document.getElementById("btn-theme");
  var printBtn = document.getElementById("btn-print");
  var searchEl = document.getElementById("filter-search");
  var domainEl = document.getElementById("filter-domain");
  var sevEl = document.getElementById("filter-severity");
  var tierEl = document.getElementById("filter-tier");
  var owaspEl = document.getElementById("filter-owasp");
  var cweEl = document.getElementById("filter-cwe");
  var resetBtn = document.getElementById("btn-reset");
  var expandBtn = document.getElementById("btn-expand");
  var collapseBtn = document.getElementById("btn-collapse");
  var counterEl = document.getElementById("match-counter");
  var noMatchEl = document.getElementById("no-match-box");
  var container = document.getElementById("findings-container");

  function setTheme(theme, persist) {
    var next = theme === "dark" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    if (themeBtn) {
      themeBtn.textContent = next === "dark" ? (labels.theme_light || "Light") : (labels.theme_dark || "Dark");
    }
    if (persist) {
      try { sessionStorage.setItem("shadowlens-report-theme", next); } catch (_e) {}
    }
  }
  var savedTheme = null;
  try { savedTheme = sessionStorage.getItem("shadowlens-report-theme"); } catch (_e) {}
  if (savedTheme === "dark" || savedTheme === "light") {
    setTheme(savedTheme, false);
  } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
    setTheme("dark", false);
  } else {
    setTheme("light", false);
  }
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      setTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark", true);
    });
  }
  if (printBtn) {
    printBtn.addEventListener("click", function () { window.print(); });
  }

  function fillSelect(select, defaultLabel, items, defaultVal) {
    while (select.firstChild) select.removeChild(select.firstChild);
    var defOpt = document.createElement("option");
    defOpt.value = defaultVal !== undefined ? defaultVal : "";
    defOpt.textContent = defaultLabel;
    select.appendChild(defOpt);
    items.forEach(function (entry) {
      var opt = document.createElement("option");
      opt.value = entry.value;
      opt.textContent = entry.label;
      select.appendChild(opt);
    });
  }

  var canonicalTiers = Array.isArray(payload.canonical_tiers) ? payload.canonical_tiers : [
    "tier_a_live_verified",
    "nornelle_verified",
    "browser_live_proof",
    "patch_verified",
    "unverified"
  ];
  var tierSeen = {};
  var tierList = [];
  canonicalTiers.forEach(function (t) {
    if (t && !tierSeen[t]) {
      tierSeen[t] = true;
      tierList.push(t);
    }
  });
  var owaspMap = {};
  var cweSet = {};
  var findingByIdx = {};
  var extraTiers = [];
  findings.forEach(function (f) {
    findingByIdx[String(f.index)] = f;
    if (f.verification_tier && !tierSeen[f.verification_tier]) {
      tierSeen[f.verification_tier] = true;
      extraTiers.push(f.verification_tier);
    }
    if (f.owasp_id) owaspMap[f.owasp_id] = f.owasp_name || f.owasp_id;
    if (f.cwe_id) cweSet[f.cwe_id] = true;
  });
  extraTiers.sort().forEach(function (t) { tierList.push(t); });

  fillSelect(
    tierEl,
    labels.all_tier || "All Tiers",
    tierList.map(function (t) { return { value: t, label: t }; }),
    "all"
  );
  fillSelect(
    owaspEl,
    labels.all_owasp || "All OWASP",
    Object.keys(owaspMap).sort().map(function (id) { return { value: id, label: id + " · " + owaspMap[id] }; }),
    ""
  );
  fillSelect(
    cweEl,
    labels.all_cwe || "All CWE",
    Object.keys(cweSet).sort().map(function (cwe) { return { value: cwe, label: cwe }; }),
    ""
  );

  var noMatchText = document.createElement("span");
  noMatchText.textContent = labels.no_match || "No findings match the active filters.";
  noMatchEl.appendChild(noMatchText);

  var cardByIdx = {};
  var cards = container.querySelectorAll(".finding-card");
  for (var i = 0; i < cards.length; i++) {
    cardByIdx[cards[i].getAttribute("data-idx")] = cards[i];
  }

  function applyFilters() {
    var q = (searchEl.value || "").trim().toLowerCase();
    var dom = domainEl.value || "all";
    var sev = sevEl.value || "all";
    var tier = tierEl.value || "all";
    var owasp = owaspEl.value || "";
    var cwe = cweEl.value || "";
    var visible = 0;

    findings.forEach(function (f) {
      var ok = true;
      if (dom && dom !== "all" && f.issue_domain !== dom) ok = false;
      if (ok && sev && sev !== "all" && f.severity !== sev) ok = false;
      if (ok && tier && tier !== "all") {
        var srcs = Array.isArray(f.verification_sources) ? f.verification_sources : [];
        if (srcs.indexOf(tier) === -1 && f.verification_tier !== tier) ok = false;
      }
      if (ok && owasp && f.owasp_id !== owasp) ok = false;
      if (ok && cwe && f.cwe_id !== cwe) ok = false;
      if (ok && q && String(f.search_text || "").indexOf(q) === -1) ok = false;
      var card = cardByIdx[String(f.index)];
      if (card) card.hidden = !ok;
      if (ok) visible += 1;
    });

    var unit = labels.findings_unit ? " " + labels.findings_unit : "";
    counterEl.textContent = (labels.showing || "Showing") + " " + visible + " " + (labels.of || "/") + " " + findings.length + unit;
    noMatchEl.hidden = !(findings.length > 0 && visible === 0);
  }

  function setAllOpen(isOpen) {
    var allDetails = container.querySelectorAll(".finding-details");
    for (var j = 0; j < allDetails.length; j++) {
      allDetails[j].open = isOpen;
    }
  }

  function copyText(text, btn) {
    var orig = btn.textContent;
    function done() {
      btn.textContent = labels.copied || "Copied";
      setTimeout(function () { btn.textContent = orig; }, 1400);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }
  function fallbackCopy(text, cb) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_e) {}
    document.body.removeChild(ta);
    cb();
  }

  var copyBtns = document.querySelectorAll(".copy-btn");
  for (var k = 0; k < copyBtns.length; k++) {
    copyBtns[k].addEventListener("click", function () {
      var idx = this.getAttribute("data-idx");
      var kind = this.getAttribute("data-copy-kind");
      var f = findingByIdx[idx];
      if (!f) return;
      var key = kind === "location" ? "copy_location" : kind === "patch" ? "copy_patch" : kind === "curl" ? "copy_curl" : kind === "poc" ? "copy_poc" : "copy_burp";
      var val = String(f[key] || "");
      if (val) copyText(val, this);
    });
  }

  searchEl.addEventListener("input", applyFilters);
  domainEl.addEventListener("change", applyFilters);
  sevEl.addEventListener("change", applyFilters);
  tierEl.addEventListener("change", applyFilters);
  owaspEl.addEventListener("change", applyFilters);
  cweEl.addEventListener("change", applyFilters);
  resetBtn.addEventListener("click", function () {
    searchEl.value = "";
    domainEl.value = "all";
    sevEl.value = "all";
    tierEl.value = "all";
    owaspEl.value = "";
    cweEl.value = "";
    applyFilters();
  });
  expandBtn.addEventListener("click", function () { setAllOpen(true); });
  collapseBtn.addEventListener("click", function () { setAllOpen(false); });
  applyFilters();
})();"""
