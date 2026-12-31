"""Offline interactive single-file HTML report generator (v2) and shared report visuals."""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from pygments import lex
from pygments.lexers import DiffLexer
from pygments.token import Token

from app.services.audit_engine.audit_domain import (
    ISSUE_DOMAINS,
    classify_finding_domain,
    normalize_audit_domain,
    normalize_issue_domain,
)
from app.services.audit_engine.poc_template_synthesizer import extract_curl_and_http
from app.services.finding_localization_service import apply_translation_overlay
from app.utils.redaction import redact_secrets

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
    return en if is_english_locale(locale) else zh


def domain_label(domain: str, locale: str) -> str:
    norm = normalize_issue_domain(domain, "security")
    return (_DOMAIN_LABELS_EN if is_english_locale(locale) else _DOMAIN_LABELS_ZH)[norm]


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


def infer_cwe(finding: Mapping[str, Any]) -> str | None:
    explicit = normalize_cwe_id(finding.get("cwe_id"))
    if explicit:
        return explicit
    for field in ("vulnerability_type", "issue_type", "title"):
        text = str(finding.get(field) or "").strip().lower()
        if not text:
            continue
        for token, cwe in _VULN_TYPE_TO_CWE:
            if token in text:
                return cwe
    return None


def map_cwe_to_owasp(cwe_id: str | None) -> tuple[str, str]:
    """Map a CWE identifier to its OWASP Top 10 (2021) `(id, name)` tuple."""
    norm = normalize_cwe_id(cwe_id)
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
    reason = safe_redact(rule.get("reason") or finding.get("suppression_reason") or "").strip()
    expires_at = str(rule.get("expires_at") or finding.get("suppression_expires_at") or "").strip()
    return {
        "status": safe_redact(status),
        "reason": reason,
        "expires_at": safe_redact(expires_at),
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
    sev = norm_severity(finding.get("severity"))
    tier = str(finding.get("verification_tier") or "").strip().lower()
    v_status = _extract_verification_status(finding)
    reach = _extract_reachability(finding)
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
        priority = item.get("priority") or resolve_finding_priority(item)
        bucket = priority if priority in buckets else "P2"
        entry = dict(item)
        entry.setdefault("index", idx)
        entry["priority"] = bucket
        buckets[bucket].append(entry)
    for bucket in buckets.values():
        bucket.sort(key=lambda f: (_SEVERITY_RANK.get(norm_severity(f.get("severity")), 9), f["index"]))
    return buckets


def build_domain_severity_matrix(
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, dict[str, int]]:
    """Count active findings by issue_domain x severity."""
    matrix = {dom: dict.fromkeys(SEVERITY_ORDER, 0) for dom in ISSUE_DOMAINS}
    for finding in findings:
        dom = finding.get("issue_domain") or extract_issue_domain(finding)
        dom_key = normalize_issue_domain(dom, "security")
        sev = norm_severity(finding.get("severity"))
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
            return safe_redact(val.strip())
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
    summary = raw.get("summary") if isinstance(raw.get("summary"), Mapping) else {}

    reachable = int(
        summary.get("reachable_confirmed")
        if summary.get("reachable_confirmed") is not None
        else sum(1 for c in cve_list if str(c.get("reachability")) == "reachable_confirmed")
    )
    imported = int(
        summary.get("imported_only")
        if summary.get("imported_only") is not None
        else sum(1 for c in cve_list if str(c.get("reachability")) == "imported_only")
    )
    unreachable = int(
        summary.get("unreachable_dependency")
        if summary.get("unreachable_dependency") is not None
        else sum(1 for c in cve_list if str(c.get("reachability")) == "unreachable_dependency")
    )
    total_vulns = int(
        summary.get("total_vulnerabilities")
        if summary.get("total_vulnerabilities") is not None
        else max(len(cve_list), reachable + imported + unreachable)
    )
    total_deps = int(summary.get("total_dependencies") or 0)
    noise_pct = float(
        summary.get("noise_reduction_pct")
        if summary.get("noise_reduction_pct") is not None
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
    recon = stats.get("recon_model") if isinstance(stats.get("recon_model"), Mapping) else {}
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
            metrics = (
                dict(payload.get("metrics_summary"))
                if isinstance(payload.get("metrics_summary"), Mapping)
                else {}
            )
            bars: list[tuple[str, float]] = []
            if isinstance(raw_hotspots, Mapping):
                bars = [
                    (safe_redact(path), max(0.0, min(100.0, float(score))))
                    for path, score in raw_hotspots.items()
                    if isinstance(score, (int, float)) and not isinstance(score, bool)
                ]
            elif isinstance(raw_hotspots, Sequence) and not isinstance(raw_hotspots, (str, bytes)):
                for entry in raw_hotspots:
                    if isinstance(entry, Mapping):
                        lbl = str(entry.get("file_path") or entry.get("name") or entry.get("label") or "")
                        sc = entry.get("score")
                        if lbl and isinstance(sc, (int, float)) and not isinstance(sc, bool):
                            bars.append((safe_redact(lbl), max(0.0, min(100.0, float(sc)))))
            bars.sort(key=lambda kv: (-kv[1], kv[0]))
            if bars or metrics:
                return kind, bars[:8], metrics

    # Fallback: aggregate active findings by file_path for pure quality/performance views.
    weights = {"critical": 35.0, "high": 22.0, "medium": 12.0, "low": 6.0, "info": 2.0}
    file_scores: Counter[str] = Counter()
    domain_filter = norm_domain if norm_domain in {"quality", "performance"} else None
    for f in findings:
        f_dom = f.get("issue_domain") or extract_issue_domain(f)
        if domain_filter and f_dom != domain_filter:
            continue
        fp = safe_redact(f.get("file_path") or "")
        if fp:
            file_scores[fp] += weights.get(norm_severity(f.get("severity")), 5.0)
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
    curl = safe_redact(explicit_curl or parsed_curl or "").strip()
    burp = safe_redact(explicit_burp or parsed_http or "").strip()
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
            index[fid] = safe_redact(raw_status)
    return index


def extract_patch_status(
    finding: Mapping[str, Any],
    repo_stats: Mapping[str, Any] | None = None,
    *,
    pv_by_id: Mapping[str, str] | None = None,
) -> str:
    """Resolve redacted patch verification status from finding metadata or repo_stats."""
    direct = finding.get("patch_status")
    if isinstance(direct, str) and direct.strip():
        return safe_redact(direct.strip().lower())
    for container_key in ("finding_metadata", "verification_result"):
        container = finding.get(container_key)
        if isinstance(container, Mapping):
            pv = container.get("patch_verification")
            if isinstance(pv, Mapping):
                st = pv.get("patch_status")
                if isinstance(st, str) and st.strip():
                    return safe_redact(st.strip().lower())
            direct_nested = container.get("patch_status")
            if isinstance(direct_nested, str) and direct_nested.strip():
                return safe_redact(direct_nested.strip().lower())
    va = finding.get("verification_artifact")
    if isinstance(va, Mapping):
        pv = va.get("patch_verification")
        if (
            isinstance(pv, Mapping)
            and isinstance(pv.get("patch_status"), str)
            and pv["patch_status"].strip()
        ):
            return safe_redact(pv["patch_status"].strip().lower())
        st = va.get("patch_status")
        if isinstance(st, str) and st.strip():
            return safe_redact(st.strip().lower())
    lookup = pv_by_id if pv_by_id is not None else _build_patch_verification_index(repo_stats)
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
    dp_by_id = _build_dual_proof_index(repo_stats)

    for finding in findings:
        sev = norm_severity(finding.get("severity"))
        severity_counts[sev] += 1

        cwe = infer_cwe(finding)
        owasp_id, _ = map_cwe_to_owasp(cwe)
        owasp_counts[owasp_id] = owasp_counts.get(owasp_id, 0) + 1

        if cwe and cwe in CWE_TOP_25_2024:
            cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1

        if _extract_dual_proof_outcome(finding, dp_by_id) == "VERIFIED_FIX":
            dual_proof_verified += 1

    cwe_top25_hits = sorted(
        (
            {
                "cwe_id": cwe,
                "rank": CWE_TOP_25_2024[cwe][0],
                "label": CWE_TOP_25_2024[cwe][1],
                "count": count,
            }
            for cwe, count in cwe_counts.items()
        ),
        key=lambda item: item["rank"],
    )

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


def _edge_style(kind: str) -> tuple[str, bool]:
    norm = (kind or "direct").strip().lower()
    if norm in _EDGE_COLORS:
        return _EDGE_COLORS[norm]
    for prefix, style in _EDGE_COLORS.items():
        if prefix in norm:
            return style
    return ("#78716c", False)


def render_shadowlens_emblem_svg(size: int = 34, *, color: str = "#c2410c") -> str:
    """Minimal geometric aperture emblem with zero external namespace URLs."""
    return (
        f'<svg class="brand-emblem" width="{size}" height="{size}" viewBox="0 0 36 36" '
        f'aria-hidden="true">'
        f'<circle cx="18" cy="18" r="15" fill="none" stroke="{_esc(color)}" stroke-width="2"/>'
        f'<circle cx="18" cy="18" r="8" fill="none" stroke="{_esc(color)}" stroke-width="1.6"/>'
        f'<path d="M18 3 L18 9 M18 27 L18 33 M3 18 L9 18 M27 18 L33 18" '
        f'stroke="{_esc(color)}" stroke-width="1.6" stroke-linecap="round"/>'
        f'<circle cx="18" cy="18" r="2.6" fill="{_esc(color)}"/>'
        f"</svg>"
    )


def render_score_gauge_svg(
    score: float | None,
    *,
    size: int = 124,
    label: str = "SCORE",
    theme_vars: bool = True,
) -> str:
    """Render a publication-grade circular score gauge SVG (0-100)."""
    radius = 48
    stroke_w = 8
    cx = cy = 60
    circumference = 2 * 3.14159265 * radius
    if score is None:
        pct = 0.0
        value_text = "—"
        ring_color = "var(--muted)" if theme_vars else _SCORE_HEX["empty"]
    else:
        pct = max(0.0, min(100.0, float(score)))
        value_text = f"{int(round(pct))}" if abs(pct - round(pct)) < 0.05 else f"{pct:.1f}"
        if pct >= 80:
            ring_color = "var(--verified)" if theme_vars else _SCORE_HEX["good"]
        elif pct >= 60:
            ring_color = "var(--med)" if theme_vars else _SCORE_HEX["fair"]
        elif pct >= 40:
            ring_color = "var(--high)" if theme_vars else _SCORE_HEX["warn"]
        else:
            ring_color = "var(--crit)" if theme_vars else _SCORE_HEX["bad"]

    dash = circumference * (pct / 100.0)
    track_color = "var(--rule)" if theme_vars else "#e4e0d8"
    ink_color = "var(--ink)" if theme_vars else "#181715"
    muted_color = "var(--muted)" if theme_vars else "#767067"
    return (
        f'<svg class="score-gauge" role="img" aria-label="{_esc(label)}: {_esc(value_text)}/100" '
        f'width="{size}" height="{size}" viewBox="0 0 120 120">'
        f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="{track_color}" '
        f'stroke-width="{stroke_w}"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="{ring_color}" '
        f'stroke-width="{stroke_w}" stroke-linecap="round" '
        f'stroke-dasharray="{dash:.2f} {circumference:.2f}" '
        f'transform="rotate(-90 {cx} {cy})"/>'
        f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" fill="{ink_color}" '
        f'font-size="28" font-weight="700" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
        f"{_esc(value_text)}</text>"
        f'<text x="{cx}" y="{cy + 24}" text-anchor="middle" fill="{muted_color}" '
        f'font-size="8.5" letter-spacing="1.2" '
        f'font-family="-apple-system,Segoe UI,sans-serif">{_esc(label)}</text>'
        f"</svg>"
    )


def render_severity_domain_svg(
    matrix: Mapping[str, Mapping[str, int]],
    *,
    locale: str = "zh",
    theme_vars: bool = True,
) -> str:
    """Render a crisp Severity x Domain matrix SVG with proportional cell tinting."""
    is_en = is_english_locale(locale)
    cols = [("security", "SEC" if is_en else "安全"), ("quality", "QUAL" if is_en else "质量"), ("performance", "PERF" if is_en else "性能")]
    width = 390
    row_h = 28
    head_h = 28
    left_w = 88
    col_w = 78
    total_w = 68
    height = head_h + len(SEVERITY_ORDER) * row_h + 10

    max_val = max(
        (int(matrix.get(dom, {}).get(sev, 0)) for dom in ISSUE_DOMAINS for sev in SEVERITY_ORDER),
        default=0,
    ) or 1

    sev_colors = {
        "critical": "#b42318",
        "high": "#c2410c",
        "medium": "#a16207",
        "low": "#1d4ed8",
        "info": "#64748b",
    }
    ink = "var(--ink)" if theme_vars else "#181715"
    muted = "var(--muted)" if theme_vars else "#767067"
    rule = "var(--rule)" if theme_vars else "#e4e0d8"

    parts = [
        f'<svg class="matrix-svg" role="img" aria-label="Severity by Domain Matrix" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">'
    ]
    # Header labels
    for c_idx, (_, lbl) in enumerate(cols):
        cx = left_w + c_idx * col_w + col_w / 2
        parts.append(
            f'<text x="{cx:.1f}" y="17" text-anchor="middle" fill="{muted}" '
            f'font-size="9.5" font-weight="600" letter-spacing="0.8">{_esc(lbl)}</text>'
        )
    parts.append(
        f'<text x="{left_w + 3 * col_w + total_w / 2:.1f}" y="17" text-anchor="middle" '
        f'fill="{muted}" font-size="9.5" font-weight="600" letter-spacing="0.8">'
        f'{"TOTAL" if is_en else "合计"}</text>'
    )
    parts.append(f'<line x1="0" y1="{head_h - 4}" x2="{width}" y2="{head_h - 4}" stroke="{rule}" stroke-width="1"/>')

    for r_idx, sev in enumerate(SEVERITY_ORDER):
        y = head_h + r_idx * row_h
        row_total = 0
        s_color = sev_colors[sev]
        parts.append(
            f'<circle cx="8" cy="{y + row_h / 2:.1f}" r="3" fill="{s_color}"/>'
        )
        parts.append(
            f'<text x="18" y="{y + row_h / 2 + 4:.1f}" fill="{ink}" font-size="10.5" '
            f'font-weight="600">{_esc(sev.upper())}</text>'
        )
        for c_idx, (dom, _) in enumerate(cols):
            val = int(matrix.get(dom, {}).get(sev, 0))
            row_total += val
            x = left_w + c_idx * col_w + 4
            if val > 0:
                opacity = 0.14 + 0.34 * (val / max_val)
                parts.append(
                    f'<rect x="{x}" y="{y + 3}" width="{col_w - 8}" height="{row_h - 6}" rx="2" '
                    f'fill="{s_color}" fill-opacity="{opacity:.2f}"/>'
                )
            parts.append(
                f'<text x="{x + (col_w - 8) / 2:.1f}" y="{y + row_h / 2 + 4:.1f}" '
                f'text-anchor="middle" fill="{ink if val else muted}" '
                f'font-size="11" font-weight="{"700" if val else "400"}" '
                f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{val}</text>'
            )
        tx = left_w + 3 * col_w + total_w / 2
        parts.append(
            f'<text x="{tx:.1f}" y="{y + row_h / 2 + 4:.1f}" text-anchor="middle" '
            f'fill="{ink if row_total else muted}" font-size="11" '
            f'font-weight="{"700" if row_total else "400"}" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{row_total}</text>'
        )
        if r_idx < len(SEVERITY_ORDER) - 1:
            parts.append(
                f'<line x1="0" y1="{y + row_h}" x2="{width}" y2="{y + row_h}" '
                f'stroke="{rule}" stroke-width="0.6" stroke-opacity="0.6"/>'
            )

    parts.append("</svg>")
    return "".join(parts)


def render_horizontal_bars_svg(
    items: Sequence[tuple[str, float]],
    *,
    max_value: float | None = None,
    width: int = 440,
    bar_color: str = "#c2410c",
    theme_vars: bool = True,
    value_suffix: str = "",
    aria_label: str = "Distribution chart",
) -> str:
    """Render clean horizontal bars SVG with zero box clutter."""
    if not items:
        return ""
    row_h = 26
    pad_y = 8
    label_w = 190
    val_w = 48
    bar_w = max(80, width - label_w - val_w - 16)
    height = pad_y * 2 + len(items) * row_h
    ceiling = max_value if (max_value is not None and max_value > 0) else (max(v for _, v in items) or 1.0)
    ink = "var(--ink)" if theme_vars else "#181715"
    muted = "var(--muted)" if theme_vars else "#767067"
    track = "var(--surface-subtle)" if theme_vars else "#f3f1ec"
    fill_color = bar_color

    parts = [
        f'<svg class="hbar-svg" role="img" aria-label="{_esc(aria_label)}" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">'
    ]
    for idx, (lbl, val) in enumerate(items):
        y = pad_y + idx * row_h
        pct_w = max(0.0, min(1.0, float(val) / ceiling)) * bar_w
        short_lbl = _truncate(str(lbl), 28)
        val_txt = f"{int(round(val))}" if abs(val - round(val)) < 0.05 else f"{val:.1f}"
        parts.append(
            f'<text x="0" y="{y + 15}" fill="{ink if val else muted}" font-size="10.5" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(short_lbl)}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 7}" width="{bar_w}" height="8" rx="1.5" fill="{track}"/>'
        )
        if pct_w > 0:
            parts.append(
                f'<rect x="{label_w}" y="{y + 7}" width="{pct_w:.1f}" height="8" rx="1.5" '
                f'fill="{_esc(fill_color)}"/>'
            )
        parts.append(
            f'<text x="{width - 2}" y="{y + 15}" text-anchor="end" '
            f'fill="{ink if val else muted}" font-size="10.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(val_txt + value_suffix)}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def highlight_diff_pygments(diff_text: str, *, for_pdf: bool = False) -> str:
    """Syntax-color unified diff lines using Pygments DiffLexer."""
    redacted = safe_redact(diff_text)
    if not redacted.strip():
        return ""
    tokens = list(lex(redacted, DiffLexer()))
    # Assemble line-by-line preserving Pygments classification.
    lines: list[tuple[str, str]] = []
    cur_text: list[str] = []
    cur_cls = "diff-ctx"

    def _tok_class(tok_type: Any) -> str:
        if tok_type in Token.Generic.Inserted:
            return "diff-add"
        if tok_type in Token.Generic.Deleted:
            return "diff-del"
        if tok_type in Token.Generic.Subheading:
            return "diff-hunk"
        if tok_type in Token.Generic.Heading:
            return "diff-meta"
        return "diff-ctx"

    for tok_type, val in tokens:
        t_cls = _tok_class(tok_type)
        chunks = val.splitlines(keepends=True)
        for chunk in chunks:
            if chunk.endswith("\n"):
                piece = chunk[:-1]
                if not cur_text and t_cls != "diff-ctx":
                    cur_cls = t_cls
                elif cur_cls == "diff-ctx" and t_cls != "diff-ctx":
                    cur_cls = t_cls
                cur_text.append(piece)
                lines.append((cur_cls, "".join(cur_text)))
                cur_text = []
                cur_cls = "diff-ctx"
            else:
                if not cur_text and t_cls != "diff-ctx":
                    cur_cls = t_cls
                elif cur_cls == "diff-ctx" and t_cls != "diff-ctx":
                    cur_cls = t_cls
                cur_text.append(chunk)
    if cur_text:
        lines.append((cur_cls, "".join(cur_text)))

    spans = [
        f'<span class="diff-line {cls}">{_esc(line) if line else " "}</span>'
        for cls, line in lines
    ]
    block_cls = "diff-block pdf-diff-block" if for_pdf else "diff-block"
    return f'<pre class="{block_cls}"><code>{"".join(spans)}</code></pre>'


def render_side_by_side_diff(diff_text: str) -> str:
    """Render unified diff as a strictly HTML-escaped side-by-side table with line numbers."""
    redacted = safe_redact(diff_text)
    if not redacted.strip():
        return ""

    raw_lines = redacted.splitlines()
    has_diff_changes = any(
        (ln.startswith("+") and not ln.startswith("+++ "))
        or (ln.startswith("-") and not ln.startswith("--- "))
        or ln.startswith("@@ ")
        for ln in raw_lines
    )
    if not has_diff_changes:
        return highlight_diff_pygments(redacted)

    rows_html: list[str] = []
    pending_del: list[tuple[int, str]] = []
    pending_add: list[tuple[int, str]] = []
    old_ln = 1
    new_ln = 1

    def _flush_pending() -> None:
        if not pending_del and not pending_add:
            return
        pair_count = max(len(pending_del), len(pending_add))
        for i in range(pair_count):
            left = pending_del[i] if i < len(pending_del) else None
            right = pending_add[i] if i < len(pending_add) else None
            if left is not None:
                l_num = f'<td class="diff-ln diff-ln-del mono">{left[0]}</td>'
                l_txt = _esc(left[1]) if left[1] else " "
                l_code = f'<td class="diff-code diff-del"><code>{l_txt}</code></td>'
            else:
                l_num = '<td class="diff-ln diff-empty"></td>'
                l_code = '<td class="diff-code diff-empty"></td>'
            if right is not None:
                r_num = f'<td class="diff-ln diff-ln-add mono">{right[0]}</td>'
                r_txt = _esc(right[1]) if right[1] else " "
                r_code = f'<td class="diff-code diff-add"><code>{r_txt}</code></td>'
            else:
                r_num = '<td class="diff-ln diff-empty"></td>'
                r_code = '<td class="diff-code diff-empty"></td>'
            rows_html.append(f"<tr>{l_num}{l_code}{r_num}{r_code}</tr>")
        pending_del.clear()
        pending_add.clear()

    for line in raw_lines:
        hunk_match = _UNIFIED_HUNK_RE.match(line)
        if hunk_match:
            _flush_pending()
            old_ln = int(hunk_match.group(1))
            new_ln = int(hunk_match.group(2))
            rows_html.append(
                f'<tr class="diff-hunk-row"><td colspan="4" class="diff-hunk mono">{_esc(line)}</td></tr>'
            )
            continue
        if (
            line.startswith("diff --git ")
            or line.startswith("index ")
            or line.startswith("--- ")
            or line.startswith("+++ ")
            or line.startswith("new file mode ")
            or line.startswith("deleted file mode ")
        ):
            _flush_pending()
            rows_html.append(
                f'<tr class="diff-meta-row"><td colspan="4" class="diff-meta mono">{_esc(line)}</td></tr>'
            )
            continue
        if line.startswith("\\ No newline"):
            _flush_pending()
            rows_html.append(
                f'<tr class="diff-meta-row"><td colspan="4" class="diff-meta mono">{_esc(line)}</td></tr>'
            )
            continue
        if line.startswith("-"):
            pending_del.append((old_ln, line[1:]))
            old_ln += 1
            continue
        if line.startswith("+"):
            pending_add.append((new_ln, line[1:]))
            new_ln += 1
            continue
        _flush_pending()
        ctx_text = line[1:] if line.startswith(" ") else line
        ctx_esc = _esc(ctx_text) if ctx_text else " "
        rows_html.append(
            f"<tr>"
            f'<td class="diff-ln mono">{old_ln}</td>'
            f'<td class="diff-code diff-ctx"><code>{ctx_esc}</code></td>'
            f'<td class="diff-ln mono">{new_ln}</td>'
            f'<td class="diff-code diff-ctx"><code>{ctx_esc}</code></td>'
            f"</tr>"
        )
        old_ln += 1
        new_ln += 1

    _flush_pending()
    return (
        '<div class="diff-sbs-wrap">'
        '<table class="diff-sbs-table">'
        "<colgroup>"
        '<col class="diff-col-ln"><col class="diff-col-code">'
        '<col class="diff-col-ln"><col class="diff-col-code">'
        "</colgroup>"
        f'<tbody>{"".join(rows_html)}</tbody>'
        "</table></div>"
    )


def _render_attack_path_svg(
    nodes: Sequence[Mapping[str, str]],
    *,
    svg_id: str,
    title: str,
) -> str:
    """Render an inline horizontal SVG DAG for a multi-hop call chain or evidence chain."""
    if not nodes:
        return ""
    node_w = 196
    node_h = 62
    gap_x = 96
    pad_x = 18
    pad_y = 28
    count = len(nodes)
    width = pad_x * 2 + count * node_w + max(0, count - 1) * gap_x
    height = pad_y * 2 + node_h

    parts = [
        f'<svg class="dag-svg" role="img" aria-label="{_esc(title)}" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        "<defs>",
    ]
    used_colors: dict[str, str] = {}
    for node in nodes:
        color, _ = _edge_style(node.get("kind", "direct"))
        if color not in used_colors:
            marker_id = f"arr-{svg_id}-{len(used_colors)}"
            used_colors[color] = marker_id
            parts.append(
                f'<marker id="{_esc(marker_id)}" viewBox="0 0 10 10" refX="9" refY="5" '
                f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
                f'<path d="M0 1 L10 5 L0 9 z" fill="{_esc(color)}"/></marker>'
            )
    parts.append("</defs>")

    for idx, node in enumerate(nodes):
        x = pad_x + idx * (node_w + gap_x)
        y = pad_y
        kind = node.get("kind", "direct")
        label = _truncate(safe_redact(node.get("label", "node")), 26)
        loc = _truncate(safe_redact(node.get("loc", "")), 30)
        color, dashed = _edge_style(kind)

        if idx > 0:
            prev_x = pad_x + (idx - 1) * (node_w + gap_x) + node_w
            mid_y = y + node_h / 2
            marker_id = used_colors[color]
            dash_attr = ' stroke-dasharray="5 3"' if dashed else ""
            parts.append(
                f'<line x1="{prev_x}" y1="{mid_y:.1f}" x2="{x - 2}" y2="{mid_y:.1f}" '
                f'stroke="{_esc(color)}" stroke-width="1.8"{dash_attr} '
                f'marker-end="url(#{_esc(marker_id)})"/>'
            )
            edge_label = _truncate(kind.replace("_", " "), 20)
            parts.append(
                f'<text x="{(prev_x + x) / 2:.1f}" y="{mid_y - 8:.1f}" '
                f'text-anchor="middle" fill="{_esc(color)}" '
                f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
                f"{_esc(edge_label)}</text>"
            )

        badge_text = _truncate(kind.replace("_", " ").upper(), 18)
        parts.append(
            f'<rect class="dag-node-bg" x="{x}" y="{y}" width="{node_w}" height="{node_h}" rx="4" '
            f'stroke="{_esc(color)}" stroke-width="1.2"/>'
        )
        parts.append(
            f'<rect x="{x}" y="{y}" width="3.5" height="{node_h}" rx="1.5" '
            f'fill="{_esc(color)}"/>'
        )
        parts.append(
            f'<text x="{x + 11}" y="{y + 17}" fill="{_esc(color)}" '
            f'font-size="8.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(badge_text)}</text>'
        )
        parts.append(
            f'<text class="dag-node-title" x="{x + 11}" y="{y + 35}" font-size="11" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(label)}</text>'
        )
        parts.append(
            f'<text class="dag-node-loc" x="{x + 11}" y="{y + 51}" font-size="9.5" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(loc)}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def _render_redos_sparkline_svg(
    timing_curve: Mapping[str, Any] | None,
    *,
    width: int = 340,
    height: int = 92,
) -> str:
    """Render an offline inline SVG sparkline for ReDoS input length vs latency."""
    if not isinstance(timing_curve, Mapping):
        return ""
    raw_lengths = timing_curve.get("lengths")
    raw_timings = timing_curve.get("timings_ms")
    if (
        not isinstance(raw_lengths, Sequence)
        or isinstance(raw_lengths, (str, bytes))
        or not isinstance(raw_timings, Sequence)
        or isinstance(raw_timings, (str, bytes))
    ):
        return ""
    n = min(len(raw_lengths), len(raw_timings))
    if n == 0:
        return ""

    timed_out_at = timing_curve.get("timed_out_at")
    numeric_vals = [
        float(v)
        for v in raw_timings[:n]
        if isinstance(v, int | float) and not isinstance(v, bool) and v >= 0
    ]
    max_ms = max(numeric_vals, default=1.0)
    if max_ms <= 0:
        max_ms = 1.0
    ceiling_ms = max_ms * 1.15

    pad_l, pad_r, pad_t, pad_b = 42, 16, 14, 24
    plot_w = max(1, width - pad_l - pad_r)
    plot_h = max(1, height - pad_t - pad_b)

    points: list[tuple[float, float, str, bool, Any]] = []
    for idx in range(n):
        x = pad_l + (plot_w * idx / (n - 1) if n > 1 else plot_w / 2)
        raw_t = raw_timings[idx]
        raw_len = raw_lengths[idx]
        is_to = raw_t is None or (timed_out_at is not None and raw_len == timed_out_at)
        if is_to or not isinstance(raw_t, int | float) or isinstance(raw_t, bool):
            y = float(pad_t)
            lbl = f"n={raw_len}: TO"
            is_to = True
        else:
            val = max(0.0, float(raw_t))
            y = pad_t + plot_h * (1.0 - min(val, ceiling_ms) / ceiling_ms)
            lbl = f"n={raw_len}: {val:.1f}ms"
        points.append((x, y, lbl, is_to, raw_len))

    poly_pts = " ".join(f"{x:.1f},{y:.1f}" for x, y, _, _, _ in points)
    area_pts = (
        f"{points[0][0]:.1f},{pad_t + plot_h:.1f} "
        + poly_pts
        + f" {points[-1][0]:.1f},{pad_t + plot_h:.1f}"
    )

    parts = [
        f'<svg class="redos-sparkline-svg" role="img" '
        f'aria-label="ReDoS timing curve" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}">',
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{width - pad_r}" y2="{pad_t + plot_h}" '
        f'stroke="var(--rule-strong)" stroke-width="1"/>',
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" '
        f'stroke="var(--rule-strong)" stroke-width="1"/>',
        f'<text x="{pad_l - 6}" y="{pad_t + 6}" text-anchor="end" fill="var(--muted)" '
        f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
        f"{_esc(f'{max_ms:.0f}ms')}</text>",
        f'<text x="{pad_l - 6}" y="{pad_t + plot_h}" text-anchor="end" fill="var(--muted)" '
        f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">0</text>',
        f'<polygon points="{area_pts}" fill="rgba(180,35,24,0.12)"/>',
        f'<polyline points="{poly_pts}" fill="none" stroke="var(--crit)" stroke-width="2" '
        f'stroke-linejoin="round" stroke-linecap="round"/>',
    ]
    for x, y, lbl, is_to, raw_len in points:
        fill = "var(--crit)" if is_to else "var(--accent)"
        stroke_extra = ' stroke="#ffffff" stroke-width="1.2"'
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{"4" if is_to else "3"}" '
            f'fill="{fill}"{stroke_extra}><title>{_esc(lbl)}</title></circle>'
        )
        parts.append(
            f'<text x="{x:.1f}" y="{height - 6}" text-anchor="middle" fill="var(--muted)" '
            f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
            f"{_esc(str(raw_len))}</text>"
        )
    parts.append("</svg>")
    return "".join(parts)


def _render_call_chain_dag(chain: Mapping[str, Any], index: int) -> str:
    hops = chain.get("hops")
    if not isinstance(hops, Sequence) or isinstance(hops, (str, bytes)):
        hops = []
    nodes: list[dict[str, str]] = []
    total = len(hops)
    for hop_idx, hop in enumerate(hops):
        if not isinstance(hop, Mapping):
            continue
        raw_kind = str(hop.get("edge_kind") or ("entrypoint" if hop_idx == 0 else "direct"))
        if hop_idx == total - 1 and total > 1:
            raw_kind = "sink" if raw_kind in {"direct", ""} else raw_kind
        file_path = str(hop.get("file_path") or "")
        line = hop.get("line") or hop.get("line_start") or ""
        loc = f"{file_path}:{line}" if line else file_path
        label = str(hop.get("symbol") or hop.get("symbol_id") or file_path or "hop")
        nodes.append({"kind": raw_kind, "label": label, "loc": loc})

    if not nodes:
        ep_label = str(chain.get("entrypoint_label") or chain.get("entrypoint_file") or "entry")
        sink_label = str(chain.get("sink_label") or chain.get("sink_file") or "sink")
        sink_line = chain.get("sink_line") or ""
        nodes = [
            {"kind": "entrypoint", "label": ep_label, "loc": str(chain.get("entrypoint_file") or "")},
            {
                "kind": "sink",
                "label": sink_label,
                "loc": f"{chain.get('sink_file') or ''}:{sink_line}"
                if sink_line
                else str(chain.get("sink_file") or ""),
            },
        ]
    title = f"Call chain {index + 1}: {nodes[0]['label']} -> {nodes[-1]['label']}"
    return _render_attack_path_svg(nodes, svg_id=f"cc{index}", title=title)


def _render_evidence_chain_dag(steps: Sequence[Any], finding_index: int) -> str:
    nodes: list[dict[str, str]] = []
    for step_idx, step in enumerate(steps):
        if not isinstance(step, Mapping):
            continue
        role = str(
            step.get("role")
            or (
                "source"
                if step_idx == 0
                else ("sink" if step_idx == len(steps) - 1 else "propagator")
            )
        )
        file_path = str(step.get("file_path") or "")
        line = step.get("line_start") or step.get("line") or ""
        loc = f"{file_path}:{line}" if line else file_path
        label = str(step.get("symbol") or file_path or f"step-{step_idx + 1}")
        nodes.append({"kind": role, "label": label, "loc": loc})
    if not nodes:
        return ""
    title = f"Attack path {finding_index + 1}: {nodes[0]['label']} -> {nodes[-1]['label']}"
    return _render_attack_path_svg(nodes, svg_id=f"ev{finding_index}", title=title)


def _extract_optional_count(source: Mapping[str, Any] | None, keys: Sequence[str]) -> int | None:
    if not isinstance(source, Mapping):
        return None
    for key in keys:
        val = source.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
        if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            return len(val)
    return None


def _i18n(locale: str, audit_domain: str) -> dict[str, str]:
    title = domain_display_title(audit_domain, locale, format_kind="html")
    if is_english_locale(locale):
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


def _parse_chain_steps(raw_chain: Any) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for step in _parse_json_list(raw_chain):
        if isinstance(step, Mapping):
            raw_dispatch = step.get("dispatch_kind") or ""
            if not raw_dispatch:
                edge_k = str(step.get("edge_kind") or "").strip()
                if edge_k in {"virtual_dispatch", "di_injection", "closure", "ambiguous_candidate"}:
                    raw_dispatch = edge_k
            steps.append(
                {
                    "step": step.get("step"),
                    "role": safe_redact(step.get("role") or ""),
                    "file_path": safe_redact(step.get("file_path") or step.get("file") or ""),
                    "line_start": step.get("line_start") or step.get("line"),
                    "symbol": safe_redact(step.get("symbol") or step.get("name") or ""),
                    "access_path": safe_redact(step.get("access_path") or ""),
                    "dispatch_kind": safe_redact(raw_dispatch),
                    "code_snippet": safe_redact(step.get("code_snippet") or step.get("snippet") or ""),
                    "explanation": safe_redact(step.get("explanation") or ""),
                }
            )
    return steps


def _extract_proof_mapping(raw: Mapping[str, Any], key: str) -> Mapping[str, Any] | None:
    direct = raw.get(key)
    if isinstance(direct, Mapping):
        return direct
    for container_key in ("verification_artifact", "finding_metadata"):
        container = raw.get(container_key)
        if isinstance(container, Mapping) and isinstance(container.get(key), Mapping):
            return container[key]
    return None


def _extract_oast_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    data = _extract_proof_mapping(raw, "oast_proof")
    if not data:
        return {}
    protos: list[str] = []
    raw_protos = data.get("protocols_observed")
    if isinstance(raw_protos, Sequence) and not isinstance(raw_protos, (str, bytes)):
        for p in raw_protos[:10]:
            clean = safe_redact(p).strip().upper()
            if clean and clean not in protos:
                protos.append(clean)
    events: list[dict[str, str]] = []
    raw_events = data.get("events")
    if isinstance(raw_events, Sequence) and not isinstance(raw_events, (str, bytes)):
        for ev in raw_events[:20]:
            if isinstance(ev, Mapping):
                events.append(
                    {
                        "protocol": safe_redact(ev.get("protocol") or ev.get("proto") or "").upper(),
                        "timestamp": safe_redact(ev.get("timestamp") or ev.get("ts") or ""),
                        "peer": safe_redact(ev.get("peer") or ev.get("remote_addr") or ev.get("src") or ""),
                        "detail": safe_redact(
                            ev.get("detail") or ev.get("path") or ev.get("query") or ev.get("raw") or ""
                        ),
                    }
                )
    raw_hits = data.get("hit_count")
    hit_count = raw_hits if isinstance(raw_hits, int) and not isinstance(raw_hits, bool) and raw_hits >= 0 else len(events)
    raw_elapsed = data.get("elapsed_ms")
    elapsed_ms = float(raw_elapsed) if isinstance(raw_elapsed, int | float) and not isinstance(raw_elapsed, bool) else 0.0
    return {
        "verified": bool(data.get("verified") is True),
        "tier": safe_redact(data.get("tier") or ""),
        "vuln_kind": safe_redact(data.get("vuln_kind") or ""),
        "token": safe_redact(data.get("token") or ""),
        "protocols_observed": protos,
        "events": events,
        "hit_count": hit_count,
        "elapsed_ms": elapsed_ms,
        "network_isolated": bool(data.get("network_isolated", True)),
        "error": safe_redact(data.get("error") or ""),
    }


def _extract_symbolic_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    data = _extract_proof_mapping(raw, "symbolic_proof")
    if not data:
        return {}
    status = safe_redact(data.get("status") or "").strip().lower()
    if not status:
        return {}
    raw_core = data.get("unsat_core")
    unsat_core = (
        [safe_redact(item) for item in raw_core[:16] if item is not None]
        if isinstance(raw_core, Sequence) and not isinstance(raw_core, (str, bytes))
        else []
    )
    raw_notes = data.get("notes")
    if isinstance(raw_notes, Sequence) and not isinstance(raw_notes, (str, bytes)):
        notes = [safe_redact(n) for n in raw_notes[:8] if n is not None]
    elif isinstance(raw_notes, str) and raw_notes.strip():
        notes = [safe_redact(raw_notes.strip())]
    else:
        notes = []
    raw_preds = data.get("predicates_count")
    preds_count = raw_preds if isinstance(raw_preds, int) and not isinstance(raw_preds, bool) else 0
    raw_elapsed = data.get("elapsed_ms")
    elapsed_ms = float(raw_elapsed) if isinstance(raw_elapsed, int | float) and not isinstance(raw_elapsed, bool) else 0.0
    witness_raw = data.get("witness_input")
    return {
        "status": status,
        "solver": safe_redact(data.get("solver") or ""),
        "witness_input": safe_redact(witness_raw) if witness_raw is not None else "",
        "unsat_core": unsat_core,
        "sink_kind": safe_redact(data.get("sink_kind") or ""),
        "predicates_count": preds_count,
        "elapsed_ms": elapsed_ms,
        "notes": notes,
        "reason": safe_redact(data.get("reason") or ""),
    }


def _extract_native_proof(raw: Mapping[str, Any], key: str) -> dict[str, Any]:
    data = _extract_proof_mapping(raw, key)
    if not data:
        return {}
    raw_frames = data.get("crash_frames")
    frames = (
        [safe_redact(f) for f in raw_frames[:20] if f is not None]
        if isinstance(raw_frames, Sequence) and not isinstance(raw_frames, (str, bytes))
        else []
    )
    raw_tc = data.get("timing_curve")
    timing_curve: dict[str, Any] = {}
    if isinstance(raw_tc, Mapping):
        lengths = raw_tc.get("lengths")
        timings = raw_tc.get("timings_ms")
        timing_curve = {
            "lengths": [
                int(x) for x in (lengths or ()) if isinstance(x, int) and not isinstance(x, bool)
            ][:16]
            if isinstance(lengths, Sequence) and not isinstance(lengths, (str, bytes))
            else [],
            "timings_ms": [
                (float(x) if isinstance(x, int | float) and not isinstance(x, bool) else None)
                for x in (timings or ())
            ][:16]
            if isinstance(timings, Sequence) and not isinstance(timings, (str, bytes))
            else [],
            "timed_out_at": raw_tc.get("timed_out_at"),
            "growth_ratio": (
                float(raw_tc["growth_ratio"])
                if isinstance(raw_tc.get("growth_ratio"), int | float)
                and not isinstance(raw_tc.get("growth_ratio"), bool)
                else None
            ),
            "catastrophic": bool(raw_tc.get("catastrophic") is True),
        }
    raw_elapsed = data.get("elapsed_ms")
    elapsed_ms = float(raw_elapsed) if isinstance(raw_elapsed, int | float) and not isinstance(raw_elapsed, bool) else 0.0
    witness_raw = data.get("witness_input")
    return {
        "verified": bool(data.get("verified") is True),
        "tier": safe_redact(data.get("tier") or ""),
        "mode": safe_redact(data.get("mode") or ""),
        "sanitizer": safe_redact(data.get("sanitizer") or ""),
        "error_type": safe_redact(data.get("error_type") or ""),
        "crash_frames": frames,
        "witness_input": safe_redact(witness_raw) if witness_raw is not None else "",
        "timing_curve": timing_curve,
        "elapsed_ms": elapsed_ms,
        "image": safe_redact(data.get("image") or ""),
        "error": safe_redact(data.get("error") or ""),
    }


def _extract_regression_summary(
    task: Mapping[str, Any], stats: Mapping[str, Any]
) -> dict[str, int] | None:
    raw = stats.get("regression_summary")
    if not isinstance(raw, Mapping):
        raw = task.get("regression_summary")
    if not isinstance(raw, Mapping):
        return None
    keys = (
        "new_count",
        "fixed_count",
        "persisted_count",
        "reopened_count",
        "verified_patch_count",
    )
    if not any(k in raw for k in keys):
        return None
    summary: dict[str, int] = {}
    for k in keys:
        val = raw.get(k)
        summary[k] = val if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else 0
    return summary


def _extract_external_verification(raw: Mapping[str, Any]) -> dict[str, Any]:
    meta = raw.get("finding_metadata")
    ext = meta.get("external_verification") if isinstance(meta, Mapping) else None
    if not isinstance(ext, Mapping):
        return {}
    source = safe_redact(ext.get("source") or "").strip()
    verifypack_id = safe_redact(ext.get("verifypack_id") or "").strip()
    summary = safe_redact(ext.get("summary") or "").strip()
    verdict = safe_redact(ext.get("verdict") or "").strip()
    if not (source or verifypack_id or summary):
        return {}
    is_nornelle = not source or source.lower() == "nornelle"
    return {
        "source": source or "nornelle",
        "is_nornelle": is_nornelle,
        "verifypack_id": verifypack_id,
        "summary": summary,
        "verdict": verdict,
    }


def _extract_browser_live_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    va = raw.get("verification_artifact")
    va_map = va if isinstance(va, Mapping) else {}
    blp = va_map.get("browser_live_proof")
    blp_map = blp if isinstance(blp, Mapping) else {}
    ver_mode = safe_redact(va_map.get("verification_mode") or "").strip().lower()
    active = ver_mode == "browser_live_proof" or blp_map.get("confirmed") is True
    if not active:
        v31_bp = _extract_proof_mapping(raw, "browser_proof")
        if v31_bp and (v31_bp.get("verified") is True or v31_bp.get("canary_triggered") is True):
            return {
                "active": True,
                "mode": safe_redact(v31_bp.get("mode") or "").strip(),
                "evidence_summary": safe_redact(
                    v31_bp.get("evidence_summary") or va_map.get("evidence_summary") or ""
                ).strip(),
            }
        return {}
    mode = safe_redact(blp_map.get("mode") or "").strip()
    evidence_summary = safe_redact(
        blp_map.get("evidence_summary") or va_map.get("evidence_summary") or ""
    ).strip()
    return {
        "active": True,
        "mode": mode,
        "evidence_summary": evidence_summary,
    }


def _extract_sanitizer_proof(raw: Mapping[str, Any]) -> dict[str, Any]:
    va = raw.get("verification_artifact")
    meta = raw.get("finding_metadata")
    sp = va.get("sanitizer_proof") if isinstance(va, Mapping) else None
    if not isinstance(sp, Mapping) and isinstance(meta, Mapping):
        sp = meta.get("sanitizer_proof")
    if not isinstance(sp, Mapping):
        return {}
    verdict = safe_redact(sp.get("verdict") or "").strip().lower()
    if not verdict:
        return {}
    reasoning = safe_redact(sp.get("reasoning") or sp.get("reason") or "").strip()
    sink_kind = safe_redact(sp.get("sink_kind") or "").strip()
    payloads: list[dict[str, str]] = []
    raw_payloads = sp.get("surviving_payloads")
    if isinstance(raw_payloads, Sequence) and not isinstance(raw_payloads, (str, bytes)):
        for entry in raw_payloads[:5]:
            if isinstance(entry, Mapping):
                payloads.append(
                    {
                        "payload": safe_redact(entry.get("payload") or ""),
                        "technique": safe_redact(entry.get("technique") or ""),
                        "reason": safe_redact(entry.get("reason") or ""),
                    }
                )
            elif entry is not None:
                payloads.append({"payload": safe_redact(entry), "technique": "", "reason": ""})
    return {
        "verdict": verdict,
        "sink_kind": sink_kind,
        "reasoning": reasoning,
        "surviving_payloads": payloads,
    }


def _normalize_finding_record(
    raw: Mapping[str, Any],
    idx: int,
    dp_by_id: Mapping[str, str],
    *,
    pv_by_id: Mapping[str, str] | None = None,
    locale: str = "zh",
) -> dict[str, Any]:
    raw = apply_translation_overlay(dict(raw), locale)
    issue_domain = extract_issue_domain(raw)
    is_security = issue_domain == "security"
    severity = norm_severity(raw.get("severity"))
    cwe_id = infer_cwe(raw) if is_security else None
    owasp_id, owasp_name = map_cwe_to_owasp(cwe_id) if is_security else ("", "")
    top25 = CWE_TOP_25_2024.get(cwe_id) if cwe_id else None

    file_path = safe_redact(raw.get("file_path") or "")
    line_start = (
        raw.get("line_start") if raw.get("line_start") is not None else raw.get("line_number")
    )
    line_end = raw.get("line_end")
    loc = file_path
    if line_start is not None:
        loc = f"{file_path}:{line_start}"
        if line_end is not None and line_end != line_start:
            loc = f"{loc}-{line_end}"

    title = safe_redact(
        raw.get("title")
        or raw.get("message")
        or raw.get("vulnerability_type")
        or raw.get("issue_type")
        or f"Finding #{idx + 1}"
    )
    description = safe_redact(raw.get("description") or raw.get("summary") or "")
    snippet = safe_redact(raw.get("code_snippet") or "")
    fix_diff = safe_redact(raw.get("fix_diff") or raw.get("fix_code") or "")
    remediation = safe_redact(
        raw.get("remediation_guide") or raw.get("suggestion") or raw.get("fix_description") or ""
    )
    ai_explanation = safe_redact(raw.get("ai_explanation") or "")
    preconditions_raw = raw.get("attack_preconditions")
    if isinstance(preconditions_raw, list):
        preconditions = safe_redact("; ".join(str(p) for p in preconditions_raw if p))
    else:
        preconditions = safe_redact(preconditions_raw or "")
    critic_reasoning = safe_redact(raw.get("critic_reasoning") or "")
    critic_verdict = safe_redact(raw.get("critic_verdict") or "")
    verification_tier = safe_redact(raw.get("verification_tier") or "")
    patch_status = extract_patch_status(raw, pv_by_id=pv_by_id)
    dp_outcome = _extract_dual_proof_outcome(raw, dp_by_id) or ""
    status = safe_redact(raw.get("status") or "")
    domain_metrics = {
        safe_redact(k): safe_redact(v) for k, v in extract_domain_metrics(raw).items()
    }
    copy_curl, copy_burp = extract_poc_commands(raw) if is_security else ("", "")
    poc_raw = safe_redact(raw.get("poc_code") or raw.get("poc_script") or "") if is_security else ""
    priority = resolve_finding_priority(raw)

    step_loc_raw = raw.get("step_locations")
    if step_loc_raw is None:
        va = raw.get("verification_artifact")
        if isinstance(va, Mapping):
            step_loc_raw = va.get("step_locations")
    if step_loc_raw is None:
        meta = raw.get("finding_metadata")
        if isinstance(meta, Mapping):
            step_loc_raw = meta.get("step_locations")
    step_loc_steps = _parse_chain_steps(step_loc_raw)
    evidence_steps = _parse_chain_steps(raw.get("evidence_chain"))
    dataflow_steps = _parse_chain_steps(raw.get("dataflow_path"))
    attack_path_steps = step_loc_steps or evidence_steps or dataflow_steps
    external_verification = _extract_external_verification(raw)
    browser_live_proof = _extract_browser_live_proof(raw)
    sanitizer_proof = _extract_sanitizer_proof(raw)
    oast_proof = _extract_oast_proof(raw)
    symbolic_proof = _extract_symbolic_proof(raw)
    native_crash_proof = _extract_native_proof(raw, "native_crash_proof")
    redos_proof = _extract_native_proof(raw, "redos_proof")

    verification_sources: list[str] = []
    norm_tier = verification_tier.strip().lower() if verification_tier else "unverified"
    verification_sources.append(norm_tier or "unverified")
    if external_verification.get("is_nornelle"):
        verification_sources.append("nornelle_verified")
    if browser_live_proof.get("active"):
        verification_sources.append("browser_live_proof")
    if oast_proof.get("verified"):
        verification_sources.append("oast_verified")
    if symbolic_proof.get("status") == "sat_bypass_proven":
        verification_sources.append("symbolic_bypass")
    if native_crash_proof.get("verified"):
        verification_sources.append("native_verified")
    if redos_proof.get("verified") or (redos_proof.get("timing_curve") or {}).get("catastrophic"):
        verification_sources.append("redos_verified")
    if patch_status == "patch_verified":
        verification_sources.append("patch_verified")
    if (
        norm_tier in {"", "unverified"}
        and not external_verification.get("is_nornelle")
        and not browser_live_proof.get("active")
        and not oast_proof.get("verified")
        and not native_crash_proof.get("verified")
        and "unverified" not in verification_sources
    ):
        verification_sources.append("unverified")
    dedup_sources = list(dict.fromkeys(verification_sources))

    return {
        "index": idx,
        "id": safe_redact(raw.get("id") or raw.get("finding_id") or f"f-{idx + 1}"),
        "title": title,
        "severity": severity,
        "priority": priority,
        "issue_domain": issue_domain,
        "domain_metrics": domain_metrics,
        "cwe_id": cwe_id or "",
        "cwe_top25_rank": top25[0] if top25 else None,
        "cwe_top25_label": top25[1] if top25 else "",
        "owasp_id": owasp_id,
        "owasp_name": owasp_name,
        "location": loc,
        "file_path": file_path,
        "description": description,
        "snippet": snippet,
        "fix_diff": fix_diff,
        "remediation": remediation,
        "ai_explanation": ai_explanation,
        "preconditions": preconditions if is_security else "",
        "critic_verdict": critic_verdict,
        "critic_reasoning": critic_reasoning,
        "verification_tier": verification_tier,
        "verification_sources": dedup_sources,
        "patch_status": patch_status,
        "dual_proof_outcome": dp_outcome,
        "status": status,
        "poc_text": poc_raw,
        "copy_curl": copy_curl,
        "copy_burp": copy_burp,
        "evidence_chain": attack_path_steps,
        "external_verification": external_verification,
        "has_nornelle_verifypack": bool(external_verification.get("is_nornelle")),
        "browser_live_proof": browser_live_proof,
        "has_browser_proof": bool(browser_live_proof.get("active")),
        "sanitizer_proof": sanitizer_proof,
        "oast_proof": oast_proof,
        "symbolic_proof": symbolic_proof,
        "native_crash_proof": native_crash_proof,
        "redos_proof": redos_proof,
    }


def _render_finding_card(item: dict[str, Any], labels: dict[str, str], locale: str) -> str:
    sev = item["severity"]
    dom = item["issue_domain"]
    is_security = dom == "security"

    meta_tokens: list[str] = [
        f'<span class="sev-text sev-{_esc(sev)}">{_esc(sev.upper())}</span>',
        f'<span class="meta-tok">{_esc(item["priority"])}</span>',
        f'<span class="meta-tok">{_esc(domain_label(dom, locale))}</span>',
    ]
    if is_security and item["owasp_id"]:
        meta_tokens.append(f'<span class="meta-tok mono">{_esc(item["owasp_id"])}</span>')
    if is_security and item["cwe_id"]:
        cwe_txt = item["cwe_id"]
        if item["cwe_top25_rank"] is not None:
            cwe_txt = f"{cwe_txt} (#{item['cwe_top25_rank']})"
        meta_tokens.append(f'<span class="meta-tok mono">{_esc(cwe_txt)}</span>')
    if item["dual_proof_outcome"] == "VERIFIED_FIX":
        meta_tokens.append(
            f'<span class="meta-tok verified-text">{_esc(labels["lbl_verified_fix"])}</span>'
        )
    elif item["verification_tier"] and item["verification_tier"] != "unverified":
        meta_tokens.append(f'<span class="meta-tok mono">{_esc(item["verification_tier"])}</span>')
    if item["patch_status"]:
        badge_cls = _patch_status_badge_class(item["patch_status"])
        meta_tokens.append(
            f'<span class="meta-tok patch-badge {badge_cls} mono">'
            f'{_esc(item["patch_status"])}</span>'
        )
    if item["critic_verdict"]:
        meta_tokens.append(f'<span class="meta-tok mono">{_esc(item["critic_verdict"])}</span>')
    if item["status"]:
        meta_tokens.append(f'<span class="meta-tok mono">{_esc(item["status"])}</span>')

    ext = item["external_verification"]
    if ext:
        vp_label = (
            labels["lbl_nornelle_verifypack"]
            if ext["is_nornelle"]
            else f"{ext['source']} VerifyPack"
        )
        vp_id = f" · {ext['verifypack_id']}" if ext.get("verifypack_id") else ""
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-nornelle mono">'
            f'{_esc(vp_label + vp_id)}</span>'
        )
    blp = item["browser_live_proof"]
    if blp.get("active"):
        blp_text = labels["lbl_browser_live_proof"]
        if blp.get("mode"):
            blp_text = f"{blp_text} · {blp['mode']}"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-browser mono">{_esc(blp_text)}</span>'
        )
    sp = item["sanitizer_proof"]
    sp_verdict = sp.get("verdict") or ""
    if sp_verdict == "bypassable":
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-bypass mono">'
            f'{_esc(labels["lbl_sanitizer_bypass"])}</span>'
        )
    elif sp_verdict == "sound":
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-sound mono">'
            f'{_esc(labels["lbl_sanitizer_sound"])}</span>'
        )
    elif sp_verdict:
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-inconclusive mono">'
            f'{_esc(labels["lbl_sanitizer_inconclusive"])}</span>'
        )
    oast = item["oast_proof"]
    if oast:
        oast_proto = "/".join(oast["protocols_observed"]) if oast["protocols_observed"] else ""
        oast_lbl = f"OAST · {oast_proto}" if oast_proto else "OAST"
        if oast["verified"]:
            oast_lbl = f"{oast_lbl} ({oast['hit_count']} hits)"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {"pill-oast-verified" if oast["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{_esc(oast_lbl)}</span>"
        )
    sym_p = item["symbolic_proof"]
    if sym_p:
        sym_status = sym_p["status"]
        sym_cls = (
            "pill-sanitizer-bypass"
            if sym_status == "sat_bypass_proven"
            else ("pill-sanitizer-sound" if sym_status == "unsat_guarded" else "pill-sanitizer-inconclusive")
        )
        sym_lbl = f"Z3 · {sym_status}" + (f" ({sym_p['solver']})" if sym_p.get("solver") else "")
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {sym_cls} mono">{_esc(sym_lbl)}</span>'
        )
    nat_p = item["native_crash_proof"]
    if nat_p and (nat_p["verified"] or nat_p["crash_frames"] or nat_p["error_type"]):
        nat_lbl = f"{nat_p['sanitizer'].upper() if nat_p['sanitizer'] else 'NATIVE'}"
        if nat_p["error_type"]:
            nat_lbl = f"{nat_lbl} · {nat_p['error_type']}"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {"pill-native" if nat_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{_esc(nat_lbl)}</span>"
        )
    redos_p = item["redos_proof"]
    if redos_p:
        tc = redos_p["timing_curve"] or {}
        r_ratio = tc.get("growth_ratio")
        r_lbl = "ReDoS"
        if tc.get("catastrophic"):
            r_lbl = f"ReDoS · {r_ratio:.1f}x" if isinstance(r_ratio, float) and r_ratio > 0 else "ReDoS · catastrophic"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {"pill-redos" if (redos_p["verified"] or tc.get("catastrophic")) else "pill-sanitizer-inconclusive"} mono">'
            f"{_esc(r_lbl)}</span>"
        )

    actions: list[str] = []
    if item["location"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="location" '
            f'data-idx="{item["index"]}">{_esc(labels["copy_loc"])}</button>'
        )
    if item["fix_diff"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="patch" '
            f'data-idx="{item["index"]}">{_esc(labels["copy_patch"])}</button>'
        )
    if is_security and item["copy_curl"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="curl" '
            f'data-idx="{item["index"]}">{_esc(labels["copy_curl"])}</button>'
        )
    if is_security and item["copy_burp"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="burp" '
            f'data-idx="{item["index"]}">{_esc(labels["copy_burp"])}</button>'
        )
    if is_security and item["poc_text"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="poc" '
            f'data-idx="{item["index"]}">{_esc(labels["copy_poc"])}</button>'
        )

    body_parts: list[str] = []
    if actions:
        body_parts.append(f'<div class="action-bar">{"".join(actions)}</div>')

    if item["domain_metrics"] and not is_security:
        metrics_html = "".join(
            f'<div class="metric-pair"><span class="metric-k">{_esc(k)}</span>'
            f'<span class="metric-v mono">{_esc(v)}</span></div>'
            for k, v in item["domain_metrics"].items()
        )
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_metrics"])}</h4>'
            f'<div class="metrics-strip">{metrics_html}</div></div>'
        )

    if item["description"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_description"])}</h4>'
            f"<p>{_esc(item['description'])}</p></div>"
        )
    if item["evidence_chain"]:
        svg = _render_evidence_chain_dag(item["evidence_chain"], item["index"])
        steps_html: list[str] = []
        for s_idx, step in enumerate(item["evidence_chain"]):
            s_role = step.get("role") or "step"
            s_loc = step.get("file_path") or ""
            if step.get("line_start"):
                s_loc = f"{s_loc}:{step['line_start']}"
            if step.get("symbol"):
                s_loc = f"{s_loc} ({step['symbol']})"
            step_snip = (
                f'<pre class="code-block"><code>{_esc(step["code_snippet"])}</code></pre>'
                if step.get("code_snippet")
                else ""
            )
            step_expl = (
                f'<p class="muted-note">{_esc(step["explanation"])}</p>'
                if step.get("explanation")
                else ""
            )
            hop_pills: list[str] = []
            if step.get("access_path"):
                hop_pills.append(
                    f'<span class="meta-tok pill-badge pill-access mono">path: {_esc(step["access_path"])}</span>'
                )
            if step.get("dispatch_kind"):
                hop_pills.append(
                    f'<span class="meta-tok pill-badge pill-dispatch mono">{_esc(step["dispatch_kind"])}</span>'
                )
            pills_html = f' {" ".join(hop_pills)}' if hop_pills else ""
            steps_html.append(
                f'<li class="ev-step"><div class="ev-step-head">'
                f'<span class="mono ev-role">#{s_idx + 1} {_esc(s_role)}</span>'
                f'<span class="mono">{_esc(s_loc)}</span>{pills_html}</div>'
                f"{step_expl}{step_snip}</li>"
            )
        body_parts.append(
            f'<details class="sub-details" open><summary>{_esc(labels["lbl_evidence"])}</summary>'
            f'<div class="dag-scroll">{svg}</div>'
            f'<ol class="ev-list">{"".join(steps_html)}</ol></details>'
        )
    if item["fix_diff"]:
        body_parts.append(
            f'<details class="sub-details" open><summary>{_esc(labels["lbl_diff"])}</summary>'
            f"{render_side_by_side_diff(item['fix_diff'])}</details>"
        )
    if ext and (ext.get("summary") or ext.get("verifypack_id")):
        vp_bits = [ext["verifypack_id"], ext["summary"]]
        vp_body = " — ".join(bit for bit in vp_bits if bit)
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_external_verify"])}</h4>'
            f"<p>{_esc(vp_body)}</p></div>"
        )
    if blp.get("active") and blp.get("evidence_summary"):
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_browser_evidence"])}</h4>'
            f"<p>{_esc(blp['evidence_summary'])}</p></div>"
        )
    if oast:
        iso_badge = (
            '<span class="pill-badge pill-sanitizer-sound mono">Network Isolated</span>'
            if oast["network_isolated"]
            else '<span class="pill-badge pill-sanitizer-bypass mono">Not Isolated</span>'
        )
        proto_chips = "".join(
            f'<span class="meta-tok pill-badge pill-oast-proto mono">{_esc(p)}</span>'
            for p in oast["protocols_observed"]
        )
        ev_rows = "".join(
            f'<li class="oast-event"><span class="mono ev-role">{_esc(ev["protocol"] or "EVENT")}</span> '
            f'<span class="mono">{_esc(ev["timestamp"])}</span> '
            f'<span class="mono muted-note">{_esc(ev["peer"])}</span> '
            f'<span>{_esc(ev["detail"])}</span></li>'
            for ev in oast["events"]
        )
        ev_html = f'<ul class="oast-timeline">{ev_rows}</ul>' if ev_rows else ""
        err_html = f'<p class="muted-note">{_esc(oast["error"])}</p>' if oast["error"] else ""
        body_parts.append(
            f'<div class="proof-card proof-oast">'
            f'<div class="proof-card-head"><strong>OAST Multi-Protocol Timeline</strong>'
            f'{iso_badge}</div>'
            f'<div class="proof-kv">'
            f'<span>Token: <code class="mono">{_esc(oast["token"] or "—")}</code></span>'
            f'<span>Kind: <code class="mono">{_esc(oast["vuln_kind"] or "—")}</code></span>'
            f'<span>Hits: <code class="mono">{oast["hit_count"]}</code></span>'
            f'<span>Elapsed: <code class="mono">{oast["elapsed_ms"]:.1f}ms</code></span>'
            f'</div>'
            f'{f"<div class=\"proof-chips\">{proto_chips}</div>" if proto_chips else ""}'
            f"{ev_html}{err_html}</div>"
        )
    if sym_p:
        sym_status = sym_p["status"]
        sym_cls = (
            "pill-sanitizer-bypass"
            if sym_status == "sat_bypass_proven"
            else ("pill-sanitizer-sound" if sym_status == "unsat_guarded" else "pill-sanitizer-inconclusive")
        )
        wit_html = (
            f'<div class="proof-sub"><strong>Witness Input:</strong> '
            f'<pre class="code-block"><code>{_esc(sym_p["witness_input"])}</code></pre></div>'
            if sym_p["witness_input"]
            else ""
        )
        core_html = (
            '<div class="proof-sub"><strong>Unsat Core:</strong><ul class="ev-list">'
            + "".join(f'<li><code class="mono">{_esc(c)}</code></li>' for c in sym_p["unsat_core"])
            + "</ul></div>"
            if sym_p["unsat_core"]
            else ""
        )
        rsn_html = f'<p class="muted-note">{_esc(sym_p["reason"])}</p>' if sym_p["reason"] else ""
        notes_html = (
            '<p class="muted-note">' + _esc(" · ".join(sym_p["notes"])) + "</p>"
            if sym_p["notes"]
            else ""
        )
        body_parts.append(
            f'<div class="proof-card proof-symbolic">'
            f'<div class="proof-card-head"><strong>Symbolic Constraint Proof (Z3)</strong>'
            f'<span class="pill-badge {sym_cls} mono">{_esc(sym_status)}</span></div>'
            f'<div class="proof-kv">'
            f'<span>Solver: <code class="mono">{_esc(sym_p["solver"] or "—")}</code></span>'
            f'<span>Sink: <code class="mono">{_esc(sym_p["sink_kind"] or "—")}</code></span>'
            f'<span>Predicates: <code class="mono">{sym_p["predicates_count"]}</code></span>'
            f'<span>Elapsed: <code class="mono">{sym_p["elapsed_ms"]:.1f}ms</code></span>'
            f'</div>'
            f"{wit_html}{core_html}{rsn_html}{notes_html}</div>"
        )
    if nat_p:
        frames_html = (
            '<pre class="code-block"><code>'
            + "\n".join(_esc(fr) for fr in nat_p["crash_frames"])
            + "</code></pre>"
            if nat_p["crash_frames"]
            else ""
        )
        wit_nat = (
            f'<div class="proof-sub"><strong>Witness Input:</strong> '
            f'<code class="mono">{_esc(nat_p["witness_input"])}</code></div>'
            if nat_p["witness_input"]
            else ""
        )
        err_nat = f'<p class="muted-note">{_esc(nat_p["error"])}</p>' if nat_p["error"] else ""
        body_parts.append(
            f'<div class="proof-card proof-native">'
            f'<div class="proof-card-head"><strong>Native Sanitizer Crash Proof</strong>'
            f'<span class="pill-badge {"pill-native" if nat_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f'{_esc(nat_p["sanitizer"] or nat_p["mode"] or "native")}</span></div>'
            f'<div class="proof-kv">'
            f'<span>Error Type: <code class="mono">{_esc(nat_p["error_type"] or "—")}</code></span>'
            f'<span>Image: <code class="mono">{_esc(nat_p["image"] or "—")}</code></span>'
            f'<span>Elapsed: <code class="mono">{nat_p["elapsed_ms"]:.1f}ms</code></span>'
            f'</div>'
            f"{wit_nat}{frames_html}{err_nat}</div>"
        )
    if redos_p:
        tc = redos_p["timing_curve"] or {}
        spark_svg = _render_redos_sparkline_svg(tc)
        gr = tc.get("growth_ratio")
        gr_txt = f"{gr:.2f}x" if isinstance(gr, float) else "—"
        to_txt = str(tc.get("timed_out_at")) if tc.get("timed_out_at") is not None else "—"
        cat_badge = (
            '<span class="pill-badge pill-redos mono">catastrophic</span>'
            if tc.get("catastrophic")
            else '<span class="pill-badge pill-sanitizer-inconclusive mono">non-catastrophic</span>'
        )
        body_parts.append(
            f'<div class="proof-card proof-redos">'
            f'<div class="proof-card-head"><strong>ReDoS Backtracking Timing Curve</strong>{cat_badge}</div>'
            f'<div class="proof-kv">'
            f'<span>Growth Ratio: <code class="mono">{_esc(gr_txt)}</code></span>'
            f'<span>Timed Out At: <code class="mono">{_esc(to_txt)}</code></span>'
            f'<span>Elapsed: <code class="mono">{redos_p["elapsed_ms"]:.1f}ms</code></span>'
            f'</div>'
            f"{spark_svg}</div>"
        )
    if sp_verdict and (sp.get("reasoning") or sp.get("surviving_payloads")):
        sp_lines: list[str] = []
        if sp.get("reasoning"):
            sp_lines.append(f"<p>{_esc(sp['reasoning'])}</p>")
        if sp.get("surviving_payloads"):
            pl_items = []
            for p_entry in sp["surviving_payloads"]:
                tech = f" ({_esc(p_entry['technique'])})" if p_entry.get("technique") else ""
                rsn = f" — {_esc(p_entry['reason'])}" if p_entry.get("reason") else ""
                pl_items.append(
                    f'<li><code class="mono">{_esc(p_entry["payload"])}</code>{tech}{rsn}</li>'
                )
            sp_lines.append(
                f'<p class="muted-note"><strong>{_esc(labels["lbl_surviving_payloads"])}:</strong></p>'
                f'<ul class="ev-list">{"".join(pl_items)}</ul>'
            )
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_sanitizer_evidence"])}</h4>'
            f'{"".join(sp_lines)}</div>'
        )
    if item["remediation"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_remediation"])}</h4>'
            f"<p>{_esc(item['remediation'])}</p></div>"
        )
    if item["domain_metrics"] and is_security:
        metrics_html = "".join(
            f'<div class="metric-pair"><span class="metric-k">{_esc(k)}</span>'
            f'<span class="metric-v mono">{_esc(v)}</span></div>'
            for k, v in item["domain_metrics"].items()
        )
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_metrics"])}</h4>'
            f'<div class="metrics-strip">{metrics_html}</div></div>'
        )
    if is_security and item["preconditions"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_preconditions"])}</h4>'
            f"<p>{_esc(item['preconditions'])}</p></div>"
        )
    if item["critic_reasoning"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_critic"])}</h4>'
            f"<p>{_esc(item['critic_reasoning'])}</p></div>"
        )
    if item["snippet"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{_esc(labels["lbl_snippet"])}</summary>'
            f'<pre class="code-block"><code>{_esc(item["snippet"])}</code></pre></details>'
        )
    if is_security and item["poc_text"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{_esc(labels["lbl_poc"])}</summary>'
            f'<pre class="code-block"><code>{_esc(item["poc_text"])}</code></pre></details>'
        )
    if item["ai_explanation"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{_esc(labels["lbl_ai_explain"])}</summary>'
            f'<pre class="code-block"><code>{_esc(item["ai_explanation"])}</code></pre></details>'
        )

    return (
        f'<article class="finding-card sev-border-{_esc(sev)}" id="finding-{item["index"]}" '
        f'data-idx="{item["index"]}" data-domain="{_esc(dom)}" data-severity="{_esc(sev)}" '
        f'data-priority="{_esc(item["priority"])}" '
        f'data-tier="{_esc(item["verification_tier"] or "unverified")}" '
        f'data-sources="{_esc(" ".join(item["verification_sources"]))}" '
        f'data-patch-status="{_esc(item["patch_status"])}" '
        f'data-has-nornelle="{"true" if item["has_nornelle_verifypack"] else "false"}" '
        f'data-has-browser-proof="{"true" if item["has_browser_proof"] else "false"}" '
        f'data-sanitizer-verdict="{_esc(sp_verdict)}" '
        f'data-owasp="{_esc(item["owasp_id"])}" data-cwe="{_esc(item["cwe_id"])}">'
        f'<details class="finding-details" open>'
        f'<summary class="finding-head">'
        f'<div class="finding-title-row">'
        f'<span class="finding-title">{_esc(item["title"])}</span>'
        f'<span class="finding-loc mono">{_esc(item["location"])}</span>'
        f"</div>"
        f'<div class="meta-line">{ " · ".join(meta_tokens) }</div>'
        f"</summary>"
        f'<div class="finding-body">{"".join(body_parts)}</div>'
        f"</details></article>"
    )


def generate_interactive_html_report(
    task: Mapping[str, Any],
    findings: Sequence[Mapping[str, Any]],
    *,
    repo_stats: Mapping[str, Any] | None = None,
    locale: str = "zh",
    audit_domain: str = "security",
    suppressed_findings: Sequence[Mapping[str, Any]] | None = None,
) -> str:
    """Generate a self-contained offline interactive HTML report (v2)."""
    norm_domain = normalize_audit_domain(audit_domain, "security")
    labels = _i18n(locale, norm_domain)
    stats = repo_stats if isinstance(repo_stats, Mapping) else task.get("repo_stats")
    if not isinstance(stats, Mapping):
        stats = {}
    dp_by_id = _build_dual_proof_index(stats)
    pv_by_id = _build_patch_verification_index(stats)
    matrix = build_compliance_matrix(findings, repo_stats=stats)

    normalized = [
        _normalize_finding_record(f, idx, dp_by_id, pv_by_id=pv_by_id, locale=locale)
        for idx, f in enumerate(findings)
    ]
    normalized.sort(key=lambda item: (_SEVERITY_RANK.get(item["severity"], 9), item["index"]))
    for new_idx, item in enumerate(normalized):
        item["index"] = new_idx

    suppressed_list = [
        {
            "title": safe_redact(s.get("title") or s.get("vulnerability_type") or f"Suppressed #{i + 1}"),
            "severity": norm_severity(s.get("severity")),
            "issue_domain": extract_issue_domain(s),
            "location": safe_redact(
                f"{s.get('file_path') or ''}:{s['line_start']}"
                if s.get("line_start") is not None
                else str(s.get("file_path") or "")
            ),
            **extract_suppression_info(s),
        }
        for i, s in enumerate(suppressed_findings or ())
    ]

    domain_matrix = build_domain_severity_matrix(normalized)
    roadmap = build_remediation_roadmap(normalized)
    sca = extract_reachable_sca_summary(stats)
    hotspot_kind, hotspot_bars, hotspot_metrics = extract_hotspots_data(stats, normalized, norm_domain)

    task_id = safe_redact(task.get("id") or "")
    project_name = safe_redact(task.get("project_name") or task.get("project") or "ShadowLens Project")
    engine_ver = safe_redact(task.get("engine_version") or "scan")
    engine_mode = safe_redact(task.get("engine_mode") or "standard")
    audit_profile = safe_redact(task.get("audit_profile") or "")
    engine_label = f"{engine_ver} / {engine_mode}" + (f" ({audit_profile})" if audit_profile else "")
    status = safe_redact(task.get("status") or "completed")
    branch_ref = safe_redact(task.get("branch_name") or task.get("commit_sha") or "-")
    score_val = extract_score_value(task)
    analyzed = task.get("analyzed_files")
    if analyzed is None:
        analyzed = task.get("scanned_files")
    total_files = task.get("total_files")
    files_str = f"{analyzed}/{total_files}" if analyzed is not None and total_files else str(analyzed or 0)
    generated_at = resolve_generated_timestamp(task)

    recon_summary = stats.get("recon_summary") if isinstance(stats.get("recon_summary"), Mapping) else None
    iac_count = _extract_optional_count(stats, ("iac_findings_count", "iac_findings"))
    if iac_count is None:
        iac_count = _extract_optional_count(recon_summary, ("iac_findings_count", "iac_findings"))
    if iac_count is None:
        iac_count = _extract_optional_count(task, ("iac_findings_count", "iac_findings"))

    secret_count = _extract_optional_count(stats, ("secret_findings_count", "secret_findings"))
    if secret_count is None:
        secret_count = _extract_optional_count(recon_summary, ("secret_findings_count", "secret_findings"))
    if secret_count is None:
        secret_count = _extract_optional_count(task, ("secret_findings_count", "secret_findings"))

    kpi_items = [
        ("kpi-total", labels["kpi_total"], str(len(normalized)), "ink"),
        (
            "kpi-crit",
            "CRITICAL / HIGH",
            f"{matrix['severity_counts']['critical']} / {matrix['severity_counts']['high']}",
            "crit",
        ),
        (
            "kpi-med",
            "MEDIUM / LOW",
            f"{matrix['severity_counts']['medium']} / {matrix['severity_counts']['low']}",
            "med",
        ),
        ("kpi-dp", labels["kpi_dual_proof"], str(matrix["dual_proof_verified_count"]), "verified"),
    ]
    if norm_domain in {"security", "all"}:
        kpi_items.append(("kpi-t25", labels["kpi_top25"], str(len(matrix["cwe_top25_hits"])), "ink"))
    if iac_count is not None:
        kpi_items.append(("kpi-iac", labels["kpi_iac"], str(iac_count), "ink"))
    if secret_count is not None:
        kpi_items.append(("kpi-sec", labels["kpi_secrets"], str(secret_count), "crit"))
    if suppressed_list:
        kpi_items.append(("kpi-sup", labels["kpi_suppressed"], str(len(suppressed_list)), "muted"))

    kpis_html = "".join(
        f'<div class="kpi-item" id="{_esc(cid)}">'
        f'<div class="kpi-label">{_esc(lbl)}</div>'
        f'<div class="kpi-value tone-{_esc(tone)} mono">{_esc(val)}</div></div>'
        for cid, lbl, val, tone in kpi_items
    )

    regression_summary = _extract_regression_summary(task, stats)
    regression_banner = ""
    if regression_summary is not None:
        regression_banner = (
            f'<section class="regression-banner" id="regression-delta" '
            f'aria-label="Regression delta summary">'
            f'<div class="regression-banner-title">Regression Delta</div>'
            f'<div class="regression-banner-grid">'
            f'<div><span class="kpi-label">New</span><span class="kpi-value tone-crit mono">{regression_summary["new_count"]}</span></div>'
            f'<div><span class="kpi-label">Fixed</span><span class="kpi-value tone-verified mono">{regression_summary["fixed_count"]}</span></div>'
            f'<div><span class="kpi-label">Persisted</span><span class="kpi-value tone-med mono">{regression_summary["persisted_count"]}</span></div>'
            f'<div><span class="kpi-label">Reopened</span><span class="kpi-value tone-crit mono">{regression_summary["reopened_count"]}</span></div>'
            f'<div><span class="kpi-label">Verified Patches</span><span class="kpi-value tone-verified mono">{regression_summary["verified_patch_count"]}</span></div>'
            f'</div></section>'
        )

    score_svg = render_score_gauge_svg(score_val, size=132, label=labels["meta_score"].upper())
    matrix_svg = render_severity_domain_svg(domain_matrix, locale=locale)

    # Right panel in Risk Posture: OWASP Top 10 (security/all) OR Quality/Performance Hotspots
    if norm_domain in {"security", "all"}:
        max_owasp = max(matrix["owasp_counts"].values(), default=0) or 1
        owasp_rows = [
            f'<div class="owasp-row{" owasp-hit" if cat_count else ""}">'
            f'<span class="owasp-id mono">{_esc(cat_id)}</span>'
            f'<span class="owasp-name">{_esc(OWASP_2021_CATEGORIES.get(cat_id, "Uncategorized"))}</span>'
            f'<div class="owasp-bar-track"><div class="owasp-bar-fill" style="width:{(cat_count / max_owasp * 100 if cat_count else 0):.1f}%"></div></div>'
            f'<span class="owasp-count mono">{cat_count}</span></div>'
            for cat_id, cat_count in matrix["owasp_counts"].items()
        ]
        top25_line = (
            ", ".join(f"#{h['rank']} {h['cwe_id']} ({h['count']})" for h in matrix["cwe_top25_hits"])
            if matrix["cwe_top25_hits"]
            else labels["no_top25"]
        )
        right_panel = (
            f'<h3 class="sub-heading">{_esc(labels["owasp_heading"])}</h3>'
            f'{"".join(owasp_rows)}'
            f'<p class="subtle-summary"><strong>{_esc(labels["cwe_top25_heading"])}:</strong> '
            f'<span class="mono">{_esc(top25_line)}</span></p>'
        )
    else:
        hs_heading = (
            labels["hotspot_perf_heading"]
            if hotspot_kind == "performance"
            else labels["hotspot_quality_heading"]
        )
        hs_svg = render_horizontal_bars_svg(
            hotspot_bars,
            max_value=100.0,
            bar_color="#c2410c" if hotspot_kind == "performance" else "#1d4ed8",
            aria_label=hs_heading,
        )
        summary_bits = [
            f"{k}={safe_redact(v)}"
            for k, v in hotspot_metrics.items()
            if isinstance(v, (int, float, str))
        ][:5]
        summary_html = (
            f'<p class="subtle-summary mono">{_esc(" · ".join(summary_bits))}</p>'
            if summary_bits
            else ""
        )
        hs_body = hs_svg or f'<p class="muted-note">{_esc(labels["no_hotspots"])}</p>'
        right_panel = (
            f'<h3 class="sub-heading">{_esc(hs_heading)}</h3>'
            f"{hs_body}"
            f"{summary_html}"
        )

    sca_section = ""
    if sca is not None:
        total_v = max(1, sca["reachable_confirmed"] + sca["imported_only"] + sca["unreachable_dependency"])
        r_pct = sca["reachable_confirmed"] / total_v * 100
        i_pct = sca["imported_only"] / total_v * 100
        u_pct = sca["unreachable_dependency"] / total_v * 100
        cve_rows = "".join(
            f"<tr>"
            f'<td class="mono">{_esc(safe_redact(c.get("cve_id") or ""))}</td>'
            f'<td class="mono">{_esc(safe_redact(c.get("package") or ""))}@{_esc(safe_redact(c.get("installed_version") or ""))}</td>'
            f'<td class="sev-text sev-{_esc(norm_severity(c.get("severity")))}">{_esc(norm_severity(c.get("severity")).upper())}</td>'
            f'<td class="mono">{_esc(safe_redact(c.get("reachability") or ""))}</td>'
            f'<td class="mono">{_esc(safe_redact(c.get("fixed_version") or "—"))}</td>'
            f"</tr>"
            for c in sca["cves"][:8]
        )
        cve_table = (
            f'<table class="clean-table"><thead><tr>'
            f"<th>CVE</th><th>Package</th><th>Severity</th><th>Reachability</th><th>Fixed</th>"
            f"</tr></thead><tbody>{cve_rows}</tbody></table>"
            if cve_rows
            else ""
        )
        sca_section = (
            f'<section class="section" id="sca">'
            f'<h2 class="section-title">{_esc(labels["sec_sca"])}</h2>'
            f'<div class="sca-strip">'
            f'<div><span class="kpi-label">{_esc(labels["sca_reduction"])}</span><span class="sca-hero mono">{sca["noise_reduction_pct"]:.1f}%</span></div>'
            f'<div><span class="kpi-label">{_esc(labels["sca_reachable"])}</span><span class="kpi-value tone-crit mono">{sca["reachable_confirmed"]}</span></div>'
            f'<div><span class="kpi-label">{_esc(labels["sca_imported"])}</span><span class="kpi-value tone-med mono">{sca["imported_only"]}</span></div>'
            f'<div><span class="kpi-label">{_esc(labels["sca_unreachable"])}</span><span class="kpi-value tone-muted mono">{sca["unreachable_dependency"]}</span></div>'
            f'<div><span class="kpi-label">{_esc(labels["sca_total"])}</span><span class="kpi-value mono">{sca["total_vulnerabilities"]}</span></div>'
            f'<div><span class="kpi-label">{_esc(labels["sca_deps"])}</span><span class="kpi-value mono">{sca["total_dependencies"]}</span></div>'
            f"</div>"
            f'<div class="stacked-bar" aria-label="Reachability distribution">'
            f'<span class="seg-reach" style="width:{r_pct:.1f}%"></span>'
            f'<span class="seg-imp" style="width:{i_pct:.1f}%"></span>'
            f'<span class="seg-unreach" style="width:{u_pct:.1f}%"></span>'
            f"</div>"
            f"{cve_table}</section>"
        )

    def _roadmap_col(key: str, heading: str, sub: str, cls: str) -> str:
        items = roadmap[key]
        if items:
            rows = "".join(
                f'<li><a href="#finding-{it["index"]}" class="roadmap-link">'
                f'<span class="sev-text sev-{_esc(it["severity"])}">{_esc(it["severity"][0].upper())}</span> '
                f'<span class="roadmap-item-title">{_esc(it["title"])}</span>'
                f'<span class="roadmap-loc mono">{_esc(it["location"])}</span></a></li>'
                for it in items[:12]
            )
            more = f'<li class="muted-note">+{len(items) - 12} more</li>' if len(items) > 12 else ""
            body = f'<ul class="roadmap-list">{rows}{more}</ul>'
        else:
            body = f'<p class="muted-note">{_esc(labels["roadmap_empty"])}</p>'
        return (
            f'<div class="roadmap-col {cls}">'
            f'<div class="roadmap-head"><h3>{_esc(heading)}</h3>'
            f'<span class="roadmap-count mono">{len(items)}</span></div>'
            f'<p class="roadmap-sub">{_esc(sub)}</p>{body}</div>'
        )

    total_findings = len(normalized)
    live_verified_count = sum(
        1
        for it in normalized
        if it["verification_tier"] == "tier_a_live_verified" or it["has_browser_proof"]
    )
    patch_verified_count = sum(1 for it in normalized if it["patch_status"] == "patch_verified")
    browser_proof_count = sum(1 for it in normalized if it["has_browser_proof"])
    nornelle_verified_count = sum(1 for it in normalized if it["has_nornelle_verifypack"])
    live_rate_pct = (live_verified_count / total_findings * 100.0) if total_findings else 0.0
    patch_rate_pct = (patch_verified_count / total_findings * 100.0) if total_findings else 0.0

    roadmap_summary_table = (
        f'<table class="clean-table roadmap-summary-table" id="remediation-roadmap-summary">'
        f"<thead><tr>"
        f'<th>{_esc(labels["rm_col_p0"])}</th>'
        f'<th>{_esc(labels["rm_col_p1"])}</th>'
        f'<th>{_esc(labels["rm_col_p2"])}</th>'
        f'<th>{_esc(labels["rm_col_live_rate"])}</th>'
        f'<th>{_esc(labels["rm_col_patch_rate"])}</th>'
        f'<th>{_esc(labels["rm_col_browser"])}</th>'
        f'<th>{_esc(labels["rm_col_nornelle"])}</th>'
        f"</tr></thead>"
        f"<tbody><tr>"
        f'<td class="mono tone-crit">{len(roadmap["P0"])}</td>'
        f'<td class="mono">{len(roadmap["P1"])}</td>'
        f'<td class="mono">{len(roadmap["P2"])}</td>'
        f'<td class="mono tone-verified">{live_rate_pct:.1f}% '
        f'<span class="muted-note">({live_verified_count}/{total_findings})</span></td>'
        f'<td class="mono tone-verified">{patch_rate_pct:.1f}% '
        f'<span class="muted-note">({patch_verified_count}/{total_findings})</span></td>'
        f'<td class="mono">{browser_proof_count}</td>'
        f'<td class="mono">{nornelle_verified_count}</td>'
        f"</tr></tbody></table>"
    )

    roadmap_section = (
        f'<section class="section" id="roadmap">'
        f'<h2 class="section-title">{_esc(labels["sec_roadmap"])}</h2>'
        f"{roadmap_summary_table}"
        f'<div class="roadmap-grid">'
        f'{_roadmap_col("P0", labels["p0_title"], labels["p0_sub"], "phase-p0")}'
        f'{_roadmap_col("P1", labels["p1_title"], labels["p1_sub"], "phase-p1")}'
        f'{_roadmap_col("P2", labels["p2_title"], labels["p2_sub"], "phase-p2")}'
        f"</div></section>"
    )

    ledger = stats.get("coverage_ledger")
    coverage_section = ""
    if isinstance(ledger, Mapping):
        skipped_total = (
            int(ledger.get("skipped_generated") or 0)
            + int(ledger.get("skipped_vendor") or 0)
            + int(ledger.get("skipped_test") or 0)
            + int(ledger.get("skipped_asset") or 0)
        )
        skipped_detail = (
            f"{ledger.get('skipped_generated', 0)}/"
            f"{ledger.get('skipped_vendor', 0)}/"
            f"{ledger.get('skipped_test', 0)}/"
            f"{ledger.get('skipped_asset', 0)}"
        )
        coverage_section = (
            f'<section class="section" id="coverage">'
            f'<h2 class="section-title">{_esc(labels["sec_coverage"])}</h2>'
            f'<div class="kpi-row">'
            f'<div class="kpi-item"><div class="kpi-label">{_esc(labels["cov_registered"])}</div><div class="kpi-value mono">{_esc(ledger.get("total_registered", 0))}</div></div>'
            f'<div class="kpi-item"><div class="kpi-label">{_esc(labels["cov_analyzed"])}</div><div class="kpi-value mono">{_esc(ledger.get("first_party_analyzed", 0))}</div></div>'
            f'<div class="kpi-item"><div class="kpi-label">{_esc(labels["cov_pending"])}</div><div class="kpi-value mono">{_esc(ledger.get("first_party_pending", 0))}</div></div>'
            f'<div class="kpi-item"><div class="kpi-label">{_esc(labels["cov_deferred"])}</div><div class="kpi-value mono">{_esc(ledger.get("deferred_by_budget", 0))}</div></div>'
            f'<div class="kpi-item"><div class="kpi-label">{_esc(labels["cov_skipped"])}</div><div class="kpi-value mono">{skipped_total} <span class="muted-note">({_esc(skipped_detail)})</span></div></div>'
            f"</div></section>"
        )

    call_chains = stats.get("call_chains")
    attack_paths_section = ""
    if isinstance(call_chains, Sequence) and not isinstance(call_chains, (str, bytes)):
        chain_cards: list[str] = []
        for idx, chain in enumerate(call_chains[:30]):
            if not isinstance(chain, Mapping):
                continue
            svg = _render_call_chain_dag(chain, idx)
            if not svg:
                continue
            chain_cwe = normalize_cwe_id(chain.get("cwe_id"))
            chain_sev = norm_severity(chain.get("severity"))
            ep = safe_redact(chain.get("entrypoint_label") or chain.get("entrypoint_file") or "")
            sink = safe_redact(chain.get("sink_label") or chain.get("sink_file") or "")
            hops_n = chain.get("hop_count") or len(chain.get("hops") or [])
            cwe_txt = f" · {chain_cwe}" if chain_cwe else ""
            chain_pills: list[str] = []
            chain_ap = safe_redact(chain.get("access_path") or "").strip()
            if chain_ap:
                chain_pills.append(
                    f'<span class="meta-tok pill-badge pill-access mono">path: {_esc(chain_ap)}</span>'
                )
            seen_dk: set[str] = set()
            for dh in (chain.get("dispatch_hops") or ()):
                if isinstance(dh, Mapping):
                    dk = safe_redact(dh.get("edge_kind") or dh.get("dispatch_kind") or "").strip()
                    if dk and dk not in seen_dk:
                        seen_dk.add(dk)
                        chain_pills.append(
                            f'<span class="meta-tok pill-badge pill-dispatch mono">{_esc(dk)}</span>'
                        )
            for hp in (chain.get("hops") or ()):
                if isinstance(hp, Mapping):
                    dk = safe_redact(hp.get("dispatch_kind") or hp.get("edge_kind") or "").strip()
                    if dk in {"virtual_dispatch", "di_injection", "closure"} and dk not in seen_dk:
                        seen_dk.add(dk)
                        chain_pills.append(
                            f'<span class="meta-tok pill-badge pill-dispatch mono">{_esc(dk)}</span>'
                        )
            chain_pills_html = "".join(chain_pills)
            chain_cards.append(
                f'<div class="chain-item">'
                f'<div class="chain-head">'
                f'<span class="sev-text sev-{_esc(chain_sev)}">{_esc(chain_sev.upper())}</span>'
                f'<span class="mono chain-route">{_esc(ep)} → {_esc(sink)}</span>'
                f'<span class="meta-tok mono">{_esc(hops_n)} hops{_esc(cwe_txt)}</span>'
                f'{chain_pills_html}</div>'
                f'<div class="dag-scroll">{svg}</div></div>'
            )
        if chain_cards:
            attack_paths_section = (
                f'<section class="section" id="attack-paths">'
                f'<h2 class="section-title">{_esc(labels["sec_attack_paths"])}</h2>'
                f"{''.join(chain_cards)}</section>"
            )

    findings_html = (
        "".join(_render_finding_card(item, labels, locale) for item in normalized)
        if normalized
        else f'<div class="empty-state">{_esc(labels["no_findings"])}</div>'
    )

    suppressed_section = ""
    if suppressed_list:
        s_rows = "".join(
            f"<tr>"
            f'<td>{_esc(s["title"])}</td>'
            f'<td>{_esc(domain_label(s["issue_domain"], locale))}</td>'
            f'<td class="sev-text sev-{_esc(s["severity"])}">{_esc(s["severity"].upper())}</td>'
            f'<td class="mono">{_esc(s["location"] or "—")}</td>'
            f'<td class="mono">{_esc(s["status"])}</td>'
            f'<td>{_esc(s["reason"] or "—")}</td>'
            f'<td class="mono">{_esc(s["expires_at"] or labels["no_expiry"])}</td>'
            f"</tr>"
            for s in suppressed_list
        )
        suppressed_section = (
            f'<section class="section" id="suppressed-appendix">'
            f'<details class="appendix-details">'
            f'<summary class="section-title appendix-summary">'
            f'{_esc(labels["sec_suppressed"])} <span class="mono">({len(suppressed_list)})</span>'
            f"</summary>"
            f'<p class="muted-note">{_esc(labels["suppressed_note"])}</p>'
            f'<table class="clean-table"><thead><tr>'
            f'<th>{_esc(labels["col_title"])}</th><th>{_esc(labels["col_domain"])}</th>'
            f'<th>{_esc(labels["col_severity"])}</th><th>{_esc(labels["col_location"])}</th>'
            f'<th>{_esc(labels["col_status"])}</th><th>{_esc(labels["col_reason"])}</th>'
            f'<th>{_esc(labels["col_expires"])}</th></tr></thead>'
            f"<tbody>{s_rows}</tbody></table></details></section>"
        )

    suppressed_nav = (
        f'<a href="#suppressed-appendix">{_esc(labels["nav_suppressed"])} ({len(suppressed_list)})</a>'
        if suppressed_list
        else ""
    )

    embedded_payload = {
        "task_id": task_id,
        "project_name": project_name,
        "audit_domain": norm_domain,
        "locale": labels["lang"],
        "compliance": matrix,
        "labels": {
            "showing": labels["lbl_showing"],
            "of": labels["lbl_of"],
            "findings_unit": labels["lbl_findings_unit"],
            "no_match": labels["no_match"],
            "all_owasp": labels["filter_owasp"],
            "all_cwe": labels["filter_cwe"],
            "all_tier": labels["filter_tier"],
            "theme_dark": labels["theme_dark"],
            "theme_light": labels["theme_light"],
            "copied": labels["copied"],
        },
        "canonical_tiers": list(_CANONICAL_TIER_FILTERS),
        "findings": [
            {
                "index": item["index"],
                "id": item["id"],
                "title": item["title"],
                "severity": item["severity"],
                "issue_domain": item["issue_domain"],
                "verification_tier": item["verification_tier"] or "unverified",
                "verification_sources": item["verification_sources"],
                "owasp_id": item["owasp_id"],
                "owasp_name": item["owasp_name"],
                "cwe_id": item["cwe_id"],
                "location": item["location"],
                "copy_location": item["location"],
                "copy_patch": item["fix_diff"],
                "copy_curl": item["copy_curl"],
                "copy_burp": item["copy_burp"],
                "copy_poc": item["poc_text"],
                "search_text": " ".join(
                    (
                        item["title"],
                        item["file_path"],
                        item["issue_domain"],
                        item["description"],
                        item["cwe_id"],
                        item["owasp_id"],
                        item["owasp_name"],
                        item["remediation"],
                        item["snippet"],
                        item["external_verification"].get("verifypack_id", ""),
                        item["external_verification"].get("summary", ""),
                        item["browser_live_proof"].get("mode", ""),
                        item["sanitizer_proof"].get("verdict", ""),
                        item["oast_proof"].get("token", ""),
                        " ".join(item["oast_proof"].get("protocols_observed", ())),
                        item["symbolic_proof"].get("status", ""),
                        item["symbolic_proof"].get("solver", ""),
                        item["native_crash_proof"].get("sanitizer", ""),
                        item["native_crash_proof"].get("error_type", ""),
                        item["redos_proof"].get("mode", ""),
                        " ".join(
                            s.get("access_path", "") + " " + s.get("dispatch_kind", "")
                            for s in item["evidence_chain"]
                        ),
                    )
                ).lower(),
            }
            for item in normalized
        ],
    }
    safe_json = safe_json_for_script(embedded_payload)

    return f"""<!DOCTYPE html>
<html lang="{_esc(labels["lang"])}" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{HTML_REPORT_CSP}">
<title>{_esc(labels["title"])} · {_esc(project_name)}</title>
<style>
:root {{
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
}}
html[data-theme="dark"] {{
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
}}
* {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0; padding: 0;
  background: var(--bg); color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif;
  line-height: 1.6; font-size: 14px;
  -webkit-font-smoothing: antialiased;
}}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-variant-numeric: tabular-nums; }}
.shell {{ max-width: 1120px; margin: 0 auto; padding: 0 32px 88px; }}
.topbar {{
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 18px 0; border-bottom: 1px solid var(--rule);
}}
.brand {{ display: inline-flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: 0.04em; font-size: 13px; color: var(--ink); }}
.topbar-actions {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.ghost-btn, .copy-btn {{
  background: transparent; color: var(--ink-secondary);
  border: 1px solid var(--rule-strong); border-radius: 3px;
  padding: 5px 11px; font-size: 12px; font-family: inherit; cursor: pointer;
  transition: border-color 0.15s, color 0.15s;
}}
.ghost-btn:hover, .copy-btn:hover {{ border-color: var(--accent); color: var(--accent); }}
.hero {{
  padding: 44px 0 34px; border-bottom: 1px solid var(--rule);
  display: grid; grid-template-columns: 1fr auto; gap: 36px; align-items: center;
}}
@media (max-width: 780px) {{ .hero {{ grid-template-columns: 1fr; }} }}
.eyebrow {{
  font-size: 11px; font-weight: 600; letter-spacing: 0.14em;
  text-transform: uppercase; color: var(--accent); margin-bottom: 10px;
}}
.hero h1 {{
  margin: 0 0 8px; font-size: 32px; font-weight: 700; letter-spacing: -0.025em;
  line-height: 1.15; color: var(--ink);
}}
.hero .subtitle {{ margin: 0 0 22px; color: var(--muted); font-size: 15px; }}
.hero-meta {{
  display: flex; flex-wrap: wrap; gap: 6px 20px; font-size: 12.5px; color: var(--ink-secondary);
}}
.hero-meta strong {{ color: var(--muted); font-weight: 500; margin-right: 4px; }}
.score-gauge {{ display: block; flex-shrink: 0; }}
.kpi-row {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
  gap: 20px; padding: 26px 0; border-bottom: 1px solid var(--rule);
}}
.kpi-item {{ display: flex; flex-direction: column; gap: 3px; }}
.kpi-label {{ font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
.kpi-value {{ font-size: 24px; font-weight: 700; color: var(--ink); line-height: 1.2; }}
.tone-crit {{ color: var(--crit); }}
.tone-med {{ color: var(--med); }}
.tone-verified {{ color: var(--verified); }}
.tone-muted {{ color: var(--muted); }}
.toc-sticky {{
  position: sticky; top: 0; z-index: 20;
  background: var(--bg); border-bottom: 1px solid var(--rule);
  padding: 10px 0; display: flex; flex-wrap: wrap; gap: 18px; align-items: center;
  font-size: 12.5px;
}}
.toc-sticky a {{ color: var(--ink-secondary); text-decoration: none; font-weight: 500; }}
.toc-sticky a:hover {{ color: var(--accent); }}
.section {{ padding: 40px 0 8px; border-bottom: 1px solid var(--rule); }}
.section:last-of-type {{ border-bottom: none; }}
.section-title {{
  margin: 0 0 20px; font-size: 13px; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.1em; color: var(--ink);
}}
.sub-heading {{
  margin: 0 0 12px; font-size: 11px; font-weight: 600;
  text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted);
}}
.posture-grid {{ display: grid; grid-template-columns: 1fr 1.15fr; gap: 40px; align-items: start; padding-bottom: 28px; }}
@media (max-width: 860px) {{ .posture-grid {{ grid-template-columns: 1fr; gap: 28px; }} }}
.matrix-svg, .hbar-svg {{ display: block; max-width: 100%; height: auto; }}
.owasp-row {{
  display: grid; grid-template-columns: 74px 1fr 100px 28px;
  gap: 8px; align-items: center; padding: 3.5px 0; font-size: 12px; color: var(--muted);
}}
.owasp-hit {{ color: var(--ink); font-weight: 500; }}
.owasp-bar-track {{ height: 6px; background: var(--surface-subtle); border-radius: 1.5px; overflow: hidden; }}
.owasp-bar-fill {{ height: 100%; background: var(--accent); }}
.owasp-count {{ text-align: right; font-weight: 600; }}
.subtle-summary {{ margin: 14px 0 0; font-size: 12px; color: var(--ink-secondary); }}
.sca-strip {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 16px; margin-bottom: 16px;
}}
.sca-hero {{ display: block; font-size: 28px; font-weight: 700; color: var(--verified); line-height: 1.15; }}
.stacked-bar {{ display: flex; height: 8px; background: var(--surface-subtle); border-radius: 2px; overflow: hidden; margin-bottom: 20px; }}
.seg-reach {{ background: var(--crit); }}
.seg-imp {{ background: var(--med); }}
.seg-unreach {{ background: var(--rule-strong); }}
.clean-table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; margin-bottom: 20px; }}
.clean-table th {{
  text-align: left; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em;
  color: var(--muted); padding: 8px 10px 8px 0; border-bottom: 1px solid var(--rule-strong);
}}
.clean-table td {{ padding: 9px 10px 9px 0; border-bottom: 1px solid var(--rule); color: var(--ink-secondary); vertical-align: top; }}
.roadmap-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 28px; padding-bottom: 28px; }}
@media (max-width: 820px) {{ .roadmap-grid {{ grid-template-columns: 1fr; }} }}
.roadmap-col {{ border-top: 2px solid var(--rule-strong); padding-top: 14px; }}
.phase-p0 {{ border-top-color: var(--crit); }}
.phase-p1 {{ border-top-color: var(--high); }}
.phase-p2 {{ border-top-color: var(--low); }}
.roadmap-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }}
.roadmap-head h3 {{ margin: 0; font-size: 13.5px; font-weight: 700; color: var(--ink); }}
.roadmap-count {{ font-size: 18px; font-weight: 700; color: var(--ink); }}
.roadmap-sub {{ margin: 4px 0 12px; font-size: 12px; color: var(--muted); }}
.roadmap-list {{ list-style: none; margin: 0; padding: 0; }}
.roadmap-list li {{ border-top: 1px solid var(--rule); }}
.roadmap-link {{
  display: grid; grid-template-columns: 16px 1fr; gap: 4px 8px;
  padding: 8px 0; text-decoration: none; color: var(--ink); font-size: 12.5px;
}}
.roadmap-link:hover .roadmap-item-title {{ color: var(--accent); }}
.roadmap-loc {{ grid-column: 2; font-size: 11px; color: var(--muted); word-break: break-all; }}
.chain-item {{ padding: 14px 0 22px; border-bottom: 1px solid var(--rule); }}
.chain-item:last-child {{ border-bottom: none; }}
.chain-head {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; margin-bottom: 8px; font-size: 12.5px; }}
.chain-route {{ color: var(--ink); font-weight: 600; }}
.dag-scroll {{ overflow-x: auto; padding: 6px 0; }}
.dag-svg {{ display: block; max-width: none; height: auto; }}
.dag-node-bg {{ fill: var(--dag-bg); }}
.dag-node-title {{ fill: var(--ink); }}
.dag-node-loc {{ fill: var(--muted); }}
.toolbar {{
  display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
  padding: 12px 0 18px; border-bottom: 1px solid var(--rule); margin-bottom: 4px;
}}
.toolbar input, .toolbar select, .toolbar button {{
  background: var(--surface); color: var(--ink);
  border: 1px solid var(--rule-strong); border-radius: 3px;
  padding: 6px 10px; font-size: 12.5px; font-family: inherit;
}}
.toolbar input {{ flex: 1 1 200px; min-width: 170px; }}
.toolbar button {{ cursor: pointer; }}
.toolbar button:hover {{ border-color: var(--accent); color: var(--accent); }}
.match-counter {{ margin-left: auto; font-size: 12px; color: var(--muted); }}
.finding-card {{ border-bottom: 1px solid var(--rule); padding: 4px 0 4px 16px; border-left: 2.5px solid var(--rule-strong); margin: 18px 0; }}
.finding-card[hidden] {{ display: none; }}
.sev-border-critical {{ border-left-color: var(--crit); }}
.sev-border-high {{ border-left-color: var(--high); }}
.sev-border-medium {{ border-left-color: var(--med); }}
.sev-border-low {{ border-left-color: var(--low); }}
.sev-border-info {{ border-left-color: var(--info); }}
.finding-head {{ list-style: none; padding: 10px 0; cursor: pointer; display: block; }}
.finding-head::-webkit-details-marker {{ display: none; }}
.finding-title-row {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 16px; align-items: baseline; }}
.finding-title {{ font-weight: 700; font-size: 16px; letter-spacing: -0.01em; color: var(--ink); }}
.finding-loc {{ font-size: 12px; color: var(--muted); word-break: break-all; }}
.meta-line {{ margin-top: 4px; font-size: 11.5px; color: var(--muted); letter-spacing: 0.02em; }}
.meta-tok {{ color: var(--ink-secondary); }}
.sev-text {{ font-weight: 700; font-size: 11px; letter-spacing: 0.05em; }}
.sev-critical {{ color: var(--crit); }}
.sev-high {{ color: var(--high); }}
.sev-medium {{ color: var(--med); }}
.sev-low {{ color: var(--low); }}
.sev-info {{ color: var(--info); }}
.verified-text {{ color: var(--verified); font-weight: 700; }}
.patch-badge {{ padding: 1px 6px; border-radius: 3px; font-weight: 600; font-size: 11px; }}
.patch-verified {{ color: var(--verified); border: 1px solid var(--verified); }}
.patch-failed {{ color: #b42318; border: 1px solid #b42318; }}
.patch-inconclusive {{ color: var(--ink-secondary); border: 1px solid var(--rule); }}
.pill-badge {{ padding: 1px 6px; border-radius: 3px; font-weight: 600; font-size: 11px; display: inline-block; }}
.pill-nornelle {{ color: #7c3aed; border: 1px solid #7c3aed; background: rgba(124, 58, 237, 0.08); }}
.pill-browser {{ color: #0369a1; border: 1px solid #0369a1; background: rgba(3, 105, 161, 0.08); }}
.pill-sanitizer-bypass {{ color: #b45309; border: 1px solid #d97706; background: rgba(217, 119, 6, 0.12); }}
.pill-sanitizer-sound {{ color: var(--verified); border: 1px solid var(--verified); background: rgba(21, 128, 61, 0.08); }}
.pill-sanitizer-inconclusive {{ color: var(--ink-secondary); border: 1px solid var(--rule-strong); }}
.pill-oast-verified {{ color: #0f766e; border: 1px solid #0f766e; background: rgba(15, 118, 110, 0.1); }}
.pill-oast-proto {{ color: #0e7490; border: 1px solid #0e7490; background: rgba(14, 116, 144, 0.08); }}
.pill-native {{ color: #b91c1c; border: 1px solid #b91c1c; background: rgba(185, 28, 28, 0.08); }}
.pill-redos {{ color: #c2410c; border: 1px solid #c2410c; background: rgba(194, 65, 12, 0.1); }}
.pill-access {{ color: #4338ca; border: 1px solid #6366f1; background: rgba(99, 102, 241, 0.08); }}
.pill-dispatch {{ color: #6d28d9; border: 1px solid #8b5cf6; background: rgba(139, 92, 246, 0.08); }}
.proof-card {{ margin-top: 14px; padding: 12px 14px; border: 1px solid var(--rule-strong); border-radius: 4px; background: var(--surface); }}
.proof-card-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; font-size: 12.5px; }}
.proof-kv {{ display: flex; flex-wrap: wrap; gap: 6px 18px; font-size: 12px; color: var(--ink-secondary); margin-bottom: 8px; }}
.proof-chips {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }}
.proof-sub {{ margin-top: 8px; font-size: 12px; }}
.oast-timeline {{ list-style: none; margin: 8px 0 0; padding: 0; display: flex; flex-direction: column; gap: 4px; font-size: 12px; }}
.oast-event {{ padding: 4px 8px; border-left: 2px solid #0f766e; background: var(--surface-subtle); }}
.redos-sparkline-svg {{ display: block; max-width: 100%; height: auto; margin-top: 8px; }}
.regression-banner {{ margin: 18px 0 0; padding: 14px 18px; border: 1px solid var(--rule-strong); border-left: 3px solid var(--accent); border-radius: 4px; background: var(--surface); }}
.regression-banner-title {{ font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.1em; color: var(--accent); margin-bottom: 10px; }}
.regression-banner-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 14px; }}
html[data-theme="dark"] .pill-oast-verified {{ color: #5eead4; border-color: #14b8a6; background: rgba(20, 184, 166, 0.16); }}
html[data-theme="dark"] .pill-access {{ color: #a5b4fc; border-color: #818cf8; background: rgba(129, 140, 248, 0.16); }}
html[data-theme="dark"] .pill-dispatch {{ color: #c4b5fd; border-color: #a78bfa; background: rgba(167, 139, 250, 0.16); }}
html[data-theme="dark"] .pill-native {{ color: #fca5a5; border-color: #f87171; background: rgba(248, 113, 113, 0.16); }}
html[data-theme="dark"] .pill-redos {{ color: #fdba74; border-color: #fb923c; background: rgba(251, 146, 60, 0.16); }}
html[data-theme="dark"] .pill-nornelle {{ color: #c4b5fd; border-color: #8b5cf6; background: rgba(139, 92, 246, 0.16); }}
html[data-theme="dark"] .pill-browser {{ color: #7dd3fc; border-color: #38bdf8; background: rgba(56, 189, 248, 0.16); }}
html[data-theme="dark"] .pill-sanitizer-bypass {{ color: #fcd34d; border-color: #f59e0b; background: rgba(245, 158, 11, 0.18); }}
.roadmap-summary-table {{ margin-bottom: 24px; }}
.roadmap-summary-table td {{ font-size: 15px; font-weight: 700; }}
.diff-sbs-wrap {{ margin: 8px 0 0; overflow-x: auto; border: 1px solid var(--rule); border-radius: 3px; background: var(--surface-subtle); }}
.diff-sbs-table {{ width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 12px; line-height: 1.45; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
.diff-col-ln {{ width: 44px; }}
.diff-col-code {{ width: calc(50% - 44px); }}
.diff-sbs-table td {{ padding: 1px 6px; vertical-align: top; border-bottom: 1px solid rgba(128, 128, 128, 0.12); }}
.diff-ln {{ text-align: right; color: var(--muted); user-select: none; border-right: 1px solid var(--rule); background: var(--surface-subtle); }}
.diff-ln-add {{ color: var(--diff-add-ink); background: var(--diff-add-bg); }}
.diff-ln-del {{ color: var(--diff-del-ink); background: var(--diff-del-bg); }}
.diff-code {{ white-space: pre; overflow-x: auto; color: var(--ink); border-right: 1px solid var(--rule); }}
.diff-code code {{ font-family: inherit; }}
.diff-ctx {{ background: var(--surface); }}
.diff-empty {{ background: var(--surface-subtle); }}
.diff-hunk-row td, .diff-meta-row td {{ padding: 3px 8px; background: var(--surface-subtle); border-right: none; }}
.finding-body {{ padding: 6px 0 18px; }}
.action-bar {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }}
.detail-block {{ margin-top: 14px; }}
.detail-block h4 {{
  margin: 0 0 5px; font-size: 10.5px; font-weight: 600;
  text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted);
}}
.detail-block p {{ margin: 0; white-space: pre-wrap; word-break: break-word; color: var(--ink-secondary); font-size: 13.5px; max-width: 78ch; }}
.metrics-strip {{ display: flex; flex-wrap: wrap; gap: 10px 24px; padding: 10px 0; border-top: 1px solid var(--rule); border-bottom: 1px solid var(--rule); }}
.metric-pair {{ display: flex; gap: 8px; align-items: baseline; font-size: 12.5px; }}
.metric-k {{ color: var(--muted); }}
.metric-v {{ color: var(--ink); font-weight: 600; }}
.sub-details {{ margin-top: 14px; border-top: 1px solid var(--rule); padding-top: 10px; }}
.sub-details summary {{ cursor: pointer; font-size: 12px; font-weight: 600; color: var(--ink-secondary); }}
.code-block, .diff-block {{
  margin: 8px 0 0; padding: 12px 14px; background: var(--surface-subtle);
  border-radius: 3px; overflow-x: auto; font-size: 12px; line-height: 1.5;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  white-space: pre; color: var(--ink);
}}
.diff-line {{ display: block; padding: 0 4px; }}
.diff-add {{ background: var(--diff-add-bg); color: var(--diff-add-ink); }}
.diff-del {{ background: var(--diff-del-bg); color: var(--diff-del-ink); }}
.diff-hunk {{ color: var(--diff-hunk-ink); font-weight: 600; }}
.diff-meta {{ color: var(--muted); font-weight: 600; }}
.ev-list {{ list-style: none; padding: 0; margin: 10px 0 0; display: flex; flex-direction: column; gap: 10px; }}
.ev-step {{ border-top: 1px dashed var(--rule); padding-top: 8px; }}
.ev-step-head {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; font-size: 12px; color: var(--ink-secondary); }}
.ev-role {{ color: var(--accent); font-weight: 600; }}
.muted-note {{ color: var(--muted); font-size: 12px; margin: 6px 0; }}
.appendix-summary {{ cursor: pointer; list-style: none; }}
.appendix-summary::-webkit-details-marker {{ display: none; }}
.empty-state {{ padding: 28px 0; text-align: center; color: var(--muted); border-top: 1px dashed var(--rule-strong); border-bottom: 1px dashed var(--rule-strong); margin: 16px 0; }}
@media print {{
  html, html[data-theme="dark"] {{
    --bg: #ffffff; --surface: #ffffff; --surface-subtle: #f5f5f3;
    --rule: #d9d9d4; --rule-strong: #9e9e98;
    --ink: #111111; --ink-secondary: #333330; --muted: #5a5a55;
    --accent: #9a3412; --crit: #991b1b; --high: #9a3412; --med: #854d0e;
    --low: #1e40af; --verified: #166534;
    --diff-add-bg: #ecfdf3; --diff-add-ink: #14532d;
    --diff-del-bg: #fef2f2; --diff-del-ink: #7f1d1d; --diff-hunk-ink: #1e40af;
    --dag-bg: #fafaf8;
  }}
  .topbar-actions, .toc-sticky, .toolbar, .action-bar {{ display: none !important; }}
  .shell {{ max-width: none; padding: 0; }}
  .finding-card {{ break-inside: avoid; page-break-inside: avoid; }}
  .finding-card[hidden] {{ display: block !important; }}
  details > * {{ display: block !important; }}
  .code-block, .diff-block {{ white-space: pre-wrap; word-break: break-word; }}
  .diff-code {{ white-space: pre-wrap; word-break: break-word; }}
  .dag-scroll {{ break-inside: avoid; page-break-inside: avoid; }}
  .dag-node-bg {{ fill: #fafaf8 !important; stroke: #333330 !important; }}
  .dag-node-title {{ fill: #111111 !important; }}
  .dag-node-loc {{ fill: #444440 !important; }}
  .pill-nornelle {{ color: #5b21b6 !important; border-color: #5b21b6 !important; }}
  .pill-browser {{ color: #075985 !important; border-color: #075985 !important; }}
  .pill-sanitizer-bypass {{ color: #92400e !important; border-color: #92400e !important; }}
}}
</style>
</head>
<body>
<main class="shell">
  <nav class="topbar">
    <div class="brand">{render_shadowlens_emblem_svg(26)}<span>SHADOWLENS</span></div>
    <div class="topbar-actions">
      <button type="button" class="ghost-btn" id="btn-theme">{_esc(labels["theme_dark"])}</button>
      <button type="button" class="ghost-btn" id="btn-expand">{_esc(labels["expand_all"])}</button>
      <button type="button" class="ghost-btn" id="btn-collapse">{_esc(labels["collapse_all"])}</button>
      <button type="button" class="ghost-btn" id="btn-print">{_esc(labels["btn_print"])}</button>
    </div>
  </nav>

  <header class="hero" id="overview">
    <div>
      <div class="eyebrow">SHADOWLENS · {_esc(norm_domain.upper())}</div>
      <h1>{_esc(labels["title"])}</h1>
      <p class="subtitle">{_esc(labels["subtitle"])}</p>
      <div class="hero-meta">
        <span><strong>{_esc(labels["meta_project"])}:</strong>{_esc(project_name)}</span>
        <span><strong>{_esc(labels["meta_task"])}:</strong><span class="mono">{_esc(task_id)}</span></span>
        <span><strong>{_esc(labels["meta_engine"])}:</strong><span class="mono">{_esc(engine_label)}</span></span>
        <span><strong>{_esc(labels["meta_domain"])}:</strong><span class="mono">{_esc(norm_domain)}</span></span>
        <span><strong>{_esc(labels["meta_status"])}:</strong><span class="mono">{_esc(status)}</span></span>
        <span><strong>{_esc(labels["meta_branch"])}:</strong><span class="mono">{_esc(branch_ref)}</span></span>
        <span><strong>{_esc(labels["meta_files"])}:</strong><span class="mono">{_esc(files_str)}</span></span>
        <span><strong>{_esc(labels["meta_generated"])}:</strong><span class="mono">{_esc(generated_at)}</span></span>
      </div>
    </div>
    {score_svg}
  </header>

  <section class="kpi-row">{kpis_html}</section>
  {regression_banner}

  <nav class="toc-sticky" aria-label="Report navigation">
    <a href="#overview">{_esc(labels["nav_overview"])}</a>
    <a href="#posture">{_esc(labels["nav_analysis"])}</a>
    <a href="#roadmap">{_esc(labels["nav_roadmap"])}</a>
    <a href="#findings">{_esc(labels["nav_findings"])} ({len(normalized)})</a>
    {suppressed_nav}
  </nav>

  <section class="section" id="posture">
    <h2 class="section-title">{_esc(labels["sec_posture"])}</h2>
    <div class="posture-grid">
      <div>
        <h3 class="sub-heading">{_esc(labels["matrix_heading"])}</h3>
        {matrix_svg}
      </div>
      <div>{right_panel}</div>
    </div>
  </section>

  {sca_section}
  {roadmap_section}
  {coverage_section}
  {attack_paths_section}

  <section class="section" id="findings">
    <h2 class="section-title">{_esc(labels["sec_findings"])}</h2>
    <div class="toolbar" id="filter-toolbar">
      <input type="search" id="filter-search" placeholder="{_esc(labels["filter_search"])}" aria-label="{_esc(labels["filter_search"])}">
      <select id="filter-domain" aria-label="{_esc(labels["filter_domain"])}">
        <option value="all">{_esc(labels["filter_domain"])}</option>
        <option value="security">{_esc(domain_label("security", locale))}</option>
        <option value="quality">{_esc(domain_label("quality", locale))}</option>
        <option value="performance">{_esc(domain_label("performance", locale))}</option>
      </select>
      <select id="filter-severity" aria-label="{_esc(labels["filter_severity"])}">
        <option value="all">{_esc(labels["filter_severity"])}</option>
        <option value="critical">CRITICAL</option>
        <option value="high">HIGH</option>
        <option value="medium">MEDIUM</option>
        <option value="low">LOW</option>
        <option value="info">INFO</option>
      </select>
      <select id="filter-tier" aria-label="{_esc(labels["filter_tier"])}">
        <option value="all">{_esc(labels["filter_tier"])}</option>
        <option value="tier_a_live_verified">tier_a_live_verified</option>
        <option value="nornelle_verified">nornelle_verified</option>
        <option value="browser_live_proof">browser_live_proof</option>
        <option value="patch_verified">patch_verified</option>
        <option value="unverified">unverified</option>
      </select>
      <select id="filter-owasp" aria-label="{_esc(labels["filter_owasp"])}"></select>
      <select id="filter-cwe" aria-label="{_esc(labels["filter_cwe"])}"></select>
      <button type="button" id="btn-reset">{_esc(labels["filter_reset"])}</button>
      <span class="match-counter mono" id="match-counter"></span>
    </div>
    <div id="findings-container">{findings_html}</div>
    <div id="no-match-box" class="empty-state" hidden></div>
  </section>

  {suppressed_section}
</main>
<script id="shadowlens-data" type="application/json">{safe_json}</script>
<script>
(function () {{
  "use strict";
  var dataEl = document.getElementById("shadowlens-data");
  if (!dataEl) return;
  var payload;
  try {{
    payload = JSON.parse(dataEl.textContent || "{{}}");
  }} catch (_err) {{
    return;
  }}
  var findings = Array.isArray(payload.findings) ? payload.findings : [];
  var labels = payload.labels || {{}};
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

  function setTheme(theme, persist) {{
    var next = theme === "dark" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    if (themeBtn) {{
      themeBtn.textContent = next === "dark" ? (labels.theme_light || "Light") : (labels.theme_dark || "Dark");
    }}
    if (persist) {{
      try {{ sessionStorage.setItem("shadowlens-report-theme", next); }} catch (_e) {{}}
    }}
  }}
  var savedTheme = null;
  try {{ savedTheme = sessionStorage.getItem("shadowlens-report-theme"); }} catch (_e) {{}}
  if (savedTheme === "dark" || savedTheme === "light") {{
    setTheme(savedTheme, false);
  }} else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {{
    setTheme("dark", false);
  }} else {{
    setTheme("light", false);
  }}
  if (themeBtn) {{
    themeBtn.addEventListener("click", function () {{
      setTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark", true);
    }});
  }}
  if (printBtn) {{
    printBtn.addEventListener("click", function () {{ window.print(); }});
  }}

  function fillSelect(select, defaultLabel, items, defaultVal) {{
    while (select.firstChild) select.removeChild(select.firstChild);
    var defOpt = document.createElement("option");
    defOpt.value = defaultVal !== undefined ? defaultVal : "";
    defOpt.textContent = defaultLabel;
    select.appendChild(defOpt);
    items.forEach(function (entry) {{
      var opt = document.createElement("option");
      opt.value = entry.value;
      opt.textContent = entry.label;
      select.appendChild(opt);
    }});
  }}

  var canonicalTiers = Array.isArray(payload.canonical_tiers) ? payload.canonical_tiers : [
    "tier_a_live_verified",
    "nornelle_verified",
    "browser_live_proof",
    "patch_verified",
    "unverified"
  ];
  var tierSeen = {{}};
  var tierList = [];
  canonicalTiers.forEach(function (t) {{
    if (t && !tierSeen[t]) {{
      tierSeen[t] = true;
      tierList.push(t);
    }}
  }});
  var owaspMap = {{}};
  var cweSet = {{}};
  var findingByIdx = {{}};
  var extraTiers = [];
  findings.forEach(function (f) {{
    findingByIdx[String(f.index)] = f;
    if (f.verification_tier && !tierSeen[f.verification_tier]) {{
      tierSeen[f.verification_tier] = true;
      extraTiers.push(f.verification_tier);
    }}
    if (f.owasp_id) owaspMap[f.owasp_id] = f.owasp_name || f.owasp_id;
    if (f.cwe_id) cweSet[f.cwe_id] = true;
  }});
  extraTiers.sort().forEach(function (t) {{ tierList.push(t); }});

  fillSelect(
    tierEl,
    labels.all_tier || "All Tiers",
    tierList.map(function (t) {{ return {{ value: t, label: t }}; }}),
    "all"
  );
  fillSelect(
    owaspEl,
    labels.all_owasp || "All OWASP",
    Object.keys(owaspMap).sort().map(function (id) {{ return {{ value: id, label: id + " · " + owaspMap[id] }}; }}),
    ""
  );
  fillSelect(
    cweEl,
    labels.all_cwe || "All CWE",
    Object.keys(cweSet).sort().map(function (cwe) {{ return {{ value: cwe, label: cwe }}; }}),
    ""
  );

  var noMatchText = document.createElement("span");
  noMatchText.textContent = labels.no_match || "No findings match the active filters.";
  noMatchEl.appendChild(noMatchText);

  var cardByIdx = {{}};
  var cards = container.querySelectorAll(".finding-card");
  for (var i = 0; i < cards.length; i++) {{
    cardByIdx[cards[i].getAttribute("data-idx")] = cards[i];
  }}

  function applyFilters() {{
    var q = (searchEl.value || "").trim().toLowerCase();
    var dom = domainEl.value || "all";
    var sev = sevEl.value || "all";
    var tier = tierEl.value || "all";
    var owasp = owaspEl.value || "";
    var cwe = cweEl.value || "";
    var visible = 0;

    findings.forEach(function (f) {{
      var ok = true;
      if (dom && dom !== "all" && f.issue_domain !== dom) ok = false;
      if (ok && sev && sev !== "all" && f.severity !== sev) ok = false;
      if (ok && tier && tier !== "all") {{
        var srcs = Array.isArray(f.verification_sources) ? f.verification_sources : [];
        if (srcs.indexOf(tier) === -1 && f.verification_tier !== tier) ok = false;
      }}
      if (ok && owasp && f.owasp_id !== owasp) ok = false;
      if (ok && cwe && f.cwe_id !== cwe) ok = false;
      if (ok && q && String(f.search_text || "").indexOf(q) === -1) ok = false;
      var card = cardByIdx[String(f.index)];
      if (card) card.hidden = !ok;
      if (ok) visible += 1;
    }});

    var unit = labels.findings_unit ? " " + labels.findings_unit : "";
    counterEl.textContent = (labels.showing || "Showing") + " " + visible + " " + (labels.of || "/") + " " + findings.length + unit;
    noMatchEl.hidden = !(findings.length > 0 && visible === 0);
  }}

  function setAllOpen(isOpen) {{
    var allDetails = container.querySelectorAll(".finding-details");
    for (var j = 0; j < allDetails.length; j++) {{
      allDetails[j].open = isOpen;
    }}
  }}

  function copyText(text, btn) {{
    var orig = btn.textContent;
    function done() {{
      btn.textContent = labels.copied || "Copied";
      setTimeout(function () {{ btn.textContent = orig; }}, 1400);
    }}
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).then(done, function () {{ fallbackCopy(text, done); }});
    }} else {{
      fallbackCopy(text, done);
    }}
  }}
  function fallbackCopy(text, cb) {{
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {{ document.execCommand("copy"); }} catch (_e) {{}}
    document.body.removeChild(ta);
    cb();
  }}

  var copyBtns = document.querySelectorAll(".copy-btn");
  for (var k = 0; k < copyBtns.length; k++) {{
    copyBtns[k].addEventListener("click", function () {{
      var idx = this.getAttribute("data-idx");
      var kind = this.getAttribute("data-copy-kind");
      var f = findingByIdx[idx];
      if (!f) return;
      var key = kind === "location" ? "copy_location" : kind === "patch" ? "copy_patch" : kind === "curl" ? "copy_curl" : kind === "poc" ? "copy_poc" : "copy_burp";
      var val = String(f[key] || "");
      if (val) copyText(val, this);
    }});
  }}

  searchEl.addEventListener("input", applyFilters);
  domainEl.addEventListener("change", applyFilters);
  sevEl.addEventListener("change", applyFilters);
  tierEl.addEventListener("change", applyFilters);
  owaspEl.addEventListener("change", applyFilters);
  cweEl.addEventListener("change", applyFilters);
  resetBtn.addEventListener("click", function () {{
    searchEl.value = "";
    domainEl.value = "all";
    sevEl.value = "all";
    tierEl.value = "all";
    owaspEl.value = "";
    cweEl.value = "";
    applyFilters();
  }});
  expandBtn.addEventListener("click", function () {{ setAllOpen(true); }});
  collapseBtn.addEventListener("click", function () {{ setAllOpen(false); }});
  applyFilters();
}})();
</script>
</body>
</html>
"""


__all__ = [
    "CWE_TOP_25_2024",
    "HTML_REPORT_CSP",
    "OWASP_2021_CATEGORIES",
    "SEVERITY_ORDER",
    "build_compliance_matrix",
    "build_domain_severity_matrix",
    "build_remediation_roadmap",
    "domain_display_title",
    "domain_label",
    "extract_domain_metrics",
    "extract_hotspots_data",
    "extract_issue_domain",
    "extract_patch_status",
    "extract_poc_commands",
    "extract_reachable_sca_summary",
    "extract_score_value",
    "extract_suppression_info",
    "generate_interactive_html_report",
    "highlight_diff_pygments",
    "infer_cwe",
    "is_english_locale",
    "map_cwe_to_owasp",
    "norm_severity",
    "normalize_cwe_id",
    "render_horizontal_bars_svg",
    "render_score_gauge_svg",
    "render_severity_domain_svg",
    "render_shadowlens_emblem_svg",
    "render_side_by_side_diff",
    "resolve_finding_priority",
    "resolve_generated_timestamp",
    "safe_json_for_script",
    "safe_redact",
]
