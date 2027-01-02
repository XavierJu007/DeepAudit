"""SCA, hotspot, PoC, dual-proof/patch verification extractors, and compliance matrix."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any, TypedDict

from app.services.audit_engine.audit_domain import normalize_audit_domain
from app.services.audit_engine.poc_template_synthesizer import extract_curl_and_http

from . import _resolve_asset_attr
from .constants import (
    CWE_TOP_25_2024,
    OWASP_2021_CATEGORIES,
    SEVERITY_ORDER,
)
from .cwe_and_domains import (
    extract_issue_domain,
    infer_cwe,
    map_cwe_to_owasp,
    norm_severity,
)
from .escaping_and_i18n import safe_redact


def _safe_nonneg_int(val: Any, fallback: int) -> int:
    if val is None or isinstance(val, bool):
        return fallback
    if isinstance(val, int):
        return max(0, val)
    if isinstance(val, float):
        return max(0, int(val)) if math.isfinite(val) else fallback
    if isinstance(val, str):
        stripped = val.strip()
        if stripped.isascii() and stripped.isdigit() and len(stripped) <= 9:
            return int(stripped)
    return fallback


def _safe_finite_pct(val: Any, fallback: float) -> float:
    if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
        return fallback
    num = float(val)
    if not math.isfinite(num):
        return fallback
    return max(0.0, min(100.0, num))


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

    rc_fallback = sum(1 for c in cve_list if str(c.get("reachability")) == "reachable_confirmed")
    reachable = _safe_nonneg_int(summary.get("reachable_confirmed"), rc_fallback)
    imp_fallback = sum(1 for c in cve_list if str(c.get("reachability")) == "imported_only")
    imported = _safe_nonneg_int(summary.get("imported_only"), imp_fallback)
    unr_fallback = sum(
        1 for c in cve_list if str(c.get("reachability")) == "unreachable_dependency"
    )
    unreachable = _safe_nonneg_int(summary.get("unreachable_dependency"), unr_fallback)
    total_fallback = max(len(cve_list), reachable + imported + unreachable)
    total_vulns = _safe_nonneg_int(summary.get("total_vulnerabilities"), total_fallback)
    total_deps = _safe_nonneg_int(summary.get("total_dependencies"), 0)
    noise_fallback = round((unreachable / total_vulns) * 100.0, 1) if total_vulns else 0.0
    noise_pct = _safe_finite_pct(summary.get("noise_reduction_pct"), noise_fallback)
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
    norm_domain = _resolve_asset_attr("normalize_audit_domain", normalize_audit_domain)(
        audit_domain, "security"
    )
    redact_fn = _resolve_asset_attr("safe_redact", safe_redact)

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
                    (redact_fn(path), max(0.0, min(100.0, float(score))))
                    for path, score in raw_hotspots.items()
                    if isinstance(score, (int, float))
                    and not isinstance(score, bool)
                    and math.isfinite(float(score))
                ]
            elif isinstance(raw_hotspots, Sequence) and not isinstance(raw_hotspots, (str, bytes)):
                for entry in raw_hotspots:
                    if isinstance(entry, Mapping):
                        lbl = str(
                            entry.get("file_path") or entry.get("name") or entry.get("label") or ""
                        )
                        sc = entry.get("score")
                        if (
                            lbl
                            and isinstance(sc, (int, float))
                            and not isinstance(sc, bool)
                            and math.isfinite(float(sc))
                        ):
                            bars.append((redact_fn(lbl), max(0.0, min(100.0, float(sc)))))
            bars.sort(key=lambda kv: (-kv[1], kv[0]))
            if bars or metrics:
                return kind, bars[:8], metrics

    # Fallback: aggregate active findings by file_path for pure quality/performance views.
    weights = {"critical": 35.0, "high": 22.0, "medium": 12.0, "low": 6.0, "info": 2.0}
    file_scores: defaultdict[str, float] = defaultdict(float)
    domain_filter = norm_domain if norm_domain in {"quality", "performance"} else None
    extract_dom_fn = _resolve_asset_attr("extract_issue_domain", extract_issue_domain)
    norm_sev_fn = _resolve_asset_attr("norm_severity", norm_severity)
    for f in findings:
        f_dom = f.get("issue_domain") or extract_dom_fn(f)
        if domain_filter and f_dom != domain_filter:
            continue
        fp = redact_fn(f.get("file_path") or "")
        if fp:
            file_scores[fp] += weights.get(norm_sev_fn(f.get("severity")), 5.0)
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
    extract_fn = _resolve_asset_attr("extract_curl_and_http", extract_curl_and_http)
    parsed_curl, parsed_http = extract_fn(poc_blob) if poc_blob.strip() else (None, None)
    redact_fn = _resolve_asset_attr("safe_redact", safe_redact)
    curl = redact_fn(explicit_curl or parsed_curl or "").strip()
    burp = redact_fn(explicit_burp or parsed_http or "").strip()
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
    redact_fn = _resolve_asset_attr("safe_redact", safe_redact)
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
            index[fid] = redact_fn(raw_status)
    return index


def extract_patch_status(
    finding: Mapping[str, Any],
    repo_stats: Mapping[str, Any] | None = None,
    *,
    pv_by_id: Mapping[str, str] | None = None,
) -> str:
    """Resolve redacted patch verification status from finding metadata or repo_stats."""
    redact_fn = _resolve_asset_attr("safe_redact", safe_redact)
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
    lookup = (
        pv_by_id
        if pv_by_id is not None
        else _resolve_asset_attr(
            "_build_patch_verification_index", _build_patch_verification_index
        )(repo_stats)
    )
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
    owasp_categories = _resolve_asset_attr("OWASP_2021_CATEGORIES", OWASP_2021_CATEGORIES)
    sev_order = _resolve_asset_attr("SEVERITY_ORDER", SEVERITY_ORDER)
    cwe_top_25 = _resolve_asset_attr("CWE_TOP_25_2024", CWE_TOP_25_2024)

    owasp_counts: dict[str, int] = dict.fromkeys(owasp_categories, 0)
    severity_counts: dict[str, int] = dict.fromkeys(sev_order, 0)
    cwe_counts: dict[str, int] = {}
    dual_proof_verified = 0

    dp_by_id = _resolve_asset_attr("_build_dual_proof_index", _build_dual_proof_index)(repo_stats)
    norm_sev_fn = _resolve_asset_attr("norm_severity", norm_severity)
    extract_dom_fn = _resolve_asset_attr("extract_issue_domain", extract_issue_domain)
    infer_cwe_fn = _resolve_asset_attr("infer_cwe", infer_cwe)
    map_owasp_fn = _resolve_asset_attr("map_cwe_to_owasp", map_cwe_to_owasp)
    dp_outcome_fn = _resolve_asset_attr("_extract_dual_proof_outcome", _extract_dual_proof_outcome)

    for finding in findings:
        sev = norm_sev_fn(finding.get("severity"))
        severity_counts[sev] += 1

        if extract_dom_fn(finding) == "security":
            cwe = infer_cwe_fn(finding)
            owasp_id, _ = map_owasp_fn(cwe)
            owasp_counts[owasp_id] = owasp_counts.get(owasp_id, 0) + 1

            if cwe and cwe in cwe_top_25:
                cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1

        if dp_outcome_fn(finding, dp_by_id) == "VERIFIED_FIX":
            dual_proof_verified += 1

    cwe_hits: list[_CweTop25Hit] = [
        {
            "cwe_id": cwe,
            "rank": cwe_top_25[cwe][0],
            "label": cwe_top_25[cwe][1],
            "count": count,
        }
        for cwe, count in cwe_counts.items()
    ]
    cwe_top25_hits = sorted(cwe_hits, key=lambda item: item["rank"])

    if dual_proof_verified == 0 and isinstance(repo_stats, Mapping):
        dp_summary = repo_stats.get("dual_proof_summary")
        if isinstance(dp_summary, Mapping):
            raw_count = dp_summary.get("verified_fix")
            if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count > 0:
                dual_proof_verified = raw_count

    return {
        "owasp_counts": owasp_counts,
        "cwe_top25_hits": cwe_top25_hits,
        "severity_counts": severity_counts,
        "dual_proof_verified_count": dual_proof_verified,
    }
