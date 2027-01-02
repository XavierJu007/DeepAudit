"""Context assembly for the ShadowLens publication-grade agent PDF report."""

from __future__ import annotations

import html
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from markupsafe import Markup

from app.services.audit_engine.audit_domain import normalize_audit_domain
from app.services.html_report_generator import (
    _build_patch_verification_index,
    build_compliance_matrix,
    build_domain_severity_matrix,
    build_remediation_roadmap,
    domain_display_title,
    domain_label,
    extract_domain_metrics,
    extract_hotspots_data,
    extract_issue_domain,
    extract_patch_status,
    extract_poc_commands,
    extract_reachable_sca_summary,
    extract_score_value,
    extract_suppression_info,
    highlight_diff_pygments,
    infer_cwe,
    norm_severity,
    render_horizontal_bars_svg,
    render_score_gauge_svg,
    render_severity_domain_svg,
    render_shadowlens_emblem_svg,
    resolve_finding_priority,
    resolve_generated_timestamp,
    safe_redact,
)
from app.services.report_locale import ReportLocale

from . import _rg_attr
from .issue_processing import process_issues
from .pdf_renderer import provenance_items


def build_agent_publication_context(
    task: dict[str, Any],
    findings: list[dict[str, Any]],
    project: str | None = None,
    *,
    locale: str = "zh",
    audit_domain: str = "security",
    suppressed_findings: Sequence[Mapping[str, Any]] | None = None,
    repo_stats: Mapping[str, Any] | None = None,
    process_issues_fn: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] | None = None,
    provenance_items_fn: Callable[[dict[str, Any], ReportLocale], list[tuple[str, str]]]
    | None = None,
) -> dict[str, Any]:
    """Build the Jinja context for the publication-grade agent PDF report."""
    norm_domain_fn = _rg_attr("normalize_audit_domain", normalize_audit_domain)
    locale_cls = _rg_attr("ReportLocale", ReportLocale)
    redact_fn = _rg_attr("safe_redact", safe_redact)
    score_fn = _rg_attr("extract_score_value", extract_score_value)
    gen_ts_fn = _rg_attr("resolve_generated_timestamp", resolve_generated_timestamp)
    title_fn = _rg_attr("domain_display_title", domain_display_title)
    pv_index_fn = _rg_attr("_build_patch_verification_index", _build_patch_verification_index)
    issue_domain_fn = _rg_attr("extract_issue_domain", extract_issue_domain)
    dom_label_fn = _rg_attr("domain_label", domain_label)
    priority_fn = _rg_attr("resolve_finding_priority", resolve_finding_priority)
    patch_status_fn = _rg_attr("extract_patch_status", extract_patch_status)
    infer_cwe_fn = _rg_attr("infer_cwe", infer_cwe)
    dom_metrics_fn = _rg_attr("extract_domain_metrics", extract_domain_metrics)
    diff_hl_fn = _rg_attr("highlight_diff_pygments", highlight_diff_pygments)
    poc_fn = _rg_attr("extract_poc_commands", extract_poc_commands)
    norm_sev_fn = _rg_attr("norm_severity", norm_severity)
    supp_info_fn = _rg_attr("extract_suppression_info", extract_suppression_info)
    dom_matrix_fn = _rg_attr("build_domain_severity_matrix", build_domain_severity_matrix)
    compliance_fn = _rg_attr("build_compliance_matrix", build_compliance_matrix)
    roadmap_fn = _rg_attr("build_remediation_roadmap", build_remediation_roadmap)
    sca_fn = _rg_attr("extract_reachable_sca_summary", extract_reachable_sca_summary)
    hotspots_fn = _rg_attr("extract_hotspots_data", extract_hotspots_data)
    bars_svg_fn = _rg_attr("render_horizontal_bars_svg", render_horizontal_bars_svg)
    emblem_svg_fn = _rg_attr("render_shadowlens_emblem_svg", render_shadowlens_emblem_svg)
    gauge_svg_fn = _rg_attr("render_score_gauge_svg", render_score_gauge_svg)
    sev_dom_svg_fn = _rg_attr("render_severity_domain_svg", render_severity_domain_svg)
    markup_cls = _rg_attr("Markup", Markup)
    html_mod = _rg_attr("html", html)

    proc_issues = process_issues_fn if process_issues_fn is not None else process_issues
    prov_items = provenance_items_fn if provenance_items_fn is not None else provenance_items

    norm_domain = norm_domain_fn(audit_domain, "security")
    t = locale_cls(locale)
    project_name = redact_fn(project or task.get("project_name") or t("项目", "Project"))
    stats = repo_stats if isinstance(repo_stats, Mapping) else task.get("repo_stats")
    if not isinstance(stats, Mapping):
        stats = {}

    score = score_fn(task)
    engine_label = redact_fn(
        f"{task.get('engine_version', 'v2')} ({task.get('engine_mode', 'standard')})"
    )
    branch_label = redact_fn(task.get("branch_name") or "—")
    commit_label = redact_fn(str(task.get("commit_sha") or ""))[:12] or "—"
    generated_at = gen_ts_fn(task)
    report_title = title_fn(norm_domain, locale, format_kind="pdf")

    pv_by_id = pv_index_fn(stats)
    processed_issues = proc_issues(findings)
    for item in processed_issues:
        dom = issue_domain_fn(item)
        item["issue_domain"] = dom
        item["domain_label"] = dom_label_fn(dom, locale)
        item["priority"] = priority_fn(item)
        item["verification_tier"] = redact_fn(item.get("verification_tier") or "")
        item["patch_status"] = patch_status_fn(item, pv_by_id=pv_by_id)
        raw_cwe = infer_cwe_fn(item) if dom == "security" else None
        item["cwe_id"] = raw_cwe or ""
        metrics = dom_metrics_fn(item)
        item["domain_metrics_text"] = (
            " · ".join(f"{redact_fn(k)}={redact_fn(v)}" for k, v in metrics.items())
            if metrics
            else ""
        )
        diff_raw = item.get("fix_diff") or item.get("fix_code")
        if diff_raw:
            plain_diff = (
                html_mod.unescape(str(diff_raw))
                if isinstance(diff_raw, markup_cls)
                else str(diff_raw)
            )
            item["fix_diff_html"] = markup_cls(diff_hl_fn(plain_diff, for_pdf=True))
        else:
            item["fix_diff_html"] = None
        if dom == "security":
            poc_curl, poc_burp = poc_fn(item)
            item["poc_curl"] = poc_curl
            item["poc_burp"] = poc_burp
        else:
            item["poc_curl"] = ""
            item["poc_burp"] = ""

    suppressed_items = [
        {
            "title": redact_fn(
                s.get("title") or s.get("vulnerability_type") or f"Suppressed #{idx + 1}"
            ),
            "severity": norm_sev_fn(s.get("severity")),
            "domain_label": dom_label_fn(issue_domain_fn(s), locale),
            "location": redact_fn(
                f"{s.get('file_path') or ''}:{s['line_start']}"
                if s.get("line_start") is not None
                else str(s.get("file_path") or "")
            ),
            **supp_info_fn(s),
        }
        for idx, s in enumerate(suppressed_findings or ())
    ]

    domain_matrix = dom_matrix_fn(findings)
    compliance = compliance_fn(findings, repo_stats=stats)
    roadmap_raw = roadmap_fn(
        [
            {
                "index": idx,
                "title": it.get("title"),
                "severity": it.get("severity"),
                "priority": it.get("priority"),
                "location": (
                    f"{html_mod.unescape(str(it['file_path']))}:{it['line_range']}"
                    if it.get("file_path") and it.get("line_range")
                    else html_mod.unescape(str(it.get("file_path") or "—"))
                ),
            }
            for idx, it in enumerate(processed_issues)
        ]
    )
    sca_summary = sca_fn(stats)
    if sca_summary is not None:
        sca_summary = {
            **sca_summary,
            "cves": [
                {
                    "cve_id": redact_fn(c.get("cve_id") or ""),
                    "package": redact_fn(c.get("package") or ""),
                    "installed_version": redact_fn(c.get("installed_version") or ""),
                    "severity": norm_sev_fn(c.get("severity")),
                    "reachability": redact_fn(c.get("reachability") or ""),
                    "fixed_version": redact_fn(c.get("fixed_version") or ""),
                }
                for c in sca_summary["cves"]
            ],
        }

    if norm_domain in {"security", "all"}:
        dist_chart_title = t("OWASP Top 10 (2021) 分布", "OWASP Top 10 (2021) Distribution")
        owasp_items = [
            (cat_id, float(count)) for cat_id, count in compliance["owasp_counts"].items()
        ]
        dist_chart_svg = markup_cls(
            bars_svg_fn(
                owasp_items,
                width=330,
                bar_color="#c2410c",
                theme_vars=False,
                aria_label=dist_chart_title,
            )
        )
        cwe_top25_line = (
            ", ".join(
                f"#{h['rank']} {h['cwe_id']} ({h['count']})"
                for h in compliance["cwe_top25_hits"]
            )
            if compliance["cwe_top25_hits"]
            else ""
        )
    else:
        hs_kind, hs_bars, _ = hotspots_fn(stats, findings, norm_domain)
        dist_chart_title = (
            t("性能瓶颈热点", "Performance Hotspots")
            if hs_kind == "performance"
            else t("代码质量热点", "Quality Hotspots")
        )
        dist_chart_svg = markup_cls(
            bars_svg_fn(
                hs_bars[:8],
                max_value=100.0,
                width=330,
                bar_color="#c2410c" if hs_kind == "performance" else "#1d4ed8",
                theme_vars=False,
                aria_label=dist_chart_title,
            )
        )
        cwe_top25_line = ""

    crit_high = compliance["severity_counts"]["critical"] + compliance["severity_counts"]["high"]
    cover_kpis = [
        (t("有效发现", "Active Findings"), len(findings)),
        (t("严重 / 高危", "Critical / High"), crit_high),
        (t("已验证", "Verified"), sum(1 for f in findings if f.get("is_verified"))),
        (t("分析文件", "Files Analyzed"), task.get("analyzed_files", 0)),
    ]
    if suppressed_items:
        cover_kpis.append((t("已忽略", "Suppressed"), len(suppressed_items)))

    def _css_safe(val: str) -> str:
        return val.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")

    return {
        "t": t,
        "title": report_title,
        "running_title": _css_safe(report_title),
        "running_project": _css_safe(project_name),
        "project_label": project_name,
        "audit_domain": norm_domain,
        "branch_label": branch_label,
        "commit_label": commit_label,
        "engine_label": engine_label,
        "generated_at": generated_at,
        "report_id": _css_safe(f"AGENT-{redact_fn(str(task.get('id') or ''))[:8]}"),
        "provenance_items": prov_items(task, t),
        "cover_kpis": cover_kpis,
        "emblem_svg": markup_cls(emblem_svg_fn(44)),
        "score_gauge_svg": markup_cls(
            gauge_svg_fn(score, size=116, label=t("评分", "SCORE"), theme_vars=False)
        ),
        "matrix_svg": markup_cls(sev_dom_svg_fn(domain_matrix, locale=locale, theme_vars=False)),
        "dist_chart_title": dist_chart_title,
        "dist_chart_svg": dist_chart_svg,
        "cwe_top25_line": cwe_top25_line,
        "sca_summary": sca_summary,
        "roadmap": roadmap_raw,
        "issues": processed_issues,
        "suppressed_items": suppressed_items,
    }


__all__ = ["build_agent_publication_context"]
