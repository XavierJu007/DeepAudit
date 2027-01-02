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

_HOTSPOT_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 35.0,
    "high": 22.0,
    "medium": 12.0,
    "low": 6.0,
    "info": 2.0,
}
_STRUCTURED_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "bottleneck_kind",
        "complexity_before",
        "complexity_after",
        "expected_gain",
        "cyclomatic",
        "cyclomatic_complexity",
        "cognitive",
        "cognitive_complexity",
    }
)


def _css_safe(val: str) -> str:
    """Escape CSS string delimiters and angle brackets to block style-tag breakout."""
    return (
        val.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("<", "\\3c ")
        .replace(">", "\\3e ")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _metric_label_map(t: ReportLocale) -> dict[str, str]:
    """Return bilingual display labels for quality and performance metric keys."""
    return {
        "bottleneck_kind": t("瓶颈类型", "Bottleneck Kind"),
        "complexity_before": t("优化前复杂度", "Complexity Before"),
        "complexity_after": t("优化后复杂度", "Complexity After"),
        "expected_gain": t("预期收益", "Expected Gain"),
        "cyclomatic": t("圈复杂度", "Cyclomatic Complexity"),
        "cyclomatic_complexity": t("圈复杂度", "Cyclomatic Complexity"),
        "cognitive": t("认知复杂度", "Cognitive Complexity"),
        "cognitive_complexity": t("认知复杂度", "Cognitive Complexity"),
        "loc": t("代码行数", "LOC"),
        "span_lines": t("跨度行数", "Span Lines"),
        "nesting_depth": t("嵌套深度", "Nesting Depth"),
        "param_count": t("参数数量", "Parameter Count"),
        "method_count": t("方法数量", "Method Count"),
        "loop_depth": t("循环深度", "Loop Depth"),
        "io_kind": t("I/O 类型", "I/O Kind"),
        "clone_lines": t("克隆行数", "Clone Lines"),
        "occurrence_count": t("重复次数", "Occurrences"),
        "cycle_length": t("循环依赖长度", "Cycle Length"),
        "scc_size": t("强连通分量大小", "SCC Size"),
        "dead_lines": t("不可达行数", "Dead Lines"),
        "files_scanned": t("扫描文件数", "Files Scanned"),
        "total_findings": t("热点发现数", "Hotspot Findings"),
        "max_cyclomatic_complexity": t("最大圈复杂度", "Max Cyclomatic Complexity"),
        "max_cognitive_complexity": t("最大认知复杂度", "Max Cognitive Complexity"),
        "clone_cluster_count": t("代码克隆簇", "Clone Clusters"),
        "circular_dependency_count": t("循环依赖数", "Circular Dependencies"),
        "n_plus_one_count": t("N+1 查询数", "N+1 Queries"),
        "blocking_async_count": t("异步阻塞调用", "Blocking Async Calls"),
        "redos_count": t("ReDoS 风险", "ReDoS Patterns"),
        "quadratic_count": t("平方级复杂度", "Quadratic Patterns"),
    }


def _first_present(metrics: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    """Return the first non-empty metric value matching *keys*, preserving zero."""
    for key in keys:
        val = metrics.get(key)
        if val is not None and str(val).strip() != "":
            return val
    return None


def _first_numeric(metrics: Mapping[str, Any], keys: tuple[str, ...]) -> float | None:
    """Return the first numeric (non-bool) value matching *keys*."""
    val = _first_present(metrics, keys)
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    if isinstance(val, str):
        try:
            return float(val.strip())
        except ValueError:
            return None
    return None


def _format_scalar_metric(val: float) -> str:
    return str(int(val)) if float(val).is_integer() else f"{val:.1f}"


def _build_domain_hotspot_summary(
    *,
    target_domain: str,
    stats: Mapping[str, Any],
    findings: list[dict[str, Any]],
    processed_issues: list[dict[str, Any]],
    metrics_per_issue: list[dict[str, Any]],
    hotspots_fn: Callable[
        [Mapping[str, Any] | None, Sequence[Mapping[str, Any]], str],
        tuple[str, list[tuple[str, float]], dict[str, Any]],
    ],
    redact_fn: Callable[[Any], str],
    esc_fn: Callable[[Any], Markup],
    html_mod: Any,
    metric_labels: Mapping[str, str],
    finding_count: int,
    t: ReportLocale,
) -> dict[str, Any] | None:
    """Assemble escaped hotspot files and aggregated metrics for one domain."""
    hs_kind, hs_bars, hs_metrics = hotspots_fn(stats, findings, target_domain)
    if hs_kind != target_domain:
        hs_bars = []
        hs_metrics = {}

    file_counts: dict[str, int] = {}
    file_scores: dict[str, float] = {}
    max_cyc: float | None = None
    max_cog: float | None = None
    bottleneck_counts: dict[str, int] = {}

    for item, dm in zip(processed_issues, metrics_per_issue, strict=True):
        if item.get("issue_domain") != target_domain:
            continue
        raw_fp = redact_fn(html_mod.unescape(str(item.get("file_path") or "")))
        if raw_fp:
            file_counts[raw_fp] = file_counts.get(raw_fp, 0) + 1
            sev = str(item.get("severity") or "info")
            file_scores[raw_fp] = file_scores.get(raw_fp, 0.0) + _HOTSPOT_SEVERITY_WEIGHTS.get(
                sev, 5.0
            )
        if target_domain == "quality":
            cyc_val = _first_numeric(dm, ("cyclomatic", "cyclomatic_complexity"))
            if cyc_val is not None and (max_cyc is None or cyc_val > max_cyc):
                max_cyc = cyc_val
            cog_val = _first_numeric(dm, ("cognitive", "cognitive_complexity"))
            if cog_val is not None and (max_cog is None or cog_val > max_cog):
                max_cog = cog_val
        elif target_domain == "performance":
            bk = dm.get("bottleneck_kind")
            if bk is not None and str(bk).strip():
                bk_key = redact_fn(str(bk).strip())
                bottleneck_counts[bk_key] = bottleneck_counts.get(bk_key, 0) + 1

    if not hs_bars and file_scores:
        hs_bars = [
            (fp, round(min(100.0, sc), 1))
            for fp, sc in sorted(file_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
        ]

    if finding_count == 0 and not hs_bars and not hs_metrics:
        return None

    top_hotspots = [
        {
            "file_path": esc_fn(fp),
            "score": round(float(score), 1),
            "count": file_counts.get(fp, 0),
        }
        for fp, score in hs_bars[:5]
    ]

    summary_metrics: list[dict[str, Markup]] = []
    seen_keys: set[str] = set()
    for k, v in hs_metrics.items():
        if isinstance(v, (dict, list, tuple, set, bool)) or v is None:
            continue
        key_str = str(k)
        seen_keys.add(key_str)
        summary_metrics.append(
            {
                "key": esc_fn(key_str),
                "label": esc_fn(metric_labels.get(key_str, redact_fn(key_str))),
                "value": esc_fn(v),
            }
        )

    if target_domain == "quality":
        if (
            max_cyc is not None
            and "max_cyclomatic_complexity" not in seen_keys
            and "cyclomatic" not in seen_keys
        ):
            summary_metrics.append(
                {
                    "key": esc_fn("max_cyclomatic_complexity"),
                    "label": esc_fn(metric_labels["max_cyclomatic_complexity"]),
                    "value": esc_fn(_format_scalar_metric(max_cyc)),
                }
            )
        if (
            max_cog is not None
            and "max_cognitive_complexity" not in seen_keys
            and "cognitive" not in seen_keys
        ):
            summary_metrics.append(
                {
                    "key": esc_fn("max_cognitive_complexity"),
                    "label": esc_fn(metric_labels["max_cognitive_complexity"]),
                    "value": esc_fn(_format_scalar_metric(max_cog)),
                }
            )
    elif target_domain == "performance" and bottleneck_counts:
        top_bk = ", ".join(
            f"{bk} ({cnt})"
            for bk, cnt in sorted(bottleneck_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:4]
        )
        summary_metrics.append(
            {
                "key": esc_fn("bottleneck_kind"),
                "label": esc_fn(t("主要瓶颈类型", "Top Bottleneck Kinds")),
                "value": esc_fn(top_bk),
            }
        )

    return {
        "domain": target_domain,
        "finding_count": finding_count,
        "hotspot_count": len(hs_bars),
        "top_hotspots": top_hotspots,
        "metrics": summary_metrics,
    }


def _build_qp_hotspot_findings(
    *,
    processed_issues: list[dict[str, Any]],
    metrics_per_issue: list[dict[str, Any]],
    esc_fn: Callable[[Any], Markup],
    redact_fn: Callable[[Any], str],
    html_mod: Any,
) -> list[dict[str, Any]]:
    """Build top quality/performance finding rows with escaped domain metrics."""
    rows: list[dict[str, Any]] = []
    for idx, (item, dm) in enumerate(
        zip(processed_issues, metrics_per_issue, strict=True), start=1
    ):
        dom = item.get("issue_domain")
        if dom not in {"quality", "performance"}:
            continue
        raw_fp = html_mod.unescape(str(item.get("file_path") or ""))
        line_range = html_mod.unescape(str(item.get("line_range") or ""))
        loc = f"{raw_fp}:{line_range}" if raw_fp and line_range else (raw_fp or "—")

        bottleneck_kind = _first_present(dm, ("bottleneck_kind",))
        complexity_before = _first_present(dm, ("complexity_before",))
        complexity_after = _first_present(dm, ("complexity_after",))
        expected_gain = _first_present(dm, ("expected_gain",))
        cyclomatic = _first_present(dm, ("cyclomatic", "cyclomatic_complexity"))
        cognitive = _first_present(dm, ("cognitive", "cognitive_complexity"))

        other_bits = [
            f"{redact_fn(k)}={redact_fn(v)}"
            for k, v in dm.items()
            if str(k) not in _STRUCTURED_METRIC_KEYS
        ]

        rows.append(
            {
                "anchor_index": idx,
                "title": item.get("title"),
                "domain": dom,
                "domain_label": item.get("domain_label"),
                "severity": item.get("severity"),
                "severity_label": item.get("severity_label"),
                "file_path": esc_fn(loc),
                "bottleneck_kind": esc_fn(bottleneck_kind) if bottleneck_kind is not None else "",
                "complexity_before": (
                    esc_fn(complexity_before) if complexity_before is not None else ""
                ),
                "complexity_after": (
                    esc_fn(complexity_after) if complexity_after is not None else ""
                ),
                "expected_gain": esc_fn(expected_gain) if expected_gain is not None else "",
                "cyclomatic": esc_fn(cyclomatic) if cyclomatic is not None else "",
                "cognitive": esc_fn(cognitive) if cognitive is not None else "",
                "other_metrics_text": esc_fn(" · ".join(other_bits)) if other_bits else "",
            }
        )
        if len(rows) >= 8:
            break
    return rows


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

    def _esc(val: Any) -> Markup:
        return markup_cls(html_mod.escape(redact_fn(val), quote=True))

    def _ensure_esc(val: Any) -> Markup:
        if isinstance(val, markup_cls):
            return val
        return _esc(val)

    proc_issues = process_issues_fn if process_issues_fn is not None else process_issues
    prov_items = provenance_items_fn if provenance_items_fn is not None else provenance_items

    norm_domain = norm_domain_fn(audit_domain, "security")
    t = locale_cls(locale)
    metric_labels = _metric_label_map(t)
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
    metrics_per_issue: list[dict[str, Any]] = []
    for item in processed_issues:
        dom = issue_domain_fn(item)
        item["issue_domain"] = dom
        item["domain_label"] = _esc(dom_label_fn(dom, locale))
        item["severity"] = norm_sev_fn(item.get("severity"))
        item["priority"] = _esc(priority_fn(item))
        item["verification_tier"] = _esc(item.get("verification_tier") or "")
        item["patch_status"] = _esc(patch_status_fn(item, pv_by_id=pv_by_id))
        if item.get("line_range"):
            item["line_range"] = _ensure_esc(item["line_range"])
        raw_cwe = infer_cwe_fn(item) if dom == "security" else None
        item["cwe_id"] = _esc(raw_cwe or "")
        metrics = dom_metrics_fn(item)
        metrics_per_issue.append(metrics)
        item["domain_metrics_text"] = (
            _esc(" · ".join(f"{redact_fn(k)}={redact_fn(v)}" for k, v in metrics.items()))
            if metrics
            else ""
        )
        item["domain_metric_items"] = [
            {
                "key": _esc(k),
                "label": _esc(metric_labels.get(str(k), redact_fn(k))),
                "value": _esc(v),
            }
            for k, v in metrics.items()
        ]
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
            item["poc_curl"] = _esc(poc_curl) if poc_curl else ""
            item["poc_burp"] = _esc(poc_burp) if poc_burp else ""
        else:
            item["poc_curl"] = ""
            item["poc_burp"] = ""

    suppressed_items = [
        {
            "title": _esc(
                s.get("title") or s.get("vulnerability_type") or f"Suppressed #{idx + 1}"
            ),
            "severity": norm_sev_fn(s.get("severity")),
            "domain_label": _esc(dom_label_fn(issue_domain_fn(s), locale)),
            "location": _esc(
                f"{s.get('file_path') or ''}:{s['line_start']}"
                if s.get("line_start") is not None
                else str(s.get("file_path") or "")
            ),
            **{k: _esc(v) for k, v in supp_info_fn(s).items()},
        }
        for idx, s in enumerate(suppressed_findings or ())
    ]

    domain_matrix = dom_matrix_fn(findings)
    domain_counts: dict[str, int] = {
        dom: sum(int(v) for v in domain_matrix.get(dom, {}).values())
        for dom in ("security", "quality", "performance")
    }
    domain_breakdown = [
        {
            "domain": dom,
            "label": _esc(dom_label_fn(dom, locale)),
            "count": domain_counts[dom],
            "crit_high": int(domain_matrix.get(dom, {}).get("critical", 0))
            + int(domain_matrix.get(dom, {}).get("high", 0)),
        }
        for dom in ("security", "quality", "performance")
    ]

    quality_summary = _build_domain_hotspot_summary(
        target_domain="quality",
        stats=stats,
        findings=findings,
        processed_issues=processed_issues,
        metrics_per_issue=metrics_per_issue,
        hotspots_fn=hotspots_fn,
        redact_fn=redact_fn,
        esc_fn=_esc,
        html_mod=html_mod,
        metric_labels=metric_labels,
        finding_count=domain_counts["quality"],
        t=t,
    )
    performance_summary = _build_domain_hotspot_summary(
        target_domain="performance",
        stats=stats,
        findings=findings,
        processed_issues=processed_issues,
        metrics_per_issue=metrics_per_issue,
        hotspots_fn=hotspots_fn,
        redact_fn=redact_fn,
        esc_fn=_esc,
        html_mod=html_mod,
        metric_labels=metric_labels,
        finding_count=domain_counts["performance"],
        t=t,
    )
    qp_hotspot_findings = _build_qp_hotspot_findings(
        processed_issues=processed_issues,
        metrics_per_issue=metrics_per_issue,
        esc_fn=_esc,
        redact_fn=redact_fn,
        html_mod=html_mod,
    )
    has_qp_findings = domain_counts["quality"] > 0 or domain_counts["performance"] > 0
    has_qp_repo_hotspots = norm_domain in {"quality", "performance", "all"} and (
        quality_summary is not None or performance_summary is not None
    )
    show_qp_summary = has_qp_findings or has_qp_repo_hotspots
    if not show_qp_summary:
        quality_summary = None
        performance_summary = None
        qp_hotspot_findings = []

    compliance = compliance_fn(findings, repo_stats=stats)
    roadmap_raw = roadmap_fn(
        [
            {
                "index": idx,
                "title": _ensure_esc(it.get("title")),
                "severity": it.get("severity"),
                "priority": it.get("priority"),
                "location": _esc(
                    f"{html_mod.unescape(str(it['file_path']))}:{html_mod.unescape(str(it['line_range']))}"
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
                    "cve_id": _esc(c.get("cve_id") or ""),
                    "package": _esc(c.get("package") or ""),
                    "installed_version": _esc(c.get("installed_version") or ""),
                    "severity": norm_sev_fn(c.get("severity")),
                    "reachability": _esc(c.get("reachability") or ""),
                    "fixed_version": _esc(c.get("fixed_version") or ""),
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
                f"#{h['rank']} {h['cwe_id']} ({h['count']})" for h in compliance["cwe_top25_hits"]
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
    cover_kpis: list[tuple[Markup, int | Markup]] = [
        (_esc(t("有效发现", "Active Findings")), len(findings)),
        (_esc(t("严重 / 高危", "Critical / High")), crit_high),
        (_esc(t("已验证", "Verified")), sum(1 for f in findings if f.get("is_verified"))),
        (
            _esc(t("分析文件", "Files Analyzed")),
            _esc(task.get("analyzed_files", 0))
            if isinstance(task.get("analyzed_files", 0), str)
            else int(task.get("analyzed_files", 0) or 0),
        ),
    ]
    if suppressed_items:
        cover_kpis.append((_esc(t("已忽略", "Suppressed")), len(suppressed_items)))

    escaped_prov = [(_esc(k), _esc(v)) for k, v in (prov_items(task, t) or ())]

    return {
        "t": t,
        "title": _esc(report_title),
        "running_title": _css_safe(report_title),
        "running_project": _css_safe(project_name),
        "project_label": _esc(project_name),
        "audit_domain": norm_domain,
        "branch_label": _esc(branch_label),
        "commit_label": _esc(commit_label),
        "engine_label": _esc(engine_label),
        "generated_at": _esc(generated_at),
        "report_id": _css_safe(f"AGENT-{redact_fn(str(task.get('id') or ''))[:8]}"),
        "provenance_items": escaped_prov,
        "cover_kpis": cover_kpis,
        "emblem_svg": markup_cls(emblem_svg_fn(44)),
        "score_gauge_svg": markup_cls(
            gauge_svg_fn(score, size=116, label=t("评分", "SCORE"), theme_vars=False)
        ),
        "matrix_svg": markup_cls(sev_dom_svg_fn(domain_matrix, locale=locale, theme_vars=False)),
        "domain_counts": domain_counts,
        "domain_breakdown": domain_breakdown,
        "show_qp_summary": show_qp_summary,
        "quality_summary": quality_summary,
        "performance_summary": performance_summary,
        "qp_hotspot_findings": qp_hotspot_findings,
        "dist_chart_title": _esc(dist_chart_title),
        "dist_chart_svg": dist_chart_svg,
        "cwe_top25_line": _esc(cwe_top25_line) if cwe_top25_line else "",
        "sca_summary": sca_summary,
        "roadmap": roadmap_raw,
        "issues": processed_issues,
        "suppressed_items": suppressed_items,
    }


__all__ = ["build_agent_publication_context"]
