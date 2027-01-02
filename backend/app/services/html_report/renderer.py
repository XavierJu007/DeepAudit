"""Top-level assembler for the offline interactive single-file HTML report (v2/v3)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from app.services.audit_engine.audit_domain import normalize_audit_domain

from . import _hr_attr
from .diff_and_charts import (
    _render_call_chain_dag,
    render_horizontal_bars_svg,
    render_score_gauge_svg,
    render_severity_domain_svg,
    render_shadowlens_emblem_svg,
)
from .proof_cards import (
    _extract_optional_count,
    _extract_regression_summary,
    _normalize_finding_record,
    _render_finding_card,
)
from .styles_and_scripts import (
    _CANONICAL_TIER_FILTERS,
    _SEVERITY_RANK,
    HTML_REPORT_CSP,
    OWASP_2021_CATEGORIES,
    REPORT_CSS,
    REPORT_JS,
    _build_dual_proof_index,
    _build_patch_verification_index,
    _esc,
    _i18n,
    build_compliance_matrix,
    build_domain_severity_matrix,
    build_remediation_roadmap,
    domain_label,
    extract_hotspots_data,
    extract_issue_domain,
    extract_reachable_sca_summary,
    extract_score_value,
    extract_suppression_info,
    norm_severity,
    normalize_cwe_id,
    resolve_generated_timestamp,
    safe_json_for_script,
    safe_redact,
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
    labels = _hr_attr('_i18n', _i18n)(locale, norm_domain)
    stats = repo_stats if isinstance(repo_stats, Mapping) else task.get("repo_stats")
    if not isinstance(stats, Mapping):
        stats = {}
    dp_by_id = _hr_attr('_build_dual_proof_index', _build_dual_proof_index)(stats)
    pv_by_id = _hr_attr('_build_patch_verification_index', _build_patch_verification_index)(stats)
    matrix = _hr_attr('build_compliance_matrix', build_compliance_matrix)(findings, repo_stats=stats)

    normalized = [
        _hr_attr('_normalize_finding_record', _normalize_finding_record)(f, idx, dp_by_id, pv_by_id=pv_by_id, locale=locale)
        for idx, f in enumerate(findings)
    ]
    normalized.sort(key=lambda item: (_hr_attr('_SEVERITY_RANK', _SEVERITY_RANK).get(item["severity"], 9), item["index"]))
    for new_idx, item in enumerate(normalized):
        item["index"] = new_idx

    suppressed_list = [
        {
            "title": _hr_attr('safe_redact', safe_redact)(s.get("title") or s.get("vulnerability_type") or f"Suppressed #{i + 1}"),
            "severity": _hr_attr('norm_severity', norm_severity)(s.get("severity")),
            "issue_domain": _hr_attr('extract_issue_domain', extract_issue_domain)(s),
            "location": _hr_attr('safe_redact', safe_redact)(
                f"{s.get('file_path') or ''}:{s['line_start']}"
                if s.get("line_start") is not None
                else str(s.get("file_path") or "")
            ),
            **_hr_attr('extract_suppression_info', extract_suppression_info)(s),
        }
        for i, s in enumerate(suppressed_findings or ())
    ]

    domain_matrix = _hr_attr('build_domain_severity_matrix', build_domain_severity_matrix)(normalized)
    roadmap = _hr_attr('build_remediation_roadmap', build_remediation_roadmap)(normalized)
    sca = _hr_attr('extract_reachable_sca_summary', extract_reachable_sca_summary)(stats)
    hotspot_kind, hotspot_bars, hotspot_metrics = _hr_attr('extract_hotspots_data', extract_hotspots_data)(stats, normalized, norm_domain)

    task_id = _hr_attr('safe_redact', safe_redact)(task.get("id") or "")
    project_name = _hr_attr('safe_redact', safe_redact)(task.get("project_name") or task.get("project") or "ShadowLens Project")
    engine_ver = _hr_attr('safe_redact', safe_redact)(task.get("engine_version") or "scan")
    engine_mode = _hr_attr('safe_redact', safe_redact)(task.get("engine_mode") or "standard")
    audit_profile = _hr_attr('safe_redact', safe_redact)(task.get("audit_profile") or "")
    engine_label = f"{engine_ver} / {engine_mode}" + (f" ({audit_profile})" if audit_profile else "")
    status = _hr_attr('safe_redact', safe_redact)(task.get("status") or "completed")
    branch_ref = _hr_attr('safe_redact', safe_redact)(task.get("branch_name") or task.get("commit_sha") or "-")
    score_val = _hr_attr('extract_score_value', extract_score_value)(task)
    analyzed = task.get("analyzed_files")
    if analyzed is None:
        analyzed = task.get("scanned_files")
    total_files = task.get("total_files")
    files_str = f"{analyzed}/{total_files}" if analyzed is not None and total_files else str(analyzed or 0)
    generated_at = _hr_attr('resolve_generated_timestamp', resolve_generated_timestamp)(task)

    recon_summary = stats.get("recon_summary") if isinstance(stats.get("recon_summary"), Mapping) else None
    iac_count = _hr_attr('_extract_optional_count', _extract_optional_count)(stats, ("iac_findings_count", "iac_findings"))
    if iac_count is None:
        iac_count = _hr_attr('_extract_optional_count', _extract_optional_count)(recon_summary, ("iac_findings_count", "iac_findings"))
    if iac_count is None:
        iac_count = _hr_attr('_extract_optional_count', _extract_optional_count)(task, ("iac_findings_count", "iac_findings"))

    secret_count = _hr_attr('_extract_optional_count', _extract_optional_count)(stats, ("secret_findings_count", "secret_findings"))
    if secret_count is None:
        secret_count = _hr_attr('_extract_optional_count', _extract_optional_count)(recon_summary, ("secret_findings_count", "secret_findings"))
    if secret_count is None:
        secret_count = _hr_attr('_extract_optional_count', _extract_optional_count)(task, ("secret_findings_count", "secret_findings"))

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
        f'<div class="kpi-item" id="{_hr_attr('_esc', _esc)(cid)}">'
        f'<div class="kpi-label">{_hr_attr('_esc', _esc)(lbl)}</div>'
        f'<div class="kpi-value tone-{_hr_attr('_esc', _esc)(tone)} mono">{_hr_attr('_esc', _esc)(val)}</div></div>'
        for cid, lbl, val, tone in kpi_items
    )

    regression_summary = _hr_attr('_extract_regression_summary', _extract_regression_summary)(task, stats)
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

    score_svg = _hr_attr('render_score_gauge_svg', render_score_gauge_svg)(score_val, size=132, label=labels["meta_score"].upper())
    matrix_svg = _hr_attr('render_severity_domain_svg', render_severity_domain_svg)(domain_matrix, locale=locale)

    # Right panel in Risk Posture: OWASP Top 10 (security/all) OR Quality/Performance Hotspots
    if norm_domain in {"security", "all"}:
        max_owasp = max(matrix["owasp_counts"].values(), default=0) or 1
        owasp_rows = [
            f'<div class="owasp-row{" owasp-hit" if cat_count else ""}">'
            f'<span class="owasp-id mono">{_hr_attr('_esc', _esc)(cat_id)}</span>'
            f'<span class="owasp-name">{_hr_attr('_esc', _esc)(_hr_attr('OWASP_2021_CATEGORIES', OWASP_2021_CATEGORIES).get(cat_id, "Uncategorized"))}</span>'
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
            f'<h3 class="sub-heading">{_hr_attr('_esc', _esc)(labels["owasp_heading"])}</h3>'
            f'{"".join(owasp_rows)}'
            f'<p class="subtle-summary"><strong>{_hr_attr('_esc', _esc)(labels["cwe_top25_heading"])}:</strong> '
            f'<span class="mono">{_hr_attr('_esc', _esc)(top25_line)}</span></p>'
        )
    else:
        hs_heading = (
            labels["hotspot_perf_heading"]
            if hotspot_kind == "performance"
            else labels["hotspot_quality_heading"]
        )
        hs_svg = _hr_attr('render_horizontal_bars_svg', render_horizontal_bars_svg)(
            hotspot_bars,
            max_value=100.0,
            bar_color="#c2410c" if hotspot_kind == "performance" else "#1d4ed8",
            aria_label=hs_heading,
        )
        summary_bits = [
            f"{_hr_attr('safe_redact', safe_redact)(k)}={_hr_attr('safe_redact', safe_redact)(v)}"
            for k, v in hotspot_metrics.items()
            if isinstance(v, (int, float, str))
        ][:5]
        summary_html = (
            f'<p class="subtle-summary mono">{_hr_attr('_esc', _esc)(" · ".join(summary_bits))}</p>'
            if summary_bits
            else ""
        )
        hs_body = hs_svg or f'<p class="muted-note">{_hr_attr('_esc', _esc)(labels["no_hotspots"])}</p>'
        right_panel = (
            f'<h3 class="sub-heading">{_hr_attr('_esc', _esc)(hs_heading)}</h3>'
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
            f'<td class="mono">{_hr_attr('_esc', _esc)(_hr_attr('safe_redact', safe_redact)(c.get("cve_id") or ""))}</td>'
            f'<td class="mono">{_hr_attr('_esc', _esc)(_hr_attr('safe_redact', safe_redact)(c.get("package") or ""))}@{_hr_attr('_esc', _esc)(_hr_attr('safe_redact', safe_redact)(c.get("installed_version") or ""))}</td>'
            f'<td class="sev-text sev-{_hr_attr('_esc', _esc)(_hr_attr('norm_severity', norm_severity)(c.get("severity")))}">{_hr_attr('_esc', _esc)(_hr_attr('norm_severity', norm_severity)(c.get("severity")).upper())}</td>'
            f'<td class="mono">{_hr_attr('_esc', _esc)(_hr_attr('safe_redact', safe_redact)(c.get("reachability") or ""))}</td>'
            f'<td class="mono">{_hr_attr('_esc', _esc)(_hr_attr('safe_redact', safe_redact)(c.get("fixed_version") or "—"))}</td>'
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
            f'<h2 class="section-title">{_hr_attr('_esc', _esc)(labels["sec_sca"])}</h2>'
            f'<div class="sca-strip">'
            f'<div><span class="kpi-label">{_hr_attr('_esc', _esc)(labels["sca_reduction"])}</span><span class="sca-hero mono">{sca["noise_reduction_pct"]:.1f}%</span></div>'
            f'<div><span class="kpi-label">{_hr_attr('_esc', _esc)(labels["sca_reachable"])}</span><span class="kpi-value tone-crit mono">{sca["reachable_confirmed"]}</span></div>'
            f'<div><span class="kpi-label">{_hr_attr('_esc', _esc)(labels["sca_imported"])}</span><span class="kpi-value tone-med mono">{sca["imported_only"]}</span></div>'
            f'<div><span class="kpi-label">{_hr_attr('_esc', _esc)(labels["sca_unreachable"])}</span><span class="kpi-value tone-muted mono">{sca["unreachable_dependency"]}</span></div>'
            f'<div><span class="kpi-label">{_hr_attr('_esc', _esc)(labels["sca_total"])}</span><span class="kpi-value mono">{sca["total_vulnerabilities"]}</span></div>'
            f'<div><span class="kpi-label">{_hr_attr('_esc', _esc)(labels["sca_deps"])}</span><span class="kpi-value mono">{sca["total_dependencies"]}</span></div>'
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
                f'<span class="sev-text sev-{_hr_attr('_esc', _esc)(it["severity"])}">{_hr_attr('_esc', _esc)(it["severity"][0].upper())}</span> '
                f'<span class="roadmap-item-title">{_hr_attr('_esc', _esc)(it["title"])}</span>'
                f'<span class="roadmap-loc mono">{_hr_attr('_esc', _esc)(it["location"])}</span></a></li>'
                for it in items[:12]
            )
            more = f'<li class="muted-note">+{len(items) - 12} more</li>' if len(items) > 12 else ""
            body = f'<ul class="roadmap-list">{rows}{more}</ul>'
        else:
            body = f'<p class="muted-note">{_hr_attr('_esc', _esc)(labels["roadmap_empty"])}</p>'
        return (
            f'<div class="roadmap-col {cls}">'
            f'<div class="roadmap-head"><h3>{_hr_attr('_esc', _esc)(heading)}</h3>'
            f'<span class="roadmap-count mono">{len(items)}</span></div>'
            f'<p class="roadmap-sub">{_hr_attr('_esc', _esc)(sub)}</p>{body}</div>'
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
        f'<th>{_hr_attr('_esc', _esc)(labels["rm_col_p0"])}</th>'
        f'<th>{_hr_attr('_esc', _esc)(labels["rm_col_p1"])}</th>'
        f'<th>{_hr_attr('_esc', _esc)(labels["rm_col_p2"])}</th>'
        f'<th>{_hr_attr('_esc', _esc)(labels["rm_col_live_rate"])}</th>'
        f'<th>{_hr_attr('_esc', _esc)(labels["rm_col_patch_rate"])}</th>'
        f'<th>{_hr_attr('_esc', _esc)(labels["rm_col_browser"])}</th>'
        f'<th>{_hr_attr('_esc', _esc)(labels["rm_col_nornelle"])}</th>'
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
        f'<h2 class="section-title">{_hr_attr('_esc', _esc)(labels["sec_roadmap"])}</h2>'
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
            f'<h2 class="section-title">{_hr_attr('_esc', _esc)(labels["sec_coverage"])}</h2>'
            f'<div class="kpi-row">'
            f'<div class="kpi-item"><div class="kpi-label">{_hr_attr('_esc', _esc)(labels["cov_registered"])}</div><div class="kpi-value mono">{_hr_attr('_esc', _esc)(ledger.get("total_registered", 0))}</div></div>'
            f'<div class="kpi-item"><div class="kpi-label">{_hr_attr('_esc', _esc)(labels["cov_analyzed"])}</div><div class="kpi-value mono">{_hr_attr('_esc', _esc)(ledger.get("first_party_analyzed", 0))}</div></div>'
            f'<div class="kpi-item"><div class="kpi-label">{_hr_attr('_esc', _esc)(labels["cov_pending"])}</div><div class="kpi-value mono">{_hr_attr('_esc', _esc)(ledger.get("first_party_pending", 0))}</div></div>'
            f'<div class="kpi-item"><div class="kpi-label">{_hr_attr('_esc', _esc)(labels["cov_deferred"])}</div><div class="kpi-value mono">{_hr_attr('_esc', _esc)(ledger.get("deferred_by_budget", 0))}</div></div>'
            f'<div class="kpi-item"><div class="kpi-label">{_hr_attr('_esc', _esc)(labels["cov_skipped"])}</div><div class="kpi-value mono">{skipped_total} <span class="muted-note">({_hr_attr('_esc', _esc)(skipped_detail)})</span></div></div>'
            f"</div></section>"
        )

    call_chains = stats.get("call_chains")
    attack_paths_section = ""
    if isinstance(call_chains, Sequence) and not isinstance(call_chains, (str, bytes)):
        chain_cards: list[str] = []
        for idx, chain in enumerate(call_chains[:30]):
            if not isinstance(chain, Mapping):
                continue
            svg = _hr_attr('_render_call_chain_dag', _render_call_chain_dag)(chain, idx)
            if not svg:
                continue
            chain_cwe = _hr_attr('normalize_cwe_id', normalize_cwe_id)(chain.get("cwe_id"))
            chain_sev = _hr_attr('norm_severity', norm_severity)(chain.get("severity"))
            ep = _hr_attr('safe_redact', safe_redact)(chain.get("entrypoint_label") or chain.get("entrypoint_file") or "")
            sink = _hr_attr('safe_redact', safe_redact)(chain.get("sink_label") or chain.get("sink_file") or "")
            hops_n = chain.get("hop_count") or len(chain.get("hops") or [])
            cwe_txt = f" · {chain_cwe}" if chain_cwe else ""
            chain_pills: list[str] = []
            chain_ap = _hr_attr('safe_redact', safe_redact)(chain.get("access_path") or "").strip()
            if chain_ap:
                chain_pills.append(
                    f'<span class="meta-tok pill-badge pill-access mono">path: {_hr_attr('_esc', _esc)(chain_ap)}</span>'
                )
            seen_dk: set[str] = set()
            for dh in (chain.get("dispatch_hops") or ()):
                if isinstance(dh, Mapping):
                    dk = _hr_attr('safe_redact', safe_redact)(dh.get("edge_kind") or dh.get("dispatch_kind") or "").strip()
                    if dk and dk not in seen_dk:
                        seen_dk.add(dk)
                        chain_pills.append(
                            f'<span class="meta-tok pill-badge pill-dispatch mono">{_hr_attr('_esc', _esc)(dk)}</span>'
                        )
            for hp in (chain.get("hops") or ()):
                if isinstance(hp, Mapping):
                    dk = _hr_attr('safe_redact', safe_redact)(hp.get("dispatch_kind") or hp.get("edge_kind") or "").strip()
                    if dk in {"virtual_dispatch", "di_injection", "closure"} and dk not in seen_dk:
                        seen_dk.add(dk)
                        chain_pills.append(
                            f'<span class="meta-tok pill-badge pill-dispatch mono">{_hr_attr('_esc', _esc)(dk)}</span>'
                        )
            chain_pills_html = "".join(chain_pills)
            chain_cards.append(
                f'<div class="chain-item">'
                f'<div class="chain-head">'
                f'<span class="sev-text sev-{_hr_attr('_esc', _esc)(chain_sev)}">{_hr_attr('_esc', _esc)(chain_sev.upper())}</span>'
                f'<span class="mono chain-route">{_hr_attr('_esc', _esc)(ep)} → {_hr_attr('_esc', _esc)(sink)}</span>'
                f'<span class="meta-tok mono">{_hr_attr('_esc', _esc)(hops_n)} hops{_hr_attr('_esc', _esc)(cwe_txt)}</span>'
                f'{chain_pills_html}</div>'
                f'<div class="dag-scroll">{svg}</div></div>'
            )
        if chain_cards:
            attack_paths_section = (
                f'<section class="section" id="attack-paths">'
                f'<h2 class="section-title">{_hr_attr('_esc', _esc)(labels["sec_attack_paths"])}</h2>'
                f"{''.join(chain_cards)}</section>"
            )

    findings_html = (
        "".join(_hr_attr('_render_finding_card', _render_finding_card)(item, labels, locale) for item in normalized)
        if normalized
        else f'<div class="empty-state">{_hr_attr('_esc', _esc)(labels["no_findings"])}</div>'
    )

    suppressed_section = ""
    if suppressed_list:
        s_rows = "".join(
            f"<tr>"
            f'<td>{_hr_attr('_esc', _esc)(s["title"])}</td>'
            f'<td>{_hr_attr('_esc', _esc)(_hr_attr('domain_label', domain_label)(s["issue_domain"], locale))}</td>'
            f'<td class="sev-text sev-{_hr_attr('_esc', _esc)(s["severity"])}">{_hr_attr('_esc', _esc)(s["severity"].upper())}</td>'
            f'<td class="mono">{_hr_attr('_esc', _esc)(s["location"] or "—")}</td>'
            f'<td class="mono">{_hr_attr('_esc', _esc)(s["status"])}</td>'
            f'<td>{_hr_attr('_esc', _esc)(s["reason"] or "—")}</td>'
            f'<td class="mono">{_hr_attr('_esc', _esc)(s["expires_at"] or labels["no_expiry"])}</td>'
            f"</tr>"
            for s in suppressed_list
        )
        suppressed_section = (
            f'<section class="section" id="suppressed-appendix">'
            f'<details class="appendix-details">'
            f'<summary class="section-title appendix-summary">'
            f'{_hr_attr('_esc', _esc)(labels["sec_suppressed"])} <span class="mono">({len(suppressed_list)})</span>'
            f"</summary>"
            f'<p class="muted-note">{_hr_attr('_esc', _esc)(labels["suppressed_note"])}</p>'
            f'<table class="clean-table"><thead><tr>'
            f'<th>{_hr_attr('_esc', _esc)(labels["col_title"])}</th><th>{_hr_attr('_esc', _esc)(labels["col_domain"])}</th>'
            f'<th>{_hr_attr('_esc', _esc)(labels["col_severity"])}</th><th>{_hr_attr('_esc', _esc)(labels["col_location"])}</th>'
            f'<th>{_hr_attr('_esc', _esc)(labels["col_status"])}</th><th>{_hr_attr('_esc', _esc)(labels["col_reason"])}</th>'
            f'<th>{_hr_attr('_esc', _esc)(labels["col_expires"])}</th></tr></thead>'
            f"<tbody>{s_rows}</tbody></table></details></section>"
        )

    suppressed_nav = (
        f'<a href="#suppressed-appendix">{_hr_attr('_esc', _esc)(labels["nav_suppressed"])} ({len(suppressed_list)})</a>'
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
        "canonical_tiers": list(_hr_attr('_CANONICAL_TIER_FILTERS', _CANONICAL_TIER_FILTERS)),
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
    safe_json = _hr_attr('safe_json_for_script', safe_json_for_script)(embedded_payload)

    return f"""<!DOCTYPE html>
<html lang="{_hr_attr('_esc', _esc)(labels["lang"])}" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_hr_attr('HTML_REPORT_CSP', HTML_REPORT_CSP)}">
<title>{_hr_attr('_esc', _esc)(labels["title"])} · {_hr_attr('_esc', _esc)(project_name)}</title>
<style>
{_hr_attr('REPORT_CSS', REPORT_CSS)}
</style>
</head>
<body>
<main class="shell">
  <nav class="topbar">
    <div class="brand">{_hr_attr('render_shadowlens_emblem_svg', render_shadowlens_emblem_svg)(26)}<span>SHADOWLENS</span></div>
    <div class="topbar-actions">
      <button type="button" class="ghost-btn" id="btn-theme">{_hr_attr('_esc', _esc)(labels["theme_dark"])}</button>
      <button type="button" class="ghost-btn" id="btn-expand">{_hr_attr('_esc', _esc)(labels["expand_all"])}</button>
      <button type="button" class="ghost-btn" id="btn-collapse">{_hr_attr('_esc', _esc)(labels["collapse_all"])}</button>
      <button type="button" class="ghost-btn" id="btn-print">{_hr_attr('_esc', _esc)(labels["btn_print"])}</button>
    </div>
  </nav>

  <header class="hero" id="overview">
    <div>
      <div class="eyebrow">SHADOWLENS · {_hr_attr('_esc', _esc)(norm_domain.upper())}</div>
      <h1>{_hr_attr('_esc', _esc)(labels["title"])}</h1>
      <p class="subtitle">{_hr_attr('_esc', _esc)(labels["subtitle"])}</p>
      <div class="hero-meta">
        <span><strong>{_hr_attr('_esc', _esc)(labels["meta_project"])}:</strong>{_hr_attr('_esc', _esc)(project_name)}</span>
        <span><strong>{_hr_attr('_esc', _esc)(labels["meta_task"])}:</strong><span class="mono">{_hr_attr('_esc', _esc)(task_id)}</span></span>
        <span><strong>{_hr_attr('_esc', _esc)(labels["meta_engine"])}:</strong><span class="mono">{_hr_attr('_esc', _esc)(engine_label)}</span></span>
        <span><strong>{_hr_attr('_esc', _esc)(labels["meta_domain"])}:</strong><span class="mono">{_hr_attr('_esc', _esc)(norm_domain)}</span></span>
        <span><strong>{_hr_attr('_esc', _esc)(labels["meta_status"])}:</strong><span class="mono">{_hr_attr('_esc', _esc)(status)}</span></span>
        <span><strong>{_hr_attr('_esc', _esc)(labels["meta_branch"])}:</strong><span class="mono">{_hr_attr('_esc', _esc)(branch_ref)}</span></span>
        <span><strong>{_hr_attr('_esc', _esc)(labels["meta_files"])}:</strong><span class="mono">{_hr_attr('_esc', _esc)(files_str)}</span></span>
        <span><strong>{_hr_attr('_esc', _esc)(labels["meta_generated"])}:</strong><span class="mono">{_hr_attr('_esc', _esc)(generated_at)}</span></span>
      </div>
    </div>
    {score_svg}
  </header>

  <section class="kpi-row">{kpis_html}</section>
  {regression_banner}

  <nav class="toc-sticky" aria-label="Report navigation">
    <a href="#overview">{_hr_attr('_esc', _esc)(labels["nav_overview"])}</a>
    <a href="#posture">{_hr_attr('_esc', _esc)(labels["nav_analysis"])}</a>
    <a href="#roadmap">{_hr_attr('_esc', _esc)(labels["nav_roadmap"])}</a>
    <a href="#findings">{_hr_attr('_esc', _esc)(labels["nav_findings"])} ({len(normalized)})</a>
    {suppressed_nav}
  </nav>

  <section class="section" id="posture">
    <h2 class="section-title">{_hr_attr('_esc', _esc)(labels["sec_posture"])}</h2>
    <div class="posture-grid">
      <div>
        <h3 class="sub-heading">{_hr_attr('_esc', _esc)(labels["matrix_heading"])}</h3>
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
    <h2 class="section-title">{_hr_attr('_esc', _esc)(labels["sec_findings"])}</h2>
    <div class="toolbar" id="filter-toolbar">
      <input type="search" id="filter-search" placeholder="{_hr_attr('_esc', _esc)(labels["filter_search"])}" aria-label="{_hr_attr('_esc', _esc)(labels["filter_search"])}">
      <select id="filter-domain" aria-label="{_hr_attr('_esc', _esc)(labels["filter_domain"])}">
        <option value="all">{_hr_attr('_esc', _esc)(labels["filter_domain"])}</option>
        <option value="security">{_hr_attr('_esc', _esc)(_hr_attr('domain_label', domain_label)("security", locale))}</option>
        <option value="quality">{_hr_attr('_esc', _esc)(_hr_attr('domain_label', domain_label)("quality", locale))}</option>
        <option value="performance">{_hr_attr('_esc', _esc)(_hr_attr('domain_label', domain_label)("performance", locale))}</option>
      </select>
      <select id="filter-severity" aria-label="{_hr_attr('_esc', _esc)(labels["filter_severity"])}">
        <option value="all">{_hr_attr('_esc', _esc)(labels["filter_severity"])}</option>
        <option value="critical">CRITICAL</option>
        <option value="high">HIGH</option>
        <option value="medium">MEDIUM</option>
        <option value="low">LOW</option>
        <option value="info">INFO</option>
      </select>
      <select id="filter-tier" aria-label="{_hr_attr('_esc', _esc)(labels["filter_tier"])}">
        <option value="all">{_hr_attr('_esc', _esc)(labels["filter_tier"])}</option>
        <option value="tier_a_live_verified">tier_a_live_verified</option>
        <option value="nornelle_verified">nornelle_verified</option>
        <option value="browser_live_proof">browser_live_proof</option>
        <option value="patch_verified">patch_verified</option>
        <option value="unverified">unverified</option>
      </select>
      <select id="filter-owasp" aria-label="{_hr_attr('_esc', _esc)(labels["filter_owasp"])}"></select>
      <select id="filter-cwe" aria-label="{_hr_attr('_esc', _esc)(labels["filter_cwe"])}"></select>
      <button type="button" id="btn-reset">{_hr_attr('_esc', _esc)(labels["filter_reset"])}</button>
      <span class="match-counter mono" id="match-counter"></span>
    </div>
    <div id="findings-container">{findings_html}</div>
    <div id="no-match-box" class="empty-state" hidden></div>
  </section>

  {suppressed_section}
</main>
<script id="shadowlens-data" type="application/json">{safe_json}</script>
<script>
{_hr_attr('REPORT_JS', REPORT_JS)}
</script>
</body>
</html>
"""
