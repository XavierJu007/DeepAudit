"""Offline 16:9 executive slide deck generator (HTML + print-to-PDF)."""

from __future__ import annotations

import html
from collections.abc import Mapping, Sequence
from typing import Any

from app.services.audit_engine.audit_domain import normalize_audit_domain
from app.services.html_report_generator import (
    HTML_REPORT_CSP,
    build_domain_severity_matrix,
    build_remediation_roadmap,
    domain_display_title,
    domain_label,
    extract_hotspots_data,
    extract_issue_domain,
    extract_reachable_sca_summary,
    extract_score_value,
    is_english_locale,
    norm_severity,
    render_horizontal_bars_svg,
    render_score_gauge_svg,
    render_severity_domain_svg,
    render_shadowlens_emblem_svg,
    resolve_finding_priority,
    resolve_generated_timestamp,
    safe_json_for_script,
    safe_redact,
)

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _format_loc(item: Mapping[str, Any]) -> str:
    fp = safe_redact(item.get("file_path") or "")
    ls = item.get("line_start") if item.get("line_start") is not None else item.get("line_number")
    le = item.get("line_end")
    if not fp:
        return "—"
    if ls is None:
        return fp
    ls_text = safe_redact(ls)
    if not ls_text:
        return fp
    if le is not None and le != ls:
        le_text = safe_redact(le)
        if le_text and le_text != ls_text:
            return f"{fp}:{ls_text}-{le_text}"
    return f"{fp}:{ls_text}"


def _slide_labels(locale: str, audit_domain: str) -> dict[str, str]:
    title = domain_display_title(audit_domain, locale, format_kind="slides")
    if is_english_locale(locale):
        return {
            "lang": "en",
            "title": title,
            "kicker": "SHADOWLENS EXECUTIVE BRIEF",
            "score": "SCORE",
            "branch": "Branch",
            "commit": "Commit",
            "date": "Date",
            "s2_title": "Executive Risk & Multi-Domain Posture",
            "s2_sub": "Active finding distribution across severity and audit domains.",
            "active": "Active Findings",
            "crit_high": "Critical / High",
            "p0_count": "P0 Immediate",
            "suppressed": "Suppressed",
            "suppressed_note": "suppressed findings excluded from active counts.",
            "s3_title": "Priority Findings & Verification Status",
            "s3_sub": "Top critical and high-priority items ordered by risk.",
            "no_priority": "No active findings recorded.",
            "s4_sca_title": "Supply Chain Reachability (SCA)",
            "s4_sca_sub": "Separating reachable vulnerabilities from unreachable noise.",
            "sca_reduction": "Noise Reduction",
            "sca_reachable": "Reachable",
            "sca_imported": "Imported Only",
            "sca_unreachable": "Unreachable",
            "s4_qual_title": "Architecture & Quality Hotspots",
            "s4_perf_title": "Runtime Performance Hotspots",
            "s4_hs_sub": "Highest-concentration files ranked by deterministic score (0–100).",
            "no_hotspots": "No hotspot scores recorded for this audit.",
            "s5_title": "Phased Remediation Roadmap",
            "s5_sub": "Execution order grouped by containment urgency.",
            "p0": "P0 · Immediate Containment",
            "p1": "P1 · Core Hardening",
            "p2": "P2 · Technical Debt",
            "none": "None",
            "prev": "Prev",
            "next": "Next",
            "grid": "Grid (G)",
            "theme_dark": "Dark",
            "theme_light": "Light",
            "print": "PDF",
        }
    return {
        "lang": "zh-CN",
        "title": title,
        "kicker": "SHADOWLENS 高层审计简报",
        "score": "评分",
        "branch": "分支",
        "commit": "提交",
        "date": "日期",
        "s2_title": "整体风险态势与多维分布",
        "s2_sub": "有效发现按严重度与审计维度的矩阵分布。",
        "active": "有效发现",
        "crit_high": "严重 / 高危",
        "p0_count": "P0 立即止血",
        "suppressed": "已忽略",
        "suppressed_note": "条已忽略项不计入有效统计。",
        "s3_title": "重点风险发现与验证状态",
        "s3_sub": "按风险排序的前 5 项严重 / 高危发现。",
        "no_priority": "本次审计暂无有效发现。",
        "s4_sca_title": "供应链可达性分析 (SCA)",
        "s4_sca_sub": "剥离不可达噪音，聚焦真实可触发依赖漏洞。",
        "sca_reduction": "噪音削减率",
        "sca_reachable": "确认可达",
        "sca_imported": "仅导入",
        "sca_unreachable": "不可达",
        "s4_qual_title": "架构与代码质量热点",
        "s4_perf_title": "运行时性能瓶颈热点",
        "s4_hs_sub": "按确定性热点评分（0–100）排序的高密度文件。",
        "no_hotspots": "本次审计暂无热点评分数据。",
        "s5_title": "分阶段修复路线图",
        "s5_sub": "按止血紧迫度划分的落地优先级。",
        "p0": "P0 · 立即止血",
        "p1": "P1 · 核心加固",
        "p2": "P2 · 技术债务",
        "none": "暂无",
        "prev": "上一页",
        "next": "下一页",
        "grid": "总览 (G)",
        "theme_dark": "暗色",
        "theme_light": "浅色",
        "print": "PDF",
    }


def _build_sca_slide_html(sca: dict[str, Any], labels: dict[str, str], slide_num: int) -> str:
    total_v = max(
        1, sca["reachable_confirmed"] + sca["imported_only"] + sca["unreachable_dependency"]
    )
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
        for c in sca["cves"][:5]
    )
    table = (
        f'<table class="slide-table"><thead><tr>'
        f"<th>CVE</th><th>Package</th><th>Severity</th><th>Reachability</th><th>Fixed</th>"
        f"</tr></thead><tbody>{cve_rows}</tbody></table>"
        if cve_rows
        else ""
    )
    return (
        f'<section class="slide" data-slide="{slide_num}">'
        f'<header class="slide-head">'
        f'<div class="eyebrow">{_esc(labels["kicker"])}</div>'
        f"<h2>{_esc(labels['s4_sca_title'])}</h2>"
        f'<p class="slide-sub">{_esc(labels["s4_sca_sub"])}</p>'
        f"</header>"
        f'<div class="sca-hero-row">'
        f'<div><span class="metric-big tone-verified mono">{sca["noise_reduction_pct"]:.1f}%</span>'
        f'<span class="metric-lbl">{_esc(labels["sca_reduction"])}</span></div>'
        f'<div><span class="metric-num tone-crit mono">{sca["reachable_confirmed"]}</span>'
        f'<span class="metric-lbl">{_esc(labels["sca_reachable"])}</span></div>'
        f'<div><span class="metric-num tone-med mono">{sca["imported_only"]}</span>'
        f'<span class="metric-lbl">{_esc(labels["sca_imported"])}</span></div>'
        f'<div><span class="metric-num tone-muted mono">{sca["unreachable_dependency"]}</span>'
        f'<span class="metric-lbl">{_esc(labels["sca_unreachable"])}</span></div>'
        f"</div>"
        f'<div class="stacked-bar">'
        f'<span class="seg-reach" style="width:{r_pct:.1f}%"></span>'
        f'<span class="seg-imp" style="width:{i_pct:.1f}%"></span>'
        f'<span class="seg-unreach" style="width:{u_pct:.1f}%"></span>'
        f"</div>"
        f"{table}"
        f"</section>"
    )


def _build_hotspot_slide_html(
    hotspot_kind: str,
    hotspot_bars: list[tuple[str, float]],
    hotspot_metrics: dict[str, Any],
    labels: dict[str, str],
    slide_num: int,
) -> str:
    heading = labels["s4_perf_title"] if hotspot_kind == "performance" else labels["s4_qual_title"]
    svg = render_horizontal_bars_svg(
        hotspot_bars[:7],
        max_value=100.0,
        width=680,
        bar_color="#c2410c" if hotspot_kind == "performance" else "#1d4ed8",
        aria_label=heading,
    )
    metric_line = " · ".join(
        f"{safe_redact(k)}: {safe_redact(v)}"
        for k, v in hotspot_metrics.items()
        if isinstance(v, (int, float, str))
    )[:140]
    body = svg or f'<p class="muted-note">{_esc(labels["no_hotspots"])}</p>'
    foot = f'<p class="metric-strip mono">{_esc(metric_line)}</p>' if metric_line else ""
    return (
        f'<section class="slide" data-slide="{slide_num}">'
        f'<header class="slide-head">'
        f'<div class="eyebrow">{_esc(labels["kicker"])}</div>'
        f"<h2>{_esc(heading)}</h2>"
        f'<p class="slide-sub">{_esc(labels["s4_hs_sub"])}</p>'
        f"</header>"
        f'<div class="chart-stage">{body}</div>'
        f"{foot}"
        f"</section>"
    )


def generate_executive_slides(
    task: Mapping[str, Any],
    active_findings: Sequence[Mapping[str, Any]],
    *,
    suppressed_findings: Sequence[Mapping[str, Any]] | None = None,
    repo_stats: Mapping[str, Any] | None = None,
    audit_domain: str = "security",
    locale: str = "zh",
) -> str:
    """Generate a self-contained offline 16:9 executive slide deck (HTML)."""
    norm_domain = normalize_audit_domain(audit_domain, "security")
    labels = _slide_labels(locale, norm_domain)
    stats = repo_stats if isinstance(repo_stats, Mapping) else task.get("repo_stats")
    if not isinstance(stats, Mapping):
        stats = {}

    suppressed_count = len(suppressed_findings or ())
    project_name = safe_redact(
        task.get("project_name") or task.get("project") or "ShadowLens Project"
    )
    branch = safe_redact(task.get("branch_name") or "—")
    commit_sha = safe_redact(str(task.get("commit_sha") or ""))[:12] or "—"
    generated_at = resolve_generated_timestamp(task)[:10]
    score_val = extract_score_value(task)

    enriched: list[dict[str, Any]] = []
    for idx, f in enumerate(active_findings):
        enriched.append(
            {
                "index": idx,
                "title": safe_redact(
                    f.get("title") or f.get("vulnerability_type") or f"Finding #{idx + 1}"
                ),
                "severity": norm_severity(f.get("severity")),
                "issue_domain": extract_issue_domain(f),
                "location": _format_loc(f),
                "verification_tier": safe_redact(f.get("verification_tier") or "unverified"),
                "priority": resolve_finding_priority(f),
            }
        )
    enriched.sort(key=lambda item: (_SEVERITY_RANK.get(item["severity"], 9), item["index"]))

    domain_matrix = build_domain_severity_matrix(active_findings)
    roadmap = build_remediation_roadmap(enriched)
    sca = extract_reachable_sca_summary(stats)
    hotspot_kind, hotspot_bars, hotspot_metrics = extract_hotspots_data(
        stats, active_findings, norm_domain
    )

    crit_high = sum(1 for item in enriched if item["severity"] in {"critical", "high"})

    # Slide 1: Cover
    slide_1 = (
        '<section class="slide slide-cover is-active" data-slide="0">'
        '<div class="cover-top">'
        f'<div class="brand">{render_shadowlens_emblem_svg(32)}<span>SHADOWLENS</span></div>'
        f'<span class="cover-domain mono">{_esc(norm_domain.upper())}</span>'
        "</div>"
        '<div class="cover-center">'
        f'<div><div class="eyebrow">{_esc(labels["kicker"])}</div>'
        f'<h1 class="cover-project">{_esc(project_name)}</h1>'
        f'<p class="cover-title">{_esc(labels["title"])}</p></div>'
        f"{render_score_gauge_svg(score_val, size=176, label=labels['score'])}"
        "</div>"
        '<div class="cover-meta mono">'
        f"<span><strong>{_esc(labels['branch'])}:</strong> {_esc(branch)}</span>"
        f"<span><strong>{_esc(labels['commit'])}:</strong> {_esc(commit_sha)}</span>"
        f"<span><strong>{_esc(labels['date'])}:</strong> {_esc(generated_at)}</span>"
        "</div>"
        "</section>"
    )

    # Slide 2: Executive Risk & Multi-Domain Posture
    sup_note = (
        f'<p class="subtle-note"><strong>{suppressed_count}</strong> {_esc(labels["suppressed_note"])}</p>'
        if suppressed_count
        else ""
    )
    slide_2 = (
        '<section class="slide" data-slide="1">'
        f'<header class="slide-head">'
        f'<div class="eyebrow">{_esc(labels["kicker"])}</div>'
        f"<h2>{_esc(labels['s2_title'])}</h2>"
        f'<p class="slide-sub">{_esc(labels["s2_sub"])}</p>'
        "</header>"
        '<div class="posture-split">'
        '<div class="kpi-col">'
        f'<div class="kpi-line"><span class="kpi-num mono">{len(enriched)}</span><span class="kpi-lbl">{_esc(labels["active"])}</span></div>'
        f'<div class="kpi-line"><span class="kpi-num tone-crit mono">{crit_high}</span><span class="kpi-lbl">{_esc(labels["crit_high"])}</span></div>'
        f'<div class="kpi-line"><span class="kpi-num tone-high mono">{len(roadmap["P0"])}</span><span class="kpi-lbl">{_esc(labels["p0_count"])}</span></div>'
        f'<div class="kpi-line"><span class="kpi-num tone-muted mono">{suppressed_count}</span><span class="kpi-lbl">{_esc(labels["suppressed"])}</span></div>'
        f"{sup_note}"
        "</div>"
        f'<div class="matrix-stage">{render_severity_domain_svg(domain_matrix, locale=locale)}</div>'
        "</div>"
        "</section>"
    )

    # Slide 3: Priority Findings (Top 5)
    top5 = enriched[:5]
    if top5:
        rows_html = "".join(
            f'<li class="priority-row">'
            f'<span class="priority-rank mono">0{i + 1}</span>'
            f'<div class="priority-main">'
            f'<div class="priority-title">{_esc(item["title"])}</div>'
            f'<div class="priority-meta mono">{_esc(item["location"])} · {_esc(domain_label(item["issue_domain"], locale))}</div>'
            f"</div>"
            f'<span class="sev-text sev-{_esc(item["severity"])}">{_esc(item["severity"].upper())}</span>'
            f'<span class="priority-tier mono">{_esc(item["verification_tier"])}</span>'
            f"</li>"
            for i, item in enumerate(top5)
        )
        p_body = f'<ol class="priority-list">{rows_html}</ol>'
    else:
        p_body = f'<p class="muted-note">{_esc(labels["no_priority"])}</p>'
    slide_3 = (
        '<section class="slide" data-slide="2">'
        f'<header class="slide-head">'
        f'<div class="eyebrow">{_esc(labels["kicker"])}</div>'
        f"<h2>{_esc(labels['s3_title'])}</h2>"
        f'<p class="slide-sub">{_esc(labels["s3_sub"])}</p>'
        "</header>"
        f"{p_body}"
        "</section>"
    )

    slides = [slide_1, slide_2, slide_3]

    # Slide 4 (and optional 5 when audit_domain == "all" and both SCA & hotspots exist)
    if norm_domain == "all" and sca is not None and hotspot_bars:
        slides.append(_build_sca_slide_html(sca, labels, len(slides)))
        slides.append(
            _build_hotspot_slide_html(
                hotspot_kind, hotspot_bars, hotspot_metrics, labels, len(slides)
            )
        )
    elif sca is not None and norm_domain in {"security", "all"}:
        slides.append(_build_sca_slide_html(sca, labels, len(slides)))
    else:
        slides.append(
            _build_hotspot_slide_html(
                hotspot_kind, hotspot_bars, hotspot_metrics, labels, len(slides)
            )
        )

    # Final Slide: Phased Remediation Roadmap
    def _rm_col(key: str, heading: str, cls: str) -> str:
        items = roadmap[key]
        if items:
            li = "".join(
                f'<li><span class="rm-t">{_esc(it["title"])}</span>'
                f'<span class="rm-loc mono">{_esc(it["location"])}</span></li>'
                for it in items[:4]
            )
            extra = f'<li class="muted-note">+{len(items) - 4} more</li>' if len(items) > 4 else ""
            body = f'<ul class="rm-list">{li}{extra}</ul>'
        else:
            body = f'<p class="muted-note">{_esc(labels["none"])}</p>'
        return (
            f'<div class="rm-col {cls}">'
            f'<div class="rm-head"><h3>{_esc(heading)}</h3>'
            f'<span class="rm-count mono">{len(items)}</span></div>{body}</div>'
        )

    roadmap_slide = (
        f'<section class="slide" data-slide="{len(slides)}">'
        f'<header class="slide-head">'
        f'<div class="eyebrow">{_esc(labels["kicker"])}</div>'
        f"<h2>{_esc(labels['s5_title'])}</h2>"
        f'<p class="slide-sub">{_esc(labels["s5_sub"])}</p>'
        "</header>"
        '<div class="rm-grid">'
        f"{_rm_col('P0', labels['p0'], 'rm-p0')}"
        f"{_rm_col('P1', labels['p1'], 'rm-p1')}"
        f"{_rm_col('P2', labels['p2'], 'rm-p2')}"
        "</div>"
        "</section>"
    )
    slides.append(roadmap_slide)
    total_slides = len(slides)

    deck_meta = {
        "total": total_slides,
        "theme_dark": labels["theme_dark"],
        "theme_light": labels["theme_light"],
    }
    safe_json = safe_json_for_script(deck_meta)

    return f"""<!DOCTYPE html>
<html lang="{_esc(labels["lang"])}" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{HTML_REPORT_CSP}">
<title>{_esc(labels["title"])} · {_esc(project_name)}</title>
<style>
:root {{
  --stage: #e8e4dc;
  --bg: #faf9f7;
  --surface-subtle: #f1eee8;
  --rule: #e2ddd4;
  --rule-strong: #c4bdb0;
  --ink: #181715;
  --ink-secondary: #4e4940;
  --muted: #767067;
  --accent: #c2410c;
  --crit: #b42318;
  --high: #c2410c;
  --med: #a16207;
  --low: #1d4ed8;
  --verified: #15803d;
}}
html[data-theme="dark"] {{
  --stage: #090908;
  --bg: #141210;
  --surface-subtle: #1f1c18;
  --rule: #2d2924;
  --rule-strong: #474036;
  --ink: #f3efe8;
  --ink-secondary: #cac1b4;
  --muted: #989083;
  --accent: #f97316;
  --crit: #f87171;
  --high: #fb923c;
  --med: #fbbf24;
  --low: #60a5fa;
  --verified: #4ade80;
}}
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0; padding: 0; height: 100%;
  background: var(--stage); color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif;
  -webkit-font-smoothing: antialiased;
}}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-variant-numeric: tabular-nums; }}
.deck-shell {{
  min-height: 100vh; display: flex; flex-direction: column;
  align-items: center; justify-content: center; padding: 24px 24px 68px;
}}
.deck-stage {{
  width: min(1160px, 96vw); aspect-ratio: 16 / 9; position: relative;
}}
.slide {{
  display: none; width: 100%; height: 100%;
  background: var(--bg); color: var(--ink);
  padding: 52px 64px 44px; border: 1px solid var(--rule);
  flex-direction: column; justify-content: space-between; overflow: hidden;
}}
.slide.is-active {{ display: flex; }}
.deck-shell.grid-mode .deck-stage {{
  aspect-ratio: auto; display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
  gap: 18px; width: min(1280px, 96vw);
}}
.deck-shell.grid-mode .slide {{
  display: flex; aspect-ratio: 16 / 9; padding: 20px 24px; cursor: pointer; font-size: 0.65em;
}}
.deck-shell.grid-mode .slide.is-active {{ border-color: var(--accent); border-width: 2px; }}
.cover-top {{ display: flex; justify-content: space-between; align-items: center; }}
.brand {{ display: inline-flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: 0.08em; font-size: 13px; }}
.cover-domain {{ font-size: 11px; letter-spacing: 0.14em; color: var(--accent); font-weight: 700; }}
.cover-center {{ display: grid; grid-template-columns: 1fr auto; gap: 40px; align-items: center; }}
.eyebrow {{ font-size: 11px; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; color: var(--accent); margin-bottom: 10px; }}
.cover-project {{ margin: 0 0 10px; font-size: 46px; font-weight: 800; letter-spacing: -0.03em; line-height: 1.08; }}
.cover-title {{ margin: 0; font-size: 20px; color: var(--muted); font-weight: 500; }}
.cover-meta {{ display: flex; flex-wrap: wrap; gap: 12px 32px; border-top: 1px solid var(--rule); padding-top: 16px; font-size: 12.5px; color: var(--ink-secondary); }}
.cover-meta strong {{ color: var(--muted); font-weight: 500; }}
.slide-head h2 {{ margin: 0 0 6px; font-size: 30px; font-weight: 700; letter-spacing: -0.02em; }}
.slide-sub {{ margin: 0; font-size: 15px; color: var(--muted); }}
.posture-split {{ display: grid; grid-template-columns: 0.85fr 1.15fr; gap: 48px; align-items: center; flex: 1; }}
.kpi-col {{ display: flex; flex-direction: column; gap: 18px; }}
.kpi-line {{ display: flex; align-items: baseline; justify-content: space-between; border-bottom: 1px solid var(--rule); padding-bottom: 8px; }}
.kpi-num {{ font-size: 34px; font-weight: 700; line-height: 1; }}
.kpi-lbl {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
.subtle-note {{ margin: 4px 0 0; font-size: 12.5px; color: var(--muted); }}
.tone-crit {{ color: var(--crit); }}
.tone-high {{ color: var(--high); }}
.tone-med {{ color: var(--med); }}
.tone-verified {{ color: var(--verified); }}
.tone-muted {{ color: var(--muted); }}
.matrix-stage svg, .chart-stage svg {{ width: 100%; height: auto; max-height: 300px; display: block; }}
.priority-list {{ list-style: none; margin: 20px 0 0; padding: 0; flex: 1; display: flex; flex-direction: column; justify-content: center; }}
.priority-row {{
  display: grid; grid-template-columns: 44px 1fr 88px 150px; gap: 16px; align-items: center;
  padding: 14px 0; border-top: 1px solid var(--rule);
}}
.priority-row:last-child {{ border-bottom: 1px solid var(--rule); }}
.priority-rank {{ font-size: 18px; font-weight: 700; color: var(--accent); }}
.priority-title {{ font-size: 16px; font-weight: 600; color: var(--ink); }}
.priority-meta {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
.priority-tier {{ font-size: 11.5px; color: var(--ink-secondary); text-align: right; }}
.sev-text {{ font-size: 11px; font-weight: 700; letter-spacing: 0.06em; }}
.sev-critical {{ color: var(--crit); }}
.sev-high {{ color: var(--high); }}
.sev-medium {{ color: var(--med); }}
.sev-low {{ color: var(--low); }}
.sev-info {{ color: var(--muted); }}
.sca-hero-row {{ display: flex; gap: 48px; align-items: baseline; margin: 22px 0 14px; }}
.metric-big {{ display: block; font-size: 52px; font-weight: 800; line-height: 1; }}
.metric-num {{ display: block; font-size: 32px; font-weight: 700; line-height: 1; }}
.metric-lbl {{ font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
.stacked-bar {{ display: flex; height: 10px; background: var(--surface-subtle); border-radius: 2px; overflow: hidden; margin-bottom: 22px; }}
.seg-reach {{ background: var(--crit); }}
.seg-imp {{ background: var(--med); }}
.seg-unreach {{ background: var(--rule-strong); }}
.slide-table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
.slide-table th {{ text-align: left; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); padding: 8px 8px 8px 0; border-bottom: 1px solid var(--rule-strong); }}
.slide-table td {{ padding: 9px 8px 9px 0; border-bottom: 1px solid var(--rule); color: var(--ink-secondary); }}
.chart-stage {{ flex: 1; display: flex; align-items: center; }}
.metric-strip {{ margin: 0; font-size: 12px; color: var(--muted); border-top: 1px solid var(--rule); padding-top: 10px; }}
.rm-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 32px; flex: 1; align-items: start; margin-top: 24px; }}
.rm-col {{ border-top: 3px solid var(--rule-strong); padding-top: 14px; }}
.rm-p0 {{ border-top-color: var(--crit); }}
.rm-p1 {{ border-top-color: var(--high); }}
.rm-p2 {{ border-top-color: var(--low); }}
.rm-head {{ display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 12px; }}
.rm-head h3 {{ margin: 0; font-size: 15px; font-weight: 700; }}
.rm-count {{ font-size: 26px; font-weight: 800; }}
.rm-list {{ list-style: none; margin: 0; padding: 0; }}
.rm-list li {{ border-top: 1px solid var(--rule); padding: 9px 0; }}
.rm-t {{ display: block; font-size: 13px; font-weight: 600; color: var(--ink); }}
.rm-loc {{ display: block; font-size: 11px; color: var(--muted); margin-top: 2px; }}
.muted-note {{ color: var(--muted); font-size: 13px; }}
.controls {{
  position: fixed; bottom: 0; left: 0; right: 0;
  display: flex; align-items: center; justify-content: space-between;
  padding: 10px 28px; background: var(--bg); border-top: 1px solid var(--rule);
  font-size: 12px;
}}
.ctrl-group {{ display: flex; align-items: center; gap: 8px; }}
.ctrl-btn {{
  background: transparent; color: var(--ink-secondary);
  border: 1px solid var(--rule-strong); border-radius: 3px;
  padding: 4px 10px; font-size: 12px; cursor: pointer; font-family: inherit;
}}
.ctrl-btn:hover {{ border-color: var(--accent); color: var(--accent); }}
.progress-track {{ position: fixed; top: 0; left: 0; right: 0; height: 3px; background: transparent; }}
.progress-fill {{ height: 100%; background: var(--accent); width: 0%; transition: width 0.2s; }}
@media print {{
  @page {{ size: 297mm 167mm; margin: 0; }}
  html, html[data-theme="dark"] {{
    --stage: #ffffff; --bg: #faf9f7; --surface-subtle: #f1eee8;
    --rule: #dcd7ce; --rule-strong: #9e9688;
    --ink: #111111; --ink-secondary: #333330; --muted: #5a5a55;
    --accent: #9a3412; --crit: #991b1b; --high: #9a3412; --med: #854d0e;
    --low: #1e40af; --verified: #166534;
  }}
  .controls, .progress-track {{ display: none !important; }}
  .deck-shell {{ padding: 0; display: block; }}
  .deck-stage {{ width: 297mm; aspect-ratio: auto; display: block !important; }}
  .slide {{
    display: flex !important; width: 297mm; height: 167mm; border: none;
    break-after: page; page-break-after: always;
  }}
  .slide:last-child {{ break-after: auto; page-break-after: auto; }}
}}
</style>
</head>
<body>
<div class="progress-track"><div class="progress-fill" id="progress-fill"></div></div>
<main class="deck-shell" id="deck-shell">
  <div class="deck-stage" id="deck-stage">
    {"".join(slides)}
  </div>
</main>
<footer class="controls">
  <div class="ctrl-group">
    <button type="button" class="ctrl-btn" id="btn-prev">{_esc(labels["prev"])}</button>
    <span class="mono" id="slide-counter">01 / {total_slides:02d}</span>
    <button type="button" class="ctrl-btn" id="btn-next">{_esc(labels["next"])}</button>
  </div>
  <div class="ctrl-group">
    <button type="button" class="ctrl-btn" id="btn-grid">{_esc(labels["grid"])}</button>
    <button type="button" class="ctrl-btn" id="btn-theme">{_esc(labels["theme_dark"])}</button>
    <button type="button" class="ctrl-btn" id="btn-print">{_esc(labels["print"])}</button>
  </div>
</footer>
<script id="shadowlens-deck-data" type="application/json">{safe_json}</script>
<script>
(function () {{
  "use strict";
  var dataEl = document.getElementById("shadowlens-deck-data");
  var meta = {{}};
  try {{ meta = JSON.parse((dataEl && dataEl.textContent) || "{{}}"); }} catch (_e) {{}}
  var shell = document.getElementById("deck-shell");
  var slides = Array.prototype.slice.call(document.querySelectorAll(".slide"));
  var counterEl = document.getElementById("slide-counter");
  var progressEl = document.getElementById("progress-fill");
  var themeBtn = document.getElementById("btn-theme");
  var total = slides.length;
  var current = 0;

  function pad(n) {{ return n < 10 ? "0" + n : String(n); }}
  function show(idx) {{
    if (!total) return;
    current = Math.max(0, Math.min(total - 1, idx));
    slides.forEach(function (s, i) {{
      s.classList.toggle("is-active", i === current);
    }});
    if (counterEl) counterEl.textContent = pad(current + 1) + " / " + pad(total);
    if (progressEl) progressEl.style.width = (((current + 1) / total) * 100).toFixed(1) + "%";
  }}
  function toggleGrid(force) {{
    var next = typeof force === "boolean" ? force : !shell.classList.contains("grid-mode");
    shell.classList.toggle("grid-mode", next);
  }}
  function setTheme(theme, persist) {{
    var next = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    if (themeBtn) themeBtn.textContent = next === "dark" ? (meta.theme_light || "Light") : (meta.theme_dark || "Dark");
    if (persist) {{
      try {{ sessionStorage.setItem("shadowlens-deck-theme", next); }} catch (_e) {{}}
    }}
  }}
  var saved = null;
  try {{ saved = sessionStorage.getItem("shadowlens-deck-theme"); }} catch (_e) {{}}
  if (saved === "dark" || saved === "light") {{
    setTheme(saved, false);
  }} else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {{
    setTheme("dark", false);
  }} else {{
    setTheme("light", false);
  }}

  slides.forEach(function (slide, idx) {{
    slide.addEventListener("click", function () {{
      if (shell.classList.contains("grid-mode")) {{
        toggleGrid(false);
        show(idx);
      }}
    }});
  }});
  document.getElementById("btn-prev").addEventListener("click", function () {{ show(current - 1); }});
  document.getElementById("btn-next").addEventListener("click", function () {{ show(current + 1); }});
  document.getElementById("btn-grid").addEventListener("click", function () {{ toggleGrid(); }});
  document.getElementById("btn-print").addEventListener("click", function () {{ window.print(); }});
  themeBtn.addEventListener("click", function () {{
    setTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark", true);
  }});
  document.addEventListener("keydown", function (e) {{
    if (e.key === "ArrowRight" || e.key === " ") {{
      e.preventDefault();
      if (!shell.classList.contains("grid-mode")) show(current + 1);
    }} else if (e.key === "ArrowLeft") {{
      e.preventDefault();
      if (!shell.classList.contains("grid-mode")) show(current - 1);
    }} else if (e.key === "Home") {{
      show(0);
    }} else if (e.key === "End") {{
      show(total - 1);
    }} else if (e.key === "g" || e.key === "G") {{
      toggleGrid();
    }} else if (e.key === "Escape") {{
      toggleGrid(false);
    }}
  }});
  show(0);
}})();
</script>
</body>
</html>
"""


__all__ = ["HTML_REPORT_CSP", "generate_executive_slides"]
