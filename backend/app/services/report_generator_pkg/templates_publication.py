"""HTML/CSS publication template for agent white-box PDF audit reports."""

PUBLICATION_REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="{{ t.lang }}">
<head>
<meta charset="UTF-8">
<title>{{ title }}</title>
<style>
@page {
    size: A4;
    margin: 2.2cm 1.9cm 2.1cm 1.9cm;
    @top-left {
        content: "SHADOWLENS";
        font-size: 7.5pt;
        font-weight: 700;
        letter-spacing: 0.14em;
        color: #c2410c;
        font-family: "Inter", "PingFang SC", "Noto Sans CJK SC", sans-serif;
    }
    @top-right {
        content: "{{ running_title }}";
        font-size: 7.5pt;
        color: #767067;
        font-family: "Inter", "PingFang SC", "Noto Sans CJK SC", sans-serif;
    }
    @bottom-left {
        content: "{{ running_project }} · {{ report_id }}";
        font-size: 7.5pt;
        color: #767067;
        font-family: "Inter", "PingFang SC", "Noto Sans CJK SC", sans-serif;
    }
    @bottom-right {
        content: counter(page) " / " counter(pages);
        font-size: 8pt;
        color: #4d4840;
        font-family: "Inter", ui-monospace, monospace;
    }
}
@page cover {
    size: A4;
    margin: 0;
    @top-left { content: none; }
    @top-right { content: none; }
    @bottom-left { content: none; }
    @bottom-right { content: none; }
}
* { box-sizing: border-box; }
body {
    margin: 0;
    color: #181715;
    background: #ffffff;
    font-family: "Inter", "PingFang SC", "WenQuanYi Micro Hei", "Noto Sans CJK SC", "Helvetica Neue", Arial, sans-serif;
    font-size: 9pt;
    line-height: 1.5;
}
.mono { font-family: "JetBrains Mono", "Menlo", "Consolas", ui-monospace, monospace; }
.cover-page {
    page: cover;
    break-after: page;
    page-break-after: always;
    padding: 3.2cm 2.4cm 2.4cm 2.4cm;
    background: #faf9f7;
    height: 297mm;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    border-top: 6px solid #c2410c;
}
.cover-brand { display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: 0.14em; font-size: 10pt; color: #181715; }
.cover-eyebrow { font-size: 8.5pt; font-weight: 700; letter-spacing: 0.16em; text-transform: uppercase; color: #c2410c; margin-bottom: 10px; }
.cover-page h1.title { font-size: 27pt; font-weight: 800; line-height: 1.12; letter-spacing: -0.02em; margin: 0 0 10px 0; color: #181715; }
.cover-sub { font-size: 12pt; color: #4d4840; margin: 0 0 28px 0; }
.cover-hero { display: table; width: 100%; border-top: 1px solid #d9d3c7; border-bottom: 1px solid #d9d3c7; padding: 20px 0; margin-bottom: 24px; }
.cover-hero-left { display: table-cell; vertical-align: middle; width: 65%; padding-right: 16px; }
.cover-hero-right { display: table-cell; vertical-align: middle; text-align: right; width: 35%; }
.cover-kpis { width: 100%; border-collapse: collapse; margin-top: 6px; }
.cover-kpis td { padding: 8px 10px 8px 0; vertical-align: top; }
.cover-kpi-lbl { display: block; font-size: 7pt; text-transform: uppercase; letter-spacing: 0.08em; color: #767067; }
.cover-kpi-val { display: block; font-size: 17pt; font-weight: 700; color: #181715; margin-top: 2px; }
.cover-meta { width: 100%; border-collapse: collapse; font-size: 8.5pt; color: #4d4840; }
.cover-meta td { padding: 5px 0; border-bottom: 1px solid #e4e0d8; }
.cover-meta td.k { width: 30%; color: #767067; text-transform: uppercase; font-size: 7.5pt; letter-spacing: 0.08em; }
.cover-foot { font-size: 7.5pt; color: #767067; border-top: 1px solid #d9d3c7; padding-top: 10px; }

.page-break { break-after: page; page-break-after: always; }
.section-h {
    font-size: 12pt;
    font-weight: 700;
    color: #181715;
    letter-spacing: -0.01em;
    border-bottom: 1.5px solid #181715;
    padding-bottom: 5px;
    margin: 22px 0 12px 0;
    break-after: avoid;
}
.sub-h {
    font-size: 8pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.09em;
    color: #767067;
    margin: 12px 0 6px 0;
    break-after: avoid;
}
.toc-list { list-style: none; padding: 0; margin: 12px 0 0 0; }
.toc-item { padding: 6px 0; border-bottom: 1px dotted #c7c0b3; font-size: 9.2pt; }
.toc-item.sub { padding-left: 16px; font-size: 8.4pt; color: #4d4840; border-bottom-color: #e4e0d8; }
.toc-item a { text-decoration: none; color: inherit; display: block; }
.toc-item a::after { content: target-counter(attr(href), page); float: right; font-family: ui-monospace, monospace; color: #4d4840; }

.charts-table { width: 100%; border-collapse: collapse; margin: 8px 0 14px 0; }
.charts-table td { vertical-align: top; width: 50%; padding-right: 12px; }
.charts-table td:last-child { padding-right: 0; padding-left: 12px; }
.chart-box svg { max-width: 100%; height: auto; }

.sca-bar { width: 100%; border-collapse: collapse; margin: 6px 0 12px 0; background: #faf9f7; border-top: 2px solid #c2410c; }
.sca-bar td { padding: 8px 10px; border-bottom: 1px solid #e4e0d8; font-size: 8.2pt; }
.clean-tbl { width: 100%; border-collapse: collapse; font-size: 8pt; margin: 8px 0 14px 0; }
.clean-tbl th { text-align: left; font-size: 7pt; text-transform: uppercase; letter-spacing: 0.06em; color: #767067; padding: 5px 6px 5px 0; border-bottom: 1px solid #c7c0b3; }
.clean-tbl td { padding: 5px 6px 5px 0; border-bottom: 1px solid #e4e0d8; color: #2d2924; vertical-align: top; }

.roadmap-tbl { width: 100%; border-collapse: collapse; margin: 8px 0 14px 0; }
.roadmap-tbl td { width: 33.3%; vertical-align: top; padding: 10px 10px 8px 0; border-top: 2.5px solid #c7c0b3; }
.roadmap-tbl td.p0 { border-top-color: #b42318; }
.roadmap-tbl td.p1 { border-top-color: #c2410c; }
.roadmap-tbl td.p2 { border-top-color: #1d4ed8; }
.rm-title { font-size: 8.5pt; font-weight: 700; color: #181715; margin-bottom: 4px; }
.rm-item { font-size: 7.8pt; color: #4d4840; padding: 3px 0; border-top: 1px solid #ece8e1; }

.finding-card {
    border-left: 3px solid #c7c0b3;
    border-bottom: 1px solid #e4e0d8;
    padding: 8px 0 12px 12px;
    margin: 12px 0;
    break-inside: avoid;
    page-break-inside: avoid;
}
.finding-card.sev-critical { border-left-color: #b42318; }
.finding-card.sev-high { border-left-color: #c2410c; }
.finding-card.sev-medium { border-left-color: #a16207; }
.finding-card.sev-low { border-left-color: #1d4ed8; }
.finding-head { display: table; width: 100%; margin-bottom: 3px; }
.finding-title { display: table-cell; font-size: 10pt; font-weight: 700; color: #181715; padding-right: 10px; }
.finding-sev { display: table-cell; text-align: right; white-space: nowrap; font-size: 7.5pt; font-weight: 700; letter-spacing: 0.06em; vertical-align: top; }
.sev-color-critical { color: #b42318; }
.patch-badge { display: inline-block; padding: 0 5px; border-radius: 3px; font-weight: 700; font-size: 7pt; border: 1px solid #767067; color: #4d4840; }
.patch-verified { color: #15803d; border-color: #15803d; }
.patch-failed { color: #b42318; border-color: #b42318; }
.patch-inconclusive { color: #4d4840; border-color: #767067; }
.sev-color-high { color: #c2410c; }
.sev-color-medium { color: #a16207; }
.sev-color-low { color: #1d4ed8; }
.sev-color-info { color: #57534e; }
.finding-meta { font-size: 7.6pt; color: #4d4840; margin-bottom: 6px; }
.metrics-line { font-size: 7.8pt; color: #181715; background: #f4f2ed; padding: 4px 8px; margin: 4px 0 6px 0; border-radius: 2px; }
.metric-chip { display: inline-block; margin-right: 10px; }
.domain-breakdown-tbl { width: 100%; border-collapse: collapse; margin: 6px 0 12px 0; background: #faf9f7; }
.domain-breakdown-tbl td { width: 33.3%; padding: 8px 10px; border-top: 2.5px solid #c7c0b3; border-bottom: 1px solid #e4e0d8; vertical-align: top; }
.domain-breakdown-tbl td.dom-security { border-top-color: #c2410c; }
.domain-breakdown-tbl td.dom-quality { border-top-color: #1d4ed8; }
.domain-breakdown-tbl td.dom-performance { border-top-color: #a16207; }
.dom-card-lbl { display: block; font-size: 7.2pt; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: #767067; }
.dom-card-val { display: block; font-size: 14pt; font-weight: 700; color: #181715; margin-top: 2px; }
.dom-card-sub { display: block; font-size: 7.4pt; color: #4d4840; margin-top: 1px; }
.qp-box { background: #faf9f7; border: 1px solid #e4e0d8; border-top: 2px solid #1d4ed8; padding: 8px 10px; margin: 6px 0 10px 0; break-inside: avoid; }
.qp-box.perf { border-top-color: #c2410c; }
.qp-box-head { font-size: 8.5pt; font-weight: 700; color: #181715; margin-bottom: 4px; }
.qp-metrics-strip { font-size: 7.6pt; color: #2d2924; margin-bottom: 6px; }
.clean-link { color: inherit; text-decoration: none; }
.finding-desc { font-size: 8.6pt; color: #2d2924; margin: 0 0 6px 0; line-height: 1.48; }
.code-block, .pdf-diff-block {
    background: #f5f3ee;
    border: 1px solid #e4e0d8;
    border-radius: 2px;
    padding: 6px 8px;
    font-size: 7.4pt;
    line-height: 1.38;
    white-space: pre-wrap;
    word-break: break-word;
    font-family: "JetBrains Mono", "Menlo", "Consolas", ui-monospace, monospace;
    margin: 4px 0 6px 0;
}
.diff-line { display: block; padding: 0 3px; }
.diff-add { background: #ecfdf3; color: #14532d; }
.diff-del { background: #fef2f2; color: #7f1d1d; }
.diff-hunk { color: #1e40af; font-weight: 600; }
.diff-meta { color: #6b655c; font-weight: 600; }
.note-line { font-size: 8.2pt; color: #2d2924; border-left: 2px solid #767067; padding: 3px 8px; margin: 5px 0; background: #faf9f7; }
.ev-step { font-size: 7.8pt; color: #2d2924; margin: 3px 0 3px 6px; }
.empty-state { padding: 18px; text-align: center; border: 1px dashed #c7c0b3; color: #767067; margin: 12px 0; }
.report-footer { margin-top: 22px; padding-top: 8px; border-top: 1px solid #e4e0d8; font-size: 7.5pt; color: #767067; text-align: center; }
</style>
</head>
<body>
<!-- Executive Cover Page -->
<section class="cover-page">
    <div class="cover-brand">
        {{ emblem_svg }}
        <span>SHADOWLENS</span>
    </div>
    <div>
        <div class="cover-eyebrow">SHADOWLENS · {{ audit_domain|upper }}</div>
        <h1 class="title">{{ title }}</h1>
        <p class="cover-sub">{{ project_label }}</p>
        <div class="cover-hero">
            <div class="cover-hero-left">
                <table class="cover-kpis">
                    <tr>
                        {% for label, value in cover_kpis %}
                        <td>
                            <span class="cover-kpi-lbl">{{ label }}</span>
                            <span class="cover-kpi-val mono">{{ value }}</span>
                        </td>
                        {% endfor %}
                    </tr>
                </table>
            </div>
            <div class="cover-hero-right">{{ score_gauge_svg }}</div>
        </div>
        <table class="cover-meta">
            <tr><td class="k">{{ t('项目', 'Project') }}</td><td class="mono">{{ project_label }}</td></tr>
            <tr><td class="k">{{ t('报告编号', 'Report ID') }}</td><td class="mono">{{ report_id }}</td></tr>
            <tr><td class="k">{{ t('审计维度', 'Audit Domain') }}</td><td class="mono">{{ audit_domain }}</td></tr>
            <tr><td class="k">{{ t('分支 / 提交', 'Branch / Commit') }}</td><td class="mono">{{ branch_label }} / {{ commit_label }}</td></tr>
            <tr><td class="k">{{ t('引擎', 'Engine') }}</td><td class="mono">{{ engine_label }}</td></tr>
            <tr><td class="k">{{ t('生成时间', 'Generated') }}</td><td class="mono">{{ generated_at }}</td></tr>
            {% for label, value in provenance_items or [] %}
            <tr><td class="k">{{ label }}</td><td class="mono">{{ value }}</td></tr>
            {% endfor %}
        </table>
    </div>
    <div class="cover-foot">
        ShadowLens · {{ t('本报告由 AI 自动生成，注意核实鉴别。', 'This report was generated by AI. Verify the findings independently.') }}
    </div>
</section>

<!-- Table of Contents -->
<section class="page-break">
    <h2 class="section-h">{{ t('目录', 'Table of Contents') }}</h2>
    <ul class="toc-list">
        <li class="toc-item"><a href="#exec-summary">{{ t('执行摘要与分布图表', 'Executive Summary & Distribution Charts') }}</a></li>
        {% if show_qp_summary %}
        <li class="toc-item"><a href="#qp-section">{{ t('质量与性能维度分布及热点', 'Quality & Performance Breakdown & Hotspots') }}</a></li>
        {% endif %}
        {% if sca_summary %}
        <li class="toc-item"><a href="#sca-section">{{ t('可达性 SCA 降噪分析', 'Reachable SCA Noise Reduction') }}</a></li>
        {% endif %}
        <li class="toc-item"><a href="#roadmap-section">{{ t('分阶段修复路线图 (P0 / P1 / P2)', 'Phased Remediation Roadmap (P0 / P1 / P2)') }}</a></li>
        <li class="toc-item"><a href="#findings-section">{{ t('审计发现明细', 'Audit Findings') }} ({{ issues|length }})</a></li>
        {% for issue in issues[:20] %}
        <li class="toc-item sub"><a href="#pdf-finding-{{ loop.index }}">{{ loop.index }}. [{{ issue.severity|upper }}] {{ issue.title }}</a></li>
        {% endfor %}
        {% if suppressed_items %}
        <li class="toc-item"><a href="#suppressed-section">{{ t('已忽略发现附录', 'Suppressed Findings Appendix') }} ({{ suppressed_items|length }})</a></li>
        {% endif %}
    </ul>
</section>

<!-- Executive Summary & Charts -->
<section id="exec-summary">
    <h2 class="section-h">{{ t('执行摘要与分布图表', 'Executive Summary & Distribution Charts') }}</h2>
    <table class="charts-table">
        <tr>
            <td>
                <div class="sub-h">{{ t('严重度 × 维度矩阵', 'Severity × Domain Matrix') }}</div>
                <div class="chart-box">{{ matrix_svg }}</div>
            </td>
            <td>
                <div class="sub-h">{{ dist_chart_title }}</div>
                <div class="chart-box">{{ dist_chart_svg }}</div>
            </td>
        </tr>
    </table>
    {% if cwe_top25_line %}
    <div class="note-line"><strong>{{ t('CWE Top 25 命中', 'CWE Top 25 Hits') }}:</strong> <span class="mono">{{ cwe_top25_line }}</span></div>
    {% endif %}
</section>

{% if show_qp_summary %}
<section id="qp-section">
    <h2 class="section-h">{{ t('质量与性能维度分布及热点', 'Quality & Performance Breakdown & Hotspots') }}</h2>
    <table class="domain-breakdown-tbl">
        <tr>
            {% for d in domain_breakdown %}
            <td class="dom-{{ d.domain }}">
                <span class="dom-card-lbl">{{ d.label }}</span>
                <span class="dom-card-val mono">{{ d.count }}</span>
                <span class="dom-card-sub">{{ t('严重 / 高危', 'Critical / High') }}: <span class="mono">{{ d.crit_high }}</span></span>
            </td>
            {% endfor %}
        </tr>
    </table>
    {% for block in [
        (quality_summary, t('代码质量热点', 'Quality Hotspots'), 'qual'),
        (performance_summary, t('性能瓶颈热点', 'Performance Hotspots'), 'perf')
    ] %}
    {% set summary = block[0] %}
    {% set heading = block[1] %}
    {% set box_cls = block[2] %}
    {% if summary %}
    <div class="qp-box {{ box_cls }}">
        <div class="qp-box-head">{{ heading }} · <span class="mono">{{ t('发现', 'Findings') }}: {{ summary.finding_count }} · {{ t('热点文件', 'Hotspot Files') }}: {{ summary.hotspot_count }}</span></div>
        {% if summary.metrics %}
        <div class="qp-metrics-strip">
            {% for m in summary.metrics %}
            <span class="metric-chip" data-metric="{{ m.key }}"><strong>{{ m.label }}:</strong> <span class="mono">{{ m.value }}</span></span>
            {% endfor %}
        </div>
        {% endif %}
        {% if summary.top_hotspots %}
        <table class="clean-tbl">
            <thead>
                <tr>
                    <th>{{ t('热点文件', 'Hotspot File') }}</th>
                    <th>{{ t('热点评分', 'Score') }}</th>
                    <th>{{ t('发现数', 'Findings') }}</th>
                </tr>
            </thead>
            <tbody>
                {% for hs in summary.top_hotspots %}
                <tr>
                    <td class="mono">{{ hs.file_path }}</td>
                    <td class="mono">{{ hs.score }}</td>
                    <td class="mono">{{ hs.count }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
        {% endif %}
    </div>
    {% endif %}
    {% endfor %}
    {% if qp_hotspot_findings %}
    <div class="sub-h">{{ t('重点质量与性能指标明细', 'Top Quality & Performance Metrics') }}</div>
    <table class="clean-tbl">
        <thead>
            <tr>
                <th>{{ t('发现项', 'Finding') }}</th>
                <th>{{ t('位置', 'Location') }}</th>
                <th>{{ t('瓶颈与复杂度', 'Bottleneck & Complexity') }}</th>
                <th>{{ t('预期收益 / 指标', 'Expected Gain / Metrics') }}</th>
            </tr>
        </thead>
        <tbody>
            {% for h in qp_hotspot_findings %}
            <tr>
                <td>
                    <a class="clean-link" href="#pdf-finding-{{ h.anchor_index }}"><strong>{{ h.title }}</strong></a>
                    <div class="mono" style="font-size:7.2pt;color:#767067;">{{ h.domain_label }} · <span class="sev-color-{{ h.severity }}">{{ h.severity_label }}</span></div>
                </td>
                <td class="mono">{{ h.file_path }}</td>
                <td>
                    {% if h.bottleneck_kind %}<div><strong>{{ t('瓶颈类型', 'Bottleneck Kind') }}:</strong> <span class="mono">{{ h.bottleneck_kind }}</span></div>{% endif %}
                    {% if h.complexity_before or h.complexity_after %}
                    <div><strong>{{ t('复杂度变化', 'Complexity') }}:</strong> <span class="mono">{% if h.complexity_before and h.complexity_after %}{{ h.complexity_before }} → {{ h.complexity_after }}{% elif h.complexity_before %}{{ t('优化前', 'Before') }}: {{ h.complexity_before }}{% else %}{{ t('优化后', 'After') }}: {{ h.complexity_after }}{% endif %}</span></div>
                    {% endif %}
                    {% if h.cyclomatic %}<div><strong>{{ t('圈复杂度', 'Cyclomatic Complexity') }}:</strong> <span class="mono">{{ h.cyclomatic }}</span></div>{% endif %}
                    {% if h.cognitive %}<div><strong>{{ t('认知复杂度', 'Cognitive Complexity') }}:</strong> <span class="mono">{{ h.cognitive }}</span></div>{% endif %}
                    {% if not (h.bottleneck_kind or h.complexity_before or h.complexity_after or h.cyclomatic or h.cognitive) %}—{% endif %}
                </td>
                <td>
                    {% if h.expected_gain %}<div><strong>{{ t('预期收益', 'Expected Gain') }}:</strong> {{ h.expected_gain }}</div>{% endif %}
                    {% if h.other_metrics_text %}<div class="mono">{{ h.other_metrics_text }}</div>{% endif %}
                    {% if not (h.expected_gain or h.other_metrics_text) %}—{% endif %}
                </td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
    {% endif %}
</section>
{% endif %}

{% if sca_summary %}
<section id="sca-section">
    <h2 class="section-h">{{ t('可达性 SCA 降噪分析', 'Reachable SCA Noise Reduction') }}</h2>
    <table class="sca-bar">
        <tr>
            <td><strong>{{ t('噪音削减率', 'Noise Reduction') }}:</strong> <span class="mono">{{ sca_summary.noise_reduction_pct }}%</span></td>
            <td><strong>{{ t('确认可达', 'Reachable') }}:</strong> <span class="mono">{{ sca_summary.reachable_confirmed }}</span></td>
            <td><strong>{{ t('仅导入', 'Imported') }}:</strong> <span class="mono">{{ sca_summary.imported_only }}</span></td>
            <td><strong>{{ t('不可达', 'Unreachable') }}:</strong> <span class="mono">{{ sca_summary.unreachable_dependency }}</span></td>
            <td><strong>{{ t('CVE 总数', 'Total CVEs') }}:</strong> <span class="mono">{{ sca_summary.total_vulnerabilities }}</span></td>
        </tr>
    </table>
    {% if sca_summary.cves %}
    <table class="clean-tbl">
        <thead><tr><th>CVE</th><th>Package</th><th>Severity</th><th>Reachability</th><th>Fixed</th></tr></thead>
        <tbody>
            {% for c in sca_summary.cves[:8] %}
            <tr>
                <td class="mono">{{ c.cve_id }}</td>
                <td class="mono">{{ c.package }}@{{ c.installed_version }}</td>
                <td class="sev-color-{{ c.severity }}">{{ c.severity|upper }}</td>
                <td class="mono">{{ c.reachability }}</td>
                <td class="mono">{{ c.fixed_version or '—' }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
    {% endif %}
</section>
{% endif %}

<!-- Phased Remediation Roadmap -->
<section id="roadmap-section">
    <h2 class="section-h">{{ t('分阶段修复路线图', 'Phased Remediation Roadmap') }}</h2>
    <table class="roadmap-tbl">
        <tr>
            <td class="p0">
                <div class="rm-title">{{ t('P0 · 立即止血', 'P0 · Immediate Containment') }} ({{ roadmap.P0|length }})</div>
                {% for it in roadmap.P0[:8] %}<div class="rm-item">{{ it.title }} <span class="mono">({{ it.location }})</span></div>{% endfor %}
                {% if not roadmap.P0 %}<div class="rm-item">{{ t('无', 'None') }}</div>{% endif %}
            </td>
            <td class="p1">
                <div class="rm-title">{{ t('P1 · 核心加固', 'P1 · Core Hardening') }} ({{ roadmap.P1|length }})</div>
                {% for it in roadmap.P1[:8] %}<div class="rm-item">{{ it.title }} <span class="mono">({{ it.location }})</span></div>{% endfor %}
                {% if not roadmap.P1 %}<div class="rm-item">{{ t('无', 'None') }}</div>{% endif %}
            </td>
            <td class="p2">
                <div class="rm-title">{{ t('P2 · 技术债务', 'P2 · Technical Debt') }} ({{ roadmap.P2|length }})</div>
                {% for it in roadmap.P2[:8] %}<div class="rm-item">{{ it.title }} <span class="mono">({{ it.location }})</span></div>{% endfor %}
                {% if not roadmap.P2 %}<div class="rm-item">{{ t('无', 'None') }}</div>{% endif %}
            </td>
        </tr>
    </table>
</section>

<!-- Findings Detail -->
<section id="findings-section">
    <h2 class="section-h">{{ t('审计发现明细', 'Audit Findings') }} ({{ issues|length }})</h2>
    {% if issues %}
        {% for issue in issues %}
        <article class="finding-card sev-{{ issue.severity }}" id="pdf-finding-{{ loop.index }}">
            <div class="finding-head">
                <div class="finding-title">{{ loop.index }}. {{ issue.title }}</div>
                <div class="finding-sev sev-color-{{ issue.severity }}">[{{ issue.severity_label }}] · {{ issue.priority }}</div>
            </div>
            <div class="finding-meta mono">
                {{ issue.domain_label }}{% if issue.file_path or issue.line_range %} · {{ issue.file_path }}{% if issue.line_range %}:{{ issue.line_range }}{% endif %}{% endif %}{% if issue.cwe_id and issue.issue_domain == 'security' %} · {{ issue.cwe_id }}{% endif %}{% if issue.verification_tier %} · {{ issue.verification_tier }}{% endif %}{% if issue.patch_status %} · <span class="patch-badge patch-{% if issue.patch_status == 'patch_verified' %}verified{% elif issue.patch_status in ['patch_failed', 'patch_apply_error', 'tests_failed', 'patch_tests_failed', 'still_vulnerable'] %}failed{% else %}inconclusive{% endif %}">{{ issue.patch_status }}</span>{% endif %}{% if issue.status %} · {{ issue.status }}{% endif %}
            </div>
            {% if issue.domain_metric_items %}
            <div class="metrics-line">
                <strong>{{ t('维度指标', 'Domain Metrics') }}:</strong>
                {% for m in issue.domain_metric_items %}
                <span class="metric-chip" data-metric="{{ m.key }}"><strong>{{ m.label }}:</strong> <span class="mono">{{ m.value }}</span></span>
                {% endfor %}
            </div>
            {% elif issue.domain_metrics_text %}
            <div class="metrics-line mono"><strong>{{ t('维度指标', 'Domain Metrics') }}:</strong> {{ issue.domain_metrics_text }}</div>
            {% endif %}
            {% if issue.description %}
            <p class="finding-desc">{{ issue.description }}</p>
            {% endif %}
            {% if issue.code_snippet %}
            <div class="code-block">{{ issue.code_snippet }}</div>
            {% endif %}
            {% if issue.critic_reasoning %}
            <div class="note-line"><strong>{{ t('Critic 审查', 'Critic Review') }}:</strong> [{{ issue.critic_verdict or 'reviewed' }}] {{ issue.critic_reasoning }}</div>
            {% endif %}
            {% if issue.evidence_chain %}
            <div class="sub-h">{{ t('跨文件证据链', 'Cross-File Evidence Chain') }}</div>
            {% for step in issue.evidence_chain %}
            <div class="ev-step mono">{{ step.step }}. [{{ step.role }}] {{ step.file_path }}:{{ step.line_start }}{% if step.symbol %} ({{ step.symbol }}){% endif %} — {{ step.explanation }}</div>
            {% if step.code_snippet %}<div class="code-block">{{ step.code_snippet }}</div>{% endif %}
            {% endfor %}
            {% endif %}
            {% if issue.counter_evidence_list %}
            <div class="note-line"><strong>{{ t('反证与复核依据', 'Counter-Evidence') }}:</strong> {% for ce in issue.counter_evidence_list %}<div class="mono">- {{ ce }}</div>{% endfor %}</div>
            {% endif %}
            {% if issue.issue_domain == 'security' and (issue.poc_curl or issue.poc_burp) %}
            <div class="sub-h">{{ t('验证摘要 / PoC', 'Verification Summary / PoC') }}</div>
            {% if issue.poc_curl %}<div class="code-block">{{ issue.poc_curl }}</div>{% endif %}
            {% if issue.poc_burp %}<div class="code-block">{{ issue.poc_burp }}</div>{% endif %}
            {% endif %}
            {% if issue.suggestion %}
            <div class="note-line"><strong>{{ t('建议', 'Recommendation') }}:</strong> {{ issue.suggestion }}</div>
            {% endif %}
            {% if issue.fix_diff_html %}
            <div class="sub-h">{{ t('修复补丁', 'Suggested Patch') }}</div>
            {{ issue.fix_diff_html }}
            {% endif %}
        </article>
        {% endfor %}
    {% else %}
        <div class="empty-state"><strong>{{ t('未发现代码问题', 'No Code Issues Found') }}</strong></div>
    {% endif %}
</section>

{% if suppressed_items %}
<section id="suppressed-section" style="break-before: page; page-break-before: always;">
    <h2 class="section-h">{{ t('已忽略发现附录', 'Suppressed Findings Appendix') }} ({{ suppressed_items|length }})</h2>
    <p style="font-size:8pt;color:#767067;margin:0 0 8px 0;">{{ t('以下项已排除出有效计数、路线图与分布图表。', 'Excluded from active counts, roadmap, and distribution charts.') }}</p>
    <table class="clean-tbl">
        <thead>
            <tr>
                <th>{{ t('发现项', 'Finding') }}</th>
                <th>{{ t('维度', 'Domain') }}</th>
                <th>{{ t('严重度', 'Severity') }}</th>
                <th>{{ t('位置', 'Location') }}</th>
                <th>{{ t('状态', 'Status') }}</th>
                <th>{{ t('原因', 'Reason') }}</th>
                <th>{{ t('到期时间', 'Expires') }}</th>
            </tr>
        </thead>
        <tbody>
            {% for s in suppressed_items %}
            <tr>
                <td>{{ s.title }}</td>
                <td>{{ s.domain_label }}</td>
                <td class="sev-color-{{ s.severity }}">{{ s.severity|upper }}</td>
                <td class="mono">{{ s.location or '—' }}</td>
                <td class="mono">{{ s.status }}</td>
                <td>{{ s.reason or '—' }}</td>
                <td class="mono">{{ s.expires_at or t('长期有效', 'No expiry') }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
</section>
{% endif %}

<div class="report-footer">
    ShadowLens · {{ t('本报告由 AI 自动生成，注意核实鉴别。', 'This report was generated by AI. Verify the findings independently.') }}
</div>
</body>
</html>"""
