"""Inline CSS stylesheet for the offline interactive HTML report."""

from __future__ import annotations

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
