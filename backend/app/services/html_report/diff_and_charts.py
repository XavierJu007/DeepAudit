"""SVG visualizations, side-by-side diff renderers, and DAG chart re-exports."""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from pygments import lex
from pygments.lexers import DiffLexer
from pygments.token import Token

from app.services.audit_engine.audit_domain import ISSUE_DOMAINS

from . import _hr_attr
from .dag_charts import (
    _AttackPathRenderer as _AttackPathRenderer,
)
from .dag_charts import _edge_style as _edge_style
from .dag_charts import _render_attack_path_svg as _render_attack_path_svg
from .dag_charts import _render_call_chain_dag as _render_call_chain_dag
from .dag_charts import _render_evidence_chain_dag as _render_evidence_chain_dag
from .dag_charts import _render_redos_sparkline_svg as _render_redos_sparkline_svg
from .dag_charts import _safe_svg_id as _safe_svg_id
from .styles_and_scripts import (
    _SCORE_HEX,
    _UNIFIED_HUNK_RE,
    SEVERITY_ORDER,
    _esc,
    _truncate,
    is_english_locale,
    safe_redact,
)

_SAFE_SVG_COLOR_RE = re.compile(r"^(?:#[0-9a-fA-F]{3,8}|var\(--[a-zA-Z0-9-]+\)|[a-zA-Z]{3,20})$")

__all__ = [
    "_AttackPathRenderer",
    "_edge_style",
    "_render_attack_path_svg",
    "_render_call_chain_dag",
    "_render_evidence_chain_dag",
    "_render_redos_sparkline_svg",
    "_safe_svg_id",
    "highlight_diff_pygments",
    "render_horizontal_bars_svg",
    "render_score_gauge_svg",
    "render_severity_domain_svg",
    "render_shadowlens_emblem_svg",
    "render_side_by_side_diff",
]


def _safe_svg_color(color: str, fallback: str) -> str:
    candidate = str(color or "").strip()
    return candidate if _SAFE_SVG_COLOR_RE.fullmatch(candidate) else fallback


def render_shadowlens_emblem_svg(size: int = 34, *, color: str = "#c2410c") -> str:
    """Minimal geometric aperture emblem with zero external namespace URLs."""
    safe_color = _safe_svg_color(color, "#c2410c")
    esc = _hr_attr("_esc", _esc)
    return (
        f'<svg class="brand-emblem" width="{size}" height="{size}" viewBox="0 0 36 36" '
        f'aria-hidden="true">'
        f'<circle cx="18" cy="18" r="15" fill="none" stroke="{esc(safe_color)}" stroke-width="2"/>'
        f'<circle cx="18" cy="18" r="8" fill="none" stroke="{esc(safe_color)}" stroke-width="1.6"/>'
        f'<path d="M18 3 L18 9 M18 27 L18 33 M3 18 L9 18 M27 18 L33 18" '
        f'stroke="{esc(safe_color)}" stroke-width="1.6" stroke-linecap="round"/>'
        f'<circle cx="18" cy="18" r="2.6" fill="{esc(safe_color)}"/>'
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
    score_f = (
        float(score)
        if score is not None and not isinstance(score, bool) and math.isfinite(float(score))
        else None
    )
    if score_f is None:
        pct = 0.0
        value_text = "—"
        ring_color = "var(--muted)" if theme_vars else _hr_attr("_SCORE_HEX", _SCORE_HEX)["empty"]
    else:
        pct = max(0.0, min(100.0, score_f))
        value_text = f"{int(round(pct))}" if abs(pct - round(pct)) < 0.05 else f"{pct:.1f}"
        if pct >= 80:
            ring_color = (
                "var(--verified)" if theme_vars else _hr_attr("_SCORE_HEX", _SCORE_HEX)["good"]
            )
        elif pct >= 60:
            ring_color = "var(--med)" if theme_vars else _hr_attr("_SCORE_HEX", _SCORE_HEX)["fair"]
        elif pct >= 40:
            ring_color = "var(--high)" if theme_vars else _hr_attr("_SCORE_HEX", _SCORE_HEX)["warn"]
        else:
            ring_color = "var(--crit)" if theme_vars else _hr_attr("_SCORE_HEX", _SCORE_HEX)["bad"]

    dash = circumference * (pct / 100.0)
    track_color = "var(--rule)" if theme_vars else "#e4e0d8"
    ink_color = "var(--ink)" if theme_vars else "#181715"
    muted_color = "var(--muted)" if theme_vars else "#767067"
    esc = _hr_attr("_esc", _esc)
    return (
        f'<svg class="score-gauge" role="img" aria-label="{esc(label)}: {esc(value_text)}/100" '
        f'width="{size}" height="{size}" viewBox="0 0 120 120">'
        f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="{track_color}" '
        f'stroke-width="{stroke_w}"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="{ring_color}" '
        f'stroke-width="{stroke_w}" stroke-linecap="round" '
        f'stroke-dasharray="{dash:.2f} {circumference:.2f}" '
        f'transform="rotate(-90 {cx} {cy})"/>'
        f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" fill="{ink_color}" '
        f'font-size="28" font-weight="700" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
        f"{esc(value_text)}</text>"
        f'<text x="{cx}" y="{cy + 24}" text-anchor="middle" fill="{muted_color}" '
        f'font-size="8.5" letter-spacing="1.2" '
        f'font-family="-apple-system,Segoe UI,sans-serif">{esc(label)}</text>'
        f"</svg>"
    )


def render_severity_domain_svg(
    matrix: Mapping[str, Mapping[str, int]],
    *,
    locale: str = "zh",
    theme_vars: bool = True,
) -> str:
    """Render a crisp Severity x Domain matrix SVG with proportional cell tinting."""
    is_en = _hr_attr("is_english_locale", is_english_locale)(locale)
    sev_order = _hr_attr("SEVERITY_ORDER", SEVERITY_ORDER)
    esc = _hr_attr("_esc", _esc)
    cols = [
        ("security", "SEC" if is_en else "安全"),
        ("quality", "QUAL" if is_en else "质量"),
        ("performance", "PERF" if is_en else "性能"),
    ]
    width = 390
    row_h = 28
    head_h = 28
    left_w = 88
    col_w = 78
    total_w = 68
    height = head_h + len(sev_order) * row_h + 10

    max_val = (
        max(
            (int(matrix.get(dom, {}).get(sev, 0)) for dom in ISSUE_DOMAINS for sev in sev_order),
            default=0,
        )
        or 1
    )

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
    for c_idx, (_, lbl) in enumerate(cols):
        cx = left_w + c_idx * col_w + col_w / 2
        parts.append(
            f'<text x="{cx:.1f}" y="17" text-anchor="middle" fill="{muted}" '
            f'font-size="9.5" font-weight="600" letter-spacing="0.8">{esc(lbl)}</text>'
        )
    parts.append(
        f'<text x="{left_w + 3 * col_w + total_w / 2:.1f}" y="17" text-anchor="middle" '
        f'fill="{muted}" font-size="9.5" font-weight="600" letter-spacing="0.8">'
        f"{'TOTAL' if is_en else '合计'}</text>"
    )
    parts.append(
        f'<line x1="0" y1="{head_h - 4}" x2="{width}" y2="{head_h - 4}" '
        f'stroke="{rule}" stroke-width="1"/>'
    )

    for r_idx, sev in enumerate(sev_order):
        y = head_h + r_idx * row_h
        row_total = 0
        s_color = sev_colors[sev]
        parts.append(f'<circle cx="8" cy="{y + row_h / 2:.1f}" r="3" fill="{s_color}"/>')
        parts.append(
            f'<text x="18" y="{y + row_h / 2 + 4:.1f}" fill="{ink}" font-size="10.5" '
            f'font-weight="600">{esc(sev.upper())}</text>'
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
        if r_idx < len(sev_order) - 1:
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
    finite_items = [
        (lbl, float(v) if not isinstance(v, bool) and math.isfinite(float(v)) else 0.0)
        for lbl, v in items
    ]
    max_f = (
        float(max_value)
        if max_value is not None
        and not isinstance(max_value, bool)
        and math.isfinite(float(max_value))
        and float(max_value) > 0
        else None
    )
    ceiling = max_f if max_f is not None else (max(v for _, v in finite_items) or 1.0)
    ink = "var(--ink)" if theme_vars else "#181715"
    muted = "var(--muted)" if theme_vars else "#767067"
    track = "var(--surface-subtle)" if theme_vars else "#f3f1ec"
    fill_color = _safe_svg_color(bar_color, "#c2410c")
    redact = _hr_attr("safe_redact", safe_redact)
    esc = _hr_attr("_esc", _esc)

    parts = [
        f'<svg class="hbar-svg" role="img" aria-label="{esc(redact(aria_label))}" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">'
    ]
    for idx, (lbl, val) in enumerate(finite_items):
        y = pad_y + idx * row_h
        pct_w = max(0.0, min(1.0, val / ceiling)) * bar_w
        short_lbl = _hr_attr("_truncate", _truncate)(redact(lbl), 28)
        val_txt = f"{int(round(val))}" if abs(val - round(val)) < 0.05 else f"{val:.1f}"
        parts.append(
            f'<text x="0" y="{y + 15}" fill="{ink if val else muted}" font-size="10.5" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{esc(short_lbl)}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 7}" width="{bar_w}" height="8" rx="1.5" fill="{track}"/>'
        )
        if pct_w > 0:
            parts.append(
                f'<rect x="{label_w}" y="{y + 7}" width="{pct_w:.1f}" height="8" rx="1.5" '
                f'fill="{esc(fill_color)}"/>'
            )
        parts.append(
            f'<text x="{width - 2}" y="{y + 15}" text-anchor="end" '
            f'fill="{ink if val else muted}" font-size="10.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
            f"{esc(val_txt + value_suffix)}</text>"
        )
    parts.append("</svg>")
    return "".join(parts)


def highlight_diff_pygments(diff_text: str, *, for_pdf: bool = False) -> str:
    """Syntax-color unified diff lines using Pygments DiffLexer."""
    redacted = (
        _hr_attr("safe_redact", safe_redact)(diff_text).replace("\r\n", "\n").replace("\r", "\n")
    )
    if not redacted.strip():
        return ""
    tokens = list(lex(redacted, DiffLexer()))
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
        for chunk in val.splitlines(keepends=True):
            if chunk.endswith("\n"):
                piece = chunk[:-1]
                if (not cur_text or cur_cls == "diff-ctx") and t_cls != "diff-ctx":
                    cur_cls = t_cls
                cur_text.append(piece)
                lines.append((cur_cls, "".join(cur_text)))
                cur_text = []
                cur_cls = "diff-ctx"
            else:
                if (not cur_text or cur_cls == "diff-ctx") and t_cls != "diff-ctx":
                    cur_cls = t_cls
                cur_text.append(chunk)
    if cur_text:
        lines.append((cur_cls, "".join(cur_text)))

    esc = _hr_attr("_esc", _esc)
    spans = [
        f'<span class="diff-line {cls}">{esc(line) if line else " "}</span>' for cls, line in lines
    ]
    block_cls = "diff-block pdf-diff-block" if for_pdf else "diff-block"
    return f'<pre class="{block_cls}"><code>{"".join(spans)}</code></pre>'


def render_side_by_side_diff(diff_text: str) -> str:
    """Render unified diff as a strictly HTML-escaped side-by-side table with line numbers."""
    redacted = (
        _hr_attr("safe_redact", safe_redact)(diff_text).replace("\r\n", "\n").replace("\r", "\n")
    )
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
        highlight_fn: Callable[[str], str] = _hr_attr(
            "highlight_diff_pygments", highlight_diff_pygments
        )
        return highlight_fn(redacted)

    esc = _hr_attr("_esc", _esc)
    hunk_re = _hr_attr("_UNIFIED_HUNK_RE", _UNIFIED_HUNK_RE)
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
                l_txt = esc(left[1]) if left[1] else " "
                l_code = f'<td class="diff-code diff-del"><code>{l_txt}</code></td>'
            else:
                l_num = '<td class="diff-ln diff-empty"></td>'
                l_code = '<td class="diff-code diff-empty"></td>'
            if right is not None:
                r_num = f'<td class="diff-ln diff-ln-add mono">{right[0]}</td>'
                r_txt = esc(right[1]) if right[1] else " "
                r_code = f'<td class="diff-code diff-add"><code>{r_txt}</code></td>'
            else:
                r_num = '<td class="diff-ln diff-empty"></td>'
                r_code = '<td class="diff-code diff-empty"></td>'
            rows_html.append(f"<tr>{l_num}{l_code}{r_num}{r_code}</tr>")
        pending_del.clear()
        pending_add.clear()

    for line in raw_lines:
        hunk_match = hunk_re.match(line)
        if hunk_match:
            _flush_pending()
            g1, g2 = hunk_match.group(1), hunk_match.group(2)
            if len(g1) <= 9 and len(g2) <= 9:
                old_ln = int(g1)
                new_ln = int(g2)
            rows_html.append(
                f'<tr class="diff-hunk-row"><td colspan="4" class="diff-hunk mono">{esc(line)}</td></tr>'
            )
            continue
        if (
            line.startswith("diff --git ")
            or line.startswith("index ")
            or line.startswith("--- ")
            or line.startswith("+++ ")
            or line.startswith("new file mode ")
            or line.startswith("deleted file mode ")
            or line.startswith("\\ No newline")
        ):
            _flush_pending()
            rows_html.append(
                f'<tr class="diff-meta-row"><td colspan="4" class="diff-meta mono">{esc(line)}</td></tr>'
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
        ctx_esc = esc(ctx_text) if ctx_text else " "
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
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table></div>"
    )
