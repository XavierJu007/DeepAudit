"""SVG visualizations, attack-path DAGs, ReDoS sparklines, and side-by-side diff renderers."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from pygments import lex
from pygments.lexers import DiffLexer
from pygments.token import Token

from app.services.audit_engine.audit_domain import ISSUE_DOMAINS

from . import _hr_attr
from .styles_and_scripts import (
    _EDGE_COLORS,
    _SCORE_HEX,
    _UNIFIED_HUNK_RE,
    SEVERITY_ORDER,
    _esc,
    _truncate,
    is_english_locale,
    safe_redact,
)


class _AttackPathRenderer(Protocol):
    def __call__(
        self,
        nodes: Sequence[Mapping[str, str]],
        *,
        svg_id: str,
        title: str,
    ) -> str: ...


def _edge_style(kind: str) -> tuple[str, bool]:
    norm = (kind or "direct").strip().lower()
    edge_colors: Mapping[str, tuple[str, bool]] = _hr_attr("_EDGE_COLORS", _EDGE_COLORS)
    if norm in edge_colors:
        return edge_colors[norm]
    for prefix, style in edge_colors.items():
        if prefix in norm:
            return style
    return ("#78716c", False)


def render_shadowlens_emblem_svg(size: int = 34, *, color: str = "#c2410c") -> str:
    """Minimal geometric aperture emblem with zero external namespace URLs."""
    return (
        f'<svg class="brand-emblem" width="{size}" height="{size}" viewBox="0 0 36 36" '
        f'aria-hidden="true">'
        f'<circle cx="18" cy="18" r="15" fill="none" stroke="{_hr_attr('_esc', _esc)(color)}" stroke-width="2"/>'
        f'<circle cx="18" cy="18" r="8" fill="none" stroke="{_hr_attr('_esc', _esc)(color)}" stroke-width="1.6"/>'
        f'<path d="M18 3 L18 9 M18 27 L18 33 M3 18 L9 18 M27 18 L33 18" '
        f'stroke="{_hr_attr('_esc', _esc)(color)}" stroke-width="1.6" stroke-linecap="round"/>'
        f'<circle cx="18" cy="18" r="2.6" fill="{_hr_attr('_esc', _esc)(color)}"/>'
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
        ring_color = "var(--muted)" if theme_vars else _hr_attr('_SCORE_HEX', _SCORE_HEX)["empty"]
    else:
        pct = max(0.0, min(100.0, float(score)))
        value_text = f"{int(round(pct))}" if abs(pct - round(pct)) < 0.05 else f"{pct:.1f}"
        if pct >= 80:
            ring_color = "var(--verified)" if theme_vars else _hr_attr('_SCORE_HEX', _SCORE_HEX)["good"]
        elif pct >= 60:
            ring_color = "var(--med)" if theme_vars else _hr_attr('_SCORE_HEX', _SCORE_HEX)["fair"]
        elif pct >= 40:
            ring_color = "var(--high)" if theme_vars else _hr_attr('_SCORE_HEX', _SCORE_HEX)["warn"]
        else:
            ring_color = "var(--crit)" if theme_vars else _hr_attr('_SCORE_HEX', _SCORE_HEX)["bad"]

    dash = circumference * (pct / 100.0)
    track_color = "var(--rule)" if theme_vars else "#e4e0d8"
    ink_color = "var(--ink)" if theme_vars else "#181715"
    muted_color = "var(--muted)" if theme_vars else "#767067"
    return (
        f'<svg class="score-gauge" role="img" aria-label="{_hr_attr('_esc', _esc)(label)}: {_hr_attr('_esc', _esc)(value_text)}/100" '
        f'width="{size}" height="{size}" viewBox="0 0 120 120">'
        f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="{track_color}" '
        f'stroke-width="{stroke_w}"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="{ring_color}" '
        f'stroke-width="{stroke_w}" stroke-linecap="round" '
        f'stroke-dasharray="{dash:.2f} {circumference:.2f}" '
        f'transform="rotate(-90 {cx} {cy})"/>'
        f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" fill="{ink_color}" '
        f'font-size="28" font-weight="700" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
        f"{_hr_attr('_esc', _esc)(value_text)}</text>"
        f'<text x="{cx}" y="{cy + 24}" text-anchor="middle" fill="{muted_color}" '
        f'font-size="8.5" letter-spacing="1.2" '
        f'font-family="-apple-system,Segoe UI,sans-serif">{_hr_attr('_esc', _esc)(label)}</text>'
        f"</svg>"
    )


def render_severity_domain_svg(
    matrix: Mapping[str, Mapping[str, int]],
    *,
    locale: str = "zh",
    theme_vars: bool = True,
) -> str:
    """Render a crisp Severity x Domain matrix SVG with proportional cell tinting."""
    is_en = _hr_attr('is_english_locale', is_english_locale)(locale)
    cols = [("security", "SEC" if is_en else "安全"), ("quality", "QUAL" if is_en else "质量"), ("performance", "PERF" if is_en else "性能")]
    width = 390
    row_h = 28
    head_h = 28
    left_w = 88
    col_w = 78
    total_w = 68
    height = head_h + len(_hr_attr('SEVERITY_ORDER', SEVERITY_ORDER)) * row_h + 10

    max_val = max(
        (int(matrix.get(dom, {}).get(sev, 0)) for dom in ISSUE_DOMAINS for sev in _hr_attr('SEVERITY_ORDER', SEVERITY_ORDER)),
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
            f'font-size="9.5" font-weight="600" letter-spacing="0.8">{_hr_attr('_esc', _esc)(lbl)}</text>'
        )
    parts.append(
        f'<text x="{left_w + 3 * col_w + total_w / 2:.1f}" y="17" text-anchor="middle" '
        f'fill="{muted}" font-size="9.5" font-weight="600" letter-spacing="0.8">'
        f'{"TOTAL" if is_en else "合计"}</text>'
    )
    parts.append(f'<line x1="0" y1="{head_h - 4}" x2="{width}" y2="{head_h - 4}" stroke="{rule}" stroke-width="1"/>')

    for r_idx, sev in enumerate(_hr_attr('SEVERITY_ORDER', SEVERITY_ORDER)):
        y = head_h + r_idx * row_h
        row_total = 0
        s_color = sev_colors[sev]
        parts.append(
            f'<circle cx="8" cy="{y + row_h / 2:.1f}" r="3" fill="{s_color}"/>'
        )
        parts.append(
            f'<text x="18" y="{y + row_h / 2 + 4:.1f}" fill="{ink}" font-size="10.5" '
            f'font-weight="600">{_hr_attr('_esc', _esc)(sev.upper())}</text>'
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
        if r_idx < len(_hr_attr('SEVERITY_ORDER', SEVERITY_ORDER)) - 1:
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
        f'<svg class="hbar-svg" role="img" aria-label="{_hr_attr('_esc', _esc)(aria_label)}" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">'
    ]
    for idx, (lbl, val) in enumerate(items):
        y = pad_y + idx * row_h
        pct_w = max(0.0, min(1.0, float(val) / ceiling)) * bar_w
        short_lbl = _hr_attr('_truncate', _truncate)(str(lbl), 28)
        val_txt = f"{int(round(val))}" if abs(val - round(val)) < 0.05 else f"{val:.1f}"
        parts.append(
            f'<text x="0" y="{y + 15}" fill="{ink if val else muted}" font-size="10.5" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_hr_attr('_esc', _esc)(short_lbl)}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 7}" width="{bar_w}" height="8" rx="1.5" fill="{track}"/>'
        )
        if pct_w > 0:
            parts.append(
                f'<rect x="{label_w}" y="{y + 7}" width="{pct_w:.1f}" height="8" rx="1.5" '
                f'fill="{_hr_attr('_esc', _esc)(fill_color)}"/>'
            )
        parts.append(
            f'<text x="{width - 2}" y="{y + 15}" text-anchor="end" '
            f'fill="{ink if val else muted}" font-size="10.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_hr_attr('_esc', _esc)(val_txt + value_suffix)}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def highlight_diff_pygments(diff_text: str, *, for_pdf: bool = False) -> str:
    """Syntax-color unified diff lines using Pygments DiffLexer."""
    redacted = _hr_attr('safe_redact', safe_redact)(diff_text)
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
        f'<span class="diff-line {cls}">{_hr_attr('_esc', _esc)(line) if line else " "}</span>'
        for cls, line in lines
    ]
    block_cls = "diff-block pdf-diff-block" if for_pdf else "diff-block"
    return f'<pre class="{block_cls}"><code>{"".join(spans)}</code></pre>'


def render_side_by_side_diff(diff_text: str) -> str:
    """Render unified diff as a strictly HTML-escaped side-by-side table with line numbers."""
    redacted = _hr_attr('safe_redact', safe_redact)(diff_text)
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
                l_txt = _hr_attr('_esc', _esc)(left[1]) if left[1] else " "
                l_code = f'<td class="diff-code diff-del"><code>{l_txt}</code></td>'
            else:
                l_num = '<td class="diff-ln diff-empty"></td>'
                l_code = '<td class="diff-code diff-empty"></td>'
            if right is not None:
                r_num = f'<td class="diff-ln diff-ln-add mono">{right[0]}</td>'
                r_txt = _hr_attr('_esc', _esc)(right[1]) if right[1] else " "
                r_code = f'<td class="diff-code diff-add"><code>{r_txt}</code></td>'
            else:
                r_num = '<td class="diff-ln diff-empty"></td>'
                r_code = '<td class="diff-code diff-empty"></td>'
            rows_html.append(f"<tr>{l_num}{l_code}{r_num}{r_code}</tr>")
        pending_del.clear()
        pending_add.clear()

    for line in raw_lines:
        hunk_match = _hr_attr('_UNIFIED_HUNK_RE', _UNIFIED_HUNK_RE).match(line)
        if hunk_match:
            _flush_pending()
            old_ln = int(hunk_match.group(1))
            new_ln = int(hunk_match.group(2))
            rows_html.append(
                f'<tr class="diff-hunk-row"><td colspan="4" class="diff-hunk mono">{_hr_attr('_esc', _esc)(line)}</td></tr>'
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
                f'<tr class="diff-meta-row"><td colspan="4" class="diff-meta mono">{_hr_attr('_esc', _esc)(line)}</td></tr>'
            )
            continue
        if line.startswith("\\ No newline"):
            _flush_pending()
            rows_html.append(
                f'<tr class="diff-meta-row"><td colspan="4" class="diff-meta mono">{_hr_attr('_esc', _esc)(line)}</td></tr>'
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
        ctx_esc = _hr_attr('_esc', _esc)(ctx_text) if ctx_text else " "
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

    safe_title = _hr_attr("safe_redact", safe_redact)(title)
    parts = [
        f'<svg class="dag-svg" role="img" aria-label="{_hr_attr("_esc", _esc)(safe_title)}" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        "<defs>",
    ]
    used_colors: dict[str, str] = {}
    for node in nodes:
        color, _ = _hr_attr('_edge_style', _edge_style)(node.get("kind", "direct"))
        if color not in used_colors:
            marker_id = f"arr-{svg_id}-{len(used_colors)}"
            used_colors[color] = marker_id
            parts.append(
                f'<marker id="{_hr_attr('_esc', _esc)(marker_id)}" viewBox="0 0 10 10" refX="9" refY="5" '
                f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
                f'<path d="M0 1 L10 5 L0 9 z" fill="{_hr_attr('_esc', _esc)(color)}"/></marker>'
            )
    parts.append("</defs>")

    for idx, node in enumerate(nodes):
        x = pad_x + idx * (node_w + gap_x)
        y = pad_y
        kind = node.get("kind", "direct")
        label = _hr_attr('_truncate', _truncate)(_hr_attr('safe_redact', safe_redact)(node.get("label", "node")), 26)
        loc = _hr_attr('_truncate', _truncate)(_hr_attr('safe_redact', safe_redact)(node.get("loc", "")), 30)
        color, dashed = _hr_attr('_edge_style', _edge_style)(kind)

        if idx > 0:
            prev_x = pad_x + (idx - 1) * (node_w + gap_x) + node_w
            mid_y = y + node_h / 2
            marker_id = used_colors[color]
            dash_attr = ' stroke-dasharray="5 3"' if dashed else ""
            parts.append(
                f'<line x1="{prev_x}" y1="{mid_y:.1f}" x2="{x - 2}" y2="{mid_y:.1f}" '
                f'stroke="{_hr_attr('_esc', _esc)(color)}" stroke-width="1.8"{dash_attr} '
                f'marker-end="url(#{_hr_attr('_esc', _esc)(marker_id)})"/>'
            )
            edge_label = _hr_attr('_truncate', _truncate)(kind.replace("_", " "), 20)
            parts.append(
                f'<text x="{(prev_x + x) / 2:.1f}" y="{mid_y - 8:.1f}" '
                f'text-anchor="middle" fill="{_hr_attr('_esc', _esc)(color)}" '
                f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
                f"{_hr_attr('_esc', _esc)(edge_label)}</text>"
            )

        badge_text = _hr_attr('_truncate', _truncate)(kind.replace("_", " ").upper(), 18)
        parts.append(
            f'<rect class="dag-node-bg" x="{x}" y="{y}" width="{node_w}" height="{node_h}" rx="4" '
            f'stroke="{_hr_attr('_esc', _esc)(color)}" stroke-width="1.2"/>'
        )
        parts.append(
            f'<rect x="{x}" y="{y}" width="3.5" height="{node_h}" rx="1.5" '
            f'fill="{_hr_attr('_esc', _esc)(color)}"/>'
        )
        parts.append(
            f'<text x="{x + 11}" y="{y + 17}" fill="{_hr_attr('_esc', _esc)(color)}" '
            f'font-size="8.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_hr_attr('_esc', _esc)(badge_text)}</text>'
        )
        parts.append(
            f'<text class="dag-node-title" x="{x + 11}" y="{y + 35}" font-size="11" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_hr_attr('_esc', _esc)(label)}</text>'
        )
        parts.append(
            f'<text class="dag-node-loc" x="{x + 11}" y="{y + 51}" font-size="9.5" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_hr_attr('_esc', _esc)(loc)}</text>'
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
        f"{_hr_attr('_esc', _esc)(f'{max_ms:.0f}ms')}</text>",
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
            f'fill="{fill}"{stroke_extra}><title>{_hr_attr('_esc', _esc)(lbl)}</title></circle>'
        )
        parts.append(
            f'<text x="{x:.1f}" y="{height - 6}" text-anchor="middle" fill="var(--muted)" '
            f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
            f"{_hr_attr('_esc', _esc)(str(raw_len))}</text>"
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
    render_svg: _AttackPathRenderer = _hr_attr("_render_attack_path_svg", _render_attack_path_svg)
    return render_svg(nodes, svg_id=f"cc{index}", title=title)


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
    render_svg: _AttackPathRenderer = _hr_attr("_render_attack_path_svg", _render_attack_path_svg)
    return render_svg(nodes, svg_id=f"ev{finding_index}", title=title)
