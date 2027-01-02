"""Inline SVG attack-path DAGs and ReDoS timing sparklines for offline HTML reports."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from . import _hr_attr
from .styles_and_scripts import (
    _EDGE_COLORS,
    _esc,
    _truncate,
    safe_redact,
)

_SAFE_SVG_ID_RE = re.compile(r"[^A-Za-z0-9_-]+")


class _AttackPathRenderer(Protocol):
    def __call__(
        self,
        nodes: Sequence[Mapping[str, str]],
        *,
        svg_id: str,
        title: str,
    ) -> str: ...


def _safe_svg_id(raw_id: str) -> str:
    cleaned = _SAFE_SVG_ID_RE.sub("-", str(raw_id or "")).strip("-")[:48]
    return cleaned or "dag"


def _edge_style(kind: str) -> tuple[str, bool]:
    norm = (kind or "direct").strip().lower()
    edge_colors: Mapping[str, tuple[str, bool]] = _hr_attr("_EDGE_COLORS", _EDGE_COLORS)
    if norm in edge_colors:
        return edge_colors[norm]
    for prefix, style in edge_colors.items():
        if prefix in norm:
            return style
    return ("#78716c", False)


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

    redact = _hr_attr("safe_redact", safe_redact)
    esc = _hr_attr("_esc", _esc)
    truncate = _hr_attr("_truncate", _truncate)
    safe_title = redact(title)
    clean_svg_id = _safe_svg_id(svg_id)
    parts = [
        f'<svg class="dag-svg" role="img" aria-label="{esc(safe_title)}" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        "<defs>",
    ]
    used_colors: dict[str, str] = {}
    for node in nodes:
        color, _ = _hr_attr("_edge_style", _edge_style)(node.get("kind", "direct"))
        if color not in used_colors:
            marker_id = f"arr-{clean_svg_id}-{len(used_colors)}"
            used_colors[color] = marker_id
            parts.append(
                f'<marker id="{esc(marker_id)}" viewBox="0 0 10 10" refX="9" refY="5" '
                f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
                f'<path d="M0 1 L10 5 L0 9 z" fill="{esc(color)}"/></marker>'
            )
    parts.append("</defs>")

    for idx, node in enumerate(nodes):
        x = pad_x + idx * (node_w + gap_x)
        y = pad_y
        kind = node.get("kind", "direct")
        safe_kind = redact(kind)
        label = truncate(redact(node.get("label", "node")), 26)
        loc = truncate(redact(node.get("loc", "")), 30)
        color, dashed = _hr_attr("_edge_style", _edge_style)(kind)

        if idx > 0:
            prev_x = pad_x + (idx - 1) * (node_w + gap_x) + node_w
            mid_y = y + node_h / 2
            marker_id = used_colors[color]
            dash_attr = ' stroke-dasharray="5 3"' if dashed else ""
            parts.append(
                f'<line x1="{prev_x}" y1="{mid_y:.1f}" x2="{x - 2}" y2="{mid_y:.1f}" '
                f'stroke="{esc(color)}" stroke-width="1.8"{dash_attr} '
                f'marker-end="url(#{esc(marker_id)})"/>'
            )
            edge_label = truncate(safe_kind.replace("_", " "), 20)
            parts.append(
                f'<text x="{(prev_x + x) / 2:.1f}" y="{mid_y - 8:.1f}" '
                f'text-anchor="middle" fill="{esc(color)}" '
                f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
                f"{esc(edge_label)}</text>"
            )

        badge_text = truncate(safe_kind.replace("_", " ").upper(), 18)
        parts.append(
            f'<rect class="dag-node-bg" x="{x}" y="{y}" width="{node_w}" height="{node_h}" rx="4" '
            f'stroke="{esc(color)}" stroke-width="1.2"/>'
        )
        parts.append(
            f'<rect x="{x}" y="{y}" width="3.5" height="{node_h}" rx="1.5" fill="{esc(color)}"/>'
        )
        parts.append(
            f'<text x="{x + 11}" y="{y + 17}" fill="{esc(color)}" '
            f'font-size="8.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{esc(badge_text)}</text>'
        )
        parts.append(
            f'<text class="dag-node-title" x="{x + 11}" y="{y + 35}" font-size="11" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{esc(label)}</text>'
        )
        parts.append(
            f'<text class="dag-node-loc" x="{x + 11}" y="{y + 51}" font-size="9.5" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{esc(loc)}</text>'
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

    redact = _hr_attr("safe_redact", safe_redact)
    esc = _hr_attr("_esc", _esc)
    truncate = _hr_attr("_truncate", _truncate)
    timed_out_at = timing_curve.get("timed_out_at")
    numeric_vals = [
        float(v)
        for v in raw_timings[:n]
        if isinstance(v, int | float)
        and not isinstance(v, bool)
        and math.isfinite(float(v))
        and float(v) >= 0
    ]
    max_ms = max(numeric_vals, default=1.0)
    if max_ms <= 0:
        max_ms = 1.0
    ceiling_ms = max_ms * 1.15

    pad_l, pad_r, pad_t, pad_b = 42, 16, 14, 24
    plot_w = max(1, width - pad_l - pad_r)
    plot_h = max(1, height - pad_t - pad_b)

    points: list[tuple[float, float, str, bool, str]] = []
    for idx in range(n):
        x = pad_l + (plot_w * idx / (n - 1) if n > 1 else plot_w / 2)
        raw_t = raw_timings[idx]
        raw_len = raw_lengths[idx]
        safe_len = truncate(redact(raw_len), 16)
        is_finite_num = (
            isinstance(raw_t, int | float)
            and not isinstance(raw_t, bool)
            and math.isfinite(float(raw_t))
        )
        is_to = (
            raw_t is None
            or not is_finite_num
            or (timed_out_at is not None and raw_len == timed_out_at)
        )
        if is_to:
            y = float(pad_t)
            lbl = f"n={safe_len}: TO"
            is_to = True
        else:
            val = max(0.0, float(raw_t))
            y = pad_t + plot_h * (1.0 - min(val, ceiling_ms) / ceiling_ms)
            lbl = f"n={safe_len}: {val:.1f}ms"
        points.append((x, y, lbl, is_to, safe_len))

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
        f"{esc(f'{max_ms:.0f}ms')}</text>",
        f'<text x="{pad_l - 6}" y="{pad_t + plot_h}" text-anchor="end" fill="var(--muted)" '
        f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">0</text>',
        f'<polygon points="{area_pts}" fill="rgba(180,35,24,0.12)"/>',
        f'<polyline points="{poly_pts}" fill="none" stroke="var(--crit)" stroke-width="2" '
        f'stroke-linejoin="round" stroke-linecap="round"/>',
    ]
    for x, y, lbl, is_to, raw_len in points:
        fill = "var(--crit)" if is_to else "var(--accent)"
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{"4" if is_to else "3"}" '
            f'fill="{fill}" stroke="#ffffff" stroke-width="1.2">'
            f"<title>{esc(lbl)}</title></circle>"
        )
        parts.append(
            f'<text x="{x:.1f}" y="{height - 6}" text-anchor="middle" fill="var(--muted)" '
            f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
            f"{esc(raw_len)}</text>"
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
            {
                "kind": "entrypoint",
                "label": ep_label,
                "loc": str(chain.get("entrypoint_file") or ""),
            },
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


__all__ = [
    "_AttackPathRenderer",
    "_edge_style",
    "_render_attack_path_svg",
    "_render_call_chain_dag",
    "_render_evidence_chain_dag",
    "_render_redos_sparkline_svg",
    "_safe_svg_id",
]
