"""Offline interactive single-file HTML security report generator with OWASP/CWE mapping and SVG DAGs."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from app.services.finding_localization_service import apply_translation_overlay
from app.utils.redaction import redact_secrets

HTML_REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;"
)

# Official OWASP Top 10 (2021) category names
OWASP_2021_CATEGORIES: dict[str, str] = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}

_UNCATEGORIZED_OWASP = ("A00:2021", "Uncategorized")

# Deterministic CWE -> OWASP Top 10 (2021) mapping
_CWE_TO_OWASP: dict[str, tuple[str, str]] = {}


def _register_owasp(category_id: str, cwe_numbers: Sequence[int]) -> None:
    entry = (category_id, OWASP_2021_CATEGORIES[category_id])
    for num in cwe_numbers:
        _CWE_TO_OWASP[f"CWE-{num}"] = entry


_register_owasp(
    "A01:2021",
    (
        22,
        23,
        35,
        36,
        59,
        73,
        200,
        201,
        219,
        264,
        275,
        276,
        284,
        285,
        352,
        359,
        377,
        402,
        425,
        441,
        497,
        538,
        540,
        548,
        552,
        566,
        601,
        639,
        651,
        668,
        706,
        732,
        862,
        863,
        913,
        922,
        1275,
    ),
)
_register_owasp(
    "A02:2021",
    (
        261,
        296,
        310,
        311,
        312,
        319,
        321,
        322,
        323,
        324,
        325,
        326,
        327,
        328,
        329,
        330,
        331,
        335,
        336,
        337,
        338,
        340,
        523,
        720,
        757,
        759,
        760,
        780,
        818,
        916,
    ),
)
_register_owasp(
    "A03:2021",
    (
        20,
        74,
        75,
        77,
        78,
        79,
        80,
        83,
        87,
        88,
        89,
        90,
        91,
        93,
        94,
        95,
        96,
        97,
        98,
        99,
        100,
        113,
        116,
        134,
        138,
        184,
        470,
        471,
        564,
        610,
        617,
        643,
        644,
        652,
        917,
        1236,
        1321,
        1336,
    ),
)
_register_owasp(
    "A04:2021",
    (
        119,
        120,
        125,
        183,
        190,
        209,
        213,
        235,
        256,
        257,
        266,
        269,
        313,
        316,
        362,
        367,
        400,
        416,
        419,
        434,
        444,
        451,
        472,
        476,
        501,
        522,
        525,
        539,
        579,
        598,
        602,
        642,
        646,
        650,
        653,
        656,
        657,
        770,
        787,
        789,
        799,
        807,
        840,
        841,
        927,
        1021,
        1173,
        1333,
    ),
)
_register_owasp(
    "A05:2021",
    (
        2,
        11,
        13,
        15,
        16,
        260,
        315,
        520,
        526,
        537,
        541,
        547,
        611,
        614,
        756,
        776,
        942,
        1004,
        1032,
        1174,
        1188,
    ),
)
_register_owasp("A06:2021", (937, 1035, 1104))
_register_owasp(
    "A07:2021",
    (
        255,
        259,
        287,
        288,
        290,
        294,
        295,
        297,
        300,
        302,
        304,
        306,
        307,
        346,
        384,
        521,
        613,
        620,
        640,
        798,
        940,
        1216,
    ),
)
_register_owasp(
    "A08:2021",
    (345, 347, 353, 426, 427, 494, 502, 565, 784, 829, 830, 915),
)
_register_owasp("A09:2021", (117, 223, 532, 778))
_register_owasp("A10:2021", (918,))

# Official MITRE CWE Top 25 Most Dangerous Software Weaknesses (2024)
CWE_TOP_25_2024: dict[str, tuple[int, str]] = {
    "CWE-79": (1, "Cross-site Scripting (XSS)"),
    "CWE-787": (2, "Out-of-bounds Write"),
    "CWE-89": (3, "SQL Injection"),
    "CWE-352": (4, "Cross-Site Request Forgery (CSRF)"),
    "CWE-22": (5, "Path Traversal"),
    "CWE-125": (6, "Out-of-bounds Read"),
    "CWE-78": (7, "OS Command Injection"),
    "CWE-416": (8, "Use After Free"),
    "CWE-862": (9, "Missing Authorization"),
    "CWE-434": (10, "Unrestricted Upload of File with Dangerous Type"),
    "CWE-94": (11, "Code Injection"),
    "CWE-20": (12, "Improper Input Validation"),
    "CWE-77": (13, "Command Injection"),
    "CWE-287": (14, "Improper Authentication"),
    "CWE-269": (15, "Improper Privilege Management"),
    "CWE-502": (16, "Deserialization of Untrusted Data"),
    "CWE-200": (17, "Exposure of Sensitive Information"),
    "CWE-863": (18, "Incorrect Authorization"),
    "CWE-918": (19, "Server-Side Request Forgery (SSRF)"),
    "CWE-119": (20, "Improper Restriction of Operations within Memory Buffer"),
    "CWE-476": (21, "NULL Pointer Dereference"),
    "CWE-798": (22, "Use of Hard-coded Credentials"),
    "CWE-190": (23, "Integer Overflow or Wraparound"),
    "CWE-400": (24, "Uncontrolled Resource Consumption"),
    "CWE-306": (25, "Missing Authentication for Critical Function"),
}

_CWE_RE = re.compile(r"(?:cwe[-\s]*)?0*(\d+)", re.IGNORECASE)

_VULN_TYPE_TO_CWE: tuple[tuple[str, str], ...] = (
    ("sql_injection", "CWE-89"),
    ("sqli", "CWE-89"),
    ("command_injection", "CWE-78"),
    ("cmd_injection", "CWE-78"),
    ("os_command", "CWE-78"),
    ("rce", "CWE-94"),
    ("code_injection", "CWE-94"),
    ("xss", "CWE-79"),
    ("cross_site_scripting", "CWE-79"),
    ("path_traversal", "CWE-22"),
    ("lfi", "CWE-22"),
    ("directory_traversal", "CWE-22"),
    ("ssrf", "CWE-918"),
    ("csrf", "CWE-352"),
    ("xxe", "CWE-611"),
    ("deserial", "CWE-502"),
    ("pickle", "CWE-502"),
    ("upload", "CWE-434"),
    ("idor", "CWE-639"),
    ("broken_access", "CWE-862"),
    ("missing_authz", "CWE-862"),
    ("missing_auth", "CWE-306"),
    ("auth_bypass", "CWE-287"),
    ("hardcoded", "CWE-798"),
    ("secret", "CWE-798"),
    ("credential", "CWE-798"),
    ("prototype_pollution", "CWE-1321"),
    ("mass_assignment", "CWE-915"),
    ("open_redirect", "CWE-601"),
    ("race_condition", "CWE-362"),
    ("cors", "CWE-942"),
    ("jwt", "CWE-347"),
    ("crypto", "CWE-327"),
    ("weak_hash", "CWE-328"),
    ("md5", "CWE-328"),
    ("sha1", "CWE-328"),
    ("buffer_overflow", "CWE-120"),
    ("use_after_free", "CWE-416"),
    ("null_pointer", "CWE-476"),
    ("integer_overflow", "CWE-190"),
)

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(_SEVERITY_ORDER)}

_EDGE_COLORS: dict[str, tuple[str, bool]] = {
    "entrypoint": ("#f6751f", False),
    "source": ("#f6751f", False),
    "direct": ("#a4957e", False),
    "propagator": ("#a4957e", False),
    "polymorphic_impl": ("#c084fc", False),
    "polymorphic": ("#c084fc", False),
    "di_binding": ("#38bdf8", False),
    "di": ("#38bdf8", False),
    "middleware": ("#fbbf24", False),
    "event_topic": ("#34d399", False),
    "async_task": ("#34d399", False),
    "async": ("#34d399", False),
    "callback": ("#34d399", False),
    "sanitizer_bypass": ("#f59e0b", False),
    "ambiguous_candidate": ("#94a3b8", True),
    "sink": ("#f46c81", False),
}


def normalize_cwe_id(cwe_id: str | None) -> str | None:
    """Normalize arbitrary CWE strings such as 'cwe-089' or '89' to 'CWE-89'."""
    if not cwe_id or not isinstance(cwe_id, str):
        return None
    raw = cwe_id.strip()
    if not raw:
        return None
    match = _CWE_RE.search(raw)
    if not match:
        return None
    num = int(match.group(1))
    if num <= 0:
        return None
    return f"CWE-{num}"


def _infer_cwe(finding: Mapping[str, Any]) -> str | None:
    explicit = normalize_cwe_id(finding.get("cwe_id"))
    if explicit:
        return explicit
    for field in ("vulnerability_type", "issue_type", "title"):
        text = str(finding.get(field) or "").strip().lower()
        if not text:
            continue
        for token, cwe in _VULN_TYPE_TO_CWE:
            if token in text:
                return cwe
    return None


def map_cwe_to_owasp(cwe_id: str | None) -> tuple[str, str]:
    """Map a CWE identifier to its OWASP Top 10 (2021) `(id, name)` tuple."""
    norm = normalize_cwe_id(cwe_id)
    if not norm:
        return _UNCATEGORIZED_OWASP
    return _CWE_TO_OWASP.get(norm, _UNCATEGORIZED_OWASP)


def _norm_severity(value: Any) -> str:
    sev = str(value or "info").strip().lower()
    if sev in _SEVERITY_RANK:
        return sev
    if sev in {"error", "severe"}:
        return "high"
    if sev in {"warn", "warning", "moderate"}:
        return "medium"
    return "info"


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


def build_compliance_matrix(
    findings: Sequence[Mapping[str, Any]],
    *,
    repo_stats: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute OWASP Top 10 (2021), CWE Top 25 (2024), severity, and Dual-Proof counts."""
    owasp_counts: dict[str, int] = dict.fromkeys(OWASP_2021_CATEGORIES, 0)
    severity_counts: dict[str, int] = dict.fromkeys(_SEVERITY_ORDER, 0)
    cwe_counts: dict[str, int] = {}
    dual_proof_verified = 0
    dp_by_id = _build_dual_proof_index(repo_stats)

    for finding in findings:
        sev = _norm_severity(finding.get("severity"))
        severity_counts[sev] += 1

        cwe = _infer_cwe(finding)
        owasp_id, _ = map_cwe_to_owasp(cwe)
        owasp_counts[owasp_id] = owasp_counts.get(owasp_id, 0) + 1

        if cwe and cwe in CWE_TOP_25_2024:
            cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1

        if _extract_dual_proof_outcome(finding, dp_by_id) == "VERIFIED_FIX":
            dual_proof_verified += 1

    cwe_top25_hits = sorted(
        (
            {
                "cwe_id": cwe,
                "rank": CWE_TOP_25_2024[cwe][0],
                "label": CWE_TOP_25_2024[cwe][1],
                "count": count,
            }
            for cwe, count in cwe_counts.items()
        ),
        key=lambda item: item["rank"],
    )

    if dual_proof_verified == 0 and isinstance(repo_stats, Mapping):
        dp_summary = repo_stats.get("dual_proof_summary")
        if isinstance(dp_summary, Mapping):
            raw_count = dp_summary.get("verified_fix")
            if isinstance(raw_count, int) and raw_count > 0:
                dual_proof_verified = raw_count

    return {
        "owasp_counts": owasp_counts,
        "cwe_top25_hits": cwe_top25_hits,
        "severity_counts": severity_counts,
        "dual_proof_verified_count": dual_proof_verified,
    }


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _safe_redact(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    return redact_secrets(text)


def _safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for inline <script type='application/json'> embedding."""
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("</", "<\\/")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _truncate(text: str, limit: int) -> str:
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    return clean[: max(1, limit - 1)] + "…"


def _parse_json_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw.strip().startswith("["):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def _edge_style(kind: str) -> tuple[str, bool]:
    norm = (kind or "direct").strip().lower()
    if norm in _EDGE_COLORS:
        return _EDGE_COLORS[norm]
    for prefix, style in _EDGE_COLORS.items():
        if prefix in norm:
            return style
    return ("#a4957e", False)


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

    parts = [
        f'<svg class="dag-svg" role="img" aria-label="{_esc(title)}" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        "<defs>",
    ]
    used_colors: dict[str, str] = {}
    for node in nodes:
        color, _ = _edge_style(node.get("kind", "direct"))
        if color not in used_colors:
            marker_id = f"arr-{svg_id}-{len(used_colors)}"
            used_colors[color] = marker_id
            parts.append(
                f'<marker id="{_esc(marker_id)}" viewBox="0 0 10 10" refX="9" refY="5" '
                f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
                f'<path d="M0 1 L10 5 L0 9 z" fill="{_esc(color)}"/></marker>'
            )
    parts.append("</defs>")

    for idx, node in enumerate(nodes):
        x = pad_x + idx * (node_w + gap_x)
        y = pad_y
        kind = node.get("kind", "direct")
        label = _truncate(node.get("label", "node"), 26)
        loc = _truncate(node.get("loc", ""), 30)
        color, dashed = _edge_style(kind)

        if idx > 0:
            prev_x = pad_x + (idx - 1) * (node_w + gap_x) + node_w
            mid_y = y + node_h / 2
            marker_id = used_colors[color]
            dash_attr = ' stroke-dasharray="5 3"' if dashed else ""
            parts.append(
                f'<line x1="{prev_x}" y1="{mid_y:.1f}" x2="{x - 2}" y2="{mid_y:.1f}" '
                f'stroke="{_esc(color)}" stroke-width="2"{dash_attr} '
                f'marker-end="url(#{_esc(marker_id)})"/>'
            )
            edge_label = _truncate(kind.replace("_", " "), 20)
            parts.append(
                f'<text x="{(prev_x + x) / 2:.1f}" y="{mid_y - 8:.1f}" '
                f'text-anchor="middle" fill="{_esc(color)}" '
                f'font-size="9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
                f"{_esc(edge_label)}</text>"
            )

        border_color = color
        badge_text = _truncate(kind.replace("_", " ").upper(), 18)
        parts.append(
            f'<rect x="{x}" y="{y}" width="{node_w}" height="{node_h}" rx="5" '
            f'fill="#171411" stroke="{_esc(border_color)}" stroke-width="1.25"/>'
        )
        parts.append(
            f'<rect x="{x}" y="{y}" width="4" height="{node_h}" rx="2" '
            f'fill="{_esc(border_color)}"/>'
        )
        parts.append(
            f'<text x="{x + 12}" y="{y + 17}" fill="{_esc(border_color)}" '
            f'font-size="8.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(badge_text)}</text>'
        )
        parts.append(
            f'<text x="{x + 12}" y="{y + 35}" fill="#f2eadc" font-size="11.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(label)}</text>'
        )
        parts.append(
            f'<text x="{x + 12}" y="{y + 51}" fill="#a4957e" font-size="9.5" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(loc)}</text>'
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

    # Mark final hop visually as sink border if last node had non-sink edge_kind while preserving edge label
    title = f"Call chain {index + 1}: {nodes[0]['label']} -> {nodes[-1]['label']}"
    return _render_attack_path_svg(nodes, svg_id=f"cc{index}", title=title)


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
    title = f"Evidence chain for finding {finding_index + 1}"
    return _render_attack_path_svg(nodes, svg_id=f"ev{finding_index}", title=title)


def _render_diff_html(diff_text: str) -> str:
    redacted = _safe_redact(diff_text)
    if not redacted.strip():
        return ""
    lines_html: list[str] = []
    for line in redacted.splitlines():
        if line.startswith("+++") or line.startswith("---"):
            cls = "diff-meta"
        elif line.startswith("@@"):
            cls = "diff-hunk"
        elif line.startswith("+"):
            cls = "diff-add"
        elif line.startswith("-"):
            cls = "diff-del"
        else:
            cls = "diff-ctx"
        lines_html.append(f'<span class="diff-line {cls}">{_esc(line)}</span>')
    return f'<pre class="diff-block"><code>{"".join(lines_html)}</code></pre>'


def _extract_optional_count(
    source: Mapping[str, Any] | None,
    keys: Sequence[str],
) -> int | None:
    if not isinstance(source, Mapping):
        return None
    for key in keys:
        val = source.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
        if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            return len(val)
    return None


def _i18n(locale: str) -> dict[str, str]:
    is_en = (locale or "").strip().lower().startswith("en")
    if is_en:
        return {
            "lang": "en",
            "title": "ShadowLens Security Audit Report",
            "subtitle": "Offline Interactive Compliance & Attack-Path Report",
            "meta_task": "Task ID",
            "meta_project": "Project",
            "meta_engine": "Engine",
            "meta_status": "Status",
            "meta_branch": "Branch / Ref",
            "meta_score": "Score",
            "meta_files": "Files Analyzed",
            "meta_generated": "Generated (UTC)",
            "kpi_total": "Active Findings",
            "kpi_dual_proof": "Dual-Proof Verified Fix",
            "kpi_top25": "CWE Top 25 Hits",
            "kpi_iac": "IaC Findings",
            "kpi_secrets": "Secret Findings",
            "sec_compliance": "OWASP Top 10 (2021) & CWE Top 25 (2024)",
            "owasp_heading": "OWASP Top 10 (2021) Distribution",
            "cwe_top25_heading": "CWE Top 25 (2024) Hits",
            "no_top25": "No CWE Top 25 (2024) weaknesses matched.",
            "sec_coverage": "Coverage Ledger",
            "cov_registered": "Registered",
            "cov_analyzed": "First-Party Analyzed",
            "cov_pending": "Pending",
            "cov_deferred": "Deferred (Budget)",
            "cov_skipped": "Skipped (gen/vendor/test/asset)",
            "sec_attack_paths": "Multi-Hop Attack Paths (Call Chains)",
            "sec_findings": "Findings",
            "filter_search": "Search title, file, CWE, code...",
            "filter_severity": "All Severities",
            "filter_owasp": "All OWASP Categories",
            "filter_cwe": "All CWEs",
            "filter_reset": "Reset Filters",
            "expand_all": "Expand All",
            "collapse_all": "Collapse All",
            "lbl_showing": "Showing",
            "lbl_of": "of",
            "no_findings": "No findings recorded for this task.",
            "no_match": "No findings match the active filters.",
            "lbl_description": "Description & Analysis",
            "lbl_preconditions": "Attack Preconditions",
            "lbl_critic": "Critic Review",
            "lbl_evidence": "Attack-Path Evidence Chain",
            "lbl_snippet": "Vulnerable Code Snippet",
            "lbl_diff": "Patch Diff / Fix Code",
            "lbl_remediation": "Remediation",
            "lbl_ai_explain": "AI Explanation",
            "lbl_verified_fix": "VERIFIED_FIX",
        }
    return {
        "lang": "zh-CN",
        "title": "ShadowLens 安全审计报告",
        "subtitle": "离线交互式合规与攻击路径报告",
        "meta_task": "任务 ID",
        "meta_project": "项目",
        "meta_engine": "引擎",
        "meta_status": "状态",
        "meta_branch": "分支 / 提交",
        "meta_score": "评分",
        "meta_files": "已分析文件",
        "meta_generated": "导出时间 (UTC)",
        "kpi_total": "有效发现",
        "kpi_dual_proof": "Dual-Proof 已验证修复",
        "kpi_top25": "CWE Top 25 命中",
        "kpi_iac": "IaC 配置发现",
        "kpi_secrets": "密钥泄露发现",
        "sec_compliance": "OWASP Top 10 (2021) 与 CWE Top 25 (2024)",
        "owasp_heading": "OWASP Top 10 (2021) 分布",
        "cwe_top25_heading": "CWE Top 25 (2024) 命中清单",
        "no_top25": "未命中 CWE Top 25 (2024) 弱点。",
        "sec_coverage": "覆盖账本 (Coverage Ledger)",
        "cov_registered": "登记文件",
        "cov_analyzed": "一方代码已分析",
        "cov_pending": "待分析",
        "cov_deferred": "预算延后",
        "cov_skipped": "跳过 (生成/依赖/测试/资源)",
        "sec_attack_paths": "多跳攻击路径 (Call Chains)",
        "sec_findings": "漏洞与问题清单",
        "filter_search": "搜索标题、文件、CWE、代码...",
        "filter_severity": "全部严重度",
        "filter_owasp": "全部 OWASP 分类",
        "filter_cwe": "全部 CWE",
        "filter_reset": "重置筛选",
        "expand_all": "全部展开",
        "collapse_all": "全部折叠",
        "lbl_showing": "显示",
        "lbl_of": "/",
        "no_findings": "此任务暂无发现记录。",
        "no_match": "当前筛选条件下没有匹配项。",
        "lbl_description": "漏洞描述与分析",
        "lbl_preconditions": "利用前提",
        "lbl_critic": "Critic 复核",
        "lbl_evidence": "攻击路径证据链",
        "lbl_snippet": "问题代码片段",
        "lbl_diff": "修复补丁 / Diff",
        "lbl_remediation": "修复建议",
        "lbl_ai_explain": "AI 解释",
        "lbl_verified_fix": "VERIFIED_FIX",
    }


def _normalize_finding_record(
    raw: Mapping[str, Any],
    idx: int,
    dp_by_id: Mapping[str, str],
    *,
    locale: str = "zh",
) -> dict[str, Any]:
    raw = apply_translation_overlay(dict(raw), locale)
    severity = _norm_severity(raw.get("severity"))
    cwe_id = _infer_cwe(raw)
    owasp_id, owasp_name = map_cwe_to_owasp(cwe_id)
    top25 = CWE_TOP_25_2024.get(cwe_id) if cwe_id else None
    file_path = str(raw.get("file_path") or "")
    line_start = (
        raw.get("line_start") if raw.get("line_start") is not None else raw.get("line_number")
    )
    line_end = raw.get("line_end")
    loc = file_path
    if line_start is not None:
        loc = f"{file_path}:{line_start}"
        if line_end is not None and line_end != line_start:
            loc = f"{loc}-{line_end}"

    title = _safe_redact(
        raw.get("title")
        or raw.get("message")
        or raw.get("vulnerability_type")
        or raw.get("issue_type")
        or f"Finding #{idx + 1}"
    )
    description = _safe_redact(raw.get("description") or raw.get("summary") or "")
    snippet = _safe_redact(raw.get("code_snippet") or "")
    fix_diff = _safe_redact(raw.get("fix_diff") or raw.get("fix_code") or "")
    remediation = _safe_redact(
        raw.get("remediation_guide") or raw.get("suggestion") or raw.get("fix_description") or ""
    )
    ai_explanation = _safe_redact(raw.get("ai_explanation") or "")
    preconditions_raw = raw.get("attack_preconditions")
    if isinstance(preconditions_raw, list):
        preconditions = _safe_redact("; ".join(str(p) for p in preconditions_raw if p))
    else:
        preconditions = _safe_redact(preconditions_raw or "")
    critic_reasoning = _safe_redact(raw.get("critic_reasoning") or "")
    critic_verdict = str(raw.get("critic_verdict") or "")
    verification_tier = str(raw.get("verification_tier") or "")
    dp_outcome = _extract_dual_proof_outcome(raw, dp_by_id) or ""
    status = str(raw.get("status") or "")

    evidence_raw = _parse_json_list(raw.get("evidence_chain"))
    evidence_steps: list[dict[str, Any]] = []
    for step in evidence_raw:
        if isinstance(step, Mapping):
            evidence_steps.append(
                {
                    "step": step.get("step"),
                    "role": str(step.get("role") or ""),
                    "file_path": str(step.get("file_path") or ""),
                    "line_start": step.get("line_start") or step.get("line"),
                    "symbol": str(step.get("symbol") or ""),
                    "code_snippet": _safe_redact(step.get("code_snippet") or ""),
                    "explanation": _safe_redact(step.get("explanation") or ""),
                }
            )

    return {
        "index": idx,
        "id": str(raw.get("id") or raw.get("finding_id") or f"f-{idx + 1}"),
        "title": title,
        "severity": severity,
        "cwe_id": cwe_id or "",
        "cwe_top25_rank": top25[0] if top25 else None,
        "cwe_top25_label": top25[1] if top25 else "",
        "owasp_id": owasp_id,
        "owasp_name": owasp_name,
        "location": loc,
        "file_path": file_path,
        "description": description,
        "snippet": snippet,
        "fix_diff": fix_diff,
        "remediation": remediation,
        "ai_explanation": ai_explanation,
        "preconditions": preconditions,
        "critic_verdict": critic_verdict,
        "critic_reasoning": critic_reasoning,
        "verification_tier": verification_tier,
        "dual_proof_outcome": dp_outcome,
        "status": status,
        "evidence_chain": evidence_steps,
    }


def _render_finding_card(item: dict[str, Any], labels: dict[str, str]) -> str:
    sev = item["severity"]
    badges = [
        f'<span class="badge sev-{_esc(sev)}">{_esc(sev.upper())}</span>',
        f'<span class="badge badge-owasp">{_esc(item["owasp_id"])} · {_esc(item["owasp_name"])}</span>',
    ]
    if item["cwe_id"]:
        cwe_label = item["cwe_id"]
        if item["cwe_top25_rank"] is not None:
            cwe_label = f"{cwe_label} · Top25 #{item['cwe_top25_rank']}"
        badges.append(f'<span class="badge badge-cwe">{_esc(cwe_label)}</span>')
    if item["dual_proof_outcome"] == "VERIFIED_FIX":
        badges.append(
            f'<span class="badge badge-verified">{_esc(labels["lbl_verified_fix"])}</span>'
        )
    elif item["verification_tier"] and item["verification_tier"] != "unverified":
        badges.append(f'<span class="badge badge-muted">{_esc(item["verification_tier"])}</span>')
    if item["critic_verdict"]:
        badges.append(f'<span class="badge badge-muted">{_esc(item["critic_verdict"])}</span>')
    if item["status"]:
        badges.append(f'<span class="badge badge-muted">{_esc(item["status"])}</span>')

    body_parts: list[str] = []
    if item["description"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_description"])}</h4>'
            f"<p>{_esc(item['description'])}</p></div>"
        )
    if item["preconditions"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_preconditions"])}</h4>'
            f"<p>{_esc(item['preconditions'])}</p></div>"
        )
    if item["critic_reasoning"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_critic"])}</h4>'
            f"<p>{_esc(item['critic_reasoning'])}</p></div>"
        )
    if item["evidence_chain"]:
        svg = _render_evidence_chain_dag(item["evidence_chain"], item["index"])
        steps_html: list[str] = []
        for s_idx, step in enumerate(item["evidence_chain"]):
            s_role = step.get("role") or "step"
            s_loc = step.get("file_path") or ""
            if step.get("line_start"):
                s_loc = f"{s_loc}:{step['line_start']}"
            if step.get("symbol"):
                s_loc = f"{s_loc} ({step['symbol']})"
            step_snip = (
                f'<pre class="code-block"><code>{_esc(step["code_snippet"])}</code></pre>'
                if step.get("code_snippet")
                else ""
            )
            step_expl = (
                f'<p class="muted-note">{_esc(step["explanation"])}</p>'
                if step.get("explanation")
                else ""
            )
            steps_html.append(
                f'<li class="ev-step"><div class="ev-step-head">'
                f'<span class="badge badge-muted">#{s_idx + 1} {_esc(s_role)}</span>'
                f'<span class="mono">{_esc(s_loc)}</span></div>'
                f"{step_expl}{step_snip}</li>"
            )
        body_parts.append(
            f'<details class="sub-details" open><summary>{_esc(labels["lbl_evidence"])}</summary>'
            f'<div class="dag-scroll">{svg}</div>'
            f'<ol class="ev-list">{"".join(steps_html)}</ol></details>'
        )
    if item["snippet"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{_esc(labels["lbl_snippet"])}</summary>'
            f'<pre class="code-block"><code>{_esc(item["snippet"])}</code></pre></details>'
        )
    if item["fix_diff"]:
        body_parts.append(
            f'<details class="sub-details" open><summary>{_esc(labels["lbl_diff"])}</summary>'
            f"{_render_diff_html(item['fix_diff'])}</details>"
        )
    if item["remediation"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{_esc(labels["lbl_remediation"])}</h4>'
            f"<p>{_esc(item['remediation'])}</p></div>"
        )
    if item["ai_explanation"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{_esc(labels["lbl_ai_explain"])}</summary>'
            f'<pre class="code-block"><code>{_esc(item["ai_explanation"])}</code></pre></details>'
        )

    return (
        f'<article class="finding-card sev-border-{_esc(sev)}" data-idx="{item["index"]}" '
        f'data-severity="{_esc(sev)}" data-owasp="{_esc(item["owasp_id"])}" '
        f'data-cwe="{_esc(item["cwe_id"])}">'
        f'<details class="finding-details" open>'
        f'<summary class="finding-head">'
        f'<div class="finding-title-row">'
        f'<span class="finding-title">{_esc(item["title"])}</span>'
        f'<span class="finding-loc mono">{_esc(item["location"])}</span>'
        f"</div>"
        f'<div class="badge-row">{"".join(badges)}</div>'
        f"</summary>"
        f'<div class="finding-body">{"".join(body_parts)}</div>'
        f"</details></article>"
    )


def generate_interactive_html_report(
    task: Mapping[str, Any],
    findings: Sequence[Mapping[str, Any]],
    *,
    repo_stats: Mapping[str, Any] | None = None,
    locale: str = "zh",
) -> str:
    """Generate a self-contained offline interactive HTML security report."""
    labels = _i18n(locale)
    stats = repo_stats if isinstance(repo_stats, Mapping) else task.get("repo_stats")
    if not isinstance(stats, Mapping):
        stats = {}
    dp_by_id = _build_dual_proof_index(stats)
    matrix = build_compliance_matrix(findings, repo_stats=stats)

    normalized = [
        _normalize_finding_record(f, idx, dp_by_id, locale=locale) for idx, f in enumerate(findings)
    ]
    normalized.sort(key=lambda item: (_SEVERITY_RANK.get(item["severity"], 9), item["index"]))
    for new_idx, item in enumerate(normalized):
        item["index"] = new_idx

    task_id = str(task.get("id") or "")
    project_name = str(task.get("project_name") or task.get("project") or "ShadowLens Project")
    engine_ver = str(task.get("engine_version") or "scan")
    engine_mode = str(task.get("engine_mode") or "standard")
    audit_profile = str(task.get("audit_profile") or "")
    engine_label = f"{engine_ver} / {engine_mode}" + (
        f" ({audit_profile})" if audit_profile else ""
    )
    status = str(task.get("status") or "completed")
    branch_ref = str(task.get("branch_name") or task.get("commit_sha") or "-")
    score_val = task.get("security_score")
    if score_val is None:
        score_val = task.get("quality_score")
    score_str = f"{float(score_val):.1f}/100" if isinstance(score_val, (int, float)) else "-"
    analyzed = task.get("analyzed_files")
    if analyzed is None:
        analyzed = task.get("scanned_files")
    total_files = task.get("total_files")
    files_str = (
        f"{analyzed}/{total_files}" if analyzed is not None and total_files else str(analyzed or 0)
    )
    generated_at = datetime.now(UTC).isoformat()

    recon_summary = (
        stats.get("recon_summary") if isinstance(stats.get("recon_summary"), Mapping) else None
    )
    iac_count = _extract_optional_count(stats, ("iac_findings_count", "iac_findings"))
    if iac_count is None:
        iac_count = _extract_optional_count(recon_summary, ("iac_findings_count", "iac_findings"))
    if iac_count is None:
        iac_count = _extract_optional_count(task, ("iac_findings_count", "iac_findings"))

    secret_count = _extract_optional_count(stats, ("secret_findings_count", "secret_findings"))
    if secret_count is None:
        secret_count = _extract_optional_count(
            recon_summary, ("secret_findings_count", "secret_findings")
        )
    if secret_count is None:
        secret_count = _extract_optional_count(task, ("secret_findings_count", "secret_findings"))

    kpi_cards = [
        ("kpi-total", labels["kpi_total"], str(len(normalized)), "accent"),
        (
            "kpi-crit",
            "CRITICAL / HIGH",
            f"{matrix['severity_counts']['critical']} / {matrix['severity_counts']['high']}",
            "critical",
        ),
        (
            "kpi-med",
            "MEDIUM / LOW",
            f"{matrix['severity_counts']['medium']} / {matrix['severity_counts']['low']}",
            "medium",
        ),
        ("kpi-dp", labels["kpi_dual_proof"], str(matrix["dual_proof_verified_count"]), "verified"),
        ("kpi-t25", labels["kpi_top25"], str(len(matrix["cwe_top25_hits"])), "brass"),
    ]
    if iac_count is not None:
        kpi_cards.append(("kpi-iac", labels["kpi_iac"], str(iac_count), "brass"))
    if secret_count is not None:
        kpi_cards.append(("kpi-sec", labels["kpi_secrets"], str(secret_count), "critical"))

    kpis_html = "".join(
        f'<div class="kpi-card kpi-{_esc(tone)}" id="{_esc(cid)}">'
        f'<div class="kpi-label">{_esc(lbl)}</div>'
        f'<div class="kpi-value mono">{_esc(val)}</div></div>'
        for cid, lbl, val, tone in kpi_cards
    )

    max_owasp = max(matrix["owasp_counts"].values(), default=0) or 1
    owasp_rows: list[str] = []
    for cat_id, cat_count in matrix["owasp_counts"].items():
        cat_name = OWASP_2021_CATEGORIES.get(cat_id, "Uncategorized")
        pct = (cat_count / max_owasp) * 100 if cat_count else 0
        owasp_rows.append(
            f'<div class="owasp-row{" owasp-hit" if cat_count else ""}">'
            f'<span class="owasp-id mono">{_esc(cat_id)}</span>'
            f'<span class="owasp-name">{_esc(cat_name)}</span>'
            f'<div class="owasp-bar-track"><div class="owasp-bar-fill" style="width:{pct:.1f}%"></div></div>'
            f'<span class="owasp-count mono">{cat_count}</span></div>'
        )

    if matrix["cwe_top25_hits"]:
        top25_html = "".join(
            f'<span class="top25-pill">'
            f'<span class="mono rank">#{hit["rank"]}</span> '
            f'<span class="mono">{_esc(hit["cwe_id"])}</span> '
            f"<span>{_esc(hit['label'])}</span> "
            f'<strong class="mono">({hit["count"]})</strong></span>'
            for hit in matrix["cwe_top25_hits"]
        )
    else:
        top25_html = f'<p class="muted-note">{_esc(labels["no_top25"])}</p>'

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
            f'<section class="panel"><h2 class="section-title">{_esc(labels["sec_coverage"])}</h2>'
            f'<div class="coverage-grid">'
            f'<div class="cov-item"><span class="cov-label">{_esc(labels["cov_registered"])}</span>'
            f'<span class="cov-val mono">{_esc(ledger.get("total_registered", 0))}</span></div>'
            f'<div class="cov-item"><span class="cov-label">{_esc(labels["cov_analyzed"])}</span>'
            f'<span class="cov-val mono">{_esc(ledger.get("first_party_analyzed", 0))}</span></div>'
            f'<div class="cov-item"><span class="cov-label">{_esc(labels["cov_pending"])}</span>'
            f'<span class="cov-val mono">{_esc(ledger.get("first_party_pending", 0))}</span></div>'
            f'<div class="cov-item"><span class="cov-label">{_esc(labels["cov_deferred"])}</span>'
            f'<span class="cov-val mono">{_esc(ledger.get("deferred_by_budget", 0))}</span></div>'
            f'<div class="cov-item"><span class="cov-label">{_esc(labels["cov_skipped"])}</span>'
            f'<span class="cov-val mono">{skipped_total} ({_esc(skipped_detail)})</span></div>'
            f"</div></section>"
        )

    call_chains = stats.get("call_chains")
    attack_paths_section = ""
    if isinstance(call_chains, Sequence) and not isinstance(call_chains, (str, bytes)):
        chain_cards: list[str] = []
        for idx, chain in enumerate(call_chains[:30]):
            if not isinstance(chain, Mapping):
                continue
            svg = _render_call_chain_dag(chain, idx)
            if not svg:
                continue
            chain_cwe = normalize_cwe_id(chain.get("cwe_id"))
            chain_sev = _norm_severity(chain.get("severity"))
            ep = str(chain.get("entrypoint_label") or chain.get("entrypoint_file") or "")
            sink = str(chain.get("sink_label") or chain.get("sink_file") or "")
            hops_n = chain.get("hop_count") or len(chain.get("hops") or [])
            cwe_badge = (
                f'<span class="badge badge-cwe">{_esc(chain_cwe)}</span>' if chain_cwe else ""
            )
            chain_cards.append(
                f'<div class="chain-card">'
                f'<div class="chain-head">'
                f'<span class="badge sev-{_esc(chain_sev)}">{_esc(chain_sev.upper())}</span>'
                f"{cwe_badge}"
                f'<span class="mono chain-route">{_esc(ep)} → {_esc(sink)}</span>'
                f'<span class="badge badge-muted">{_esc(hops_n)} hops</span></div>'
                f'<div class="dag-scroll">{svg}</div></div>'
            )
        if chain_cards:
            attack_paths_section = (
                f'<section class="panel"><h2 class="section-title">{_esc(labels["sec_attack_paths"])}</h2>'
                f'<div class="legend-row">'
                f'<span class="legend-item"><i style="background:#f6751f"></i>entrypoint/source</span>'
                f'<span class="legend-item"><i style="background:#a4957e"></i>direct</span>'
                f'<span class="legend-item"><i style="background:#c084fc"></i>polymorphic</span>'
                f'<span class="legend-item"><i style="background:#38bdf8"></i>di_binding</span>'
                f'<span class="legend-item"><i style="background:#fbbf24"></i>middleware</span>'
                f'<span class="legend-item"><i style="background:#34d399"></i>event/async</span>'
                f'<span class="legend-item"><i style="background:#94a3b8"></i>ambiguous</span>'
                f'<span class="legend-item"><i style="background:#f46c81"></i>sink</span>'
                f"</div>"
                f"{''.join(chain_cards)}</section>"
            )

    findings_html = (
        "".join(_render_finding_card(item, labels) for item in normalized)
        if normalized
        else f'<div class="empty-state">{_esc(labels["no_findings"])}</div>'
    )

    embedded_payload = {
        "task_id": task_id,
        "project_name": project_name,
        "locale": labels["lang"],
        "compliance": matrix,
        "labels": {
            "showing": labels["lbl_showing"],
            "of": labels["lbl_of"],
            "no_match": labels["no_match"],
            "all_owasp": labels["filter_owasp"],
            "all_cwe": labels["filter_cwe"],
        },
        "findings": [
            {
                "index": item["index"],
                "id": item["id"],
                "title": item["title"],
                "severity": item["severity"],
                "owasp_id": item["owasp_id"],
                "owasp_name": item["owasp_name"],
                "cwe_id": item["cwe_id"],
                "location": item["location"],
                "search_text": " ".join(
                    (
                        item["title"],
                        item["file_path"],
                        item["description"],
                        item["cwe_id"],
                        item["owasp_id"],
                        item["owasp_name"],
                        item["remediation"],
                        item["snippet"],
                    )
                ).lower(),
            }
            for item in normalized
        ],
    }
    safe_json = _safe_json_for_script(embedded_payload)

    return f"""<!DOCTYPE html>
<html lang="{_esc(labels["lang"])}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(labels["title"])} · {_esc(project_name)}</title>
<style>
:root {{
  --bg: #0b0a09;
  --surface: #141210;
  --surface-raised: #1c1916;
  --border: #2f2821;
  --border-strong: #5c4a35;
  --ink: #f2eadc;
  --muted: #a4957e;
  --accent: #f6751f;
  --brass: #c59e62;
  --crit: #f46c81;
  --high: #f78d54;
  --med: #f3c458;
  --low: #7bb8ec;
  --info: #a89f91;
  --verified: #64c48f;
  --diff-add-bg: #13251a;
  --diff-del-bg: #291418;
}}
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0; padding: 0;
  background: var(--bg); color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Noto Sans SC", sans-serif;
  line-height: 1.5; font-size: 14px;
}}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
.shell {{ max-width: 1220px; margin: 0 auto; padding: 28px 20px 64px; }}
.masthead {{
  border: 1px solid var(--border);
  border-top: 2px solid var(--accent);
  background: var(--surface);
  padding: 20px 24px;
  border-radius: 6px;
  margin-bottom: 18px;
}}
.brand-kicker {{
  font-size: 11px; letter-spacing: 0.16em; text-transform: uppercase;
  color: var(--brass); margin-bottom: 6px;
}}
.masthead h1 {{ margin: 0 0 4px; font-size: 24px; font-weight: 700; color: var(--ink); }}
.masthead .subtitle {{ margin: 0 0 14px; color: var(--muted); font-size: 13px; }}
.meta-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 10px 16px; border-top: 1px solid var(--border); padding-top: 12px;
}}
.meta-item {{ display: flex; flex-direction: column; gap: 2px; }}
.meta-label {{ font-size: 10px; text-transform: uppercase; letter-spacing: 0.1em; color: var(--muted); }}
.meta-value {{ font-size: 12.5px; color: var(--ink); word-break: break-all; }}
.kpi-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px; margin-bottom: 18px;
}}
.kpi-card {{
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 6px; padding: 14px 16px;
}}
.kpi-accent {{ border-left: 3px solid var(--accent); }}
.kpi-critical {{ border-left: 3px solid var(--crit); }}
.kpi-medium {{ border-left: 3px solid var(--med); }}
.kpi-verified {{ border-left: 3px solid var(--verified); }}
.kpi-brass {{ border-left: 3px solid var(--brass); }}
.kpi-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; }}
.kpi-value {{ font-size: 22px; font-weight: 700; margin-top: 4px; color: var(--ink); }}
.panel {{
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 6px; padding: 18px 20px; margin-bottom: 18px;
}}
.section-title {{
  margin: 0 0 14px; font-size: 14px; text-transform: uppercase;
  letter-spacing: 0.1em; color: var(--brass);
  border-bottom: 1px solid var(--border); padding-bottom: 8px;
}}
.sub-heading {{ margin: 12px 0 8px; font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
.compliance-grid {{ display: grid; grid-template-columns: 1.5fr 1fr; gap: 20px; }}
@media (max-width: 820px) {{ .compliance-grid {{ grid-template-columns: 1fr; }} }}
.owasp-row {{
  display: grid; grid-template-columns: 74px 1fr 110px 32px;
  gap: 8px; align-items: center; padding: 4px 0; font-size: 12px; color: var(--muted);
}}
.owasp-hit {{ color: var(--ink); }}
.owasp-bar-track {{ height: 7px; background: var(--surface-raised); border-radius: 2px; overflow: hidden; border: 1px solid var(--border); }}
.owasp-bar-fill {{ height: 100%; background: var(--accent); }}
.owasp-count {{ text-align: right; font-weight: 600; }}
.top25-wrap {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.top25-pill {{
  background: var(--surface-raised); border: 1px solid var(--border-strong);
  border-radius: 3px; padding: 4px 8px; font-size: 11.5px; color: var(--ink);
}}
.top25-pill .rank {{ color: var(--accent); font-weight: 700; }}
.coverage-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }}
.cov-item {{
  background: var(--surface-raised); border: 1px solid var(--border);
  border-radius: 4px; padding: 10px 12px; display: flex; flex-direction: column;
}}
.cov-label {{ font-size: 11px; color: var(--muted); }}
.cov-val {{ font-size: 16px; font-weight: 600; color: var(--ink); margin-top: 2px; }}
.legend-row {{ display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 12px; font-size: 11px; color: var(--muted); }}
.legend-item {{ display: inline-flex; align-items: center; gap: 5px; }}
.legend-item i {{ display: inline-block; width: 10px; height: 3px; border-radius: 1px; }}
.chain-card {{
  border: 1px solid var(--border); background: var(--surface-raised);
  border-radius: 5px; padding: 10px 12px; margin-bottom: 10px;
}}
.chain-head {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; }}
.chain-route {{ font-size: 12px; color: var(--ink); }}
.dag-scroll {{ overflow-x: auto; padding: 4px 0; }}
.dag-svg {{ display: block; max-width: none; height: auto; }}
.toolbar {{
  display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
  margin-bottom: 14px; padding-bottom: 12px; border-bottom: 1px solid var(--border);
}}
.toolbar input, .toolbar select, .toolbar button {{
  background: var(--surface-raised); color: var(--ink);
  border: 1px solid var(--border-strong); border-radius: 4px;
  padding: 6px 10px; font-size: 12.5px; font-family: inherit;
}}
.toolbar input {{ flex: 1 1 220px; min-width: 180px; }}
.toolbar button {{ cursor: pointer; }}
.toolbar button:hover {{ border-color: var(--accent); color: var(--accent); }}
.match-counter {{ margin-left: auto; font-size: 12px; color: var(--muted); }}
.finding-card {{
  border: 1px solid var(--border); border-radius: 5px;
  background: var(--surface-raised); margin-bottom: 12px; overflow: hidden;
}}
.finding-card[hidden] {{ display: none; }}
.sev-border-critical {{ border-left: 3px solid var(--crit); }}
.sev-border-high {{ border-left: 3px solid var(--high); }}
.sev-border-medium {{ border-left: 3px solid var(--med); }}
.sev-border-low {{ border-left: 3px solid var(--low); }}
.sev-border-info {{ border-left: 3px solid var(--info); }}
.finding-head {{ list-style: none; padding: 12px 14px; cursor: pointer; display: block; }}
.finding-head::-webkit-details-marker {{ display: none; }}
.finding-title-row {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; align-items: baseline; }}
.finding-title {{ font-weight: 600; font-size: 14px; color: var(--ink); }}
.finding-loc {{ font-size: 12px; color: var(--muted); word-break: break-all; }}
.badge-row {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
.badge {{
  display: inline-block; font-size: 10.5px; padding: 2px 7px; border-radius: 2px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  border: 1px solid var(--border-strong); color: var(--ink); background: var(--surface);
}}
.sev-critical {{ color: var(--crit); border-color: var(--crit); }}
.sev-high {{ color: var(--high); border-color: var(--high); }}
.sev-medium {{ color: var(--med); border-color: var(--med); }}
.sev-low {{ color: var(--low); border-color: var(--low); }}
.sev-info {{ color: var(--info); border-color: var(--info); }}
.badge-owasp {{ color: var(--brass); border-color: #5a4930; }}
.badge-cwe {{ color: var(--accent); border-color: #6a3d1c; }}
.badge-verified {{ color: var(--verified); border-color: var(--verified); background: var(--diff-add-bg); font-weight: 700; }}
.badge-muted {{ color: var(--muted); }}
.finding-body {{ padding: 0 14px 14px; border-top: 1px solid var(--border); }}
.detail-block {{ margin-top: 10px; }}
.detail-block h4 {{ margin: 0 0 4px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--brass); }}
.detail-block p {{ margin: 0; white-space: pre-wrap; word-break: break-word; color: var(--ink); font-size: 13px; }}
.sub-details {{ margin-top: 10px; border: 1px solid var(--border); border-radius: 4px; background: var(--surface); padding: 8px 10px; }}
.sub-details summary {{ cursor: pointer; font-size: 12px; font-weight: 600; color: var(--brass); }}
.code-block, .diff-block {{
  margin: 8px 0 0; padding: 10px 12px; background: #0a0908;
  border: 1px solid var(--border); border-radius: 4px;
  overflow-x: auto; font-size: 12px; line-height: 1.45;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  white-space: pre;
}}
.diff-line {{ display: block; padding: 0 4px; }}
.diff-add {{ background: var(--diff-add-bg); color: var(--verified); }}
.diff-del {{ background: var(--diff-del-bg); color: var(--crit); }}
.diff-hunk {{ color: var(--low); }}
.diff-meta {{ color: var(--muted); }}
.ev-list {{ list-style: none; padding: 0; margin: 8px 0 0; display: flex; flex-direction: column; gap: 8px; }}
.ev-step {{ border-top: 1px dashed var(--border); padding-top: 8px; }}
.ev-step-head {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; font-size: 12px; }}
.muted-note {{ color: var(--muted); font-size: 12px; margin: 4px 0; }}
.empty-state {{
  padding: 24px; text-align: center; color: var(--muted);
  border: 1px dashed var(--border-strong); border-radius: 5px;
}}
@media print {{
  :root {{
    --bg: #ffffff; --surface: #ffffff; --surface-raised: #f8f8f7;
    --border: #d4d4d0; --border-strong: #9e9e98;
    --ink: #111111; --muted: #555550;
    --accent: #b84a00; --brass: #6e5018;
    --crit: #a40e26; --high: #b04600; --med: #8a5a00; --low: #0958a8;
    --verified: #116329; --diff-add-bg: #e6ffec; --diff-del-bg: #ffebe9;
  }}
  .toolbar {{ display: none !important; }}
  .shell {{ max-width: none; padding: 0; }}
  .finding-card {{ break-inside: avoid; page-break-inside: avoid; }}
  .finding-card[hidden] {{ display: block !important; }}
  details > * {{ display: block !important; }}
  .code-block, .diff-block {{ background: #f6f6f4; white-space: pre-wrap; }}
  .dag-svg rect[fill="#171411"] {{ fill: #f5f5f3; }}
  .dag-svg text[fill="#f2eadc"] {{ fill: #111111; }}
}}
</style>
</head>
<body>
<main class="shell">
  <header class="masthead">
    <div class="brand-kicker">SHADOWLENS // OFFLINE SECURITY REPORT</div>
    <h1>{_esc(labels["title"])}</h1>
    <p class="subtitle">{_esc(labels["subtitle"])}</p>
    <div class="meta-grid">
      <div class="meta-item"><span class="meta-label">{_esc(labels["meta_project"])}</span><span class="meta-value">{_esc(project_name)}</span></div>
      <div class="meta-item"><span class="meta-label">{_esc(labels["meta_task"])}</span><span class="meta-value mono">{_esc(task_id)}</span></div>
      <div class="meta-item"><span class="meta-label">{_esc(labels["meta_engine"])}</span><span class="meta-value mono">{_esc(engine_label)}</span></div>
      <div class="meta-item"><span class="meta-label">{_esc(labels["meta_status"])}</span><span class="meta-value mono">{_esc(status)}</span></div>
      <div class="meta-item"><span class="meta-label">{_esc(labels["meta_branch"])}</span><span class="meta-value mono">{_esc(branch_ref)}</span></div>
      <div class="meta-item"><span class="meta-label">{_esc(labels["meta_score"])}</span><span class="meta-value mono">{_esc(score_str)}</span></div>
      <div class="meta-item"><span class="meta-label">{_esc(labels["meta_files"])}</span><span class="meta-value mono">{_esc(files_str)}</span></div>
      <div class="meta-item"><span class="meta-label">{_esc(labels["meta_generated"])}</span><span class="meta-value mono">{_esc(generated_at)}</span></div>
    </div>
  </header>

  <section class="kpi-grid">{kpis_html}</section>

  <section class="panel">
    <h2 class="section-title">{_esc(labels["sec_compliance"])}</h2>
    <div class="compliance-grid">
      <div>
        <h3 class="sub-heading">{_esc(labels["owasp_heading"])}</h3>
        {"".join(owasp_rows)}
      </div>
      <div>
        <h3 class="sub-heading">{_esc(labels["cwe_top25_heading"])}</h3>
        <div class="top25-wrap">{top25_html}</div>
      </div>
    </div>
  </section>

  {coverage_section}
  {attack_paths_section}

  <section class="panel">
    <h2 class="section-title">{_esc(labels["sec_findings"])}</h2>
    <div class="toolbar" id="filter-toolbar">
      <input type="search" id="filter-search" placeholder="{_esc(labels["filter_search"])}" aria-label="{_esc(labels["filter_search"])}">
      <select id="filter-severity" aria-label="{_esc(labels["filter_severity"])}">
        <option value="">{_esc(labels["filter_severity"])}</option>
        <option value="critical">CRITICAL</option>
        <option value="high">HIGH</option>
        <option value="medium">MEDIUM</option>
        <option value="low">LOW</option>
        <option value="info">INFO</option>
      </select>
      <select id="filter-owasp" aria-label="{_esc(labels["filter_owasp"])}"></select>
      <select id="filter-cwe" aria-label="{_esc(labels["filter_cwe"])}"></select>
      <button type="button" id="btn-reset">{_esc(labels["filter_reset"])}</button>
      <button type="button" id="btn-expand">{_esc(labels["expand_all"])}</button>
      <button type="button" id="btn-collapse">{_esc(labels["collapse_all"])}</button>
      <span class="match-counter mono" id="match-counter"></span>
    </div>
    <div id="findings-container">{findings_html}</div>
    <div id="no-match-box" class="empty-state" hidden></div>
  </section>
</main>
<script id="shadowlens-data" type="application/json">{safe_json}</script>
<script>
(function () {{
  "use strict";
  var dataEl = document.getElementById("shadowlens-data");
  if (!dataEl) return;
  var payload;
  try {{
    payload = JSON.parse(dataEl.textContent || "{{}}");
  }} catch (_err) {{
    return;
  }}
  var findings = Array.isArray(payload.findings) ? payload.findings : [];
  var labels = payload.labels || {{}};
  var searchEl = document.getElementById("filter-search");
  var sevEl = document.getElementById("filter-severity");
  var owaspEl = document.getElementById("filter-owasp");
  var cweEl = document.getElementById("filter-cwe");
  var resetBtn = document.getElementById("btn-reset");
  var expandBtn = document.getElementById("btn-expand");
  var collapseBtn = document.getElementById("btn-collapse");
  var counterEl = document.getElementById("match-counter");
  var noMatchEl = document.getElementById("no-match-box");
  var container = document.getElementById("findings-container");

  function fillSelect(select, defaultLabel, items) {{
    while (select.firstChild) select.removeChild(select.firstChild);
    var defOpt = document.createElement("option");
    defOpt.value = "";
    defOpt.textContent = defaultLabel;
    select.appendChild(defOpt);
    items.forEach(function (entry) {{
      var opt = document.createElement("option");
      opt.value = entry.value;
      opt.textContent = entry.label;
      select.appendChild(opt);
    }});
  }}

  var owaspMap = {{}};
  var cweSet = {{}};
  findings.forEach(function (f) {{
    if (f.owasp_id) owaspMap[f.owasp_id] = f.owasp_name || f.owasp_id;
    if (f.cwe_id) cweSet[f.cwe_id] = true;
  }});

  fillSelect(
    owaspEl,
    labels.all_owasp || "All OWASP",
    Object.keys(owaspMap).sort().map(function (id) {{
      return {{ value: id, label: id + " · " + owaspMap[id] }};
    }})
  );
  fillSelect(
    cweEl,
    labels.all_cwe || "All CWE",
    Object.keys(cweSet).sort().map(function (cwe) {{
      return {{ value: cwe, label: cwe }};
    }})
  );

  var noMatchText = document.createElement("span");
  noMatchText.textContent = labels.no_match || "No findings match the active filters.";
  noMatchEl.appendChild(noMatchText);

  var cardByIdx = {{}};
  var cards = container.querySelectorAll(".finding-card");
  for (var i = 0; i < cards.length; i++) {{
    cardByIdx[cards[i].getAttribute("data-idx")] = cards[i];
  }}

  function applyFilters() {{
    var q = (searchEl.value || "").trim().toLowerCase();
    var sev = sevEl.value || "";
    var owasp = owaspEl.value || "";
    var cwe = cweEl.value || "";
    var visible = 0;

    findings.forEach(function (f) {{
      var ok = true;
      if (sev && f.severity !== sev) ok = false;
      if (ok && owasp && f.owasp_id !== owasp) ok = false;
      if (ok && cwe && f.cwe_id !== cwe) ok = false;
      if (ok && q && String(f.search_text || "").indexOf(q) === -1) ok = false;
      var card = cardByIdx[String(f.index)];
      if (card) card.hidden = !ok;
      if (ok) visible += 1;
    }});

    counterEl.textContent = (labels.showing || "Showing") + " " + visible + " " + (labels.of || "/") + " " + findings.length;
    noMatchEl.hidden = !(findings.length > 0 && visible === 0);
  }}

  function setAllOpen(isOpen) {{
    var allDetails = container.querySelectorAll(".finding-details");
    for (var j = 0; j < allDetails.length; j++) {{
      allDetails[j].open = isOpen;
    }}
  }}

  searchEl.addEventListener("input", applyFilters);
  sevEl.addEventListener("change", applyFilters);
  owaspEl.addEventListener("change", applyFilters);
  cweEl.addEventListener("change", applyFilters);
  resetBtn.addEventListener("click", function () {{
    searchEl.value = "";
    sevEl.value = "";
    owaspEl.value = "";
    cweEl.value = "";
    applyFilters();
  }});
  expandBtn.addEventListener("click", function () {{ setAllOpen(true); }});
  collapseBtn.addEventListener("click", function () {{ setAllOpen(false); }});
  applyFilters();
}})();
</script>
</body>
</html>
"""


__all__ = [
    "CWE_TOP_25_2024",
    "HTML_REPORT_CSP",
    "OWASP_2021_CATEGORIES",
    "build_compliance_matrix",
    "generate_interactive_html_report",
    "map_cwe_to_owasp",
    "normalize_cwe_id",
]
