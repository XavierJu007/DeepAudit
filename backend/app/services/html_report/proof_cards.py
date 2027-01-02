"""Expandable HTML finding card renderer and re-exports for proof extractors."""

from __future__ import annotations

from typing import Any

from . import _hr_attr
from .diff_and_charts import (
    _render_evidence_chain_dag,
    _render_redos_sparkline_svg,
    render_side_by_side_diff,
)
from .proof_extractors import (
    _extract_browser_live_proof as _extract_browser_live_proof,
)
from .proof_extractors import (
    _extract_external_verification as _extract_external_verification,
)
from .proof_extractors import _extract_fuzz_proof as _extract_fuzz_proof
from .proof_extractors import _extract_native_proof as _extract_native_proof
from .proof_extractors import _extract_oast_proof as _extract_oast_proof
from .proof_extractors import _extract_optional_count as _extract_optional_count
from .proof_extractors import _extract_proof_mapping as _extract_proof_mapping
from .proof_extractors import _extract_regression_summary as _extract_regression_summary
from .proof_extractors import _extract_sanitizer_proof as _extract_sanitizer_proof
from .proof_extractors import _extract_symbolic_proof as _extract_symbolic_proof
from .proof_extractors import _extract_topology_proof as _extract_topology_proof
from .proof_extractors import _normalize_finding_record as _normalize_finding_record
from .proof_extractors import _parse_chain_steps as _parse_chain_steps
from .proof_extractors import _redact_evidence_value as _redact_evidence_value
from .styles_and_scripts import (
    _esc,
    _patch_status_badge_class,
    domain_label,
)

__all__ = [
    "_extract_browser_live_proof",
    "_extract_external_verification",
    "_extract_fuzz_proof",
    "_extract_native_proof",
    "_extract_oast_proof",
    "_extract_optional_count",
    "_extract_proof_mapping",
    "_extract_regression_summary",
    "_extract_sanitizer_proof",
    "_extract_symbolic_proof",
    "_extract_topology_proof",
    "_normalize_finding_record",
    "_parse_chain_steps",
    "_redact_evidence_value",
    "_render_finding_card",
]


def _render_finding_card(item: dict[str, Any], labels: dict[str, str], locale: str) -> str:
    esc = _hr_attr("_esc", _esc)
    sev = item["severity"]
    dom = item["issue_domain"]
    is_security = dom == "security"

    meta_tokens: list[str] = [
        f'<span class="sev-text sev-{esc(sev)}">{esc(sev.upper())}</span>',
        f'<span class="meta-tok">{esc(item["priority"])}</span>',
        f'<span class="meta-tok">{esc(_hr_attr("domain_label", domain_label)(dom, locale))}</span>',
    ]
    if is_security and item["owasp_id"]:
        meta_tokens.append(f'<span class="meta-tok mono">{esc(item["owasp_id"])}</span>')
    if is_security and item["cwe_id"]:
        cwe_txt = item["cwe_id"]
        if item["cwe_top25_rank"] is not None:
            cwe_txt = f"{cwe_txt} (#{item['cwe_top25_rank']})"
        meta_tokens.append(f'<span class="meta-tok mono">{esc(cwe_txt)}</span>')
    if item["dual_proof_outcome"] == "VERIFIED_FIX":
        meta_tokens.append(
            f'<span class="meta-tok verified-text">{esc(labels["lbl_verified_fix"])}</span>'
        )
    elif item["verification_tier"] and item["verification_tier"] != "unverified":
        meta_tokens.append(f'<span class="meta-tok mono">{esc(item["verification_tier"])}</span>')
    if item["patch_status"]:
        badge_cls = _hr_attr("_patch_status_badge_class", _patch_status_badge_class)(
            item["patch_status"]
        )
        meta_tokens.append(
            f'<span class="meta-tok patch-badge {badge_cls} mono">'
            f"{esc(item['patch_status'])}</span>"
        )
    if item["critic_verdict"]:
        meta_tokens.append(f'<span class="meta-tok mono">{esc(item["critic_verdict"])}</span>')
    if item["status"]:
        meta_tokens.append(f'<span class="meta-tok mono">{esc(item["status"])}</span>')

    ext = item["external_verification"]
    if ext:
        vp_label = (
            labels["lbl_nornelle_verifypack"]
            if ext["is_nornelle"]
            else f"{ext['source']} VerifyPack"
        )
        vp_id = f" · {ext['verifypack_id']}" if ext.get("verifypack_id") else ""
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-nornelle mono">{esc(vp_label + vp_id)}</span>'
        )
    blp = item["browser_live_proof"]
    if blp.get("active"):
        blp_text = labels["lbl_browser_live_proof"]
        if blp.get("mode"):
            blp_text = f"{blp_text} · {blp['mode']}"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-browser mono">{esc(blp_text)}</span>'
        )
    sp = item["sanitizer_proof"]
    sp_verdict = sp.get("verdict") or ""
    if sp_verdict == "bypassable":
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-bypass mono">'
            f"{esc(labels['lbl_sanitizer_bypass'])}</span>"
        )
    elif sp_verdict == "sound":
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-sound mono">'
            f"{esc(labels['lbl_sanitizer_sound'])}</span>"
        )
    elif sp_verdict:
        meta_tokens.append(
            f'<span class="meta-tok pill-badge pill-sanitizer-inconclusive mono">'
            f"{esc(labels['lbl_sanitizer_inconclusive'])}</span>"
        )
    oast = item["oast_proof"]
    if oast:
        oast_proto = "/".join(oast["protocols_observed"]) if oast["protocols_observed"] else ""
        oast_lbl = f"OAST · {oast_proto}" if oast_proto else "OAST"
        if oast["verified"]:
            oast_lbl = f"{oast_lbl} ({oast['hit_count']} hits)"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge '
            f'{"pill-oast-verified" if oast["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{esc(oast_lbl)}</span>"
        )
    sym_p = item["symbolic_proof"]
    if sym_p:
        sym_status = sym_p["status"]
        sym_cls = (
            "pill-sanitizer-bypass"
            if sym_status == "sat_bypass_proven"
            else (
                "pill-sanitizer-sound"
                if sym_status == "unsat_guarded"
                else "pill-sanitizer-inconclusive"
            )
        )
        sym_lbl = f"Z3 · {sym_status}" + (f" ({sym_p['solver']})" if sym_p.get("solver") else "")
        meta_tokens.append(
            f'<span class="meta-tok pill-badge {sym_cls} mono">{esc(sym_lbl)}</span>'
        )
    nat_p = item["native_crash_proof"]
    if nat_p and (nat_p["verified"] or nat_p["crash_frames"] or nat_p["error_type"]):
        nat_lbl = f"{nat_p['sanitizer'].upper() if nat_p['sanitizer'] else 'NATIVE'}"
        if nat_p["error_type"]:
            nat_lbl = f"{nat_lbl} · {nat_p['error_type']}"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge '
            f'{"pill-native" if nat_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{esc(nat_lbl)}</span>"
        )
    redos_p = item["redos_proof"]
    if redos_p:
        tc = redos_p["timing_curve"] or {}
        r_ratio = tc.get("growth_ratio")
        r_lbl = "ReDoS"
        if tc.get("catastrophic"):
            r_lbl = (
                f"ReDoS · {r_ratio:.1f}x"
                if isinstance(r_ratio, float) and r_ratio > 0
                else "ReDoS · catastrophic"
            )
        meta_tokens.append(
            f'<span class="meta-tok pill-badge '
            f'{"pill-redos" if (redos_p["verified"] or tc.get("catastrophic")) else "pill-sanitizer-inconclusive"} mono">'
            f"{esc(r_lbl)}</span>"
        )
    fuzz_p = item.get("fuzz_proof") or {}
    if fuzz_p:
        fuzz_lbl = f"FUZZ · {fuzz_p['engine']}" if fuzz_p.get("engine") else "FUZZ"
        if fuzz_p.get("error_type"):
            fuzz_lbl = f"{fuzz_lbl} · {fuzz_p['error_type']}"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge '
            f'{"pill-native" if fuzz_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{esc(fuzz_lbl)}</span>"
        )
    topo_p = item.get("topology_proof") or {}
    if topo_p:
        topo_lbl = f"TOPO · {topo_p['scenario']}" if topo_p.get("scenario") else "TOPO"
        meta_tokens.append(
            f'<span class="meta-tok pill-badge '
            f'{"pill-oast-verified" if topo_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{esc(topo_lbl)}</span>"
        )

    actions: list[str] = []
    if item["location"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="location" '
            f'data-idx="{item["index"]}">{esc(labels["copy_loc"])}</button>'
        )
    if item["fix_diff"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="patch" '
            f'data-idx="{item["index"]}">{esc(labels["copy_patch"])}</button>'
        )
    if is_security and item["copy_curl"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="curl" '
            f'data-idx="{item["index"]}">{esc(labels["copy_curl"])}</button>'
        )
    if is_security and item["copy_burp"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="burp" '
            f'data-idx="{item["index"]}">{esc(labels["copy_burp"])}</button>'
        )
    if is_security and item["poc_text"]:
        actions.append(
            f'<button type="button" class="copy-btn" data-copy-kind="poc" '
            f'data-idx="{item["index"]}">{esc(labels["copy_poc"])}</button>'
        )

    body_parts: list[str] = []
    if actions:
        body_parts.append(f'<div class="action-bar">{"".join(actions)}</div>')

    if item["domain_metrics"] and not is_security:
        metrics_html = "".join(
            f'<div class="metric-pair"><span class="metric-k">{esc(k)}</span>'
            f'<span class="metric-v mono">{esc(v)}</span></div>'
            for k, v in item["domain_metrics"].items()
        )
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_metrics"])}</h4>'
            f'<div class="metrics-strip">{metrics_html}</div></div>'
        )

    if item["description"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_description"])}</h4>'
            f"<p>{esc(item['description'])}</p></div>"
        )
    if item["evidence_chain"]:
        svg = _hr_attr("_render_evidence_chain_dag", _render_evidence_chain_dag)(
            item["evidence_chain"], item["index"]
        )
        steps_html: list[str] = []
        for s_idx, step in enumerate(item["evidence_chain"]):
            s_role = step.get("role") or "step"
            s_loc = step.get("file_path") or ""
            if step.get("line_start"):
                s_loc = f"{s_loc}:{step['line_start']}"
            if step.get("symbol"):
                s_loc = f"{s_loc} ({step['symbol']})"
            step_snip = (
                f'<pre class="code-block"><code>{esc(step["code_snippet"])}</code></pre>'
                if step.get("code_snippet")
                else ""
            )
            step_expl = (
                f'<p class="muted-note">{esc(step["explanation"])}</p>'
                if step.get("explanation")
                else ""
            )
            hop_pills: list[str] = []
            if step.get("access_path"):
                hop_pills.append(
                    f'<span class="meta-tok pill-badge pill-access mono">'
                    f"path: {esc(step['access_path'])}</span>"
                )
            if step.get("dispatch_kind"):
                hop_pills.append(
                    f'<span class="meta-tok pill-badge pill-dispatch mono">'
                    f"{esc(step['dispatch_kind'])}</span>"
                )
            pills_html = f" {' '.join(hop_pills)}" if hop_pills else ""
            steps_html.append(
                f'<li class="ev-step"><div class="ev-step-head">'
                f'<span class="mono ev-role">#{s_idx + 1} {esc(s_role)}</span>'
                f'<span class="mono">{esc(s_loc)}</span>{pills_html}</div>'
                f"{step_expl}{step_snip}</li>"
            )
        body_parts.append(
            f'<details class="sub-details" open><summary>{esc(labels["lbl_evidence"])}</summary>'
            f'<div class="dag-scroll">{svg}</div>'
            f'<ol class="ev-list">{"".join(steps_html)}</ol></details>'
        )
    if item["fix_diff"]:
        body_parts.append(
            f'<details class="sub-details" open><summary>{esc(labels["lbl_diff"])}</summary>'
            f"{_hr_attr('render_side_by_side_diff', render_side_by_side_diff)(item['fix_diff'])}</details>"
        )
    if ext and (ext.get("summary") or ext.get("verifypack_id")):
        vp_bits = [ext["verifypack_id"], ext["summary"]]
        vp_body = " — ".join(bit for bit in vp_bits if bit)
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_external_verify"])}</h4>'
            f"<p>{esc(vp_body)}</p></div>"
        )
    if blp.get("active") and blp.get("evidence_summary"):
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_browser_evidence"])}</h4>'
            f"<p>{esc(blp['evidence_summary'])}</p></div>"
        )
    if oast:
        iso_badge = (
            '<span class="pill-badge pill-sanitizer-sound mono">Network Isolated</span>'
            if oast["network_isolated"]
            else '<span class="pill-badge pill-sanitizer-bypass mono">Not Isolated</span>'
        )
        proto_chips = "".join(
            f'<span class="meta-tok pill-badge pill-oast-proto mono">{esc(p)}</span>'
            for p in oast["protocols_observed"]
        )
        ev_rows = "".join(
            f'<li class="oast-event"><span class="mono ev-role">{esc(ev["protocol"] or "EVENT")}</span> '
            f'<span class="mono">{esc(ev["timestamp"])}</span> '
            f'<span class="mono muted-note">{esc(ev["peer"])}</span> '
            f"<span>{esc(ev['detail'])}</span></li>"
            for ev in oast["events"]
        )
        ev_html = f'<ul class="oast-timeline">{ev_rows}</ul>' if ev_rows else ""
        err_html = f'<p class="muted-note">{esc(oast["error"])}</p>' if oast["error"] else ""
        body_parts.append(
            f'<div class="proof-card proof-oast">'
            f'<div class="proof-card-head"><strong>OAST Multi-Protocol Timeline</strong>'
            f"{iso_badge}</div>"
            f'<div class="proof-kv">'
            f'<span>Token: <code class="mono">{esc(oast["token"] or "—")}</code></span>'
            f'<span>Kind: <code class="mono">{esc(oast["vuln_kind"] or "—")}</code></span>'
            f'<span>Hits: <code class="mono">{oast["hit_count"]}</code></span>'
            f'<span>Elapsed: <code class="mono">{oast["elapsed_ms"]:.1f}ms</code></span>'
            f"</div>"
            f"{f'<div class="proof-chips">{proto_chips}</div>' if proto_chips else ''}"
            f"{ev_html}{err_html}</div>"
        )
    if sym_p:
        sym_status = sym_p["status"]
        sym_cls = (
            "pill-sanitizer-bypass"
            if sym_status == "sat_bypass_proven"
            else (
                "pill-sanitizer-sound"
                if sym_status == "unsat_guarded"
                else "pill-sanitizer-inconclusive"
            )
        )
        wit_html = (
            f'<div class="proof-sub"><strong>Witness Input:</strong> '
            f'<pre class="code-block"><code>{esc(sym_p["witness_input"])}</code></pre></div>'
            if sym_p["witness_input"]
            else ""
        )
        core_html = (
            '<div class="proof-sub"><strong>Unsat Core:</strong><ul class="ev-list">'
            + "".join(f'<li><code class="mono">{esc(c)}</code></li>' for c in sym_p["unsat_core"])
            + "</ul></div>"
            if sym_p["unsat_core"]
            else ""
        )
        rsn_html = f'<p class="muted-note">{esc(sym_p["reason"])}</p>' if sym_p["reason"] else ""
        notes_html = (
            f'<p class="muted-note">{esc(" · ".join(sym_p["notes"]))}</p>' if sym_p["notes"] else ""
        )
        body_parts.append(
            f'<div class="proof-card proof-symbolic">'
            f'<div class="proof-card-head"><strong>Symbolic Constraint Proof (Z3)</strong>'
            f'<span class="pill-badge {sym_cls} mono">{esc(sym_status)}</span></div>'
            f'<div class="proof-kv">'
            f'<span>Solver: <code class="mono">{esc(sym_p["solver"] or "—")}</code></span>'
            f'<span>Sink: <code class="mono">{esc(sym_p["sink_kind"] or "—")}</code></span>'
            f'<span>Predicates: <code class="mono">{sym_p["predicates_count"]}</code></span>'
            f'<span>Elapsed: <code class="mono">{sym_p["elapsed_ms"]:.1f}ms</code></span>'
            f"</div>"
            f"{wit_html}{core_html}{rsn_html}{notes_html}</div>"
        )
    if nat_p:
        frames_html = (
            '<pre class="code-block"><code>'
            + "\n".join(esc(fr) for fr in nat_p["crash_frames"])
            + "</code></pre>"
            if nat_p["crash_frames"]
            else ""
        )
        wit_nat = (
            f'<div class="proof-sub"><strong>Witness Input:</strong> '
            f'<code class="mono">{esc(nat_p["witness_input"])}</code></div>'
            if nat_p["witness_input"]
            else ""
        )
        err_nat = f'<p class="muted-note">{esc(nat_p["error"])}</p>' if nat_p["error"] else ""
        body_parts.append(
            f'<div class="proof-card proof-native">'
            f'<div class="proof-card-head"><strong>Native Sanitizer Crash Proof</strong>'
            f'<span class="pill-badge {"pill-native" if nat_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{esc(nat_p['sanitizer'] or nat_p['mode'] or 'native')}</span></div>"
            f'<div class="proof-kv">'
            f'<span>Error Type: <code class="mono">{esc(nat_p["error_type"] or "—")}</code></span>'
            f'<span>Image: <code class="mono">{esc(nat_p["image"] or "—")}</code></span>'
            f'<span>Elapsed: <code class="mono">{nat_p["elapsed_ms"]:.1f}ms</code></span>'
            f"</div>"
            f"{wit_nat}{frames_html}{err_nat}</div>"
        )
    if redos_p:
        tc = redos_p["timing_curve"] or {}
        spark_svg = _hr_attr("_render_redos_sparkline_svg", _render_redos_sparkline_svg)(tc)
        gr = tc.get("growth_ratio")
        gr_txt = f"{gr:.2f}x" if isinstance(gr, float) else "—"
        to_txt = str(tc.get("timed_out_at")) if tc.get("timed_out_at") is not None else "—"
        cat_badge = (
            '<span class="pill-badge pill-redos mono">catastrophic</span>'
            if tc.get("catastrophic")
            else '<span class="pill-badge pill-sanitizer-inconclusive mono">non-catastrophic</span>'
        )
        body_parts.append(
            f'<div class="proof-card proof-redos">'
            f'<div class="proof-card-head"><strong>ReDoS Backtracking Timing Curve</strong>{cat_badge}</div>'
            f'<div class="proof-kv">'
            f'<span>Growth Ratio: <code class="mono">{esc(gr_txt)}</code></span>'
            f'<span>Timed Out At: <code class="mono">{esc(to_txt)}</code></span>'
            f'<span>Elapsed: <code class="mono">{redos_p["elapsed_ms"]:.1f}ms</code></span>'
            f"</div>"
            f"{spark_svg}</div>"
        )
    if fuzz_p:
        min_len_txt = (
            str(fuzz_p["minimized_len"]) if fuzz_p.get("minimized_len") is not None else "—"
        )
        crash_html = (
            f'<div class="proof-sub"><strong>Crash Input Preview:</strong> '
            f'<pre class="code-block"><code>{esc(fuzz_p["crash_input_preview"])}</code></pre></div>'
            if fuzz_p.get("crash_input_preview")
            else ""
        )
        fuzz_err_html = (
            f'<p class="muted-note">{esc(fuzz_p["error"])}</p>' if fuzz_p.get("error") else ""
        )
        body_parts.append(
            f'<div class="proof-card proof-fuzz">'
            f'<div class="proof-card-head"><strong>Coverage-Guided Fuzz Proof</strong>'
            f'<span class="pill-badge {"pill-native" if fuzz_p["verified"] else "pill-sanitizer-inconclusive"} mono">'
            f"{esc(fuzz_p.get('engine') or 'fuzzer')}</span></div>"
            f'<div class="proof-kv">'
            f'<span>Engine: <code class="mono">{esc(fuzz_p.get("engine") or "—")}</code></span>'
            f'<span>Sanitizer: <code class="mono">{esc(fuzz_p.get("sanitizer") or "—")}</code></span>'
            f'<span>Error Type: <code class="mono">{esc(fuzz_p.get("error_type") or "—")}</code></span>'
            f'<span>Minimized Len: <code class="mono">{esc(min_len_txt)}</code></span>'
            f'<span>Executions: <code class="mono">{fuzz_p.get("executions", 0)}</code></span>'
            f'<span>Coverage Edges: <code class="mono">{fuzz_p.get("coverage_edges", 0)}</code></span>'
            f"</div>"
            f"{crash_html}{fuzz_err_html}</div>"
        )
    if topo_p:
        iso_badge = (
            '<span class="pill-badge pill-sanitizer-sound mono">Network Isolated</span>'
            if topo_p.get("network_isolated")
            else '<span class="pill-badge pill-sanitizer-bypass mono">Not Isolated</span>'
        )
        services_txt = ", ".join(topo_p.get("services_started") or ()) or "—"
        ev_html = (
            f'<div class="proof-sub"><strong>Evidence:</strong> '
            f'<pre class="code-block"><code>{esc(topo_p["evidence"])}</code></pre></div>'
            if topo_p.get("evidence")
            else ""
        )
        obs_html = (
            '<ul class="ev-list">'
            + "".join(f"<li>{esc(o)}</li>" for o in topo_p.get("observations") or ())
            + "</ul>"
            if topo_p.get("observations")
            else ""
        )
        topo_err_html = (
            f'<p class="muted-note">{esc(topo_p["error"])}</p>' if topo_p.get("error") else ""
        )
        body_parts.append(
            f'<div class="proof-card proof-topology">'
            f'<div class="proof-card-head"><strong>Microservice Topology Proof</strong>'
            f"{iso_badge}</div>"
            f'<div class="proof-kv">'
            f'<span>Scenario: <code class="mono">{esc(topo_p.get("scenario") or "—")}</code></span>'
            f'<span>Services Started: <code class="mono">{esc(services_txt)}</code></span>'
            f'<span>Network Isolated: <code class="mono">{"true" if topo_p.get("network_isolated") else "false"}</code></span>'
            f"</div>"
            f"{ev_html}{obs_html}{topo_err_html}</div>"
        )
    if sp_verdict and (sp.get("reasoning") or sp.get("surviving_payloads")):
        sp_lines: list[str] = []
        if sp.get("reasoning"):
            sp_lines.append(f"<p>{esc(sp['reasoning'])}</p>")
        if sp.get("surviving_payloads"):
            pl_items = []
            for p_entry in sp["surviving_payloads"]:
                tech = f" ({esc(p_entry['technique'])})" if p_entry.get("technique") else ""
                rsn = f" — {esc(p_entry['reason'])}" if p_entry.get("reason") else ""
                pl_items.append(
                    f'<li><code class="mono">{esc(p_entry["payload"])}</code>{tech}{rsn}</li>'
                )
            sp_lines.append(
                f'<p class="muted-note"><strong>{esc(labels["lbl_surviving_payloads"])}:</strong></p>'
                f'<ul class="ev-list">{"".join(pl_items)}</ul>'
            )
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_sanitizer_evidence"])}</h4>'
            f"{''.join(sp_lines)}</div>"
        )
    if item["remediation"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_remediation"])}</h4>'
            f"<p>{esc(item['remediation'])}</p></div>"
        )
    if item["domain_metrics"] and is_security:
        metrics_html = "".join(
            f'<div class="metric-pair"><span class="metric-k">{esc(k)}</span>'
            f'<span class="metric-v mono">{esc(v)}</span></div>'
            for k, v in item["domain_metrics"].items()
        )
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_metrics"])}</h4>'
            f'<div class="metrics-strip">{metrics_html}</div></div>'
        )
    if is_security and item["preconditions"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_preconditions"])}</h4>'
            f"<p>{esc(item['preconditions'])}</p></div>"
        )
    if item["critic_reasoning"]:
        body_parts.append(
            f'<div class="detail-block"><h4>{esc(labels["lbl_critic"])}</h4>'
            f"<p>{esc(item['critic_reasoning'])}</p></div>"
        )
    if item["snippet"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{esc(labels["lbl_snippet"])}</summary>'
            f'<pre class="code-block"><code>{esc(item["snippet"])}</code></pre></details>'
        )
    if is_security and item["poc_text"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{esc(labels["lbl_poc"])}</summary>'
            f'<pre class="code-block"><code>{esc(item["poc_text"])}</code></pre></details>'
        )
    if item["ai_explanation"]:
        body_parts.append(
            f'<details class="sub-details"><summary>{esc(labels["lbl_ai_explain"])}</summary>'
            f'<pre class="code-block"><code>{esc(item["ai_explanation"])}</code></pre></details>'
        )

    return (
        f'<article class="finding-card sev-border-{esc(sev)}" id="finding-{item["index"]}" '
        f'data-idx="{item["index"]}" data-domain="{esc(dom)}" data-severity="{esc(sev)}" '
        f'data-priority="{esc(item["priority"])}" '
        f'data-tier="{esc(item["verification_tier"] or "unverified")}" '
        f'data-sources="{esc(" ".join(item["verification_sources"]))}" '
        f'data-patch-status="{esc(item["patch_status"])}" '
        f'data-has-nornelle="{"true" if item["has_nornelle_verifypack"] else "false"}" '
        f'data-has-browser-proof="{"true" if item["has_browser_proof"] else "false"}" '
        f'data-sanitizer-verdict="{esc(sp_verdict)}" '
        f'data-owasp="{esc(item["owasp_id"])}" data-cwe="{esc(item["cwe_id"])}">'
        f'<details class="finding-details" open>'
        f'<summary class="finding-head">'
        f'<div class="finding-title-row">'
        f'<span class="finding-title">{esc(item["title"])}</span>'
        f'<span class="finding-loc mono">{esc(item["location"])}</span>'
        f"</div>"
        f'<div class="meta-line">{" · ".join(meta_tokens)}</div>'
        f"</summary>"
        f'<div class="finding-body">{"".join(body_parts)}</div>'
        f"</details></article>"
    )
