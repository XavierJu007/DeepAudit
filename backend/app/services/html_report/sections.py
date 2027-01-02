"""Optional section renderers (SCA, coverage ledger, attack paths) for HTML reports."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from . import _hr_attr
from .diff_and_charts import _render_call_chain_dag
from .styles_and_scripts import _esc, norm_severity, normalize_cwe_id, safe_redact

__all__ = [
    "_render_attack_paths_section",
    "_render_coverage_section",
    "_render_sca_section",
]


def _ledger_int(ledger: Mapping[str, Any], key: str) -> int:
    raw_v = ledger.get(key)
    if isinstance(raw_v, bool) or raw_v is None:
        return 0
    if isinstance(raw_v, int):
        return max(0, raw_v)
    if isinstance(raw_v, float):
        return max(0, int(raw_v)) if math.isfinite(raw_v) else 0
    if isinstance(raw_v, str):
        s = raw_v.strip()
        if s.isascii() and s.isdigit() and len(s) <= 9:
            return int(s)
    return 0


def _render_sca_section(sca: Mapping[str, Any] | None, labels: Mapping[str, str]) -> str:
    if sca is None:
        return ""
    esc = _hr_attr("_esc", _esc)
    redact = _hr_attr("safe_redact", safe_redact)
    norm_sev = _hr_attr("norm_severity", norm_severity)
    total_v = max(
        1, sca["reachable_confirmed"] + sca["imported_only"] + sca["unreachable_dependency"]
    )
    r_pct = sca["reachable_confirmed"] / total_v * 100
    i_pct = sca["imported_only"] / total_v * 100
    u_pct = sca["unreachable_dependency"] / total_v * 100
    cve_rows = "".join(
        f"<tr>"
        f'<td class="mono">{esc(redact(c.get("cve_id") or ""))}</td>'
        f'<td class="mono">{esc(redact(c.get("package") or ""))}@{esc(redact(c.get("installed_version") or ""))}</td>'
        f'<td class="sev-text sev-{esc(norm_sev(c.get("severity")))}">{esc(norm_sev(c.get("severity")).upper())}</td>'
        f'<td class="mono">{esc(redact(c.get("reachability") or ""))}</td>'
        f'<td class="mono">{esc(redact(c.get("fixed_version") or "—"))}</td>'
        f"</tr>"
        for c in sca["cves"][:8]
    )
    cve_hdr = (
        "<th>CVE</th><th>Package</th><th>Severity</th><th>Reachability</th><th>Fixed</th>"
        if labels["lang"] == "en"
        else "<th>CVE</th><th>依赖包</th><th>严重度</th><th>可达性</th><th>修复版本</th>"
    )
    cve_table = (
        f'<table class="clean-table"><thead><tr>{cve_hdr}</tr></thead><tbody>{cve_rows}</tbody></table>'
        if cve_rows
        else ""
    )
    return (
        f'<section class="section" id="sca">'
        f'<h2 class="section-title">{esc(labels["sec_sca"])}</h2>'
        f'<div class="sca-strip">'
        f'<div><span class="kpi-label">{esc(labels["sca_reduction"])}</span><span class="sca-hero mono">{sca["noise_reduction_pct"]:.1f}%</span></div>'
        f'<div><span class="kpi-label">{esc(labels["sca_reachable"])}</span><span class="kpi-value tone-crit mono">{sca["reachable_confirmed"]}</span></div>'
        f'<div><span class="kpi-label">{esc(labels["sca_imported"])}</span><span class="kpi-value tone-med mono">{sca["imported_only"]}</span></div>'
        f'<div><span class="kpi-label">{esc(labels["sca_unreachable"])}</span><span class="kpi-value tone-muted mono">{sca["unreachable_dependency"]}</span></div>'
        f'<div><span class="kpi-label">{esc(labels["sca_total"])}</span><span class="kpi-value mono">{sca["total_vulnerabilities"]}</span></div>'
        f'<div><span class="kpi-label">{esc(labels["sca_deps"])}</span><span class="kpi-value mono">{sca["total_dependencies"]}</span></div>'
        f"</div>"
        f'<div class="stacked-bar" aria-label="Reachability distribution">'
        f'<span class="seg-reach" style="width:{r_pct:.1f}%"></span>'
        f'<span class="seg-imp" style="width:{i_pct:.1f}%"></span>'
        f'<span class="seg-unreach" style="width:{u_pct:.1f}%"></span>'
        f"</div>"
        f"{cve_table}</section>"
    )


def _render_coverage_section(stats: Mapping[str, Any], labels: Mapping[str, str]) -> str:
    ledger = stats.get("coverage_ledger")
    if not isinstance(ledger, Mapping):
        return ""
    esc = _hr_attr("_esc", _esc)
    redact = _hr_attr("safe_redact", safe_redact)
    sk_gen = _ledger_int(ledger, "skipped_generated")
    sk_ven = _ledger_int(ledger, "skipped_vendor")
    sk_tst = _ledger_int(ledger, "skipped_test")
    sk_ast = _ledger_int(ledger, "skipped_asset")
    skipped_total = sk_gen + sk_ven + sk_tst + sk_ast
    skipped_detail = f"{sk_gen}/{sk_ven}/{sk_tst}/{sk_ast}"
    return (
        f'<section class="section" id="coverage">'
        f'<h2 class="section-title">{esc(labels["sec_coverage"])}</h2>'
        f'<div class="kpi-row">'
        f'<div class="kpi-item"><div class="kpi-label">{esc(labels["cov_registered"])}</div><div class="kpi-value mono">{esc(redact(ledger.get("total_registered", 0)))}</div></div>'
        f'<div class="kpi-item"><div class="kpi-label">{esc(labels["cov_analyzed"])}</div><div class="kpi-value mono">{esc(redact(ledger.get("first_party_analyzed", 0)))}</div></div>'
        f'<div class="kpi-item"><div class="kpi-label">{esc(labels["cov_pending"])}</div><div class="kpi-value mono">{esc(redact(ledger.get("first_party_pending", 0)))}</div></div>'
        f'<div class="kpi-item"><div class="kpi-label">{esc(labels["cov_deferred"])}</div><div class="kpi-value mono">{esc(redact(ledger.get("deferred_by_budget", 0)))}</div></div>'
        f'<div class="kpi-item"><div class="kpi-label">{esc(labels["cov_skipped"])}</div><div class="kpi-value mono">{skipped_total} <span class="muted-note">({esc(skipped_detail)})</span></div></div>'
        f"</div></section>"
    )


def _render_attack_paths_section(stats: Mapping[str, Any], labels: Mapping[str, str]) -> str:
    call_chains = stats.get("call_chains")
    if not isinstance(call_chains, Sequence) or isinstance(call_chains, (str, bytes)):
        return ""
    esc = _hr_attr("_esc", _esc)
    redact = _hr_attr("safe_redact", safe_redact)
    norm_sev = _hr_attr("norm_severity", norm_severity)
    norm_cwe = _hr_attr("normalize_cwe_id", normalize_cwe_id)
    render_dag = _hr_attr("_render_call_chain_dag", _render_call_chain_dag)
    chain_cards: list[str] = []
    for idx, chain in enumerate(call_chains[:30]):
        if not isinstance(chain, Mapping):
            continue
        svg = render_dag(chain, idx)
        if not svg:
            continue
        chain_cwe = norm_cwe(chain.get("cwe_id"))
        chain_sev = norm_sev(chain.get("severity"))
        ep = redact(chain.get("entrypoint_label") or chain.get("entrypoint_file") or "")
        sink = redact(chain.get("sink_label") or chain.get("sink_file") or "")
        raw_hops = chain.get("hops")
        hops_seq = (
            raw_hops
            if isinstance(raw_hops, Sequence) and not isinstance(raw_hops, (str, bytes))
            else ()
        )
        hops_n = redact(
            chain.get("hop_count") if chain.get("hop_count") is not None else len(hops_seq)
        )
        cwe_txt = f" · {chain_cwe}" if chain_cwe else ""
        chain_pills: list[str] = []
        chain_ap = redact(chain.get("access_path") or "").strip()
        if chain_ap:
            chain_pills.append(
                f'<span class="meta-tok pill-badge pill-access mono">path: {esc(chain_ap)}</span>'
            )
        seen_dk: set[str] = set()
        raw_dhops = chain.get("dispatch_hops")
        dhops_seq = (
            raw_dhops
            if isinstance(raw_dhops, Sequence) and not isinstance(raw_dhops, (str, bytes))
            else ()
        )
        for dh in dhops_seq:
            if isinstance(dh, Mapping):
                dk = redact(dh.get("edge_kind") or dh.get("dispatch_kind") or "").strip()
                if dk and dk not in seen_dk:
                    seen_dk.add(dk)
                    chain_pills.append(
                        f'<span class="meta-tok pill-badge pill-dispatch mono">{esc(dk)}</span>'
                    )
        for hp in hops_seq:
            if isinstance(hp, Mapping):
                dk = redact(hp.get("dispatch_kind") or hp.get("edge_kind") or "").strip()
                if dk in {"virtual_dispatch", "di_injection", "closure"} and dk not in seen_dk:
                    seen_dk.add(dk)
                    chain_pills.append(
                        f'<span class="meta-tok pill-badge pill-dispatch mono">{esc(dk)}</span>'
                    )
        chain_cards.append(
            f'<div class="chain-item">'
            f'<div class="chain-head">'
            f'<span class="sev-text sev-{esc(chain_sev)}">{esc(chain_sev.upper())}</span>'
            f'<span class="mono chain-route">{esc(ep)} → {esc(sink)}</span>'
            f'<span class="meta-tok mono">{esc(hops_n)} hops{esc(cwe_txt)}</span>'
            f"{''.join(chain_pills)}</div>"
            f'<div class="dag-scroll">{svg}</div></div>'
        )
    if not chain_cards:
        return ""
    return (
        f'<section class="section" id="attack-paths">'
        f'<h2 class="section-title">{esc(labels["sec_attack_paths"])}</h2>'
        f"{''.join(chain_cards)}</section>"
    )
