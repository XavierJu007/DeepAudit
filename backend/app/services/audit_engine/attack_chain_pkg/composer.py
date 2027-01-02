"""Main cross-finding attack chain graph composition and ranking."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ..agents.prompts import is_chinese_output
from . import _ac_attr
from .assets import extract_shared_assets
from .models import (
    _CONFIDENCE_RANK,
    _DYNAMIC_TIERS,
    _SEVERITY_RANK,
    _TRANSITIONS,
    _as_dict,
    _deduplicate_findings,
    _evidence_refs,
    _evidence_steps,
    _is_same_location,
    _is_truth_contradicted,
    _norm_path,
    _norm_severity,
    _PreparedFinding,
    _safe_int,
)
from .narrative import _build_chain_text, _compute_composite_severity
from .primitives import classify_capability_primitive
from .recon_nodes import _build_effective_route_matrix, _prepare_recon_nodes


def compose_attack_chains(
    findings: Iterable[Any],
    *,
    route_matrix: list[dict[str, Any]] | None = None,
    recon_model: dict[str, Any] | None = None,
    output_language: str | None = None,
    max_chains: int = 12,
) -> list[dict[str, Any]]:
    """Deterministically compose 2-to-3-hop cross-finding attack chains.

    Accepts CandidateFinding models or plain dicts, plus optional ``recon_model``
    context (reachable high/critical CVEs and sibling authz / IDOR anomalies).
    Never mutates input items or finding severities.
    """
    if max_chains <= 0:
        return []

    build_route_matrix_fn: Callable[
        [list[dict[str, Any]] | None, Mapping[str, Any] | None],
        list[dict[str, Any]] | None,
    ] = _ac_attr("_build_effective_route_matrix", _build_effective_route_matrix)
    as_dict_fn: Callable[[Any], dict[str, Any]] = _ac_attr("_as_dict", _as_dict)
    is_truth_contradicted_fn: Callable[[Mapping[str, Any]], bool] = _ac_attr(
        "_is_truth_contradicted", _is_truth_contradicted
    )
    classify_primitive_fn: Callable[[Mapping[str, Any]], str | None] = _ac_attr(
        "classify_capability_primitive", classify_capability_primitive
    )
    evidence_steps_fn: Callable[[dict[str, Any]], list[dict[str, Any]]] = _ac_attr(
        "_evidence_steps", _evidence_steps
    )
    norm_path_fn: Callable[[str | None], str | None] = _ac_attr("_norm_path", _norm_path)
    norm_severity_fn: Callable[[Any], str] = _ac_attr("_norm_severity", _norm_severity)
    dynamic_tiers: frozenset[str] = _ac_attr("_DYNAMIC_TIERS", _DYNAMIC_TIERS)
    evidence_refs_fn: Callable[[Mapping[str, Any], list[dict[str, Any]]], tuple[str, ...]] = (
        _ac_attr("_evidence_refs", _evidence_refs)
    )
    extract_assets_fn: Any = _ac_attr("extract_shared_assets", extract_shared_assets)
    prepare_recon_fn: Callable[
        [Mapping[str, Any], list[dict[str, Any]] | None],
        list[_PreparedFinding],
    ] = _ac_attr("_prepare_recon_nodes", _prepare_recon_nodes)
    dedup_fn: Callable[[list[_PreparedFinding]], list[_PreparedFinding]] = _ac_attr(
        "_deduplicate_findings", _deduplicate_findings
    )
    transitions: dict[str, tuple[str, ...]] = _ac_attr("_TRANSITIONS", _TRANSITIONS)
    same_loc_fn: Callable[[_PreparedFinding, _PreparedFinding], bool] = _ac_attr(
        "_is_same_location", _is_same_location
    )
    is_zh_fn: Callable[[str | None], bool] = _ac_attr("is_chinese_output", is_chinese_output)
    compute_sev_fn: Callable[[tuple[_PreparedFinding, ...], str], str] = _ac_attr(
        "_compute_composite_severity", _compute_composite_severity
    )
    confidence_rank: dict[str, int] = _ac_attr("_CONFIDENCE_RANK", _CONFIDENCE_RANK)
    severity_rank: dict[str, int] = _ac_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    build_text_fn: Any = _ac_attr("_build_chain_text", _build_chain_text)

    effective_route_matrix = build_route_matrix_fn(route_matrix, recon_model)

    prepared: list[_PreparedFinding] = []
    for raw_item in findings:
        data = as_dict_fn(raw_item)
        if str(data.get("critic_verdict") or "").strip().lower() == "rejected_fp":
            continue
        tier = str(data.get("verification_tier") or "unverified").strip().lower()
        if tier == "unreproducible" or is_truth_contradicted_fn(data):
            continue
        fid = str(data.get("finding_id") or "").strip()
        if not fid:
            continue
        primitive = classify_primitive_fn(data)
        if primitive is None:
            continue
        steps = evidence_steps_fn(data)
        v_status = str(data.get("verification_status") or "").strip().lower()
        fp = norm_path_fn(data.get("file_path"))
        ev_files = {p for p in (fp, *(norm_path_fn(st.get("file_path")) for st in steps)) if p}
        extracted_assets: set[str] = extract_assets_fn(data, route_matrix=effective_route_matrix)
        prepared.append(
            _PreparedFinding(
                finding_id=fid,
                title=str(data.get("title") or fid),
                primitive=primitive,
                severity=norm_severity_fn(data.get("severity")),
                file_path=fp,
                line_start=_safe_int(data.get("line_start")),
                line_end=_safe_int(data.get("line_end")),
                hard_gate_passed=bool(data.get("hard_gate_passed")),
                dynamically_confirmed=(
                    tier in dynamic_tiers and v_status in {"confirmed", "live_confirmed"}
                ),
                evidence_refs=evidence_refs_fn(data, steps),
                assets=frozenset(extracted_assets),
                source_kind="finding",
                recon_kind=None,
                evidence_files=frozenset(ev_files),
            )
        )

    if isinstance(recon_model, Mapping):
        prepared.extend(prepare_recon_fn(recon_model, effective_route_matrix))

    nodes = dedup_fn(prepared)
    if len(nodes) < 2:
        return []

    # Build directed capability-compatible edges between distinct non-duplicate nodes.
    outgoing: dict[str, list[tuple[_PreparedFinding, frozenset[str]]]] = {
        n.finding_id: [] for n in nodes
    }
    for src in nodes:
        allowed = transitions.get(src.primitive, ())
        if not allowed:
            continue
        for dst in nodes:
            if dst.primitive not in allowed or same_loc_fn(src, dst):
                continue
            shared = src.assets & dst.assets
            involves_recon = src.source_kind != "finding" or dst.source_kind != "finding"
            if involves_recon:
                shared_files = src.evidence_files & dst.evidence_files
                if shared_files:
                    shared = shared | shared_files
                # Recon context nodes participate ONLY when deterministic module/route/file evidence overlaps.
                if not shared:
                    continue
            outgoing[src.finding_id].append((dst, shared))
        if len(nodes) > 48:
            per_prim_cap = max(max_chains, 12)
            if len(outgoing[src.finding_id]) > per_prim_cap:
                by_prim: dict[str, list[tuple[_PreparedFinding, frozenset[str]]]] = {}
                for dst, shared in outgoing[src.finding_id]:
                    by_prim.setdefault(dst.primitive, []).append((dst, shared))
                capped_edges: list[tuple[_PreparedFinding, frozenset[str]]] = []
                for edges in by_prim.values():
                    edges.sort(
                        key=lambda e: (
                            -int(bool(e[1])),
                            -int(e[0].dynamically_confirmed),
                            -int(e[0].hard_gate_passed),
                            -severity_rank[e[0].severity],
                            -len(e[1]),
                            e[0].finding_id,
                        )
                    )
                    capped_edges.extend(edges[:per_prim_cap])
                outgoing[src.finding_id] = capped_edges

    def _evaluate(
        chain_nodes: tuple[_PreparedFinding, ...],
        pair_shared: tuple[frozenset[str], ...],
    ) -> tuple[str, frozenset[str], list[tuple[_PreparedFinding, _PreparedFinding]], list[str]]:
        all_linked = all(bool(s) for s in pair_shared)
        unlinked = [
            (chain_nodes[i], chain_nodes[i + 1])
            for i, shared in enumerate(pair_shared)
            if not shared
        ]
        has_recon = any(n.source_kind != "finding" for n in chain_nodes)
        if not has_recon:
            all_dynamic = all(n.dynamically_confirmed for n in chain_nodes)
            all_hard_gate = all(n.hard_gate_passed for n in chain_nodes)
            if all_linked and all_dynamic:
                confidence = "confirmed"
                ungrounded: list[str] = []
            elif all_linked and all_hard_gate:
                confidence = "supported"
                ungrounded = []
            else:
                confidence = "candidate"
                ungrounded = [n.finding_id for n in chain_nodes if not n.hard_gate_passed]
        else:
            has_real_finding = any(n.source_kind == "finding" for n in chain_nodes)
            all_real_hard_gate = all(
                n.hard_gate_passed for n in chain_nodes if n.source_kind == "finding"
            )
            all_recon_grounded = all(
                bool(n.evidence_refs) for n in chain_nodes if n.source_kind != "finding"
            )
            has_heuristic_idor = any(
                n.recon_kind == "horizontal_idor_candidate" for n in chain_nodes
            )
            if (
                all_linked
                and has_real_finding
                and all_real_hard_gate
                and all_recon_grounded
                and not has_heuristic_idor
            ):
                confidence = "supported"
                ungrounded = []
            else:
                confidence = "candidate"
                ungrounded = [
                    n.finding_id
                    for n in chain_nodes
                    if n.source_kind == "finding" and not n.hard_gate_passed
                ]
        merged_shared: frozenset[str] = (
            frozenset().union(*pair_shared) if pair_shared else frozenset()
        )
        return confidence, merged_shared, unlinked, ungrounded

    # Collect 2-hop and 3-hop candidate tuples.
    raw_2hop: list[
        tuple[tuple[_PreparedFinding, _PreparedFinding], tuple[frozenset[str], ...]]
    ] = []
    raw_3hop: list[
        tuple[
            tuple[_PreparedFinding, _PreparedFinding, _PreparedFinding],
            tuple[frozenset[str], frozenset[str]],
        ]
    ] = []

    for a in nodes:
        for b, shared_ab in outgoing[a.finding_id]:
            raw_2hop.append(((a, b), (shared_ab,)))
            for c, shared_bc in outgoing[b.finding_id]:
                if (
                    c.primitive in {a.primitive, b.primitive}
                    or same_loc_fn(a, c)
                    or same_loc_fn(b, c)
                ):
                    continue
                raw_3hop.append(((a, b, c), (shared_ab, shared_bc)))

    zh = is_zh_fn(output_language)

    # Evaluate 3-hop chains first so strictly subsumed 2-hop sub-chains can be suppressed.
    evaluated_3hop: list[
        tuple[tuple[_PreparedFinding, ...], str, str, frozenset[str], list[Any], list[str]]
    ] = []
    subsumed_2hop: dict[tuple[str, str], int] = {}
    for triple, pairs in raw_3hop:
        conf, eval_shared, unlinked, ungrounded = _evaluate(triple, pairs)
        comp_sev = compute_sev_fn(triple, conf)
        if comp_sev in {"high", "critical"} and any(n.severity in {"low", "info"} for n in triple):
            continue
        evaluated_3hop.append((triple, conf, comp_sev, eval_shared, unlinked, ungrounded))
        rank = confidence_rank[conf]
        for pair_ids in (
            (triple[0].finding_id, triple[1].finding_id),
            (triple[1].finding_id, triple[2].finding_id),
            (triple[0].finding_id, triple[2].finding_id),
        ):
            if rank > subsumed_2hop.get(pair_ids, 0):
                subsumed_2hop[pair_ids] = rank

    evaluated_all: list[
        tuple[tuple[_PreparedFinding, ...], str, str, frozenset[str], list[Any], list[str]]
    ] = list(evaluated_3hop)
    for pair_nodes, pair_sets in raw_2hop:
        conf, eval_shared, unlinked, ungrounded = _evaluate(pair_nodes, pair_sets)
        comp_sev = compute_sev_fn(pair_nodes, conf)
        if comp_sev in {"high", "critical"} and any(
            n.severity in {"low", "info"} for n in pair_nodes
        ):
            continue
        key = (pair_nodes[0].finding_id, pair_nodes[1].finding_id)
        if subsumed_2hop.get(key, 0) >= confidence_rank[conf]:
            continue
        evaluated_all.append((pair_nodes, conf, comp_sev, eval_shared, unlinked, ungrounded))

    evaluated_all.sort(
        key=lambda item: (
            -confidence_rank[item[1]],
            -severity_rank[item[2]],
            -len(item[0]),
            -len(item[3]),
            tuple(n.finding_id for n in item[0]),
        )
    )

    top: list[dict[str, Any]] = []
    for idx, (
        chain_nodes,
        conf,
        comp_sev,
        shared_set,
        unlinked_pairs,
        ungrounded_ids,
    ) in enumerate(evaluated_all[:max_chains], 1):
        shared_assets = sorted(shared_set)
        title, narrative, assumptions = build_text_fn(
            chain_nodes,
            conf,
            shared_assets,
            unlinked_pairs,
            ungrounded_ids,
            zh=zh,
        )
        top.append(
            {
                "chain_id": f"comp-{idx:03d}",
                "title": title,
                "chain_confidence": conf,
                "confidence": "hypothesis",
                "verification_status": "static_hypothesis",
                "live_verified": False,
                "composite_severity": comp_sev,
                "primitives": [n.primitive for n in chain_nodes],
                "finding_ids": [n.finding_id for n in chain_nodes],
                "steps": [
                    {
                        "step": step_idx,
                        "finding_id": n.finding_id,
                        "title": n.title,
                        "primitive": n.primitive,
                        "severity": n.severity,
                        "file_path": n.file_path,
                        "line_start": n.line_start,
                        "evidence_refs": list(n.evidence_refs),
                        **({"source_kind": n.source_kind} if n.source_kind != "finding" else {}),
                    }
                    for step_idx, n in enumerate(chain_nodes, 1)
                ],
                "shared_assets": shared_assets,
                "unproven_assumptions": assumptions,
                "narrative": narrative,
            }
        )
    return top


__all__ = ["compose_attack_chains"]
