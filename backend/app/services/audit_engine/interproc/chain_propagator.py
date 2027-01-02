"""Inter-procedural chain propagation and report assembly."""

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from ..interproc_dispatch import DispatchResolver, field_paths_match, join_access_path
from ..taint_flow_multilang import _normalize_lang
from . import _it_attr
from .models import (
    _CALLABLE_KINDS,
    _IMPLICIT_SOURCE,
    _MAX_SCC_PASSES,
    _SEVERITY_RANK,
    InterprocTaintChain,
    _dedup_dicts,
    _EdgeTarget,
    _field_excluded,
    _FuncMeta,
    _line_snippet,
    _normalize_rel_path,
    _propagate_field,
    _sanitizer_applies_to_sink,
)
from .summary_builder import _compute_reverse_topo_sccs, _summarize_function


def _build_step_locations(
    sink_hops: list[dict[str, Any]],
    sink_line: int,
    access_path: str | None,
    sink_snippet: str,
    local_san: bool,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    if not sink_hops:
        return steps
    last_idx = len(sink_hops) - 1
    for i, hop in enumerate(sink_hops):
        ek = str(hop.get("edge_kind") or "")
        dk = ek if ek in {"virtual_dispatch", "di_injection", "direct", "ambiguous_candidate", "closure"} else None
        if i == 0:
            steps.append(
                {
                    "file": str(hop.get("file_path") or ""),
                    "line": int(hop.get("line") or 1),
                    "symbol": str(hop.get("name") or ""),
                    "role": "source",
                    "access_path": access_path,
                    "dispatch_kind": None,
                    "snippet": str(hop.get("snippet") or ""),
                }
            )
            if hop.get("sanitizer_notes") and not (last_idx == 0 and local_san):
                steps.append(
                    {
                        "file": str(hop.get("file_path") or ""),
                        "line": int(hop.get("call_line") or hop.get("line") or 1),
                        "symbol": str(hop.get("name") or ""),
                        "role": "guard",
                        "access_path": access_path,
                        "dispatch_kind": dk,
                        "snippet": str(hop.get("call_snippet") or hop.get("snippet") or ""),
                    }
                )
        elif i < last_idx:
            steps.append(
                {
                    "file": str(hop.get("file_path") or ""),
                    "line": int(hop.get("line") or 1),
                    "symbol": str(hop.get("name") or ""),
                    "role": "propagator",
                    "access_path": hop.get("access_path") or access_path,
                    "dispatch_kind": dk,
                    "snippet": str(hop.get("call_snippet") or hop.get("snippet") or ""),
                }
            )
            if hop.get("sanitizer_notes"):
                steps.append(
                    {
                        "file": str(hop.get("file_path") or ""),
                        "line": int(hop.get("call_line") or hop.get("line") or 1),
                        "symbol": str(hop.get("name") or ""),
                        "role": "guard",
                        "access_path": hop.get("access_path") or access_path,
                        "dispatch_kind": dk,
                        "snippet": str(hop.get("call_snippet") or hop.get("snippet") or ""),
                    }
                )
        else:
            if local_san:
                steps.append(
                    {
                        "file": str(hop.get("file_path") or ""),
                        "line": sink_line,
                        "symbol": str(hop.get("name") or ""),
                        "role": "guard",
                        "access_path": access_path,
                        "dispatch_kind": dk,
                        "snippet": sink_snippet or str(hop.get("snippet") or ""),
                    }
                )
            steps.append(
                {
                    "file": str(hop.get("file_path") or ""),
                    "line": sink_line,
                    "symbol": str(hop.get("name") or ""),
                    "role": "sink",
                    "access_path": access_path,
                    "dispatch_kind": dk,
                    "snippet": sink_snippet or str(hop.get("snippet") or ""),
                }
            )
    return steps


def _select_roots(
    node_ids: set[str],
    sccs: list[list[str]],
    out_adj: dict[str, list[str]],
    in_adj: dict[str, list[str]],
    metas: dict[str, _FuncMeta],
    explicit_entrypoints: set[str],
) -> list[str]:
    roots: set[str] = set()
    for sid in node_ids:
        if sid in explicit_entrypoints or metas[sid].is_entrypoint:
            roots.add(sid)
    for sid in node_ids:
        if not in_adj.get(sid):
            m = metas[sid]
            if m.summary.param_names or m.source_to_callee_args or m.source_to_sinks:
                roots.add(sid)
    # Include deterministic entry node(s) of any source SCC with no external callers.
    scc_index: dict[str, int] = {}
    for idx, comp in enumerate(sccs):
        for sid in comp:
            scc_index[sid] = idx
    for idx, comp in enumerate(sccs):
        has_external_in = any(
            scc_index.get(pred) != idx
            for sid in comp
            for pred in in_adj.get(sid, ())
            if pred in scc_index
        )
        if not has_external_in and not any(sid in roots for sid in comp):
            roots.add(sorted(comp)[0])
    return sorted(roots)


def _make_chain_id(
    source_id: str,
    sink_id: str,
    sink_kind: str,
    line: int,
    hop_ids: list[str],
    sanitized: bool,
) -> str:
    payload = "|".join([source_id, sink_id, sink_kind, str(line), *hop_ids, str(sanitized)])
    return f"ipt-{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:12]}"


def _trace_chains(
    roots: list[str],
    metas: dict[str, _FuncMeta],
    file_lines_cache: dict[str, list[str]],
    repo_root: Path,
    *,
    max_hops: int,
    max_chains: int,
) -> tuple[list[InterprocTaintChain], list[InterprocTaintChain]]:
    _build_steps_fn = _it_attr('_build_step_locations', _build_step_locations)
    _dedup_fn = _it_attr('_dedup_dicts', _dedup_dicts)
    _field_excl_fn = _it_attr('_field_excluded', _field_excluded)
    _line_snip_fn = _it_attr('_line_snippet', _line_snippet)
    _make_cid_fn = _it_attr('_make_chain_id', _make_chain_id)
    _prop_field_fn = _it_attr('_propagate_field', _propagate_field)
    _san_applies_fn = _it_attr('_sanitizer_applies_to_sink', _sanitizer_applies_to_sink)
    _chain_cls = _it_attr('InterprocTaintChain', InterprocTaintChain)
    unsan_best: dict[tuple[str, str, str, int], InterprocTaintChain] = {}
    san_best: dict[tuple[str, str, str, int], InterprocTaintChain] = {}
    hop_limit = max(0, int(max_hops))
    chain_limit = max(0, int(max_chains))

    for root_id in roots:
        rmeta = metas.get(root_id)
        if rmeta is None:
            continue
        start_states: list[
            tuple[
                int,
                str,
                int,
                str,
                frozenset[str],
                str | None,
                tuple[str, ...],
                tuple[str, ...],
                tuple[dict[str, Any], ...],
                tuple[dict[str, Any], ...],
                list[dict[str, Any]],
                float,
            ]
        ] = []
        r_lines = file_lines_cache.get(rmeta.summary.file_path, [])
        for p_idx in range(len(rmeta.summary.param_names)):
            p_name = rmeta.summary.param_names[p_idx]
            start_states.append(
                (
                    0,
                    root_id,
                    p_idx,
                    "",
                    frozenset(),
                    None,
                    (),
                    (),
                    (),
                    (),
                    [
                        {
                            "symbol_id": root_id,
                            "name": rmeta.summary.name,
                            "file_path": rmeta.summary.file_path,
                            "line": rmeta.line_start,
                            "param_index": p_idx,
                            "param_name": p_name,
                            "edge_kind": "entrypoint" if rmeta.is_entrypoint else "root",
                            "snippet": _line_snip_fn(r_lines, rmeta.line_start, repo_root),
                            "sanitized": False,
                            "sanitizer_notes": [],
                        }
                    ],
                    0.95,
                )
            )
        if rmeta.source_to_callee_args or rmeta.source_to_sinks:
            start_states.append(
                (
                    0,
                    root_id,
                    _IMPLICIT_SOURCE,
                    "",
                    frozenset(),
                    None,
                    (),
                    (),
                    (),
                    (),
                    [
                        {
                            "symbol_id": root_id,
                            "name": rmeta.summary.name,
                            "file_path": rmeta.summary.file_path,
                            "line": rmeta.line_start,
                            "param_index": None,
                            "param_name": None,
                            "edge_kind": "entrypoint" if rmeta.is_entrypoint else "source",
                            "snippet": _line_snip_fn(r_lines, rmeta.line_start, repo_root),
                            "sanitized": False,
                            "sanitizer_notes": [],
                        }
                    ],
                    0.95,
                )
            )

        queue = deque(start_states)
        visited: set[tuple[str, int, str, frozenset[str], tuple[str, ...]]] = set()

        while queue:
            (
                depth,
                cur_id,
                cur_param,
                cur_field,
                cur_excluded,
                cur_disp_path,
                active_san,
                active_weak,
                active_dispatch,
                active_closures,
                hops,
                conf,
            ) = queue.popleft()
            state_key = (cur_id, cur_param, cur_field, cur_excluded, active_san)
            if state_key in visited:
                continue
            visited.add(state_key)

            cur_meta = metas.get(cur_id)
            if cur_meta is None:
                continue

            # Check field-sensitive sinks reached directly in this function.
            if cur_param == _IMPLICIT_SOURCE:
                matched_sinks = list(cur_meta.source_to_sinks)
            else:
                matched_sinks = []
                for (sp, sfield), sentries in cur_meta.summary.field_param_to_sinks.items():
                    if sp != cur_param:
                        continue
                    if sfield and _field_excl_fn(sfield, cur_excluded):
                        continue
                    if not field_paths_match(cur_field, sfield):
                        continue
                    matched_sinks.extend(sentries)
            for sink in matched_sinks:
                sink_kind = str(sink["sink_kind"])
                sink_line = int(sink["line"])
                local_san = bool(sink["sanitized"])
                local_notes = list(sink.get("sanitizer_notes") or ())
                matching_path_san = sorted(
                    n for n in active_san if _san_applies_fn(n, sink_kind)
                )
                is_sanitized = bool(matching_path_san) or local_san
                if is_sanitized:
                    notes = sorted(
                        {
                            *matching_path_san,
                            *(local_notes if local_san else ()),
                        }
                    )
                else:
                    notes = sorted(
                        {
                            *active_weak,
                            *(local_notes if not local_san else ()),
                        }
                    )
                sink_snippet = str(sink.get("snippet") or "")
                sink_field = str(sink.get("field_path") or "")
                root_param = str(hops[0].get("param_name") or "") if hops else ""
                if cur_disp_path and "." in cur_disp_path:
                    sink_ap: str | None = (
                        join_access_path(cur_disp_path, sink_field)
                        if sink_field and not cur_disp_path.endswith(f".{sink_field}") and sink_field not in cur_disp_path.split(".")
                        else cur_disp_path
                    )
                elif sink_field and root_param:
                    sink_ap = join_access_path(root_param, sink_field)
                else:
                    sink_ap = sink.get("access_path") or cur_disp_path or (
                        join_access_path(root_param, cur_field) if cur_field and root_param else None
                    )
                sink_closures = _dedup_fn(
                    [*active_closures, *(sink.get("closure_hops") or ())]
                )
                sink_hops = [dict(h) for h in hops]
                if sink_hops:
                    sink_hops[-1]["sink_line"] = sink_line
                    sink_hops[-1]["sink_snippet"] = sink_snippet
                    if local_san:
                        sink_hops[-1]["sanitized"] = True
                        sink_hops[-1]["sanitizer_notes"] = sorted(
                            {*sink_hops[-1].get("sanitizer_notes", ()), *local_notes}
                        )
                hop_ids = [h["symbol_id"] for h in sink_hops]
                edge_hops = max(0, len(sink_hops) - 1)
                final_conf = round(max(0.1, min(0.99, conf * (0.96 ** max(0, edge_hops - 1)))), 3)
                step_locs = _build_steps_fn(
                    sink_hops,
                    sink_line,
                    sink_ap,
                    sink_snippet,
                    local_san,
                )
                chain = _chain_cls(
                    chain_id=_make_cid_fn(root_id, cur_id, sink_kind, sink_line, hop_ids, is_sanitized),
                    source_symbol_id=root_id,
                    sink_symbol_id=cur_id,
                    sink_kind=sink_kind,
                    severity=str(sink["severity"]),
                    file_path=cur_meta.summary.file_path,
                    line=sink_line,
                    hops=sink_hops,
                    sanitized=is_sanitized,
                    sanitizer_notes=notes,
                    confidence=final_conf,
                    access_path=sink_ap,
                    dispatch_hops=[dict(d) for d in active_dispatch],
                    closure_hops=sink_closures,
                    step_locations=step_locs,
                )
                key = (root_id, cur_id, sink_kind, sink_line)
                bucket = san_best if is_sanitized else unsan_best
                prev = bucket.get(key)
                if prev is None or (len(chain.hops), -chain.confidence, 0 if chain.access_path else 1) < (
                    len(prev.hops),
                    -prev.confidence,
                    0 if prev.access_path else 1,
                ):
                    bucket[key] = chain

            if depth >= hop_limit:
                continue

            # Expand outgoing field-sensitive callee edges.
            for fedge in cur_meta.field_callee_edges:
                if fedge.src_idx != cur_param:
                    continue
                if cur_param != _IMPLICIT_SOURCE:
                    if fedge.src_field and _field_excl_fn(fedge.src_field, cur_excluded):
                        continue
                    if not field_paths_match(cur_field, fedge.src_field):
                        continue
                dst_id = fedge.dst_id
                dst_idx = fedge.dst_idx
                dst_meta = metas.get(dst_id)
                if dst_meta is None:
                    continue
                if any(h["symbol_id"] == dst_id for h in hops):
                    continue
                fkey = (
                    fedge.src_idx,
                    fedge.src_field,
                    dst_id,
                    dst_idx,
                    fedge.dst_field,
                    fedge.sanitized,
                    fedge.sanitizer_notes,
                )
                ekey = (fedge.src_idx, dst_id, dst_idx)
                if fedge.sanitized:
                    edge_san = (
                        cur_meta.field_edge_sanitizers.get(fkey, ())
                        or fedge.sanitizer_notes
                        or (
                            cur_meta.edge_sanitizers.get(ekey, ())
                            if not fedge.src_field and not fedge.dst_field
                            else ()
                        )
                    )
                else:
                    edge_san = ()
                edge_weak = cur_meta.field_edge_weak_notes.get(fkey, ()) or (
                    cur_meta.edge_weak_notes.get(ekey, ())
                    if not fedge.sanitized and not fedge.src_field and not fedge.dst_field
                    else ()
                )
                call_line = (
                    fedge.call_line
                    if fedge.call_line is not None
                    else cur_meta.edge_lines.get(ekey, cur_meta.line_start)
                )
                edge_kind = cur_meta.edge_kinds.get(dst_id, "direct")
                edge_conf = cur_meta.edge_confidences.get(dst_id, 0.9)
                if edge_kind == "ambiguous_candidate":
                    edge_conf = min(edge_conf, 0.65)
                dmeta = cur_meta.edge_dispatch_meta.get(dst_id)
                next_dispatch = (*active_dispatch, dmeta) if dmeta is not None else active_dispatch
                next_closures = (
                    tuple(_dedup_fn([*active_closures, *fedge.closure_hops]))
                    if fedge.closure_hops
                    else active_closures
                )
                next_field = _prop_field_fn(cur_field, fedge.src_field, fedge.dst_field)
                next_excluded = cur_excluded | fedge.excluded_fields
                next_disp_path = cur_disp_path or fedge.display_path
                next_san = tuple(sorted({*active_san, *edge_san}))
                next_weak = tuple(sorted({*active_weak, *edge_weak}))
                dst_lines = file_lines_cache.get(dst_meta.summary.file_path, [])
                cur_lines = file_lines_cache.get(cur_meta.summary.file_path, [])
                next_param_name = (
                    dst_meta.summary.param_names[dst_idx]
                    if 0 <= dst_idx < len(dst_meta.summary.param_names)
                    else None
                )
                updated_hops = [dict(h) for h in hops]
                updated_hops[-1]["call_line"] = call_line
                updated_hops[-1]["call_snippet"] = _line_snip_fn(cur_lines, call_line, repo_root)
                if edge_san:
                    updated_hops[-1]["sanitized"] = True
                    updated_hops[-1]["sanitizer_notes"] = sorted(
                        {*updated_hops[-1].get("sanitizer_notes", ()), *edge_san}
                    )
                elif edge_weak:
                    updated_hops[-1]["sanitizer_notes"] = sorted(
                        {*updated_hops[-1].get("sanitizer_notes", ()), *edge_weak}
                    )
                updated_hops.append(
                    {
                        "symbol_id": dst_id,
                        "name": dst_meta.summary.name,
                        "file_path": dst_meta.summary.file_path,
                        "line": dst_meta.line_start,
                        "param_index": dst_idx,
                        "param_name": next_param_name,
                        "edge_kind": edge_kind,
                        "snippet": _line_snip_fn(dst_lines, dst_meta.line_start, repo_root),
                        "sanitized": bool(next_san),
                        "sanitizer_notes": sorted(next_san if next_san else next_weak),
                    }
                )
                queue.append(
                    (
                        depth + 1,
                        dst_id,
                        dst_idx,
                        next_field,
                        next_excluded,
                        next_disp_path,
                        next_san,
                        next_weak,
                        next_dispatch,
                        next_closures,
                        updated_hops,
                        conf * edge_conf,
                    )
                )

    def _sort_key(c: InterprocTaintChain) -> tuple[int, float, int, str, int, str]:
        return (
            -_SEVERITY_RANK.get(c.severity, 0),
            -c.confidence,
            len(c.hops),
            c.file_path,
            c.line,
            c.chain_id,
        )

    unsan_chains = sorted(unsan_best.values(), key=_sort_key)[:chain_limit]
    san_chains = sorted(san_best.values(), key=_sort_key)[:chain_limit]
    return unsan_chains, san_chains


def build_interprocedural_taint_report(
    repo_root: Path,
    supergraph: Any,
    *,
    max_hops: int = 8,
    max_chains: int = 80,
) -> dict[str, Any]:
    """Build a deterministic bottom-up inter-procedural taint report from ``supergraph``."""
    _summarize_fn = _it_attr('_summarize_function', _summarize_function)
    _sccs_fn = _it_attr('_compute_reverse_topo_sccs', _compute_reverse_topo_sccs)
    _select_roots_fn = _it_attr('_select_roots', _select_roots)
    _trace_chains_fn = _it_attr('_trace_chains', _trace_chains)
    _norm_rel_fn = _it_attr('_normalize_rel_path', _normalize_rel_path)
    _max_scc_passes = _it_attr('_MAX_SCC_PASSES', _MAX_SCC_PASSES)
    _dispatch_resolver_cls = _it_attr('DispatchResolver', DispatchResolver)
    resolved_root = Path(repo_root).resolve(strict=False)
    raw_symbols: dict[str, Any] = getattr(supergraph, "symbols", None) or {}
    raw_out_edges: dict[str, list[Any]] = getattr(supergraph, "out_edges", None) or {}
    raw_in_edges: dict[str, list[Any]] = getattr(supergraph, "in_edges", None) or {}
    explicit_entrypoints = set(getattr(supergraph, "entrypoints", None) or ())

    node_ids: set[str] = set()
    languages: set[str] = set()
    sym_rel_paths: dict[str, str] = {}
    sym_langs: dict[str, str] = {}
    file_lines_cache: dict[str, list[str]] = {}

    for sid, sym in raw_symbols.items():
        kind = str(getattr(sym, "kind", "") or "")
        is_ep = bool(getattr(sym, "is_entrypoint", False)) or sid in explicit_entrypoints
        if kind not in _CALLABLE_KINDS and not (kind == "module" and (is_ep or raw_out_edges.get(sid))):
            continue
        lang = _normalize_lang(str(getattr(sym, "language", "") or ""))
        if lang is None:
            continue
        rel = _norm_rel_fn(getattr(sym, "file_path", ""), resolved_root)
        if not rel:
            continue
        node_ids.add(sid)
        languages.add(lang)
        sym_rel_paths[sid] = rel
        sym_langs[sid] = lang
        if rel not in file_lines_cache:
            target = (resolved_root / rel).resolve(strict=False)
            lines: list[str] = []
            try:
                if target.is_relative_to(resolved_root) and target.is_file():
                    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
            file_lines_cache[rel] = lines

    out_targets: dict[str, list[_EdgeTarget]] = defaultdict(list)
    out_adj: dict[str, list[str]] = defaultdict(list)
    in_adj: dict[str, list[str]] = defaultdict(list)
    self_loops: set[str] = set()

    for sid in sorted(node_ids):
        seen_dst: set[str] = set()
        for edge in raw_out_edges.get(sid, ()):
            dst_id = str(getattr(edge, "dst_id", "") or "")
            if dst_id not in node_ids:
                continue
            if dst_id == sid:
                self_loops.add(sid)
            out_targets[sid].append(
                _EdgeTarget(
                    dst_id=dst_id,
                    edge_kind=str(getattr(edge, "edge_kind", "direct") or "direct"),
                    line=int(getattr(edge, "line", 1) or 1),
                    confidence=float(getattr(edge, "confidence", 0.9) or 0.9),
                )
            )
            if dst_id != sid and dst_id not in seen_dst:
                seen_dst.add(dst_id)
                out_adj[sid].append(dst_id)
        out_adj[sid].sort()

    # Virtual dispatch / DI resolution (inheritance, Go structural interfaces, Spring, FastAPI, NestJS, C#).
    dispatch_resolver = _dispatch_resolver_cls.build(
        raw_symbols,
        node_ids,
        sym_rel_paths,
        sym_langs,
        file_lines_cache,
        raw_out_edges,
        max_impls=6,
    )
    for sid in sorted(node_ids):
        dedges = dispatch_resolver.edges_by_src.get(sid, ())
        if not dedges:
            continue
        existing_by_dst: dict[str, int] = {t.dst_id: i for i, t in enumerate(out_targets[sid])}
        for dedge in dedges:
            if dedge.dst_id not in node_ids or dedge.dst_id == sid:
                continue
            dmeta = dedge.to_dict()
            prev_idx = existing_by_dst.get(dedge.dst_id)
            if prev_idx is not None:
                prev_t = out_targets[sid][prev_idx]
                if prev_t.edge_kind in {
                    "ambiguous_candidate",
                    "direct",
                    "virtual_dispatch",
                    "di_binding",
                    "polymorphic_impl",
                }:
                    out_targets[sid][prev_idx] = _EdgeTarget(
                        dst_id=dedge.dst_id,
                        edge_kind=dedge.edge_kind,
                        line=dedge.line or prev_t.line,
                        confidence=max(prev_t.confidence, dedge.confidence),
                        dispatch_meta=dmeta,
                    )
                elif prev_t.dispatch_meta is None:
                    prev_t.dispatch_meta = dmeta
            else:
                out_targets[sid].append(
                    _EdgeTarget(
                        dst_id=dedge.dst_id,
                        edge_kind=dedge.edge_kind,
                        line=dedge.line,
                        confidence=dedge.confidence,
                        dispatch_meta=dmeta,
                    )
                )
                existing_by_dst[dedge.dst_id] = len(out_targets[sid]) - 1
            if dedge.dst_id not in out_adj[sid]:
                out_adj[sid].append(dedge.dst_id)
        out_adj[sid].sort()

    for sid in sorted(node_ids):
        preds: set[str] = set()
        for edge in raw_in_edges.get(sid, ()):
            src_id = str(getattr(edge, "src_id", "") or "")
            if src_id in node_ids and src_id != sid:
                preds.add(src_id)
        in_adj[sid] = sorted(preds)

    # Ensure in_adj stays consistent even if a caller only populated out_edges.
    for src_id, dsts in out_adj.items():
        for dst_id in dsts:
            if src_id not in in_adj[dst_id]:
                in_adj[dst_id].append(src_id)
    for sid in node_ids:
        in_adj[sid].sort()

    sccs = _sccs_fn(node_ids, out_adj)
    metas: dict[str, _FuncMeta] = {}

    for comp in sccs:
        is_recursive = len(comp) > 1 or (len(comp) == 1 and comp[0] in self_loops)
        max_passes = _max_scc_passes if is_recursive else 1
        prev_fps: dict[str, tuple[Any, ...]] = {}
        for _pass_idx in range(max_passes):
            changed = False
            for sid in comp:
                meta = _summarize_fn(
                    sym_id=sid,
                    sym=raw_symbols[sid],
                    rel_path=sym_rel_paths[sid],
                    lang=sym_langs[sid],
                    file_lines=file_lines_cache[sym_rel_paths[sid]],
                    repo_root=resolved_root,
                    out_targets=out_targets.get(sid) or [],
                    all_metas=metas,
                    symbols=raw_symbols,
                    all_out_targets=out_targets,
                )
                fp = meta.fingerprint()
                if prev_fps.get(sid) != fp:
                    changed = True
                    prev_fps[sid] = fp
                metas[sid] = meta
            if not changed:
                break

    roots = _select_roots_fn(node_ids, sccs, out_adj, in_adj, metas, explicit_entrypoints)
    unsan_chains, san_chains = _trace_chains_fn(
        roots,
        metas,
        file_lines_cache,
        resolved_root,
        max_hops=max_hops,
        max_chains=max_chains,
    )

    return {
        "summary": {
            "functions_summarized": len(metas),
            "scc_count": len(sccs),
            "unsanitized_chains": len(unsan_chains),
            "sanitized_paths": len(san_chains),
            "languages": sorted(languages),
        },
        "chains": [c.to_dict() for c in unsan_chains],
        "sanitized_paths": [c.to_dict() for c in san_chains],
    }
