"""Tarjan SCC ordering and per-function taint summary builder."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from tree_sitter import Node

from ..interproc_dispatch import extract_closure_hops
from ..sanitizer_semantics import assess_sanitizer
from ..taint_flow_multilang import _find_body_node, _parse_fragment, analyze_function_taint
from . import _it_attr
from .ast_extractors import _build_callee_signature, _extract_param_names, _FunctionFlowWalker
from .models import (
    _NON_KILLING_SAN_LABELS,
    FunctionTaintSummary,
    _canonical_sink_kind,
    _EdgeTarget,
    _FlowValue,
    _FuncMeta,
    _scrub_snippet,
)


def _compute_reverse_topo_sccs(
    node_ids: set[str], out_adj: dict[str, list[str]]
) -> list[list[str]]:
    """Iterative Tarjan SCC over caller -> callee edges (emits callees before callers)."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tarjan_stack: list[str] = []
    sccs: list[list[str]] = []

    for start in sorted(node_ids):
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, next_idx = call_stack[-1]
            neighbors = out_adj.get(v, ())
            if next_idx < len(neighbors):
                call_stack[-1] = (v, next_idx + 1)
                w = neighbors[next_idx]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(sorted(comp))
    return sccs


def _summarize_function(
    *,
    sym_id: str,
    sym: Any,
    rel_path: str,
    lang: str,
    file_lines: list[str],
    repo_root: Path,
    out_targets: list[_EdgeTarget],
    all_metas: dict[str, _FuncMeta],
    symbols: dict[str, Any],
    all_out_targets: dict[str, list[_EdgeTarget]] | None = None,
) -> _FuncMeta:
    _walker_cls = _it_attr('_FunctionFlowWalker', _FunctionFlowWalker)
    _build_sig_fn = _it_attr('_build_callee_signature', _build_callee_signature)
    _extract_params_fn = _it_attr('_extract_param_names', _extract_param_names)
    _canon_sink_fn = _it_attr('_canonical_sink_kind', _canonical_sink_kind)
    _scrub_fn = _it_attr('_scrub_snippet', _scrub_snippet)
    _summary_cls = _it_attr('FunctionTaintSummary', FunctionTaintSummary)
    _analyze_fn = _it_attr('analyze_function_taint', analyze_function_taint)
    _parse_frag_fn = _it_attr('_parse_fragment', _parse_fragment)
    _find_body_fn = _it_attr('_find_body_node', _find_body_node)
    line_start = max(1, int(getattr(sym, "line_start", 1) or 1))
    line_end = min(len(file_lines), max(line_start, int(getattr(sym, "line_end", line_start) or line_start)))
    raw_body = "\n".join(file_lines[line_start - 1 : line_end]) if file_lines else ""

    root: Node | None = None
    body: Node | None = None
    line_offset = 0
    if raw_body.strip():
        root, line_offset, wrapped_fn = _parse_frag_fn(lang, raw_body)
        body = _find_body_fn(root, wrapped_fn)

    param_names = _extract_params_fn(sym, lang, root)
    param_index = {p: i for i, p in enumerate(param_names)}

    walker = _walker_cls(
        sym_id=sym_id,
        sym_name=str(sym.name),
        rel_path=rel_path,
        lang=lang,
        param_names=param_names,
        line_start=line_start,
        line_offset=line_offset,
        file_lines=file_lines,
        repo_root=repo_root,
        out_targets=out_targets,
        all_metas=all_metas,
        symbols=symbols,
        all_out_targets=all_out_targets,
    )
    if body is not None:
        walker.walk(body)

    closure_captures: list[dict[str, Any]] = []
    if root is not None:
        raw_closures = extract_closure_hops(
            lang,
            root,
            rel_path=rel_path,
            line_start=line_start,
            line_offset=line_offset,
            enclosing_symbol=str(sym.name),
            param_names=param_names,
            file_lines=file_lines,
        )
        for ch in raw_closures:
            sc = dict(ch)
            sc["snippet"] = _scrub_fn(str(ch.get("snippet") or ""), repo_root)
            closure_captures.append(sc)

    # Also invoke taint_flow_multilang with already-computed bottom-up callee summaries.
    callee_map: dict[str, Any] = {}
    for target in out_targets:
        cmeta = all_metas.get(target.dst_id)
        csym = symbols.get(target.dst_id)
        if cmeta is None or csym is None:
            continue
        unsan_sink_params = sorted(
            {
                cmeta.summary.param_names[p]
                for p, entries in cmeta.summary.param_to_sinks.items()
                if p < len(cmeta.summary.param_names)
                and any(not e.get("sanitized") for e in entries)
            }
        )
        unsan_ret_params = sorted(
            {
                cmeta.summary.param_names[p]
                for p in cmeta.summary.param_to_return
                if p < len(cmeta.summary.param_names)
            }
        )
        entry = {
            "tainted_params_to_sink": unsan_sink_params,
            "tainted_params_to_return": unsan_ret_params,
            "signature": _build_sig_fn(csym, cmeta),
        }
        qname = str(getattr(csym, "qualified_name", "") or csym.name)
        callee_map.setdefault(f"{cmeta.summary.file_path}::{qname}", entry)
        callee_map.setdefault(qname, entry)
        callee_map.setdefault(csym.name, entry)

    callee_bare_names = {
        symbols[t.dst_id].name for t in out_targets if t.dst_id in symbols
    }
    if raw_body.strip():
        ml = _analyze_fn(
            lang,
            raw_body,
            param_names,
            callee_summaries=callee_map or None,
        )
        for pname in ml.tainted_params_to_return:
            pidx = param_index.get(pname)
            if pidx is not None and pidx not in walker.san_param_to_return:
                walker.param_to_return.add(pidx)
        for pname, sink_refs in ml.tainted_params_to_sink.items():
            pidx = param_index.get(pname)
            if pidx is None:
                continue
            for ref in sink_refs:
                if ":" in ref:
                    raw_ln, sink_label = ref.split(":", 1)
                    try:
                        abs_ln = line_start + max(1, int(raw_ln)) - 1
                    except ValueError:
                        abs_ln = line_start
                else:
                    abs_ln = line_start
                    sink_label = ref
                bare_label = sink_label.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
                # Skip callee-summary echoes from taint_flow_multilang; inter-procedural
                # edges are traced hop-by-hop via param_to_callee_args instead.
                if sink_label in callee_map or bare_label in callee_bare_names:
                    continue
                sink_kind = _canon_sink_fn(sink_label, lang)
                if sink_kind is None:
                    continue
                # Do not override a sink already proven strongly sanitized or field-tracked on this exact line.
                already_san = (pidx, sink_kind, abs_ln, True) in walker._sink_seen
                already_unsan = (pidx, sink_kind, abs_ln, False) in walker._sink_seen
                already_field_line = any(
                    o == pidx and sk == sink_kind and ln == abs_ln
                    for (o, _sf, sk, ln, _s) in walker._field_sink_seen
                )
                if not already_san and not already_unsan and not already_field_line:
                    walker._record_sink(
                        abs_ln,
                        sink_kind,
                        sink_label,
                        _FlowValue.from_origin(pidx, "", display_path=pname),
                    )
        for san in ml.sanitizers:
            if san not in _NON_KILLING_SAN_LABELS:
                walker._add_guard(san)

    # Secondary safety check: if a callee is referenced via out_edges and none of the AST
    # calls matched a parameter (e.g., complex wrapper macro), keep text-level forwarding clean.
    if out_targets and not walker.param_to_callee_args and param_names and raw_body:
        for target in out_targets:
            csym = symbols.get(target.dst_id)
            if csym is None:
                continue
            pat = re.compile(rf"\b{re.escape(csym.name)}\s*\(([^)\n]{{1,200}})\)")
            for m in pat.finditer(raw_body):
                args_txt = [a.strip() for a in m.group(1).split(",")]
                line_no = line_start + raw_body[: m.start()].count("\n")
                for dst_idx, arg_expr in enumerate(args_txt):
                    for src_idx, pname in enumerate(param_names):
                        if re.search(rf"(?<![A-Za-z0-9_$]){re.escape(pname)}(?![A-Za-z0-9_$])", arg_expr):
                            key = (src_idx, target.dst_id, dst_idx)
                            if key not in walker._callee_edge_seen:
                                eval_res = assess_sanitizer(arg_expr, lang=lang)
                                flow = _FlowValue.from_origin(src_idx, "", display_path=pname)
                                if eval_res.classification == "strong" and eval_res.matched_pattern != "constant_time_compare":
                                    flow = flow.with_strong(eval_res.matched_pattern)
                                elif eval_res.classification == "weak_bypassable":
                                    flow = flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
                                walker._record_callee_arg(line_no, target.dst_id, dst_idx, flow)

    dispatch_dicts = [dict(t.dispatch_meta) for t in out_targets if t.dispatch_meta is not None]
    summary = _summary_cls(
        symbol_id=sym_id,
        file_path=rel_path,
        name=str(sym.name),
        param_names=param_names,
        param_to_return=set(walker.param_to_return),
        param_to_sinks={
            p: list(entries) for p, entries in sorted(walker.param_to_sinks.items()) if entries
        },
        param_to_callee_args=sorted(set(walker.param_to_callee_args)),
        sanitized_params=set(walker.sanitized_params),
        strong_guards=list(walker.strong_guards),
        field_param_to_sinks={
            k: list(entries)
            for k, entries in sorted(walker.field_param_to_sinks.items())
            if entries
        },
        field_param_to_return={
            k: set(vals)
            for k, vals in sorted(walker.field_param_to_return.items())
            if vals
        },
        closure_captures=closure_captures,
        dispatch_edges=dispatch_dicts,
    )

    return _FuncMeta(
        summary=summary,
        language=lang,
        is_entrypoint=bool(getattr(sym, "is_entrypoint", False)),
        signature=str(getattr(sym, "signature", "") or ""),
        line_start=line_start,
        line_end=line_end,
        source_to_callee_args=list(walker.source_to_callee_args),
        source_to_sinks=list(walker.source_to_sinks),
        field_callee_edges=list(walker.field_callee_edges),
        edge_sanitizers={k: sorted(v) for k, v in walker.edge_sanitizers.items()},
        edge_weak_notes={k: sorted(v) for k, v in walker.edge_weak_notes.items()},
        field_edge_sanitizers={k: sorted(v) for k, v in walker.field_edge_sanitizers.items()},
        field_edge_weak_notes={k: sorted(v) for k, v in walker.field_edge_weak_notes.items()},
        edge_lines=dict(walker.edge_lines),
        edge_kinds={t.dst_id: t.edge_kind for t in out_targets},
        edge_confidences={t.dst_id: max(0.3, min(1.0, float(t.confidence))) for t in out_targets},
        edge_dispatch_meta={
            t.dst_id: dict(t.dispatch_meta) for t in out_targets if t.dispatch_meta is not None
        },
        san_param_to_return={k: sorted(v) for k, v in walker.san_param_to_return.items()},
        weak_param_to_return={k: sorted(v) for k, v in walker.weak_param_to_return.items()},
        field_san_param_to_return={
            k: {rf: sorted(lbls) for rf, lbls in rf_map.items()}
            for k, rf_map in walker.field_san_param_to_return.items()
        },
        closure_hops=closure_captures,
    )
