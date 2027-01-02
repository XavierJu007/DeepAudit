"""Inter-procedural chain propagation and report assembly."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..interproc_dispatch import DispatchResolver, field_paths_match, join_access_path
from ..taint_flow_multilang import _normalize_lang
from . import _it_attr
from .models import (
    _CALLABLE_KINDS,
    _IMPLICIT_SOURCE,
    _MAX_SCC_PASSES,
    _NON_KILLING_SAN_LABELS,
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
from .summary_builder import (
    _CB_META_KEY,
    _EDGE_KIND_PRIORITY,
    _compute_reverse_topo_sccs,
    _normalize_edge_kind,
    _summarize_function,
)

_DISPATCH_STEP_KINDS = frozenset(
    {
        "virtual_dispatch",
        "di_injection",
        "direct",
        "ambiguous_candidate",
        "closure",
        "callback",
    }
)

_CALL_ARG_IDENT_RE = re.compile(r"\(([^()\n]{1,300})\)")
_TOKEN_IDENT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")


@dataclass(frozen=True, slots=True)
class _PathStep:
    """Immutable parent-linked BFS path node materialized only for winning sink chains."""

    prev: _PathStep | None
    symbol_id: str
    param_index: int | None
    param_name: str | None
    edge_kind: str
    call_line: int | None
    edge_san: tuple[str, ...]
    edge_weak: tuple[str, ...]
    active_san: tuple[str, ...]
    active_weak: tuple[str, ...]
    dispatch_meta: dict[str, Any] | None
    closures: tuple[dict[str, Any], ...]


_BfsState = tuple[
    int,
    str,
    int,
    str,
    frozenset[str],
    str | None,
    tuple[str, ...],
    tuple[str, ...],
    tuple[tuple[int, str], ...],
    frozenset[str],
    _PathStep,
    float,
]


def _enqueue_bfs_edge(
    *,
    queue: deque[_BfsState],
    seen_states: set[
        tuple[str, int, str, frozenset[str], tuple[str, ...], tuple[tuple[int, str], ...]]
    ],
    san_variant_counts: dict[tuple[str, int, str, frozenset[str]], int],
    max_san_variants_per_node: int,
    metas: dict[str, _FuncMeta],
    depth: int,
    active_san: tuple[str, ...],
    active_weak: tuple[str, ...],
    hop_ids: frozenset[str],
    cur_step: _PathStep,
    conf: float,
    dst_id: str,
    dst_idx: int,
    next_field: str,
    next_excluded: frozenset[str],
    next_disp_path: str | None,
    edge_san: tuple[str, ...],
    edge_weak: tuple[str, ...],
    call_line: int,
    edge_kind: str,
    edge_conf: float,
    dmeta: dict[str, Any] | None,
    edge_closures: tuple[dict[str, Any], ...],
    next_callbacks: tuple[tuple[int, str], ...],
) -> None:
    dst_meta = metas.get(dst_id)
    if dst_meta is None or dst_id in hop_ids:
        return
    next_san = (
        active_san
        if not edge_san
        else tuple(sorted({*active_san, *edge_san}))
        if active_san
        else edge_san
    )
    next_weak = (
        active_weak
        if not edge_weak
        else tuple(sorted({*active_weak, *edge_weak}))
        if active_weak
        else edge_weak
    )
    next_state_key = (
        dst_id,
        dst_idx,
        next_field,
        next_excluded,
        next_san,
        next_callbacks,
    )
    if next_state_key in seen_states:
        return
    if next_san or next_callbacks:
        var_key = (dst_id, dst_idx, next_field, next_excluded)
        if san_variant_counts[var_key] >= max_san_variants_per_node:
            return
        san_variant_counts[var_key] += 1
    seen_states.add(next_state_key)

    next_param_name = (
        dst_meta.summary.param_names[dst_idx]
        if 0 <= dst_idx < len(dst_meta.summary.param_names)
        else None
    )
    next_step = _PathStep(
        prev=cur_step,
        symbol_id=dst_id,
        param_index=dst_idx,
        param_name=next_param_name,
        edge_kind=edge_kind,
        call_line=call_line,
        edge_san=edge_san,
        edge_weak=edge_weak,
        active_san=next_san,
        active_weak=next_weak,
        dispatch_meta=dict(dmeta) if dmeta is not None else None,
        closures=edge_closures,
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
            next_callbacks,
            hop_ids | {dst_id},
            next_step,
            conf * edge_conf,
        )
    )


def _normalize_step_dispatch_kind(edge_kind: str) -> str | None:
    norm = _normalize_edge_kind(edge_kind)
    return norm if norm in _DISPATCH_STEP_KINDS else None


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
        dk = _normalize_step_dispatch_kind(ek)
        has_guard = bool(hop.get("sanitized")) and bool(hop.get("sanitizer_notes"))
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
            if has_guard and not (last_idx == 0 and local_san):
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
            if has_guard:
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
    max_hops: int = 6,
    max_chains: int = 80,
) -> tuple[list[InterprocTaintChain], list[InterprocTaintChain]]:
    _build_steps_fn = _it_attr("_build_step_locations", _build_step_locations)
    _dedup_fn = _it_attr("_dedup_dicts", _dedup_dicts)
    _field_excl_fn = _it_attr("_field_excluded", _field_excluded)
    _line_snip_fn = _it_attr("_line_snippet", _line_snippet)
    _make_cid_fn = _it_attr("_make_chain_id", _make_chain_id)
    _prop_field_fn = _it_attr("_propagate_field", _propagate_field)
    _san_applies_fn = _it_attr("_sanitizer_applies_to_sink", _sanitizer_applies_to_sink)
    _chain_cls = _it_attr("InterprocTaintChain", InterprocTaintChain)

    unsan_best: dict[tuple[str, str, str, int], InterprocTaintChain] = {}
    san_best: dict[tuple[str, str, str, int], InterprocTaintChain] = {}
    hop_limit = max(0, int(max_hops))
    chain_limit = max(0, int(max_chains))
    max_root_expansions = max(96, min(256, max(chain_limit, 1) * 4))
    max_total_expansions = max(1600, min(2400, max(chain_limit, 1) * 30))
    max_san_variants_per_node = 3
    total_expansions = 0
    num_roots = len(roots)

    snippet_cache: dict[tuple[str, int], str] = {}
    has_sinks_by_id: dict[str, bool] = {
        sid: bool(m.summary.field_param_to_sinks or m.source_to_sinks) for sid, m in metas.items()
    }

    compiled_cb_bindings: dict[
        str, dict[tuple[int, str, int], list[tuple[int, tuple[tuple[int, str], ...]]]]
    ] = {}
    compiled_cb_passthroughs: dict[str, dict[str, list[tuple[int | None, int, int]]]] = {}
    compiled_cb_forwards: dict[str, list[dict[str, Any]]] = {}
    for sid, cmeta in metas.items():
        cb_meta = cmeta.edge_dispatch_meta.get(_CB_META_KEY)
        if cb_meta is None:
            continue
        raw_bindings = cb_meta.get("call_bindings") or ()
        if raw_bindings:
            bmap: dict[tuple[int, str, int], list[tuple[int, tuple[tuple[int, str], ...]]]] = (
                defaultdict(list)
            )
            for b_item in raw_bindings:
                b_key = (
                    int(b_item["src_idx"]),
                    str(b_item["dst_id"]),
                    int(b_item["dst_idx"]),
                )
                b_pairs = tuple(
                    sorted((int(cp), str(csym)) for cp, csym in (b_item.get("bindings") or ()))
                )
                if b_pairs:
                    bmap[b_key].append((int(b_item["call_line"]), b_pairs))
            if bmap:
                compiled_cb_bindings[sid] = bmap
        raw_pts = cb_meta.get("cb_passthroughs") or ()
        if raw_pts:
            pmap: dict[str, list[tuple[int | None, int, int]]] = defaultdict(list)
            for pt_item in raw_pts:
                pt_dst = str(pt_item["dst_id"])
                pt_line = pt_item.get("call_line")
                pmap[pt_dst].append(
                    (
                        int(pt_line) if pt_line is not None else None,
                        int(pt_item["src_cb_param_idx"]),
                        int(pt_item["dst_cb_param_idx"]),
                    )
                )
            if pmap:
                compiled_cb_passthroughs[sid] = pmap
        raw_fwds = cb_meta.get("cb_forwards") or ()
        if raw_fwds:
            compiled_cb_forwards[sid] = list(raw_fwds)

    # Pre-compile outgoing field-sensitive edges per (symbol_id, src_param_idx) once.
    compiled_edges: dict[
        str,
        dict[
            int,
            list[
                tuple[
                    str,
                    int,
                    str,
                    str,
                    frozenset[str],
                    str | None,
                    tuple[str, ...],
                    tuple[str, ...],
                    int,
                    str,
                    float,
                    dict[str, Any] | None,
                    tuple[dict[str, Any], ...],
                ]
            ],
        ],
    ] = {}
    for sid, cmeta in metas.items():
        by_src: dict[
            int,
            list[
                tuple[
                    str,
                    int,
                    str,
                    str,
                    frozenset[str],
                    str | None,
                    tuple[str, ...],
                    tuple[str, ...],
                    int,
                    str,
                    float,
                    dict[str, Any] | None,
                    tuple[dict[str, Any], ...],
                ]
            ],
        ] = defaultdict(list)
        for fedge in cmeta.field_callee_edges:
            dst_id = fedge.dst_id
            if dst_id not in metas:
                continue
            dst_idx = fedge.dst_idx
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
                edge_san = tuple(
                    cmeta.field_edge_sanitizers.get(fkey, ())
                    or fedge.sanitizer_notes
                    or (
                        cmeta.edge_sanitizers.get(ekey, ())
                        if not fedge.src_field and not fedge.dst_field
                        else ()
                    )
                )
            else:
                edge_san = ()
            edge_weak = tuple(
                cmeta.field_edge_weak_notes.get(fkey, ())
                or (
                    cmeta.edge_weak_notes.get(ekey, ())
                    if not fedge.sanitized and not fedge.src_field and not fedge.dst_field
                    else ()
                )
            )
            base_call_line = (
                fedge.call_line
                if fedge.call_line is not None
                else cmeta.edge_lines.get(ekey, cmeta.line_start)
            )
            edge_kind = _normalize_edge_kind(cmeta.edge_kinds.get(dst_id, "direct"))
            edge_conf = cmeta.edge_confidences.get(dst_id, 0.9)
            if edge_kind == "ambiguous_candidate":
                edge_conf = min(edge_conf, 0.65)
            dmeta = cmeta.edge_dispatch_meta.get(dst_id)
            by_src[fedge.src_idx].append(
                (
                    dst_id,
                    dst_idx,
                    fedge.src_field,
                    fedge.dst_field,
                    fedge.excluded_fields,
                    fedge.display_path,
                    edge_san,
                    edge_weak,
                    base_call_line,
                    edge_kind,
                    edge_conf,
                    dmeta,
                    fedge.closure_hops,
                )
            )
        compiled_edges[sid] = by_src

    def _cached_snippet(rel_path: str, line_no: int) -> str:
        key = (rel_path, line_no)
        cached = snippet_cache.get(key)
        if cached is not None:
            return cached
        val = _line_snip_fn(file_lines_cache.get(rel_path, []), line_no, repo_root)
        snippet_cache[key] = val
        return val

    def _materialize_chain_hops(
        tail_step: _PathStep,
        sink_kind: str,
        sink_line: int,
        sink_snippet: str,
        local_san: bool,
        local_notes: list[str],
        matching_path_san: list[str],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        chain_steps: list[_PathStep] = []
        cursor: _PathStep | None = tail_step
        while cursor is not None:
            chain_steps.append(cursor)
            cursor = cursor.prev
        chain_steps.reverse()

        sink_hops: list[dict[str, Any]] = []
        dispatch_hops: list[dict[str, Any]] = []
        raw_closures: list[dict[str, Any]] = []
        num_steps = len(chain_steps)

        for idx, st in enumerate(chain_steps):
            st_meta = metas[st.symbol_id]
            rel_path = st_meta.summary.file_path
            if st.dispatch_meta is not None:
                dispatch_hops.append(dict(st.dispatch_meta))
            if st.closures:
                raw_closures.extend(st.closures)

            hop_dict: dict[str, Any] = {
                "symbol_id": st.symbol_id,
                "name": st_meta.summary.name,
                "file_path": rel_path,
                "line": st_meta.line_start,
                "param_index": st.param_index,
                "param_name": st.param_name,
                "edge_kind": st.edge_kind,
                "snippet": _cached_snippet(rel_path, st_meta.line_start),
                "sanitized": False,
                "sanitizer_notes": [],
            }
            if idx < num_steps - 1:
                nxt = chain_steps[idx + 1]
                cl = nxt.call_line if nxt.call_line is not None else st_meta.line_start
                hop_dict["call_line"] = cl
                hop_dict["call_snippet"] = _cached_snippet(rel_path, cl)
                app_edge_san = [n for n in nxt.edge_san if _san_applies_fn(n, sink_kind)]
                kept_weak = [
                    n
                    for n in nxt.edge_weak
                    if n.startswith("weak_bypassable:") or n in _NON_KILLING_SAN_LABELS
                ]
                hop_dict["sanitized"] = bool(app_edge_san) or any(
                    _san_applies_fn(n, sink_kind) for n in st.active_san
                )
                hop_dict["sanitizer_notes"] = sorted({*app_edge_san, *kept_weak})
            else:
                hop_dict["sink_line"] = sink_line
                hop_dict["sink_snippet"] = sink_snippet
                if local_san:
                    app_local = [n for n in local_notes if _san_applies_fn(n, sink_kind)]
                    hop_dict["sanitized"] = True
                    hop_dict["sanitizer_notes"] = sorted({*matching_path_san, *app_local})
                elif matching_path_san:
                    hop_dict["sanitized"] = True
                    hop_dict["sanitizer_notes"] = list(matching_path_san)
                else:
                    weak_tail = [
                        n
                        for n in (*st.active_weak, *local_notes)
                        if n.startswith("weak_bypassable:") or n in _NON_KILLING_SAN_LABELS
                    ]
                    hop_dict["sanitized"] = False
                    hop_dict["sanitizer_notes"] = sorted(set(weak_tail))
            sink_hops.append(hop_dict)

        return sink_hops, dispatch_hops, raw_closures

    for root_idx, root_id in enumerate(roots):
        if total_expansions >= max_total_expansions:
            break
        remaining_roots = max(1, num_roots - root_idx)
        fair_share = max(32, (max_total_expansions - total_expansions) // remaining_roots)
        root_budget = min(max_root_expansions, fair_share)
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
                tuple[tuple[int, str], ...],
                frozenset[str],
                _PathStep,
                float,
            ]
        ] = []
        seen_states: set[
            tuple[str, int, str, frozenset[str], tuple[str, ...], tuple[tuple[int, str], ...]]
        ] = set()
        san_variant_counts: dict[tuple[str, int, str, frozenset[str]], int] = defaultdict(int)

        root_edge_kind = "entrypoint" if rmeta.is_entrypoint else "root"
        for p_idx in range(len(rmeta.summary.param_names)):
            p_name = rmeta.summary.param_names[p_idx]
            step0 = _PathStep(
                prev=None,
                symbol_id=root_id,
                param_index=p_idx,
                param_name=p_name,
                edge_kind=root_edge_kind,
                call_line=None,
                edge_san=(),
                edge_weak=(),
                active_san=(),
                active_weak=(),
                dispatch_meta=None,
                closures=(),
            )
            skey0: tuple[
                str, int, str, frozenset[str], tuple[str, ...], tuple[tuple[int, str], ...]
            ] = (root_id, p_idx, "", frozenset(), (), ())
            seen_states.add(skey0)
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
                    frozenset({root_id}),
                    step0,
                    0.95,
                )
            )
        if rmeta.source_to_callee_args or rmeta.source_to_sinks:
            imp_kind = "entrypoint" if rmeta.is_entrypoint else "source"
            step_imp = _PathStep(
                prev=None,
                symbol_id=root_id,
                param_index=None,
                param_name=None,
                edge_kind=imp_kind,
                call_line=None,
                edge_san=(),
                edge_weak=(),
                active_san=(),
                active_weak=(),
                dispatch_meta=None,
                closures=(),
            )
            skey_imp: tuple[
                str, int, str, frozenset[str], tuple[str, ...], tuple[tuple[int, str], ...]
            ] = (root_id, _IMPLICIT_SOURCE, "", frozenset(), (), ())
            seen_states.add(skey_imp)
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
                    frozenset({root_id}),
                    step_imp,
                    0.95,
                )
            )

        queue = deque(start_states)
        root_expansions = 0

        while queue:
            if root_expansions >= root_budget or total_expansions >= max_total_expansions:
                break
            (
                depth,
                cur_id,
                cur_param,
                cur_field,
                cur_excluded,
                cur_disp_path,
                active_san,
                active_weak,
                active_callbacks,
                hop_ids,
                cur_step,
                conf,
            ) = queue.popleft()
            root_expansions += 1
            total_expansions += 1

            cur_meta = metas.get(cur_id)
            if cur_meta is None:
                continue

            # Check field-sensitive sinks reached directly in this function.
            if has_sinks_by_id.get(cur_id, False):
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
            else:
                matched_sinks = []

            if matched_sinks:
                probe = cur_step
                while probe.prev is not None:
                    probe = probe.prev
                root_param = probe.param_name or ""
            else:
                root_param = ""

            for sink in matched_sinks:
                sink_kind = str(sink["sink_kind"])
                sink_line = int(sink["line"])
                local_notes = [str(n) for n in (sink.get("sanitizer_notes") or ())]
                local_san_flag = bool(sink["sanitized"])
                local_san = local_san_flag and (
                    not local_notes or any(_san_applies_fn(n, sink_kind) for n in local_notes)
                )
                matching_path_san = sorted(n for n in active_san if _san_applies_fn(n, sink_kind))
                is_sanitized = bool(matching_path_san) or local_san
                if is_sanitized:
                    notes = sorted(
                        {
                            *matching_path_san,
                            *(
                                n
                                for n in local_notes
                                if local_san and _san_applies_fn(n, sink_kind)
                            ),
                        }
                    )
                else:
                    notes = sorted(
                        {
                            *active_weak,
                            *(
                                n
                                for n in local_notes
                                if n.startswith("weak_bypassable:") or n in _NON_KILLING_SAN_LABELS
                            ),
                        }
                    )

                sink_field = str(sink.get("field_path") or "")
                if cur_disp_path and "." in cur_disp_path:
                    sink_ap: str | None = (
                        join_access_path(cur_disp_path, sink_field)
                        if sink_field
                        and not cur_disp_path.endswith(f".{sink_field}")
                        and sink_field not in cur_disp_path.split(".")
                        else cur_disp_path
                    )
                elif sink_field and root_param:
                    sink_ap = join_access_path(root_param, sink_field)
                else:
                    raw_ap = sink.get("access_path")
                    sink_ap = (
                        str(raw_ap)
                        if isinstance(raw_ap, str) and raw_ap
                        else cur_disp_path
                        or (
                            join_access_path(root_param, cur_field)
                            if cur_field and root_param
                            else None
                        )
                    )

                hop_count_len = depth + 1
                final_conf = round(max(0.1, min(0.99, conf * (0.96 ** max(0, depth - 1)))), 3)
                cand_rank = (hop_count_len, -final_conf, 0 if sink_ap else 1)
                key = (root_id, cur_id, sink_kind, sink_line)
                bucket = san_best if is_sanitized else unsan_best
                prev = bucket.get(key)
                if prev is not None:
                    prev_rank = (len(prev.hops), -prev.confidence, 0 if prev.access_path else 1)
                    if cand_rank >= prev_rank:
                        continue

                sink_snippet = str(sink.get("snippet") or "")
                sink_hops, dispatch_hops, raw_closures = _materialize_chain_hops(
                    cur_step,
                    sink_kind,
                    sink_line,
                    sink_snippet,
                    local_san,
                    local_notes,
                    matching_path_san,
                )
                sink_closures = _dedup_fn([*raw_closures, *(sink.get("closure_hops") or ())])
                hop_ids_list = [str(h["symbol_id"]) for h in sink_hops]
                step_locs = _build_steps_fn(
                    sink_hops,
                    sink_line,
                    sink_ap,
                    sink_snippet,
                    local_san,
                )
                bucket[key] = _chain_cls(
                    chain_id=_make_cid_fn(
                        root_id, cur_id, sink_kind, sink_line, hop_ids_list, is_sanitized
                    ),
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
                    dispatch_hops=dispatch_hops,
                    closure_hops=sink_closures,
                    step_locations=step_locs,
                )

            if depth >= hop_limit:
                continue

            call_bindings_by_edge = compiled_cb_bindings.get(cur_id)
            passthroughs_by_dst = compiled_cb_passthroughs.get(cur_id)
            cb_forwards_list = compiled_cb_forwards.get(cur_id)
            active_cb_map = dict(active_callbacks) if active_callbacks else None

            # Expand outgoing field-sensitive callee edges.
            next_is_frontier = depth + 1 >= hop_limit
            for (
                dst_id,
                dst_idx,
                src_field,
                dst_field,
                excl_fields,
                disp_path,
                edge_san,
                edge_weak,
                base_call_line,
                edge_kind,
                edge_conf,
                dmeta,
                edge_closures,
            ) in compiled_edges.get(cur_id, {}).get(cur_param, ()):
                if dst_id in hop_ids:
                    continue
                if next_is_frontier and not has_sinks_by_id.get(dst_id, False):
                    continue
                if cur_param != _IMPLICIT_SOURCE and (cur_field or src_field):
                    if src_field and _field_excl_fn(src_field, cur_excluded):
                        continue
                    if not field_paths_match(cur_field, src_field):
                        continue
                    next_field = _prop_field_fn(cur_field, src_field, dst_field)
                else:
                    next_field = dst_field
                next_excluded = cur_excluded | excl_fields if excl_fields else cur_excluded
                next_disp_path = cur_disp_path or disp_path

                next_san = (
                    active_san
                    if not edge_san
                    else tuple(sorted({*active_san, *edge_san}))
                    if active_san
                    else edge_san
                )
                if (
                    not call_bindings_by_edge
                    and not active_cb_map
                    and (dst_id, dst_idx, next_field, next_excluded, next_san, ()) in seen_states
                ):
                    continue

                remapped_pt: list[tuple[int, str]] = []
                if active_cb_map and passthroughs_by_dst and dst_id in passthroughs_by_dst:
                    for _pt_ln, src_cb_p, dst_cb_p in passthroughs_by_dst[dst_id]:
                        if src_cb_p in active_cb_map:
                            remapped_pt.append((dst_cb_p, active_cb_map[src_cb_p]))

                cb_groups = (
                    call_bindings_by_edge.get((cur_param, dst_id, dst_idx))
                    if call_bindings_by_edge
                    else None
                )
                if cb_groups:
                    for grp_line, grp_pairs in cb_groups:
                        merged_cb = dict(remapped_pt)
                        for cp, csym in grp_pairs:
                            merged_cb[cp] = csym
                        _enqueue_bfs_edge(
                            queue=queue,
                            seen_states=seen_states,
                            san_variant_counts=san_variant_counts,
                            max_san_variants_per_node=max_san_variants_per_node,
                            metas=metas,
                            depth=depth,
                            active_san=active_san,
                            active_weak=active_weak,
                            hop_ids=hop_ids,
                            cur_step=cur_step,
                            conf=conf,
                            dst_id=dst_id,
                            dst_idx=dst_idx,
                            next_field=next_field,
                            next_excluded=next_excluded,
                            next_disp_path=next_disp_path,
                            edge_san=edge_san,
                            edge_weak=edge_weak,
                            call_line=grp_line,
                            edge_kind=edge_kind,
                            edge_conf=edge_conf,
                            dmeta=dmeta,
                            edge_closures=edge_closures,
                            next_callbacks=tuple(sorted(merged_cb.items())),
                        )
                else:
                    next_cbs = tuple(sorted(set(remapped_pt))) if remapped_pt else ()
                    _enqueue_bfs_edge(
                        queue=queue,
                        seen_states=seen_states,
                        san_variant_counts=san_variant_counts,
                        max_san_variants_per_node=max_san_variants_per_node,
                        metas=metas,
                        depth=depth,
                        active_san=active_san,
                        active_weak=active_weak,
                        hop_ids=hop_ids,
                        cur_step=cur_step,
                        conf=conf,
                        dst_id=dst_id,
                        dst_idx=dst_idx,
                        next_field=next_field,
                        next_excluded=next_excluded,
                        next_disp_path=next_disp_path,
                        edge_san=edge_san,
                        edge_weak=edge_weak,
                        call_line=base_call_line,
                        edge_kind=edge_kind,
                        edge_conf=edge_conf,
                        dmeta=dmeta,
                        edge_closures=edge_closures,
                        next_callbacks=next_cbs,
                    )

            # Expand caller-bound higher-order callback invocations (`cb(arg)`).
            if active_cb_map and cb_forwards_list:
                for fwd in cb_forwards_list:
                    if fwd.get("via_passthrough"):
                        continue
                    cb_p = int(fwd["cb_param_idx"])
                    if cb_p not in active_cb_map:
                        continue
                    src_idx = int(fwd["src_idx"])
                    if src_idx != cur_param:
                        continue
                    src_field = str(fwd.get("src_field") or "")
                    if cur_param != _IMPLICIT_SOURCE:
                        if src_field and _field_excl_fn(src_field, cur_excluded):
                            continue
                        if not field_paths_match(cur_field, src_field):
                            continue
                    cb_dst_id = active_cb_map[cb_p]
                    cb_dst_meta = metas.get(cb_dst_id)
                    if cb_dst_meta is None or cb_dst_id in hop_ids:
                        continue
                    cb_call_line = int(fwd.get("call_line") or cur_meta.line_start)
                    cb_edge_san = (
                        tuple(str(x) for x in (fwd.get("sanitizer_notes") or ()))
                        if fwd.get("sanitized")
                        else ()
                    )
                    cb_edge_weak = tuple(str(x) for x in (fwd.get("weak_notes") or ()))
                    cb_excl = cur_excluded | frozenset(
                        str(x) for x in (fwd.get("excluded_fields") or ())
                    )
                    cb_next_field = _prop_field_fn(
                        cur_field, src_field, str(fwd.get("dst_field") or "")
                    )
                    cb_disp = cur_disp_path or (
                        str(fwd["display_path"]) if fwd.get("display_path") else None
                    )
                    cb_hop_rec = {
                        "kind": "callback",
                        "file": cur_meta.summary.file_path,
                        "line": cb_call_line,
                        "enclosing_symbol": cur_meta.summary.name,
                        "captured_vars": [cb_dst_meta.summary.name],
                        "snippet": _cached_snippet(cur_meta.summary.file_path, cb_call_line),
                    }
                    raw_fwd_closures = tuple(dict(c) for c in (fwd.get("closure_hops") or ()))
                    _enqueue_bfs_edge(
                        queue=queue,
                        seen_states=seen_states,
                        san_variant_counts=san_variant_counts,
                        max_san_variants_per_node=max_san_variants_per_node,
                        metas=metas,
                        depth=depth,
                        active_san=active_san,
                        active_weak=active_weak,
                        hop_ids=hop_ids,
                        cur_step=cur_step,
                        conf=conf,
                        dst_id=cb_dst_id,
                        dst_idx=int(fwd["cb_arg_idx"]),
                        next_field=cb_next_field,
                        next_excluded=cb_excl,
                        next_disp_path=cb_disp,
                        edge_san=cb_edge_san,
                        edge_weak=cb_edge_weak,
                        call_line=cb_call_line,
                        edge_kind="callback",
                        edge_conf=0.88,
                        dmeta=None,
                        edge_closures=(*raw_fwd_closures, cb_hop_rec),
                        next_callbacks=(),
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


def _build_callback_dep_adj(
    node_ids: set[str],
    raw_symbols: dict[str, Any],
    sym_rel_paths: dict[str, str],
    sym_langs: dict[str, str],
    file_lines_cache: dict[str, list[str]],
    out_adj: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Build an auxiliary adjacency map adding callback-argument symbol dependencies for Tarjan ordering."""
    by_lang_name: dict[tuple[str, str], list[str]] = defaultdict(list)
    for sid in sorted(node_ids):
        sym = raw_symbols.get(sid)
        if sym is None or getattr(sym, "kind", "") not in _CALLABLE_KINDS:
            continue
        name = str(getattr(sym, "name", "") or "")
        lang = sym_langs.get(sid, "")
        if name and lang:
            by_lang_name[(lang, name)].append(sid)

    if not by_lang_name:
        return out_adj

    dep_adj: dict[str, list[str]] = {sid: list(out_adj.get(sid, ())) for sid in node_ids}
    changed = False
    for sid in sorted(node_ids):
        sym = raw_symbols.get(sid)
        if sym is None:
            continue
        rel = sym_rel_paths.get(sid, "")
        lang = sym_langs.get(sid, "")
        lines = file_lines_cache.get(rel, [])
        if not lines or not lang:
            continue
        ls = max(1, int(getattr(sym, "line_start", 1) or 1))
        le = min(len(lines), max(ls, int(getattr(sym, "line_end", ls) or ls)))
        body_txt = "\n".join(lines[ls - 1 : le])
        if "(" not in body_txt:
            continue
        existing = set(dep_adj[sid])
        added: list[str] = []
        for m in _CALL_ARG_IDENT_RE.finditer(body_txt):
            for tok_m in _TOKEN_IDENT_RE.finditer(m.group(1)):
                cand_sids = by_lang_name.get((lang, tok_m.group(1)))
                if not cand_sids:
                    continue
                for c_sid in cand_sids:
                    if c_sid != sid and c_sid not in existing:
                        existing.add(c_sid)
                        added.append(c_sid)
        if added:
            dep_adj[sid] = sorted(existing)
            changed = True
    return dep_adj if changed else out_adj


def _cb_meta_fingerprint(meta: _FuncMeta) -> tuple[Any, ...]:
    cb_meta = meta.edge_dispatch_meta.get(_CB_META_KEY)
    if not cb_meta:
        return ()
    return (
        len(cb_meta.get("cb_forwards") or ()),
        len(cb_meta.get("cb_passthroughs") or ()),
        len(cb_meta.get("cb_returns") or ()),
        len(cb_meta.get("call_bindings") or ()),
        tuple(cb_meta.get("direct_return_params") or ()),
        bool(cb_meta.get("returned_closure")),
    )


def build_interprocedural_taint_report(
    repo_root: Path,
    supergraph: Any,
    *,
    max_hops: int = 8,
    max_chains: int = 80,
) -> dict[str, Any]:
    """Build a deterministic bottom-up inter-procedural taint report from ``supergraph``."""
    _summarize_fn = _it_attr("_summarize_function", _summarize_function)
    _sccs_fn = _it_attr("_compute_reverse_topo_sccs", _compute_reverse_topo_sccs)
    _select_roots_fn = _it_attr("_select_roots", _select_roots)
    _trace_chains_fn = _it_attr("_trace_chains", _trace_chains)
    _norm_rel_fn = _it_attr("_normalize_rel_path", _normalize_rel_path)
    _max_scc_passes = _it_attr("_MAX_SCC_PASSES", _MAX_SCC_PASSES)
    _dispatch_resolver_cls = _it_attr("DispatchResolver", DispatchResolver)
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
        if kind not in _CALLABLE_KINDS and not (
            kind == "module" and (is_ep or raw_out_edges.get(sid))
        ):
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
    raw_detail_by_pair: dict[tuple[str, str], str] = {}

    for sid in sorted(node_ids):
        seen_dst: dict[str, int] = {}
        for edge in raw_out_edges.get(sid, ()):
            dst_id = str(getattr(edge, "dst_id", "") or "")
            if dst_id not in node_ids:
                continue
            if dst_id == sid:
                self_loops.add(sid)
            raw_kind = str(getattr(edge, "edge_kind", "direct") or "direct")
            norm_kind = _normalize_edge_kind(raw_kind)
            eline = int(getattr(edge, "line", 1) or 1)
            econf = float(getattr(edge, "confidence", 0.9) or 0.9)
            edet = str(getattr(edge, "detail", "") or "")
            if edet and (sid, dst_id) not in raw_detail_by_pair:
                raw_detail_by_pair[(sid, dst_id)] = edet

            prev_idx = seen_dst.get(dst_id)
            if prev_idx is not None:
                prev_t = out_targets[sid][prev_idx]
                prev_prio = _EDGE_KIND_PRIORITY.get(prev_t.edge_kind, 1)
                new_prio = _EDGE_KIND_PRIORITY.get(norm_kind, 1)
                if new_prio > prev_prio or (new_prio == prev_prio and econf > prev_t.confidence):
                    out_targets[sid][prev_idx] = _EdgeTarget(
                        dst_id=dst_id,
                        edge_kind=norm_kind,
                        line=eline or prev_t.line,
                        confidence=max(prev_t.confidence, econf),
                    )
            else:
                seen_dst[dst_id] = len(out_targets[sid])
                out_targets[sid].append(
                    _EdgeTarget(
                        dst_id=dst_id,
                        edge_kind=norm_kind,
                        line=eline,
                        confidence=econf,
                    )
                )
            if dst_id != sid and dst_id not in out_adj[sid]:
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
                    "di_injection",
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

        # Ensure CallSupergraph DI / polymorphic edges without a DispatchResolver entry keep metadata.
        src_sym = raw_symbols.get(sid)
        src_parent = str(getattr(src_sym, "parent_name", "") or "")
        for t in out_targets[sid]:
            if t.edge_kind in {"di_injection", "virtual_dispatch"} and t.dispatch_meta is None:
                dst_sym = raw_symbols.get(t.dst_id)
                dst_parent = str(getattr(dst_sym, "parent_name", "") or "")
                dst_name = str(getattr(dst_sym, "name", "") or "")
                raw_det = raw_detail_by_pair.get((sid, t.dst_id), "")
                t.dispatch_meta = {
                    "src_id": sid,
                    "dst_id": t.dst_id,
                    "edge_kind": t.edge_kind,
                    "line": t.line,
                    "confidence": t.confidence,
                    "interface_name": src_parent or dst_parent,
                    "impl_name": dst_parent,
                    "method_name": dst_name,
                    "framework": "",
                    "detail": raw_det or f"{dst_parent}.{dst_name}",
                }
        out_adj[sid].sort()

    in_sets: dict[str, set[str]] = defaultdict(set)
    for sid in node_ids:
        for edge in raw_in_edges.get(sid, ()):
            src_id = str(getattr(edge, "src_id", "") or "")
            if src_id in node_ids and src_id != sid:
                in_sets[sid].add(src_id)
    for src_id, dsts in out_adj.items():
        for dst_id in dsts:
            if dst_id != src_id:
                in_sets[dst_id].add(src_id)
    for sid in node_ids:
        in_adj[sid] = sorted(in_sets[sid])

    sccs = _sccs_fn(node_ids, out_adj)
    topo_adj = _build_callback_dep_adj(
        node_ids, raw_symbols, sym_rel_paths, sym_langs, file_lines_cache, out_adj
    )
    topo_sccs = sccs if topo_adj is out_adj else _sccs_fn(node_ids, topo_adj)
    metas: dict[str, _FuncMeta] = {}

    for comp in topo_sccs:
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
                fp = (meta.fingerprint(), _cb_meta_fingerprint(meta))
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
