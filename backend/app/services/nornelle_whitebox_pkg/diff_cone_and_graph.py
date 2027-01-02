"""Bidirectional diff-cone impact analysis and bounded call-graph export."""

from __future__ import annotations

from collections import deque
from typing import Any

from . import _wb_attr
from .diff_parser import parse_unified_diff
from .models_and_cache import DiffConeRequestModel, WhiteboxSnapshot
from .sanitization import _scrub_text, _to_repo_rel_posix


def _range_overlaps_hunk(start: int, end: int, hunk: dict[str, Any]) -> bool:
    added = hunk.get("added_lines") or ()
    removed = hunk.get("removed_lines") or ()
    anchors = hunk.get("anchor_lines") or ()
    if added or removed or anchors:
        return (
            any(start <= ln <= end for ln in added)
            or any(start <= ln <= end for ln in removed)
            or any(start <= ln <= end for ln in anchors)
        )
    new_count = int(hunk.get("new_count") or 0)
    new_start = int(hunk.get("new_start") or 0)
    if new_count > 0 and new_start > 0:
        if start <= new_start + new_count - 1 and end >= new_start:
            return True
    old_count = int(hunk.get("old_count") or 0)
    old_start = int(hunk.get("old_start") or 0)
    if old_count > 0 and old_start > 0:
        if start <= old_start + old_count - 1 and end >= old_start:
            return True
    return False


def _symbol_overlaps_hunks(line_start: int, line_end: int, hunks: list[dict[str, Any]]) -> bool:
    if not hunks:
        return line_start <= 0
    if line_start <= 0:
        return True
    end = max(line_start, line_end)
    return any(_range_overlaps_hunk(line_start, end, hunk) for hunk in hunks)


def _line_overlaps_hunks(line: int, hunks: list[dict[str, Any]]) -> bool:
    if line <= 0 or not hunks:
        return False
    return any(_range_overlaps_hunk(line, line, hunk) for hunk in hunks)


def _bounded_bfs(
    seeds: list[str],
    adj: dict[str, list[str]],
    max_hops: int,
    max_nodes: int,
) -> tuple[dict[str, int], bool]:
    dist: dict[str, int] = {}
    queue: deque[str] = deque()
    truncated = False
    for sid in seeds:
        if len(dist) >= max_nodes:
            truncated = True
            break
        if sid not in dist:
            dist[sid] = 0
            queue.append(sid)

    while queue:
        cur = queue.popleft()
        cur_depth = dist[cur]
        neighbors = adj.get(cur)
        if not neighbors:
            continue
        if cur_depth >= max_hops:
            if any(nb not in dist for nb in neighbors):
                truncated = True
            continue
        for nb in neighbors:
            if nb in dist:
                continue
            if len(dist) >= max_nodes:
                truncated = True
                break
            dist[nb] = cur_depth + 1
            queue.append(nb)
    return dist, truncated


def compute_diff_cone_from_snapshot(
    snapshot: WhiteboxSnapshot,
    request: DiffConeRequestModel | dict[str, Any],
) -> dict[str, Any]:
    req = (
        request
        if isinstance(request, DiffConeRequestModel)
        else DiffConeRequestModel.model_validate(request)
    )
    max_rev = int(req.max_reverse_hops)
    max_fwd = int(req.max_forward_hops)
    max_nodes = int(req.max_nodes)
    roots = snapshot._workspace_roots
    graph = snapshot.supergraph

    parse_diff_fn = _wb_attr("parse_unified_diff", parse_unified_diff)
    file_hunks = parse_diff_fn(req.unified_diff)
    if not file_hunks:
        return {
            "changed_files": [],
            "hunks": [],
            "impacted_files": [],
            "direct_symbols": [],
            "impacted_symbols": [],
            "impacted_routes": [],
            "impacted_sinks": [],
            "truncated": False,
            "max_reverse_hops": max_rev,
            "max_forward_hops": max_fwd,
        }

    changed_files_set: set[str] = set()
    hunks_by_file: dict[str, list[dict[str, Any]]] = {}
    for fh in file_hunks:
        path = fh["path"]
        old_path = fh["old_path"]
        if path:
            changed_files_set.add(path)
            hunks_by_file.setdefault(path, []).extend(fh["hunks"])
        if old_path and old_path != path:
            changed_files_set.add(old_path)
            hunks_by_file.setdefault(old_path, []).extend(fh["hunks"])

    sym_by_id: dict[str, dict[str, Any]] = {}
    syms_by_file: dict[str, list[dict[str, Any]]] = {}
    for sid, sym in graph.symbols.items():
        rel = _to_repo_rel_posix(sym.file_path, roots)
        start = int(sym.line_start or 0)
        end = max(start, int(sym.line_end or start))
        entry = {
            "id": sid,
            "name": _scrub_text(sym.name, roots=roots, max_chars=256),
            "file_path": rel,
            "start_line": start,
            "end_line": end,
            "kind": sym.kind,
        }
        sym_by_id[sid] = entry
        if rel:
            syms_by_file.setdefault(rel, []).append(entry)

    fwd_adj: dict[str, list[str]] = {}
    rev_adj: dict[str, list[str]] = {}
    edge_seen: set[tuple[str, str]] = set()
    for src_id, edges in graph.out_edges.items():
        for edge in edges:
            edge_key = (src_id, edge.dst_id)
            if edge_key in edge_seen:
                continue
            edge_seen.add(edge_key)
            fwd_adj.setdefault(src_id, []).append(edge.dst_id)
            rev_adj.setdefault(edge.dst_id, []).append(src_id)
    for adj in (fwd_adj, rev_adj):
        for lst in adj.values():
            lst.sort()

    seed_set: set[str] = set()
    for fp, hunks in hunks_by_file.items():
        for sym_entry in syms_by_file.get(fp, ()):
            if _symbol_overlaps_hunks(sym_entry["start_line"], sym_entry["end_line"], hunks):
                seed_set.add(sym_entry["id"])

    all_sinks: list[dict[str, Any]] = [
        sink for items in snapshot.sinks.values() for sink in items
    ]
    direct_line_sinks: set[int] = set()
    for idx, sink in enumerate(all_sinks):
        fp = _to_repo_rel_posix(sink.get("file_path"), roots)
        if fp in hunks_by_file and _line_overlaps_hunks(
            int(sink.get("line") or 0), hunks_by_file[fp]
        ):
            direct_line_sinks.add(idx)
            sid = str(sink.get("symbol_id") or "").strip()
            if sid:
                seed_set.add(sid)

    seeds = sorted(seed_set)
    rev_dist, rev_trunc = _bounded_bfs(seeds, rev_adj, max_rev, max_nodes)
    fwd_dist, fwd_trunc = _bounded_bfs(seeds, fwd_adj, max_fwd, max_nodes)
    truncated = rev_trunc or fwd_trunc

    impacted_files_set = set(changed_files_set)
    all_impacted_ids = set(rev_dist) | set(fwd_dist)
    impacted_symbols: list[dict[str, Any]] = []
    for sid in all_impacted_ids:
        in_rev = sid in rev_dist
        in_fwd = sid in fwd_dist
        r_hop = rev_dist.get(sid, 0)
        f_hop = fwd_dist.get(sid, 0)
        if (in_rev and r_hop == 0) or (in_fwd and f_hop == 0):
            relation = "direct"
            hops = 0
        elif in_rev and in_fwd:
            relation = "both"
            hops = min(r_hop, f_hop)
        elif in_rev:
            relation = "upstream_caller"
            hops = r_hop
        else:
            relation = "downstream_callee"
            hops = f_hop

        sym_info = sym_by_id.get(sid)
        if sym_info is not None:
            if sym_info["file_path"]:
                impacted_files_set.add(sym_info["file_path"])
            impacted_symbols.append({**sym_info, "relation": relation, "hops": hops})
        else:
            impacted_symbols.append(
                {
                    "id": sid,
                    "name": "",
                    "file_path": "",
                    "start_line": 0,
                    "end_line": 0,
                    "kind": "",
                    "relation": relation,
                    "hops": hops,
                }
            )
    impacted_symbols.sort(key=lambda s: (s["hops"], s["id"]))

    route_dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rt in snapshot.route_bindings:
        sid = str(rt.get("symbol_id") or "").strip()
        best_hop: int | None = None
        if sid in rev_dist:
            best_hop = rev_dist[sid]
        if sid:
            for mw_id in graph._route_middleware.get(sid, ()):
                if mw_id in rev_dist and (best_hop is None or rev_dist[mw_id] < best_hop):
                    best_hop = rev_dist[mw_id]
        for g in rt.get("guards") or ():
            g_str = str(g).strip()
            if g_str in rev_dist and (best_hop is None or rev_dist[g_str] < best_hop):
                best_hop = rev_dist[g_str]
            else:
                g_tail = g_str.rsplit(".", 1)[-1].split("(", 1)[0]
                for cand_id in graph.by_name.get(g_tail, ()):
                    if cand_id in rev_dist and (best_hop is None or rev_dist[cand_id] < best_hop):
                        best_hop = rev_dist[cand_id]
        if best_hop is None:
            continue
        method = str(rt.get("method") or "ANY").upper()
        path = _scrub_text(str(rt.get("path") or "/"), roots=roots, max_chars=512)
        route_key = (method, path, sid)
        cand = {
            "method": method,
            "path": path,
            "symbol_id": sid,
            "guards": list(rt.get("guards") or []),
            "hops": best_hop,
        }
        prev = route_dedup.get(route_key)
        if prev is None or cand["hops"] < prev["hops"]:
            route_dedup[route_key] = cand

    impacted_routes = sorted(
        route_dedup.values(),
        key=lambda r: (r["hops"], r["method"], r["path"], r["symbol_id"]),
    )

    sink_dedup: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    for idx, sink in enumerate(all_sinks):
        sid = str(sink.get("symbol_id") or "").strip()
        if idx in direct_line_sinks:
            hop = 0
        elif sid in fwd_dist:
            hop = fwd_dist[sid]
        else:
            continue
        fp = _to_repo_rel_posix(sink.get("file_path"), roots)
        if not fp and sid in sym_by_id:
            fp = sym_by_id[sid]["file_path"]
        if fp:
            impacted_files_set.add(fp)
        line = int(sink.get("line") or 0)
        sink_kind = str(sink.get("sink_kind") or "")
        sink_key = (sid, sink_kind, fp, line)
        cand = {
            "symbol_id": sid,
            "sink_kind": sink_kind,
            "file_path": fp,
            "line": line,
            "severity": str(sink.get("severity") or ""),
            "hops": hop,
        }
        prev = sink_dedup.get(sink_key)
        if prev is None or cand["hops"] < prev["hops"]:
            sink_dedup[sink_key] = cand

    impacted_sinks = sorted(
        sink_dedup.values(),
        key=lambda s: (s["hops"], s["sink_kind"], s["symbol_id"], s["file_path"], s["line"]),
    )

    return {
        "changed_files": sorted(changed_files_set),
        "hunks": file_hunks,
        "impacted_files": sorted(impacted_files_set),
        "direct_symbols": seeds,
        "impacted_symbols": impacted_symbols,
        "impacted_routes": impacted_routes,
        "impacted_sinks": impacted_sinks,
        "truncated": truncated,
        "max_reverse_hops": max_rev,
        "max_forward_hops": max_fwd,
    }


def export_call_graph_from_snapshot(
    snapshot: WhiteboxSnapshot,
    *,
    max_symbols: int = 4000,
    max_edges: int = 12000,
) -> dict[str, Any]:
    roots = snapshot._workspace_roots
    graph = snapshot.supergraph
    sym_cap = max(0, int(max_symbols))
    edge_cap = max(0, int(max_edges))

    all_symbols: list[dict[str, Any]] = []
    for sid, sym in graph.symbols.items():
        rel = _to_repo_rel_posix(sym.file_path, roots)
        start = int(sym.line_start or 0)
        end = max(start, int(sym.line_end or start))
        all_symbols.append(
            {
                "id": sid,
                "name": _scrub_text(sym.name, roots=roots, max_chars=256),
                "file_path": rel,
                "start_line": start,
                "end_line": end,
                "kind": sym.kind,
            }
        )
    all_symbols.sort(key=lambda s: (s["file_path"], s["start_line"], s["id"]))
    exported_symbols = all_symbols[:sym_cap]
    exported_ids = {s["id"] for s in exported_symbols}

    edge_seen: set[tuple[str, str, str]] = set()
    exported_edges: list[dict[str, Any]] = []
    for src_id in sorted(graph.out_edges):
        if src_id not in exported_ids:
            continue
        for edge in graph.out_edges[src_id]:
            if edge.dst_id not in exported_ids:
                continue
            key = (src_id, edge.dst_id, edge.edge_kind)
            if key in edge_seen:
                continue
            edge_seen.add(key)
            exported_edges.append(
                {
                    "caller": src_id,
                    "callee": edge.dst_id,
                    "kind": edge.edge_kind,
                }
            )
    exported_edges.sort(key=lambda e: (e["caller"], e["callee"], e["kind"]))
    exported_edges = exported_edges[:edge_cap]

    routes = [
        {
            "method": rt["method"],
            "path": _scrub_text(rt["path"], roots=roots, max_chars=512),
            "symbol_id": rt["symbol_id"],
            "guards": list(rt["guards"]),
        }
        for rt in snapshot.route_bindings
    ]

    sinks: list[dict[str, Any]] = []
    for sid in sorted(snapshot.sinks):
        if sid not in exported_ids:
            continue
        for sk in snapshot.sinks[sid]:
            sinks.append(
                {
                    "symbol_id": sid,
                    "sink_kind": sk["sink_kind"],
                    "file_path": _to_repo_rel_posix(sk["file_path"], roots),
                    "line": int(sk["line"] or 0),
                    "severity": sk["severity"],
                }
            )
    sinks.sort(key=lambda s: (s["file_path"], s["line"], s["sink_kind"], s["symbol_id"]))

    return {
        "symbols": exported_symbols,
        "edges": exported_edges,
        "routes": routes,
        "sinks": sinks,
    }
