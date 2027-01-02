"""Entrypoint-to-sink candidate path correlation over CallSupergraph, CodeIndex, and RepoSymbolIndex."""

from __future__ import annotations

from collections import deque
from typing import Any

from ..grounding import RepoSymbolIndex, _is_test_or_dead_path
from .common import _MAX_HOPS, MAX_CANDIDATE_PATHS, _rm_attr


def _trace_candidate_paths(
    hits: list[dict[str, Any]],
    entrypoint_by_file: dict[str, list[dict[str, Any]]],
    repo_index: RepoSymbolIndex,
    code_index: Any | None,
    *,
    call_supergraph: Any | None = None,
) -> list[dict[str, Any]]:
    """Correlate offline vuln DB hits to entrypoints via CallSupergraph (<=8 hops) and fallbacks."""
    max_hops = _rm_attr("_MAX_HOPS", _MAX_HOPS)
    max_candidate_paths = _rm_attr("MAX_CANDIDATE_PATHS", MAX_CANDIDATE_PATHS)
    is_test_or_dead_fn = _rm_attr("_is_test_or_dead_path", _is_test_or_dead_path)

    seen: set[tuple[str, str, int, str]] = set()
    paths: list[dict[str, Any]] = []
    callers_cache: dict[str, list[Any]] = {}

    graph = call_supergraph
    if graph is None and code_index is not None and hits:
        from ..call_chain_engine import CallSupergraph

        graph = CallSupergraph.from_code_index(code_index)

    if graph is not None:
        merged_hits = list(hits)
        seen_hit_locs = {
            (str(h.get("file_path") or "").replace("\\", "/"), int(h.get("line") or 0))
            for h in merged_hits
        }
        for bs in graph.discover_builtin_sinks():
            loc = (bs["file_path"], bs["line"])
            if loc not in seen_hit_locs:
                merged_hits.append(bs)
                seen_hit_locs.add(loc)
        flat_eps = [ep for eps in entrypoint_by_file.values() for ep in eps]
        chains = graph.trace_multi_hop_chains(
            flat_eps, merged_hits, max_hops=max_hops, max_chains=max_candidate_paths
        )
        for chain in chains:
            key = (chain.entrypoint_label, chain.sink_file, chain.sink_line, chain.pattern_id or "")
            if key in seen:
                continue
            seen.add(key)
            hop_labels = [f"{h['file_path']}:{h['line']} {h['symbol']}" for h in chain.hops]
            paths.append(
                {
                    "entrypoint": chain.entrypoint_label,
                    "file_path": chain.entrypoint_file,
                    "sink_file": chain.sink_file,
                    "sink_line": chain.sink_line,
                    "pattern_id": chain.pattern_id or "",
                    "cwe_id": chain.cwe_id,
                    "hops": hop_labels,
                    "edge_kinds": list(chain.edge_kinds),
                    "hop_count": chain.hop_count,
                }
            )

    def file_callers(rel_path: str) -> list[Any]:
        if rel_path not in callers_cache:
            if rel_path in repo_index.files:
                ctx = repo_index.lookup_file_context(rel_path, max_callers=12, max_defenses=0)
                callers_cache[rel_path] = [c for c in ctx.callers if not c.is_test]
            else:
                callers_cache[rel_path] = []
        return callers_cache[rel_path]

    def trace_via_code_index(
        sink_file: str, sink_line: int, sink_label: str
    ) -> tuple[str, str, list[str]] | None:
        if code_index is None:
            return None
        enclosing = None
        for sym in code_index.get_file_outline(sink_file):
            if sym.line_start <= sink_line <= sym.line_end:
                if enclosing is None or sym.line_start >= enclosing.line_start:
                    enclosing = sym
        if enclosing is None:
            return None
        tree = code_index.get_call_hierarchy(
            enclosing.name, sink_file, direction="incoming", depth=max_hops, max_nodes=40
        )
        if not tree:
            return None
        queue = deque([(tree, [f"{tree['file_path']}:{tree['line_start']} {tree['name']}"])])
        while queue:
            node, chain = queue.popleft()
            node_file = node["file_path"]
            if node_file in entrypoint_by_file and node_file != sink_file:
                ep = entrypoint_by_file[node_file][0]
                hops = list(reversed(chain)) + [sink_label]
                return ep["symbol"], ep["file_path"], hops
            for parent in node.get("incoming", ()):
                p_label = f"{parent['file_path']}:{parent['line_start']} {parent['name']}"
                queue.append((parent, [*chain, p_label]))
        return None

    def trace_via_repo_index(sink_file: str, sink_label: str) -> tuple[str, str, list[str]] | None:
        queue = deque([(sink_file, [sink_label])])
        visited = {sink_file}
        while queue:
            current, chain = queue.popleft()
            if len(chain) > max_hops + 1:
                continue
            for caller in file_callers(current):
                c_file = caller.file_path
                if c_file in visited:
                    continue
                visited.add(c_file)
                hop = f"{c_file}:{caller.line}"
                next_chain = [hop, *chain]
                if c_file in entrypoint_by_file:
                    ep = entrypoint_by_file[c_file][0]
                    return ep["symbol"], c_file, next_chain
                if caller.is_entrypoint:
                    return hop, c_file, next_chain
                queue.append((c_file, next_chain))
        return None

    matched_sinks = {(p["sink_file"], p["sink_line"], p["pattern_id"]) for p in paths}
    for hit in hits:
        sink_file = hit["file_path"]
        sink_line = hit["line"]
        pattern_id = hit["pattern_id"]
        if not sink_file or is_test_or_dead_fn(sink_file):
            continue
        if (sink_file, sink_line, pattern_id) in matched_sinks:
            continue
        sink_label = f"{sink_file}:{sink_line} {pattern_id}"
        result = None
        if sink_file in entrypoint_by_file:
            ep = entrypoint_by_file[sink_file][0]
            ep_hop = f"{ep['file_path']}:{ep['line']} {ep['symbol']}"
            hops = [ep_hop] if ep["line"] == sink_line else [ep_hop, sink_label]
            result = (ep["symbol"], ep["file_path"], hops)
        if result is None:
            result = trace_via_code_index(sink_file, sink_line, sink_label)
        if result is None:
            result = trace_via_repo_index(sink_file, sink_label)
        if result is None:
            continue
        ep_symbol, ep_file, hops = result
        key = (ep_symbol, sink_file, sink_line, pattern_id)
        if key in seen:
            continue
        seen.add(key)
        paths.append(
            {
                "entrypoint": ep_symbol,
                "file_path": ep_file,
                "sink_file": sink_file,
                "sink_line": sink_line,
                "pattern_id": pattern_id,
                "cwe_id": hit.get("cwe_id"),
                "hops": hops,
                "edge_kinds": ["direct"] * max(0, len(hops) - 1),
                "hop_count": len(hops),
            }
        )
    return paths
