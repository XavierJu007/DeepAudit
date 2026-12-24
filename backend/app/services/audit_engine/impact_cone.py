"""Bidirectional git-diff impact cone over the call supergraph."""

from __future__ import annotations

import posixpath
import re
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .call_chain_engine import CallSupergraph

_CONTAINER_KINDS: frozenset[str] = frozenset({"class", "interface", "struct", "module"})
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:/")


def _clean_rel_path(raw: str | None) -> str:
    """Return a host-path-free POSIX relative path, or empty string if unsafe."""
    if not raw or "\x00" in raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if not text or text.startswith("/") or _WINDOWS_DRIVE_RE.match(text):
        return ""
    norm = posixpath.normpath(text)
    if norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm in {".", ".."} or norm.startswith("../") or "/../" in f"/{norm}/":
        return ""
    return norm


def _normalize_intervals(raw_intervals: Any) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    if not isinstance(raw_intervals, Sequence) or isinstance(raw_intervals, (str, bytes)):
        return out
    for item in raw_intervals:
        if not isinstance(item, Sequence) or len(item) < 2:
            continue
        start, end = int(item[0]), int(item[1])
        out.append((start, end) if start <= end else (end, start))
    return out


def _symbols_for_file(
    supergraph: CallSupergraph,
    rel_path: str,
    intervals: list[tuple[int, int]],
) -> list[str]:
    sids = supergraph.by_file.get(rel_path, ())
    if not sids:
        return []
    if intervals:
        matched_funcs: set[str] = set()
        matched_containers: set[str] = set()
        for lo, hi in intervals:
            for sid in sids:
                sym = supergraph.symbols[sid]
                if sym.line_start <= hi and sym.line_end >= lo:
                    if sym.kind in _CONTAINER_KINDS:
                        matched_containers.add(sid)
                    else:
                        matched_funcs.add(sid)
        if matched_funcs:
            return sorted(matched_funcs)
        if matched_containers:
            return sorted(matched_containers)
    non_containers = [sid for sid in sids if supergraph.symbols[sid].kind not in _CONTAINER_KINDS]
    return sorted(non_containers or sids)


def _bfs(
    seeds: Sequence[str],
    edges_map: dict[str, list[Any]],
    neighbor_attr: str,
    max_hops: int,
) -> dict[str, int]:
    """Cycle-safe BFS returning {symbol_id: min_hop_distance}."""
    distances: dict[str, int] = dict.fromkeys(seeds, 0)
    queue: deque[tuple[str, int]] = deque((sid, 0) for sid in seeds)
    while queue:
        sid, depth = queue.popleft()
        if depth >= max_hops:
            continue
        for edge in edges_map.get(sid, ()):
            nxt = getattr(edge, neighbor_attr, None)
            if not nxt or nxt in distances:
                continue
            distances[nxt] = depth + 1
            queue.append((nxt, depth + 1))
    return distances


def _chain_to_dict(chain: Any) -> dict[str, Any] | None:
    if hasattr(chain, "to_dict"):
        data = chain.to_dict()
        return dict(data) if isinstance(data, dict) else None
    if isinstance(chain, dict):
        return dict(chain)
    return None


@dataclass(slots=True)
class ImpactCone:
    diff_base: str
    changed_files: list[str]
    changed_symbols: list[str]
    impacted_files: list[str]
    impacted_chains: list[dict[str, Any]]
    unchanged_callee_symbols: list[str]
    total_indexed_files: int
    reduction_ratio: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "diff_base": self.diff_base,
            "changed_files": list(self.changed_files),
            "changed_symbols": list(self.changed_symbols),
            "impacted_files": list(self.impacted_files),
            "impacted_chains": [dict(c) for c in self.impacted_chains],
            "unchanged_callee_symbols": list(self.unchanged_callee_symbols),
            "total_indexed_files": self.total_indexed_files,
            "reduction_ratio": self.reduction_ratio,
        }


def compute_impact_cone(
    diff_scope: Any,
    supergraph: CallSupergraph,
    *,
    total_indexed_files: int | None = None,
    chains: Sequence[Any] = (),
    max_hops: int = 8,
    max_files: int = 120,
) -> ImpactCone:
    """Compute bidirectional caller/callee impact cone from a diff scope."""
    diff_base = str(getattr(diff_scope, "diff_base", "") or "")
    raw_changed_files = getattr(diff_scope, "changed_files", ()) or ()
    raw_changed_lines = getattr(diff_scope, "changed_lines", {}) or {}

    changed_files = sorted({rel for raw in raw_changed_files if (rel := _clean_rel_path(raw))})
    lines_by_file: dict[str, list[tuple[int, int]]] = {}
    if isinstance(raw_changed_lines, dict):
        for raw_key, raw_intervals in raw_changed_lines.items():
            rel = _clean_rel_path(raw_key)
            if rel:
                lines_by_file.setdefault(rel, []).extend(_normalize_intervals(raw_intervals))

    changed_symbol_ids: set[str] = set()
    for rel in changed_files:
        changed_symbol_ids.update(_symbols_for_file(supergraph, rel, lines_by_file.get(rel, [])))

    seeds = sorted(changed_symbol_ids)
    hop_limit = max(0, int(max_hops))
    caller_dists = _bfs(seeds, supergraph.in_edges, "src_id", hop_limit)
    callee_dists = _bfs(seeds, supergraph.out_edges, "dst_id", hop_limit)

    impacted_symbol_ids = set(caller_dists) | set(callee_dists)
    unchanged_callee_symbols = sorted(sid for sid in callee_dists if sid not in changed_symbol_ids)

    file_dist: dict[str, int] = dict.fromkeys(changed_files, 0)
    for sid in impacted_symbol_ids:
        sym = supergraph.symbols.get(sid)
        if sym is None:
            continue
        rel = _clean_rel_path(sym.file_path)
        if not rel:
            continue
        dist = min(
            caller_dists.get(sid, hop_limit + 1),
            callee_dists.get(sid, hop_limit + 1),
        )
        prev = file_dist.get(rel)
        if prev is None or dist < prev:
            file_dist[rel] = dist

    ordered_files = sorted(file_dist, key=lambda f: (file_dist[f], f))
    impacted_files = ordered_files[: max(0, int(max_files))]

    impacted_chains: list[dict[str, Any]] = []
    for chain in chains:
        data = _chain_to_dict(chain)
        if data is None:
            continue
        chain_syms: set[str] = set()
        for key in ("entrypoint_id", "sink_id"):
            val = data.get(key)
            if isinstance(val, str) and val:
                chain_syms.add(val)
        for hop in data.get("hops") or ():
            if isinstance(hop, dict) and isinstance(hop.get("symbol_id"), str):
                chain_syms.add(hop["symbol_id"])
        if chain_syms & impacted_symbol_ids:
            impacted_chains.append(data)

    if total_indexed_files is None:
        indexed_pool = {
            rel for sym in supergraph.symbols.values() if (rel := _clean_rel_path(sym.file_path))
        }
        indexed_pool.update(rel for raw in supergraph.by_file if (rel := _clean_rel_path(raw)))
        indexed_pool.update(changed_files)
        total_files = len(indexed_pool)
    else:
        total_files = max(0, int(total_indexed_files))

    ratio = 1.0 - (len(impacted_files) / max(1, total_files))
    reduction_ratio = round(max(0.0, min(1.0, ratio)), 4)

    return ImpactCone(
        diff_base=diff_base,
        changed_files=changed_files,
        changed_symbols=seeds,
        impacted_files=impacted_files,
        impacted_chains=impacted_chains,
        unchanged_callee_symbols=unchanged_callee_symbols,
        total_indexed_files=total_files,
        reduction_ratio=reduction_ratio,
    )
