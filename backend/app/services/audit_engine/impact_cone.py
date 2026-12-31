"""Bidirectional git-diff impact cone over the call supergraph."""

from __future__ import annotations

import posixpath
import re
from collections import deque
from collections.abc import Mapping, Sequence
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
    edges_map: Mapping[str, Sequence[Any]],
    neighbor_attr: str,
    max_hops: int,
    extra_adj: Mapping[str, Sequence[str]] | None = None,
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
        if extra_adj:
            for nxt in extra_adj.get(sid, ()):
                if not nxt or nxt in distances:
                    continue
                distances[nxt] = depth + 1
                queue.append((nxt, depth + 1))
    return distances


def _resolve_symbol_ids_for_name(
    supergraph: CallSupergraph,
    rel_path: str,
    symbol_name: str,
) -> list[str]:
    if not rel_path or not symbol_name:
        return []
    target = symbol_name.strip()
    if not target:
        return []
    if target in supergraph.symbols:
        return [target]
    short = target.split("(", 1)[0].strip().replace("::", ".").rsplit(".", 1)[-1]
    matches: list[str] = []
    for sid in supergraph.by_file.get(rel_path, ()):
        sym = supergraph.symbols.get(sid)
        if sym is None:
            continue
        if sym.name == target or sym.name == short or getattr(sym, "qualified_name", "") == target:
            matches.append(sid)
    return sorted(matches)


def _extract_chain_graph_extensions(
    chains: Sequence[Any],
    supergraph: CallSupergraph,
) -> tuple[
    list[dict[str, Any]],
    dict[str, list[str]],
    dict[str, list[str]],
    dict[str, str],
    dict[str, set[str]],
]:
    """Extract bidirectional v2 dispatch/closure edges and symbol-to-file hints from chains."""
    chain_dicts: list[dict[str, Any]] = []
    extra_in: dict[str, set[str]] = {}
    extra_out: dict[str, set[str]] = {}
    extra_symbol_files: dict[str, str] = {}
    chain_symbols_by_idx: dict[str, set[str]] = {}

    def _add_edge(src: str, dst: str) -> None:
        if not src or not dst or src == dst:
            return
        extra_out.setdefault(src, set()).add(dst)
        extra_in.setdefault(dst, set()).add(src)

    def _record_sym_file(sid: str, raw_file: Any) -> None:
        if not sid or sid in supergraph.symbols:
            return
        rel = _clean_rel_path(raw_file)
        if rel:
            extra_symbol_files.setdefault(sid, rel)

    for idx, chain in enumerate(chains):
        data = _chain_to_dict(chain)
        if data is None:
            continue
        chain_dicts.append(data)
        chain_syms: set[str] = set()

        for key in ("entrypoint_id", "sink_id", "source_symbol_id", "sink_symbol_id"):
            val = data.get(key)
            if isinstance(val, str) and val:
                chain_syms.add(val)

        if isinstance(data.get("source_symbol_id"), str):
            _record_sym_file(data["source_symbol_id"], data.get("entrypoint_file"))
        if isinstance(data.get("sink_symbol_id"), str):
            _record_sym_file(data["sink_symbol_id"], data.get("sink_file") or data.get("file_path"))

        hop_ids: list[str] = []
        for hop in data.get("hops") or ():
            if not isinstance(hop, Mapping):
                continue
            sid = hop.get("symbol_id")
            if isinstance(sid, str) and sid:
                chain_syms.add(sid)
                hop_ids.append(sid)
                _record_sym_file(sid, hop.get("file_path") or hop.get("file"))

        for step_loc in data.get("step_locations") or ():
            if not isinstance(step_loc, Mapping):
                continue
            sid = step_loc.get("symbol_id")
            if isinstance(sid, str) and sid:
                chain_syms.add(sid)
                _record_sym_file(sid, step_loc.get("file_path") or step_loc.get("file"))

        # Traverse interproc_taint v2 virtual-dispatch / DI edges.
        for dhop in data.get("dispatch_hops") or ():
            if not isinstance(dhop, Mapping):
                continue
            src = dhop.get("src_id") or dhop.get("caller_id")
            dst = dhop.get("dst_id") or dhop.get("callee_id") or dhop.get("target_id")
            src_s = str(src).strip() if src else ""
            dst_s = str(dst).strip() if dst else ""
            if src_s:
                chain_syms.add(src_s)
                _record_sym_file(src_s, dhop.get("src_file") or dhop.get("caller_file") or dhop.get("file_path"))
            if dst_s:
                chain_syms.add(dst_s)
                _record_sym_file(dst_s, dhop.get("dst_file") or dhop.get("callee_file") or dhop.get("target_file") or dhop.get("file_path"))
            if src_s and dst_s:
                _add_edge(src_s, dst_s)

        # Traverse interproc_taint v2 closure / callback capture hops.
        prev_closure_syms: list[str] = []
        source_sym = str(data.get("source_symbol_id") or data.get("entrypoint_id") or "").strip()
        sink_sym = str(data.get("sink_symbol_id") or data.get("sink_id") or "").strip()
        for chop in data.get("closure_hops") or ():
            if not isinstance(chop, Mapping):
                continue
            c_src = str(chop.get("src_id") or "").strip()
            c_dst = str(chop.get("dst_id") or chop.get("target_id") or "").strip()
            rel = _clean_rel_path(chop.get("file") or chop.get("file_path"))
            c_syms: list[str] = []
            if isinstance(chop.get("symbol_id"), str) and chop["symbol_id"].strip():
                sym_id = chop["symbol_id"].strip()
                c_syms.append(sym_id)
                _record_sym_file(sym_id, rel)
            enc_name = str(chop.get("enclosing_symbol") or "").strip()
            if enc_name and rel:
                resolved = _resolve_symbol_ids_for_name(supergraph, rel, enc_name)
                if resolved:
                    c_syms.extend(resolved)
                elif not c_syms:
                    line_no = int(chop.get("line") or 0)
                    synth_id = f"closure:{rel}:{line_no}:{enc_name}"
                    c_syms.append(synth_id)
                    _record_sym_file(synth_id, rel)
            elif rel and not c_syms and not c_src and not c_dst:
                line_no = int(chop.get("line") or 0)
                synth_id = f"closure:{rel}:{line_no}"
                c_syms.append(synth_id)
                _record_sym_file(synth_id, rel)
            if c_src:
                chain_syms.add(c_src)
                _record_sym_file(c_src, chop.get("src_file") or rel)
            if c_dst:
                chain_syms.add(c_dst)
                _record_sym_file(c_dst, chop.get("dst_file") or chop.get("target_file") or rel)
            if c_src and c_dst:
                _add_edge(c_src, c_dst)
            for c_sid in c_syms:
                chain_syms.add(c_sid)
                for p_sid in prev_closure_syms:
                    _add_edge(p_sid, c_sid)
                if source_sym:
                    _add_edge(source_sym, c_sid)
                if sink_sym:
                    _add_edge(c_sid, sink_sym)
            if c_syms:
                prev_closure_syms = c_syms
            elif c_src or c_dst:
                prev_closure_syms = [s for s in (c_dst, c_src) if s][:1]

        # Ensure hop sequence links carry connectivity for v2 chains without supergraph edges.
        if data.get("dispatch_hops") or data.get("closure_hops"):
            for left, right in zip(hop_ids, hop_ids[1:], strict=False):
                _add_edge(left, right)

        chain_symbols_by_idx[str(idx)] = chain_syms

    return (
        chain_dicts,
        {k: sorted(v) for k, v in extra_in.items()},
        {k: sorted(v) for k, v in extra_out.items()},
        extra_symbol_files,
        chain_symbols_by_idx,
    )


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
    truncated_count: int = 0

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
            "truncated_count": self.truncated_count,
        }


def compute_impact_cone(
    diff_scope: Any,
    supergraph: CallSupergraph,
    *,
    total_indexed_files: int | None = None,
    chains: Sequence[Any] = (),
    max_hops: int = 8,
    max_files: int = 500,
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

    chain_dicts, extra_in, extra_out, extra_symbol_files, chain_symbols_by_idx = (
        _extract_chain_graph_extensions(chains, supergraph)
    )

    seeds = sorted(changed_symbol_ids)
    hop_limit = max(0, int(max_hops))
    caller_dists = _bfs(seeds, supergraph.in_edges, "src_id", hop_limit, extra_in)
    callee_dists = _bfs(seeds, supergraph.out_edges, "dst_id", hop_limit, extra_out)

    impacted_symbol_ids = set(caller_dists) | set(callee_dists)
    unchanged_callee_symbols = sorted(sid for sid in callee_dists if sid not in changed_symbol_ids)

    file_dist: dict[str, int] = dict.fromkeys(changed_files, 0)
    for sid in impacted_symbol_ids:
        sym = supergraph.symbols.get(sid)
        raw_rel = sym.file_path if sym is not None else extra_symbol_files.get(sid)
        rel = _clean_rel_path(raw_rel)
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
    limit = max(0, int(max_files))
    impacted_files = ordered_files[:limit]
    truncated_count = max(0, len(ordered_files) - len(impacted_files))

    impacted_chains: list[dict[str, Any]] = []
    for idx, data in enumerate(chain_dicts):
        if chain_symbols_by_idx.get(str(idx), set()) & impacted_symbol_ids:
            impacted_chains.append(data)

    if total_indexed_files is None:
        indexed_pool = {
            rel for sym in supergraph.symbols.values() if (rel := _clean_rel_path(sym.file_path))
        }
        indexed_pool.update(rel for raw in supergraph.by_file if (rel := _clean_rel_path(raw)))
        indexed_pool.update(extra_symbol_files.values())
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
        truncated_count=truncated_count,
    )


_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_CLOSED_FINDING_STATES: frozenset[str] = frozenset({"rejected_fp", "fixed", "resolved", "closed"})


def _norm_symbol(raw: Any) -> str:
    cleaned = str(raw or "").strip()
    if not cleaned:
        return ""
    cleaned = cleaned.split("(", 1)[0].strip().replace("#", ".").replace("::", ".")
    parts = [part.strip().casefold() for part in cleaned.split(".") if part.strip()]
    return ".".join(parts[-2:]) if parts else ""


def _canonical_cwe_or_type(finding: Mapping[str, Any]) -> str:
    cwe_id = finding.get("cwe_id")
    title = finding.get("title")
    cwe: str | None = None
    try:
        from .blackboard.store import canonical_cwe

        cwe = canonical_cwe(cwe_id, title)
    except ImportError:
        cwe = None
    if cwe:
        return cwe
    raw_type = (
        finding.get("vulnerability_type")
        or finding.get("vuln_type")
        or finding.get("type")
        or finding.get("rule_id")
        or ""
    )
    return re.sub(r"[\W_]+", "_", str(raw_type).casefold()).strip("_")


def _finding_canonical_key(finding: Mapping[str, Any]) -> str | tuple[str, str, str]:
    fp = str(finding.get("fingerprint") or "").strip()
    if fp:
        return fp
    return (
        _canonical_cwe_or_type(finding),
        _clean_rel_path(finding.get("file_path")),
        _norm_symbol(finding.get("symbol_name") or finding.get("symbol")),
    )


def _finding_severity_rank(finding: Mapping[str, Any]) -> int:
    return _SEVERITY_RANK.get(str(finding.get("severity") or "").strip().lower(), -1)


def _is_finding_closed(finding: Mapping[str, Any]) -> bool:
    for field in ("critic_verdict", "status", "verification_status", "verification_tier"):
        if str(finding.get(field) or "").strip().lower() in _CLOSED_FINDING_STATES:
            return True
    return False


def _index_findings(
    findings: Sequence[Mapping[str, Any]],
) -> dict[str | tuple[str, str, str], dict[str, Any]]:
    indexed: dict[str | tuple[str, str, str], dict[str, Any]] = {}
    for item in findings:
        key = _finding_canonical_key(item)
        entry = dict(item)
        existing = indexed.get(key)
        if existing is None:
            indexed[key] = entry
            continue
        existing_closed = _is_finding_closed(existing)
        entry_closed = _is_finding_closed(entry)
        if (existing_closed and not entry_closed) or (
            existing_closed == entry_closed
            and _finding_severity_rank(entry) > _finding_severity_rank(existing)
        ):
            indexed[key] = entry
    return indexed


def compare_findings_to_baseline(
    current_findings: Sequence[Mapping[str, Any]],
    baseline_findings: Sequence[Mapping[str, Any]],
    impact_cone: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare current findings against a baseline with optional diff impact-cone classification."""
    current_map = _index_findings(current_findings)
    baseline_map = _index_findings(baseline_findings)

    cone_files: set[str] | None = None
    if isinstance(impact_cone, Mapping):
        cone_files = set()
        for field in ("impacted_files", "changed_files"):
            for raw in impact_cone.get(field) or ():
                if rel := _clean_rel_path(raw):
                    cone_files.add(rel)

    new_in_diff: list[dict[str, Any]] = []
    out_of_cone_new: list[dict[str, Any]] = []
    fixed_since_baseline: list[dict[str, Any]] = []
    persistent: list[dict[str, Any]] = []
    regressed: list[dict[str, Any]] = []

    for key, cur in current_map.items():
        base = baseline_map.get(key)
        if base is None:
            if _is_finding_closed(cur):
                continue
            rel = _clean_rel_path(cur.get("file_path"))
            if cone_files is None or rel in cone_files:
                new_in_diff.append(cur)
            else:
                out_of_cone_new.append(cur)
            continue

        base_closed = _is_finding_closed(base)
        cur_closed = _is_finding_closed(cur)
        if not base_closed and cur_closed:
            fixed_since_baseline.append(cur)
            continue

        persistent.append(cur)
        if base_closed and not cur_closed:
            regressed.append(cur)
        elif not base_closed and not cur_closed:
            base_rank = _finding_severity_rank(base)
            cur_rank = _finding_severity_rank(cur)
            if base_rank >= 0 and cur_rank > base_rank:
                regressed.append(cur)

    for key, base in baseline_map.items():
        if key not in current_map and not _is_finding_closed(base):
            fixed_since_baseline.append(base)

    return {
        "new_in_diff": new_in_diff,
        "out_of_cone_new": out_of_cone_new,
        "fixed_since_baseline": fixed_since_baseline,
        "persistent": persistent,
        "regressed": regressed,
        "summary": {
            "new_in_diff": len(new_in_diff),
            "out_of_cone_new": len(out_of_cone_new),
            "fixed_since_baseline": len(fixed_since_baseline),
            "persistent": len(persistent),
            "regressed": len(regressed),
        },
    }
