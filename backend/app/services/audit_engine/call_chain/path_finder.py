"""Sink discovery, multi-hop chain tracing, compositional summaries, and packets."""

from __future__ import annotations

import ast
import hashlib
import heapq
import posixpath
import re
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Literal

from ..intelligence._detection import TEST_PATH
from ..taint_flow_multilang import analyze_function_taint
from . import _cc_attr
from .models import (
    _AUTH_GUARD_RE,
    _CS_DESERIALIZE_RE,
    _CS_HTTP_GETASYNC_RE,
    _CS_NON_NULL_XMLRESOLVER_RE,
    _CS_SAFE_HTML_LINE_RE,
    _DANGEROUS_SINK_PATTERNS,
    _DYNAMIC_DISPATCH_RE,
    _EDGE_COST,
    _JINJA_BARE_TEMPLATE_RE,
    _JINJA_IMPORT_RE,
    _PHP_CMD_SINK_RE,
    _PHP_INCLUDE_SINK_RE,
    _PHP_SQL_SINK_RE,
    _RUST_CLIENT_GET_RE,
    _RUST_CMD_CALL_RE,
    _RUST_FS_SINK_RE,
    _RUST_NON_HTTP_GET_RECVS,
    _RUST_RAW_PTR_DEREF_RE,
    _RUST_RAW_PTR_TYPE_RE,
    _RUST_SHELL_BINS_RE,
    _RUST_SQL_SINK_RE,
    _RUST_SSRF_DIRECT_RE,
    _RUST_UNSAFE_MEM_RE,
    _SAFE_SINK_LINE_RE,
    _SAFE_SQL_LINE_RE,
    _SANITIZER_RE,
    _SEVERITY_RANK,
    _SINK_FAMILY_META,
    CompositionalSummaryRecord,
    SupergraphEdge,
    TracedCallChain,
    _CallSupergraphHostMixin,
    _extract_guards_from_lines,
    _extract_param_names,
    _normalize_rel,
    _SymbolNode,
)


class _PathFinderMixin(_CallSupergraphHostMixin):
    """Mixin providing tracing, sink discovery, summarization, and LSP disambiguation."""

    def _resolve_root_symbols(self, symbol_name: str, file_path: str | None = None) -> list[str]:
        if symbol_name in self.symbols:
            return [symbol_name]
        norm_file = _normalize_rel(file_path) if file_path else None
        matches: list[str] = []
        for sid, sym in self.symbols.items():
            if norm_file and sym.file_path != norm_file:
                continue
            if symbol_name in (sym.name, sym.qualified_name, sym.symbol_id):
                matches.append(sid)
        matches.sort(
            key=lambda s: (
                self.symbols[s].is_declaration,
                self.symbols[s].file_path,
                self.symbols[s].line_start,
            )
        )
        return matches

    def _node_dict(self, sid: str) -> dict[str, Any]:
        s = self.symbols[sid]
        return {
            "symbol_id": s.symbol_id,
            "name": s.name,
            "qualified_name": s.qualified_name,
            "kind": s.kind,
            "file_path": s.file_path,
            "line_start": s.line_start,
            "line_end": s.line_end,
            "is_entrypoint": s.is_entrypoint,
        }

    def trace_symbol(
        self,
        symbol_name: str,
        file_path: str | None = None,
        *,
        direction: Literal["incoming", "outgoing", "both"] = "both",
        max_hops: int = 8,
        include_polymorphic: bool = True,
        max_nodes: int = 80,
    ) -> dict[str, Any]:
        roots = self._resolve_root_symbols(symbol_name, file_path)
        if not roots:
            return {
                "found": False,
                "root": None,
                "nodes": [],
                "edges": [],
                "paths": [],
                "edge_kinds": [],
                "guards": [],
                "truncated": False,
            }
        root_id = roots[0]
        visited_nodes: dict[str, dict[str, Any]] = {root_id: self._node_dict(root_id)}
        collected_edges: list[dict[str, Any]] = []
        edge_kinds_seen: set[str] = set()
        paths: list[list[str]] = []
        truncated = False
        sides = ("incoming", "outgoing") if direction == "both" else (direction,)

        for side in sides:
            seen_side = {root_id}
            queue: deque[tuple[str, int, list[str]]] = deque([(root_id, 0, [root_id])])
            while queue:
                cur, depth, trail = queue.popleft()
                if depth >= max_hops:
                    continue
                edges = (
                    self.in_edges.get(cur, ())
                    if side == "incoming"
                    else self.out_edges.get(cur, ())
                )
                for edge in edges:
                    if not include_polymorphic and edge.edge_kind == "polymorphic_impl":
                        continue
                    nxt = edge.src_id if side == "incoming" else edge.dst_id
                    if nxt in trail:
                        continue
                    if nxt not in visited_nodes and len(visited_nodes) >= max_nodes:
                        truncated = True
                        break
                    visited_nodes.setdefault(nxt, self._node_dict(nxt))
                    edge_kinds_seen.add(edge.edge_kind)
                    collected_edges.append(
                        {
                            "src_id": edge.src_id,
                            "dst_id": edge.dst_id,
                            "edge_kind": edge.edge_kind,
                            "line": edge.line,
                            "confidence": edge.confidence,
                            "detail": edge.detail,
                        }
                    )
                    nxt_trail = [*trail, nxt]
                    if nxt not in seen_side:
                        seen_side.add(nxt)
                        if len(paths) < 40:
                            ordered = list(reversed(nxt_trail)) if side == "incoming" else nxt_trail
                            paths.append(
                                [
                                    f"{self.symbols[sid].file_path}:{self.symbols[sid].line_start} {self.symbols[sid].qualified_name}"
                                    for sid in ordered
                                ]
                            )
                        queue.append((nxt, depth + 1, nxt_trail))

        guards: list[dict[str, Any]] = []
        for sid in list(visited_nodes)[:25]:
            node = self.symbols[sid]
            lines = self._read_lines(node.file_path)
            if lines:
                guards.extend(
                    _extract_guards_from_lines(
                        node.file_path, node.qualified_name, lines, node.line_start, node.line_end
                    )[:4]
                )
            guards.extend(self._bridge_guards.get(sid, ())[:4])
        return {
            "found": True,
            "root": self._node_dict(root_id),
            "nodes": list(visited_nodes.values()),
            "edges": collected_edges,
            "paths": paths,
            "edge_kinds": sorted(edge_kinds_seen),
            "guards": guards[:30],
            "truncated": truncated,
        }

    def discover_builtin_sinks(self, *, max_sinks: int = 120) -> list[dict[str, Any]]:
        """Deterministically discover high-impact sinks across indexed non-test symbols."""
        _sink_patterns = _cc_attr('_DANGEROUS_SINK_PATTERNS', _DANGEROUS_SINK_PATTERNS)
        _sink_meta = _cc_attr('_SINK_FAMILY_META', _SINK_FAMILY_META)
        _safe_sink_re = _cc_attr('_SAFE_SINK_LINE_RE', _SAFE_SINK_LINE_RE)
        _safe_sql_re = _cc_attr('_SAFE_SQL_LINE_RE', _SAFE_SQL_LINE_RE)
        hits: list[dict[str, Any]] = []
        seen: set[tuple[str, int, str]] = set()
        has_jinja_by_file: dict[str, bool] = {}
        cs_file_traits: dict[str, tuple[bool, bool]] = {}
        rs_has_reqwest_by_file: dict[str, bool] = {}
        for sym in self.symbols.values():
            if sym.kind not in {"function", "method", "route"} or TEST_PATH.search(sym.file_path):
                continue
            lines = self._read_lines(sym.file_path)
            if not lines:
                continue
            if sym.file_path not in has_jinja_by_file:
                has_jinja_by_file[sym.file_path] = bool(
                    sym.language == "python" and _JINJA_IMPORT_RE.search("\n".join(lines))
                )
            file_has_jinja = has_jinja_by_file[sym.file_path]
            if sym.language == "csharp" and sym.file_path not in cs_file_traits:
                ftext = "\n".join(lines)
                cs_file_traits[sym.file_path] = (
                    "HttpClient" in ftext,
                    "BinaryFormatter" in ftext,
                )
            cs_has_httpclient, cs_has_binfmt = cs_file_traits.get(sym.file_path, (False, False))
            if sym.language == "rust" and sym.file_path not in rs_has_reqwest_by_file:
                rs_has_reqwest_by_file[sym.file_path] = "reqwest" in "\n".join(lines)
            rs_has_reqwest = rs_has_reqwest_by_file.get(sym.file_path, False)
            start_idx = max(0, sym.line_start - 1)
            end_idx = min(len(lines), sym.line_end)
            sym_body_text = (
                "\n".join(lines[start_idx:end_idx]) if sym.language in {"csharp", "rust"} else ""
            )
            sym_has_xmldoc = sym.language == "csharp" and "XmlDocument" in sym_body_text
            rust_unsafe_depth = 0
            for lineno in range(start_idx + 1, end_idx + 1):
                line_text = lines[lineno - 1]
                stripped = line_text.strip()
                if sym.language == "rust":
                    if rust_unsafe_depth == 0 and re.search(r"\bunsafe\s*\{", line_text):
                        rust_unsafe_depth = max(0, line_text.count("{") - line_text.count("}"))
                        in_rust_unsafe = True
                    elif rust_unsafe_depth > 0:
                        in_rust_unsafe = True
                        rust_unsafe_depth = max(
                            0, rust_unsafe_depth + line_text.count("{") - line_text.count("}")
                        )
                    else:
                        in_rust_unsafe = False
                else:
                    in_rust_unsafe = False
                if not stripped or stripped.startswith(("#", "//", "/*")) or (
                    stripped.startswith("*")
                    and not (in_rust_unsafe and _RUST_RAW_PTR_DEREF_RE.match(stripped))
                ):
                    continue
                if _safe_sink_re.search(line_text):
                    continue
                matched_families = [
                    family_name
                    for family_name, pat in _sink_patterns
                    if pat.search(line_text)
                ]
                if file_has_jinja and _JINJA_BARE_TEMPLATE_RE.search(line_text):
                    if "ssti" not in matched_families:
                        matched_families.append("ssti")
                if sym.language == "php":
                    if _PHP_CMD_SINK_RE.search(line_text):
                        if "cmd_exec" not in matched_families:
                            matched_families.append("cmd_exec")
                        if "code_eval" in matched_families and "eval(" not in line_text.replace(" ", ""):
                            matched_families.remove("code_eval")
                    if _PHP_SQL_SINK_RE.search(line_text) and "sql_exec" not in matched_families:
                        matched_families.append("sql_exec")
                    if _PHP_INCLUDE_SINK_RE.search(line_text) and "path_io" not in matched_families:
                        matched_families.append("path_io")
                if sym.language == "rust":
                    if cmd_m := _RUST_CMD_CALL_RE.search(line_text):
                        arg0 = cmd_m.group(1).split(",", 1)[0].strip()
                        is_const_non_shell = bool(
                            re.match(r"""^["'][^"']+["']$""", arg0)
                        ) and not _RUST_SHELL_BINS_RE.match(arg0)
                        if not is_const_non_shell and "cmd_exec" not in matched_families:
                            matched_families.append("cmd_exec")
                    if _RUST_SQL_SINK_RE.search(line_text) and "sql_exec" not in matched_families:
                        matched_families.append("sql_exec")
                    if _RUST_SSRF_DIRECT_RE.search(line_text) and "ssrf" not in matched_families:
                        matched_families.append("ssrf")
                    elif rs_has_reqwest and "ssrf" not in matched_families:
                        for gm in _RUST_CLIENT_GET_RE.finditer(line_text):
                            recv_tok = gm.group(1).rsplit("::", 1)[-1].lower()
                            arg0 = gm.group(2).strip()
                            if (
                                recv_tok not in _RUST_NON_HTTP_GET_RECVS
                                and not re.match(r"""^["']https?://[^"']+["']$""", arg0)
                                and ("client" in recv_tok or "reqwest" in gm.group(1).lower())
                            ):
                                matched_families.append("ssrf")
                                break
                    if _RUST_FS_SINK_RE.search(line_text) and "path_io" not in matched_families:
                        matched_families.append("path_io")
                    if (
                        _RUST_UNSAFE_MEM_RE.search(line_text)
                        or (
                            in_rust_unsafe
                            and not _RUST_RAW_PTR_TYPE_RE.search(line_text)
                            and _RUST_RAW_PTR_DEREF_RE.search(line_text)
                        )
                    ) and "unsafe_mem" not in matched_families:
                        matched_families.append("unsafe_mem")
                if sym.language == "csharp":
                    if (
                        cs_has_httpclient
                        and "ssrf" not in matched_families
                        and _CS_HTTP_GETASYNC_RE.search(line_text)
                    ):
                        matched_families.append("ssrf")
                    if (
                        cs_has_binfmt
                        and "deser" not in matched_families
                        and _CS_DESERIALIZE_RE.search(line_text)
                        and "JsonSerializer" not in line_text
                    ):
                        matched_families.append("deser")
                    if (
                        sym_has_xmldoc
                        and "xxe" not in matched_families
                        and _CS_NON_NULL_XMLRESOLVER_RE.search(line_text)
                    ):
                        matched_families.append("xxe")
                for family_name in matched_families:
                    if family_name == "sql_exec" and _safe_sql_re.search(line_text):
                        continue
                    if (
                        family_name == "xss"
                        and sym.language == "csharp"
                        and _CS_SAFE_HTML_LINE_RE.search(line_text)
                    ):
                        continue
                    key = (sym.file_path, lineno, family_name)
                    if key in seen:
                        continue
                    seen.add(key)
                    cwe_id, severity = _sink_meta.get(family_name, ("CWE-94", "high"))
                    hits.append(
                        {
                            "file_path": sym.file_path,
                            "line": lineno,
                            "pattern_id": f"ast-{family_name}",
                            "cwe_id": cwe_id,
                            "severity": severity,
                        }
                    )
        hits.sort(
            key=lambda h: (
                -_SEVERITY_RANK.get(h["severity"], 1),
                h["file_path"],
                h["line"],
                h["pattern_id"],
            )
        )
        return hits[:max_sinks]

    def trace_multi_hop_chains(
        self,
        entrypoints: Iterable[dict[str, Any] | str] = (),
        sinks: Iterable[dict[str, Any]] = (),
        *,
        max_hops: int = 8,
        max_chains: int = 60,
        include_polymorphic: bool = True,
    ) -> list[TracedCallChain]:
        _edge_cost_map = _cc_attr('_EDGE_COST', _EDGE_COST)
        _sev_rank_map = _cc_attr('_SEVERITY_RANK', _SEVERITY_RANK)
        _chain_cls = _cc_attr('TracedCallChain', TracedCallChain)
        ep_ids: set[str] = {sid for sid, sym in self.symbols.items() if sym.is_entrypoint}
        ep_labels: dict[str, str] = {}
        for item in entrypoints:
            if isinstance(item, dict):
                fpath = _normalize_rel(item.get("file_path"))
                line = int(item.get("line") or item.get("line_start") or 0)
                sym_name = str(item.get("symbol") or item.get("name") or "")
                matched = None
                if fpath and line:
                    matched = self._enclosing_symbol(fpath, line)
                if matched is None and sym_name:
                    ids = self._resolve_root_symbols(sym_name, fpath or None)
                    matched = self.symbols[ids[0]] if ids else None
                if matched is not None:
                    ep_ids.add(matched.symbol_id)
                    ep_labels.setdefault(matched.symbol_id, sym_name or matched.qualified_name)
            elif isinstance(item, str) and item in self.symbols:
                ep_ids.add(item)

        best_by_key: dict[tuple[str, str, str], tuple[tuple[Any, ...], TracedCallChain]] = {}
        for sink in sinks:
            sink_file = _normalize_rel(sink.get("file_path"))
            sink_line = int(sink.get("line") or sink.get("line_start") or 1)
            if not sink_file or TEST_PATH.search(sink_file):
                continue
            sink_node = self._enclosing_symbol(sink_file, sink_line)
            if sink_node is None:
                continue
            pattern_id = str(sink.get("pattern_id") or sink.get("rule_id") or "sink")
            cwe_id = sink.get("cwe_id")
            severity = str(sink.get("severity") or "high").lower()
            sink_label = f"{sink_file}:{sink_line} {pattern_id}"

            # Weighted sink-upward search (Dijkstra-style best-first over max_hops edges).
            heap: list[tuple[float, int, str, list[tuple[str, str]]]] = [
                (0.0, 0, sink_node.symbol_id, [(sink_node.symbol_id, "sink")])
            ]
            best_cost: dict[str, float] = {sink_node.symbol_id: 0.0}
            found_for_sink = 0
            while heap and found_for_sink < 6:
                cost, depth, cur, trail = heapq.heappop(heap)
                if cur in ep_ids and (depth > 0 or sink_node.symbol_id in ep_ids):
                    # trail is sink -> ... -> ep; reverse to ep -> ... -> sink
                    ordered = list(reversed(trail))
                    hops: list[dict[str, Any]] = []
                    edge_kinds: list[str] = []
                    files: list[str] = []
                    guards: list[dict[str, Any]] = []
                    for idx, (sid, ekind) in enumerate(ordered):
                        s = self.symbols[sid]
                        hop_kind = "entrypoint" if idx == 0 else ekind
                        if idx > 0:
                            edge_kinds.append(ekind)
                        hops.append(
                            {
                                "symbol_id": sid,
                                "symbol": s.qualified_name,
                                "file_path": s.file_path,
                                "line": sink_line if idx == len(ordered) - 1 else s.line_start,
                                "line_start": s.line_start,
                                "line_end": s.line_end,
                                "edge_kind": hop_kind,
                            }
                        )
                        if s.file_path not in files:
                            files.append(s.file_path)
                        lines = self._read_lines(s.file_path)
                        if lines:
                            guards.extend(
                                _extract_guards_from_lines(
                                    s.file_path, s.qualified_name, lines, s.line_start, s.line_end
                                )[:4]
                            )
                        guards.extend(self._bridge_guards.get(sid, ())[:4])
                    # Include guards from FastAPI Depends / middleware attached to the entrypoint.
                    ep_id = ordered[0][0]
                    for mw_id in self._route_middleware.get(ep_id, ()):
                        mw_sym = self.symbols[mw_id]
                        mw_lines = self._read_lines(mw_sym.file_path)
                        if mw_lines:
                            guards.extend(
                                _extract_guards_from_lines(
                                    mw_sym.file_path,
                                    mw_sym.qualified_name,
                                    mw_lines,
                                    mw_sym.line_start,
                                    mw_sym.line_end,
                                )[:3]
                            )
                        guards.extend(self._bridge_guards.get(mw_id, ())[:3])

                    ep_sym = self.symbols[ep_id]
                    ep_label = ep_labels.get(ep_id, ep_sym.qualified_name)
                    chain_id = hashlib.sha256(
                        f"{ep_id}->{sink_node.symbol_id}:{sink_line}:{pattern_id}".encode()
                    ).hexdigest()[:12]
                    has_ambig = any(k == "ambiguous_candidate" for k in edge_kinds)
                    is_cross_dir = len({posixpath.dirname(f) for f in files}) >= 2
                    rank_key = (
                        -_sev_rank_map.get(severity, 1),
                        0 if is_cross_dir else 1,
                        1 if has_ambig else 0,
                        len(hops),
                        chain_id,
                    )
                    chain = _chain_cls(
                        chain_id=chain_id,
                        entrypoint_id=ep_id,
                        entrypoint_label=ep_label,
                        entrypoint_file=ep_sym.file_path,
                        sink_id=sink_node.symbol_id,
                        sink_label=sink_label,
                        sink_file=sink_file,
                        sink_line=sink_line,
                        hops=hops,
                        files=files,
                        edge_kinds=edge_kinds,
                        guards_along_chain=guards[:24],
                        hop_count=len(hops),
                        cwe_id=cwe_id,
                        pattern_id=pattern_id,
                        severity=severity,
                    )
                    dedup_key = (ep_id, sink_node.symbol_id, pattern_id)
                    existing = best_by_key.get(dedup_key)
                    if existing is None or rank_key < existing[0]:
                        best_by_key[dedup_key] = (rank_key, chain)
                    found_for_sink += 1
                    # Keep exploring incoming callers even when the sink symbol is also an entrypoint
                    # (e.g., Java CompletableFuture / Spring async handler methods).
                if depth >= max_hops:
                    continue
                for edge in self.in_edges.get(cur, ()):
                    if not include_polymorphic and edge.edge_kind == "polymorphic_impl":
                        continue
                    prev = edge.src_id
                    if any(s == prev for s, _ in trail):
                        continue
                    new_cost = cost + _edge_cost_map.get(edge.edge_kind, 1.5)
                    # Allow up to slight relaxation so polymorphic/DI bridges aren't shadowed by one dead edge.
                    if prev in best_cost and new_cost > best_cost[prev] + 0.01:
                        continue
                    best_cost[prev] = min(best_cost.get(prev, new_cost), new_cost)
                    # Record edge_kind on the `cur` hop when reversing to ep->...->sink.
                    updated_trail = [*trail[:-1], (cur, edge.edge_kind), (prev, "entrypoint")]
                    heapq.heappush(heap, (new_cost, depth + 1, prev, updated_trail))

        ranked = sorted(best_by_key.values(), key=lambda pair: pair[0])
        return [chain for _, chain in ranked[:max_chains]]

    def _reverse_topo_sccs(self, node_ids: set[str]) -> list[str]:
        """Return sink-reachable subgraph symbols in callee-before-caller order (Tarjan SCC)."""
        adj: dict[str, list[str]] = {
            nid: sorted(
                {
                    e.dst_id
                    for e in self.out_edges.get(nid, ())
                    if e.dst_id in node_ids and e.dst_id != nid
                }
            )
            for nid in sorted(node_ids)
        }
        index_counter = 0
        indices: dict[str, int] = {}
        lowlink: dict[str, int] = {}
        on_stack: set[str] = set()
        stack: list[str] = []
        order: list[str] = []

        def strongconnect(v: str) -> None:
            nonlocal index_counter
            indices[v] = index_counter
            lowlink[v] = index_counter
            index_counter += 1
            stack.append(v)
            on_stack.add(v)
            for w in adj.get(v, ()):
                if w not in indices:
                    strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            if lowlink[v] == indices[v]:
                comp: list[str] = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == v:
                        break
                order.extend(sorted(comp))

        for v in sorted(node_ids):
            if v not in indices:
                strongconnect(v)
        # Tarjan emits sinks/callees first when traversing caller -> callee edges!
        return order

    def compute_compositional_summaries(
        self,
        chains: Iterable[TracedCallChain],
        *,
        semantic_cache: Any | None = None,
        project_key: str = "",
        llm_summarizer: Callable[[dict[str, Any], str, list[dict[str, Any]]], dict[str, Any] | None]
        | None = None,
        max_llm_calls: int = 12,
    ) -> dict[str, CompositionalSummaryRecord]:
        _merge_llm_fn = _cc_attr('_merge_llm_summary', _merge_llm_summary)
        _summary_cls = _cc_attr('CompositionalSummaryRecord', CompositionalSummaryRecord)
        chain_list = list(chains)
        if not chain_list:
            return {}
        subgraph_ids: set[str] = set()
        ambiguous_nodes: set[str] = set()
        for chain in chain_list:
            hops = chain.hops
            for idx, hop in enumerate(hops):
                sid = hop.get("symbol_id")
                if sid and sid in self.symbols:
                    subgraph_ids.add(sid)
                    if idx + 1 < len(hops) and hops[idx + 1].get("edge_kind") in {
                        "ambiguous_candidate",
                        "event_topic",
                    }:
                        ambiguous_nodes.add(sid)

        ordered = self._reverse_topo_sccs(subgraph_ids)
        summaries: dict[str, CompositionalSummaryRecord] = {}
        llm_calls = 0

        for sid in ordered:
            sym = self.symbols[sid]
            lines = self._read_lines(sym.file_path)
            raw_body = "\n".join(lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)])
            content_sha = hashlib.sha256(raw_body.encode("utf-8", "replace")).hexdigest()
            callee_ids = sorted(
                {e.dst_id for e in self.out_edges.get(sid, ()) if e.dst_id in summaries}
            )
            callee_payload = "|".join(
                f"{self.symbols[cid].qualified_name}:{summaries[cid].content_sha256}:{summaries[cid].callee_summary_sha256}"
                for cid in callee_ids
            )
            callee_sha = hashlib.sha256(callee_payload.encode("utf-8")).hexdigest()
            sym_key = f"{sym.file_path}::{sym.qualified_name}"
            is_ambiguous = sid in ambiguous_nodes or bool(_DYNAMIC_DISPATCH_RE.search(raw_body))

            cached = None
            if semantic_cache is not None:
                cached = semantic_cache.get_summary(sym_key, content_sha, callee_sha)
            if isinstance(cached, dict) and cached.get("symbol_key"):
                summaries[sid] = _summary_cls(
                    symbol_key=str(cached["symbol_key"]),
                    file_path=str(cached.get("file_path") or sym.file_path),
                    line_start=int(cached.get("line_start") or sym.line_start),
                    line_end=int(cached.get("line_end") or sym.line_end),
                    signature=str(cached.get("signature") or sym.signature),
                    content_sha256=str(cached.get("content_sha256") or content_sha),
                    callee_summary_sha256=str(cached.get("callee_summary_sha256") or callee_sha),
                    tainted_params_to_sink=list(cached.get("tainted_params_to_sink") or ()),
                    tainted_params_to_return=list(cached.get("tainted_params_to_return") or ()),
                    sanitizers=list(cached.get("sanitizers") or ()),
                    auth_checks=list(cached.get("auth_checks") or ()),
                    sinks_reached=list(cached.get("sinks_reached") or ()),
                    tier=str(cached.get("tier") or "ast"),
                    is_ambiguous_bridge=bool(cached.get("is_ambiguous_bridge", is_ambiguous)),
                )
                continue

            rec = self._tier1_ast_summary(
                sym,
                raw_body,
                sym_key,
                content_sha,
                callee_sha,
                [summaries[cid] for cid in callee_ids],
                is_ambiguous,
            )
            if is_ambiguous and llm_summarizer is not None and llm_calls < max_llm_calls:
                llm_calls += 1
                meta = {
                    "symbol_key": sym_key,
                    "file_path": sym.file_path,
                    "line_start": sym.line_start,
                    "line_end": sym.line_end,
                    "signature": sym.signature,
                }
                llm_out = llm_summarizer(
                    meta, raw_body, [summaries[cid].to_dict() for cid in callee_ids]
                )
                if isinstance(llm_out, Mapping):
                    rec = _merge_llm_fn(rec, llm_out)
            if semantic_cache is not None:
                semantic_cache.put_summary(
                    sym_key,
                    content_sha,
                    rec.to_dict(),
                    callee_sha,
                    project_key=project_key,
                    tier=rec.tier,
                )
            summaries[sid] = rec

        return {rec.symbol_key: rec for rec in summaries.values()}

    def _tier1_ast_summary(
        self,
        sym: _SymbolNode,
        raw_body: str,
        sym_key: str,
        content_sha: str,
        callee_sha: str,
        callee_summaries: list[CompositionalSummaryRecord],
        is_ambiguous: bool,
    ) -> CompositionalSummaryRecord:
        _analyze_taint_fn = _cc_attr('analyze_function_taint', analyze_function_taint)
        _analyze_py_fn = _cc_attr('_analyze_python_param_flow', _analyze_python_param_flow)
        _extract_params_fn = _cc_attr('_extract_param_names', _extract_param_names)
        _summary_cls = _cc_attr('CompositionalSummaryRecord', CompositionalSummaryRecord)
        params = _extract_params_fn(sym.signature, sym.language)
        local_sinks = [name for name, pat in _DANGEROUS_SINK_PATTERNS if pat.search(raw_body)]

        regex_sanitizers: list[str] = []
        regex_auth_checks: list[str] = []
        for line in raw_body.splitlines():
            if _AUTH_GUARD_RE.search(line):
                regex_auth_checks.append(line.strip()[:120])
            if _SANITIZER_RE.search(line):
                regex_sanitizers.append(line.strip()[:120])
        for bg in self._bridge_guards.get(sym.symbol_id, ()):
            detail = str(bg.get("detail") or "")[:120]
            if not detail:
                continue
            if bg.get("kind") == "auth_check":
                regex_auth_checks.append(detail)
            elif bg.get("kind") == "sanitizer":
                regex_sanitizers.append(detail)

        callee_map: dict[str, Any] = {}
        for c in callee_summaries:
            callee_map[c.symbol_key] = c
            short_qual = c.symbol_key.split("::", 1)[-1]
            callee_map.setdefault(short_qual, c)
            callee_map.setdefault(short_qual.rsplit(".", 1)[-1], c)

        tainted_to_sink: list[str] = []
        tainted_to_return: list[str] = []
        ml_sinks: list[str] = []
        ml_unsafe: list[str] = []
        ml_sans: list[str] = []
        ml_auth: list[str] = []

        if raw_body.strip():
            ml = _analyze_taint_fn(
                sym.language,
                raw_body,
                params,
                callee_summaries=callee_map or None,
            )
            tainted_to_sink.extend(ml.tainted_params_to_sink.keys())
            tainted_to_return.extend(ml.tainted_params_to_return)
            ml_sinks.extend(ml.sinks_reached)
            ml_unsafe.extend(f"unsafe:{u}" for u in ml.unsafe_constructs)
            ml_sans.extend(ml.sanitizers)
            ml_auth.extend(ml.auth_checks)

            # Retain _analyze_python_param_flow strictly as fallback when Tree-sitter
            # found no taint, no sanitizer, and regex still detected a local sink.
            if (
                sym.language == "python"
                and not tainted_to_sink
                and not tainted_to_return
                and not ml_sans
                and local_sinks
                and not callee_summaries
            ):
                py_t_sink, py_t_ret = _analyze_py_fn(raw_body, params, local_sinks)
                tainted_to_sink.extend(py_t_sink)
                tainted_to_return.extend(py_t_ret)

        sinks_reached = list(
            dict.fromkeys(
                [
                    *local_sinks,
                    *ml_sinks,
                    *ml_unsafe,
                    *(s for c in callee_summaries for s in c.sinks_reached),
                ]
            )
        )
        # Forward concrete implementation taint summaries across C# interface declarations
        # so multi-hop void/async calls through DI interfaces preserve sink connectivity.
        if sym.language == "csharp" and sym.is_declaration:
            for c in callee_summaries:
                tainted_to_sink.extend(c.tainted_params_to_sink)
                tainted_to_return.extend(c.tainted_params_to_return)
        sanitizers = list(dict.fromkeys([*ml_sans, *regex_sanitizers]))
        auth_checks = list(dict.fromkeys([*ml_auth, *regex_auth_checks]))

        return _summary_cls(
            symbol_key=sym_key,
            file_path=sym.file_path,
            line_start=sym.line_start,
            line_end=sym.line_end,
            signature=sym.signature,
            content_sha256=content_sha,
            callee_summary_sha256=callee_sha,
            tainted_params_to_sink=sorted(set(tainted_to_sink)),
            tainted_params_to_return=sorted(set(tainted_to_return)),
            sanitizers=sanitizers[:10],
            auth_checks=auth_checks[:10],
            sinks_reached=sinks_reached[:16],
            tier="ast",
            is_ambiguous_bridge=is_ambiguous,
        )

    def build_call_chain_packet(
        self,
        chain: TracedCallChain,
        summaries: Mapping[str, CompositionalSummaryRecord] | None = None,
        *,
        max_lines_per_hop: int = 80,
        max_total_chars: int = 16000,
    ) -> dict[str, Any]:
        sum_map = summaries or {}
        hop_packets: list[dict[str, Any]] = []
        used_chars = 0
        truncated = False
        for idx, hop in enumerate(chain.hops):
            sid = hop.get("symbol_id")
            node = self.symbols.get(sid) if sid else None
            if node is not None:
                body, start, end = self._symbol_source(node, max_lines=max_lines_per_hop)
                sym_key = f"{node.file_path}::{node.qualified_name}"
            else:
                body, start, end = (
                    "",
                    int(hop.get("line_start") or hop.get("line") or 1),
                    int(hop.get("line_end") or hop.get("line") or 1),
                )
                sym_key = f"{hop.get('file_path')}::{hop.get('symbol')}"
            remaining = max_total_chars - used_chars
            if remaining <= 200:
                if body:
                    body = ""
                    truncated = True
            elif len(body) > remaining:
                body = body[: max(0, remaining - 20)].rstrip() + "\n... [truncated]"
                truncated = True
            used_chars += len(body)
            rec = sum_map.get(sym_key)
            entry: dict[str, Any] = {
                "step": idx + 1,
                "edge_kind": hop.get("edge_kind", "direct"),
                "symbol": hop.get("symbol"),
                "file_path": hop.get("file_path"),
                "line_start": start,
                "line_end": end,
                "code": body,
            }
            if rec is not None:
                entry["summary"] = {
                    "tainted_params_to_sink": rec.tainted_params_to_sink,
                    "tainted_params_to_return": rec.tainted_params_to_return,
                    "sanitizers": rec.sanitizers,
                    "auth_checks": rec.auth_checks,
                    "sinks_reached": rec.sinks_reached,
                    "tier": rec.tier,
                }
            hop_packets.append(entry)
        sanitized_hops: list[dict[str, Any]] = []
        sink_has_taint = False
        upstream_propagates = False
        auth_guard_count = sum(1 for g in chain.guards_along_chain if g.get("kind") == "auth_check")
        total_hops = len(hop_packets)
        for idx, entry in enumerate(hop_packets):
            summary = entry.get("summary")
            if not isinstance(summary, dict):
                continue
            sans = list(summary.get("sanitizers") or ())
            if sans:
                sanitized_hops.append(
                    {
                        "step": entry["step"],
                        "symbol": entry["symbol"],
                        "sanitizers": sans,
                    }
                )
            if summary.get("auth_checks"):
                auth_guard_count += len(summary["auth_checks"])
            is_sink = idx == total_hops - 1
            if is_sink and (summary.get("tainted_params_to_sink") or summary.get("sinks_reached")):
                sink_has_taint = True
            if not is_sink and (
                summary.get("tainted_params_to_sink") or summary.get("tainted_params_to_return")
            ):
                upstream_propagates = True
        if total_hops == 1:
            taint_connected = sink_has_taint and not sanitized_hops
        else:
            taint_connected = sink_has_taint and upstream_propagates and not sanitized_hops
        return {
            "chain_id": chain.chain_id,
            "cwe_id": chain.cwe_id,
            "pattern_id": chain.pattern_id,
            "severity": chain.severity,
            "hop_count": chain.hop_count,
            "edge_kinds": list(chain.edge_kinds),
            "files": list(chain.files),
            "guards_along_chain": list(chain.guards_along_chain),
            "hops": hop_packets,
            "taint_connected": taint_connected,
            "sanitized_hops": sanitized_hops,
            "auth_guard_count": auth_guard_count,
            "truncated": truncated,
        }

    async def disambiguate_with_lsp(
        self, intelligence: Any, symbol_name: str, file_path: str
    ) -> list[dict[str, Any]]:
        if intelligence is None:
            return []
        nav = await intelligence.symbol_nav("goto_definition", symbol_name, file_path=file_path)
        results = list(nav.get("results") or ()) if isinstance(nav, dict) else []
        if not results:
            return []
        src_ids = self._resolve_root_symbols(symbol_name, file_path)
        for item in results[:4]:
            dst_file = _normalize_rel(item.get("file_path"))
            dst_line = int(item.get("line_start") or 0)
            if not dst_file or not dst_line:
                continue
            dst_node = self._enclosing_symbol(dst_file, dst_line)
            if dst_node and src_ids:
                self._add_edge(
                    SupergraphEdge(
                        src_id=src_ids[0],
                        dst_id=dst_node.symbol_id,
                        edge_kind="direct",
                        line=dst_line,
                        confidence=0.98,
                        detail="lsp_disambiguated",
                    )
                )
        return results


def _merge_llm_summary(
    base: CompositionalSummaryRecord, llm_out: Mapping[str, Any]
) -> CompositionalSummaryRecord:
    return CompositionalSummaryRecord(
        symbol_key=base.symbol_key,
        file_path=base.file_path,
        line_start=base.line_start,
        line_end=base.line_end,
        signature=base.signature,
        content_sha256=base.content_sha256,
        callee_summary_sha256=base.callee_summary_sha256,
        tainted_params_to_sink=sorted(
            set(base.tainted_params_to_sink)
            | {str(x) for x in (llm_out.get("tainted_params_to_sink") or ())}
        ),
        tainted_params_to_return=sorted(
            set(base.tainted_params_to_return)
            | {str(x) for x in (llm_out.get("tainted_params_to_return") or ())}
        ),
        sanitizers=list(
            dict.fromkeys([*base.sanitizers, *(str(x) for x in (llm_out.get("sanitizers") or ()))])
        )[:10],
        auth_checks=list(
            dict.fromkeys(
                [*base.auth_checks, *(str(x) for x in (llm_out.get("auth_checks") or ()))]
            )
        )[:10],
        sinks_reached=list(
            dict.fromkeys(
                [*base.sinks_reached, *(str(x) for x in (llm_out.get("sinks_reached") or ()))]
            )
        )[:12],
        tier="llm",
        is_ambiguous_bridge=base.is_ambiguous_bridge,
    )


def _analyze_python_param_flow(
    raw_body: str, params: list[str], sinks_reached: list[str]
) -> tuple[list[str], list[str]]:
    import textwrap

    dedented = textwrap.dedent(raw_body)
    try:
        tree = ast.parse(dedented)
    except SyntaxError:
        t_sink = [
            p for p in params if sinks_reached and re.search(rf"\b{re.escape(p)}\b", raw_body)
        ]
        t_ret = [p for p in params if re.search(rf"\breturn\b[^\n]*\b{re.escape(p)}\b", raw_body)]
        return t_sink, t_ret

    tainted_vars: dict[str, set[str]] = {p: {p} for p in params}
    to_sink: set[str] = set()
    to_ret: set[str] = set()

    def expr_origins(node: ast.AST | None) -> set[str]:
        if node is None:
            return set()
        origins: set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in tainted_vars:
                origins.update(tainted_vars[sub.id])
        return origins

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            rhs = expr_origins(node.value)
            if rhs:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        tainted_vars.setdefault(tgt.id, set()).update(rhs)
        elif isinstance(node, ast.Return):
            to_ret.update(expr_origins(node.value))
        elif isinstance(node, ast.Call):
            origins = set()
            for arg in node.args:
                origins.update(expr_origins(arg))
            for kw in node.keywords:
                if kw.arg != "shell":
                    origins.update(expr_origins(kw.value))
            if origins and sinks_reached:
                to_sink.update(origins)

    return sorted(to_sink), sorted(to_ret)
