"""Route matching and deterministic reverse-slice computation."""

from __future__ import annotations

import re
from collections import deque
from typing import Any

from app.services.audit_engine.call_chain_engine import (
    _AUTH_GUARD_RE,
    _extract_guards_from_lines,
)

from .models_and_cache import (
    _MAX_GUARDS,
    _MAX_SLICE_NODES,
    _MAX_SNIPPET_CHARS,
    _SEVERITY_RANK,
    _WAF_HEADER_KEYS,
    ReverseSliceRequestModel,
    WhiteboxSnapshot,
)
from .sanitization import (
    _dedupe_scrubbed,
    _normalize_http_path,
    _scrub_text,
    _snippet_from_lines,
    _to_repo_rel_posix,
)
from .snapshot_builder import _resolve_route_symbol_id

_PARAM_SEG_CURLY_RE = re.compile(r"^\{[^/]+\}$")
_PARAM_SEG_ANGLE_RE = re.compile(r"^<[^>]+>$")
_PARAM_SEG_BRACKET_RE = re.compile(r"^\[[^\]]+\]$")
_IGNORE_PATH_TOKENS = frozenset({"api", "v1", "v2", "v3", "rest", "app", "src", "www"})
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)
_GUARD_FN_RE = re.compile(
    r"(?:auth|guard|perm|role|acl|rbac|policy|tenant|owner|session|jwt|token|verify|check_)",
    re.I,
)


def _path_variants(live_path: str) -> list[tuple[str, int]]:
    variants: list[tuple[str, int]] = [(live_path, 1)]
    if live_path.startswith("/api/v1/"):
        variants.append((live_path.removeprefix("/api/v1"), 0))
    elif live_path.startswith("/api/"):
        variants.append((live_path.removeprefix("/api"), 0))
    elif live_path != "/":
        variants.append((f"/api{live_path}", 0))
        variants.append((f"/api/v1{live_path}", 0))
    return variants


def _is_param_segment(seg: str) -> bool:
    return bool(
        (seg.startswith(":") and len(seg) > 1)
        or _PARAM_SEG_CURLY_RE.match(seg)
        or _PARAM_SEG_ANGLE_RE.match(seg)
        or _PARAM_SEG_BRACKET_RE.match(seg)
    )


def _match_segments(pattern_segs: list[str], target_segs: list[str]) -> tuple[int, int, int] | None:
    if not pattern_segs and not target_segs:
        return (0, 0, 0)
    pi = 0
    ti = 0
    literals = 0
    params = 0
    wildcards = 0
    while pi < len(pattern_segs) and ti < len(target_segs):
        ps = pattern_segs[pi]
        ts = target_segs[ti]
        if ps == "*" or ps == "**":
            wildcards += 1
            if pi == len(pattern_segs) - 1:
                return (literals, -params, -wildcards)
            pi += 1
            continue
        if _is_param_segment(ps):
            params += 1
            pi += 1
            ti += 1
            continue
        if ps == ts or ps.lower() == ts.lower():
            literals += 1
            pi += 1
            ti += 1
            continue
        return None
    while pi < len(pattern_segs) and pattern_segs[pi] in {"*", "**"}:
        wildcards += 1
        pi += 1
    if pi != len(pattern_segs) or ti != len(target_segs):
        return None
    return (literals, -params, -wildcards)


def _match_route(
    routes: list[dict[str, Any]],
    method: str,
    live_path: str,
) -> tuple[dict[str, Any] | None, float]:
    norm_method = (method or "GET").strip().upper()
    target_variants = _path_variants(live_path)
    best_score: tuple[int, int, int, int, int, int] | None = None
    best_route: dict[str, Any] | None = None
    best_conf = 0.0

    for route in routes:
        r_method = str(route.get("method") or "ANY").strip().upper()
        if r_method == norm_method:
            method_rank = 2
        elif r_method in {"ANY", "*"}:
            method_rank = 1
        else:
            method_rank = 0

        r_path = _normalize_http_path(str(route.get("path") or "/"))
        pat_segs = [s for s in r_path.split("/") if s]
        for cand_path, exact_prefix in target_variants:
            tgt_segs = [s for s in cand_path.split("/") if s]
            matched = _match_segments(pat_segs, tgt_segs)
            if matched is None:
                continue
            literals, neg_params, neg_wildcards = matched
            score = (
                method_rank,
                exact_prefix,
                literals,
                neg_params,
                neg_wildcards,
                -abs(len(pat_segs) - len(tgt_segs)),
            )
            if best_score is None or score > best_score:
                best_score = score
                best_route = route
                if method_rank == 2 and exact_prefix == 1 and neg_params == 0 and neg_wildcards == 0:
                    best_conf = 0.95
                elif method_rank == 2 and exact_prefix == 1:
                    best_conf = 0.90
                elif method_rank == 2:
                    best_conf = 0.85
                elif method_rank == 1:
                    best_conf = 0.80
                else:
                    best_conf = 0.45

    return best_route, best_conf


def _param_hits_in_symbol(
    file_lines: dict[str, list[str]],
    rel_path: str,
    line_start: int,
    line_end: int,
    param_names: list[str],
) -> list[str]:
    if not param_names:
        return []
    lines = file_lines.get(rel_path)
    if not lines:
        return []
    lo = max(0, line_start - 1)
    hi = min(len(lines), max(lo + 1, line_end))
    body = "\n".join(lines[lo:hi])
    hits: list[str] = []
    for name in param_names:
        clean = name.strip()
        if not clean or len(clean) > 64:
            continue
        if re.search(rf"\b{re.escape(clean)}\b", body):
            hits.append(clean)
    return hits


def _fallback_match_symbol(
    snapshot: WhiteboxSnapshot,
    live_path: str,
    param_names: list[str],
) -> tuple[str, float]:
    tokens = [
        seg.lower()
        for seg in live_path.split("/")
        if len(seg) >= 3
        and not seg.isdigit()
        and not _UUID_RE.match(seg)
        and seg.lower() not in _IGNORE_PATH_TOKENS
    ]
    if not tokens and not param_names:
        return "", 0.0

    best_sid = ""
    best_score = 0
    for sid, sym in snapshot.supergraph.symbols.items():
        if sym.kind not in {"function", "method", "route"}:
            continue
        rel = _to_repo_rel_posix(sym.file_path, snapshot._workspace_roots)
        hay_file = rel.lower()
        hay_name = sym.name.lower()
        hay_qual = sym.qualified_name.lower()
        score = 0
        for tok in tokens:
            if tok == hay_name:
                score += 6
            elif tok in hay_name:
                score += 4
            elif tok in hay_qual:
                score += 3
            elif tok in hay_file:
                score += 2
        if param_names and score > 0:
            hits = _param_hits_in_symbol(
                snapshot.file_lines, rel, sym.line_start, sym.line_end, param_names
            )
            score += min(len(hits) * 2, 6)
        if sym.is_entrypoint and score > 0:
            score += 2
        if score > best_score:
            best_score = score
            best_sid = sid

    if not best_sid or best_score < 2:
        return "", 0.0
    conf = min(0.60, 0.35 + best_score * 0.03)
    return best_sid, round(conf, 2)


def _format_sink_label(sink: dict[str, Any], roots: tuple[str, ...]) -> str:
    fp = _to_repo_rel_posix(sink.get("file_path"), roots)
    line = int(sink.get("line") or 0)
    kind = str(sink.get("sink_kind") or "sink")
    sev = str(sink.get("severity") or "")
    label = f"{kind}:{fp}:{line}" if fp and line > 0 else kind
    if sev:
        label = f"{label} ({sev})"
    return _scrub_text(label, roots=roots, max_chars=256)


def _make_slice_node(
    snapshot: WhiteboxSnapshot,
    sid: str,
    role: str,
    *,
    line_start: int | None = None,
    line_end: int | None = None,
) -> dict[str, Any]:
    sym = snapshot.supergraph.symbols[sid]
    roots = snapshot._workspace_roots
    rel = _to_repo_rel_posix(sym.file_path, roots)
    start = int(line_start if line_start is not None else sym.line_start or 1)
    end = int(line_end if line_end is not None else max(start, sym.line_end or start))
    return {
        "file_path": rel,
        "line_start": start,
        "line_end": end,
        "symbol": _scrub_text(sym.qualified_name or sym.name, roots=roots, max_chars=256),
        "role": role,
        "snippet": _snippet_from_lines(snapshot.file_lines, rel, start, end, roots=roots),
    }


def compute_reverse_slice_from_snapshot(
    snapshot: WhiteboxSnapshot,
    request: ReverseSliceRequestModel | dict[str, Any],
    *,
    source: str = "shadowlens_stream",
) -> dict[str, Any]:
    req = (
        request
        if isinstance(request, ReverseSliceRequestModel)
        else ReverseSliceRequestModel.model_validate(request)
    )
    roots = snapshot._workspace_roots
    graph = snapshot.supergraph
    method = (req.method or "GET").strip().upper()
    live_path = _normalize_http_path(req.path)
    project_id = req.project_id or snapshot.project_id

    matched_route, confidence = _match_route(snapshot.routes, method, live_path)
    handler_sid = ""
    handler_name = ""
    route_label = f"{method} {live_path}"
    guards_raw: list[str] = []

    if matched_route is not None:
        r_method = str(matched_route.get("method") or method).upper()
        r_path = _normalize_http_path(str(matched_route.get("path") or live_path))
        route_label = f"{r_method} {r_path}"
        handler_name = str(matched_route.get("handler") or "")
        handler_sid = _resolve_route_symbol_id(matched_route, graph, roots)
        route_guards = [str(g) for g in (matched_route.get("guards") or [])]
        guards_raw.extend(route_guards)
        guard_status = str(matched_route.get("guard_status") or "")
        if not route_guards and guard_status in {"missing_guard", "public_declared", "unknown"}:
            guards_raw.append(f"status:{guard_status}")
        if not handler_sid:
            confidence = min(confidence, 0.70)
    else:
        handler_sid, confidence = _fallback_match_symbol(snapshot, live_path, req.param_names)

    if handler_sid and handler_sid in graph.symbols:
        h_sym = graph.symbols[handler_sid]
        handler_name = h_sym.qualified_name or h_sym.name or handler_name

    # Collect middleware, upstream callers/guards, and downstream callees/sinks.
    mw_sids: list[str] = []
    caller_sids: list[str] = []
    callee_dists: dict[str, int] = {}
    matched_params: set[str] = set()
    guard_nodes: list[dict[str, Any]] = []
    caller_nodes: list[dict[str, Any]] = []
    callee_candidates: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
    sink_candidates: list[tuple[tuple[int, int, int, str], dict[str, Any], dict[str, Any]]] = []
    seen_sids: set[str] = set()

    if handler_sid and handler_sid in graph.symbols:
        seen_sids.add(handler_sid)
        h_sym = graph.symbols[handler_sid]
        h_rel = _to_repo_rel_posix(h_sym.file_path, roots)
        h_lines = snapshot.file_lines.get(h_rel, [])
        if h_lines:
            for g in _extract_guards_from_lines(
                h_rel, h_sym.qualified_name, h_lines, h_sym.line_start, h_sym.line_end
            )[:8]:
                guards_raw.append(f"{g['kind']}:{g['detail']}")
        for bg in graph._bridge_guards.get(handler_sid, ())[:8]:
            guards_raw.append(f"{bg.get('kind', 'guard')}:{bg.get('detail') or bg.get('symbol', '')}")
        matched_params.update(
            _param_hits_in_symbol(
                snapshot.file_lines, h_rel, h_sym.line_start, h_sym.line_end, req.param_names
            )
        )

        # Direct route middleware symbols
        for mw_id in graph._route_middleware.get(handler_sid, ()):
            if mw_id not in graph.symbols or mw_id in seen_sids:
                continue
            seen_sids.add(mw_id)
            mw_sids.append(mw_id)
            mw_sym = graph.symbols[mw_id]
            guards_raw.append(mw_sym.qualified_name or mw_sym.name)
            for bg in graph._bridge_guards.get(mw_id, ())[:4]:
                guards_raw.append(f"{bg.get('kind', 'guard')}:{bg.get('detail', '')}")
            guard_nodes.append(_make_slice_node(snapshot, mw_id, "middleware"))

        # Upstream BFS along in_edges (callers / enclosing guards)
        up_seen = {handler_sid}
        up_queue: deque[tuple[str, int]] = deque([(handler_sid, 0)])
        while up_queue and len(caller_sids) < _MAX_SLICE_NODES:
            cur, depth = up_queue.popleft()
            if depth >= req.max_depth:
                continue
            for edge in graph.in_edges.get(cur, ()):
                src = edge.src_id
                if src in up_seen or src not in graph.symbols:
                    continue
                up_seen.add(src)
                caller_sids.append(src)
                up_queue.append((src, depth + 1))
                src_sym = graph.symbols[src]
                src_rel = _to_repo_rel_posix(src_sym.file_path, roots)
                src_lines = snapshot.file_lines.get(src_rel, [])
                has_guard = bool(
                    _GUARD_FN_RE.search(src_sym.name)
                    or graph._bridge_guards.get(src)
                    or (
                        src_lines
                        and any(
                            _AUTH_GUARD_RE.search(src_lines[ln - 1])
                            for ln in range(
                                max(1, src_sym.line_start),
                                min(len(src_lines), src_sym.line_end) + 1,
                            )
                        )
                    )
                )
                if has_guard:
                    guards_raw.append(src_sym.qualified_name or src_sym.name)
                    for bg in graph._bridge_guards.get(src, ())[:4]:
                        guards_raw.append(f"{bg.get('kind', 'guard')}:{bg.get('detail', '')}")
                if src not in seen_sids:
                    seen_sids.add(src)
                    role = "guard" if has_guard else "caller"
                    node = _make_slice_node(snapshot, src, role)
                    (guard_nodes if role == "guard" else caller_nodes).append(node)

        # Downstream BFS along out_edges (handler at hop 0 -> callees -> sinks)
        callee_dists[handler_sid] = 0
        dn_queue: deque[tuple[str, int]] = deque([(handler_sid, 0)])
        max_visit = 512
        while dn_queue and len(callee_dists) < max_visit:
            cur, depth = dn_queue.popleft()
            if depth >= req.max_depth:
                continue
            for edge in graph.out_edges.get(cur, ()):
                dst = edge.dst_id
                if dst in callee_dists or dst not in graph.symbols:
                    continue
                callee_dists[dst] = depth + 1
                dn_queue.append((dst, depth + 1))

        for sid, hop in sorted(callee_dists.items(), key=lambda kv: (kv[1], kv[0])):
            sym = graph.symbols[sid]
            rel = _to_repo_rel_posix(sym.file_path, roots)
            param_hits = _param_hits_in_symbol(
                snapshot.file_lines, rel, sym.line_start, sym.line_end, req.param_names
            )
            matched_params.update(param_hits)
            sym_sinks = snapshot.sinks.get(sid, ())
            for sink in sym_sinks:
                sev_rank = _SEVERITY_RANK.get(str(sink.get("severity")), 0)
                rank = (0 if param_hits else 1, hop, -sev_rank, str(sink.get("sink_kind") or ""))
                sink_line = int(sink.get("line") or sym.line_start or 1)
                sink_node = _make_slice_node(
                    snapshot,
                    sid,
                    "sink",
                    line_start=max(sym.line_start, sink_line - 3),
                    line_end=min(max(sym.line_end, sink_line), sink_line + 3),
                )
                sink_candidates.append((rank, sink, sink_node))
            if sid != handler_sid and not sym_sinks and sid not in seen_sids:
                seen_sids.add(sid)
                callee_candidates.append(
                    ((0 if param_hits else 1, hop, sid), _make_slice_node(snapshot, sid, "callee"))
                )

    sink_candidates.sort(key=lambda item: item[0])
    callee_candidates.sort(key=lambda item: item[0])

    sinks_out: list[str] = []
    sink_nodes: list[dict[str, Any]] = []
    seen_sink_labels: set[str] = set()
    for _, sink, node in sink_candidates:
        label = _format_sink_label(sink, roots)
        if label and label not in seen_sink_labels:
            seen_sink_labels.add(label)
            sinks_out.append(label)
            if sink["symbol_id"] != handler_sid or len(sink_nodes) == 0:
                sink_nodes.append(node)
        if len(sinks_out) >= _MAX_GUARDS:
            break

    interproc_hints: list[str] = []
    if snapshot.interproc_chains:
        reachable_sids = set(callee_dists)
        if handler_sid:
            reachable_sids.add(handler_sid)
        reachable_names = {
            graph.symbols[sid].name
            for sid in reachable_sids
            if sid in graph.symbols and graph.symbols[sid].name
        } | {
            graph.symbols[sid].qualified_name
            for sid in reachable_sids
            if sid in graph.symbols and graph.symbols[sid].qualified_name
        }
        reachable_files = {
            _to_repo_rel_posix(graph.symbols[sid].file_path, roots)
            for sid in reachable_sids
            if sid in graph.symbols
        }
        if not reachable_files and matched_route is not None:
            m_fp = _to_repo_rel_posix(matched_route.get("file_path"), roots)
            if m_fp:
                reachable_files.add(m_fp)
        for hint in snapshot.interproc_chains:
            if len(sinks_out) >= _MAX_GUARDS:
                break
            hint_syms = set(hint.get("symbols") or ())
            src_file = str(hint.get("source_file") or "")
            hint_files = set(hint.get("files") or ())
            sym_matched = bool(hint_syms & (reachable_sids | reachable_names))
            if sym_matched:
                matched = True
            elif not hint_syms or not (hint_syms & set(graph.symbols)):
                matched = bool(
                    (src_file and src_file in reachable_files)
                    or (not src_file and hint_files & reachable_files)
                )
            else:
                matched = False
            if not matched:
                continue
            sink_file = _to_repo_rel_posix(hint.get("sink_file"), roots)
            sink_line = int(hint.get("sink_line") or 0)
            sink_kind = str(hint.get("sink_kind") or "taint")
            sev = str(hint.get("severity") or "")
            label = (
                f"interproc:{sink_kind}:{sink_file}:{sink_line}"
                if sink_file and sink_line > 0
                else f"interproc:{sink_kind}"
            )
            if sev:
                label = f"{label} ({sev})"
            label = _scrub_text(label, roots=roots, max_chars=256)
            if label and label not in seen_sink_labels:
                seen_sink_labels.add(label)
                sinks_out.append(label)
                interproc_hints.append(label)

    nodes: list[dict[str, Any]] = []
    if handler_sid and handler_sid in graph.symbols:
        nodes.append(_make_slice_node(snapshot, handler_sid, "handler"))
    for bucket in (
        guard_nodes,
        sink_nodes,
        [n for _, n in callee_candidates],
        caller_nodes,
    ):
        for node in bucket:
            if len(nodes) >= _MAX_SLICE_NODES:
                break
            nodes.append(node)
        if len(nodes) >= _MAX_SLICE_NODES:
            break

    guards_out = _dedupe_scrubbed(guards_raw, roots=roots, limit=_MAX_GUARDS)

    waf_header_hit = any(k.lower() in _WAF_HEADER_KEYS for k in req.headers)
    reasons: list[str] = []
    if req.waf_matched or waf_header_hit:
        reasons.append("WAF blocked")
    if req.status_code == 403:
        reasons.append("HTTP 403 forbidden")
    elif req.status_code == 500:
        reasons.append("HTTP 500 server error")
    elif req.status_code > 0:
        reasons.append(f"HTTP {req.status_code}")
    if req.block_reason:
        reasons.append(_scrub_text(req.block_reason, roots=roots, max_chars=120))

    reason_text = f" [{', '.join(reasons)}]" if reasons else ""
    if handler_sid and handler_sid in graph.symbols:
        h_sym = graph.symbols[handler_sid]
        h_rel = _to_repo_rel_posix(h_sym.file_path, roots)
        parts = [
            f"Route {route_label}{reason_text} mapped to {h_sym.qualified_name} ({h_rel}:{h_sym.line_start})."
        ]
    elif matched_route is not None:
        m_rel = _to_repo_rel_posix(matched_route.get("file_path"), roots)
        m_line = int(matched_route.get("line") or 0)
        parts = [
            f"Route {route_label}{reason_text} matched {handler_name or 'handler'} ({m_rel}:{m_line})."
        ]
    else:
        parts = [f"No matching route or symbol found for {route_label}{reason_text}."]

    if guards_out:
        parts.append(f"Guards ({len(guards_out)}): {', '.join(guards_out[:4])}.")
    if sinks_out:
        parts.append(f"Reachable sinks ({len(sinks_out)}): {', '.join(sinks_out[:4])}.")
    if interproc_hints:
        parts.append(
            f"Interproc taint hints ({len(interproc_hints)}): {', '.join(interproc_hints[:3])}."
        )
    if matched_params:
        parts.append(f"Matched params: {', '.join(sorted(matched_params)[:8])}.")

    summary = _scrub_text(" ".join(parts), roots=roots, max_chars=_MAX_SNIPPET_CHARS)
    top_snippet = nodes[0]["snippet"] if nodes else ""
    if not top_snippet and len(nodes) > 1:
        top_snippet = nodes[1]["snippet"]

    return {
        "request_id": _scrub_text(req.request_id, roots=roots, max_chars=128),
        "project_id": _scrub_text(project_id, roots=roots, max_chars=128),
        "source": _scrub_text(source, roots=roots, max_chars=64),
        "route": _scrub_text(route_label, roots=roots, max_chars=512),
        "handler": _scrub_text(handler_name, roots=roots, max_chars=256),
        "guards": guards_out,
        "sinks": sinks_out,
        "nodes": nodes[:_MAX_SLICE_NODES],
        "summary": summary,
        "snippet": top_snippet[:_MAX_SNIPPET_CHARS],
        "confidence": float(confidence),
    }
