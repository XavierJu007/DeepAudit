"""Public AST extraction dispatch and cross-file caller/helper enrichment."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any

from . import _ac_attr
from .go_extractor import _extract_go_ast_info
from .java_extractor import _extract_java_ast_info
from .js_ts_extractor import _extract_js_ts_ast_info
from .models import (
    _GENERIC_CALLER_NAMES,
    AstEnrichment,
    AstGuardInfo,
    FileAstInfo,
    _dedupe_guards,
    _detect_language,
    _FunctionInfo,
    _normalize_rel,
    _truncate_lines,
)
from .python_extractor import _extract_python_ast_info


def extract_file_ast_info(rel_path: str, text: str) -> FileAstInfo:
    """Extract routes, auth guards, middleware, call sites, and sink safety facts."""
    norm_fn: Callable[[str], str] = _ac_attr("_normalize_rel", _normalize_rel)
    detect_fn: Callable[[str], str] = _ac_attr("_detect_language", _detect_language)
    norm = norm_fn(rel_path)
    language = detect_fn(norm)
    if not text or language == "unknown":
        return FileAstInfo(rel_path=norm, language=language)
    if language == "python":
        py_fn: Callable[[str, str], FileAstInfo] = _ac_attr(
            "_extract_python_ast_info", _extract_python_ast_info
        )
        return py_fn(norm, text)
    if language in {"javascript", "typescript", "tsx"}:
        jsts_fn: Callable[[str, str, str], FileAstInfo] = _ac_attr(
            "_extract_js_ts_ast_info", _extract_js_ts_ast_info
        )
        return jsts_fn(norm, text, language)
    if language == "go":
        go_fn: Callable[[str, str], FileAstInfo] = _ac_attr(
            "_extract_go_ast_info", _extract_go_ast_info
        )
        return go_fn(norm, text)
    if language == "java":
        java_fn: Callable[[str, str], FileAstInfo] = _ac_attr(
            "_extract_java_ast_info", _extract_java_ast_info
        )
        return java_fn(norm, text)
    return FileAstInfo(rel_path=norm, language=language)


def _find_enclosing_function(
    info: FileAstInfo, line_start: int | None, line_end: int | None
) -> _FunctionInfo | None:
    if line_start is None:
        return None
    end = line_end if line_end is not None and line_end >= line_start else line_start
    matches = [
        fn
        for fn in info.functions
        if fn.start_line <= line_start <= fn.end_line
        or fn.start_line <= end <= fn.end_line
        or (line_start <= fn.start_line and fn.end_line <= end)
    ]
    if not matches:
        return None
    # Prefer innermost enclosing span.
    matches.sort(key=lambda f: (f.end_line - f.start_line, f.start_line))
    return matches[0]


def _resolve_callees(
    caller_info: FileAstInfo,
    call_name: str,
    ast_cache: dict[str, FileAstInfo],
) -> list[_FunctionInfo]:
    same_file = [fn for fn in caller_info.functions if fn.name == call_name]
    if same_file:
        return same_file
    imported_hits: list[_FunctionInfo] = []
    other_hits: list[_FunctionInfo] = []
    import_stems = {
        re.split(r"[./\\]", spec.rstrip("/"))[-1].lower() for spec in caller_info.imports if spec
    }
    for path, finfo in ast_cache.items():
        if path == caller_info.rel_path:
            continue
        matched = [fn for fn in finfo.functions if fn.name == call_name]
        if not matched:
            continue
        stem = PurePosixPath(path).stem.lower()
        if stem in import_stems:
            imported_hits.extend(matched)
        else:
            other_hits.extend(matched)
    if imported_hits:
        return imported_hits
    if call_name.lower() in _GENERIC_CALLER_NAMES and len(other_hits) > 1:
        return []
    return other_hits[:2]


def enrich_cross_file_context(
    rel_path: str,
    line_start: int | None,
    line_end: int | None,
    file_map: dict[str, str],
    symbol_index_callers: list[Any] | None = None,
    *,
    max_hops: int = 3,
    max_chars: int = 2400,
) -> AstEnrichment:
    """Trace upstream callers (up to ``max_hops``) and 1-hop downward helpers via AST."""
    norm_rel_fn = _ac_attr("_normalize_rel", _normalize_rel)
    norm_rel = norm_rel_fn(rel_path)
    norm_map = {norm_rel_fn(k): v for k, v in file_map.items()}
    if norm_rel not in norm_map:
        return AstEnrichment()

    extract_fn = _ac_attr("extract_file_ast_info", extract_file_ast_info)
    ast_cache: dict[str, FileAstInfo] = {
        path: extract_fn(path, src) for path, src in norm_map.items()
    }
    target_info = ast_cache[norm_rel]
    if target_info.language == "unknown":
        return AstEnrichment()

    # Build reverse call index: callee_name -> list of (caller_file, _FunctionInfo, _CallSite).
    rev_calls: dict[str, list[tuple[str, _FunctionInfo, Any]]] = {}
    for path, finfo in ast_cache.items():
        for fn in finfo.functions:
            for call in fn.calls:
                rev_calls.setdefault(call.name, []).append((path, fn, call))

    allowed_caller_files: set[str] | None = None
    if symbol_index_callers is not None:
        allowed_caller_files = {
            norm_rel_fn(c.file_path) for c in symbol_index_callers if getattr(c, "file_path", "")
        }

    entrypoints: list[AstGuardInfo] = []
    guards: list[AstGuardInfo] = []
    sink_defenses: list[AstGuardInfo] = []
    unsafe_notes: list[AstGuardInfo] = []
    hops_traced = 0
    caller_chain_lines: list[str] = []

    enclosing = _ac_attr("_find_enclosing_function", _find_enclosing_function)(
        target_info, line_start, line_end
    )
    if line_start is None:
        # Whole-file context: collect file entrypoints & guards, trace callers of defined functions.
        entrypoints.extend(target_info.entrypoints)
        guards.extend(target_info.guards)
        guards.extend(target_info.middleware)
        seeds = [fn for fn in target_info.functions if not fn.name.startswith("<")]
    elif enclosing is not None:
        entrypoints.extend(enclosing.entrypoints)
        guards.extend(enclosing.guards)
        guards.extend(target_info.middleware)
        seeds = [enclosing]
    else:
        entrypoints.extend(target_info.entrypoints)
        guards.extend(target_info.middleware)
        seeds = []

    # Upward BFS caller trace (up to max_hops, cycle-safe).
    queue: deque[tuple[str, str, int]] = deque()
    visited_funcs: set[tuple[str, str]] = set()
    for seed in seeds:
        key = (norm_rel, seed.name)
        if key not in visited_funcs:
            visited_funcs.add(key)
            queue.append((norm_rel, seed.name, 0))

    effective_max_hops = max(0, max_hops)
    while queue:
        cur_file, cur_fn_name, hop = queue.popleft()
        if hop >= effective_max_hops:
            continue
        if cur_fn_name.lower() in _GENERIC_CALLER_NAMES and hop > 0:
            continue
        for caller_file, caller_fn, call in rev_calls.get(cur_fn_name, ()):
            if caller_file == cur_file and caller_fn.name == cur_fn_name:
                continue
            # Respect symbol_index_callers hint only for hop 1 when it is non-empty.
            if (
                hop == 0
                and allowed_caller_files
                and caller_file != cur_file
                and caller_file not in allowed_caller_files
                and not caller_fn.is_entrypoint
            ):
                continue
            next_hop = hop + 1
            hops_traced = max(hops_traced, next_hop)
            caller_info = ast_cache[caller_file]
            if caller_fn.entrypoints:
                entrypoints.extend(caller_fn.entrypoints)
            # Only collect guards on the caller that are decorators/middleware or appear up to the call line.
            for g in caller_fn.guards:
                if g.line <= call.line:
                    guards.append(g)
            guards.extend(caller_info.middleware)
            if len(caller_chain_lines) < 12:
                ep_tag = " [entrypoint]" if caller_fn.is_entrypoint else ""
                caller_chain_lines.append(
                    f"Hop {next_hop}: `{caller_file}:{call.line}` `{caller_fn.name}` -> `{cur_fn_name}`{ep_tag}"
                )
            key = (caller_file, caller_fn.name)
            if key not in visited_funcs and not caller_fn.name.startswith("<"):
                visited_funcs.add(key)
                queue.append((caller_file, caller_fn.name, next_hop))

    # Sink-range inspection + 1-hop downward helper inspection (ONLY when line range is provided).
    resolve_callees_fn = _ac_attr("_resolve_callees", _resolve_callees)
    if line_start is not None and enclosing is not None:
        end = line_end if line_end is not None and line_end >= line_start else line_start
        for sd in enclosing.sink_defenses:
            if line_start <= sd.line <= end:
                sink_defenses.append(sd)
            elif (
                sd.kind in {"path_containment", "ssrf_allowlist", "typed_coercion"}
                and sd.line <= end
            ):
                sink_defenses.append(sd)
        for us in enclosing.unsafe_sinks:
            if line_start <= us.line <= end:
                unsafe_notes.append(us)
        # 1-hop downward helper inspection for calls inside the sink lines.
        sink_calls = [c for c in enclosing.calls if line_start <= c.line <= end]
        for call in sink_calls:
            for callee in resolve_callees_fn(target_info, call.name, ast_cache):
                for sd in callee.sink_defenses:
                    sink_defenses.append(sd)
                for _wline, (w_sym, sql_param_idx) in callee.sql_param_wrapper_lines.items():
                    sql_is_const = sql_param_idx in call.const_arg_indices
                    if sql_is_const and call.has_multiple_args:
                        sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=f"{callee.name}->{w_sym}",
                                file_path=callee.file_path,
                                line=_wline,
                                detail=f"parameterized wrapper {callee.name} called with constant SQL",
                            )
                        )
                    elif not sql_is_const:
                        unsafe_notes.append(
                            AstGuardInfo(
                                kind="unsafe_sql_sink",
                                symbol=f"{callee.name}->{w_sym}",
                                file_path=callee.file_path,
                                line=_wline,
                                detail=f"wrapper {callee.name} called with dynamic SQL at {norm_rel}:{call.line}",
                            )
                        )
                for us in callee.unsafe_sinks:
                    unsafe_notes.append(us)

    # Dedupe and assemble sink_safety list.
    entrypoints = _dedupe_guards(entrypoints)
    guards = _dedupe_guards(guards)
    sink_defenses = _dedupe_guards(sink_defenses)
    unsafe_notes = _dedupe_guards(unsafe_notes)

    # Never report parameterized_sql / safe_subprocess_list / constant_only_input
    # when an unsafe sink of the same class is also present on the inspected sink/helper.
    unsafe_kinds = {u.kind for u in unsafe_notes}
    filtered_sink_defenses: list[AstGuardInfo] = []
    for sd in sink_defenses:
        if "unsafe_sql_sink" in unsafe_kinds and sd.kind in {
            "parameterized_sql",
            "constant_only_input",
        }:
            continue
        if "unsafe_subprocess" in unsafe_kinds and sd.kind in {
            "safe_subprocess_list",
            "constant_only_input",
        }:
            continue
        filtered_sink_defenses.append(sd)

    sink_safety_set: list[str] = []
    for sd in filtered_sink_defenses:
        if sd.kind not in sink_safety_set:
            sink_safety_set.append(sd.kind)
    for g in guards:
        if g.kind == "upstream_auth_guard" and "upstream_auth_guard" not in sink_safety_set:
            sink_safety_set.append("upstream_auth_guard")

    # Combine concrete sink defenses into guards so downstream callers have full file:line evidence.
    all_guards = _dedupe_guards([*filtered_sink_defenses, *guards])

    summary_lines: list[str] = []
    if hops_traced > 0:
        summary_lines.append(f"AST caller hops traced: {hops_traced}")
    for ep in entrypoints[:4]:
        summary_lines.append(f"AST entrypoint: `{ep.file_path}:{ep.line}` {ep.detail}")
    for line in caller_chain_lines[:6]:
        summary_lines.append(f"AST {line}")
    for sd in filtered_sink_defenses[:6]:
        summary_lines.append(f"AST sink safety: `{sd.file_path}:{sd.line}` [{sd.kind}] {sd.detail}")
    for g in guards[:6]:
        summary_lines.append(f"AST guard: `{g.file_path}:{g.line}` [{g.kind}] {g.detail}")
    for us in unsafe_notes[:4]:
        summary_lines.append(f"AST unsafe sink: `{us.file_path}:{us.line}` [{us.kind}] {us.detail}")

    return AstEnrichment(
        entrypoints=entrypoints,
        guards=all_guards,
        sink_safety=sink_safety_set,
        hops_traced=hops_traced,
        summary_lines=_truncate_lines(summary_lines, max_chars),
    )
