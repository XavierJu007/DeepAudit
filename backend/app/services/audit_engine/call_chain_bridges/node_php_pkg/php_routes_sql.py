"""PHP route/middleware, ThinkPHP dynamic SQL metadata, and sanitizer guard helpers."""

from __future__ import annotations

import re
from typing import Any

from .constants import (
    _LARAVEL_AUTH_MW_RE,
    _PHP_PREPARE_RE,
    _PHP_ROUTE_MW_RE,
    _PHP_ROUTE_RE,
    _PHP_SAFE_GUARD_RE,
    _PHP_SQL_VAR_ASSIGN_RE,
    _PHP_STATIC_SQL_CALL_RE,
)
from .helpers import (
    _add_edge,
    _add_guard,
    _extract_balanced_parens,
    _is_static_php_string_expr,
    _np_attr,
    _parse_php_middleware_targets,
    _record_metadata,
    _resolve_php_class_id,
    _resolve_php_method_id,
    _split_top_level_args,
)


def _process_php_routes(
    graph: Any,
    rel: str,
    source: str,
    *,
    kernel_mw_aliases: dict[str, str],
) -> None:
    """Wire ThinkPHP & Laravel ``Route::*`` entrypoints and chained ``->middleware(...)``."""
    if "Route::" not in source:
        return
    extract_balanced_parens = _np_attr("_extract_balanced_parens", _extract_balanced_parens)
    split_top_level_args = _np_attr("_split_top_level_args", _split_top_level_args)
    resolve_php_method_id = _np_attr("_resolve_php_method_id", _resolve_php_method_id)
    resolve_php_class_id = _np_attr("_resolve_php_class_id", _resolve_php_class_id)
    parse_php_middleware_targets = _np_attr(
        "_parse_php_middleware_targets", _parse_php_middleware_targets
    )
    add_edge = _np_attr("_add_edge", _add_edge)
    add_guard = _np_attr("_add_guard", _add_guard)

    skip_until = 0
    for rm in _PHP_ROUTE_RE.finditer(source):
        if rm.start() < skip_until:
            continue
        verb = rm.group(1).lower()
        lineno = source.count("\n", 0, rm.start()) + 1
        open_idx = rm.end() - 1
        args_text, close_idx = extract_balanced_parens(source, open_idx)
        skip_until = close_idx + 1 if close_idx > open_idx else len(source)
        args = split_top_level_args(args_text)
        target_idx = 2 if verb == "match" else 1
        if len(args) <= target_idx:
            continue
        target_arg = args[target_idx].strip()
        # Also grab chained calls up to semicolon for `->middleware(...)`.
        semi_idx = source.find(";", close_idx)
        chain_tail = source[close_idx : semi_idx if semi_idx >= 0 else close_idx + 200]

        route_mid: str | None = None
        if arr_m := re.search(
            r"\[\s*\\?([A-Za-z_\\][\w\\]*)::class\s*,\s*['\"]([A-Za-z_]\w*)['\"]\s*\]",
            target_arg,
        ):
            route_mid = resolve_php_method_id(graph, rel, arr_m.group(1), arr_m.group(2))
        elif at_m := re.search(r"""['"]\\?([A-Za-z_\\][\w\\]*)@([A-Za-z_]\w*)['"]""", target_arg):
            route_mid = resolve_php_method_id(graph, rel, at_m.group(1), at_m.group(2))
        elif slash_m := re.fullmatch(
            r"""['"]([A-Za-z_][\w./\\]*)/([A-Za-z_]\w*)['"]""", target_arg
        ):
            ctrl_part = slash_m.group(1).replace("\\", "/").replace(".", "/").rsplit("/", 1)[-1]
            meth_name = slash_m.group(2)
            route_mid = resolve_php_method_id(graph, rel, ctrl_part, meth_name)

        if route_mid is not None:
            graph.symbols[route_mid].is_entrypoint = True
            encl = graph._enclosing_symbol(rel, lineno)
            if encl is not None and encl.kind == "route" and encl.symbol_id != route_mid:
                add_edge(
                    graph,
                    encl.symbol_id,
                    route_mid,
                    "direct",
                    lineno,
                    confidence=0.92,
                    detail="php_route_target",
                )
            # Link chained ->middleware(...) (supports both Class::class and 'alias')
            for mw_m in _PHP_ROUTE_MW_RE.finditer(chain_tail):
                for mw_tok, is_cls in parse_php_middleware_targets(mw_m.group(1)):
                    base_tok = mw_tok.split(":", 1)[0]
                    resolved_cls = mw_tok if is_cls else kernel_mw_aliases.get(base_tok, base_tok)
                    mw_target = resolve_php_method_id(
                        graph, rel, resolved_cls, "handle", fallback_methods=("__invoke",)
                    ) or resolve_php_class_id(graph, rel, resolved_cls)
                    if mw_target and mw_target != route_mid:
                        add_edge(
                            graph,
                            route_mid,
                            mw_target,
                            "middleware",
                            lineno,
                            confidence=0.88,
                            detail=f"php_route_middleware:{resolved_cls}",
                            record_middleware=True,
                        )
                    if _LARAVEL_AUTH_MW_RE.search(mw_tok):
                        add_guard(
                            graph,
                            route_mid,
                            kind="auth_check",
                            file_path=rel,
                            line=lineno,
                            symbol=graph.symbols[route_mid].qualified_name,
                            detail=f"route_middleware:{mw_tok}",
                        )


def _process_thinkphp_dynamic_sql(
    graph: Any,
    rel: str,
    source: str,
    lines: list[str],
) -> None:
    """Record ThinkPHP ``Db::query``/``Db::execute``/``whereRaw`` dynamic SQL metadata & safe guards."""
    extract_balanced_parens = _np_attr("_extract_balanced_parens", _extract_balanced_parens)
    split_top_level_args = _np_attr("_split_top_level_args", _split_top_level_args)
    is_static_php_string_expr = _np_attr("_is_static_php_string_expr", _is_static_php_string_expr)
    add_guard = _np_attr("_add_guard", _add_guard)
    record_metadata = _np_attr("_record_metadata", _record_metadata)

    skip_until = 0
    for m in _PHP_STATIC_SQL_CALL_RE.finditer(source):
        if m.start() < skip_until:
            continue
        call_name = f"Db::{m.group(1)}" if m.group(1) else str(m.group(2))
        lineno = source.count("\n", 0, m.start()) + 1
        open_idx = m.end() - 1
        args_text, close_idx = extract_balanced_parens(source, open_idx)
        skip_until = close_idx + 1 if close_idx > open_idx else len(source)
        args = split_top_level_args(args_text)
        if not args:
            continue
        caller = graph._enclosing_symbol(rel, lineno)
        arg0 = args[0].strip()
        has_bindings = len(args) >= 2

        is_static = is_static_php_string_expr(arg0)
        if not is_static and re.fullmatch(r"\$[A-Za-z_]\w*", arg0) and caller is not None:
            # Check if `$sql` was assigned a pure static literal earlier in the same function.
            var_name = arg0[1:]
            prefix_body = "\n".join(lines[max(0, caller.line_start - 1) : max(0, lineno - 1)])
            assigned_exprs = [
                rhs.strip()
                for lhs, rhs in _PHP_SQL_VAR_ASSIGN_RE.findall(prefix_body)
                if lhs == var_name
            ]
            if assigned_exprs and all(is_static_php_string_expr(e) for e in assigned_exprs):
                is_static = True

        if is_static:
            if has_bindings and caller is not None:
                add_guard(
                    graph,
                    caller.symbol_id,
                    kind="sanitizer",
                    file_path=rel,
                    line=lineno,
                    symbol=caller.qualified_name,
                    detail=f"thinkphp_parameterized_sql:{call_name}",
                )
            continue

        line_preview = lines[lineno - 1].strip()[:160] if 0 < lineno <= len(lines) else ""
        record_metadata(
            graph,
            "thinkphp_dynamic_sql",
            {
                "file_path": rel,
                "line": lineno,
                "symbol_id": caller.symbol_id if caller is not None else None,
                "symbol": caller.qualified_name if caller is not None else "",
                "call": call_name,
                "dynamic": True,
                "parameterized": False,
                "cwe_id": "CWE-89",
                "evidence": line_preview,
            },
        )


def _collect_php_sanitizer_guards(graph: Any, rel: str, syms: list[Any], lines: list[str]) -> None:
    """Attach per-symbol PHP prepared statement and safe sanitizer guards."""
    is_static_php_string_expr = _np_attr("_is_static_php_string_expr", _is_static_php_string_expr)
    add_guard = _np_attr("_add_guard", _add_guard)

    for sym in syms:
        if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
            continue
        body_text = "\n".join(lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)])
        for pm in _PHP_PREPARE_RE.finditer(body_text):
            literal_sql = pm.group(1) + pm.group(2) + pm.group(1)
            if is_static_php_string_expr(literal_sql):
                ln = sym.line_start + body_text.count("\n", 0, pm.start())
                add_guard(
                    graph,
                    sym.symbol_id,
                    kind="sanitizer",
                    file_path=rel,
                    line=ln,
                    symbol=sym.qualified_name,
                    detail="php_prepared_statement",
                )
                break
        if gm := _PHP_SAFE_GUARD_RE.search(body_text):
            ln = sym.line_start + body_text.count("\n", 0, gm.start())
            add_guard(
                graph,
                sym.symbol_id,
                kind="sanitizer",
                file_path=rel,
                line=ln,
                symbol=sym.qualified_name,
                detail=f"php_sanitizer:{gm.group(0).rstrip('(').strip()}",
            )
