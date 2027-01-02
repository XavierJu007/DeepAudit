"""Tree-sitter AST extraction for JavaScript, TypeScript, and TSX."""

from __future__ import annotations

import re
from typing import Any

from . import _ac_attr
from .models import (
    _JS_COERCION_FUNCS,
    _JS_ORM_METHODS,
    _JS_ROUTE_METHODS,
    _JS_SAFE_PROC_FUNCS,
    _JS_SQL_METHODS,
    _JS_UNSAFE_PROC_FUNCS,
    _NEXT_HTTP_HANDLERS,
    _NEXT_ROUTE_RE,
    AstGuardInfo,
    FileAstInfo,
    _CallSite,
    _classify_subprocess_argv,
    _dedupe_guards,
    _FunctionInfo,
    _is_allowlist_name,
    _is_auth_symbol,
    _is_path_guard_name,
    _tail_ident,
)
from .ts_helpers import (
    _get_ts_parser,
    _node_end_line,
    _node_line,
    _node_text,
    _ts_apply_assignment,
    _ts_args,
    _ts_call_callee,
    _ts_const_string_value,
    _ts_is_const_string,
    _ts_is_dynamic_sql,
    _walk_ts,
)


def _extract_js_ts_ast_info(rel_path: str, text: str, language: str) -> FileAstInfo:
    info = FileAstInfo(rel_path=rel_path, language=language)
    parser = _ac_attr("_get_ts_parser", _get_ts_parser)(language)
    if parser is None:
        return info
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node
    is_next_route = bool(_NEXT_ROUTE_RE.search(rel_path))

    # Extract imports and file/router-level middleware (.use(...)).
    for node in root.named_children:
        if node.type == "import_statement":
            src = node.child_by_field_name("source")
            if src is not None:
                info.imports.append(_node_text(src).strip("'\"`"))
        elif node.type == "expression_statement":
            expr = node.named_children[0] if node.named_children else None
            if expr is not None and expr.type == "call_expression":
                dotted, tail = _ts_call_callee(expr)
                if tail == "use":
                    for arg in _ts_args(expr):
                        arg_name = _tail_ident(_node_text(arg))
                        if _is_auth_symbol(arg_name):
                            info.middleware.append(
                                AstGuardInfo(
                                    kind="upstream_auth_guard",
                                    symbol=arg_name,
                                    file_path=rel_path,
                                    line=_node_line(arg),
                                    detail=f"{dotted}({_node_text(arg)[:80]})",
                                )
                            )

    def _inspect_body(
        fn_name: str,
        start_line: int,
        end_line: int,
        body_node: Any,
        params: list[str],
        extra_eps: list[AstGuardInfo] | None = None,
        extra_guards: list[AstGuardInfo] | None = None,
    ) -> _FunctionInfo:
        fn = _FunctionInfo(
            name=fn_name,
            file_path=rel_path,
            start_line=start_line,
            end_line=end_line,
            params=params,
            entrypoints=list(extra_eps or ()),
            guards=list(extra_guards or ()),
            is_entrypoint=bool(extra_eps),
        )
        const_vars: set[str] = set()
        const_str_map: dict[str, str] = {}
        dyn_sql_vars: set[str] = set()
        has_path_resolve = False

        for sub in _walk_ts(body_node):
            if sub.type == "variable_declarator":
                name_node = sub.child_by_field_name("name")
                val_node = sub.child_by_field_name("value")
                if (
                    name_node is not None
                    and val_node is not None
                    and name_node.type == "identifier"
                ):
                    _ts_apply_assignment(
                        _node_text(name_node),
                        val_node,
                        const_vars,
                        const_str_map,
                        dyn_sql_vars,
                        op="=",
                    )
            elif sub.type in {"assignment_expression", "augmented_assignment_expression"}:
                left = sub.child_by_field_name("left")
                right = sub.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier":
                    op_node = sub.child_by_field_name("operator")
                    op = _node_text(op_node) if op_node is not None else "="
                    _ts_apply_assignment(
                        _node_text(left),
                        right,
                        const_vars,
                        const_str_map,
                        dyn_sql_vars,
                        op=op,
                    )
            elif sub.type == "if_statement":
                cond = sub.child_by_field_name("condition")
                cond_text = _node_text(cond) if cond is not None else ""
                low = cond_text.lower()
                if "startswith" in low and (
                    has_path_resolve or "resolve(" in low or "normalize(" in low
                ):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="path_containment",
                            symbol="startsWith",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
                if _is_allowlist_name(cond_text) and not re.search(
                    r"\b(?:host|hostname|netloc)\s*\.\s*(?:includes|indexOf|startsWith|endsWith)\s*\(",
                    low,
                ):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="ssrf_allowlist",
                            symbol="host_allowlist",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
                if re.search(r"!\s*(?:req\.)?(?:user|session|isadmin|authenticated)\b", low):
                    fn.guards.append(
                        AstGuardInfo(
                            kind="upstream_auth_guard",
                            symbol="if_auth_check",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
            elif sub.type == "call_expression":
                dotted, tail = _ts_call_callee(sub)
                args = _ts_args(sub)
                line = _node_line(sub)
                if tail in {"resolve", "normalize"}:
                    has_path_resolve = True
                if tail in _JS_COERCION_FUNCS and args:
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="typed_coercion",
                            symbol=tail,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:100],
                        )
                    )
                if _is_allowlist_name(tail) or _is_allowlist_name(dotted):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="ssrf_allowlist",
                            symbol=tail or dotted,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:100],
                        )
                    )
                if _is_path_guard_name(tail):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="path_containment",
                            symbol=tail,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:100],
                        )
                    )
                if tail in _JS_SQL_METHODS and args:
                    sql_arg = args[0]
                    is_dyn = _ts_is_dynamic_sql(sql_arg, const_vars) or (
                        sql_arg.type == "identifier" and _node_text(sql_arg) in dyn_sql_vars
                    )
                    is_const = _ts_is_const_string(sql_arg, const_vars)
                    has_params = len(args) >= 2
                    if is_dyn:
                        fn.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_sql_sink",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:120],
                            )
                        )
                    elif is_const and (has_params or tail == "prepare"):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:120],
                            )
                        )
                    elif is_const and not has_params:
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="constant_only_input",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=f"constant SQL in {dotted or tail}",
                            )
                        )
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=f"constant SQL in {dotted or tail}",
                            )
                        )
                    elif (
                        sql_arg.type == "identifier"
                        and _node_text(sql_arg) in params
                        and has_params
                    ):
                        fn.sql_param_wrapper_lines[line] = (
                            dotted or tail,
                            params.index(_node_text(sql_arg)),
                        )
                elif tail in _JS_ORM_METHODS and (
                    "prisma" in dotted.lower() or "repo" in dotted.lower()
                ):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="parameterized_sql",
                            symbol=dotted or tail,
                            file_path=rel_path,
                            line=line,
                            detail=f"ORM {dotted or tail}(...)",
                        )
                    )
                elif tail in {"get", "all", "run"} and ".prepare(" in dotted:
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="parameterized_sql",
                            symbol=dotted,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:120],
                        )
                    )
                elif tail in _JS_SAFE_PROC_FUNCS and args:
                    raw_sub = _node_text(sub)
                    has_shell_true = bool(re.search(r"\bshell\s*:\s*true\b", raw_sub))
                    has_shell_unknown = bool(re.search(r"\bshell\s*:(?!\s*false\b)", raw_sub))
                    has_array_args = len(args) >= 2 and args[1].type == "array"
                    cmd_val = _ts_const_string_value(args[0], const_str_map)
                    arg_vals = (
                        [_ts_const_string_value(c, const_str_map) for c in args[1].named_children]
                        if has_array_args
                        else []
                    )
                    verdict = (
                        _classify_subprocess_argv(cmd_val, arg_vals) if has_array_args else None
                    )
                    if has_shell_true or verdict == "unsafe_subprocess":
                        fn.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_subprocess",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=raw_sub[:120],
                            )
                        )
                    elif (
                        has_array_args
                        and not has_shell_unknown
                        and verdict == "safe_subprocess_list"
                    ):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="safe_subprocess_list",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=raw_sub[:120],
                            )
                        )
                elif tail in _JS_UNSAFE_PROC_FUNCS and args:
                    fn.unsafe_sinks.append(
                        AstGuardInfo(
                            kind="unsafe_subprocess",
                            symbol=dotted or tail,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:120],
                        )
                    )
                if tail and tail not in _JS_COERCION_FUNCS:
                    const_indices = tuple(
                        idx for idx, arg in enumerate(args) if _ts_is_const_string(arg, const_vars)
                    )
                    fn.calls.append(
                        _CallSite(
                            name=tail,
                            line=line,
                            const_arg_indices=const_indices,
                            has_multiple_args=len(args) >= 2,
                            arg_count=len(args),
                        )
                    )
        fn.guards = _dedupe_guards(fn.guards)
        fn.sink_defenses = _dedupe_guards(fn.sink_defenses)
        fn.unsafe_sinks = _dedupe_guards(fn.unsafe_sinks)
        return fn

    def _collect_route_call(call_node: Any) -> None:
        dotted, tail = _ts_call_callee(call_node)
        if tail not in _JS_ROUTE_METHODS or "." not in dotted:
            return
        recv = dotted.rsplit(".", 1)[0].lower()
        if not any(tok in recv for tok in ("app", "router", "server", "api", "fastify", "route")):
            return
        args = _ts_args(call_node)
        if not args:
            return
        line = _node_line(call_node)
        route_label = _node_text(args[0]).strip("'\"`")
        ep = AstGuardInfo(
            kind="entrypoint",
            symbol=f"{dotted}({route_label})",
            file_path=rel_path,
            line=line,
            detail=f"{dotted}('{route_label}', ...)",
        )
        route_guards: list[AstGuardInfo] = []
        for arg in args[1:]:
            if arg.type in {"arrow_function", "function_expression"}:
                body = arg.child_by_field_name("body")
                if body is not None:
                    fn = _inspect_body(
                        f"<route:{line}>",
                        _node_line(call_node),
                        _node_end_line(arg),
                        body,
                        [],
                        extra_eps=[ep],
                        extra_guards=route_guards,
                    )
                    info.functions.append(fn)
                    info.entrypoints.append(ep)
                    info.guards.extend(fn.guards)
                continue
            cand = _node_text(arg)
            sym = _tail_ident(cand.split("(", 1)[0])
            if _is_auth_symbol(sym):
                g = AstGuardInfo(
                    kind="upstream_auth_guard",
                    symbol=sym,
                    file_path=rel_path,
                    line=_node_line(arg),
                    detail=cand[:100],
                )
                route_guards.append(g)
                info.guards.append(g)
            elif arg.type in {"identifier", "member_expression"}:
                # Callback reference to a named controller/handler function.
                info.functions.append(
                    _FunctionInfo(
                        name=f"<route:{line}>",
                        file_path=rel_path,
                        start_line=line,
                        end_line=_node_end_line(call_node),
                        is_entrypoint=True,
                        entrypoints=[ep],
                        guards=list(route_guards),
                        calls=[_CallSite(name=sym, line=_node_line(arg), is_callback_ref=True)],
                    )
                )
                info.entrypoints.append(ep)

    def _extract_param_names(params_node: Any) -> list[str]:
        if params_node is None:
            return []
        names: list[str] = []
        for c in params_node.named_children:
            name_node = c.child_by_field_name("pattern") or c.child_by_field_name("name")
            if name_node is not None:
                names.append(_node_text(name_node))
            elif c.type == "identifier":
                names.append(_node_text(c))
        return names

    for node in _walk_ts(root):
        if node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node is not None and body is not None:
                fn_name = _node_text(name_node)
                eps = []
                if is_next_route and fn_name in _NEXT_HTTP_HANDLERS:
                    eps.append(
                        AstGuardInfo(
                            kind="entrypoint",
                            symbol=fn_name,
                            file_path=rel_path,
                            line=_node_line(node),
                            detail=f"Next.js route {fn_name}",
                        )
                    )
                fn = _inspect_body(
                    fn_name,
                    _node_line(node),
                    _node_end_line(node),
                    body,
                    _extract_param_names(node.child_by_field_name("parameters")),
                    extra_eps=eps,
                )
                info.functions.append(fn)
                info.entrypoints.extend(fn.entrypoints)
                info.guards.extend(fn.guards)
        elif node.type == "method_definition":
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node is not None and body is not None:
                fn = _inspect_body(
                    _node_text(name_node),
                    _node_line(node),
                    _node_end_line(node),
                    body,
                    _extract_param_names(node.child_by_field_name("parameters")),
                )
                info.functions.append(fn)
                info.guards.extend(fn.guards)
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if (
                name_node is not None
                and val_node is not None
                and val_node.type in {"arrow_function", "function_expression"}
            ):
                body = val_node.child_by_field_name("body")
                if body is not None:
                    fn_name = _node_text(name_node)
                    eps = []
                    if is_next_route and fn_name in _NEXT_HTTP_HANDLERS:
                        eps.append(
                            AstGuardInfo(
                                kind="entrypoint",
                                symbol=fn_name,
                                file_path=rel_path,
                                line=_node_line(node),
                                detail=f"Next.js route {fn_name}",
                            )
                        )
                    fn = _inspect_body(
                        fn_name,
                        _node_line(node),
                        _node_end_line(val_node),
                        body,
                        _extract_param_names(val_node.child_by_field_name("parameters")),
                        extra_eps=eps,
                    )
                    info.functions.append(fn)
                    info.entrypoints.extend(fn.entrypoints)
                    info.guards.extend(fn.guards)
        elif node.type == "call_expression":
            _collect_route_call(node)

    info.entrypoints = _dedupe_guards(info.entrypoints)
    info.guards = _dedupe_guards(info.guards)
    info.middleware = _dedupe_guards(info.middleware)
    return info
