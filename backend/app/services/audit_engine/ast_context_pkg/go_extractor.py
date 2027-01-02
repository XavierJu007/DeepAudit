"""Tree-sitter AST extraction for Go."""

from __future__ import annotations

from typing import Any

from . import _ac_attr
from .models import (
    _GO_COERCION_FUNCS,
    _GO_ROUTE_METHODS,
    _GO_SQL_METHODS,
    AstGuardInfo,
    FileAstInfo,
    _CallSite,
    _classify_subprocess_argv,
    _dedupe_guards,
    _FunctionInfo,
    _is_allowlist_name,
    _is_auth_symbol,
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


def _go_param_names(params_node: Any) -> list[str]:
    if params_node is None:
        return []
    names: list[str] = []
    for decl in params_node.named_children:
        if decl.type == "parameter_declaration":
            for child in decl.children_by_field_name("name"):
                names.append(_node_text(child))
    return names


def _extract_go_ast_info(rel_path: str, text: str) -> FileAstInfo:
    info = FileAstInfo(rel_path=rel_path, language="go")
    parser = _ac_attr("_get_ts_parser", _get_ts_parser)("go")
    if parser is None:
        return info
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node

    for node in _walk_ts(root):
        if node.type == "import_spec":
            path_node = node.child_by_field_name("path")
            if path_node is not None:
                info.imports.append(_node_text(path_node).strip('"'))
        elif node.type in {"function_declaration", "method_declaration"}:
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node is None or body is None:
                continue
            fn_name = _node_text(name_node)
            params = _go_param_names(node.child_by_field_name("parameters"))
            fn = _FunctionInfo(
                name=fn_name,
                file_path=rel_path,
                start_line=_node_line(node),
                end_line=_node_end_line(node),
                params=params,
            )
            const_vars: set[str] = set()
            const_str_map: dict[str, str] = {}
            dyn_sql_vars: set[str] = set()
            has_clean = False
            local_middleware: list[AstGuardInfo] = []

            for sub in _walk_ts(body):
                if sub.type in {"short_var_declaration", "assignment_statement"}:
                    left = sub.child_by_field_name("left")
                    right = sub.child_by_field_name("right")
                    op_node = sub.child_by_field_name("operator")
                    op = _node_text(op_node) if op_node is not None else ":="
                    if left is not None and right is not None:
                        lhs_nodes = list(left.named_children)
                        rhs_nodes = list(right.named_children)
                        if len(lhs_nodes) == len(rhs_nodes):
                            for lhs_n, rhs_n in zip(lhs_nodes, rhs_nodes, strict=False):
                                if lhs_n.type == "identifier":
                                    _ts_apply_assignment(
                                        _node_text(lhs_n),
                                        rhs_n,
                                        const_vars,
                                        const_str_map,
                                        dyn_sql_vars,
                                        op=op,
                                    )
                        else:
                            for lhs_n in lhs_nodes:
                                if lhs_n.type == "identifier":
                                    lhs = _node_text(lhs_n)
                                    const_vars.discard(lhs)
                                    const_str_map.pop(lhs, None)
                elif sub.type == "if_statement":
                    cond = sub.child_by_field_name("condition")
                    cond_text = _node_text(cond) if cond is not None else ""
                    low = cond_text.lower()
                    if "strings.hasprefix" in low and (has_clean or "filepath.clean" in low):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="path_containment",
                                symbol="filepath.Clean+HasPrefix",
                                file_path=rel_path,
                                line=_node_line(sub),
                                detail=f"if {cond_text[:100]}",
                            )
                        )
                    if _is_allowlist_name(cond_text):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="ssrf_allowlist",
                                symbol="host_allowlist",
                                file_path=rel_path,
                                line=_node_line(sub),
                                detail=f"if {cond_text[:100]}",
                            )
                        )
                elif sub.type == "call_expression":
                    dotted, tail = _ts_call_callee(sub)
                    args = _ts_args(sub)
                    line = _node_line(sub)
                    if dotted == "filepath.Clean":
                        has_clean = True
                    if tail == "Use" and args:
                        for arg in args:
                            sym = _tail_ident(_node_text(arg).split("(", 1)[0])
                            if _is_auth_symbol(sym):
                                g = AstGuardInfo(
                                    kind="upstream_auth_guard",
                                    symbol=sym,
                                    file_path=rel_path,
                                    line=_node_line(arg),
                                    detail=_node_text(sub)[:100],
                                )
                                local_middleware.append(g)
                                info.middleware.append(g)
                                fn.guards.append(g)
                    if tail in _GO_ROUTE_METHODS and args:
                        is_http = dotted in {"http.HandleFunc", "http.Handle"}
                        if is_http or "." in dotted:
                            route_label = _node_text(args[0]).strip('"')
                            ep = AstGuardInfo(
                                kind="entrypoint",
                                symbol=f"{dotted}({route_label})",
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:110],
                            )
                            info.entrypoints.append(ep)
                            # Register callback target(s) in route args as reachable from this route + middleware.
                            for arg in args[1:]:
                                if arg.type == "func_literal":
                                    inline_calls: list[_CallSite] = []
                                    for inner in _walk_ts(arg):
                                        if inner.type == "call_expression":
                                            _, inner_tail = _ts_call_callee(inner)
                                            if inner_tail:
                                                cs = _CallSite(
                                                    name=inner_tail, line=_node_line(inner)
                                                )
                                                fn.calls.append(cs)
                                                inline_calls.append(cs)
                                    info.functions.append(
                                        _FunctionInfo(
                                            name=f"<route:{line}>",
                                            file_path=rel_path,
                                            start_line=line,
                                            end_line=_node_end_line(arg),
                                            is_entrypoint=True,
                                            entrypoints=[ep],
                                            guards=list(local_middleware),
                                            calls=inline_calls,
                                        )
                                    )
                                else:
                                    cb = _tail_ident(_node_text(arg).split("(", 1)[0])
                                    if cb and not _is_auth_symbol(cb):
                                        fn.calls.append(
                                            _CallSite(
                                                name=cb, line=_node_line(arg), is_callback_ref=True
                                            )
                                        )
                                        info.functions.append(
                                            _FunctionInfo(
                                                name=f"<route:{line}>",
                                                file_path=rel_path,
                                                start_line=line,
                                                end_line=_node_end_line(sub),
                                                is_entrypoint=True,
                                                entrypoints=[ep],
                                                guards=list(local_middleware),
                                                calls=[
                                                    _CallSite(
                                                        name=cb,
                                                        line=_node_line(arg),
                                                        is_callback_ref=True,
                                                    )
                                                ],
                                            )
                                        )
                    if tail in _GO_COERCION_FUNCS and args:
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="typed_coercion",
                                symbol=dotted or tail,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:100],
                            )
                        )
                    if tail in _GO_SQL_METHODS and args:
                        sql_idx = 1 if tail.endswith("Context") and len(args) >= 2 else 0
                        sql_arg = args[sql_idx]
                        has_params = len(args) > sql_idx + 1
                        is_dyn = _ts_is_dynamic_sql(sql_arg, const_vars) or (
                            sql_arg.type == "identifier" and _node_text(sql_arg) in dyn_sql_vars
                        )
                        is_const = _ts_is_const_string(sql_arg, const_vars)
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
                        elif is_const and has_params:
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
                    if dotted in {"exec.Command", "exec.CommandContext"} and args:
                        cmd_idx = 1 if dotted.endswith("Context") and len(args) >= 2 else 0
                        cmd_val = _ts_const_string_value(args[cmd_idx], const_str_map)
                        arg_vals = [
                            _ts_const_string_value(a, const_str_map) for a in args[cmd_idx + 1 :]
                        ]
                        verdict = _classify_subprocess_argv(cmd_val, arg_vals)
                        if verdict == "unsafe_subprocess":
                            fn.unsafe_sinks.append(
                                AstGuardInfo(
                                    kind="unsafe_subprocess",
                                    symbol=dotted,
                                    file_path=rel_path,
                                    line=line,
                                    detail=_node_text(sub)[:120],
                                )
                            )
                        elif verdict == "safe_subprocess_list":
                            fn.sink_defenses.append(
                                AstGuardInfo(
                                    kind="safe_subprocess_list",
                                    symbol=dotted,
                                    file_path=rel_path,
                                    line=line,
                                    detail=_node_text(sub)[:120],
                                )
                            )
                    if tail and tail not in _GO_COERCION_FUNCS:
                        const_indices = tuple(
                            idx
                            for idx, arg in enumerate(args)
                            if _ts_is_const_string(arg, const_vars)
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
            info.functions.append(fn)
            info.guards.extend(fn.guards)

    info.entrypoints = _dedupe_guards(info.entrypoints)
    info.guards = _dedupe_guards(info.guards)
    info.middleware = _dedupe_guards(info.middleware)
    return info
