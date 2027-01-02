"""Tree-sitter AST extraction for Java."""

from __future__ import annotations

import re
from typing import Any

from . import _ac_attr
from .models import (
    _JAVA_AUTH_ANNOTATIONS,
    _JAVA_COERCION_FUNCS,
    _JAVA_ROUTE_ANNOTATIONS,
    _JAVA_SQL_METHODS,
    _JPA_NAMED_OR_POS_RE,
    AstGuardInfo,
    FileAstInfo,
    _CallSite,
    _classify_subprocess_argv,
    _dedupe_guards,
    _FunctionInfo,
    _is_allowlist_name,
    _tail_ident,
)
from .ts_helpers import (
    _get_ts_parser,
    _node_end_line,
    _node_line,
    _node_text,
    _ts_apply_assignment,
    _ts_args,
    _ts_const_string_value,
    _ts_is_const_string,
    _ts_is_dynamic_sql,
    _walk_ts,
)


def _java_annotations(modifiers_node: Any) -> list[tuple[str, str, int]]:
    if modifiers_node is None:
        return []
    out: list[tuple[str, str, int]] = []
    for child in modifiers_node.named_children:
        if child.type in {"annotation", "marker_annotation"}:
            name_node = child.child_by_field_name("name")
            if name_node is not None:
                out.append((_node_text(name_node), _node_text(child), _node_line(child)))
    return out


def _extract_java_ast_info(rel_path: str, text: str) -> FileAstInfo:
    info = FileAstInfo(rel_path=rel_path, language="java")
    parser = _ac_attr("_get_ts_parser", _get_ts_parser)("java")
    if parser is None:
        return info
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node

    class_guards: dict[int, list[AstGuardInfo]] = {}
    for node in _walk_ts(root):
        if node.type == "import_declaration":
            raw = (
                _node_text(node)
                .removeprefix("import")
                .strip()
                .rstrip(";")
                .removeprefix("static ")
                .strip()
            )
            if raw:
                info.imports.append(raw)
        elif node.type == "class_declaration":
            mods = next((c for c in node.children if c.type == "modifiers"), None)
            cg: list[AstGuardInfo] = []
            for ann_name, ann_text, ann_line in _java_annotations(mods):
                if ann_name in _JAVA_AUTH_ANNOTATIONS:
                    g = AstGuardInfo(
                        kind="upstream_auth_guard",
                        symbol=ann_name,
                        file_path=rel_path,
                        line=ann_line,
                        detail=ann_text[:110],
                    )
                    cg.append(g)
                    info.middleware.append(g)
            class_guards[node.id] = cg

    def _class_guards_for(method_node: Any) -> list[AstGuardInfo]:
        parent = method_node.parent
        while parent is not None:
            if parent.id in class_guards:
                return class_guards[parent.id]
            parent = parent.parent
        return []

    for node in _walk_ts(root):
        if node.type != "method_declaration":
            continue
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name_node is None or body is None:
            continue
        fn_name = _node_text(name_node)
        params_node = node.child_by_field_name("parameters")
        params = [
            _node_text(p.child_by_field_name("name"))
            for p in (params_node.named_children if params_node is not None else ())
            if p.child_by_field_name("name") is not None
        ]
        fn = _FunctionInfo(
            name=fn_name,
            file_path=rel_path,
            start_line=_node_line(node),
            end_line=_node_end_line(node),
            params=params,
            guards=list(_class_guards_for(node)),
        )
        mods = next((c for c in node.children if c.type == "modifiers"), None)
        for ann_name, ann_text, ann_line in _java_annotations(mods):
            if ann_name in _JAVA_ROUTE_ANNOTATIONS:
                ep = AstGuardInfo(
                    kind="entrypoint",
                    symbol=fn_name,
                    file_path=rel_path,
                    line=ann_line,
                    detail=ann_text[:110],
                )
                fn.is_entrypoint = True
                fn.entrypoints.append(ep)
            elif ann_name in _JAVA_AUTH_ANNOTATIONS:
                fn.guards.append(
                    AstGuardInfo(
                        kind="upstream_auth_guard",
                        symbol=ann_name,
                        file_path=rel_path,
                        line=ann_line,
                        detail=ann_text[:110],
                    )
                )
            elif ann_name == "Query" and _JPA_NAMED_OR_POS_RE.search(ann_text):
                fn.sink_defenses.append(
                    AstGuardInfo(
                        kind="parameterized_sql",
                        symbol="@Query",
                        file_path=rel_path,
                        line=ann_line,
                        detail=ann_text[:120],
                    )
                )

        const_vars: set[str] = set()
        const_str_map: dict[str, str] = {}
        dyn_sql_vars: set[str] = set()
        has_normalize = False

        for sub in _walk_ts(body):
            if sub.type == "variable_declarator":
                vn = sub.child_by_field_name("name")
                vv = sub.child_by_field_name("value")
                if vn is not None and vv is not None and vn.type == "identifier":
                    _ts_apply_assignment(
                        _node_text(vn),
                        vv,
                        const_vars,
                        const_str_map,
                        dyn_sql_vars,
                        op="=",
                    )
            elif sub.type == "assignment_expression":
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
                if "startswith(" in low and (has_normalize or "normalize()" in low):
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="path_containment",
                            symbol="normalize+startsWith",
                            file_path=rel_path,
                            line=_node_line(sub),
                            detail=f"if {cond_text[:100]}",
                        )
                    )
                if _is_allowlist_name(cond_text) and not re.search(
                    r"\bgethost\s*\(\s*\)\s*\.\s*(?:contains|indexOf|startsWith|endsWith)\s*\(",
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
            elif sub.type == "object_creation_expression":
                type_node = sub.child_by_field_name("type")
                tname = _node_text(type_node) if type_node is not None else ""
                if _tail_ident(tname) == "ProcessBuilder":
                    raw = _node_text(sub)
                    pb_args = _ts_args(sub)
                    argv_nodes = pb_args
                    if len(pb_args) == 1 and pb_args[0].type == "method_invocation":
                        mname_node = pb_args[0].child_by_field_name("name")
                        mtail = _node_text(mname_node) if mname_node is not None else ""
                        if mtail in {"asList", "of", "singletonList"}:
                            argv_nodes = _ts_args(pb_args[0])
                        else:
                            argv_nodes = []
                    cmd_val = (
                        _ts_const_string_value(argv_nodes[0], const_str_map)
                        if argv_nodes
                        else None
                    )
                    arg_vals = [_ts_const_string_value(a, const_str_map) for a in argv_nodes[1:]]
                    verdict = _classify_subprocess_argv(cmd_val, arg_vals)
                    if verdict == "unsafe_subprocess":
                        fn.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_subprocess",
                                symbol="ProcessBuilder",
                                file_path=rel_path,
                                line=_node_line(sub),
                                detail=raw[:120],
                            )
                        )
                    elif verdict == "safe_subprocess_list":
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="safe_subprocess_list",
                                symbol="ProcessBuilder",
                                file_path=rel_path,
                                line=_node_line(sub),
                                detail=raw[:120],
                            )
                        )
            elif sub.type == "method_invocation":
                name_n = sub.child_by_field_name("name")
                tail = _node_text(name_n) if name_n is not None else ""
                obj_n = sub.child_by_field_name("object")
                dotted = f"{_node_text(obj_n)}.{tail}" if obj_n is not None else tail
                args = _ts_args(sub)
                line = _node_line(sub)
                if tail == "normalize":
                    has_normalize = True
                if tail in _JAVA_COERCION_FUNCS and args:
                    fn.sink_defenses.append(
                        AstGuardInfo(
                            kind="typed_coercion",
                            symbol=dotted,
                            file_path=rel_path,
                            line=line,
                            detail=_node_text(sub)[:100],
                        )
                    )
                if tail in _JAVA_SQL_METHODS and args:
                    sql_arg = args[0]
                    is_dyn = _ts_is_dynamic_sql(sql_arg, const_vars) or (
                        sql_arg.type == "identifier" and _node_text(sql_arg) in dyn_sql_vars
                    )
                    is_const = _ts_is_const_string(sql_arg, const_vars)
                    if is_dyn:
                        fn.unsafe_sinks.append(
                            AstGuardInfo(
                                kind="unsafe_sql_sink",
                                symbol=dotted,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:120],
                            )
                        )
                    elif is_const and "?" in _node_text(sql_arg):
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted,
                                file_path=rel_path,
                                line=line,
                                detail=_node_text(sub)[:120],
                            )
                        )
                    elif is_const:
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="constant_only_input",
                                symbol=dotted,
                                file_path=rel_path,
                                line=line,
                                detail=f"constant SQL in {dotted}",
                            )
                        )
                        fn.sink_defenses.append(
                            AstGuardInfo(
                                kind="parameterized_sql",
                                symbol=dotted,
                                file_path=rel_path,
                                line=line,
                                detail=f"constant SQL in {dotted}",
                            )
                        )
                    elif sql_arg.type == "identifier" and _node_text(sql_arg) in params:
                        fn.sql_param_wrapper_lines[line] = (
                            dotted,
                            params.index(_node_text(sql_arg)),
                        )
                if tail and tail not in _JAVA_COERCION_FUNCS:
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
        info.functions.append(fn)
        info.entrypoints.extend(fn.entrypoints)
        info.guards.extend(fn.guards)

    info.entrypoints = _dedupe_guards(info.entrypoints)
    info.guards = _dedupe_guards(info.guards)
    info.middleware = _dedupe_guards(info.middleware)
    return info
