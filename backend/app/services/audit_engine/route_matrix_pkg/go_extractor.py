"""Go tree-sitter route extractor (Gin, Echo, Chi, net/http)."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import PurePosixPath
from typing import Any

from app.services.audit_engine.ast_context import _get_ts_parser, _node_line, _node_text, _walk_ts

from .models_and_scoring import (
    _HTTP_METHODS,
    _classify_guard_symbol,
    _dedupe,
    _GoGroupInfo,
    _GoGroupMountEdge,
    _is_public_symbol,
    _join_paths,
    _RawRoute,
    _ts_collect_comments,
    _ts_has_public_comment,
)

_GO_ROUTE_METHODS = frozenset(
    {
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "HEAD",
        "OPTIONS",
        "Get",
        "Post",
        "Put",
        "Patch",
        "Delete",
        "Head",
        "Options",
        "Any",
    }
)
_GO_VALIDATION_RE = re.compile(
    r"\b(?:ShouldBind\w*|BindJSON|BindQuery|Bind|Validate\w*|validator|strconv\.Atoi|uuid\.Parse)\b"
)
_GO_SCOPE_NODE_TYPES = frozenset(
    {
        "block",
        "if_statement",
        "for_statement",
        "expression_switch_statement",
        "type_switch_statement",
        "expression_case",
        "type_case",
        "default_case",
        "select_statement",
        "communication_case",
        "func_literal",
    }
)
_GO_MAX_MOUNT_DEPTH = 3
_GO_MAX_MOUNT_VARIANTS = 8


def _go_unquote(node: Any) -> str | None:
    if node.type in {"interpreted_string_literal", "raw_string_literal"}:
        return _node_text(node).strip('"`')
    return None


def _go_extract_guards(node: Any) -> tuple[list[str], list[str]]:
    guards: list[str] = []
    pub: list[str] = []
    if node is None:
        return guards, pub
    if node.type == "func_literal":
        for sub in _walk_ts(node):
            if sub.type == "call_expression":
                fn = sub.child_by_field_name("function")
                ftxt = _node_text(fn).strip() if fn is not None else ""
                if ftxt and _classify_guard_symbol(ftxt):
                    guards.append(ftxt)
        return _dedupe(guards), pub
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        ftxt = _node_text(fn).strip() if fn is not None else ""
        if _is_public_symbol(ftxt):
            pub.append(ftxt)
        elif _classify_guard_symbol(ftxt):
            guards.append(ftxt)
        args_n = node.child_by_field_name("arguments")
        if args_n is not None:
            for a in args_n.named_children:
                ag, ap = _go_extract_guards(a)
                guards.extend(ag)
                pub.extend(ap)
        return _dedupe(guards), pub
    txt = _node_text(node).strip()
    if _is_public_symbol(txt):
        pub.append(txt)
    elif _classify_guard_symbol(txt):
        guards.append(txt)
    return _dedupe(guards), pub


def _go_fn_params(fn_node: Any) -> list[str]:
    params_n = fn_node.child_by_field_name("parameters")
    if params_n is None:
        return []
    names: list[str] = []
    for param in params_n.named_children:
        if param.type != "parameter_declaration":
            continue
        pnames = param.children_by_field_name("name")
        if pnames:
            for pn in pnames:
                names.append(_node_text(pn).strip())
        else:
            names.append("")
    return names


def _go_route_framework(sel: str, owner: str, *, is_echo_file: bool, is_gin_file: bool) -> str:
    if sel.isupper():
        if is_echo_file and not is_gin_file:
            return "echo"
        if is_gin_file:
            return "gin"
        if "echo" in owner.lower():
            return "echo"
        return "gin"
    return "echo" if is_echo_file or "echo" in owner.lower() else "chi"


def _go_visible_group_state(
    scope: dict[str, _GoGroupInfo], var_name: str, at_line: int
) -> tuple[str, list[str], int]:
    info = scope.get(var_name)
    if info is None:
        return "", [], -1
    hook_guards = [g for h_line, h_gs in info.use_hooks if h_line <= at_line for g in h_gs]
    return info.prefix, _dedupe(info.guards + hook_guards), info.origin_param_index


def _extract_go_routes(rel_path: str, text: str) -> tuple[list[_RawRoute], list[_GoGroupMountEdge]]:
    parser = _get_ts_parser("go")
    if parser is None:
        return [], []
    tree = parser.parse(text.encode("utf-8", errors="replace"))
    root = tree.root_node
    comments = _ts_collect_comments(root)
    pkg_dir = PurePosixPath(rel_path).parent.as_posix()
    routes: list[_RawRoute] = []
    mount_edges: list[_GoGroupMountEdge] = []
    non_mount_methods = _GO_ROUTE_METHODS | {"Group", "Use", "Handle", "HandleFunc", "With"}

    # Detect Echo vs Gin markers via AST (ignoring comments/string literals) and collect handler info.
    is_echo_file = False
    is_gin_file = False
    fn_info: dict[str, tuple[list[str], bool]] = {}
    for node in _walk_ts(root):
        if node.type == "import_spec":
            spec_txt = _node_text(node)
            if "labstack/echo" in spec_txt:
                is_echo_file = True
            elif "gin-gonic/gin" in spec_txt:
                is_gin_file = True
        elif node.type == "pointer_type":
            if re.fullmatch(r"\*\s*echo\.(?:Echo|Group)", _node_text(node).strip()):
                is_echo_file = True
        elif node.type in {"function_declaration", "method_declaration"}:
            name_n = node.child_by_field_name("name")
            body_n = node.child_by_field_name("body")
            if name_n is not None and body_n is not None:
                btxt = _node_text(body_n)
                val = bool(_GO_VALIDATION_RE.search(btxt))
                gs: list[str] = []
                for sub in _walk_ts(body_n):
                    if sub.type == "call_expression":
                        fn_txt = _node_text(sub.child_by_field_name("function")).strip()
                        if _classify_guard_symbol(fn_txt):
                            gs.append(fn_txt)
                fn_info[_node_text(name_n)] = (gs, val)

    for fn_node in root.named_children:
        if fn_node.type not in {"function_declaration", "method_declaration"}:
            continue
        name_n = fn_node.child_by_field_name("name")
        body_n = fn_node.child_by_field_name("body")
        if body_n is None:
            continue
        enclosing_kind = "method" if fn_node.type == "method_declaration" else "func"
        enclosing_fn = _node_text(name_n).strip() if name_n is not None else ""
        params = _go_fn_params(fn_node)
        init_scope: dict[str, _GoGroupInfo] = {
            p: _GoGroupInfo(prefix="", origin_param_index=idx) for idx, p in enumerate(params) if p
        }

        def _visit(
            node: Any,
            scope: dict[str, _GoGroupInfo],
            *,
            _enclosing_kind: str = enclosing_kind,
            _enclosing_fn: str = enclosing_fn,
            _pkg_dir: str = pkg_dir,
            _is_echo_file: bool = is_echo_file,
            _is_gin_file: bool = is_gin_file,
        ) -> None:
            if node.type in _GO_SCOPE_NODE_TYPES:
                inner_scope = dict(scope)
                if node.type == "func_literal":
                    for pname in _go_fn_params(node):
                        if pname:
                            inner_scope.pop(pname, None)
                for child in node.named_children:
                    _visit(child, inner_scope)
                return

            if node.type == "var_spec":
                for name_node in node.children_by_field_name("name"):
                    scope.pop(_node_text(name_node).strip(), None)
                for child in node.named_children:
                    _visit(child, scope)
                return

            if node.type == "range_clause":
                left = node.child_by_field_name("left")
                if left is not None:
                    for lhs_node in left.named_children:
                        scope.pop(_node_text(lhs_node).strip(), None)
                right = node.child_by_field_name("right")
                if right is not None:
                    _visit(right, scope)
                return

            line = _node_line(node)
            if node.type == "short_var_declaration":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    return
                call = next((c for c in right.named_children if c.type == "call_expression"), None)
                fn = call.child_by_field_name("function") if call is not None else None
                if (
                    call is not None
                    and fn is not None
                    and fn.type == "selector_expression"
                    and _node_text(fn.child_by_field_name("field")) == "Group"
                ):
                    parent_var = _node_text(fn.child_by_field_name("operand")).strip()
                    args_n = call.child_by_field_name("arguments")
                    args = list(args_n.named_children) if args_n is not None else []
                    sub_prefix = _go_unquote(args[0]) or "" if args else ""
                    parent_prefix, parent_guards, parent_param_idx = _go_visible_group_state(
                        scope, parent_var, line
                    )
                    g_guards = list(parent_guards)
                    for a in args[1:]:
                        ag, _ = _go_extract_guards(a)
                        g_guards.extend(ag)
                    joined = _join_paths(parent_prefix, sub_prefix)
                    lhs_nodes = list(left.named_children)
                    if lhs_nodes:
                        lhs_var = _node_text(lhs_nodes[0]).strip()
                        if lhs_var:
                            scope[lhs_var] = _GoGroupInfo(
                                prefix="" if joined == "/" else joined,
                                guards=_dedupe(g_guards),
                                origin_param_index=parent_param_idx,
                            )
                        for extra in lhs_nodes[1:]:
                            scope.pop(_node_text(extra).strip(), None)
                    return

                _visit(right, scope)
                for lhs_node in left.named_children:
                    scope.pop(_node_text(lhs_node).strip(), None)
                return

            if node.type != "call_expression":
                for child in node.named_children:
                    _visit(child, scope)
                return

            fn = node.child_by_field_name("function")
            if fn is None:
                return
            args_n = node.child_by_field_name("arguments")
            args = list(args_n.named_children) if args_n is not None else []
            if not args:
                for child in node.named_children:
                    _visit(child, scope)
                return

            if fn.type == "identifier":
                callee_name = _node_text(fn).strip()
                for idx, arg in enumerate(args):
                    if arg.type != "identifier":
                        continue
                    arg_name = _node_text(arg).strip()
                    if arg_name not in scope:
                        continue
                    g_prefix, g_guards, origin_idx = _go_visible_group_state(scope, arg_name, line)
                    mount_edges.append(
                        _GoGroupMountEdge(
                            pkg_dir=_pkg_dir,
                            callee_kind="func",
                            callee_name=callee_name,
                            arg_index=idx,
                            prefix=g_prefix,
                            guards=g_guards,
                            source_fn_kind=_enclosing_kind if origin_idx >= 0 else "",
                            source_fn_name=_enclosing_fn if origin_idx >= 0 else "",
                            source_param_index=origin_idx,
                        )
                    )
                for a in args:
                    _visit(a, scope)
                return

            if fn.type != "selector_expression":
                for child in node.named_children:
                    _visit(child, scope)
                return
            owner_n = fn.child_by_field_name("operand")
            sel_n = fn.child_by_field_name("field")
            if owner_n is None or sel_n is None:
                return
            owner = _node_text(owner_n).strip()
            sel = _node_text(sel_n).strip()

            if sel == "Use":
                gs: list[str] = []
                for a in args:
                    ag, _ = _go_extract_guards(a)
                    gs.extend(ag)
                if gs:
                    info = scope.get(owner)
                    if info is None:
                        info = _GoGroupInfo(prefix="", origin_param_index=-1)
                        scope[owner] = info
                    info.use_hooks.append((line, _dedupe(gs)))
                return

            inline_guards: list[str] = []
            # Chi r.With(authMw).Get("/x", handler)
            if owner_n.type == "call_expression":
                inner_fn = owner_n.child_by_field_name("function")
                if inner_fn is not None and inner_fn.type == "selector_expression":
                    if _node_text(inner_fn.child_by_field_name("field")) == "With":
                        w_args_n = owner_n.child_by_field_name("arguments")
                        if w_args_n is not None:
                            for wa in w_args_n.named_children:
                                wg, _ = _go_extract_guards(wa)
                                inline_guards.extend(wg)
                        owner = _node_text(inner_fn.child_by_field_name("operand")).strip()

            if sel in _GO_ROUTE_METHODS:
                raw_p = _go_unquote(args[0])
                is_dyn = raw_p is None
                prefix, inherited, origin_idx = _go_visible_group_state(scope, owner, line)
                full_p = "<dynamic>" if is_dyn else _join_paths(prefix, raw_p or "/")
                method = "ANY" if sel == "Any" else sel.upper()
                fw = _go_route_framework(
                    sel, owner, is_echo_file=_is_echo_file, is_gin_file=_is_gin_file
                )
                guards = list(inline_guards)
                pub: list[str] = []
                has_val = False
                handler_name = "<handler>"
                for a in args[1:]:
                    if a.type == "func_literal":
                        btxt = _node_text(a)
                        has_val = has_val or bool(_GO_VALIDATION_RE.search(btxt))
                        for sub in _walk_ts(a):
                            if sub.type == "call_expression":
                                cf = _node_text(sub.child_by_field_name("function")).strip()
                                if _classify_guard_symbol(cf):
                                    guards.append(cf)
                    else:
                        ag, ap = _go_extract_guards(a)
                        guards.extend(ag)
                        pub.extend(ap)
                        h_key = _node_text(a).strip().split(".")[-1]
                        if h_key in fn_info:
                            fg, fval = fn_info[h_key]
                            guards.extend(fg)
                            has_val = has_val or fval
                            handler_name = _node_text(a).strip()
                        elif handler_name == "<handler>":
                            handler_name = _node_text(a).strip()
                if _ts_has_public_comment(comments, line, line):
                    pub.append("comment:public")
                routes.append(
                    _RawRoute(
                        method=method,
                        path=full_p,
                        file_path=rel_path,
                        line=line,
                        handler=handler_name,
                        framework=fw,
                        direct_guards=guards,
                        inherited_guards=inherited,
                        public_markers=pub,
                        has_input_validation=has_val,
                        is_dynamic=is_dyn,
                        go_pkg_dir=_pkg_dir if origin_idx >= 0 else "",
                        go_fn_kind=_enclosing_kind if origin_idx >= 0 else "",
                        go_enclosing_fn=_enclosing_fn if origin_idx >= 0 else "",
                        go_param_index=origin_idx,
                    )
                )
            elif sel in {"Handle", "HandleFunc"} and len(args) >= 2:
                raw_p = _go_unquote(args[0])
                is_dyn = raw_p is None
                method = "ANY"
                if raw_p is None:
                    path_part = "<dynamic>"
                else:
                    path_part = raw_p
                    if " " in raw_p:
                        first, rest = raw_p.split(" ", 1)
                        if first.upper() in _HTTP_METHODS:
                            method = first.upper()
                            path_part = rest.strip()
                    path_part = _join_paths("", path_part)
                guards = list(inline_guards)
                pub = []
                has_val = False
                h_node = args[1]
                handler_name = _node_text(h_node).strip()
                if h_node.type == "func_literal":
                    btxt = _node_text(h_node)
                    has_val = bool(_GO_VALIDATION_RE.search(btxt))
                    handler_name = "<handler>"
                else:
                    ag, ap = _go_extract_guards(h_node)
                    guards.extend(ag)
                    pub.extend(ap)
                    h_key = handler_name.split(".")[-1]
                    if h_key in fn_info:
                        fg, fval = fn_info[h_key]
                        guards.extend(fg)
                        has_val = fval
                if _ts_has_public_comment(comments, line, line):
                    pub.append("comment:public")
                routes.append(
                    _RawRoute(
                        method=method,
                        path=path_part,
                        file_path=rel_path,
                        line=line,
                        handler=handler_name[:80],
                        framework="net/http",
                        direct_guards=guards,
                        public_markers=pub,
                        has_input_validation=has_val,
                        is_dynamic=is_dyn,
                    )
                )
            elif sel not in non_mount_methods:
                for idx, arg in enumerate(args):
                    if arg.type != "identifier":
                        continue
                    arg_name = _node_text(arg).strip()
                    if arg_name not in scope:
                        continue
                    g_prefix, g_guards, origin_idx = _go_visible_group_state(scope, arg_name, line)
                    mount_edges.append(
                        _GoGroupMountEdge(
                            pkg_dir=_pkg_dir,
                            callee_kind="method",
                            callee_name=sel,
                            arg_index=idx,
                            prefix=g_prefix,
                            guards=g_guards,
                            source_fn_kind=_enclosing_kind if origin_idx >= 0 else "",
                            source_fn_name=_enclosing_fn if origin_idx >= 0 else "",
                            source_param_index=origin_idx,
                        )
                    )
                for a in args:
                    _visit(a, scope)

        _visit(body_n, init_scope)

    return routes, mount_edges


def _apply_go_group_mounts(
    routes: list[_RawRoute],
    edges: list[_GoGroupMountEdge],
) -> None:
    if not edges:
        return
    edges_by_target: dict[tuple[str, str, str, int], list[_GoGroupMountEdge]] = {}
    seen_edges: dict[tuple[str, str, str, int], set[tuple[Any, ...]]] = {}
    for edge in edges:
        key = (edge.pkg_dir, edge.callee_kind, edge.callee_name, edge.arg_index)
        sig = (
            edge.prefix,
            tuple(sorted(_dedupe(edge.guards))),
            edge.source_fn_kind,
            edge.source_fn_name,
            edge.source_param_index,
        )
        bucket = seen_edges.setdefault(key, set())
        if sig not in bucket:
            bucket.add(sig)
            edges_by_target.setdefault(key, []).append(edge)

    def _resolve_chains(
        pkg_dir: str, fn_kind: str, fn_name: str, param_index: int
    ) -> list[tuple[str, list[str]]]:
        results: list[tuple[str, list[str]]] = []
        seen_results: set[tuple[str, tuple[str, ...]]] = set()

        def _record(prefix: str, guards: list[str]) -> None:
            norm_prefix = "" if prefix == "/" else prefix
            deduped_guards = _dedupe(guards)
            sig = (norm_prefix, tuple(sorted(deduped_guards)))
            if sig not in seen_results and len(results) < _GO_MAX_MOUNT_VARIANTS:
                seen_results.add(sig)
                results.append((norm_prefix, deduped_guards))

        def _dfs(
            cur: tuple[str, str, str, int],
            acc_prefix: str,
            acc_guards: list[str],
            depth: int,
            path_seen: frozenset[tuple[str, str, str, int]],
        ) -> None:
            if len(results) >= _GO_MAX_MOUNT_VARIANTS:
                return
            incoming = edges_by_target.get(cur)
            if not incoming or depth >= _GO_MAX_MOUNT_DEPTH:
                if depth > 0:
                    _record(acc_prefix, acc_guards)
                return
            for edge in incoming:
                if len(results) >= _GO_MAX_MOUNT_VARIANTS:
                    return
                next_prefix = _join_paths(edge.prefix, acc_prefix) if edge.prefix else acc_prefix
                next_guards = _dedupe(edge.guards + acc_guards) if edge.guards else acc_guards
                if not edge.source_fn_name or edge.source_param_index < 0:
                    _record(next_prefix, next_guards)
                    continue
                next_cur = (
                    edge.pkg_dir,
                    edge.source_fn_kind,
                    edge.source_fn_name,
                    edge.source_param_index,
                )
                if next_cur in path_seen:
                    _record(next_prefix, next_guards)
                    continue
                _dfs(
                    next_cur,
                    next_prefix,
                    next_guards,
                    depth + 1,
                    path_seen | {next_cur},
                )

        start = (pkg_dir, fn_kind, fn_name, param_index)
        _dfs(start, "", [], 0, frozenset({start}))
        return results

    expanded: list[_RawRoute] = []
    seen_route_keys: set[tuple[str, str, str, int, tuple[str, ...]]] = set()
    for r in routes:
        if not r.go_enclosing_fn or r.go_param_index < 0:
            expanded.append(r)
            continue
        variants = _resolve_chains(r.go_pkg_dir, r.go_fn_kind, r.go_enclosing_fn, r.go_param_index)
        if not variants:
            expanded.append(r)
            continue
        for inc_prefix, inc_guards in variants:
            full_path = _join_paths(inc_prefix, r.path) if (inc_prefix and not r.is_dynamic) else r.path
            merged_guards = _dedupe(inc_guards + r.inherited_guards)
            rkey = (full_path, r.method, r.file_path, r.line, tuple(sorted(merged_guards)))
            if rkey in seen_route_keys:
                continue
            seen_route_keys.add(rkey)
            expanded.append(
                replace(
                    r,
                    path=full_path,
                    direct_guards=list(r.direct_guards),
                    inherited_guards=merged_guards,
                    public_markers=list(r.public_markers),
                )
            )
    routes[:] = expanded
