"""JavaScript / TypeScript tree-sitter performance bottleneck analyzer."""

from __future__ import annotations

import re
from typing import Any

from app.services.audit_engine.ast_context import (
    _get_ts_parser,
    _node_end_line,
    _node_line,
    _node_text,
    _ts_args,
    _ts_call_callee,
)

from .constants import (
    _EVICTION_RE,
    _FAST_NAME_RE,
    _HANDLER_NAME_RE,
    _JS_CLEANUP_RE_FMT,
    _JS_DB_METHODS,
    _JS_DB_RECEIVER_RE,
    _JS_ITER_METHODS,
    _JS_LOOP_FS_FUNCS,
    _JS_MUTATION_METHODS,
    _JS_PROC_FUNCS,
    _JS_ROUTE_METHODS,
    _JS_SYNC_CRYPTO_FUNCS,
    _JS_SYNC_FS_FUNCS,
    _JS_SYNC_PROC_FUNCS,
    _PY_SQL_KEYWORDS_RE,
    _STRING_NAME_RE,
)
from .findings import (
    _blocking_async_finding,
    _io_in_loop_finding,
    _listener_leak_finding,
    _loop_string_concat_finding,
    _n_plus_one_finding,
    _quadratic_lookup_finding,
    _redos_finding,
    _regex_in_loop_finding,
    _unbounded_cache_finding,
    _unbounded_query_finding,
)
from .patterns_and_files import (
    _has_redos_pattern,
    _is_unbounded_sql_literal,
    _last_ident,
    _receiver_of,
    _strip_quotes,
)


def _ts_is_async_fn(node: Any) -> bool:
    return any(c.type == "async" for c in node.children)


def _ts_fn_name(node: Any) -> str | None:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return _node_text(name_node).strip()
    parent = node.parent
    if parent is not None and parent.type == "variable_declarator":
        pname = parent.child_by_field_name("name")
        if pname is not None:
            return _node_text(pname).strip()
    return None


def _ts_is_req_res_handler(node: Any) -> bool:
    params = node.child_by_field_name("parameters")
    if params is None:
        return False
    ptxt = _node_text(params).lower()
    return ("req" in ptxt and "res" in ptxt) or "nextrequest" in ptxt


def _ts_is_route_callback(node: Any) -> bool:
    parent = node.parent
    if parent is None or parent.type != "arguments":
        return False
    call = parent.parent
    if call is None or call.type != "call_expression":
        return False
    _, method = _ts_call_callee(call)
    return method in _JS_ROUTE_METHODS


def _ts_has_chain_method(call_node: Any, names: frozenset[str]) -> bool:
    cur = call_node.parent
    while cur is not None:
        if cur.type == "member_expression":
            prop = cur.child_by_field_name("property")
            if prop is not None and _node_text(prop) in names:
                return True
            cur = cur.parent
        elif cur.type == "call_expression":
            cur = cur.parent
        elif cur.type == "await_expression":
            cur = cur.parent
        else:
            break
    return False


def _ts_is_db_call(dotted: str, method: str, args: list[Any]) -> bool:
    recv = _receiver_of(dotted)
    if method in {"bulkWrite", "createMany", "insertMany", "updateMany", "deleteMany"}:
        return False
    if method in _JS_DB_METHODS and (
        recv == "" or _JS_DB_RECEIVER_RE.search(recv) or "." in recv
    ):
        # Avoid matching Array.prototype.find / custom non-DB calls with callbacks.
        if method == "findAll" or method.startswith("find"):
            if args and args[0].type in {"arrow_function", "function_expression"}:
                return False
            return True
    if method in {"query", "execute"}:
        if _JS_DB_RECEIVER_RE.search(recv):
            return True
        if args and args[0].type in {"string", "template_string"}:
            if _PY_SQL_KEYWORDS_RE.search(_node_text(args[0])):
                return True
    return False


def _analyze_js_ts(rel_path: str, source: str, language: str) -> list[dict[str, Any]]:
    parser = _get_ts_parser(language)
    if parser is None:
        return []
    tree = parser.parse(source.encode("utf-8"))
    root = tree.root_node
    findings: list[dict[str, Any]] = []

    # Collect module-level mutable collections for unbounded_cache rule.
    module_collections: dict[str, int] = {}
    for stmt in root.named_children:
        if stmt.type == "export_statement":
            stmt = stmt.child_by_field_name("declaration") or stmt
        if stmt.type in {"lexical_declaration", "variable_declaration"}:
            for decl in stmt.named_children:
                if decl.type != "variable_declarator":
                    continue
                name_n = decl.child_by_field_name("name")
                val_n = decl.child_by_field_name("value")
                if name_n is None or val_n is None:
                    continue
                name = _node_text(name_n).strip()
                if val_n.type in {"object", "array"}:
                    module_collections[name] = _node_line(decl)
                elif val_n.type == "new_expression":
                    ctor = val_n.child_by_field_name("constructor")
                    if ctor is not None and _node_text(ctor).strip() in {"Map", "Set"}:
                        module_collections[name] = _node_line(decl)

    has_eviction_by_var = {
        var: bool(re.search(_JS_CLEANUP_RE_FMT.format(n=re.escape(var)), source))
        or bool(_EVICTION_RE.search(source))
        for var in module_collections
    }
    reported_cache_vars: set[str] = set()

    # Listener / timer leak tracking per file.
    add_listeners: list[int] = []
    has_remove_listener = False
    set_intervals: list[int] = []
    has_clear_interval = False

    def _walk(
        node: Any,
        *,
        fn_name: str | None,
        is_async: bool,
        is_handler: bool,
        loop_depth: int,
        str_vars: set[str],
        fast_vars: set[str],
    ) -> None:
        nonlocal has_remove_listener, has_clear_interval

        ntype = node.type

        if ntype in {"function_declaration", "method_definition", "arrow_function", "function_expression"}:
            local_name = _ts_fn_name(node) or fn_name
            fn_async = _ts_is_async_fn(node)
            fn_handler = (
                _ts_is_route_callback(node)
                or _ts_is_req_res_handler(node)
                or bool(local_name and _HANDLER_NAME_RE.search(local_name))
            )
            local_str: set[str] = set()
            local_fast: set[str] = set()
            # Check TS parameter type annotations for string/Set/Map.
            params = node.child_by_field_name("parameters")
            if params is not None:
                for p in params.named_children:
                    pname = p.child_by_field_name("pattern") or p.child_by_field_name("name")
                    ptype = p.child_by_field_name("type")
                    if pname is not None and ptype is not None:
                        pt = _node_text(ptype).lstrip(":").strip()
                        if pt == "string":
                            local_str.add(_node_text(pname).strip())
                        elif re.match(r"^(?:Set|Map)\b", pt):
                            local_fast.add(_node_text(pname).strip())
            body = node.child_by_field_name("body")
            if body is not None:
                _walk(
                    body,
                    fn_name=local_name,
                    is_async=fn_async,
                    is_handler=fn_handler,
                    loop_depth=loop_depth if _is_iter_callback(node) else 0,
                    str_vars=local_str,
                    fast_vars=local_fast,
                )
            return

        if ntype == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n is not None and val_n is not None:
                vname = _node_text(name_n).strip()
                if val_n.type in {"string", "template_string"}:
                    str_vars.add(vname)
                elif val_n.type == "new_expression":
                    ctor = val_n.child_by_field_name("constructor")
                    if ctor is not None and _node_text(ctor).strip() in {"Set", "Map"}:
                        fast_vars.add(vname)
                elif val_n.type == "object":
                    fast_vars.add(vname)

        elif ntype == "regex":
            pat_node = node.child_by_field_name("pattern")
            if pat_node is not None and _has_redos_pattern(_node_text(pat_node)):
                findings.append(
                    _redos_finding(rel_path, _node_line(node), _node_end_line(node), fn_name, "regex literal")
                )

        elif ntype == "new_expression":
            ctor = node.child_by_field_name("constructor")
            if ctor is not None and _node_text(ctor).strip() == "RegExp":
                if loop_depth >= 1:
                    findings.append(
                        _regex_in_loop_finding(
                            rel_path, _node_line(node), _node_end_line(node), fn_name, "new RegExp"
                        )
                    )
                args_n = node.child_by_field_name("arguments")
                if args_n is not None and args_n.named_children:
                    first = args_n.named_children[0]
                    if first.type == "string":
                        if _has_redos_pattern(_strip_quotes(_node_text(first))):
                            findings.append(
                                _redos_finding(
                                    rel_path, _node_line(node), _node_end_line(node), fn_name, "new RegExp"
                                )
                            )

        elif ntype == "augmented_assignment_expression" and loop_depth >= 1:
            op = node.child_by_field_name("operator")
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if op is not None and _node_text(op) == "+=" and left is not None and right is not None:
                lname = _node_text(left).strip()
                if lname in str_vars or right.type in {"string", "template_string"}:
                    if right.type != "number":
                        findings.append(
                            _loop_string_concat_finding(
                                rel_path, _node_line(node), _node_end_line(node), fn_name, lname
                            )
                        )

        elif ntype == "assignment_expression" and is_handler:
            left = node.child_by_field_name("left")
            if left is not None and left.type == "subscript_expression":
                obj = left.child_by_field_name("object")
                if obj is not None:
                    cname = _node_text(obj).strip()
                    if (
                        cname in module_collections
                        and cname not in reported_cache_vars
                        and not has_eviction_by_var.get(cname)
                    ):
                        reported_cache_vars.add(cname)
                        findings.append(
                            _unbounded_cache_finding(
                                rel_path, _node_line(node), _node_end_line(node), fn_name, cname
                            )
                        )

        elif ntype in {"for_statement", "for_in_statement", "while_statement", "do_statement"}:
            body = node.child_by_field_name("body")
            for child in node.named_children:
                _walk(
                    child,
                    fn_name=fn_name,
                    is_async=is_async,
                    is_handler=is_handler,
                    loop_depth=loop_depth + 1 if child == body else loop_depth,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                )
            return

        elif ntype == "call_expression":
            dotted, method = _ts_call_callee(node)
            args = _ts_args(node)
            line = _node_line(node)
            end_line = _node_end_line(node)
            recv = _receiver_of(dotted)

            # Listener/timer tracking.
            if method == "addEventListener":
                has_once_or_signal = False
                if len(args) >= 3:
                    opt_txt = _node_text(args[2])
                    if re.search(r"\b(?:once\s*:\s*true|signal\b)", opt_txt):
                        has_once_or_signal = True
                if not has_once_or_signal:
                    add_listeners.append(line)
            elif method == "removeEventListener":
                has_remove_listener = True
            elif dotted in {"setInterval", "window.setInterval", "globalThis.setInterval"}:
                set_intervals.append(line)
            elif dotted in {"clearInterval", "window.clearInterval", "globalThis.clearInterval"}:
                has_clear_interval = True

            # Unbounded cache mutation.
            if (
                is_handler
                and recv in module_collections
                and method in _JS_MUTATION_METHODS
                and recv not in reported_cache_vars
                and not has_eviction_by_var.get(recv)
            ):
                reported_cache_vars.add(recv)
                findings.append(_unbounded_cache_finding(rel_path, line, end_line, fn_name, recv))

            # Array iteration methods (.forEach/.map/.filter/...) increment loop depth for callback body.
            if method in _JS_ITER_METHODS and args:
                for idx, arg in enumerate(args):
                    if idx == 0 and arg.type in {"arrow_function", "function_expression"}:
                        _walk(
                            arg,
                            fn_name=fn_name,
                            is_async=is_async,
                            is_handler=is_handler,
                            loop_depth=loop_depth + 1,
                            str_vars=str_vars,
                            fast_vars=fast_vars,
                        )
                    else:
                        _walk(
                            arg,
                            fn_name=fn_name,
                            is_async=is_async,
                            is_handler=is_handler,
                            loop_depth=loop_depth,
                            str_vars=str_vars,
                            fast_vars=fast_vars,
                        )
                return

            # N+1 DB queries inside loops.
            is_db = _ts_is_db_call(dotted, method, args)
            if loop_depth >= 1 and is_db:
                findings.append(_n_plus_one_finding(rel_path, line, end_line, fn_name, dotted or method, loop_depth))

            # IO inside loops.
            if loop_depth >= 1 and not is_db:
                io_kind: str | None = None
                if method == "fetch" and (recv == "" or recv in {"window", "globalThis"}):
                    io_kind = "network"
                elif recv == "axios" or dotted == "axios":
                    io_kind = "network"
                elif method in _JS_LOOP_FS_FUNCS and (recv in {"", "fs", "fsPromises", "fsp"} or recv.endswith(".promises")):
                    io_kind = "file"
                elif method in _JS_PROC_FUNCS and recv in {"", "child_process", "cp"}:
                    io_kind = "subprocess"
                if io_kind is not None:
                    findings.append(_io_in_loop_finding(rel_path, line, end_line, fn_name, dotted or method, io_kind))

            # Blocking sync calls inside async function.
            if is_async:
                is_blocking = (
                    (method in _JS_SYNC_FS_FUNCS and recv in {"", "fs"})
                    or (method in _JS_SYNC_PROC_FUNCS and recv in {"", "child_process", "cp"})
                    or (method in _JS_SYNC_CRYPTO_FUNCS and recv in {"", "crypto"})
                )
                if is_blocking:
                    findings.append(_blocking_async_finding(rel_path, line, end_line, fn_name, dotted or method))

            # Quadratic linear membership lookup inside nested loop.
            if loop_depth >= 2 and method in {"includes", "indexOf"} and recv:
                recv_tail = _last_ident(recv)
                if (
                    recv_tail not in fast_vars
                    and recv_tail not in str_vars
                    and not _FAST_NAME_RE.search(recv_tail)
                    and not _STRING_NAME_RE.search(recv_tail)
                ):
                    findings.append(
                        _quadratic_lookup_finding(rel_path, line, end_line, fn_name, f"{recv}.{method}()", loop_depth)
                    )

            # Unbounded raw SQL or ORM query.
            if method in {"query", "execute", "raw"} and args and args[0].type in {"string", "template_string"}:
                if _is_unbounded_sql_literal(_strip_quotes(_node_text(args[0]))):
                    findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or method))
            elif method == "findMany":
                has_take = bool(args and re.search(r"\btake\s*:", _node_text(args[0])))
                if not has_take and not _ts_has_chain_method(node, frozenset({"limit", "slice", "take"})):
                    findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or method))
            elif method == "find" and (
                len(args) == 0 or _node_text(args[0]).replace(" ", "").replace("\n", "") == "{}"
            ):
                if not _ts_has_chain_method(node, frozenset({"limit", "slice", "take"})):
                    findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or method))
            elif method == "findAll" and len(args) == 0:
                findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted or method))

        for child in node.named_children:
            _walk(
                child,
                fn_name=fn_name,
                is_async=is_async,
                is_handler=is_handler,
                loop_depth=loop_depth,
                str_vars=str_vars,
                fast_vars=fast_vars,
            )

    def _is_iter_callback(fn_node: Any) -> bool:
        parent = fn_node.parent
        if parent is None or parent.type != "arguments":
            return False
        call = parent.parent
        if call is None or call.type != "call_expression":
            return False
        _, method = _ts_call_callee(call)
        return method in _JS_ITER_METHODS

    _walk(
        root,
        fn_name=None,
        is_async=False,
        is_handler=False,
        loop_depth=0,
        str_vars=set(),
        fast_vars=set(),
    )

    if add_listeners and not has_remove_listener:
        findings.append(
            _listener_leak_finding(
                rel_path, add_listeners[0], add_listeners[0], "addEventListener", "removeEventListener", len(add_listeners)
            )
        )
    if set_intervals and not has_clear_interval:
        findings.append(
            _listener_leak_finding(
                rel_path, set_intervals[0], set_intervals[0], "setInterval", "clearInterval", len(set_intervals)
            )
        )
    return findings
