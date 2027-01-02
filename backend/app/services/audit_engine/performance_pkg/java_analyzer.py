"""Java tree-sitter performance bottleneck analyzer."""

from __future__ import annotations

import re
from typing import Any

from app.services.audit_engine.ast_context import (
    _get_ts_parser,
    _node_end_line,
    _node_line,
    _node_text,
    _walk_ts,
)

from .constants import (
    _EVICTION_RE,
    _FAST_NAME_RE,
    _HANDLER_NAME_RE,
    _JAVA_CLEANUP_RE_FMT,
    _JAVA_EM_RE,
    _JAVA_JDBC_RE,
    _JAVA_MAPPER_RE,
    _JAVA_MUTATION_METHODS,
    _JAVA_REPO_RE,
    _JAVA_ROUTE_ANNOTATIONS,
    _STRING_NAME_RE,
)
from .findings import (
    _io_in_loop_finding,
    _io_under_lock_finding,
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


def _java_call_info(node: Any) -> tuple[str, str, list[Any]]:
    name_n = node.child_by_field_name("name")
    obj_n = node.child_by_field_name("object")
    args_n = node.child_by_field_name("arguments")
    method = _node_text(name_n).strip() if name_n is not None else ""
    obj = _node_text(obj_n).strip() if obj_n is not None else ""
    dotted = f"{obj}.{method}" if obj else method
    args = list(args_n.named_children) if args_n is not None else []
    return dotted, method, args


def _java_is_db_call(dotted: str, method: str) -> bool:
    recv = _receiver_of(dotted)
    recv_tail = _last_ident(recv)
    if method in {"saveAll", "deleteAll", "saveAllAndFlush"}:
        return False
    if _JAVA_REPO_RE.search(recv_tail) and (
        method.startswith(("find", "get", "query", "select", "count", "exists"))
    ):
        return True
    if _JAVA_EM_RE.search(recv_tail) and method in {"find", "createQuery", "createNativeQuery", "persist", "merge"}:
        return True
    if _JAVA_MAPPER_RE.search(recv_tail) and (
        method.startswith(("select", "find", "get", "query", "insert", "update", "delete"))
    ):
        return True
    if _JAVA_JDBC_RE.search(recv_tail) and (
        method.startswith(("query", "execute")) or method in {"prepareStatement", "update"}
    ):
        return True
    return False


def _java_is_io_call(dotted: str, method: str) -> tuple[str | None, str]:
    recv = _receiver_of(dotted)
    if method in {"readAllBytes", "readAllLines", "readString", "write", "writeString", "lines"} and recv.endswith("Files"):
        return "file", dotted
    if method in {"send", "getForObject", "getForEntity", "postForObject", "postForEntity", "exchange", "openConnection", "openStream"}:
        return "network", dotted
    if method == "exec" and "getRuntime" in recv:
        return "subprocess", dotted
    return None, dotted


def _java_method_has_modifier(node: Any, mod: str) -> bool:
    for child in node.children:
        if child.type == "modifiers" and mod in _node_text(child).split():
            return True
    return False


def _java_method_is_handler(node: Any) -> bool:
    for child in node.children:
        if child.type == "modifiers":
            txt = _node_text(child)
            if any(f"@{ann}" in txt for ann in _JAVA_ROUTE_ANNOTATIONS):
                return True
    name_n = node.child_by_field_name("name")
    return bool(name_n is not None and _HANDLER_NAME_RE.search(_node_text(name_n)))


def _analyze_java(rel_path: str, source: str) -> list[dict[str, Any]]:
    parser = _get_ts_parser("java")
    if parser is None:
        return []
    tree = parser.parse(source.encode("utf-8"))
    root = tree.root_node
    findings: list[dict[str, Any]] = []

    static_collections: dict[str, int] = {}
    for node in _walk_ts(root):
        if node.type == "field_declaration" and _java_method_has_modifier(node, "static"):
            type_n = node.child_by_field_name("type")
            type_txt = _node_text(type_n) if type_n is not None else ""
            if re.search(r"\b(?:Map|HashMap|List|ArrayList|Set|HashSet|ConcurrentHashMap)\b", type_txt):
                for decl in node.named_children:
                    if decl.type == "variable_declarator":
                        n = decl.child_by_field_name("name")
                        if n is not None:
                            static_collections[_node_text(n).strip()] = _node_line(decl)

    has_eviction_by_var = {
        var: bool(re.search(_JAVA_CLEANUP_RE_FMT.format(n=re.escape(var)), source))
        or bool(_EVICTION_RE.search(source))
        for var in static_collections
    }
    reported_cache_vars: set[str] = set()

    def _walk(
        node: Any,
        *,
        fn_name: str | None,
        is_handler: bool,
        loop_depth: int,
        lock_name: str | None,
        str_vars: set[str],
        fast_vars: set[str],
    ) -> None:
        ntype = node.type

        if ntype == "method_declaration":
            name_n = node.child_by_field_name("name")
            mname = _node_text(name_n).strip() if name_n is not None else fn_name
            mlock = "synchronized method" if _java_method_has_modifier(node, "synchronized") else None
            local_str: set[str] = set()
            local_fast: set[str] = set()
            params = node.child_by_field_name("parameters")
            if params is not None:
                for p in params.named_children:
                    pt = _node_text(p.child_by_field_name("type")) if p.child_by_field_name("type") else ""
                    pn = _node_text(p.child_by_field_name("name")).strip() if p.child_by_field_name("name") else ""
                    if pt == "String" and pn:
                        local_str.add(pn)
                    elif re.search(r"\b(?:Set|HashSet|TreeSet|LinkedHashSet|Map|HashMap|ConcurrentHashMap)\b", pt) and pn:
                        local_fast.add(pn)
            body = node.child_by_field_name("body")
            if body is not None:
                _walk(
                    body,
                    fn_name=mname,
                    is_handler=_java_method_is_handler(node),
                    loop_depth=0,
                    lock_name=mlock,
                    str_vars=local_str,
                    fast_vars=local_fast,
                )
            return

        if ntype == "local_variable_declaration":
            type_n = node.child_by_field_name("type")
            ttext = _node_text(type_n) if type_n is not None else ""
            for decl in node.named_children:
                if decl.type == "variable_declarator":
                    dn = decl.child_by_field_name("name")
                    if dn is None:
                        continue
                    vname = _node_text(dn).strip()
                    if ttext == "String":
                        str_vars.add(vname)
                    elif re.search(r"\b(?:Set|HashSet|TreeSet|LinkedHashSet|Map|HashMap|ConcurrentHashMap)\b", ttext):
                        fast_vars.add(vname)

        elif ntype == "synchronized_statement":
            body = node.child_by_field_name("body")
            if body is not None:
                _walk(
                    body,
                    fn_name=fn_name,
                    is_handler=is_handler,
                    loop_depth=loop_depth,
                    lock_name="synchronized",
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                )
            return

        elif ntype in {"for_statement", "enhanced_for_statement", "while_statement", "do_statement"}:
            body = node.child_by_field_name("body")
            for child in node.named_children:
                _walk(
                    child,
                    fn_name=fn_name,
                    is_handler=is_handler,
                    loop_depth=loop_depth + 1 if child == body else loop_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                    fast_vars=fast_vars,
                )
            return

        elif ntype == "assignment_expression" and loop_depth >= 1:
            op = node.child_by_field_name("operator")
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if op is not None and _node_text(op) == "+=" and left is not None and right is not None:
                lname = _node_text(left).strip()
                if lname in str_vars or right.type == "string_literal":
                    findings.append(
                        _loop_string_concat_finding(
                            rel_path, _node_line(node), _node_end_line(node), fn_name, lname
                        )
                    )

        elif ntype == "object_creation_expression":
            type_n = node.child_by_field_name("type")
            tname = _node_text(type_n).strip() if type_n is not None else ""
            if loop_depth >= 1 and tname in {"FileInputStream", "FileOutputStream", "FileReader", "FileWriter"}:
                findings.append(
                    _io_in_loop_finding(rel_path, _node_line(node), _node_end_line(node), fn_name, tname, "file")
                )
            if lock_name is not None and tname in {"FileInputStream", "FileOutputStream", "FileReader", "FileWriter"}:
                findings.append(
                    _io_under_lock_finding(rel_path, _node_line(node), _node_end_line(node), fn_name, tname, lock_name)
                )

        elif ntype == "method_invocation":
            dotted, method, args = _java_call_info(node)
            recv = _receiver_of(dotted)
            line = _node_line(node)
            end_line = _node_end_line(node)

            # Unbounded static cache mutation.
            if (
                is_handler
                and recv in static_collections
                and method in _JAVA_MUTATION_METHODS
                and recv not in reported_cache_vars
                and not has_eviction_by_var.get(recv)
            ):
                reported_cache_vars.add(recv)
                findings.append(_unbounded_cache_finding(rel_path, line, end_line, fn_name, recv))

            # Regex compile in loop & ReDoS.
            if dotted == "Pattern.compile":
                if loop_depth >= 1:
                    findings.append(_regex_in_loop_finding(rel_path, line, end_line, fn_name, dotted))
                if args and args[0].type == "string_literal":
                    if _has_redos_pattern(_strip_quotes(_node_text(args[0]))):
                        findings.append(_redos_finding(rel_path, line, end_line, fn_name, dotted))

            # N+1 DB queries.
            is_db = _java_is_db_call(dotted, method)
            if loop_depth >= 1 and is_db:
                findings.append(_n_plus_one_finding(rel_path, line, end_line, fn_name, dotted, loop_depth))

            # IO in loop.
            io_kind, io_label = _java_is_io_call(dotted, method)
            if loop_depth >= 1 and not is_db and io_kind is not None:
                findings.append(_io_in_loop_finding(rel_path, line, end_line, fn_name, io_label, io_kind))

            # IO or sleep under lock (Object.wait releases lock, so exclude it).
            if lock_name is not None:
                if dotted == "Thread.sleep" or is_db or io_kind is not None:
                    findings.append(_io_under_lock_finding(rel_path, line, end_line, fn_name, dotted, lock_name))

            # Quadratic lookup inside nested loop.
            if loop_depth >= 2 and method in {"contains", "indexOf"} and recv:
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

            # Unbounded query: findAll() without Pageable or raw SELECT without LIMIT.
            if method == "findAll" and len(args) == 0 and _JAVA_REPO_RE.search(_last_ident(recv)):
                findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, f"{dotted}()"))
            elif method in {"createNativeQuery", "prepareStatement", "query"} and args and args[0].type == "string_literal":
                if _is_unbounded_sql_literal(_strip_quotes(_node_text(args[0]))):
                    findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted))

        for child in node.named_children:
            _walk(
                child,
                fn_name=fn_name,
                is_handler=is_handler,
                loop_depth=loop_depth,
                lock_name=lock_name,
                str_vars=str_vars,
                fast_vars=fast_vars,
            )

    _walk(
        root,
        fn_name=None,
        is_handler=False,
        loop_depth=0,
        lock_name=None,
        str_vars=set(),
        fast_vars=set(),
    )
    return findings
