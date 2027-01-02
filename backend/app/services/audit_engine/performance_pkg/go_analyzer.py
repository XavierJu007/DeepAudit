"""Go tree-sitter performance bottleneck analyzer."""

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
    _GO_CLEANUP_RE_FMT,
    _GO_DB_RECEIVER_RE,
    _GO_GORM_METHODS,
    _GO_HTTP_FUNCS,
    _GO_OS_FILE_FUNCS,
    _GO_SQL_METHODS,
    _HANDLER_NAME_RE,
    _LOCK_NAME_RE,
)
from .findings import (
    _io_in_loop_finding,
    _io_under_lock_finding,
    _loop_string_concat_finding,
    _n_plus_one_finding,
    _redos_finding,
    _regex_in_loop_finding,
    _unbounded_cache_finding,
    _unbounded_query_finding,
)
from .patterns_and_files import (
    _has_redos_pattern,
    _is_unbounded_sql_literal,
    _receiver_of,
    _strip_quotes,
)


def _go_base_receiver(dotted: str) -> str:
    """Return the receiver before any chained method call (e.g. 's.db.Where(...).First' -> 's.db')."""
    head = dotted.split("(", 1)[0]
    return _receiver_of(head)


def _go_is_db_call(dotted: str, method: str) -> bool:
    recv = _go_base_receiver(dotted)
    if method in _GO_GORM_METHODS and (
        _GO_DB_RECEIVER_RE.search(recv) or _GO_DB_RECEIVER_RE.search(_receiver_of(recv))
    ):
        return True
    if method in _GO_SQL_METHODS and _GO_DB_RECEIVER_RE.search(recv):
        return True
    return False


def _go_classify_io_call(dotted: str, method: str) -> tuple[str | None, str]:
    recv = _receiver_of(dotted)
    if recv == "http" and method in _GO_HTTP_FUNCS:
        return "network", dotted
    if recv.endswith("client") and method in {"Do", "Get", "Post"}:
        return "network", dotted
    if recv in {"os", "ioutil"} and method in _GO_OS_FILE_FUNCS:
        return "file", dotted
    if recv == "exec" and method in {"Command", "CommandContext"}:
        return "subprocess", dotted
    return None, dotted


def _go_is_handler(fn_node: Any, fn_name: str | None) -> bool:
    params = fn_node.child_by_field_name("parameters")
    if params is not None:
        ptxt = _node_text(params)
        if "ResponseWriter" in ptxt or "gin.Context" in ptxt or "echo.Context" in ptxt:
            return True
    return bool(fn_name and _HANDLER_NAME_RE.search(fn_name))


def _analyze_go(rel_path: str, source: str) -> list[dict[str, Any]]:
    parser = _get_ts_parser("go")
    if parser is None:
        return []
    tree = parser.parse(source.encode("utf-8"))
    root = tree.root_node
    findings: list[dict[str, Any]] = []

    # Package-level mutable maps/slices.
    pkg_collections: dict[str, int] = {}
    for stmt in root.named_children:
        if stmt.type == "var_declaration":
            for spec in stmt.named_children:
                if spec.type != "var_spec":
                    continue
                name_n = spec.child_by_field_name("name")
                val_n = spec.child_by_field_name("value")
                if name_n is None or val_n is None:
                    continue
                vtxt = _node_text(val_n)
                if "map[" in vtxt or "[]" in vtxt:
                    pkg_collections[_node_text(name_n).strip()] = _node_line(spec)

    has_eviction_by_var = {
        var: bool(re.search(_GO_CLEANUP_RE_FMT.format(n=re.escape(var)), source))
        or bool(_EVICTION_RE.search(source))
        for var in pkg_collections
    }
    reported_cache_vars: set[str] = set()

    def _walk_stmt_list(
        stmt_list: Any,
        *,
        fn_name: str | None,
        is_handler: bool,
        loop_depth: int,
        initial_lock: str | None,
        str_vars: set[str],
    ) -> None:
        active_lock = initial_lock
        for stmt in stmt_list.named_children:
            if stmt.type == "expression_statement" and stmt.named_children:
                inner = stmt.named_children[0]
                if inner.type == "call_expression":
                    dotted, method = _ts_call_callee(inner)
                    recv = _receiver_of(dotted)
                    if method in {"Lock", "RLock"} and _LOCK_NAME_RE.search(recv):
                        active_lock = recv or "mu"
                        continue
                    if method in {"Unlock", "RUnlock"} and _LOCK_NAME_RE.search(recv):
                        active_lock = None
                        continue
            _walk(
                stmt,
                fn_name=fn_name,
                is_handler=is_handler,
                loop_depth=loop_depth,
                lock_name=active_lock,
                str_vars=str_vars,
            )

    def _walk(
        node: Any,
        *,
        fn_name: str | None,
        is_handler: bool,
        loop_depth: int,
        lock_name: str | None,
        str_vars: set[str],
    ) -> None:
        ntype = node.type

        if ntype in {"function_declaration", "method_declaration", "func_literal"}:
            name_n = node.child_by_field_name("name")
            local_name = _node_text(name_n).strip() if name_n is not None else fn_name
            local_str: set[str] = set()
            params = node.child_by_field_name("parameters")
            if params is not None:
                for p in params.named_children:
                    pt = p.child_by_field_name("type")
                    pn = p.child_by_field_name("name")
                    if pt is not None and _node_text(pt).strip() == "string" and pn is not None:
                        local_str.add(_node_text(pn).strip())
            body = node.child_by_field_name("body")
            if body is not None:
                _walk(
                    body,
                    fn_name=local_name,
                    is_handler=_go_is_handler(node, local_name),
                    loop_depth=0,
                    lock_name=None,
                    str_vars=local_str,
                )
            return

        if ntype == "statement_list":
            _walk_stmt_list(
                node,
                fn_name=fn_name,
                is_handler=is_handler,
                loop_depth=loop_depth,
                initial_lock=lock_name,
                str_vars=str_vars,
            )
            return

        if ntype == "short_var_declaration":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and right is not None and right.named_children:
                r0 = right.named_children[0]
                if r0.type in {"interpreted_string_literal", "raw_string_literal"} and left.named_children:
                    str_vars.add(_node_text(left.named_children[0]).strip())

        elif ntype == "assignment_statement":
            op = node.child_by_field_name("operator")
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if op is not None and left is not None and right is not None:
                op_txt = _node_text(op)
                if op_txt == "+=" and loop_depth >= 1 and left.named_children and right.named_children:
                    lname = _node_text(left.named_children[0]).strip()
                    r0 = right.named_children[0]
                    if lname in str_vars or r0.type in {"interpreted_string_literal", "raw_string_literal"}:
                        findings.append(
                            _loop_string_concat_finding(
                                rel_path, _node_line(node), _node_end_line(node), fn_name, lname
                            )
                        )
                elif op_txt == "=" and is_handler and left.named_children:
                    l0 = left.named_children[0]
                    if l0.type == "index_expression":
                        operand = l0.child_by_field_name("operand")
                        if operand is not None:
                            cname = _node_text(operand).strip()
                            if (
                                cname in pkg_collections
                                and cname not in reported_cache_vars
                                and not has_eviction_by_var.get(cname)
                            ):
                                reported_cache_vars.add(cname)
                                findings.append(
                                    _unbounded_cache_finding(
                                        rel_path, _node_line(node), _node_end_line(node), fn_name, cname
                                    )
                                )

        elif ntype == "for_statement":
            body = node.child_by_field_name("body")
            for child in node.named_children:
                _walk(
                    child,
                    fn_name=fn_name,
                    is_handler=is_handler,
                    loop_depth=loop_depth + 1 if child == body else loop_depth,
                    lock_name=lock_name,
                    str_vars=str_vars,
                )
            return

        elif ntype == "call_expression":
            dotted, method = _ts_call_callee(node)
            args = _ts_args(node)
            line = _node_line(node)
            end_line = _node_end_line(node)

            # Regex compilation in loop & ReDoS.
            if dotted in {"regexp.MustCompile", "regexp.Compile"}:
                if loop_depth >= 1:
                    findings.append(_regex_in_loop_finding(rel_path, line, end_line, fn_name, dotted))
            if dotted in {"regexp.MustCompile", "regexp.Compile", "regexp.MatchString", "regexp.Match"} and args:
                if args[0].type in {"interpreted_string_literal", "raw_string_literal"}:
                    if _has_redos_pattern(_strip_quotes(_node_text(args[0]))):
                        findings.append(_redos_finding(rel_path, line, end_line, fn_name, dotted))

            # Avoid duplicate reports for chained GORM calls like db.Where(...).First(...).
            parent = node.parent
            is_chained_recv = parent is not None and parent.type == "selector_expression" and (
                parent.parent is not None
                and parent.parent.type == "call_expression"
                and _go_is_db_call(*_ts_call_callee(parent.parent))
            )

            is_db = _go_is_db_call(dotted, method)
            if loop_depth >= 1 and is_db and not is_chained_recv:
                findings.append(_n_plus_one_finding(rel_path, line, end_line, fn_name, dotted, loop_depth))

            io_kind, io_label = _go_classify_io_call(dotted, method)
            if loop_depth >= 1 and not is_db and io_kind is not None:
                findings.append(_io_in_loop_finding(rel_path, line, end_line, fn_name, io_label, io_kind))

            if lock_name is not None:
                if dotted == "time.Sleep" or (is_db and not is_chained_recv) or io_kind is not None:
                    findings.append(_io_under_lock_finding(rel_path, line, end_line, fn_name, dotted, lock_name))

            # Unbounded raw SQL or GORM Find without Limit/First/Where(id=).
            if method in {"Query", "QueryContext", "Raw"}:
                sql_arg_idx = 1 if method == "QueryContext" and len(args) >= 2 else 0
                if sql_arg_idx < len(args) and args[sql_arg_idx].type in {
                    "interpreted_string_literal",
                    "raw_string_literal",
                }:
                    if _is_unbounded_sql_literal(_strip_quotes(_node_text(args[sql_arg_idx]))):
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted))
            elif method == "Find" and (
                _GO_DB_RECEIVER_RE.search(_go_base_receiver(dotted))
                or _GO_DB_RECEIVER_RE.search(_receiver_of(_go_base_receiver(dotted)))
            ):
                chain_text = _node_text(node)
                if not re.search(r"\.(?:Limit|First|Last|Take)\s*\(", chain_text):
                    if not re.search(r'(?i)Where\s*\(\s*["`][^"`]*\b(?:id|uuid|email|slug|key)\s*=', chain_text):
                        findings.append(_unbounded_query_finding(rel_path, line, end_line, fn_name, dotted))

        for child in node.named_children:
            _walk(
                child,
                fn_name=fn_name,
                is_handler=is_handler,
                loop_depth=loop_depth,
                lock_name=lock_name,
                str_vars=str_vars,
            )

    _walk(
        root,
        fn_name=None,
        is_handler=False,
        loop_depth=0,
        lock_name=None,
        str_vars=set(),
    )
    return findings
