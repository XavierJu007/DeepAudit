"""Tree-sitter multi-language (JS/TS, Java, Go) quality analyzer."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from app.services.audit_engine.ast_context import (
    _get_ts_parser,
    _node_end_line,
    _node_line,
    _node_text,
    _ts_args,
    _ts_call_callee,
    _walk_ts,
)

from .constants import (
    _GO_ERR_METHODS,
    _GO_ERR_PKGS,
    _GO_RESOURCE_CALLS,
    _GO_RESOURCE_METHODS,
    _JAVA_RESOURCE_FACTORY_METHODS,
    _JAVA_RESOURCE_TYPES,
    _TS_FUNC_TYPES,
)
from .files_and_metrics import (
    _count_code_lines,
    _emit_complexity_and_structure,
    _emit_god_class,
)
from .models import _AnalysisState, _make_finding, _qa_attr, _SourceFile
from .ts_metrics import (
    _ts_check_empty_catch,
    _ts_check_unreachable,
    _ts_enclosing_func_id,
    _ts_function_metrics,
    _ts_function_name,
)

_TS_FETCH = frozenset({"fetch", "globalThis.fetch", "window.fetch", "self.fetch"})
_TS_AXIOS_GET = frozenset({"get", "delete", "head", "options"})
_TS_AXIOS_M = _TS_AXIOS_GET | frozenset(
    {"post", "put", "patch", "postForm", "putForm", "patchForm", "request"}
)
_TS_PROMISE_CALLS = frozenset(
    (
        "Promise.resolve Promise.reject Promise.all Promise.allSettled Promise.race Promise.any"
    ).split()
)
_TS_UNWRAP = frozenset(
    (
        "parenthesized_expression as_expression "
        "satisfies_expression type_assertion non_null_expression"
    ).split()
)
_TS_SKIP_EXPR = frozenset(
    "await_expression assignment_expression augmented_assignment_expression".split()
)
_TS_WALK_JSTS = frozenset(
    (
        "class_declaration class assignment_expression function_declaration "
        "method_definition variable_declarator catch_clause call_expression expression_statement"
    ).split()
)
_TS_WALK_OTHER = frozenset("class_declaration import_spec method_declaration".split())


def _ts_iter_walk(root: Any, keep_types: frozenset[str] | None = None) -> list[Any]:
    out: list[Any] = []
    append = out.append
    cur = root.walk()
    depth, visited = 0, False
    while True:
        if not visited:
            nd = cur.node
            if keep_types is None:
                if nd.named_child_count:
                    append(nd)
            elif nd.type in keep_types:
                append(nd)
            if nd.named_child_count and cur.goto_first_child():
                depth += 1
                continue
        if cur.goto_next_sibling():
            visited = False
            continue
        if depth > 0 and cur.goto_parent():
            depth -= 1
            visited = True
            continue
        break
    return out


def _ts_fast_callee(expr: Any, ntext: Any) -> tuple[str, str]:
    fn = expr.child_by_field_name("function")
    if fn is None:
        return ("", "")
    if fn.type == "identifier":
        nm = str(ntext(fn)).strip()
        return (nm, nm)
    if fn.type == "member_expression":
        prop = fn.child_by_field_name("property")
        tail = str(ntext(prop)).strip() if prop is not None else ""
        obj = fn.child_by_field_name("object")
        if obj is not None and (obj.end_byte - obj.start_byte) <= 64:
            return (f"{str(ntext(obj)).strip()}.{tail}", tail)
        return (tail, tail)
    if (fn.end_byte - fn.start_byte) <= 64:
        raw = str(ntext(fn)).strip()
        return (raw, raw.rsplit(".", 1)[-1])
    return ("", "")


def _ts_unwrap_expr(node: Any) -> Any:
    while node is not None and node.type in _TS_UNWRAP and node.named_children:
        node = node.named_children[0]
    return node


def _ts_is_async(node: Any) -> bool:
    return any(c.type == "async" for c in node.children)


def _ts_is_empty_block(block: Any | None) -> bool:
    return (
        block is not None
        and block.type in {"statement_block", "block"}
        and not any(c.type not in {"comment", "empty_statement"} for c in block.named_children)
    )


def _ts_obj_has_timeout(obj_node: Any) -> bool:
    node_text, keys = _qa_attr("_node_text", _node_text), {"timeout", "signal", "cancelToken"}
    for child in obj_node.named_children:
        if child.type == "spread_element" or (
            child.type == "shorthand_property_identifier" and node_text(child).strip() in keys
        ):
            return True
        if child.type == "pair":
            kn, vn = child.child_by_field_name("key"), child.child_by_field_name("value")
            if kn is not None and (kn.end_byte - kn.start_byte) <= 32:
                if (k := node_text(kn).strip().strip("'\"")) in keys:
                    if vn is not None and (vn.end_byte - vn.start_byte) > 32:
                        return True
                    vt = node_text(vn).strip() if vn is not None else "null"
                    return not (vt in {"null", "undefined"} or (k == "timeout" and vt == "0"))
    return False


_JAVA_HIGH_RES = frozenset(
    (
        "Connection Statement PreparedStatement CallableStatement ResultSet "
        "Socket ServerSocket getConnection createStatement prepareStatement executeQuery"
    ).split()
)


def _ts_qfinding(
    state: _AnalysisState,
    path: str,
    node: Any,
    kind: str,
    d: str,
    sev: str = "medium",
    sym_arg: Any = None,
    var: str = "",
) -> None:
    sym: str | None = (
        sym_arg
        if sym_arg is None or isinstance(sym_arg, str)
        else str(_qa_attr("_ts_function_name", _ts_function_name)(sym_arg))
    )
    dm: dict[str, Any]
    if kind == "ec":
        rid, vt, cat = "qual-swallowed-exception", "swallowed_exception", "error_handling"
        c = d == "catch"
        ti = "Empty catch block" if c else "Empty Promise .catch()"
        tzh = "空的 catch 静默吞掉异常" if c else "空的 .catch() 静默吞掉异常"
        sm, dm, rem = (
            f"Empty `{d}` discards errors.",
            {"exception_type": d},
            "Log, handle, or rethrow.",
        )
    elif kind == "to":
        rid, vt, cat = "qual-missing-timeout", "missing_timeout", "error_handling"
        ti, tzh = f"Missing timeout on {d}()", f"HTTP {d}() 缺少 timeout/signal"
        sm, dm = f"`{d}()` lacks `timeout` or `signal`.", {"http_api": d}
        rem = "Pass `signal: AbortSignal.timeout(...)` or `timeout`."
    elif kind == "fp":
        rid, vt, cat = "qual-floating-promise", "floating_promise", "error_handling"
        ti, tzh = f"Floating Promise from {d}", f"悬空 Promise：{d}"
        sm, dm = f"Promise `{d}` is unhandled.", {"promise_expr": d}
        rem = "Await, `.catch(...)`, return, or `void`."
    elif kind == "np":
        rid, vt, cat = "qual-nested-promise-chain", "nested_promise_chain", "structure"
        ti, tzh = f"Nested .then() chain (depth {d})", f"Promise .then() 嵌套过深（{d} 层）"
        sm, dm = f"Nested `.then()` depth is {d}.", {"promise_nesting_depth": int(d)}
        rem = "Flatten chains with `async`/`await`."
    elif kind == "ge":
        rid, vt, cat = "qual-swallowed-exception", "swallowed_exception", "error_handling"
        ti, tzh = f"Ignored error return from {d}()", f"忽略了 {d}() 的错误返回值"
        sm = f"The error return value of `{d}()` is discarded with `_`."
        dm = {"exception_type": "ignored_error", "resource_api": d}
        rem = "Capture and check the returned `err` value, propagating or logging failures explicitly."
    elif kind == "jr":
        rid, vt, cat = "qual-unclosed-resource", "resource_leak", "resource_leak"
        ti, tzh = f"Unclosed Java resource {var} ({d})", f"Java 资源未关闭：{var} ({d})"
        sm = f"Resource `{var}` ({d}) is not declared in a try-with-resources block and has no matching `.close()` call."
        dm = {"resource_api": d}
        rem = "Declare the resource in a `try (...) { ... }` block so it is always closed automatically, even when exceptions occur."
    else:
        rid, vt, cat = "qual-unclosed-resource", "resource_leak", "resource_leak"
        ti = f"Go resource {var} from {d}() missing defer Close()"
        tzh = f"Go 资源 {var} ({d}) 缺少 defer Close()"
        sm = f"Resource `{var}` returned by `{d}()` has no matching `defer *.Close()` in the same function."
        dm = {"resource_api": d}
        rem = f"Check the error first and immediately register `defer {var}.Close()` (or `defer resp.Body.Close()` for HTTP responses)."
    mk = _qa_attr("_make_finding", _make_finding)
    nl, nel = _qa_attr("_node_line", _node_line), _qa_attr("_node_end_line", _node_end_line)
    state.findings.append(
        mk(
            rule_id=rid,
            vulnerability_type=vt,
            category=cat,
            severity=sev,
            title=ti,
            title_zh=tzh,
            file_path=path,
            line_start=nl(node),
            line_end=nel(node),
            symbol_name=sym,
            summary=sm,
            domain_metrics=dm,
            remediation=rem,
        )
    )


def _ts_check_js_ts_quality(nodes: list[Any], file_path: str, state: _AnalysisState) -> None:
    ftypes = _qa_attr("_TS_FUNC_TYPES", _TS_FUNC_TYPES)
    nl, ntext = _qa_attr("_node_line", _node_line), _qa_attr("_node_text", _node_text)
    targs = _qa_attr("_ts_args", _ts_args)
    has_ax_def = False
    mut, bad_c, ok_c = set[str](), set[str](), set[str]()
    ax_c, afns, c_ok = set[str](), set[str](), dict[str, bool]()
    ameth: dict[int, set[str]] = defaultdict(set)
    cls_ends: list[tuple[int, int]] = []

    for n in nodes:
        nt, sb = n.type, n.start_byte
        while cls_ends and sb >= cls_ends[-1][0]:
            cls_ends.pop()
        if nt in {"class_declaration", "class"}:
            cls_ends.append((n.end_byte, int(n.id)))
        elif nt == "assignment_expression":
            lt_n, rt_n = n.child_by_field_name("left"), n.child_by_field_name("right")
            if lt_n is not None and rt_n is not None and (lt_n.end_byte - lt_n.start_byte) <= 64:
                lt = ntext(lt_n).strip()
                if "." in lt:
                    mut.add(lt.split(".", 1)[0])
                if lt == "axios.defaults.timeout" and (rt_n.end_byte - rt_n.start_byte) <= 32:
                    if ntext(rt_n).strip() not in {"0", "null", "undefined"}:
                        has_ax_def = True
        elif nt in {"function_declaration", "method_definition"} and _ts_is_async(n):
            if (nm := n.child_by_field_name("name")) is not None:
                if nt == "function_declaration":
                    afns.add(ntext(nm).strip())
                elif cls_ends:
                    ameth[cls_ends[-1][1]].add(ntext(nm).strip())
        elif nt == "variable_declarator":
            nm, vn = n.child_by_field_name("name"), n.child_by_field_name("value")
            if nm is not None and vn is not None and (nm.end_byte - nm.start_byte) <= 64:
                vname, vu = ntext(nm).strip(), _ts_unwrap_expr(vn)
                if vu.type == "object":
                    c_ok[vname] = _ts_obj_has_timeout(vu)
                elif vu.type in {"arrow_function", "function_expression"} and _ts_is_async(vu):
                    afns.add(vname)
                elif (
                    vu.type == "call_expression" and _ts_fast_callee(vu, ntext)[0] == "axios.create"
                ):
                    ax_c.add(vname)
                    ca = targs(vu)
                    c0 = _ts_unwrap_expr(ca[0]) if ca else None
                    no_to = not ca or (
                        c0 is not None and c0.type == "object" and not _ts_obj_has_timeout(c0)
                    )
                    (bad_c if no_to else ok_c).add(vname)

    def _cfg_ok(cfg_n: Any | None) -> bool:
        if cfg_n is None:
            return False
        cfg = _ts_unwrap_expr(cfg_n)
        if cfg.type == "object":
            return _ts_obj_has_timeout(cfg)
        if cfg.type == "identifier":
            cn = ntext(cfg).strip()
            return c_ok[cn] if cn in c_ok and cn not in mut else True
        return cfg.type not in {"string", "template_string"}

    def _floating(expr: Any, cid: int | None) -> str | None:
        if expr.type == "new_expression":
            ct = expr.child_by_field_name("constructor")
            return "new Promise(...)" if ct is not None and ntext(ct).strip() == "Promise" else None
        if expr.type != "call_expression":
            return None
        dotted, tail = _ts_fast_callee(expr, ntext)
        if tail in {"catch", "finally"} or (tail == "then" and len(targs(expr)) >= 2):
            return None
        std = (
            dotted in _TS_FETCH
            or dotted in _TS_PROMISE_CALLS
            or dotted.startswith(("fs.promises.", "fsPromises."))
        )
        ax = dotted == "axios" or (dotted.startswith("axios.") and tail in _TS_AXIOS_M)
        if tail == "then" or std or ax or dotted in afns:
            return f"{dotted}()"
        if "." in dotted:
            recv = dotted.rsplit(".", 1)[0]
            in_cls = recv == "this" and cid is not None and tail in ameth.get(cid, ())
            if (recv in ax_c and tail in _TS_AXIOS_M) or in_cls:
                return f"{dotted}()"
        fn_u = _ts_unwrap_expr(expr.child_by_field_name("function"))
        is_fn = fn_u is not None and fn_u.type in {"arrow_function", "function_expression"}
        return "async IIFE" if is_fn and _ts_is_async(fn_u) else None

    cls_ends.clear()
    fn_ends: list[tuple[int, Any]] = []
    pending_then: list[tuple[int, int, int, Any | None, Any | None]] = []
    active_then: list[tuple[int, int, int, Any | None, Any | None]] = []
    outer_depths: dict[int, tuple[Any, int, Any | None]] = {}

    for n in nodes:
        nt, sb = n.type, n.start_byte
        while cls_ends and sb >= cls_ends[-1][0]:
            cls_ends.pop()
        while fn_ends and sb >= fn_ends[-1][0]:
            fn_ends.pop()
        while pending_then and sb >= pending_then[-1][0]:
            active_then.append(pending_then.pop())
        while active_then and sb >= active_then[-1][1]:
            active_then.pop()
        fn_node = fn_ends[-1][1] if fn_ends else None
        cid = cls_ends[-1][1] if cls_ends else None

        if nt in {"class_declaration", "class"}:
            cls_ends.append((n.end_byte, int(n.id)))
            active_then.append((sb, n.end_byte, 0, None, None))
        elif nt in ftypes:
            fn_ends.append((n.end_byte, n))
            if nt in {"function_declaration", "method_definition"}:
                active_then.append((sb, n.end_byte, 0, None, None))
        elif nt == "catch_clause":
            cb = next((c for c in n.named_children if c.type in {"statement_block", "block"}), None)
            has_e = cb is not None and any(c.type == "empty_statement" for c in cb.named_children)
            if _ts_is_empty_block(cb) and (fn_node is None or has_e):
                _ts_qfinding(state, file_path, n, "ec", "catch", sym_arg=fn_node)
        elif nt == "call_expression":
            dotted, tail = _ts_fast_callee(n, ntext)
            if tail == "catch":
                args = targs(n)
                if args and args[0].type in {"arrow_function", "function_expression"}:
                    if _ts_is_empty_block(args[0].child_by_field_name("body")):
                        _ts_qfinding(state, file_path, n, "ec", "promise_catch", sym_arg=fn_node)
            elif dotted in _TS_FETCH:
                args = targs(n)
                if len(args) <= 1 or not _cfg_ok(args[1]):
                    _ts_qfinding(state, file_path, n, "to", dotted, sym_arg=fn_node)
            elif (dotted == "axios" or tail in _TS_AXIOS_M) and (args := targs(n)):
                is_r, recv = dotted == "axios", dotted.rsplit(".", 1)[0] if "." in dotted else ""
                unb = (is_r or dotted.startswith("axios.")) and not has_ax_def
                if unb or (recv in bad_c and recv not in ok_c):
                    idx = (
                        0
                        if (is_r and len(args) < 2) or tail == "request"
                        else (1 if is_r or tail in _TS_AXIOS_GET else 2)
                    )
                    if not _cfg_ok(args[idx] if len(args) > idx else None):
                        _ts_qfinding(state, file_path, n, "to", dotted, sym_arg=fn_node)
            elif tail == "then":
                fn = n.child_by_field_name("function")
                if fn is not None and fn.type == "member_expression":
                    if active_then and active_then[-1][2] > 0:
                        _, _, pd, po, pofn = active_then[-1]
                        cur_d, cur_o, cur_ofn = pd + 1, po, pofn
                    else:
                        cur_d, cur_o, cur_ofn = 1, n, fn_node
                    if cur_d >= 3 and cur_o is not None:
                        p = outer_depths.get(cur_o.id)
                        if p is None or cur_d > p[1]:
                            outer_depths[cur_o.id] = (cur_o, cur_d, cur_ofn)
                    if (ca := n.child_by_field_name("arguments")) is not None:
                        pending_then.append((ca.start_byte, ca.end_byte, cur_d, cur_o, cur_ofn))
        elif nt == "expression_statement" and n.named_children:
            expr = _ts_unwrap_expr(n.named_children[0])
            op = expr.child_by_field_name("operator") if expr.type == "unary_expression" else None
            skip_u = expr.type == "unary_expression" and (op is None or ntext(op).strip() == "void")
            if expr.type not in _TS_SKIP_EXPR and not skip_u:
                if (label := _floating(expr, cid)) is not None:
                    _ts_qfinding(state, file_path, n, "fp", label, sym_arg=fn_node)

    for outer_node, md, ofn in sorted(outer_depths.values(), key=lambda x: nl(x[0])):
        sev = "high" if md >= 5 else "medium"
        _ts_qfinding(state, file_path, outer_node, "np", str(md), sev, sym_arg=ofn)


def _java_base_type(type_node: Any) -> str:
    if type_node is None:
        return ""
    raw = _qa_attr("_node_text", _node_text)(type_node).split("<", 1)[0].strip()
    return str(raw.rsplit(".", 1)[-1])


def _java_check_resources(
    body_node: Any, file_path: str, symbol_name: str, state: _AnalysisState
) -> None:
    java_res_types = _qa_attr("_JAVA_RESOURCE_TYPES", _JAVA_RESOURCE_TYPES)
    java_factory_methods = _qa_attr(
        "_JAVA_RESOURCE_FACTORY_METHODS", _JAVA_RESOURCE_FACTORY_METHODS
    )
    java_base_type = _qa_attr("_java_base_type", _java_base_type)
    node_text = _qa_attr("_node_text", _node_text)
    ts_args = _qa_attr("_ts_args", _ts_args)
    walk_ts = _qa_attr("_walk_ts", _walk_ts)

    closed_vars: set[str] = set()
    returned_vars: set[str] = set()

    for node in walk_ts(body_node):
        if node.type == "method_invocation":
            name_node = node.child_by_field_name("name")
            obj_node = node.child_by_field_name("object")
            if name_node is not None and node_text(name_node) == "close" and obj_node is not None:
                closed_vars.add(node_text(obj_node).strip())
            elif name_node is not None and node_text(name_node) == "closeQuietly":
                for arg in ts_args(node):
                    closed_vars.add(node_text(arg).strip())
        elif node.type == "return_statement" and node.named_children:
            returned_vars.add(node_text(node.named_children[0]).strip())

    for node in walk_ts(body_node):
        if node.type != "local_variable_declaration":
            continue
        type_node = node.child_by_field_name("type")
        base_type = java_base_type(type_node)
        for decl in node.named_children:
            if decl.type != "variable_declarator":
                continue
            vname_node = decl.child_by_field_name("name")
            val_node = decl.child_by_field_name("value")
            if vname_node is None or val_node is None:
                continue
            var_name = node_text(vname_node).strip()
            resource_kind: str | None = None
            if base_type in java_res_types:
                resource_kind = base_type
            elif val_node.type == "object_creation_expression":
                ctor_type = java_base_type(val_node.child_by_field_name("type"))
                if ctor_type in java_res_types:
                    resource_kind = ctor_type
            elif val_node.type == "method_invocation":
                mname = val_node.child_by_field_name("name")
                if mname is not None and node_text(mname) in java_factory_methods:
                    resource_kind = node_text(mname)
            if resource_kind is None:
                continue
            if var_name in closed_vars or var_name in returned_vars:
                continue
            sev = "high" if resource_kind in _JAVA_HIGH_RES else "medium"
            _ts_qfinding(
                state, file_path, node, "jr", resource_kind, sev, sym_arg=symbol_name, var=var_name
            )


def _go_is_ignored_err_call(call_node: Any) -> str | None:
    err_pkgs = _qa_attr("_GO_ERR_PKGS", _GO_ERR_PKGS)
    err_methods = _qa_attr("_GO_ERR_METHODS", _GO_ERR_METHODS)
    call_callee = _qa_attr("_ts_call_callee", _ts_call_callee)
    dotted, tail = call_callee(call_node)
    if "." in dotted:
        pkg = dotted.rsplit(".", 1)[0]
        if pkg in err_pkgs and tail in err_pkgs[pkg]:
            return str(dotted)
    if tail in err_methods:
        return str(dotted or tail)
    return None


def _go_check_errors_and_resources(
    body_node: Any, file_path: str, symbol_name: str, state: _AnalysisState
) -> None:
    enclosing_func_id = _qa_attr("_ts_enclosing_func_id", _ts_enclosing_func_id)
    ignored_err_call = _qa_attr("_go_is_ignored_err_call", _go_is_ignored_err_call)
    go_res_calls = _qa_attr("_GO_RESOURCE_CALLS", _GO_RESOURCE_CALLS)
    go_res_methods = _qa_attr("_GO_RESOURCE_METHODS", _GO_RESOURCE_METHODS)
    node_text = _qa_attr("_node_text", _node_text)
    call_callee = _qa_attr("_ts_call_callee", _ts_call_callee)
    walk_ts = _qa_attr("_walk_ts", _walk_ts)

    owner_id = enclosing_func_id(body_node)
    deferred_closed: set[str] = set()
    returned_vars: set[str] = set()

    for node in walk_ts(body_node):
        if enclosing_func_id(node) != owner_id:
            continue
        if node.type == "defer_statement":
            txt = node_text(node)
            match = re.search(r"\b([A-Za-z_]\w*)(?:\.Body)?\.Close\s*\(", txt)
            if match:
                deferred_closed.add(match.group(1))
        elif node.type == "return_statement":
            for child in node.named_children:
                if child.type == "expression_list":
                    for expr in child.named_children:
                        if expr.type == "identifier":
                            returned_vars.add(node_text(expr))

    for node in walk_ts(body_node):
        if enclosing_func_id(node) != owner_id:
            continue
        if node.type not in {"assignment_statement", "short_var_declaration"}:
            continue
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            continue
        lhs_items = [node_text(c).strip() for c in left.named_children]
        rhs_items = right.named_children
        if not lhs_items or not rhs_items or rhs_items[0].type != "call_expression":
            continue
        call = rhs_items[0]
        dotted, tail = call_callee(call)

        # Ignored error return: `_ = os.Remove(...)` or `f, _ := os.Open(...)`
        if lhs_items[-1] == "_":
            err_api = ignored_err_call(call)
            if err_api is not None:
                _ts_qfinding(state, file_path, node, "ge", err_api, sym_arg=symbol_name)

        # Resource leak: missing `defer <var>.Close()` or `defer <var>.Body.Close()`
        first_var = lhs_items[0]
        is_res = dotted in go_res_calls or (tail in go_res_methods and "." in dotted)
        if (
            is_res
            and first_var != "_"
            and first_var not in deferred_closed
            and first_var not in returned_vars
        ):
            sev = (
                "high"
                if dotted in {"sql.Open", "http.Get", "http.Post"}
                or tail in {"Query", "QueryContext", "Do"}
                else "medium"
            )
            _ts_qfinding(
                state, file_path, node, "gr", dotted, sev, sym_arg=symbol_name, var=first_var
            )


def _go_receiver_type(method_node: Any) -> str:
    node_text = _qa_attr("_node_text", _node_text)
    recv = method_node.child_by_field_name("receiver")
    if recv is None:
        return ""
    raw = node_text(recv).strip("() ")
    if not raw:
        return ""
    parts = raw.split()
    type_part = parts[-1].lstrip("*")
    return str(type_part.split("[", 1)[0])


def _analyze_ts_file(src: _SourceFile, state: _AnalysisState) -> None:
    get_ts_parser = _qa_attr("_get_ts_parser", _get_ts_parser)
    emit_god_class = _qa_attr("_emit_god_class", _emit_god_class)
    go_receiver_type = _qa_attr("_go_receiver_type", _go_receiver_type)
    ts_fn_name = _qa_attr("_ts_function_name", _ts_function_name)
    ts_fn_metrics = _qa_attr("_ts_function_metrics", _ts_function_metrics)
    count_code_lines = _qa_attr("_count_code_lines", _count_code_lines)
    emit_cx = _qa_attr("_emit_complexity_and_structure", _emit_complexity_and_structure)
    ts_check_unreachable = _qa_attr("_ts_check_unreachable", _ts_check_unreachable)
    ts_check_empty_catch = _qa_attr("_ts_check_empty_catch", _ts_check_empty_catch)
    java_check_resources = _qa_attr("_java_check_resources", _java_check_resources)
    go_check_errors_and_resources = _qa_attr(
        "_go_check_errors_and_resources", _go_check_errors_and_resources
    )
    node_line = _qa_attr("_node_line", _node_line)
    node_end_line = _qa_attr("_node_end_line", _node_end_line)
    node_text = _qa_attr("_node_text", _node_text)
    ts_args = _qa_attr("_ts_args", _ts_args)
    call_callee = _qa_attr("_ts_call_callee", _ts_call_callee)
    walk_ts = _qa_attr("_walk_ts", _walk_ts)
    func_types = _qa_attr("_TS_FUNC_TYPES", _TS_FUNC_TYPES)

    parser = get_ts_parser(src.language)
    if parser is None:
        return
    tree = parser.parse(src.text.encode("utf-8", errors="replace"))
    root = tree.root_node

    is_jsts = src.language in {"javascript", "typescript", "tsx"}
    keep_types = func_types | (_TS_WALK_JSTS if is_jsts else _TS_WALK_OTHER)
    nodes = _ts_iter_walk(root, keep_types) if walk_ts is _walk_ts else list(walk_ts(root))

    if is_jsts:
        for node in root.named_children:
            if node.type == "import_statement" and any(
                c.type == "type" and not c.is_named for c in node.children
            ):
                continue
            if node.type in {"import_statement", "export_statement"}:
                if (sn := node.child_by_field_name("source")) is not None:
                    if (spec := node_text(sn).strip("'\"`")).startswith(("./", "../")):
                        src.imports.append((spec, node_line(node), "js_rel"))

    go_methods: dict[str, list[Any]] = defaultdict(list)
    for node in nodes:
        nt = node.type
        if is_jsts and nt == "call_expression":
            fn_n = node.child_by_field_name("function")
            if (
                fn_n is not None
                and fn_n.type == "identifier"
                and call_callee(node) == ("require", "require")
            ):
                if (args := ts_args(node)) and args[0].type == "string":
                    if (spec := node_text(args[0]).strip("'\"`")).startswith(("./", "../")):
                        src.imports.append((spec, node_line(node), "js_rel"))
        elif src.language == "go" and nt == "import_spec":
            if (pn := node.child_by_field_name("path")) is not None and (
                spec := node_text(pn).strip('"')
            ):
                src.imports.append((spec, node_line(node), "go_pkg"))
        elif nt == "class_declaration" and (is_jsts or src.language == "java"):
            cn, body = node.child_by_field_name("name"), node.child_by_field_name("body")
            if cn is not None and body is not None:
                mt = (
                    {"method_definition"}
                    if is_jsts
                    else {"method_declaration", "constructor_declaration"}
                )
                emit_god_class(
                    state,
                    file_path=src.rel_path,
                    class_name=node_text(cn),
                    start_line=node_line(node),
                    end_line=node_end_line(node),
                    method_count=sum(1 for c in body.named_children if c.type in mt),
                )
        elif src.language == "go" and nt == "method_declaration":
            if recv := go_receiver_type(node):
                go_methods[recv].append(node)
        elif nt in func_types:
            body = node.child_by_field_name("body")
            if body is None or body.type not in {"statement_block", "block"}:
                continue
            fn_name, s_ln, e_ln = ts_fn_name(node), node_line(node), node_end_line(node)
            cyc, cog, params, mdepth, dline = ts_fn_metrics(node, body, fn_name, src.language)
            loc = count_code_lines(src.lines, s_ln, e_ln, src.language)
            emit_cx(
                state,
                file_path=src.rel_path,
                symbol_name=fn_name,
                start_line=s_ln,
                end_line=e_ln,
                cyclomatic=cyc,
                cognitive=cog,
                loc=loc,
                param_count=params,
                max_depth=mdepth,
                deepest_line=dline,
            )
            ts_check_unreachable(body, src.rel_path, fn_name, src.language, state)
            if is_jsts or src.language == "java":
                ts_check_empty_catch(body, src.rel_path, fn_name, state)
            if src.language == "java":
                java_check_resources(body, src.rel_path, fn_name, state)
            elif src.language == "go":
                go_check_errors_and_resources(body, src.rel_path, fn_name, state)

    for recv, methods in sorted(go_methods.items()):
        emit_god_class(
            state,
            file_path=src.rel_path,
            class_name=recv,
            start_line=node_line(methods[0]),
            end_line=node_end_line(methods[-1]),
            method_count=len(methods),
        )

    if is_jsts:
        _ts_check_js_ts_quality(nodes, src.rel_path, state)
