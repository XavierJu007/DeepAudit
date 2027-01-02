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
    make_finding = _qa_attr("_make_finding", _make_finding)
    java_base_type = _qa_attr("_java_base_type", _java_base_type)
    node_line = _qa_attr("_node_line", _node_line)
    node_end_line = _qa_attr("_node_end_line", _node_end_line)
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
            sev = (
                "high"
                if resource_kind
                in {
                    "Connection",
                    "Statement",
                    "PreparedStatement",
                    "CallableStatement",
                    "ResultSet",
                    "Socket",
                    "ServerSocket",
                    "getConnection",
                    "createStatement",
                    "prepareStatement",
                    "executeQuery",
                }
                else "medium"
            )
            state.findings.append(
                make_finding(
                    rule_id="qual-unclosed-resource",
                    vulnerability_type="resource_leak",
                    category="resource_leak",
                    severity=sev,
                    title=f"Unclosed Java resource {var_name} ({resource_kind})",
                    title_zh=f"Java 资源未关闭：{var_name} ({resource_kind})",
                    file_path=file_path,
                    line_start=node_line(node),
                    line_end=node_end_line(node),
                    symbol_name=symbol_name,
                    summary=(
                        f"Resource `{var_name}` ({resource_kind}) is not declared in a "
                        "try-with-resources block and has no matching `.close()` call."
                    ),
                    domain_metrics={"resource_api": resource_kind},
                    remediation=(
                        "Declare the resource in a `try (...) { ... }` block so it is always "
                        "closed automatically, even when exceptions occur."
                    ),
                )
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
    make_finding = _qa_attr("_make_finding", _make_finding)
    node_line = _qa_attr("_node_line", _node_line)
    node_end_line = _qa_attr("_node_end_line", _node_end_line)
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
                state.findings.append(
                    make_finding(
                        rule_id="qual-swallowed-exception",
                        vulnerability_type="swallowed_exception",
                        category="error_handling",
                        severity="medium",
                        title=f"Ignored error return from {err_api}()",
                        title_zh=f"忽略了 {err_api}() 的错误返回值",
                        file_path=file_path,
                        line_start=node_line(node),
                        line_end=node_end_line(node),
                        symbol_name=symbol_name,
                        summary=(
                            f"The error return value of `{err_api}()` is discarded with `_`."
                        ),
                        domain_metrics={"exception_type": "ignored_error", "resource_api": err_api},
                        remediation=(
                            "Capture and check the returned `err` value, propagating or logging "
                            "failures explicitly."
                        ),
                    )
                )

        # Resource leak: missing `defer <var>.Close()` or `defer <var>.Body.Close()`
        first_var = lhs_items[0]
        is_res = dotted in go_res_calls or (
            tail in go_res_methods and "." in dotted
        )
        if is_res and first_var != "_" and first_var not in deferred_closed and first_var not in returned_vars:
            state.findings.append(
                make_finding(
                    rule_id="qual-unclosed-resource",
                    vulnerability_type="resource_leak",
                    category="resource_leak",
                    severity="high" if dotted in {"sql.Open", "http.Get", "http.Post"} or tail in {"Query", "QueryContext", "Do"} else "medium",
                    title=f"Go resource {first_var} from {dotted}() missing defer Close()",
                    title_zh=f"Go 资源 {first_var} ({dotted}) 缺少 defer Close()",
                    file_path=file_path,
                    line_start=node_line(node),
                    line_end=node_end_line(node),
                    symbol_name=symbol_name,
                    summary=(
                        f"Resource `{first_var}` returned by `{dotted}()` has no matching "
                        "`defer *.Close()` in the same function."
                    ),
                    domain_metrics={"resource_api": dotted},
                    remediation=(
                        f"Check the error first and immediately register `defer {first_var}.Close()` "
                        "(or `defer resp.Body.Close()` for HTTP responses)."
                    ),
                )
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

    # 1. Local imports for dependency cycle detection.
    if src.language in {"javascript", "typescript", "tsx"}:
        for node in root.named_children:
            if node.type == "import_statement":
                if any(c.type == "type" and not c.is_named for c in node.children):
                    continue
                src_node = node.child_by_field_name("source")
                if src_node is not None:
                    spec = node_text(src_node).strip("'\"`")
                    if spec.startswith(("./", "../")):
                        src.imports.append((spec, node_line(node), "js_rel"))
            elif node.type == "export_statement":
                src_node = node.child_by_field_name("source")
                if src_node is not None:
                    spec = node_text(src_node).strip("'\"`")
                    if spec.startswith(("./", "../")):
                        src.imports.append((spec, node_line(node), "js_rel"))
        for node in walk_ts(root):
            if node.type == "call_expression":
                dotted, tail = call_callee(node)
                if tail == "require" and dotted == "require":
                    args = ts_args(node)
                    if args and args[0].type == "string":
                        spec = node_text(args[0]).strip("'\"`")
                        if spec.startswith(("./", "../")):
                            src.imports.append((spec, node_line(node), "js_rel"))
    elif src.language == "go":
        for node in walk_ts(root):
            if node.type == "import_spec":
                path_node = node.child_by_field_name("path")
                if path_node is not None:
                    spec = node_text(path_node).strip('"')
                    if spec:
                        src.imports.append((spec, node_line(node), "go_pkg"))

    # 2. God classes / Go receiver types with > 15 methods.
    go_methods: dict[str, list[Any]] = defaultdict(list)
    for node in walk_ts(root):
        if src.language in {"javascript", "typescript", "tsx"} and node.type == "class_declaration":
            cname_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if cname_node is not None and body is not None:
                mcount = sum(1 for c in body.named_children if c.type == "method_definition")
                emit_god_class(
                    state,
                    file_path=src.rel_path,
                    class_name=node_text(cname_node),
                    start_line=node_line(node),
                    end_line=node_end_line(node),
                    method_count=mcount,
                )
        elif src.language == "java" and node.type == "class_declaration":
            cname_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if cname_node is not None and body is not None:
                mcount = sum(
                    1
                    for c in body.named_children
                    if c.type in {"method_declaration", "constructor_declaration"}
                )
                emit_god_class(
                    state,
                    file_path=src.rel_path,
                    class_name=node_text(cname_node),
                    start_line=node_line(node),
                    end_line=node_end_line(node),
                    method_count=mcount,
                )
        elif src.language == "go" and node.type == "method_declaration":
            recv = go_receiver_type(node)
            if recv:
                go_methods[recv].append(node)

    for recv, methods in sorted(go_methods.items()):
        emit_god_class(
            state,
            file_path=src.rel_path,
            class_name=recv,
            start_line=node_line(methods[0]),
            end_line=node_end_line(methods[-1]),
            method_count=len(methods),
        )

    # 3. Functions & methods.
    for node in walk_ts(root):
        if node.type not in func_types:
            continue
        body = node.child_by_field_name("body")
        if body is None or body.type not in {"statement_block", "block"}:
            continue
        fn_name = ts_fn_name(node)
        start_line = node_line(node)
        end_line = node_end_line(node)
        # Skip anonymous single-line arrows for structural noise unless complex.
        cyc, cog, params, max_depth, deepest_line = ts_fn_metrics(
            node, body, fn_name, src.language
        )
        loc = count_code_lines(src.lines, start_line, end_line, src.language)
        emit_cx(
            state,
            file_path=src.rel_path,
            symbol_name=fn_name,
            start_line=start_line,
            end_line=end_line,
            cyclomatic=cyc,
            cognitive=cog,
            loc=loc,
            param_count=params,
            max_depth=max_depth,
            deepest_line=deepest_line,
        )
        ts_check_unreachable(body, src.rel_path, fn_name, src.language, state)
        if src.language in {"javascript", "typescript", "tsx", "java"}:
            ts_check_empty_catch(body, src.rel_path, fn_name, state)
        if src.language == "java":
            java_check_resources(body, src.rel_path, fn_name, state)
        elif src.language == "go":
            go_check_errors_and_resources(body, src.rel_path, fn_name, state)
