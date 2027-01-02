"""C# Tree-sitter structural AST security scanner and context helpers."""

from __future__ import annotations

from typing import Any

from tree_sitter import Node

from . import _ar_attr
from .common import (
    _collect_dynamic_vars,
    _cs_unwrap_args,
    _emit,
    _is_const_expr,
    _is_dynamic_string_expr,
    _node_text,
    _strip_quotes,
    _walk,
)
from .constants import (
    _CS_SHELL_BINARIES,
    _CS_SQL_RAW_METHODS,
    _CS_UNSAFE_DESER_TYPES,
)


def _cs_psi_is_unsafe(psi_node: Node, src: bytes) -> bool:
    cs_unwrap_args = _ar_attr("_cs_unwrap_args", _cs_unwrap_args)
    strip_quotes = _ar_attr("_strip_quotes", _strip_quotes)
    node_text = _ar_attr("_node_text", _node_text)
    is_const_expr = _ar_attr("_is_const_expr", _is_const_expr)
    cs_shell_binaries = _ar_attr("_CS_SHELL_BINARIES", _CS_SHELL_BINARIES)

    args_node = psi_node.child_by_field_name("arguments")
    psi_args = cs_unwrap_args(args_node)
    if len(psi_args) >= 2:
        arg0_txt = strip_quotes(node_text(psi_args[0], src)).lower()
        if (
            arg0_txt in cs_shell_binaries or not is_const_expr(psi_args[0], "csharp")
        ) and not is_const_expr(psi_args[1], "csharp"):
            return True
    init_node = psi_node.child_by_field_name("initializer")
    if init_node is not None:
        file_name_rhs: Node | None = None
        args_rhs: Node | None = None
        for child in init_node.named_children:
            if child.type == "assignment_expression":
                lhs = child.child_by_field_name("left")
                rhs = child.child_by_field_name("right")
                if lhs and rhs:
                    prop = node_text(lhs, src).strip()
                    if prop == "FileName":
                        file_name_rhs = rhs
                    elif prop == "Arguments":
                        args_rhs = rhs
        if args_rhs is not None and not is_const_expr(args_rhs, "csharp"):
            if file_name_rhs is None:
                return True
            fn_txt = strip_quotes(node_text(file_name_rhs, src)).lower()
            if fn_txt in cs_shell_binaries or not is_const_expr(file_name_rhs, "csharp"):
                return True
    return False


_CS_SCOPE_TYPES = frozenset(
    {
        "method_declaration",
        "local_function_statement",
        "constructor_declaration",
        "compilation_unit",
    }
)


def _cs_xml_reader_hardened(
    obj_node: Node,
    src: bytes,
    scope_dtd: dict[tuple[int, str], tuple[bool, bool]] | None = None,
) -> bool:
    walk = _ar_attr("_walk", _walk)
    node_text = _ar_attr("_node_text", _node_text)

    init_node = obj_node.child_by_field_name("initializer")
    if init_node is not None:
        has_prohibit = False
        has_parse = False
        for child in init_node.named_children:
            if child.type == "assignment_expression":
                lhs = child.child_by_field_name("left")
                rhs = child.child_by_field_name("right")
                if lhs and rhs and node_text(lhs, src).strip() == "DtdProcessing":
                    rhs_txt = node_text(rhs, src).strip()
                    if rhs_txt.endswith("DtdProcessing.Prohibit"):
                        has_prohibit = True
                    elif rhs_txt.endswith("DtdProcessing.Parse"):
                        has_parse = True
        if has_prohibit and not has_parse:
            return True

    parent = obj_node.parent
    var_name = ""
    if parent is not None and parent.type == "variable_declarator":
        name_n = parent.child_by_field_name("name")
        var_name = node_text(name_n, src).strip() if name_n else ""
    elif parent is not None and parent.type == "assignment_expression":
        lhs = parent.child_by_field_name("left")
        var_name = node_text(lhs, src).strip() if lhs else ""
    if not var_name:
        return False

    scope = parent
    while scope is not None and scope.type not in _CS_SCOPE_TYPES:
        scope = scope.parent
    if scope is None:
        return False

    if scope_dtd is not None:
        has_prohibit, has_parse = scope_dtd.get((scope.start_byte, var_name), (False, False))
        return has_prohibit and not has_parse

    has_prohibit = False
    has_parse = False
    for sub in walk(scope):
        if sub.type == "assignment_expression":
            lhs = sub.child_by_field_name("left")
            rhs = sub.child_by_field_name("right")
            if lhs and rhs and lhs.type == "member_access_expression":
                expr_n = lhs.child_by_field_name("expression")
                name_n = lhs.child_by_field_name("name")
                if (
                    expr_n
                    and name_n
                    and node_text(expr_n, src).strip() == var_name
                    and node_text(name_n, src).strip() == "DtdProcessing"
                ):
                    rhs_txt = node_text(rhs, src).strip()
                    if rhs_txt.endswith("DtdProcessing.Prohibit"):
                        has_prohibit = True
                    elif rhs_txt.endswith("DtdProcessing.Parse"):
                        has_parse = True
    return has_prohibit and not has_parse


def _scan_csharp(
    root: Node,
    src: bytes,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    emit = _ar_attr("_emit", _emit)
    walk = _ar_attr("_walk", _walk)
    node_text = _ar_attr("_node_text", _node_text)
    strip_quotes = _ar_attr("_strip_quotes", _strip_quotes)
    is_const_expr = _ar_attr("_is_const_expr", _is_const_expr)
    is_dynamic_string_expr = _ar_attr("_is_dynamic_string_expr", _is_dynamic_string_expr)
    collect_dynamic_vars = _ar_attr("_collect_dynamic_vars", _collect_dynamic_vars)
    cs_unwrap_args = _ar_attr("_cs_unwrap_args", _cs_unwrap_args)
    cs_psi_is_unsafe = _ar_attr("_cs_psi_is_unsafe", _cs_psi_is_unsafe)
    cs_xml_reader_hardened = _ar_attr("_cs_xml_reader_hardened", _cs_xml_reader_hardened)
    cs_sql_raw_methods = _ar_attr("_CS_SQL_RAW_METHODS", _CS_SQL_RAW_METHODS)
    cs_unsafe_deser_types = _ar_attr("_CS_UNSAFE_DESER_TYPES", _CS_UNSAFE_DESER_TYPES)
    cs_shell_binaries = _ar_attr("_CS_SHELL_BINARIES", _CS_SHELL_BINARIES)

    dyn_vars = collect_dynamic_vars(root, "csharp", src)
    psi_vars: set[str] = set()
    psi_file_is_shell_or_dyn: dict[str, bool] = {}
    psi_has_dyn_args: set[str] = set()
    psi_unsafe_vars: set[str] = set()
    deser_vars: set[str] = set()
    deser_called_vars: set[str] = set()
    scope_dtd: dict[tuple[int, str], tuple[bool, bool]] = {}

    dfs_stack: list[tuple[Node, tuple[int, ...]]] = [(root, ())]
    while dfs_stack:
        cur, scopes = dfs_stack.pop()
        next_scopes = (*scopes, cur.start_byte) if cur.type in _CS_SCOPE_TYPES else scopes
        if cur.type == "assignment_expression" and next_scopes:
            lhs = cur.child_by_field_name("left")
            rhs = cur.child_by_field_name("right")
            if lhs and rhs and lhs.type == "member_access_expression":
                expr_n = lhs.child_by_field_name("expression")
                name_n = lhs.child_by_field_name("name")
                if expr_n and name_n and node_text(name_n, src).strip() == "DtdProcessing":
                    v_name = node_text(expr_n, src).strip()
                    rhs_txt = node_text(rhs, src).strip()
                    is_prohibit = rhs_txt.endswith("DtdProcessing.Prohibit")
                    is_parse = rhs_txt.endswith("DtdProcessing.Parse")
                    if is_prohibit or is_parse:
                        for sb in next_scopes[-4:]:
                            prev_p, prev_x = scope_dtd.get((sb, v_name), (False, False))
                            scope_dtd[(sb, v_name)] = (
                                prev_p or is_prohibit,
                                prev_x or is_parse,
                            )
        children = cur.named_children
        for idx in range(len(children) - 1, -1, -1):
            dfs_stack.append((children[idx], next_scopes))

    for node in walk(root):
        if node.type == "parameter":
            type_n = node.child_by_field_name("type")
            name_n = node.child_by_field_name("name")
            if type_n and name_n:
                t_leaf = node_text(type_n, src).rsplit(".", 1)[-1]
                v_name = node_text(name_n, src).strip()
                if t_leaf == "ProcessStartInfo":
                    psi_vars.add(v_name)
                elif t_leaf in cs_unsafe_deser_types:
                    deser_vars.add(v_name)
        elif node.type == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.named_children[-1] if len(node.named_children) >= 2 else None
            if name_n and val_n and val_n.type == "object_creation_expression":
                t_node = val_n.child_by_field_name("type")
                t_leaf = node_text(t_node, src).rsplit(".", 1)[-1] if t_node else ""
                v_name = node_text(name_n, src).strip()
                if t_leaf == "ProcessStartInfo":
                    psi_vars.add(v_name)
                    if cs_psi_is_unsafe(val_n, src):
                        psi_unsafe_vars.add(v_name)
                    ctor_args = cs_unwrap_args(val_n.child_by_field_name("arguments"))
                    if ctor_args:
                        fn_txt = strip_quotes(node_text(ctor_args[0], src)).lower()
                        psi_file_is_shell_or_dyn[v_name] = (
                            fn_txt in cs_shell_binaries or not is_const_expr(ctor_args[0], "csharp")
                        )
                elif t_leaf in cs_unsafe_deser_types:
                    deser_vars.add(v_name)
        elif node.type == "assignment_expression":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs and rhs:
                if lhs.type == "identifier" and rhs.type == "object_creation_expression":
                    t_node = rhs.child_by_field_name("type")
                    t_leaf = node_text(t_node, src).rsplit(".", 1)[-1] if t_node else ""
                    v_name = node_text(lhs, src).strip()
                    if t_leaf == "ProcessStartInfo":
                        psi_vars.add(v_name)
                        if cs_psi_is_unsafe(rhs, src):
                            psi_unsafe_vars.add(v_name)
                    elif t_leaf in cs_unsafe_deser_types:
                        deser_vars.add(v_name)
                elif lhs.type == "member_access_expression":
                    expr_n = lhs.child_by_field_name("expression")
                    name_n = lhs.child_by_field_name("name")
                    if expr_n and name_n and expr_n.type == "identifier":
                        v_name = node_text(expr_n, src).strip()
                        prop = node_text(name_n, src).strip()
                        if prop == "FileName":
                            fn_txt = strip_quotes(node_text(rhs, src)).lower()
                            psi_file_is_shell_or_dyn[v_name] = (
                                fn_txt in cs_shell_binaries or not is_const_expr(rhs, "csharp")
                            )
                        elif prop == "Arguments" and not is_const_expr(rhs, "csharp"):
                            psi_has_dyn_args.add(v_name)

    for v_name in psi_has_dyn_args & psi_vars:
        if psi_file_is_shell_or_dyn.get(v_name, True):
            psi_unsafe_vars.add(v_name)

    for node in walk(root):
        if node.type == "invocation_expression":
            func = node.child_by_field_name("function")
            if func and func.type == "member_access_expression":
                expr_n = func.child_by_field_name("expression")
                name_n = func.child_by_field_name("name")
                if (
                    expr_n
                    and name_n
                    and expr_n.type == "identifier"
                    and node_text(name_n, src) in {"Deserialize", "UnsafeDeserialize"}
                ):
                    recv_name = node_text(expr_n, src).strip()
                    if recv_name in deser_vars:
                        deser_called_vars.add(recv_name)

    for node in walk(root):
        line = node.start_point.row + 1
        if node.type == "invocation_expression":
            func = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if not func or not args_node:
                continue
            args = cs_unwrap_args(args_node)
            func_text = node_text(func, src)
            method_name = ""
            expr_node: Node | None = None
            if func.type == "member_access_expression":
                expr_node = func.child_by_field_name("expression")
                name_n = func.child_by_field_name("name")
                if name_n is not None:
                    if name_n.type == "generic_name" and name_n.named_children:
                        method_name = node_text(name_n.named_children[0], src)
                    else:
                        method_name = node_text(name_n, src)

            # 1. EF Core FromSqlRaw / ExecuteSqlRaw dynamic SQLi
            if method_name in cs_sql_raw_methods and args:
                if is_dynamic_string_expr(args[0], "csharp", src, dyn_vars):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-csharp-sqli-ef-raw",
                        title=f"C# SQL injection via dynamic {method_name}()",
                        title_zh=f"C# AST 检出 {method_name}() 动态插值/拼接 SQL 注入",
                        cwe_id="CWE-89",
                        severity="critical",
                        category="sqli",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Use FromSqlInterpolated/FromSql or pass a constant SQL string with {0} placeholders.",
                    )

            # 2. Process.Start shell injection
            if func_text in {"Process.Start", "System.Diagnostics.Process.Start"} and args:
                is_cmdi = False
                if len(args) >= 2:
                    arg0_txt = strip_quotes(node_text(args[0], src)).lower()
                    is_array_arg = args[1].type in {
                        "array_creation_expression",
                        "implicit_array_creation_expression",
                        "collection_expression",
                    }
                    if (
                        not is_array_arg
                        and (arg0_txt in cs_shell_binaries or not is_const_expr(args[0], "csharp"))
                        and not is_const_expr(args[1], "csharp")
                    ):
                        is_cmdi = True
                elif len(args) == 1:
                    arg0 = args[0]
                    if arg0.type == "object_creation_expression":
                        t_node = arg0.child_by_field_name("type")
                        t_leaf = node_text(t_node, src).rsplit(".", 1)[-1] if t_node else ""
                        if t_leaf == "ProcessStartInfo" and cs_psi_is_unsafe(arg0, src):
                            is_cmdi = True
                    elif arg0.type == "identifier" and node_text(arg0, src).strip() in psi_vars:
                        is_cmdi = node_text(arg0, src).strip() in psi_unsafe_vars
                    elif not is_const_expr(arg0, "csharp"):
                        is_cmdi = True
                if is_cmdi:
                    emit(
                        out,
                        seen,
                        pattern_id="ast-csharp-cmdi-process-start",
                        title="C# command injection via Process.Start()",
                        title_zh="C# AST 检出 Process.Start() 动态命令注入",
                        cwe_id="CWE-78",
                        severity="critical",
                        category="cmdi",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Set UseShellExecute = false, invoke a fixed executable, and pass discrete ArgumentList entries.",
                    )

            # 3a. BinaryFormatter / LosFormatter / NetDataContractSerializer .Deserialize()
            if method_name in {"Deserialize", "UnsafeDeserialize"} and expr_node is not None:
                is_unsafe_recv = False
                if expr_node.type == "object_creation_expression":
                    t_node = expr_node.child_by_field_name("type")
                    t_leaf = node_text(t_node, src).rsplit(".", 1)[-1] if t_node else ""
                    is_unsafe_recv = t_leaf in cs_unsafe_deser_types
                elif expr_node.type == "identifier":
                    is_unsafe_recv = node_text(expr_node, src).strip() in deser_vars
                if is_unsafe_recv:
                    emit(
                        out,
                        seen,
                        pattern_id="ast-csharp-deser-unsafe-formatter",
                        title="C# unsafe polymorphic deserialization via BinaryFormatter/LosFormatter/NetDataContractSerializer",
                        title_zh="C# AST 检出 BinaryFormatter/LosFormatter/NetDataContractSerializer 不安全反序列化",
                        cwe_id="CWE-502",
                        severity="critical",
                        category="deserialization",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Replace legacy binary formatters with System.Text.Json.JsonSerializer and explicit DTOs.",
                    )

        elif node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            if type_node is None:
                continue
            type_leaf = node_text(type_node, src).rsplit(".", 1)[-1]

            # 3b. Direct instantiation without tracked .Deserialize() call
            if type_leaf in cs_unsafe_deser_types:
                parent = node.parent
                if (
                    parent is not None
                    and parent.type == "member_access_expression"
                    and parent.parent is not None
                    and parent.parent.type == "invocation_expression"
                ):
                    continue
                if parent is not None and parent.type == "variable_declarator":
                    name_n = parent.child_by_field_name("name")
                    if name_n and node_text(name_n, src).strip() in deser_called_vars:
                        continue
                emit(
                    out,
                    seen,
                    pattern_id="ast-csharp-deser-unsafe-formatter",
                    title=f"C# unsafe deserialization via {type_leaf}",
                    title_zh=f"C# AST 检出 {type_leaf} 不安全反序列化",
                    cwe_id="CWE-502",
                    severity="critical",
                    category="deserialization",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Replace legacy binary formatters with System.Text.Json.JsonSerializer and explicit DTOs.",
                )

            # 4. XmlTextReader without DtdProcessing.Prohibit
            elif type_leaf == "XmlTextReader" and not (
                cs_xml_reader_hardened(node, src, scope_dtd)
                if cs_xml_reader_hardened is _cs_xml_reader_hardened
                else cs_xml_reader_hardened(node, src)
            ):
                emit(
                    out,
                    seen,
                    pattern_id="ast-csharp-xxe-xmltextreader",
                    title="C# XXE risk via XmlTextReader without DtdProcessing.Prohibit",
                    title_zh="C# AST 检出 XmlTextReader 未设置 DtdProcessing.Prohibit (XXE)",
                    cwe_id="CWE-611",
                    severity="high",
                    category="xxe",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Set DtdProcessing = DtdProcessing.Prohibit and XmlResolver = null, or use XmlReader.Create().",
                )
