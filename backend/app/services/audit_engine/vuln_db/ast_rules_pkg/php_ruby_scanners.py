"""PHP and Ruby Tree-sitter structural AST security scanners."""

from __future__ import annotations

from typing import Any

from tree_sitter import Node

from . import _ar_attr
from .common import (
    _collect_dynamic_vars,
    _emit,
    _is_const_expr,
    _is_dynamic_string_expr,
    _node_text,
    _strip_quotes,
    _walk,
)
from .constants import (
    _PHP_ALLOWED_CLASSES_FALSE_RE,
    _PHP_CMD_FUNCS,
    _RB_DESER_RECEIVERS,
    _RB_EVAL_METHODS,
    _SHELL_BINARIES,
    _SHELL_FLAGS,
)


def _scan_php(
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
    is_const_expr = _ar_attr("_is_const_expr", _is_const_expr)
    is_dynamic_string_expr = _ar_attr("_is_dynamic_string_expr", _is_dynamic_string_expr)
    collect_dynamic_vars = _ar_attr("_collect_dynamic_vars", _collect_dynamic_vars)
    php_cmd_funcs = _ar_attr("_PHP_CMD_FUNCS", _PHP_CMD_FUNCS)
    php_allowed_classes_false_re = _ar_attr(
        "_PHP_ALLOWED_CLASSES_FALSE_RE", _PHP_ALLOWED_CLASSES_FALSE_RE
    )

    dyn_vars = collect_dynamic_vars(root, "php", src)
    for node in walk(root):
        line = node.start_point.row + 1
        if node.type == "function_call_expression":
            name_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if not name_node or not args_node:
                continue
            fname = node_text(name_node, src).lstrip("\\").lower()
            args = [c for c in args_node.named_children if c.type == "argument"]

            if fname == "mysqli_query" and len(args) >= 2:
                if is_dynamic_string_expr(args[1], "php", src, dyn_vars):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-php-sqli-mysqli-query",
                        title="PHP SQL injection via dynamic mysqli_query()",
                        title_zh="PHP AST 检出 mysqli_query() 动态 SQL 注入",
                        cwe_id="CWE-89",
                        severity="critical",
                        category="sqli",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Use mysqli_prepare() with bind_param() instead of string interpolation.",
                    )
            elif fname in php_cmd_funcs and args and not is_const_expr(args[0], "php"):
                emit(
                    out,
                    seen,
                    pattern_id="ast-php-cmdi-exec",
                    title=f"PHP command injection via {fname}()",
                    title_zh=f"PHP AST 检出 {fname}() 动态命令注入",
                    cwe_id="CWE-78",
                    severity="critical",
                    category="cmdi",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Avoid shell execution or validate allow-listed args and wrap with escapeshellarg().",
                )
            elif fname == "eval" and args and not is_const_expr(args[0], "php"):
                emit(
                    out,
                    seen,
                    pattern_id="ast-php-code-eval",
                    title="PHP arbitrary code execution via eval()",
                    title_zh="PHP AST 检出 eval() 动态代码执行",
                    cwe_id="CWE-94",
                    severity="critical",
                    category="code_injection",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Remove eval() on dynamic input and use safe structured dispatch.",
                )
            elif fname == "unserialize" and args and not is_const_expr(args[0], "php"):
                safe_opts = len(args) >= 2 and bool(
                    php_allowed_classes_false_re.search(node_text(args[1], src))
                )
                if not safe_opts:
                    emit(
                        out,
                        seen,
                        pattern_id="ast-php-deser-unserialize",
                        title="PHP unsafe deserialization via unserialize()",
                        title_zh="PHP AST 检出 unserialize() 不安全反序列化",
                        cwe_id="CWE-502",
                        severity="critical",
                        category="deserialization",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Use json_decode() or pass ['allowed_classes' => false] to unserialize().",
                    )

        elif node.type in {"member_call_expression", "scoped_call_expression"}:
            name_node = node.child_by_field_name("name")
            args_node = node.child_by_field_name("arguments")
            if not name_node or not args_node:
                continue
            method = node_text(name_node, src).lower()
            args = [c for c in args_node.named_children if c.type == "argument"]
            if method == "query" and args and is_dynamic_string_expr(args[0], "php", src, dyn_vars):
                emit(
                    out,
                    seen,
                    pattern_id="ast-php-sqli-pdo-query",
                    title="PHP SQL injection via dynamic PDO/DB query()",
                    title_zh="PHP AST 检出 PDO::query() 动态 SQL 注入",
                    cwe_id="CWE-89",
                    severity="critical",
                    category="sqli",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Use PDO prepared statements with bound parameters.",
                )


def _rb_array_is_shell_cmd(arr_node: Node, src: bytes) -> bool:
    strip_quotes = _ar_attr("_strip_quotes", _strip_quotes)
    node_text = _ar_attr("_node_text", _node_text)
    is_const_expr = _ar_attr("_is_const_expr", _is_const_expr)
    shell_binaries = _ar_attr("_SHELL_BINARIES", _SHELL_BINARIES)
    shell_flags = _ar_attr("_SHELL_FLAGS", _SHELL_FLAGS)

    elems = [c for c in arr_node.named_children if c.type != "comment"]
    return (
        len(elems) >= 3
        and strip_quotes(node_text(elems[0], src)) in shell_binaries
        and strip_quotes(node_text(elems[1], src)) in shell_flags
        and not is_const_expr(elems[2], "ruby")
    )


def _scan_ruby(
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
    rb_array_is_shell_cmd = _ar_attr("_rb_array_is_shell_cmd", _rb_array_is_shell_cmd)
    rb_eval_methods = _ar_attr("_RB_EVAL_METHODS", _RB_EVAL_METHODS)
    rb_deser_receivers = _ar_attr("_RB_DESER_RECEIVERS", _RB_DESER_RECEIVERS)
    shell_binaries = _ar_attr("_SHELL_BINARIES", _SHELL_BINARIES)
    shell_flags = _ar_attr("_SHELL_FLAGS", _SHELL_FLAGS)

    dyn_vars = collect_dynamic_vars(root, "ruby", src)
    for node in walk(root):
        if node.type != "call":
            continue
        method_node = node.child_by_field_name("method")
        args_node = node.child_by_field_name("arguments")
        if method_node is None or args_node is None:
            continue
        recv_node = node.child_by_field_name("receiver")
        recv_text = node_text(recv_node, src) if recv_node is not None else ""
        method_name = node_text(method_node, src)
        args = [c for c in args_node.named_children if c.type != "comment"]
        if not args:
            continue
        line = node.start_point.row + 1

        # 1. eval / instance_eval / class_eval dynamic
        if method_name in rb_eval_methods:
            is_target_eval = (
                recv_node is None
                or recv_text in {"Kernel", "TOPLEVEL_BINDING"}
                or method_name in {"instance_eval", "class_eval"}
            )
            if is_target_eval and not is_const_expr(args[0], "ruby"):
                emit(
                    out,
                    seen,
                    pattern_id="ast-ruby-code-eval",
                    title=f"Ruby arbitrary code execution via {method_name}()",
                    title_zh=f"Ruby AST 检出 {method_name}() 动态代码执行",
                    cwe_id="CWE-94",
                    severity="critical",
                    category="code_injection",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Avoid eval/instance_eval/class_eval on dynamic strings; use structured dispatch.",
                )

        # 2. system / Kernel.open / IO.popen command injection
        is_rb_cmdi = False
        if (recv_node is None or recv_text == "Kernel") and method_name == "system":
            cmd_args = args[1:] if args[0].type == "hash" and len(args) >= 2 else args
            if len(cmd_args) == 1:
                if cmd_args[0].type == "array":
                    is_rb_cmdi = rb_array_is_shell_cmd(cmd_args[0], src)
                elif not is_const_expr(cmd_args[0], "ruby"):
                    is_rb_cmdi = True
            elif len(cmd_args) >= 2:
                if cmd_args[0].type == "array":
                    is_rb_cmdi = (
                        len(cmd_args) >= 3
                        and bool(cmd_args[0].named_children)
                        and strip_quotes(node_text(cmd_args[0].named_children[0], src))
                        in shell_binaries
                        and strip_quotes(node_text(cmd_args[1], src)) in shell_flags
                        and not is_const_expr(cmd_args[2], "ruby")
                    )
                elif (
                    strip_quotes(node_text(cmd_args[0], src)) in shell_binaries
                    and strip_quotes(node_text(cmd_args[1], src)) in shell_flags
                    and len(cmd_args) >= 3
                    and not is_const_expr(cmd_args[2], "ruby")
                ) or not is_const_expr(cmd_args[0], "ruby"):
                    is_rb_cmdi = True
        elif recv_text == "Kernel" and method_name == "open":
            is_rb_cmdi = not is_const_expr(args[0], "ruby")
        elif recv_node is None and method_name == "open":
            arg0_raw = node_text(args[0], src).lstrip()
            is_rb_cmdi = not is_const_expr(args[0], "ruby") and arg0_raw.startswith(('"|', "'|"))
        elif recv_text == "IO" and method_name == "popen":
            cmd_args = args[1:] if args[0].type == "hash" and len(args) >= 2 else args
            if cmd_args[0].type == "array":
                is_rb_cmdi = rb_array_is_shell_cmd(cmd_args[0], src)
            elif not is_const_expr(cmd_args[0], "ruby"):
                is_rb_cmdi = True

        if is_rb_cmdi:
            emit(
                out,
                seen,
                pattern_id="ast-ruby-cmdi-exec",
                title=f"Ruby command injection via {recv_text + '.' if recv_text else ''}{method_name}()",
                title_zh=f"Ruby AST 检出 {method_name}() 动态命令注入",
                cwe_id="CWE-78",
                severity="critical",
                category="cmdi",
                file_path=file_path,
                line=line,
                lines=lines,
                remediation="Use multi-argument system(bin, arg) / IO.popen([bin, arg]) and File.open() instead of Kernel.open().",
            )

        # 3. Marshal.load / YAML.load unsafe deserialization
        if recv_text in rb_deser_receivers and method_name in {"load", "restore", "unsafe_load"}:
            has_permitted_classes = False
            if recv_text in {"YAML", "Psych"} and method_name == "load":
                for arg in args[1:]:
                    if arg.type == "pair":
                        k = arg.child_by_field_name("key")
                        if k and node_text(k, src).lstrip(":") == "permitted_classes":
                            has_permitted_classes = True
                    elif arg.type == "hash":
                        for child in arg.named_children:
                            if child.type == "pair":
                                k = child.child_by_field_name("key")
                                if k and node_text(k, src).lstrip(":") == "permitted_classes":
                                    has_permitted_classes = True
            if not has_permitted_classes and not is_const_expr(args[0], "ruby"):
                emit(
                    out,
                    seen,
                    pattern_id="ast-ruby-deser-unsafe",
                    title=f"Ruby unsafe deserialization via {recv_text}.{method_name}()",
                    title_zh=f"Ruby AST 检出 {recv_text}.{method_name}() 不安全反序列化",
                    cwe_id="CWE-502",
                    severity="critical",
                    category="deserialization",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Use JSON.parse() or YAML.safe_load() instead of Marshal.load/YAML.load.",
                )

        # 4. ActiveRecord .where interpolated/concatenated string SQLi
        if recv_node is not None and method_name == "where":
            sql_arg = args[0]
            if sql_arg.type == "array" and sql_arg.named_children:
                sql_arg = sql_arg.named_children[0]
            if is_dynamic_string_expr(sql_arg, "ruby", src, dyn_vars):
                emit(
                    out,
                    seen,
                    pattern_id="ast-ruby-sqli-activerecord-where",
                    title="Ruby ActiveRecord SQL injection via dynamic .where() clause",
                    title_zh="Ruby AST 检出 ActiveRecord .where() 动态插值/拼接 SQL 注入",
                    cwe_id="CWE-89",
                    severity="critical",
                    category="sqli",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Pass parameterized placeholders where('col = ?', val) or hash conditions where(col: val).",
                )
