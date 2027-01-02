"""Go, C/C++, and Rust Tree-sitter structural AST security scanners."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from . import _ar_attr
from .common import (
    _collect_dynamic_vars,
    _emit,
    _is_const_expr,
    _is_dynamic_string_expr,
    _is_plain_string_literal,
    _node_text,
    _strip_quotes,
    _walk,
)
from .constants import (
    _C_CMD_FUNCS,
    _C_FORMAT_FUNCS,
    _C_UNSAFE_COPY_FUNCS,
    _GO_HTML_SANITIZE_RE,
    _RS_SQLX_CALLS,
    _RS_UNSAFE_CALLS,
    _SHELL_BINARIES,
    _SHELL_FLAGS,
    _SQL_METHODS_GO,
    _SQL_METHODS_GO_CTX,
)


def _scan_go(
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
    sql_methods_go = _ar_attr("_SQL_METHODS_GO", _SQL_METHODS_GO)
    sql_methods_go_ctx = _ar_attr("_SQL_METHODS_GO_CTX", _SQL_METHODS_GO_CTX)
    go_html_sanitize_re = _ar_attr("_GO_HTML_SANITIZE_RE", _GO_HTML_SANITIZE_RE)
    shell_binaries = _ar_attr("_SHELL_BINARIES", _SHELL_BINARIES)
    shell_flags = _ar_attr("_SHELL_FLAGS", _SHELL_FLAGS)

    dyn_vars = collect_dynamic_vars(root, "go", src)
    html_tpl_aliases: set[str] = set()
    has_text_tpl = False
    for node in walk(root):
        if node.type == "import_spec":
            path_node = node.child_by_field_name("path")
            if path_node is not None:
                pkg_path = strip_quotes(node_text(path_node, src))
                if pkg_path == "html/template":
                    alias_node = node.child_by_field_name("name")
                    alias = node_text(alias_node, src) if alias_node else "template"
                    html_tpl_aliases.add(alias)
                elif pkg_path == "text/template":
                    has_text_tpl = True
    if not html_tpl_aliases and not has_text_tpl:
        html_tpl_aliases.add("template")

    for node in walk(root):
        if node.type != "call_expression":
            continue
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if not func or not args_node:
            continue
        line = node.start_point.row + 1
        func_text = node_text(func, src)
        args = [c for c in args_node.named_children if c.type != "comment"]

        if func.type == "selector_expression":
            operand = func.child_by_field_name("operand")
            field = func.child_by_field_name("field")
            method = node_text(field, src) if field else ""
            operand_txt = node_text(operand, src) if operand else ""
            sql_idx = 1 if method in sql_methods_go_ctx else (0 if method in sql_methods_go else -1)
            if sql_idx >= 0 and len(args) > sql_idx:
                if is_dynamic_string_expr(args[sql_idx], "go", src, dyn_vars):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-go-sqli-dynamic-query",
                        title=f"Go SQL injection via dynamic db.{method}()",
                        title_zh=f"Go AST 检出 db.{method}() 动态拼接 SQL 注入",
                        cwe_id="CWE-89",
                        severity="critical",
                        category="sqli",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Pass dynamic values as placeholder arguments to QueryContext/ExecContext.",
                    )

            if (
                operand_txt in html_tpl_aliases
                and method in {"HTML", "JS", "URL", "CSS"}
                and args
                and not is_const_expr(args[0], "go")
                and not go_html_sanitize_re.search(node_text(args[0], src))
            ):
                emit(
                    out,
                    seen,
                    pattern_id="ast-go-xss-template-html",
                    title=f"Go XSS via non-literal html/template.{method}() bypass",
                    title_zh=f"Go AST 检出 template.{method}() 传入非字面量绕过转义 XSS",
                    cwe_id="CWE-79",
                    severity="high",
                    category="xss",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Pass plain strings to html/template auto-escaping or sanitize with bluemonday before casting.",
                )

        if func_text in {"exec.Command", "exec.CommandContext"}:
            offset = 1 if func_text.endswith("Context") else 0
            if len(args) >= offset + 3:
                shell = strip_quotes(node_text(args[offset], src))
                flag = strip_quotes(node_text(args[offset + 1], src))
                cmd_arg = args[offset + 2]
                if (
                    shell in shell_binaries
                    and flag in shell_flags
                    and not is_const_expr(cmd_arg, "go")
                ):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-go-cmdi-exec-shell",
                        title="Go command injection via exec.Command shell wrapper",
                        title_zh="Go AST 检出 exec.Command 调用 Shell 动态命令注入",
                        cwe_id="CWE-78",
                        severity="critical",
                        category="cmdi",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Invoke the target binary directly with discrete arguments instead of sh -c.",
                    )


def _scan_c_cpp(
    root: Node,
    src: bytes,
    lang: str,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    emit = _ar_attr("_emit", _emit)
    walk = _ar_attr("_walk", _walk)
    node_text = _ar_attr("_node_text", _node_text)
    is_plain_string_literal = _ar_attr("_is_plain_string_literal", _is_plain_string_literal)
    is_const_expr = _ar_attr("_is_const_expr", _is_const_expr)
    c_unsafe_copy_funcs = _ar_attr("_C_UNSAFE_COPY_FUNCS", _C_UNSAFE_COPY_FUNCS)
    c_format_funcs = _ar_attr("_C_FORMAT_FUNCS", _C_FORMAT_FUNCS)
    c_cmd_funcs = _ar_attr("_C_CMD_FUNCS", _C_CMD_FUNCS)

    for node in walk(root):
        if node.type != "call_expression":
            continue
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if not func or not args_node:
            continue
        fname = node_text(func, src).rsplit("::", 1)[-1]
        args = [c for c in args_node.named_children if c.type != "comment"]
        line = node.start_point.row + 1

        if fname in c_unsafe_copy_funcs:
            emit(
                out,
                seen,
                pattern_id=f"ast-{lang}-unsafe-{fname}",
                title=f"C/C++ unsafe unbounded function call: {fname}()",
                title_zh=f"C/C++ AST 检出无边界内存拷贝函数 {fname}()",
                cwe_id="CWE-120",
                severity="critical",
                category="memory_safety",
                file_path=file_path,
                line=line,
                lines=lines,
                remediation="Replace with bounded alternatives (snprintf, strlcpy/strlcat, fgets, or std::string).",
            )
        elif fname in c_format_funcs:
            fmt_idx = c_format_funcs[fname]
            if len(args) > fmt_idx and not is_plain_string_literal(args[fmt_idx], lang):
                emit(
                    out,
                    seen,
                    pattern_id="ast-c-format-string",
                    title=f"C/C++ uncontrolled format string in {fname}()",
                    title_zh=f"C/C++ AST 检出 {fname}() 非字面量格式化字符串漏洞",
                    cwe_id="CWE-134",
                    severity="high",
                    category="memory_safety",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation='Pass a constant literal format string such as printf("%s", msg).',
                )
        elif fname in c_cmd_funcs and args and not is_const_expr(args[0], lang):
            emit(
                out,
                seen,
                pattern_id="ast-c-cmdi-system",
                title=f"C/C++ command injection via {fname}()",
                title_zh=f"C/C++ AST 检出 {fname}() 动态命令注入",
                cwe_id="CWE-78",
                severity="critical",
                category="cmdi",
                file_path=file_path,
                line=line,
                lines=lines,
                remediation="Replace system()/popen() with execve()/posix_spawn() using fixed absolute path and argv.",
            )


def _scan_rust(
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
    rs_unsafe_calls = _ar_attr("_RS_UNSAFE_CALLS", _RS_UNSAFE_CALLS)
    rs_sqlx_calls = _ar_attr("_RS_SQLX_CALLS", _RS_SQLX_CALLS)

    dyn_vars = collect_dynamic_vars(root, "rust", src)
    unsafe_end = -1
    # 1. Inspect unsafe blocks for transmute / from_raw_parts / raw pointer deref
    for node in walk(root):
        if node.type == "unsafe_block":
            if node.start_byte < unsafe_end:
                continue
            unsafe_end = node.end_byte
            for inner in walk(node):
                line = inner.start_point.row + 1
                if inner.type == "call_expression":
                    func = inner.child_by_field_name("function")
                    if not func:
                        continue
                    ftext = node_text(func, src).split("::<", 1)[0]
                    leaf = ftext.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
                    if leaf in rs_unsafe_calls:
                        emit(
                            out,
                            seen,
                            pattern_id=f"ast-rs-unsafe-{leaf}",
                            title=f"Rust unsafe operation: {leaf}()",
                            title_zh=f"Rust AST 检出 unsafe 块内高危操作 {leaf}()",
                            cwe_id="CWE-119",
                            severity="high",
                            category="memory_safety",
                            file_path=file_path,
                            line=line,
                            lines=lines,
                            remediation="Document and enforce strict safety invariants (alignment, bounds, lifetime) or use safe abstractions.",
                        )
                elif inner.type == "unary_expression":
                    raw_op = src[inner.start_byte : inner.start_byte + 1]
                    if raw_op == b"*":
                        emit(
                            out,
                            seen,
                            pattern_id="ast-rs-unsafe-raw-deref",
                            title="Rust unsafe raw pointer dereference",
                            title_zh="Rust AST 检出 unsafe 块内裸指针解引用",
                            cwe_id="CWE-119",
                            severity="high",
                            category="memory_safety",
                            file_path=file_path,
                            line=line,
                            lines=lines,
                            remediation="Validate non-null, alignment, initialization, and aliasing invariants before dereferencing raw pointers.",
                        )

        elif node.type == "call_expression":
            func = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if not func or not args_node:
                continue
            line = node.start_point.row + 1
            ftext = node_text(func, src).split("::<", 1)[0]
            args = [c for c in args_node.named_children if c.type != "comment"]

            # sqlx::query with format! / dynamic string
            if ftext in rs_sqlx_calls and args:
                if is_dynamic_string_expr(args[0], "rust", src, dyn_vars):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-rs-sqli-sqlx-format",
                        title="Rust SQL injection via dynamic sqlx query string",
                        title_zh="Rust AST 检出 sqlx::query 动态 format! SQL 注入",
                        cwe_id="CWE-89",
                        severity="critical",
                        category="sqli",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Use sqlx::query with bound parameters (.bind(val)) instead of format!.",
                    )

            # Command::new("sh").arg("-c").arg(non_const)
            if func.type == "field_expression" and args:
                field = func.child_by_field_name("field")
                if field and node_text(field, src) == "arg" and not is_const_expr(args[0], "rust"):
                    chain_text = node_text(func, src)
                    if re.search(
                        r"""Command::new\s*\(\s*["'](?:/bin/)?(?:ba)?sh|cmd(?:\.exe)?["']""",
                        chain_text,
                    ) and re.search(r"""\.arg\s*\(\s*["'](?:-c|/c)["']\s*\)""", chain_text):
                        emit(
                            out,
                            seen,
                            pattern_id="ast-rs-cmdi-shell",
                            title="Rust command injection via Command shell -c wrapper",
                            title_zh="Rust AST 检出 Command 调用 sh -c 动态命令注入",
                            cwe_id="CWE-78",
                            severity="critical",
                            category="cmdi",
                            file_path=file_path,
                            line=line,
                            lines=lines,
                            remediation="Execute the target binary directly via Command::new(bin).args([...]) without a shell wrapper.",
                        )
