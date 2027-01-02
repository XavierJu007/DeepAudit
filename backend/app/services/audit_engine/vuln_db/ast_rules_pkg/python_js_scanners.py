"""Python and JavaScript/TypeScript Tree-sitter structural AST scanners."""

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
    _node_text,
    _strip_quotes,
    _walk,
)
from .constants import (
    _JS_CHILD_PROCESS_IMPORT_RE,
    _JS_HTML_SANITIZE_RE,
    _JS_VM_IMPORT_RE,
    _JS_VM_RUN_METHODS,
    _PY_JINJA2_IMPORT_RE,
    _PY_SAFE_LOADERS,
    _PY_SUBPROCESS_FUNCS,
    _PY_UNSAFE_DESER,
    _SQL_METHODS_JS,
    _SQL_METHODS_PY,
)


def _scan_python(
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
    py_jinja2_import_re = _ar_attr("_PY_JINJA2_IMPORT_RE", _PY_JINJA2_IMPORT_RE)
    sql_methods_py = _ar_attr("_SQL_METHODS_PY", _SQL_METHODS_PY)
    py_subprocess_funcs = _ar_attr("_PY_SUBPROCESS_FUNCS", _PY_SUBPROCESS_FUNCS)
    py_unsafe_deser = _ar_attr("_PY_UNSAFE_DESER", _PY_UNSAFE_DESER)
    py_safe_loaders = _ar_attr("_PY_SAFE_LOADERS", _PY_SAFE_LOADERS)

    imports_jinja2 = bool(py_jinja2_import_re.search(src.decode("utf-8", errors="ignore")))
    dyn_vars = collect_dynamic_vars(root, "python", src)
    for node in walk(root):
        if node.type != "call":
            continue
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if not func or not args_node:
            continue
        line = node.start_point.row + 1
        func_text = node_text(func, src)
        pos_args: list[Node] = []
        kw_args: dict[str, Node] = {}
        for child in args_node.named_children:
            if child.type == "comment":
                continue
            if child.type == "keyword_argument":
                k = child.child_by_field_name("name")
                v = child.child_by_field_name("value")
                if k and v:
                    kw_args[node_text(k, src)] = v
            else:
                pos_args.append(child)

        method_name = func_text.rsplit(".", 1)[-1] if func.type == "attribute" else func_text

        # SQL injection
        if func.type == "attribute" and method_name in sql_methods_py and pos_args:
            if is_dynamic_string_expr(pos_args[0], "python", src, dyn_vars):
                emit(
                    out,
                    seen,
                    pattern_id="ast-py-sqli-dynamic-execute",
                    title="Python SQL injection via dynamic query construction",
                    title_zh="Python AST 检出动态拼接 SQL 执行注入",
                    cwe_id="CWE-89",
                    severity="critical",
                    category="sqli",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Pass user inputs strictly as bound query parameters instead of string interpolation.",
                )

        # subprocess shell=True with non-const command
        if (
            func.type == "attribute"
            and func_text.startswith("subprocess.")
            and method_name in py_subprocess_funcs
        ) or (func.type == "identifier" and func_text == "Popen"):
            shell_val = kw_args.get("shell")
            cmd_arg = pos_args[0] if pos_args else kw_args.get("args")
            if (
                shell_val is not None
                and shell_val.type == "true"
                and cmd_arg is not None
                and not is_const_expr(cmd_arg, "python")
            ):
                emit(
                    out,
                    seen,
                    pattern_id="ast-py-cmdi-shell-true",
                    title="Python command injection via subprocess shell=True",
                    title_zh="Python AST 检出 subprocess shell=True 动态命令注入",
                    cwe_id="CWE-78",
                    severity="critical",
                    category="cmdi",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Pass command arguments as a list with shell=False.",
                )

        # eval / exec with non-const arg
        if func.type == "identifier" and func_text in {"eval", "exec"} and pos_args:
            if not is_const_expr(pos_args[0], "python"):
                emit(
                    out,
                    seen,
                    pattern_id="ast-py-code-eval-exec",
                    title=f"Python arbitrary code execution via {func_text}()",
                    title_zh=f"Python AST 检出 {func_text}() 动态代码执行",
                    cwe_id="CWE-94",
                    severity="critical",
                    category="code_injection",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Replace eval/exec on dynamic input with ast.literal_eval() or a strict allow-list.",
                )

        # pickle / marshal unsafe deserialization
        if func_text in py_unsafe_deser:
            emit(
                out,
                seen,
                pattern_id="ast-py-deser-pickle",
                title=f"Python unsafe deserialization via {func_text}()",
                title_zh=f"Python AST 检出 {func_text}() 不安全反序列化",
                cwe_id="CWE-502",
                severity="critical",
                category="deserialization",
                file_path=file_path,
                line=line,
                lines=lines,
                remediation="Use JSON or schema-validated serialization instead of pickle/marshal.",
            )

        # yaml.load without SafeLoader
        if func_text in {"yaml.load", "yaml.unsafe_load", "yaml.full_load", "yaml.load_all"}:
            loader = kw_args.get("Loader")
            if loader is None and len(pos_args) >= 2:
                loader = pos_args[1]
            loader_leaf = node_text(loader, src).rsplit(".", 1)[-1] if loader is not None else ""
            if (
                func_text in {"yaml.unsafe_load", "yaml.full_load"}
                or loader_leaf not in py_safe_loaders
            ):
                emit(
                    out,
                    seen,
                    pattern_id="ast-py-deser-yaml-unsafe",
                    title="Python unsafe YAML deserialization without SafeLoader",
                    title_zh="Python AST 检出未使用 SafeLoader 的 yaml.load",
                    cwe_id="CWE-502",
                    severity="critical",
                    category="deserialization",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                )

        # render_template_string SSTI
        if method_name == "render_template_string" and pos_args:
            if not is_const_expr(pos_args[0], "python"):
                emit(
                    out,
                    seen,
                    pattern_id="ast-py-ssti-template-string",
                    title="Python SSTI via render_template_string with dynamic input",
                    title_zh="Python AST 检出 render_template_string 动态模板注入",
                    cwe_id="CWE-1336",
                    severity="critical",
                    category="ssti",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Render static template files and bind user inputs as context variables.",
                )

        # jinja2.Template(var) SSTI
        if func_text == "jinja2.Template" or (
            imports_jinja2 and func.type == "identifier" and func_text == "Template"
        ):
            tpl_arg = pos_args[0] if pos_args else kw_args.get("source")
            if tpl_arg is not None and not is_const_expr(tpl_arg, "python"):
                emit(
                    out,
                    seen,
                    pattern_id="ast-py-ssti-jinja2-template",
                    title="Python SSTI via jinja2.Template() with dynamic template",
                    title_zh="Python AST 检出 jinja2.Template() 动态模板注入",
                    cwe_id="CWE-1336",
                    severity="critical",
                    category="ssti",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Render static template files via FileSystemLoader or use jinja2.sandbox.SandboxedEnvironment.",
                )


def _scan_js_ts(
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
    js_cp_import_re = _ar_attr("_JS_CHILD_PROCESS_IMPORT_RE", _JS_CHILD_PROCESS_IMPORT_RE)
    js_vm_import_re = _ar_attr("_JS_VM_IMPORT_RE", _JS_VM_IMPORT_RE)
    js_html_sanitize_re = _ar_attr("_JS_HTML_SANITIZE_RE", _JS_HTML_SANITIZE_RE)
    js_vm_run_methods = _ar_attr("_JS_VM_RUN_METHODS", _JS_VM_RUN_METHODS)
    sql_methods_js = _ar_attr("_SQL_METHODS_JS", _SQL_METHODS_JS)

    lang = "javascript"
    source_text = src.decode("utf-8", errors="ignore")
    imports_cp = bool(js_cp_import_re.search(source_text))
    imports_vm = bool(js_vm_import_re.search(source_text))
    dyn_vars = collect_dynamic_vars(root, lang, src)

    for node in walk(root):
        line = node.start_point.row + 1
        if node.type == "call_expression":
            func = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if not func or not args_node:
                continue
            args = [c for c in args_node.named_children if c.type != "comment"]
            func_text = node_text(func, src)
            prop_node = (
                func.child_by_field_name("property") if func.type == "member_expression" else None
            )
            obj_node = (
                func.child_by_field_name("object") if func.type == "member_expression" else None
            )
            method_name = node_text(prop_node, src) if prop_node else ""
            obj_text = node_text(obj_node, src) if obj_node else ""

            # SQL query / execute
            if func.type == "member_expression" and method_name in sql_methods_js and args:
                if is_dynamic_string_expr(args[0], lang, src, dyn_vars):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-js-sqli-dynamic-query",
                        title="JS/TS SQL injection via dynamic query string",
                        title_zh="JS/TS AST 检出动态拼接/模板字符串 SQL 注入",
                        cwe_id="CWE-89",
                        severity="critical",
                        category="sqli",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Use parameterized query placeholders ($1, ?) with a separate parameter array.",
                    )

            # child_process.exec / execSync
            is_cp_exec = (
                func_text
                in {
                    "child_process.exec",
                    "child_process.execSync",
                    "cp.exec",
                    "cp.execSync",
                }
                or (imports_cp and func.type == "identifier" and func_text in {"exec", "execSync"})
                or (
                    func.type == "member_expression"
                    and method_name in {"exec", "execSync"}
                    and bool(
                        re.search(
                            r"""require\s*\(\s*["'](?:node:)?child_process["']\s*\)""",
                            obj_text,
                        )
                    )
                )
            )
            if is_cp_exec and args and not is_const_expr(args[0], lang):
                emit(
                    out,
                    seen,
                    pattern_id="ast-js-cmdi-exec",
                    title=f"JS/TS command injection via {func_text}()",
                    title_zh=f"JS/TS AST 检出 {func_text}() 动态命令注入",
                    cwe_id="CWE-78",
                    severity="critical",
                    category="cmdi",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Replace exec/execSync with execFile/spawn using an argument array and shell: false.",
                )

            # eval
            if func.type == "identifier" and func_text == "eval" and args:
                if not is_const_expr(args[0], lang):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-js-code-eval",
                        title="JS/TS dynamic code execution via eval()",
                        title_zh="JS/TS AST 检出 eval() 动态代码执行",
                        cwe_id="CWE-94",
                        severity="critical",
                        category="code_injection",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Avoid eval() on dynamic input; use JSON.parse() or a safe allow-list dispatcher.",
                    )

            # vm.runInNewContext / runInThisContext / runInContext
            is_vm_run = (
                func.type == "member_expression"
                and method_name in js_vm_run_methods
                and (
                    obj_text == "vm"
                    or bool(re.search(r"""require\s*\(\s*["'](?:node:)?vm["']\s*\)""", obj_text))
                )
            ) or (imports_vm and func.type == "identifier" and func_text in js_vm_run_methods)
            if is_vm_run and args and not is_const_expr(args[0], lang):
                emit(
                    out,
                    seen,
                    pattern_id="ast-js-code-vm-run",
                    title=f"JS/TS dynamic code execution via {func_text}()",
                    title_zh=f"JS/TS AST 检出 {func_text}() 动态代码沙箱逃逸风险",
                    cwe_id="CWE-94",
                    severity="critical",
                    category="code_injection",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Do not evaluate untrusted code in Node.js vm contexts; use structured data parsers.",
                )

        elif node.type == "new_expression":
            ctor = node.child_by_field_name("constructor")
            args_node = node.child_by_field_name("arguments")
            if ctor and node_text(ctor, src) == "Function" and args_node:
                args = [c for c in args_node.named_children if c.type != "comment"]
                if args and any(not is_const_expr(a, lang) for a in args):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-js-code-new-function",
                        title="JS/TS dynamic code execution via new Function()",
                        title_zh="JS/TS AST 检出 new Function() 动态代码执行",
                        cwe_id="CWE-94",
                        severity="critical",
                        category="code_injection",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Eliminate new Function() with dynamic code strings.",
                    )

        elif node.type in {"assignment_expression", "augmented_assignment_expression"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs and rhs and lhs.type == "member_expression":
                prop = lhs.child_by_field_name("property")
                if prop and node_text(prop, src) in {"innerHTML", "outerHTML"}:
                    if not is_const_expr(rhs, lang) and not js_html_sanitize_re.search(
                        node_text(rhs, src)
                    ):
                        emit(
                            out,
                            seen,
                            pattern_id="ast-js-xss-innerhtml",
                            title="JS/TS DOM XSS via non-constant innerHTML assignment",
                            title_zh="JS/TS AST 检出 innerHTML 动态赋值 XSS",
                            cwe_id="CWE-79",
                            severity="high",
                            category="xss",
                            file_path=file_path,
                            line=line,
                            lines=lines,
                            remediation="Use textContent or sanitize HTML via DOMPurify.sanitize() before assignment.",
                        )

        elif node.type == "jsx_attribute":
            named = node.named_children
            if len(named) >= 2 and node_text(named[0], src) == "dangerouslySetInnerHTML":
                value_node = named[1]
                # Look for __html property value inside object literal without descending into nested JSX.
                html_val: Node | None = None
                stack = [value_node]
                while stack:
                    sub = stack.pop()
                    if sub.type == "pair":
                        k = sub.child_by_field_name("key")
                        v = sub.child_by_field_name("value")
                        if k and v and strip_quotes(node_text(k, src)) == "__html":
                            html_val = v
                            break
                    if sub.type not in {
                        "jsx_element",
                        "jsx_self_closing_element",
                        "jsx_fragment",
                    }:
                        children = sub.named_children
                        for idx in range(len(children) - 1, -1, -1):
                            stack.append(children[idx])
                if (
                    html_val is not None
                    and not is_const_expr(html_val, lang)
                    and not js_html_sanitize_re.search(node_text(html_val, src))
                ):
                    emit(
                        out,
                        seen,
                        pattern_id="ast-js-xss-dangerously-set-innerhtml",
                        title="React XSS via non-constant dangerouslySetInnerHTML",
                        title_zh="React AST 检出 dangerouslySetInnerHTML 动态渲染 XSS",
                        cwe_id="CWE-79",
                        severity="high",
                        category="xss",
                        file_path=file_path,
                        line=line,
                        lines=lines,
                        remediation="Render structured JSX or sanitize the __html payload with DOMPurify.sanitize().",
                    )
