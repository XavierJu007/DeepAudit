"""Zero-Docker Tree-sitter structural AST security rule engine."""

from __future__ import annotations

import re
import threading
from collections.abc import Iterator
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from tree_sitter import Node, Parser
from tree_sitter_language_pack import get_parser

AST_SUPPORTED_LANGUAGES: frozenset[str] = frozenset(
    {
        "python",
        "javascript",
        "typescript",
        "java",
        "kotlin",
        "go",
        "php",
        "c",
        "cpp",
        "rust",
    }
)

_MAX_SNIPPET_CHARS = 240
_SHELL_BINARIES = frozenset({"sh", "/bin/sh", "bash", "/bin/bash", "zsh", "cmd", "cmd.exe"})
_SHELL_FLAGS = frozenset({"-c", "/c"})
_SQL_METHODS_PY = frozenset({"execute", "executemany", "raw"})
_SQL_METHODS_JS = frozenset({"query", "execute"})
_SQL_METHODS_JVM = frozenset({"execute", "executeQuery", "executeUpdate", "executeLargeUpdate"})
_SQL_METHODS_GO = frozenset({"Query", "Exec", "QueryRow"})
_SQL_METHODS_GO_CTX = frozenset({"QueryContext", "ExecContext", "QueryRowContext"})
_PY_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_output", "check_call"})
_PY_UNSAFE_DESER = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "cPickle.load",
        "cPickle.loads",
        "_pickle.load",
        "_pickle.loads",
        "marshal.load",
        "marshal.loads",
    }
)
_PY_SAFE_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader"})
_PHP_CMD_FUNCS = frozenset({"shell_exec", "exec", "system", "passthru"})
_C_UNSAFE_COPY_FUNCS = frozenset({"strcpy", "strcat", "sprintf", "vsprintf", "gets"})
_C_FORMAT_FUNCS: dict[str, int] = {"printf": 0, "fprintf": 1, "syslog": 1, "dprintf": 1}
_C_CMD_FUNCS = frozenset({"system", "popen"})
_RS_UNSAFE_CALLS = frozenset(
    {"transmute", "transmute_copy", "from_raw_parts", "from_raw_parts_mut"}
)
_RS_SQLX_CALLS = frozenset(
    {"sqlx::query", "sqlx::query_as", "sqlx::query_scalar", "sqlx::query_with"}
)
_INTERP_CHILD_TYPES = frozenset(
    {
        "interpolation",
        "template_substitution",
        "interpolated_expression",
        "interpolated_identifier",
        "string_interpolation",
        "complex_string_interpolation",
    }
)
_STRING_NODE_TYPES = frozenset(
    {
        "string",
        "string_literal",
        "raw_string_literal",
        "interpreted_string_literal",
        "template_string",
        "encapsed_string",
        "char_literal",
        "character_literal",
        "system_lib_string",
        "line_str_literal",
        "multi_line_str_literal",
    }
)
_SIMPLE_CONST_TYPES = frozenset(
    {
        "integer",
        "integer_literal",
        "decimal_integer_literal",
        "hex_integer_literal",
        "number",
        "number_literal",
        "float",
        "float_literal",
        "int_literal",
        "true",
        "false",
        "boolean_literal",
        "none",
        "null",
        "null_literal",
        "nil",
        "nullptr",
    }
)
_PHP_ALLOWED_CLASSES_FALSE_RE = re.compile(
    r"""["']allowed_classes["']\s*=>\s*false\b""", re.IGNORECASE
)
_JS_CHILD_PROCESS_IMPORT_RE = re.compile(
    r"""(?:require|from)\s*\(?\s*["'](?:node:)?child_process["']"""
)
_JVM_OIS_RE = re.compile(r"\bObjectInputStream\b")

_PARSER_LOCAL = threading.local()


def _get_thread_parser(parser_name: str) -> Parser | None:
    cache: dict[str, Parser] | None = getattr(_PARSER_LOCAL, "parsers", None)
    if cache is None:
        cache = {}
        _PARSER_LOCAL.parsers = cache
    parser = cache.get(parser_name)
    if parser is None:
        try:
            parser = get_parser(parser_name)  # type: ignore[arg-type]
        except Exception:
            return None
        cache[parser_name] = parser
    return parser


def _parser_name_for(language: str, file_path: str) -> str | None:
    lang = language.lower().strip()
    if lang not in AST_SUPPORTED_LANGUAGES:
        return None
    suffix = PurePosixPath(file_path).suffix.lower()
    if lang in {"javascript", "typescript"} and suffix in {".tsx", ".jsx"}:
        return "tsx"
    return lang


def _safe_rel_path(raw: str) -> str:
    text = str(raw or "").replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if PureWindowsPath(text).drive:
        return ""
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _strip_quotes(text: str) -> str:
    raw = text.strip()
    if len(raw) >= 2 and raw[0] in {"'", '"', "`"} and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def _is_plain_string_literal(node: Node, lang: str) -> bool:
    ntype = node.type
    if ntype in {"parenthesized_expression", "argument", "value_argument"}:
        named = node.named_children
        return len(named) == 1 and _is_plain_string_literal(named[0], lang)
    if ntype == "concatenated_string":
        return all(_is_plain_string_literal(c, lang) for c in node.named_children)
    if ntype in _STRING_NODE_TYPES:
        for child in node.named_children:
            if child.type in _INTERP_CHILD_TYPES:
                return False
            if lang == "php" and ntype == "encapsed_string":
                if child.type not in {"string_content", "escape_sequence"}:
                    return False
        return True
    return False


def _is_const_expr(node: Node, lang: str) -> bool:
    ntype = node.type
    if ntype in _SIMPLE_CONST_TYPES:
        return True
    if ntype in {"parenthesized_expression", "argument", "value_argument", "reference_expression"}:
        named = node.named_children
        return len(named) == 1 and _is_const_expr(named[0], lang)
    if ntype in _STRING_NODE_TYPES or ntype == "concatenated_string":
        return _is_plain_string_literal(node, lang)
    if ntype in {"list", "tuple", "array", "array_creation_expression"}:
        return all(_is_const_expr(c, lang) for c in node.named_children)
    if ntype in {"binary_operator", "binary_expression", "additive_expression"}:
        if len(node.named_children) < 2:
            return False
        return all(_is_const_expr(c, lang) for c in node.named_children)
    if ntype in {"unary_operator", "unary_expression"} and len(node.named_children) == 1:
        return _is_const_expr(node.named_children[0], lang)
    return False


def _walk(root: Node) -> Iterator[Node]:
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        children = node.named_children
        for idx in range(len(children) - 1, -1, -1):
            stack.append(children[idx])


def _is_dynamic_format_call(node: Node, lang: str, src: bytes) -> bool:
    """Return True for str.format(...), fmt.Sprintf(...), or format!(...) with non-const args."""
    if lang == "python" and node.type == "call":
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if func and func.type == "attribute" and args_node:
            attr = func.child_by_field_name("attribute")
            if attr and _node_text(attr, src) == "format":
                args = [c for c in args_node.named_children if c.type != "comment"]
                return any(not _is_const_expr(a, lang) for a in args)
    if lang == "go" and node.type == "call_expression":
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if func and args_node and _node_text(func, src) == "fmt.Sprintf":
            args = [c for c in args_node.named_children if c.type != "comment"]
            return len(args) > 1 or any(not _is_const_expr(a, lang) for a in args)
    if lang == "rust":
        if node.type == "reference_expression" and len(node.named_children) == 1:
            return _is_dynamic_format_call(node.named_children[0], lang, src)
        if node.type == "macro_invocation":
            macro = node.child_by_field_name("macro")
            if macro and _node_text(macro, src) in {"format", "std::format"}:
                token_tree = next(
                    (c for c in node.named_children if c.type == "token_tree"),
                    None,
                )
                if token_tree is not None:
                    args = token_tree.named_children
                    return len(args) > 1 or any(not _is_const_expr(a, lang) for a in args)
                return True
    return False


def _is_dynamic_string_expr(node: Node, lang: str, src: bytes, dynamic_vars: set[str]) -> bool:
    """Return True if an expression builds a string dynamically from non-constant inputs."""
    ntype = node.type
    if ntype in {
        "parenthesized_expression",
        "argument",
        "value_argument",
        "reference_expression",
    }:
        named = node.named_children
        return len(named) == 1 and _is_dynamic_string_expr(named[0], lang, src, dynamic_vars)
    if ntype in {"identifier", "simple_identifier", "variable_name"}:
        return _node_text(node, src) in dynamic_vars
    if ntype in _STRING_NODE_TYPES:
        return not _is_plain_string_literal(node, lang)
    if ntype in {"binary_operator", "binary_expression", "additive_expression"}:
        return not _is_const_expr(node, lang)
    if _is_dynamic_format_call(node, lang, src):
        return True
    if lang == "python" and ntype == "concatenated_string":
        return any(not _is_plain_string_literal(c, lang) for c in node.named_children)
    return False


def _collect_dynamic_vars(root: Node, lang: str, src: bytes) -> set[str]:
    """Collect local variable names assigned interpolated/concatenated non-const strings."""
    dynamic_vars: set[str] = set()
    assign_types = {
        "assignment",
        "assignment_expression",
        "variable_declarator",
        "short_var_declaration",
        "property_declaration",
        "let_declaration",
    }
    # Two bounded passes handle single-hop chained assignments (q = f"..."; q2 = q + x).
    for _ in range(2):
        changed = False
        for node in _walk(root):
            if node.type not in assign_types:
                continue
            lhs = node.child_by_field_name("left") or node.child_by_field_name("name")
            rhs = node.child_by_field_name("right") or node.child_by_field_name("value")
            if lhs is None or rhs is None:
                continue
            var_name = _node_text(lhs, src).strip()
            if not var_name or not re.match(r"^\$?[A-Za-z_][A-Za-z0-9_]*$", var_name):
                continue
            if var_name not in dynamic_vars and _is_dynamic_string_expr(
                rhs, lang, src, dynamic_vars
            ):
                dynamic_vars.add(var_name)
                changed = True
        if not changed:
            break
    return dynamic_vars


def _emit(
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    *,
    pattern_id: str,
    title: str,
    title_zh: str,
    cwe_id: str,
    severity: str,
    category: str,
    file_path: str,
    line: int,
    lines: list[str],
    remediation: str,
) -> None:
    dedup_key = (file_path, line, cwe_id)
    if dedup_key in seen:
        return
    seen.add(dedup_key)
    raw_line = lines[line - 1].strip() if 1 <= line <= len(lines) else ""
    out.append(
        {
            "pattern_id": pattern_id,
            "title": title,
            "title_zh": title_zh,
            "cwe_id": cwe_id,
            "severity": severity,
            "category": category,
            "file_path": file_path,
            "line": line,
            "snippet": raw_line[:_MAX_SNIPPET_CHARS],
            "remediation": remediation,
            "engine": "tree_sitter_ast",
        }
    )


def _scan_python(
    root: Node, src: bytes, file_path: str, lines: list[str], out: list[dict[str, Any]], seen: set
) -> None:
    dyn_vars = _collect_dynamic_vars(root, "python", src)
    for node in _walk(root):
        if node.type != "call":
            continue
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if not func or not args_node:
            continue
        line = node.start_point.row + 1
        func_text = _node_text(func, src)
        pos_args: list[Node] = []
        kw_args: dict[str, Node] = {}
        for child in args_node.named_children:
            if child.type == "comment":
                continue
            if child.type == "keyword_argument":
                k = child.child_by_field_name("name")
                v = child.child_by_field_name("value")
                if k and v:
                    kw_args[_node_text(k, src)] = v
            else:
                pos_args.append(child)

        method_name = func_text.rsplit(".", 1)[-1] if func.type == "attribute" else func_text

        # SQL injection
        if func.type == "attribute" and method_name in _SQL_METHODS_PY and pos_args:
            if _is_dynamic_string_expr(pos_args[0], "python", src, dyn_vars):
                _emit(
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
            and method_name in _PY_SUBPROCESS_FUNCS
        ) or (func.type == "identifier" and func_text == "Popen"):
            shell_val = kw_args.get("shell")
            cmd_arg = pos_args[0] if pos_args else kw_args.get("args")
            if (
                shell_val is not None
                and shell_val.type == "true"
                and cmd_arg is not None
                and not _is_const_expr(cmd_arg, "python")
            ):
                _emit(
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
            if not _is_const_expr(pos_args[0], "python"):
                _emit(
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
        if func_text in _PY_UNSAFE_DESER:
            _emit(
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
            loader_leaf = _node_text(loader, src).rsplit(".", 1)[-1] if loader is not None else ""
            if (
                func_text in {"yaml.unsafe_load", "yaml.full_load"}
                or loader_leaf not in _PY_SAFE_LOADERS
            ):
                _emit(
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
            if not _is_const_expr(pos_args[0], "python"):
                _emit(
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


def _scan_js_ts(
    root: Node, src: bytes, file_path: str, lines: list[str], out: list[dict[str, Any]], seen: set
) -> None:
    lang = "javascript"
    source_text = src.decode("utf-8", errors="ignore")
    imports_cp = bool(_JS_CHILD_PROCESS_IMPORT_RE.search(source_text))
    dyn_vars = _collect_dynamic_vars(root, lang, src)

    for node in _walk(root):
        line = node.start_point.row + 1
        if node.type == "call_expression":
            func = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if not func or not args_node:
                continue
            args = [c for c in args_node.named_children if c.type != "comment"]
            func_text = _node_text(func, src)
            prop_node = (
                func.child_by_field_name("property") if func.type == "member_expression" else None
            )
            method_name = _node_text(prop_node, src) if prop_node else ""

            # SQL query / execute
            if func.type == "member_expression" and method_name in _SQL_METHODS_JS and args:
                if _is_dynamic_string_expr(args[0], lang, src, dyn_vars):
                    _emit(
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
            is_cp_exec = func_text in {
                "child_process.exec",
                "child_process.execSync",
                "cp.exec",
                "cp.execSync",
            } or (imports_cp and func.type == "identifier" and func_text in {"exec", "execSync"})
            if is_cp_exec and args and not _is_const_expr(args[0], lang):
                _emit(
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
                if not _is_const_expr(args[0], lang):
                    _emit(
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

        elif node.type == "new_expression":
            ctor = node.child_by_field_name("constructor")
            args_node = node.child_by_field_name("arguments")
            if ctor and _node_text(ctor, src) == "Function" and args_node:
                args = [c for c in args_node.named_children if c.type != "comment"]
                if args and any(not _is_const_expr(a, lang) for a in args):
                    _emit(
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

        elif node.type == "assignment_expression":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs and rhs and lhs.type == "member_expression":
                prop = lhs.child_by_field_name("property")
                if prop and _node_text(prop, src) in {"innerHTML", "outerHTML"}:
                    if not _is_const_expr(rhs, lang):
                        _emit(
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
            if len(named) >= 2 and _node_text(named[0], src) == "dangerouslySetInnerHTML":
                value_node = named[1]
                # Look for __html property value inside object literal
                html_val: Node | None = None
                for sub in _walk(value_node):
                    if sub.type == "pair":
                        k = sub.child_by_field_name("key")
                        v = sub.child_by_field_name("value")
                        if k and v and _strip_quotes(_node_text(k, src)) == "__html":
                            html_val = v
                            break
                if html_val is not None and not _is_const_expr(html_val, lang):
                    _emit(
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


def _scan_java_kotlin(
    root: Node,
    src: bytes,
    lang: str,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set,
) -> None:
    has_ois = bool(_JVM_OIS_RE.search(src.decode("utf-8", errors="ignore")))
    dyn_vars = _collect_dynamic_vars(root, lang, src)

    for node in _walk(root):
        line = node.start_point.row + 1
        if lang == "java" and node.type == "method_invocation":
            name_node = node.child_by_field_name("name")
            obj_node = node.child_by_field_name("object")
            args_node = node.child_by_field_name("arguments")
            if not name_node or not args_node:
                continue
            method = _node_text(name_node, src)
            obj_text = _node_text(obj_node, src) if obj_node else ""
            args = [c for c in args_node.named_children if c.type != "comment"]
        elif lang == "kotlin" and node.type == "call_expression":
            children = node.named_children
            if len(children) < 2 or children[0].type != "navigation_expression":
                continue
            nav_text = _node_text(children[0], src)
            if "." not in nav_text:
                continue
            obj_text, method = nav_text.rsplit(".", 1)
            val_args = next(_walk(children[1]), None)
            # Find value_arguments under call_suffix
            args_holder = next(
                (c for c in children[1].named_children if c.type == "value_arguments"),
                None,
            )
            args = (
                [c for c in args_holder.named_children if c.type == "value_argument"]
                if args_holder
                else []
            )
            _ = val_args
        else:
            continue

        if method in _SQL_METHODS_JVM and args:
            if _is_dynamic_string_expr(args[0], lang, src, dyn_vars):
                _emit(
                    out,
                    seen,
                    pattern_id="ast-jvm-sqli-statement",
                    title=f"{lang.title()} SQL injection via dynamic Statement.{method}()",
                    title_zh=f"{lang.title()} AST 检出 Statement.{method}() 动态拼接 SQL 注入",
                    cwe_id="CWE-89",
                    severity="critical",
                    category="sqli",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Use PreparedStatement with positional ? placeholders instead of string concatenation.",
                )

        if method == "exec" and "Runtime.getRuntime()" in obj_text and args:
            if not _is_const_expr(args[0], lang):
                _emit(
                    out,
                    seen,
                    pattern_id="ast-jvm-cmdi-runtime-exec",
                    title=f"{lang.title()} command injection via Runtime.getRuntime().exec()",
                    title_zh=f"{lang.title()} AST 检出 Runtime.getRuntime().exec() 命令注入",
                    cwe_id="CWE-78",
                    severity="critical",
                    category="cmdi",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Use ProcessBuilder with a fixed executable and discrete argument list.",
                )

        if method == "readObject" and (
            has_ois or "ois" in obj_text.lower() or "objectinput" in obj_text.lower()
        ):
            _emit(
                out,
                seen,
                pattern_id="ast-jvm-deser-objectinputstream",
                title=f"{lang.title()} unsafe deserialization via ObjectInputStream.readObject()",
                title_zh=f"{lang.title()} AST 检出 ObjectInputStream.readObject() 不安全反序列化",
                cwe_id="CWE-502",
                severity="critical",
                category="deserialization",
                file_path=file_path,
                line=line,
                lines=lines,
                remediation="Avoid native Java deserialization; use typed JSON/Protobuf or enforce ObjectInputFilter.",
            )


def _scan_go(
    root: Node, src: bytes, file_path: str, lines: list[str], out: list[dict[str, Any]], seen: set
) -> None:
    dyn_vars = _collect_dynamic_vars(root, "go", src)
    for node in _walk(root):
        if node.type != "call_expression":
            continue
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if not func or not args_node:
            continue
        line = node.start_point.row + 1
        func_text = _node_text(func, src)
        args = [c for c in args_node.named_children if c.type != "comment"]

        if func.type == "selector_expression":
            field = func.child_by_field_name("field")
            method = _node_text(field, src) if field else ""
            sql_idx = (
                1 if method in _SQL_METHODS_GO_CTX else (0 if method in _SQL_METHODS_GO else -1)
            )
            if sql_idx >= 0 and len(args) > sql_idx:
                if _is_dynamic_string_expr(args[sql_idx], "go", src, dyn_vars):
                    _emit(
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

        if func_text in {"exec.Command", "exec.CommandContext"}:
            offset = 1 if func_text.endswith("Context") else 0
            if len(args) >= offset + 3:
                shell = _strip_quotes(_node_text(args[offset], src))
                flag = _strip_quotes(_node_text(args[offset + 1], src))
                cmd_arg = args[offset + 2]
                if (
                    shell in _SHELL_BINARIES
                    and flag in _SHELL_FLAGS
                    and not _is_const_expr(cmd_arg, "go")
                ):
                    _emit(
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


def _scan_php(
    root: Node, src: bytes, file_path: str, lines: list[str], out: list[dict[str, Any]], seen: set
) -> None:
    dyn_vars = _collect_dynamic_vars(root, "php", src)
    for node in _walk(root):
        line = node.start_point.row + 1
        if node.type == "function_call_expression":
            name_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if not name_node or not args_node:
                continue
            fname = _node_text(name_node, src).lstrip("\\").lower()
            args = [c for c in args_node.named_children if c.type == "argument"]

            if fname == "mysqli_query" and len(args) >= 2:
                if _is_dynamic_string_expr(args[1], "php", src, dyn_vars):
                    _emit(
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
            elif fname in _PHP_CMD_FUNCS and args and not _is_const_expr(args[0], "php"):
                _emit(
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
            elif fname == "eval" and args and not _is_const_expr(args[0], "php"):
                _emit(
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
            elif fname == "unserialize" and args and not _is_const_expr(args[0], "php"):
                safe_opts = len(args) >= 2 and bool(
                    _PHP_ALLOWED_CLASSES_FALSE_RE.search(_node_text(args[1], src))
                )
                if not safe_opts:
                    _emit(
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
            method = _node_text(name_node, src).lower()
            args = [c for c in args_node.named_children if c.type == "argument"]
            if (
                method == "query"
                and args
                and _is_dynamic_string_expr(args[0], "php", src, dyn_vars)
            ):
                _emit(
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


def _scan_c_cpp(
    root: Node,
    src: bytes,
    lang: str,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set,
) -> None:
    for node in _walk(root):
        if node.type != "call_expression":
            continue
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if not func or not args_node:
            continue
        fname = _node_text(func, src).rsplit("::", 1)[-1]
        args = [c for c in args_node.named_children if c.type != "comment"]
        line = node.start_point.row + 1

        if fname in _C_UNSAFE_COPY_FUNCS:
            _emit(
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
        elif fname in _C_FORMAT_FUNCS:
            fmt_idx = _C_FORMAT_FUNCS[fname]
            if len(args) > fmt_idx and not _is_plain_string_literal(args[fmt_idx], lang):
                _emit(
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
        elif fname in _C_CMD_FUNCS and args and not _is_const_expr(args[0], lang):
            _emit(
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
    root: Node, src: bytes, file_path: str, lines: list[str], out: list[dict[str, Any]], seen: set
) -> None:
    dyn_vars = _collect_dynamic_vars(root, "rust", src)
    # 1. Inspect unsafe blocks for transmute / from_raw_parts / raw pointer deref
    for node in _walk(root):
        if node.type == "unsafe_block":
            for inner in _walk(node):
                line = inner.start_point.row + 1
                if inner.type == "call_expression":
                    func = inner.child_by_field_name("function")
                    if not func:
                        continue
                    ftext = _node_text(func, src).split("::<", 1)[0]
                    leaf = ftext.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
                    if leaf in _RS_UNSAFE_CALLS:
                        _emit(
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
                        _emit(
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
            ftext = _node_text(func, src).split("::<", 1)[0]
            args = [c for c in args_node.named_children if c.type != "comment"]

            # sqlx::query with format! / dynamic string
            if ftext in _RS_SQLX_CALLS and args:
                if _is_dynamic_string_expr(args[0], "rust", src, dyn_vars):
                    _emit(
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
                if (
                    field
                    and _node_text(field, src) == "arg"
                    and not _is_const_expr(args[0], "rust")
                ):
                    chain_text = _node_text(func, src)
                    if re.search(
                        r"""Command::new\s*\(\s*["'](?:/bin/)?(?:ba)?sh|cmd(?:\.exe)?["']""",
                        chain_text,
                    ) and re.search(r"""\.arg\s*\(\s*["'](?:-c|/c)["']\s*\)""", chain_text):
                        _emit(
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


def scan_file_with_ast_rules(
    file_path: str,
    source: str,
    language: str,
) -> list[dict[str, Any]]:
    """Run Tree-sitter structural AST security rules on a single source file."""
    lang = language.lower().strip()
    if not source or lang not in AST_SUPPORTED_LANGUAGES:
        return []
    rel_path = _safe_rel_path(file_path)
    if not rel_path:
        return []
    parser_name = _parser_name_for(lang, rel_path)
    if not parser_name:
        return []
    parser = _get_thread_parser(parser_name)
    if parser is None:
        return []

    source_bytes = source.encode("utf-8", errors="ignore")
    try:
        tree = parser.parse(source_bytes)
    except Exception:
        return []

    root = tree.root_node
    lines = source.splitlines()
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    if lang == "python":
        _scan_python(root, source_bytes, rel_path, lines, findings, seen)
    elif lang in {"javascript", "typescript"}:
        _scan_js_ts(root, source_bytes, rel_path, lines, findings, seen)
    elif lang in {"java", "kotlin"}:
        _scan_java_kotlin(root, source_bytes, lang, rel_path, lines, findings, seen)
    elif lang == "go":
        _scan_go(root, source_bytes, rel_path, lines, findings, seen)
    elif lang == "php":
        _scan_php(root, source_bytes, rel_path, lines, findings, seen)
    elif lang in {"c", "cpp"}:
        _scan_c_cpp(root, source_bytes, lang, rel_path, lines, findings, seen)
    elif lang == "rust":
        _scan_rust(root, source_bytes, rel_path, lines, findings, seen)

    return findings


__all__ = ["AST_SUPPORTED_LANGUAGES", "scan_file_with_ast_rules"]
