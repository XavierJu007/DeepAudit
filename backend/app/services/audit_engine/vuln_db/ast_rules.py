"""Zero-Docker Tree-sitter structural AST security rule engine."""

from __future__ import annotations

import re
import threading
from collections.abc import Iterator
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Literal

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
        "csharp",
        "ruby",
    }
)
_LANG_ALIASES: dict[str, str] = {
    "cs": "csharp",
    "c#": "csharp",
    "c_sharp": "csharp",
    "rb": "ruby",
    "kt": "kotlin",
}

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
_CS_SQL_RAW_METHODS = frozenset({"FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync"})
_CS_UNSAFE_DESER_TYPES = frozenset({"BinaryFormatter", "LosFormatter", "NetDataContractSerializer"})
_CS_SHELL_BINARIES = frozenset(
    {
        "sh",
        "/bin/sh",
        "bash",
        "/bin/bash",
        "zsh",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)
_RB_EVAL_METHODS = frozenset({"eval", "instance_eval", "class_eval"})
_RB_DESER_RECEIVERS = frozenset({"Marshal", "YAML", "Psych"})
_JS_VM_RUN_METHODS = frozenset({"runInNewContext", "runInThisContext", "runInContext"})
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
        "verbatim_string_literal",
        "interpolated_string_expression",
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
        "simple_symbol",
    }
)
_PHP_ALLOWED_CLASSES_FALSE_RE = re.compile(
    r"""["']allowed_classes["']\s*=>\s*false\b""", re.IGNORECASE
)
_JS_CHILD_PROCESS_IMPORT_RE = re.compile(
    r"""(?:\brequire\s*\(\s*|\bfrom\s+)["'](?:node:)?child_process["']"""
)
_JS_VM_IMPORT_RE = re.compile(r"""(?:\brequire\s*\(\s*|\bfrom\s+)["'](?:node:)?vm["']""")
_JS_HTML_SANITIZE_RE = re.compile(r"\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|xss)\s*\(")
_GO_HTML_SANITIZE_RE = re.compile(r"\b(?:EscapeString|HTMLEscapeString|bluemonday|Sanitize)\b")
_PY_JINJA2_IMPORT_RE = re.compile(r"^\s*(?:import|from)\s+jinja2\b", re.MULTILINE)
_JVM_OIS_RE = re.compile(r"\bObjectInputStream\b")
_JVM_SPEL_CTX_RE = re.compile(r"\b(?:SpelExpressionParser|ExpressionParser)\b")
_JVM_JNDI_CTX_RE = re.compile(r"\b(?:InitialContext|InitialDirContext|javax\.naming)\b")

_PARSER_LOCAL = threading.local()
_AstParserName = Literal[
    "python",
    "javascript",
    "typescript",
    "tsx",
    "java",
    "kotlin",
    "go",
    "php",
    "c",
    "cpp",
    "rust",
    "csharp",
    "ruby",
]
_AST_PARSER_NAMES: dict[str, _AstParserName] = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "typescript",
    "tsx": "tsx",
    "java": "java",
    "kotlin": "kotlin",
    "go": "go",
    "php": "php",
    "c": "c",
    "cpp": "cpp",
    "rust": "rust",
    "csharp": "csharp",
    "ruby": "ruby",
}


def _get_thread_parser(parser_name: _AstParserName) -> Parser | None:
    cache: dict[str, Parser] | None = getattr(_PARSER_LOCAL, "parsers", None)
    if cache is None:
        cache = {}
        _PARSER_LOCAL.parsers = cache
    parser = cache.get(parser_name)
    if parser is None:
        try:
            parser = get_parser(parser_name)
        except Exception:
            return None
        cache[parser_name] = parser
    return parser


def _canonical_lang(language: str) -> str:
    raw = language.lower().strip()
    return _LANG_ALIASES.get(raw, raw)


def _parser_name_for(language: str, file_path: str) -> _AstParserName | None:
    lang = _canonical_lang(language)
    if lang not in AST_SUPPORTED_LANGUAGES:
        return None
    suffix = PurePosixPath(file_path).suffix.lower()
    if lang in {"javascript", "typescript"} and suffix in {".tsx", ".jsx"}:
        return "tsx"
    return _AST_PARSER_NAMES.get(lang)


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
    if ntype in {"binary_operator", "binary_expression", "additive_expression", "binary"}:
        if len(node.named_children) < 2:
            return False
        return all(_is_const_expr(c, lang) for c in node.named_children)
    if ntype in {"unary_operator", "unary_expression"} and len(node.named_children) == 1:
        return _is_const_expr(node.named_children[0], lang)
    if lang in {"javascript", "typescript"} and ntype == "as_expression" and node.named_children:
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
    if lang == "csharp" and node.type == "invocation_expression":
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if func and args_node and _node_text(func, src) in {"string.Format", "String.Format"}:
            args = _cs_unwrap_args(args_node)
            return any(not _is_const_expr(a, lang) for a in args)
    if lang == "ruby" and node.type == "call":
        recv = node.child_by_field_name("receiver")
        meth = node.child_by_field_name("method")
        args_node = node.child_by_field_name("arguments")
        if (
            (recv is None or _node_text(recv, src) == "Kernel")
            and meth
            and _node_text(meth, src) in {"sprintf", "format"}
            and args_node
        ):
            args = [c for c in args_node.named_children if c.type != "comment"]
            return any(not _is_const_expr(a, lang) for a in args)
    if lang in {"java", "kotlin"} and node.type in {"method_invocation", "call_expression"}:
        if lang == "java":
            obj = node.child_by_field_name("object")
            name = node.child_by_field_name("name")
            args_node = node.child_by_field_name("arguments")
            if (
                obj
                and name
                and args_node
                and _node_text(obj, src) == "String"
                and _node_text(name, src) == "format"
            ):
                args = [c for c in args_node.named_children if c.type != "comment"]
                return any(not _is_const_expr(a, lang) for a in args)
        else:
            children = node.named_children
            if (
                len(children) >= 2
                and children[0].type == "navigation_expression"
                and _node_text(children[0], src) == "String.format"
            ):
                args_holder = next(
                    (c for c in children[1].named_children if c.type == "value_arguments"),
                    None,
                )
                if args_holder is not None:
                    args = [c for c in args_holder.named_children if c.type == "value_argument"]
                    return any(not _is_const_expr(a, lang) for a in args)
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
    if lang in {"javascript", "typescript"} and ntype in {"as_expression", "non_null_expression"}:
        named = node.named_children
        return bool(named) and _is_dynamic_string_expr(named[0], lang, src, dynamic_vars)
    if ntype in {"identifier", "simple_identifier", "variable_name"}:
        return _node_text(node, src) in dynamic_vars
    if ntype in _STRING_NODE_TYPES:
        return not _is_plain_string_literal(node, lang)
    if ntype in {"binary_operator", "binary_expression", "additive_expression", "binary"}:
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
            if (
                lhs is not None
                and rhs is None
                and node.type == "variable_declarator"
                and len(node.named_children) >= 2
            ):
                rhs = node.named_children[-1]
            elif (
                lang == "kotlin"
                and node.type == "property_declaration"
                and len(node.named_children) >= 2
            ):
                vd = next(
                    (c for c in node.named_children if c.type == "variable_declaration"), None
                )
                if vd is not None:
                    lhs = vd
                    rhs = node.named_children[-1]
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
    root: Node,
    src: bytes,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    imports_jinja2 = bool(_PY_JINJA2_IMPORT_RE.search(src.decode("utf-8", errors="ignore")))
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

        # jinja2.Template(var) SSTI
        if func_text == "jinja2.Template" or (
            imports_jinja2 and func.type == "identifier" and func_text == "Template"
        ):
            tpl_arg = pos_args[0] if pos_args else kw_args.get("source")
            if tpl_arg is not None and not _is_const_expr(tpl_arg, "python"):
                _emit(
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
    lang = "javascript"
    source_text = src.decode("utf-8", errors="ignore")
    imports_cp = bool(_JS_CHILD_PROCESS_IMPORT_RE.search(source_text))
    imports_vm = bool(_JS_VM_IMPORT_RE.search(source_text))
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
            obj_node = (
                func.child_by_field_name("object") if func.type == "member_expression" else None
            )
            method_name = _node_text(prop_node, src) if prop_node else ""
            obj_text = _node_text(obj_node, src) if obj_node else ""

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

            # vm.runInNewContext / runInThisContext / runInContext
            is_vm_run = (
                func.type == "member_expression"
                and method_name in _JS_VM_RUN_METHODS
                and (
                    obj_text == "vm"
                    or bool(re.search(r"""require\s*\(\s*["'](?:node:)?vm["']\s*\)""", obj_text))
                )
            ) or (imports_vm and func.type == "identifier" and func_text in _JS_VM_RUN_METHODS)
            if is_vm_run and args and not _is_const_expr(args[0], lang):
                _emit(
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

        elif node.type in {"assignment_expression", "augmented_assignment_expression"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs and rhs and lhs.type == "member_expression":
                prop = lhs.child_by_field_name("property")
                if prop and _node_text(prop, src) in {"innerHTML", "outerHTML"}:
                    if not _is_const_expr(rhs, lang) and not _JS_HTML_SANITIZE_RE.search(
                        _node_text(rhs, src)
                    ):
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
                if (
                    html_val is not None
                    and not _is_const_expr(html_val, lang)
                    and not _JS_HTML_SANITIZE_RE.search(_node_text(html_val, src))
                ):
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


def _collect_jvm_context(
    root: Node, lang: str, src: bytes, has_jndi_ctx: bool
) -> tuple[set[str], set[str], set[str], set[str], set[str]]:
    simple_ctx_vars: set[str] = set()
    spel_vars: set[str] = set()
    jndi_vars: set[str] = set()
    runtime_vars: set[str] = set()
    safe_ois_vars: set[str] = set()

    def _record(var_name: str, type_txt: str, init_txt: str) -> None:
        if not var_name:
            return
        if "SimpleEvaluationContext" in type_txt or "SimpleEvaluationContext" in init_txt:
            simple_ctx_vars.add(var_name)
        if _JVM_SPEL_CTX_RE.search(type_txt) or _JVM_SPEL_CTX_RE.search(init_txt):
            spel_vars.add(var_name)
        if (
            "InitialContext" in type_txt
            or "InitialDirContext" in type_txt
            or "InitialContext" in init_txt
            or "InitialDirContext" in init_txt
            or (has_jndi_ctx and type_txt.rsplit(".", 1)[-1] == "Context")
        ):
            jndi_vars.add(var_name)
        if "Runtime.getRuntime()" in init_txt:
            runtime_vars.add(var_name)
        if "ValidatingObjectInputStream" in type_txt or "ValidatingObjectInputStream" in init_txt:
            safe_ois_vars.add(var_name)

    for node in _walk(root):
        if lang == "java":
            if node.type in {"local_variable_declaration", "field_declaration"}:
                type_node = node.child_by_field_name("type")
                type_txt = _node_text(type_node, src) if type_node else ""
                for child in node.named_children:
                    if child.type == "variable_declarator":
                        name_n = child.child_by_field_name("name")
                        val_n = child.child_by_field_name("value")
                        if name_n is not None:
                            _record(
                                _node_text(name_n, src),
                                type_txt,
                                _node_text(val_n, src) if val_n else "",
                            )
            elif node.type == "formal_parameter":
                type_node = node.child_by_field_name("type")
                name_n = node.child_by_field_name("name")
                if name_n is not None:
                    _record(
                        _node_text(name_n, src),
                        _node_text(type_node, src) if type_node else "",
                        "",
                    )
            elif node.type == "method_invocation":
                name_n = node.child_by_field_name("name")
                obj_n = node.child_by_field_name("object")
                if name_n and obj_n and _node_text(name_n, src) == "setObjectInputFilter":
                    safe_ois_vars.add(_node_text(obj_n, src))
        else:
            if node.type == "property_declaration" and len(node.named_children) >= 2:
                vd = next(
                    (c for c in node.named_children if c.type == "variable_declaration"), None
                )
                if vd is not None:
                    type_n = next((c for c in vd.named_children if c.type == "user_type"), None)
                    ident_n = next(
                        (c for c in vd.named_children if c.type == "simple_identifier"), None
                    )
                    if ident_n is not None:
                        _record(
                            _node_text(ident_n, src),
                            _node_text(type_n, src) if type_n else "",
                            _node_text(node.named_children[-1], src),
                        )
            elif node.type == "parameter":
                ident_n = next(
                    (c for c in node.named_children if c.type == "simple_identifier"), None
                )
                type_n = next((c for c in node.named_children if c.type == "user_type"), None)
                if ident_n is not None:
                    _record(
                        _node_text(ident_n, src),
                        _node_text(type_n, src) if type_n else "",
                        "",
                    )
            elif node.type == "call_expression":
                ch = node.named_children
                if len(ch) >= 2 and ch[0].type == "navigation_expression":
                    nav_txt = _node_text(ch[0], src)
                    if nav_txt.endswith(".setObjectInputFilter"):
                        safe_ois_vars.add(nav_txt.rsplit(".", 1)[0].rstrip("?"))
    return simple_ctx_vars, spel_vars, jndi_vars, runtime_vars, safe_ois_vars


def _has_safe_spel_get_value_chain(
    node: Node, lang: str, src: bytes, simple_ctx_vars: set[str]
) -> bool:
    args_text = ""
    if lang == "java":
        parent = node.parent
        if (
            parent is not None
            and parent.type == "method_invocation"
            and parent.child_by_field_name("object") == node
        ):
            pname = parent.child_by_field_name("name")
            pargs = parent.child_by_field_name("arguments")
            if pname and pargs and _node_text(pname, src) == "getValue":
                args_text = _node_text(pargs, src)
    else:
        nav = node.parent
        call = nav.parent if nav is not None and nav.type == "navigation_expression" else None
        if (
            call is not None
            and call.type == "call_expression"
            and len(call.named_children) >= 2
            and call.named_children[0] == nav
            and nav is not None
            and len(nav.named_children) >= 2
            and nav.named_children[0] == node
            and _node_text(nav.named_children[1], src).lstrip("?.") == "getValue"
        ):
            args_text = _node_text(call.named_children[1], src)
    if not args_text or "StandardEvaluationContext" in args_text:
        return False
    if "SimpleEvaluationContext" in args_text:
        return True
    return any(re.search(rf"\b{re.escape(v)}\b", args_text) for v in simple_ctx_vars)


def _extract_jvm_exec_array_elems(arg: Node, lang: str, src: bytes) -> list[Node] | None:
    inner = arg.named_children[0] if arg.type == "value_argument" and arg.named_children else arg
    if lang == "java" and inner.type == "array_creation_expression":
        init = next((c for c in inner.named_children if c.type == "array_initializer"), None)
        return list(init.named_children) if init is not None else []
    if lang == "kotlin" and inner.type == "call_expression" and len(inner.named_children) >= 2:
        fn_txt = _node_text(inner.named_children[0], src)
        if fn_txt in {"arrayOf", "listOf"}:
            holder = next(
                (c for c in inner.named_children[1].named_children if c.type == "value_arguments"),
                None,
            )
            if holder is not None:
                return [
                    c.named_children[0] if c.named_children else c
                    for c in holder.named_children
                    if c.type == "value_argument"
                ]
    return None


def _scan_java_kotlin(
    root: Node,
    src: bytes,
    lang: str,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    source_text = src.decode("utf-8", errors="ignore")
    has_ois = bool(_JVM_OIS_RE.search(source_text))
    has_spel = bool(_JVM_SPEL_CTX_RE.search(source_text))
    has_jndi = bool(_JVM_JNDI_CTX_RE.search(source_text))
    simple_ctx_vars, spel_vars, jndi_vars, runtime_vars, safe_ois_vars = _collect_jvm_context(
        root, lang, src, has_jndi
    )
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
            obj_text = obj_text.rstrip("?")
            args_holder = next(
                (c for c in children[1].named_children if c.type == "value_arguments"),
                None,
            )
            args = (
                [c for c in args_holder.named_children if c.type == "value_argument"]
                if args_holder
                else []
            )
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

        if (
            method == "exec"
            and ("Runtime.getRuntime()" in obj_text or obj_text in runtime_vars)
            and args
        ):
            array_elems = _extract_jvm_exec_array_elems(args[0], lang, src)
            is_cmdi = False
            if array_elems is not None:
                if (
                    len(array_elems) >= 3
                    and _strip_quotes(_node_text(array_elems[0], src)) in _SHELL_BINARIES
                    and _strip_quotes(_node_text(array_elems[1], src)) in _SHELL_FLAGS
                    and not _is_const_expr(array_elems[2], lang)
                ):
                    is_cmdi = True
            elif not _is_const_expr(args[0], lang):
                is_cmdi = True
            if is_cmdi:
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

        if (
            method == "readObject"
            and obj_text not in safe_ois_vars
            and (has_ois or "ois" in obj_text.lower() or "objectinput" in obj_text.lower())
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

        if method == "parseExpression" and args:
            is_spel_recv = "SpelExpressionParser" in obj_text or obj_text in spel_vars or has_spel
            if (
                is_spel_recv
                and not _is_const_expr(args[0], lang)
                and not _has_safe_spel_get_value_chain(node, lang, src, simple_ctx_vars)
            ):
                _emit(
                    out,
                    seen,
                    pattern_id="ast-jvm-spel-parse-expression",
                    title=f"{lang.title()} SpEL expression injection via parseExpression()",
                    title_zh=f"{lang.title()} AST 检出 SpEL parseExpression() 动态表达式注入",
                    cwe_id="CWE-917",
                    severity="critical",
                    category="expression_injection",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Avoid parsing untrusted SpEL expressions or restrict evaluation with SimpleEvaluationContext.",
                )

        if method in {"lookup", "doLookup"} and args:
            is_jndi_recv = (
                "InitialContext" in obj_text
                or "InitialDirContext" in obj_text
                or obj_text in jndi_vars
                or (has_jndi and obj_text.lower().endswith(("ctx", "context")))
            )
            if is_jndi_recv and not _is_const_expr(args[0], lang):
                _emit(
                    out,
                    seen,
                    pattern_id="ast-jvm-jndi-initialcontext-lookup",
                    title=f"{lang.title()} JNDI injection via InitialContext.{method}()",
                    title_zh=f"{lang.title()} AST 检出 InitialContext.{method}() 动态 JNDI 注入",
                    cwe_id="CWE-917",
                    severity="critical",
                    category="jndi_injection",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Restrict JNDI lookup names to a strict static allow-list or java:comp/env/ bindings.",
                )


def _scan_go(
    root: Node,
    src: bytes,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    dyn_vars = _collect_dynamic_vars(root, "go", src)
    html_tpl_aliases: set[str] = set()
    has_text_tpl = False
    for node in _walk(root):
        if node.type == "import_spec":
            path_node = node.child_by_field_name("path")
            if path_node is not None:
                pkg_path = _strip_quotes(_node_text(path_node, src))
                if pkg_path == "html/template":
                    alias_node = node.child_by_field_name("name")
                    alias = _node_text(alias_node, src) if alias_node else "template"
                    html_tpl_aliases.add(alias)
                elif pkg_path == "text/template":
                    has_text_tpl = True
    if not html_tpl_aliases and not has_text_tpl:
        html_tpl_aliases.add("template")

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
            operand = func.child_by_field_name("operand")
            field = func.child_by_field_name("field")
            method = _node_text(field, src) if field else ""
            operand_txt = _node_text(operand, src) if operand else ""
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

            if (
                operand_txt in html_tpl_aliases
                and method in {"HTML", "JS", "URL", "CSS"}
                and args
                and not _is_const_expr(args[0], "go")
                and not _GO_HTML_SANITIZE_RE.search(_node_text(args[0], src))
            ):
                _emit(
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
    root: Node,
    src: bytes,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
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
    seen: set[tuple[str, int, str]],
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
    root: Node,
    src: bytes,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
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


def _cs_unwrap_args(args_node: Node | None) -> list[Node]:
    if args_node is None:
        return []
    return [
        c.named_children[-1] if c.type == "argument" and c.named_children else c
        for c in args_node.named_children
        if c.type != "comment"
    ]


def _cs_psi_is_unsafe(psi_node: Node, src: bytes) -> bool:
    args_node = psi_node.child_by_field_name("arguments")
    psi_args = _cs_unwrap_args(args_node)
    if len(psi_args) >= 2:
        arg0_txt = _strip_quotes(_node_text(psi_args[0], src)).lower()
        if (
            arg0_txt in _CS_SHELL_BINARIES or not _is_const_expr(psi_args[0], "csharp")
        ) and not _is_const_expr(psi_args[1], "csharp"):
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
                    prop = _node_text(lhs, src).strip()
                    if prop == "FileName":
                        file_name_rhs = rhs
                    elif prop == "Arguments":
                        args_rhs = rhs
        if args_rhs is not None and not _is_const_expr(args_rhs, "csharp"):
            if file_name_rhs is None:
                return True
            fn_txt = _strip_quotes(_node_text(file_name_rhs, src)).lower()
            if fn_txt in _CS_SHELL_BINARIES or not _is_const_expr(file_name_rhs, "csharp"):
                return True
    return False


def _cs_xml_reader_hardened(obj_node: Node, src: bytes) -> bool:
    init_node = obj_node.child_by_field_name("initializer")
    if init_node is not None:
        has_prohibit = False
        has_parse = False
        for child in init_node.named_children:
            if child.type == "assignment_expression":
                lhs = child.child_by_field_name("left")
                rhs = child.child_by_field_name("right")
                if lhs and rhs and _node_text(lhs, src).strip() == "DtdProcessing":
                    rhs_txt = _node_text(rhs, src).strip()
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
        var_name = _node_text(name_n, src).strip() if name_n else ""
    elif parent is not None and parent.type == "assignment_expression":
        lhs = parent.child_by_field_name("left")
        var_name = _node_text(lhs, src).strip() if lhs else ""
    if not var_name:
        return False

    scope = parent
    while scope is not None and scope.type not in {
        "method_declaration",
        "local_function_statement",
        "constructor_declaration",
        "compilation_unit",
    }:
        scope = scope.parent
    if scope is None:
        return False

    has_prohibit = False
    has_parse = False
    for sub in _walk(scope):
        if sub.type == "assignment_expression":
            lhs = sub.child_by_field_name("left")
            rhs = sub.child_by_field_name("right")
            if lhs and rhs and lhs.type == "member_access_expression":
                expr_n = lhs.child_by_field_name("expression")
                name_n = lhs.child_by_field_name("name")
                if (
                    expr_n
                    and name_n
                    and _node_text(expr_n, src).strip() == var_name
                    and _node_text(name_n, src).strip() == "DtdProcessing"
                ):
                    rhs_txt = _node_text(rhs, src).strip()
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
    dyn_vars = _collect_dynamic_vars(root, "csharp", src)
    psi_vars: set[str] = set()
    psi_file_is_shell_or_dyn: dict[str, bool] = {}
    psi_has_dyn_args: set[str] = set()
    psi_unsafe_vars: set[str] = set()
    deser_vars: set[str] = set()
    deser_called_vars: set[str] = set()

    for node in _walk(root):
        if node.type == "parameter":
            type_n = node.child_by_field_name("type")
            name_n = node.child_by_field_name("name")
            if type_n and name_n:
                t_leaf = _node_text(type_n, src).rsplit(".", 1)[-1]
                v_name = _node_text(name_n, src).strip()
                if t_leaf == "ProcessStartInfo":
                    psi_vars.add(v_name)
                elif t_leaf in _CS_UNSAFE_DESER_TYPES:
                    deser_vars.add(v_name)
        elif node.type == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.named_children[-1] if len(node.named_children) >= 2 else None
            if name_n and val_n and val_n.type == "object_creation_expression":
                t_node = val_n.child_by_field_name("type")
                t_leaf = _node_text(t_node, src).rsplit(".", 1)[-1] if t_node else ""
                v_name = _node_text(name_n, src).strip()
                if t_leaf == "ProcessStartInfo":
                    psi_vars.add(v_name)
                    if _cs_psi_is_unsafe(val_n, src):
                        psi_unsafe_vars.add(v_name)
                    ctor_args = _cs_unwrap_args(val_n.child_by_field_name("arguments"))
                    if ctor_args:
                        fn_txt = _strip_quotes(_node_text(ctor_args[0], src)).lower()
                        psi_file_is_shell_or_dyn[v_name] = (
                            fn_txt in _CS_SHELL_BINARIES
                            or not _is_const_expr(ctor_args[0], "csharp")
                        )
                elif t_leaf in _CS_UNSAFE_DESER_TYPES:
                    deser_vars.add(v_name)
        elif node.type == "assignment_expression":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs and rhs:
                if lhs.type == "identifier" and rhs.type == "object_creation_expression":
                    t_node = rhs.child_by_field_name("type")
                    t_leaf = _node_text(t_node, src).rsplit(".", 1)[-1] if t_node else ""
                    v_name = _node_text(lhs, src).strip()
                    if t_leaf == "ProcessStartInfo":
                        psi_vars.add(v_name)
                        if _cs_psi_is_unsafe(rhs, src):
                            psi_unsafe_vars.add(v_name)
                    elif t_leaf in _CS_UNSAFE_DESER_TYPES:
                        deser_vars.add(v_name)
                elif lhs.type == "member_access_expression":
                    expr_n = lhs.child_by_field_name("expression")
                    name_n = lhs.child_by_field_name("name")
                    if expr_n and name_n and expr_n.type == "identifier":
                        v_name = _node_text(expr_n, src).strip()
                        prop = _node_text(name_n, src).strip()
                        if prop == "FileName":
                            fn_txt = _strip_quotes(_node_text(rhs, src)).lower()
                            psi_file_is_shell_or_dyn[v_name] = (
                                fn_txt in _CS_SHELL_BINARIES or not _is_const_expr(rhs, "csharp")
                            )
                        elif prop == "Arguments" and not _is_const_expr(rhs, "csharp"):
                            psi_has_dyn_args.add(v_name)

    for v_name in psi_has_dyn_args & psi_vars:
        if psi_file_is_shell_or_dyn.get(v_name, True):
            psi_unsafe_vars.add(v_name)

    for node in _walk(root):
        if node.type == "invocation_expression":
            func = node.child_by_field_name("function")
            if func and func.type == "member_access_expression":
                expr_n = func.child_by_field_name("expression")
                name_n = func.child_by_field_name("name")
                if (
                    expr_n
                    and name_n
                    and expr_n.type == "identifier"
                    and _node_text(name_n, src) in {"Deserialize", "UnsafeDeserialize"}
                ):
                    recv_name = _node_text(expr_n, src).strip()
                    if recv_name in deser_vars:
                        deser_called_vars.add(recv_name)

    for node in _walk(root):
        line = node.start_point.row + 1
        if node.type == "invocation_expression":
            func = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if not func or not args_node:
                continue
            args = _cs_unwrap_args(args_node)
            func_text = _node_text(func, src)
            method_name = ""
            expr_node: Node | None = None
            if func.type == "member_access_expression":
                expr_node = func.child_by_field_name("expression")
                name_n = func.child_by_field_name("name")
                if name_n is not None:
                    if name_n.type == "generic_name" and name_n.named_children:
                        method_name = _node_text(name_n.named_children[0], src)
                    else:
                        method_name = _node_text(name_n, src)

            # 1. EF Core FromSqlRaw / ExecuteSqlRaw dynamic SQLi
            if method_name in _CS_SQL_RAW_METHODS and args:
                if _is_dynamic_string_expr(args[0], "csharp", src, dyn_vars):
                    _emit(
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
                    arg0_txt = _strip_quotes(_node_text(args[0], src)).lower()
                    is_array_arg = args[1].type in {
                        "array_creation_expression",
                        "implicit_array_creation_expression",
                        "collection_expression",
                    }
                    if (
                        not is_array_arg
                        and (
                            arg0_txt in _CS_SHELL_BINARIES or not _is_const_expr(args[0], "csharp")
                        )
                        and not _is_const_expr(args[1], "csharp")
                    ):
                        is_cmdi = True
                elif len(args) == 1:
                    arg0 = args[0]
                    if arg0.type == "object_creation_expression":
                        t_node = arg0.child_by_field_name("type")
                        t_leaf = _node_text(t_node, src).rsplit(".", 1)[-1] if t_node else ""
                        if t_leaf == "ProcessStartInfo" and _cs_psi_is_unsafe(arg0, src):
                            is_cmdi = True
                    elif arg0.type == "identifier" and _node_text(arg0, src).strip() in psi_vars:
                        is_cmdi = _node_text(arg0, src).strip() in psi_unsafe_vars
                    elif not _is_const_expr(arg0, "csharp"):
                        is_cmdi = True
                if is_cmdi:
                    _emit(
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
                    t_leaf = _node_text(t_node, src).rsplit(".", 1)[-1] if t_node else ""
                    is_unsafe_recv = t_leaf in _CS_UNSAFE_DESER_TYPES
                elif expr_node.type == "identifier":
                    is_unsafe_recv = _node_text(expr_node, src).strip() in deser_vars
                if is_unsafe_recv:
                    _emit(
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
            type_leaf = _node_text(type_node, src).rsplit(".", 1)[-1]

            # 3b. Direct instantiation without tracked .Deserialize() call
            if type_leaf in _CS_UNSAFE_DESER_TYPES:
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
                    if name_n and _node_text(name_n, src).strip() in deser_called_vars:
                        continue
                _emit(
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
            elif type_leaf == "XmlTextReader" and not _cs_xml_reader_hardened(node, src):
                _emit(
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


def _rb_array_is_shell_cmd(arr_node: Node, src: bytes) -> bool:
    elems = [c for c in arr_node.named_children if c.type != "comment"]
    return (
        len(elems) >= 3
        and _strip_quotes(_node_text(elems[0], src)) in _SHELL_BINARIES
        and _strip_quotes(_node_text(elems[1], src)) in _SHELL_FLAGS
        and not _is_const_expr(elems[2], "ruby")
    )


def _scan_ruby(
    root: Node,
    src: bytes,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    dyn_vars = _collect_dynamic_vars(root, "ruby", src)
    for node in _walk(root):
        if node.type != "call":
            continue
        method_node = node.child_by_field_name("method")
        args_node = node.child_by_field_name("arguments")
        if method_node is None or args_node is None:
            continue
        recv_node = node.child_by_field_name("receiver")
        recv_text = _node_text(recv_node, src) if recv_node is not None else ""
        method_name = _node_text(method_node, src)
        args = [c for c in args_node.named_children if c.type != "comment"]
        if not args:
            continue
        line = node.start_point.row + 1

        # 1. eval / instance_eval / class_eval dynamic
        if method_name in _RB_EVAL_METHODS:
            is_target_eval = (
                recv_node is None
                or recv_text in {"Kernel", "TOPLEVEL_BINDING"}
                or method_name in {"instance_eval", "class_eval"}
            )
            if is_target_eval and not _is_const_expr(args[0], "ruby"):
                _emit(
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
                    is_rb_cmdi = _rb_array_is_shell_cmd(cmd_args[0], src)
                elif not _is_const_expr(cmd_args[0], "ruby"):
                    is_rb_cmdi = True
            elif len(cmd_args) >= 2:
                if cmd_args[0].type == "array":
                    is_rb_cmdi = (
                        len(cmd_args) >= 3
                        and bool(cmd_args[0].named_children)
                        and _strip_quotes(_node_text(cmd_args[0].named_children[0], src))
                        in _SHELL_BINARIES
                        and _strip_quotes(_node_text(cmd_args[1], src)) in _SHELL_FLAGS
                        and not _is_const_expr(cmd_args[2], "ruby")
                    )
                elif (
                    _strip_quotes(_node_text(cmd_args[0], src)) in _SHELL_BINARIES
                    and _strip_quotes(_node_text(cmd_args[1], src)) in _SHELL_FLAGS
                    and len(cmd_args) >= 3
                    and not _is_const_expr(cmd_args[2], "ruby")
                ) or not _is_const_expr(cmd_args[0], "ruby"):
                    is_rb_cmdi = True
        elif recv_text == "Kernel" and method_name == "open":
            is_rb_cmdi = not _is_const_expr(args[0], "ruby")
        elif recv_node is None and method_name == "open":
            arg0_raw = _node_text(args[0], src).lstrip()
            is_rb_cmdi = not _is_const_expr(args[0], "ruby") and arg0_raw.startswith(('"|', "'|"))
        elif recv_text == "IO" and method_name == "popen":
            cmd_args = args[1:] if args[0].type == "hash" and len(args) >= 2 else args
            if cmd_args[0].type == "array":
                is_rb_cmdi = _rb_array_is_shell_cmd(cmd_args[0], src)
            elif not _is_const_expr(cmd_args[0], "ruby"):
                is_rb_cmdi = True

        if is_rb_cmdi:
            _emit(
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
        if recv_text in _RB_DESER_RECEIVERS and method_name in {"load", "restore", "unsafe_load"}:
            has_permitted_classes = False
            if recv_text in {"YAML", "Psych"} and method_name == "load":
                for arg in args[1:]:
                    if arg.type == "pair":
                        k = arg.child_by_field_name("key")
                        if k and _node_text(k, src).lstrip(":") == "permitted_classes":
                            has_permitted_classes = True
                    elif arg.type == "hash":
                        for child in arg.named_children:
                            if child.type == "pair":
                                k = child.child_by_field_name("key")
                                if k and _node_text(k, src).lstrip(":") == "permitted_classes":
                                    has_permitted_classes = True
            if not has_permitted_classes and not _is_const_expr(args[0], "ruby"):
                _emit(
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
            if _is_dynamic_string_expr(sql_arg, "ruby", src, dyn_vars):
                _emit(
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


def scan_file_with_ast_rules(
    file_path: str,
    source: str,
    language: str,
) -> list[dict[str, Any]]:
    """Run Tree-sitter structural AST security rules on a single source file."""
    lang = _canonical_lang(language)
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
    elif lang == "csharp":
        _scan_csharp(root, source_bytes, rel_path, lines, findings, seen)
    elif lang == "ruby":
        _scan_ruby(root, source_bytes, rel_path, lines, findings, seen)

    return findings


__all__ = ["AST_SUPPORTED_LANGUAGES", "scan_file_with_ast_rules"]
