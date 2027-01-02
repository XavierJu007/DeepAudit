"""Shared constants, language tables, regexes, and parser config for AST rules."""

from __future__ import annotations

import re
import threading
from typing import Literal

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
_PY_JINJA2_IMPORT_RE = re.compile(r"^[ \t]*(?:import|from)[ \t]+jinja2\b", re.MULTILINE)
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
