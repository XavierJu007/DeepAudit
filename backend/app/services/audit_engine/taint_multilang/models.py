"""Result dataclass, language normalization map, guard regexes, and sanitizer specs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from tree_sitter import Node
from tree_sitter_language_pack import SupportedLanguage

_LANG_MAP: dict[str, SupportedLanguage] = {
    "python": "python",
    "py": "python",
    "javascript": "javascript",
    "js": "javascript",
    "jsx": "javascript",
    "mjs": "javascript",
    "cjs": "javascript",
    "vue": "javascript",
    "typescript": "typescript",
    "ts": "typescript",
    "tsx": "typescript",
    "java": "java",
    "kotlin": "kotlin",
    "kt": "kotlin",
    "kts": "kotlin",
    "csharp": "csharp",
    "cs": "csharp",
    "go": "go",
    "golang": "go",
    "php": "php",
    "c": "c",
    "h": "c",
    "cpp": "cpp",
    "cc": "cpp",
    "cxx": "cpp",
    "hpp": "cpp",
    "hh": "cpp",
    "hxx": "cpp",
    "rust": "rust",
    "rs": "rust",
}

_COMMENT_TYPES = frozenset(
    {"comment", "line_comment", "block_comment", "multiline_comment", "doc_comment"}
)

_SHELL_BINS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/sh",
        "/usr/bin/bash",
    }
)

_AUTH_CHECK_RE = re.compile(
    r"(?:require_auth|require_role|require_admin|verify_token|check_permission|"
    r"has_permission|is_authenticated|authorize|login_required|permission_required|"
    r"current_user|rbac|authz|HTTPException\s*\([^)]*(?:401|403)|"
    r"status_code\s*=\s*(?:401|403)|PermissionError|Unauthorized|Forbidden|"
    r"@PreAuthorize|@Secured|@RolesAllowed|hasAuthority|hasRole|"
    r"SecurityContextHolder|AuthMiddleware|\[Authorize\b|User\.IsInRole)",
    re.I,
)

_PATH_CHECK_RE = re.compile(
    r"(?:commonpath|realpath|filepath\.Clean|path\.resolve|normalize\s*\(|"
    r"startsWith\s*\(|startswith\s*\(|strings\.HasPrefix|os\.path\.abspath)",
)

_BOUNDS_CHECK_RE = re.compile(r"(?:sizeof\s*\(|MAX_[A-Z0-9_]+|BUF_[A-Z0-9_]+|\bBUFSIZ\b)")
_UNBOUNDED_SCANF_RE = re.compile(r"(?<!\d)%s")
_STR_LIT_STRIP_RE = re.compile(r"""'[^'\\]*(?:\\.[^'\\]*)*'|"[^"\\]*(?:\\.[^"\\]*)*"|`[^`]*`""")
_NEG_NULL_RE = re.compile(
    r"\bis\s+(?:None|False)\b|(?<![!=])===?\s*(?:None|null|undefined|nil|false|False|-1)\b"
    r"|\.indexOf\([^()]*\)\s*<\s*0\b|\bnot\s+in\b"
)
_POS_NEQ_RE = re.compile(r"!==?\s*(?:None|null|undefined|nil|false|False|-1)\b")


def _is_neg_guard(text: str) -> bool:
    cleaned = _STR_LIT_STRIP_RE.sub('""', text)
    return bool(
        _NEG_NULL_RE.search(cleaned) or ("!=" in cleaned and not _POS_NEQ_RE.search(cleaned))
    )


def _c_bounds_is_neg(node: Node | None, cond_text: str) -> bool | None:
    if node is not None and node.type == "binary_expression":
        op_node = node.child_by_field_name("operator")
        ln = node.child_by_field_name("left")
        rn = node.child_by_field_name("right")
        op = (
            op_node.text.decode("utf-8", errors="replace").strip()
            if op_node is not None and op_node.text is not None
            else ""
        )
        if op in {"<", "<=", ">", ">="} and ln is not None and rn is not None:
            ltxt = ln.text.decode("utf-8", errors="replace") if ln.text else ""
            rtxt = rn.text.decode("utf-8", errors="replace") if rn.text else ""
            l_bnd = bool(_BOUNDS_CHECK_RE.search(ltxt))
            r_bnd = bool(_BOUNDS_CHECK_RE.search(rtxt))
            if l_bnd and not r_bnd:
                return op in {"<", "<="}
            return op in {">", ">="}
    m = re.search(r"(<=?|>=?)", cond_text)
    if not m:
        return None
    op = m.group(1)
    bnd_m = _BOUNDS_CHECK_RE.search(cond_text)
    if bnd_m and bnd_m.end() <= m.start():
        return op in {"<", "<="}
    return op in {">", ">="}


_FUNC_NODE_TYPES = frozenset(
    {
        "function_definition",
        "method_declaration",
        "local_function_statement",
        "function_declaration",
        "function_item",
        "method_definition",
        "arrow_function",
        "function_expression",
        "anonymous_function_creation_expression",
    }
)

_BODY_FIELD_NAMES = ("body", "function_body")
_BLOCK_NODE_TYPES = frozenset({"block", "statement_block", "compound_statement", "function_body"})

_IF_NODE_TYPES = frozenset({"if_statement", "if_expression"})
_EARLY_EXIT_TYPES = frozenset(
    {
        "return_statement",
        "return_expression",
        "raise_statement",
        "throw_statement",
        "break_statement",
        "break_expression",
        "continue_statement",
        "continue_expression",
    }
)

# Common expression-level sanitizers -> (scope, canonical sanitizer label).
_SANITIZER_CALLS: dict[str, tuple[str, str]] = {
    # Numeric / strict coercions
    "int": ("all", "int()"),
    "float": ("all", "float()"),
    "bool": ("all", "bool()"),
    "len": ("all", "len()"),
    "Number": ("all", "Number()"),
    "parseInt": ("all", "parseInt()"),
    "parseFloat": ("all", "parseFloat()"),
    "Integer.parseInt": ("all", "Integer.parseInt()"),
    "Long.parseLong": ("all", "Long.parseLong()"),
    "strconv.Atoi": ("all", "strconv.Atoi()"),
    "strconv.ParseInt": ("all", "strconv.ParseInt()"),
    "strconv.ParseUint": ("all", "strconv.ParseUint()"),
    "intval": ("all", "intval()"),
    "floatval": ("all", "floatval()"),
    # Shell escaping
    "shlex.quote": ("all", "shlex.quote"),
    "shlex.split": ("all", "shlex.split"),
    "escapeshellarg": ("all", "shell_escape"),
    "escapeshellcmd": ("all", "shell_escape"),
    "shell_escape": ("all", "shell_escape"),
    "shell_escape::escape": ("all", "shell_escape"),
    "shell_escape::unix::escape": ("all", "shell_escape"),
    # HTML escaping
    "html.escape": ("all", "html_escape"),
    "markupsafe.escape": ("all", "html_escape"),
    "escapeHtml": ("all", "html_escape"),
    "DOMPurify.sanitize": ("all", "html_escape"),
    "htmlspecialchars": ("all", "html_escape"),
    "htmlentities": ("all", "html_escape"),
    "html.EscapeString": ("all", "html_escape"),
    "template.HTMLEscapeString": ("all", "html_escape"),
    # Path normalization / basename
    "os.path.realpath": ("all", "realpath"),
    "os.path.commonpath": ("all", "commonpath"),
    "os.path.basename": ("all", "basename"),
    "path.basename": ("all", "basename"),
    "filepath.Base": ("all", "basename"),
    "filepath.Clean": ("all", "filepath.Clean"),
    "basename": ("all", "basename"),
    # URL encoding / validation
    "urllib.parse.quote": ("all", "url_encode"),
    "encodeURIComponent": ("all", "url_encode"),
    "urlencode": ("all", "url_encode"),
    "re.fullmatch": ("all", "allowlist"),
    "validator.escape": ("all", "validator"),
    "validator.isAlphanumeric": ("all", "validator"),
    "validator.isInt": ("all", "validator"),
    "validator.isUUID": ("all", "validator"),
    # C# / ASP.NET Core
    "SqlParameter": ("all", "SqlParameter"),
    "FromSqlInterpolated": ("all", "FromSqlInterpolated"),
    "ExecuteSqlInterpolated": ("all", "ExecuteSqlInterpolated"),
    "ExecuteSqlInterpolatedAsync": ("all", "ExecuteSqlInterpolated"),
    "HtmlEncoder.Default.Encode": ("all", "HtmlEncoder"),
    "HttpUtility.HtmlEncode": ("all", "HttpUtility.HtmlEncode"),
    "System.Web.HttpUtility.HtmlEncode": ("all", "HttpUtility.HtmlEncode"),
    "int.TryParse": ("all", "int.TryParse"),
    "Int32.TryParse": ("all", "int.TryParse"),
    "Guid.TryParse": ("all", "Guid.TryParse"),
    "Path.GetFileName": ("all", "Path.GetFileName"),
    "System.IO.Path.GetFileName": ("all", "Path.GetFileName"),
}

_SANITIZER_METHOD_SUFFIXES: dict[str, str] = {
    "safeParse": "zod",
    "parse": "zod",  # only treated as zod when receiver references z/zod/schema
    "normalize": "path_normalize",
    "isInt": "validator",
    "isUUID": "validator",
    "isEmail": "validator",
    "isAlphanumeric": "validator",
    "escape": "validator",
}

_WEAK_TRANSFORM_CALL_NAMES = frozenset(
    {
        "replace",
        "replaceAll",
        "replace_all",
        "sub",
        "str_replace",
        "str_ireplace",
        "preg_replace",
        "Replace",
        "ReplaceAll",
        "addslashes",
        "mysql_escape_string",
    }
)
_NON_CONTAINING_PATH_SAN_LABELS = frozenset({"realpath", "filepath.Clean", "path_normalize"})


@dataclass(slots=True)
class MultiLangTaintResult:
    """Intra-procedural taint flow summary for a single function or method."""

    tainted_params_to_sink: dict[str, list[str]] = field(default_factory=dict)
    tainted_params_to_return: list[str] = field(default_factory=list)
    sanitizers: list[str] = field(default_factory=list)
    bypassable_guards: list[dict[str, Any]] = field(default_factory=list)
    unsafe_constructs: list[str] = field(default_factory=list)
    sinks_reached: list[str] = field(default_factory=list)
    auth_checks: list[str] = field(default_factory=list)
