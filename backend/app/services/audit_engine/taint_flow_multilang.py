"""Fast intra-procedural multi-language Tree-sitter taint flow analysis.

Covers 8 language families (11 Tree-sitter grammars):
- python
- javascript / typescript
- java / kotlin
- csharp
- go
- php
- c / cpp
- rust

Performs sequential AST-based def-use tracking, variable aliasing, object-field
propagation, string concat/interpolation tracking, return flow, sanitizer
killing, C/C++ memory/format unsafe construct detection, Rust unsafe/Command
analysis, and optional bottom-up ``callee_summaries`` propagation.
"""

from __future__ import annotations

import re
import textwrap
import threading
from dataclasses import dataclass, field
from typing import Any

from tree_sitter import Node, Parser
from tree_sitter_language_pack import get_parser

from .interproc_dispatch import (
    canonicalize_access_path,
    extract_field_literals,
)
from .sanitizer_semantics import SanitizerAssessment, assess_sanitizer

_THREAD_LOCAL = threading.local()

_LANG_MAP: dict[str, str] = {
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

# Common expression-level sanitizers -> canonical sanitizer label.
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

# Language sink maps: callee_key -> (kind, arg_indices_to_check)
# arg_indices=None means check all args (excluding kwargs like shell=...).
_PY_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "subprocess.Popen": ("cmd_exec", (0,)),
    "subprocess.run": ("cmd_exec", (0,)),
    "subprocess.call": ("cmd_exec", (0,)),
    "subprocess.check_output": ("cmd_exec", (0,)),
    "subprocess.check_call": ("cmd_exec", (0,)),
    "os.system": ("cmd_exec", (0,)),
    "os.popen": ("cmd_exec", (0,)),
    "os.execl": ("cmd_exec", None),
    "os.execv": ("cmd_exec", None),
    "os.execvp": ("cmd_exec", None),
    "eval": ("code_eval", (0,)),
    "exec": ("code_eval", (0,)),
    "compile": ("code_eval", (0,)),
    "importlib.import_module": ("code_eval", (0,)),
    "__import__": ("code_eval", (0,)),
    "yaml.load": ("deser", (0,)),
    "yaml.unsafe_load": ("deser", (0,)),
    "yaml.full_load": ("deser", (0,)),
    "pickle.loads": ("deser", (0,)),
    "pickle.load": ("deser", (0,)),
    "marshal.loads": ("deser", (0,)),
    "shelve.open": ("deser", (0,)),
    "jsonpickle.decode": ("deser", (0,)),
    "dill.loads": ("deser", (0,)),
    "cloudpickle.loads": ("deser", (0,)),
    "render_template_string": ("ssti", (0,)),
    "jinja2.Template": ("ssti", (0,)),
    "Template": ("ssti", (0,)),
    "Environment.from_string": ("ssti", (0,)),
    "from_string": ("ssti", (0,)),
    "tarfile.open": ("archive_extract", (0,)),
    "extractall": ("archive_extract", (0,)),
    "shutil.unpack_archive": ("archive_extract", (0,)),
    "requests.get": ("ssrf", (0,)),
    "requests.post": ("ssrf", (0,)),
    "requests.put": ("ssrf", (0,)),
    "requests.request": ("ssrf", (1,)),
    "httpx.get": ("ssrf", (0,)),
    "httpx.post": ("ssrf", (0,)),
    "httpx.put": ("ssrf", (0,)),
    "httpx.request": ("ssrf", (1,)),
    "urllib.request.urlopen": ("ssrf", (0,)),
    "open": ("path_io", (0,)),
    "send_file": ("path_io", (0,)),
    "os.remove": ("path_io", (0,)),
    "os.unlink": ("path_io", (0,)),
}

_JS_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "child_process.exec": ("cmd_exec", (0,)),
    "child_process.execSync": ("cmd_exec", (0,)),
    "child_process.execFile": ("cmd_exec", (0, 1)),
    "child_process.execFileSync": ("cmd_exec", (0, 1)),
    "child_process.spawn": ("cmd_exec", (0, 1)),
    "child_process.spawnSync": ("cmd_exec", (0, 1)),
    "child_process.fork": ("cmd_exec", (0, 1)),
    "exec": ("cmd_exec", (0,)),
    "execSync": ("cmd_exec", (0,)),
    "execFile": ("cmd_exec", (0, 1)),
    "execFileSync": ("cmd_exec", (0, 1)),
    "spawn": ("cmd_exec", (0, 1)),
    "spawnSync": ("cmd_exec", (0, 1)),
    "eval": ("code_eval", (0,)),
    "Function": ("code_eval", None),
    "vm.runInNewContext": ("code_eval", (0,)),
    "vm.runInThisContext": ("code_eval", (0,)),
    "vm.runInContext": ("code_eval", (0,)),
    "vm.Script": ("code_eval", (0,)),
    "vm.compileFunction": ("code_eval", (0,)),
    "runInNewContext": ("code_eval", (0,)),
    "runInThisContext": ("code_eval", (0,)),
    "runInContext": ("code_eval", (0,)),
    "ejs.render": ("ssti", (0,)),
    "pug.render": ("ssti", (0,)),
    "pug.compile": ("ssti", (0,)),
    "handlebars.compile": ("ssti", (0,)),
    "nunjucks.renderString": ("ssti", (0,)),
    "lodash.template": ("ssti", (0,)),
    "eta.render": ("ssti", (0,)),
    "node-serialize.unserialize": ("deser", (0,)),
    "serialize.unserialize": ("deser", (0,)),
    "unserialize": ("deser", (0,)),
    "js-yaml.load": ("deser", (0,)),
    "yaml.load": ("deser", (0,)),
    "res.redirect": ("redirect", (0,)),
    "response.redirect": ("redirect", (0,)),
    "fetch": ("ssrf", (0,)),
    "axios.get": ("ssrf", (0,)),
    "axios.post": ("ssrf", (0,)),
    "axios.put": ("ssrf", (0,)),
    "axios.request": ("ssrf", (0,)),
    "got": ("ssrf", (0,)),
    "undici.request": ("ssrf", (0,)),
    "fs.readFile": ("path_io", (0,)),
    "fs.readFileSync": ("path_io", (0,)),
    "fs.writeFile": ("path_io", (0,)),
    "fs.writeFileSync": ("path_io", (0,)),
    "fs.unlink": ("path_io", (0,)),
    "res.sendFile": ("path_io", (0,)),
    "document.write": ("xss", (0,)),
}

_JVM_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "Runtime.getRuntime().exec": ("cmd_exec", (0,)),
    "ProcessBuilder": ("cmd_exec", None),
    "parseExpression": ("ssti", (0,)),
    "SpelExpressionParser": ("ssti", (0,)),
    "Ognl.getValue": ("ssti", (0,)),
    "OgnlUtil.getValue": ("ssti", (0,)),
    "MVEL.eval": ("code_eval", (0,)),
    "ScriptEngine.eval": ("code_eval", (0,)),
    "GroovyShell.evaluate": ("code_eval", (0,)),
    "Velocity.evaluate": ("ssti", None),
    "ObjectInputStream": ("deser", (0,)),
    "readObject": ("deser", (0,)),
    "readUnshared": ("deser", (0,)),
    "XMLDecoder": ("deser", (0,)),
    "XStream.fromXML": ("deser", (0,)),
    "fromXML": ("deser", (0,)),
    "Yaml.load": ("deser", (0,)),
    "JSON.parseObject": ("deser", (0,)),
    "JSON.parse": ("deser", (0,)),
    "HessianInput": ("deser", (0,)),
    "readClassAndObject": ("deser", (0,)),
    "InitialContext.lookup": ("jndi", (0,)),
    "Context.lookup": ("jndi", (0,)),
    "Class.forName": ("code_eval", (0,)),
    "Method.invoke": ("code_eval", (0,)),
    "URLClassLoader": ("code_eval", (0,)),
    "DriverManager.getConnection": ("jndi", (0,)),
    "DocumentBuilderFactory": ("xxe", None),
    "SAXParserFactory": ("xxe", None),
    "XMLInputFactory": ("xxe", None),
    "RestTemplate": ("ssrf", None),
    "WebClient": ("ssrf", None),
    "URL.openConnection": ("ssrf", (0,)),
    "Files.write": ("path_io", (0,)),
    "Files.writeString": ("path_io", (0,)),
    "FileOutputStream": ("path_io", (0,)),
}

_CSHARP_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "SqlCommand": ("sql_exec", (0,)),
    "System.Data.SqlClient.SqlCommand": ("sql_exec", (0,)),
    "Microsoft.Data.SqlClient.SqlCommand": ("sql_exec", (0,)),
    "FromSqlRaw": ("sql_exec", (0,)),
    "ExecuteSqlRaw": ("sql_exec", (0,)),
    "ExecuteSqlRawAsync": ("sql_exec", (0,)),
    "Process.Start": ("cmd_exec", None),
    "System.Diagnostics.Process.Start": ("cmd_exec", None),
    "BinaryFormatter.Deserialize": ("deser", (0,)),
    "File.ReadAllText": ("path_io", (0,)),
    "File.ReadAllTextAsync": ("path_io", (0,)),
    "File.OpenRead": ("path_io", (0,)),
    "File.Open": ("path_io", (0,)),
    "System.IO.File.ReadAllText": ("path_io", (0,)),
    "System.IO.File.ReadAllTextAsync": ("path_io", (0,)),
    "System.IO.File.OpenRead": ("path_io", (0,)),
    "System.IO.File.Open": ("path_io", (0,)),
    "HttpClient.GetAsync": ("ssrf", (0,)),
    "GetAsync": ("ssrf", (0,)),
    "Html.Raw": ("xss", (0,)),
}

_CS_REQUEST_SOURCE_RE = re.compile(r"(?:^|\.)(Request\.(?:Query|Form|Headers|Cookies))(?:\.|$)")
_CS_HTTP_ATTR_RE = re.compile(r"\[(?:Http(?:Get|Post|Put|Delete|Patch))\b")
_CS_PARAM_BIND_ATTR_RE = re.compile(r"\[From(?:Query|Body|Route|Header)\b")
_CS_TRYPARSE_RE = re.compile(r"\b(?:int|Int32|long|Int64|Guid)\.TryParse\s*\(")
_CS_ATTR_STRIP_RE = re.compile(
    r"\[[A-Za-z_]\w*(?:\s*\([^)]*\))?(?:\s*,\s*[A-Za-z_]\w*(?:\s*\([^)]*\))?)*\]"
)

_GO_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "plugin.Open": ("code_eval", (0,)),
    "syscall.Exec": ("cmd_exec", (0, 1)),
    "http.Get": ("ssrf", (0,)),
    "http.Post": ("ssrf", (0,)),
    "http.NewRequest": ("ssrf", (1,)),
    "http.NewRequestWithContext": ("ssrf", (2,)),
    "os.Open": ("path_io", (0,)),
    "os.OpenFile": ("path_io", (0,)),
    "os.ReadFile": ("path_io", (0,)),
    "os.WriteFile": ("path_io", (0,)),
    "ioutil.WriteFile": ("path_io", (0,)),
    "os.Create": ("path_io", (0,)),
    "os.Remove": ("path_io", (0,)),
    "template.HTML": ("xss", (0,)),
    "template.JS": ("xss", (0,)),
}

_PHP_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "shell_exec": ("cmd_exec", (0,)),
    "exec": ("cmd_exec", (0,)),
    "system": ("cmd_exec", (0,)),
    "passthru": ("cmd_exec", (0,)),
    "popen": ("cmd_exec", (0,)),
    "proc_open": ("cmd_exec", (0,)),
    "pcntl_exec": ("cmd_exec", (0, 1)),
    "eval": ("code_eval", (0,)),
    "assert": ("code_eval", (0,)),
    "call_user_func": ("code_eval", (0,)),
    "call_user_func_array": ("code_eval", (0,)),
    "create_function": ("code_eval", (0,)),
    "ReflectionFunction": ("code_eval", (0,)),
    "ReflectionMethod": ("code_eval", (0,)),
    "createTemplate": ("ssti", (0,)),
    "unserialize": ("deser", (0,)),
    "simplexml_load_string": ("xxe", (0,)),
    "curl_exec": ("ssrf", (0,)),
    "mysqli_query": ("sql_exec", (1,)),
    "mysql_query": ("sql_exec", (0,)),
    "include": ("path_io", (0,)),
    "include_once": ("path_io", (0,)),
    "require": ("path_io", (0,)),
    "require_once": ("path_io", (0,)),
    "file_get_contents": ("path_io", (0,)),
    "file_put_contents": ("path_io", (0,)),
    "move_uploaded_file": ("path_io", (1,)),
    "fopen": ("path_io", (0, 1)),
    "copy": ("path_io", (0, 1)),
    "rename": ("path_io", (0, 1)),
    "readfile": ("path_io", (0,)),
    "unlink": ("path_io", (0,)),
}

_PHP_SUPERGLOBALS = frozenset({"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER", "$_FILES"})
_PHP_INT_CAST_TYPES = frozenset({"int", "integer", "float", "double", "real", "bool", "boolean"})
_PHP_INCLUDE_NODE_TYPES = frozenset(
    {
        "include_expression",
        "include_once_expression",
        "require_expression",
        "require_once_expression",
        "eval_expression",
    }
)
_PHP_SQL_METHODS = frozenset(
    {"select", "raw", "statement", "unprepared", "whereRaw", "selectRaw", "orderByRaw", "havingRaw"}
)
_PHP_REQUEST_METHODS = frozenset({"input", "query", "get"})
_PHP_NAMED_PLACEHOLDER_RE = re.compile(r"(?<!:):[A-Za-z_]\w*")
_RUST_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "sqlx::query": ("sql_exec", (0,)),
    "sqlx::query_as": ("sql_exec", (0,)),
    "sqlx::query_scalar": ("sql_exec", (0,)),
    "diesel::sql_query": ("sql_exec", (0,)),
    "reqwest::get": ("ssrf", (0,)),
    "reqwest::blocking::get": ("ssrf", (0,)),
    "std::fs::read": ("path_io", (0,)),
    "std::fs::read_to_string": ("path_io", (0,)),
    "std::fs::write": ("path_io", (0,)),
    "fs::read": ("path_io", (0,)),
    "fs::read_to_string": ("path_io", (0,)),
    "fs::write": ("path_io", (0,)),
    "std::fs::File::open": ("path_io", (0,)),
    "fs::File::open": ("path_io", (0,)),
    "File::open": ("path_io", (0,)),
}
_RUST_EXTRACTOR_TYPES = frozenset({"Query", "Path", "Json", "Form"})
_RUST_NUMERIC_TYPES = frozenset(
    {
        "i8",
        "i16",
        "i32",
        "i64",
        "i128",
        "isize",
        "u8",
        "u16",
        "u32",
        "u64",
        "u128",
        "usize",
        "f32",
        "f64",
        "bool",
    }
)
_RUST_INLINE_FMT_VAR_RE = re.compile(r"(?<!\{)\{([A-Za-z_]\w*)(?::[^}]*)?\}(?!\})")
_RUST_ARRAY_ALLOWLIST_RE = re.compile(r"""\[[^\]]*["'][^"']+["'][^\]]*\]\.contains\s*\(""")
_RUST_ROUTE_ATTR_RE = re.compile(
    r"#\[\s*(?:(?:actix_web|rocket)::)?(?:get|post|put|patch|delete|head|options|route)\s*\(",
    re.I,
)
_PY_REQUEST_ATTRS = frozenset(
    {
        "args",
        "form",
        "json",
        "values",
        "data",
        "files",
        "cookies",
        "headers",
        "GET",
        "POST",
        "BODY",
        "body",
        "query_params",
    }
)

_C_UNSAFE_SINKS: dict[str, tuple[str, tuple[int, ...] | None, bool]] = {
    # name -> (label, tainted_arg_indices, always_flag_unsafe)
    "strcpy": ("strcpy", (1,), True),
    "strcat": ("strcat", (1,), True),
    "sprintf": ("sprintf", None, True),
    "vsprintf": ("vsprintf", None, True),
    "gets": ("gets", (0,), True),
    "memcpy": ("memcpy", (1, 2), True),
    "memmove": ("memmove", (1, 2), False),
    "system": ("system", (0,), True),
    "popen": ("popen", (0,), True),
    "execl": ("exec", None, True),
    "execlp": ("exec", None, True),
    "execle": ("exec", None, True),
    "execv": ("exec", None, True),
    "execvp": ("exec", None, True),
    "execve": ("exec", None, True),
}

_C_SANITIZING_COPY = frozenset({"strncpy", "strlcpy", "strlcat"})
_C_FORMAT_FUNCS: dict[str, int] = {"printf": 0, "fprintf": 1, "syslog": 1, "vprintf": 0}
_C_SCANF_FUNCS: dict[str, int] = {"scanf": 0, "fscanf": 1, "sscanf": 1}

_SQL_METHOD_NAMES = frozenset(
    {
        "execute",
        "executemany",
        "raw",
        "query",
        "execQuery",
        "executeQuery",
        "executeUpdate",
        "createQuery",
        "Query",
        "Exec",
        "QueryRow",
        "QueryContext",
        "ExecContext",
        "QueryRowContext",
    }
)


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


def _normalize_lang(language: str) -> str | None:
    return _LANG_MAP.get((language or "").strip().lower())


def _get_parser(lang: str) -> Parser:
    cache: dict[str, Parser] | None = getattr(_THREAD_LOCAL, "parsers", None)
    if cache is None:
        cache = {}
        _THREAD_LOCAL.parsers = cache
    parser = cache.get(lang)
    if parser is None:
        parser = get_parser(lang)
        cache[lang] = parser
    return parser


def _count_errors(root: Node) -> int:
    count = 0
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            count += 1
            continue
        if node.has_error:
            stack.extend(node.children)
    return count


def _parse_fragment(lang: str, source: str) -> tuple[Node, int, bool]:
    """Parse ``source`` with minimal wrapper fallback, returning ``(root, line_offset, wrapped_fn)``."""
    parser = _get_parser(lang)
    dedented = textwrap.dedent(source)
    candidates: list[tuple[str, int, bool]] = []

    if lang == "python":
        candidates.append((dedented, 0, False))
        indented = textwrap.indent(dedented, "    ")
        candidates.append((f"def __sl_w__():\n{indented}\n", 1, True))
    elif lang == "php":
        if "<?" in dedented:
            candidates.append((dedented, 0, False))
        else:
            candidates.append((f"<?php\n{dedented}\n", 1, False))
            candidates.append((f"<?php\nclass __SLW__ {{\n{dedented}\n}}\n", 2, False))
            candidates.append((f"<?php\nfunction __sl_w__() {{\n{dedented}\n}}\n", 2, True))
    elif lang == "java":
        candidates.append((dedented, 0, False))
        candidates.append((f"class __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"class __SLW__ {{ void __sl_w__() {{\n{dedented}\n}} }}\n", 1, True))
    elif lang == "kotlin":
        candidates.append((dedented, 0, False))
        candidates.append((f"class __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"fun __sl_w__() {{\n{dedented}\n}}\n", 1, True))
    elif lang == "csharp":
        candidates.append((dedented, 0, False))
        candidates.append((f"class __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"class __SLW__ {{ void __sl_w__() {{\n{dedented}\n}} }}\n", 1, True))
    elif lang == "go":
        if re.search(r"^\s*package\s+", dedented, re.M):
            candidates.append((dedented, 0, False))
        else:
            candidates.append((f"package __slp__\n{dedented}\n", 1, False))
            candidates.append((f"package __slp__\nfunc __sl_w__() {{\n{dedented}\n}}\n", 2, True))
    elif lang in {"javascript", "typescript"}:
        candidates.append((dedented, 0, False))
        candidates.append((f"class __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"function __sl_w__() {{\n{dedented}\n}}\n", 1, True))
    elif lang in {"c", "cpp"}:
        candidates.append((dedented, 0, False))
        candidates.append((f"void __sl_w__() {{\n{dedented}\n}}\n", 1, True))
        candidates.append((f"class __SLW__ {{\npublic:\n{dedented}\n}};\n", 2, False))
    elif lang == "rust":
        candidates.append((dedented, 0, False))
        candidates.append((f"impl __SLW__ {{\n{dedented}\n}}\n", 1, False))
        candidates.append((f"fn __sl_w__() {{\n{dedented}\n}}\n", 1, True))
    else:
        candidates.append((dedented, 0, False))

    best: tuple[Node, int, bool, int] | None = None
    for code, offset, wrapped_fn in candidates:
        tree = parser.parse(code.encode("utf-8", errors="replace"))
        root = tree.root_node
        if not root.has_error:
            return root, offset, wrapped_fn
        errs = _count_errors(root)
        if best is None or errs < best[3]:
            best = (root, offset, wrapped_fn, errs)
    assert best is not None
    return best[0], best[1], best[2]


def _node_text(node: Node | None) -> str:
    if node is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _split_sig_params(param_text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in param_text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_rust_extractor_bindings(pattern_text: str) -> list[str]:
    cleaned = pattern_text.strip()
    m = re.match(
        r"^(?:[A-Za-z_]\w*::)*(?:Query|Path|Json|Form)\s*\((.*)\)\s*$",
        cleaned,
        re.S,
    )
    if not m:
        return []
    inner = m.group(1).strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    return [
        ident
        for tok in _split_sig_params(inner)
        if re.match(r"^[A-Za-z_]\w*$", (ident := tok.strip().removeprefix("mut ").strip()))
    ]


def _extract_params_from_sig(signature: str) -> list[str]:
    m = re.search(r"func\s*\([^)]*\)\s*[A-Za-z_]\w*\s*\(([^)]*)\)", signature)
    if not m:
        # Skip leading Java/Kotlin annotations and C# attributes with parens.
        cleaned = re.sub(r"@[A-Za-z_]\w*\s*\([^)]*\)", "", signature)
        cleaned = _CS_ATTR_STRIP_RE.sub("", cleaned)
        m = re.search(r"\((.*)\)", cleaned, re.S)
    if not m:
        return []
    params: list[str] = []
    for raw in _split_sig_params(m.group(1)):
        tok = raw.strip()
        if not tok or tok in {"*", "/", "void", "..."}:
            continue
        if "=" in tok:
            tok = tok.split("=", 1)[0].strip()
        tok = re.sub(r"\[[^\]]*\]$", "", tok).strip()
        if ":" in tok and "::" not in tok.split(":", 1)[0]:
            lhs = tok.split(":", 1)[0].strip()
            extracted = _extract_rust_extractor_bindings(lhs)
            if extracted:
                params.extend(extracted)
                continue
            name = lhs.lstrip("*&").split()[-1]
        elif ":" in tok:
            lhs = re.split(r"(?<!:):(?!:)", tok, maxsplit=1)[0].strip()
            extracted = _extract_rust_extractor_bindings(lhs)
            if extracted:
                params.extend(extracted)
                continue
            name = lhs.lstrip("*&").split()[-1]
        elif php_var := re.search(r"\$[A-Za-z_]\w*", tok):
            name = php_var.group(0)
        else:
            parts = tok.split()
            if not parts:
                continue
            # Go style `name type` vs C/Java style `type name`.
            if (
                len(parts) >= 2
                and parts[0].isidentifier()
                and parts[0]
                not in {
                    "const",
                    "final",
                    "mut",
                    "var",
                    "val",
                    "unsigned",
                    "signed",
                    "struct",
                    "enum",
                    "char",
                    "int",
                    "long",
                    "short",
                    "float",
                    "double",
                    "void",
                    "bool",
                    "byte",
                    "string",
                    "String",
                    "Object",
                    "size_t",
                }
            ):
                if re.match(r"^[A-Z]", parts[0]) and re.match(r"^[a-z]", parts[-1]):
                    name = parts[-1].lstrip("*&")
                else:
                    name = parts[0].lstrip("*&")
            else:
                name = parts[-1].lstrip("*&")
        name = name.lstrip("*&").strip()
        if name in {"self", "cls", "this", "void", ""}:
            continue
        if re.match(r"^[A-Za-z_$][\w$]*$", name):
            params.append(name)
    return params


def _summary_get(summary: Any, key: str, default: Any = None) -> Any:
    if isinstance(summary, dict):
        return summary.get(key, default)
    return getattr(summary, key, default)


def _is_string_literal_node(node: Node | None, lang: str) -> bool:
    if node is None:
        return False
    if node.type in {
        "raw_string_literal",
        "character_literal",
        "interpreted_string_literal",
        "verbatim_string_literal",
    }:
        return True
    if node.type in {"string_literal", "string"}:
        # Check for Python f-string / Kotlin string interpolation.
        for child in node.named_children:
            if child.type in {
                "interpolation",
                "interpolated_identifier",
                "interpolated_expression",
                "variable_name",
                "template_substitution",
            }:
                return False
        if lang == "python":
            txt = _node_text(node).lstrip()
            if txt.startswith(('f"', "f'", 'F"', "F'", 'fr"', "fr'", 'rf"', "rf'")):
                return False
        return True
    if node.type == "template_string":
        return not any(c.type == "template_substitution" for c in node.named_children)
    if node.type == "encapsed_string":
        return not any(c.type == "variable_name" for c in node.named_children)
    if node.type == "parenthesized_expression" and len(node.named_children) == 1:
        return _is_string_literal_node(node.named_children[0], lang)
    if node.type == "argument" and len(node.named_children) == 1:
        return _is_string_literal_node(node.named_children[0], lang)
    return False


def _string_literal_value(node: Node | None, lang: str) -> str | None:
    if not _is_string_literal_node(node, lang) or node is None:
        return None
    txt = _node_text(node).strip()
    if len(txt) >= 2 and txt[0] in {"'", '"', "`"} and txt[-1] == txt[0]:
        return txt[1:-1]
    if txt.startswith(('r#"', 'r"')) and txt.endswith(('"#', '"')):
        return txt.strip('r#"')
    return txt


def _normalize_var_key(node: Node, lang: str) -> str | None:
    ntype = node.type
    if ntype in {"identifier", "simple_identifier", "variable_name"}:
        return _node_text(node).strip()
    if ntype in {
        "attribute",
        "member_expression",
        "field_expression",
        "selector_expression",
        "navigation_expression",
        "member_access_expression",
    }:
        txt = re.sub(r"\s+", "", _node_text(node)).replace("->", ".")
        if re.match(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$", txt):
            return txt
        return None
    if ntype in {
        "pointer_declarator",
        "array_declarator",
        "reference_declarator",
        "parenthesized_declarator",
        "parenthesized_expression",
        "argument",
    }:
        for child in node.named_children:
            key = _normalize_var_key(child, lang)
            if key:
                return key
    if ntype in {"subscript", "subscript_expression", "index_expression", "element_access_expression"}:
        obj = (
            node.child_by_field_name("value")
            or node.child_by_field_name("object")
            or node.child_by_field_name("expression")
            or (node.named_children[0] if node.named_children else None)
        )
        if obj is not None:
            return _normalize_var_key(obj, lang)
    return None


def _call_target_and_args(
    node: Node, lang: str
) -> tuple[str, Node | None, list[Node], dict[str, Node]]:
    """Return ``(callee_text, receiver_node, positional_args, keyword_args)`` for a call node."""
    pos_args: list[Node] = []
    kw_args: dict[str, Node] = {}
    receiver: Node | None = None

    if node.type == "macro_invocation":
        macro = node.child_by_field_name("macro") or (
            node.named_children[0] if node.named_children else None
        )
        name = _node_text(macro).strip()
        if name and not name.endswith("!"):
            name += "!"
        tree = node.child_by_field_name("token_tree") or next(
            (c for c in node.named_children if c.type == "token_tree"), None
        )
        if tree is not None:
            pos_args = [c for c in tree.named_children if c.type not in _COMMENT_TYPES]
        return name, None, pos_args, kw_args

    if node.type == "object_creation_expression":
        typ = node.child_by_field_name("type")
        callee = _node_text(typ).strip()
        args_node = node.child_by_field_name("arguments")
        if args_node:
            for c in args_node.named_children:
                if c.type in _COMMENT_TYPES:
                    continue
                pos_args.append(
                    c.named_children[-1] if c.type == "argument" and c.named_children else c
                )
        return callee, None, pos_args, kw_args

    if node.type == "new_expression":
        ctor = node.child_by_field_name("constructor")
        callee = _node_text(ctor).strip()
        args_node = node.child_by_field_name("arguments")
        if args_node:
            pos_args = [c for c in args_node.named_children if c.type not in _COMMENT_TYPES]
        return callee, None, pos_args, kw_args

    if node.type == "method_invocation":
        obj = node.child_by_field_name("object")
        name_node = node.child_by_field_name("name")
        receiver = obj
        mname = _node_text(name_node).strip()
        callee = f"{_node_text(obj).strip()}.{mname}" if obj is not None else mname
        args_node = node.child_by_field_name("arguments")
        if args_node:
            pos_args = [c for c in args_node.named_children if c.type not in _COMMENT_TYPES]
        return callee, receiver, pos_args, kw_args

    if node.type == "member_call_expression":
        obj = node.child_by_field_name("object")
        name_node = node.child_by_field_name("name")
        receiver = obj
        mname = _node_text(name_node).strip()
        callee = f"{_node_text(obj).strip()}->{mname}" if obj is not None else mname
        args_node = node.child_by_field_name("arguments")
        if args_node:
            for c in args_node.named_children:
                if c.type in _COMMENT_TYPES:
                    continue
                pos_args.append(
                    c.named_children[0]
                    if c.type == "argument" and len(c.named_children) == 1
                    else c
                )
        return callee, receiver, pos_args, kw_args

    if node.type == "scoped_call_expression":
        scope = node.child_by_field_name("scope")
        name_node = node.child_by_field_name("name")
        callee = (
            f"{_node_text(scope).strip()}::{_node_text(name_node).strip()}"
            if scope
            else _node_text(name_node).strip()
        )
        args_node = node.child_by_field_name("arguments")
        if args_node:
            for c in args_node.named_children:
                if c.type in _COMMENT_TYPES:
                    continue
                pos_args.append(
                    c.named_children[0]
                    if c.type == "argument" and len(c.named_children) == 1
                    else c
                )
        return callee, None, pos_args, kw_args

    func = node.child_by_field_name("function") or (
        node.named_children[0] if node.named_children else None
    )
    args_node = node.child_by_field_name("arguments")
    if args_node is None and lang == "kotlin":
        for c in node.named_children:
            if c.type == "call_suffix":
                for sub in c.named_children:
                    if sub.type == "value_arguments":
                        args_node = sub
                        break

    if func is not None and func.type == "generic_function" and lang == "rust":
        func = func.child_by_field_name("function") or func
    if func is not None and func.type in {
        "attribute",
        "member_expression",
        "field_expression",
        "selector_expression",
        "navigation_expression",
        "member_access_expression",
    }:
        receiver = (
            func.child_by_field_name("object")
            or func.child_by_field_name("value")
            or func.child_by_field_name("operand")
            or func.child_by_field_name("expression")
            or (func.named_children[0] if func.named_children else None)
        )
    callee_node = node.child_by_field_name("function") or (
        node.named_children[0] if node.named_children else None
    )
    callee = re.sub(r"\s+", "", _node_text(callee_node)) if callee_node is not None else ""
    if lang == "rust":
        callee = re.sub(r"::<[^>]*>", "", callee)

    if args_node is not None:
        for child in args_node.named_children:
            if child.type in _COMMENT_TYPES:
                continue
            if child.type == "keyword_argument":
                k = child.child_by_field_name("name")
                v = child.child_by_field_name("value")
                if k is not None and v is not None:
                    kw_args[_node_text(k).strip()] = v
            elif child.type in {"argument", "value_argument"} and child.named_children:
                pos_args.append(child.named_children[-1])
            else:
                pos_args.append(child)
    return callee, receiver, pos_args, kw_args


def _extract_rust_command_chain(node: Node) -> tuple[str | None, bool, list[Node]]:
    """If ``node`` is a ``Command::new(...).arg(...)`` chain, return ``(cmd_bin, has_dash_c, arg_nodes)``."""
    arg_nodes: list[Node] = []
    has_dash_c = False
    cur: Node | None = node
    while cur is not None and cur.type == "call_expression":
        callee, recv, args, _ = _call_target_and_args(cur, "rust")
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        if bare == "new" and ("Command::new" in callee or callee == "Command.new"):
            cmd_bin = _string_literal_value(args[0], "rust") if args else None
            if cmd_bin is None and args:
                return "__dynamic__", has_dash_c, [*args, *arg_nodes]
            return cmd_bin, has_dash_c, arg_nodes
        if bare in {"arg", "args"} and recv is not None:
            for a in args:
                items = a.named_children if a.type == "array_expression" else [a]
                for item in items:
                    val = _string_literal_value(item, "rust")
                    if val in {"-c", "/c", "/C", "-Command"}:
                        has_dash_c = True
                    else:
                        arg_nodes.append(item)
            cur = recv
            continue
        break
    return None, False, []


def _extract_rust_sqlx_chain(node: Node) -> tuple[bool, Node | None]:
    """Return ``(has_bind, query_node)`` if ``node`` is a ``sqlx::query`` or ``diesel::sql_query`` chain."""
    has_bind = False
    cur: Node | None = node
    while cur is not None and cur.type == "call_expression":
        callee, recv, _args, _ = _call_target_and_args(cur, "rust")
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        if bare == "bind" and recv is not None:
            has_bind = True
            cur = recv
            continue
        if (bare in {"query", "query_as", "query_scalar"} and "sqlx" in callee) or (
            bare == "sql_query" and ("diesel" in callee or callee == "sql_query")
        ):
            return has_bind, cur
        break
    return False, None


def _rust_parse_numeric_type(call_node: Node) -> str | None:
    """Return the parsed scalar type if ``call_node`` is ``expr.parse::<T>()`` with numeric ``T``."""
    func = call_node.child_by_field_name("function")
    if func is None or func.type != "generic_function":
        return None
    inner_fn = func.child_by_field_name("function")
    type_args = func.child_by_field_name("type_arguments")
    if inner_fn is None or type_args is None:
        return None
    if _node_text(inner_fn).rsplit(".", 1)[-1].strip() != "parse":
        return None
    raw_t = _node_text(type_args).strip().strip("<>").strip()
    return raw_t if raw_t in _RUST_NUMERIC_TYPES else None


class _TaintAnalyzer:
    def __init__(
        self,
        lang: str,
        param_names: list[str],
        line_offset: int,
        callee_summaries: dict[str, Any] | None,
    ):
        self.lang = lang
        self.line_offset = line_offset
        self.callee_summaries = callee_summaries or {}
        # Map lookup key (including bare name without $ for PHP) -> canonical param name.
        self.param_lookup: dict[str, str] = {}
        self.env: dict[str, set[str]] = {}
        self.clean_fields: set[str] = set()
        for raw in param_names:
            p = raw.strip()
            if not p:
                continue
            self.param_lookup[p] = p
            self.env[p] = {p}
            if lang == "php":
                alt = p[1:] if p.startswith("$") else f"${p}"
                self.param_lookup[alt] = p
                self.env[alt] = {p}

        self.prepared_vars: set[str] = set()
        self.php_bound_stmt_vars: set[str] = set()
        self.php_tainted_stmt_vars: set[str] = set()
        self.safe_context_markers: set[str] = set()
        self.xml_unsafe_resolver_vars: set[str] = set()
        self.binary_formatter_vars: set[str] = set()
        self.http_client_vars: set[str] = set()
        self.php_request_vars: set[str] = set()
        self.rust_cmd_vars: dict[str, tuple[str, bool]] = {}
        self.rust_canonicalized_vars: set[str] = set()
        self.in_unsafe = False
        self.to_sink: dict[str, set[str]] = {}
        self.to_return: set[str] = set()
        self.sanitizers: list[str] = []
        self.bypassable_guards: list[dict[str, Any]] = []
        self.unsafe_constructs: list[str] = []
        self.sinks_reached: list[str] = []
        self.auth_checks: list[str] = []

    def _line(self, node: Node) -> int:
        return max(1, node.start_point.row + 1 - self.line_offset)

    def _add_unique(self, target: list[str], value: str) -> None:
        if value and value not in target:
            target.append(value)

    def _record_bypassable_guard(
        self, line: int, assessment: SanitizerAssessment, snippet: str
    ) -> None:
        if any(
            g["line"] == line and g["matched_pattern"] == assessment.matched_pattern
            for g in self.bypassable_guards
        ):
            return
        self.bypassable_guards.append(
            {
                "line": line,
                "matched_pattern": assessment.matched_pattern,
                "bypass_reason": assessment.bypass_reason,
                "recommended_fix": assessment.recommended_fix,
                "snippet": snippet.strip()[:160],
            }
        )

    def _record_sink(self, line: int, label: str, origins: set[str]) -> None:
        sink_ref = f"{line}:{label}"
        self._add_unique(self.sinks_reached, sink_ref)
        for origin in origins:
            self.to_sink.setdefault(origin, set()).add(sink_ref)

    def _assign(self, lhs_key: str | None, origins: set[str]) -> None:
        if not lhs_key:
            return
        prefix = f"{lhs_key}."
        if origins:
            self.env[lhs_key] = set(origins)
            self.clean_fields.discard(lhs_key)
            for c in [x for x in self.clean_fields if x.startswith(prefix)]:
                self.clean_fields.discard(c)
        else:
            self.env.pop(lhs_key, None)
            for k in [x for x in self.env if x.startswith(prefix)]:
                self.env.pop(k, None)
            if "." in lhs_key:
                self.clean_fields.add(lhs_key)
        if self.lang == "php" and lhs_key.startswith("$"):
            bare = lhs_key[1:]
            if origins:
                self.env[bare] = set(origins)
                self.clean_fields.discard(bare)
            else:
                self.env.pop(bare, None)
                if "." in bare:
                    self.clean_fields.add(bare)

    def _clear_object_root(self, lhs_key: str) -> None:
        prefix = f"{lhs_key}."
        self.env.pop(lhs_key, None)
        for k in [x for x in self.env if x.startswith(prefix)]:
            self.env.pop(k, None)
        for c in [x for x in self.clean_fields if x == lhs_key or x.startswith(prefix)]:
            self.clean_fields.discard(c)

    def _assign_literal_fields(self, base_key: str, rhs: Node) -> bool:
        if rhs.type in {
            "dictionary",
            "object",
            "composite_literal",
            "struct_expression",
            "array_creation_expression",
        }:
            pairs = extract_field_literals(rhs, self.lang)
            if pairs or rhs.type in {"dictionary", "object"}:
                self._clear_object_root(base_key)
                for field_name, val_node in pairs:
                    child_key = f"{base_key}.{field_name}"
                    if not self._assign_literal_fields(child_key, val_node):
                        self._assign(child_key, self._eval_expr(val_node))
                return True
        return False

    def _is_field_cleaned(self, key: str) -> bool:
        if key in self.clean_fields:
            return True
        parts = key.split(".")
        for i in range(len(parts) - 1, 0, -1):
            if ".".join(parts[:i]) in self.clean_fields:
                return True
        return False

    def _lookup_field_access(self, canon_key: str) -> set[str] | None:
        """Look up a dotted access path strictly, isolating sibling fields."""
        if canon_key in self.env:
            return set(self.env[canon_key])
        if self._is_field_cleaned(canon_key):
            return set()
        parts = canon_key.split(".")
        for i in range(len(parts) - 1, 0, -1):
            parent = ".".join(parts[:i])
            if parent in self.env:
                return set(self.env[parent])
        prefix = f"{parts[0]}."
        if any(k.startswith(prefix) for k in self.env) or any(
            c.startswith(prefix) for c in self.clean_fields
        ):
            return set()
        return None

    def _lookup_var(self, key: str) -> set[str]:
        if key in self.env:
            return set(self.env[key])
        if "." in key:
            field_hit = self._lookup_field_access(key)
            if field_hit is not None:
                return field_hit
        else:
            prefix = f"{key}."
            nested: set[str] = set()
            for k, vals in self.env.items():
                if k.startswith(prefix):
                    nested.update(vals)
            if nested:
                return nested
        if self.lang == "php":
            if key in _PHP_SUPERGLOBALS:
                return {key}
            if not key.startswith("$"):
                if f"${key}" in self.env:
                    return set(self.env[f"${key}"])
                if f"${key}" in _PHP_SUPERGLOBALS:
                    return {f"${key}"}
        return set()

    def _find_callee_summary(self, callee: str) -> Any | None:
        if not self.callee_summaries or not callee:
            return None
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        for candidate in (callee, callee.replace("->", "."), bare):
            if candidate in self.callee_summaries:
                return self.callee_summaries[candidate]
        for key, val in self.callee_summaries.items():
            if key.endswith((f"::{bare}", f".{bare}")):
                return val
        return None

    def _match_sanitizer(self, callee: str, receiver: Node | None) -> str | None:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if callee in _SANITIZER_CALLS:
            return _SANITIZER_CALLS[callee][1]
        if bare in _SANITIZER_CALLS and bare not in {"escape", "parse"}:
            return _SANITIZER_CALLS[bare][1]
        if self.lang in {"javascript", "typescript"} and bare in _SANITIZER_METHOD_SUFFIXES:
            recv_txt = _node_text(receiver).lower()
            if bare in {"parse", "safeParse"}:
                if any(tok in recv_txt for tok in ("z.", "zod", "schema")):
                    return "zod"
                return None
            if bare == "normalize":
                return None
            return _SANITIZER_METHOD_SUFFIXES[bare]
        if self.lang in {"java", "kotlin"} and bare == "normalize":
            recv_txt = _node_text(receiver)
            if (
                "Path" in recv_txt
                or "Paths" in recv_txt
                or "path" in recv_txt.lower()
                or ".resolve(" in recv_txt
            ):
                return "path_normalize"
        if self.lang == "python" and bare in {"quote", "split"} and "shlex" in callee:
            return f"shlex.{bare}"
        if (
            self.lang == "python"
            and bare == "escape"
            and ("html" in callee or "markupsafe" in callee)
        ):
            return "html_escape"
        if self.lang == "go" and bare == "Clean" and "filepath" in callee:
            return "filepath.Clean"
        if self.lang == "go" and bare == "Atoi" and "strconv" in callee:
            return "strconv.Atoi()"
        if self.lang == "csharp":
            if bare == "GetFileName" and ("Path" in callee or "path" in callee.lower()):
                return "Path.GetFileName"
            if (
                bare == "Encode"
                and receiver is not None
                and "htmlencoder" in _node_text(receiver).lower()
            ):
                return "HtmlEncoder"
            if bare == "HtmlEncode" and "HttpUtility" in callee:
                return "HttpUtility.HtmlEncode"
            if bare == "TryParse" and receiver is not None:
                recv_txt = _node_text(receiver).strip()
                if recv_txt in {"int", "Int32", "System.Int32"}:
                    return "int.TryParse"
                if recv_txt in {"Guid", "System.Guid"}:
                    return "Guid.TryParse"
        return None

    def _check_auth_text(self, text: str) -> None:
        m = _AUTH_CHECK_RE.search(text)
        if m:
            self._add_unique(self.auth_checks, text.strip()[:120])

    def _check_guard_condition(
        self, cond_text: str, cond_node: Node | None
    ) -> tuple[list[str], set[str]]:
        """Inspect an ``if`` condition for sanitizer/allowlist/path/bounds checks."""
        found_sanitizers: list[str] = []
        checked_vars: set[str] = set()
        line = self._line(cond_node) if cond_node is not None else 0
        self._check_auth_text(cond_text)
        semantic = assess_sanitizer(cond_text, lang=self.lang)
        java_normalized_path = (
            self.lang in {"java", "kotlin"}
            and "path_normalize" in self.sanitizers
            and ".startsWith(" in cond_text
        )
        if semantic.classification == "weak_bypassable":
            if java_normalized_path and semantic.matched_pattern == "prefix_check_no_trailing_sep":
                found_sanitizers.append("realpath/commonpath")
            else:
                self._record_bypassable_guard(line, semantic, cond_text)
        elif _PATH_CHECK_RE.search(cond_text):
            path_eval = assess_sanitizer(cond_text, sink_kind="path", lang=self.lang)
            if path_eval.classification == "weak_bypassable" and not java_normalized_path:
                self._record_bypassable_guard(line, path_eval, cond_text)
            else:
                found_sanitizers.append("realpath/commonpath")
        elif semantic.classification == "strong":
            if semantic.matched_pattern in {"commonpath/is_relative_to", "basename"}:
                found_sanitizers.append("realpath/commonpath")
            elif semantic.matched_pattern in {
                "re.fullmatch_allowlist",
                "regex_strict_anchored_allowlist",
                "regex_anchored_allowlist",
            }:
                found_sanitizers.append("allowlist")
            elif semantic.matched_pattern == "constant_time_compare":
                # Timing-safety property only; never treat equality checks as input sanitization.
                self._add_unique(self.sanitizers, "constant_time_compare")
        allowlist_match = re.search(
            r"\b(?:ALLOWED|ALLOWLIST|WHITELIST|VALID_)\w*\b", cond_text, re.I
        ) or (self.lang == "python" and re.search(r"\b(?:in|not\s+in)\s*[\(\[\{]", cond_text))
        if allowlist_match and (semantic.classification != "weak_bypassable" or java_normalized_path):
            found_sanitizers.append("allowlist")
        if self.lang == "python" and re.search(r"\bisinstance\s*\(", cond_text):
            found_sanitizers.append("isinstance")
        if (
            self.lang in {"c", "cpp"}
            and _BOUNDS_CHECK_RE.search(cond_text)
            and re.search(r"[<>]=?", cond_text)
        ):
            found_sanitizers.append("bounds_check")
        if self.lang == "csharp" and _CS_TRYPARSE_RE.search(cond_text):
            found_sanitizers.append(
                "Guid.TryParse" if "Guid.TryParse" in cond_text else "int.TryParse"
            )
        if self.lang == "rust":
            if "starts_with(" in cond_text and (
                ".canonicalize(" in cond_text
                or (
                    cond_node is not None
                    and any(v in self.rust_canonicalized_vars for v in self._iter_identifiers(cond_node))
                )
            ):
                found_sanitizers.append("canonicalize")
            if _RUST_ARRAY_ALLOWLIST_RE.search(cond_text):
                found_sanitizers.append("allowlist")
        if found_sanitizers and cond_node is not None:
            for sub in self._iter_identifiers(cond_node):
                if sub in self.env or sub in self.param_lookup:
                    checked_vars.add(sub)
        return found_sanitizers, checked_vars

    def _iter_identifiers(self, node: Node) -> list[str]:
        out: list[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in _COMMENT_TYPES:
                continue
            if cur.type == "pair_pattern":
                val = cur.child_by_field_name("value")
                if val is not None:
                    stack.append(val)
                continue
            if cur.type in {
                "identifier",
                "simple_identifier",
                "variable_name",
                "shorthand_property_identifier_pattern",
            }:
                out.append(_node_text(cur).strip())
            else:
                stack.extend(cur.named_children)
        return out

    def _has_early_exit(self, block: Node | None) -> bool:
        if block is None:
            return False
        stack = [block]
        while stack:
            cur = stack.pop()
            if cur.type in _EARLY_EXIT_TYPES:
                return True
            if cur.type == "call_expression":
                txt = _node_text(cur)
                if re.search(r"\b(?:abort|exit|panic!|Err)\s*\(", txt):
                    return True
            if cur.type not in _IF_NODE_TYPES:
                stack.extend(cur.named_children)
        return False

    def _is_negative_guard(self, cond_text: str) -> bool:
        norm = cond_text.strip()
        while norm.startswith("(") and norm.endswith(")"):
            norm = norm[1:-1].strip()
        return bool(
            re.search(
                r"(?:^\s*(?:not\b|!)|\bnot\s+in\b|!=|>=|>|==\s*(?:NULL|null|None))",
                norm,
            )
        )

    def _eval_sql_call(
        self,
        line: int,
        callee: str,
        receiver: Node | None,
        args: list[Node],
    ) -> set[str]:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if self.lang == "go" and bare in {"QueryContext", "ExecContext", "QueryRowContext"}:
            sql_idx = 1
        elif self.lang == "php" and bare == "mysqli_query":
            sql_idx = 1
        else:
            sql_idx = 0
        if sql_idx >= len(args):
            return set()
        sql_arg = args[sql_idx]
        sql_val = _string_literal_value(sql_arg, self.lang)
        has_extra = len(args) > sql_idx + 1
        recv_key = _normalize_var_key(receiver, self.lang) if receiver is not None else None
        if bare in {"execute", "executeQuery"} and receiver is not None and receiver.type in {
            "call_expression",
            "member_call_expression",
            "method_invocation",
        }:
            rcallee, _, rargs, _ = _call_target_and_args(receiver, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement"} and rargs and not self._eval_expr(rargs[0]):
                self._add_unique(self.sanitizers, "parameterized_sql")
                return set()
        if bare in {"execute", "executeQuery"} and (
            recv_key in self.prepared_vars
            or (self.lang == "php" and recv_key in self.php_bound_stmt_vars)
        ):
            self._add_unique(self.sanitizers, "parameterized_sql")
            return set()
        has_placeholder = (
            sql_val is not None
            and has_extra
            and (
                "?" in sql_val
                or "%s" in sql_val
                or bool(re.search(r"\$\d+", sql_val))
                or (self.lang == "php" and bool(_PHP_NAMED_PLACEHOLDER_RE.search(sql_val)))
            )
        )
        if has_placeholder:
            self._add_unique(self.sanitizers, "parameterized_sql")
            return set()
        sql_taint = self._eval_expr(sql_arg)
        if sql_taint:
            self._record_sink(line, callee or bare, sql_taint)
        return sql_taint

    def _inspect_csharp_object_init(self, node: Node, target_key: str | None = None) -> bool:
        """Inspect a C# ``object_creation_expression`` initializer for XML/deser/HTTP traits.

        Returns True when an ``XmlDocument`` explicitly sets a non-null ``XmlResolver``.
        """
        typ = _node_text(node.child_by_field_name("type")).strip()
        bare_typ = typ.rsplit(".", 1)[-1]
        if target_key:
            if bare_typ == "BinaryFormatter":
                self.binary_formatter_vars.add(target_key)
            elif bare_typ == "HttpClient":
                self.http_client_vars.add(target_key)
        init = node.child_by_field_name("initializer")
        if init is None:
            return False
        unsafe_xml = False
        for child in init.named_children:
            if child.type != "assignment_expression":
                continue
            left = _node_text(child.child_by_field_name("left")).strip()
            right = child.child_by_field_name("right")
            right_txt = _node_text(right).strip()
            if left == "DtdProcessing" and "DtdProcessing.Prohibit" in right_txt:
                self._add_unique(self.sanitizers, "DtdProcessing.Prohibit")
            elif left == "XmlResolver":
                if right is not None and right.type == "null_literal":
                    self._add_unique(self.sanitizers, "XmlResolver = null")
                    if target_key:
                        self.xml_unsafe_resolver_vars.discard(target_key)
                elif bare_typ == "XmlDocument" and right is not None:
                    unsafe_xml = True
                    if target_key:
                        self.xml_unsafe_resolver_vars.add(target_key)
                    self._add_unique(self.unsafe_constructs, "XmlDocument.XmlResolver")
                    self._add_unique(self.sinks_reached, f"{self._line(node)}:XmlDocument")
        return unsafe_xml

    def _eval_call(self, node: Node) -> set[str]:
        callee, receiver, args, kw_args = _call_target_and_args(node, self.lang)
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        line = self._line(node)

        # Rust sqlx::query / diesel::sql_query, Command::new, parse::<num>(), format!, unsafe ops
        if self.lang == "rust":
            if (
                bare in {"execute", "load", "fetch_all", "fetch_one", "fetch_optional", "fetch"}
                and receiver is not None
                and receiver.type == "call_expression"
            ):
                has_bind, query_node = _extract_rust_sqlx_chain(receiver)
                if query_node is not None:
                    q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
                    if q_args:
                        q_taint = self._eval_expr(q_args[0])
                        if q_taint:
                            self._record_sink(
                                self._line(query_node), q_callee or "sqlx::query", q_taint
                            )
                        elif has_bind:
                            self._add_unique(self.sanitizers, "parameterized_sql")
                    if has_bind:
                        self._add_unique(self.sanitizers, "parameterized_sql")
                    return set()
            has_bind, query_node = _extract_rust_sqlx_chain(node)
            if query_node is not None:
                q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
                if q_args:
                    q_taint = self._eval_expr(q_args[0])
                    if q_taint:
                        self._record_sink(
                            self._line(query_node), q_callee or "sqlx::query", q_taint
                        )
                    elif has_bind:
                        self._add_unique(self.sanitizers, "parameterized_sql")
                if has_bind:
                    self._add_unique(self.sanitizers, "parameterized_sql")
                    return set()
                return set()
            parsed_num = _rust_parse_numeric_type(node)
            if parsed_num is not None:
                self._add_unique(self.sanitizers, f"parse::<{parsed_num}>()")
                return set()
            if node.type == "macro_invocation" and callee == "format!":
                origins: set[str] = set()
                for a in args:
                    lit = _string_literal_value(a, "rust")
                    if lit is not None:
                        for vname in _RUST_INLINE_FMT_VAR_RE.findall(lit):
                            origins.update(self._lookup_var(vname))
                    else:
                        origins.update(self._eval_expr(a))
                return origins
            cmd_bin, has_dash_c, cmd_args = _extract_rust_command_chain(node)
            if cmd_bin is not None:
                is_shell = cmd_bin == "__dynamic__" or cmd_bin in _SHELL_BINS
                if is_shell:
                    if cmd_bin in _SHELL_BINS and has_dash_c:
                        self._add_unique(self.unsafe_constructs, f'Command::new("{cmd_bin}")')
                    arg_origins: set[str] = set()
                    for a in cmd_args:
                        arg_origins.update(self._eval_expr(a))
                    if arg_origins and (cmd_bin == "__dynamic__" or has_dash_c):
                        self._add_unique(
                            self.unsafe_constructs,
                            f'Command::new("{cmd_bin}")'
                            if cmd_bin != "__dynamic__"
                            else "Command::new(var)",
                        )
                        self._record_sink(line, "Command::new", arg_origins)
                    return arg_origins
                # Constant non-shell Command::new("echo").arg(x) is safe from shell injection.
                self._add_unique(self.sanitizers, "constant_argv")
                return set()
            if bare in {"arg", "args"} and receiver is not None:
                recv_key = _normalize_var_key(receiver, "rust")
                if recv_key and recv_key in self.rust_cmd_vars:
                    var_bin, var_dash_c = self.rust_cmd_vars[recv_key]
                    arg_origins: set[str] = set()
                    for a in args:
                        items = a.named_children if a.type == "array_expression" else [a]
                        for item in items:
                            val = _string_literal_value(item, "rust")
                            if val in {"-c", "/c", "/C", "-Command"}:
                                var_dash_c = True
                            else:
                                arg_origins.update(self._eval_expr(item))
                    self.rust_cmd_vars[recv_key] = (var_bin, var_dash_c)
                    if var_bin == "__dynamic__" or var_bin in _SHELL_BINS:
                        if arg_origins and (var_bin == "__dynamic__" or var_dash_c):
                            self._add_unique(
                                self.unsafe_constructs,
                                f'Command::new("{var_bin}")'
                                if var_bin != "__dynamic__"
                                else "Command::new(var)",
                            )
                            self._record_sink(line, "Command::new", arg_origins)
                        return arg_origins
                    self._add_unique(self.sanitizers, "constant_argv")
                    return set()
            if bare == "transmute" and ("mem::transmute" in callee or callee == "transmute"):
                self._add_unique(self.unsafe_constructs, "transmute")
                origins = set()
                for a in args:
                    origins.update(self._eval_expr(a))
                if origins:
                    self._record_sink(line, "transmute", origins)
                return origins
            if bare in {"from_raw_parts", "from_raw_parts_mut"}:
                self._add_unique(self.unsafe_constructs, "from_raw_parts")
                origins = set()
                for a in args:
                    origins.update(self._eval_expr(a))
                if origins:
                    self._record_sink(line, bare, origins)
                return origins

        # Sanitizer call check: strong defenses kill taint; bypassable or
        # non-containing transforms record context and keep taint alive.
        san_label = self._match_sanitizer(callee, receiver)
        if san_label is not None:
            call_text = _node_text(node)
            if san_label in _NON_CONTAINING_PATH_SAN_LABELS:
                self._add_unique(self.sanitizers, san_label)
            else:
                eval_res = assess_sanitizer(call_text, lang=self.lang)
                if eval_res.classification == "weak_bypassable":
                    self._record_bypassable_guard(line, eval_res, call_text)
                else:
                    self._add_unique(self.sanitizers, san_label)
                    if (
                        self.lang == "csharp"
                        and san_label in {"int.TryParse", "Guid.TryParse"}
                        and len(args) >= 2
                    ):
                        out_name = (
                            args[1].child_by_field_name("name")
                            if args[1].type == "declaration_expression"
                            else args[1]
                        )
                        if out_name is not None:
                            self._assign(_normalize_var_key(out_name, self.lang), set())
                    return set()
        elif bare in _WEAK_TRANSFORM_CALL_NAMES:
            call_text = _node_text(node)
            eval_res = assess_sanitizer(call_text, lang=self.lang)
            if eval_res.classification == "weak_bypassable":
                self._record_bypassable_guard(line, eval_res, call_text)

        # Prepared statement creation (Java / PHP).
        if bare in {"prepareStatement", "prepare"} and args:
            sql_taint = self._eval_expr(args[0])
            if sql_taint:
                self._record_sink(line, callee, sql_taint)
            else:
                self._add_unique(self.sanitizers, "parameterized_sql")
            return set()

        # C/C++ specialized handling.
        if self.lang in {"c", "cpp"}:
            if bare in _C_SANITIZING_COPY:
                self._add_unique(self.sanitizers, bare)
                if args:
                    dst_key = _normalize_var_key(args[0], self.lang)
                    self._assign(dst_key, set())
                return set()
            if bare in {"snprintf", "vsnprintf"}:
                self._add_unique(self.sanitizers, bare)
                if args:
                    dst_key = _normalize_var_key(args[0], self.lang)
                    self._assign(dst_key, set())
                if len(args) >= 3 and not _is_string_literal_node(args[2], self.lang):
                    fmt_taint = self._eval_expr(args[2])
                    if fmt_taint:
                        self._add_unique(self.unsafe_constructs, f"{bare}(var)")
                        self._record_sink(line, bare, fmt_taint)
                return set()
            if bare in _C_FORMAT_FUNCS:
                fmt_idx = _C_FORMAT_FUNCS[bare]
                if fmt_idx < len(args) and not _is_string_literal_node(args[fmt_idx], self.lang):
                    fmt_taint = self._eval_expr(args[fmt_idx])
                    if fmt_taint:
                        self._add_unique(self.unsafe_constructs, f"{bare}(var)")
                        self._record_sink(line, bare, fmt_taint)
                return set()
            if bare in _C_SCANF_FUNCS:
                fmt_idx = _C_SCANF_FUNCS[bare]
                if fmt_idx < len(args):
                    fmt_val = _string_literal_value(args[fmt_idx], self.lang) or ""
                    if _UNBOUNDED_SCANF_RE.search(fmt_val):
                        self._add_unique(self.unsafe_constructs, f"{bare}(%s)")
                        self._add_unique(self.sinks_reached, f"{line}:{bare}")
                return set()
            if bare in _C_UNSAFE_SINKS:
                u_label, arg_idxs, always_flag = _C_UNSAFE_SINKS[bare]
                if always_flag:
                    self._add_unique(self.unsafe_constructs, u_label)
                    self._add_unique(self.sinks_reached, f"{line}:{bare}")
                if bare in {"strcpy", "strcat"} and len(args) >= 2:
                    src_taint = self._eval_expr(args[1])
                    dst_key = _normalize_var_key(args[0], self.lang)
                    if src_taint:
                        self._assign(dst_key, src_taint)
                        self._record_sink(line, bare, src_taint)
                    return src_taint
                if bare in {"memcpy", "memmove"} and len(args) >= 3:
                    src_taint = self._eval_expr(args[1])
                    len_taint = self._eval_expr(args[2])
                    dst_key = _normalize_var_key(args[0], self.lang)
                    if src_taint:
                        self._assign(dst_key, src_taint)
                    combined = src_taint | len_taint
                    if combined:
                        self._record_sink(line, bare, combined)
                    return src_taint
                if bare in {"sprintf", "vsprintf"} and len(args) >= 2:
                    all_taint: set[str] = set()
                    for a in args[1:]:
                        all_taint.update(self._eval_expr(a))
                    dst_key = _normalize_var_key(args[0], self.lang)
                    if all_taint:
                        self._assign(dst_key, all_taint)
                        self._record_sink(line, bare, all_taint)
                    return all_taint
                origins: set[str] = set()
                chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
                for a in chosen:
                    origins.update(self._eval_expr(a))
                if origins:
                    self._record_sink(line, bare, origins)
                return origins

        # Python subprocess shell=False handling + yaml.load(SafeLoader)
        if self.lang == "python":
            if callee.startswith("subprocess.") and bare in {
                "Popen",
                "run",
                "call",
                "check_output",
                "check_call",
            }:
                shell_kw = kw_args.get("shell")
                shell_txt = _node_text(shell_kw).strip() if shell_kw is not None else ""
                if shell_txt == "False":
                    self._add_unique(self.sanitizers, "shell=False")
                    return set()
                if args:
                    if shell_txt == "True" or args[0].type != "list":
                        origins = self._eval_expr(args[0])
                        if origins:
                            self._record_sink(line, callee, origins)
                        return origins
                    return set()
            if callee == "yaml.load":
                loader_kw = kw_args.get("Loader")
                if loader_kw and "SafeLoader" in _node_text(loader_kw):
                    self._add_unique(self.sanitizers, "SafeLoader")
                    return set()

        # Go exec.Command / exec.CommandContext("sh", "-c", ...) handling
        if self.lang == "go" and callee in {"exec.Command", "exec.CommandContext"} and args:
            offset = 1 if callee == "exec.CommandContext" else 0
            if len(args) > offset:
                cmd0 = _string_literal_value(args[offset], "go")
                if cmd0 in _SHELL_BINS and len(args) >= offset + 3:
                    flag = _string_literal_value(args[offset + 1], "go")
                    if flag == "-c":
                        origins = set()
                        for a in args[offset + 2 :]:
                            origins.update(self._eval_expr(a))
                        if origins:
                            self._record_sink(line, callee, origins)
                        return origins
                elif cmd0 is None:
                    origins = self._eval_expr(args[offset])
                    if origins:
                        self._record_sink(line, callee, origins)
                    return origins
                self._add_unique(self.sanitizers, "constant_argv")
                return set()

        # Node child_process spawn / spawnSync / execFile / execFileSync precision check
        if self.lang in {"javascript", "typescript"} and bare in {
            "spawn",
            "spawnSync",
            "execFile",
            "execFileSync",
        } and args:
            cmd0 = _string_literal_value(args[0], self.lang)
            opts_text = _node_text(args[2]) if len(args) >= 3 else ""
            shell_true = bool(re.search(r"\bshell\s*:\s*true\b", opts_text))
            if cmd0 is not None and cmd0 not in _SHELL_BINS and not shell_true:
                self._add_unique(self.sanitizers, "constant_argv")
                return set()
            origins = set()
            for a in args[:2]:
                origins.update(self._eval_expr(a))
            if origins:
                self._record_sink(line, callee or bare, origins)
            return origins

        # Java / Kotlin safe deserialization & expression context markers
        if self.lang in {"java", "kotlin"}:
            call_text = _node_text(node)
            if "SimpleEvaluationContext" in callee or "SimpleEvaluationContext" in call_text:
                self.safe_context_markers.add("SimpleEvaluationContext")
                if bare in {"parseExpression", "getValue"}:
                    self._add_unique(self.sanitizers, "SimpleEvaluationContext")
                    return set()
            if "SafeConstructor" in callee or "SafeConstructor" in call_text:
                self.safe_context_markers.add("SafeConstructor")
                self._add_unique(self.sanitizers, "SafeConstructor")
                return set()
            if "ObjectInputFilter" in callee or "ObjectInputFilter" in call_text:
                self.safe_context_markers.add("ObjectInputFilter")
                self._add_unique(self.sanitizers, "ObjectInputFilter")
            if bare in {"parseExpression", "getValue"} and "SimpleEvaluationContext" in self.safe_context_markers:
                self._add_unique(self.sanitizers, "SimpleEvaluationContext")
                return set()
            if bare == "load" and "Yaml" in callee and "SafeConstructor" in self.safe_context_markers:
                self._add_unique(self.sanitizers, "SafeConstructor")
                return set()

        # PHP prepared-statement binding, cURL URL propagation, and Laravel/ThinkPHP request sources.
        if self.lang == "php":
            if bare in {"bindParam", "bindValue", "bind_param", "mysqli_stmt_bind_param"}:
                stmt_node = args[0] if bare == "mysqli_stmt_bind_param" and args else receiver
                stmt_key = _normalize_var_key(stmt_node, "php") if stmt_node is not None else None
                if stmt_key and stmt_key not in self.php_tainted_stmt_vars:
                    self.php_bound_stmt_vars.add(stmt_key)
                return set()
            if bare == "mysqli_stmt_execute" and args:
                stmt_key = _normalize_var_key(args[0], "php")
                if stmt_key and (
                    stmt_key in self.prepared_vars or stmt_key in self.php_bound_stmt_vars
                ):
                    self._add_unique(self.sanitizers, "parameterized_sql")
                    return set()
                stmt_taint = self._eval_expr(args[0])
                if stmt_taint:
                    self._record_sink(line, callee or bare, stmt_taint)
                return stmt_taint
            if bare == "curl_setopt" and len(args) >= 3 and "CURLOPT_URL" in _node_text(args[1]):
                ch_key = _normalize_var_key(args[0], "php")
                url_taint = self._eval_expr(args[2])
                if ch_key and url_taint:
                    self._assign(ch_key, self._lookup_var(ch_key) | url_taint)
                return url_taint
            if receiver is None and bare == "input":
                return {"input()"}
            if receiver is not None and bare in _PHP_REQUEST_METHODS:
                recv_key = _normalize_var_key(receiver, "php")
                recv_low = (recv_key or _node_text(receiver)).strip().lower()
                if recv_key in self.php_request_vars or recv_low in {
                    "$request",
                    "$req",
                    "request",
                    "req",
                }:
                    existing = self._lookup_var(recv_key) if recv_key else set()
                    return existing or {f"$request->{bare}"}
            if bare in _PHP_SQL_METHODS and (
                "DB::" in callee
                or "Db::" in callee
                or bare in {"whereRaw", "selectRaw", "orderByRaw", "havingRaw"}
            ):
                return self._eval_sql_call(line, callee or bare, receiver, args)

        # PHP safe unserialize(..., ['allowed_classes' => false])
        if (
            self.lang == "php"
            and bare == "unserialize"
            and len(args) >= 2
            and re.search(r"allowed_classes['\"]?\s*=>\s*false", _node_text(args[1]), re.I)
        ):
            self._add_unique(self.sanitizers, "allowed_classes=false")
            return set()

        # C# XmlDocument / BinaryFormatter handling.
        if self.lang == "csharp":
            if node.type == "object_creation_expression":
                self._inspect_csharp_object_init(node)
                if bare == "XmlDocument":
                    return set()
            elif bare in {"Load", "LoadXml"} and receiver is not None:
                recv_key = _normalize_var_key(receiver, self.lang)
                inline_unsafe = (
                    receiver.type == "object_creation_expression"
                    and self._inspect_csharp_object_init(receiver)
                )
                if inline_unsafe or (recv_key and recv_key in self.xml_unsafe_resolver_vars):
                    origins = set()
                    for a in args:
                        origins.update(self._eval_expr(a))
                    if origins:
                        self._record_sink(line, "XmlDocument", origins)
                    else:
                        self._add_unique(self.sinks_reached, f"{line}:XmlDocument")
                    return origins
            elif bare == "Deserialize" and receiver is not None:
                recv_key = _normalize_var_key(receiver, self.lang)
                recv_txt = _node_text(receiver)
                if (
                    recv_key and recv_key in self.binary_formatter_vars
                ) or "BinaryFormatter" in recv_txt:
                    origins = set()
                    for a in args:
                        origins.update(self._eval_expr(a))
                    if origins:
                        self._record_sink(line, "BinaryFormatter.Deserialize", origins)
                    return origins

        # Java StringBuilder.append / C# StringBuilder.Append / Rust String::push_str mutation propagation
        if (
            (
                bare in {"append", "push_str", "WriteString"}
                or (self.lang == "csharp" and bare in {"Append", "AppendLine", "AppendFormat"})
            )
            and receiver is not None
            and args
        ):
            recv_key = _normalize_var_key(receiver, self.lang)
            arg_taint = set()
            for a in args:
                arg_taint.update(self._eval_expr(a))
            if recv_key and arg_taint:
                merged = self._lookup_var(recv_key) | arg_taint
                self._assign(recv_key, merged)
                return merged
            return self._eval_expr(receiver) | arg_taint

        # SQL execution sinks
        if bare in _SQL_METHOD_NAMES or callee in {"mysqli_query", "mysql_query"}:
            return self._eval_sql_call(line, callee or bare, receiver, args)

        # Java PreparedStatement setString/setInt marks parameterized_sql.
        if self.lang in {"java", "kotlin"} and bare in {
            "setString",
            "setInt",
            "setLong",
            "setObject",
        }:
            self._add_unique(self.sanitizers, "parameterized_sql")
            return set()

        # Language-specific sink table lookup.
        sink_spec: tuple[str, tuple[int, ...] | None] | None = None
        if self.lang == "python":
            sink_spec = _PY_SINKS.get(callee) or _PY_SINKS.get(bare)
        elif self.lang in {"javascript", "typescript"}:
            sink_spec = _JS_SINKS.get(callee) or _JS_SINKS.get(bare)
            if sink_spec and bare in {"exec", "execSync"} and receiver is not None:
                recv_txt = _node_text(receiver)
                if "re" in recv_txt.lower() or "regex" in recv_txt.lower():
                    sink_spec = None
        elif self.lang in {"java", "kotlin"}:
            sink_spec = _JVM_SINKS.get(callee) or _JVM_SINKS.get(bare)
            if sink_spec is None and bare == "exec" and "Runtime" in callee:
                sink_spec = ("cmd_exec", (0,))
            elif sink_spec is None and bare == "lookup" and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if any(tok in recv_low for tok in ("context", "jndi", "ctx")):
                    sink_spec = ("jndi", (0,))
            elif sink_spec is None and bare == "evaluate" and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if any(tok in recv_low for tok in ("groovy", "engine", "velocity", "mvel", "spel", "shell")):
                    sink_spec = ("code_eval", (0,))
            elif sink_spec is None and bare == "eval" and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if any(tok in recv_low for tok in ("engine", "mvel", "script")):
                    sink_spec = ("code_eval", (0,))
            elif bare == "load" and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if "yaml" in recv_low:
                    if "SafeConstructor" in self.safe_context_markers:
                        self._add_unique(self.sanitizers, "SafeConstructor")
                        return set()
                    sink_spec = ("deser", (0,))
        elif self.lang == "go":
            sink_spec = _GO_SINKS.get(callee)
        elif self.lang == "php":
            sink_spec = _PHP_SINKS.get(callee) or _PHP_SINKS.get(bare)
        elif self.lang == "csharp":
            sink_spec = _CSHARP_SINKS.get(callee) or _CSHARP_SINKS.get(bare)
            if sink_spec is not None and bare == "GetAsync" and receiver is not None:
                recv_key = _normalize_var_key(receiver, self.lang)
                recv_low = _node_text(receiver).lower()
                if not (
                    (recv_key and recv_key in self.http_client_vars)
                    or "http" in recv_low
                    or "client" in recv_low
                ):
                    sink_spec = None
        elif self.lang == "rust":
            sink_spec = _RUST_SINKS.get(callee)
            if sink_spec is None and bare == "open" and "File::" in callee:
                sink_spec = ("path_io", (0,))
            elif sink_spec is None and bare == "get" and receiver is not None:
                recv_key = _normalize_var_key(receiver, "rust")
                recv_low = _node_text(receiver).lower()
                if (
                    (recv_key and recv_key in self.http_client_vars)
                    or "reqwest" in recv_low
                    or "http_client" in recv_low
                    or recv_low == "client"
                ):
                    sink_spec = ("ssrf", (0,))

        if sink_spec is not None:
            _, arg_idxs = sink_spec
            chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
            origins = set()
            for a in chosen:
                origins.update(self._eval_expr(a))
            if origins:
                self._record_sink(line, callee or bare, origins)
            return origins

        # Bottom-up callee_summaries lookup.
        summary = self._find_callee_summary(callee)
        if summary is not None:
            sum_to_sink = set(_summary_get(summary, "tainted_params_to_sink", ()) or ())
            sum_to_ret = set(_summary_get(summary, "tainted_params_to_return", ()) or ())
            sum_sig = str(_summary_get(summary, "signature", "") or "")
            sum_params = _extract_params_from_sig(sum_sig) if sum_sig else []
            ret_origins: set[str] = set()
            for idx, arg in enumerate(args):
                arg_taint = self._eval_expr(arg)
                if not arg_taint:
                    continue
                pname = sum_params[idx] if idx < len(sum_params) else None
                if sum_to_sink and (pname in sum_to_sink if pname else True):
                    self._record_sink(line, bare or callee, arg_taint)
                if sum_to_ret and (pname in sum_to_ret if pname else True):
                    ret_origins.update(arg_taint)
            for kname, kval in kw_args.items():
                arg_taint = self._eval_expr(kval)
                if not arg_taint:
                    continue
                if kname in sum_to_sink:
                    self._record_sink(line, bare or callee, arg_taint)
                if kname in sum_to_ret:
                    ret_origins.update(arg_taint)
            return ret_origins

        # Field-sensitive getter/key lookup (e.g. dto.get("safe"), user.getName()).
        if receiver is not None and not self._find_callee_summary(callee):
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit

        # Default conservative propagation for unsummarized helper calls (e.g. fmt.Sprintf, format!, trim).
        origins = set()
        if receiver is not None and node.type not in {
            "object_creation_expression",
            "new_expression",
        }:
            origins.update(self._eval_expr(receiver))
        for a in args:
            origins.update(self._eval_expr(a))
        for kval in kw_args.values():
            origins.update(self._eval_expr(kval))
        return origins

    def _eval_expr(self, node: Node | None) -> set[str]:
        if node is None or node.type in _COMMENT_TYPES:
            return set()
        ntype = node.type

        if ntype in {
            "call_expression",
            "call",
            "method_invocation",
            "invocation_expression",
            "function_call_expression",
            "member_call_expression",
            "scoped_call_expression",
            "macro_invocation",
            "object_creation_expression",
            "new_expression",
        }:
            return self._eval_call(node)

        if ntype in {"identifier", "simple_identifier", "variable_name", "interpolated_identifier"}:
            txt = _node_text(node).strip()
            if txt.startswith("$") and ntype == "interpolated_identifier":
                txt = txt[1:]
            return self._lookup_var(txt)

        if ntype in {
            "subscript",
            "subscript_expression",
            "index_expression",
            "element_access_expression",
        }:
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                root_var = ap.split(".", 1)[0]
                if (
                    self.lang == "python"
                    and root_var == "request"
                    and "request" not in self.env
                    and ap.split(".", 1)[1].split(".", 1)[0] in _PY_REQUEST_ATTRS
                ):
                    return {"request"}
                if self.lang == "php" and root_var in _PHP_SUPERGLOBALS:
                    return {root_var}
                if self.lang == "csharp":
                    cs_src = _CS_REQUEST_SOURCE_RE.search(ap)
                    if cs_src:
                        return {cs_src.group(1)}
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit
                return set()

        if ntype in {
            "attribute",
            "member_expression",
            "field_expression",
            "selector_expression",
            "navigation_expression",
            "member_access_expression",
        }:
            key = canonicalize_access_path(node, self.lang) or _normalize_var_key(node, self.lang)
            if key:
                if key in self.env:
                    return set(self.env[key])
                if "." in key:
                    if (
                        self.lang == "python"
                        and key.startswith("request.")
                        and "request" not in self.env
                        and key.split(".", 1)[1].split(".", 1)[0] in _PY_REQUEST_ATTRS
                    ):
                        return {"request"}
                    if self.lang == "csharp":
                        cs_src = _CS_REQUEST_SOURCE_RE.search(key)
                        if cs_src:
                            return {cs_src.group(1)}
                    field_hit = self._lookup_field_access(key)
                    if field_hit is not None:
                        return field_hit
            # Also check receiver if field wasn't individually assigned.
            recv = (
                node.child_by_field_name("object")
                or node.child_by_field_name("value")
                or node.child_by_field_name("operand")
                or node.child_by_field_name("expression")
                or (node.named_children[0] if node.named_children else None)
            )
            if recv is not None and _node_text(recv) not in {"self", "this", "$this"}:
                return self._eval_expr(recv)
            return set()

        if self.lang == "php" and ntype == "cast_expression":
            cast_type = _node_text(node.child_by_field_name("type")).strip().lower()
            if cast_type in _PHP_INT_CAST_TYPES:
                label = "(int)" if cast_type in {"int", "integer"} else f"({cast_type})"
                self._add_unique(self.sanitizers, label)
                return set()

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            origins = set()
            for child in node.named_children:
                origins.update(self._eval_expr(child))
            if origins:
                label = ntype.removesuffix("_expression")
                self._record_sink(self._line(node), label, origins)
            return origins

        if ntype == "unary_expression" and self.lang == "rust":
            op = _node_text(node.children[0]) if node.children else ""
            if op == "*":
                operand = node.child_by_field_name("value") or (
                    node.named_children[0] if node.named_children else None
                )
                taint = self._eval_expr(operand)
                if self.in_unsafe or taint:
                    self._add_unique(self.unsafe_constructs, "raw_ptr_deref")
                    if taint:
                        self._record_sink(self._line(node), "raw_ptr_deref", taint)
                return taint

        if _is_string_literal_node(node, self.lang):
            return set()

        if ntype in {
            "integer",
            "integer_literal",
            "decimal_integer_literal",
            "number_literal",
            "float",
            "true",
            "false",
            "null",
            "null_literal",
            "none",
            "boolean",
        }:
            return set()

        if self.lang == "csharp" and ntype == "declaration_expression":
            return set()

        # Check auth expressions inside arbitrary exprs (e.g. Python raise/call).
        if ntype == "string_content" or ntype == "string_fragment":
            return set()

        origins: set[str] = set()
        for child in node.named_children:
            origins.update(self._eval_expr(child))
        return origins

    def _walk_assignment(self, node: Node) -> None:
        ntype = node.type
        if ntype == "assignment":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
        elif ntype == "assignment_expression":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
        elif ntype == "augmented_assignment":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                lkey = _normalize_var_key(lhs, self.lang)
                merged = self._lookup_var(lkey or "") | self._eval_expr(rhs)
                self._assign(lkey, merged)
            return
        elif ntype in {"variable_declarator", "init_declarator"}:
            lhs = node.child_by_field_name("name") or node.child_by_field_name("declarator")
            rhs = node.child_by_field_name("value")
            if rhs is None and self.lang == "csharp" and lhs is not None:
                for child in node.named_children:
                    if child.id != lhs.id and child.type not in _COMMENT_TYPES:
                        rhs = child
                        break
        elif ntype == "let_declaration":
            lhs = node.child_by_field_name("pattern")
            rhs = node.child_by_field_name("value")
        elif ntype == "property_declaration":
            # Kotlin: val s = expr
            lhs = next((c for c in node.named_children if c.type == "variable_declaration"), None)
            if lhs is not None:
                lhs = lhs.named_children[0] if lhs.named_children else lhs
            rhs = node.named_children[-1] if len(node.named_children) >= 2 else None
        elif ntype in {"short_var_declaration", "assignment_statement"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                lefts = lhs.named_children if lhs.type == "expression_list" else [lhs]
                rights = rhs.named_children if rhs.type == "expression_list" else [rhs]
                for i, lnode in enumerate(lefts):
                    rnode = rights[i] if i < len(rights) else rights[0] if rights else None
                    l_ap = canonicalize_access_path(lnode, self.lang) or _normalize_var_key(
                        lnode, self.lang
                    )
                    if l_ap and rnode is not None and self._assign_literal_fields(l_ap, rnode):
                        continue
                    taint = self._eval_expr(rnode)
                    self._assign(l_ap, taint)
                return
            return
        else:
            return

        if lhs is None or rhs is None:
            return

        # JS/TS JSX/DOM innerHTML / outerHTML / dangerouslySetInnerHTML assignment sinks.
        if self.lang in {"javascript", "typescript"}:
            lhs_txt = _node_text(lhs).strip()
            if lhs_txt.endswith((".innerHTML", ".outerHTML")) or lhs_txt in {
                "innerHTML",
                "outerHTML",
            }:
                rhs_taint = self._eval_expr(rhs)
                if rhs_taint:
                    self._record_sink(self._line(lhs), lhs_txt.rsplit(".", 1)[-1], rhs_taint)
                return

        # C# XmlResolver / DtdProcessing / BinaryFormatter / HttpClient tracking.
        if self.lang == "csharp":
            lhs_txt = _node_text(lhs).strip()
            lkey_cs = _normalize_var_key(lhs, self.lang)
            if lhs_txt.endswith(".XmlResolver") or lhs_txt == "XmlResolver":
                owner = lhs_txt.rsplit(".", 1)[0] if "." in lhs_txt else None
                if rhs.type == "null_literal":
                    self._add_unique(self.sanitizers, "XmlResolver = null")
                    if owner:
                        self.xml_unsafe_resolver_vars.discard(owner)
                else:
                    if owner:
                        self.xml_unsafe_resolver_vars.add(owner)
                    self._add_unique(self.unsafe_constructs, "XmlDocument.XmlResolver")
                    self._add_unique(self.sinks_reached, f"{self._line(lhs)}:XmlDocument")
                return
            if lhs_txt.endswith(".DtdProcessing") or lhs_txt == "DtdProcessing":
                if "DtdProcessing.Prohibit" in _node_text(rhs):
                    self._add_unique(self.sanitizers, "DtdProcessing.Prohibit")
                return
            if rhs.type == "object_creation_expression" and lkey_cs:
                self._inspect_csharp_object_init(rhs, target_key=lkey_cs)

        # Check augmented assignment operators (+=, .=)
        op_node = node.child_by_field_name("operator")
        is_aug = op_node is not None and _node_text(op_node).strip() in {"+=", ".="}

        # Track PHP/Java prepared statement variables.
        if rhs.type in {"call_expression", "method_invocation", "member_call_expression"}:
            rcallee, _, rargs, _ = _call_target_and_args(rhs, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement", "mysqli_prepare"} and rargs:
                sql_idx = 1 if (self.lang == "php" and rbare == "mysqli_prepare" and len(rargs) >= 2) else 0
                lkey = _normalize_var_key(lhs, self.lang)
                if lkey:
                    if not self._eval_expr(rargs[sql_idx]):
                        self.prepared_vars.add(lkey)
                        self.php_tainted_stmt_vars.discard(lkey)
                    elif self.lang == "php":
                        self.prepared_vars.discard(lkey)
                        self.php_bound_stmt_vars.discard(lkey)
                        self.php_tainted_stmt_vars.add(lkey)

        # Destructuring (JS/TS object_pattern / array_pattern, Python tuple_pattern / list_pattern).
        if lhs.type in {
            "object_pattern",
            "array_pattern",
            "tuple_pattern",
            "list_pattern",
            "pattern_list",
        }:
            rhs_taint = self._eval_expr(rhs)
            for name in self._iter_identifiers(lhs):
                self._assign(name, rhs_taint)
            return

        # C/C++ `char *p = input;` and field-sensitive subscript/attribute assignments.
        lkey = canonicalize_access_path(lhs, self.lang) or _normalize_var_key(lhs, self.lang)
        if self.lang == "rust" and lhs.type == "unary_expression":
            self._eval_expr(lhs)
        if self.lang == "rust" and lkey:
            rhs_txt = _node_text(rhs)
            if "Client::new" in rhs_txt or "Client::builder" in rhs_txt or "reqwest::Client" in rhs_txt:
                self.http_client_vars.add(lkey)
            if ".canonicalize(" in rhs_txt:
                self.rust_canonicalized_vars.add(lkey)
            if rhs.type == "call_expression":
                cmd_bin, var_dash_c, _ = _extract_rust_command_chain(rhs)
                if cmd_bin is not None:
                    self.rust_cmd_vars[lkey] = (cmd_bin, var_dash_c)
            if ntype == "let_declaration":
                decl_type = _node_text(node.child_by_field_name("type")).strip()
                if decl_type in _RUST_NUMERIC_TYPES and ".parse(" in rhs_txt:
                    self._add_unique(self.sanitizers, f"parse::<{decl_type}>()")
                    self._assign(lkey, set())
                    return
        if lkey and not is_aug and self._assign_literal_fields(lkey, rhs):
            return
        rhs_taint = self._eval_expr(rhs)
        if is_aug and lkey:
            rhs_taint = self._lookup_var(lkey) | rhs_taint
        self._assign(lkey, rhs_taint)

    def _walk_stmt(self, node: Node) -> None:
        if node.type in _COMMENT_TYPES:
            return
        ntype = node.type
        if ntype in {"raise_statement", "throw_statement"}:
            self._check_auth_text(_node_text(node))
            return

        if ntype == "unsafe_block" and self.lang == "rust":
            self._add_unique(self.unsafe_constructs, "unsafe_block")
            prev = self.in_unsafe
            self.in_unsafe = True
            for child in node.named_children:
                self._walk_stmt(child)
            self.in_unsafe = prev
            return

        if ntype in _IF_NODE_TYPES:
            cond = node.child_by_field_name("condition")
            conseq = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            cond_txt = _node_text(cond)
            found_sans, checked_vars = self._check_guard_condition(cond_txt, cond)
            for s in found_sans:
                self._add_unique(self.sanitizers, s)
            is_neg = self._is_negative_guard(cond_txt)
            if found_sans and checked_vars:
                if is_neg and self._has_early_exit(conseq):
                    saved = {k: set(v) for k, v in self.env.items()}
                    if conseq is not None:
                        self._walk_stmt(conseq)
                    self.env = saved
                    if alt is not None:
                        for v in checked_vars:
                            self._assign(v, set())
                        self._walk_stmt(alt)
                        self.env = saved
                    for v in checked_vars:
                        self._assign(v, set())
                    return
                if not is_neg:
                    saved = {k: set(v) for k, v in self.env.items()}
                    for v in checked_vars:
                        self._assign(v, set())
                    if conseq is not None:
                        self._walk_stmt(conseq)
                    self.env = saved
                    if alt is not None:
                        self._walk_stmt(alt)
                    return
            if conseq is not None:
                self._walk_stmt(conseq)
            if alt is not None:
                self._walk_stmt(alt)
            return

        if ntype == "match_expression" and self.lang == "rust":
            val_node = node.child_by_field_name("value")
            body = node.child_by_field_name("body")
            if val_node is not None and val_node.type == "call_expression":
                v_callee, v_recv, _, _ = _call_target_and_args(val_node, "rust")
                if v_recv is not None and v_callee.rsplit(".", 1)[-1] in {
                    "as_str",
                    "as_ref",
                    "to_string",
                    "trim",
                }:
                    val_node = v_recv
            val_key = _normalize_var_key(val_node, "rust") if val_node else None
            body_txt = _node_text(body)
            if (
                val_key
                and '"' in body_txt
                and re.search(r"_\s*=>\s*(?:return|panic!|Err)", body_txt)
            ):
                self._add_unique(self.sanitizers, "allowlist")
                self._assign(val_key, set())
            if body is not None:
                for child in body.named_children:
                    self._walk_stmt(child)
            return

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            self._eval_expr(node)
            return

        if ntype == "echo_statement" and self.lang == "php":
            for child in node.named_children:
                taint = self._eval_expr(child)
                if taint:
                    self._record_sink(self._line(node), "echo", taint)
            return

        if ntype == "return_statement":
            for child in node.named_children:
                self.to_return.update(self._eval_expr(child))
            return

        if ntype in {
            "assignment",
            "augmented_assignment",
            "assignment_expression",
            "variable_declarator",
            "init_declarator",
            "let_declaration",
            "property_declaration",
            "short_var_declaration",
            "assignment_statement",
        }:
            self._walk_assignment(node)
            return

        if ntype in {
            "lexical_declaration",
            "variable_declaration",
            "local_variable_declaration",
            "declaration",
        }:
            for child in node.named_children:
                if child.type in {"variable_declarator", "init_declarator"}:
                    self._walk_assignment(child)
                else:
                    self._eval_expr(child)
            return

        if ntype == "expression_statement":
            for child in node.named_children:
                self._walk_stmt(child)
            return

        if self.lang == "rust" and ntype == "unary_expression":
            self._eval_expr(node)
            return

        if ntype in {
            "call_expression",
            "call",
            "method_invocation",
            "invocation_expression",
            "function_call_expression",
            "member_call_expression",
            "scoped_call_expression",
            "macro_invocation",
            "object_creation_expression",
            "new_expression",
        }:
            self._eval_call(node)
            return

        if ntype == "decorator":
            self._check_auth_text(_node_text(node))
            return

        # Check JSX dangerouslySetInnerHTML attribute.
        if self.lang in {"javascript", "typescript"} and ntype == "jsx_attribute":
            txt = _node_text(node)
            if "dangerouslySetInnerHTML" in txt:
                taint = self._eval_expr(node)
                if taint:
                    self._record_sink(self._line(node), "dangerouslySetInnerHTML", taint)
            return

        for child in node.named_children:
            self._walk_stmt(child)

    def analyze_body(self, body: Node) -> MultiLangTaintResult:
        if self.lang in {"java", "kotlin"}:
            body_text = _node_text(body)
            for marker in ("SimpleEvaluationContext", "SafeConstructor", "ObjectInputFilter"):
                if marker in body_text:
                    self.safe_context_markers.add(marker)
        children = [c for c in body.named_children if c.type not in _COMMENT_TYPES]
        if self.lang == "csharp" and body.type == "arrow_expression_clause":
            for expr in children:
                self.to_return.update(self._eval_expr(expr))
        else:
            for idx, stmt in enumerate(children):
                self._walk_stmt(stmt)
                # Rust implicit tail return expression (no trailing semicolon).
                if (
                    self.lang == "rust"
                    and idx == len(children) - 1
                    and stmt.type
                    not in {
                        "expression_statement",
                        "let_declaration",
                        "return_statement",
                        "if_expression",
                        "match_expression",
                        "unsafe_block",
                    }
                ):
                    self.to_return.update(self._eval_expr(stmt))
        return MultiLangTaintResult(
            tainted_params_to_sink={k: sorted(v) for k, v in sorted(self.to_sink.items()) if v},
            tainted_params_to_return=sorted(self.to_return),
            sanitizers=self.sanitizers[:16],
            bypassable_guards=self.bypassable_guards[:16],
            unsafe_constructs=self.unsafe_constructs[:16],
            sinks_reached=self.sinks_reached[:24],
            auth_checks=self.auth_checks[:12],
        )


def _find_body_node(root: Node, wrapped_fn: bool) -> Node:
    if wrapped_fn:
        stack = [root]
        while stack:
            cur = stack.pop(0)
            if cur.type in _FUNC_NODE_TYPES:
                for field_name in _BODY_FIELD_NAMES:
                    b = cur.child_by_field_name(field_name)
                    if b is not None:
                        return b
                for child in cur.named_children:
                    if child.type in _BLOCK_NODE_TYPES:
                        return child
            stack.extend(cur.named_children)
        return root

    stack = [root]
    while stack:
        cur = stack.pop(0)
        if cur.type in _FUNC_NODE_TYPES:
            for field_name in _BODY_FIELD_NAMES:
                b = cur.child_by_field_name(field_name)
                if b is not None:
                    return b
            for child in cur.named_children:
                if child.type in _BLOCK_NODE_TYPES:
                    return child
        stack.extend(cur.named_children)
    return root


def _collect_csharp_entry_params_and_attrs(root: Node, analyzer: _TaintAnalyzer) -> None:
    """Seed ASP.NET Core HTTP/binding parameters and capture method-level auth attributes."""
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type == "attribute_list":
            analyzer._check_auth_text(_node_text(cur))
            continue
        if cur.type in {"method_declaration", "local_function_statement"}:
            method_attrs = " ".join(
                _node_text(c) for c in cur.named_children if c.type == "attribute_list"
            )
            analyzer._check_auth_text(method_attrs)
            is_http_action = bool(_CS_HTTP_ATTR_RE.search(method_attrs))
            params_node = cur.child_by_field_name("parameters")
            if params_node is not None:
                for pnode in params_node.named_children:
                    if pnode.type != "parameter":
                        continue
                    pattrs = " ".join(
                        _node_text(c) for c in pnode.named_children if c.type == "attribute_list"
                    )
                    if is_http_action or _CS_PARAM_BIND_ATTR_RE.search(pattrs):
                        pname = _node_text(pnode.child_by_field_name("name")).strip()
                        if pname and pname not in analyzer.env:
                            analyzer.param_lookup[pname] = pname
                            analyzer.env[pname] = {pname}
            continue
        stack.extend(cur.named_children)


def _collect_php_entry_params(root: Node, analyzer: _TaintAnalyzer) -> None:
    """Track Laravel/ThinkPHP ``Request`` typed parameters."""
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type in {"method_declaration", "function_definition"}:
            params_node = cur.child_by_field_name("parameters")
            if params_node is not None:
                for pnode in params_node.named_children:
                    if pnode.type != "simple_parameter":
                        continue
                    ptype = _node_text(pnode.child_by_field_name("type")).strip().rsplit("\\", 1)[-1]
                    pname = _node_text(pnode.child_by_field_name("name")).strip()
                    if pname and ptype == "Request":
                        analyzer.php_request_vars.add(pname)
            continue
        stack.extend(cur.named_children)


def _collect_rust_entry_params_and_attrs(root: Node, analyzer: _TaintAnalyzer) -> None:
    """Seed Actix/Axum/Rocket extractor params (``Query``, ``Path``, ``Json``, ``Form``)."""
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type == "attribute_item":
            attr_txt = _node_text(cur)
            if _RUST_ROUTE_ATTR_RE.search(attr_txt):
                analyzer._check_auth_text(attr_txt)
            continue
        if cur.type == "function_item":
            params_node = cur.child_by_field_name("parameters")
            if params_node is not None:
                for pnode in params_node.named_children:
                    if pnode.type != "parameter":
                        continue
                    type_node = pnode.child_by_field_name("type")
                    type_base = re.sub(r"<.*$", "", _node_text(type_node)).strip()
                    type_leaf = type_base.rsplit("::", 1)[-1].lstrip("&").strip()
                    pat_node = pnode.child_by_field_name("pattern")
                    if pat_node is None:
                        continue
                    pat_txt = _node_text(pat_node).strip()
                    bound: list[str] = []
                    if type_leaf in _RUST_EXTRACTOR_TYPES:
                        bound = _extract_rust_extractor_bindings(pat_txt)
                        if not bound:
                            clean_pat = pat_txt.removeprefix("mut ").strip()
                            if re.match(r"^[A-Za-z_]\w*$", clean_pat):
                                bound = [clean_pat]
                    else:
                        bound = _extract_rust_extractor_bindings(pat_txt)
                    for pname in bound:
                        if pname and pname not in analyzer.env:
                            analyzer.param_lookup[pname] = pname
                            analyzer.env[pname] = {pname}
            continue
        stack.extend(cur.named_children)


def analyze_function_taint(
    language: str,
    source: str,
    param_names: list[str],
    *,
    callee_summaries: dict[str, Any] | None = None,
) -> MultiLangTaintResult:
    """Analyze intra-procedural taint flow for a function/method in any supported language."""
    lang = _normalize_lang(language)
    if lang is None or not source or not source.strip():
        return MultiLangTaintResult()

    root, line_offset, wrapped_fn = _parse_fragment(lang, source)
    analyzer = _TaintAnalyzer(
        lang=lang,
        param_names=list(param_names),
        line_offset=line_offset,
        callee_summaries=callee_summaries,
    )
    if lang == "csharp":
        _collect_csharp_entry_params_and_attrs(root, analyzer)
    elif lang == "php":
        _collect_php_entry_params(root, analyzer)
    elif lang == "rust":
        _collect_rust_entry_params_and_attrs(root, analyzer)
    # Inspect decorators/annotations preceding the body for auth guards.
    for child in root.named_children:
        if child.type in {"decorated_definition", "modifiers", "annotation", "marker_annotation"}:
            analyzer._check_auth_text(_node_text(child))
    body = _find_body_node(root, wrapped_fn)
    return analyzer.analyze_body(body)


__all__ = [
    "MultiLangTaintResult",
    "analyze_function_taint",
]
