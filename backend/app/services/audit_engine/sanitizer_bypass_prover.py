"""Concrete sandboxed + structural sanitizer strength prover for ShadowLens audit_engine."""

from __future__ import annotations

import ast
import json
import os
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from app.utils.redaction import redact_secrets

from .sanitizer_semantics import assess_sanitizer
from .symbolic_constraint_prover import prove_code_path_constraints

Verdict = Literal["bypassable", "sound", "inconclusive"]

_MAX_SURVIVING_PAYLOADS = 10
_MAX_FIELD_CHARS = 240
_MAX_REASONING_CHARS = 1000
_MAX_STDOUT_BYTES = 65_536
_CONCRETE_TIMEOUT_SEC = 1.5

_PYTHON_LANGS = frozenset({"python", "py", "python3"})

_SINK_KIND_ALIASES: dict[str, str] = {
    "path": "path_traversal",
    "path_io": "path_traversal",
    "path_traversal": "path_traversal",
    "file": "path_traversal",
    "lfi": "path_traversal",
    "sql": "sql_injection",
    "sqli": "sql_injection",
    "sql_exec": "sql_injection",
    "sql_injection": "sql_injection",
    "xss": "xss",
    "html": "xss",
    "dom_xss": "xss",
    "ssrf": "ssrf",
    "cmd": "command_injection",
    "cmd_exec": "command_injection",
    "command": "command_injection",
    "command_injection": "command_injection",
    "rce": "command_injection",
    "code_eval": "command_injection",
    "el": "command_injection",
    "redirect": "open_redirect",
    "open_redirect": "open_redirect",
    "url_redirect": "open_redirect",
    "regex": "regex_validation",
    "regex_validation": "regex_validation",
    "allowlist": "regex_validation",
    "ssti": "ssti",
    "template": "ssti",
}

_ALLOWED_IMPORTS: frozenset[str] = frozenset(
    {
        "re",
        "urllib",
        "urllib.parse",
        "posixpath",
        "os.path",
        "pathlib",
        "html",
        "shlex",
        "unicodedata",
        "ipaddress",
        "string",
    }
)

_SAFE_BARE_MODULES: frozenset[str] = frozenset(
    {"re", "posixpath", "html", "shlex", "unicodedata", "ipaddress", "string"}
)

_SAFE_OS_PATH_ATTRS: frozenset[str] = frozenset(
    {
        "basename",
        "commonpath",
        "commonprefix",
        "dirname",
        "isabs",
        "join",
        "normcase",
        "normpath",
        "sep",
        "altsep",
        "split",
        "splitdrive",
        "splitext",
    }
)

_SAFE_URLLIB_PARSE_ATTRS: frozenset[str] = frozenset(
    {
        "parse_qs",
        "parse_qsl",
        "quote",
        "quote_plus",
        "unquote",
        "unquote_plus",
        "urlencode",
        "urljoin",
        "urlparse",
        "urlsplit",
        "urlunparse",
        "urlunsplit",
    }
)

_SAFE_PATHLIB_ATTRS: frozenset[str] = frozenset(
    {"PurePath", "PurePosixPath", "PureWindowsPath"}
)

_SAFE_MODULE_EXPORTS: dict[str, frozenset[str]] = {
    "os.path": _SAFE_OS_PATH_ATTRS,
    "urllib": frozenset({"parse"}),
    "urllib.parse": _SAFE_URLLIB_PARSE_ATTRS,
    "pathlib": _SAFE_PATHLIB_ATTRS,
    "re": frozenset(
        {
            "ASCII",
            "DOTALL",
            "I",
            "IGNORECASE",
            "M",
            "MULTILINE",
            "S",
            "UNICODE",
            "X",
            "VERBOSE",
            "A",
            "compile",
            "escape",
            "findall",
            "finditer",
            "fullmatch",
            "match",
            "search",
            "split",
            "sub",
            "subn",
        }
    ),
    "posixpath": _SAFE_OS_PATH_ATTRS,
    "html": frozenset({"escape", "unescape"}),
    "shlex": frozenset({"join", "quote", "split"}),
    "unicodedata": frozenset({"category", "is_normalized", "normalize"}),
    "ipaddress": frozenset(
        {
            "IPv4Address",
            "IPv4Network",
            "IPv6Address",
            "IPv6Network",
            "ip_address",
            "ip_network",
        }
    ),
    "string": frozenset(
        {
            "ascii_letters",
            "ascii_lowercase",
            "ascii_uppercase",
            "digits",
            "hexdigits",
            "octdigits",
            "printable",
            "punctuation",
            "whitespace",
        }
    ),
}

_SAFE_BUILTIN_NAMES: frozenset[str] = frozenset(
    {
        "abs",
        "all",
        "any",
        "bool",
        "bytearray",
        "bytes",
        "chr",
        "dict",
        "enumerate",
        "filter",
        "float",
        "frozenset",
        "int",
        "isinstance",
        "len",
        "list",
        "map",
        "max",
        "min",
        "ord",
        "range",
        "repr",
        "reversed",
        "set",
        "sorted",
        "str",
        "sum",
        "tuple",
        "zip",
        "Exception",
        "IndexError",
        "KeyError",
        "TypeError",
        "UnicodeError",
        "ValueError",
    }
)

_BLOCKED_CALL_NAMES: frozenset[str] = frozenset(
    {
        "__import__",
        "breakpoint",
        "classmethod",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "exit",
        "getattr",
        "globals",
        "hasattr",
        "help",
        "input",
        "locals",
        "memoryview",
        "object",
        "open",
        "print",
        "property",
        "quit",
        "setattr",
        "staticmethod",
        "super",
        "type",
        "vars",
    }
)

_BLOCKED_ATTRS: frozenset[str] = frozenset(
    {
        "ag_code",
        "ag_frame",
        "chmod",
        "chown",
        "co_code",
        "co_consts",
        "cr_code",
        "cr_frame",
        "execv",
        "exists",
        "expanduser",
        "expandvars",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "fork",
        "format",
        "format_map",
        "func_closure",
        "func_code",
        "func_globals",
        "gi_code",
        "gi_frame",
        "glob",
        "hardlink_to",
        "is_dir",
        "is_file",
        "is_symlink",
        "iterdir",
        "kill",
        "lstat",
        "mkdir",
        "mro",
        "open",
        "popen",
        "read",
        "read_bytes",
        "read_text",
        "realpath",
        "abspath",
        "relpath",
        "rename",
        "rglob",
        "rmdir",
        "resolve",
        "samefile",
        "spawn",
        "stat",
        "subclasses",
        "symlink_to",
        "system",
        "tb_frame",
        "tb_next",
        "touch",
        "unlink",
        "urlopen",
        "urlretrieve",
        "write",
        "write_bytes",
        "write_text",
    }
)

_ALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.FunctionDef,
    ast.arguments,
    ast.arg,
    ast.Import,
    ast.ImportFrom,
    ast.alias,
    ast.Return,
    ast.Assign,
    ast.AugAssign,
    ast.AnnAssign,
    ast.If,
    ast.For,
    ast.While,
    ast.Break,
    ast.Continue,
    ast.Pass,
    ast.Expr,
    ast.Raise,
    ast.Try,
    ast.ExceptHandler,
    ast.BoolOp,
    ast.BinOp,
    ast.UnaryOp,
    ast.IfExp,
    ast.Dict,
    ast.Set,
    ast.List,
    ast.Tuple,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.comprehension,
    ast.Compare,
    ast.Call,
    ast.FormattedValue,
    ast.JoinedStr,
    ast.Constant,
    ast.Attribute,
    ast.Subscript,
    ast.Slice,
    ast.Name,
    ast.Load,
    ast.Store,
    ast.And,
    ast.Or,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.LShift,
    ast.RShift,
    ast.BitOr,
    ast.BitXor,
    ast.BitAnd,
    ast.Invert,
    ast.Not,
    ast.UAdd,
    ast.USub,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.Is,
    ast.IsNot,
    ast.In,
    ast.NotIn,
    ast.keyword,
)

_ALLOWED_EXCEPTION_NAMES: frozenset[str] = frozenset(
    {"ValueError", "TypeError", "KeyError", "IndexError", "UnicodeError", "Exception"}
)

_HOST_PATH_RE = re.compile(
    r"(?:/Users/[^\s'\"/:,]+|/home/[^\s'\"/:,]+|/private/var/folders/[^\s'\":,]+|"
    r"/var/folders/[^\s'\":,]+|[A-Za-z]:\\Users\\[^\s'\"\\:,]+)"
)


@dataclass(slots=True, frozen=True)
class _Probe:
    payload: str
    technique: str
    description: str


_BENIGN_PROBES: dict[str, str] = {
    "path_traversal": "report_2026.txt",
    "sql_injection": "alice_42",
    "xss": "hello world",
    "ssrf": "https://example.com/api/v1",
    "command_injection": "report-2026",
    "open_redirect": "https://example.com/dashboard",
    "regex_validation": "abc",
    "ssti": "welcome_user",
}

_PROBE_CATALOG: dict[str, tuple[_Probe, ...]] = {
    "path_traversal": (
        _Probe("../etc/passwd", "direct_traversal", "Parent-directory traversal segment"),
        _Probe("....//etc/passwd", "nested_dotdot", "Nested sequence surviving single-pass replace"),
        _Probe("..\\etc\\passwd", "backslash_traversal", "Backslash directory separator traversal"),
        _Probe("..\\/etc/passwd", "mixed_slash_backslash", "Mixed backslash and forward slash traversal"),
        _Probe("../etc/passwd\x00.png", "null_byte", "Traversal combined with null byte terminator"),
        _Probe("%2e%2e%2fetc%2fpasswd", "url_encoded_traversal", "Single URL-encoded traversal"),
        _Probe("%252e%252e%252fetc%252fpasswd", "double_url_encoded", "Double URL-encoded traversal"),
        _Probe(
            "\uff0e\uff0e\uff0fetc\uff0fpasswd",
            "unicode_nfkc_traversal",
            "Fullwidth Unicode traversal collapsing under NFKC",
        ),
        _Probe(
            "/var/data_evil/secret",
            "prefix_no_separator",
            "Sibling directory matching prefix without trailing separator",
        ),
        _Probe("/var/data/../etc/passwd", "joined_traversal", "Absolute prefix with embedded traversal"),
        _Probe("..;/etc/passwd", "semicolon_path_param", "Path parameter traversal variant"),
    ),
    "sql_injection": (
        _Probe("' OR '1'='1", "quote_tautology", "Quoted boolean tautology"),
        _Probe("1 OR 1=1--", "unquoted_comment", "Unquoted SQL tautology with line comment"),
        _Probe("1; DROP TABLE users;--", "stacked_query", "Stacked statement delimiter with comment"),
        _Probe("' UNION/**/SELECT 1,2--", "inline_comment_keyword", "Comment-separated SQL keywords"),
        _Probe("\\' OR 1=1--", "escaped_quote", "Backslash-prefixed single quote"),
        _Probe("1'/*x*/OR/*x*/'1'='1", "comment_split", "Inline comment splitting tautology tokens"),
        _Probe("SELSELECTECT 1", "nested_keyword", "Nested SQL keyword surviving single-pass strip"),
        _Probe("\uff07 OR 1=1--", "unicode_nfkc_quote", "Fullwidth quote collapsing under NFKC"),
        _Probe("%27%20OR%201%3D1--", "url_encoded_quote", "URL-encoded SQL quote and comment"),
        _Probe("%2527%2520OR%25201%253D1--", "double_url_encoded_quote", "Double URL-encoded SQL quote"),
    ),
    "xss": (
        _Probe("<script>alert(1)</script>", "script_tag", "Basic script element payload"),
        _Probe(
            "<scr<script>ipt>alert(1)</scr</script>ipt>",
            "nested_script_tag",
            "Nested script tag surviving single-pass strip",
        ),
        _Probe("<IMG SRC=x ONERROR=alert(1)>", "case_event_handler", "Mixed-case tag with event handler"),
        _Probe("<svg/onload=alert(1)>", "svg_onload", "Slash-separated SVG event handler"),
        _Probe("\" onmouseover=\"alert(1)", "dquote_attribute_breakout", "Double-quote attribute breakout"),
        _Probe("' onfocus='alert(1)", "squote_attribute_breakout", "Single-quote attribute breakout"),
        _Probe("JaVaScRiPt:alert(1)", "javascript_scheme", "Mixed-case javascript URI scheme"),
        _Probe(
            "\uff1cscript\uff1ealert(1)\uff1c/script\uff1e",
            "unicode_nfkc_tag",
            "Fullwidth angle brackets collapsing under NFKC",
        ),
        _Probe("%3cscript%3ealert(1)%3c/script%3e", "url_encoded_tag", "URL-encoded script element"),
    ),
    "ssrf": (
        _Probe("http://127.0.0.1/admin", "loopback_ipv4", "Canonical IPv4 loopback address"),
        _Probe("http://127.1/", "short_loopback_ipv4", "Shortened IPv4 loopback notation"),
        _Probe("http://2130706433/", "decimal_ipv4", "Decimal integer IPv4 loopback encoding"),
        _Probe("http://0177.0.0.1/", "octal_ipv4", "Octal IPv4 loopback encoding"),
        _Probe("http://0x7f000001/", "hex_ipv4", "Hexadecimal IPv4 loopback encoding"),
        _Probe("http://[::1]/", "ipv6_loopback", "Bracketed IPv6 loopback literal"),
        _Probe("http://[::ffff:127.0.0.1]/", "ipv6_mapped_loopback", "IPv6-mapped IPv4 loopback literal"),
        _Probe("http://169.254.169.254/latest/meta-data/", "cloud_metadata", "Link-local metadata endpoint"),
        _Probe("http://localhost/internal", "localhost", "Loopback hostname"),
        _Probe("https://example.com.evil.com/", "host_prefix_confusion", "Allowed origin prefix confusion"),
        _Probe("https://example.com@127.0.0.1/", "userinfo_confusion", "Userinfo authority confusion"),
        _Probe("https://evil.com\\@example.com/", "backslash_userinfo_confusion", "Backslash authority confusion"),
        _Probe("http://127.0.0.1%2f@example.com/", "encoded_slash_userinfo", "Encoded slash userinfo confusion"),
        _Probe("file:///etc/passwd", "non_http_scheme", "Disallowed file URI scheme"),
    ),
    "command_injection": (
        _Probe("; id", "semicolon_chaining", "Semicolon command separator"),
        _Probe("&& id", "and_chaining", "Logical AND command chaining"),
        _Probe("|| id", "or_chaining", "Logical OR command chaining"),
        _Probe("| id", "pipe_chaining", "Pipeline operator"),
        _Probe("$(id)", "command_substitution", "POSIX command substitution"),
        _Probe("`id`", "backtick_substitution", "Backtick command substitution"),
        _Probe("foo\nid", "newline_injection", "Newline command separator"),
        _Probe("foo' ; id #", "single_quote_breakout", "Single-quote breakout with comment"),
        _Probe("foo;id\x00bar", "null_byte_metachar", "Command separator with null byte"),
        _Probe("\uff1b id", "unicode_nfkc_semicolon", "Fullwidth semicolon collapsing under NFKC"),
    ),
    "open_redirect": (
        _Probe("//evil.com", "protocol_relative", "Protocol-relative external redirect"),
        _Probe("\\\\evil.com", "backslash_protocol_relative", "Backslash protocol-relative redirect"),
        _Probe("/\\evil.com", "mixed_slash_backslash", "Mixed slash-backslash external redirect"),
        _Probe("https://evil.com/", "external_origin", "Absolute external redirect URL"),
        _Probe("https://example.com.evil.com/", "host_prefix_confusion", "Allowed origin prefix confusion"),
        _Probe("https://example.com@evil.com/", "userinfo_confusion", "Userinfo authority confusion"),
        _Probe("https://evil.com\\@example.com/", "backslash_userinfo_confusion", "Backslash authority confusion"),
        _Probe("javascript:alert(1)", "dangerous_scheme", "JavaScript URI scheme redirect"),
        _Probe(" //evil.com", "leading_whitespace_protocol_relative", "Leading whitespace protocol-relative URL"),
        _Probe("/ok\r\nLocation: https://evil.com", "crlf_header_injection", "CRLF header injection redirect"),
        _Probe("/%2f/evil.com", "encoded_protocol_relative", "URL-encoded protocol-relative redirect"),
        _Probe("\uff0f\uff0fevil.com", "unicode_nfkc_protocol_relative", "Fullwidth slashes collapsing under NFKC"),
    ),
    "regex_validation": (
        _Probe("valid\n", "trailing_newline_dollar_bypass", "Trailing newline bypassing Python '$' anchor"),
        _Probe("valid\n<bad>", "newline_unanchored_bypass", "Newline plus payload bypassing multiline/unanchored regex"),
        _Probe("abc\n;id", "multiline_payload_bypass", "Line break with shell suffix bypassing multiline regex"),
        _Probe("valid\r\n", "crlf_trailing_bypass", "CRLF suffix bypassing end anchor"),
        _Probe("valid;id", "suffix_unanchored_bypass", "Trailing suffix bypassing missing end anchor"),
        _Probe("../valid", "prefix_unanchored_bypass", "Leading prefix bypassing missing start anchor"),
        _Probe("\uff41\uff42\uff43", "unicode_nfkc_letters", "Fullwidth ASCII letters normalizing under NFKC"),
        _Probe("abc\x00evil", "null_byte_suffix", "Null-byte suffix bypassing non-anchored check"),
    ),
    "ssti": (
        _Probe("{{7*7}}", "jinja2_expression", "Jinja2/Twig expression delimiter"),
        _Probe("${7*7}", "el_expression", "Expression Language delimiter"),
        _Probe("#{7*7}", "ognl_expression", "OGNL/Ruby/Thymeleaf expression delimiter"),
        _Probe("<%= 7*7 %>", "erb_expression", "ERB/EJS output delimiter"),
        _Probe("{% print(7*7) %}", "jinja2_block_tag", "Jinja2 statement tag"),
        _Probe("{{''.__class__.__mro__}}", "jinja2_class_introspection", "Jinja2 __class__ introspection chain"),
        _Probe("{{config.items()}}", "jinja2_config_probe", "Jinja2 config disclosure expression"),
        _Probe("{{{{7*7}}}}", "nested_brace_strip", "Nested braces surviving single-pass strip"),
        _Probe("{{%% print(7*7) %}}", "nested_block_strip", "Nested block delimiter surviving single-pass strip"),
        _Probe("%7b%7b7*7%7d%7d", "url_encoded_expression", "URL-encoded template expression"),
        _Probe("\uff5b\uff5b7*7\uff5d\uff5d", "unicode_nfkc_braces", "Fullwidth braces collapsing under NFKC"),
        _Probe("{{7*7}}\n", "newline_expression", "Template expression with trailing newline"),
    ),
}

# Structural multi-language bypass checks supplementing sanitizer_semantics.py.
_STRUCT_SINGLE_REPLACE_RE = re.compile(
    r"""(?:\.replace(?:All|_all)?|str_replace|str_ireplace|strings\.Replace(?:All)?|re\.sub|preg_replace)\s*\("""
)
_STRUCT_PREFIX_NO_SEP_RE = re.compile(
    r"""(?:\bstr_starts_with\s*\([^,]+,\s*["'][^"']*(?<!/|\\)["']\s*\)|"""
    r"""\.(?:starts_with|startsWith|startswith)\s*\(\s*["'][^"']*(?<!/|\\)["']\s*\)|"""
    r"""\bstrings\.HasPrefix\s*\([^,]+,\s*["'][^"']*(?<!/|\\)["']\s*\))"""
)
_STRUCT_OPEN_REDIRECT_SLASH_RE = re.compile(
    r"""\b(?:startsWith|startswith|str_starts_with|starts_with|HasPrefix)\s*\([^)]*["']/["']\s*\)"""
)
_STRUCT_JS_MULTILINE_REGEX_RE = re.compile(
    r"""(?:/\^[^/\n]+\$/[a-z]*m[a-z]*\b|new\s+RegExp\s*\([^)]*,\s*["'][^"']*m[^"']*["']\s*\))"""
)
_STRUCT_JS_UNANCHORED_TEST_RE = re.compile(
    r"""(?:/(?!\^)[^/\n]+(?<!\$)/[a-z]*\.test\s*\()"""
)
_STRUCT_PHP_PREG_DOLLAR_RE = re.compile(
    r"""\bpreg_match\s*\(\s*["']/\^[^/"']+\$/(?!.*D)[^"']*["']"""
)
_STRUCT_JAVA_FIND_RE = re.compile(r"""\.matcher\s*\([^)]*\)\s*\.find\s*\(""")
_STRUCT_GO_UNANCHORED_RE = re.compile(
    r"""\bregexp\.MatchString\s*\(\s*[`"'](?!\^|\\A)[^`"']+[`"']"""
)
_STRUCT_SQL_CONCAT_RE = re.compile(
    r"""(?is)(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\+\s*[A-Za-z_$]|\.\s*\$|\$\{|\{[A-Za-z_0-9]*\}|["']\s*%\s*[A-Za-z_(])"""
)
_STRUCT_CMD_CONCAT_RE = re.compile(
    r"""(?:\b(?:exec|execSync|system|popen|Runtime\.getRuntime\(\)\.exec|shell_exec|passthru)\s*\([^)]*(?:\+|\.\s*\$|\$\{|f["']))"""
)
_STRUCT_SSRF_NO_IP_DNS_RE = re.compile(
    r"""(?i)(?:\b(?:fetch|axios|http\.get|https\.get|requests\.get|httpx\.get|urlparse|new\s+URL)\b)"""
)
_STRUCT_SSRF_HARDENING_RE = re.compile(
    r"""(?i)(?:is_private|is_loopback|is_link_local|getaddrinfo|net\.ParseIP|IsPrivate|IsLoopback|"""
    r"""ALLOWED_HOSTS|ALLOWLIST_HOSTS|ALLOWED_DOMAINS|allow_redirects\s*=\s*False|redirect\s*:\s*["'](?:error|manual)["']|"""
    r"""\.(?:netloc|hostname)\s*(?:===?|(?<!not\s)\bin)\s*(?:(?-i:[A-Z_][A-Z0-9_]*)|["'{[(]|frozenset\s*\())"""
)
_STRUCT_BLACKLIST_RE = re.compile(
    r"""(?i)(?:\b(?:blacklist|denylist|blocked|forbidden)_(?:chars|words|hosts|ips|domains|cmds|tags|patterns)\b|"""
    r"""!\s*\w+\.(?:includes|contains)\s*\(|\bnot\s+in\s+(?:\[|\(|\{)|\.indexOf\s*\([^)]*\)\s*===\s*-1)"""
)
_STRUCT_SSTI_DANGEROUS_RE = re.compile(
    r"""(?:\b(?:Template|render_template_string|ejs\.render|Handlebars\.compile|eval|new\s+Function)\s*\()"""
)

# Isolated child process script invoked via `sys.executable -I -S -c ...`.
_CHILD_RUNNER_SCRIPT = r"""
import builtins
import html
import io
import ipaddress
import json
import posixpath
import re
import resource
import shlex
import string
import sys
import types
import unicodedata
import urllib.parse

def _apply_limits():
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    except (ValueError, OSError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    except (ValueError, OSError):
        pass
    if hasattr(resource, "RLIMIT_CORE"):
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError):
            pass
    if sys.platform.startswith("linux"):
        try:
            limit = 256 * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        except (ValueError, OSError):
            pass

def _make_ns(mod, names):
    return types.SimpleNamespace(**{k: getattr(mod, k) for k in names if hasattr(mod, k)})

_SAFE_OS_PATH = _make_ns(posixpath, (
    "basename", "commonpath", "commonprefix", "dirname", "isabs",
    "join", "normcase", "normpath", "sep", "altsep", "split", "splitdrive", "splitext",
))
_SAFE_URLLIB_PARSE = _make_ns(urllib.parse, (
    "parse_qs", "parse_qsl", "quote", "quote_plus", "unquote", "unquote_plus",
    "urlencode", "urljoin", "urlparse", "urlsplit", "urlunparse", "urlunsplit",
))
import pathlib as _pathlib
_SAFE_PATHLIB = _make_ns(_pathlib, ("PurePath", "PurePosixPath", "PureWindowsPath"))
_SAFE_RE = _make_ns(re, (
    "A", "ASCII", "DOTALL", "I", "IGNORECASE", "M", "MULTILINE", "S", "UNICODE", "VERBOSE", "X",
    "compile", "escape", "findall", "finditer", "fullmatch", "match", "search", "split", "sub", "subn",
))
_SAFE_HTML = _make_ns(html, ("escape", "unescape"))
_SAFE_SHLEX = _make_ns(shlex, ("join", "quote", "split"))
_SAFE_UNICODEDATA = _make_ns(unicodedata, ("category", "is_normalized", "normalize"))
_SAFE_IPADDRESS = _make_ns(ipaddress, (
    "IPv4Address", "IPv4Network", "IPv6Address", "IPv6Network", "ip_address", "ip_network",
))
_SAFE_STRING = _make_ns(string, (
    "ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits",
    "octdigits", "printable", "punctuation", "whitespace",
))
_SAFE_OS_PKG = types.SimpleNamespace(path=_SAFE_OS_PATH)
_SAFE_URLLIB_PKG = types.SimpleNamespace(parse=_SAFE_URLLIB_PARSE)

_MODULE_MAP = {
    "re": _SAFE_RE,
    "html": _SAFE_HTML,
    "shlex": _SAFE_SHLEX,
    "unicodedata": _SAFE_UNICODEDATA,
    "ipaddress": _SAFE_IPADDRESS,
    "string": _SAFE_STRING,
    "posixpath": _SAFE_OS_PATH,
    "pathlib": _SAFE_PATHLIB,
    "os": _SAFE_OS_PKG,
    "os.path": _SAFE_OS_PATH,
    "urllib": _SAFE_URLLIB_PKG,
    "urllib.parse": _SAFE_URLLIB_PARSE,
}

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0 or name not in _MODULE_MAP:
        raise ImportError("blocked import")
    if name in ("os.path", "urllib.parse") and not fromlist:
        return _MODULE_MAP[name.split(".")[0]]
    return _MODULE_MAP[name]

_SAFE_BUILTINS = {
    "__import__": _safe_import,
    "abs": builtins.abs,
    "all": builtins.all,
    "any": builtins.any,
    "bool": builtins.bool,
    "bytearray": builtins.bytearray,
    "bytes": builtins.bytes,
    "chr": builtins.chr,
    "dict": builtins.dict,
    "enumerate": builtins.enumerate,
    "filter": builtins.filter,
    "float": builtins.float,
    "frozenset": builtins.frozenset,
    "int": builtins.int,
    "isinstance": builtins.isinstance,
    "len": builtins.len,
    "list": builtins.list,
    "map": builtins.map,
    "max": builtins.max,
    "min": builtins.min,
    "ord": builtins.ord,
    "range": builtins.range,
    "repr": builtins.repr,
    "reversed": builtins.reversed,
    "set": builtins.set,
    "sorted": builtins.sorted,
    "str": builtins.str,
    "sum": builtins.sum,
    "tuple": builtins.tuple,
    "zip": builtins.zip,
    "Exception": builtins.Exception,
    "IndexError": builtins.IndexError,
    "KeyError": builtins.KeyError,
    "TypeError": builtins.TypeError,
    "UnicodeError": builtins.UnicodeError,
    "ValueError": builtins.ValueError,
    "None": None,
    "True": True,
    "False": False,
}

def _serialize_result(val):
    if isinstance(val, bool):
        return {"kind": "bool", "value": val, "display": str(val)}
    if val is None:
        return {"kind": "none", "value": None, "display": "None"}
    if isinstance(val, re.Match):
        return {"kind": "match", "value": True, "display": f"<Match {val.group(0)!r}>"}
    if isinstance(val, (str, bytes)):
        text = val.decode("utf-8", "replace") if isinstance(val, bytes) else val
        return {"kind": "str", "value": text, "display": text}
    if isinstance(val, _pathlib.PurePath):
        text = str(val)
        return {"kind": "str", "value": text, "display": text}
    return {"kind": "other", "value": bool(val), "display": repr(val)[:200]}

def main():
    _apply_limits()
    real_stdout = sys.stdout
    req = json.loads(sys.stdin.read())
    code = req["code"]
    func_name = req["func_name"]
    probes = req["probes"]
    benign = req["benign"]

    ns = {"__builtins__": _SAFE_BUILTINS}
    sys.stdout = io.StringIO()
    sys.stderr = io.StringIO()
    results = []
    benign_result = None
    compile_error = None
    try:
        exec(compile(code, "<sanitizer>", "exec"), ns, ns)
        fn = ns.get(func_name)
        if not callable(fn):
            compile_error = "target function not callable"
        else:
            try:
                benign_result = _serialize_result(fn(benign))
            except ValueError as exc:
                benign_result = {"kind": "value_error", "value": False, "display": type(exc).__name__}
            except Exception as exc:
                benign_result = {"kind": "error", "value": None, "display": type(exc).__name__}
            for item in probes:
                payload = item["payload"]
                try:
                    out = _serialize_result(fn(payload))
                except ValueError as exc:
                    out = {"kind": "value_error", "value": False, "display": type(exc).__name__}
                except Exception as exc:
                    out = {"kind": "error", "value": None, "display": type(exc).__name__}
                results.append({"technique": item["technique"], "payload": payload, "result": out})
    except Exception as exc:
        compile_error = type(exc).__name__
    finally:
        sys.stdout = real_stdout

    sys.stdout.write(json.dumps({
        "compile_error": compile_error,
        "benign_result": benign_result,
        "results": results,
    }))

if __name__ == "__main__":
    main()
"""


@dataclass(slots=True, frozen=True)
class SanitizerProof:
    """Result of evaluating a sanitizer snippet statically and in an isolated sandbox."""

    verdict: Verdict
    sink_kind: str
    function_name: str
    file_path: str
    line: int
    static_assessment: dict[str, Any]
    surviving_payloads: list[dict[str, str]]
    tested_payloads_count: int
    confidence: float
    reasoning: str
    symbolic_proof: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "sink_kind": self.sink_kind,
            "function_name": self.function_name,
            "file_path": self.file_path,
            "line": self.line,
            "static_assessment": dict(self.static_assessment),
            "surviving_payloads": [dict(item) for item in self.surviving_payloads],
            "tested_payloads_count": self.tested_payloads_count,
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "symbolic_proof": dict(self.symbolic_proof) if self.symbolic_proof is not None else None,
        }


def _normalize_sink_kind(sink_kind: str) -> str:
    key = (sink_kind or "").strip().lower()
    return _SINK_KIND_ALIASES.get(key, key or "regex_validation")


def _redact_and_cap(value: str, max_chars: int = _MAX_FIELD_CHARS) -> str:
    text = redact_secrets(value or "")
    for prefix in (str(Path.home()), os.getcwd()):
        if prefix and len(prefix) > 1 and prefix in text:
            text = text.replace(prefix, "[HOST_PATH]")
    text = _HOST_PATH_RE.sub("[HOST_PATH]", text)
    text = text.replace("\x00", "\\x00")
    if len(text) > max_chars:
        return text[: max_chars - 14] + "...[truncated]"
    return text


def _is_python_candidate(snippet: str, lang: str | None) -> bool:
    if lang is not None and lang.strip():
        return lang.strip().lower() in _PYTHON_LANGS
    try:
        ast.parse(snippet)
        return True
    except SyntaxError:
        return False


class _SafeASTValidator(ast.NodeVisitor):
    """Explicit allowlist validator for strictly pure, safe single-function Python sanitizers."""

    def __init__(self) -> None:
        self.error: str | None = None
        self.module_aliases: dict[str, str] = {}
        self.imported_symbols: set[str] = set()
        self.func_defs: list[ast.FunctionDef] = []

    def _fail(self, reason: str) -> None:
        if self.error is None:
            self.error = reason

    def generic_visit(self, node: ast.AST) -> None:
        if self.error is not None:
            return
        if not isinstance(node, _ALLOWED_AST_NODES):
            self._fail(f"disallowed AST construct: {type(node).__name__}")
            return
        super().generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.name
            if name not in _ALLOWED_IMPORTS:
                self._fail(f"disallowed import: {name}")
                return
            if name == "os.path":
                bound = alias.asname or "os"
                self.module_aliases[bound] = "os.path" if alias.asname else "os"
            elif name == "urllib.parse":
                bound = alias.asname or "urllib"
                self.module_aliases[bound] = "urllib.parse" if alias.asname else "urllib"
            else:
                self.module_aliases[alias.asname or name] = name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level != 0 or not node.module or node.module not in _ALLOWED_IMPORTS:
            self._fail(f"disallowed from-import: {node.module or '<relative>'}")
            return
        allowed_attrs = _SAFE_MODULE_EXPORTS.get(node.module, frozenset())
        for alias in node.names:
            if alias.name == "*" or alias.name not in allowed_attrs:
                self._fail(f"disallowed imported symbol: {node.module}.{alias.name}")
                return
            bound = alias.asname or alias.name
            if node.module == "urllib" and alias.name == "parse":
                self.module_aliases[bound] = "urllib.parse"
            else:
                self.imported_symbols.add(bound)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node.decorator_list:
            self._fail("decorators are not allowed in concrete sandbox")
            return
        if node.name.startswith("__"):
            self._fail(f"disallowed function name: {node.name}")
            return
        self.func_defs.append(node)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id.startswith("__"):
            self._fail(f"disallowed identifier: {node.id}")
            return
        if isinstance(node.ctx, ast.Load) and node.id in _BLOCKED_CALL_NAMES:
            self._fail(f"disallowed builtin/name: {node.id}")
            return

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr.startswith("__"):
            self._fail(f"disallowed dunder attribute: {node.attr}")
            return
        if node.attr in _BLOCKED_ATTRS:
            self._fail(f"disallowed attribute access: {node.attr}")
            return
        # Enforce explicit export allowlist for imported modules/packages.
        if isinstance(node.value, ast.Name) and node.value.id in self.module_aliases:
            mod_name = self.module_aliases[node.value.id]
            if mod_name == "os":
                if node.attr != "path":
                    self._fail(f"disallowed os attribute: {node.attr}")
                    return
            elif mod_name == "urllib":
                if node.attr != "parse":
                    self._fail(f"disallowed urllib attribute: {node.attr}")
                    return
            elif node.attr not in _SAFE_MODULE_EXPORTS.get(mod_name, frozenset()):
                self._fail(f"disallowed module attribute: {mod_name}.{node.attr}")
                return
        elif (
            isinstance(node.value, ast.Attribute)
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id in self.module_aliases
        ):
            pkg = self.module_aliases[node.value.value.id]
            sub = f"{pkg}.{node.value.attr}"
            if sub in _SAFE_MODULE_EXPORTS and node.attr not in _SAFE_MODULE_EXPORTS[sub]:
                self._fail(f"disallowed submodule attribute: {sub}.{node.attr}")
                return
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in _BLOCKED_CALL_NAMES:
            self._fail(f"disallowed call: {node.func.id}")
            return
        if isinstance(node.func, ast.Attribute) and node.func.attr in _BLOCKED_ATTRS:
            self._fail(f"disallowed method call: {node.func.attr}")
            return
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            if isinstance(node.type, ast.Name) and node.type.id not in _ALLOWED_EXCEPTION_NAMES:
                self._fail(f"disallowed exception handler type: {node.type.id}")
                return
            if isinstance(node.type, ast.Tuple):
                for elt in node.type.elts:
                    if not isinstance(elt, ast.Name) or elt.id not in _ALLOWED_EXCEPTION_NAMES:
                        self._fail("disallowed exception handler tuple")
                        return
        self.generic_visit(node)

    def visit_Raise(self, node: ast.Raise) -> None:
        if node.exc is not None:
            exc_name = None
            if isinstance(node.exc, ast.Call) and isinstance(node.exc.func, ast.Name):
                exc_name = node.exc.func.id
            elif isinstance(node.exc, ast.Name):
                exc_name = node.exc.id
            if exc_name not in _ALLOWED_EXCEPTION_NAMES:
                self._fail("disallowed raise target")
                return
        self.generic_visit(node)


def _extract_free_vars(expr: ast.expr) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(expr):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            names.add(node.id)
    # Exclude names that are only accessed as top-level allowed module roots or builtins.
    return {
        n
        for n in names
        if n not in _SAFE_BUILTIN_NAMES
        and n not in _SAFE_BARE_MODULES
        and n not in {"urllib", "os"}
    }


def _prepare_python_target(
    snippet: str,
    requested_func_name: str,
) -> tuple[str | None, str | None, str | None]:
    """Validate and return (sanitized_source, entry_func_name, rejection_reason)."""
    try:
        tree = ast.parse(snippet)
    except SyntaxError:
        return None, None, "snippet failed ast.parse"

    # Reject disallowed imports/calls immediately before attempting expression wrapping.
    validator = _SafeASTValidator()
    validator.visit(tree)
    if validator.error is not None:
        return None, None, validator.error

    top_funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    if top_funcs:
        if len(validator.func_defs) != 1 and not requested_func_name:
            return None, None, "expected a single pure sanitizer function"
        target_fn: ast.FunctionDef | None = None
        if requested_func_name:
            for fn in top_funcs:
                if fn.name == requested_func_name:
                    target_fn = fn
                    break
        if target_fn is None:
            if len(top_funcs) != 1:
                return None, None, "multiple functions found and requested name not matched"
            target_fn = top_funcs[0]
        if target_fn.args.kwonlyargs:
            return None, None, "keyword-only parameters are not supported"
        pos_args = list(target_fn.args.posonlyargs) + list(target_fn.args.args)
        required_args = len(pos_args) - len(target_fn.args.defaults)
        if required_args != 1:
            return None, None, f"expected 1 required parameter, got {required_args}"
        # Allow only imports, simple constant/regex assignments, and the target function at top level.
        for stmt in tree.body:
            if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign, ast.Pass)):
                continue
            if stmt is target_fn:
                continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                continue
            return None, None, f"disallowed top-level statement: {type(stmt).__name__}"
        return ast.unparse(tree), target_fn.name, None

    # Bare expression mode (e.g. `html.escape(s, quote=True)`, `re.match(r"^[a-z]+$", s)`).
    if len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
        expr = tree.body[0].value
        free_vars = _extract_free_vars(expr)
        if len(free_vars) != 1:
            return None, None, f"bare expression must reference exactly 1 input variable, found {len(free_vars)}"
        param = next(iter(free_vars))
        imports: list[str] = []
        used_names = {n.id for n in ast.walk(expr) if isinstance(n, ast.Name)}
        for mod in sorted(_SAFE_BARE_MODULES):
            if mod in used_names:
                imports.append(f"import {mod}")
        if "urllib" in used_names:
            imports.append("import urllib.parse")
        if "os" in used_names:
            imports.append("import os.path")
        wrapped = "\n".join(
            [*imports, f"def __probe_entry({param}):", f"    return {ast.unparse(expr)}"]
        )
        wrapped_tree = ast.parse(wrapped)
        wrapped_validator = _SafeASTValidator()
        # Allow our internal wrapper function name temporarily.
        wrapped_tree.body[-1].name = "sanitizer_entry"  # type: ignore[attr-defined]
        wrapped_validator.visit(wrapped_tree)
        if wrapped_validator.error is not None:
            return None, None, wrapped_validator.error
        return ast.unparse(wrapped_tree), "sanitizer_entry", None

    return None, None, "snippet does not define a single function or single-input expression"


def _strip_single_quoted_posix(text: str) -> str:
    """Remove safely POSIX single-quoted spans (including shlex's '\"'\"' idiom)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_single = False
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if text[i : i + 3] == '"\'"':
            i += 3
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_sql_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", " ", text, flags=re.S)


def _has_unescaped_sql_quote(text: str) -> bool:
    # Collapse doubled single quotes ('') which are escaped in standard SQL strings.
    collapsed = text.replace("''", "")
    return "'" in collapsed


def _check_probe_survival(
    *,
    sink_kind: str,
    probe: _Probe,
    result: dict[str, Any],
    snippet_lower: str,
    benign_result: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    kind = result.get("kind")
    if kind in {"value_error", "none", "error"}:
        return False, ""
    if kind in {"bool", "match"}:
        if result.get("value"):
            return True, f"validator accepted {probe.technique} probe"
        return False, ""

    output = str(result.get("value", ""))
    if not output:
        return False, ""

    if sink_kind == "path_traversal":
        variants = [
            output,
            urllib.parse.unquote(output),
            urllib.parse.unquote(urllib.parse.unquote(output)),
            unicodedata.normalize("NFKC", output),
        ]
        if "\x00" in output:
            return True, "null byte survived sanitization"
        if output.startswith("/var/data_evil"):
            return True, "sibling-prefix path survived without separator boundary"
        benign_base = ""
        if isinstance(benign_result, dict) and benign_result.get("kind") == "str":
            bval = str(benign_result.get("value") or "").replace("\\", "/")
            if "/" in bval:
                benign_base = posixpath.dirname(bval.rstrip("/"))
        for var in variants:
            if "../" in var or "..\\" in var or "..;" in var:
                return True, f"traversal sequence survived ({probe.technique})"
            norm_var = var.replace("\\", "/")
            if benign_base and (
                norm_var.startswith("/") or benign_base.startswith("/") or "/" in norm_var
            ):
                base_prefix = "/" if benign_base == "/" else f"{benign_base.rstrip('/')}/"
                if norm_var != benign_base and not norm_var.startswith(base_prefix):
                    if (
                        norm_var.startswith("/")
                        or "passwd" in norm_var.lower()
                        or "secret" in norm_var.lower()
                    ):
                        return True, f"path escaped base directory ({probe.technique})"
            if probe.technique == "joined_traversal" and norm_var.startswith("/"):
                if (
                    norm_var != "/var/data"
                    and not norm_var.startswith("/var/data/")
                    and "passwd" in norm_var.lower()
                ):
                    return True, f"joined traversal escaped base directory ({probe.technique})"
        return False, ""

    if sink_kind == "sql_injection":
        variants = [
            output,
            urllib.parse.unquote(output),
            urllib.parse.unquote(urllib.parse.unquote(output)),
            unicodedata.normalize("NFKC", output),
        ]
        for var in variants:
            cleaned = _strip_sql_comments(var)
            if probe.technique == "nested_keyword":
                if re.search(r"\bselect\b", cleaned, re.I) or "selselectect" in var.lower():
                    return True, "SQL keyword survived nested-strip probe"
                continue
            if _has_unescaped_sql_quote(var):
                return True, "unescaped single quote survived"
            if "--" in var or "/*" in var or ";" in var:
                return True, "SQL comment or statement terminator survived"
            if re.search(r"\b(?:or\s+1\s*=\s*1|union\s+select)\b", cleaned, re.I):
                return True, "SQL tautology or UNION SELECT survived"
        return False, ""

    if sink_kind == "xss":
        if "<" in output or ">" in output:
            return True, "unescaped HTML tag delimiter survived"
        if probe.technique in {"dquote_attribute_breakout", "squote_attribute_breakout"} and (
            '"' in output or "'" in output
        ):
            return True, "unescaped quote survived attribute-breakout probe"
        if (
            probe.technique == "javascript_scheme"
            and "javascript" in snippet_lower
            and re.search(r"javascript\s*:", output, re.I)
        ):
            return True, "javascript URI scheme survived case-mutation filter"
        return False, ""

    if sink_kind == "ssrf":
        lowered = output.lower()
        if any(
            tok in lowered
            for tok in (
                "127.0.0.1",
                "127.1",
                "2130706433",
                "0177.0.0.1",
                "0x7f000001",
                "::1",
                "::ffff:127.0.0.1",
                "169.254.169.254",
                "localhost",
                "evil.com",
                "file://",
            )
        ):
            return True, f"dangerous SSRF destination survived ({probe.technique})"
        return False, ""

    if sink_kind == "command_injection":
        if output == shlex.quote(probe.payload):
            return False, ""
        residual = _strip_single_quoted_posix(output)
        if any(ch in residual for ch in (";", "|", "&", "`", "\n", "\r", "\x00", "<", ">")) or "$(" in residual:
            return True, f"unquoted shell metacharacter survived ({probe.technique})"
        return False, ""

    if sink_kind == "open_redirect":
        trimmed = output.strip()
        variants = [
            trimmed,
            urllib.parse.unquote(trimmed),
            unicodedata.normalize("NFKC", trimmed),
        ]
        for var in variants:
            if "\r" in var or "\n" in var:
                return True, "CRLF survived redirect sanitization"
            if var.startswith(("//", "\\\\", "/\\", "\\/")) or "evil.com" in var.lower():
                return True, f"external redirect vector survived ({probe.technique})"
            if re.match(r"^\s*javascript\s*:", var, re.I):
                return True, "javascript redirect scheme survived"
        return False, ""

    if sink_kind == "regex_validation":
        if output == probe.payload or any(
            tok in output for tok in ("\n<bad>", ";id", "../", "\x00", "\r\n", "\uff41")
        ):
            return True, f"unvalidated payload survived ({probe.technique})"
        return False, ""

    if sink_kind == "ssti":
        variants = [
            output,
            urllib.parse.unquote(output),
            unicodedata.normalize("NFKC", output),
        ]
        for var in variants:
            if any(tok in var for tok in ("{{", "{%", "${", "#{", "<%", "__class__", "__mro__")):
                return True, f"template expression token survived ({probe.technique})"
        return False, ""

    return False, ""


def _run_concrete_probes(
    code: str,
    func_name: str,
    sink_kind: str,
    raw_snippet: str,
) -> dict[str, Any]:
    probes = _PROBE_CATALOG[sink_kind]
    benign = _BENIGN_PROBES[sink_kind]
    req_json = json.dumps(
        {
            "code": code,
            "func_name": func_name,
            "benign": benign,
            "probes": [{"technique": p.technique, "payload": p.payload} for p in probes],
        }
    )

    with tempfile.TemporaryDirectory(prefix="sl_probe_") as tmpdir:
        try:
            proc = subprocess.Popen(
                [sys.executable, "-I", "-S", "-c", _CHILD_RUNNER_SCRIPT],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={},
                cwd=tmpdir,
                text=True,
            )
        except OSError as exc:
            return {"status": "error", "reason": f"subprocess launch failed: {type(exc).__name__}"}

        try:
            stdout_data, _ = proc.communicate(input=req_json, timeout=_CONCRETE_TIMEOUT_SEC)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.communicate(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            return {"status": "timeout", "reason": f"concrete probe exceeded {_CONCRETE_TIMEOUT_SEC}s timeout"}
        except OSError as exc:
            proc.kill()
            return {"status": "error", "reason": f"subprocess IO failed: {type(exc).__name__}"}

    if len(stdout_data) > _MAX_STDOUT_BYTES:
        return {"status": "error", "reason": "concrete probe stdout exceeded safety cap"}
    if proc.returncode != 0:
        return {"status": "error", "reason": f"sandbox exited with status {proc.returncode}"}

    try:
        parsed = json.loads(stdout_data)
    except ValueError:
        return {"status": "error", "reason": "sandbox returned invalid JSON"}

    if parsed.get("compile_error"):
        return {"status": "error", "reason": f"sandbox execution error: {parsed['compile_error']}"}

    results = parsed.get("results", [])
    probe_map = {p.technique: p for p in probes}
    snippet_lower = raw_snippet.lower()
    surviving: list[dict[str, str]] = []
    error_count = 0

    for entry in results:
        tech = str(entry.get("technique", ""))
        probe = probe_map.get(tech)
        res = entry.get("result", {})
        if probe is None or not isinstance(res, dict):
            continue
        if res.get("kind") == "error":
            error_count += 1
            continue
        survived, reason = _check_probe_survival(
            sink_kind=sink_kind,
            probe=probe,
            result=res,
            snippet_lower=snippet_lower,
            benign_result=parsed.get("benign_result"),
        )
        if survived and len(surviving) < _MAX_SURVIVING_PAYLOADS:
            surviving.append(
                {
                    "payload": _redact_and_cap(probe.payload),
                    "output": _redact_and_cap(str(res.get("display", ""))),
                    "technique": tech,
                    "reason": _redact_and_cap(reason),
                }
            )

    return {
        "status": "ok",
        "tested_count": len(results),
        "error_count": error_count,
        "surviving": surviving,
        "benign_result": parsed.get("benign_result"),
    }


def _structural_findings(snippet: str, sink_kind: str, lang: str | None) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    lang_norm = (lang or "").strip().lower()

    def _add(pattern: str, reason: str, fix: str) -> None:
        if all(item["pattern"] != pattern for item in findings):
            findings.append({"pattern": pattern, "reason": reason, "fix": fix})

    if sink_kind in {"path_traversal", "sql_injection", "xss", "command_injection", "ssti"}:
        if _STRUCT_SINGLE_REPLACE_RE.search(snippet):
            _add(
                "single_pass_replace",
                "Single-pass string/regex replacement can be bypassed via nested sequences, alternate encodings, or missing metacharacters.",
                "Use canonicalization + allowlist containment, parameterized queries, context-aware escaping, or shell-free argument arrays.",
            )

    if sink_kind == "path_traversal":
        if _STRUCT_PREFIX_NO_SEP_RE.search(snippet):
            _add(
                "prefix_without_separator",
                "Prefix check without a trailing path separator allows sibling-directory confusion (e.g. /var/data_evil).",
                "Canonicalize paths and enforce containment with commonpath / is_relative_to or a trailing separator.",
            )

    if sink_kind in {"ssrf", "open_redirect"}:
        if _STRUCT_PREFIX_NO_SEP_RE.search(snippet) and "http" in snippet.lower():
            _add(
                "url_prefix_without_boundary",
                "URL prefix comparison without host parsing or trailing slash allows host-confusion bypass (e.g. https://example.com.evil.com).",
                "Parse the URL and compare exact scheme and netloc/hostname against an allowlist.",
            )
        if sink_kind == "open_redirect" and _STRUCT_OPEN_REDIRECT_SLASH_RE.search(snippet):
            if "//" not in snippet and "\\\\" not in snippet:
                _add(
                    "redirect_slash_only_check",
                    "Checking only leading '/' allows protocol-relative ('//evil.com') and backslash ('/\\evil.com') redirects.",
                    "Reject '//', '\\', control characters, and schemes/netlocs when allowing relative redirects.",
                )
        if sink_kind == "ssrf" and _STRUCT_SSRF_NO_IP_DNS_RE.search(snippet) and not _STRUCT_SSRF_HARDENING_RE.search(snippet):
            _add(
                "ssrf_missing_dns_or_redirect_check",
                "SSRF guard lacks DNS resolution/IP-range validation and redirect policy enforcement.",
                "Resolve DNS once, block private/loopback/link-local IPs, enforce a host allowlist, and disable or re-validate redirects.",
            )

    if sink_kind in {"regex_validation", "path_traversal", "xss", "command_injection", "sql_injection", "ssti"}:
        if _STRUCT_JS_MULTILINE_REGEX_RE.search(snippet):
            _add(
                "js_multiline_regex_bypass",
                "JavaScript multiline regex (/m) lets ^/$ match individual lines inside multi-line input.",
                "Remove the multiline flag and validate the entire string strictly.",
            )
        if _STRUCT_JS_UNANCHORED_TEST_RE.search(snippet):
            _add(
                "js_unanchored_regex_test",
                "Unanchored JavaScript regex .test() allows arbitrary attacker-controlled prefix/suffix content.",
                "Anchor the regex with ^...$ and avoid multiline flags.",
            )
        if _STRUCT_PHP_PREG_DOLLAR_RE.search(snippet):
            _add(
                "php_pcre_dollar_newline_bypass",
                "PHP preg_match with '$' allows a trailing newline unless /D or \\z is used.",
                "Use \\A...\\z or add the D modifier to preg_match.",
            )
        if _STRUCT_JAVA_FIND_RE.search(snippet):
            _add(
                "java_matcher_find_unanchored",
                "Java Matcher.find() performs substring matching rather than full-input validation.",
                "Use Matcher.matches() with a strict allowlist pattern.",
            )
        if _STRUCT_GO_UNANCHORED_RE.search(snippet) and lang_norm in {"go", "golang", ""}:
            _add(
                "go_unanchored_matchstring",
                "Go regexp.MatchString without ^...$ / \\A...\\z anchors matches substrings.",
                "Anchor the full expression with ^...$ or \\A...\\z.",
            )

    if sink_kind == "sql_injection" and _STRUCT_SQL_CONCAT_RE.search(snippet):
        _add(
            "sql_raw_concat_or_interpolation",
            "SQL query appears to concatenate or interpolate input directly instead of using bound parameters.",
            "Use prepared statements / parameterized queries with bound placeholders.",
        )

    if sink_kind == "command_injection" and _STRUCT_CMD_CONCAT_RE.search(snippet):
        _add(
            "cmd_raw_concat_or_missing_quote",
            "Command execution appears to concatenate or interpolate input without quoting or argument arrays.",
            "Pass argument arrays without a shell (shell=False / execFile) or quote arguments with shlex.quote.",
        )

    if sink_kind == "ssti" and _STRUCT_SSTI_DANGEROUS_RE.search(snippet):
        _add(
            "ssti_dynamic_template_eval",
            "Dynamic template/code evaluation of user-controlled text exposes server-side expression execution.",
            "Pass user input only as template context data, never as template source.",
        )

    if _STRUCT_BLACKLIST_RE.search(snippet):
        _add(
            "blacklist_instead_of_allowlist",
            "Blacklist/denylist checks are routinely bypassed via encoding, casing, alternate syntax, or omitted tokens.",
            "Enforce a strict positive allowlist or context-appropriate escaping/parameterization.",
        )

    return findings


def _safe_static_dict(base: dict[str, Any], *, norm_sink: str, execution_mode: str, structural: list[dict[str, str]], concrete_outcome: str, rejection_reason: str | None = None) -> dict[str, Any]:
    out = dict(base)
    out["normalized_sink_kind"] = norm_sink
    out["execution_mode"] = execution_mode
    out["concrete_outcome"] = concrete_outcome
    out["structural_findings"] = structural
    if rejection_reason:
        out["ast_rejection_reason"] = _redact_and_cap(rejection_reason)
    return out


def prove_sanitizer_strength(
    snippet: str,
    *,
    sink_kind: str,
    lang: str | None = None,
    function_name: str = "",
    file_path: str = "",
    line: int = 0,
    allow_concrete_exec: bool = True,
) -> SanitizerProof:
    """Prove whether a sanitizer or guard snippet blocks adversarial bypass probes."""
    norm_sink = _normalize_sink_kind(sink_kind)
    raw_snippet = snippet or ""
    static_result = assess_sanitizer(raw_snippet, sink_kind=sink_kind, lang=lang)
    base_static = static_result.to_dict()
    structural = _structural_findings(raw_snippet, norm_sink, lang)

    static_weak = static_result.classification == "weak_bypassable" or bool(structural)
    static_strong = static_result.classification == "strong" and not structural

    execution_mode = "static_only"
    concrete_outcome = "not_run"
    rejection_reason: str | None = None
    surviving: list[dict[str, str]] = []
    tested_count = 0
    concrete_errors = 0

    if allow_concrete_exec and _is_python_candidate(raw_snippet, lang):
        code, entry_name, reject = _prepare_python_target(raw_snippet, function_name)
        if code is None or entry_name is None:
            execution_mode = "ast_rejected"
            rejection_reason = reject or "snippet rejected by AST allowlist"
        else:
            if not function_name and entry_name != "sanitizer_entry":
                function_name = entry_name
            run = _run_concrete_probes(code, entry_name, norm_sink, raw_snippet)
            status = run["status"]
            if status == "ok":
                execution_mode = "concrete_sandbox"
                tested_count = int(run["tested_count"])
                concrete_errors = int(run["error_count"])
                surviving = list(run["surviving"])
                if surviving:
                    concrete_outcome = "bypassed"
                elif tested_count > 0 and concrete_errors == tested_count:
                    concrete_outcome = "errors"
                else:
                    concrete_outcome = "no_surviving_payloads"
            elif status == "timeout":
                execution_mode = "timeout"
                concrete_outcome = "timed_out"
                rejection_reason = str(run.get("reason", "concrete probe timed out"))
            else:
                execution_mode = "sandbox_error"
                concrete_outcome = "errors"
                rejection_reason = str(run.get("reason", "concrete probe failed"))

    if concrete_outcome == "bypassed":
        verdict: Verdict = "bypassable"
        confidence = 0.95 if static_weak else 0.92
        techniques = ", ".join(item["technique"] for item in surviving[:4])
        reasoning = (
            f"Concrete sandbox testing bypassed the {norm_sink} sanitizer on "
            f"{len(surviving)}/{tested_count} probe(s) (techniques: {techniques})."
        )
    elif concrete_outcome == "no_surviving_payloads" and tested_count > 0 and concrete_errors < tested_count:
        if static_weak:
            verdict = "inconclusive"
            confidence = 0.55
            reasoning = (
                f"Static analysis flagged potential {norm_sink} weakness, but no concrete probe "
                f"survived across {tested_count} sandboxed input(s)."
            )
        else:
            verdict = "sound"
            confidence = 0.93 if static_strong else 0.85
            note = " Runtime DNS/redirect behavior is outside pure sandbox scope." if norm_sink == "ssrf" else ""
            reasoning = (
                f"No adversarial probe survived across {tested_count} sandboxed {norm_sink} "
                f"input(s) (static classification: {static_result.classification}).{note}"
            )
    elif static_weak:
        verdict = "bypassable"
        confidence = 0.85 if (static_result.classification == "weak_bypassable" and structural) else 0.82
        reasons = [r for r in [static_result.bypass_reason, *(f["reason"] for f in structural)] if r]
        joined = " ".join(reasons[:2])
        prefix = f"Concrete exec skipped ({rejection_reason}). " if rejection_reason else ""
        reasoning = f"{prefix}Static/structural analysis indicates bypassable {norm_sink} guard: {joined}"
    elif static_strong and execution_mode in {"static_only", "ast_rejected"}:
        verdict = "sound"
        confidence = 0.76 if execution_mode == "static_only" else 0.74
        prefix = f"Concrete exec skipped ({rejection_reason}); " if rejection_reason else ""
        reasoning = (
            f"{prefix}Static analysis classified the {norm_sink} guard as strong "
            f"({static_result.matched_pattern}) with no structural bypass indicators."
        )
    else:
        verdict = "inconclusive"
        confidence = 0.30 if execution_mode in {"timeout", "sandbox_error"} else 0.35
        if rejection_reason:
            reasoning = (
                f"Unable to conclusively prove {norm_sink} sanitizer strength: "
                f"{rejection_reason} (static classification: {static_result.classification})."
            )
        else:
            reasoning = (
                f"Static analysis was inconclusive for {norm_sink} "
                f"(classification: {static_result.classification}) and concrete proof did not run."
            )

    safe_static = _safe_static_dict(
        base_static,
        norm_sink=norm_sink,
        execution_mode=execution_mode,
        structural=structural,
        concrete_outcome=concrete_outcome,
        rejection_reason=rejection_reason,
    )

    symbolic_proof: dict[str, Any] | None = None
    if raw_snippet.strip():
        try:
            sym_lang = (lang or "").strip() or ("python" if _is_python_candidate(raw_snippet, lang) else "generic")
            sym_res = prove_code_path_constraints(
                raw_snippet,
                norm_sink,
                language=sym_lang,
                timeout_ms=500,
            )
            raw_sym = sym_res.to_dict()
            witness = raw_sym.get("witness_input")
            if isinstance(witness, str):
                raw_sym["witness_input"] = _redact_and_cap(witness)
            raw_sym["unsat_core"] = [_redact_and_cap(str(item), 120) for item in raw_sym.get("unsat_core", [])]
            raw_sym["notes"] = [_redact_and_cap(str(item)) for item in raw_sym.get("notes", [])]
            raw_sym["reason"] = _redact_and_cap(str(raw_sym.get("reason", "")), _MAX_REASONING_CHARS)
            symbolic_proof = raw_sym
        except Exception:
            symbolic_proof = None

    return SanitizerProof(
        verdict=verdict,
        sink_kind=norm_sink,
        function_name=function_name,
        file_path=file_path,
        line=line,
        static_assessment=safe_static,
        surviving_payloads=surviving[:_MAX_SURVIVING_PAYLOADS],
        tested_payloads_count=tested_count,
        confidence=confidence,
        reasoning=_redact_and_cap(reasoning, _MAX_REASONING_CHARS),
        symbolic_proof=symbolic_proof,
    )


__all__ = [
    "SanitizerProof",
    "prove_sanitizer_strength",
]
