"""Deterministic React/Vue/TS/JS <-> Backend API fullstack security analyzer.

Pure-stdlib static analyzer (zero LLM calls, zero sibling audit_engine imports)
that safely scans frontend source files and cross-references extracted API calls,
client-side authorization guards, and DOM/prototype sinks against ``route_matrix``.
"""

from __future__ import annotations

import os
import posixpath
import re
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from app.services.audit_engine.scale_scheduler import prioritize_repo_files

_FRONTEND_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".vue", ".mjs"})
_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".output",
        ".vite",
        "coverage",
        "out",
        "target",
        "vendor",
        "__pycache__",
        ".venv",
        "venv",
        "__MACOSX",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "e2e",
        "cypress",
        "playwright",
        "fixtures",
        "storybook-static",
        "__mocks__",
    }
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*|.*_test\.[cm]?[jt]sx?$|.*\.(?:test|spec)\.[cm]?[jt]sx?$"
    r"|.*\.(?:test|spec)\.vue$|.*\.stories\.[jt]sx?$)"
)
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_SNIPPET_LEN = 220

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DYNAMIC_SEG_RE = re.compile(r"^(?:\{[^/]*\}|:[^/]+|<[^>]+>|\[[^\]]+\])$")
_VERSION_SEG_RE = re.compile(r"^v\d+$", re.I)
_STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|css|scss|less|map)$", re.I
)
_ORIGIN_PREFIX_RE = re.compile(r"^https?://[^/?#]+", re.I)
_HIGH_RISK_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|internal|roles?|permissions?|users?|keys?|tokens?|secrets?"
    r"|config|settings?|billing|payments?|delete|exports?|exec|run|upload|grant|refund|transfer)(?:/|$)",
    re.I,
)
_PUBLIC_PATH_SEGMENTS = frozenset(
    {
        "login",
        "signin",
        "sign-in",
        "logout",
        "signout",
        "sign-out",
        "register",
        "signup",
        "sign-up",
        "health",
        "healthz",
        "ready",
        "readyz",
        "ping",
        "captcha",
        "docs",
        "openapi.json",
        "public",
    }
)

_UNGUARDED_STATUSES = frozenset(
    {
        "",
        "none",
        "no_guard",
        "no_explicit_guard",
        "missing_guard",
        "missing_authz",
        "unauthenticated",
        "unguarded",
    }
)
_EXPLICIT_AUTHZ_GUARD_RE = re.compile(
    r"require_project_permission|get_current_admin|get_admin_user|current_admin"
    r"|get_current_superuser|require_superuser|is_superuser|is_admin|admin_only|AdminOnly"
    r"|require_?admin|admin_?middleware|require_?roles?|roles?_required|RolesGuard"
    r"|has_?role|hasRole|hasAnyRole|has_?authority|hasAuthority|hasAnyAuthority"
    r"|has_?permission|hasPermission|permission_?required|PermissionRequired|PermissionsGuard"
    r"|require_?permissions?|require_?scope|scopes?_required|SecurityScopes"
    r"|require_?owner(?:ship)?|check_?owner(?:ship)?|check_?permissions?|check_?roles?"
    r"|check_?tenant|require_?tenant|enforce_?policy|\bauthorize\b|\brbac\b|\bacl\b"
    r"|PreAuthorize|PostAuthorize|\bSecured\b|RolesAllowed|RoleMiddleware|IsAdminUser",
    re.I,
)

# Vue SFC sections
_VUE_TEMPLATE_RE = re.compile(r"<template\b[^>]*>(.*?)</template>", re.I | re.S)
_VUE_SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)
_VUE_COMPONENT_NAME_RE = re.compile(
    r"\b(?:defineComponent\s*\(\s*\{|export\s+default\s*\{)[^}]{0,240}\bname\s*:\s*['\"]([A-Za-z_]\w*)['\"]",
    re.S,
)

# Function / component declaration extraction for enclosing scope tracking
_FUNC_DECL_RE = re.compile(
    r"^[ \t]*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\("
)
_CONST_FUNC_RE = re.compile(
    r"^[ \t]*(?:export\s+(?:default\s+)?)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[^=]+)?\s*=\s*(?:React\.(?:memo|forwardRef)\s*\(\s*|memo\s*\(\s*|forwardRef\s*\(\s*)?"
    r"(?:async\s*)?(?:function\s*(?:[A-Za-z_$][\w$]*)?\s*\(|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)"
)
_CLASS_DECL_RE = re.compile(
    r"^[ \t]*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b"
)
_CLASS_METHOD_RE = re.compile(
    r"^[ \t]+(?:(?:public|private|protected|static|async|override|get|set)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::[^{;]+)?\{"
)
_JS_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "do",
        "switch",
        "case",
        "try",
        "catch",
        "finally",
        "return",
        "throw",
        "new",
        "typeof",
        "await",
        "async",
        "const",
        "let",
        "var",
        "function",
        "true",
        "false",
        "null",
        "undefined",
        "this",
        "super",
        "void",
        "in",
        "of",
        "as",
        "from",
        "import",
        "export",
        "default",
        "window",
        "document",
        "globalThis",
        "console",
        "Math",
        "JSON",
        "Object",
        "Array",
        "String",
        "Number",
        "Boolean",
        "Promise",
        "Error",
        "Date",
        "RegExp",
        "Map",
        "Set",
        "URL",
        "URLSearchParams",
        "encodeURIComponent",
        "decodeURIComponent",
        "parseInt",
        "parseFloat",
        "React",
        "__html",
        "props",
        "state",
        "value",
        "err",
        "error",
        "event",
        "evt",
        "e",
        "item",
        "row",
        "idx",
        "index",
        "key",
        "el",
    }
)

# API call patterns
_FETCH_CALL_RE = re.compile(r"(?<![A-Za-z0-9_$.])(?:(?:window|globalThis)\.)?(fetch)\s*\(")
_CLIENT_METHOD_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_$])(\$?axios|\$?api(?:Client)?|\$?http(?:Client)?|client|request|service|fetcher|alova)"
    r"\s*\.\s*(get|post|put|patch|delete|head|options|request)\s*(?:<[^>]*>)?\s*\(",
    re.I,
)
_OBJ_REQUEST_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_$.])(request|\$?axios)\s*\(\s*\{",
    re.I,
)
_URL_PROP_RE = re.compile(r"\burl\s*:\s*")
_METHOD_PROP_RE = re.compile(
    r"""\bmethod\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]""",
    re.I,
)
_IDENT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")
_ASSIGN_LHS_RE = re.compile(
    r"(?:(?:const|let|var)\s+(?:\{\s*([^}]+?)\s*\}|\[\s*([^\]]+?)\s*\]|([A-Za-z_$][\w$]*))"
    r"|([A-Za-z_$][\w$]*(?:\.(?:value|[A-Za-z_$][\w$]*))?))\s*=\s*(?:await\s*)?$"
)
_SETTER_CALL_RE = re.compile(r"\b(set[A-Z][A-Za-z0-9_]*)\s*\(")
_THEN_CALLBACK_ASSIGN_RE = re.compile(
    r"\.then\s*\(\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?:\{([^}]{0,260})\}|([^;\n]{1,180}))"
)
_VAR_ASSIGN_LINE_RE = re.compile(
    r"(?:(?:const|let|var)\s+(?:\{\s*([^}]+?)\s*\}|([A-Za-z_$][\w$]*))"
    r"|([A-Za-z_$][\w$]*)(?:\.value)?)\s*=\s*([^\n;]+)"
)
_STATE_SETTER_ARG_RE = re.compile(r"\b(set[A-Z][A-Za-z0-9_]*)\s*\(([^)\n]+)\)")
_USE_STATE_RE = re.compile(
    r"\[\s*([A-Za-z_$][\w$]*)\s*,\s*(set[A-Z][A-Za-z0-9_]*)\s*\]\s*=\s*(?:React\.)?useState"
)

# Client-side guard patterns
_JSX_GUARD_RE = re.compile(r"<(ProtectedRoute|RequireAuth)\b([^>]*)>(.*?)</\1>", re.S)
_JSX_GUARD_SELF_RE = re.compile(r"<(ProtectedRoute|RequireAuth)\b([^>]*)/?>")
_JSX_COMP_TAG_RE = re.compile(r"<([A-Z][A-Za-z0-9_]*)\b")
_JSX_ROLE_PROP_RE = re.compile(
    r"\b(?:roles?|permissions?|perms?|scopes?|adminOnly|isAdmin|allowedRoles|requiredRole)\b", re.I
)
_ROUTER_BEFORE_EACH_RE = re.compile(r"\brouter\.beforeEach\s*\(")
_META_ROLES_RE = re.compile(
    r"\bmeta\s*:\s*\{([^{}]*\b(?:roles?|permissions?|perms?|requiresAuth|requireAuth|admin)\b[^{}]*)\}",
    re.I | re.S,
)
_ROUTE_COMP_RE = re.compile(
    r"\bcomponent\s*:\s*(?:\(\s*\)\s*=>\s*import\s*\(\s*['\"][^'\"]*?/([A-Za-z0-9_-]+)(?:\.[A-Za-z]+)?['\"]\s*\)|([A-Z][A-Za-z0-9_]*))"
)
_ROUTE_PATH_RE = re.compile(r"""\bpath\s*:\s*['"]([^'"]+)['"]""")
_VUE_VIF_GUARD_RE = re.compile(
    r"""\bv-(?:if|else-if|show)\s*=\s*["']([^"']*(?:hasRole|hasAnyRole|hasPermi|hasPermission|checkRole|checkPermission|isAdmin|canAccess)[^"']*)["']""",
    re.I,
)
_VUE_DIRECTIVE_GUARD_RE = re.compile(r"\b(v-hasPermi|v-hasRole)\b(?:\s*=\s*[\"']([^\"']*)[\"'])?")
_ROLE_CALL_RE = re.compile(
    r"\b(hasRole|hasAnyRole|hasPermission|hasPermi|checkRole|checkPermission)\s*\(([^)\n]{0,80})\)"
)
_IS_ADMIN_RE = re.compile(r"(?<![A-Za-z0-9_$])(?:(?:user|currentUser|auth|session)\.)?(isAdmin)\b")
_USE_AUTH_RE = re.compile(r"\b(useAuth|usePermission|useRole)\s*\(")

# DOM / execution / postMessage / prototype sinks
_REACT_DANGER_RE = re.compile(
    r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]+)\}\s*\}",
    re.S,
)
_VUE_VHTML_RE = re.compile(r"""\bv-html\s*=\s*["']([^"']+)["']""")
_INNER_OUTER_HTML_RE = re.compile(r"\.(innerHTML|outerHTML)\s*\+?=\s*([^\n;]+)")
_DOC_WRITE_RE = re.compile(r"\bdocument\.write(?:ln)?\s*\(([^;\n]+)\)")
_EVAL_RE = re.compile(r"(?<![A-Za-z0-9_$.])eval\s*\(")
_NEW_FUNC_RE = re.compile(r"\bnew\s+Function\s*\(")
_POSTMSG_LISTENER_RE = re.compile(
    r"(?:(?:window|globalThis|self)\.)?addEventListener\s*\(\s*['\"]message['\"]\s*,\s*",
)
_ONMESSAGE_RE = re.compile(r"\b(?:window|globalThis|self)\.onmessage\s*=\s*")
_ORIGIN_CHECK_RE = re.compile(
    r"(?:\.origin\s*(?:===|!==|==|!=)"
    r"|(?:===|!==|==|!=)\s*[A-Za-z_$][\w$]*\.origin\b"
    r"|\.\s*(?:includes|has|indexOf|startsWith|endsWith)\s*\([^)]*\.origin\b"
    r"|\b(?:verifyOrigin|validateOrigin|checkOrigin|isAllowedOrigin|isValidOrigin|originCheck)\b)",
    re.I,
)
_PROTO_SINK_RE = re.compile(
    r"(?:\b__proto__\b|\[\s*['\"]__proto__['\"]\s*\]"
    r"|\bconstructor\s*\.\s*prototype\b"
    r"|\[\s*['\"]constructor['\"]\s*\]\s*\[\s*['\"]prototype['\"]\s*\])"
)
_PROTO_GUARD_LINE_RE = re.compile(
    r"(?:(?:===|!==|==|!=)\s*['\"](?:__proto__|constructor|prototype)['\"]"
    r"|['\"](?:__proto__|constructor|prototype)['\"]\s*(?:===|!==|==|!=)"
    r"|\[[^\]]*['\"]__proto__['\"][^\]]*\]\s*\.\s*(?:includes|has|indexOf)\s*\()"
)
_SANITIZER_RE = re.compile(
    r"\b(DOMPurify\.sanitize|createDOMPurify|sanitizeHtml|sanitize_html|escapeHtml|escape_html"
    r"|he\.encode|xss|sanitize)\s*\(",
    re.I,
)
_SANITIZER_ASSIGN_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^\n;]+)")
_STATIC_STRING_ONLY_RE = re.compile(r"""^\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`$]*`)\s*$""")
_PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2}
_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


def _empty_report() -> dict[str, Any]:
    return {
        "api_calls": [],
        "client_guards": [],
        "dom_sinks": [],
        "frontend_only_authz_gaps": [],
        "stored_dom_xss_candidates": [],
        "client_sinks": [],
        "summary": {
            "files_scanned": 0,
            "api_calls": 0,
            "client_guards": 0,
            "dom_sinks": 0,
            "frontend_only_authz_gaps": 0,
            "stored_dom_xss_candidates": 0,
            "client_sinks": 0,
            "postmessage_origin_missing": 0,
            "prototype_pollution_sink": 0,
        },
    }


def _sanitize_snippet(text: str, root: Path) -> str:
    clean = " ".join(text.split())
    for candidate in (str(root), str(root.resolve(strict=False))):
        if candidate and candidate in clean:
            clean = clean.replace(candidate, "<repo>")
    return clean[:_MAX_SNIPPET_LEN]


def _is_test_file(name: str) -> bool:
    return bool(_TEST_FILE_RE.match(name))


def _collect_frontend_files(repo_root: Path, max_files: int) -> list[tuple[str, Path]]:
    root = repo_root.resolve()
    if not root.is_dir() or max_files <= 0:
        return []
    collected: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if _is_test_file(fname):
                continue
            if PurePosixPath(fname).suffix.lower() not in _FRONTEND_SUFFIXES:
                continue
            full = Path(dirpath) / fname
            try:
                if full.is_symlink():
                    resolved = full.resolve()
                    if not resolved.is_relative_to(root) or not resolved.is_file():
                        continue
                    size = resolved.stat().st_size
                else:
                    st = full.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    size = st.st_size
                if size > _MAX_FILE_BYTES:
                    continue
                rel = full.relative_to(root).as_posix()
            except OSError:
                continue
            collected.append((rel, full))
    return prioritize_repo_files(collected, max_files=max_files)


def _strip_html_comments(text: str) -> str:
    return re.sub(
        r"<!--.*?-->",
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        text,
        flags=re.S,
    )


def _strip_js_comments(text: str) -> str:
    """Replace JS/TS comments with spaces while preserving line numbers.

    Single/double-quoted string state resets on unescaped newlines so prose
    apostrophes inside JSX never swallow subsequent lines.
    """
    out: list[str] = []
    n = len(text)
    i = 0
    quote: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in {"'", '"'}):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _mask_non_match_sections(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return re.sub(r"[^\n]", " ", text)
    chars = [c if c == "\n" else " " for c in text]
    for start, end in spans:
        for idx in range(start, end):
            chars[idx] = text[idx]
    return "".join(chars)


def _prepare_vue_sections(raw_text: str) -> tuple[str, str, str]:
    """Return (template_text, script_text, combined_text) preserving line numbers."""
    template_spans = [(m.start(1), m.end(1)) for m in _VUE_TEMPLATE_RE.finditer(raw_text)]
    script_spans = [(m.start(1), m.end(1)) for m in _VUE_SCRIPT_RE.finditer(raw_text)]
    template_masked = _mask_non_match_sections(raw_text, template_spans)
    script_masked = _mask_non_match_sections(raw_text, script_spans)
    template_clean = _strip_html_comments(template_masked)
    script_clean = _strip_js_comments(script_masked)
    chars = list(re.sub(r"[^\n]", " ", raw_text))
    for start, end in template_spans:
        chars[start:end] = list(template_clean[start:end])
    for start, end in script_spans:
        chars[start:end] = list(script_clean[start:end])
    return template_clean, script_clean, "".join(chars)


def _line_no(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _match_balanced(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index right after matching ``close_ch``, or len(text) if unclosed."""
    n = len(text)
    if open_idx >= n or text[open_idx] != open_ch:
        return open_idx
    depth = 0
    quote: str | None = None
    i = open_idx
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in {"'", '"'}):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _split_top_level_args(arg_str: str) -> list[str]:
    args: list[str] = []
    start = 0
    paren = brace = bracket = 0
    quote: str | None = None
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in {"'", '"'}):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "," and paren == 0 and brace == 0 and bracket == 0:
            args.append(arg_str[start:i].strip())
            start = i + 1
        i += 1
    tail = arg_str[start:].strip()
    if tail:
        args.append(tail)
    return args


def _build_scope_index(
    rel_path: str, script_text: str, is_vue: bool
) -> tuple[list[tuple[str, str]], str]:
    """Return per-line ``(enclosing, enclosing_component)`` list and default component."""
    stem = PurePosixPath(rel_path).stem
    default_comp = stem if (is_vue or (stem and stem[0].isupper())) else ""
    if is_vue:
        name_match = _VUE_COMPONENT_NAME_RE.search(script_text)
        if name_match:
            default_comp = name_match.group(1)

    lines = script_text.splitlines()
    scopes: list[tuple[str, str]] = []
    # Stack entries: (entry_brace_depth, name, is_component)
    stack: list[tuple[int, str, bool]] = []
    depth = 0
    pending: tuple[str, bool] | None = None

    for line in lines:
        if pending is None:
            m = _FUNC_DECL_RE.match(line) or _CONST_FUNC_RE.match(line)
            if m:
                name = m.group(1)
                if name not in _JS_CONTROL_KEYWORDS:
                    pending = (name, name[0].isupper())
            elif (m := _CLASS_DECL_RE.match(line)) is not None:
                name = m.group(1)
                pending = (name, name[0].isupper())
            elif stack and stack[-1][2] and (m := _CLASS_METHOD_RE.match(line)) is not None:
                mname = m.group(1)
                if mname not in _JS_CONTROL_KEYWORDS and mname != "constructor":
                    pending = (mname, False)

        # Count braces on this line (skipping inline string literals)
        line_entered = False
        quote: str | None = None
        i = 0
        while i < len(line):
            ch = line[i]
            if quote is not None:
                if ch == "\\" and i + 1 < len(line):
                    i += 2
                    continue
                if ch == quote:
                    quote = None
                i += 1
                continue
            if ch in {"'", '"', "`"}:
                quote = ch
            elif ch == "{":
                depth += 1
                if pending is not None and not line_entered:
                    stack.append((depth, pending[0], pending[1]))
                    line_entered = True
                    pending = None
            elif ch == "}":
                while stack and stack[-1][0] >= depth:
                    stack.pop()
                depth = max(0, depth - 1)
            i += 1

        # Single-line arrow without braces (e.g., const load = () => api.get('/x'))
        if pending is not None and "=>" in line and "{" not in line:
            enc_name = pending[0]
            enc_comp = (
                pending[0]
                if pending[1]
                else (next((n for _, n, is_c in reversed(stack) if is_c), default_comp))
            )
            scopes.append((enc_name, enc_comp or enc_name))
            pending = None
            continue

        enc_name = stack[-1][1] if stack else (default_comp or stem)
        enc_comp = next((n for _, n, is_c in reversed(stack) if is_c), default_comp)
        scopes.append((enc_name, enc_comp))

    return scopes, default_comp


def _scope_at(
    scopes: list[tuple[str, str]], line: int, default_comp: str, stem: str
) -> tuple[str, str]:
    if 1 <= line <= len(scopes):
        return scopes[line - 1]
    fallback = default_comp or stem
    return fallback, default_comp


def _expr_to_param_name(expr: str) -> str:
    clean = expr.strip()
    m = re.search(r"([A-Za-z_$][\w$]*)\s*$", clean)
    if m and m.group(1) not in {"encodeURIComponent", "String", "Number", "toString"}:
        return m.group(1)
    call_m = re.search(r"([A-Za-z_$][\w$]*)\s*\)\s*$", clean)
    if call_m:
        return call_m.group(1)
    return "param"


def _normalize_url_expr(expr: str) -> tuple[str, str] | None:
    """Parse a JS URL expression into ``(normalized_path, raw_path)``."""
    raw_expr = expr.strip()
    if not raw_expr:
        return None
    # Strip trailing parentheses / casts like `as string`
    raw_expr = re.sub(r"\s+as\s+[A-Za-z0-9_<>,\s\[\]|]+$", "", raw_expr).strip()

    # Tokenize simple concatenation pieces split by top-level `+`
    parts: list[str] = []
    start = 0
    quote: str | None = None
    paren = brace = 0
    i = 0
    while i < len(raw_expr):
        ch = raw_expr[i]
        if quote is not None:
            if ch == "\\" and i + 1 < len(raw_expr):
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "+" and paren == 0 and brace == 0:
            parts.append(raw_expr[start:i].strip())
            start = i + 1
        i += 1
    parts.append(raw_expr[start:].strip())

    rebuilt: list[str] = []
    saw_literal = False
    for idx, part in enumerate(parts):
        if len(part) >= 2 and part[0] == part[-1] and part[0] in {"'", '"'}:
            rebuilt.append(part[1:-1])
            saw_literal = True
        elif len(part) >= 2 and part[0] == "`" and part[-1] == "`":
            inner = part[1:-1]
            # Drop leading `${API_BASE}/...` placeholder
            inner = re.sub(r"^\$\{[^}]+\}(?=/)", "", inner)
            inner = re.sub(
                r"\$\{([^}]+)\}", lambda m: "{" + _expr_to_param_name(m.group(1)) + "}", inner
            )
            rebuilt.append(inner)
            saw_literal = True
        elif idx == 0:
            # Leading base URL variable (e.g. API_BASE + '/admin/users')
            continue
        else:
            rebuilt.append("{" + _expr_to_param_name(part) + "}")

    if not saw_literal:
        return None
    joined = "".join(rebuilt).strip()
    if not joined:
        return None
    raw_display = joined[:180]
    norm = _normalize_api_path(joined)
    if not norm or _STATIC_ASSET_EXT_RE.search(norm):
        return None
    return norm, raw_display


def _normalize_api_path(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    text = _ORIGIN_PREFIX_RE.sub("", text)
    text = text.split("#", 1)[0].split("?", 1)[0].strip()
    if not text:
        return ""
    if not text.startswith("/"):
        # Only accept relative paths containing a slash or simple route word.
        if "/" not in text and not re.match(r"^[A-Za-z0-9_-]+$", text):
            return ""
        text = "/" + text
    text = re.sub(r"/+", "/", text)
    segments: list[str] = []
    for seg in text.split("/"):
        if not seg:
            continue
        if seg.startswith(":") and len(seg) > 1:
            segments.append("{" + seg[1:] + "}")
        elif seg.startswith("[") and seg.endswith("]") and len(seg) > 2:
            segments.append("{" + seg[1:-1].lstrip(".") + "}")
        elif seg.startswith("<") and seg.endswith(">") and len(seg) > 2:
            inner = seg[1:-1].split(":")[-1]
            segments.append("{" + inner + "}")
        else:
            segments.append(seg)
    return "/" + "/".join(segments) if segments else "/"


def _candidate_match_keys(path: str) -> list[tuple[str, ...]]:
    """Return ordered match keys handling ``/api``, ``/api/vN``, and ``{param}``."""
    norm = _normalize_api_path(path)
    if not norm or norm == "/":
        return []
    segs = tuple("{}" if _DYNAMIC_SEG_RE.match(s) else s.lower() for s in norm.split("/") if s)
    if not segs:
        return []
    candidates: list[tuple[str, ...]] = [segs]
    if segs[0] == "api" and len(segs) > 1:
        rest = segs[1:]
        candidates.append(rest)
        if _VERSION_SEG_RE.match(rest[0]) and len(rest) > 1:
            candidates.append(rest[1:])
    elif _VERSION_SEG_RE.match(segs[0]) and len(segs) > 1:
        candidates.append(segs[1:])
    return candidates


def _resource_base_key(path: str) -> tuple[str, ...]:
    """Return non-dynamic prefix segments for pairing GET/POST sibling routes."""
    keys = _candidate_match_keys(path)
    base = keys[-1] if keys else ()
    prefix = [seg for seg in base if seg != "{}"]
    return tuple(prefix)


def _extract_vars_from_expr(expr: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    # Strip string literals so words inside strings are not treated as variables.
    cleaned = re.sub(r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)""", " ", expr)
    for m in _IDENT_RE.finditer(cleaned):
        name = m.group(1)
        if name in _JS_CONTROL_KEYWORDS or name.isupper() or len(name) < 2:
            continue
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _extract_assigned_vars(script_text: str, call_start: int, call_end: int) -> list[str]:
    vars_found: list[str] = []
    prefix = script_text[max(0, call_start - 160) : call_start]
    lhs_match = _ASSIGN_LHS_RE.search(prefix)
    if lhs_match:
        destructured_obj, destructured_arr, simple_var, member_var = lhs_match.groups()
        if destructured_obj:
            for item in destructured_obj.split(","):
                alias = item.split(":")[-1].split("=")[0].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", alias) and alias not in _JS_CONTROL_KEYWORDS:
                    vars_found.append(alias)
        elif destructured_arr:
            for item in destructured_arr.split(","):
                alias = item.split("=")[0].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", alias) and alias not in _JS_CONTROL_KEYWORDS:
                    vars_found.append(alias)
        elif simple_var and simple_var not in _JS_CONTROL_KEYWORDS:
            vars_found.append(simple_var)
        elif member_var:
            base = member_var.split(".")[0]
            if base not in _JS_CONTROL_KEYWORDS:
                vars_found.append(base)

    # Check `.then(res => setState(res.data))` or `.then(res => { state.value = res.data })`
    tail = script_text[call_end : call_end + 360]
    for then_m in _THEN_CALLBACK_ASSIGN_RE.finditer(tail):
        body = then_m.group(1) or then_m.group(2) or ""
        for setter_m in _SETTER_CALL_RE.finditer(body):
            setter = setter_m.group(1)
            state_name = setter[3].lower() + setter[4:]
            vars_found.append(state_name)
        for assign_m in _VAR_ASSIGN_LINE_RE.finditer(body):
            lhs = assign_m.group(2) or assign_m.group(3)
            if lhs and lhs not in _JS_CONTROL_KEYWORDS:
                vars_found.append(lhs)

    return _dedupe(vars_found)


def _dedupe(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _extract_api_calls(
    rel_path: str,
    script_text: str,
    scopes: list[tuple[str, str]],
    default_comp: str,
) -> list[dict[str, Any]]:
    stem = PurePosixPath(rel_path).stem
    calls: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    def _add(
        method: str, norm_path: str, raw_path: str, offset: int, call_end: int, client: str
    ) -> None:
        line = _line_no(script_text, offset)
        key = (method, norm_path, line)
        if key in seen:
            return
        seen.add(key)
        enc, enc_comp = _scope_at(scopes, line, default_comp, stem)
        calls.append(
            {
                "method": method,
                "path": norm_path,
                "raw_path": raw_path,
                "file_path": rel_path,
                "line_start": line,
                "enclosing": enc,
                "enclosing_component": enc_comp,
                "client": client,
                "assigned_vars": _extract_assigned_vars(script_text, offset, call_end),
            }
        )

    # 1. fetch(url, opts?)
    for m in _FETCH_CALL_RE.finditer(script_text):
        open_idx = m.end() - 1
        close_idx = _match_balanced(script_text, open_idx, "(", ")")
        args = _split_top_level_args(script_text[open_idx + 1 : close_idx - 1])
        if not args:
            continue
        parsed_url = _normalize_url_expr(args[0])
        if not parsed_url:
            continue
        method = "GET"
        if len(args) >= 2:
            mm = _METHOD_PROP_RE.search(args[1])
            if mm:
                method = mm.group(1).upper()
        _add(method, parsed_url[0], parsed_url[1], m.start(), close_idx, "fetch")

    # 2. axios.<method>(...) / api.<method>(...) / http.<method>(...) / request.<method>(...)
    for m in _CLIENT_METHOD_CALL_RE.finditer(script_text):
        client = m.group(1).lstrip("$").lower()
        verb = m.group(2).upper()
        open_idx = m.end() - 1
        close_idx = _match_balanced(script_text, open_idx, "(", ")")
        args = _split_top_level_args(script_text[open_idx + 1 : close_idx - 1])
        if not args:
            continue
        if verb == "REQUEST" or (args[0].lstrip().startswith("{") and _URL_PROP_RE.search(args[0])):
            url_m = _URL_PROP_RE.search(args[0])
            if not url_m:
                continue
            url_expr = _extract_object_prop_value(args[0], url_m.end())
            parsed_url = _normalize_url_expr(url_expr)
            if not parsed_url:
                continue
            mm = _METHOD_PROP_RE.search(args[0])
            method = mm.group(1).upper() if mm else "GET"
        else:
            parsed_url = _normalize_url_expr(args[0])
            if not parsed_url:
                continue
            method = verb if verb in _HTTP_METHODS else "GET"
        _add(method, parsed_url[0], parsed_url[1], m.start(), close_idx, client)

    # 3. request({ url: ..., method: ... }) / axios({ url: ..., method: ... })
    for m in _OBJ_REQUEST_CALL_RE.finditer(script_text):
        client = m.group(1).lstrip("$").lower()
        brace_idx = m.end() - 1
        brace_end = _match_balanced(script_text, brace_idx, "{", "}")
        obj_body = script_text[brace_idx + 1 : brace_end - 1]
        url_m = _URL_PROP_RE.search(obj_body)
        if not url_m:
            continue
        url_expr = _extract_object_prop_value(obj_body, url_m.end())
        parsed_url = _normalize_url_expr(url_expr)
        if not parsed_url:
            continue
        mm = _METHOD_PROP_RE.search(obj_body)
        method = mm.group(1).upper() if mm else "GET"
        call_end = script_text.find(")", brace_end)
        end_idx = call_end + 1 if call_end != -1 else brace_end
        _add(method, parsed_url[0], parsed_url[1], m.start(), end_idx, client)

    return calls


def _extract_object_prop_value(obj_body: str, start_idx: int) -> str:
    n = len(obj_body)
    quote: str | None = None
    paren = brace = bracket = 0
    i = start_idx
    while i < n:
        ch = obj_body[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in {"'", '"'}):
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "," and paren == 0 and brace == 0 and bracket == 0:
            break
        i += 1
    return obj_body[start_idx:i].strip()


def _extract_client_guards(
    rel_path: str,
    template_text: str,
    script_text: str,
    combined_text: str,
    scopes: list[tuple[str, str]],
    default_comp: str,
    is_vue: bool,
) -> list[dict[str, Any]]:
    stem = PurePosixPath(rel_path).stem
    guards: list[dict[str, Any]] = []
    seen: set[tuple[int, str, str]] = set()
    covered_role_lines: set[int] = set()

    def _add(
        guard_type: str,
        authz_kind: str,
        label: str,
        offset: int,
        text_for_line: str,
        *,
        protected_components: list[str] | None = None,
        protected_routes: list[str] | None = None,
    ) -> None:
        line = _line_no(text_for_line, offset)
        key = (line, guard_type, label)
        if key in seen:
            return
        seen.add(key)
        enc, enc_comp = _scope_at(scopes, line, default_comp, stem)
        if is_vue and not enc_comp:
            enc_comp = default_comp
        guards.append(
            {
                "guard_type": guard_type,
                "authz_kind": authz_kind,
                "label": label[:120],
                "file_path": rel_path,
                "line_start": line,
                "enclosing": enc,
                "enclosing_component": enc_comp,
                "protected_components": _dedupe(protected_components or []),
                "protected_routes": _dedupe(protected_routes or []),
            }
        )

    # 1. React JSX <ProtectedRoute ...><Comp /></ProtectedRoute> & <RequireAuth ...>
    matched_jsx_spans: list[tuple[int, int]] = []
    for m in _JSX_GUARD_RE.finditer(script_text):
        matched_jsx_spans.append((m.start(), m.end()))
        tag, attrs, inner = m.group(1), m.group(2), m.group(3)
        comps = [
            c
            for c in _JSX_COMP_TAG_RE.findall(inner)
            if c not in {"ProtectedRoute", "RequireAuth", "Route"}
        ]
        if not comps:
            # Check element={<AdminPanel />} style prop on enclosing Route/self
            ctx = script_text[max(0, m.start() - 120) : m.end()]
            comps = [
                c
                for c in _JSX_COMP_TAG_RE.findall(ctx)
                if c not in {"ProtectedRoute", "RequireAuth", "Route", "Routes"}
            ]
        authz_kind = "role_guard" if _JSX_ROLE_PROP_RE.search(attrs) else "auth_guard"
        _add(tag, authz_kind, f"<{tag}>", m.start(), script_text, protected_components=comps)
    for m in _JSX_GUARD_SELF_RE.finditer(script_text):
        if any(s <= m.start() < e for s, e in matched_jsx_spans):
            continue
        tag, attrs = m.group(1), m.group(2)
        authz_kind = "role_guard" if _JSX_ROLE_PROP_RE.search(attrs) else "auth_guard"
        ctx = script_text[max(0, m.start() - 120) : m.end() + 120]
        comps = [
            c
            for c in _JSX_COMP_TAG_RE.findall(ctx)
            if c not in {"ProtectedRoute", "RequireAuth", "Route", "Routes"}
        ]
        _add(tag, authz_kind, f"<{tag}>", m.start(), script_text, protected_components=comps)

    # 2. Vue Router beforeEach
    for m in _ROUTER_BEFORE_EACH_RE.finditer(script_text):
        open_idx = m.end() - 1
        close_idx = _match_balanced(script_text, open_idx, "(", ")")
        body = script_text[open_idx:close_idx]
        authz_kind = (
            "role_guard"
            if re.search(r"\b(?:roles?|admin|permi|permission)\b", body, re.I)
            else "auth_guard"
        )
        routes = re.findall(r"""['"](/[A-Za-z0-9_/-]+)['"]""", body)
        _add(
            "router.beforeEach",
            authz_kind,
            "router.beforeEach",
            m.start(),
            script_text,
            protected_routes=routes,
        )

    # 3. Vue/React route meta: { roles: [...] }
    for m in _META_ROLES_RE.finditer(script_text):
        meta_body = m.group(1)
        is_role = bool(re.search(r"\b(?:roles?|permissions?|perms?|admin)\b", meta_body, re.I))
        ctx = script_text[max(0, m.start() - 240) : min(len(script_text), m.end() + 180)]
        comps = [g1 or g2 for g1, g2 in _ROUTE_COMP_RE.findall(ctx) if g1 or g2]
        routes = _ROUTE_PATH_RE.findall(ctx)
        label = "meta: { " + " ".join(meta_body.split())[:80] + " }"
        _add(
            "meta_roles",
            "role_guard" if is_role else "auth_guard",
            label,
            m.start(),
            script_text,
            protected_components=comps,
            protected_routes=routes,
        )

    # 4. Vue template v-if="hasRole(...)" and v-hasPermi / v-hasRole
    if is_vue:
        for m in _VUE_VIF_GUARD_RE.finditer(template_text):
            line = _line_no(template_text, m.start())
            covered_role_lines.add(line)
            _add(
                "v-if_guard", "role_guard", f'v-if="{m.group(1).strip()}"', m.start(), template_text
            )
        for m in _VUE_DIRECTIVE_GUARD_RE.finditer(template_text):
            directive = m.group(1)
            val = f'="{m.group(2).strip()}"' if m.group(2) else ""
            _add(directive, "role_guard", f"{directive}{val}", m.start(), template_text)

    # 5. hasRole(...) / hasPermission(...) / hasPermi(...) / checkRole(...)
    for m in _ROLE_CALL_RE.finditer(combined_text):
        line = _line_no(combined_text, m.start())
        if line in covered_role_lines:
            continue
        _add(
            m.group(1),
            "role_guard",
            f"{m.group(1)}({m.group(2).strip()})",
            m.start(),
            combined_text,
        )

    # 6. isAdmin
    for m in _IS_ADMIN_RE.finditer(combined_text):
        line = _line_no(combined_text, m.start())
        if line in covered_role_lines:
            continue
        _add("isAdmin", "role_guard", "isAdmin", m.start(), combined_text)

    # 7. useAuth / usePermission / useRole
    for m in _USE_AUTH_RE.finditer(script_text):
        hook = m.group(1)
        authz_kind = "role_guard" if hook in {"usePermission", "useRole"} else "auth_guard"
        _add(hook, authz_kind, f"{hook}()", m.start(), script_text)

    return guards


def _collect_var_dataflow(
    script_text: str,
) -> tuple[dict[str, set[str]], dict[str, str], dict[str, str]]:
    """Return (var_aliases, setter_to_state, sanitized_vars) for light intraprocedural flow."""
    var_aliases: dict[str, set[str]] = {}
    setter_to_state: dict[str, str] = {}
    sanitized_vars: dict[str, str] = {}

    for m in _USE_STATE_RE.finditer(script_text):
        state_var, setter_var = m.group(1), m.group(2)
        setter_to_state[setter_var] = state_var

    for m in _SANITIZER_ASSIGN_RE.finditer(script_text):
        lhs, rhs = m.group(1), m.group(2)
        sm = _SANITIZER_RE.search(rhs)
        if sm:
            sanitized_vars[lhs] = sm.group(1)

    for m in _VAR_ASSIGN_LINE_RE.finditer(script_text):
        destructured, simple_var, member_var, rhs = m.groups()
        targets: list[str] = []
        if destructured:
            for item in destructured.split(","):
                alias = item.split(":")[-1].split("=")[0].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", alias):
                    targets.append(alias)
        elif simple_var:
            targets.append(simple_var)
        elif member_var:
            targets.append(member_var)
        if not targets:
            continue
        rhs_vars = set(_extract_vars_from_expr(rhs))
        if not rhs_vars:
            continue
        for tgt in targets:
            if tgt not in _JS_CONTROL_KEYWORDS:
                var_aliases.setdefault(tgt, set()).update(rhs_vars)

    for m in _STATE_SETTER_ARG_RE.finditer(script_text):
        setter, arg = m.group(1), m.group(2)
        state_var = setter_to_state.get(setter) or (setter[3].lower() + setter[4:])
        rhs_vars = set(_extract_vars_from_expr(arg))
        if rhs_vars:
            var_aliases.setdefault(state_var, set()).update(rhs_vars)
        sm = _SANITIZER_RE.search(arg)
        if sm:
            sanitized_vars[state_var] = sm.group(1)

    return var_aliases, setter_to_state, sanitized_vars


def _is_expr_sanitized(expr: str, sanitized_vars: dict[str, str]) -> str | None:
    sm = _SANITIZER_RE.search(expr)
    if sm:
        return sm.group(1)
    for var in _extract_vars_from_expr(expr):
        if var in sanitized_vars:
            return sanitized_vars[var]
    return None


def _extract_handler_body(script_text: str, start_idx: int) -> str:
    """Extract inline arrow/function callback body or same-file named handler body."""
    tail = script_text[start_idx : start_idx + 240]
    brace_rel = tail.find("{")
    semi_rel = tail.find(";")
    newline_rel = tail.find("\n")

    # Inline callback containing `{ ... }`
    if brace_rel != -1 and (semi_rel == -1 or brace_rel < semi_rel):
        open_idx = start_idx + brace_rel
        close_idx = _match_balanced(script_text, open_idx, "{", "}")
        return script_text[open_idx:close_idx]

    # Single-expression arrow callback without braces
    if "=>" in tail and (newline_rel == -1 or tail.find("=>") < newline_rel):
        end_rel = semi_rel if semi_rel != -1 else (newline_rel if newline_rel != -1 else len(tail))
        return tail[:end_rel]

    # Named function reference: window.addEventListener('message', handleMsg)
    name_m = re.match(r"([A-Za-z_$][\w$]*)", tail.lstrip())
    if name_m:
        fname = re.escape(name_m.group(1))
        def_m = re.search(
            rf"\b(?:function\s+{fname}\s*\([^)]*\)\s*\{{|(?:const|let|var)\s+{fname}\s*=\s*(?:async\s*)?(?:function\s*\([^)]*\)|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)\s*\{{)",
            script_text,
        )
        if def_m:
            open_idx = def_m.end() - 1
            close_idx = _match_balanced(script_text, open_idx, "{", "}")
            return script_text[open_idx:close_idx]
        # Single-line arrow function definition
        arrow_m = re.search(
            rf"\b(?:const|let|var)\s+{fname}\s*=\s*[^\n;]+",
            script_text,
        )
        if arrow_m:
            return arrow_m.group(0)
    return tail


def _extract_dom_sinks(
    rel_path: str,
    repo_root: Path,
    template_text: str,
    script_text: str,
    scopes: list[tuple[str, str]],
    default_comp: str,
    sanitized_vars: dict[str, str],
    is_vue: bool,
) -> list[dict[str, Any]]:
    stem = PurePosixPath(rel_path).stem
    sinks: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def _add(
        sink_type: str,
        expr: str,
        offset: int,
        text_for_line: str,
        *,
        is_sanitized: bool = False,
        sanitizer: str | None = None,
        snippet: str | None = None,
    ) -> None:
        line = _line_no(text_for_line, offset)
        clean_expr = expr.strip()[:160]
        key = (sink_type, line, clean_expr)
        if key in seen:
            return
        seen.add(key)
        enc, enc_comp = _scope_at(scopes, line, default_comp, stem)
        if is_vue and not enc_comp:
            enc_comp = default_comp
        sinks.append(
            {
                "sink_type": sink_type,
                "file_path": rel_path,
                "line_start": line,
                "enclosing": enc,
                "enclosing_component": enc_comp,
                "expression": clean_expr,
                "referenced_vars": _extract_vars_from_expr(clean_expr),
                "is_static_literal": bool(_STATIC_STRING_ONLY_RE.match(clean_expr)),
                "is_sanitized": is_sanitized,
                "sanitizer": sanitizer,
                "snippet": _sanitize_snippet(snippet or clean_expr, repo_root),
            }
        )

    # 1. React dangerouslySetInnerHTML
    for m in _REACT_DANGER_RE.finditer(script_text):
        expr = m.group(1).strip()
        san = _is_expr_sanitized(expr, sanitized_vars)
        _add(
            "dangerouslySetInnerHTML",
            expr,
            m.start(),
            script_text,
            is_sanitized=bool(san),
            sanitizer=san,
            snippet=m.group(0),
        )

    # 2. Vue v-html
    if is_vue:
        for m in _VUE_VHTML_RE.finditer(template_text):
            expr = m.group(1).strip()
            san = _is_expr_sanitized(expr, sanitized_vars)
            _add(
                "v-html",
                expr,
                m.start(),
                template_text,
                is_sanitized=bool(san),
                sanitizer=san,
                snippet=m.group(0),
            )

    # 3. innerHTML / outerHTML assignments
    for m in _INNER_OUTER_HTML_RE.finditer(script_text):
        sink_type = m.group(1)
        expr = m.group(2).strip()
        san = _is_expr_sanitized(expr, sanitized_vars)
        _add(
            sink_type,
            expr,
            m.start(),
            script_text,
            is_sanitized=bool(san),
            sanitizer=san,
            snippet=m.group(0),
        )

    # 4. document.write / document.writeln
    for m in _DOC_WRITE_RE.finditer(script_text):
        expr = m.group(1).strip()
        san = _is_expr_sanitized(expr, sanitized_vars)
        _add(
            "document.write",
            expr,
            m.start(),
            script_text,
            is_sanitized=bool(san),
            sanitizer=san,
            snippet=m.group(0),
        )

    # 5. eval(
    for m in _EVAL_RE.finditer(script_text):
        close_idx = _match_balanced(script_text, m.end() - 1, "(", ")")
        expr = script_text[m.end() : close_idx - 1].strip()
        _add("eval", expr, m.start(), script_text, snippet=script_text[m.start() : close_idx])

    # 6. new Function(...)
    for m in _NEW_FUNC_RE.finditer(script_text):
        close_idx = _match_balanced(script_text, m.end() - 1, "(", ")")
        expr = script_text[m.end() : close_idx - 1].strip()
        _add(
            "new Function", expr, m.start(), script_text, snippet=script_text[m.start() : close_idx]
        )

    # 7. postMessage listener without event.origin verification
    for m in _POSTMSG_LISTENER_RE.finditer(script_text):
        body = _extract_handler_body(script_text, m.end())
        if _ORIGIN_CHECK_RE.search(body):
            continue
        _add(
            "postmessage_origin_missing",
            body[:120],
            m.start(),
            script_text,
            snippet=m.group(0) + body[:100],
        )

    for m in _ONMESSAGE_RE.finditer(script_text):
        body = _extract_handler_body(script_text, m.end())
        if _ORIGIN_CHECK_RE.search(body):
            continue
        _add(
            "postmessage_origin_missing",
            body[:120],
            m.start(),
            script_text,
            snippet=m.group(0) + body[:100],
        )

    # 8. Prototype pollution sinks (__proto__ / constructor.prototype)
    script_lines = script_text.splitlines()
    for line_idx, line in enumerate(script_lines):
        if not _PROTO_SINK_RE.search(line):
            continue
        # Skip pure denylist/guard checks (e.g. `if (k === '__proto__') return`)
        if _PROTO_GUARD_LINE_RE.search(line) and "=" not in re.sub(r"[=!<>]==?", "", line):
            continue
        offset = sum(len(script_lines[i]) + 1 for i in range(line_idx))
        _add("prototype_pollution_sink", line.strip(), offset, script_text, snippet=line.strip())

    return sinks


def _parse_route_matrix(route_matrix: Any) -> list[dict[str, Any]]:
    if not route_matrix:
        return []
    if isinstance(route_matrix, Mapping):
        raw_routes = route_matrix.get("routes") or ()
    elif isinstance(route_matrix, Sequence) and not isinstance(route_matrix, (str, bytes)):
        raw_routes = route_matrix
    else:
        return []

    parsed: list[dict[str, Any]] = []
    for item in raw_routes:
        if not isinstance(item, Mapping):
            continue
        raw_path = str(item.get("path") or "").strip()
        if not raw_path:
            continue
        norm_path = _normalize_api_path(raw_path)
        raw_guards = item.get("guards")
        if isinstance(raw_guards, Sequence) and not isinstance(raw_guards, (str, bytes)):
            guards = [str(g) for g in raw_guards if g]
        elif item.get("guard"):
            guards = [str(item["guard"])]
        else:
            guards = []
        status = (
            str(
                item.get("guard_status")
                or item.get("auth_status")
                or item.get("authz_status")
                or "unknown"
            )
            .strip()
            .lower()
        )
        file_path = str(item.get("file_path") or "").replace("\\", "/").strip()
        parsed.append(
            {
                "method": str(item.get("method") or "ANY").strip().upper(),
                "path": norm_path,
                "raw_path": raw_path,
                "match_keys": _candidate_match_keys(norm_path),
                "base_key": _resource_base_key(norm_path),
                "file_path": posixpath.normpath(file_path).lstrip("./")
                if file_path and not file_path.startswith("/")
                else file_path,
                "line": max(1, int(item.get("line") or item.get("line_start") or 1)),
                "handler": str(item.get("handler") or ""),
                "guard_status": status,
                "guards": guards,
                "has_explicit_guard_symbol": any(
                    _EXPLICIT_AUTHZ_GUARD_RE.search(g) for g in guards
                ),
                "returns_data": bool(
                    item.get("returns") or item.get("response_fields") or item.get("stores")
                ),
            }
        )
    return parsed


def _segments_match(call_segs: tuple[str, ...], route_segs: tuple[str, ...]) -> tuple[bool, int]:
    """Match frontend segments against backend template segments.

    Returns ``(matched, wildcard_count)`` where backend ``"{}"`` matches a single
    concrete or dynamic frontend segment (e.g. ``/comments/7`` vs ``/comments/{id}``).
    """
    if len(call_segs) != len(route_segs):
        return False, 0
    wildcards = 0
    for cseg, rseg in zip(call_segs, route_segs, strict=True):
        if cseg == rseg:
            continue
        if rseg == "{}":
            wildcards += 1
            continue
        return False, 0
    return True, wildcards


def _match_backend_routes(
    call: dict[str, Any], backend_routes: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    call_keys = _candidate_match_keys(call["path"])
    if not call_keys:
        return []
    call_method = call["method"]
    exact_matches: list[tuple[int, int, dict[str, Any]]] = []
    for route in backend_routes:
        rmethod = route["method"]
        if rmethod not in {call_method, "ANY", "ALL", ""}:
            continue
        rkeys = route["match_keys"]
        best_wildcards: int | None = None
        exact_prefix = False
        for c_idx, ckey in enumerate(call_keys):
            for r_idx, rkey in enumerate(rkeys):
                ok, wildcards = _segments_match(ckey, rkey)
                if not ok:
                    continue
                if best_wildcards is None or wildcards < best_wildcards:
                    best_wildcards = wildcards
                    exact_prefix = c_idx == 0 and r_idx == 0
        if best_wildcards is None:
            continue
        score = 0
        if exact_prefix:
            score += 2
        if rmethod == call_method:
            score += 1
        exact_matches.append((-score, best_wildcards, route))
    exact_matches.sort(
        key=lambda item: (item[0], item[1], item[2]["file_path"], item[2]["line"], item[2]["path"])
    )
    return [item[2] for item in exact_matches]


def _is_public_path(path: str) -> bool:
    segs = [s.lower() for s in path.split("/") if s]
    return any(seg in _PUBLIC_PATH_SEGMENTS for seg in segs)


def _matching_guards_for_call(
    call: dict[str, Any],
    all_guards: list[dict[str, Any]],
) -> list[tuple[str, dict[str, Any]]]:
    """Return ``(scope, guard)`` tuples protecting ``call``."""
    matched: list[tuple[str, dict[str, Any]]] = []
    call_file = call["file_path"]
    call_comp = call["enclosing_component"]
    call_enc = call["enclosing"]
    call_stem = PurePosixPath(call_file).stem
    call_path_low = call["path"].lower()

    for guard in all_guards:
        g_file = guard["file_path"]
        g_comp = guard["enclosing_component"]
        g_enc = guard["enclosing"]
        p_comps = set(guard["protected_components"])
        p_routes = [r.lower().rstrip("/") for r in guard["protected_routes"] if r and r != "/"]

        if p_comps and (call_comp in p_comps or call_stem in p_comps):
            matched.append(("route_component", guard))
            continue

        if g_file == call_file:
            # Avoid attributing route-scoped meta guards to unrelated sibling components.
            if guard["guard_type"] == "meta_roles" and p_comps and call_comp not in p_comps:
                continue
            if call_comp and g_comp and call_comp == g_comp:
                matched.append(("component", guard))
            elif call_enc and g_enc and call_enc == g_enc:
                matched.append(("component", guard))
            elif guard["guard_type"] in {
                "ProtectedRoute",
                "RequireAuth",
                "router.beforeEach",
                "meta_roles",
            }:
                matched.append(("file", guard))
            elif not g_comp:
                matched.append(("file", guard))
            continue

        if p_routes and any(call_path_low.startswith(r) or r in call_path_low for r in p_routes):
            matched.append(("route_component", guard))

    return matched


def _expand_reachable_vars(seed_vars: set[str], var_aliases: dict[str, set[str]]) -> set[str]:
    """Expand API-derived variables up to 3 assignment hops."""
    reached = set(seed_vars)
    frontier = set(seed_vars)
    for _ in range(3):
        next_hop: set[str] = set()
        for lhs, rhs_vars in var_aliases.items():
            if rhs_vars & frontier and lhs not in reached:
                next_hop.add(lhs)
        if not next_hop:
            break
        reached.update(next_hop)
        frontier = next_hop
    return reached


def _build_authz_gaps(
    api_calls: list[dict[str, Any]],
    client_guards: list[dict[str, Any]],
    backend_routes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int, str]] = set()

    for call in api_calls:
        if _is_public_path(call["path"]):
            continue
        guard_pairs = _matching_guards_for_call(call, client_guards)
        if not guard_pairs:
            continue
        matched_routes = _match_backend_routes(call, backend_routes)
        if not matched_routes:
            continue

        has_role_guard = any(g["authz_kind"] == "role_guard" for _, g in guard_pairs)
        scope_order = {"component": 0, "route_component": 1, "file": 2}
        best_scope = min(scope_order.get(s, 9) for s, _ in guard_pairs)
        scope_label = next(s for s, _ in guard_pairs if scope_order.get(s, 9) == best_scope)
        guard_labels = _dedupe([g["label"] for _, g in guard_pairs])[:5]

        for route in matched_routes:
            status = route["guard_status"]
            if status in {"explicit_authz", "router_inherited", "public_declared", "unknown"}:
                continue
            is_unguarded = status in _UNGUARDED_STATUSES
            is_auth_only_gap = (
                status == "authenticated_only"
                and has_role_guard
                and not route["has_explicit_guard_symbol"]
            )
            if not (is_unguarded or is_auth_only_gap):
                continue

            key = (
                call["file_path"],
                call["line_start"],
                route["file_path"],
                route["line"],
                route["method"],
            )
            if key in seen:
                continue
            seen.add(key)

            is_high = (
                is_unguarded
                or has_role_guard
                or call["method"] in _STATE_CHANGING_METHODS
                or bool(_HIGH_RISK_PATH_RE.search(route["path"]))
            )
            if (
                is_auth_only_gap
                and call["method"] == "GET"
                and not _HIGH_RISK_PATH_RE.search(route["path"])
            ):
                is_high = False

            gaps.append(
                {
                    "kind": "frontend_only_authz_gap",
                    "severity": "high" if is_high else "medium",
                    "cwe_id": "CWE-862",
                    "method": call["method"],
                    "frontend_path": call["path"],
                    "backend_path": route["raw_path"],
                    "frontend_file": call["file_path"],
                    "frontend_line": call["line_start"],
                    "backend_file": route["file_path"],
                    "backend_line": route["line"],
                    "backend_handler": route["handler"],
                    "backend_guard_status": status,
                    "frontend_guards": guard_labels,
                    "enclosing": call["enclosing"],
                    "guard_scope": scope_label,
                    "reason": (
                        f"Frontend enforces {', '.join(guard_labels)} ({scope_label}) before calling "
                        f"{call['method']} {call['path']}, but backend {route['file_path']}:{route['line']} "
                        f"reports guard_status={status}."
                    ),
                }
            )
            break

    gaps.sort(
        key=lambda g: (
            _SEVERITY_RANK.get(g["severity"], 9),
            g["backend_file"],
            g["backend_line"],
            g["frontend_file"],
            g["frontend_line"],
        )
    )
    return gaps


def _build_stored_dom_xss(
    api_calls: list[dict[str, Any]],
    dom_sinks: list[dict[str, Any]],
    backend_routes: list[dict[str, Any]],
    var_aliases_by_file: dict[str, dict[str, set[str]]],
) -> list[dict[str, Any]]:
    xss_sink_types = {
        "v-html",
        "dangerouslySetInnerHTML",
        "innerHTML",
        "outerHTML",
        "document.write",
    }
    store_base_keys = {
        r["base_key"]
        for r in backend_routes
        if r["method"] in {"POST", "PUT", "PATCH"} and r["base_key"]
    }

    calls_by_file: dict[str, list[dict[str, Any]]] = {}
    for call in api_calls:
        calls_by_file.setdefault(call["file_path"], []).append(call)

    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()

    for sink in dom_sinks:
        if sink["sink_type"] not in xss_sink_types:
            continue
        if sink["is_sanitized"] or sink["is_static_literal"]:
            continue
        file_calls = calls_by_file.get(sink["file_path"], ())
        if not file_calls:
            continue
        sink_vars = set(sink["referenced_vars"])
        file_aliases = var_aliases_by_file.get(sink["file_path"], {})

        for call in file_calls:
            matched_routes = _match_backend_routes(call, backend_routes)
            if not matched_routes:
                continue
            route = matched_routes[0]
            has_store_sibling = route["base_key"] in store_base_keys
            is_data_route = (
                route["method"] in {"GET", "POST", "PUT", "PATCH", "ANY", "ALL"}
                or route["returns_data"]
            )
            if not is_data_route:
                continue

            derived_vars = _expand_reachable_vars(set(call["assigned_vars"]), file_aliases)
            shared_vars = sorted(sink_vars & derived_vars)
            same_component = bool(
                sink["enclosing_component"]
                and call["enclosing_component"]
                and sink["enclosing_component"] == call["enclosing_component"]
            )
            same_func = bool(
                sink["enclosing"] and call["enclosing"] and sink["enclosing"] == call["enclosing"]
            )
            if not shared_vars and not (same_component or same_func):
                continue

            key = (sink["file_path"], sink["line_start"], route["file_path"], route["line"])
            if key in seen:
                continue
            seen.add(key)

            severity = (
                "high"
                if (
                    shared_vars
                    or has_store_sibling
                    or sink["sink_type"] in {"v-html", "dangerouslySetInnerHTML", "innerHTML"}
                )
                else "medium"
            )
            link_desc = (
                f"shared var(s) {', '.join(shared_vars)}"
                if shared_vars
                else f"same component {sink['enclosing_component'] or sink['enclosing']}"
            )
            candidates.append(
                {
                    "kind": "stored_dom_xss_candidate",
                    "severity": severity,
                    "cwe_id": "CWE-79",
                    "sink_type": sink["sink_type"],
                    "frontend_file": sink["file_path"],
                    "frontend_line": sink["line_start"],
                    "backend_file": route["file_path"],
                    "backend_line": route["line"],
                    "method": call["method"],
                    "frontend_path": call["path"],
                    "backend_path": route["raw_path"],
                    "backend_handler": route["handler"],
                    "has_store_sibling": has_store_sibling,
                    "shared_vars": shared_vars,
                    "expression": sink["expression"],
                    "enclosing": sink["enclosing"],
                    "reason": (
                        f"Unsanitized {sink['sink_type']} sink ({sink['expression']}) consumes data from "
                        f"{call['method']} {call['path']} ({route['file_path']}:{route['line']}) via {link_desc}."
                    ),
                }
            )
            break

    candidates.sort(
        key=lambda c: (
            _SEVERITY_RANK.get(c["severity"], 9),
            c["frontend_file"],
            c["frontend_line"],
            c["backend_file"],
            c["backend_line"],
        )
    )
    return candidates


def _build_client_sinks(dom_sinks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    standalone: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for sink in dom_sinks:
        st = sink["sink_type"]
        if st not in {"postmessage_origin_missing", "prototype_pollution_sink"}:
            continue
        key = (st, sink["file_path"], sink["line_start"])
        if key in seen:
            continue
        seen.add(key)
        if st == "postmessage_origin_missing":
            cwe_id = "CWE-346"
            reason = (
                f"Message event listener at {sink['file_path']}:{sink['line_start']} "
                "does not verify event.origin before handling message data."
            )
        else:
            cwe_id = "CWE-1321"
            reason = (
                f"Prototype pollution sink ({sink['expression']}) at "
                f"{sink['file_path']}:{sink['line_start']} accesses __proto__ or constructor.prototype."
            )
        standalone.append(
            {
                "kind": st,
                "severity": "high",
                "cwe_id": cwe_id,
                "file_path": sink["file_path"],
                "line_start": sink["line_start"],
                "enclosing": sink["enclosing"],
                "sink_type": st,
                "snippet": sink["snippet"],
                "reason": reason,
            }
        )
    standalone.sort(key=lambda item: (item["kind"], item["file_path"], item["line_start"]))
    return standalone


def analyze_fullstack_gaps(
    repo_root: Path,
    route_matrix: Any = None,
    *,
    max_files: int = 3000,
) -> dict[str, Any]:
    """Scan frontend sources under ``repo_root`` and cross-reference ``route_matrix``."""
    root = Path(repo_root)
    files = _collect_frontend_files(root, max_files)
    if not files:
        return _empty_report()

    api_calls: list[dict[str, Any]] = []
    client_guards: list[dict[str, Any]] = []
    dom_sinks: list[dict[str, Any]] = []
    var_aliases_by_file: dict[str, dict[str, set[str]]] = {}

    for rel_path, full_path in files:
        try:
            raw_text = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        is_vue = rel_path.lower().endswith(".vue")
        if is_vue:
            template_text, script_text, combined_text = _prepare_vue_sections(raw_text)
        else:
            script_text = _strip_js_comments(raw_text)
            template_text = ""
            combined_text = script_text

        scopes, default_comp = _build_scope_index(rel_path, script_text, is_vue)
        var_aliases, _setters, sanitized_vars = _collect_var_dataflow(script_text)
        var_aliases_by_file[rel_path] = var_aliases

        api_calls.extend(_extract_api_calls(rel_path, script_text, scopes, default_comp))
        client_guards.extend(
            _extract_client_guards(
                rel_path, template_text, script_text, combined_text, scopes, default_comp, is_vue
            )
        )
        dom_sinks.extend(
            _extract_dom_sinks(
                rel_path,
                root,
                template_text,
                script_text,
                scopes,
                default_comp,
                sanitized_vars,
                is_vue,
            )
        )

    api_calls.sort(key=lambda c: (c["file_path"], c["line_start"], c["method"], c["path"]))
    client_guards.sort(key=lambda g: (g["file_path"], g["line_start"], g["guard_type"], g["label"]))
    dom_sinks.sort(key=lambda s: (s["file_path"], s["line_start"], s["sink_type"]))

    backend_routes = _parse_route_matrix(route_matrix)
    authz_gaps = _build_authz_gaps(api_calls, client_guards, backend_routes)
    xss_candidates = _build_stored_dom_xss(
        api_calls, dom_sinks, backend_routes, var_aliases_by_file
    )
    client_sinks = _build_client_sinks(dom_sinks)

    return {
        "api_calls": api_calls,
        "client_guards": client_guards,
        "dom_sinks": dom_sinks,
        "frontend_only_authz_gaps": authz_gaps,
        "stored_dom_xss_candidates": xss_candidates,
        "client_sinks": client_sinks,
        "summary": {
            "files_scanned": len(files),
            "api_calls": len(api_calls),
            "client_guards": len(client_guards),
            "dom_sinks": len(dom_sinks),
            "frontend_only_authz_gaps": len(authz_gaps),
            "stored_dom_xss_candidates": len(xss_candidates),
            "client_sinks": len(client_sinks),
            "postmessage_origin_missing": sum(
                1 for s in client_sinks if s["kind"] == "postmessage_origin_missing"
            ),
            "prototype_pollution_sink": sum(
                1 for s in client_sinks if s["kind"] == "prototype_pollution_sink"
            ),
        },
    }


def build_fullstack_slice_seeds(report: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Convert a fullstack analyzer report into deterministic ``AuditSlice``-shaped seeds."""
    if not isinstance(report, Mapping):
        return []

    seeds: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[str, ...], tuple[str, ...]]] = set()

    def _emit(
        *,
        kind: str,
        slice_type: str,
        title: str,
        priority: str,
        target_files: Sequence[str],
        entry_points: Sequence[str],
        cwe_id: str,
        reason: str,
    ) -> None:
        files = _dedupe([f for f in target_files if f])
        entries = _dedupe([e for e in entry_points if e])
        if not files:
            return
        dedupe_key = (kind, tuple(sorted(files)), tuple(entries))
        if dedupe_key in seen:
            return
        seen.add(dedupe_key)
        seeds.append(
            {
                "slice_id": "",
                "slice_type": slice_type,
                "title": title[:140],
                "priority": priority,
                "target_files": files,
                "entry_points": entries,
                "signal_ids": [],
                "kind": kind,
                "cwe_id": cwe_id,
                "reason": reason[:280],
            }
        )

    for gap in report.get("frontend_only_authz_gaps") or ():
        if not isinstance(gap, Mapping):
            continue
        method = str(gap.get("method") or "ANY")
        backend_path = str(gap.get("backend_path") or gap.get("frontend_path") or "")
        priority = "P0" if gap.get("severity") == "high" else "P1"
        _emit(
            kind="frontend_only_authz_gap",
            slice_type="entrypoint_module",
            title=f"Frontend-only authz gap: {method} {backend_path}",
            priority=priority,
            target_files=[str(gap.get("backend_file") or ""), str(gap.get("frontend_file") or "")],
            entry_points=[f"{method} {backend_path}"],
            cwe_id=str(gap.get("cwe_id") or "CWE-862"),
            reason=str(gap.get("reason") or ""),
        )

    for xss in report.get("stored_dom_xss_candidates") or ():
        if not isinstance(xss, Mapping):
            continue
        method = str(xss.get("method") or "GET")
        backend_path = str(xss.get("backend_path") or xss.get("frontend_path") or "")
        sink_type = str(xss.get("sink_type") or "dom_sink")
        priority = "P0" if xss.get("severity") == "high" else "P1"
        _emit(
            kind="stored_dom_xss_candidate",
            slice_type="call_chain",
            title=f"Stored DOM XSS via {sink_type}: {backend_path}",
            priority=priority,
            target_files=[str(xss.get("frontend_file") or ""), str(xss.get("backend_file") or "")],
            entry_points=[f"{method} {backend_path}"],
            cwe_id=str(xss.get("cwe_id") or "CWE-79"),
            reason=str(xss.get("reason") or ""),
        )

    for sink in report.get("client_sinks") or ():
        if not isinstance(sink, Mapping):
            continue
        kind = str(sink.get("kind") or "client_sink")
        file_path = str(sink.get("file_path") or "")
        line_start = int(sink.get("line_start") or 1)
        _emit(
            kind=kind,
            slice_type="sink_family",
            title=f"Client sink ({kind}): {file_path}:{line_start}",
            priority="P1",
            target_files=[file_path],
            entry_points=[f"{file_path}:{line_start}"],
            cwe_id=str(sink.get("cwe_id") or ""),
            reason=str(sink.get("reason") or ""),
        )

    seeds.sort(
        key=lambda s: (
            _PRIORITY_RANK.get(s["priority"], 9),
            s["kind"],
            tuple(s["target_files"]),
            tuple(s["entry_points"]),
        )
    )
    for idx, seed in enumerate(seeds, 1):
        seed["slice_id"] = f"fullstack-{idx:03d}"
    return seeds


__all__ = ["analyze_fullstack_gaps", "build_fullstack_slice_seeds"]
