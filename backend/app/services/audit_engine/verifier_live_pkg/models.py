"""Shared constants, patterns, and data models for live verifier sessions."""

from __future__ import annotations

import re
from dataclasses import dataclass

DEFAULT_LIVE_APP_PORT = 18080
DEFAULT_LOG_PATH = "/tmp/sl_live_app.log"
DEFAULT_PID_PATH = "/tmp/sl_live_app.pid"

_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".next",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "tests",
        "test",
        "__tests__",
        "vendor",
    }
)
_MAX_SCAN_DEPTH = 4
_MAX_SCAN_FILES = 300
_MAX_FILE_BYTES = 256 * 1024

_PREFERRED_FILENAMES = (
    "app.py",
    "main.py",
    "server.py",
    "asgi.py",
    "wsgi.py",
    "index.js",
    "server.js",
    "app.js",
    "index.mjs",
    "server.mjs",
    "app.mjs",
    "index.ts",
    "server.ts",
    "app.ts",
    "main.go",
    "server.go",
)
_HTTP_DECORATOR_METHODS = frozenset({"get", "post", "put", "delete", "patch", "api_route", "route"})

_JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts"})
_JS_COMMENT_RE = re.compile(r"//[^\r\n]*|/\*.*?\*/", re.DOTALL)
_EXPRESS_IMPORT_RE = re.compile(
    r"""(?:\brequire\s*\(\s*['"]express['"]\s*\)|\bfrom\s+['"]express['"]|\bexpress\s*\(\s*\))""",
)
_EXPRESS_LISTEN_RE = re.compile(r"\b[A-Za-z_$][\w$]*\.listen\s*\(")
_EXPRESS_ROUTE_RE = re.compile(
    r"""\b(?:app|router|server)\.(?:get|post|put|delete|patch|all)\s*\(\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)

_GO_COMMENT_RE = re.compile(r"//[^\r\n]*|/\*.*?\*/", re.DOTALL)
_GO_PACKAGE_MAIN_RE = re.compile(r"(?m)^\s*package\s+main\b")
_GO_FUNC_MAIN_RE = re.compile(r"\bfunc\s+main\s*\(")
_GO_NET_HTTP_RE = re.compile(r"\bhttp\.ListenAndServe(?:TLS)?\s*\(")
_GO_GIN_RE = re.compile(r"\bgin\.(?:Default|New)\s*\(")
_GO_ROUTE_RE = re.compile(
    r"""(?:\bHandleFunc|\bHandle|\.(?:GET|POST|PUT|DELETE|PATCH))\s*\(\s*"([^"]+)\"""",
)

_HTTP_STATUS_CODE_RE = re.compile(r"\b([1-5]\d{2})\b")
_URL_USERINFO_RE = re.compile(r"(\b[a-z][a-z0-9+.-]*://)([^/\s@?#]+)@", re.IGNORECASE)
_TOKEN_USERINFO_PREFIX_RE = re.compile(
    r"^(?:gh[pousr]_|github_pat_|glpat-|x-access-token|oauth2)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RunnableAppSpec:
    """Metadata describing a detected lightweight runnable HTTP entrypoint."""

    framework: str
    language: str
    entrypoint: str
    start_command: str
    port: int = DEFAULT_LIVE_APP_PORT
    health_paths: tuple[str, ...] = ("/health", "/", "/openapi.json")
    routes_hint: tuple[str, ...] = ()
