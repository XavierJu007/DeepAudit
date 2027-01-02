"""Shared constants, path normalization, and line helpers for source grounding."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

_EXCLUDED_DIRS = frozenset(
    {"node_modules", ".git", "dist", "build", "venv", ".venv", "__pycache__"}
)
_MAX_FILE_BYTES = 200 * 1024
_SUPPORTED_SUFFIXES = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".java",
        ".go",
        ".php",
        ".cs",
        ".rb",
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".cxx",
        ".hpp",
        ".hh",
        ".hxx",
    }
)
_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "foreach",
        "while",
        "do",
        "switch",
        "case",
        "catch",
        "finally",
        "return",
        "throw",
        "new",
        "delete",
        "typeof",
        "sizeof",
        "await",
        "yield",
        "try",
        "with",
        "except",
        "class",
        "struct",
        "interface",
        "enum",
        "function",
        "def",
        "func",
        "fn",
        "var",
        "let",
        "const",
        "import",
        "from",
        "export",
        "package",
        "namespace",
        "using",
        "include",
        "require",
        "super",
        "this",
        "self",
        "true",
        "false",
        "null",
        "none",
        "nil",
    }
)
_GENERIC_SYMBOLS = frozenset(
    {
        "main",
        "init",
        "get",
        "set",
        "run",
        "put",
        "post",
        "patch",
        "head",
        "all",
        "add",
        "pop",
        "map",
        "end",
        "log",
        "str",
        "int",
        "len",
        "data",
        "item",
        "info",
        "name",
        "text",
        "body",
        "type",
        "code",
        "list",
        "dict",
        "keys",
        "save",
        "load",
        "read",
        "open",
        "send",
        "call",
        "exec",
        "eval",
        "test",
        "setup",
        "teardown",
        "constructor",
        "tostring",
        "equals",
        "hashcode",
        "render",
        "update",
        "create",
        "remove",
        "close",
        "start",
        "stop",
        "index",
        "handler",
        "handle",
        "default",
        "value",
        "error",
        "result",
        "response",
        "request",
        "config",
        "utils",
        "helper",
        "helpers",
        "common",
        "clone",
        "format",
        "parse",
        "check",
        "valid",
        "build",
        "fetch",
        "query",
        "find",
        "filter",
        "count",
        "merge",
        "apply",
        "reset",
        "clear",
        "flush",
        "write",
        "print",
        "debug",
        "warn",
        "__init__",
        "__str__",
        "__repr__",
        "__call__",
        "__enter__",
        "__exit__",
    }
)
_TEST_OR_DEAD_DIRS = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "fixtures",
        "fixture",
        "examples",
        "example",
        "mocks",
        "__mocks__",
        "specs",
    }
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_[^/]+\.\w+$|[^/]+_test\.\w+$|[^/]+\.(?:spec|test)\.\w+$|[^/]+(?:Tests?|Spec)\.\w+$)",
    re.I,
)
_IDENT_RE = re.compile(r"\b(?:[A-Za-z_][\w]*)\b")


def _split_lines(text: str) -> list[str]:
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return normalized.removesuffix("\n").split("\n")


def _norm_ws(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def _is_comment_line(line: str, suffix: str) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return True
    if suffix in {".py", ".rb", ".sh", ".yml", ".yaml", ".toml", ".ini"}:
        return stripped.startswith("#")
    if suffix == ".sql":
        return stripped.startswith("--") or stripped.startswith("/*")
    return stripped.startswith(("//", "/*", "*", "<!--"))


def _bare_symbol(symbol_name: str) -> str:
    return re.split(r"::|->|[.#/]", symbol_name.partition("(")[0])[-1].strip()


def _is_test_or_dead_path(rel_path: str) -> bool:
    norm = PurePosixPath(rel_path.replace("\\", "/"))
    parts_lower = {p.lower() for p in norm.parts[:-1]}
    if parts_lower & _TEST_OR_DEAD_DIRS:
        return True
    return bool(_TEST_FILE_RE.search(norm.name))


def _normalize_rel_path(rel_path: str) -> str:
    return rel_path.replace("\\", "/").removeprefix("/workspace/").lstrip("./")


def _resolve_safe_path(
    project_root: Path, file_path: str
) -> tuple[Path | None, str | None, str | None]:
    raw = (file_path or "").strip()
    if not raw or "\x00" in raw:
        return None, None, "missing_file_path"
    root = Path(project_root).resolve(strict=False)
    if not root.is_dir():
        return None, None, "invalid_project_root"
    candidate = Path(raw.replace("\\", "/"))
    if candidate.is_relative_to("/workspace") and not candidate.is_relative_to(root):
        candidate = candidate.relative_to("/workspace")
    resolved = (root / candidate).resolve(strict=False)
    if not resolved.is_relative_to(root):
        return None, None, "path_outside_root"
    if not resolved.exists() or not resolved.is_file():
        return None, None, "file_missing"
    rel = resolved.relative_to(root).as_posix()
    return resolved, rel, None
