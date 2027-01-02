"""Shared constants, path/YAML utilities, and facade lookup for IaC and secret scanning."""

from __future__ import annotations

import sys
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.vuln_db.iac_secrets"


def _iac_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


_MAX_FILE_BYTES = 512 * 1024
_MAX_SNIPPET_CHARS = 200
_SEVERITY_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_LOCKFILES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "Cargo.lock",
        "composer.lock",
        "go.sum",
        "poetry.lock",
        "uv.lock",
    }
)
_SENSITIVE_PORTS: frozenset[int] = frozenset(
    {22, 23, 3389, 5432, 3306, 6379, 27017, 9200, 2375, 2376, 11211}
)


def _safe_rel_path(raw: str, root: Path) -> str:
    text = str(raw or "").replace("\\", "/").strip()
    if not text or "\x00" in text or any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return ""
    try:
        root_resolved = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
    except (OSError, UnicodeError, ValueError):
        root_resolved = ""
    for prefix in (
        root_resolved,
        str(root).replace("\\", "/").rstrip("/"),
    ):
        if prefix and text.startswith(prefix + "/"):
            text = text[len(prefix) + 1 :]
            break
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


def _add_iac(
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    *,
    rule_id: str,
    title: str,
    cwe_id: str,
    severity: str,
    category: str,
    file_path: str,
    line: int,
    snippet: str,
    remediation: str,
) -> None:
    dedup = (file_path, line, rule_id)
    if dedup in seen:
        return
    seen.add(dedup)
    max_chars: int = _iac_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)
    out.append(
        {
            "rule_id": rule_id,
            "title": title,
            "cwe_id": cwe_id,
            "severity": severity,
            "category": category,
            "file_path": file_path,
            "line": line,
            "snippet": snippet.strip()[:max_chars],
            "remediation": remediation,
        }
    )


def _strip_yaml_comment(line: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(line):
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
        elif ch == "#":
            return line[:idx].rstrip()
    return line.rstrip()
