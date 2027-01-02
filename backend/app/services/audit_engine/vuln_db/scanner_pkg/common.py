"""Shared constants, safe path resolution, and facade lookup for vuln_db scanners."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.vuln_db.scanner"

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
_MAX_CODE_FILE_BYTES = 512 * 1024
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_SNIPPET_CHARS = 240


def _scan_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


def resolve_safe_file(fpath: Path, root: Path) -> Path | None:
    """Return *fpath* (or its resolved target) if it is a regular file within *root*."""
    if fpath.is_symlink():
        try:
            resolved = fpath.resolve(strict=True)
        except OSError:
            return None
        if not resolved.is_relative_to(root) or not resolved.is_file():
            return None
        return resolved
    if fpath.is_file():
        return fpath
    return None
