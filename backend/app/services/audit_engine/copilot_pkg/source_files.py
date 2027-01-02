"""Repository path confinement, language detection, source reading, and citation extraction."""

from __future__ import annotations

import posixpath
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from ..intelligence.indexer import MAX_FILE_BYTES
from ..intelligence.languages import LANGUAGE_BY_SUFFIX
from . import _copilot_attr
from .constants import _CITED_LOC_RE, _DRIVE_PREFIX_RE, _EXTRA_LANGUAGE_BY_SUFFIX


def detect_source_language(rel_path: str) -> str:
    """Detect syntax language name from a repository-relative file path."""
    path = PurePosixPath(rel_path)
    lower_name = path.name.lower()
    if lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
        return "dockerfile"
    if lower_name == "makefile":
        return "makefile"
    suffix = path.suffix.lower()
    if suffix in LANGUAGE_BY_SUFFIX:
        return LANGUAGE_BY_SUFFIX[suffix]
    return _EXTRA_LANGUAGE_BY_SUFFIX.get(suffix, "text")


def normalize_repo_rel_path(raw_path: str) -> str:
    """Strictly validate and normalize a repository-relative POSIX path."""
    if not isinstance(raw_path, str):
        raise ValueError("File path must be a string")
    text = raw_path.strip()
    if not text or any(ch in text for ch in ("\x00", "\r", "\n")):
        raise ValueError("Invalid file path")
    if (
        text.startswith(("/", "\\"))
        or _DRIVE_PREFIX_RE.match(text)
        or PurePosixPath(text).is_absolute()
        or PureWindowsPath(text).is_absolute()
    ):
        raise ValueError(f"Absolute paths are not permitted: {text}")
    slashed = text.replace("\\", "/")
    parts = [part for part in slashed.split("/") if part]
    if any(part == ".." for part in parts):
        raise ValueError(f"Path traversal is not permitted: {text}")
    normalized = posixpath.normpath(slashed)
    if normalized in {"", ".", ".."} or normalized.startswith(("../", "/")):
        raise ValueError(f"Invalid repository-relative path: {text}")
    return normalized


def resolve_confined_file(workspace_root: Path, raw_path: str) -> tuple[str, Path]:
    """Resolve a repository-relative path inside workspace_root, rejecting traversal and symlinks."""
    normalize_fn = _copilot_attr("normalize_repo_rel_path", normalize_repo_rel_path)
    rel = normalize_fn(raw_path)
    root_resolved = Path(workspace_root).resolve(strict=True)
    current = root_resolved
    for part in PurePosixPath(rel).parts:
        current = current / part
        if current.is_symlink():
            target = current.resolve(strict=False)
            if not target.is_relative_to(root_resolved):
                raise ValueError(f"Symlink escapes workspace root: {rel}")
            raise ValueError(f"Symlinks are not permitted: {rel}")
    resolved = current.resolve(strict=False)
    if not resolved.is_relative_to(root_resolved) or resolved == root_resolved:
        raise ValueError(f"Path escapes workspace root: {rel}")
    if not resolved.exists():
        raise FileNotFoundError(rel)
    if not resolved.is_file():
        raise ValueError(f"Target path is not a regular file: {rel}")
    return rel, resolved


def read_source_file_lines(workspace_root: Path, raw_path: str) -> tuple[str, list[str]]:
    """Read UTF-8 text lines from a strictly confined file under workspace_root."""
    resolve_fn = _copilot_attr("resolve_confined_file", resolve_confined_file)
    max_file_bytes = _copilot_attr("MAX_FILE_BYTES", MAX_FILE_BYTES)
    rel, resolved = resolve_fn(workspace_root, raw_path)
    st = resolved.stat()
    if st.st_size > max_file_bytes * 2:
        raise ValueError(f"File exceeds readable size limit: {rel}")
    raw = resolved.read_bytes()
    if b"\x00" in raw[:8192]:
        raise ValueError(f"Binary files cannot be displayed as source: {rel}")
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    return rel, lines


def _extract_cited_locations_from_text(
    text: str,
    workspace_root: Path,
    existing: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    resolve_fn = _copilot_attr("resolve_confined_file", resolve_confined_file)
    seen: set[tuple[str, int | None, int | None]] = {
        (item["file_path"], item.get("line_start"), item.get("line_end")) for item in existing
    }
    cited = list(existing)
    for match in _CITED_LOC_RE.finditer(text or ""):
        raw_path, start_str, end_str = match.group(1), match.group(2), match.group(3)
        try:
            rel, _ = resolve_fn(workspace_root, raw_path)
        except (ValueError, FileNotFoundError, OSError):
            continue
        start = int(start_str)
        end = int(end_str) if end_str else start
        key = (rel, start, end)
        if key not in seen:
            seen.add(key)
            cited.append({"file_path": rel, "line_start": start, "line_end": end})
    return cited[:20]


__all__ = [
    "_extract_cited_locations_from_text",
    "detect_source_language",
    "normalize_repo_rel_path",
    "read_source_file_lines",
    "resolve_confined_file",
]
