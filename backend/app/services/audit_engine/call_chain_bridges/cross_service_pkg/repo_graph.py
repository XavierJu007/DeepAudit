"""Repo file walking, bounded text I/O, and duck-typed supergraph helpers."""

from __future__ import annotations

import os
import posixpath
from pathlib import Path, PurePosixPath
from typing import Any

from . import _csb_attr
from .constants import (
    _SKIP_DIRS,
    _TEST_PATH_RE,
    _WALK_CRITICAL_TOKENS,
    _WALK_ENTRYPOINT_STEMS,
    _WALK_SURFACE_TOKENS,
    _WALK_TOKEN_SPLIT_RE,
    MAX_FILE_BYTES,
    MAX_WALK_FILES,
)


def _safe_rel(raw: str | Path | None, root: Path) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    root_posix = str(root).replace("\\", "/").rstrip("/")
    resolved_posix = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
    for prefix in (resolved_posix, root_posix):
        if prefix and text.startswith(prefix + "/"):
            text = text[len(prefix) + 1 :]
            break
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    parsed = PurePosixPath(text)
    if parsed.is_absolute():
        return ""
    parts = [p for p in parsed.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _walk_priority_key(item: tuple[str, Path]) -> tuple[int, str]:
    rel = item[0]
    lower = rel.lower()
    score = 0
    stem = posixpath.splitext(posixpath.basename(rel))[0].lower()
    if lower.endswith((".proto", ".yml", ".yaml")):
        score += 40
    if stem in _WALK_ENTRYPOINT_STEMS:
        score += 35
    tokens = {tok.lower() for tok in _WALK_TOKEN_SPLIT_RE.split(rel) if tok}
    if tokens & _WALK_CRITICAL_TOKENS:
        score += 30
    if tokens & _WALK_SURFACE_TOKENS:
        score += 20
    score += max(0, 4 - rel.count("/"))
    return (-score, rel)


def _walk_repo_files(
    repo_root: Path,
    *,
    max_files: int | None = None,
    skip_tests: bool = True,
) -> list[tuple[str, Path]]:
    limit = _csb_attr("MAX_WALK_FILES", MAX_WALK_FILES) if max_files is None else max_files
    skip_dirs = _csb_attr("_SKIP_DIRS", _SKIP_DIRS)
    test_path_re = _csb_attr("_TEST_PATH_RE", _TEST_PATH_RE)
    safe_rel = _csb_attr("_safe_rel", _safe_rel)
    priority_key = _csb_attr("_walk_priority_key", _walk_priority_key)

    root = repo_root.resolve(strict=False)
    if not root.is_dir() or limit <= 0:
        return []
    results: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in skip_dirs:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = safe_rel(child.relative_to(root).as_posix(), root)
            if skip_tests and rel_dir and test_path_re.search(rel_dir + "/"):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = safe_rel(fpath.relative_to(root).as_posix(), root)
            if not rel:
                continue
            if skip_tests and test_path_re.search(rel):
                continue
            results.append((rel, fpath))
    results.sort(key=priority_key)
    return results[:limit]


def _read_bounded_text(path: Path, *, max_bytes: int | None = None) -> str:
    limit = _csb_attr("MAX_FILE_BYTES", MAX_FILE_BYTES) if max_bytes is None else max_bytes
    try:
        st = path.stat()
        if st.st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _add_edge(
    graph: Any,
    src_id: str,
    dst_id: str,
    edge_kind: str,
    line: int,
    *,
    confidence: float = 0.88,
    detail: str = "",
    upgrade_direct: bool = False,
) -> bool:
    if src_id == dst_id:
        return False
    add_bridge = getattr(graph, "add_bridge_edge", None)
    if callable(add_bridge):
        return bool(
            add_bridge(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=detail,
                upgrade_direct=upgrade_direct,
            )
        )
    return False


def _record_metadata(graph: Any, bucket: str, item: dict[str, Any]) -> None:
    meta = getattr(graph, "_bridge_metadata", None)
    if meta is None:
        meta = {}
        try:
            graph._bridge_metadata = meta
        except AttributeError:
            return
    entries = meta.setdefault(bucket, [])
    if item not in entries:
        entries.append(item)


def _file_symbols(graph: Any, syms_by_file: dict[str, list[Any]], rel: str) -> list[Any]:
    raw = syms_by_file.get(rel)
    if raw:
        if isinstance(raw[0], str):
            return [graph.symbols[sid] for sid in raw if sid in graph.symbols]
        return list(raw)
    return [graph.symbols[sid] for sid in graph.by_file.get(rel, ()) if sid in graph.symbols]


def _get_lines(graph: Any, file_lines: dict[str, list[str]], rel: str) -> list[str]:
    lines = file_lines.get(rel)
    if lines is not None:
        return lines
    reader = getattr(graph, "_read_lines", None)
    return reader(rel) if callable(reader) else []
