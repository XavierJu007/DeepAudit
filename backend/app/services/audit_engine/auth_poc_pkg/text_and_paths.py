"""Comment stripping, safe path normalization, bounded repo collection, and finding serialization."""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from . import _auth_attr
from .constants import (
    _CODE_SUFFIXES,
    _MANIFEST_NAMES,
    _PRIORITY_FILE_RE,
    _SKIP_DIRS,
    _TEST_PATH_RE,
    MAX_FILE_BYTES,
    MAX_SCAN_FILES,
)


def _strip_comments(text: str, *, suffix: str) -> str:
    """Strip comments while preserving line count and string literals."""
    if not text:
        return ""
    if suffix == ".py":
        strip_py: Callable[[str], str] = _auth_attr("_strip_py_comments", _strip_py_comments)
        return strip_py(text)
    if suffix in {".xml"}:
        return re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    strip_c: Callable[[str], str] = _auth_attr("_strip_c_comments", _strip_c_comments)
    return strip_c(text)


def _strip_c_comments(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                out.append(text[i])
                i += 1
                if text[i - 1] == "`":
                    break
            continue
        if ch == "/" and i + 1 < n:
            if text[i + 1] == "/":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if text[i + 1] == "*":
                i += 2
                while i < n:
                    if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                        i += 2
                        break
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_py_comments(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            if text[i : i + 3] in ('"""', "'''"):
                delim = text[i : i + 3]
                out.append(delim)
                i += 3
                while i < n:
                    if text[i] == "\\" and i + 1 < n:
                        out.append(text[i : i + 2])
                        i += 2
                        continue
                    if text[i : i + 3] == delim:
                        out.append(delim)
                        i += 3
                        break
                    out.append(text[i])
                    i += 1
                continue
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _safe_rel(raw: str | Path | None, root: Path | None) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if not text or "\x00" in text:
        return ""
    if root is not None:
        for base in (str(root.resolve(strict=False)), str(root)):
            base_p = base.replace("\\", "/").rstrip("/")
            if base_p and text.startswith(base_p + "/"):
                text = text[len(base_p) + 1 :]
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


def _normalize_endpoint(path: str) -> str:
    cleaned = (path or "").strip()
    if not cleaned:
        return "/login"
    if cleaned.startswith(("http://", "https://")):
        idx = cleaned.find("/", cleaned.find("://") + 3)
        cleaned = cleaned[idx:] if idx >= 0 else "/login"
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return re.sub(r"/{2,}", "/", cleaned)


def _join_route(prefix: str, subpath: str) -> str:
    parts = [seg.strip().strip("/") for seg in (prefix, subpath) if seg and seg.strip().strip("/")]
    return "/" + "/".join(parts) if parts else "/login"


def _collect_repo_files(root: Path) -> list[tuple[str, Path]]:
    resolved = root.resolve(strict=False)
    if not resolved.is_dir():
        return []
    max_scan: int = _auth_attr("MAX_SCAN_FILES", MAX_SCAN_FILES)
    safe_rel: Callable[[str | Path | None, Path | None], str] = _auth_attr("_safe_rel", _safe_rel)
    skip_dirs = _auth_attr("_SKIP_DIRS", _SKIP_DIRS)
    test_path_re = _auth_attr("_TEST_PATH_RE", _TEST_PATH_RE)
    code_suffixes = _auth_attr("_CODE_SUFFIXES", _CODE_SUFFIXES)
    manifest_names = _auth_attr("_MANIFEST_NAMES", _MANIFEST_NAMES)
    priority_file_re = _auth_attr("_PRIORITY_FILE_RE", _PRIORITY_FILE_RE)

    priority: list[tuple[str, Path]] = []
    regular: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in skip_dirs:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = safe_rel(child.relative_to(resolved).as_posix(), resolved)
            if rel_dir and test_path_re.search(rel_dir + "/"):
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = safe_rel(fpath.relative_to(resolved).as_posix(), resolved)
            if not rel or test_path_re.search(rel):
                continue
            low_name = filename.lower()
            suffix = posixpath.splitext(low_name)[1]
            if suffix not in code_suffixes and low_name not in manifest_names:
                continue
            if low_name in manifest_names or priority_file_re.search(rel):
                priority.append((rel, fpath))
            elif len(regular) < max_scan:
                regular.append((rel, fpath))
    return [*priority, *regular][:max_scan]


def _read_bounded(path: Path) -> str:
    max_bytes: int = _auth_attr("MAX_FILE_BYTES", MAX_FILE_BYTES)
    try:
        if path.stat().st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _finding_to_dict(finding: Any) -> dict[str, Any] | None:
    if finding is None:
        return None
    if isinstance(finding, dict):
        return finding
    if hasattr(finding, "model_dump"):
        dumped = finding.model_dump()
        return dumped if isinstance(dumped, dict) else None
    return None


def _finding_snippets_blob(fdict: dict[str, Any] | None) -> str:
    if not fdict:
        return ""
    parts: list[str] = []
    for step in fdict.get("evidence_chain") or ():
        if isinstance(step, dict):
            if step.get("code_snippet"):
                parts.append(str(step["code_snippet"]))
        else:
            snip = getattr(step, "code_snippet", None)
            if snip:
                parts.append(str(snip))
    if fdict.get("code_context"):
        parts.append(str(fdict["code_context"]))
    return "\n".join(parts)
