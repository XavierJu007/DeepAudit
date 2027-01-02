"""Source file discovery, exclusion filters, and comment stripping helpers."""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Callable, Collection
from pathlib import Path

from .common import _SKIP_DIRS, _scan_attr, resolve_safe_file

_TEST_DIR_PARTS: frozenset[str] = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "mocks", "testdata"}
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.(?:py|go)$|\.(?:test|spec)\.(?:[cm]?[jt]sx?)$|Tests?\.java$)",
    re.IGNORECASE,
)
_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".vue": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".go": "go",
    ".php": "php",
    ".phtml": "php",
    ".cs": "csharp",
    ".cshtml": "csharp",
    ".razor": "csharp",
    ".rb": "ruby",
    ".erb": "ruby",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".html": "html",
    ".jinja": "jinja",
    ".jinja2": "jinja",
    ".j2": "jinja",
}
_TEMPLATE_LANGS: frozenset[str] = frozenset({"jinja", "html"})
_TEMPLATE_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->|\{#[\s\S]*?#\}")


def _is_excluded(rel_posix: str, name: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(name, pattern):
            return True
    return False


def _is_test_path(rel_posix: str) -> bool:
    parts = Path(rel_posix).parts
    test_parts: frozenset[str] = _scan_attr("_TEST_DIR_PARTS", _TEST_DIR_PARTS)
    if any(part.lower() in test_parts for part in parts[:-1]):
        return True
    test_file_re: re.Pattern[str] = _scan_attr("_TEST_FILE_RE", _TEST_FILE_RE)
    return bool(test_file_re.search(parts[-1])) if parts else False


def _is_single_line_comment(lang: str, line: str) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return True
    if lang == "python":
        return stripped.startswith("#")
    if lang == "php":
        return stripped.startswith(("//", "#", "/*", "*/", "* "))
    template_langs: frozenset[str] = _scan_attr("_TEMPLATE_LANGS", _TEMPLATE_LANGS)
    if lang in template_langs:
        return stripped.startswith(("{#", "<!--"))
    return stripped.startswith(("//", "/*", "*/", "* "))


def _blank_template_comments(text: str) -> str:
    comment_re: re.Pattern[str] = _scan_attr("_TEMPLATE_COMMENT_RE", _TEMPLATE_COMMENT_RE)
    return comment_re.sub(
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        text,
    )


def _iter_source_files(
    root: Path,
    *,
    exclude_patterns: Collection[str] | None,
    target_files: Collection[str] | None,
    max_files: int,
) -> list[tuple[str, Path, str]]:
    skip_dirs: frozenset[str] = _scan_attr("_SKIP_DIRS", _SKIP_DIRS)
    test_parts: frozenset[str] = _scan_attr("_TEST_DIR_PARTS", _TEST_DIR_PARTS)
    ext_to_lang: dict[str, str] = _scan_attr("_EXT_TO_LANG", _EXT_TO_LANG)
    is_test_fn: Callable[[str], bool] = _scan_attr("_is_test_path", _is_test_path)
    is_excluded_fn: Callable[[str, str, tuple[str, ...]], bool] = _scan_attr(
        "_is_excluded", _is_excluded
    )

    normalized_excludes = tuple(
        pat.strip().rstrip("/") for pat in (exclude_patterns or ()) if pat and pat.strip()
    )
    results: list[tuple[str, Path, str]] = []

    if target_files is not None:
        for raw_rel in target_files:
            if len(results) >= max_files:
                break
            rel = str(raw_rel).replace("\\", "/").lstrip("/")
            if not rel or ".." in Path(rel).parts or "\x00" in rel:
                continue
            if any(part in skip_dirs for part in Path(rel).parts):
                continue
            if is_test_fn(rel):
                continue
            candidate = root / rel
            try:
                resolved = candidate.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            lang = ext_to_lang.get(resolved.suffix.lower())
            if not lang or is_excluded_fn(rel, resolved.name, normalized_excludes):
                continue
            results.append((rel, resolved, lang))
        return results

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in skip_dirs or dirname.lower() in test_parts:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = child.relative_to(root).as_posix()
            if is_excluded_fn(rel_dir, dirname, normalized_excludes):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if len(results) >= max_files:
                return results
            fpath = current / filename
            rel_posix = fpath.relative_to(root).as_posix()
            if is_excluded_fn(rel_posix, filename, normalized_excludes) or is_test_fn(rel_posix):
                continue
            target = resolve_safe_file(fpath, root)
            if target is None:
                continue
            lang = (
                ext_to_lang.get(filename[filename.rfind(".") :].lower())
                if "." in filename
                else None
            )
            if not lang:
                continue
            results.append((rel_posix, target, lang))

    return results
