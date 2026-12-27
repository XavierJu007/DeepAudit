"""Pure-stdlib deterministic code volume (LOC) analyzer."""

from __future__ import annotations

import os
import stat
import threading
import zipfile
from collections import OrderedDict
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

__all__ = [
    "compute_code_stats",
    "compute_code_stats_from_zip",
    "get_cached_project_code_stats",
]

_MAX_CACHE_SIZE = 256
_MAX_ZIP_ENTRIES = 50_000
_MAX_ZIP_TOTAL_BYTES = 128 * 1024 * 1024
_MAX_ZIP_COMPRESSION_RATIO = 200
_RATIO_CHECK_MIN_BYTES = 65_536
_CHUNK_SIZE = 65_536

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "dist",
        "build",
        "target",
        "vendor",
        "__pycache__",
        ".venv",
        "venv",
        ".next",
        ".nuxt",
        "coverage",
        "__macosx",
    }
)

_MINIFIED_SUFFIXES = (".min.js", ".min.css", ".min.mjs", ".min.cjs")

_BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".tiff",
        ".tif",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".mov",
        ".avi",
        ".mkv",
        ".wav",
        ".flac",
        ".ogg",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".war",
        ".ear",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".o",
        ".a",
        ".lib",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".parquet",
        ".bin",
        ".wasm",
    }
)

_FRONTEND_EXTENSIONS = frozenset(
    {".tsx", ".jsx", ".vue", ".svelte", ".css", ".scss", ".sass", ".less"}
)
_BACKEND_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyi",
        ".java",
        ".kt",
        ".kts",
        ".go",
        ".php",
        ".rs",
        ".rb",
        ".cs",
        ".scala",
        ".c",
        ".cpp",
        ".cc",
        ".h",
        ".hpp",
        ".sql",
        ".sh",
        ".bash",
    }
)
_TEMPLATE_EXTENSIONS = frozenset({".html", ".htm", ".jinja", ".jinja2", ".j2"})
_JS_TS_EXTENSIONS = frozenset({".ts", ".js", ".mjs", ".cjs"})
_OTHER_EXTENSIONS = frozenset(
    {
        ".yml",
        ".yaml",
        ".json",
        ".xml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".md",
        ".txt",
        ".lock",
        ".csv",
        ".rst",
    }
)

_SERVER_LANG_EXTENSIONS = frozenset({".py", ".java", ".kt", ".kts", ".go", ".php"})
_SERVER_LANG_MARKERS = frozenset(
    {
        "manage.py",
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "go.mod",
        "composer.json",
    }
)
_JS_FALLBACK_MARKERS = frozenset({"manage.py", "pyproject.toml", "pom.xml", "go.mod"})

_AREA_FRONTEND_DIRS = frozenset({"frontend", "web", "client", "ui", "static", "public"})
_AREA_BACKEND_DIRS = frozenset({"backend", "server"})
_SRC_FRONTEND_SUBDIRS = frozenset({"components", "pages", "views", "hooks", "directives"})
_NESTED_BACKEND_DIRS = frozenset(
    {
        "api",
        "routes",
        "routers",
        "controllers",
        "services",
        "middleware",
        "models",
        "helpers",
        "database",
    }
)
_TEMPLATE_DIRS = frozenset({"templates", "views"})

_EXT_LANGUAGE: dict[str, str] = {
    ".py": "Python",
    ".pyi": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sass": "SCSS",
    ".less": "Less",
    ".html": "HTML",
    ".htm": "HTML",
    ".jinja": "Jinja",
    ".jinja2": "Jinja",
    ".j2": "Jinja",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".go": "Go",
    ".php": "PHP",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".cs": "C#",
    ".scala": "Scala",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".cc": "C++",
    ".hpp": "C++",
    ".sql": "SQL",
    ".sh": "Shell",
    ".bash": "Shell",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".xml": "XML",
    ".toml": "TOML",
    ".ini": "Config",
    ".cfg": "Config",
    ".conf": "Config",
    ".properties": "Config",
    ".md": "Markdown",
    ".txt": "Text",
    ".lock": "Lockfile",
    ".csv": "CSV",
    ".rst": "reStructuredText",
}

_CACHE_LOCK = threading.Lock()
_CACHE: OrderedDict[tuple[str, int, int], dict[str, Any]] = OrderedDict()
_LATEST_KEY_BY_PROJECT: OrderedDict[str, tuple[str, int, int]] = OrderedDict()


def _copy_stats(stats: dict[str, Any]) -> dict[str, Any]:
    return {
        **stats,
        "by_language": [dict(item) for item in stats["by_language"]],
    }


def _cache_get(key: tuple[str, int, int]) -> dict[str, Any] | None:
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached is None:
            return None
        _CACHE.move_to_end(key)
        return _copy_stats(cached)


def _cache_put(key: tuple[str, int, int], stats: dict[str, Any]) -> None:
    project_key = key[0]
    stored = _copy_stats(stats)
    with _CACHE_LOCK:
        _CACHE[key] = stored
        _CACHE.move_to_end(key)
        _LATEST_KEY_BY_PROJECT[project_key] = key
        _LATEST_KEY_BY_PROJECT.move_to_end(project_key)
        while len(_CACHE) > _MAX_CACHE_SIZE:
            evicted_key, _ = _CACHE.popitem(last=False)
            if _LATEST_KEY_BY_PROJECT.get(evicted_key[0]) == evicted_key:
                _LATEST_KEY_BY_PROJECT.pop(evicted_key[0], None)
        while len(_LATEST_KEY_BY_PROJECT) > _MAX_CACHE_SIZE:
            _LATEST_KEY_BY_PROJECT.popitem(last=False)


def _invalidate_cached_code_stats(project_id: str) -> None:
    with _CACHE_LOCK:
        _LATEST_KEY_BY_PROJECT.pop(project_id, None)
        stale_keys = [k for k in _CACHE if k[0] == project_id]
        for key in stale_keys:
            _CACHE.pop(key, None)


def get_cached_project_code_stats(project_id: str) -> dict[str, Any] | None:
    """Return cached code stats for a project without performing any I/O."""
    with _CACHE_LOCK:
        key = _LATEST_KEY_BY_PROJECT.get(project_id)
        if key is None:
            return None
        cached = _CACHE.get(key)
        if cached is None:
            _LATEST_KEY_BY_PROJECT.pop(project_id, None)
            return None
        _CACHE.move_to_end(key)
        _LATEST_KEY_BY_PROJECT.move_to_end(project_id)
        return _copy_stats(cached)


def _should_skip_parts(parts: tuple[str, ...]) -> bool:
    if any(part.lower() in _SKIP_DIRS for part in parts[:-1]):
        return True
    name_lower = parts[-1].lower()
    if name_lower.endswith(_MINIFIED_SUFFIXES):
        return True
    suffix = Path(name_lower).suffix
    return suffix in _BINARY_EXTENSIONS


def _detect_language(name_lower: str, suffix: str) -> str:
    if name_lower.startswith(".env"):
        return "Env"
    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        return "Dockerfile"
    if name_lower in {"makefile", "gnumakefile"}:
        return "Makefile"
    return _EXT_LANGUAGE.get(suffix, "Other")


def _count_lines(raw: bytes) -> tuple[int, int] | None:
    if b"\x00" in raw:
        return None
    text = raw.decode("utf-8-sig", errors="ignore")
    if not text:
        return 0, 0
    lines = text.splitlines()
    non_empty = sum(1 for line in lines if line.strip())
    return len(lines), non_empty


def _strip_single_wrapper_dir(records: list[tuple[PurePosixPath, str, str, int, int]]) -> int:
    if not records:
        return 0
    first_parts = records[0][0].parts
    if len(first_parts) < 2:
        return 0
    candidate = first_parts[0]
    if all(len(rec[0].parts) >= 2 and rec[0].parts[0] == candidate for rec in records):
        return 1
    return 0


def _classify_role(
    dir_parts_lower: tuple[str, ...],
    name_lower: str,
    suffix: str,
    *,
    has_server_lang: bool,
    has_js_frontend_marker: bool,
) -> str:
    if suffix in _FRONTEND_EXTENSIONS:
        return "frontend"
    if suffix in _BACKEND_EXTENSIONS:
        return "backend"
    if (
        suffix in _OTHER_EXTENSIONS
        or name_lower.startswith(".env")
        or name_lower == "dockerfile"
        or name_lower.startswith("dockerfile.")
        or name_lower in {"makefile", "gnumakefile"}
    ):
        return "other"
    if suffix in _TEMPLATE_EXTENSIONS:
        if any(part in _AREA_FRONTEND_DIRS for part in dir_parts_lower):
            return "frontend"
        if has_server_lang and any(part in _TEMPLATE_DIRS for part in dir_parts_lower):
            return "backend"
        return "frontend"
    if suffix in _JS_TS_EXTENSIONS:
        for part in dir_parts_lower:
            if part in _AREA_FRONTEND_DIRS:
                return "frontend"
            if part in _AREA_BACKEND_DIRS:
                return "backend"
        for idx in range(len(dir_parts_lower) - 1):
            if dir_parts_lower[idx] == "src" and dir_parts_lower[idx + 1] in _SRC_FRONTEND_SUBDIRS:
                return "frontend"
        if any(part in _NESTED_BACKEND_DIRS for part in dir_parts_lower):
            return "backend"
        return "frontend" if has_js_frontend_marker else "backend"
    return "other"


def _aggregate_records(
    records: list[tuple[PurePosixPath, str, str, int, int]],
    *,
    truncated: bool = False,
    skipped_files: int = 0,
) -> dict[str, Any]:
    prefix_depth = _strip_single_wrapper_dir(records)
    basenames = {rec[0].name.lower() for rec in records}
    has_server_lang = bool(basenames & _SERVER_LANG_MARKERS) or any(
        rec[1] in _SERVER_LANG_EXTENSIONS for rec in records
    )
    has_js_frontend_marker = bool(basenames & _JS_FALLBACK_MARKERS)

    total_lines = 0
    non_empty_lines = 0
    total_files = 0
    role_lines = {"frontend": 0, "backend": 0, "other": 0}
    role_files = {"frontend": 0, "backend": 0, "other": 0}
    by_lang: dict[str, dict[str, Any]] = {}

    for rel_path, suffix, language, line_count, non_empty_count in records:
        rel_parts = rel_path.parts[prefix_depth:]
        dir_parts_lower = tuple(part.lower() for part in rel_parts[:-1])
        name_lower = rel_parts[-1].lower()
        role = _classify_role(
            dir_parts_lower,
            name_lower,
            suffix,
            has_server_lang=has_server_lang,
            has_js_frontend_marker=has_js_frontend_marker,
        )

        total_lines += line_count
        non_empty_lines += non_empty_count
        total_files += 1
        role_lines[role] += line_count
        role_files[role] += 1

        bucket = by_lang.get(language)
        if bucket is None:
            bucket = {
                "language": language,
                "files": 0,
                "lines": 0,
                "non_empty_lines": 0,
                "frontend_lines": 0,
                "backend_lines": 0,
                "other_lines": 0,
            }
            by_lang[language] = bucket
        bucket["files"] += 1
        bucket["lines"] += line_count
        bucket["non_empty_lines"] += non_empty_count
        bucket[f"{role}_lines"] += line_count

    sorted_languages = sorted(
        (
            {
                **bucket,
                "percentage": round((bucket["lines"] / total_lines) * 100, 2)
                if total_lines > 0
                else 0.0,
            }
            for bucket in by_lang.values()
        ),
        key=lambda item: (-item["lines"], -item["files"], item["language"]),
    )

    return {
        "available": True,
        "truncated": bool(truncated),
        "skipped_files": int(skipped_files),
        "total_lines": total_lines,
        "non_empty_lines": non_empty_lines,
        "total_files": total_files,
        "frontend_lines": role_lines["frontend"],
        "frontend_files": role_files["frontend"],
        "backend_lines": role_lines["backend"],
        "backend_files": role_files["backend"],
        "other_lines": role_lines["other"],
        "other_files": role_files["other"],
        "by_language": sorted_languages,
    }


def compute_code_stats(
    root: Path,
    *,
    max_files: int = 5000,
    max_file_bytes: int = 1_048_576,
) -> dict[str, Any]:
    """Compute deterministic code volume statistics for a directory tree."""
    root_path = Path(root)
    if not root_path.is_dir():
        raise ValueError(f"Code stats root is not a directory: {root_path}")

    records: list[tuple[PurePosixPath, str, str, int, int]] = []
    truncated = False
    skipped_files = 0
    for current_dir, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in _SKIP_DIRS)
        cur_path = Path(current_dir)
        for filename in sorted(filenames):
            file_path = cur_path / filename
            if file_path.is_symlink():
                continue
            rel = file_path.relative_to(root_path)
            posix_rel = PurePosixPath(*rel.parts)
            if _should_skip_parts(posix_rel.parts):
                continue
            if len(records) >= max_files:
                truncated = True
                skipped_files += 1
                continue
            try:
                st = file_path.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_size > max_file_bytes:
                    truncated = True
                    skipped_files += 1
                    continue
                raw = file_path.read_bytes()
            except OSError:
                continue
            if len(raw) > max_file_bytes:
                truncated = True
                skipped_files += 1
                continue
            counts = _count_lines(raw)
            if counts is None:
                continue
            name_lower = posix_rel.name.lower()
            suffix = Path(name_lower).suffix
            language = _detect_language(name_lower, suffix)
            records.append((posix_rel, suffix, language, counts[0], counts[1]))

    return _aggregate_records(records, truncated=truncated, skipped_files=skipped_files)


def _stat_zip_source(zip_path: Path | BinaryIO) -> tuple[int, int] | None:
    if isinstance(zip_path, (str, Path)):
        st = Path(zip_path).stat()
        return st.st_size, st.st_mtime_ns
    if hasattr(zip_path, "fileno"):
        try:
            st = os.fstat(zip_path.fileno())
            return st.st_size, st.st_mtime_ns
        except (OSError, ValueError):
            pass
    return None


def _validate_zip_entry(entry: zipfile.ZipInfo) -> PurePosixPath | None:
    raw_name = entry.filename.replace("\\", "/")
    path = PurePosixPath(raw_name)
    if path.is_absolute() or ".." in path.parts or ":" in raw_name or "\x00" in raw_name:
        raise ValueError("ZIP contains an unsafe path")
    if entry.flag_bits & 1:
        raise ValueError("Encrypted ZIP files are not supported")
    if not path.parts or entry.is_dir():
        return None
    mode = entry.external_attr >> 16
    if stat.S_ISLNK(mode) or (stat.S_IFMT(mode) and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))):
        return None
    return path


def _read_zip_entry_bounded(
    zf: zipfile.ZipFile,
    entry: zipfile.ZipInfo,
    *,
    max_file_bytes: int,
    remaining_bytes: int,
    max_compression_ratio: int,
) -> bytes:
    buf = bytearray()
    with zf.open(entry, "r") as stream:
        while True:
            chunk = stream.read(_CHUNK_SIZE)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_file_bytes:
                raise ValueError("ZIP entry exceeds size limit")
            if len(buf) > remaining_bytes:
                raise ValueError("ZIP exceeds total size limit")
    if (
        len(buf) > _RATIO_CHECK_MIN_BYTES
        and len(buf) > max(entry.compress_size, 1) * max_compression_ratio
    ):
        raise ValueError("ZIP compression ratio exceeds limit")
    return bytes(buf)


def compute_code_stats_from_zip(
    zip_path: Path | BinaryIO,
    *,
    cache_key: str | None = None,
    max_files: int = 5000,
    max_file_bytes: int = 1_048_576,
    max_total_bytes: int = _MAX_ZIP_TOTAL_BYTES,
    max_entries: int = _MAX_ZIP_ENTRIES,
    max_compression_ratio: int = _MAX_ZIP_COMPRESSION_RATIO,
) -> dict[str, Any]:
    """Compute code volume stats directly from a ZIP archive in memory."""
    full_cache_key: tuple[str, int, int] | None = None
    if cache_key is not None:
        meta = _stat_zip_source(zip_path)
        if meta is not None:
            full_cache_key = (cache_key, meta[0], meta[1])
            cached = _cache_get(full_cache_key)
            if cached is not None:
                return cached

    if not isinstance(zip_path, (str, Path)) and hasattr(zip_path, "seek"):
        zip_path.seek(0)

    records: list[tuple[PurePosixPath, str, str, int, int]] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        entries = zf.infolist()
        if len(entries) > max_entries:
            raise ValueError("ZIP contains too many entries")

        safe_entries: list[tuple[PurePosixPath, zipfile.ZipInfo]] = []
        seen_paths: set[str] = set()
        for entry in entries:
            posix_path = _validate_zip_entry(entry)
            if posix_path is None:
                continue
            canonical = str(posix_path)
            if canonical in seen_paths:
                continue
            seen_paths.add(canonical)
            safe_entries.append((posix_path, entry))

        safe_entries.sort(key=lambda item: str(item[0]))
        total_bytes_read = 0
        truncated = False
        skipped_files = 0
        for posix_path, entry in safe_entries:
            if _should_skip_parts(posix_path.parts):
                continue
            if len(records) >= max_files:
                truncated = True
                skipped_files += 1
                continue
            if entry.file_size > max_file_bytes:
                truncated = True
                skipped_files += 1
                continue
            if (
                entry.file_size > _RATIO_CHECK_MIN_BYTES
                and entry.file_size > max(entry.compress_size, 1) * max_compression_ratio
            ):
                raise ValueError("ZIP compression ratio exceeds limit")
            remaining = max_total_bytes - total_bytes_read
            if entry.file_size > remaining:
                raise ValueError("ZIP exceeds total size limit")
            raw = _read_zip_entry_bounded(
                zf,
                entry,
                max_file_bytes=max_file_bytes,
                remaining_bytes=remaining,
                max_compression_ratio=max_compression_ratio,
            )
            total_bytes_read += len(raw)
            counts = _count_lines(raw)
            if counts is None:
                continue
            name_lower = posix_path.name.lower()
            suffix = Path(name_lower).suffix
            language = _detect_language(name_lower, suffix)
            records.append((posix_path, suffix, language, counts[0], counts[1]))

    stats = _aggregate_records(records, truncated=truncated, skipped_files=skipped_files)
    if full_cache_key is not None:
        _cache_put(full_cache_key, stats)
    return stats
