"""Source collection, safe ZIP extraction, and matrix orchestration."""

from __future__ import annotations

import os
import re
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import IO, Any

from app.services.audit_engine.protocol_modeling import model_modern_protocols

from . import _rm_attr
from .go_extractor import _apply_go_group_mounts, _extract_go_routes
from .java_extractor import _extract_java_routes
from .js_ts_extractor import _extract_js_ts_routes
from .models_and_scoring import (
    _finalize_routes,
    _GoGroupMountEdge,
    _PyIncludeEdge,
    _PyRouterDef,
    _RawRoute,
    empty_route_matrix,
)
from .modern_langs_extractor import (
    _MODERN_LANG_SUFFIXES,
    _apply_rails_controller_hints,
    _extract_modern_lang_routes,
    _RailsControllerInfo,
)
from .python_extractor import _apply_py_include_edges, _extract_python_routes

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        "vendor",
        "coverage",
        "__MACOSX",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "testdata",
        "fixtures",
        "e2e",
    }
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|.*_test\.py$|.*_test\.go$|.*\.(?:test|spec)\.[cm]?[jt]sx?$"
    r"|.*Tests?\.java$|^conftest\.py$)"
)
_SOURCE_SUFFIXES = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
        ".java",
        ".cs",
        ".rb",
        ".rs",
        ".graphql",
        ".gql",
    }
)
_MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
_MAX_ZIP_ENTRIES = 25000
_DEFAULT_MAX_ZIP_BYTES = 64 * 1024 * 1024


def _is_test_file(name: str) -> bool:
    return bool(_TEST_FILE_RE.match(name))


def _collect_source_files(project_root: Path, max_files: int) -> list[tuple[str, Path]]:
    root = project_root.resolve()
    if not root.is_dir():
        return []
    collected: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if len(collected) >= max_files:
                return collected
            if _is_test_file(fname):
                continue
            suffix = PurePosixPath(fname).suffix.lower()
            if suffix not in _SOURCE_SUFFIXES:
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
                if size > _MAX_SOURCE_FILE_BYTES:
                    continue
                rel = full.relative_to(root).as_posix()
            except OSError:
                continue
            collected.append((rel, full))
    return collected


def extract_route_matrix(project_root: Path, *, max_files: int = 500) -> dict[str, Any]:
    """Scan ``project_root`` deterministically and return the Route x Authz matrix."""
    if not project_root or max_files <= 0:
        return empty_route_matrix()
    collect_fn = _rm_attr("_collect_source_files", _collect_source_files)
    modern_fn = _rm_attr("model_modern_protocols", model_modern_protocols)
    py_fn = _rm_attr("_extract_python_routes", _extract_python_routes)
    js_fn = _rm_attr("_extract_js_ts_routes", _extract_js_ts_routes)
    go_fn = _rm_attr("_extract_go_routes", _extract_go_routes)
    java_fn = _rm_attr("_extract_java_routes", _extract_java_routes)
    modern_lang_fn = _rm_attr("_extract_modern_lang_routes", _extract_modern_lang_routes)

    files: list[tuple[str, Path]] = collect_fn(project_root, max_files)
    modern_protocols = modern_fn(project_root, max_files=max_files)
    if not files:
        empty = empty_route_matrix()
        empty["modern_protocols"] = modern_protocols
        return empty

    py_files = {rel for rel, _ in files if rel.endswith(".py")}
    raw_routes: list[_RawRoute] = []
    py_routers: dict[tuple[str, str], _PyRouterDef] = {}
    py_edges: list[_PyIncludeEdge] = []
    go_edges: list[_GoGroupMountEdge] = []
    rails_controllers: dict[str, _RailsControllerInfo] = {}

    for rel, full in files:
        try:
            text = full.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        suffix = PurePosixPath(rel).suffix.lower()
        if suffix == ".py":
            f_routes, f_routers, f_edges = py_fn(rel, text, py_files)
            raw_routes.extend(f_routes)
            py_routers.update(f_routers)
            py_edges.extend(f_edges)
        elif suffix == ".tsx":
            raw_routes.extend(js_fn(rel, text, "tsx"))
        elif suffix == ".ts":
            raw_routes.extend(js_fn(rel, text, "typescript"))
        elif suffix in {".js", ".jsx", ".mjs", ".cjs"}:
            raw_routes.extend(js_fn(rel, text, "javascript"))
        elif suffix == ".go":
            g_routes, g_edges = go_fn(rel, text)
            raw_routes.extend(g_routes)
            go_edges.extend(g_edges)
        elif suffix == ".java":
            raw_routes.extend(java_fn(rel, text))
        elif suffix in _MODERN_LANG_SUFFIXES:
            m_routes, m_ctrls = modern_lang_fn(rel, text, suffix)
            raw_routes.extend(m_routes)
            rails_controllers.update(m_ctrls)

    _apply_py_include_edges(raw_routes, py_routers, py_edges)
    _apply_go_group_mounts(raw_routes, go_edges)
    _apply_rails_controller_hints(raw_routes, rails_controllers)
    routes = _finalize_routes(raw_routes)
    frameworks = sorted({str(r["framework"]) for r in routes})
    summary = {
        "total_routes": len(routes),
        "explicit_authz": sum(1 for r in routes if r["guard_status"] == "explicit_authz"),
        "authenticated_only": sum(1 for r in routes if r["guard_status"] == "authenticated_only"),
        "public_declared": sum(1 for r in routes if r["guard_status"] == "public_declared"),
        "missing_guard": sum(1 for r in routes if r["guard_status"] == "missing_guard"),
        "router_inherited": sum(1 for r in routes if r["guard_status"] == "router_inherited"),
        "unknown": sum(1 for r in routes if r["guard_status"] == "unknown"),
        "anomalies": sum(1 for r in routes if r["anomaly"]),
    }
    return {
        "files_scanned": len(files),
        "frameworks": frameworks,
        "routes": routes,
        "summary": summary,
        "modern_protocols": modern_protocols,
    }


def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path, max_total_bytes: int) -> None:
    entries = zf.infolist()
    if len(entries) > _MAX_ZIP_ENTRIES:
        raise ValueError("ZIP contains too many entries")
    stage = dest.resolve()
    seen: set[str] = set()
    validated: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
    for entry in entries:
        raw_name = entry.filename.replace("\\", "/")
        path = PurePosixPath(raw_name)
        if (
            not path.parts
            or path.is_absolute()
            or ".." in path.parts
            or ":" in raw_name
            or "\x00" in raw_name
        ):
            raise ValueError("ZIP contains an unsafe path")
        mode = entry.external_attr >> 16
        if stat.S_ISLNK(mode) or (
            stat.S_IFMT(mode) and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))
        ):
            raise ValueError("ZIP symlinks and special files are not allowed")
        if entry.flag_bits & 1:
            raise ValueError("Encrypted ZIP files are not supported")
        canonical = str(path).casefold()
        if canonical in seen:
            raise ValueError("ZIP contains duplicate paths")
        seen.add(canonical)
        validated.append((entry, path))

    total_bytes = 0
    for entry, path in validated:
        if path.parts[0] == "__MACOSX":
            continue
        target = stage.joinpath(*path.parts)
        if not target.resolve().is_relative_to(stage):
            raise ValueError("ZIP path escapes extraction root")
        if entry.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(entry, "r") as src, target.open("xb") as dst:
            while chunk := src.read(64 * 1024):
                total_bytes += len(chunk)
                if total_bytes > max_total_bytes:
                    raise ValueError("ZIP exceeds maximum extracted byte limit")
                dst.write(chunk)


def extract_route_matrix_from_zip(
    archive_obj: zipfile.ZipFile | IO[bytes] | str | Path,
    *,
    max_files: int = 500,
    max_total_bytes: int = _DEFAULT_MAX_ZIP_BYTES,
) -> dict[str, Any]:
    """Safely extract ``archive_obj`` into a temp directory and return its route matrix."""
    safe_extract_fn = _rm_attr("_safe_extract_zip", _safe_extract_zip)
    extract_fn = _rm_attr("extract_route_matrix", extract_route_matrix)
    with tempfile.TemporaryDirectory(prefix="shadowlens-route-matrix-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        if isinstance(archive_obj, zipfile.ZipFile):
            safe_extract_fn(archive_obj, tmp_root, max_total_bytes)
        else:
            if hasattr(archive_obj, "seek"):
                archive_obj.seek(0)
            with zipfile.ZipFile(archive_obj, "r") as zf:
                safe_extract_fn(zf, tmp_root, max_total_bytes)
        result: dict[str, Any] = extract_fn(tmp_root, max_files=max_files)
        return result
