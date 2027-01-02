"""Lightweight static discovery of runnable Python, Node Express, and Go HTTP apps."""

from __future__ import annotations

import ast
import json
import os
import shlex
from collections.abc import Mapping
from pathlib import Path

from . import _vls_attr
from .models import (
    _EXCLUDED_DIRS,
    _EXPRESS_IMPORT_RE,
    _EXPRESS_LISTEN_RE,
    _EXPRESS_ROUTE_RE,
    _GO_COMMENT_RE,
    _GO_FUNC_MAIN_RE,
    _GO_GIN_RE,
    _GO_NET_HTTP_RE,
    _GO_PACKAGE_MAIN_RE,
    _GO_ROUTE_RE,
    _HTTP_DECORATOR_METHODS,
    _JS_COMMENT_RE,
    _JS_EXTS,
    _MAX_FILE_BYTES,
    _MAX_SCAN_DEPTH,
    _MAX_SCAN_FILES,
    _PREFERRED_FILENAMES,
    DEFAULT_LIVE_APP_PORT,
    RunnableAppSpec,
)


def _is_test_filename(name: str) -> bool:
    low = name.lower()
    return (
        low == "conftest.py"
        or low.startswith("test_")
        or low.endswith(("_test.py", "_test.go"))
        or ".test." in low
        or ".spec." in low
    )


def _iter_candidate_files(root: Path, extensions: frozenset[str]) -> list[tuple[Path, str]]:
    max_scan_files = int(_vls_attr("_MAX_SCAN_FILES", _MAX_SCAN_FILES))
    max_file_bytes = int(_vls_attr("_MAX_FILE_BYTES", _MAX_FILE_BYTES))
    found: list[tuple[Path, str]] = []
    scanned = 0
    for folder, dirs, files in os.walk(root, followlinks=False):
        rel_dir = Path(folder).relative_to(root)
        depth = 0 if rel_dir == Path(".") else len(rel_dir.parts)
        if depth >= _MAX_SCAN_DEPTH:
            dirs[:] = []
        else:
            dirs[:] = sorted(d for d in dirs if d not in _EXCLUDED_DIRS and not d.startswith("."))
        for fname in sorted(files):
            if _is_test_filename(fname):
                continue
            path = Path(folder) / fname
            if path.suffix.lower() not in extensions:
                continue
            scanned += 1
            if scanned > max_scan_files:
                return found
            try:
                if path.is_symlink() or path.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            found.append((path, path.relative_to(root).as_posix()))
    return found


def _build_health_paths(defaults: tuple[str, ...], routes: tuple[str, ...]) -> tuple[str, ...]:
    ordered: list[str] = []
    for route in routes:
        low = route.lower().rstrip("/")
        if low in {"/health", "/healthz", "/ready", "/readyz", "/api/health", "/livez"}:
            if route not in ordered:
                ordered.append(route)
    for path in defaults:
        if path not in ordered:
            ordered.append(path)
    return tuple(ordered)


def _dedup_routes(routes: list[str], *, limit: int = 20) -> tuple[str, ...]:
    out: list[str] = []
    for raw in routes:
        item = str(raw).strip()
        if not item.startswith("/") or item in out:
            continue
        out.append(item)
        if len(out) >= limit:
            break
    return tuple(out)


def _module_expr_for_python(root: Path, rel_posix: str, tree: ast.Module) -> tuple[str, str | None]:
    """Return ``(module_path, app_dir_or_none)`` for Python entrypoints including nested packages."""
    rel = Path(rel_posix)
    parent = rel.parent
    module_no_ext = rel.with_suffix("")
    dotted_module = ".".join(module_no_ext.parts)
    if parent == Path("."):
        return dotted_module, None

    # Regular package (all ancestor directories contain __init__.py).
    ancestors = [root.joinpath(*parent.parts[: i + 1]) for i in range(len(parent.parts))]
    if all((anc / "__init__.py").is_file() for anc in ancestors):
        return dotted_module, None

    top_pkg = parent.parts[0]
    sibling_stems = {
        p.stem
        for p in (root / parent).iterdir()
        if p.is_file() and p.suffix == ".py" and p.stem != rel.stem
    }
    uses_pkg_prefix = False
    uses_bare_sibling = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                head = alias.name.split(".", 1)[0]
                if head == top_pkg:
                    uses_pkg_prefix = True
                elif head in sibling_stems:
                    uses_bare_sibling = True
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            head = node.module.split(".", 1)[0]
            if head == top_pkg:
                uses_pkg_prefix = True
            elif head in sibling_stems:
                uses_bare_sibling = True

    if uses_bare_sibling and not uses_pkg_prefix:
        return rel.stem, parent.as_posix()
    return dotted_module, None


def _python_call_name(node: ast.AST, aliases: Mapping[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        mod = aliases.get(node.value.id, node.value.id)
        return f"{mod}.{node.attr}"
    return None


def _has_main_guard(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            left = node.test.left
            if (
                isinstance(left, ast.Name)
                and left.id == "__name__"
                and len(node.test.comparators) == 1
                and isinstance(node.test.comparators[0], ast.Constant)
                and node.test.comparators[0].value == "__main__"
            ):
                return True
    return False


def _detect_python_app(root: Path, port: int) -> RunnableAppSpec | None:
    candidates: list[tuple[tuple[int, int, int, str], RunnableAppSpec]] = []
    for path, rel_posix in _iter_candidate_files(root, frozenset({".py"})):
        try:
            source = path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(source, filename=rel_posix)
        except (OSError, SyntaxError, ValueError):
            continue

        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".", 1)[0]
                    aliases[local] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    local = alias.asname or alias.name
                    aliases[local] = f"{node.module}.{alias.name}"

        app_var: str | None = None
        framework: str | None = None
        for node in tree.body:
            target_name: str | None = None
            value: ast.AST | None = None
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
            ):
                target_name = node.targets[0].id
                value = node.value
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.value is not None
            ):
                target_name = node.target.id
                value = node.value
            if target_name is None or not isinstance(value, ast.Call):
                continue
            call_name = _python_call_name(value.func, aliases)
            if call_name in {"fastapi.FastAPI", "FastAPI"}:
                if "fastapi" in call_name or aliases.get("FastAPI", "").startswith("fastapi"):
                    app_var = target_name
                    framework = "fastapi"
                    break
            elif call_name in {
                "starlette.applications.Starlette",
                "starlette.Starlette",
                "Starlette",
            }:
                if "starlette" in call_name or aliases.get("Starlette", "").startswith("starlette"):
                    app_var = target_name
                    framework = "starlette"
                    break
            elif call_name in {"flask.Flask", "Flask"}:
                if "flask" in call_name or aliases.get("Flask", "").startswith("flask"):
                    app_var = target_name
                    framework = "flask"
                    break

        if not app_var or not framework:
            continue

        raw_routes: list[str] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                    continue
                if dec.func.attr.lower() not in _HTTP_DECORATOR_METHODS:
                    continue
                if (
                    dec.args
                    and isinstance(dec.args[0], ast.Constant)
                    and isinstance(dec.args[0].value, str)
                ):
                    raw_routes.append(dec.args[0].value)

        routes = _dedup_routes(raw_routes)
        module_path, app_dir = _module_expr_for_python(root, rel_posix, tree)
        target_ref = f"{module_path}:{app_var}"

        if framework in {"fastapi", "starlette"}:
            cmd_parts = ["uvicorn", target_ref]
            if app_dir:
                cmd_parts.extend(["--app-dir", app_dir])
            cmd_parts.extend(["--host", "127.0.0.1", "--port", str(port)])
            start_command = " ".join(shlex.quote(p) for p in cmd_parts)
            defaults = (
                ("/health", "/openapi.json", "/") if framework == "fastapi" else ("/health", "/")
            )
        else:
            flask_cmd = " ".join(
                shlex.quote(p)
                for p in (
                    "flask",
                    "--app",
                    target_ref,
                    "run",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                )
            )
            if app_dir:
                start_command = f"cd {shlex.quote(app_dir)} && {flask_cmd}"
            else:
                start_command = flask_cmd
            defaults = ("/health", "/")

        depth = len(Path(rel_posix).parts) - 1
        fname = Path(rel_posix).name.lower()
        name_rank = (
            _PREFERRED_FILENAMES.index(fname)
            if fname in _PREFERRED_FILENAMES
            else len(_PREFERRED_FILENAMES)
        )
        main_bonus = 0 if _has_main_guard(tree) else 1
        score = (0 if routes else 1, depth, main_bonus * 2 + name_rank, rel_posix)
        candidates.append(
            (
                score,
                RunnableAppSpec(
                    framework=framework,
                    language="python",
                    entrypoint=rel_posix,
                    start_command=start_command,
                    port=port,
                    health_paths=_build_health_paths(defaults, routes),
                    routes_hint=routes,
                ),
            )
        )

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[0][1]


def _read_package_json_main(root: Path) -> str | None:
    pkg_path = root / "package.json"
    if not pkg_path.is_file():
        return None
    try:
        data = json.loads(pkg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    main = data.get("main") if isinstance(data, dict) else None
    if isinstance(main, str) and main.strip():
        return main.strip().lstrip("./")
    return None


def _detect_node_express_app(root: Path, port: int) -> RunnableAppSpec | None:
    pkg_main = _read_package_json_main(root)
    candidates: list[tuple[tuple[int, int, int, str], RunnableAppSpec]] = []
    for path, rel_posix in _iter_candidate_files(root, _JS_EXTS):
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        code = _JS_COMMENT_RE.sub("", raw)
        if not (_EXPRESS_IMPORT_RE.search(code) and _EXPRESS_LISTEN_RE.search(code)):
            continue
        routes = _dedup_routes(_EXPRESS_ROUTE_RE.findall(code))
        is_ts = path.suffix.lower() in {".ts", ".mts"}
        runner = "npx tsx" if is_ts else "node"
        start_command = f"PORT={port} HOST=127.0.0.1 {runner} {shlex.quote(rel_posix)}"
        fname = path.name.lower()
        name_rank = (
            _PREFERRED_FILENAMES.index(fname)
            if fname in _PREFERRED_FILENAMES
            else len(_PREFERRED_FILENAMES)
        )
        main_rank = 0 if (pkg_main and rel_posix == pkg_main) else 1
        depth = len(Path(rel_posix).parts) - 1
        score = (main_rank, depth, name_rank, rel_posix)
        candidates.append(
            (
                score,
                RunnableAppSpec(
                    framework="express",
                    language="typescript" if is_ts else "javascript",
                    entrypoint=rel_posix,
                    start_command=start_command,
                    port=port,
                    health_paths=_build_health_paths(("/health", "/"), routes),
                    routes_hint=routes,
                ),
            )
        )

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[0][1]


def _detect_go_app(root: Path, port: int) -> RunnableAppSpec | None:
    candidates: list[tuple[tuple[int, int, str], RunnableAppSpec]] = []
    for path, rel_posix in _iter_candidate_files(root, frozenset({".go"})):
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        code = _GO_COMMENT_RE.sub("", raw)
        if not (_GO_PACKAGE_MAIN_RE.search(code) and _GO_FUNC_MAIN_RE.search(code)):
            continue
        has_gin = bool(_GO_GIN_RE.search(code))
        has_http = bool(_GO_NET_HTTP_RE.search(code))
        if not (has_gin or has_http):
            continue
        routes = _dedup_routes(_GO_ROUTE_RE.findall(code))
        rel_dir = Path(rel_posix).parent
        pkg_target = "." if rel_dir == Path(".") else f"./{rel_dir.as_posix()}"
        start_command = f"PORT={port} HOST=127.0.0.1 go run {shlex.quote(pkg_target)}"
        depth = 0 if rel_dir == Path(".") else len(rel_dir.parts)
        score = (depth, 0 if path.name == "main.go" else 1, rel_posix)
        candidates.append(
            (
                score,
                RunnableAppSpec(
                    framework="gin" if has_gin else "go_http",
                    language="go",
                    entrypoint=rel_posix,
                    start_command=start_command,
                    port=port,
                    health_paths=_build_health_paths(("/health", "/"), routes),
                    routes_hint=routes,
                ),
            )
        )

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[0][1]


def detect_runnable_http_app(
    project_root: Path,
    *,
    port: int = DEFAULT_LIVE_APP_PORT,
) -> RunnableAppSpec | None:
    """Safely detect a lightweight runnable HTTP entrypoint via pure file/AST/regex inspection."""
    root = Path(project_root)
    if not root.is_dir():
        return None
    resolved_port = int(port)
    if not (1 <= resolved_port <= 65535):
        raise ValueError(f"Invalid port: {resolved_port}")

    for detector in (_detect_python_app, _detect_node_express_app, _detect_go_app):
        spec = detector(root, resolved_port)
        if spec is not None:
            return spec
    return None
