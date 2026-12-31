"""Lightweight live HTTP app detection, shared sandbox app session, and PoC evidence formatting."""

from __future__ import annotations

import ast
import inspect
import json
import logging
import os
import re
import secrets
import shlex
import time
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.utils.redaction import redact_secrets

logger = logging.getLogger(__name__)

DEFAULT_LIVE_APP_PORT = 18080
DEFAULT_LOG_PATH = "/tmp/sl_live_app.log"
DEFAULT_PID_PATH = "/tmp/sl_live_app.pid"

_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".next",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "tests",
        "test",
        "__tests__",
        "vendor",
    }
)
_MAX_SCAN_DEPTH = 4
_MAX_SCAN_FILES = 300
_MAX_FILE_BYTES = 256 * 1024

_PREFERRED_FILENAMES = (
    "app.py",
    "main.py",
    "server.py",
    "asgi.py",
    "wsgi.py",
    "index.js",
    "server.js",
    "app.js",
    "index.mjs",
    "server.mjs",
    "app.mjs",
    "index.ts",
    "server.ts",
    "app.ts",
    "main.go",
    "server.go",
)
_HTTP_DECORATOR_METHODS = frozenset({"get", "post", "put", "delete", "patch", "api_route", "route"})

_JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts"})
_JS_COMMENT_RE = re.compile(r"//[^\r\n]*|/\*.*?\*/", re.DOTALL)
_EXPRESS_IMPORT_RE = re.compile(
    r"""(?:\brequire\s*\(\s*['"]express['"]\s*\)|\bfrom\s+['"]express['"]|\bexpress\s*\(\s*\))""",
)
_EXPRESS_LISTEN_RE = re.compile(r"\b[A-Za-z_$][\w$]*\.listen\s*\(")
_EXPRESS_ROUTE_RE = re.compile(
    r"""\b(?:app|router|server)\.(?:get|post|put|delete|patch|all)\s*\(\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)

_GO_COMMENT_RE = re.compile(r"//[^\r\n]*|/\*.*?\*/", re.DOTALL)
_GO_PACKAGE_MAIN_RE = re.compile(r"(?m)^\s*package\s+main\b")
_GO_FUNC_MAIN_RE = re.compile(r"\bfunc\s+main\s*\(")
_GO_NET_HTTP_RE = re.compile(r"\bhttp\.ListenAndServe(?:TLS)?\s*\(")
_GO_GIN_RE = re.compile(r"\bgin\.(?:Default|New)\s*\(")
_GO_ROUTE_RE = re.compile(
    r"""(?:\bHandleFunc|\bHandle|\.(?:GET|POST|PUT|DELETE|PATCH))\s*\(\s*"([^"]+)\"""",
)

_HTTP_STATUS_CODE_RE = re.compile(r"\b([1-5]\d{2})\b")
_URL_USERINFO_RE = re.compile(r"(\b[a-z][a-z0-9+.-]*://)([^/\s@?#]+)@", re.IGNORECASE)
_TOKEN_USERINFO_PREFIX_RE = re.compile(
    r"^(?:gh[pousr]_|github_pat_|glpat-|x-access-token|oauth2)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RunnableAppSpec:
    """Metadata describing a detected lightweight runnable HTTP entrypoint."""

    framework: str
    language: str
    entrypoint: str
    start_command: str
    port: int = DEFAULT_LIVE_APP_PORT
    health_paths: tuple[str, ...] = ("/health", "/", "/openapi.json")
    routes_hint: tuple[str, ...] = ()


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
            if scanned > _MAX_SCAN_FILES:
                return found
            try:
                if path.is_symlink() or path.stat().st_size > _MAX_FILE_BYTES:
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
        p.stem for p in (root / parent).iterdir() if p.is_file() and p.suffix == ".py" and p.stem != rel.stem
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
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                value = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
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
            elif call_name in {"starlette.applications.Starlette", "starlette.Starlette", "Starlette"}:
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
                if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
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
            defaults = ("/health", "/openapi.json", "/") if framework == "fastapi" else ("/health", "/")
        else:
            flask_cmd = " ".join(
                shlex.quote(p) for p in ("flask", "--app", target_ref, "run", "--host", "127.0.0.1", "--port", str(port))
            )
            if app_dir:
                start_command = f"cd {shlex.quote(app_dir)} && {flask_cmd}"
            else:
                start_command = flask_cmd
            defaults = ("/health", "/")

        depth = len(Path(rel_posix).parts) - 1
        fname = Path(rel_posix).name.lower()
        name_rank = _PREFERRED_FILENAMES.index(fname) if fname in _PREFERRED_FILENAMES else len(_PREFERRED_FILENAMES)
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
        name_rank = _PREFERRED_FILENAMES.index(fname) if fname in _PREFERRED_FILENAMES else len(_PREFERRED_FILENAMES)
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


def _run_awaitable_if_needed(value: Any) -> Any:
    if not inspect.isawaitable(value):
        return value
    import asyncio
    import concurrent.futures

    async def _wrap() -> Any:
        return await value

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_wrap())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, _wrap()).result()


def _unpack_exec_result(raw: Any) -> tuple[int, str, str]:
    if isinstance(raw, Mapping):
        return int(raw.get("exit_code", -1)), str(raw.get("stdout") or ""), str(raw.get("stderr") or "")
    if isinstance(raw, tuple) and len(raw) == 3:
        return int(raw[0]), str(raw[1] or ""), str(raw[2] or "")
    return (
        int(getattr(raw, "exit_code", -1)),
        str(getattr(raw, "stdout", "") or ""),
        str(getattr(raw, "stderr", "") or ""),
    )


def _pid_cmdline_tokens(spec: RunnableAppSpec) -> tuple[str, str]:
    """Return ``(port_marker, target_marker)`` for verifying PID ownership."""
    port_marker = str(int(spec.port))
    try:
        tokens = shlex.split(spec.start_command)
    except ValueError:
        tokens = spec.start_command.split()
    skip_next = False
    candidates: list[str] = []
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in {"--host", "--port", "--app-dir"}:
            skip_next = True
            continue
        if tok.startswith("-") or "=" in tok:
            continue
        candidates.append(tok)
    target = ""
    if len(candidates) >= 2:
        if candidates[0] == "flask" and candidates[-1] == "run":
            target = candidates[1]
        elif candidates[0] == "go" and candidates[1] == "run":
            target = "go run"
        else:
            target = candidates[-1]
    elif candidates:
        target = candidates[0]
    if not target:
        target = spec.entrypoint or spec.framework
    return port_marker, target


class SharedVerifierAppSession:
    """Launch and health-check a single shared loopback HTTP app instance inside a sandbox."""

    def __init__(
        self,
        sandbox: Any,
        spec: RunnableAppSpec,
        *,
        max_poll_attempts: int = 20,
        poll_interval_seconds: float = 0.25,
        exec_timeout_seconds: float = 15.0,
        log_path: str | None = None,
        pid_path: str | None = None,
        workdir: str | None = None,
    ) -> None:
        self._sandbox = sandbox
        self.spec = spec
        self.session_id: str = secrets.token_hex(8)
        self._max_poll_attempts = max(1, int(max_poll_attempts))
        self._poll_interval_seconds = max(0.0, float(poll_interval_seconds))
        self._exec_timeout_seconds = max(1.0, float(exec_timeout_seconds))
        self._log_path = log_path if log_path is not None else f"/tmp/sl_live_app_{self.session_id}.log"
        self._pid_path = pid_path if pid_path is not None else f"/tmp/sl_live_app_{self.session_id}.pid"
        self._workdir = workdir

        self.pid: int | None = None
        self.ready: bool = False
        self.error: str | None = None
        self.startup_log_tail: str = ""

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.spec.port}"

    @property
    def framework(self) -> str:
        return self.spec.framework

    @property
    def routes_hint(self) -> tuple[str, ...]:
        return self.spec.routes_hint

    def _exec(self, cmd: str, *, timeout: float | None = None) -> tuple[int, str, str]:
        raw = self._sandbox.exec(cmd, timeout=timeout or self._exec_timeout_seconds)
        return _unpack_exec_result(_run_awaitable_if_needed(raw))

    def _read_log_tail(self) -> str:
        q_log = shlex.quote(self._log_path)
        try:
            exit_code, stdout, stderr = self._exec(
                f"if [ -L {q_log} ]; then exit 2; fi; if [ -f {q_log} ]; then tail -n 40 {q_log}; fi",
                timeout=min(5.0, self._exec_timeout_seconds),
            )
            if exit_code == 0:
                return redact_secrets((stdout or stderr).strip())[-1500:]
        except Exception:
            pass
        return ""

    def _probe_health_path(self, path: str) -> tuple[int | None, bool]:
        """Return ``(http_status_or_none, process_alive)`` for a single loopback probe."""
        norm_path = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{norm_path}"
        q_url = shlex.quote(url)
        alive_guard = f"if ! kill -0 {self.pid} 2>/dev/null; then echo __SL_DEAD__; exit 0; fi; " if self.pid else ""
        py_probe = (
            "import sys, urllib.request, urllib.error\n"
            f"u={url!r}\n"
            "try:\n"
            " r=urllib.request.urlopen(u, timeout=2)\n"
            " print(r.status)\n"
            "except urllib.error.HTTPError as e:\n"
            " print(e.code)\n"
            "except Exception:\n"
            " print('000')\n"
        )
        cmd = (
            f"{alive_guard}"
            "if command -v curl >/dev/null 2>&1; then "
            f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 2 {q_url} || echo 000; "
            f"else python3 -c {shlex.quote(py_probe)}; fi"
        )
        _exit_code, stdout, _stderr = self._exec(cmd, timeout=min(8.0, self._exec_timeout_seconds))
        text = stdout.strip()
        if "__SL_DEAD__" in text:
            return None, False
        match = _HTTP_STATUS_CODE_RE.search(text)
        if not match:
            return None, True
        code = int(match.group(1))
        return code, True

    def start(self) -> bool:
        """Launch the app once on loopback ``127.0.0.1:<port>`` and poll health endpoints."""
        if self.ready:
            return True

        self.pid = None
        self.ready = False
        self.error = None
        self.startup_log_tail = ""

        if not (1 <= int(self.spec.port) <= 65535):
            self.error = f"Invalid port: {self.spec.port}"
            return False

        q_log = shlex.quote(self._log_path)
        q_pid = shlex.quote(self._pid_path)
        q_start = shlex.quote(self.spec.start_command)
        q_token = shlex.quote(self.session_id)
        cd_prefix = f"cd {shlex.quote(self._workdir)} || exit 1; " if self._workdir else ""
        exec_detached = getattr(self._sandbox, "exec_detached", None)

        if callable(exec_detached):
            setup_cmd = (
                f"{cd_prefix}"
                f"if [ -L {q_pid} ] || [ -L {q_log} ]; then echo __SL_SYMLINK__ >&2; exit 2; fi; "
                f"rm -f {q_pid} {q_log}; "
                f"(umask 077; set -C; : > {q_log}; : > {q_pid}) || exit 2"
            )
            try:
                exit_code, stdout, stderr = self._exec(setup_cmd, timeout=self._exec_timeout_seconds)
            except Exception as exc:
                self.error = f"Failed to launch live app: {redact_secrets(str(exc))[:240]}"
                return False

            if exit_code != 0:
                if "__SL_SYMLINK__" in stderr:
                    self.error = "Refused symlink at session PID/log path"
                    logger.warning(
                        "SharedVerifierAppSession[%s]: refused symlink on start",
                        self.session_id,
                    )
                    return False
                self.startup_log_tail = self._read_log_tail()
                detail = redact_secrets((stderr or stdout).strip())[:200]
                self.error = f"App launch exited with {exit_code}: {detail or 'unknown error'}"
                return False

            target_wd = self._workdir or "/workspace"
            # SL_SESSION_TOKEN ends with _TOKEN, which PersistentSandbox._validate_exec_env blocks.
            detached_cmd = (
                f"echo $$ > {q_pid}; "
                f"export SL_SESSION_TOKEN={q_token}; "
                f"exec sh -c {q_start} >> {q_log} 2>&1 < /dev/null"
            )
            try:
                _run_awaitable_if_needed(
                    exec_detached(
                        detached_cmd,
                        workdir=target_wd,
                        env={
                            "HOST": "127.0.0.1",
                            "PORT": str(int(self.spec.port)),
                            "PYTHONPATH": target_wd,
                        },
                    )
                )
            except Exception as exc:
                self.error = f"Failed to launch live app: {redact_secrets(str(exc))[:240]}"
                return False

            for pid_attempt in range(15):
                try:
                    p_exit, p_out, _p_err = self._exec(
                        f"cat {q_pid} 2>/dev/null || true",
                        timeout=min(5.0, self._exec_timeout_seconds),
                    )
                except Exception:
                    break
                if p_exit == 0:
                    for line in reversed(p_out.splitlines()):
                        tok = line.strip()
                        if tok.isdigit():
                            self.pid = int(tok)
                            break
                if self.pid is not None:
                    break
                if pid_attempt < 14:
                    time.sleep(0.1)
        else:
            launch_cmd = (
                f"{cd_prefix}"
                f"if [ -L {q_pid} ] || [ -L {q_log} ]; then echo __SL_SYMLINK__ >&2; exit 2; fi; "
                f"rm -f {q_pid} {q_log}; "
                f"(umask 077; set -C; : > {q_log}; : > {q_pid}) || exit 2; "
                f"HOST=127.0.0.1 PORT={int(self.spec.port)} SL_SESSION_TOKEN={q_token} "
                f"nohup sh -c {q_start} >> {q_log} 2>&1 < /dev/null & "
                f"echo $! > {q_pid}; cat {q_pid}"
            )

            try:
                exit_code, stdout, stderr = self._exec(launch_cmd, timeout=self._exec_timeout_seconds)
            except Exception as exc:
                self.error = f"Failed to launch live app: {redact_secrets(str(exc))[:240]}"
                return False

            if exit_code != 0:
                if "__SL_SYMLINK__" in stderr:
                    self.error = "Refused symlink at session PID/log path"
                    logger.warning(
                        "SharedVerifierAppSession[%s]: refused symlink on start",
                        self.session_id,
                    )
                    return False
                self.startup_log_tail = self._read_log_tail()
                detail = redact_secrets((stderr or stdout).strip())[:200]
                self.error = f"App launch exited with {exit_code}: {detail or 'unknown error'}"
                return False

            for line in reversed(stdout.splitlines()):
                tok = line.strip()
                if tok.isdigit():
                    self.pid = int(tok)
                    break

        health_paths = self.spec.health_paths or ("/health", "/")
        last_status: int | None = None
        for attempt in range(self._max_poll_attempts):
            saw_4xx = False
            for path in health_paths:
                try:
                    status, alive = self._probe_health_path(path)
                except Exception as exc:
                    self.error = f"Health probe failed: {redact_secrets(str(exc))[:200]}"
                    self.startup_log_tail = self._read_log_tail()
                    self.stop()
                    return False
                if not alive:
                    self.startup_log_tail = self._read_log_tail()
                    self.error = f"App process (pid={self.pid}) exited before becoming ready"
                    self.stop()
                    return False
                if status is not None:
                    last_status = status
                    if (200 <= status < 400) or status in {401, 403, 405}:
                        self.ready = True
                        return True
                    if 400 <= status < 500:
                        saw_4xx = True
            if saw_4xx:
                self.ready = True
                return True
            if attempt + 1 < self._max_poll_attempts and self._poll_interval_seconds > 0:
                time.sleep(self._poll_interval_seconds)

        self.startup_log_tail = self._read_log_tail()
        status_note = f" (last status={last_status})" if last_status is not None else ""
        self.error = (
            f"App did not become ready on {self.base_url} within "
            f"{self._max_poll_attempts} attempts{status_note}"
        )
        self.stop()
        return False

    def stop(self) -> None:
        """Verify session PID ownership and stop the app safely (idempotent, never raises)."""
        q_pid = shlex.quote(self._pid_path)
        q_fallback_pid = shlex.quote(str(self.pid) if self.pid is not None else "")
        q_token_env = shlex.quote(f"SL_SESSION_TOKEN={self.session_id}")
        port_marker, target_marker = _pid_cmdline_tokens(self.spec)
        q_port_marker = shlex.quote(port_marker)
        q_target_marker = shlex.quote(target_marker)
        kill_cmd = (
            f"if [ -L {q_pid} ]; then echo __SL_SYMLINK__ >&2; exit 0; fi; "
            f'pid=""; '
            f"if [ -f {q_pid} ]; then pid=$(cat {q_pid} 2>/dev/null || true); "
            f"elif [ -n {q_fallback_pid} ]; then pid={q_fallback_pid}; fi; "
            f'case "$pid" in ""|*[!0-9]*) if [ ! -L {q_pid} ]; then rm -f {q_pid}; fi; exit 0 ;; esac; '
            f"owner_ok=0; "
            f'if [ -r "/proc/$pid/environ" ] && tr \'\\0\' \'\\n\' < "/proc/$pid/environ" 2>/dev/null '
            f"| grep -Fqx -- {q_token_env}; then owner_ok=1; fi; "
            f'if [ "$owner_ok" -eq 0 ]; then '
            f'cmdline=""; '
            f'if [ -r "/proc/$pid/cmdline" ]; then cmdline=$(tr \'\\0\' \' \' < "/proc/$pid/cmdline" 2>/dev/null || true); '
            f"elif command -v ps >/dev/null 2>&1; then cmdline=$(ps -p \"$pid\" -o args= 2>/dev/null || true); fi; "
            f'if [ -n "$cmdline" ] && printf \'%s\\n\' "$cmdline" | grep -Fq -- {q_port_marker} '
            f'&& printf \'%s\\n\' "$cmdline" | grep -Fq -- {q_target_marker}; then owner_ok=1; fi; '
            f"fi; "
            f'if [ "$owner_ok" -eq 1 ]; then '
            f'kill -TERM "$pid" 2>/dev/null || true; sleep 0.1; kill -KILL "$pid" 2>/dev/null || true; '
            f'else echo "__SL_PID_MISMATCH__:$pid" >&2; fi; '
            f"if [ ! -L {q_pid} ]; then rm -f {q_pid}; fi"
        )
        try:
            _exit_code, _stdout, stderr = self._exec(
                kill_cmd, timeout=min(5.0, self._exec_timeout_seconds)
            )
            if "__SL_SYMLINK__" in stderr:
                logger.warning("SharedVerifierAppSession[%s]: refused symlink on stop", self.session_id)
            elif "__SL_PID_MISMATCH__" in stderr:
                logger.warning(
                    "SharedVerifierAppSession[%s]: skipped kill due to PID ownership mismatch (%s)",
                    self.session_id,
                    redact_secrets(stderr.strip())[:160],
                )
        except Exception:
            pass
        finally:
            self.ready = False
            self.pid = None

    def __enter__(self) -> SharedVerifierAppSession:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def _redact_text_preserving_at_poc(text: str) -> str:
    """Redact credentials and tokens via ``redact_secrets`` while keeping ``@`` parser-differential PoCs intact."""
    preserved: dict[str, str] = {}

    def _shield(match: re.Match[str]) -> str:
        userinfo = match.group(2)
        if _TOKEN_USERINFO_PREFIX_RE.match(userinfo):
            return match.group(0)
        if "\\" in userinfo or ":" not in userinfo:
            placeholder = f"__SL_AT_POC_{len(preserved)}__"
            preserved[placeholder] = match.group(0)
            return placeholder
        return match.group(0)

    shielded = _URL_USERINFO_RE.sub(_shield, text)
    redacted = redact_secrets(shielded)
    for placeholder, original in preserved.items():
        redacted = redacted.replace(placeholder, original)
    return redacted


def _split_url_for_http(clean_url: str) -> tuple[str, str]:
    """Return ``(request_target, host_header)`` safely even when userinfo is ``[REDACTED]``."""
    safe_probe = clean_url.replace("[REDACTED]@", "")
    try:
        parsed = urllib.parse.urlsplit(safe_probe)
    except ValueError:
        match = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]*)(.*)$", safe_probe, re.IGNORECASE)
        if not match:
            return clean_url or "/", ""
        host_header = match.group(1)
        rest = match.group(2).split("#", 1)[0]
        return (rest if rest.startswith("/") else f"/{rest}") if rest else "/", host_header

    if parsed.scheme and parsed.netloc:
        path_part = parsed.path or "/"
        request_target = f"{path_part}?{parsed.query}" if parsed.query else path_part
        return request_target, parsed.netloc
    return clean_url or "/", ""


def _sanitize_header_part(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _redact_header_pair(name: str, value: str) -> tuple[str, str]:
    clean_name = _sanitize_header_part(str(name))
    clean_value = _sanitize_header_part(str(value))
    combined = redact_secrets(f"{clean_name}: {clean_value}")
    if ":" in combined:
        _, redacted_val = combined.split(":", 1)
        return clean_name, redacted_val.strip()
    return clean_name, redact_secrets(clean_value)


def build_burp_and_curl_evidence(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    status_code: int | None = None,
    response_excerpt: str | None = None,
) -> dict[str, str]:
    """Build copy-ready ``curl_command`` and raw HTTP ``burp_request`` with secret redaction."""
    norm_method = (method or "GET").strip().upper()
    clean_url = _redact_text_preserving_at_poc(str(url or "").strip())
    redacted_headers = [_redact_header_pair(k, v) for k, v in (headers or {}).items() if str(k).strip()]
    clean_body = _redact_text_preserving_at_poc(body) if body is not None else None

    curl_parts = ["curl", "-i", "-sS", "-X", norm_method]
    for hk, hv in redacted_headers:
        curl_parts.extend(["-H", f"{hk}: {hv}"])
    if clean_body is not None and clean_body != "":
        curl_parts.extend(["--data-raw", clean_body])
    curl_parts.append(clean_url)
    curl_command = " ".join(shlex.quote(part) for part in curl_parts)

    request_target, host_header = _split_url_for_http(clean_url)

    burp_headers = list(redacted_headers)
    has_host = any(hk.lower() == "host" for hk, _ in burp_headers)
    if host_header and not has_host:
        burp_headers.insert(0, ("Host", host_header))

    lines = [f"{norm_method} {request_target} HTTP/1.1"]
    lines.extend(f"{hk}: {hv}" for hk, hv in burp_headers)
    burp_request = "\r\n".join(lines) + "\r\n\r\n"
    if clean_body:
        burp_request += clean_body

    evidence: dict[str, str] = {
        "curl_command": curl_command,
        "burp_request": burp_request,
    }
    if status_code is not None or response_excerpt is not None:
        clean_excerpt = _redact_text_preserving_at_poc(response_excerpt) if response_excerpt is not None else ""
        if status_code is not None:
            evidence["burp_response"] = (
                f"HTTP/1.1 {int(status_code)}\r\n\r\n{clean_excerpt}"
                if clean_excerpt
                else f"HTTP/1.1 {int(status_code)}\r\n\r\n"
            )
        else:
            evidence["burp_response"] = clean_excerpt
    return evidence


__all__ = [
    "DEFAULT_LIVE_APP_PORT",
    "DEFAULT_LOG_PATH",
    "DEFAULT_PID_PATH",
    "RunnableAppSpec",
    "SharedVerifierAppSession",
    "build_burp_and_curl_evidence",
    "detect_runnable_http_app",
]
