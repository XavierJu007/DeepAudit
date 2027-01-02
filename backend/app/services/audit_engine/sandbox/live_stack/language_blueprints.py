"""Framework/language stack blueprint detection for Java, Go, Python, Node, and PHP."""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from contextlib import suppress
from pathlib import Path
from typing import Any

from . import _ls_attr
from .models_and_helpers import (
    _DRUID_PASS_RE,
    _DRUID_USER_RE,
    _GO_IMPORT_C_RE,
    _GO_VIPER_ENV_PREFIX_RE,
    _GO_VIPER_KEY_PATTERNS,
    _JDBC_MYSQL_DB_RE,
    _JDBC_PG_DB_RE,
    _MAX_MANIFEST_BYTES,
    _NODE_ORM_HINT_FILES,
    _NODE_ORM_MYSQL_RE,
    _NODE_ORM_PG_RE,
    _PY_APP_RUN_RE,
    _PY_CREATE_APP_RE,
    _PY_DIST_TO_IMPORT,
    _PY_FACTORY_RUN_RE,
    _PY_MISSING_MOD_TO_PACKAGE,
    _PY_MODULE_NAME_RE,
    _PY_MYSQL_DEP_RE,
    _PY_PG_DEP_RE,
    _PY_REDIS_DEP_RE,
    _PY_REQ_NAME_RE,
    _PY_SKIP_FILES,
    _PY_SKIP_SCAN_DIRS,
    _PY_TOPLEVEL_APP_RE,
    _PY_TOPLEVEL_FACTORY_ASSIGN_RE,
    _PY_TOPLEVEL_FW_RE,
    _PY_UVICORN_RUN_RE,
    _PY_UVICORN_RUN_TARGET_RE,
    _SAFE_DB_NAME_RE,
    _SAFE_GO_PKG_RE,
    _SAFE_NODE_ENTRY_RE,
    _SAFE_PY_ENTRYPOINT_RE,
    _SAFE_VIPER_PREFIX_RE,
    _SKIP_SCAN_DIRS,
    DEFAULT_APP_PORT,
    DEFAULT_BASE_SANDBOX_IMAGE,
    DEFAULT_JVM_GO_SANDBOX_IMAGE,
    DEFAULT_MAVEN_BUILD_IMAGE,
    StackBlueprint,
    _collect_spring_configs,
    _collect_sql_init_files,
    _extract_framework_runtime_overrides,
    _has_symlink_component,
    _safe_read_text,
    _safe_rel_posix,
    discover_safe_sql_seeds,
)


def _detect_java_blueprint(root: Path) -> StackBlueprint | None:
    pom_path = root / "pom.xml"
    gradle_path = (
        root / "build.gradle"
        if (root / "build.gradle").is_file() and (not (root / "build.gradle").is_symlink())
        else root / "build.gradle.kts"
    )
    has_pom = pom_path.is_file() and (not pom_path.is_symlink())
    has_gradle = gradle_path.is_file() and (not gradle_path.is_symlink())
    if not (has_pom or has_gradle):
        return None
    manifests: list[str] = []
    corpus_parts: list[str] = []
    if has_pom:
        manifests.append("pom.xml")
        corpus_parts.append(_ls_attr("_safe_read_text", _safe_read_text)(pom_path))
        for child in sorted(root.iterdir(), key=lambda p: p.name):
            if (
                child.is_symlink()
                or not child.is_dir()
                or child.name in _ls_attr("_SKIP_SCAN_DIRS", _SKIP_SCAN_DIRS)
            ):
                continue
            sub_pom = child / "pom.xml"
            if sub_pom.is_file() and (not sub_pom.is_symlink()):
                rel = _ls_attr("_safe_rel_posix", _safe_rel_posix)(root, sub_pom)
                if rel:
                    manifests.append(rel)
                    corpus_parts.append(_ls_attr("_safe_read_text", _safe_read_text)(sub_pom))
    else:
        manifests.append(gradle_path.name)
        corpus_parts.append(_ls_attr("_safe_read_text", _safe_read_text)(gradle_path))
    spring_configs = _ls_attr("_collect_spring_configs", _collect_spring_configs)(root)
    for rel, text in spring_configs:
        manifests.append(rel)
        corpus_parts.append(text)
    corpus = "\n".join(corpus_parts)
    lower_corpus = corpus.lower()
    is_ruoyi = (
        "com.ruoyi" in lower_corpus
        or "ruoyi-admin" in lower_corpus
        or bool(_ls_attr("re", re).search("^\\s*ruoyi\\s*:", corpus, _ls_attr("re", re).M))
    )
    is_spring_boot = "spring-boot" in lower_corpus or "org.springframework.boot" in lower_corpus
    if is_ruoyi:
        framework = "ruoyi_spring_boot"
    elif is_spring_boot:
        framework = "spring_boot"
    else:
        framework = "java_maven" if has_pom else "java_gradle"
    needs_mysql = any(
        tok in lower_corpus
        for tok in (
            "jdbc:mysql://",
            "mysql-connector",
            "com.mysql",
            "helperdialect: mysql",
            "com.mysql.cj.jdbc.driver",
        )
    )
    needs_postgres = any(
        tok in lower_corpus for tok in ("jdbc:postgresql://", "org.postgresql", "postgresql")
    )
    needs_redis = any(
        tok in lower_corpus
        for tok in (
            "spring-boot-starter-data-redis",
            "spring.data.redis",
            "spring.redis",
            "redisson",
            "jedis",
            "lettuce",
        )
    )
    db_name = "ry" if is_ruoyi else "app"
    if needs_mysql:
        if match := _ls_attr("_JDBC_MYSQL_DB_RE", _JDBC_MYSQL_DB_RE).search(corpus):
            candidate = match.group(1).replace("-", "_")
            if _ls_attr("_SAFE_DB_NAME_RE", _SAFE_DB_NAME_RE).match(candidate):
                db_name = candidate
    elif needs_postgres:
        if match := _ls_attr("_JDBC_PG_DB_RE", _JDBC_PG_DB_RE).search(corpus):
            candidate = match.group(1).replace("-", "_")
            if _ls_attr("_SAFE_DB_NAME_RE", _SAFE_DB_NAME_RE).match(candidate):
                db_name = candidate
    sql_init_files = _ls_attr("_collect_sql_init_files", _collect_sql_init_files)(root)
    hints: list[str] = []
    if is_ruoyi:
        hints.append("RuoYi default seed accounts in SQL init (admin/admin123, ry/admin123)")
        if "captchaenabled: true" in lower_corpus:
            hints.append("captchaEnabled=true on /login")
    druid_u = _ls_attr("_DRUID_USER_RE", _DRUID_USER_RE).search(corpus)
    druid_p = _ls_attr("_DRUID_PASS_RE", _DRUID_PASS_RE).search(corpus)
    if druid_u and druid_p:
        hints.append(f"Druid console configured at /druid ({druid_u.group(1)}/{druid_p.group(1)})")
    build_image = (
        _ls_attr("DEFAULT_MAVEN_BUILD_IMAGE", DEFAULT_MAVEN_BUILD_IMAGE)
        if has_pom
        else _ls_attr("DEFAULT_JVM_GO_SANDBOX_IMAGE", DEFAULT_JVM_GO_SANDBOX_IMAGE)
    )
    build_cmd = (
        ["mvn", "-B", "-q", "-DskipTests", "package"]
        if has_pom
        else ["./gradlew", "--no-daemon", "bootJar", "-x", "test"]
    )
    run_cmd = [
        "java",
        "-Xmx640m",
        "-Djava.io.tmpdir=/tmp",
        "-jar",
        "/workspace/app.jar",
        f"--server.port={_ls_attr('DEFAULT_APP_PORT', DEFAULT_APP_PORT)}",
    ]
    if is_ruoyi:
        run_cmd.extend(["--ruoyi.profile=/tmp/ruoyi-upload", "--logging.file.path=/tmp/logs"])
    health_paths = (
        ["/login", "/actuator/health", "/"]
        if is_ruoyi
        else ["/actuator/health", "/health", "/login", "/"]
    )
    return _ls_attr("StackBlueprint", StackBlueprint)(
        language="java",
        framework=framework,
        needs_mysql=needs_mysql,
        needs_postgres=needs_postgres,
        needs_redis=needs_redis,
        sql_init_files=sql_init_files,
        app_port=_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT),
        health_paths=health_paths,
        build_cmd=build_cmd,
        run_cmd=run_cmd,
        image=_ls_attr("DEFAULT_JVM_GO_SANDBOX_IMAGE", DEFAULT_JVM_GO_SANDBOX_IMAGE),
        build_image=build_image,
        seed_credentials_hint="; ".join(hints) if hints else None,
        db_name=db_name,
        is_ruoyi=is_ruoyi,
        detected_manifests=manifests,
    )


def _find_go_main_package(root: Path) -> str | None:
    cmd_dir = root / "cmd"
    if cmd_dir.is_dir() and (not cmd_dir.is_symlink()):
        preferred = cmd_dir / "server" / "main.go"
        if preferred.is_file() and (not preferred.is_symlink()):
            return "./cmd/server"
        for sub in sorted(cmd_dir.iterdir(), key=lambda p: p.name):
            if sub.is_symlink() or not sub.is_dir():
                continue
            main_go = sub / "main.go"
            if main_go.is_file() and (not main_go.is_symlink()):
                pkg = f"./cmd/{sub.name}"
                if _ls_attr("_SAFE_GO_PKG_RE", _SAFE_GO_PKG_RE).match(pkg):
                    return pkg
    root_main = root / "main.go"
    if root_main.is_file() and (not root_main.is_symlink()):
        return "."
    return None


def _parse_go_mod_requires_and_replaces(gomod_text: str) -> tuple[set[str], set[str]]:
    """Return (required_modules, locally_replaced_modules) from a go.mod file."""
    required: set[str] = set()
    local_replaced: set[str] = set()
    block: str | None = None
    for raw_line in gomod_text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if block is not None:
            if line == ")":
                block = None
                continue
            target_block = block
        else:
            if line.startswith("require ("):
                block = "require"
                continue
            if line.startswith("replace ("):
                block = "replace"
                continue
            if line.startswith("require "):
                line = line[len("require ") :].strip()
                target_block = "require"
            elif line.startswith("replace "):
                line = line[len("replace ") :].strip()
                target_block = "replace"
            else:
                continue
        if target_block == "require":
            parts = line.split()
            if parts:
                required.add(parts[0])
        elif target_block == "replace" and "=>" in line:
            lhs, rhs = line.split("=>", 1)
            lhs_mod = lhs.strip().split()[0] if lhs.strip() else ""
            rhs_target = rhs.strip().split()[0] if rhs.strip() else ""
            if lhs_mod and rhs_target.startswith(("./", "../", "/")):
                local_replaced.add(lhs_mod)
    return required, local_replaced


def _go_mod_has_external_requires(root: Path, gomod_text: str) -> bool:
    if (root / "vendor" / "modules.txt").is_file() and (
        not (root / "vendor" / "modules.txt").is_symlink()
    ):
        return False
    required, local_replaced = _ls_attr(
        "_parse_go_mod_requires_and_replaces", _parse_go_mod_requires_and_replaces
    )(gomod_text)
    return bool(required - local_replaced)


def _go_mod_requires_cgo(root: Path, gomod_text: str) -> bool:
    if "github.com/mattn/go-sqlite3" in gomod_text.lower():
        return True
    for go_file in sorted(root.rglob("*.go"))[:40]:
        if any(
            part in _ls_attr("_SKIP_SCAN_DIRS", _SKIP_SCAN_DIRS)
            for part in go_file.relative_to(root).parts
        ):
            continue
        text = _ls_attr("_safe_read_text", _safe_read_text)(go_file, max_bytes=32768)
        if _ls_attr("_GO_IMPORT_C_RE", _GO_IMPORT_C_RE).search(text):
            return True
    return False


def _extract_go_viper_env(root: Path, *, app_port: int) -> dict[str, str]:
    """Generically detect Cobra/Viper ``SetEnvPrefix`` and wire referenced port/data/mode env vars."""
    try:
        root_resolved = root.resolve(strict=True)
    except OSError:
        return {}
    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add(path: Path) -> None:
        if len(candidates) >= 20 or path.is_symlink() or (not path.is_file()):
            return
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            return
        if not resolved.is_relative_to(root_resolved) or resolved in seen:
            return
        low = path.name.lower()
        if not low.endswith(".go") or low.endswith("_test.go"):
            return
        seen.add(resolved)
        candidates.append(path)

    _add(root / "main.go")
    cmd_dir = root / "cmd"
    if cmd_dir.is_dir() and (not cmd_dir.is_symlink()):
        for entry in sorted(cmd_dir.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or entry.name in _ls_attr("_SKIP_SCAN_DIRS", _SKIP_SCAN_DIRS):
                continue
            if entry.is_file():
                _add(entry)
            elif entry.is_dir():
                for sub in sorted(entry.iterdir(), key=lambda p: p.name):
                    if sub.is_file():
                        _add(sub)
    if not candidates:
        return {}
    chunks: list[str] = []
    for path in candidates:
        text = _ls_attr("_safe_read_text", _safe_read_text)(path, max_bytes=32768)
        if not text:
            continue
        code_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("//")]
        chunks.append("\n".join(code_lines))
    corpus = "\n".join(chunks)
    if not corpus:
        return {}
    prefix: str | None = None
    for match in _ls_attr("_GO_VIPER_ENV_PREFIX_RE", _GO_VIPER_ENV_PREFIX_RE).finditer(corpus):
        raw_prefix = match.group(1) if match.group(1) is not None else match.group(2)
        if raw_prefix and _ls_attr("_SAFE_VIPER_PREFIX_RE", _SAFE_VIPER_PREFIX_RE).fullmatch(
            raw_prefix
        ):
            prefix = raw_prefix.upper()
            break
    if prefix is None:
        return {}
    defaults = {"PORT": str(app_port), "DATA": "/tmp/data", "MODE": "demo"}
    env: dict[str, str] = {}
    for suffix, pattern in _ls_attr("_GO_VIPER_KEY_PATTERNS", _GO_VIPER_KEY_PATTERNS):
        if pattern.search(corpus):
            env[f"{prefix}_{suffix}"] = defaults[suffix]
    return env


def _detect_go_blueprint(root: Path) -> StackBlueprint | None:
    gomod = root / "go.mod"
    if gomod.is_symlink() or not gomod.is_file():
        return None
    gomod_text = _ls_attr("_safe_read_text", _safe_read_text)(gomod)
    if not gomod_text:
        return None
    main_pkg = _ls_attr("_find_go_main_package", _find_go_main_package)(root)
    if main_pkg is None or not _ls_attr("_SAFE_GO_PKG_RE", _SAFE_GO_PKG_RE).match(main_pkg):
        return None
    lower_mod = gomod_text.lower()
    frameworks: list[str] = []
    if "labstack/echo" in lower_mod:
        frameworks.append("echo")
    if "go-chi/chi" in lower_mod:
        frameworks.append("chi")
    if "gin-gonic/gin" in lower_mod:
        frameworks.append("gin")
    if "gofiber/fiber" in lower_mod:
        frameworks.append("fiber")
    framework = "+".join(frameworks) if frameworks else "go_http"
    needs_mysql = any(tok in lower_mod for tok in ("go-sql-driver/mysql", "gorm.io/driver/mysql"))
    needs_postgres = any(
        tok in lower_mod for tok in ("github.com/lib/pq", "jackc/pgx", "gorm.io/driver/postgres")
    )
    needs_redis = any(tok in lower_mod for tok in ("go-redis", "gomodule/redigo"))
    app_env: dict[str, str] = {
        "PORT": str(_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT)),
        "DATA_DIR": "/tmp/data",
    }
    app_env.update(
        _ls_attr("_extract_go_viper_env", _extract_go_viper_env)(
            root, app_port=_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT)
        )
    )
    seed_hint: str | None = None
    go_corpus_chunks: list[str] = []
    for go_file in sorted(root.rglob("*.go"))[:30]:
        if any(
            part in _ls_attr("_SKIP_SCAN_DIRS", _SKIP_SCAN_DIRS)
            for part in go_file.relative_to(root).parts
        ):
            continue
        go_corpus_chunks.append(
            _ls_attr("_safe_read_text", _safe_read_text)(go_file, max_bytes=32768)
        )
    go_corpus = "\n".join(go_corpus_chunks)
    if "EXPORT_DIR" in go_corpus:
        app_env["EXPORT_DIR"] = "/tmp/exports"
    if "ARTIFACT_DIR" in go_corpus:
        app_env["ARTIFACT_DIR"] = "/tmp/artifacts"
    if "DB_PATH" in go_corpus:
        app_env["DB_PATH"] = "/tmp/app.db"
    if "ENTERPRISE_API_TOKEN" in go_corpus:
        seed_hint = "Requires X-API-Token header matching per-run ENTERPRISE_API_TOKEN"
    health_paths = ["/healthz", "/health", "/api/v1/orders/search", "/"]
    return _ls_attr("StackBlueprint", StackBlueprint)(
        language="go",
        framework=framework,
        needs_mysql=needs_mysql,
        needs_postgres=needs_postgres,
        needs_redis=needs_redis,
        sql_init_files=_ls_attr("_collect_sql_init_files", _collect_sql_init_files)(root),
        app_port=_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT),
        health_paths=health_paths,
        build_cmd=["go", "build", "-o", "/var/tmp/server", main_pkg],
        run_cmd=["/var/tmp/server"],
        image=_ls_attr("DEFAULT_JVM_GO_SANDBOX_IMAGE", DEFAULT_JVM_GO_SANDBOX_IMAGE),
        build_image=_ls_attr("DEFAULT_JVM_GO_SANDBOX_IMAGE", DEFAULT_JVM_GO_SANDBOX_IMAGE),
        seed_credentials_hint=seed_hint,
        app_env=app_env,
        detected_manifests=["go.mod"],
    )


_PY_DECORATOR_ROUTE_METHODS: frozenset[str] = frozenset(
    {"route", "get", "post", "put", "delete", "patch", "options", "head"}
)


_PY_ROUTE_METHODS: frozenset[str] = _PY_DECORATOR_ROUTE_METHODS | frozenset(
    {"register_blueprint", "include_router", "add_url_rule"}
)


_PY_CLI_SERVER_LIBS: frozenset[str] = frozenset(
    {"eventlet", "waitress", "gevent", "werkzeug", "uvicorn"}
)


_PY_NON_HTTP_RUN_RECEIVERS: frozenset[str] = frozenset(
    {
        "subprocess",
        "asyncio",
        "trio",
        "anyio",
        "pytest",
        "unittest",
        "re",
        "os",
        "sys",
        "pathlib",
        "logging",
        "threading",
        "multiprocessing",
    }
)


_SAFE_PY_SCRIPT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\.py$")


def _infer_python_framework(text: str) -> str | None:
    low = text.lower()
    if "fastapi" in low or "uvicorn" in low:
        return "fastapi"
    if "starlette" in low:
        return "starlette"
    if "flask" in low:
        return "flask"
    return None


def _call_registers_python_route(node: ast.Call, attr: str) -> bool:
    func = node.func
    if isinstance(func, _ls_attr("ast", ast).Attribute):
        if isinstance(func.value, _ls_attr("ast", ast).Name) and func.value.id == attr:
            if func.attr in _ls_attr("_PY_ROUTE_METHODS", _PY_ROUTE_METHODS):
                return True
        if func.attr == "add_resource":
            return True
    return False


def _decorator_registers_python_route(dec: ast.expr, attr: str) -> bool:
    if isinstance(dec, _ls_attr("ast", ast).Call):
        return _ls_attr("_call_registers_python_route", _call_registers_python_route)(dec, attr)
    if isinstance(dec, _ls_attr("ast", ast).Attribute):
        return (
            isinstance(dec.value, _ls_attr("ast", ast).Name)
            and dec.value.id == attr
            and (dec.attr in _ls_attr("_PY_DECORATOR_ROUTE_METHODS", _PY_DECORATOR_ROUTE_METHODS))
        )
    return False


def _stmts_register_python_route(stmts: list[ast.stmt], attr: str, *, include_defs: bool) -> bool:
    for stmt in stmts:
        if isinstance(
            stmt,
            (
                _ls_attr("ast", ast).FunctionDef,
                _ls_attr("ast", ast).AsyncFunctionDef,
                _ls_attr("ast", ast).ClassDef,
            ),
        ):
            if any(
                _ls_attr("_decorator_registers_python_route", _decorator_registers_python_route)(
                    d, attr
                )
                for d in stmt.decorator_list
            ):
                return True
            if include_defs and _ls_attr(
                "_stmts_register_python_route", _stmts_register_python_route
            )(stmt.body, attr, include_defs=True):
                return True
        elif isinstance(stmt, _ls_attr("ast", ast).If):
            if _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
                stmt.body, attr, include_defs=include_defs
            ):
                return True
            if _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
                stmt.orelse, attr, include_defs=include_defs
            ):
                return True
        elif isinstance(stmt, _ls_attr("ast", ast).Try):
            if _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
                stmt.body, attr, include_defs=include_defs
            ):
                return True
            if any(
                _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
                    h.body, attr, include_defs=include_defs
                )
                for h in stmt.handlers
            ):
                return True
            if _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
                stmt.orelse, attr, include_defs=include_defs
            ):
                return True
            if _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
                stmt.finalbody, attr, include_defs=include_defs
            ):
                return True
        elif isinstance(stmt, (_ls_attr("ast", ast).With, _ls_attr("ast", ast).AsyncWith)):
            if _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
                stmt.body, attr, include_defs=include_defs
            ):
                return True
        elif isinstance(
            stmt,
            (
                _ls_attr("ast", ast).Expr,
                _ls_attr("ast", ast).Assign,
                _ls_attr("ast", ast).AnnAssign,
                _ls_attr("ast", ast).AugAssign,
                _ls_attr("ast", ast).Return,
            ),
        ):
            if stmt.value is not None and any(
                isinstance(sub, _ls_attr("ast", ast).Call)
                and _ls_attr("_call_registers_python_route", _call_registers_python_route)(
                    sub, attr
                )
                for sub in _ls_attr("ast", ast).walk(stmt.value)
            ):
                return True
    return False


def _python_app_has_deferred_routes(text: str, attr: str) -> bool:
    """Return True iff ``attr`` has no top-level routes and >=1 function registers routes on it."""
    try:
        tree = _ls_attr("ast", ast).parse(text)
    except SyntaxError:
        return False
    if _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
        tree.body, attr, include_defs=False
    ):
        return False
    return any(
        isinstance(node, (_ls_attr("ast", ast).FunctionDef, _ls_attr("ast", ast).AsyncFunctionDef))
        and _ls_attr("_stmts_register_python_route", _stmts_register_python_route)(
            node.body, attr, include_defs=True
        )
        for node in _ls_attr("ast", ast).walk(tree)
    )


def _match_python_file_entrypoint(
    text: str, module_name: str
) -> tuple[int, str, str | None] | None:
    """Score a Python source file for ASGI/WSGI entrypoint patterns (lower priority number wins)."""
    if match := _ls_attr("_PY_TOPLEVEL_FW_RE", _PY_TOPLEVEL_FW_RE).search(text):
        attr, fw_class = (match.group(1), match.group(2).lower())
        entry = f"{module_name}:{attr}"
        if _ls_attr("_SAFE_PY_ENTRYPOINT_RE", _SAFE_PY_ENTRYPOINT_RE).match(entry):
            prio = (
                5
                if _ls_attr("_python_app_has_deferred_routes", _python_app_has_deferred_routes)(
                    text, attr
                )
                else 1
            )
            return (prio, entry, fw_class)
    if match := _ls_attr("_PY_TOPLEVEL_FACTORY_ASSIGN_RE", _PY_TOPLEVEL_FACTORY_ASSIGN_RE).search(
        text
    ):
        attr = match.group(1)
        entry = f"{module_name}:{attr}"
        if _ls_attr("_SAFE_PY_ENTRYPOINT_RE", _SAFE_PY_ENTRYPOINT_RE).match(entry):
            return (1, entry, _ls_attr("_infer_python_framework", _infer_python_framework)(text))
    if _ls_attr("_PY_CREATE_APP_RE", _PY_CREATE_APP_RE).search(text):
        entry = f"{module_name}:create_app"
        if _ls_attr("_SAFE_PY_ENTRYPOINT_RE", _SAFE_PY_ENTRYPOINT_RE).match(entry):
            return (2, entry, _ls_attr("_infer_python_framework", _infer_python_framework)(text))
    if match := _ls_attr("_PY_UVICORN_RUN_TARGET_RE", _PY_UVICORN_RUN_TARGET_RE).search(text):
        target = match.group(1)
        if _ls_attr("_SAFE_PY_ENTRYPOINT_RE", _SAFE_PY_ENTRYPOINT_RE).match(target):
            return (3, target, "fastapi")
    if _ls_attr("_PY_UVICORN_RUN_RE", _PY_UVICORN_RUN_RE).search(text):
        app_match = _ls_attr("_PY_TOPLEVEL_APP_RE", _PY_TOPLEVEL_APP_RE).search(text)
        attr = app_match.group(1) if app_match else "app"
        entry = f"{module_name}:{attr}"
        if _ls_attr("_SAFE_PY_ENTRYPOINT_RE", _SAFE_PY_ENTRYPOINT_RE).match(entry):
            return (3, entry, "fastapi")
    if _ls_attr("_PY_APP_RUN_RE", _PY_APP_RUN_RE).search(text) or _ls_attr(
        "_PY_FACTORY_RUN_RE", _PY_FACTORY_RUN_RE
    ).search(text):
        if _ls_attr("_PY_FACTORY_RUN_RE", _PY_FACTORY_RUN_RE).search(text) and (
            not _ls_attr("_PY_TOPLEVEL_APP_RE", _PY_TOPLEVEL_APP_RE).search(text)
        ):
            entry = f"{module_name}:create_app"
        else:
            app_match = _ls_attr("_PY_TOPLEVEL_APP_RE", _PY_TOPLEVEL_APP_RE).search(text)
            attr = app_match.group(1) if app_match else "app"
            entry = f"{module_name}:{attr}"
        if _ls_attr("_SAFE_PY_ENTRYPOINT_RE", _SAFE_PY_ENTRYPOINT_RE).match(entry):
            return (
                3,
                entry,
                _ls_attr("_infer_python_framework", _infer_python_framework)(text) or "flask",
            )
    if app_match := _ls_attr("_PY_TOPLEVEL_APP_RE", _PY_TOPLEVEL_APP_RE).search(text):
        entry = f"{module_name}:{app_match.group(1)}"
        if _ls_attr("_SAFE_PY_ENTRYPOINT_RE", _SAFE_PY_ENTRYPOINT_RE).match(entry):
            return (4, entry, _ls_attr("_infer_python_framework", _infer_python_framework)(text))
    return None


def _iter_python_entrypoint_candidates(root: Path) -> list[tuple[Path, str]]:
    """Yield preferred entrypoints first, then root-level and 1-level package .py files."""
    try:
        root_resolved = root.resolve(strict=True)
    except OSError:
        return []
    seen: set[Path] = set()
    candidates: list[tuple[Path, str]] = []

    def _add(fpath: Path, module_name: str) -> None:
        if len(candidates) >= 64:
            return
        if fpath.is_symlink() or not fpath.is_file():
            return
        try:
            resolved = fpath.resolve(strict=True)
        except OSError:
            return
        if not resolved.is_relative_to(root_resolved) or resolved in seen:
            return
        seen.add(resolved)
        candidates.append((fpath, module_name))

    preferred = [
        ("app/main.py", "app.main"),
        ("main.py", "main"),
        ("app/app.py", "app.app"),
        ("app.py", "app"),
        ("server.py", "server"),
        ("src/app/main.py", "src.app.main"),
        ("asgi.py", "asgi"),
        ("wsgi.py", "wsgi"),
    ]
    for rel_path, module_name in preferred:
        _add(root / rel_path, module_name)
    for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.suffix != ".py":
            continue
        low = entry.name.lower()
        if (
            low in _ls_attr("_PY_SKIP_FILES", _PY_SKIP_FILES)
            or low.startswith("test_")
            or low.endswith("_test.py")
        ):
            continue
        stem = entry.stem
        if not stem.isidentifier():
            continue
        _add(entry, stem)
    for subdir in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if subdir.is_symlink() or not subdir.is_dir():
            continue
        if (
            subdir.name in _ls_attr("_PY_SKIP_SCAN_DIRS", _PY_SKIP_SCAN_DIRS)
            or subdir.name.startswith(".")
            or (not subdir.name.isidentifier())
        ):
            continue
        for entry in sorted(subdir.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.suffix != ".py":
                continue
            low = entry.name.lower()
            if (
                low in _ls_attr("_PY_SKIP_FILES", _PY_SKIP_FILES)
                or low == "__init__.py"
                or low.startswith("test_")
                or low.endswith("_test.py")
            ):
                continue
            stem = entry.stem
            if not stem.isidentifier():
                continue
            _add(entry, f"{subdir.name}.{stem}")
    return candidates


def _find_python_entrypoint_scored(root: Path) -> tuple[str | None, str | None, int | None]:
    """Return (asgi_or_wsgi_entrypoint, detected_framework_hint, priority)."""
    best: tuple[int, str, str | None] | None = None
    for fpath, module_name in _ls_attr(
        "_iter_python_entrypoint_candidates", _iter_python_entrypoint_candidates
    )(root):
        text = _ls_attr("_safe_read_text", _safe_read_text)(
            fpath, max_bytes=_ls_attr("_MAX_MANIFEST_BYTES", _MAX_MANIFEST_BYTES)
        )
        if not text:
            continue
        hit = _ls_attr("_match_python_file_entrypoint", _match_python_file_entrypoint)(
            text, module_name
        )
        if hit is None:
            continue
        if hit[0] == 1:
            return (hit[1], hit[2], hit[0])
        if best is None or hit[0] < best[0]:
            best = hit
    if best is not None:
        return (best[1], best[2], best[0])
    return (None, None, None)


def _find_python_entrypoint(root: Path) -> tuple[str | None, str | None]:
    """Return (asgi_or_wsgi_entrypoint, detected_framework_hint)."""
    entry, fw, _prio = _ls_attr("_find_python_entrypoint_scored", _find_python_entrypoint_scored)(
        root
    )
    return (entry, fw)


def _build_python_import_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in _ls_attr("ast", ast).walk(tree):
        if isinstance(node, _ls_attr("ast", ast).Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                target = alias.name if alias.asname else alias.name.split(".", 1)[0]
                aliases[local] = target
        elif isinstance(node, _ls_attr("ast", ast).ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def _resolve_dotted_call(func: ast.expr, aliases: dict[str, str]) -> str | None:
    parts: list[str] = []
    cur: ast.expr = func
    while isinstance(cur, _ls_attr("ast", ast).Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, _ls_attr("ast", ast).Name):
        return None
    parts.append(cur.id)
    parts.reverse()
    head = aliases.get(parts[0], parts[0])
    if len(parts) == 1:
        return head
    return ".".join([head, *parts[1:]])


def _parse_getopt_shortopts(shortopts: str) -> dict[str, bool]:
    """Parse getopt short option string into {opt_char: takes_arg}."""
    parsed: dict[str, bool] = {}
    idx = 0
    n = len(shortopts)
    while idx < n:
        ch = shortopts[idx]
        if idx == 0 and ch in {":", "+", "-"}:
            idx += 1
            continue
        if ch == ":":
            idx += 1
            continue
        takes_arg = idx + 1 < n and shortopts[idx + 1] == ":"
        parsed[ch] = takes_arg
        idx += 2 if takes_arg else 1
    return parsed


def _iter_module_level_calls(stmts: list[ast.stmt]) -> list[ast.Call]:
    calls: list[ast.Call] = []
    for stmt in stmts:
        if isinstance(
            stmt,
            (
                _ls_attr("ast", ast).FunctionDef,
                _ls_attr("ast", ast).AsyncFunctionDef,
                _ls_attr("ast", ast).ClassDef,
            ),
        ):
            continue
        if isinstance(stmt, _ls_attr("ast", ast).If):
            calls.extend(_ls_attr("_iter_module_level_calls", _iter_module_level_calls)(stmt.body))
            calls.extend(
                _ls_attr("_iter_module_level_calls", _iter_module_level_calls)(stmt.orelse)
            )
        elif isinstance(stmt, _ls_attr("ast", ast).Try):
            calls.extend(_ls_attr("_iter_module_level_calls", _iter_module_level_calls)(stmt.body))
            for handler in stmt.handlers:
                calls.extend(
                    _ls_attr("_iter_module_level_calls", _iter_module_level_calls)(handler.body)
                )
            calls.extend(
                _ls_attr("_iter_module_level_calls", _iter_module_level_calls)(stmt.orelse)
            )
            calls.extend(
                _ls_attr("_iter_module_level_calls", _iter_module_level_calls)(stmt.finalbody)
            )
        elif isinstance(stmt, (_ls_attr("ast", ast).With, _ls_attr("ast", ast).AsyncWith)):
            calls.extend(_ls_attr("_iter_module_level_calls", _iter_module_level_calls)(stmt.body))
        else:
            calls.extend(
                n
                for n in _ls_attr("ast", ast).walk(stmt)
                if isinstance(n, _ls_attr("ast", ast).Call)
            )
    return calls


def _inspect_python_cli_server(
    target_tree: ast.Module, target_text: str
) -> tuple[bool, list[str], list[str]]:
    """Inspect a main() module via AST for HTTP server calls and safe CLI flags."""
    aliases = _ls_attr("_build_python_import_aliases", _build_python_import_aliases)(target_tree)
    has_server = False
    extra_modules: set[str] = set()
    short_opts: dict[str, bool] = {}
    argparse_flags: set[str] = set()
    for node in _ls_attr("ast", ast).walk(target_tree):
        if not isinstance(node, _ls_attr("ast", ast).Call):
            continue
        resolved = _ls_attr("_resolve_dotted_call", _resolve_dotted_call)(node.func, aliases)
        if resolved is not None:
            if resolved == "eventlet.wsgi.server" or resolved.endswith(".eventlet.wsgi.server"):
                has_server = True
                extra_modules.add("eventlet")
            elif resolved == "waitress.serve" or resolved.endswith(".waitress.serve"):
                has_server = True
                extra_modules.add("waitress")
            elif resolved == "gevent.pywsgi" or resolved.startswith("gevent.pywsgi."):
                has_server = True
                extra_modules.add("gevent")
            elif resolved == "run_simple" or resolved.endswith(".run_simple"):
                has_server = True
                extra_modules.add("werkzeug")
            elif resolved == "make_server" or resolved.endswith(".make_server"):
                has_server = True
            elif resolved == "uvicorn.run" or resolved.endswith(".uvicorn.run"):
                has_server = True
                extra_modules.add("uvicorn")
            elif (
                isinstance(node.func, _ls_attr("ast", ast).Attribute)
                and node.func.attr == "run"
                and (
                    resolved.split(".", 1)[0]
                    not in _ls_attr("_PY_NON_HTTP_RUN_RECEIVERS", _PY_NON_HTTP_RUN_RECEIVERS)
                )
            ):
                has_server = True
            if resolved in {"getopt", "gnu_getopt", "getopt.getopt", "getopt.gnu_getopt"}:
                opt_node: ast.expr | None = node.args[1] if len(node.args) >= 2 else None
                if opt_node is None:
                    for kw in node.keywords:
                        if kw.arg == "shortopts":
                            opt_node = kw.value
                            break
                if isinstance(opt_node, _ls_attr("ast", ast).Constant) and isinstance(
                    opt_node.value, str
                ):
                    short_opts.update(
                        _ls_attr("_parse_getopt_shortopts", _parse_getopt_shortopts)(opt_node.value)
                    )
        elif isinstance(node.func, _ls_attr("ast", ast).Attribute) and node.func.attr == "run":
            has_server = True
        if (
            isinstance(node.func, _ls_attr("ast", ast).Attribute)
            and node.func.attr == "add_argument"
        ):
            takes_single_value = True
            for kw in node.keywords:
                if (
                    kw.arg == "action"
                    and isinstance(kw.value, _ls_attr("ast", ast).Constant)
                    and (
                        kw.value.value
                        in {"store_true", "store_false", "store_const", "count", "help", "version"}
                    )
                ):
                    takes_single_value = False
                    break
                if (
                    kw.arg == "nargs"
                    and isinstance(kw.value, _ls_attr("ast", ast).Constant)
                    and (kw.value.value in {0, "?"})
                ):
                    takes_single_value = False
                    break
            if takes_single_value:
                for arg in node.args:
                    if isinstance(arg, _ls_attr("ast", ast).Constant) and isinstance(
                        arg.value, str
                    ):
                        argparse_flags.add(arg.value)
    if not has_server:
        return (False, [], [])
    cli_args: list[str] = []
    has_port = False
    has_host = False
    target_low = target_text.lower()
    if short_opts:
        if short_opts.get("d") is True and any(
            k in target_low for k in ("datastore", "data_dir", "datadir")
        ):
            cli_args.extend(["-d", "/tmp/datastore"])
        if short_opts.get("C") is False and any(
            k in target_low for k in ("create", "mkdir", "makedirs")
        ):
            cli_args.append("-C")
        if short_opts.get("h") is True:
            cli_args.extend(["-h", "0.0.0.0"])
            has_host = True
        if short_opts.get("p") is True:
            cli_args.extend(["-p", str(_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT))])
            has_port = True
    if not has_host and "--host" in argparse_flags:
        cli_args.extend(["--host", "0.0.0.0"])
    if not has_port and "--port" in argparse_flags:
        cli_args.extend(["--port", str(_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT))])
    return (True, cli_args, sorted(extra_modules))


def _has_top_level_main_def(tree: ast.Module) -> bool:
    return any(
        isinstance(stmt, (_ls_attr("ast", ast).FunctionDef, _ls_attr("ast", ast).AsyncFunctionDef))
        and stmt.name == "main"
        for stmt in tree.body
    )


def _find_python_cli_server_entrypoint(root: Path) -> tuple[list[str], str, list[str]] | None:
    """Discover a safe root-level Python CLI server launcher strictly via AST."""
    try:
        root_resolved = root.resolve(strict=True)
    except OSError:
        return None
    for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.suffix != ".py":
            continue
        low = entry.name.lower()
        if (
            low in _ls_attr("_PY_SKIP_FILES", _PY_SKIP_FILES)
            or low.startswith("test_")
            or low.endswith("_test.py")
        ):
            continue
        script_rel = entry.name
        if not _ls_attr("_SAFE_PY_SCRIPT_RE", _SAFE_PY_SCRIPT_RE).match(script_rel):
            continue
        try:
            resolved = entry.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_relative_to(root_resolved):
            continue
        script_text = _ls_attr("_safe_read_text", _safe_read_text)(
            entry, max_bytes=_ls_attr("_MAX_MANIFEST_BYTES", _MAX_MANIFEST_BYTES)
        )
        if not script_text:
            continue
        try:
            script_tree = _ls_attr("ast", ast).parse(script_text)
        except SyntaxError:
            continue
        aliases = _ls_attr("_build_python_import_aliases", _build_python_import_aliases)(
            script_tree
        )
        mod_calls = _ls_attr("_iter_module_level_calls", _iter_module_level_calls)(script_tree.body)
        target_text: str | None = None
        target_tree: ast.Module | None = None
        for call in mod_calls:
            dotted = _ls_attr("_resolve_dotted_call", _resolve_dotted_call)(call.func, aliases)
            if not dotted or not dotted.endswith(".main"):
                continue
            pkg_name = dotted.rsplit(".", 1)[0]
            if not pkg_name.isidentifier():
                continue
            pkg_dir = root / pkg_name
            init_path = pkg_dir / "__init__.py"
            if (
                pkg_dir.is_symlink()
                or not pkg_dir.is_dir()
                or init_path.is_symlink()
                or (not init_path.is_file())
            ):
                continue
            try:
                init_resolved = init_path.resolve(strict=True)
            except OSError:
                continue
            if not init_resolved.is_relative_to(root_resolved):
                continue
            init_text = _ls_attr("_safe_read_text", _safe_read_text)(
                init_path, max_bytes=_ls_attr("_MAX_MANIFEST_BYTES", _MAX_MANIFEST_BYTES)
            )
            if not init_text:
                continue
            try:
                init_tree = _ls_attr("ast", ast).parse(init_text)
            except SyntaxError:
                continue
            if _ls_attr("_has_top_level_main_def", _has_top_level_main_def)(init_tree):
                target_text = init_text
                target_tree = init_tree
                break
        if target_tree is None and _ls_attr("_has_top_level_main_def", _has_top_level_main_def)(
            script_tree
        ):
            if any(
                isinstance(call.func, _ls_attr("ast", ast).Name) and call.func.id == "main"
                for call in mod_calls
            ):
                target_text = script_text
                target_tree = script_tree
        if target_tree is None or target_text is None:
            continue
        has_server, cli_args, extra_modules = _ls_attr(
            "_inspect_python_cli_server", _inspect_python_cli_server
        )(target_tree, target_text)
        if not has_server:
            continue
        run_cmd = ["python3", script_rel, *cli_args]
        framework = (
            _ls_attr("_infer_python_framework", _infer_python_framework)(target_text) or "flask"
        )
        return (run_cmd, framework, extra_modules)
    return None


def _is_import_error_try(node: ast.Try) -> bool:
    for handler in node.handlers:
        if handler.type is None:
            return True
        if isinstance(handler.type, _ls_attr("ast", ast).Name) and handler.type.id in {
            "ImportError",
            "ModuleNotFoundError",
            "Exception",
            "BaseException",
        }:
            return True
        if isinstance(handler.type, _ls_attr("ast", ast).Tuple):
            for elt in handler.type.elts:
                if isinstance(elt, _ls_attr("ast", ast).Name) and elt.id in {
                    "ImportError",
                    "ModuleNotFoundError",
                    "Exception",
                    "BaseException",
                }:
                    return True
    return False


def _is_type_checking_if(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, _ls_attr("ast", ast).Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, _ls_attr("ast", ast).Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _extract_unconditional_imports_from_stmts(
    stmts: list[ast.stmt], out: set[str], *, include_create_app: bool = False
) -> None:
    for stmt in stmts:
        if isinstance(stmt, _ls_attr("ast", ast).Import):
            for alias in stmt.names:
                top = alias.name.split(".", 1)[0]
                if top:
                    out.add(top)
        elif isinstance(stmt, _ls_attr("ast", ast).ImportFrom):
            if stmt.level == 0 and stmt.module:
                top = stmt.module.split(".", 1)[0]
                if top:
                    out.add(top)
        elif isinstance(stmt, _ls_attr("ast", ast).Try):
            if _ls_attr("_is_import_error_try", _is_import_error_try)(stmt):
                continue
            _ls_attr(
                "_extract_unconditional_imports_from_stmts",
                _extract_unconditional_imports_from_stmts,
            )(stmt.body, out)
            _ls_attr(
                "_extract_unconditional_imports_from_stmts",
                _extract_unconditional_imports_from_stmts,
            )(stmt.orelse, out)
            _ls_attr(
                "_extract_unconditional_imports_from_stmts",
                _extract_unconditional_imports_from_stmts,
            )(stmt.finalbody, out)
        elif isinstance(stmt, _ls_attr("ast", ast).If):
            if _ls_attr("_is_type_checking_if", _is_type_checking_if)(stmt):
                continue
            _ls_attr(
                "_extract_unconditional_imports_from_stmts",
                _extract_unconditional_imports_from_stmts,
            )(stmt.body, out)
            _ls_attr(
                "_extract_unconditional_imports_from_stmts",
                _extract_unconditional_imports_from_stmts,
            )(stmt.orelse, out)
        elif isinstance(stmt, _ls_attr("ast", ast).With) or isinstance(
            stmt, _ls_attr("ast", ast).AsyncWith
        ):
            _ls_attr(
                "_extract_unconditional_imports_from_stmts",
                _extract_unconditional_imports_from_stmts,
            )(stmt.body, out)
        elif (
            include_create_app
            and isinstance(stmt, _ls_attr("ast", ast).FunctionDef)
            and (stmt.name == "create_app")
        ):
            _ls_attr(
                "_extract_unconditional_imports_from_stmts",
                _extract_unconditional_imports_from_stmts,
            )(stmt.body, out)


def _collect_unconditional_python_imports(root: Path, run_cmd: list[str]) -> tuple[list[str], bool]:
    """Collect unconditional third-party top-level imports across the app source tree.

    Skips ``try ... except ImportError`` guards and ``if TYPE_CHECKING:`` blocks so
    apps with compatibility shims stay on the fast zero-network path.
    """
    try:
        root_resolved = root.resolve(strict=True)
    except OSError:
        return ([], False)
    local_modules: set[str] = set()
    for entry in root.iterdir():
        if entry.is_symlink() or entry.name.startswith("."):
            continue
        if entry.is_file() and entry.suffix == ".py":
            local_modules.add(entry.stem)
        elif (
            entry.is_dir()
            and entry.name not in _ls_attr("_PY_SKIP_SCAN_DIRS", _PY_SKIP_SCAN_DIRS)
            and entry.name.isidentifier()
        ):
            local_modules.add(entry.name)
    raw_imports: set[str] = set()
    parsed_any = False
    scanned = 0
    seen_files: set[Path] = set()

    def _scan_py_file(fpath: Path) -> None:
        nonlocal parsed_any, scanned
        if fpath.is_symlink() or not fpath.is_file():
            return
        try:
            resolved = fpath.resolve(strict=True)
        except OSError:
            return
        if not resolved.is_relative_to(root_resolved) or resolved in seen_files:
            return
        text = _ls_attr("_safe_read_text", _safe_read_text)(
            fpath, max_bytes=_ls_attr("_MAX_MANIFEST_BYTES", _MAX_MANIFEST_BYTES)
        )
        if not text:
            return
        seen_files.add(resolved)
        scanned += 1
        try:
            tree = _ls_attr("ast", ast).parse(text)
        except SyntaxError:
            return
        parsed_any = True
        _ls_attr(
            "_extract_unconditional_imports_from_stmts", _extract_unconditional_imports_from_stmts
        )(tree.body, raw_imports, include_create_app=True)

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if scanned >= 50:
            break
        if (
            entry.is_symlink()
            or not entry.is_dir()
            or entry.name in _ls_attr("_PY_SKIP_SCAN_DIRS", _PY_SKIP_SCAN_DIRS)
            or entry.name.startswith(".")
        ):
            continue
        _scan_py_file(entry / "__init__.py")
    for folder, dirs, files in _ls_attr("os", os).walk(root, followlinks=False):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in _ls_attr("_PY_SKIP_SCAN_DIRS", _PY_SKIP_SCAN_DIRS)
            and (not d.startswith("."))
        )
        depth = len(Path(folder).relative_to(root).parts)
        if depth > 3:
            dirs[:] = []
            continue
        for fname in sorted(files):
            if scanned >= 64:
                break
            if not fname.endswith(".py"):
                continue
            low = fname.lower()
            if (
                low in _ls_attr("_PY_SKIP_FILES", _PY_SKIP_FILES)
                or low.startswith("test_")
                or low.endswith("_test.py")
            ):
                continue
            _scan_py_file(Path(folder) / fname)
        if scanned >= 64:
            break
    if "-m" in run_cmd:
        idx = run_cmd.index("-m")
        if idx + 1 < len(run_cmd):
            runner_mod = run_cmd[idx + 1].split(".", 1)[0]
            if _ls_attr("_PY_MODULE_NAME_RE", _PY_MODULE_NAME_RE).match(runner_mod):
                raw_imports.add(runner_mod)
    elif len(run_cmd) >= 2 and _ls_attr("_SAFE_PY_SCRIPT_RE", _SAFE_PY_SCRIPT_RE).match(run_cmd[1]):
        _scan_py_file(root / run_cmd[1])
        cli_hit = _ls_attr(
            "_find_python_cli_server_entrypoint", _find_python_cli_server_entrypoint
        )(root)
        if cli_hit is not None and cli_hit[0][:2] == run_cmd[:2]:
            for mod in cli_hit[2]:
                if _ls_attr("_PY_MODULE_NAME_RE", _PY_MODULE_NAME_RE).match(mod):
                    raw_imports.add(mod)
    stdlib = (
        _ls_attr("sys", sys).stdlib_module_names
        - _ls_attr("_PY_MISSING_MOD_TO_PACKAGE", _PY_MISSING_MOD_TO_PACKAGE).keys()
    )
    filtered = sorted(
        mod
        for mod in raw_imports
        if _ls_attr("_PY_MODULE_NAME_RE", _PY_MODULE_NAME_RE).match(mod)
        and mod not in stdlib
        and (mod not in local_modules)
    )
    return (filtered[:64], parsed_any)


def _parse_python_requirement_modules(req_path: Path) -> list[str]:
    """Parse probable top-level import module names from requirements.txt for Linux Python."""
    modules: list[str] = []
    seen: set[str] = set()
    for raw_line in _ls_attr("_safe_read_text", _safe_read_text)(req_path).splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+", "file:")):
            continue
        if ";" in line:
            req_part, marker = line.split(";", 1)
            marker_low = marker.lower()
            if (
                "win32" in marker_low
                or "darwin" in marker_low
                or "windows" in marker_low
                or ("cygwin" in marker_low)
            ) and "linux" not in marker_low:
                continue
            line = req_part.strip()
        match = _ls_attr("_PY_REQ_NAME_RE", _PY_REQ_NAME_RE).match(line)
        if not match:
            continue
        dist = match.group(1).lower()
        mod = _ls_attr("_PY_DIST_TO_IMPORT", _PY_DIST_TO_IMPORT).get(
            dist, dist.replace("-", "_").replace(".", "_")
        )
        if _ls_attr("_PY_MODULE_NAME_RE", _PY_MODULE_NAME_RE).match(mod) and mod not in seen:
            seen.add(mod)
            modules.append(mod)
        if len(modules) >= 64:
            break
    return modules


def _detect_python_blueprint(root: Path) -> StackBlueprint | None:
    req_path = root / "requirements.txt"
    pyproject_path = root / "pyproject.toml"
    has_req = req_path.is_file() and (not req_path.is_symlink())
    has_pyproject = pyproject_path.is_file() and (not pyproject_path.is_symlink())
    if not (has_req or has_pyproject):
        return None
    manifests: list[str] = []
    manifest_lines: list[str] = []
    if has_req:
        manifests.append("requirements.txt")
        for line in _ls_attr("_safe_read_text", _safe_read_text)(req_path).splitlines():
            stripped = line.strip()
            if stripped and (not stripped.startswith("#")):
                manifest_lines.append(stripped.lower())
    if has_pyproject:
        manifests.append("pyproject.toml")
        manifest_lines.append(_ls_attr("_safe_read_text", _safe_read_text)(pyproject_path).lower())
    dep_text = "\n".join(manifest_lines)
    entrypoint, code_fw, entry_prio = _ls_attr(
        "_find_python_entrypoint_scored", _find_python_entrypoint_scored
    )(root)
    cli_hit: tuple[list[str], str, list[str]] | None = None
    if entry_prio is None or entry_prio >= 4:
        cli_hit = _ls_attr(
            "_find_python_cli_server_entrypoint", _find_python_cli_server_entrypoint
        )(root)
    needs_mysql = bool(_ls_attr("_PY_MYSQL_DEP_RE", _PY_MYSQL_DEP_RE).search(dep_text))
    needs_postgres = bool(_ls_attr("_PY_PG_DEP_RE", _PY_PG_DEP_RE).search(dep_text))
    needs_redis = bool(_ls_attr("_PY_REDIS_DEP_RE", _PY_REDIS_DEP_RE).search(dep_text))
    framework: str | None
    if cli_hit is not None:
        run_cmd, framework, _cli_extra_modules = cli_hit
    else:
        framework = code_fw
        if framework is None:
            if any(tok in dep_text for tok in ("fastapi", "uvicorn", "starlette")):
                framework = "fastapi"
            elif "flask" in dep_text:
                framework = "flask"
            elif "django" in dep_text:
                framework = "django"
            elif entrypoint:
                framework = "python_web"
        if framework is None:
            return None
        if entrypoint is None:
            entrypoint = "app.main:app"
        if not _ls_attr("_SAFE_PY_ENTRYPOINT_RE", _SAFE_PY_ENTRYPOINT_RE).match(entrypoint):
            return None
        if framework == "flask":
            module_only, attr = entrypoint.split(":", 1)
            flask_target = module_only if attr == "app" else entrypoint
            run_cmd = [
                "python3",
                "-m",
                "flask",
                "--app",
                flask_target,
                "run",
                "--host",
                "0.0.0.0",
                "--port",
                str(_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT)),
            ]
        elif framework == "django":
            run_cmd = [
                "python3",
                "manage.py",
                "runserver",
                f"0.0.0.0:{_ls_attr('DEFAULT_APP_PORT', DEFAULT_APP_PORT)}",
                "--noreload",
            ]
        else:
            run_cmd = ["python3", "-m", "uvicorn", entrypoint]
            if entrypoint.endswith(":create_app"):
                run_cmd.append("--factory")
            run_cmd.extend(
                ["--host", "0.0.0.0", "--port", str(_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT))]
            )
    app_env = {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": "/workspace",
        "PORT": str(_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT)),
        "BENCH_DB_PATH": "/tmp/bench.db",
        "BENCH_EXPORT_DIR": "/tmp/exports",
    }
    health_paths = ["/health", "/docs", "/healthz", "/"]
    return _ls_attr("StackBlueprint", StackBlueprint)(
        language="python",
        framework=framework,
        needs_mysql=needs_mysql,
        needs_postgres=needs_postgres,
        needs_redis=needs_redis,
        sql_init_files=_ls_attr("_collect_sql_init_files", _collect_sql_init_files)(root),
        app_port=_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT),
        health_paths=health_paths,
        build_cmd=None,
        run_cmd=run_cmd,
        image=_ls_attr("DEFAULT_BASE_SANDBOX_IMAGE", DEFAULT_BASE_SANDBOX_IMAGE),
        build_image=None,
        app_env=app_env,
        detected_manifests=manifests,
    )


def _read_bounded_node_orm_hint(root: Path) -> str:
    """Read bounded non-symlink config/entry files to disambiguate ORM DB dialect hints."""
    chunks: list[str] = []
    for rel in _ls_attr("_NODE_ORM_HINT_FILES", _NODE_ORM_HINT_FILES):
        rel_path = Path(rel)
        if _ls_attr("_has_symlink_component", _has_symlink_component)(root, rel_path):
            continue
        candidate = root / rel_path
        text = _ls_attr("_safe_read_text", _safe_read_text)(candidate, max_bytes=64 * 1024)
        if text:
            chunks.append(text.lower())
    return "\n".join(chunks)


def _detect_node_blueprint(root: Path) -> StackBlueprint | None:
    pkg_path = root / "package.json"
    if pkg_path.is_symlink() or not pkg_path.is_file():
        return None
    raw = _ls_attr("_safe_read_text", _safe_read_text)(pkg_path)
    if not raw:
        return None
    try:
        pkg = _ls_attr("json", json).loads(raw)
    except ValueError:
        return None
    if not isinstance(pkg, dict):
        return None
    deps: dict[str, Any] = {}
    for key in ("dependencies", "devDependencies"):
        section = pkg.get(key)
        if isinstance(section, dict):
            deps.update(section)
    dep_names = {str(k).lower() for k in deps}
    framework: str | None = None
    for cand in ("express", "fastify", "koa", "hono", "@nestjs/core", "next"):
        if cand in dep_names:
            framework = "nestjs" if cand == "@nestjs/core" else cand
            break
    entry: str | None = None
    main_field = pkg.get("main")
    if isinstance(main_field, str):
        cleaned = main_field.strip().lstrip("./")
        if (
            _ls_attr("_SAFE_NODE_ENTRY_RE", _SAFE_NODE_ENTRY_RE).match(cleaned)
            and (root / cleaned).is_file()
        ):
            entry = cleaned
    if entry is None:
        for cand in ("server.js", "app.js", "index.js", "src/server.js", "src/index.js"):
            p = root / cand
            if p.is_file() and (not p.is_symlink()):
                entry = cand
                break
    if framework is None and entry is None:
        return None
    if entry is None:
        entry = "index.js"
    needs_mysql = bool(dep_names & {"mysql", "mysql2"})
    needs_postgres = bool(dep_names & {"pg", "postgres"})
    needs_redis = bool(dep_names & {"redis", "ioredis"})
    has_prisma = bool(dep_names & {"prisma", "@prisma/client"})
    has_orm = has_prisma or bool(dep_names & {"typeorm", "sequelize"})
    if has_orm and (not (needs_mysql and needs_postgres)):
        orm_hint = _ls_attr("_read_bounded_node_orm_hint", _read_bounded_node_orm_hint)(root)
        hints_mysql = bool(_ls_attr("_NODE_ORM_MYSQL_RE", _NODE_ORM_MYSQL_RE).search(orm_hint))
        hints_pg = bool(_ls_attr("_NODE_ORM_PG_RE", _NODE_ORM_PG_RE).search(orm_hint))
        if hints_mysql and (not hints_pg):
            needs_mysql = True
        elif hints_pg:
            needs_postgres = True
        elif not needs_mysql:
            needs_postgres = True
    return _ls_attr("StackBlueprint", StackBlueprint)(
        language="node",
        framework=framework or "node_http",
        needs_mysql=needs_mysql,
        needs_postgres=needs_postgres,
        needs_redis=needs_redis,
        sql_init_files=_ls_attr("discover_safe_sql_seeds", discover_safe_sql_seeds)(root),
        app_port=_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT),
        health_paths=["/health", "/healthz", "/"],
        build_cmd=None,
        run_cmd=["node", entry],
        image=_ls_attr("DEFAULT_BASE_SANDBOX_IMAGE", DEFAULT_BASE_SANDBOX_IMAGE),
        build_image=None,
        app_env={
            "PORT": str(_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT)),
            "NODE_ENV": "development",
        },
        detected_manifests=["package.json"],
    )


def _detect_php_blueprint(root: Path) -> StackBlueprint | None:
    composer_path = root / "composer.json"
    has_composer = composer_path.is_file() and (not composer_path.is_symlink())
    has_root_index = (root / "index.php").is_file() and (not (root / "index.php").is_symlink())
    pub_dir = root / "public"
    has_public_index = (
        pub_dir.is_dir()
        and (not pub_dir.is_symlink())
        and (pub_dir / "index.php").is_file()
        and (not (pub_dir / "index.php").is_symlink())
    )
    if not (has_composer or has_root_index or has_public_index):
        return None
    manifests: list[str] = []
    corpus_chunks: list[str] = []
    dep_names: set[str] = set()
    if has_composer:
        manifests.append("composer.json")
        raw_composer = _ls_attr("_safe_read_text", _safe_read_text)(composer_path)
        if raw_composer:
            corpus_chunks.append(raw_composer.lower())
            with _ls_attr("suppress", suppress)(ValueError):
                comp = _ls_attr("json", json).loads(raw_composer)
                if isinstance(comp, dict):
                    for key in ("require", "require-dev"):
                        sec = comp.get(key)
                        if isinstance(sec, dict):
                            dep_names.update(str(k).lower() for k in sec)
    scanned_php = 0
    skip_php_dirs = _ls_attr("_SKIP_SCAN_DIRS", _SKIP_SCAN_DIRS) | {"vendor"}
    for folder, dirs, files in _ls_attr("os", os).walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in skip_php_dirs and (not d.startswith(".")))
        depth = len(Path(folder).relative_to(root).parts)
        if depth > 3:
            dirs[:] = []
            continue
        for fname in sorted(files):
            if scanned_php >= 24:
                break
            if not fname.lower().endswith(".php"):
                continue
            fpath = Path(folder) / fname
            rel_obj = fpath.relative_to(root)
            if _ls_attr("_has_symlink_component", _has_symlink_component)(root, rel_obj):
                continue
            text = _ls_attr("_safe_read_text", _safe_read_text)(fpath, max_bytes=64 * 1024)
            if text:
                corpus_chunks.append(text.lower())
                scanned_php += 1
        if scanned_php >= 24:
            break
    corpus = "\n".join(corpus_chunks)
    if "laravel/framework" in dep_names:
        framework = "laravel"
    elif "symfony/framework-bundle" in dep_names or "symfony/http-kernel" in dep_names:
        framework = "symfony"
    elif "slim/slim" in dep_names:
        framework = "slim"
    else:
        framework = "php_http"
    needs_mysql = bool(dep_names & {"ext-pdo_mysql", "ext-mysqli"}) or any(
        tok in corpus for tok in ("pdo_mysql", "mysqli", "mysql:host=")
    )
    needs_postgres = bool(dep_names & {"ext-pdo_pgsql", "ext-pgsql"}) or any(
        tok in corpus for tok in ("pdo_pgsql", "pgsql:host=", "ext-pgsql")
    )
    needs_redis = bool(dep_names & {"predis/predis", "ext-redis"}) or any(
        tok in corpus for tok in ("predis", "ext-redis", "phpredis")
    )
    docroot = "public" if has_public_index else "."
    if not manifests and has_public_index:
        manifests.append("public/index.php")
    elif not manifests and has_root_index:
        manifests.append("index.php")
    return _ls_attr("StackBlueprint", StackBlueprint)(
        language="php",
        framework=framework,
        needs_mysql=needs_mysql,
        needs_postgres=needs_postgres,
        needs_redis=needs_redis,
        sql_init_files=_ls_attr("discover_safe_sql_seeds", discover_safe_sql_seeds)(root),
        app_port=_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT),
        health_paths=["/health", "/healthz", "/"],
        build_cmd=None,
        run_cmd=[
            "php",
            "-S",
            f"0.0.0.0:{_ls_attr('DEFAULT_APP_PORT', DEFAULT_APP_PORT)}",
            "-t",
            docroot,
        ],
        image=_ls_attr("DEFAULT_BASE_SANDBOX_IMAGE", DEFAULT_BASE_SANDBOX_IMAGE),
        build_image=None,
        app_env={"PORT": str(_ls_attr("DEFAULT_APP_PORT", DEFAULT_APP_PORT))},
        detected_manifests=manifests,
    )


def detect_stack_blueprint(
    project_root: Path, *, framework_truth: Any = None
) -> StackBlueprint | None:
    """Inspect trusted language manifests to construct a controlled StackBlueprint.

    Explicitly ignores any ``docker-compose.yml``, ``compose.yml``, or
    ``Dockerfile`` present in the repository so untrusted volumes, privileged
    flags, Linux capabilities, or commands are never parsed or executed.
    """
    try:
        root = Path(project_root).resolve(strict=True)
    except OSError:
        return None
    if not root.is_dir():
        return None
    for detector in (
        _ls_attr("_detect_java_blueprint", _detect_java_blueprint),
        _ls_attr("_detect_go_blueprint", _detect_go_blueprint),
        _ls_attr("_detect_python_blueprint", _detect_python_blueprint),
        _ls_attr("_detect_node_blueprint", _detect_node_blueprint),
        _ls_attr("_detect_php_blueprint", _detect_php_blueprint),
    ):
        blueprint = detector(root)
        if blueprint is not None:
            if framework_truth is not None:
                jvm_args, env_overrides, _ = _ls_attr(
                    "_extract_framework_runtime_overrides", _extract_framework_runtime_overrides
                )(blueprint, framework_truth)
                if jvm_args:
                    blueprint.runtime_jvm_args = list(jvm_args)
                if env_overrides:
                    blueprint.runtime_env_overrides = dict(env_overrides)
            return blueprint
    return None
