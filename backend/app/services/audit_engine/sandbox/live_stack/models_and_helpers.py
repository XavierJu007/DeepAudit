"""Constants, blueprint models, truth-table overrides, and shared archive/SQL-seed helpers."""

from __future__ import annotations

import io
import logging
import os
import re
import stat
import tarfile
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any
from xml.sax.saxutils import escape as xml_escape

import docker  # type: ignore[import-untyped]
from docker.errors import DockerException, NotFound  # type: ignore[import-untyped]
from docker.types import Ulimit  # type: ignore[import-untyped]
from pydantic import BaseModel, Field

from . import _ls_attr

logger = logging.getLogger(__name__)


DEFAULT_APP_PORT = 8080


DEFAULT_CANARY_PORT = 8088


DEFAULT_BASE_SANDBOX_IMAGE = "deepaudit/sandbox:latest"


DEFAULT_JVM_GO_SANDBOX_IMAGE = "deepaudit/sandbox-jvm-go:latest"


DEFAULT_BUILDER_SANDBOX_IMAGE = "shadowlens/sandbox-builder:latest"


DEFAULT_MAVEN_BUILD_IMAGE = "maven:3.9-eclipse-temurin-17"


DEFAULT_MYSQL_IMAGE = "mysql:8.0"


DEFAULT_POSTGRES_IMAGE = "postgres:16-alpine"


PREFERRED_POSTGRES_IMAGES: tuple[str, ...] = (
    "postgres:17-alpine",
    "postgres:16-alpine",
)


DEFAULT_REDIS_IMAGE = "redis:7-alpine"


MANAGED_M2_CACHE_VOLUME = "shadowlens-m2-cache"


MANAGED_PY_DEPS_VOLUME = "shadowlens-py-deps"


MANAGED_GO_DEPS_VOLUME = "shadowlens-go-deps"


MANAGED_NODE_DEPS_VOLUME = "shadowlens-node-deps"


PREWARM_BASE_M2_VOLUME = "shadowlens-base-m2"


PREWARM_BASE_PIP_VOLUME = "shadowlens-base-pip"


PREWARM_BASE_GO_VOLUME = "shadowlens-base-go"


PREWARM_BASE_NPM_VOLUME = "shadowlens-base-npm"


_PREWARM_BASE_LABEL_KEY = "shadowlens.prewarm_base"


_BUILD_RETRY_MAX_ATTEMPTS = 3


_BUILD_RETRY_BACKOFF_SECONDS: tuple[float, ...] = (2.0, 5.0)


_TRANSIENT_BUILD_ERROR_MARKERS: tuple[str, ...] = (
    "temporary failure in name resolution",
    "unknown host",
    "could not transfer artifact",
    "connection timed out",
    "connection reset",
    "eai_again",
    "etimedout",
    "tls handshake timeout",
    "502 bad gateway",
    "503 service unavailable",
    "504 gateway timeout",
    "name or service not known",
)


_UNSAFE_MIRROR_CHAR_RE = re.compile(r"""[;|&$`<>(){}\[\]\\'"*?@#]""")


_NODE_NPM_CANDIDATE_IMAGES: tuple[str, ...] = (
    DEFAULT_BUILDER_SANDBOX_IMAGE,
    "deepaudit/sandbox-base:latest",
    "deepaudit/sandbox-deep:latest",
    DEFAULT_BASE_SANDBOX_IMAGE,
    DEFAULT_JVM_GO_SANDBOX_IMAGE,
)


_GO_CGO_CANDIDATE_IMAGES: tuple[str, ...] = (
    DEFAULT_BUILDER_SANDBOX_IMAGE,
    DEFAULT_JVM_GO_SANDBOX_IMAGE,
)


_PY_SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "target",
        "build",
        "dist",
        ".audit_artifacts",
        "tests",
        "test",
        "docs",
        "scripts",
        "migrations",
    }
)


_PY_SKIP_FILES: frozenset[str] = frozenset({"setup.py", "conftest.py", "manage.py"})


_PY_DIST_TO_IMPORT: dict[str, str] = {
    "beautifulsoup4": "bs4",
    "pillow": "PIL",
    "pyjwt": "jwt",
    "python-dateutil": "dateutil",
    "python-dotenv": "dotenv",
    "python-multipart": "multipart",
    "pyyaml": "yaml",
    "scikit-learn": "sklearn",
    "typing-extensions": "typing_extensions",
}


_PY_MISSING_MOD_TO_PACKAGE: dict[str, str] = {
    "distutils": "setuptools",
}


_PY_MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


_PY_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


_PY_TOPLEVEL_FW_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?(FastAPI|Starlette|Flask)\s*\(",
    re.M,
)


_PY_CREATE_APP_RE = re.compile(r"^def\s+create_app\s*\(", re.M)


_PY_TOPLEVEL_FACTORY_ASSIGN_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*create_app\s*\(",
    re.M,
)


_PY_UVICORN_RUN_TARGET_RE = re.compile(
    r"""\buvicorn\.run\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*)['"]"""
)


_PY_UVICORN_RUN_RE = re.compile(r"\buvicorn\.run\s*\(")


_PY_APP_RUN_RE = re.compile(r"\b(?:app|application)\s*\.run\s*\(")


_PY_FACTORY_RUN_RE = re.compile(r"\bcreate_app\s*\(\s*\)\s*\.run\s*\(")


_PY_TOPLEVEL_APP_RE = re.compile(r"^(app|application)\s*(?::[^=\n]+)?=", re.M)


_GO_IMPORT_C_RE = re.compile(r'(?m)^\s*import\s+"C"\s*$|import\s*\([^)]*"C"[^)]*\)', re.S)


_SAFE_VIPER_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,23}$")


_GO_VIPER_ENV_PREFIX_RE = re.compile(r'\bviper\.SetEnvPrefix\s*\(\s*(?:"([^"]*)"|`([^`]*)`)\s*\)')


_GO_VIPER_KEY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PORT",
        re.compile(
            r'\b(?:viper\.(?:BindPFlag|BindEnv|SetDefault|Get|GetInt|GetString)|(?:Persistent)?Flags\(\)\.[A-Za-z]+)\s*\([^)\n]*"port"'
        ),
    ),
    (
        "DATA",
        re.compile(
            r'\b(?:viper\.(?:BindPFlag|BindEnv|SetDefault|Get|GetString)|(?:Persistent)?Flags\(\)\.[A-Za-z]+)\s*\([^)\n]*"data"'
        ),
    ),
    (
        "MODE",
        re.compile(
            r'\b(?:viper\.(?:BindPFlag|BindEnv|SetDefault|Get|GetString)|(?:Persistent)?Flags\(\)\.[A-Za-z]+)\s*\([^)\n]*"mode"'
        ),
    ),
)


_MAX_MANIFEST_BYTES = 256 * 1024


_MAX_SQL_SEED_FILE_BYTES = 2 * 1024 * 1024


_MAX_SQL_SEED_FILES = 16


_MAX_SQL_INIT_BYTES = 32 * 1024 * 1024


_SAFE_SQL_SEED_ROOT_RE = re.compile(r"^(?:schema|init|seed|data)(?:[._-][A-Za-z0-9._-]*)?\.sql$", re.I)


_SAFE_SQL_SEED_DIRS: tuple[str, ...] = (
    "sql",
    "db",
    "migrations",
    "db/migrations",
    "sql/migrations",
)


_PY_PG_DEP_RE = re.compile(r"(?<![a-z0-9_])(?:psycopg2?|asyncpg)(?![a-z0-9_])")


_PY_MYSQL_DEP_RE = re.compile(
    r"(?<![a-z0-9_])(?:pymysql|mysqlclient|mysql-connector|aiomysql)(?![a-z0-9_])"
)


_PY_REDIS_DEP_RE = re.compile(r"(?<![a-z0-9_])(?:redis|aioredis|celery)(?![a-z0-9_])")


_NODE_ORM_HINT_FILES: tuple[str, ...] = (
    "prisma/schema.prisma",
    "ormconfig.json",
    "ormconfig.js",
    "ormconfig.ts",
    "data-source.ts",
    "data-source.js",
    "src/data-source.ts",
    "src/data-source.js",
    "package.json",
    "server.js",
    "app.js",
    "index.js",
    "server.ts",
    "app.ts",
    "index.ts",
    ".env.example",
)


_NODE_ORM_MYSQL_RE = re.compile(
    r"""(?:\bmysql2\b|\bmysql://|\bmariadb\b|"?(?:provider|dialect|type)"?\s*[:=]\s*['"]?(?:mysql|mariadb)\b)"""
)


_NODE_ORM_PG_RE = re.compile(
    r"""(?:\bpostgresql\b|\bpostgres://|\bcockroachdb\b|"?(?:provider|dialect|type)"?\s*[:=]\s*['"]?(?:postgres|postgresql|cockroachdb)\b)"""
)


_MAX_PREBUILT_JAR_BYTES = 512 * 1024 * 1024


_STACK_MAX_FSIZE_BYTES = 268_435_456  # 256 MiB


_STACK_MAX_NOFILE = 1024


_MAX_BODY_PREVIEW_CHARS = 3500


_MAX_PROBE_READ_BYTES = 16_384


_SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "target",
        "build",
        "dist",
        ".audit_artifacts",
    }
)


_IGNORED_UNTRUSTED_FILES: frozenset[str] = frozenset(
    {
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "dockerfile",
    }
)


_ALLOWED_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)


_SAFE_DB_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,47}$")


_SAFE_JVM_PROP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,80}$")


_SAFE_GO_PKG_RE = re.compile(r"^\.(?:/[A-Za-z0-9_.-]+)*$")


_SAFE_PY_ENTRYPOINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")


_SAFE_NODE_ENTRY_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.(?:m?js|cjs)$")


_JDBC_MYSQL_DB_RE = re.compile(r"jdbc:mysql://[^/\s'\"]+/([A-Za-z][A-Za-z0-9_-]{0,47})", re.I)


_JDBC_PG_DB_RE = re.compile(r"jdbc:postgresql://[^/\s'\"]+/([A-Za-z][A-Za-z0-9_-]{0,47})", re.I)


_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


_DRUID_USER_RE = re.compile(r"login-username\s*:\s*([A-Za-z0-9_.-]+)")


_DRUID_PASS_RE = re.compile(r"login-password\s*:\s*([A-Za-z0-9_.-]+)")


class StackDependencyError(RuntimeError):
    """Structured error raised when an isolated stack dependency stage cannot complete."""

    def __init__(
        self,
        reason: str,
        message: str,
        *,
        language: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.reason = reason
        self.language = language
        self.details = dict(details or {})
        super().__init__(f"{message} (reason={reason!r})")

    def to_dict(self) -> dict[str, Any]:
        return {
            "reason": self.reason,
            "language": self.language,
            "message": str(self),
            "details": dict(self.details),
        }


class StackBlueprint(BaseModel):
    """Controlled deployment blueprint derived strictly from trusted repo manifests."""

    language: str
    framework: str
    needs_mysql: bool = False
    needs_postgres: bool = False
    needs_redis: bool = False
    sql_init_files: list[str] = Field(default_factory=list)
    app_port: int = Field(default=DEFAULT_APP_PORT, ge=1, le=65535)
    health_paths: list[str] = Field(default_factory=lambda: ["/"])
    build_cmd: list[str] | None = None
    run_cmd: list[str] = Field(default_factory=list)
    image: str = DEFAULT_BASE_SANDBOX_IMAGE
    build_image: str | None = None
    seed_credentials_hint: str | None = None
    db_name: str = "app"
    is_ruoyi: bool = False
    app_env: dict[str, str] = Field(default_factory=dict)
    runtime_jvm_args: list[str] = Field(default_factory=list)
    runtime_env_overrides: dict[str, str] = Field(default_factory=dict)
    detected_manifests: list[str] = Field(default_factory=list)


def _norm_truth_key(key: str) -> str:
    normalized: str = _ls_attr('re', re).sub('[-_.]', '', str(key or '')).lower()
    return normalized


def _truth_table_views(
    framework_truth: Any,
) -> tuple[set[str], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Normalize a ``FrameworkTruthTable`` instance or public dict safely."""
    if framework_truth is None:
        return set(), [], {}
    if isinstance(framework_truth, Mapping):
        frameworks = {str(f).lower() for f in (framework_truth.get("frameworks") or [])}
        raw_facts = framework_truth.get("config_facts") or []
        raw_flags = framework_truth.get("feature_flags") or {}
    else:
        frameworks = {str(f).lower() for f in (getattr(framework_truth, "frameworks", None) or [])}
        raw_facts = getattr(framework_truth, "config_facts", None) or []
        raw_flags = getattr(framework_truth, "feature_flags", None) or {}

    facts: list[dict[str, Any]] = []
    for fact in raw_facts:
        if isinstance(fact, Mapping):
            facts.append(dict(fact))
        else:
            facts.append(
                {
                    "key": getattr(fact, "key", ""),
                    "raw_bool": getattr(fact, "raw_bool", None),
                    "value_masked": getattr(fact, "value_masked", ""),
                    "framework": getattr(fact, "framework", ""),
                }
            )
    flags: dict[str, dict[str, Any]] = {}
    if isinstance(raw_flags, Mapping):
        for k, v in raw_flags.items():
            flags[str(k)] = dict(v) if isinstance(v, Mapping) else {}
    return frameworks, facts, flags


def _fact_is_enabled(item: Mapping[str, Any]) -> bool:
    if item.get("enabled") is True or item.get("raw_bool") is True:
        return True
    val = str(item.get("value_masked") or "").strip().lower()
    return val in {"true", "1", "yes", "on"}


def _extract_framework_runtime_overrides(blueprint: StackBlueprint, framework_truth: Any) -> tuple[list[str], dict[str, str], list[str]]:
    """Derive non-invasive isolated-container test overrides from ``framework_truth``.

    NEVER modifies repository files on disk and is applied ONLY inside disposable
    ``ManagedLiveStack`` containers (never ``external_staging``).
    """
    if framework_truth is None:
        return ([], {}, [])
    frameworks, facts, flags = _ls_attr('_truth_table_views', _truth_table_views)(framework_truth)
    jvm_args: list[str] = []
    env_overrides: dict[str, str] = {}
    notes: list[str] = []
    all_entries: list[tuple[str, Mapping[str, Any]]] = [(str(f.get('key') or ''), f) for f in facts] + [(k, v) for k, v in flags.items()]
    lang = blueprint.language.lower()
    fw = blueprint.framework.lower()
    if lang == 'java':
        captcha_props: list[str] = []
        for key, entry in all_entries:
            norm = _ls_attr('_norm_truth_key', _norm_truth_key)(key)
            entry_fw = str(entry.get('framework') or '').lower()
            if ('shirocaptchaenabled' in norm or norm.endswith('captchaenabled')) and _ls_attr('_fact_is_enabled', _fact_is_enabled)(entry) and ('shiro' in norm or 'shiro' in entry_fw or 'shiro' in frameworks or ('ruoyi' in norm) or blueprint.is_ruoyi):
                cleaned_key = key.strip()
                prop = cleaned_key if _ls_attr('_SAFE_JVM_PROP_RE', _SAFE_JVM_PROP_RE).match(cleaned_key) else 'shiro.user.captchaEnabled' if blueprint.is_ruoyi else 'shiro.captchaEnabled'
                if prop not in captcha_props:
                    captcha_props.append(prop)
        if captcha_props and blueprint.is_ruoyi and ('shiro.user.captchaEnabled' not in captcha_props):
            captcha_props.insert(0, 'shiro.user.captchaEnabled')
        for prop in captcha_props:
            flag = f'-D{prop}=false'
            jvm_args.append(flag)
            notes.append(f'Injected isolated JVM flag {flag}')
    elif lang == 'python':
        has_captcha = any(('captcha' in _ls_attr('_norm_truth_key', _norm_truth_key)(key) and _ls_attr('_fact_is_enabled', _fact_is_enabled)(entry) for key, entry in all_entries))
        if fw == 'django' or 'django' in frameworks:
            env_overrides.setdefault('DJANGO_ALLOWED_HOSTS', '*')
            notes.append('Injected isolated Django test env DJANGO_ALLOWED_HOSTS=*')
            if has_captcha:
                env_overrides['CAPTCHA_TEST_MODE'] = 'true'
                env_overrides['DJANGO_CAPTCHA_ENABLED'] = '0'
                notes.append('Injected isolated Django captcha test-mode env')
        elif fw == 'fastapi' or 'fastapi' in frameworks:
            if has_captcha:
                env_overrides['CAPTCHA_ENABLED'] = 'false'
                notes.append('Injected isolated FastAPI captcha override CAPTCHA_ENABLED=false')
    elif lang == 'node':
        if any(('captcha' in _ls_attr('_norm_truth_key', _norm_truth_key)(key) and _ls_attr('_fact_is_enabled', _fact_is_enabled)(entry) for key, entry in all_entries)):
            env_overrides['CAPTCHA_ENABLED'] = 'false'
            notes.append('Injected isolated Node captcha override CAPTCHA_ENABLED=false')
    elif lang == 'go':
        if any(('captcha' in _ls_attr('_norm_truth_key', _norm_truth_key)(key) and _ls_attr('_fact_is_enabled', _fact_is_enabled)(entry) for key, entry in all_entries)):
            env_overrides['CAPTCHA_ENABLED'] = 'false'
            notes.append('Injected isolated Go captcha override CAPTCHA_ENABLED=false')
    return (jvm_args, env_overrides, notes)


def _stack_ulimits() -> list[Ulimit]:
    return [Ulimit(name='core', soft=0, hard=0), Ulimit(name='nofile', soft=_ls_attr('_STACK_MAX_NOFILE', _STACK_MAX_NOFILE), hard=_ls_attr('_STACK_MAX_NOFILE', _STACK_MAX_NOFILE)), Ulimit(name='fsize', soft=_ls_attr('_STACK_MAX_FSIZE_BYTES', _STACK_MAX_FSIZE_BYTES), hard=_ls_attr('_STACK_MAX_FSIZE_BYTES', _STACK_MAX_FSIZE_BYTES))]


def _safe_read_text(path: Path, *, max_bytes: int=_MAX_MANIFEST_BYTES) -> str:
    """Read a regular non-symlink file with a strict size cap; never touches compose files."""
    if path.name.lower() in _ls_attr('_IGNORED_UNTRUSTED_FILES', _IGNORED_UNTRUSTED_FILES):
        return ''
    try:
        if path.is_symlink() or not path.is_file():
            return ''
        with path.open('rb') as fh:
            data = fh.read(max_bytes)
        return data.decode('utf-8', errors='replace')
    except OSError:
        return ''


def _safe_rel_posix(root: Path, path: Path) -> str | None:
    try:
        root_resolved = root.resolve(strict=True)
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved):
            return None
        return resolved.relative_to(root_resolved).as_posix()
    except OSError:
        return None


def _has_symlink_component(root: Path, rel_path: Path) -> bool:
    """Return True if any path component strictly beneath ``root`` is a symlink."""
    cur = root
    for part in rel_path.parts:
        if part in {"", "."}:
            continue
        if part == "..":
            return True
        cur = cur / part
        try:
            if cur.is_symlink():
                return True
        except OSError:
            return True
    return False


def _sql_seed_sort_key(rel: str) -> tuple[int, str, str]:
    p = Path(rel)
    name = p.name.lower()
    parts = {part.lower() for part in p.parts[:-1]}
    if "quartz" in name:
        rank = 4
    elif name.startswith("schema"):
        rank = 0
    elif name.startswith("init"):
        rank = 1
    elif "migrations" in parts:
        rank = 2
    elif name.startswith(("seed", "data")):
        rank = 3
    else:
        rank = 2
    return (rank, name, rel)


def resolve_local_postgres_image(client: docker.DockerClient | None, *, preferred: Sequence[str]=PREFERRED_POSTGRES_IMAGES) -> str:
    """Return the first locally cached trusted Postgres image, else ``postgres:16-alpine``.

    Never pulls images from a registry.
    """
    if client is not None:
        for candidate in preferred:
            try:
                client.images.get(candidate)
                return candidate
            except DockerException:
                continue
    return _ls_attr('DEFAULT_POSTGRES_IMAGE', DEFAULT_POSTGRES_IMAGE)


def discover_safe_sql_seeds(root: Path, *, max_files: int=_MAX_SQL_SEED_FILES, max_file_bytes: int=_MAX_SQL_SEED_FILE_BYTES, max_total_bytes: int=_MAX_SQL_INIT_BYTES) -> list[str]:
    """Discover bounded, regular, non-symlink SQL schema/seed/migration files under ``root``.

    Explicitly rejects symlinks (including ancestor directories), ``..`` traversal,
    untrusted compose/Dockerfile names, and oversized files. Never reads host bind mounts.
    """
    try:
        root_resolved = Path(root).resolve(strict=True)
    except OSError:
        return []
    if not root_resolved.is_dir() or max_files <= 0 or max_file_bytes <= 0 or (max_total_bytes <= 0):
        return []
    candidates: list[tuple[str, int]] = []
    seen: set[str] = set()

    def _consider(entry: Path, *, root_level: bool=False) -> None:
        name_low = entry.name.lower()
        if name_low in _ls_attr('_IGNORED_UNTRUSTED_FILES', _IGNORED_UNTRUSTED_FILES) or 'docker-compose' in name_low:
            return
        if entry.suffix.lower() != '.sql':
            return
        if root_level and (not _ls_attr('_SAFE_SQL_SEED_ROOT_RE', _SAFE_SQL_SEED_ROOT_RE).match(entry.name)):
            return
        try:
            rel_obj = entry.relative_to(root_resolved)
        except ValueError:
            return
        if '..' in rel_obj.parts or _ls_attr('_has_symlink_component', _has_symlink_component)(root_resolved, rel_obj):
            return
        try:
            st = _ls_attr('os', os).lstat(entry)
        except OSError:
            return
        if not _ls_attr('stat', stat).S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > max_file_bytes:
            return
        rel = _ls_attr('_safe_rel_posix', _safe_rel_posix)(root_resolved, entry)
        if not rel or '..' in PurePosixPath(rel).parts or rel in seen:
            return
        seen.add(rel)
        candidates.append((rel, int(st.st_size)))
    try:
        for entry in sorted(root_resolved.iterdir(), key=lambda p: p.name.lower()):
            _consider(entry, root_level=True)
    except OSError:
        return []
    for subdir_rel in _ls_attr('_SAFE_SQL_SEED_DIRS', _SAFE_SQL_SEED_DIRS):
        rel_dir = Path(subdir_rel)
        if '..' in rel_dir.parts or _ls_attr('_has_symlink_component', _has_symlink_component)(root_resolved, rel_dir):
            continue
        subdir = root_resolved / rel_dir
        if not subdir.is_dir():
            continue
        try:
            for entry in sorted(subdir.iterdir(), key=lambda p: p.name.lower()):
                _consider(entry, root_level=False)
        except OSError:
            continue
    ordered = sorted(candidates, key=lambda item: _ls_attr('_sql_seed_sort_key', _sql_seed_sort_key)(item[0]))
    selected: list[str] = []
    total_bytes = 0
    for rel, size in ordered:
        if len(selected) >= max_files:
            break
        if total_bytes + size > max_total_bytes:
            continue
        selected.append(rel)
        total_bytes += size
    return selected


def _collect_sql_init_files(root: Path) -> list[str]:
    """Collect safe SQL init/schema/seed/migration files (schema before migrations/seed/quartz)."""
    return _ls_attr('discover_safe_sql_seeds', discover_safe_sql_seeds)(root)


def _collect_spring_configs(root: Path) -> list[tuple[str, str]]:
    """Collect up to 20 application*.yml/yaml/properties files without touching compose files."""
    results: list[tuple[str, str]] = []
    for folder, dirs, files in _ls_attr('os', os).walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _ls_attr('_SKIP_SCAN_DIRS', _SKIP_SCAN_DIRS) and (not d.startswith('.')))
        folder_path = Path(folder)
        depth = len(folder_path.relative_to(root).parts)
        if depth > 5:
            dirs[:] = []
            continue
        for fname in sorted(files):
            lower = fname.lower()
            if lower in _ls_attr('_IGNORED_UNTRUSTED_FILES', _IGNORED_UNTRUSTED_FILES):
                continue
            if not (lower.startswith('application') and lower.endswith(('.yml', '.yaml', '.properties'))):
                continue
            fpath = folder_path / fname
            rel = _ls_attr('_safe_rel_posix', _safe_rel_posix)(root, fpath)
            if not rel:
                continue
            text = _ls_attr('_safe_read_text', _safe_read_text)(fpath)
            if text:
                results.append((rel, text))
            if len(results) >= 20:
                return results
    return results


def _make_tar_from_bytes(items: dict[str, bytes], *, mode: int=292, uid: int | None=None, gid: int | None=None, include_dir_mode: int | None=None) -> bytes:
    buf: io.BytesIO = _ls_attr('io', io).BytesIO()
    with _ls_attr('tarfile', tarfile).open(fileobj=buf, mode='w') as tf:
        if include_dir_mode is not None:
            dir_info = _ls_attr('tarfile', tarfile).TarInfo(name='.')
            dir_info.type = _ls_attr('tarfile', tarfile).DIRTYPE
            dir_info.mode = include_dir_mode
            if uid is not None:
                dir_info.uid = uid
            if gid is not None:
                dir_info.gid = gid
            tf.addfile(dir_info)
        for name, data in items.items():
            info = _ls_attr('tarfile', tarfile).TarInfo(name=name)
            info.size = len(data)
            info.mode = mode
            if uid is not None:
                info.uid = uid
            if gid is not None:
                info.gid = gid
            tf.addfile(info, _ls_attr('io', io).BytesIO(data))
    return buf.getvalue()


def _make_writable_subdir_tar(dirname: str, *, uid: int=65534, gid: int=65534, mode: int=493) -> bytes:
    """Create a tar containing a single directory owned by ``uid:gid`` for named volume init."""
    buf: io.BytesIO = _ls_attr('io', io).BytesIO()
    with _ls_attr('tarfile', tarfile).open(fileobj=buf, mode='w') as tf:
        info = _ls_attr('tarfile', tarfile).TarInfo(name=dirname)
        info.type = _ls_attr('tarfile', tarfile).DIRTYPE
        info.uid = uid
        info.gid = gid
        info.mode = mode
        tf.addfile(info)
    return buf.getvalue()


def _validate_header_or_cookie_map(mapping: dict[str, Any] | None, *, label: str) -> dict[str, str]:
    if not mapping:
        return {}
    out: dict[str, str] = {}
    for k, v in mapping.items():
        ks, vs = str(k), str(v)
        if any(ch in ks or ch in vs for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Invalid control character in probe {label}: {ks!r}")
        out[ks] = vs
    return out


def _validate_mirror_url(raw: str, *, env_name: str) -> str:
    """Validate an optional http(s) mirror/index/registry URL without shell or XML metacharacters."""
    if not isinstance(raw, str) or not raw or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw) or _ls_attr('_UNSAFE_MIRROR_CHAR_RE', _UNSAFE_MIRROR_CHAR_RE).search(raw):
        raise ValueError(f'Invalid {env_name}: must be a clean http(s) URL without spaces or control/shell characters')
    parsed = _ls_attr('urllib', urllib).parse.urlsplit(raw)
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f'Invalid {env_name}: malformed port in {raw!r}') from exc
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username is not None or (parsed.password is not None) or parsed.query or parsed.fragment:
        raise ValueError(f'Invalid {env_name}: must be an http:// or https:// URL without userinfo, query, or fragment')
    return raw


def _read_mirror_url_env(env_name: str) -> str | None:
    raw = _ls_attr('os', os).environ.get(env_name)
    if raw is None or raw == '':
        return None
    return _ls_attr('_validate_mirror_url', _validate_mirror_url)(raw, env_name=env_name)


def _validate_goproxy(raw: str) -> str:
    """Validate comma-separated ``SHADOWLENS_GOPROXY`` entries (http(s) URL, ``direct``, or ``off``)."""
    if not isinstance(raw, str) or not raw or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw) or _ls_attr('_UNSAFE_MIRROR_CHAR_RE', _UNSAFE_MIRROR_CHAR_RE).search(raw):
        raise ValueError("Invalid SHADOWLENS_GOPROXY: must be comma-separated http(s) URLs, 'direct', or 'off'")
    parts = raw.split(',')
    validated: list[str] = []
    for part in parts:
        if not part:
            raise ValueError('Invalid SHADOWLENS_GOPROXY: empty entry in comma-separated list')
        if part in {'direct', 'off'}:
            validated.append(part)
        else:
            validated.append(_ls_attr('_validate_mirror_url', _validate_mirror_url)(part, env_name='SHADOWLENS_GOPROXY'))
    return ','.join(validated)


def _read_goproxy_env(env_name: str='SHADOWLENS_GOPROXY') -> str | None:
    raw = _ls_attr('os', os).environ.get(env_name)
    if raw is None or raw == '':
        return None
    return _ls_attr('_validate_goproxy', _validate_goproxy)(raw)


def _build_maven_settings_xml(*, m2_local: str, mirror_url: str) -> str:
    safe_mirror = _ls_attr('_validate_mirror_url', _validate_mirror_url)(mirror_url, env_name='SHADOWLENS_MAVEN_MIRROR_URL')
    return f"""<?xml version="1.0" encoding="UTF-8"?>\n<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">\n  <localRepository>{_ls_attr('xml_escape', xml_escape)(m2_local)}</localRepository>\n  <mirrors>\n    <mirror>\n      <id>shadowlens-mirror</id>\n      <mirrorOf>external:*</mirrorOf>\n      <name>Configured Maven Mirror</name>\n      <url>{_ls_attr('xml_escape', xml_escape)(safe_mirror)}</url>\n    </mirror>\n  </mirrors>\n</settings>\n"""


def _find_prewarm_base_volume(client: docker.DockerClient, vol_name: str) -> str | None:
    """Return ``vol_name`` only if it exists and carries exact label ``shadowlens.prewarm_base='true'``."""
    try:
        vol = client.volumes.get(vol_name)
    except NotFound:
        return None
    except DockerException:
        logger.warning('Failed to inspect prewarm base volume %r', vol_name, exc_info=True)
        return None
    attrs = getattr(vol, 'attrs', None)
    labels = attrs.get('Labels') if isinstance(attrs, dict) else None
    if not isinstance(labels, dict) or labels.get(_ls_attr('_PREWARM_BASE_LABEL_KEY', _PREWARM_BASE_LABEL_KEY)) != 'true' or labels.get('shadowlens.managed') == 'true':
        logger.warning("Ignoring prewarm base volume %r: requires %s='true' and must not have shadowlens.managed='true'", vol_name, _ls_attr('_PREWARM_BASE_LABEL_KEY', _PREWARM_BASE_LABEL_KEY))
        return None
    return vol_name


def _is_transient_build_error(logs: str) -> bool:
    """Return True when build output matches known transient network or DNS failures."""
    low = (logs or '').lower()
    return any(marker in low for marker in _ls_attr('_TRANSIENT_BUILD_ERROR_MARKERS', _TRANSIENT_BUILD_ERROR_MARKERS))
