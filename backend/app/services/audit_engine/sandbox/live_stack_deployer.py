"""Productized, container-escape-hardened Managed Live Stack Deployer.

Builds and launches isolated per-run target application stacks (with optional
ephemeral MySQL, PostgreSQL, and Redis sidecars) strictly inside a dedicated
Docker ``internal=True`` bridge network (zero public egress, zero host port
publishing, zero host bind mounts, zero Docker socket exposure) and exposes a
locked same-origin HTTP probe for dynamic security verification.

Security invariants:
- NEVER reads, parses, or executes untrusted repository ``docker-compose.yml``
  or ``Dockerfile`` directives (volumes, privileged flags, caps, commands).
- Source code is transferred exclusively via ``project_archive`` tar streams
  (preserving 512 MiB / 50,000-file caps and skipping symlinks/FIFOs).
- Every runtime container enforces ``cap_drop=["ALL"]``,
  ``security_opt=["no-new-privileges:true"]``, ``privileged=False``,
  ``devices=[]``, ``ipc_mode="private"``, bounded memory/swap/PIDs/ulimits,
  and non-root execution.
- Runtime app, DB, Redis, and probe containers attach ONLY to the per-run
  ``internal=True`` network (working around the docker-py quirk where passing
  ``network`` + ``networking_config`` together to ``containers.create()``
  silently drops DNS aliases).
- ``probe_http()`` locks scheme/host/port strictly to ``http://app:<app_port>``
  and disables cross-origin redirects so zero pivoting is possible.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import concurrent.futures
import hashlib
import inspect
import io
import json
import logging
import math
import os
import re
import secrets
import sys
import tarfile
import time
import urllib.parse
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any, Self
from xml.sax.saxutils import escape as xml_escape

import docker
from docker.errors import DockerException, NotFound
from docker.types import Mount, Ulimit
from pydantic import BaseModel, Field

from ..live_authz_prober import MultiRoleSessionJar, _classify_response_guard
from ._workspace import MAX_ARCHIVE_FILES, MAX_ARCHIVE_TOTAL_BYTES, project_archive
from .client import create_docker_client
from .manager import _validate_exec_env

logger = logging.getLogger(__name__)

DEFAULT_APP_PORT = 8080
DEFAULT_BASE_SANDBOX_IMAGE = "deepaudit/sandbox:latest"
DEFAULT_JVM_GO_SANDBOX_IMAGE = "deepaudit/sandbox-jvm-go:latest"
DEFAULT_BUILDER_SANDBOX_IMAGE = "shadowlens/sandbox-builder:latest"
DEFAULT_MAVEN_BUILD_IMAGE = "maven:3.9-eclipse-temurin-17"
DEFAULT_MYSQL_IMAGE = "mysql:8.0"
DEFAULT_POSTGRES_IMAGE = "postgres:16-alpine"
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
_MAX_SQL_INIT_BYTES = 32 * 1024 * 1024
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

_PROBE_SCRIPT = r"""
import base64
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

req_data = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
base_url = str(req_data["base_url"]).rstrip("/")
base_parsed = urllib.parse.urlsplit(base_url)
expected_port = base_parsed.port or (443 if base_parsed.scheme == "https" else 80)

method = str(req_data.get("method", "GET")).upper()
raw_path = str(req_data.get("path", "/") or "/")

if any(ch in raw_path for ch in ("\r", "\n", "\x00")) or raw_path.startswith("//") or raw_path.startswith("\\"):
    print(json.dumps({
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": 0,
        "error": "Off-origin or malformed path blocked",
    }))
    sys.exit(0)

if "://" in raw_path or (":" in raw_path.split("/", 1)[0] and not raw_path.startswith("/")):
    parsed = urllib.parse.urlsplit(raw_path)
    actual_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if (
        parsed.scheme != base_parsed.scheme
        or parsed.hostname != base_parsed.hostname
        or actual_port != expected_port
        or parsed.username is not None
        or parsed.password is not None
    ):
        print(json.dumps({
            "status_code": 0,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "duration_ms": 0,
            "error": f"Off-origin URL blocked: {parsed.scheme}://{parsed.netloc}",
        }))
        sys.exit(0)
    url = raw_path
else:
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path
    url = base_url + raw_path

params = req_data.get("params") or {}
if params:
    sep = "&" if "?" in url else "?"
    url = url + sep + urllib.parse.urlencode(params, doseq=True)

final_parsed = urllib.parse.urlsplit(url)
final_port = final_parsed.port or (443 if final_parsed.scheme == "https" else 80)
if (
    final_parsed.scheme != base_parsed.scheme
    or final_parsed.hostname != base_parsed.hostname
    or final_port != expected_port
    or final_parsed.username is not None
    or final_parsed.password is not None
):
    print(json.dumps({
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": 0,
        "error": "Off-origin URL blocked after normalization",
    }))
    sys.exit(0)

headers = {str(k): str(v) for k, v in (req_data.get("headers") or {}).items()}
cookies = req_data.get("cookies") or {}
if cookies:
    ck = "; ".join(f"{k}={v}" for k, v in cookies.items())
    headers["Cookie"] = (headers["Cookie"] + "; " + ck) if headers.get("Cookie") else ck

body = req_data.get("body")
data_bytes = None
if body is not None:
    if isinstance(body, (dict, list)):
        data_bytes = json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    else:
        data_bytes = str(body).encode("utf-8")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


opener = urllib.request.build_opener(_NoRedirectHandler())
request = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
started = time.monotonic()
timeout_s = min(max(float(req_data.get("timeout", 10.0)), 0.5), 30.0)
try:
    with opener.open(request, timeout=timeout_s) as resp:
        raw = resp.read(16384)
        out = {
            "status_code": int(resp.status),
            "headers": {k: v for k, v in resp.headers.items()},
            "set_cookies": resp.headers.get_all("Set-Cookie") or [],
            "body_preview": raw.decode("utf-8", errors="replace")[:3500],
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": None,
        }
except urllib.error.HTTPError as exc:
    raw = exc.read(16384) if exc.fp else b""
    out = {
        "status_code": int(exc.code),
        "headers": {k: v for k, v in exc.headers.items()} if exc.headers else {},
        "set_cookies": (exc.headers.get_all("Set-Cookie") or []) if exc.headers else [],
        "body_preview": raw.decode("utf-8", errors="replace")[:3500],
        "duration_ms": int((time.monotonic() - started) * 1000),
        "error": None,
    }
except Exception as exc:
    out = {
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": int((time.monotonic() - started) * 1000),
        "error": f"{type(exc).__name__}: {exc}",
    }

print(json.dumps(out))
"""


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
    return re.sub(r"[-_.]", "", str(key or "")).lower()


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


def _extract_framework_runtime_overrides(
    blueprint: StackBlueprint,
    framework_truth: Any,
) -> tuple[list[str], dict[str, str], list[str]]:
    """Derive non-invasive isolated-container test overrides from ``framework_truth``.

    NEVER modifies repository files on disk and is applied ONLY inside disposable
    ``ManagedLiveStack`` containers (never ``external_staging``).
    """
    if framework_truth is None:
        return [], {}, []

    frameworks, facts, flags = _truth_table_views(framework_truth)
    jvm_args: list[str] = []
    env_overrides: dict[str, str] = {}
    notes: list[str] = []

    all_entries: list[tuple[str, Mapping[str, Any]]] = [
        (str(f.get("key") or ""), f) for f in facts
    ] + [(k, v) for k, v in flags.items()]

    lang = blueprint.language.lower()
    fw = blueprint.framework.lower()

    if lang == "java":
        captcha_props: list[str] = []
        for key, entry in all_entries:
            norm = _norm_truth_key(key)
            entry_fw = str(entry.get("framework") or "").lower()
            if (
                ("shirocaptchaenabled" in norm or norm.endswith("captchaenabled"))
                and _fact_is_enabled(entry)
                and (
                    "shiro" in norm
                    or "shiro" in entry_fw
                    or "shiro" in frameworks
                    or "ruoyi" in norm
                    or blueprint.is_ruoyi
                )
            ):
                cleaned_key = key.strip()
                prop = (
                    cleaned_key
                    if _SAFE_JVM_PROP_RE.match(cleaned_key)
                    else (
                        "shiro.user.captchaEnabled"
                        if blueprint.is_ruoyi
                        else "shiro.captchaEnabled"
                    )
                )
                if prop not in captcha_props:
                    captcha_props.append(prop)
        if (
            captcha_props
            and blueprint.is_ruoyi
            and "shiro.user.captchaEnabled" not in captcha_props
        ):
            captcha_props.insert(0, "shiro.user.captchaEnabled")
        for prop in captcha_props:
            flag = f"-D{prop}=false"
            jvm_args.append(flag)
            notes.append(f"Injected isolated JVM flag {flag}")
    elif lang == "python":
        has_captcha = any(
            "captcha" in _norm_truth_key(key) and _fact_is_enabled(entry)
            for key, entry in all_entries
        )
        if fw == "django" or "django" in frameworks:
            env_overrides.setdefault("DJANGO_ALLOWED_HOSTS", "*")
            notes.append("Injected isolated Django test env DJANGO_ALLOWED_HOSTS=*")
            if has_captcha:
                env_overrides["CAPTCHA_TEST_MODE"] = "true"
                env_overrides["DJANGO_CAPTCHA_ENABLED"] = "0"
                notes.append("Injected isolated Django captcha test-mode env")
        elif fw == "fastapi" or "fastapi" in frameworks:
            if has_captcha:
                env_overrides["CAPTCHA_ENABLED"] = "false"
                notes.append("Injected isolated FastAPI captcha override CAPTCHA_ENABLED=false")
    elif lang == "node":
        if any(
            "captcha" in _norm_truth_key(key) and _fact_is_enabled(entry)
            for key, entry in all_entries
        ):
            env_overrides["CAPTCHA_ENABLED"] = "false"
            notes.append("Injected isolated Node captcha override CAPTCHA_ENABLED=false")
    elif lang == "go":
        if any(
            "captcha" in _norm_truth_key(key) and _fact_is_enabled(entry)
            for key, entry in all_entries
        ):
            env_overrides["CAPTCHA_ENABLED"] = "false"
            notes.append("Injected isolated Go captcha override CAPTCHA_ENABLED=false")

    return jvm_args, env_overrides, notes


def _stack_ulimits() -> list[Ulimit]:
    return [
        Ulimit(name="core", soft=0, hard=0),
        Ulimit(name="nofile", soft=_STACK_MAX_NOFILE, hard=_STACK_MAX_NOFILE),
        Ulimit(name="fsize", soft=_STACK_MAX_FSIZE_BYTES, hard=_STACK_MAX_FSIZE_BYTES),
    ]


def _safe_read_text(path: Path, *, max_bytes: int = _MAX_MANIFEST_BYTES) -> str:
    """Read a regular non-symlink file with a strict size cap; never touches compose files."""
    if path.name.lower() in _IGNORED_UNTRUSTED_FILES:
        return ""
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        with path.open("rb") as fh:
            data = fh.read(max_bytes)
        return data.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _safe_rel_posix(root: Path, path: Path) -> str | None:
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root):
            return None
        return resolved.relative_to(root).as_posix()
    except OSError:
        return None


def _collect_sql_init_files(root: Path) -> list[str]:
    """Collect regular non-symlink SQL init files under sql/ (schema before quartz)."""
    candidates: list[str] = []
    for subdir_name in ("sql", "db"):
        subdir = root / subdir_name
        if subdir.is_symlink() or not subdir.is_dir():
            continue
        for entry in sorted(subdir.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.suffix.lower() != ".sql":
                continue
            rel = _safe_rel_posix(root, entry)
            if rel:
                candidates.append(rel)
    # Sort so core schema SQL runs before auxiliary quartz/job scripts.
    return sorted(
        candidates,
        key=lambda rel: (
            1 if "quartz" in Path(rel).name.lower() else 0,
            Path(rel).name.lower(),
            rel,
        ),
    )


def _collect_spring_configs(root: Path) -> list[tuple[str, str]]:
    """Collect up to 20 application*.yml/yaml/properties files without touching compose files."""
    results: list[tuple[str, str]] = []
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_SCAN_DIRS and not d.startswith("."))
        folder_path = Path(folder)
        depth = len(folder_path.relative_to(root).parts)
        if depth > 5:
            dirs[:] = []
            continue
        for fname in sorted(files):
            lower = fname.lower()
            if lower in _IGNORED_UNTRUSTED_FILES:
                continue
            if not (
                lower.startswith("application") and lower.endswith((".yml", ".yaml", ".properties"))
            ):
                continue
            fpath = folder_path / fname
            rel = _safe_rel_posix(root, fpath)
            if not rel:
                continue
            text = _safe_read_text(fpath)
            if text:
                results.append((rel, text))
            if len(results) >= 20:
                return results
    return results


def _detect_java_blueprint(root: Path) -> StackBlueprint | None:
    pom_path = root / "pom.xml"
    gradle_path = (
        root / "build.gradle"
        if (root / "build.gradle").is_file() and not (root / "build.gradle").is_symlink()
        else root / "build.gradle.kts"
    )
    has_pom = pom_path.is_file() and not pom_path.is_symlink()
    has_gradle = gradle_path.is_file() and not gradle_path.is_symlink()
    if not (has_pom or has_gradle):
        return None

    manifests: list[str] = []
    corpus_parts: list[str] = []
    if has_pom:
        manifests.append("pom.xml")
        corpus_parts.append(_safe_read_text(pom_path))
        # Inspect immediate child module pom.xml files (e.g. ruoyi-admin/pom.xml).
        for child in sorted(root.iterdir(), key=lambda p: p.name):
            if child.is_symlink() or not child.is_dir() or child.name in _SKIP_SCAN_DIRS:
                continue
            sub_pom = child / "pom.xml"
            if sub_pom.is_file() and not sub_pom.is_symlink():
                rel = _safe_rel_posix(root, sub_pom)
                if rel:
                    manifests.append(rel)
                    corpus_parts.append(_safe_read_text(sub_pom))
    else:
        manifests.append(gradle_path.name)
        corpus_parts.append(_safe_read_text(gradle_path))

    spring_configs = _collect_spring_configs(root)
    for rel, text in spring_configs:
        manifests.append(rel)
        corpus_parts.append(text)

    corpus = "\n".join(corpus_parts)
    lower_corpus = corpus.lower()

    is_ruoyi = (
        "com.ruoyi" in lower_corpus
        or "ruoyi-admin" in lower_corpus
        or bool(re.search(r"^\s*ruoyi\s*:", corpus, re.M))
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
        if match := _JDBC_MYSQL_DB_RE.search(corpus):
            candidate = match.group(1).replace("-", "_")
            if _SAFE_DB_NAME_RE.match(candidate):
                db_name = candidate
    elif needs_postgres:
        if match := _JDBC_PG_DB_RE.search(corpus):
            candidate = match.group(1).replace("-", "_")
            if _SAFE_DB_NAME_RE.match(candidate):
                db_name = candidate

    sql_init_files = _collect_sql_init_files(root)

    hints: list[str] = []
    if is_ruoyi:
        hints.append("RuoYi default seed accounts in SQL init (admin/admin123, ry/admin123)")
        if "captchaenabled: true" in lower_corpus:
            hints.append("captchaEnabled=true on /login")
    druid_u = _DRUID_USER_RE.search(corpus)
    druid_p = _DRUID_PASS_RE.search(corpus)
    if druid_u and druid_p:
        hints.append(f"Druid console configured at /druid ({druid_u.group(1)}/{druid_p.group(1)})")

    build_image = DEFAULT_MAVEN_BUILD_IMAGE if has_pom else DEFAULT_JVM_GO_SANDBOX_IMAGE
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
        f"--server.port={DEFAULT_APP_PORT}",
    ]
    if is_ruoyi:
        run_cmd.extend(
            [
                "--ruoyi.profile=/tmp/ruoyi-upload",
                "--logging.file.path=/tmp/logs",
            ]
        )

    health_paths = (
        ["/login", "/actuator/health", "/"]
        if is_ruoyi
        else ["/actuator/health", "/health", "/login", "/"]
    )

    return StackBlueprint(
        language="java",
        framework=framework,
        needs_mysql=needs_mysql,
        needs_postgres=needs_postgres,
        needs_redis=needs_redis,
        sql_init_files=sql_init_files,
        app_port=DEFAULT_APP_PORT,
        health_paths=health_paths,
        build_cmd=build_cmd,
        run_cmd=run_cmd,
        image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
        build_image=build_image,
        seed_credentials_hint="; ".join(hints) if hints else None,
        db_name=db_name,
        is_ruoyi=is_ruoyi,
        detected_manifests=manifests,
    )


def _find_go_main_package(root: Path) -> str | None:
    cmd_dir = root / "cmd"
    if cmd_dir.is_dir() and not cmd_dir.is_symlink():
        preferred = cmd_dir / "server" / "main.go"
        if preferred.is_file() and not preferred.is_symlink():
            return "./cmd/server"
        for sub in sorted(cmd_dir.iterdir(), key=lambda p: p.name):
            if sub.is_symlink() or not sub.is_dir():
                continue
            main_go = sub / "main.go"
            if main_go.is_file() and not main_go.is_symlink():
                pkg = f"./cmd/{sub.name}"
                if _SAFE_GO_PKG_RE.match(pkg):
                    return pkg
    root_main = root / "main.go"
    if root_main.is_file() and not root_main.is_symlink():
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
    if (root / "vendor" / "modules.txt").is_file() and not (
        root / "vendor" / "modules.txt"
    ).is_symlink():
        return False
    required, local_replaced = _parse_go_mod_requires_and_replaces(gomod_text)
    return bool(required - local_replaced)


def _go_mod_requires_cgo(root: Path, gomod_text: str) -> bool:
    if "github.com/mattn/go-sqlite3" in gomod_text.lower():
        return True
    for go_file in sorted(root.rglob("*.go"))[:40]:
        if any(part in _SKIP_SCAN_DIRS for part in go_file.relative_to(root).parts):
            continue
        text = _safe_read_text(go_file, max_bytes=32_768)
        if _GO_IMPORT_C_RE.search(text):
            return True
    return False


def _extract_go_viper_env(root: Path, *, app_port: int) -> dict[str, str]:
    """Generically detect Cobra/Viper ``SetEnvPrefix`` and wire referenced port/data/mode env vars."""
    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add(path: Path) -> None:
        if len(candidates) >= 20 or path.is_symlink() or not path.is_file():
            return
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            return
        if not resolved.is_relative_to(root) or resolved in seen:
            return
        low = path.name.lower()
        if not low.endswith(".go") or low.endswith("_test.go"):
            return
        seen.add(resolved)
        candidates.append(path)

    _add(root / "main.go")
    cmd_dir = root / "cmd"
    if cmd_dir.is_dir() and not cmd_dir.is_symlink():
        for entry in sorted(cmd_dir.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or entry.name in _SKIP_SCAN_DIRS:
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
        text = _safe_read_text(path, max_bytes=32_768)
        if not text:
            continue
        code_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("//")]
        chunks.append("\n".join(code_lines))
    corpus = "\n".join(chunks)
    if not corpus:
        return {}

    prefix: str | None = None
    for match in _GO_VIPER_ENV_PREFIX_RE.finditer(corpus):
        raw_prefix = match.group(1) if match.group(1) is not None else match.group(2)
        if raw_prefix and _SAFE_VIPER_PREFIX_RE.fullmatch(raw_prefix):
            prefix = raw_prefix.upper()
            break
    if prefix is None:
        return {}

    defaults = {
        "PORT": str(app_port),
        "DATA": "/tmp/data",
        "MODE": "demo",
    }
    env: dict[str, str] = {}
    for suffix, pattern in _GO_VIPER_KEY_PATTERNS:
        if pattern.search(corpus):
            env[f"{prefix}_{suffix}"] = defaults[suffix]
    return env


def _detect_go_blueprint(root: Path) -> StackBlueprint | None:
    gomod = root / "go.mod"
    if gomod.is_symlink() or not gomod.is_file():
        return None
    gomod_text = _safe_read_text(gomod)
    if not gomod_text:
        return None

    main_pkg = _find_go_main_package(root)
    if main_pkg is None or not _SAFE_GO_PKG_RE.match(main_pkg):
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

    # Inspect small Go source files for safe runtime env hints (e.g. API token header / export dir).
    app_env: dict[str, str] = {"PORT": str(DEFAULT_APP_PORT), "DATA_DIR": "/tmp/data"}
    app_env.update(_extract_go_viper_env(root, app_port=DEFAULT_APP_PORT))
    seed_hint: str | None = None
    go_corpus_chunks: list[str] = []
    for go_file in sorted(root.rglob("*.go"))[:30]:
        if any(part in _SKIP_SCAN_DIRS for part in go_file.relative_to(root).parts):
            continue
        go_corpus_chunks.append(_safe_read_text(go_file, max_bytes=32_768))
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
    return StackBlueprint(
        language="go",
        framework=framework,
        needs_mysql=needs_mysql,
        needs_postgres=needs_postgres,
        needs_redis=needs_redis,
        sql_init_files=_collect_sql_init_files(root),
        app_port=DEFAULT_APP_PORT,
        health_paths=health_paths,
        build_cmd=["go", "build", "-o", "/var/tmp/server", main_pkg],
        run_cmd=["/var/tmp/server"],
        image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
        build_image=DEFAULT_JVM_GO_SANDBOX_IMAGE,
        seed_credentials_hint=seed_hint,
        app_env=app_env,
        detected_manifests=["go.mod"],
    )


def _infer_python_framework(text: str) -> str | None:
    low = text.lower()
    if "fastapi" in low or "uvicorn" in low:
        return "fastapi"
    if "starlette" in low:
        return "starlette"
    if "flask" in low:
        return "flask"
    return None


def _match_python_file_entrypoint(
    text: str, module_name: str
) -> tuple[int, str, str | None] | None:
    """Score a Python source file for ASGI/WSGI entrypoint patterns (lower priority number wins)."""
    if match := _PY_TOPLEVEL_FW_RE.search(text):
        attr, fw_class = match.group(1), match.group(2).lower()
        entry = f"{module_name}:{attr}"
        if _SAFE_PY_ENTRYPOINT_RE.match(entry):
            return 1, entry, fw_class

    if match := _PY_TOPLEVEL_FACTORY_ASSIGN_RE.search(text):
        attr = match.group(1)
        entry = f"{module_name}:{attr}"
        if _SAFE_PY_ENTRYPOINT_RE.match(entry):
            return 1, entry, _infer_python_framework(text)

    if _PY_CREATE_APP_RE.search(text):
        entry = f"{module_name}:create_app"
        if _SAFE_PY_ENTRYPOINT_RE.match(entry):
            return 2, entry, _infer_python_framework(text)

    if match := _PY_UVICORN_RUN_TARGET_RE.search(text):
        target = match.group(1)
        if _SAFE_PY_ENTRYPOINT_RE.match(target):
            return 3, target, "fastapi"

    if _PY_UVICORN_RUN_RE.search(text):
        app_match = _PY_TOPLEVEL_APP_RE.search(text)
        attr = app_match.group(1) if app_match else "app"
        entry = f"{module_name}:{attr}"
        if _SAFE_PY_ENTRYPOINT_RE.match(entry):
            return 3, entry, "fastapi"

    if _PY_APP_RUN_RE.search(text) or _PY_FACTORY_RUN_RE.search(text):
        if _PY_FACTORY_RUN_RE.search(text) and not _PY_TOPLEVEL_APP_RE.search(text):
            entry = f"{module_name}:create_app"
        else:
            app_match = _PY_TOPLEVEL_APP_RE.search(text)
            attr = app_match.group(1) if app_match else "app"
            entry = f"{module_name}:{attr}"
        if _SAFE_PY_ENTRYPOINT_RE.match(entry):
            return 3, entry, _infer_python_framework(text) or "flask"

    if app_match := _PY_TOPLEVEL_APP_RE.search(text):
        entry = f"{module_name}:{app_match.group(1)}"
        if _SAFE_PY_ENTRYPOINT_RE.match(entry):
            return 4, entry, _infer_python_framework(text)

    return None


def _iter_python_entrypoint_candidates(root: Path) -> list[tuple[Path, str]]:
    """Yield preferred entrypoints first, then root-level and 1-level package .py files."""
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
        if not resolved.is_relative_to(root) or resolved in seen:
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
        if low in _PY_SKIP_FILES or low.startswith("test_") or low.endswith("_test.py"):
            continue
        stem = entry.stem
        if not stem.isidentifier():
            continue
        _add(entry, stem)

    for subdir in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if subdir.is_symlink() or not subdir.is_dir():
            continue
        if (
            subdir.name in _PY_SKIP_SCAN_DIRS
            or subdir.name.startswith(".")
            or not subdir.name.isidentifier()
        ):
            continue
        for entry in sorted(subdir.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.suffix != ".py":
                continue
            low = entry.name.lower()
            if (
                low in _PY_SKIP_FILES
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


def _find_python_entrypoint(root: Path) -> tuple[str | None, str | None]:
    """Return (asgi_or_wsgi_entrypoint, detected_framework_hint)."""
    best: tuple[int, str, str | None] | None = None
    for fpath, module_name in _iter_python_entrypoint_candidates(root):
        text = _safe_read_text(fpath, max_bytes=65_536)
        if not text:
            continue
        hit = _match_python_file_entrypoint(text, module_name)
        if hit is None:
            continue
        if hit[0] == 1:
            return hit[1], hit[2]
        if best is None or hit[0] < best[0]:
            best = hit
    if best is not None:
        return best[1], best[2]
    return None, None


def _is_import_error_try(node: ast.Try) -> bool:
    for handler in node.handlers:
        if handler.type is None:
            return True
        if isinstance(handler.type, ast.Name) and handler.type.id in {
            "ImportError",
            "ModuleNotFoundError",
            "Exception",
            "BaseException",
        }:
            return True
        if isinstance(handler.type, ast.Tuple):
            for elt in handler.type.elts:
                if isinstance(elt, ast.Name) and elt.id in {
                    "ImportError",
                    "ModuleNotFoundError",
                    "Exception",
                    "BaseException",
                }:
                    return True
    return False


def _is_type_checking_if(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _extract_unconditional_imports_from_stmts(
    stmts: list[ast.stmt],
    out: set[str],
    *,
    include_create_app: bool = False,
) -> None:
    for stmt in stmts:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                top = alias.name.split(".", 1)[0]
                if top:
                    out.add(top)
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.level == 0 and stmt.module:
                top = stmt.module.split(".", 1)[0]
                if top:
                    out.add(top)
        elif isinstance(stmt, ast.Try):
            if _is_import_error_try(stmt):
                continue
            _extract_unconditional_imports_from_stmts(stmt.body, out)
            _extract_unconditional_imports_from_stmts(stmt.orelse, out)
            _extract_unconditional_imports_from_stmts(stmt.finalbody, out)
        elif isinstance(stmt, ast.If):
            if _is_type_checking_if(stmt):
                continue
            _extract_unconditional_imports_from_stmts(stmt.body, out)
            _extract_unconditional_imports_from_stmts(stmt.orelse, out)
        elif isinstance(stmt, ast.With) or isinstance(stmt, ast.AsyncWith):
            _extract_unconditional_imports_from_stmts(stmt.body, out)
        elif include_create_app and isinstance(stmt, ast.FunctionDef) and stmt.name == "create_app":
            _extract_unconditional_imports_from_stmts(stmt.body, out)


def _collect_unconditional_python_imports(root: Path, run_cmd: list[str]) -> tuple[list[str], bool]:
    """Collect unconditional third-party top-level imports across the app source tree.

    Skips ``try ... except ImportError`` guards and ``if TYPE_CHECKING:`` blocks so
    apps with compatibility shims stay on the fast zero-network path.
    """
    local_modules: set[str] = set()
    for entry in root.iterdir():
        if entry.is_symlink() or entry.name.startswith("."):
            continue
        if entry.is_file() and entry.suffix == ".py":
            local_modules.add(entry.stem)
        elif entry.is_dir() and entry.name not in _PY_SKIP_SCAN_DIRS and entry.name.isidentifier():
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
        if not resolved.is_relative_to(root) or resolved in seen_files:
            return
        text = _safe_read_text(fpath, max_bytes=65_536)
        if not text:
            return
        seen_files.add(resolved)
        scanned += 1
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return
        parsed_any = True
        _extract_unconditional_imports_from_stmts(tree.body, raw_imports, include_create_app=True)

    # Prioritize top-level package __init__.py files so large repos cannot crowd them out.
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if scanned >= 50:
            break
        if (
            entry.is_symlink()
            or not entry.is_dir()
            or entry.name in _PY_SKIP_SCAN_DIRS
            or entry.name.startswith(".")
        ):
            continue
        _scan_py_file(entry / "__init__.py")

    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _PY_SKIP_SCAN_DIRS and not d.startswith("."))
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
            if low in _PY_SKIP_FILES or low.startswith("test_") or low.endswith("_test.py"):
                continue
            _scan_py_file(Path(folder) / fname)
        if scanned >= 64:
            break

    # Also ensure the CLI runner module itself (e.g. uvicorn / flask) is present.
    if "-m" in run_cmd:
        idx = run_cmd.index("-m")
        if idx + 1 < len(run_cmd):
            runner_mod = run_cmd[idx + 1].split(".", 1)[0]
            if _PY_MODULE_NAME_RE.match(runner_mod):
                raw_imports.add(runner_mod)

    stdlib = sys.stdlib_module_names - _PY_MISSING_MOD_TO_PACKAGE.keys()
    filtered = sorted(
        mod
        for mod in raw_imports
        if _PY_MODULE_NAME_RE.match(mod) and mod not in stdlib and mod not in local_modules
    )
    return filtered[:64], parsed_any


def _parse_python_requirement_modules(req_path: Path) -> list[str]:
    """Parse probable top-level import module names from requirements.txt for Linux Python."""
    modules: list[str] = []
    seen: set[str] = set()
    for raw_line in _safe_read_text(req_path).splitlines():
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
                or "cygwin" in marker_low
            ) and "linux" not in marker_low:
                continue
            line = req_part.strip()
        match = _PY_REQ_NAME_RE.match(line)
        if not match:
            continue
        dist = match.group(1).lower()
        mod = _PY_DIST_TO_IMPORT.get(dist, dist.replace("-", "_").replace(".", "_"))
        if _PY_MODULE_NAME_RE.match(mod) and mod not in seen:
            seen.add(mod)
            modules.append(mod)
        if len(modules) >= 64:
            break
    return modules


def _detect_python_blueprint(root: Path) -> StackBlueprint | None:
    req_path = root / "requirements.txt"
    pyproject_path = root / "pyproject.toml"
    has_req = req_path.is_file() and not req_path.is_symlink()
    has_pyproject = pyproject_path.is_file() and not pyproject_path.is_symlink()
    if not (has_req or has_pyproject):
        return None

    manifests: list[str] = []
    manifest_lines: list[str] = []
    if has_req:
        manifests.append("requirements.txt")
        for line in _safe_read_text(req_path).splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                manifest_lines.append(stripped.lower())
    if has_pyproject:
        manifests.append("pyproject.toml")
        manifest_lines.append(_safe_read_text(pyproject_path).lower())

    dep_text = "\n".join(manifest_lines)
    entrypoint, code_fw = _find_python_entrypoint(root)

    framework: str | None = code_fw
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
    if not _SAFE_PY_ENTRYPOINT_RE.match(entrypoint):
        return None

    needs_mysql = any(
        tok in dep_text for tok in ("pymysql", "mysqlclient", "mysql-connector", "aiomysql")
    )
    needs_postgres = any(tok in dep_text for tok in ("psycopg", "psycopg2", "asyncpg"))
    needs_redis = any(tok in dep_text for tok in ("redis", "aioredis", "celery"))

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
            str(DEFAULT_APP_PORT),
        ]
    elif framework == "django":
        run_cmd = [
            "python3",
            "manage.py",
            "runserver",
            f"0.0.0.0:{DEFAULT_APP_PORT}",
            "--noreload",
        ]
    else:
        run_cmd = [
            "python3",
            "-m",
            "uvicorn",
            entrypoint,
        ]
        if entrypoint.endswith(":create_app"):
            run_cmd.append("--factory")
        run_cmd.extend(
            [
                "--host",
                "0.0.0.0",
                "--port",
                str(DEFAULT_APP_PORT),
            ]
        )

    app_env = {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": "/workspace",
        "BENCH_DB_PATH": "/tmp/bench.db",
        "BENCH_EXPORT_DIR": "/tmp/exports",
    }
    health_paths = ["/health", "/docs", "/healthz", "/"]

    return StackBlueprint(
        language="python",
        framework=framework,
        needs_mysql=needs_mysql,
        needs_postgres=needs_postgres,
        needs_redis=needs_redis,
        sql_init_files=_collect_sql_init_files(root),
        app_port=DEFAULT_APP_PORT,
        health_paths=health_paths,
        build_cmd=None,
        run_cmd=run_cmd,
        image=DEFAULT_BASE_SANDBOX_IMAGE,
        build_image=None,
        app_env=app_env,
        detected_manifests=manifests,
    )


def _detect_node_blueprint(root: Path) -> StackBlueprint | None:
    pkg_path = root / "package.json"
    if pkg_path.is_symlink() or not pkg_path.is_file():
        return None
    raw = _safe_read_text(pkg_path)
    if not raw:
        return None
    try:
        pkg = json.loads(raw)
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
        if _SAFE_NODE_ENTRY_RE.match(cleaned) and (root / cleaned).is_file():
            entry = cleaned
    if entry is None:
        for cand in ("server.js", "app.js", "index.js", "src/server.js", "src/index.js"):
            p = root / cand
            if p.is_file() and not p.is_symlink():
                entry = cand
                break

    if framework is None and entry is None:
        return None
    if entry is None:
        entry = "index.js"

    return StackBlueprint(
        language="node",
        framework=framework or "node_http",
        needs_mysql=bool(dep_names & {"mysql", "mysql2"}),
        needs_postgres=bool(dep_names & {"pg", "postgres", "prisma", "@prisma/client"}),
        needs_redis=bool(dep_names & {"redis", "ioredis"}),
        sql_init_files=_collect_sql_init_files(root),
        app_port=DEFAULT_APP_PORT,
        health_paths=["/health", "/healthz", "/"],
        build_cmd=None,
        run_cmd=["node", entry],
        image=DEFAULT_BASE_SANDBOX_IMAGE,
        build_image=None,
        app_env={"PORT": str(DEFAULT_APP_PORT), "NODE_ENV": "development"},
        detected_manifests=["package.json"],
    )


def detect_stack_blueprint(
    project_root: Path,
    *,
    framework_truth: Any = None,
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
        _detect_java_blueprint,
        _detect_go_blueprint,
        _detect_python_blueprint,
        _detect_node_blueprint,
    ):
        blueprint = detector(root)
        if blueprint is not None:
            if framework_truth is not None:
                jvm_args, env_overrides, _ = _extract_framework_runtime_overrides(
                    blueprint, framework_truth
                )
                if jvm_args:
                    blueprint.runtime_jvm_args = list(jvm_args)
                if env_overrides:
                    blueprint.runtime_env_overrides = dict(env_overrides)
            return blueprint
    return None


def _validate_and_lock_probe_url(
    base_url: str,
    raw_path: str,
) -> tuple[str | None, str | None]:
    """Validate and lock a probe path strictly to ``base_url`` (``http://app:<port>``).

    Returns ``(locked_path_or_url, error_message)``.
    """
    if not isinstance(raw_path, str):
        return None, "Invalid probe path type"
    cleaned = raw_path.strip() or "/"
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")) or any(ch.isspace() for ch in cleaned):
        return None, "Malformed probe path containing whitespace or control characters"
    if cleaned.startswith("//") or cleaned.startswith("\\"):
        return None, f"Off-origin protocol-relative URL blocked: {cleaned}"

    base_parsed = urllib.parse.urlsplit(base_url.rstrip("/"))
    expected_scheme = base_parsed.scheme
    expected_host = base_parsed.hostname
    try:
        expected_port = base_parsed.port or (443 if expected_scheme == "https" else 80)
    except ValueError:
        return None, f"Invalid probe base URL port: {base_url}"

    if _URI_SCHEME_RE.match(cleaned) or "://" in cleaned:
        parsed = urllib.parse.urlsplit(cleaned)
        try:
            actual_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return None, f"Malformed probe URL port: {cleaned}"
        if (
            parsed.scheme != expected_scheme
            or parsed.hostname != expected_host
            or actual_port != expected_port
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None, f"Off-origin URL blocked: {parsed.scheme}://{parsed.netloc or parsed.path}"
        normalized = cleaned
    else:
        if not cleaned.startswith("/"):
            cleaned = "/" + cleaned
        normalized = base_url.rstrip("/") + cleaned

    final_parsed = urllib.parse.urlsplit(normalized)
    try:
        final_port = final_parsed.port or (443 if final_parsed.scheme == "https" else 80)
    except ValueError:
        return None, f"Malformed probe URL port after normalization: {cleaned}"
    if (
        final_parsed.scheme != expected_scheme
        or final_parsed.hostname != expected_host
        or final_port != expected_port
        or final_parsed.username is not None
        or final_parsed.password is not None
    ):
        return None, f"Off-origin URL blocked after normalization: {cleaned}"
    return normalized, None


def _make_tar_from_bytes(items: dict[str, bytes], *, mode: int = 0o444) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in items.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = mode
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_writable_subdir_tar(
    dirname: str,
    *,
    uid: int = 65534,
    gid: int = 65534,
    mode: int = 0o755,
) -> bytes:
    """Create a tar containing a single directory owned by ``uid:gid`` for named volume init."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name=dirname)
        info.type = tarfile.DIRTYPE
        info.uid = uid
        info.gid = gid
        info.mode = mode
        tf.addfile(info)
    return buf.getvalue()


def _probe_error_dict(error: str, *, duration_ms: int = 0) -> dict[str, Any]:
    return {
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": duration_ms,
        "error": error,
    }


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
    if (
        not isinstance(raw, str)
        or not raw
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw)
        or _UNSAFE_MIRROR_CHAR_RE.search(raw)
    ):
        raise ValueError(
            f"Invalid {env_name}: must be a clean http(s) URL without spaces or control/shell characters"
        )
    parsed = urllib.parse.urlsplit(raw)
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid {env_name}: malformed port in {raw!r}") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            f"Invalid {env_name}: must be an http:// or https:// URL without userinfo, query, or fragment"
        )
    return raw


def _read_mirror_url_env(env_name: str) -> str | None:
    raw = os.environ.get(env_name)
    if raw is None or raw == "":
        return None
    return _validate_mirror_url(raw, env_name=env_name)


def _validate_goproxy(raw: str) -> str:
    """Validate comma-separated ``SHADOWLENS_GOPROXY`` entries (http(s) URL, ``direct``, or ``off``)."""
    if (
        not isinstance(raw, str)
        or not raw
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw)
        or _UNSAFE_MIRROR_CHAR_RE.search(raw)
    ):
        raise ValueError(
            "Invalid SHADOWLENS_GOPROXY: must be comma-separated http(s) URLs, 'direct', or 'off'"
        )
    parts = raw.split(",")
    validated: list[str] = []
    for part in parts:
        if not part:
            raise ValueError("Invalid SHADOWLENS_GOPROXY: empty entry in comma-separated list")
        if part in {"direct", "off"}:
            validated.append(part)
        else:
            validated.append(_validate_mirror_url(part, env_name="SHADOWLENS_GOPROXY"))
    return ",".join(validated)


def _read_goproxy_env(env_name: str = "SHADOWLENS_GOPROXY") -> str | None:
    raw = os.environ.get(env_name)
    if raw is None or raw == "":
        return None
    return _validate_goproxy(raw)


def _build_maven_settings_xml(*, m2_local: str, mirror_url: str) -> str:
    safe_mirror = _validate_mirror_url(mirror_url, env_name="SHADOWLENS_MAVEN_MIRROR_URL")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">\n'
        f"  <localRepository>{xml_escape(m2_local)}</localRepository>\n"
        "  <mirrors>\n"
        "    <mirror>\n"
        "      <id>shadowlens-mirror</id>\n"
        "      <mirrorOf>external:*</mirrorOf>\n"
        "      <name>Configured Maven Mirror</name>\n"
        f"      <url>{xml_escape(safe_mirror)}</url>\n"
        "    </mirror>\n"
        "  </mirrors>\n"
        "</settings>\n"
    )


def _find_prewarm_base_volume(client: docker.DockerClient, vol_name: str) -> str | None:
    """Return ``vol_name`` only if it exists and carries exact label ``shadowlens.prewarm_base='true'``."""
    try:
        vol = client.volumes.get(vol_name)
    except NotFound:
        return None
    except DockerException:
        logger.warning("Failed to inspect prewarm base volume %r", vol_name, exc_info=True)
        return None
    attrs = getattr(vol, "attrs", None)
    labels = attrs.get("Labels") if isinstance(attrs, dict) else None
    if (
        not isinstance(labels, dict)
        or labels.get(_PREWARM_BASE_LABEL_KEY) != "true"
        or labels.get("shadowlens.managed") == "true"
    ):
        logger.warning(
            "Ignoring prewarm base volume %r: requires %s='true' and must not have shadowlens.managed='true'",
            vol_name,
            _PREWARM_BASE_LABEL_KEY,
        )
        return None
    return vol_name


def _is_transient_build_error(logs: str) -> bool:
    """Return True when build output matches known transient network or DNS failures."""
    low = (logs or "").lower()
    return any(marker in low for marker in _TRANSIENT_BUILD_ERROR_MARKERS)


class ManagedLiveStack:
    """Lifecycle manager for an isolated, hardened Docker live-target stack."""

    def __init__(
        self,
        blueprint: StackBlueprint,
        project_root: Path,
        *,
        task_id: str,
        stack_id: str | None = None,
        client: docker.DockerClient | None = None,
        allow_dependency_cache: bool = False,
        prebuilt_jar_path: Path | None = None,
        extra_env: dict[str, str] | None = None,
        startup_timeout: float = 90.0,
        build_timeout: float = 300.0,
        mem_limit: str = "1g",
        pids_limit: int = 256,
        mysql_image: str = DEFAULT_MYSQL_IMAGE,
        postgres_image: str = DEFAULT_POSTGRES_IMAGE,
        redis_image: str = DEFAULT_REDIS_IMAGE,
        framework_truth: Any = None,
    ) -> None:
        if not task_id or not task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        self._blueprint = blueprint.model_copy(deep=True)
        self._project_root = Path(project_root)
        self._task_id = task_id.strip()
        raw_sid = stack_id or f"v13-{secrets.token_hex(6)}"
        self._stack_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", raw_sid).strip("-")[
            :48
        ] or secrets.token_hex(6)
        self._client = client
        self._owns_client = client is None
        self._allow_dependency_cache = bool(allow_dependency_cache)
        self._prebuilt_jar_path = Path(prebuilt_jar_path) if prebuilt_jar_path else None
        self._extra_env = _validate_exec_env(extra_env) or {}
        self._startup_timeout = float(startup_timeout)
        self._build_timeout = float(build_timeout)
        self._mem_limit = mem_limit
        self._pids_limit = int(pids_limit)
        self._mysql_image = mysql_image
        self._postgres_image = postgres_image
        self._redis_image = redis_image

        extra_jvm, extra_rt_env, override_notes = _extract_framework_runtime_overrides(
            self._blueprint, framework_truth
        )
        merged_jvm = list(self._blueprint.runtime_jvm_args)
        for flag in extra_jvm:
            if flag not in merged_jvm:
                merged_jvm.append(flag)
        self._runtime_jvm_args: list[str] = merged_jvm
        self._runtime_env_overrides: dict[str, str] = {
            **self._blueprint.runtime_env_overrides,
            **extra_rt_env,
        }
        self._runtime_override_notes: list[str] = list(override_notes)
        if not self._runtime_override_notes and (
            self._runtime_jvm_args or self._runtime_env_overrides
        ):
            self._runtime_override_notes.append(
                "Applied isolated test-runtime overrides from blueprint"
            )

        self._network: Any = None
        self._containers: list[Any] = []
        self._ephemeral_volumes: list[Any] = []
        self._probe_container: Any = None
        self._app_container: Any = None
        self._db_password: str = secrets.token_hex(12)
        self._runtime_credentials: dict[str, str] = {}
        self._runtime_notes: str = ""
        self._started: bool = False
        self._lifecycle = asyncio.Lock()

    @property
    def blueprint(self) -> StackBlueprint:
        return self._blueprint

    @property
    def task_id(self) -> str:
        return self._task_id

    @property
    def stack_id(self) -> str:
        return self._stack_id

    @property
    def network_name(self) -> str | None:
        return getattr(self._network, "name", None) if self._network is not None else None

    @property
    def base_url(self) -> str:
        return f"http://app:{self._blueprint.app_port}"

    @property
    def started(self) -> bool:
        return self._started

    @property
    def runtime_notes(self) -> str:
        return self._runtime_notes

    @property
    def runtime_credentials(self) -> dict[str, str]:
        return dict(self._runtime_credentials)

    def _stack_labels(self, role: str, *, ephemeral: bool = False) -> dict[str, str]:
        labels = {
            "shadowlens.managed": "true",
            "deepaudit.managed": "true",
            "shadowlens.task_id": self._task_id,
            "deepaudit.task_id": self._task_id,
            "shadowlens.stack_id": self._stack_id,
            "shadowlens.role": role,
        }
        if ephemeral:
            labels["deepaudit.ephemeral"] = "true"
            labels["shadowlens.ephemeral"] = "true"
        return labels

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    def _ensure_client(self) -> docker.DockerClient:
        if self._client is None:
            self._client = create_docker_client(timeout=30)
        return self._client

    def _create_internal_network(self, client: docker.DockerClient) -> Any:
        net = client.networks.create(
            name=f"shadowlens-net-{self._stack_id}",
            driver="bridge",
            internal=True,
            labels=self._stack_labels("network", ephemeral=True),
        )
        self._network = net
        return net

    def _create_ephemeral_volume(self, client: docker.DockerClient, suffix: str) -> Any:
        vol = client.volumes.create(
            name=f"shadowlens-vol-{self._stack_id}-{suffix}",
            labels=self._stack_labels(f"volume-{suffix}", ephemeral=True),
        )
        self._ephemeral_volumes.append(vol)
        return vol

    def _task_scoped_volume_name(self, prefix: str) -> str:
        digest = hashlib.sha256(self._task_id.encode("utf-8")).hexdigest()[:16]
        return f"{prefix}-{digest}"

    def _managed_m2_cache_volume_name(self) -> str:
        # Isolate Maven dependency caches per task to prevent cross-project poisoning.
        return self._task_scoped_volume_name(MANAGED_M2_CACHE_VOLUME)

    def _managed_py_deps_volume_name(self) -> str:
        return self._task_scoped_volume_name(MANAGED_PY_DEPS_VOLUME)

    def _managed_go_deps_volume_name(self) -> str:
        return self._task_scoped_volume_name(MANAGED_GO_DEPS_VOLUME)

    def _managed_node_deps_volume_name(self) -> str:
        return self._task_scoped_volume_name(MANAGED_NODE_DEPS_VOLUME)

    def _validate_managed_volume_ownership(self, vol: Any, vol_name: str) -> None:
        attrs = getattr(vol, "attrs", None)
        labels = attrs.get("Labels") if isinstance(attrs, dict) else None
        if (
            not isinstance(labels, dict)
            or labels.get("shadowlens.managed") != "true"
            or labels.get("shadowlens.task_id") != self._task_id
        ):
            raise RuntimeError(
                f"Refusing to mount existing volume {vol_name!r} with mismatched ownership labels "
                f"(expected shadowlens.managed='true' and shadowlens.task_id={self._task_id!r})"
            )

    def _create_or_get_dep_volume(
        self,
        client: docker.DockerClient,
        *,
        prefix: str,
        role: str,
    ) -> Any:
        vol_name = self._task_scoped_volume_name(prefix)
        try:
            vol = client.volumes.get(vol_name)
        except NotFound:
            vol = client.volumes.create(
                name=vol_name,
                labels=self._stack_labels(role, ephemeral=True),
            )
        else:
            self._validate_managed_volume_ownership(vol, vol_name)
        if all(getattr(v, "name", None) != vol_name for v in self._ephemeral_volumes):
            self._ephemeral_volumes.append(vol)
        return vol

    def _ensure_managed_m2_cache_volume(self, client: docker.DockerClient) -> str:
        vol_name = self._managed_m2_cache_volume_name()
        try:
            vol = client.volumes.get(vol_name)
        except NotFound:
            vol = client.volumes.create(
                name=vol_name,
                labels={
                    "shadowlens.managed": "true",
                    "deepaudit.managed": "true",
                    "shadowlens.task_id": self._task_id,
                    "deepaudit.task_id": self._task_id,
                    "shadowlens.role": "maven-cache",
                },
            )
        else:
            self._validate_managed_volume_ownership(vol, vol_name)
        if all(getattr(v, "name", None) != vol_name for v in self._ephemeral_volumes):
            self._ephemeral_volumes.append(vol)
        return vol_name

    def _create_hardened_container(
        self,
        client: docker.DockerClient,
        *,
        role: str,
        image: str,
        command: list[str] | str,
        alias: str | None,
        mem_limit: str | None = None,
        pids_limit: int | None = None,
        nano_cpus: int | None = None,
        read_only: bool = True,
        tmpfs: dict[str, str] | None = None,
        environment: dict[str, str] | None = None,
        user: str = "65534:65534",
        volumes: dict[str, dict[str, str]] | None = None,
        working_dir: str | None = None,
        entrypoint: list[str] | str | None = None,
        attach_internal_network: bool = True,
        network_mode: str | None = None,
    ) -> Any:
        effective_mem = mem_limit or self._mem_limit
        effective_pids = pids_limit or self._pids_limit
        default_tmpfs = {
            "/tmp": "rw,nosuid,nodev,mode=1777,size=256m",
            "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
        }
        kwargs: dict[str, Any] = {
            "image": image,
            "name": f"shadowlens-{self._stack_id}-{role}",
            "command": command,
            "detach": True,
            "init": True,
            "labels": self._stack_labels(role),
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "privileged": False,
            "devices": [],
            "ipc_mode": "private",
            "read_only": read_only,
            "tmpfs": tmpfs if tmpfs is not None else default_tmpfs,
            "mem_limit": effective_mem,
            "memswap_limit": effective_mem,
            "pids_limit": effective_pids,
            "ulimits": _stack_ulimits(),
            "user": user,
            "environment": environment or {},
        }
        if nano_cpus is not None:
            kwargs["nano_cpus"] = int(nano_cpus)
        if volumes:
            # Guardrail: only named Docker volumes via typed Mount(type="volume"), NEVER host binds.
            mounts: list[Mount] = []
            for vol_key, spec in volumes.items():
                if vol_key.startswith("/") or vol_key.startswith(".") or "docker.sock" in vol_key:
                    raise ValueError(f"Host bind mount forbidden in ManagedLiveStack: {vol_key!r}")
                target_path = str(spec["bind"])
                read_only_mount = str(spec.get("mode", "rw")).lower() == "ro"
                mounts.append(
                    Mount(
                        target=target_path,
                        source=vol_key,
                        type="volume",
                        read_only=read_only_mount,
                    )
                )
            kwargs["mounts"] = mounts
        if working_dir:
            kwargs["working_dir"] = working_dir
        if entrypoint is not None:
            kwargs["entrypoint"] = entrypoint
        if not attach_internal_network and network_mode:
            kwargs["network_mode"] = network_mode

        if attach_internal_network and self._network is None:
            raise RuntimeError("Internal stack network has not been created")

        # CRITICAL docker-py quirk: NEVER pass network + networking_config together to
        # containers.create() because docker-py silently drops DNS aliases.
        container = client.containers.create(**kwargs)
        self._containers.append(container)

        if attach_internal_network:
            try:
                container.reload()
                attrs = getattr(container, "attrs", None) or {}
                existing_nets = list(
                    ((attrs.get("NetworkSettings") or {}).get("Networks") or {}).keys()
                )
                for net_name in existing_nets:
                    if net_name != self._network.name:
                        client.networks.get(net_name).disconnect(container, force=True)
                aliases = [alias] if alias else None
                self._network.connect(container, aliases=aliases)
                container.reload()
                post_attrs = getattr(container, "attrs", None) or {}
                post_networks = (post_attrs.get("NetworkSettings") or {}).get("Networks")
                if (
                    isinstance(post_networks, dict)
                    and post_networks
                    and set(post_networks.keys()) != {self._network.name}
                ):
                    raise RuntimeError(
                        f"Container {getattr(container, 'name', role)!r} remained attached to "
                        f"unexpected networks {sorted(post_networks.keys())!r} "
                        f"(expected only [{self._network.name!r}])"
                    )
            except BaseException:
                if container in self._containers:
                    self._containers.remove(container)
                try:
                    container.remove(force=True, v=True)
                except NotFound:
                    pass
                except Exception as cleanup_exc:
                    logger.warning(
                        "Failed to remove container %r after internal-network failure (stack=%s): %s",
                        getattr(container, "name", role),
                        self._stack_id,
                        cleanup_exc,
                    )
                raise

        return container

    def _upload_project_source(self, container: Any, dest: str = "/workspace") -> None:
        with project_archive(
            self._project_root,
            (),
            max_total_bytes=MAX_ARCHIVE_TOTAL_BYTES,
            max_files=MAX_ARCHIVE_FILES,
        ) as archive:
            ok = container.put_archive(dest, archive)
            if not ok:
                raise RuntimeError(f"Docker failed to upload project archive to {dest}")

    def _load_sql_init_tar(self) -> bytes | None:
        if not self._blueprint.sql_init_files:
            return None
        root = self._project_root.resolve(strict=True)
        items: dict[str, bytes] = {}
        total = 0
        for idx, rel_path in enumerate(self._blueprint.sql_init_files, 1):
            candidate = (root / rel_path).resolve(strict=True)
            if (
                not candidate.is_relative_to(root)
                or candidate.is_symlink()
                or not candidate.is_file()
            ):
                continue
            data = candidate.read_bytes()
            total += len(data)
            if total > _MAX_SQL_INIT_BYTES:
                raise ValueError(f"SQL init scripts exceed {_MAX_SQL_INIT_BYTES} byte cap")
            safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", candidate.name)
            items[f"{idx:02d}_{safe_name}"] = data
        return _make_tar_from_bytes(items, mode=0o444) if items else None

    def _start_probe_container(self, client: docker.DockerClient) -> Any:
        probe = self._create_hardened_container(
            client,
            role="probe",
            image=DEFAULT_BASE_SANDBOX_IMAGE,
            command=["sleep", "infinity"],
            alias="probe",
            mem_limit="256m",
            pids_limit=128,
            read_only=True,
            user="65534:65534",
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=64m",
                "/var/tmp": "rw,nosuid,nodev,mode=1777,size=32m",
            },
        )
        probe.start()
        self._probe_container = probe
        return probe

    def _start_redis_sidecar(self, client: docker.DockerClient) -> None:
        redis_c = self._create_hardened_container(
            client,
            role="redis",
            image=self._redis_image,
            command=["redis-server", "--save", "", "--appendonly", "no"],
            alias="redis",
            mem_limit="256m",
            pids_limit=128,
            read_only=True,
            user="999:999",
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=64m",
                "/data": "rw,nosuid,nodev,mode=1777,size=64m",
            },
        )
        redis_c.start()
        deadline = time.monotonic() + min(self._startup_timeout, 30.0)
        while time.monotonic() < deadline:
            res = redis_c.exec_run(["redis-cli", "ping"])
            if res.exit_code == 0 and b"PONG" in (res.output or b""):
                return
            time.sleep(0.5)
        raise RuntimeError("Redis sidecar failed to become ready")

    def _start_mysql_sidecar(self, client: docker.DockerClient) -> None:
        db_name = self._blueprint.db_name
        if not _SAFE_DB_NAME_RE.match(db_name):
            db_name = "app"
        data_vol = self._create_ephemeral_volume(client, "mysql-data")
        volumes: dict[str, dict[str, str]] = {
            data_vol.name: {"bind": "/var/lib/mysql", "mode": "rw"},
        }
        sql_tar = self._load_sql_init_tar()
        if sql_tar is not None:
            init_vol = self._create_ephemeral_volume(client, "mysql-init")
            volumes[init_vol.name] = {"bind": "/docker-entrypoint-initdb.d", "mode": "rw"}

        mysql_c = self._create_hardened_container(
            client,
            role="mysql",
            image=self._mysql_image,
            command=[
                "--character-set-server=utf8mb4",
                "--collation-server=utf8mb4_unicode_ci",
            ],
            alias="mysql",
            mem_limit="1g",
            pids_limit=256,
            read_only=False,
            user="999:999",
            environment={
                "MYSQL_ROOT_PASSWORD": self._db_password,
                "MYSQL_DATABASE": db_name,
            },
            volumes=volumes,
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=128m",
                "/var/run/mysqld": "rw,nosuid,nodev,mode=1777,size=32m",
            },
        )
        if sql_tar is not None:
            if not mysql_c.put_archive("/docker-entrypoint-initdb.d", sql_tar):
                raise RuntimeError("Failed to upload SQL init scripts to MySQL sidecar")
        mysql_c.start()

        deadline = time.monotonic() + self._startup_timeout
        while time.monotonic() < deadline:
            res = mysql_c.exec_run(
                [
                    "mysqladmin",
                    "ping",
                    "--protocol=TCP",
                    "-h",
                    "127.0.0.1",
                    "-uroot",
                    f"-p{self._db_password}",
                ]
            )
            if res.exit_code == 0 and b"mysqld is alive" in (res.output or b""):
                return
            time.sleep(1.5)
        logs = ""
        with suppress(Exception):
            logs = mysql_c.logs(tail=30).decode("utf-8", errors="replace")
        raise RuntimeError(f"MySQL sidecar did not become ready:\n{logs}")

    def _start_postgres_sidecar(self, client: docker.DockerClient) -> None:
        db_name = self._blueprint.db_name
        if not _SAFE_DB_NAME_RE.match(db_name):
            db_name = "app"
        data_vol = self._create_ephemeral_volume(client, "pg-data")
        volumes: dict[str, dict[str, str]] = {
            data_vol.name: {"bind": "/var/lib/postgresql/data", "mode": "rw"},
        }
        sql_tar = self._load_sql_init_tar()
        if sql_tar is not None:
            init_vol = self._create_ephemeral_volume(client, "pg-init")
            volumes[init_vol.name] = {"bind": "/docker-entrypoint-initdb.d", "mode": "rw"}

        pg_user = "70:70" if "alpine" in self._postgres_image.lower() else "999:999"
        pg_c = self._create_hardened_container(
            client,
            role="postgres",
            image=self._postgres_image,
            command=["postgres"],
            alias="postgres",
            mem_limit="512m",
            pids_limit=256,
            read_only=True,
            user=pg_user,
            environment={
                "POSTGRES_PASSWORD": self._db_password,
                "POSTGRES_DB": db_name,
                "POSTGRES_USER": "postgres",
            },
            volumes=volumes,
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=128m",
                "/var/run/postgresql": "rw,nosuid,nodev,mode=1777,size=32m",
            },
        )
        if sql_tar is not None:
            if not pg_c.put_archive("/docker-entrypoint-initdb.d", sql_tar):
                raise RuntimeError("Failed to upload SQL init scripts to PostgreSQL sidecar")
        pg_c.start()

        deadline = time.monotonic() + self._startup_timeout
        while time.monotonic() < deadline:
            res = pg_c.exec_run(["pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", db_name])
            if res.exit_code == 0:
                return
            time.sleep(1.0)
        logs = ""
        with suppress(Exception):
            logs = pg_c.logs(tail=30).decode("utf-8", errors="replace")
        raise RuntimeError(f"PostgreSQL sidecar did not become ready:\n{logs}")

    def _build_maven_jar_into_volume(self, client: docker.DockerClient, out_vol: Any) -> None:
        """Build a Spring Boot JAR in an ephemeral hardened Maven container."""
        mirror_url = _read_mirror_url_env("SHADOWLENS_MAVEN_MIRROR_URL")
        src_vol = self._create_ephemeral_volume(client, "maven-src")
        volumes: dict[str, dict[str, str]] = {
            src_vol.name: {"bind": "/src", "mode": "rw"},
            out_vol.name: {"bind": "/out", "mode": "rw"},
        }
        m2_local = "/tmp/.m2/repository"
        build_network_mode = "none"
        mvn_offline_flag = "-o"
        if self._allow_dependency_cache:
            m2_vol_name = self._ensure_managed_m2_cache_volume(client)
            volumes[m2_vol_name] = {"bind": "/m2", "mode": "rw"}
            m2_local = "/m2/repo"
            build_network_mode = "bridge"
            mvn_offline_flag = ""

        m2_base_vol = _find_prewarm_base_volume(client, PREWARM_BASE_M2_VOLUME)
        seed_m2_cmd = ""
        if m2_base_vol is not None:
            volumes[m2_base_vol] = {"bind": "/m2-base", "mode": "ro"}
            seed_m2_cmd = f"cp -rn /m2-base/. {m2_local}/ 2>/dev/null || true; "

        mvn_env: dict[str, str] = {
            "HOME": "/tmp",
            "MAVEN_CONFIG": "/tmp/.m2",
            "MAVEN_OPTS": "-Duser.home=/tmp -Djansi.tmpdir=/var/tmp -Xmx1024m",
        }
        settings_cmd = ""
        mvn_cmd_parts = ["mvn", "-B", "-q"]
        if mvn_offline_flag:
            mvn_cmd_parts.append(mvn_offline_flag)
        if mirror_url is not None:
            settings_xml = _build_maven_settings_xml(m2_local=m2_local, mirror_url=mirror_url)
            mvn_env["SHADOWLENS_MVN_SETTINGS_B64"] = base64.b64encode(
                settings_xml.encode("utf-8")
            ).decode("ascii")
            settings_cmd = (
                'printf "%s" "$SHADOWLENS_MVN_SETTINGS_B64" | base64 -d > /tmp/settings.xml; '
            )
            mvn_cmd_parts.extend(["-s", "/tmp/settings.xml"])
        mvn_cmd_parts.extend(["-DskipTests", f"-Dmaven.repo.local={m2_local}", "package"])

        base_build_script_head = f"set -e; mkdir -p /tmp/build /tmp/.m2 {m2_local}; {seed_m2_cmd}"
        build_script_tail = (
            f"{settings_cmd}"
            "cp -r /src/. /tmp/build/ && "
            "chmod -R u+w /tmp/build && "
            "cd /tmp/build && "
            f"{' '.join(mvn_cmd_parts)} && "
            "JAR=$(find /tmp/build -path '*/target/*.jar' "
            "! -name 'original-*.jar' ! -name '*-sources.jar' ! -name '*-javadoc.jar' "
            "-type f -exec ls -S {} + | head -n 1); "
            'if [ -z "$JAR" ]; then echo "No built JAR found" >&2; exit 2; fi; '
            'cp "$JAR" /out/dist/app.jar && chmod 0444 /out/dist/app.jar'
        )
        try:
            for attempt in range(1, _BUILD_RETRY_MAX_ATTEMPTS + 1):
                retry_cleanup_cmd = (
                    f"find {m2_local} -name '*.lastUpdated' -delete 2>/dev/null || true; "
                    if attempt > 1 and self._allow_dependency_cache
                    else ""
                )
                build_script = f"{base_build_script_head}{retry_cleanup_cmd}{build_script_tail}"
                builder = self._create_hardened_container(
                    client,
                    role="maven-build",
                    image=self._blueprint.build_image or DEFAULT_MAVEN_BUILD_IMAGE,
                    entrypoint=[],
                    command=["sh", "-ec", build_script],
                    alias=None,
                    mem_limit="2g",
                    pids_limit=256,
                    read_only=True,
                    user="65534:65534",
                    environment=mvn_env,
                    volumes=volumes,
                    tmpfs={
                        "/tmp": "rw,nosuid,nodev,mode=1777,size=1g",
                        "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
                    },
                    attach_internal_network=False,
                    network_mode=build_network_mode,
                )
                try:
                    if attempt == 1:
                        self._upload_project_source(builder, "/src")
                        builder.put_archive("/out", _make_writable_subdir_tar("dist"))
                        if self._allow_dependency_cache:
                            builder.put_archive("/m2", _make_writable_subdir_tar("repo"))
                    builder.start()
                    wait_res = builder.wait(timeout=self._build_timeout)
                    code = int(wait_res.get("StatusCode", 1)) if isinstance(wait_res, dict) else 1
                    if code == 0:
                        return
                    logs = ""
                    with suppress(Exception):
                        logs = builder.logs(tail=160).decode("utf-8", errors="replace")
                    if attempt < _BUILD_RETRY_MAX_ATTEMPTS and _is_transient_build_error(logs):
                        delay = _BUILD_RETRY_BACKOFF_SECONDS[attempt - 1]
                        logger.warning(
                            "Maven build failed with transient network/DNS error "
                            "(attempt %d/%d, exit=%d); retrying in %.1fs",
                            attempt,
                            _BUILD_RETRY_MAX_ATTEMPTS,
                            code,
                            delay,
                        )
                        time.sleep(delay)
                        continue
                    lines = [ln for ln in logs.splitlines() if ln.strip()]
                    key_lines = [
                        ln
                        for ln in lines
                        if "[ERROR]" in ln or "Caused by:" in ln or "Exception:" in ln
                    ][:25]
                    tail_lines = lines[-25:]
                    if key_lines:
                        seen = set(key_lines)
                        diag = "\n".join(
                            key_lines
                            + ["--- tail ---"]
                            + [ln for ln in tail_lines if ln not in seen]
                        )
                    else:
                        diag = "\n".join(tail_lines)
                    raise RuntimeError(f"Maven build failed (exit={code}):\n{diag}")
                finally:
                    with suppress(Exception):
                        builder.remove(force=True, v=True)
                    if builder in self._containers:
                        self._containers.remove(builder)
        finally:
            with suppress(Exception):
                src_vol.remove(force=True)
            if src_vol in self._ephemeral_volumes:
                self._ephemeral_volumes.remove(src_vol)

    def _start_java_app(self, client: docker.DockerClient) -> Any:
        app_vol = self._create_ephemeral_volume(client, "app")
        prebuilt_tar: bytes | None = None
        if self._prebuilt_jar_path is not None:
            jar_path = self._prebuilt_jar_path.resolve(strict=True)
            if jar_path.is_symlink() or not jar_path.is_file():
                raise ValueError(f"Invalid prebuilt JAR path: {self._prebuilt_jar_path}")
            jar_bytes = jar_path.read_bytes()
            if len(jar_bytes) > _MAX_PREBUILT_JAR_BYTES:
                raise ValueError("Prebuilt JAR exceeds maximum allowed size")
            prebuilt_tar = _make_tar_from_bytes({"app.jar": jar_bytes}, mode=0o444)
        else:
            self._build_maven_jar_into_volume(client, app_vol)

        db_name = (
            self._blueprint.db_name if _SAFE_DB_NAME_RE.match(self._blueprint.db_name) else "app"
        )
        jar_path_in_container = (
            "/workspace/app.jar" if prebuilt_tar is not None else "/workspace/dist/app.jar"
        )
        java_args = [
            "java",
            "-Xmx640m",
            "-Djava.io.tmpdir=/tmp",
            *self._runtime_jvm_args,
            "-jar",
            jar_path_in_container,
            f"--server.port={self._blueprint.app_port}",
        ]
        if self._blueprint.is_ruoyi:
            java_args.extend(
                [
                    "--ruoyi.profile=/tmp/ruoyi-upload",
                    "--logging.file.path=/tmp/logs",
                ]
            )
        if self._blueprint.needs_mysql:
            jdbc_url = (
                f"jdbc:mysql://mysql:3306/{db_name}"
                "?useUnicode=true&characterEncoding=utf8"
                "&zeroDateTimeBehavior=convertToNull&useSSL=false"
                "&allowPublicKeyRetrieval=true&serverTimezone=GMT%2B8"
            )
            java_args.extend(
                [
                    f"--spring.datasource.url={jdbc_url}",
                    "--spring.datasource.username=root",
                    f"--spring.datasource.password={self._db_password}",
                    f"--spring.datasource.druid.master.url={jdbc_url}",
                    "--spring.datasource.druid.master.username=root",
                    f"--spring.datasource.druid.master.password={self._db_password}",
                ]
            )
        elif self._blueprint.needs_postgres:
            jdbc_url = f"jdbc:postgresql://postgres:5432/{db_name}"
            java_args.extend(
                [
                    f"--spring.datasource.url={jdbc_url}",
                    "--spring.datasource.username=postgres",
                    f"--spring.datasource.password={self._db_password}",
                ]
            )
        if self._blueprint.needs_redis:
            java_args.extend(
                [
                    "--spring.data.redis.host=redis",
                    "--spring.data.redis.port=6379",
                    "--spring.redis.host=redis",
                    "--spring.redis.port=6379",
                ]
            )

        java_tmpfs = {
            "/tmp": "rw,nosuid,nodev,mode=1777,size=256m",
            "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
        }
        if self._blueprint.is_ruoyi:
            # RuoYi logback.xml hardcodes /home/ruoyi/logs outside /tmp.
            java_tmpfs["/home/ruoyi/logs"] = "rw,nosuid,nodev,mode=1777,size=64m"

        app = self._create_hardened_container(
            client,
            role="app",
            image=self._blueprint.image or DEFAULT_JVM_GO_SANDBOX_IMAGE,
            command=[
                "sh",
                "-ec",
                'mkdir -p /tmp/ruoyi-upload /tmp/logs && exec "$@"',
                "--",
                *java_args,
            ],
            alias="app",
            mem_limit=self._mem_limit,
            pids_limit=self._pids_limit,
            read_only=True,
            user="65534:65534",
            environment={
                **self._blueprint.app_env,
                **self._runtime_env_overrides,
                **self._extra_env,
                "HOME": "/tmp",
            },
            volumes={app_vol.name: {"bind": "/workspace", "mode": "rw"}},
            working_dir="/workspace",
            tmpfs=java_tmpfs,
        )
        if prebuilt_tar is not None:
            if not app.put_archive("/workspace", prebuilt_tar):
                raise RuntimeError("Failed to upload prebuilt JAR to app container")
        app.start()
        notes = [f"Isolated Java ({self._blueprint.framework}) service at {self.base_url}."]
        if self._blueprint.seed_credentials_hint:
            notes.append(self._blueprint.seed_credentials_hint)
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = " ".join(notes)
        return app

    def _run_offline_probe_container(
        self,
        client: docker.DockerClient,
        *,
        role: str,
        image: str,
        command: list[str],
        timeout: float = 15.0,
    ) -> tuple[int, str]:
        """Run a short-lived zero-network hardened probe command inside ``image``."""
        probe = self._create_hardened_container(
            client,
            role=role,
            image=image,
            entrypoint=[],
            command=command,
            alias=None,
            mem_limit="128m",
            pids_limit=32,
            nano_cpus=1_000_000_000,
            read_only=True,
            user="65534:65534",
            tmpfs={"/tmp": "rw,nosuid,nodev,mode=1777,size=32m"},
            attach_internal_network=False,
            network_mode="none",
        )
        try:
            probe.start()
            wait_res = probe.wait(timeout=timeout)
            code = int(wait_res.get("StatusCode", 1)) if isinstance(wait_res, dict) else 1
            logs = ""
            with suppress(Exception):
                logs = probe.logs(stdout=True, stderr=True, tail=20).decode(
                    "utf-8", errors="replace"
                )
            return code, logs.strip()
        finally:
            with suppress(Exception):
                probe.remove(force=True, v=True)
            if probe in self._containers:
                self._containers.remove(probe)

    def _probe_python_missing_modules(
        self,
        client: docker.DockerClient,
        image: str,
        modules: list[str],
    ) -> list[str]:
        safe_mods = [m for m in modules if _PY_MODULE_NAME_RE.match(m)]
        if not safe_mods:
            return []
        script = (
            "import importlib.util, json, sys\n"
            "missing = [m for m in sys.argv[1:] if importlib.util.find_spec(m) is None]\n"
            "print(json.dumps(missing))\n"
        )
        code, output = self._run_offline_probe_container(
            client,
            role="py-probe",
            image=image,
            command=["python3", "-I", "-c", script, *safe_mods],
            timeout=15.0,
        )
        if code == 0 and output:
            last_line = output.splitlines()[-1].strip()
            with suppress(ValueError, TypeError):
                parsed = json.loads(last_line)
                if isinstance(parsed, list):
                    return [str(m) for m in parsed if isinstance(m, str)]
        return safe_mods

    def _build_python_deps_into_volume(
        self,
        client: docker.DockerClient,
        *,
        image: str,
        missing_modules: list[str],
    ) -> Any:
        if not self._allow_dependency_cache:
            raise StackDependencyError(
                "dependency_cache_disabled",
                f"Python image {image} is missing required module(s) {missing_modules} and allow_dependency_cache=False",
                language="python",
                details={"image": image, "missing_modules": missing_modules},
            )
        pip_index_url = _read_mirror_url_env("SHADOWLENS_PIP_INDEX_URL")
        src_vol = self._create_ephemeral_volume(client, "py-src")
        deps_vol = self._create_or_get_dep_volume(
            client,
            prefix=MANAGED_PY_DEPS_VOLUME,
            role="py-deps",
        )
        volumes: dict[str, dict[str, str]] = {
            src_vol.name: {"bind": "/src", "mode": "rw"},
            deps_vol.name: {"bind": "/deps", "mode": "rw"},
        }
        pip_extra_args: list[str] = []
        pip_base_vol = _find_prewarm_base_volume(client, PREWARM_BASE_PIP_VOLUME)
        if pip_base_vol is not None:
            volumes[pip_base_vol] = {"bind": "/pip-base", "mode": "ro"}
            pip_extra_args.extend(["--find-links", "/pip-base"])
        if pip_index_url is not None:
            pip_extra_args.extend(["--index-url", pip_index_url])
        extra_packages: list[str] = []
        for mod in missing_modules:
            pkg = _PY_MISSING_MOD_TO_PACKAGE.get(mod)
            if pkg and pkg not in extra_packages:
                extra_packages.append(pkg)
        pip_extra_args.extend(extra_packages)
        sitecustomize_cmd = ""
        if "setuptools" in extra_packages:
            # PYTHONPATH alone skips .pth hooks; activate /deps/pkg so setuptools' distutils shim loads.
            sitecustomize_cmd = (
                "if [ ! -e /deps/pkg/sitecustomize.py ]; then "
                "printf '%s\\n' 'import site; site.addsitedir(\"/deps/pkg\")' "
                "> /deps/pkg/sitecustomize.py; fi && "
            )

        if pip_extra_args:
            command = [
                "sh",
                "-ec",
                (
                    "mkdir -p /tmp/pip-cache && "
                    "python3 -m pip install --no-cache-dir --disable-pip-version-check "
                    '--target /deps/pkg -r /src/requirements.txt "$@" && '
                    f"{sitecustomize_cmd}"
                    "chmod -R a+rX /deps/pkg"
                ),
                "--",
                *pip_extra_args,
            ]
        else:
            command = [
                "sh",
                "-ec",
                (
                    "mkdir -p /tmp/pip-cache && "
                    "python3 -m pip install --no-cache-dir --disable-pip-version-check "
                    "--target /deps/pkg -r /src/requirements.txt && "
                    "chmod -R a+rX /deps/pkg"
                ),
            ]
        try:
            for attempt in range(1, _BUILD_RETRY_MAX_ATTEMPTS + 1):
                builder = self._create_hardened_container(
                    client,
                    role="py-deps-build",
                    image=image,
                    entrypoint=[],
                    command=command,
                    alias=None,
                    mem_limit="1536m",
                    pids_limit=256,
                    nano_cpus=2_000_000_000,
                    read_only=True,
                    user="65534:65534",
                    environment={
                        "HOME": "/tmp",
                        "TMPDIR": "/tmp",
                        "PIP_CACHE_DIR": "/tmp/pip-cache",
                    },
                    volumes=volumes,
                    tmpfs={
                        "/tmp": "rw,nosuid,nodev,mode=1777,size=512m",
                        "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
                    },
                    attach_internal_network=False,
                    network_mode="bridge",
                )
                try:
                    if attempt == 1:
                        if not builder.put_archive("/deps", _make_writable_subdir_tar("pkg")):
                            raise StackDependencyError(
                                "pip_builder_error",
                                "Failed to initialize writable /deps/pkg directory in dependency volume",
                                language="python",
                                details={"missing_modules": missing_modules},
                            )
                        self._upload_project_source(builder, "/src")
                    builder.start()
                    wait_res = builder.wait(timeout=self._build_timeout)
                    code = int(wait_res.get("StatusCode", 1)) if isinstance(wait_res, dict) else 1
                    if code == 0:
                        return deps_vol
                    logs = ""
                    with suppress(Exception):
                        logs = builder.logs(tail=60).decode("utf-8", errors="replace")
                    if attempt < _BUILD_RETRY_MAX_ATTEMPTS and _is_transient_build_error(logs):
                        delay = _BUILD_RETRY_BACKOFF_SECONDS[attempt - 1]
                        logger.warning(
                            "Python dependency install failed with transient network/DNS error "
                            "(attempt %d/%d, exit=%d); retrying in %.1fs",
                            attempt,
                            _BUILD_RETRY_MAX_ATTEMPTS,
                            code,
                            delay,
                        )
                        time.sleep(delay)
                        continue
                    raise StackDependencyError(
                        "pip_install_failed",
                        f"Python dependency install failed (exit={code}):\n{logs}",
                        language="python",
                        details={"exit_code": code, "missing_modules": missing_modules},
                    )
                finally:
                    with suppress(Exception):
                        builder.remove(force=True, v=True)
                    if builder in self._containers:
                        self._containers.remove(builder)
        except StackDependencyError:
            raise
        except Exception as exc:
            raise StackDependencyError(
                "pip_builder_error",
                f"Python dependency builder failed: {exc}",
                language="python",
                details={"missing_modules": missing_modules},
            ) from exc
        finally:
            with suppress(Exception):
                src_vol.remove(force=True)
            if src_vol in self._ephemeral_volumes:
                self._ephemeral_volumes.remove(src_vol)

    def _start_python_app(self, client: docker.DockerClient) -> Any:
        image = self._blueprint.image or DEFAULT_BASE_SANDBOX_IMAGE
        run_cmd = list(self._blueprint.run_cmd)
        if not run_cmd:
            run_cmd = [
                "python3",
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "0.0.0.0",
                "--port",
                str(self._blueprint.app_port),
            ]
        deps_vol: Any = None
        req_path = self._project_root / "requirements.txt"
        if req_path.is_file() and not req_path.is_symlink():
            probe_modules, parsed_any = _collect_unconditional_python_imports(
                self._project_root, run_cmd
            )
            if not parsed_any:
                fw = self._blueprint.framework.lower()
                if fw in {"fastapi", "flask", "django", "starlette"} and fw not in probe_modules:
                    probe_modules.append(fw)
                for mod in _parse_python_requirement_modules(req_path):
                    if mod not in probe_modules:
                        probe_modules.append(mod)
            missing = self._probe_python_missing_modules(client, image, probe_modules)
            if missing:
                deps_vol = self._build_python_deps_into_volume(
                    client,
                    image=image,
                    missing_modules=missing,
                )

        app_vol = self._create_ephemeral_volume(client, "app")
        env = {
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "PYTHONDONTWRITEBYTECODE": "1",
            "BENCH_DB_PATH": "/tmp/bench.db",
            "BENCH_EXPORT_DIR": "/tmp/exports",
            **self._blueprint.app_env,
            **self._runtime_env_overrides,
            **self._extra_env,
        }
        env.setdefault("DATASTORE_PATH", "/tmp/datastore")
        py_paths: list[str] = []
        existing_pp = env.get("PYTHONPATH", "")
        for part in existing_pp.split(":"):
            if part and part not in py_paths:
                py_paths.append(part)
        if "/workspace" not in py_paths:
            py_paths.insert(0, "/workspace")
        if deps_vol is not None and "/deps/pkg" not in py_paths:
            py_paths.append("/deps/pkg")
        env["PYTHONPATH"] = ":".join(py_paths)
        if self._blueprint.needs_redis:
            env.setdefault("REDIS_HOST", "redis")
            env.setdefault("REDIS_PORT", "6379")
        if self._blueprint.needs_mysql:
            env.setdefault("MYSQL_HOST", "mysql")
            env.setdefault("MYSQL_PORT", "3306")
        if self._blueprint.needs_postgres:
            env.setdefault("POSTGRES_HOST", "postgres")
            env.setdefault("POSTGRES_PORT", "5432")

        volumes: dict[str, dict[str, str]] = {
            app_vol.name: {"bind": "/workspace", "mode": "rw"},
        }
        if deps_vol is not None:
            volumes[deps_vol.name] = {"bind": "/deps", "mode": "ro"}

        app = self._create_hardened_container(
            client,
            role="app",
            image=image,
            command=[
                "sh",
                "-ec",
                'mkdir -p /tmp/exports /tmp/datastore && exec "$@"',
                "--",
                *run_cmd,
            ],
            alias="app",
            mem_limit=self._mem_limit,
            pids_limit=self._pids_limit,
            read_only=True,
            user="65534:65534",
            environment=env,
            volumes=volumes,
            working_dir="/workspace",
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=256m",
                "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=128m",
            },
        )
        self._upload_project_source(app, "/workspace")
        app.start()
        notes = [f"Isolated Python ({self._blueprint.framework}) service at {self.base_url}."]
        if deps_vol is not None:
            notes.append("Mounted task-scoped Python dependencies at /deps:ro.")
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = " ".join(notes)
        return app

    def _find_local_go_cgo_image(
        self,
        client: docker.DockerClient,
        preferred_build_image: str,
    ) -> tuple[str | None, list[str]]:
        candidates: list[str] = []
        for img in (*_GO_CGO_CANDIDATE_IMAGES, preferred_build_image):
            if img and img not in candidates:
                candidates.append(img)
        checked: list[str] = []
        for idx, img in enumerate(candidates):
            try:
                client.images.get(img)
            except DockerException:
                continue
            checked.append(img)
            rc, _ = self._run_offline_probe_container(
                client,
                role=f"go-cgo-probe-{idx}",
                image=img,
                command=[
                    "sh",
                    "-c",
                    "command -v go >/dev/null 2>&1 && (command -v gcc >/dev/null 2>&1 || command -v cc >/dev/null 2>&1)",
                ],
                timeout=10.0,
            )
            if rc == 0:
                return img, checked
        return None, checked

    def _build_go_binary_into_volume(
        self,
        client: docker.DockerClient,
        *,
        build_image: str,
        main_pkg: str,
        requires_cgo: bool,
    ) -> Any:
        effective_build_image = build_image
        if requires_cgo:
            cgo_image, checked = self._find_local_go_cgo_image(client, build_image)
            if cgo_image is None:
                raise StackDependencyError(
                    "missing_cgo_compiler",
                    f"Go project requires CGO (e.g. go-sqlite3), but no locally cached builder image provides go + gcc/cc (checked: {checked})",
                    language="go",
                    details={"image": build_image, "checked_images": checked, "requires_cgo": True},
                )
            effective_build_image = cgo_image
        if not self._allow_dependency_cache:
            raise StackDependencyError(
                "dependency_cache_disabled",
                "Go project has external go.mod dependencies requiring download, but allow_dependency_cache=False",
                language="go",
                details={
                    "image": effective_build_image,
                    "main_pkg": main_pkg,
                    "requires_cgo": requires_cgo,
                },
            )
        goproxy_override = _read_goproxy_env("SHADOWLENS_GOPROXY")
        src_vol = self._create_ephemeral_volume(client, "go-src")
        bin_vol = self._create_ephemeral_volume(client, "go-bin")
        go_deps_vol = self._create_or_get_dep_volume(
            client,
            prefix=MANAGED_GO_DEPS_VOLUME,
            role="go-deps",
        )
        volumes: dict[str, dict[str, str]] = {
            src_vol.name: {"bind": "/src", "mode": "rw"},
            bin_vol.name: {"bind": "/out", "mode": "rw"},
            go_deps_vol.name: {"bind": "/gomodcache", "mode": "rw"},
        }
        go_env: dict[str, str] = {
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "GOCACHE": "/tmp/gocache",
            "GOPATH": "/tmp/gopath",
            "GOMODCACHE": "/gomodcache/cache",
            "GOTOOLCHAIN": "local",
            "CGO_ENABLED": "1" if requires_cgo else "0",
        }
        go_base_vol = _find_prewarm_base_volume(client, PREWARM_BASE_GO_VOLUME)
        if go_base_vol is not None:
            volumes[go_base_vol] = {"bind": "/go-base", "mode": "ro"}
            upstream = goproxy_override or "https://proxy.golang.org,direct"
            go_env["GOPROXY"] = f"file:///go-base/cache/download,{upstream}"
        elif goproxy_override is not None:
            go_env["GOPROXY"] = goproxy_override

        build_script = (
            "set -e; "
            "mkdir -p /tmp/build /tmp/gocache /tmp/gopath /gomodcache/cache && "
            "cp -r /src/. /tmp/build/ && "
            "chmod -R u+w /tmp/build && "
            "cd /tmp/build && "
            'go build -o /out/bin/server "$1" && '
            "chmod 0555 /out/bin/server"
        )
        try:
            for attempt in range(1, _BUILD_RETRY_MAX_ATTEMPTS + 1):
                builder = self._create_hardened_container(
                    client,
                    role="go-build",
                    image=effective_build_image,
                    entrypoint=[],
                    command=["sh", "-ec", build_script, "--", main_pkg],
                    alias=None,
                    mem_limit="2g",
                    pids_limit=256,
                    nano_cpus=2_000_000_000,
                    read_only=True,
                    user="65534:65534",
                    environment=go_env,
                    volumes=volumes,
                    tmpfs={
                        "/tmp": "rw,nosuid,nodev,mode=1777,size=1g",
                        "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
                    },
                    attach_internal_network=False,
                    network_mode="bridge",
                )
                try:
                    if attempt == 1:
                        if not builder.put_archive("/out", _make_writable_subdir_tar("bin")):
                            raise StackDependencyError(
                                "go_builder_error",
                                "Failed to initialize writable /out/bin directory in Go output volume",
                                language="go",
                                details={"main_pkg": main_pkg, "requires_cgo": requires_cgo},
                            )
                        if not builder.put_archive(
                            "/gomodcache", _make_writable_subdir_tar("cache")
                        ):
                            raise StackDependencyError(
                                "go_builder_error",
                                "Failed to initialize writable /gomodcache/cache directory in Go deps volume",
                                language="go",
                                details={"main_pkg": main_pkg, "requires_cgo": requires_cgo},
                            )
                        self._upload_project_source(builder, "/src")
                    builder.start()
                    wait_res = builder.wait(timeout=self._build_timeout)
                    code = int(wait_res.get("StatusCode", 1)) if isinstance(wait_res, dict) else 1
                    if code == 0:
                        return bin_vol
                    logs = ""
                    with suppress(Exception):
                        logs = builder.logs(tail=60).decode("utf-8", errors="replace")
                    if attempt < _BUILD_RETRY_MAX_ATTEMPTS and _is_transient_build_error(logs):
                        delay = _BUILD_RETRY_BACKOFF_SECONDS[attempt - 1]
                        logger.warning(
                            "Go build failed with transient network/DNS error "
                            "(attempt %d/%d, exit=%d); retrying in %.1fs",
                            attempt,
                            _BUILD_RETRY_MAX_ATTEMPTS,
                            code,
                            delay,
                        )
                        time.sleep(delay)
                        continue
                    raise StackDependencyError(
                        "go_build_failed",
                        f"Go builder failed (exit={code}):\n{logs}",
                        language="go",
                        details={
                            "exit_code": code,
                            "main_pkg": main_pkg,
                            "requires_cgo": requires_cgo,
                        },
                    )
                finally:
                    with suppress(Exception):
                        builder.remove(force=True, v=True)
                    if builder in self._containers:
                        self._containers.remove(builder)
        except StackDependencyError:
            raise
        except Exception as exc:
            raise StackDependencyError(
                "go_builder_error",
                f"Go dependency builder failed: {exc}",
                language="go",
                details={"main_pkg": main_pkg, "requires_cgo": requires_cgo},
            ) from exc
        finally:
            with suppress(Exception):
                src_vol.remove(force=True)
            if src_vol in self._ephemeral_volumes:
                self._ephemeral_volumes.remove(src_vol)

    def _start_go_app(self, client: docker.DockerClient) -> Any:
        build_cmd = list(self._blueprint.build_cmd or ["go", "build", "-o", "/var/tmp/server", "."])
        main_pkg = build_cmd[-1]
        if not _SAFE_GO_PKG_RE.match(main_pkg):
            raise ValueError(f"Unsafe Go main package path: {main_pkg!r}")

        gomod_path = self._project_root / "go.mod"
        gomod_text = (
            _safe_read_text(gomod_path)
            if gomod_path.is_file() and not gomod_path.is_symlink()
            else ""
        )
        bin_vol: Any = None
        if gomod_text and _go_mod_has_external_requires(self._project_root, gomod_text):
            requires_cgo = _go_mod_requires_cgo(self._project_root, gomod_text)
            bin_vol = self._build_go_binary_into_volume(
                client,
                build_image=self._blueprint.build_image or DEFAULT_JVM_GO_SANDBOX_IMAGE,
                main_pkg=main_pkg,
                requires_cgo=requires_cgo,
            )

        app_vol = self._create_ephemeral_volume(client, "app")
        env = {
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "GOCACHE": "/tmp/gocache",
            "GOPATH": "/tmp/gopath",
            "GOMODCACHE": "/tmp/gomodcache",
            "GOPROXY": "off",
            "GOSUMDB": "off",
            "GOTOOLCHAIN": "local",
            "PORT": str(self._blueprint.app_port),
            "DATA_DIR": "/tmp/data",
            "EXPORT_DIR": "/tmp/exports",
            "ARTIFACT_DIR": "/tmp/artifacts",
            **self._blueprint.app_env,
            **self._runtime_env_overrides,
            **self._extra_env,
        }
        if (
            self._blueprint.seed_credentials_hint
            and "ENTERPRISE_API_TOKEN" in self._blueprint.seed_credentials_hint
            and "ENTERPRISE_API_TOKEN" not in env
        ):
            api_token = f"sl-live-{secrets.token_hex(8)}"
            env["ENTERPRISE_API_TOKEN"] = api_token
            self._runtime_credentials["ENTERPRISE_API_TOKEN"] = api_token

        volumes: dict[str, dict[str, str]] = {
            app_vol.name: {"bind": "/workspace", "mode": "rw"},
        }
        if bin_vol is not None:
            volumes[bin_vol.name] = {"bind": "/opt/sl-bin", "mode": "ro"}
            command: list[str] = [
                "sh",
                "-ec",
                "mkdir -p /var/tmp/run /tmp/data /tmp/exports /tmp/artifacts && "
                "cp /opt/sl-bin/bin/server /var/tmp/run/server && "
                "chmod 0555 /var/tmp/run/server && "
                "cd /var/tmp/run && "
                "exec /var/tmp/run/server",
            ]
        else:
            script = (
                "mkdir -p /tmp/gocache /tmp/gopath /tmp/gomodcache /tmp/data /tmp/exports /tmp/artifacts && "
                "cd /workspace && "
                'go build -o /var/tmp/server "$1" && '
                "exec /var/tmp/server"
            )
            command = ["sh", "-ec", script, "--", main_pkg]

        app = self._create_hardened_container(
            client,
            role="app",
            image=self._blueprint.image or DEFAULT_JVM_GO_SANDBOX_IMAGE,
            command=command,
            alias="app",
            mem_limit=self._mem_limit,
            pids_limit=self._pids_limit,
            read_only=True,
            user="65534:65534",
            environment=env,
            volumes=volumes,
            working_dir="/workspace",
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=512m",
                "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
            },
        )
        self._upload_project_source(app, "/workspace")
        app.start()
        notes = [f"Isolated Go ({self._blueprint.framework}) service at {self.base_url}."]
        if bin_vol is not None:
            notes.append("Built in isolated Go builder stage; zero-egress runtime.")
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = " ".join(notes)
        return app

    def _find_local_npm_image(self, client: docker.DockerClient) -> tuple[str | None, list[str]]:
        candidates: list[str] = []
        for img in (*_NODE_NPM_CANDIDATE_IMAGES, self._blueprint.image):
            if img and img not in candidates:
                candidates.append(img)
        checked: list[str] = []
        for idx, img in enumerate(candidates):
            try:
                client.images.get(img)
            except DockerException:
                continue
            checked.append(img)
            rc, _ = self._run_offline_probe_container(
                client,
                role=f"npm-probe-{idx}",
                image=img,
                command=["sh", "-c", "command -v npm >/dev/null 2>&1"],
                timeout=10.0,
            )
            if rc == 0:
                return img, checked
        return None, checked

    def _build_node_deps_into_volume(
        self,
        client: docker.DockerClient,
        *,
        npm_image: str,
        has_lockfile: bool,
    ) -> Any:
        if not self._allow_dependency_cache:
            raise StackDependencyError(
                "dependency_cache_disabled",
                "Node project requires npm install from package.json, but allow_dependency_cache=False",
                language="node",
                details={"npm_image": npm_image},
            )
        npm_registry = _read_mirror_url_env("SHADOWLENS_NPM_REGISTRY")
        src_vol = self._create_ephemeral_volume(client, "node-src")
        deps_vol = self._create_or_get_dep_volume(
            client,
            prefix=MANAGED_NODE_DEPS_VOLUME,
            role="node-deps",
        )
        volumes: dict[str, dict[str, str]] = {
            src_vol.name: {"bind": "/src", "mode": "rw"},
            deps_vol.name: {"bind": "/deps", "mode": "rw"},
        }
        npm_env: dict[str, str] = {
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "npm_config_cache": "/tmp/npm-cache",
        }
        if npm_registry is not None:
            npm_env["npm_config_registry"] = npm_registry

        install_cmd = (
            "npm ci --omit=dev --ignore-scripts --no-audit --no-fund"
            if has_lockfile
            else "npm install --omit=dev --ignore-scripts --no-audit --no-fund"
        )
        seed_npm_cmd = ""
        npm_base_vol = _find_prewarm_base_volume(client, PREWARM_BASE_NPM_VOLUME)
        if npm_base_vol is not None:
            volumes[npm_base_vol] = {"bind": "/npm-base", "mode": "ro"}
            seed_npm_cmd = "cp -rn /npm-base/. /tmp/npm-cache/ 2>/dev/null || true; "
            install_cmd = f"{install_cmd} --prefer-offline"

        build_script = (
            "set -e; "
            "mkdir -p /tmp/node-build /tmp/npm-cache; "
            f"{seed_npm_cmd}"
            "cp /src/package.json /tmp/node-build/ && "
            "if [ -f /src/package-lock.json ]; then cp /src/package-lock.json /tmp/node-build/; fi && "
            "cd /tmp/node-build && "
            f"{install_cmd} && "
            "cp -r /tmp/node-build/node_modules/. /deps/node_modules/ && "
            "chmod -R a+rX /deps/node_modules"
        )
        try:
            for attempt in range(1, _BUILD_RETRY_MAX_ATTEMPTS + 1):
                builder = self._create_hardened_container(
                    client,
                    role="node-deps-build",
                    image=npm_image,
                    entrypoint=[],
                    command=["sh", "-ec", build_script],
                    alias=None,
                    mem_limit="1536m",
                    pids_limit=256,
                    nano_cpus=2_000_000_000,
                    read_only=True,
                    user="65534:65534",
                    environment=npm_env,
                    volumes=volumes,
                    tmpfs={
                        "/tmp": "rw,nosuid,nodev,mode=1777,size=512m",
                        "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
                    },
                    attach_internal_network=False,
                    network_mode="bridge",
                )
                try:
                    if attempt == 1:
                        if not builder.put_archive(
                            "/deps", _make_writable_subdir_tar("node_modules")
                        ):
                            raise StackDependencyError(
                                "npm_builder_error",
                                "Failed to initialize writable /deps/node_modules directory in Node deps volume",
                                language="node",
                                details={"npm_image": npm_image},
                            )
                        self._upload_project_source(builder, "/src")
                    builder.start()
                    wait_res = builder.wait(timeout=self._build_timeout)
                    code = int(wait_res.get("StatusCode", 1)) if isinstance(wait_res, dict) else 1
                    if code == 0:
                        return deps_vol
                    logs = ""
                    with suppress(Exception):
                        logs = builder.logs(tail=60).decode("utf-8", errors="replace")
                    if attempt < _BUILD_RETRY_MAX_ATTEMPTS and _is_transient_build_error(logs):
                        delay = _BUILD_RETRY_BACKOFF_SECONDS[attempt - 1]
                        logger.warning(
                            "Node dependency install failed with transient network/DNS error "
                            "(attempt %d/%d, exit=%d); retrying in %.1fs",
                            attempt,
                            _BUILD_RETRY_MAX_ATTEMPTS,
                            code,
                            delay,
                        )
                        time.sleep(delay)
                        continue
                    raise StackDependencyError(
                        "npm_install_failed",
                        f"Node dependency install failed (exit={code}):\n{logs}",
                        language="node",
                        details={"exit_code": code, "npm_image": npm_image},
                    )
                finally:
                    with suppress(Exception):
                        builder.remove(force=True, v=True)
                    if builder in self._containers:
                        self._containers.remove(builder)
        except StackDependencyError:
            raise
        except Exception as exc:
            raise StackDependencyError(
                "npm_builder_error",
                f"Node dependency builder failed: {exc}",
                language="node",
                details={"npm_image": npm_image},
            ) from exc
        finally:
            with suppress(Exception):
                src_vol.remove(force=True)
            if src_vol in self._ephemeral_volumes:
                self._ephemeral_volumes.remove(src_vol)

    def _start_node_app(self, client: docker.DockerClient) -> Any:
        deps_vol: Any = None
        pkg_path = self._project_root / "package.json"
        node_modules_dir = self._project_root / "node_modules"
        if pkg_path.is_file() and not pkg_path.is_symlink() and not node_modules_dir.is_dir():
            raw_pkg = _safe_read_text(pkg_path)
            pkg_data: Any = None
            with suppress(ValueError):
                pkg_data = json.loads(raw_pkg) if raw_pkg else None
            deps_section = pkg_data.get("dependencies") if isinstance(pkg_data, dict) else None
            if isinstance(deps_section, dict) and deps_section:
                npm_image, checked = self._find_local_npm_image(client)
                if npm_image is None:
                    raise StackDependencyError(
                        "missing_npm_in_sandbox_image",
                        "Node project has package.json dependencies without node_modules, "
                        "and no locally cached sandbox image provides npm",
                        language="node",
                        details={
                            "checked_images": checked,
                            "missing_dependencies": sorted(str(k) for k in deps_section)[:20],
                        },
                    )
                lock_path = self._project_root / "package-lock.json"
                deps_vol = self._build_node_deps_into_volume(
                    client,
                    npm_image=npm_image,
                    has_lockfile=lock_path.is_file() and not lock_path.is_symlink(),
                )

        app_vol = self._create_ephemeral_volume(client, "app")
        run_cmd = list(self._blueprint.run_cmd or ["node", "index.js"])
        env = {
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "PORT": str(self._blueprint.app_port),
            **self._blueprint.app_env,
            **self._runtime_env_overrides,
            **self._extra_env,
        }
        volumes: dict[str, dict[str, str]] = {
            app_vol.name: {"bind": "/workspace", "mode": "rw"},
        }
        if deps_vol is not None:
            volumes[deps_vol.name] = {"bind": "/deps", "mode": "ro"}
            existing_np = env.get("NODE_PATH", "")
            env["NODE_PATH"] = (
                f"/deps/node_modules:{existing_np}" if existing_np else "/deps/node_modules"
            )
        app = self._create_hardened_container(
            client,
            role="app",
            image=self._blueprint.image or DEFAULT_BASE_SANDBOX_IMAGE,
            command=run_cmd,
            alias="app",
            mem_limit=self._mem_limit,
            pids_limit=self._pids_limit,
            read_only=True,
            user="65534:65534",
            environment=env,
            volumes=volumes,
            working_dir="/workspace",
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=256m",
                "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=128m",
            },
        )
        self._upload_project_source(app, "/workspace")
        app.start()
        notes = [f"Isolated Node ({self._blueprint.framework}) service at {self.base_url}."]
        if deps_vol is not None:
            notes.append("Mounted task-scoped Node dependencies at /deps:ro via NODE_PATH.")
        notes.extend(self._runtime_override_notes)
        self._runtime_notes = " ".join(notes)
        return app

    def _probe_http_sync(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        body: Any = None,
        cookies: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        if self._probe_container is None:
            raise RuntimeError("ManagedLiveStack has not been started")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Probe timeout must be a positive finite number")
        norm_method = str(method or "GET").strip().upper()
        if norm_method not in _ALLOWED_HTTP_METHODS:
            return _probe_error_dict(f"Unsupported HTTP method: {norm_method!r}")

        locked_url, err = _validate_and_lock_probe_url(self.base_url, path)
        if err is not None or locked_url is None:
            return _probe_error_dict(err or "Off-origin URL blocked")

        safe_headers = _validate_header_or_cookie_map(headers, label="headers")
        safe_cookies = _validate_header_or_cookie_map(cookies, label="cookies")
        payload = {
            "base_url": self.base_url,
            "method": norm_method,
            "path": locked_url,
            "headers": safe_headers,
            "params": params or {},
            "body": body,
            "cookies": safe_cookies,
            "timeout": min(max(float(timeout), 0.5), 30.0),
        }
        b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        started = time.monotonic()
        res = self._probe_container.exec_run(
            ["python3", "-I", "-c", _PROBE_SCRIPT, b64],
            user="65534:65534",
            demux=True,
        )
        raw_out = res.output if isinstance(res.output, tuple) else (res.output, b"")
        stdout = (raw_out[0] or b"").decode("utf-8", errors="replace").strip()
        stderr = (raw_out[1] or b"").decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(stdout)
            if isinstance(parsed, dict):
                return {
                    "status_code": int(parsed.get("status_code", 0)),
                    "headers": dict(parsed.get("headers") or {}),
                    "set_cookies": list(parsed.get("set_cookies") or []),
                    "body_preview": str(parsed.get("body_preview") or "")[:_MAX_BODY_PREVIEW_CHARS],
                    "duration_ms": int(parsed.get("duration_ms", 0)),
                    "error": parsed.get("error"),
                }
        except Exception:
            pass
        return _probe_error_dict(
            f"Probe execution failed (rc={res.exit_code}): {(stderr or stdout)[:300]}",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    def _wait_app_ready_sync(self) -> None:
        health_paths = list(self._blueprint.health_paths or ["/"])
        deadline = time.monotonic() + self._startup_timeout
        last_resp: dict[str, Any] = {}
        while time.monotonic() < deadline:
            if self._app_container is not None:
                with suppress(Exception):
                    self._app_container.reload()
                status = str(getattr(self._app_container, "status", "") or "").lower()
                if status in {"exited", "dead"}:
                    logs = ""
                    with suppress(Exception):
                        logs = self._app_container.logs(tail=40).decode("utf-8", errors="replace")
                    raise RuntimeError(
                        f"App container exited prematurely (status={status}):\n{logs}"
                    )
            for path in health_paths:
                last_resp = self._probe_http_sync("GET", path, timeout=3.0)
                if last_resp.get("status_code", 0) > 0:
                    return
            time.sleep(0.75)

        logs = ""
        if self._app_container is not None:
            with suppress(Exception):
                logs = self._app_container.logs(tail=40).decode("utf-8", errors="replace")
        raise RuntimeError(
            f"App failed readiness probe on {health_paths}: last={last_resp}\nlogs:\n{logs}"
        )

    def _start_sync(self) -> None:
        root = self._project_root.resolve(strict=True)
        if not root.is_dir():
            raise NotADirectoryError(root)
        self._project_root = root
        client = self._ensure_client()
        try:
            self._create_internal_network(client)
            self._start_probe_container(client)

            if self._blueprint.needs_redis:
                self._start_redis_sidecar(client)
            if self._blueprint.needs_mysql:
                self._start_mysql_sidecar(client)
            if self._blueprint.needs_postgres:
                self._start_postgres_sidecar(client)

            lang = self._blueprint.language.lower()
            if lang == "java":
                self._app_container = self._start_java_app(client)
            elif lang == "python":
                self._app_container = self._start_python_app(client)
            elif lang == "go":
                self._app_container = self._start_go_app(client)
            elif lang == "node":
                self._app_container = self._start_node_app(client)
            else:
                raise ValueError(
                    f"Unsupported stack blueprint language: {self._blueprint.language!r}"
                )

            self._wait_app_ready_sync()
            self._started = True
        except BaseException:
            try:
                self._close_sync()
            except Exception:
                logger.warning("Failed to roll back partial live stack resources", exc_info=True)
            raise

    async def start(self) -> None:
        """Start the isolated stack and wait until the app responds to HTTP probes."""
        async with self._lifecycle:
            if self._started:
                return
            job = asyncio.create_task(asyncio.to_thread(self._start_sync))
            try:
                await asyncio.shield(job)
            except BaseException:
                try:
                    await job
                except Exception:
                    pass
                finally:
                    await asyncio.to_thread(self._close_sync)
                raise

    async def probe_http(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        body: Any = None,
        cookies: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Send a locked same-origin HTTP request to ``http://app:<app_port>`` via the probe container."""
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Probe timeout must be a positive finite number")
        norm_method = str(method or "GET").strip().upper()
        if norm_method not in _ALLOWED_HTTP_METHODS:
            return _probe_error_dict(f"Unsupported HTTP method: {norm_method!r}")

        # Fast-reject off-origin URLs on the host before touching Docker.
        _, err = _validate_and_lock_probe_url(self.base_url, path)
        if err is not None:
            return _probe_error_dict(err)

        effective_timeout = min(max(float(timeout), 0.5), 30.0)
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    self._probe_http_sync,
                    norm_method,
                    path,
                    headers,
                    params,
                    body,
                    cookies,
                    effective_timeout,
                ),
                timeout=effective_timeout + 5.0,
            )
        except TimeoutError:
            return _probe_error_dict(
                f"Probe timed out after {effective_timeout:.1f}s",
                duration_ms=int(effective_timeout * 1000),
            )

    def _close_sync(self) -> None:
        containers = list(reversed(self._containers))
        volumes = list(reversed(self._ephemeral_volumes))
        network = self._network

        self._containers.clear()
        self._ephemeral_volumes.clear()
        self._network = None
        self._probe_container = None
        self._app_container = None
        self._started = False

        try:
            for container in containers:
                try:
                    container.remove(force=True, v=True)
                except NotFound:
                    continue
                except Exception as exc:
                    logger.warning(
                        "Failed to remove live stack container %r (stack=%s): %s",
                        getattr(container, "name", None) or getattr(container, "id", "unknown"),
                        self._stack_id,
                        exc,
                    )
            for volume in volumes:
                try:
                    volume.remove(force=True)
                except NotFound:
                    continue
                except Exception as exc:
                    logger.warning(
                        "Failed to remove live stack volume %r (stack=%s): %s",
                        getattr(volume, "name", "unknown"),
                        self._stack_id,
                        exc,
                    )
            if network is not None:
                try:
                    network.remove()
                except NotFound:
                    pass
                except Exception as exc:
                    logger.warning(
                        "Failed to remove live stack network %r (stack=%s): %s",
                        getattr(network, "name", None) or getattr(network, "id", "unknown"),
                        self._stack_id,
                        exc,
                    )
        finally:
            if self._owns_client and self._client is not None:
                try:
                    self._client.close()
                except Exception as exc:
                    logger.warning(
                        "Failed to close Docker client (stack=%s): %s",
                        self._stack_id,
                        exc,
                    )
                self._client = None

    async def close(self) -> None:
        """Tear down all stack containers, ephemeral volumes, and the internal network."""
        async with self._lifecycle:
            job = asyncio.create_task(asyncio.to_thread(self._close_sync))
            try:
                await asyncio.shield(job)
            finally:
                await job


_SAFE_EPHEMERAL_USER_RE = re.compile(r"^[a-z0-9_]{3,32}$")
_SAFE_HEX_RE = re.compile(r"^[0-9a-f]+$")
_DEFAULT_LOGIN_PATHS: tuple[str, ...] = (
    "/login",
    "/api/auth/login",
    "/api/login",
    "/auth/login",
    "/auth/token",
    "/api/auth/token",
)
_DEFAULT_REGISTER_PATHS: tuple[str, ...] = (
    "/register",
    "/api/auth/register",
    "/api/register",
    "/auth/register",
    "/signup",
)
_COOKIE_ATTR_SKIP: frozenset[str] = frozenset(
    {"path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "partitioned"}
)


def _run_stack_coro_sync(awaitable: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)

    async def _wrap() -> Any:
        return await awaitable

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, _wrap()).result()


def _stack_probe_sync(
    stack: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: Any = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    if hasattr(stack, "_probe_http_sync") and callable(stack._probe_http_sync):
        return dict(
            stack._probe_http_sync(
                method,
                path,
                headers=headers,
                body=body,
                timeout=timeout,
            )
        )
    if hasattr(stack, "probe_http") and callable(stack.probe_http):
        res = stack.probe_http(
            method=method,
            path=path,
            headers=headers,
            body=body,
            timeout=timeout,
        )
        if inspect.isawaitable(res):
            res = _run_stack_coro_sync(res)
        return (
            dict(res)
            if isinstance(res, Mapping)
            else {"status_code": 0, "error": "Invalid probe result"}
        )
    return {"status_code": 0, "error": "Stack provides no HTTP probe method"}


def _extract_auth_paths(
    route_matrix: Any,
    *,
    defaults: tuple[str, ...],
    tokens: tuple[str, ...],
) -> list[str]:
    found: list[str] = []
    routes: list[Any] = []
    if isinstance(route_matrix, Mapping):
        routes = list(route_matrix.get("routes") or [])
    elif isinstance(route_matrix, list):
        routes = list(route_matrix)
    elif route_matrix is not None:
        routes = list(getattr(route_matrix, "routes", None) or [])

    for route in routes:
        if not isinstance(route, Mapping):
            continue
        method = str(route.get("method") or "").strip().upper()
        path = str(route.get("path") or "").strip()
        if method not in {"POST", "ANY"} or not path.startswith("/") or "{" in path or ":" in path:
            continue
        low = path.lower().rstrip("/")
        if any(low == t or low.endswith(f"/{t}") for t in tokens):
            if path not in found:
                found.append(path)
    for dflt in defaults:
        if dflt not in found:
            found.append(dflt)
    return found


def _find_managed_db_container(stack: Any) -> tuple[str | None, Any | None]:
    if getattr(stack, "mode", None) == "external_staging":
        return None, None
    containers = getattr(stack, "_containers", None) or []
    for container in containers:
        attrs = getattr(container, "attrs", None) or {}
        labels = ((attrs.get("Config") or {}).get("Labels")) or attrs.get("Labels") or {}
        if labels.get("shadowlens.managed") != "true":
            continue
        role = str(labels.get("shadowlens.role") or "").lower()
        if role in {"mysql", "postgres"}:
            return role, container
    return None, None


def _exec_mysql_sql_b64(
    container: Any, db_name: str, db_password: str, sql: str
) -> tuple[int, str, str]:
    safe_db = db_name if _SAFE_DB_NAME_RE.match(db_name) else "app"
    sql_b64 = base64.b64encode(sql.encode("utf-8")).decode("ascii")
    res = container.exec_run(
        [
            "sh",
            "-ec",
            'printf %s "$SL_SQL_B64" | base64 -d | mysql -N -B --protocol=TCP -h 127.0.0.1 -uroot "$SL_DB_NAME"',
        ],
        environment={
            "MYSQL_PWD": db_password,
            "SL_SQL_B64": sql_b64,
            "SL_DB_NAME": safe_db,
        },
        demux=True,
    )
    raw = res.output if isinstance(res.output, tuple) else (res.output, b"")
    stdout = (raw[0] or b"").decode("utf-8", errors="replace").strip()
    stderr = (raw[1] or b"").decode("utf-8", errors="replace").strip()
    return int(res.exit_code), stdout, stderr


def _seed_ruoyi_mysql_accounts(
    container: Any,
    db_name: str,
    db_password: str,
    creds: Mapping[str, tuple[str, str]],
) -> tuple[dict[str, str], list[str]]:
    """Seed ephemeral RuoYi ``sys_user`` + ``sys_user_role`` accounts inside a disposable MySQL container."""
    notes: list[str] = []
    rc, tables_out, _ = _exec_mysql_sql_b64(container, db_name, db_password, "SHOW TABLES;")
    if rc != 0:
        notes.append("Disposable MySQL table inspection failed; skipping DB seeding")
        return {}, notes
    tables = {line.strip().lower() for line in tables_out.splitlines() if line.strip()}
    if not {"sys_user", "sys_user_role"}.issubset(tables):
        notes.append("No supported RuoYi auth schema (sys_user/sys_user_role) in disposable MySQL")
        return {}, notes

    admin_role_id = "1"
    common_role_id = "2"
    if "sys_role" in tables:
        rc_r, roles_out, _ = _exec_mysql_sql_b64(
            container, db_name, db_password, "SELECT role_id, role_key FROM sys_role;"
        )
        if rc_r == 0:
            for line in roles_out.splitlines():
                parts = line.split("\t")
                if len(parts) >= 2 and parts[0].strip().isdigit():
                    rid, rkey = parts[0].strip(), parts[1].strip().lower()
                    if rkey == "admin":
                        admin_role_id = rid
                    elif rkey in {"common", "user", "member"}:
                        common_role_id = rid

    # RuoYi's default ry_*.sql leaves sys_role_menu empty for role_id=1 (relying on
    # user_id == 1L in UserRealm.java) while granting broad admin menus to role_id=2.
    # Inside the disposable container DB only, populate empty admin role menus and
    # create a zero-menu low-privilege role so seeded admin vs user_a/user_b are distinct.
    lowpriv_role_id = common_role_id
    if {"sys_role_menu", "sys_menu"}.issubset(tables) and admin_role_id.isdigit():
        rc_cnt, cnt_out, _ = _exec_mysql_sql_b64(
            container,
            db_name,
            db_password,
            f"SELECT COUNT(*) FROM sys_role_menu WHERE role_id = {admin_role_id};",
        )
        if rc_cnt == 0 and cnt_out and cnt_out.splitlines()[-1].strip() == "0":
            rc_adm_m, _, _ = _exec_mysql_sql_b64(
                container,
                db_name,
                db_password,
                f"INSERT IGNORE INTO sys_role_menu (role_id, menu_id) "
                f"SELECT {admin_role_id}, menu_id FROM sys_menu;",
            )
            if rc_adm_m == 0:
                notes.append(
                    f"Populated empty sys_role_menu for disposable admin role_id={admin_role_id}"
                )
    if {"sys_role", "sys_role_menu"}.issubset(tables):
        lp_key = f"sl_lp_{secrets.token_hex(3)}"
        rc_lp, out_lp, _ = _exec_mysql_sql_b64(
            container,
            db_name,
            db_password,
            "INSERT INTO sys_role "
            "(role_name, role_key, role_sort, data_scope, status, del_flag, create_by, create_time) "
            f"VALUES ('{lp_key}', '{lp_key}', 99, '5', '0', '0', 'shadowlens', NOW()); "
            "SELECT LAST_INSERT_ID();",
        )
        if rc_lp == 0 and out_lp:
            lp_rid = out_lp.splitlines()[-1].strip()
            if lp_rid.isdigit():
                lowpriv_role_id = lp_rid
                notes.append(
                    "Created minimal low-privilege disposable role (0 menus) for non-admin accounts"
                )

    seeded_ids: dict[str, str] = {}
    for role, (username, password) in creds.items():
        if not _SAFE_EPHEMERAL_USER_RE.match(username):
            continue
        salt = secrets.token_hex(3)
        pw_hash = hashlib.md5(f"{username}{password}{salt}".encode()).hexdigest()
        if not _SAFE_HEX_RE.match(salt) or not _SAFE_HEX_RE.match(pw_hash):
            continue
        role_id = admin_role_id if role == "admin" else lowpriv_role_id
        sql = (
            "INSERT INTO sys_user "
            "(login_name, user_name, user_type, password, salt, status, del_flag, create_by, create_time) "
            f"VALUES ('{username}', '{username}', '00', '{pw_hash}', '{salt}', '0', '0', 'shadowlens', NOW()); "
            "SELECT LAST_INSERT_ID();"
        )
        rc_u, out_u, _ = _exec_mysql_sql_b64(container, db_name, db_password, sql)
        if rc_u != 0 or not out_u:
            notes.append(f"Failed to seed ephemeral {role} account in disposable MySQL")
            continue
        uid = out_u.splitlines()[-1].strip()
        if not uid.isdigit():
            notes.append(f"Unexpected user_id after seeding {role} in disposable MySQL")
            continue
        rc_m, _, _ = _exec_mysql_sql_b64(
            container,
            db_name,
            db_password,
            f"INSERT INTO sys_user_role (user_id, role_id) VALUES ({uid}, {role_id});",
        )
        if rc_m == 0:
            seeded_ids[role] = uid
        else:
            notes.append(f"Failed to assign role_id={role_id} to ephemeral {role} account")
    if seeded_ids:
        notes.append(f"Seeded ephemeral accounts in disposable MySQL: {sorted(seeded_ids)}")
    return seeded_ids, notes


def _parse_set_cookies(set_cookies: list[str]) -> dict[str, str]:
    jar: dict[str, str] = {}
    for raw in set_cookies:
        first = str(raw or "").split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, val = first.split("=", 1)
        clean_name = name.strip()
        clean_val = val.strip()
        if clean_name and clean_val and clean_name.lower() not in _COOKIE_ATTR_SKIP:
            jar[clean_name] = clean_val
    return jar


def _extract_login_credentials(
    resp: Mapping[str, Any],
) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    status = int(resp.get("status_code", 0) or 0)
    if resp.get("error") or status == 0 or status >= 400:
        return {}, {}, None
    guarded, _ = _classify_response_guard(resp)
    if guarded:
        return {}, {}, None

    cookies = _parse_set_cookies(list(resp.get("set_cookies") or []))
    headers: dict[str, str] = {}
    user_id: str | int | None = None

    body = str(resp.get("body_preview") or "").strip()
    if body.startswith("{"):
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code = parsed.get("code")
            if code is not None and code not in {0, 200, "0", "200"}:
                return {}, {}, None
            containers: list[dict[str, Any]] = [parsed]
            data_field = parsed.get("data")
            if isinstance(data_field, dict):
                containers.append(data_field)
            for box in containers:
                for tkey in ("access_token", "accessToken", "token", "jwt"):
                    val = box.get(tkey)
                    if isinstance(val, str) and len(val.strip()) >= 8:
                        headers["Authorization"] = f"Bearer {val.strip()}"
                        break
                if headers:
                    break
            for box in containers:
                for ikey in ("user_id", "userId", "id"):
                    val = box.get(ikey)
                    if (
                        isinstance(val, (str, int))
                        and not isinstance(val, bool)
                        and str(val).strip()
                    ):
                        user_id = val
                        break
                if user_id is not None:
                    break
                user_obj = box.get("user")
                if isinstance(user_obj, dict):
                    for ikey in ("user_id", "userId", "id"):
                        val = user_obj.get(ikey)
                        if (
                            isinstance(val, (str, int))
                            and not isinstance(val, bool)
                            and str(val).strip()
                        ):
                            user_id = val
                            break
    return headers, cookies, user_id


def _attempt_http_login(
    stack: Any,
    login_paths: list[str],
    username: str,
    password: str,
    *,
    is_ruoyi: bool,
) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    for path in login_paths:
        attempts: list[tuple[dict[str, str] | None, Any]] = []
        if is_ruoyi or path.lower().endswith("/login"):
            attempts.append(
                (
                    {"Content-Type": "application/x-www-form-urlencoded"},
                    urllib.parse.urlencode(
                        {"username": username, "password": password, "rememberMe": "false"}
                    ),
                )
            )
        attempts.append((None, {"username": username, "password": password}))
        if path.lower().endswith("/token"):
            attempts.insert(
                0,
                (
                    {"Content-Type": "application/x-www-form-urlencoded"},
                    urllib.parse.urlencode({"username": username, "password": password}),
                ),
            )
        for req_headers, req_body in attempts:
            resp = _stack_probe_sync(
                stack,
                "POST",
                path,
                headers=req_headers,
                body=req_body,
                timeout=8.0,
            )
            headers, cookies, uid = _extract_login_credentials(resp)
            if headers or cookies:
                return headers, cookies, uid
    return {}, {}, None


def _attempt_http_register(
    stack: Any,
    register_paths: list[str],
    username: str,
    password: str,
) -> tuple[bool, str | int | None]:
    for path in register_paths:
        resp = _stack_probe_sync(
            stack,
            "POST",
            path,
            body={
                "username": username,
                "email": f"{username}@shadowlens.invalid",
                "password": password,
            },
            timeout=8.0,
        )
        status = int(resp.get("status_code", 0) or 0)
        if resp.get("error") or not (200 <= status < 300):
            continue
        guarded, _ = _classify_response_guard(resp)
        if guarded:
            continue
        uid: str | int | None = None
        body = str(resp.get("body_preview") or "").strip()
        if body.startswith("{"):
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                code = parsed.get("code")
                if code is not None and code not in {0, 200, "0", "200"}:
                    continue
                for box in (
                    parsed,
                    parsed.get("data") if isinstance(parsed.get("data"), dict) else {},
                ):
                    for ikey in ("user_id", "userId", "id"):
                        val = box.get(ikey)
                        if (
                            isinstance(val, (str, int))
                            and not isinstance(val, bool)
                            and str(val).strip()
                        ):
                            uid = val
                            break
        return True, uid
    return False, None


def provision_multirole_sessions(
    stack: Any,
    truth_table: Any = None,
    route_matrix: Any = None,
    *,
    seed_accounts: bool = True,
    project_root: Path | str | None = None,
    role_credentials: Mapping[str, Any] | None = None,
) -> MultiRoleSessionJar:
    """Delegate lazily to the upgraded multi-stack session provisioner in ``live_authz_prober``."""
    from ..live_authz_prober import provision_multirole_sessions as _impl

    return _impl(
        stack,
        truth_table=truth_table,
        route_matrix=route_matrix,
        seed_accounts=seed_accounts,
        project_root=project_root,
        role_credentials=role_credentials,
    )


__all__ = [
    "DEFAULT_APP_PORT",
    "DEFAULT_BASE_SANDBOX_IMAGE",
    "DEFAULT_BUILDER_SANDBOX_IMAGE",
    "DEFAULT_JVM_GO_SANDBOX_IMAGE",
    "DEFAULT_MAVEN_BUILD_IMAGE",
    "MANAGED_GO_DEPS_VOLUME",
    "MANAGED_M2_CACHE_VOLUME",
    "MANAGED_NODE_DEPS_VOLUME",
    "MANAGED_PY_DEPS_VOLUME",
    "PREWARM_BASE_GO_VOLUME",
    "PREWARM_BASE_M2_VOLUME",
    "PREWARM_BASE_NPM_VOLUME",
    "PREWARM_BASE_PIP_VOLUME",
    "ManagedLiveStack",
    "StackBlueprint",
    "StackDependencyError",
    "detect_stack_blueprint",
    "provision_multirole_sessions",
]
