"""Risk-prioritized file scheduling and dynamic slice budget scaling for large repositories.

Strictly stdlib-only so analyzers and slicers can share prioritization logic
without introducing import cycles inside ``audit_engine``.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import TypeVar

T = TypeVar("T")

_TOKEN_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[^a-zA-Z0-9]+")

_ENTRYPOINT_STEMS = frozenset(
    {
        "main",
        "app",
        "server",
        "index",
        "wsgi",
        "asgi",
        "manage",
        "routes",
        "router",
        "urls",
        "application",
        "program",
        "handler",
        "bootstrap",
    }
)

_CRITICAL_TOKENS = frozenset(
    {
        "auth",
        "authn",
        "authz",
        "oauth",
        "oidc",
        "saml",
        "sso",
        "login",
        "logout",
        "jwt",
        "session",
        "rbac",
        "acl",
        "perm",
        "permission",
        "permissions",
        "role",
        "roles",
        "admin",
        "security",
        "crypto",
        "secret",
        "secrets",
        "token",
        "tokens",
    }
)

_SURFACE_TOKENS = frozenset(
    {
        "controller",
        "controllers",
        "route",
        "routes",
        "router",
        "routers",
        "endpoint",
        "endpoints",
        "api",
        "handler",
        "handlers",
        "view",
        "views",
        "middleware",
        "interceptor",
        "servlet",
        "resolver",
        "graphql",
        "webhook",
        "webhooks",
        "grpc",
        "rpc",
    }
)

_SINK_DOMAIN_TOKENS = frozenset(
    {
        "service",
        "services",
        "gateway",
        "proxy",
        "upload",
        "download",
        "export",
        "import",
        "exec",
        "cmd",
        "shell",
        "sql",
        "query",
        "db",
        "dao",
        "repo",
        "repository",
        "mapper",
        "deserialize",
        "pickle",
        "yaml",
        "xml",
        "template",
        "render",
        "eval",
        "payment",
        "payments",
        "billing",
        "order",
        "orders",
        "checkout",
        "transfer",
        "user",
        "users",
        "account",
        "tenant",
        "config",
        "settings",
    }
)

_LOW_PRIORITY_TOKENS = frozenset(
    {
        "demo",
        "demos",
        "example",
        "examples",
        "sample",
        "samples",
        "mock",
        "mocks",
        "stub",
        "stubs",
        "fixture",
        "fixtures",
        "docs",
        "doc",
        "script",
        "scripts",
        "migration",
        "migrations",
        "generated",
        "gen",
        "seed",
        "seeds",
        "story",
        "stories",
        "util",
        "utils",
        "helper",
        "helpers",
        "constant",
        "constants",
        "types",
        "dto",
        "schema",
        "schemas",
        "locale",
        "locales",
        "i18n",
    }
)

_BASE_SLICE_CAPS: dict[str, int] = {
    "call_chain": 20,
    "second_order": 20,
    "business_logic": 20,
    "fullstack": 20,
    "variant": 8,
}

_MAX_DYNAMIC_SLICE_CAPS: dict[str, int] = {
    "call_chain": 120,
    "second_order": 120,
    "business_logic": 120,
    "fullstack": 120,
    "variant": 48,
}

_DEPTH_MULTIPLIERS: dict[str, float] = {
    "quick": 0.75,
    "standard": 1.0,
    "deep": 1.25,
    "ensemble": 1.5,
}


def _norm_rel(raw: str | Path) -> str:
    text = str(raw).replace("\\", "/").strip()
    if not text:
        return ""
    norm = posixpath.normpath(text).lstrip("./")
    return "" if norm == "." else norm


def _default_path_str(item: object) -> str:
    if isinstance(item, tuple) and item:
        return _norm_rel(item[0])
    return _norm_rel(item)  # type: ignore[arg-type]


def _path_risk_score(
    norm_path: str,
    *,
    route_set: set[str],
    sink_set: set[str],
    changed_set: set[str],
) -> int:
    low_path = norm_path.lower()
    score = 0
    if low_path in changed_set:
        score += 100
    if low_path in route_set:
        score += 80
    if low_path in sink_set:
        score += 70

    basename = posixpath.basename(norm_path)
    stem = posixpath.splitext(basename)[0].lower()
    if stem in _ENTRYPOINT_STEMS:
        score += 40

    tokens = {tok.lower() for tok in _TOKEN_SPLIT_RE.split(norm_path) if tok}
    if tokens & _CRITICAL_TOKENS:
        score += 35
    if tokens & _SURFACE_TOKENS:
        score += 30
    if tokens & _SINK_DOMAIN_TOKENS:
        score += 15
    if tokens & _LOW_PRIORITY_TOKENS:
        score -= 25

    depth = norm_path.count("/")
    score += max(0, 4 - depth)
    return score


def prioritize_repo_files(  # noqa: UP047  # mypy targets Python 3.11 (PEP 695 requires 3.12+)
    files: Sequence[T] | Iterable[T],
    *,
    route_files: Iterable[str | Path] = (),
    sink_files: Iterable[str | Path] = (),
    changed_files: Iterable[str | Path] = (),
    max_files: int | None = None,
    key: Callable[[T], str | Path] | None = None,
) -> list[T]:
    """Order repository files by security risk before applying an optional ``max_files`` cap."""
    items = list(files)
    if not items or (max_files is not None and max_files <= 0):
        return []

    route_set = {_norm_rel(p).lower() for p in route_files if _norm_rel(p)}
    sink_set = {_norm_rel(p).lower() for p in sink_files if _norm_rel(p)}
    changed_set = {_norm_rel(p).lower() for p in changed_files if _norm_rel(p)}

    ranked: list[tuple[int, str, int, T]] = []
    for idx, item in enumerate(items):
        norm = _norm_rel(key(item)) if key is not None else _default_path_str(item)
        score = _path_risk_score(
            norm,
            route_set=route_set,
            sink_set=sink_set,
            changed_set=changed_set,
        )
        ranked.append((-score, norm, idx, item))

    ranked.sort(key=lambda entry: (entry[0], entry[1], entry[2]))
    ordered = [entry[3] for entry in ranked]
    if max_files is not None:
        return ordered[:max_files]
    return ordered


def compute_dynamic_slice_caps(total_files: int, depth: str = "standard") -> dict[str, int]:
    """Scale slice synthesis caps proportionally for repositories exceeding 1,000 files."""
    if total_files <= 1000:
        return dict(_BASE_SLICE_CAPS)

    ratio = total_files / 1000.0
    mult = _DEPTH_MULTIPLIERS.get(str(depth or "standard").strip().lower(), 1.0)
    scale = max(1.0, ratio * mult)
    return {
        name: min(_MAX_DYNAMIC_SLICE_CAPS[name], max(base, int(round(base * scale))))
        for name, base in _BASE_SLICE_CAPS.items()
    }
