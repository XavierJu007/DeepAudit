"""Deterministic shared-asset and context token extraction for attack chains."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import PurePosixPath
from typing import Any

from . import _ac_attr
from .models import _evidence_steps, _norm_path, _safe_int

_SQL_TABLE_RE = re.compile(
    r"\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]{2,})[`\"'\]]?",
    re.I,
)
_SQL_STOPWORDS = frozenset(
    {
        "select",
        "where",
        "values",
        "dual",
        "set",
        "null",
        "true",
        "false",
        "table",
        "index",
        "view",
        "database",
        "schema",
        "inner",
        "outer",
        "left",
        "right",
        "group",
        "order",
        "having",
        "limit",
        "union",
        "exists",
        "temp",
        "temporary",
        "the",
        "this",
        "that",
        "file",
        "path",
        "request",
        "response",
        "user",
        "input",
    }
)
_KNOWN_TABLE_TOKEN_RE = re.compile(
    r"\b(?:(?:sys|gen|qrtz|quartz|tb|tbl|db|oauth|session|audit)_[a-z0-9_]{2,}|"
    r"[a-z][a-z0-9_]*_(?:table|tables|online|sessions|jobs|configs|records))\b",
    re.I,
)
_NON_TABLE_SUFFIXES = (
    "_input",
    "_param",
    "_params",
    "_arg",
    "_args",
    "_var",
    "_val",
    "_value",
    "_str",
    "_name",
    "_path",
    "_url",
    "_uri",
    "_id",
    "_ids",
    "_key",
    "_keys",
    "_token",
    "_header",
    "_cookie",
    "_file",
    "_dir",
    "_bypass",
    "_leak",
    "_write",
    "_read",
    "_exec",
    "_rce",
    "_sqli",
    "_ssrf",
)
_ENTITY_CLASS_RE = re.compile(
    r"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+?)"
    r"(?:Controller|ServiceImpl|Service|Mapper|Dao|Repository|Util|Utils|"
    r"Handler|Manager|Aspect|Filter|Config|Interceptor|Execution|Entity|Model|Dto|Vo)\b"
)
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_CONFIG_HELPER_TOKENS = frozenset(
    {
        "profile",
        "upload",
        "quartz",
        "shiro",
        "rememberme",
        "redis",
        "jndi",
        "ldap",
        "velocity",
        "freemarker",
        "thymeleaf",
        "spel",
        "ognl",
        "fastjson",
        "xstream",
        "mybatis",
        "actuator",
        "scheduler",
        "keystore",
        "minio",
    }
)
_CONFIG_HELPER_RE = re.compile(
    r"(?<![a-z0-9])("
    + "|".join(sorted(_CONFIG_HELPER_TOKENS, key=len, reverse=True))
    + r")(?![a-z0-9])",
    re.I,
)
_CAMEL_HELPER_RE = re.compile(
    r"(?:get|set|load|read|write|save|use|parse|init|create|build|run|exec)?"
    r"(Profile|Upload|Quartz|Shiro|RememberMe|Redis|Jndi|Ldap|Velocity|"
    r"Freemarker|Thymeleaf|Spel|Ognl|Fastjson|Xstream|Mybatis|Actuator|"
    r"Scheduler|Keystore|Minio)(?=[A-Z0-9_(.]|\b)"
)
_STORAGE_PATH_RE = re.compile(
    r"(?<!\w)(/(?:var|tmp|opt|srv|data|uploads?|static|templates|web-inf)"
    r"(?:/[a-z0-9._-]+){1,3})",
    re.I,
)

_GENERIC_DIR_PARTS = frozenset(
    {
        ".",
        "..",
        "src",
        "main",
        "test",
        "tests",
        "java",
        "kotlin",
        "scala",
        "python",
        "py",
        "js",
        "ts",
        "go",
        "php",
        "ruby",
        "resources",
        "app",
        "apps",
        "backend",
        "frontend",
        "server",
        "client",
        "web",
        "api",
        "rest",
        "v1",
        "v2",
        "v3",
        "pkg",
        "packages",
        "lib",
        "libs",
        "internal",
        "cmd",
        "core",
        "common",
        "shared",
        "util",
        "utils",
        "helper",
        "helpers",
        "base",
        "com",
        "org",
        "net",
        "io",
        "cn",
        "gov",
        "edu",
        "controllers",
        "controller",
        "services",
        "service",
        "models",
        "model",
        "routes",
        "route",
        "router",
        "routers",
        "handlers",
        "handler",
        "views",
        "view",
        "dao",
        "mapper",
        "mappers",
        "repository",
        "repositories",
        "entity",
        "entities",
        "domain",
        "dto",
        "vo",
        "config",
        "configs",
        "middleware",
        "middlewares",
        "filter",
        "filters",
        "security",
        "framework",
        "modules",
        "module",
        "components",
        "impl",
        "support",
        "default",
        "example",
        "demo",
        "acme",
        "workers",
        "worker",
        "db",
    }
)

_INLINE_ROUTE_RE = re.compile(
    r"""(?:@(?:Request|Get|Post|Put|Delete|Patch)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?["'](/[^"'\s]+)["']"""
    r"""|@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)\s*\(\s*["'](/[^"'\s]+)["']"""
    r"""|\b(?:GET|POST|PUT|DELETE|PATCH)\s+(/[a-zA-Z0-9_./{}:-]{2,}))""",
    re.I,
)
_GENERIC_ROUTE_ROOTS = frozenset({"api", "rest", "public", "private", "internal"})
_VERSION_SEG_RE = re.compile(r"^v\d+$", re.I)
_DYNAMIC_SEG_RE = re.compile(r"^(?::[^/]+|\{[^/]+\}|<[^>]+>|\[[^\]]+\]|\*.*)$")


def _normalize_route_prefix(raw_path: str | None) -> str | None:
    if not raw_path:
        return None
    dynamic_seg_re: re.Pattern[str] = _ac_attr("_DYNAMIC_SEG_RE", _DYNAMIC_SEG_RE)
    generic_roots: frozenset[str] = _ac_attr("_GENERIC_ROUTE_ROOTS", _GENERIC_ROUTE_ROOTS)
    version_seg_re: re.Pattern[str] = _ac_attr("_VERSION_SEG_RE", _VERSION_SEG_RE)

    path = raw_path.strip().split("?", 1)[0]
    if not path.startswith("/"):
        return None
    segments = [seg.lower() for seg in path.split("/") if seg]
    if not segments:
        return None
    kept: list[str] = []
    for seg in segments:
        if dynamic_seg_re.match(seg):
            break
        kept.append(seg)
        non_generic = [s for s in kept if s not in generic_roots and not version_seg_re.match(s)]
        if len(non_generic) >= 2:
            break
        if len(non_generic) == 1 and len(kept) >= 2:
            break
    non_generic = [s for s in kept if s not in generic_roots and not version_seg_re.match(s)]
    if not non_generic:
        return None
    return "/" + "/".join(kept)


def _extract_module_roots(file_paths: Iterable[str]) -> set[str]:
    norm_path_fn: Callable[[str | None], str | None] = _ac_attr("_norm_path", _norm_path)
    generic_dirs: frozenset[str] = _ac_attr("_GENERIC_DIR_PARTS", _GENERIC_DIR_PARTS)

    roots: set[str] = set()
    for raw_path in file_paths:
        clean = norm_path_fn(raw_path)
        if not clean:
            continue
        parts = [p.lower() for p in PurePosixPath(clean).parts[:-1]]
        if not parts:
            continue
        # Maven / Gradle module root (e.g. ruoyi-quartz/src/main/java/...)
        if "src" in parts:
            src_idx = parts.index("src")
            if src_idx > 0 and parts[0] not in generic_dirs:
                roots.add(parts[0])
            # Java package root after com/<org>/<module>
            for lang_dir in ("java", "kotlin", "scala"):
                if lang_dir in parts:
                    j_idx = parts.index(lang_dir)
                    pkg_tail = parts[j_idx + 1 :]
                    # Skip TLD + org (e.g. com/ruoyi) when standard 2-segment prefix exists.
                    if len(pkg_tail) >= 3 and pkg_tail[0] in {"com", "org", "net", "io", "cn"}:
                        pkg_root = pkg_tail[2]
                        if pkg_root not in generic_dirs:
                            roots.add(pkg_root)
                    break
        else:
            # First concrete non-generic directory segment.
            for seg in parts:
                if seg not in generic_dirs:
                    roots.add(seg)
                    break
    return roots


def _extract_db_tables(text: str) -> set[str]:
    sql_table_re: re.Pattern[str] = _ac_attr("_SQL_TABLE_RE", _SQL_TABLE_RE)
    sql_stopwords: frozenset[str] = _ac_attr("_SQL_STOPWORDS", _SQL_STOPWORDS)
    known_table_re: re.Pattern[str] = _ac_attr("_KNOWN_TABLE_TOKEN_RE", _KNOWN_TABLE_TOKEN_RE)
    non_table_suffixes: tuple[str, ...] = _ac_attr("_NON_TABLE_SUFFIXES", _NON_TABLE_SUFFIXES)
    entity_class_re: re.Pattern[str] = _ac_attr("_ENTITY_CLASS_RE", _ENTITY_CLASS_RE)
    camel_boundary_re: re.Pattern[str] = _ac_attr("_CAMEL_BOUNDARY_RE", _CAMEL_BOUNDARY_RE)

    tables: set[str] = set()
    for match in sql_table_re.finditer(text):
        tok = match.group(1).lower()
        if tok not in sql_stopwords and not tok.endswith(non_table_suffixes):
            tables.add(tok)
    for match in known_table_re.finditer(text):
        tok = match.group(0).lower()
        if tok not in sql_stopwords and not tok.endswith(non_table_suffixes):
            tables.add(tok)
    for match in entity_class_re.finditer(text):
        stem = match.group(1)
        snake = camel_boundary_re.sub("_", stem).lower()
        if known_table_re.fullmatch(snake) and not snake.endswith(non_table_suffixes):
            tables.add(snake)
    return tables


def _extract_config_helpers(text: str) -> set[str]:
    config_helper_re: re.Pattern[str] = _ac_attr("_CONFIG_HELPER_RE", _CONFIG_HELPER_RE)
    camel_helper_re: re.Pattern[str] = _ac_attr("_CAMEL_HELPER_RE", _CAMEL_HELPER_RE)
    storage_path_re: re.Pattern[str] = _ac_attr("_STORAGE_PATH_RE", _STORAGE_PATH_RE)

    helpers: set[str] = set()
    for match in config_helper_re.finditer(text):
        helpers.add(match.group(1).lower())
    for match in camel_helper_re.finditer(text):
        helpers.add(match.group(1).lower())
    for match in storage_path_re.finditer(text):
        helpers.add(match.group(1).lower().rstrip("/"))
    return helpers


def _extract_route_prefixes(
    finding: Mapping[str, Any],
    steps: list[dict[str, Any]],
    text: str,
    route_matrix: list[dict[str, Any]] | None,
) -> set[str]:
    inline_route_re: re.Pattern[str] = _ac_attr("_INLINE_ROUTE_RE", _INLINE_ROUTE_RE)
    norm_route_fn: Callable[[str | None], str | None] = _ac_attr(
        "_normalize_route_prefix", _normalize_route_prefix
    )
    norm_path_fn: Callable[[str | None], str | None] = _ac_attr("_norm_path", _norm_path)

    prefixes: set[str] = set()
    for match in inline_route_re.finditer(text):
        raw_route = next((g for g in match.groups() if g), None)
        if prefix := norm_route_fn(raw_route):
            prefixes.add(prefix)

    if route_matrix:
        f_files: set[str] = set()
        f_lines_by_file: dict[str, set[int]] = {}
        primary_file = norm_path_fn(finding.get("file_path"))
        if primary_file:
            f_files.add(primary_file)
            if (p_ln := _safe_int(finding.get("line_start"))) is not None and p_ln != 0:
                f_lines_by_file.setdefault(primary_file, set()).add(p_ln)
        for step in steps:
            sp = norm_path_fn(step.get("file_path"))
            if sp:
                f_files.add(sp)
                if (s_ln := _safe_int(step.get("line_start"))) is not None and s_ln != 0:
                    f_lines_by_file.setdefault(sp, set()).add(s_ln)
        f_symbols = {
            str(s).strip().lower()
            for s in (
                finding.get("symbol_name"),
                *(st.get("symbol") for st in steps),
            )
            if s
        }
        raw_routes: Iterable[Any] = route_matrix
        for route in raw_routes:
            if not isinstance(route, Mapping):
                continue
            r_file = norm_path_fn(route.get("file_path"))
            if not r_file or r_file not in f_files:
                continue
            r_line = _safe_int(route.get("line"), 0) or 0
            r_handler = str(route.get("handler") or route.get("symbol") or "").strip().lower()
            lines = f_lines_by_file.get(r_file, set())
            line_near = any(abs(r_line - ln) <= 15 for ln in lines) if (r_line and lines) else False
            handler_match = bool(
                r_handler and any(sym in r_handler or r_handler in sym for sym in f_symbols)
            )
            if line_near or handler_match or not lines:
                raw_path = route.get("path")
                if not raw_path and isinstance(route.get("symbol"), str) and " " in route["symbol"]:
                    raw_path = route["symbol"].split(" ", 1)[1]
                if prefix := norm_route_fn(str(raw_path or "")):
                    prefixes.add(prefix)
    return prefixes


def extract_shared_assets(
    finding: Mapping[str, Any],
    *,
    route_matrix: list[dict[str, Any]] | None = None,
) -> set[str]:
    """Extract normalized lowercase shared-asset/context tokens for a finding."""
    evidence_steps_fn: Callable[[dict[str, Any]], list[dict[str, Any]]] = _ac_attr(
        "_evidence_steps", _evidence_steps
    )
    norm_path_fn: Callable[[str | None], str | None] = _ac_attr("_norm_path", _norm_path)
    extract_db_tables_fn: Callable[[str], set[str]] = _ac_attr(
        "_extract_db_tables", _extract_db_tables
    )
    extract_config_helpers_fn: Callable[[str], set[str]] = _ac_attr(
        "_extract_config_helpers", _extract_config_helpers
    )
    extract_module_roots_fn: Callable[[Iterable[str]], set[str]] = _ac_attr(
        "_extract_module_roots", _extract_module_roots
    )
    extract_route_prefixes_fn: Callable[
        [Mapping[str, Any], list[dict[str, Any]], str, list[dict[str, Any]] | None],
        set[str],
    ] = _ac_attr("_extract_route_prefixes", _extract_route_prefixes)

    steps = evidence_steps_fn(dict(finding))
    file_paths: list[str] = []
    if fp := norm_path_fn(finding.get("file_path")):
        file_paths.append(fp)
    for step in steps:
        if sp := norm_path_fn(step.get("file_path")):
            file_paths.append(sp)

    preconditions = finding.get("attack_preconditions")
    if isinstance(preconditions, list):
        precond_text = "\n".join(str(p) for p in preconditions)
    else:
        precond_text = str(preconditions or "")

    text_parts = [
        str(finding.get("title") or ""),
        str(finding.get("summary") or ""),
        str(finding.get("symbol_name") or ""),
        str(finding.get("code_context") or ""),
        str(finding.get("poc_script") or ""),
        precond_text,
        *file_paths,
        *(str(s.get("symbol") or "") for s in steps),
        *(str(s.get("code_snippet") or "") for s in steps),
        *(str(s.get("explanation") or "") for s in steps),
    ]
    blob = "\n".join(p for p in text_parts if p)

    assets: set[str] = set()
    assets.update(extract_db_tables_fn(blob))
    assets.update(extract_config_helpers_fn(blob))
    assets.update(extract_module_roots_fn(file_paths))
    assets.update(extract_route_prefixes_fn(finding, steps, blob, route_matrix))
    return assets


__all__ = [
    "_CAMEL_BOUNDARY_RE",
    "_CAMEL_HELPER_RE",
    "_CONFIG_HELPER_RE",
    "_CONFIG_HELPER_TOKENS",
    "_DYNAMIC_SEG_RE",
    "_ENTITY_CLASS_RE",
    "_GENERIC_DIR_PARTS",
    "_GENERIC_ROUTE_ROOTS",
    "_INLINE_ROUTE_RE",
    "_KNOWN_TABLE_TOKEN_RE",
    "_NON_TABLE_SUFFIXES",
    "_SQL_STOPWORDS",
    "_SQL_TABLE_RE",
    "_STORAGE_PATH_RE",
    "_VERSION_SEG_RE",
    "_extract_config_helpers",
    "_extract_db_tables",
    "_extract_module_roots",
    "_extract_route_prefixes",
    "_normalize_route_prefix",
    "extract_shared_assets",
]
