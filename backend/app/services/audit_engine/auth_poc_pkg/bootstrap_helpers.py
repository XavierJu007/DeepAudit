"""Loopback start hints, curl snippet generation, and route auth-requirement resolution."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import _auth_attr
from .constants import (
    _FINDING_AUTH_GUARD_RE,
    _PROTECTED_GUARD_STATUSES,
    _PUBLIC_GUARD_STATUSES,
    _PUBLIC_MARKER_RE,
    _PUBLIC_PATH_RE,
)
from .text_and_paths import _finding_snippets_blob, _safe_rel


def _infer_local_start_hint(
    mechanism: str,
    manifests: set[str],
    fastapi_module: str | None,
    express_entry: str | None,
    go_entry: str | None,
) -> tuple[str, int]:
    if mechanism.startswith(("spring_", "apache_shiro")):
        if "build.gradle" in manifests or "build.gradle.kts" in manifests:
            return "./gradlew bootRun --args='--server.address=127.0.0.1 --server.port=8080'", 8080
        if "pom.xml" in manifests:
            return (
                "mvn spring-boot:run -Dspring-boot.run.arguments='--server.address=127.0.0.1 --server.port=8080'",
                8080,
            )
        return "java -jar target/app.jar --server.address=127.0.0.1 --server.port=8080", 8080
    if mechanism.startswith("fastapi"):
        mod = fastapi_module or "app.main"
        return f"uvicorn {mod}:app --host 127.0.0.1 --port 8000", 8000
    if mechanism.startswith("express"):
        if express_entry:
            return f"HOST=127.0.0.1 PORT=3000 node {express_entry}", 3000
        return "HOST=127.0.0.1 PORT=3000 npm start", 3000
    if mechanism.startswith("go_"):
        target = go_entry or "."
        return f"HOST=127.0.0.1 PORT=8080 go run {target}", 8080
    # Generic JWT fallback: infer from manifests
    if "pom.xml" in manifests:
        return (
            "mvn spring-boot:run -Dspring-boot.run.arguments='--server.address=127.0.0.1 --server.port=8080'",
            8080,
        )
    if "package.json" in manifests:
        return "HOST=127.0.0.1 PORT=3000 npm start", 3000
    if "go.mod" in manifests:
        return f"HOST=127.0.0.1 PORT=8080 go run {go_entry or '.'}", 8080
    if fastapi_module:
        return f"uvicorn {fastapi_module}:app --host 127.0.0.1 --port 8000", 8000
    return "uvicorn main:app --host 127.0.0.1 --port 8000", 8000


def _build_loopback_snippet(
    *,
    port: int,
    login_endpoint: str,
    login_content_type: str,
    auth_kind: str,
    cookie_or_header: str,
    target_path: str = "/api/<TARGET_ENDPOINT>",
    target_method: str = "GET",
) -> str:
    base = f"http://127.0.0.1:{port}"
    if login_content_type == "application/x-www-form-urlencoded":
        data_flag = "-H 'Content-Type: application/x-www-form-urlencoded' --data 'username=<TEST_USER>&password=<TEST_PASS>'"
    else:
        data_flag = """-H 'Content-Type: application/json' --data-raw '{"username":"<TEST_USER>","password":"<TEST_PASS>"}'"""

    if auth_kind == "cookie":
        return (
            f"# Step 1: Acquire loopback session cookie\n"
            f"curl -sS -c /tmp/auth_cookies.txt -X POST '{base}{login_endpoint}' {data_flag}\n"
            f"# Step 2: Replay authenticated loopback request\n"
            f"curl -i -sS -b /tmp/auth_cookies.txt -X {target_method} '{base}{target_path}'"
        )
    return (
        f"# Step 1: Acquire loopback bearer token\n"
        f"TOKEN=$(curl -sS -X POST '{base}{login_endpoint}' {data_flag} | "
        f"python3 -c \"import json,sys; d=json.load(sys.stdin); print(d.get('access_token') or d.get('token') or '<TOKEN>')\")\n"
        f"# Step 2: Replay authenticated loopback request ({cookie_or_header})\n"
        f"curl -i -sS -X {target_method} '{base}{target_path}' -H \"Authorization: Bearer ${{TOKEN}}\""
    )


def _extract_finding_target_path(
    fdict: dict[str, Any] | None,
    route_entry: dict[str, Any] | None,
) -> tuple[str, str]:
    if route_entry and route_entry.get("path"):
        return str(route_entry.get("method") or "GET").upper(), str(route_entry["path"])
    if not fdict:
        return "GET", "/api/<TARGET_ENDPOINT>"
    blob_fn: Callable[[dict[str, Any] | None], str] = _auth_attr(
        "_finding_snippets_blob", _finding_snippets_blob
    )
    blob = blob_fn(fdict)
    m = re.search(
        r"""(?:@(?:Get|Post|Put|Delete|Patch)Mapping|@(?:app|router)\.(?:get|post|put|delete|patch)|\.(?:GET|POST|PUT|DELETE|PATCH|get|post))\s*\(\s*["'](/[^"']*)["']""",
        blob,
    )
    if m:
        return "GET", m.group(1)
    return "GET", "/api/<TARGET_ENDPOINT>"


def _resolve_requires_auth(
    *,
    fdict: dict[str, Any] | None,
    recon_model: dict[str, Any] | None,
    route_entry: dict[str, Any] | None,
    root: Path | None,
) -> bool:
    if fdict is None and route_entry is None:
        return True

    finding_snippets_blob: Callable[[dict[str, Any] | None], str] = _auth_attr(
        "_finding_snippets_blob", _finding_snippets_blob
    )
    safe_rel: Callable[[str | Path | None, Path | None], str] = _auth_attr("_safe_rel", _safe_rel)
    extract_target_path: Callable[
        [dict[str, Any] | None, dict[str, Any] | None], tuple[str, str]
    ] = _auth_attr("_extract_finding_target_path", _extract_finding_target_path)

    blob = finding_snippets_blob(fdict)
    has_explicit_guard = bool(_FINDING_AUTH_GUARD_RE.search(blob))
    has_public_marker = bool(_PUBLIC_MARKER_RE.search(blob))

    if route_entry is not None:
        gstatus = str(route_entry.get("guard_status") or "").strip().lower()
        rpath = str(route_entry.get("path") or "").strip()
        if rpath and _PUBLIC_PATH_RE.match(rpath) and not has_explicit_guard:
            return False
        if gstatus in _PROTECTED_GUARD_STATUSES:
            return True
        if gstatus in _PUBLIC_GUARD_STATUSES and not has_explicit_guard:
            return False

    if has_explicit_guard:
        return True
    if has_public_marker:
        return False

    # Cross-check recon_model route_anomalies (e.g., explicitly unprotected route for this finding).
    if fdict and isinstance(recon_model, dict):
        f_rel = safe_rel(fdict.get("file_path"), root)
        f_sym = str(fdict.get("symbol_name") or "").strip()
        for anom in recon_model.get("route_anomalies") or ():
            if not isinstance(anom, dict):
                continue
            a_rel = safe_rel(anom.get("file_path"), root)
            a_handler = str(anom.get("handler") or "").strip()
            a_status = str(anom.get("guard_status") or "").strip().lower()
            if f_rel and a_rel == f_rel and (not f_sym or not a_handler or a_handler == f_sym):
                if a_status in _PUBLIC_GUARD_STATUSES:
                    return False

    # Check if finding path itself is a known public route.
    _m, target_path = extract_target_path(fdict, route_entry)
    if target_path != "/api/<TARGET_ENDPOINT>" and _PUBLIC_PATH_RE.match(target_path):
        return False

    return True
