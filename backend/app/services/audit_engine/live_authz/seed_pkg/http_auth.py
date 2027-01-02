"""HTTP stack probing, cookie parsing, login/register bootstrap, and credential helpers."""

from __future__ import annotations

import asyncio
import inspect
import json
import re
import urllib.parse
from collections.abc import Mapping, Sequence
from typing import Any

from ..redaction_and_jar import _COOKIE_ATTR_NAMES
from ..response_classifiers import (
    _classify_response_guard,
    _extract_routes,
    _header_lower,
    _is_dynamic_path,
    _is_external_staging_transport,
    _normalize_response,
    _run_awaitable_sync,
)
from . import _se_attr
from .constants import _AUTH_API_PREFIXES


def _is_external_staging_stack(stack: Any) -> bool:
    if str(getattr(stack, "mode", None) or "").strip().lower() == "external_staging":
        return True
    is_ext: bool = _se_attr("_is_external_staging_transport", _is_external_staging_transport)(stack)
    return is_ext


def _run_coro_sync(awaitable: Any) -> Any:
    return _se_attr("_run_awaitable_sync", _run_awaitable_sync)(awaitable)


class LoopBoundStackAdapter:
    """Expose async ExternalStagingHttpTransport.probe_http synchronously to a worker thread."""

    mode = "external_staging"
    is_external_staging = True

    def __init__(self, transport: Any, loop: asyncio.AbstractEventLoop) -> None:
        self._transport = transport
        self._loop = loop

    def _probe_http_sync(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout: float = 8.0,
    ) -> Any:
        coro = self._transport.probe_http(
            method=method, path=path, headers=headers, body=body, timeout=timeout
        )
        return (
            _se_attr("asyncio", asyncio)
            .run_coroutine_threadsafe(coro, self._loop)
            .result(timeout=timeout + 5.0)
        )


def _stack_probe_sync(
    stack: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: Any = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    try:
        if hasattr(stack, "_probe_http_sync") and callable(stack._probe_http_sync):
            sync_resp: dict[str, Any] = _se_attr("_normalize_response", _normalize_response)(
                stack._probe_http_sync(method, path, headers=headers, body=body, timeout=timeout), 0
            )
            return sync_resp
        if hasattr(stack, "probe_http") and callable(stack.probe_http):
            res = stack.probe_http(
                method=method, path=path, headers=headers, body=body, timeout=timeout
            )
            if _se_attr("inspect", inspect).isawaitable(res):
                res = _se_attr("_run_coro_sync", _run_coro_sync)(res)
            if isinstance(res, Mapping) or hasattr(res, "status_code"):
                probe_resp: dict[str, Any] = _se_attr("_normalize_response", _normalize_response)(
                    res, 0
                )
                return probe_resp
            return {
                "status_code": 0,
                "headers": {},
                "set_cookies": [],
                "body_preview": "",
                "error": "Invalid probe result",
            }
        if hasattr(stack, "request") and callable(stack.request):
            res = stack.request(method, path, headers=headers, json_body=body)
            if _se_attr("inspect", inspect).isawaitable(res):
                res = _se_attr("_run_coro_sync", _run_coro_sync)(res)
            req_resp: dict[str, Any] = _se_attr("_normalize_response", _normalize_response)(res, 0)
            return req_resp
        return {
            "status_code": 0,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "error": "Stack provides no HTTP probe method",
        }
    except Exception as exc:
        return {
            "status_code": 0,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "error": f"{type(exc).__name__}: {exc}",
        }


def _extract_auth_paths(
    route_matrix: Any,
    *,
    defaults: tuple[str, ...],
    tokens: tuple[str, ...],
    extra_paired_register_from_logins: Sequence[str] = (),
    expand_unprefixed: bool = True,
    max_paths: int = 16,
) -> list[str]:
    found: list[str] = []
    expanded: list[str] = []
    routes = _se_attr("_extract_routes", _extract_routes)(route_matrix)
    login_prefixes = {
        lp.rsplit("/", 1)[0].lower()
        for lp in extra_paired_register_from_logins
        if "/" in lp and lp.rsplit("/", 1)[0]
    }
    paired_candidates: list[str] = []
    is_dyn = _se_attr("_is_dynamic_path", _is_dynamic_path)
    auth_prefixes = _se_attr("_AUTH_API_PREFIXES", _AUTH_API_PREFIXES)
    for route in routes:
        method = str(route.get("method") or "").strip().upper()
        path = str(route.get("path") or "").strip()
        if method not in {"POST", "ANY"} or not path.startswith("/"):
            continue
        if is_dyn(path) or any(ch in path for ch in ("{", "<", ":")):
            continue
        norm = path.rstrip("/") or "/"
        if norm == "/":
            continue
        low = norm.lower()
        last_seg = low.rsplit("/", 1)[-1]
        if last_seg in tokens or any(low == f"/{t}" or low.endswith(f"/{t}") for t in tokens):
            if norm not in found:
                found.append(norm)
            if expand_unprefixed and norm.count("/") == 1:
                for prefix in auth_prefixes:
                    prefixed = f"{prefix}{norm}"
                    if prefixed not in found and prefixed not in expanded:
                        expanded.append(prefixed)
        elif login_prefixes and last_seg == "users" and low in login_prefixes:
            if norm not in paired_candidates:
                paired_candidates.append(norm)
    for p in expanded:
        if p not in found:
            found.append(p)
    for p in paired_candidates:
        if p not in found:
            found.append(p)
    for dflt in defaults:
        if dflt not in found:
            found.append(dflt)
    return found[: max(1, max_paths)]


def _parse_set_cookies(set_cookies: Sequence[str]) -> dict[str, str]:
    jar: dict[str, str] = {}
    re_mod = _se_attr("re", re)
    cookie_attrs = _se_attr("_COOKIE_ATTR_NAMES", _COOKIE_ATTR_NAMES)
    for raw in set_cookies:
        raw_text = str(raw or "")
        if not raw_text:
            continue
        if re_mod.search(r";\s*max-age\s*=\s*(?:-\d+|0+)(?:\s*;|$)", raw_text, re_mod.IGNORECASE):
            continue
        first = raw_text.split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, val = first.split("=", 1)
        clean_name = name.strip()
        clean_val = val.strip()
        if (
            clean_name
            and clean_val
            and clean_val.lower() not in {"deleted", "null", "none", '""'}
            and clean_name.lower() not in cookie_attrs
        ):
            jar[clean_name] = clean_val
    return jar


def _extract_login_credentials(
    resp: Mapping[str, Any],
) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    status = int(resp.get("status_code", 0) or 0)
    if resp.get("error") or status == 0 or status >= 400:
        return ({}, {}, None)
    guarded, _ = _se_attr("_classify_response_guard", _classify_response_guard)(resp)
    if guarded:
        return ({}, {}, None)
    header_lower = _se_attr("_header_lower", _header_lower)
    raw_set_cookies = list(resp.get("set_cookies") or [])
    if not raw_set_cookies:
        sc_hdr = header_lower(resp.get("headers") or {}, "set-cookie")
        if sc_hdr:
            raw_set_cookies = [sc_hdr]
    cookies = _se_attr("_parse_set_cookies", _parse_set_cookies)(raw_set_cookies)
    headers: dict[str, str] = {}
    user_id: str | int | None = None
    if status in {301, 302, 303, 307, 308}:
        location = header_lower(resp.get("headers") or {}, "location")
        re_mod = _se_attr("re", re)
        if location and re_mod.search("(?:error|fail|/login|/signin)", location, re_mod.IGNORECASE):
            return ({}, {}, None)
        return ({}, cookies, None) if cookies else ({}, {}, None)
    body = str(resp.get("body_preview") or "").strip()
    if body.startswith("{"):
        try:
            parsed = _se_attr("json", json).loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code = parsed.get("code")
            if code is not None and (
                isinstance(code, bool) or code not in {0, 200, 201, "0", "200", "201"}
            ):
                return ({}, {}, None)
            if parsed.get("success") is False or parsed.get("ok") is False:
                return ({}, {}, None)
            containers: list[dict[str, Any]] = [parsed]
            for nested_key in ("user", "data"):
                nested_val = parsed.get(nested_key)
                if isinstance(nested_val, dict):
                    containers.append(nested_val)
                    if nested_key == "data" and isinstance(nested_val.get("user"), dict):
                        containers.append(nested_val["user"])
            for box in containers:
                for tkey in (
                    "token",
                    "access_token",
                    "accessToken",
                    "jwt",
                    "auth_token",
                    "authToken",
                    "id_token",
                ):
                    val = box.get(tkey)
                    if (
                        isinstance(val, str)
                        and len(val.strip()) >= 8
                        and not any(ch.isspace() or ch == "\x00" for ch in val.strip())
                    ):
                        headers["Authorization"] = f"Bearer {val.strip()}"
                        break
                if headers:
                    break
            if not headers:
                for box in containers:
                    for skey in ("session_id", "sessionId"):
                        val = box.get(skey)
                        if (
                            isinstance(val, str)
                            and len(val.strip()) >= 8
                            and not any(ch.isspace() or ch == "\x00" for ch in val.strip())
                        ):
                            headers["X-Session-Token"] = val.strip()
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
    resp_session_hdr = header_lower(resp.get("headers") or {}, "x-session-token").strip()
    if (
        resp_session_hdr
        and len(resp_session_hdr) >= 8
        and not any(ch.isspace() or ch == "\x00" for ch in resp_session_hdr)
        and "X-Session-Token" not in headers
    ):
        headers["X-Session-Token"] = resp_session_hdr
    return (headers, cookies, user_id)


def _build_login_payload_candidates(
    path: str,
    *,
    username: str | None,
    email: str | None,
    password: str,
    is_ruoyi: bool,
) -> list[tuple[dict[str, str] | None, Any]]:
    candidates: list[tuple[dict[str, str] | None, Any]] = []
    seen: set[tuple[str, str]] = set()
    json_mod = _se_attr("json", json)
    urllib_mod = _se_attr("urllib", urllib)

    def _add(hdrs: dict[str, str] | None, payload: Any) -> None:
        ct = (hdrs or {}).get("Content-Type", "application/json")
        key_body = payload if isinstance(payload, str) else json_mod.dumps(payload, sort_keys=True)
        dedupe = (ct, key_body)
        if dedupe not in seen:
            seen.add(dedupe)
            candidates.append((hdrs, payload))

    form_hdr = {"Content-Type": "application/x-www-form-urlencoded"}
    path_low = path.lower()
    primary_id = username or email or ""
    if is_ruoyi or path_low.endswith("/token"):
        form_fields = {"username": primary_id, "password": password}
        if is_ruoyi:
            form_fields["rememberMe"] = "false"
        _add(form_hdr, urllib_mod.parse.urlencode(form_fields))
    if email:
        _add(None, {"email": email, "password": password})
    if username:
        _add(None, {"username": username, "password": password})
    if email:
        _add(None, {"user": {"email": email, "password": password}})
    if username:
        _add(None, {"user": {"username": username, "password": password}})
    if path_low.endswith("/login") and not is_ruoyi:
        _add(form_hdr, urllib_mod.parse.urlencode({"username": primary_id, "password": password}))
        if email and email != primary_id:
            _add(form_hdr, urllib_mod.parse.urlencode({"username": email, "password": password}))
    return candidates


def _attempt_http_login_with_recipe(
    stack: Any,
    login_paths: Sequence[str],
    *,
    username: str | None,
    email: str | None,
    password: str,
    is_ruoyi: bool,
    discovered_paths: frozenset[str] = frozenset(),
) -> tuple[dict[str, str], dict[str, str], str | int | None, dict[str, Any] | None]:
    build_candidates = _se_attr("_build_login_payload_candidates", _build_login_payload_candidates)
    probe_sync = _se_attr("_stack_probe_sync", _stack_probe_sync)
    extract_creds = _se_attr("_extract_login_credentials", _extract_login_credentials)
    for path in login_paths:
        attempts = build_candidates(
            path, username=username, email=email, password=password, is_ruoyi=is_ruoyi
        )
        is_discovered = path in discovered_paths
        for req_headers, req_body in attempts:
            resp = probe_sync(stack, "POST", path, headers=req_headers, body=req_body, timeout=8.0)
            status = int(resp.get("status_code", 0) or 0)
            if status == 405 or (status == 404 and not is_discovered):
                break
            headers, cookies, uid = extract_creds(resp)
            if headers or cookies:
                ct = (req_headers or {}).get("Content-Type") or (
                    "application/json" if isinstance(req_body, (dict, list)) else None
                )
                recipe = {
                    "method": "POST",
                    "path": path,
                    "body": req_body,
                    "headers": dict(req_headers or {}),
                    "content_type": ct,
                    "username": username or email,
                }
                return (headers, cookies, uid, recipe)
    return ({}, {}, None, None)


def _attempt_http_login(
    stack: Any,
    login_paths: Sequence[str],
    *,
    username: str | None,
    email: str | None,
    password: str,
    is_ruoyi: bool,
    discovered_paths: frozenset[str] = frozenset(),
) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    headers, cookies, uid, _ = _se_attr(
        "_attempt_http_login_with_recipe", _attempt_http_login_with_recipe
    )(
        stack,
        login_paths,
        username=username,
        email=email,
        password=password,
        is_ruoyi=is_ruoyi,
        discovered_paths=discovered_paths,
    )
    return (headers, cookies, uid)


def _attempt_http_register(
    stack: Any,
    register_paths: Sequence[str],
    username: str,
    password: str,
) -> tuple[bool, str | int | None, dict[str, str], dict[str, str]]:
    email = f"{username}@shadowlens.invalid"
    payloads: tuple[Any, ...] = (
        {"username": username, "email": email, "password": password},
        {"user": {"email": email, "password": password, "username": username}},
    )
    probe_sync = _se_attr("_stack_probe_sync", _stack_probe_sync)
    classify_guard = _se_attr("_classify_response_guard", _classify_response_guard)
    extract_creds = _se_attr("_extract_login_credentials", _extract_login_credentials)
    json_mod = _se_attr("json", json)
    for path in register_paths:
        for payload in payloads:
            resp = probe_sync(stack, "POST", path, body=payload, timeout=8.0)
            status = int(resp.get("status_code", 0) or 0)
            if status in {404, 405}:
                break
            if resp.get("error") or not 200 <= status < 300:
                continue
            guarded, _ = classify_guard(resp)
            if guarded:
                continue
            headers, cookies, login_uid = extract_creds(resp)
            uid: str | int | None = login_uid
            body = str(resp.get("body_preview") or "").strip()
            if body.startswith("{"):
                try:
                    parsed = json_mod.loads(body)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict):
                    code = parsed.get("code")
                    if code is not None and (
                        isinstance(code, bool) or code not in {0, 200, 201, "0", "200", "201"}
                    ):
                        continue
                    if parsed.get("success") is False or parsed.get("ok") is False:
                        continue
                    if uid is None:
                        boxes: list[dict[str, Any]] = [parsed]
                        for nk in ("user", "data"):
                            nv = parsed.get(nk)
                            if isinstance(nv, dict):
                                boxes.append(nv)
                                if nk == "data" and isinstance(nv.get("user"), dict):
                                    boxes.append(nv["user"])
                        for box in boxes:
                            for ikey in ("user_id", "userId", "id"):
                                val = box.get(ikey)
                                if (
                                    isinstance(val, (str, int))
                                    and not isinstance(val, bool)
                                    and str(val).strip()
                                ):
                                    uid = val
                                    break
                            if uid is not None:
                                break
            return (True, uid, headers, cookies)
    return (False, None, {}, {})


def _extract_truth_frameworks(truth_table: Any) -> set[str]:
    if truth_table is None:
        return set()
    raw = (
        truth_table.get("frameworks")
        if isinstance(truth_table, Mapping)
        else getattr(truth_table, "frameworks", None)
    )
    if isinstance(raw, (list, tuple, set, frozenset)):
        return {str(f).strip().lower() for f in raw if str(f).strip()}
    return set()


def _normalize_role_credential_spec(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if hasattr(raw, "model_dump") and callable(raw.model_dump):
        data = raw.model_dump(exclude_none=True)
    elif isinstance(raw, Mapping):
        data = dict(raw)
    else:
        return None
    headers = (
        {str(k): str(v) for k, v in data["headers"].items()}
        if isinstance(data.get("headers"), Mapping)
        else {}
    )
    cookies = (
        {str(k): str(v) for k, v in data["cookies"].items()}
        if isinstance(data.get("cookies"), Mapping)
        else {}
    )
    username = str(data["username"]).strip() if data.get("username") else None
    email = str(data["email"]).strip() if data.get("email") else None
    password = str(data["password"]) if data.get("password") else None
    return {
        "username": username or None,
        "email": email or None,
        "password": password or None,
        "headers": headers,
        "cookies": cookies,
    }


__all__ = [
    "LoopBoundStackAdapter",
    "_attempt_http_login",
    "_attempt_http_login_with_recipe",
    "_attempt_http_register",
    "_build_login_payload_candidates",
    "_extract_auth_paths",
    "_extract_login_credentials",
    "_extract_truth_frameworks",
    "_is_external_staging_stack",
    "_normalize_role_credential_spec",
    "_parse_set_cookies",
    "_run_coro_sync",
    "_stack_probe_sync",
]
