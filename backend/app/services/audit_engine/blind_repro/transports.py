"""Locked same-origin HTTP transports, burst executor, and chain state helpers."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import ipaddress
import json
import math
import posixpath
import re
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

import httpx

from ..live_authz.redaction_and_jar import _COOKIE_ATTR_NAMES
from ..sandbox import ManagedLiveStack
from . import _br_attr
from .config_and_redaction import (
    _ALLOWED_HTTP_METHODS,
    _AUTH_SCHEME_RE,
    _BURST_ALLOWED_HTTP_METHODS,
    _BURST_FORBIDDEN_PATH_RE,
    _MAX_BODY_PREVIEW_CHARS,
    _MAX_BURST_CONCURRENCY,
    _MAX_RESPONSE_BYTES,
    _SENSITIVE_KEY_RE,
    _URI_SCHEME_RE,
    _redact_mapping,
    _redact_text_secrets,
    _resolve_and_validate_staging_url,
    logger,
    validate_staging_url,
)

_CHAIN_TEMPLATE_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")


_CHAIN_ID_KEY_RE = re.compile(
    r"(?:^|_)(?:id|ids|uuid|order_?id|user_?id|item_?id|file_?id|job_?id|record_?id|doc_?id)$",
    re.IGNORECASE,
)


_CHAIN_CSRF_KEY_RE = re.compile(r"(?:csrf|xsrf)", re.IGNORECASE)


_CHAIN_TOKEN_KEY_RE = re.compile(
    r"(?:^|_)(?:token|access_?token|refresh_?token|auth_?token|id_?token|jwt|session_?id|session|ticket|nonce|api_?key)$",
    re.IGNORECASE,
)


_CHAIN_PATH_KEY_RE = re.compile(
    r"(?:^|_)(?:path|file|filename|url|upload_?path|download_?url)$", re.IGNORECASE
)

_EXPIRED_MAX_AGE_RE = re.compile(r";\s*max-age\s*=\s*(?:-\d+|0+)(?:\s*;|$)", re.IGNORECASE)

_CHAIN_AUTH_VALUE_KEYS = frozenset(
    {
        "csrf_token",
        "auth_token",
        "token",
        "x_auth_token",
        "x_access_token",
        "x_session_token",
        "sid",
    }
)


def _lock_same_origin_url(base_url: str, path_or_url: str) -> tuple[str | None, str | None]:
    """Resolve path_or_url strictly against base_url origin, rejecting cross-origin pivots."""
    base = str(base_url or "").strip().rstrip("/")
    base_parsed = urllib.parse.urlsplit(base)
    if base_parsed.scheme not in {"http", "https"} or not base_parsed.hostname:
        return None, "Invalid target base_url"
    try:
        base_port = base_parsed.port
    except ValueError:
        return None, "Invalid target base_url"
    if base_port == 0:
        return None, "Invalid target base_url"
    expected_port = (
        base_port if base_port is not None else (443 if base_parsed.scheme == "https" else 80)
    )

    raw_path = str(path_or_url or "/").strip() or "/"
    if any(ch in raw_path for ch in ("\r", "\n", "\x00")) or raw_path.startswith(("//", "\\")):
        return None, "Off-origin or malformed path blocked"

    path_head = raw_path.split("?", 1)[0].split("#", 1)[0]
    first_segment = path_head.split("/", 1)[0]
    if "://" in path_head or (
        not path_head.startswith("/") and _URI_SCHEME_RE.match(first_segment)
    ):
        parsed = urllib.parse.urlsplit(raw_path)
        try:
            parsed_port = parsed.port
        except ValueError:
            return None, "Malformed port in URL"
        if parsed_port == 0:
            return None, "Malformed port in URL"
        actual_port = (
            parsed_port
            if parsed_port is not None
            else (443 if parsed.scheme.lower() == "https" else 80)
        )
        if (
            parsed.scheme.lower() != base_parsed.scheme.lower()
            or (parsed.hostname or "").lower() != base_parsed.hostname.lower()
            or actual_port != expected_port
            or parsed.username is not None
            or parsed.password is not None
            or "@" in parsed.netloc
        ):
            return None, f"Off-origin URL blocked: {parsed.scheme}://{parsed.netloc}"
        candidate = raw_path
    else:
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        candidate = f"{base_parsed.scheme}://{base_parsed.netloc}{raw_path}"

    final_parsed = urllib.parse.urlsplit(candidate)
    try:
        final_raw_port = final_parsed.port
    except ValueError:
        return None, "Malformed port after URL normalization"
    if final_raw_port == 0:
        return None, "Malformed port after URL normalization"
    final_port = (
        final_raw_port
        if final_raw_port is not None
        else (443 if final_parsed.scheme.lower() == "https" else 80)
    )
    if (
        final_parsed.scheme.lower() != base_parsed.scheme.lower()
        or (final_parsed.hostname or "").lower() != base_parsed.hostname.lower()
        or final_port != expected_port
        or final_parsed.username is not None
        or final_parsed.password is not None
        or "@" in final_parsed.netloc
    ):
        return None, "Off-origin URL blocked after normalization"
    return candidate, None


def _http_error_result(error: str, *, duration_ms: int = 0) -> dict[str, Any]:
    return {
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": duration_ms,
        "error": error,
    }


class BlindHttpTransport(Protocol):
    @property
    def base_url(self) -> str: ...

    async def probe_http(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        body: Any = None,
        cookies: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]: ...


class ManagedStackHttpTransport:
    """Locked HTTP transport delegating to ManagedLiveStack.probe_http()."""

    def __init__(self, stack: ManagedLiveStack) -> None:
        self._stack = stack

    @property
    def base_url(self) -> str:
        return self._stack.base_url

    @property
    def canary_url(self) -> str | None:
        return getattr(self._stack, "canary_url", None)

    async def read_canary_hits(self, token: str | None = None) -> list[dict[str, Any]]:
        reader = getattr(self._stack, "aread_canary_hits", None)
        if not callable(reader):
            return []
        hits: list[dict[str, Any]] = await reader(token=token)
        return hits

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
        norm_method = str(method or "GET").strip().upper()
        if norm_method not in _ALLOWED_HTTP_METHODS:
            return _http_error_result(f"Unsupported HTTP method: {norm_method!r}")
        _, err = _lock_same_origin_url(self.base_url, path)
        if err is not None:
            return _http_error_result(err)
        return await self._stack.probe_http(
            method=norm_method,
            path=path,
            headers=headers,
            params=params,
            body=body,
            cookies=cookies,
            timeout=timeout,
        )

    async def probe_http_burst(
        self,
        *,
        method: str,
        path: str,
        concurrency: int = 5,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        body: Any = None,
        cookies: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> list[dict[str, Any]]:
        norm_method = str(method or "POST").strip().upper()
        if norm_method not in _ALLOWED_HTTP_METHODS or norm_method == "DELETE":
            return [_http_error_result(f"Unsupported burst method: {norm_method!r}")] * max(
                1, min(int(concurrency), _MAX_BURST_CONCURRENCY)
            )
        _, err = _lock_same_origin_url(self.base_url, path)
        if err is not None:
            return [_http_error_result(err)] * max(1, min(int(concurrency), _MAX_BURST_CONCURRENCY))
        stack_burst = getattr(self._stack, "probe_http_burst", None)
        if callable(stack_burst):
            burst_results: list[dict[str, Any]] = await stack_burst(
                norm_method,
                path,
                concurrency=concurrency,
                headers=headers,
                params=params,
                body=body,
                cookies=cookies,
                timeout=timeout,
            )
            return burst_results
        return list(
            await asyncio.gather(
                *(
                    self.probe_http(
                        method=norm_method,
                        path=path,
                        headers=headers,
                        params=params,
                        body=body,
                        cookies=cookies,
                        timeout=timeout,
                    )
                    for _ in range(max(1, min(int(concurrency), _MAX_BURST_CONCURRENCY)))
                )
            )
        )


class ExternalStagingHttpTransport:
    """Locked same-origin httpx transport for external_staging (follow_redirects=False)."""

    def __init__(
        self,
        staging_url: str,
        *,
        allow_private_staging: bool = False,
        resolver: Callable[..., list[Any]] | None = None,
        timeout: float = 12.0,
    ) -> None:
        self._allow_private = bool(allow_private_staging)
        self._resolver = resolver
        self._base_url = validate_staging_url(
            staging_url,
            allow_private_staging=self._allow_private,
            resolver=self._resolver,
        )
        self._timeout = float(timeout)
        self._client: httpx.AsyncClient | None = None

    @property
    def base_url(self) -> str:
        return self._base_url

    async def __aenter__(self) -> ExternalStagingHttpTransport:
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(self._timeout),
        )
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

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
        norm_method = str(method or "GET").strip().upper()
        if norm_method not in _ALLOWED_HTTP_METHODS:
            return _http_error_result(f"Unsupported HTTP method: {norm_method!r}")
        if not math.isfinite(timeout) or timeout <= 0:
            return _http_error_result("Probe timeout must be a positive finite number")

        # Resolve once per request and pin the validated IP to eliminate DNS rebinding TOCTOU.
        try:
            validated_base, resolved_ips = _resolve_and_validate_staging_url(
                self._base_url,
                allow_private_staging=self._allow_private,
                resolver=self._resolver,
            )
        except ValueError as exc:
            return _http_error_result(f"Staging URL policy blocked request: {exc}")

        locked_url, err = _lock_same_origin_url(validated_base, path)
        if err is not None or locked_url is None:
            return _http_error_result(err or "Off-origin URL blocked")

        parsed_locked = urllib.parse.urlsplit(locked_url)
        orig_host = (parsed_locked.hostname or "").strip().lower().rstrip(".")
        try:
            literal_ip = ipaddress.ip_address(orig_host)
        except ValueError:
            literal_ip = None

        connect_url = locked_url
        sni_hostname: str | None = None
        pinned_host_header: str | None = None
        if literal_ip is None:
            pinned_ip = resolved_ips[0]
            pinned_ip_host = (
                f"[{pinned_ip}]" if isinstance(pinned_ip, ipaddress.IPv6Address) else str(pinned_ip)
            )
            pinned_netloc = (
                f"{pinned_ip_host}:{parsed_locked.port}"
                if parsed_locked.port is not None
                else pinned_ip_host
            )
            connect_url = urllib.parse.urlunsplit(parsed_locked._replace(netloc=pinned_netloc))
            pinned_host_header = parsed_locked.netloc
            if parsed_locked.scheme.lower() == "https":
                sni_hostname = orig_host.encode("idna").decode("ascii")

        safe_headers: dict[str, str] = {}
        for k, v in (headers or {}).items():
            ks, vs = str(k), str(v)
            if any(ch in ks or ch in vs for ch in ("\r", "\n", "\x00")):
                return _http_error_result(f"Invalid control character in header {ks!r}")
            safe_headers[ks] = vs
        if pinned_host_header and not any(k.lower() == "host" for k in safe_headers):
            safe_headers["Host"] = pinned_host_header

        safe_cookies: dict[str, str] = {}
        for k, v in (cookies or {}).items():
            ks, vs = str(k), str(v)
            if any(ch in ks or ch in vs for ch in ("\r", "\n", "\x00")):
                return _http_error_result(f"Invalid control character in cookie {ks!r}")
            safe_cookies[ks] = vs
        if safe_cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in safe_cookies.items())
            existing_cookie = next(
                (k for k in safe_headers if k.lower() == "cookie"),
                None,
            )
            if existing_cookie:
                safe_headers[existing_cookie] = f"{safe_headers[existing_cookie]}; {cookie_str}"
            else:
                safe_headers["Cookie"] = cookie_str

        req_kwargs: dict[str, Any] = {
            "headers": safe_headers,
            "params": params or None,
            "timeout": min(max(float(timeout), 0.5), 30.0),
        }
        if sni_hostname is not None:
            req_kwargs["extensions"] = {"sni_hostname": sni_hostname}
        if body is not None:
            if isinstance(body, (dict, list)):
                req_kwargs["json"] = body
            else:
                req_kwargs["content"] = str(body).encode("utf-8")

        owns_client = self._client is None
        client = self._client or httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(self._timeout),
        )
        started = time.monotonic()
        try:
            client.cookies.clear()
            async with client.stream(norm_method, connect_url, **req_kwargs) as resp:
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    if not chunk:
                        continue
                    remaining = _MAX_RESPONSE_BYTES - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)
                raw_body = b"".join(chunks)
                duration_ms = int((time.monotonic() - started) * 1000)
                return {
                    "status_code": int(resp.status_code),
                    "headers": dict(resp.headers.items()),
                    "set_cookies": list(resp.headers.get_list("set-cookie")),
                    "body_preview": raw_body.decode("utf-8", errors="replace")[
                        :_MAX_BODY_PREVIEW_CHARS
                    ],
                    "duration_ms": duration_ms,
                    "error": None,
                }
        except Exception as exc:
            return _http_error_result(
                f"{type(exc).__name__}: {exc}",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        finally:
            client.cookies.clear()
            if owns_client:
                await client.aclose()


async def _dispatch_chain_http(
    transport: Any,
    *,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    body: Any = None,
    cookies: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    norm_method = str(method or "GET").strip().upper()
    if norm_method not in _ALLOWED_HTTP_METHODS:
        return _http_error_result(f"Unsupported HTTP method: {norm_method!r}")

    base_url = getattr(transport, "base_url", None)
    if isinstance(base_url, str) and base_url.strip():
        _, err = _lock_same_origin_url(base_url, path)
        if err is not None:
            return _http_error_result(err)

    probe_fn = getattr(transport, "probe_http", None)
    if callable(probe_fn):
        raw = probe_fn(
            method=norm_method,
            path=path,
            headers=headers,
            params=params,
            body=body,
            cookies=cookies,
            timeout=timeout,
        )
        return await raw if inspect.isawaitable(raw) else dict(raw)

    req_fn = getattr(transport, "request", None)
    if callable(req_fn):
        started = time.monotonic()
        try:
            raw = req_fn(
                norm_method,
                path,
                headers=headers,
                cookies=cookies,
                json_body=body if isinstance(body, (dict, list)) else None,
            )
            resp = await raw if inspect.isawaitable(raw) else raw
        except Exception as exc:
            return _http_error_result(
                f"{type(exc).__name__}: {exc}",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        if isinstance(resp, dict) and "status_code" in resp:
            return {
                "status_code": int(resp.get("status_code") or 0),
                "headers": dict(resp.get("headers") or {}),
                "set_cookies": list(resp.get("set_cookies") or []),
                "body_preview": str(resp.get("body_preview") or resp.get("text") or "")[
                    :_MAX_BODY_PREVIEW_CHARS
                ],
                "duration_ms": int(resp.get("duration_ms") or (time.monotonic() - started) * 1000),
                "error": resp.get("error"),
            }
        resp_headers = dict(getattr(resp, "headers", None) or {})
        set_cookies: list[str] = []
        raw_hdrs = getattr(resp, "headers", None)
        if raw_hdrs is not None and callable(getattr(raw_hdrs, "get_list", None)):
            set_cookies = list(raw_hdrs.get_list("set-cookie"))
        elif "set-cookie" in {k.lower() for k in resp_headers}:
            sc_val = next(v for k, v in resp_headers.items() if k.lower() == "set-cookie")
            set_cookies = list(sc_val) if isinstance(sc_val, list) else [str(sc_val)]
        return {
            "status_code": int(getattr(resp, "status_code", 0) or 0),
            "headers": resp_headers,
            "set_cookies": set_cookies,
            "body_preview": str(getattr(resp, "text", "") or "")[:_MAX_BODY_PREVIEW_CHARS],
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": None,
        }

    return _http_error_result("Transport does not implement probe_http or request")


def _extract_json_dot_path(payload: Any, dot_path: str) -> Any:
    current = payload
    for part in str(dot_path or "").split("."):
        if not part:
            return None
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isascii() and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(current):
                current = current[idx]
            else:
                return None
        else:
            return None
    return current


def _extract_runtime_state(
    resp: Mapping[str, Any],
    *,
    extract_spec: Mapping[str, str] | None = None,
    extract_regex: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, str], dict[str, str], list[str]]:
    """Extract runtime cookies, CSRF/auth headers, JSON dot-paths, and regex captures."""
    cookies: dict[str, str] = {}
    headers: dict[str, str] = {}
    values: dict[str, str] = {}
    secrets_found: list[str] = []

    raw_set_cookies = list(resp.get("set_cookies") or [])
    header_lines: list[str] = []
    for k, v in (resp.get("headers") or {}).items():
        kl = str(k).lower()
        vs = str(v).strip()
        header_lines.append(f"{k}: {vs}")
        if kl == "set-cookie" and not raw_set_cookies:
            raw_set_cookies.extend(v if isinstance(v, list) else [str(v)])
        elif kl in {"x-csrf-token", "x-xsrf-token"} and vs:
            headers["X-CSRF-Token"] = vs
            values["csrf_token"] = vs
            secrets_found.append(vs)
        elif kl == "authorization" and vs:
            headers["Authorization"] = vs
            secrets_found.append(vs)
            scheme_match = _AUTH_SCHEME_RE.match(vs)
            raw_tok = scheme_match.group(2).strip() if scheme_match else vs
            if raw_tok:
                values["auth_token"] = raw_tok
                values["token"] = raw_tok
                secrets_found.append(raw_tok)
        elif kl in {"x-auth-token", "x-access-token", "x-session-token"} and vs:
            headers[str(k)] = vs
            values[kl.replace("-", "_")] = vs
            values["token"] = vs
            secrets_found.append(vs)

    for sc in raw_set_cookies:
        raw_sc = str(sc or "")
        if not raw_sc or _EXPIRED_MAX_AGE_RE.search(raw_sc):
            continue
        first_pair = raw_sc.split(";", 1)[0].strip()
        if "=" not in first_pair:
            continue
        ck, cv = first_pair.split("=", 1)
        ck, cv = ck.strip(), cv.strip()
        if (
            not ck
            or not cv
            or ck.lower() in _COOKIE_ATTR_NAMES
            or cv.lower() in {"deleted", '"deleted"', "null", "none", '""'}
        ):
            continue
        cookies[ck] = cv
        values[ck] = cv
        secrets_found.append(cv)
        if _CHAIN_CSRF_KEY_RE.search(ck):
            headers["X-CSRF-Token"] = cv
            values["csrf_token"] = cv

    body_text = str(resp.get("body_preview") or "").strip()
    parsed_json: Any = None
    if body_text.startswith(("{", "[")):
        try:
            parsed_json = json.loads(body_text)
        except ValueError:
            parsed_json = None

    if isinstance(parsed_json, Mapping):
        candidate_maps: list[tuple[str, Mapping[str, Any]]] = [("", parsed_json)]
        nested_data = parsed_json.get("data")
        if isinstance(nested_data, Mapping):
            candidate_maps.append(("data.", nested_data))
        for prefix, mapping in candidate_maps:
            for k, v in mapping.items():
                if not isinstance(v, (str, int, float)) or isinstance(v, bool):
                    continue
                ks = str(k)
                vs = str(v).strip()
                if not vs:
                    continue
                if _CHAIN_CSRF_KEY_RE.search(ks):
                    headers["X-CSRF-Token"] = vs
                    values[ks] = vs
                    values["csrf_token"] = vs
                    secrets_found.append(vs)
                elif _CHAIN_TOKEN_KEY_RE.search(ks):
                    values[ks] = vs
                    values["token"] = vs
                    secrets_found.append(vs)
                    if ks.lower() in {"token", "access_token", "jwt", "auth_token"}:
                        headers["Authorization"] = f"Bearer {vs}"
                elif _CHAIN_ID_KEY_RE.search(ks) or _CHAIN_PATH_KEY_RE.search(ks):
                    values[ks] = vs
                if prefix:
                    values[f"{prefix}{ks}"] = vs

    if isinstance(extract_spec, Mapping) and parsed_json is not None:
        for var_name, dot_path in extract_spec.items():
            val = _extract_json_dot_path(parsed_json, str(dot_path))
            if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                vs = str(val).strip()
                if vs:
                    key_s = str(var_name).strip()
                    values[key_s] = vs
                    if _SENSITIVE_KEY_RE.search(key_s):
                        secrets_found.append(vs)

    if isinstance(extract_regex, Mapping):
        raw_hdr_text = "\n".join(header_lines)
        for var_name, pattern in extract_regex.items():
            try:
                match = re.search(str(pattern), body_text) or re.search(str(pattern), raw_hdr_text)
            except re.error as exc:
                logger.warning("Skipping invalid chain extract_regex for %r: %s", var_name, exc)
                continue
            if not match:
                continue
            captured = match.group(1) if match.groups() else match.group(0)
            vs = str(captured or "").strip()
            if vs:
                key_s = str(var_name).strip()
                values[key_s] = vs
                if _SENSITIVE_KEY_RE.search(key_s):
                    secrets_found.append(vs)

    return cookies, headers, values, list(dict.fromkeys(secrets_found))


def _substitute_chain_state(obj: Any, values: Mapping[str, str]) -> Any:
    if not values:
        return obj
    if isinstance(obj, str):
        return _CHAIN_TEMPLATE_RE.sub(
            lambda m: values[m.group(1)] if m.group(1) in values else m.group(0),
            obj,
        )
    if isinstance(obj, dict):
        return {k: _substitute_chain_state(v, values) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute_chain_state(item, values) for item in obj]
    return obj


def _merge_chain_state_into_request(
    chain_state: Mapping[str, Any],
    *,
    path: str,
    headers: dict[str, str] | None,
    params: dict[str, Any] | None,
    body: Any,
    cookies: dict[str, str] | None,
    include_auth: bool = True,
) -> tuple[str, dict[str, str] | None, dict[str, Any] | None, Any, dict[str, str] | None]:
    vals = chain_state.get("values") or {}
    sub_path = _substitute_chain_state(path, vals)
    sub_params = _substitute_chain_state(params, vals)
    sub_body = _substitute_chain_state(body, vals)
    sub_headers = _substitute_chain_state(dict(headers or {}), vals)
    sub_cookies = _substitute_chain_state(dict(cookies or {}), vals)

    merged_headers: dict[str, str] = dict(chain_state.get("headers") or {}) if include_auth else {}
    if sub_headers:
        existing_lower = {k.lower(): k for k in merged_headers}
        for k, v in sub_headers.items():
            prior_key = existing_lower.get(k.lower())
            if prior_key is not None and prior_key != k:
                merged_headers.pop(prior_key, None)
            merged_headers[k] = str(v)

    merged_cookies: dict[str, str] = dict(chain_state.get("cookies") or {}) if include_auth else {}
    if sub_cookies:
        for k, v in sub_cookies.items():
            merged_cookies[str(k)] = str(v)

    return sub_path, (merged_headers or None), sub_params, sub_body, (merged_cookies or None)


def _update_chain_state(
    chain_state: dict[str, Any],
    resp: Mapping[str, Any],
    extra_secrets: list[str],
    *,
    extract_spec: Mapping[str, str] | None = None,
    extract_regex: Mapping[str, str] | None = None,
    update_auth: bool = True,
) -> list[str]:
    new_cookies, new_headers, new_values, new_secrets = _extract_runtime_state(
        resp, extract_spec=extract_spec, extract_regex=extract_regex
    )
    if update_auth:
        chain_state["cookies"].update(new_cookies)
        chain_state["headers"].update(new_headers)
        chain_state["values"].update(new_values)
        extracted_keys = sorted(set(new_cookies) | set(new_headers) | set(new_values))
    else:
        auth_value_keys = _CHAIN_AUTH_VALUE_KEYS | set(new_cookies) | set(chain_state["cookies"])
        filtered_values = {
            k: v
            for k, v in new_values.items()
            if k not in auth_value_keys
            and not _CHAIN_CSRF_KEY_RE.search(k.removeprefix("data."))
            and not _CHAIN_TOKEN_KEY_RE.search(k.removeprefix("data."))
        }
        chain_state["values"].update(filtered_values)
        extracted_keys = sorted(filtered_values)
    for sec in new_secrets:
        if sec and sec not in extra_secrets:
            extra_secrets.append(sec)
    return extracted_keys


async def execute_blind_http_burst(
    transport: Any,
    *,
    method: str,
    path: str,
    concurrency: int = 5,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    body: Any = None,
    cookies: dict[str, str] | None = None,
    timeout: float = 10.0,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Send bounded concurrent same-origin HTTP requests and summarize race signals."""
    norm_method = str(method or "POST").strip().upper()
    if norm_method not in _BURST_ALLOWED_HTTP_METHODS:
        return {
            "error": (
                f"blind_http_burst refuses HTTP method {norm_method!r} "
                "(DELETE and unsupported methods are blocked)"
            ),
            "burst_count": 0,
        }

    if isinstance(concurrency, bool) or not isinstance(concurrency, int):
        return {
            "error": f"concurrency must be an integer between 1 and {_MAX_BURST_CONCURRENCY}",
            "burst_count": 0,
        }
    if concurrency < 1 or concurrency > _MAX_BURST_CONCURRENCY:
        return {
            "error": f"concurrency must be between 1 and {_MAX_BURST_CONCURRENCY}, got {concurrency}",
            "burst_count": 0,
        }

    base_url = getattr(transport, "base_url", None)
    if not isinstance(base_url, str) or not base_url.strip():
        return {"error": "Invalid target base_url", "burst_count": 0}
    locked_url, err = _lock_same_origin_url(base_url, path)
    if err is not None or locked_url is None:
        return {"error": err or "Off-origin URL blocked", "burst_count": 0}

    decoded_path = urllib.parse.urlsplit(locked_url).path or "/"
    for _ in range(3):
        unquoted = urllib.parse.unquote(decoded_path)
        if unquoted == decoded_path:
            break
        decoded_path = unquoted
    norm_path = posixpath.normpath(decoded_path)
    if _BURST_FORBIDDEN_PATH_RE.search(norm_path):
        return {
            "error": f"blind_http_burst refuses session-destroying or reset path: {norm_path!r}",
            "burst_count": 0,
        }

    clamped_timeout = min(max(float(timeout), 0.5), 15.0)
    burst_fn = getattr(transport, "probe_http_burst", None)
    if callable(burst_fn):
        responses = await burst_fn(
            method=norm_method,
            path=path,
            concurrency=concurrency,
            headers=headers,
            params=params,
            body=body,
            cookies=cookies,
            timeout=clamped_timeout,
        )
    else:
        sem = asyncio.Semaphore(concurrency)

        async def _one() -> dict[str, Any]:
            async with sem:
                dispatched: dict[str, Any] = await _br_attr(
                    "_dispatch_chain_http", _dispatch_chain_http
                )(
                    transport,
                    method=norm_method,
                    path=path,
                    headers=headers,
                    params=params,
                    body=body,
                    cookies=cookies,
                    timeout=clamped_timeout,
                )
                return dispatched

        responses = await asyncio.gather(*(_one() for _ in range(concurrency)))

    status_histogram: dict[str, int] = {}
    body_hash_counts: dict[str, int] = {}
    success_body_hashes: set[str] = set()
    latencies: list[int] = []
    success_count = 0
    error_count = 0
    samples: list[dict[str, Any]] = []
    seen_sample_keys: set[tuple[int, str]] = set()

    for resp in responses:
        code = int(resp.get("status_code") or 0)
        status_histogram[str(code)] = status_histogram.get(str(code), 0) + 1
        raw_body = str(resp.get("body_preview") or "")
        body_hash = hashlib.sha256(raw_body.encode("utf-8", errors="replace")).hexdigest()[:12]
        body_hash_counts[body_hash] = body_hash_counts.get(body_hash, 0) + 1
        dur = int(resp.get("duration_ms") or 0)
        latencies.append(dur)
        resp_error = resp.get("error")
        if resp_error or code <= 0:
            error_count += 1
        elif 200 <= code < 300:
            success_count += 1
            success_body_hashes.add(body_hash)

        sample_key = (code, body_hash)
        if sample_key not in seen_sample_keys and len(samples) < 3:
            seen_sample_keys.add(sample_key)
            samples.append(
                {
                    "status_code": code,
                    "body_hash": body_hash,
                    "headers": _redact_mapping(dict(resp.get("headers") or {}), extra_secrets),
                    "body_preview": _redact_text_secrets(raw_body[:400], extra_secrets),
                    "duration_ms": dur,
                    "error": _redact_text_secrets(str(resp_error), extra_secrets)
                    if resp_error
                    else None,
                }
            )

    sorted_lat = sorted(latencies)
    mid = len(sorted_lat) // 2
    median_ms = (
        sorted_lat[mid]
        if len(sorted_lat) % 2 == 1
        else int((sorted_lat[mid - 1] + sorted_lat[mid]) / 2)
    )
    return {
        "burst_count": concurrency,
        "status_histogram": dict(sorted(status_histogram.items())),
        "body_hash_counts": dict(sorted(body_hash_counts.items())),
        "distinct_body_count": len(body_hash_counts),
        "success_count": success_count,
        "distinct_success_count": len(success_body_hashes),
        "error_count": error_count,
        "latency_ms": {
            "min": sorted_lat[0],
            "max": sorted_lat[-1],
            "median": median_ms,
            "spread_ms": sorted_lat[-1] - sorted_lat[0],
        },
        "samples": samples,
        "error": None,
    }


class _ChainStateTransport:
    """In-memory proxy injecting prior-step runtime state and capturing producer state."""

    def __init__(
        self,
        inner: Any,
        chain_state: dict[str, Any],
        extra_secrets: list[str],
        *,
        extract_spec: Mapping[str, str] | None = None,
        extract_regex: Mapping[str, str] | None = None,
        allow_chain_auth: bool = True,
        step_role: str | None = None,
        has_sessions: bool = False,
    ) -> None:
        self._inner = inner
        self._chain_state = chain_state
        self._extra_secrets = extra_secrets
        self._extract_spec = extract_spec
        self._extract_regex = extract_regex
        self._allow_chain_auth = allow_chain_auth
        self._step_role = step_role
        self._has_sessions = has_sessions
        self.extracted_keys: list[str] = []

    @property
    def base_url(self) -> str:
        return str(getattr(self._inner, "base_url", "") or "")

    async def _probe_http_impl(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        body: Any = None,
        cookies: dict[str, str] | None = None,
        timeout: float = 10.0,
        *,
        include_auth: bool,
        update_auth: bool = True,
    ) -> dict[str, Any]:
        sub_path, m_headers, sub_params, sub_body, m_cookies = _merge_chain_state_into_request(
            self._chain_state,
            path=path,
            headers=headers,
            params=params,
            body=body,
            cookies=cookies,
            include_auth=include_auth,
        )
        resp: dict[str, Any] = await _br_attr("_dispatch_chain_http", _dispatch_chain_http)(
            self._inner,
            method=method,
            path=sub_path,
            headers=m_headers,
            params=sub_params,
            body=sub_body,
            cookies=m_cookies,
            timeout=timeout,
        )
        if int(resp.get("status_code") or 0) > 0 and not resp.get("error"):
            keys = _update_chain_state(
                self._chain_state,
                resp,
                self._extra_secrets,
                extract_spec=self._extract_spec,
                extract_regex=self._extract_regex,
                update_auth=update_auth,
            )
            self.extracted_keys = sorted(set(self.extracted_keys) | set(keys))
        return resp

    async def probe_http_with_role(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        body: Any = None,
        cookies: dict[str, str] | None = None,
        timeout: float = 10.0,
        *,
        effective_role: str | None = None,
    ) -> dict[str, Any]:
        role_changed = (
            effective_role is not None and self._has_sessions and effective_role != self._step_role
        )
        include_auth = self._allow_chain_auth and effective_role != "unauth" and not role_changed
        update_auth = (not role_changed) and (
            self._step_role == "unauth" or effective_role != "unauth"
        )
        return await self._probe_http_impl(
            method=method,
            path=path,
            headers=headers,
            params=params,
            body=body,
            cookies=cookies,
            timeout=timeout,
            include_auth=include_auth,
            update_auth=update_auth,
        )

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
        return await self._probe_http_impl(
            method=method,
            path=path,
            headers=headers,
            params=params,
            body=body,
            cookies=cookies,
            timeout=timeout,
            include_auth=self._allow_chain_auth,
        )
