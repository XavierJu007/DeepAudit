"""Live Multi-Role Authorization Prober for ShadowLens v14.

Probes routes extracted by ``route_matrix`` against a running target transport
using an isolated in-memory ``MultiRoleSessionJar`` across ``unauth``,
``user_a``, ``user_b``, and ``admin`` roles, emitting deterministic verdicts
with strictly secret-redacted HTTP evidence and counter-evidence.

Security invariants:
- Strictly zero-cycle module (stdlib + ``app.utils.redaction`` only).
- NEVER prints, logs, or returns raw passwords, cookies, Set-Cookie values,
  JWTs, Authorization headers, or any value tracked by ``secret_values()``.
- ``allow_mutations=False`` cleanly skips ``POST/PUT/PATCH/DELETE`` routes as
  ``skipped_mutation_readonly``; mutations are force-disabled for
  ``ExternalStagingHttpTransport``.
- Uses only safe non-destructive canary IDs and payloads.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import inspect
import json
import re
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from app.utils.redaction import redact_secrets

STANDARD_ROLES: tuple[str, ...] = ("unauth", "user_a", "user_b", "admin")
_MUTATION_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_ALLOWED_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"}
)
_ADMIN_ROLE_NAMES: frozenset[str] = frozenset({"admin", "superadmin", "superuser", "root"})
_ROLE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_AUTH_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token|Digest)\s+(.+)$", re.IGNORECASE)
_DYNAMIC_SEG_RE = re.compile(
    r"^(?:\{(?:[A-Za-z_][A-Za-z0-9_]*)(?::[^}]+)?\}|:[A-Za-z_][A-Za-z0-9_]*|"
    r"<(?:(?P<conv>[A-Za-z_]+):)?[A-Za-z_][A-Za-z0-9_]*>|\[[A-Za-z_][A-Za-z0-9_]*\])$"
)
_SENSITIVE_HEADER_RE = re.compile(
    r"(?:authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|"
    r"x[-_]?api[-_]?(?:token|key)|x[-_]?auth[-_]?token|x[-_]?access[-_]?token|"
    r"x[-_]?csrf[-_]?token|api[-_]?key|apikey|password|passwd|pwd|secret|"
    r"token|session|jsessionid|jwt|credential)",
    re.IGNORECASE,
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[-_])(?:authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|"
    r"x[-_]?api[-_]?token|x[-_]?api[-_]?key|x[-_]?auth[-_]?token|x[-_]?access[-_]?token|"
    r"x[-_]?csrf[-_]?token|api[-_]?key|apikey|password|passwd|pwd|secret|"
    r"access[-_]?token|refresh[-_]?token|auth[-_]?token|id[-_]?token|token|jwt|"
    r"session[-_]?id|jsessionid|private[-_]?key|credential)(?:$|[-_])",
    re.IGNORECASE,
)
_SENSITIVE_KV_TEXT_RE = re.compile(
    r"""(?i)((?:["']?(?:password|passwd|pwd|secret|token|access_token|refresh_token|"""
    r"""id_token|jwt|api_key|apikey|authorization|proxy-authorization|x-api-token|"""
    r"""cookie|set-cookie|jsessionid|session_id)["']?\s*[:=]\s*)(?:["']?))"""
    r"""([^"'\s,&;}\]]+)"""
)
_COOKIE_ATTR_NAMES: frozenset[str] = frozenset(
    {"path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "partitioned"}
)
_LOGIN_REDIRECT_RE = re.compile(
    r"(?:/login|/signin|/sign-in|/auth(?:/|$)|/sso|/oauth|/cas(?:/|$)|/unauthorized|/forbidden)",
    re.IGNORECASE,
)
_HTML_LOGIN_FORM_RE = re.compile(
    r"""<input[^>]+type\s*=\s*["']password["']""",
    re.IGNORECASE,
)
_HTML_LOGIN_CUE_RE = re.compile(r"(?:\blog\s*in\b|\bsign\s*in\b|登录|登陆)", re.IGNORECASE)
_HTML_FORBIDDEN_MARKER_RE = re.compile(
    r"(?:<h[1-3][^>]*>\s*(?:(?:http\s+status|error|status|错误)\s*[-–:]?\s*)?(?:401|403)"
    r"(?:\s*[-–:]?\s*(?:forbidden|unauthorized|access\s+denied|permission\s+denied))?\s*</h[1-3]>|"
    r"<title[^>]*>[^<]*(?:\b401\b|\b403\b|\bforbidden\b|\bunauthorized\b|"
    r"\baccess\s+denied\b|\bpermission\s+denied\b|"
    r"无权限|没有权限|没有访问权限|无访问权限|未授权)[^<]*</title>|"
    r"(?:您没有访问权限|没有访问权限|无访问权限|error/unauth)|"
    r"<(?:body|h[1-6]|p|div|span|strong|b)\b[^>]*>\s*"
    r"(?:40[13]\s*[-–:]?\s*forbidden|"
    r"(?:40[13]\s*[-–:]?\s*)?(?:access\s+denied|permission\s+denied|unauthorized|not\s+authorized)|"
    r"you\s+(?:do\s+not|don't)\s+have\s+(?:access|permission)[^<]{0,80})"
    r"\s*[.!?:：。！]?\s*</(?:body|h[1-6]|p|div|span|strong|b)>)",
    re.IGNORECASE,
)
_AUTH_ERROR_MSG_RE = re.compile(
    r"(?:\bunauthorized\b|\bnot\s+authenticated\b|\bunauthenticated\b|"
    r"\bplease\s+log\s*in\b|\blog\s*in\s+required\b|\blogin\s+required\b|"
    r"\bsign\s*in\s+required\b|\bauthentication\s+(?:required|failed)\b|"
    r"\binvalid\s+(?:token|credentials|session)\b|\btoken\s+expired\b|"
    r"\bsession\s+expired\b|\baccess\s+denied\b|\bpermission\s+denied\b|"
    r"\bforbidden\b|\binsufficient\s+(?:permission|privilege|role|scope)s?\b|"
    r"\bno\s+permission\b|\bnot\s+authorized\b|"
    r"未登录|请先登录|登录已过期|认证失败|身份认证失败|权限不足|无权限|没有权限|"
    r"访问受限|未授权|拒绝访问|无效令牌|令牌已过期)",
    re.IGNORECASE,
)
_STRONG_DENIAL_MSG_RE = re.compile(
    r"(?:\bunauthorized\b|\bnot\s+authenticated\b|\blogin\s+required\b|"
    r"\baccess\s+denied\b|\bpermission\s+denied\b|\bforbidden\b|"
    r"\binsufficient\s+(?:permission|privilege|role|scope)s?\b|"
    r"未登录|请先登录|认证失败|权限不足|无权限|没有权限|拒绝访问|未授权)",
    re.IGNORECASE,
)
_AUTH_ERROR_CODES: frozenset[Any] = frozenset(
    {401, 403, "401", "403", "UNAUTHORIZED", "FORBIDDEN", "UNAUTHENTICATED"}
)
_PRIVILEGED_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|manage|system|internal|super|roles?|permissions?|audit[-_]?logs?|"
    r"settings?|config|druid|actuator|monitor)(?:/|$)",
    re.IGNORECASE,
)
_PRIVILEGED_GUARD_RE = re.compile(
    r"(?:admin|superuser|super_user|hasrole|hasanyrole|hasauthority|hasanyauthority|"
    r"haspermission|requiresroles|requirespermissions|preauthorize|postauthorize|"
    r"secured|rolesallowed|require_admin|require_role|require_permission|is_admin|"
    r"is_superuser|admin_only|rbac|policy|rolesguard|permissionsguard)",
    re.IGNORECASE,
)
_OWNERSHIP_PATH_RE = re.compile(
    r"(?:^|/)(?:users?|accounts?|profiles?|orders?|invoices?|payments?|messages?|"
    r"tickets?|docs?|documents?|files?|projects?|tasks?|tenants?|members?|"
    r"wallets?|addresses?|carts?|notes?|records?|reports?|exports?)(?:/|$)",
    re.IGNORECASE,
)
_PUBLIC_SAFE_PATHS: frozenset[str] = frozenset(
    {
        "/login",
        "/logout",
        "/register",
        "/signin",
        "/sign-in",
        "/signup",
        "/sign-up",
        "/health",
        "/healthz",
        "/ready",
        "/readyz",
        "/live",
        "/livez",
        "/ping",
        "/docs",
        "/redoc",
        "/openapi.json",
        "/openapi.yaml",
        "/favicon.ico",
        "/robots.txt",
        "/captchaimage",
        "/captcha",
    }
)
_TRIVIAL_BODY_RE = re.compile(
    r"^(?:\s*|\{\s*\}|\[\s*\]|null|none|ok|pong|healthy|alive|success|"
    r'\{\s*"(?:status|msg|message|code|result|ok)"\s*:\s*'
    r'(?:"?(?:ok|success|healthy|pong|200|true)"?|\d+)'
    r'(?:\s*,\s*"(?:status|msg|message|code|result|ok)"\s*:\s*'
    r'(?:"?(?:ok|success|healthy|pong|200|true)"?|\d+))*\s*\})$',
    re.IGNORECASE,
)
_CANARY_PAYLOAD: dict[str, Any] = {
    "id": "shadowlens-canary-0",
    "_shadowlens_canary": "noop",
}
_MAX_BODY_PREVIEW_CHARS = 3500
_REDACTED = "[REDACTED]"

Verdict = Literal[
    "confirmed_unauth_exposure",
    "confirmed_vertical_privesc",
    "confirmed_horizontal_idor",
    "confirmed_guarded",
    "skipped_mutation_readonly",
    "inconclusive",
]


def _validate_header_or_cookie_map(
    mapping: Mapping[str, Any] | None, *, label: str
) -> dict[str, str]:
    if not mapping:
        return {}
    out: dict[str, str] = {}
    for k, v in mapping.items():
        ks, vs = str(k), str(v)
        if any(ch in ks or ch in vs for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Control character forbidden in session {label} key/value: {ks!r}")
        out[ks] = vs
    return out


def _scrub_secret_literals(text: str, secret_values: Sequence[str]) -> str:
    out = text
    for secret in secret_values:
        if len(secret) < 4:
            continue
        if secret in out:
            out = out.replace(secret, _REDACTED)
        encoded = urllib.parse.quote(secret, safe="")
        if len(encoded) >= 6 and encoded != secret and encoded in out:
            out = out.replace(encoded, _REDACTED)
    return out


def _redact_text(text: str, secret_values: Sequence[str] = ()) -> str:
    if not text:
        return ""
    out = _scrub_secret_literals(str(text), secret_values)
    out = _SENSITIVE_KV_TEXT_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", out)
    return redact_secrets(out)


def _redact_cookie_header(value: str, *, is_set_cookie: bool = False) -> str:
    raw = str(value or "")
    if not raw:
        return ""
    parts = [p.strip() for p in raw.split(";")]
    cleaned: list[str] = []
    for idx, part in enumerate(parts):
        if not part:
            continue
        if "=" not in part:
            cleaned.append(part)
            continue
        name, _ = part.split("=", 1)
        if is_set_cookie and idx > 0 and name.strip().lower() in _COOKIE_ATTR_NAMES:
            cleaned.append(part)
        else:
            cleaned.append(f"{name.strip()}={_REDACTED}")
    return "; ".join(cleaned)


def _redact_headers(
    headers: Mapping[str, Any] | None, secret_values: Sequence[str] = ()
) -> dict[str, Any]:
    if not headers:
        return {}
    out: dict[str, Any] = {}
    for k, v in headers.items():
        ks = str(k)
        kl = ks.lower()
        if kl == "cookie":
            out[ks] = _redact_cookie_header(str(v), is_set_cookie=False)
        elif kl == "set-cookie":
            if isinstance(v, list):
                out[ks] = [_redact_cookie_header(str(item), is_set_cookie=True) for item in v]
            else:
                out[ks] = _redact_cookie_header(str(v), is_set_cookie=True)
        elif _SENSITIVE_HEADER_RE.search(ks):
            out[ks] = [_REDACTED for _ in v] if isinstance(v, list) else _REDACTED
        elif isinstance(v, list):
            out[ks] = [_redact_text(str(item), secret_values) for item in v]
        else:
            out[ks] = _redact_text(str(v), secret_values)
    return out


def _redact_obj(obj: Any, secret_values: Sequence[str] = ()) -> Any:
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            kl = ks.lower()
            if kl == "cookie":
                out[ks] = _redact_cookie_header(str(v), is_set_cookie=False)
            elif kl == "set-cookie":
                if isinstance(v, list):
                    out[ks] = [_redact_cookie_header(str(item), is_set_cookie=True) for item in v]
                else:
                    out[ks] = _redact_cookie_header(str(v), is_set_cookie=True)
            elif _SENSITIVE_KEY_RE.search(ks):
                out[ks] = _REDACTED
            else:
                out[ks] = _redact_obj(v, secret_values)
        return out
    if isinstance(obj, list):
        return [_redact_obj(item, secret_values) for item in obj]
    if isinstance(obj, str):
        return _redact_text(obj, secret_values)
    return obj


def _redact_body_preview(body_preview: str, secret_values: Sequence[str] = ()) -> str:
    raw = str(body_preview or "")[:_MAX_BODY_PREVIEW_CHARS]
    if not raw:
        return ""
    stripped = raw.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            redacted = _redact_obj(parsed, secret_values)
            return _redact_text(json.dumps(redacted, ensure_ascii=False), secret_values)[
                :_MAX_BODY_PREVIEW_CHARS
            ]
        except ValueError:
            pass
    return _redact_text(raw, secret_values)[:_MAX_BODY_PREVIEW_CHARS]


@dataclass
class MultiRoleSessionJar:
    """In-memory multi-role HTTP session store with strict redacted serialization."""

    notes: list[str] = field(default_factory=list)
    skipped_roles: dict[str, str] = field(default_factory=dict)
    _sessions: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)
    _extra_secrets: set[str] = field(default_factory=set, repr=False)

    def __repr__(self) -> str:
        return (
            f"MultiRoleSessionJar(roles={self.available_roles()!r}, "
            f"skipped_roles={sorted(self.skipped_roles)!r})"
        )

    @staticmethod
    def _normalize_role(role: str) -> str:
        key = str(role or "").strip().lower()
        if not _ROLE_NAME_RE.match(key):
            raise ValueError(f"Invalid role name: {role!r}")
        return key

    def set_session(
        self,
        role: str,
        *,
        headers: Mapping[str, str] | None = None,
        cookies: Mapping[str, str] | None = None,
        user_id: str | int | None = None,
        username: str | None = None,
    ) -> None:
        role_key = self._normalize_role(role)
        safe_headers = _validate_header_or_cookie_map(headers, label="headers")
        safe_cookies = _validate_header_or_cookie_map(cookies, label="cookies")
        self._sessions[role_key] = {
            "headers": safe_headers,
            "cookies": safe_cookies,
            "user_id": user_id,
            "username": str(username) if username is not None else None,
        }
        self.skipped_roles.pop(role_key, None)

    def get_session(self, role: str) -> dict[str, Any] | None:
        """Return a copy of the stored role session (internal transport use only)."""
        role_key = str(role or "").strip().lower()
        sess = self._sessions.get(role_key)
        if sess is None:
            return None
        return {
            "headers": dict(sess["headers"]),
            "cookies": dict(sess["cookies"]),
            "user_id": sess["user_id"],
            "username": sess["username"],
        }

    def available_roles(self) -> list[str]:
        present = set(self._sessions)
        ordered = [r for r in STANDARD_ROLES if r in present]
        extras = sorted(present - set(STANDARD_ROLES))
        return ordered + extras

    def as_headers(self, role: str) -> dict[str, str]:
        role_key = str(role or "").strip().lower()
        sess = self._sessions.get(role_key)
        return dict(sess["headers"]) if sess is not None else {}

    def as_cookies(self, role: str) -> dict[str, str]:
        role_key = str(role or "").strip().lower()
        sess = self._sessions.get(role_key)
        return dict(sess["cookies"]) if sess is not None else {}

    def add_redaction_secret(self, value: str) -> None:
        """Register an ephemeral secret (e.g., generated password) for scrubbing."""
        text = str(value or "")
        if len(text) >= 4:
            self._extra_secrets.add(text)

    def secret_values(self) -> list[str]:
        """Return all secret literals held in memory for redaction scrubbers."""
        found: set[str] = set(self._extra_secrets)
        for sess in self._sessions.values():
            for hv in sess["headers"].values():
                val = str(hv).strip()
                if len(val) >= 4:
                    found.add(val)
                match = _AUTH_SCHEME_RE.match(val)
                if match:
                    token = match.group(2).strip()
                    if len(token) >= 4:
                        found.add(token)
            for cv in sess["cookies"].values():
                val = str(cv).strip()
                if len(val) >= 4:
                    found.add(val)
        return sorted(found, key=len, reverse=True)

    def to_public_dict(self) -> dict[str, Any]:
        """Return strictly redacted session metadata (names and flags only; zero values)."""
        secrets_list = self.secret_values()
        roles = self.available_roles()
        return {
            "roles": roles,
            "sessions": {
                role: {
                    "header_names": sorted(self._sessions[role]["headers"].keys()),
                    "cookie_names": sorted(self._sessions[role]["cookies"].keys()),
                    "has_user_id": self._sessions[role]["user_id"] is not None,
                    "has_username": bool(self._sessions[role]["username"]),
                }
                for role in roles
            },
            "skipped_roles": {
                k: _redact_text(v, secrets_list) for k, v in sorted(self.skipped_roles.items())
            },
            "notes": [_redact_text(note, secrets_list) for note in self.notes],
        }


def _extract_routes(route_matrix: Any) -> list[dict[str, Any]]:
    if route_matrix is None:
        return []
    if isinstance(route_matrix, Mapping):
        raw = route_matrix.get("routes") or []
    elif isinstance(route_matrix, list):
        raw = route_matrix
    else:
        raw = getattr(route_matrix, "routes", None) or []
    out: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, Mapping):
            out.append(dict(item))
        elif hasattr(item, "__dict__"):
            out.append(dict(vars(item)))
    return out


def _is_external_staging_transport(transport: Any) -> bool:
    if type(transport).__name__ == "ExternalStagingHttpTransport":
        return True
    return bool(getattr(transport, "is_external_staging", False))


def _run_awaitable_sync(awaitable: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)

    async def _wrap() -> Any:
        return await awaitable

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, _wrap()).result()


def _normalize_response(raw: Any, duration_ms: int) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        status = raw.get("status_code")
        if status is None:
            status = raw.get("status", 0)
        body = raw.get("body_preview")
        if body is None:
            body = raw.get("body")
        if body is None:
            body = raw.get("text", "")
        if isinstance(body, (dict, list)):
            body_text = json.dumps(body, ensure_ascii=False)
        elif isinstance(body, (bytes, bytearray)):
            body_text = body.decode("utf-8", errors="replace")
        else:
            body_text = str(body or "")
        headers = dict(raw.get("headers") or {})
        set_cookies = raw.get("set_cookies")
        if set_cookies is None:
            sc_hdr = next(
                (v for k, v in headers.items() if str(k).lower() == "set-cookie"),
                None,
            )
            if isinstance(sc_hdr, list):
                set_cookies = [str(x) for x in sc_hdr]
            elif sc_hdr:
                set_cookies = [str(sc_hdr)]
            else:
                set_cookies = []
        return {
            "status_code": int(status or 0),
            "headers": headers,
            "set_cookies": list(set_cookies),
            "body_preview": body_text[:_MAX_BODY_PREVIEW_CHARS],
            "duration_ms": int(raw.get("duration_ms", duration_ms) or 0),
            "error": raw.get("error"),
        }

    status = getattr(raw, "status_code", 0)
    raw_headers = getattr(raw, "headers", None) or {}
    headers = dict(raw_headers.items()) if hasattr(raw_headers, "items") else {}
    set_cookies: list[str] = []
    if hasattr(raw_headers, "get_list"):
        set_cookies = list(raw_headers.get_list("set-cookie"))
    text = getattr(raw, "text", None)
    if text is None:
        content = getattr(raw, "content", b"")
        text = (
            content.decode("utf-8", errors="replace")
            if isinstance(content, bytes)
            else str(content)
        )
    return {
        "status_code": int(status or 0),
        "headers": headers,
        "set_cookies": set_cookies,
        "body_preview": str(text or "")[:_MAX_BODY_PREVIEW_CHARS],
        "duration_ms": duration_ms,
        "error": None,
    }


def _invoke_transport(
    transport: Any,
    method: str,
    path: str,
    *,
    headers: dict[str, str],
    cookies: dict[str, str],
    json_body: Any = None,
) -> dict[str, Any]:
    started = time.monotonic()
    try:
        if hasattr(transport, "probe_http") and callable(transport.probe_http):
            result = transport.probe_http(
                method=method,
                path=path,
                headers=headers or None,
                cookies=cookies or None,
                body=json_body,
            )
        elif hasattr(transport, "request") and callable(transport.request):
            result = transport.request(
                method,
                path,
                headers=headers or None,
                cookies=cookies or None,
                json_body=json_body,
            )
        elif callable(transport):
            result = transport(
                method,
                path,
                headers=headers or None,
                cookies=cookies or None,
                json_body=json_body,
            )
        else:
            raise TypeError("transport must provide .request(), .probe_http(), or be callable")
        if inspect.isawaitable(result):
            result = _run_awaitable_sync(result)
        duration_ms = int((time.monotonic() - started) * 1000)
        return _normalize_response(result, duration_ms)
    except Exception as exc:
        return {
            "status_code": 0,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": f"{type(exc).__name__}: {exc}",
        }


def _header_lower(headers: Mapping[str, Any], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v)
    return ""


def _classify_response_guard(resp: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Return ``(is_guarded, reason)`` covering 401/403, login redirects, HTML login/403, and JSON auth errors."""
    if resp.get("error") or int(resp.get("status_code", 0) or 0) == 0:
        return False, None
    status = int(resp.get("status_code", 0))
    headers = resp.get("headers") or {}
    body = str(resp.get("body_preview") or "")

    if status == 401:
        return True, "status_401"
    if status == 403:
        return True, "status_403"
    if status in {301, 302, 303, 307, 308}:
        location = _header_lower(headers, "location")
        if location and _LOGIN_REDIRECT_RE.search(location):
            return True, "redirect_to_login"

    stripped = body.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code = None
            for key in ("code", "status", "errcode", "error_code"):
                if key in parsed and parsed[key] is not None:
                    code = parsed[key]
                    break
            if code in _AUTH_ERROR_CODES:
                return True, f"json_auth_code_{code}"
            msg_parts = [
                str(parsed[k])
                for k in ("msg", "message", "error", "detail")
                if isinstance(parsed.get(k), str) and parsed[k].strip()
            ]
            combined_msg = " ".join(msg_parts)
            if combined_msg:
                if code in {301, "301"} and _AUTH_ERROR_MSG_RE.search(combined_msg):
                    return True, "json_auth_code_301"
                if _STRONG_DENIAL_MSG_RE.search(combined_msg):
                    return True, "json_auth_msg"
                if (
                    code not in {0, 200, "0", "200"}
                    and parsed.get("success") is not True
                    and _AUTH_ERROR_MSG_RE.search(combined_msg)
                ):
                    return True, "json_auth_msg"

    content_type = _header_lower(headers, "content-type").lower()
    if not stripped.startswith(("{", "[")) and (
        "text/html" in content_type or stripped.lower().startswith(("<!doctype html", "<html"))
    ):
        if _HTML_LOGIN_FORM_RE.search(body) and _HTML_LOGIN_CUE_RE.search(body):
            return True, "html_login_page"
        if _HTML_FORBIDDEN_MARKER_RE.search(body):
            return True, "html_forbidden_page"

    return False, None


def _is_accessible(resp: Mapping[str, Any]) -> bool:
    if resp.get("error"):
        return False
    status = int(resp.get("status_code", 0) or 0)
    if not (200 <= status < 300):
        return False
    guarded, _ = _classify_response_guard(resp)
    return not guarded


def _is_dynamic_path(path: str) -> bool:
    return any(_DYNAMIC_SEG_RE.match(seg) for seg in path.split("/") if seg)


def _substitute_canary_path(path: str, *, canary_id: str) -> str:
    parts: list[str] = []
    for seg in path.split("/"):
        match = _DYNAMIC_SEG_RE.match(seg)
        if not match:
            parts.append(seg)
            continue
        conv = (match.group("conv") or "").lower()
        if conv == "int" and not canary_id.isdigit():
            parts.append("1")
        else:
            parts.append(urllib.parse.quote(str(canary_id), safe=""))
    out = "/".join(parts)
    return out if out.startswith("/") else "/" + out


def _is_intentionally_public_route(route: Mapping[str, Any], path: str) -> bool:
    norm = "/" + path.strip("/").lower() if path.strip("/") else "/"
    if norm in _PUBLIC_SAFE_PATHS:
        return True
    if any(
        norm.endswith(sfx)
        for sfx in ("/login", "/signin", "/register", "/health", "/healthz", "/openapi.json")
    ):
        return True
    return route.get("guard_status") == "public_declared" and not route.get("anomaly")


def _is_privileged_route(route: Mapping[str, Any], path: str) -> bool:
    if _PRIVILEGED_PATH_RE.search(path):
        return True
    if route.get("guard_status") == "explicit_authz":
        guards = " ".join(str(g) for g in (route.get("guards") or []))
        if _PRIVILEGED_GUARD_RE.search(guards):
            return True
    return False


def _body_contains_identifier(body: str, identifier: str | int | None) -> bool:
    if identifier is None:
        return False
    tok = str(identifier).strip()
    if not tok or tok in {"0", "1"} and len(tok) == 1:
        # Require JSON key/value or boundary match for very short numeric IDs.
        if not tok:
            return False
        return bool(
            re.search(
                rf'(?:["\'](?:id|user_id|userId|uid)["\']\s*:\s*["\']?{re.escape(tok)}["\']?\b)',
                body,
            )
        )
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(tok)}(?![A-Za-z0-9_])", body))


def _canonical_body(body: str) -> str:
    stripped = (body or "").strip()
    if not stripped:
        return ""
    if stripped.startswith(("{", "[")):
        try:
            return json.dumps(json.loads(stripped), sort_keys=True, ensure_ascii=False)
        except ValueError:
            pass
    return re.sub(r"\s+", " ", stripped)


def _detect_horizontal_idor(
    *,
    path: str,
    user_a_resp: Mapping[str, Any],
    user_b_resp: Mapping[str, Any],
    user_a_id: str | int | None,
    user_a_username: str | None,
    user_b_id: str | int | None,
    target_is_user_a_id: bool,
) -> tuple[bool, str | None]:
    if not (_is_accessible(user_a_resp) and _is_accessible(user_b_resp)):
        return False, None
    body_a = str(user_a_resp.get("body_preview") or "")
    body_b = str(user_b_resp.get("body_preview") or "")
    if _TRIVIAL_BODY_RE.match(body_b.strip()):
        return False, None

    has_a_id = _body_contains_identifier(body_b, user_a_id)
    has_a_name = _body_contains_identifier(body_b, user_a_username)
    has_b_id_only = (
        user_b_id is not None
        and str(user_b_id) != str(user_a_id)
        and _body_contains_identifier(body_b, user_b_id)
        and not has_a_id
        and not has_a_name
    )
    if has_b_id_only:
        return False, None

    if target_is_user_a_id and (has_a_id or has_a_name):
        return True, "user_b accessed resource containing user_a identifier"

    canon_a = _canonical_body(body_a)
    canon_b = _canonical_body(body_b)
    if (
        canon_a
        and canon_a == canon_b
        and not _TRIVIAL_BODY_RE.match(canon_a)
        and (target_is_user_a_id or _OWNERSHIP_PATH_RE.search(path))
    ):
        return True, "user_b received identical substantive resource body as user_a"
    return False, None


def _build_evidence_step(
    *,
    role: str,
    method: str,
    probed_path: str,
    req_headers: Mapping[str, str],
    req_cookies: Mapping[str, str],
    json_body: Any,
    resp: Mapping[str, Any],
    guarded: bool,
    guard_reason: str | None,
    secret_values: Sequence[str],
) -> dict[str, Any]:
    sanitized_req_cookies = dict.fromkeys(sorted(req_cookies), _REDACTED)
    return {
        "role": role,
        "request": {
            "method": method,
            "path": _redact_text(probed_path, secret_values),
            "headers": _redact_headers(req_headers, secret_values),
            "cookies": sanitized_req_cookies,
            "body": _redact_obj(json_body, secret_values) if json_body is not None else None,
        },
        "status_code": int(resp.get("status_code", 0) or 0),
        "headers": _redact_headers(resp.get("headers") or {}, secret_values),
        "set_cookies": [
            _redact_cookie_header(str(sc), is_set_cookie=True)
            for sc in (resp.get("set_cookies") or [])
        ],
        "body_preview": _redact_body_preview(str(resp.get("body_preview") or ""), secret_values),
        "duration_ms": int(resp.get("duration_ms", 0) or 0),
        "guarded": guarded,
        "guard_reason": guard_reason,
        "error": _redact_text(str(resp["error"]), secret_values) if resp.get("error") else None,
    }


def probe_live_authz_matrix(
    route_matrix: Any,
    transport: Any,
    sessions: MultiRoleSessionJar | None = None,
    *,
    allow_mutations: bool = False,
    max_routes: int = 80,
) -> dict[str, Any]:
    """Probe routes across available roles and emit redacted deterministic authz verdicts."""
    jar = sessions if sessions is not None else MultiRoleSessionJar()
    secret_values = jar.secret_values()
    mutations_allowed = bool(allow_mutations) and not _is_external_staging_transport(transport)
    limit = max(0, int(max_routes))

    route_list = _extract_routes(route_matrix)
    deduped_routes: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for route in route_list:
        raw_method = str(route.get("method") or "GET").strip().upper()
        if raw_method not in _ALLOWED_METHODS:
            continue
        raw_path = str(route.get("path") or "").strip()
        if not raw_path or raw_path == "<dynamic>" or not raw_path.startswith("/"):
            continue
        key = (raw_method, raw_path)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped_routes.append(route)
        if len(deduped_routes) >= limit:
            break

    present_roles = jar.available_roles()
    auth_roles = [r for r in present_roles if r != "unauth"]
    low_priv_roles = [r for r in auth_roles if r not in _ADMIN_ROLE_NAMES]
    admin_role = next((r for r in auth_roles if r in _ADMIN_ROLE_NAMES), None)

    user_a_sess = jar.get_session("user_a")
    user_b_sess = jar.get_session("user_b")
    user_a_id = user_a_sess.get("user_id") if user_a_sess else None
    user_a_username = user_a_sess.get("username") if user_a_sess else None
    user_b_id = user_b_sess.get("user_id") if user_b_sess else None

    findings: list[dict[str, Any]] = []
    guarded_routes: list[dict[str, Any]] = []
    skipped_routes: list[dict[str, Any]] = []
    inconclusive_routes: list[dict[str, Any]] = []
    routes_probed = 0

    for route in deduped_routes:
        raw_method = str(route.get("method") or "GET").strip().upper()
        probe_method = "GET" if raw_method == "ANY" else raw_method
        path = str(route.get("path") or "").strip()
        base_entry = {
            "method": raw_method,
            "path": path,
            "handler": route.get("handler"),
            "file_path": route.get("file_path"),
            "line": route.get("line"),
            "framework": route.get("framework"),
            "guard_status": route.get("guard_status"),
            "guards": list(route.get("guards") or []),
            "risk_score": route.get("risk_score"),
        }

        if probe_method in _MUTATION_METHODS and not mutations_allowed:
            skipped_routes.append(
                {
                    **base_entry,
                    "verdict": "skipped_mutation_readonly",
                    "probed_path": None,
                    "reason": "State-changing method skipped because allow_mutations is False",
                    "evidence": [],
                    "counter_evidence": [],
                }
            )
            continue

        is_dynamic = _is_dynamic_path(path)
        target_is_user_a_id = is_dynamic and user_a_id is not None
        canary_id = str(user_a_id) if target_is_user_a_id else "shadowlens-canary-0"
        probed_path = _substitute_canary_path(path, canary_id=canary_id) if is_dynamic else path
        json_body = dict(_CANARY_PAYLOAD) if probe_method in {"POST", "PUT", "PATCH"} else None

        roles_to_probe: list[str] = ["unauth"] + [r for r in auth_roles if r != "unauth"]
        raw_resps: dict[str, dict[str, Any]] = {}
        steps: dict[str, dict[str, Any]] = {}
        for role in roles_to_probe:
            req_headers = jar.as_headers(role)
            req_cookies = jar.as_cookies(role)
            resp = _invoke_transport(
                transport,
                probe_method,
                probed_path,
                headers=req_headers,
                cookies=req_cookies,
                json_body=json_body,
            )
            guarded, guard_reason = _classify_response_guard(resp)
            raw_resps[role] = resp
            steps[role] = _build_evidence_step(
                role=role,
                method=probe_method,
                probed_path=probed_path,
                req_headers=req_headers,
                req_cookies=req_cookies,
                json_body=json_body,
                resp=resp,
                guarded=guarded,
                guard_reason=guard_reason,
                secret_values=secret_values,
            )
        routes_probed += 1

        unauth_resp = raw_resps["unauth"]
        unauth_guarded = steps["unauth"]["guarded"]
        unauth_status = int(unauth_resp.get("status_code", 0) or 0)
        is_public = _is_intentionally_public_route(route, path)
        is_privileged = _is_privileged_route(route, path)

        verdict: Verdict
        reason: str
        evidence: list[dict[str, Any]] = []
        counter_evidence: list[dict[str, Any]] = []

        if unauth_status == 0:
            verdict = "inconclusive"
            reason = f"Transport error during unauth probe: {steps['unauth']['error'] or 'unknown'}"
            evidence = [steps["unauth"]]
        elif is_public:
            verdict = "confirmed_guarded"
            reason = "Route is intentionally public"
            evidence = [steps["unauth"]]
        elif _is_accessible(unauth_resp):
            if path == "/" and not (
                route.get("guard_status")
                in {"explicit_authz", "authenticated_only", "router_inherited"}
                or route.get("anomaly")
            ):
                verdict = "inconclusive"
                reason = "Root path responded 2xx without an auth expectation"
                evidence = [steps["unauth"]]
            else:
                verdict = "confirmed_unauth_exposure"
                reason = f"Unauthenticated {probe_method} {probed_path} returned HTTP {unauth_status} without auth guard"
                evidence = [steps["unauth"]]
                if admin_role and admin_role in steps:
                    counter_evidence = [steps[admin_role]]
        else:
            # Unauth did not get 2xx data; check vertical privesc, horizontal IDOR, and guarded proof.
            admin_resp = raw_resps.get(admin_role) if admin_role else None
            admin_accessible = admin_resp is not None and _is_accessible(admin_resp)
            breached_low_role = next(
                (r for r in low_priv_roles if _is_accessible(raw_resps[r])),
                None,
            )

            idor_hit = False
            idor_reason: str | None = None
            if is_dynamic and "user_a" in raw_resps and "user_b" in raw_resps:
                idor_hit, idor_reason = _detect_horizontal_idor(
                    path=path,
                    user_a_resp=raw_resps["user_a"],
                    user_b_resp=raw_resps["user_b"],
                    user_a_id=user_a_id,
                    user_a_username=user_a_username,
                    user_b_id=user_b_id,
                    target_is_user_a_id=target_is_user_a_id,
                )

            if is_privileged and breached_low_role is not None:
                verdict = "confirmed_vertical_privesc"
                reason = (
                    f"Low-privilege role {breached_low_role!r} accessed privileged route "
                    f"{probe_method} {probed_path}"
                )
                evidence = [steps[breached_low_role]]
                counter_evidence = [steps["unauth"]] + (
                    [steps[admin_role]] if admin_role and admin_role in steps else []
                )
            elif idor_hit:
                verdict = "confirmed_horizontal_idor"
                reason = idor_reason or "user_b accessed user_a resource"
                evidence = [steps["user_b"]]
                counter_evidence = [steps["unauth"], steps["user_a"]]
            elif (
                unauth_guarded
                and is_privileged
                and low_priv_roles
                and all(
                    steps[r]["guarded"] or int(raw_resps[r].get("status_code", 0) or 0) == 404
                    for r in low_priv_roles
                )
            ):
                verdict = "confirmed_guarded"
                reason = "Privileged route denied unauthenticated and low-privilege roles"
                evidence = [steps["unauth"]] + [steps[r] for r in low_priv_roles]
                if admin_accessible and admin_role:
                    counter_evidence = [steps[admin_role]]
            elif (
                unauth_guarded
                and is_dynamic
                and "user_a" in raw_resps
                and "user_b" in raw_resps
                and _is_accessible(raw_resps["user_a"])
                and (
                    steps["user_b"]["guarded"]
                    or int(raw_resps["user_b"].get("status_code", 0) or 0) == 404
                )
            ):
                verdict = "confirmed_guarded"
                reason = "Dynamic resource route allowed user_a and denied user_b"
                evidence = [steps["unauth"], steps["user_b"]]
                counter_evidence = [steps["user_a"]]
            elif unauth_guarded:
                verdict = "confirmed_guarded"
                reason = f"Unauthenticated access blocked ({steps['unauth']['guard_reason']})"
                evidence = [steps["unauth"]]
                if admin_accessible and admin_role:
                    counter_evidence = [steps[admin_role]]
                elif breached_low_role:
                    counter_evidence = [steps[breached_low_role]]
            elif unauth_status == 404 and (
                admin_accessible or any(_is_accessible(raw_resps[r]) for r in low_priv_roles)
            ):
                verdict = "confirmed_guarded"
                reason = "Route returned 404 to unauthenticated caller while accessible to authenticated role"
                evidence = [steps["unauth"]]
                allowed_role = (
                    admin_role
                    if admin_accessible
                    else next(r for r in low_priv_roles if _is_accessible(raw_resps[r]))
                )
                if allowed_role:
                    counter_evidence = [steps[allowed_role]]
            else:
                verdict = "inconclusive"
                reason = f"Non-definitive status codes (unauth={unauth_status})"
                evidence = [steps[r] for r in roles_to_probe]

        record = {
            **base_entry,
            "verdict": verdict,
            "probed_path": _redact_text(probed_path, secret_values),
            "reason": _redact_text(reason, secret_values),
            "evidence": evidence,
            "counter_evidence": counter_evidence,
        }
        if verdict in {
            "confirmed_unauth_exposure",
            "confirmed_vertical_privesc",
            "confirmed_horizontal_idor",
        }:
            findings.append(record)
        elif verdict == "confirmed_guarded":
            guarded_routes.append(record)
        else:
            inconclusive_routes.append(record)

    all_records = findings + guarded_routes + skipped_routes + inconclusive_routes
    counts = {
        "confirmed_unauth_exposure": 0,
        "confirmed_vertical_privesc": 0,
        "confirmed_horizontal_idor": 0,
        "confirmed_guarded": 0,
        "skipped_mutation_readonly": 0,
        "inconclusive": 0,
    }
    for rec in all_records:
        v = rec["verdict"]
        if v in counts:
            counts[v] += 1

    return {
        "findings": findings,
        "guarded_routes": guarded_routes,
        "skipped_routes": skipped_routes,
        "inconclusive_routes": inconclusive_routes,
        "routes_probed": routes_probed,
        "mutations_allowed": mutations_allowed,
        "sessions": jar.to_public_dict(),
        "summary": {
            "total_routes_input": len(route_list),
            "routes_evaluated": len(all_records),
            "routes_probed": routes_probed,
            **counts,
            "findings_count": len(findings),
        },
    }


__all__ = [
    "STANDARD_ROLES",
    "MultiRoleSessionJar",
    "probe_live_authz_matrix",
]
