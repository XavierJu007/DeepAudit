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

import ast
import asyncio
import base64
import concurrent.futures
import hashlib
import inspect
import json
import os
import re
import secrets
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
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
    r"""((?:(?:Bearer|Basic|Token|Digest)\s+)?(?:(?:[^\s"']{0,3}\.\.\.)?\[REDACTED(?:\s+len=\d+)?\](?=$|["'\s,&;}\]])|(?:\[REDACTED(?:\s+len=\d+)?\]|[^"'\s,&;}\]])+))"""
)
_RECIPE_STRIPPED_HEADERS: frozenset[str] = frozenset(
    {"cookie", "set-cookie", "authorization", "proxy-authorization", "host"}
)
_ALREADY_REDACTED_VALUE_RE = re.compile(
    r"^(?:"
    r"\[REDACTED(?:\s+len=\d+)?\]"
    r"|[^\s]{0,3}\.\.\.\[REDACTED(?:\s+len=\d+)?\]"
    r"|[A-Za-z0-9]{1,8}\s+(?:[^\s]{0,3}\.\.\.)?\[REDACTED(?:\s+len=\d+)?\]"
    r")$"
)
_REDACTED_LEN_NORM_RE = re.compile(
    r"(?:(?P<scheme>(?i:Bearer|Basic|Token|Digest))\s+)?"
    r"(?:[^\s\"']{0,3}\.\.\.)?\[REDACTED(?:\s+len=\d+)?\]"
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
_NON_AUTH_ERROR_HTTP_STATUSES: frozenset[int] = frozenset({400, 405, 409, 422, 500, 502, 503})
_BUSINESS_ERROR_CODES: frozenset[Any] = frozenset(
    {
        400,
        404,
        405,
        409,
        422,
        500,
        502,
        503,
        "400",
        "404",
        "405",
        "409",
        "422",
        "500",
        "502",
        "503",
    }
)
_BUSINESS_ERROR_MSG_RE = re.compile(
    r"(?:required\s+request\s+parameter|not\s+a\s+multipart\s+request|不能为空|用户不存在|"
    r"参数错误|validation\s+failed|invalid\s+parameter|missing\s+required|"
    r"bad\s+request|not\s+found)",
    re.IGNORECASE,
)
_SELF_PROFILE_PATH_RE = re.compile(r"(?:^|/)(?:profile|me|self|my)(?:/|$)", re.IGNORECASE)
_SELF_PROFILE_ADMIN_EXCLUDE_RE = re.compile(
    r"(?:admin|role|perm|config|manage|internal|super|settings|users|export|impersonate|audit)",
    re.IGNORECASE,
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
_SESSION_DESTROYING_ROUTE_RE = re.compile(
    r"(?:^|/)(?:logout|log[-_]?out|sign[-_]?out|revoke[-_]?token|revoke|"
    r"invalidate|change[-_]?password|reset[-_]?password|"
    r"delete[-_]?account|deactivate)(?:/|$)",
    re.IGNORECASE,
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
    out = _SENSITIVE_KV_TEXT_RE.sub(
        lambda m: (
            m.group(0)
            if _ALREADY_REDACTED_VALUE_RE.match(m.group(2))
            else f"{m.group(1)}{_REDACTED}"
        ),
        out,
    )
    out = _REDACTED_LEN_NORM_RE.sub(
        lambda m: f"{m.group('scheme')} {_REDACTED}" if m.group("scheme") else _REDACTED,
        out,
    )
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
    _login_recipes: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)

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

    def _register_secrets_from_value(self, obj: Any) -> None:
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                if _SENSITIVE_KEY_RE.search(str(k)):
                    if isinstance(v, str):
                        self.add_redaction_secret(v)
                        match = _AUTH_SCHEME_RE.match(v.strip())
                        if match:
                            self.add_redaction_secret(match.group(2).strip())
                else:
                    self._register_secrets_from_value(v)
        elif isinstance(obj, list):
            for item in obj:
                self._register_secrets_from_value(item)
        elif isinstance(obj, str):
            stripped = obj.strip()
            if stripped.startswith(("{", "[")):
                try:
                    self._register_secrets_from_value(json.loads(stripped))
                    return
                except ValueError:
                    pass
            if "=" in stripped and not stripped.startswith("<"):
                for k, vals in urllib.parse.parse_qs(stripped, keep_blank_values=False).items():
                    if _SENSITIVE_KEY_RE.search(k):
                        for val in vals:
                            self.add_redaction_secret(val)

    def record_login_recipe(
        self,
        role: str,
        *,
        method: str,
        path: str,
        body: Any = None,
        headers: Mapping[str, str] | None = None,
        content_type: str | None = None,
        username: str | None = None,
    ) -> None:
        """Store an in-memory login request recipe for re-authenticating on fresh stacks."""
        role_key = self._normalize_role(role)
        norm_method = str(method or "POST").strip().upper()
        if norm_method not in _ALLOWED_METHODS:
            raise ValueError(f"Invalid login recipe method: {method!r}")
        norm_path = str(path or "").strip()
        if (
            not norm_path
            or not norm_path.startswith("/")
            or any(ch in norm_path for ch in ("\r", "\n", "\x00"))
        ):
            raise ValueError(f"Invalid login recipe path: {path!r}")
        safe_headers = _validate_header_or_cookie_map(headers, label="headers")
        safe_ct: str | None = None
        if content_type is not None:
            safe_ct = str(content_type).strip()
            if any(ch in safe_ct for ch in ("\r", "\n", "\x00")):
                raise ValueError("Control character forbidden in login recipe content_type")
            if not safe_ct:
                safe_ct = None

        recipe_headers: dict[str, str] = {}
        for hk, hv in safe_headers.items():
            hk_low = hk.lower()
            if hk_low in _RECIPE_STRIPPED_HEADERS or _SENSITIVE_HEADER_RE.search(hk):
                if hk_low != "host":
                    self.add_redaction_secret(hv)
                    match = _AUTH_SCHEME_RE.match(hv.strip())
                    if match:
                        self.add_redaction_secret(match.group(2).strip())
                continue
            recipe_headers[hk] = hv
        if body is not None:
            self._register_secrets_from_value(body)

        self._login_recipes[role_key] = {
            "method": norm_method,
            "path": norm_path,
            "body": json.loads(json.dumps(body)) if isinstance(body, (dict, list)) else body,
            "headers": recipe_headers,
            "content_type": safe_ct,
            "username": str(username) if username is not None else None,
        }

    def get_login_recipes(self) -> dict[str, dict[str, Any]]:
        """Return shallow copies of in-memory login recipes (internal replay only)."""
        out: dict[str, dict[str, Any]] = {}
        for role, recipe in self._login_recipes.items():
            body = recipe["body"]
            out[role] = {
                **recipe,
                "headers": dict(recipe["headers"]),
                "body": json.loads(json.dumps(body)) if isinstance(body, (dict, list)) else body,
            }
        return out

    def replay_login_recipes(self, stack: Any) -> MultiRoleSessionJar:
        """Replay recorded login recipes against a fresh stack, never reusing stale cookies."""
        fresh_jar = MultiRoleSessionJar()
        for secret in self._extra_secrets:
            fresh_jar.add_redaction_secret(secret)
        for role, recipe in self._login_recipes.items():
            req_headers = dict(recipe.get("headers") or {})
            ct = recipe.get("content_type")
            if ct and not any(k.lower() == "content-type" for k in req_headers):
                req_headers["Content-Type"] = ct
            resp = _stack_probe_sync(
                stack,
                recipe["method"],
                recipe["path"],
                headers=req_headers or None,
                body=recipe.get("body"),
                timeout=8.0,
            )
            headers, cookies, uid = _extract_login_credentials(resp)
            if headers or cookies:
                fresh_jar.set_session(
                    role,
                    headers=headers,
                    cookies=cookies,
                    user_id=uid,
                    username=recipe.get("username"),
                )
                fresh_jar.record_login_recipe(
                    role,
                    method=recipe["method"],
                    path=recipe["path"],
                    body=recipe.get("body"),
                    headers=recipe.get("headers"),
                    content_type=recipe.get("content_type"),
                    username=recipe.get("username"),
                )
                fresh_jar.notes.append(f"Replayed login recipe for role '{role}'")
            else:
                reason = "Replayed login recipe failed on target stack"
                fresh_jar.skipped_roles[role] = reason
                fresh_jar.notes.append(f"Skipped role '{role}': {reason}")
        return fresh_jar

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
            "body_truncated": bool(raw.get("body_truncated"))
            or len(body_text) > _MAX_BODY_PREVIEW_CHARS,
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
    text_str = str(text or "")
    return {
        "status_code": int(status or 0),
        "headers": headers,
        "set_cookies": set_cookies,
        "body_preview": text_str[:_MAX_BODY_PREVIEW_CHARS],
        "body_truncated": len(text_str) > _MAX_BODY_PREVIEW_CHARS,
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


def _is_complete_body_preview(resp: Mapping[str, Any]) -> bool:
    """Return False when body_preview may be truncated (unsafe for equality matching)."""
    if resp.get("body_truncated"):
        return False
    body = str(resp.get("body_preview") or "")
    if len(body) >= _MAX_BODY_PREVIEW_CHARS:
        return False
    headers = resp.get("headers") or {}
    content_encoding = _header_lower(headers, "content-encoding").strip().lower()
    if not content_encoding or content_encoding == "identity":
        content_length_raw = _header_lower(headers, "content-length").strip()
        if content_length_raw.isdigit() and int(content_length_raw) > len(body.encode("utf-8")):
            return False
    return True


def _is_html_response(resp: Mapping[str, Any]) -> bool:
    """Return True for HTML responses (ignoring leading HTML comments)."""
    headers = resp.get("headers") or {}
    stripped = str(resp.get("body_preview") or "").strip()
    if stripped.startswith(("{", "[")):
        return False
    if "text/html" in _header_lower(headers, "content-type").lower():
        return True
    cur = stripped
    while cur.startswith("<!--"):
        end = cur.find("-->", 4)
        if end == -1:
            break
        cur = cur[end + 3 :].lstrip()
    return cur.lower().startswith(("<!doctype html", "<html"))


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


def _is_business_error_or_validation_failure(resp: Mapping[str, Any]) -> bool:
    """Return True when a 2xx JSON object carries a business or validation error."""
    if resp.get("error"):
        return False
    status = int(resp.get("status_code", 0) or 0)
    if not (200 <= status < 300):
        return False
    stripped = str(resp.get("body_preview") or "").strip()
    if not stripped.startswith("{"):
        return False
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return False
    if not isinstance(parsed, dict):
        return False
    if parsed.get("success") is False or parsed.get("ok") is False:
        return True
    msg_parts = [
        str(parsed[k])
        for k in ("msg", "message", "error", "detail")
        if isinstance(parsed.get(k), str) and parsed[k].strip()
    ]
    combined_msg = " ".join(msg_parts)
    code = None
    code_key = None
    for key in ("code", "status", "errcode", "error_code"):
        if key in parsed and parsed[key] is not None:
            code = parsed[key]
            code_key = key
            break
    has_envelope_field = bool(
        combined_msg or any(parsed.get(k) is not None for k in ("code", "errcode", "error_code"))
    )
    if code in _BUSINESS_ERROR_CODES and (code_key != "status" or has_envelope_field):
        return True
    if not isinstance(code, bool) and code in {0, 200, "0", "200"}:
        return False
    return bool(combined_msg and _BUSINESS_ERROR_MSG_RE.search(combined_msg))


def _is_accessible(resp: Mapping[str, Any]) -> bool:
    if resp.get("error"):
        return False
    status = int(resp.get("status_code", 0) or 0)
    if not (200 <= status < 300):
        return False
    guarded, _ = _classify_response_guard(resp)
    if guarded:
        return False
    return not _is_business_error_or_validation_failure(resp)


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
        for sfx in (
            "/login",
            "/logout",
            "/log-out",
            "/signin",
            "/signout",
            "/sign-out",
            "/register",
            "/health",
            "/healthz",
            "/openapi.json",
        )
    ):
        return True
    return route.get("guard_status") == "public_declared" and not route.get("anomaly")


def _is_privileged_route(route: Mapping[str, Any], path: str) -> bool:
    if route.get("guard_status") == "explicit_authz":
        guards = " ".join(str(g) for g in (route.get("guards") or []))
        if _PRIVILEGED_GUARD_RE.search(guards):
            return True
    if _SELF_PROFILE_PATH_RE.search(path) and not _SELF_PROFILE_ADMIN_EXCLUDE_RE.search(path):
        return False
    if _PRIVILEGED_PATH_RE.search(path):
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


_CONFIRMED_AUTHZ_VERDICTS: frozenset[str] = frozenset(
    {
        "confirmed_unauth_exposure",
        "confirmed_vertical_privesc",
        "confirmed_horizontal_idor",
        "confirmed_bypass",
        "confirmed_idor",
        "unauth_leak",
    }
)
_ROUTE_TOKEN_RE = re.compile(r"/[A-Za-z0-9._~:/{}-]+")


def _body_sha256(body_preview: str) -> str:
    if not body_preview:
        return ""
    return hashlib.sha256(body_preview.encode("utf-8", errors="replace")).hexdigest()


def _build_direct_pass_evidence(
    *,
    verdict: str,
    method: str,
    route_path: str,
    probed_path: str,
    evidence_step: Mapping[str, Any],
    counter_steps: Sequence[Mapping[str, Any]],
    reason: str,
) -> dict[str, Any]:
    baseline_step = counter_steps[0] if counter_steps else None
    req_obj = evidence_step.get("request") if isinstance(evidence_step.get("request"), Mapping) else {}
    resp_body = str(evidence_step.get("body_preview") or "")
    baseline_body = str(baseline_step.get("body_preview") or "") if baseline_step else ""
    comparisons = [
        {
            "role": str(step.get("role") or ""),
            "status_code": int(step.get("status_code", 0) or 0),
            "body_sha256": _body_sha256(str(step.get("body_preview") or "")),
            "guard_reason": step.get("guard_reason"),
        }
        for step in counter_steps
        if isinstance(step, Mapping)
    ]
    return {
        "verdict": verdict,
        "method": str(method or req_obj.get("method") or "GET").upper(),
        "route_path": route_path,
        "path": str(req_obj.get("path") or probed_path or route_path),
        "role": str(evidence_step.get("role") or ""),
        "status_code": int(evidence_step.get("status_code", 0) or 0),
        "body_sha256": _body_sha256(resp_body),
        "response_snippet": resp_body[:500],
        "baseline_role": str(baseline_step.get("role") or "") if baseline_step else None,
        "baseline_status_code": int(baseline_step.get("status_code", 0) or 0)
        if baseline_step
        else None,
        "baseline_body_sha256": _body_sha256(baseline_body) if baseline_step else None,
        "baseline_guard_reason": baseline_step.get("guard_reason") if baseline_step else None,
        "comparisons": comparisons,
        "reason": reason,
    }


def _finding_attr(item: Any, key: str) -> Any:
    if isinstance(item, Mapping):
        return item.get(key)
    return getattr(item, key, None)


def _norm_route_for_match(raw: str) -> str:
    cleaned = str(raw or "").strip().split("?", 1)[0].split("#", 1)[0]
    if not cleaned:
        return ""
    if "://" in cleaned:
        cleaned = urllib.parse.urlsplit(cleaned).path
    if not cleaned.startswith("/"):
        return ""
    norm = "/" + cleaned.strip("/") if cleaned.strip("/") else "/"
    return norm.lower()


def _extract_finding_route_paths(finding: Any) -> set[str]:
    found: set[str] = set()
    for key in ("endpoint", "route_path", "path", "url"):
        val = _finding_attr(finding, key)
        if isinstance(val, str) and (norm := _norm_route_for_match(val)):
            found.add(norm)
    for key in ("title", "summary"):
        text = _finding_attr(finding, key)
        if isinstance(text, str):
            for tok in _ROUTE_TOKEN_RE.findall(text):
                if len(tok) >= 2 and (norm := _norm_route_for_match(tok)):
                    found.add(norm)
    return found


def _route_path_matches(candidate: str, probe_route: str, probe_path: str) -> bool:
    if not candidate:
        return False
    if candidate in {probe_route, probe_path}:
        return True
    if probe_route and probe_route != "/":
        cand_segs = [s for s in candidate.strip("/").split("/") if s]
        route_segs = [s for s in probe_route.strip("/").split("/") if s]
        if len(cand_segs) == len(route_segs) and len(route_segs) >= 2:
            if all(
                c == r or _DYNAMIC_SEG_RE.match(r) or _DYNAMIC_SEG_RE.match(c)
                for c, r in zip(cand_segs, route_segs, strict=True)
            ):
                return True
    return False


def extract_confirmed_authz_direct_pass(
    probe_result: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
    findings: Sequence[Any] | None = None,
) -> list[dict[str, Any]]:
    """Extract deterministic, redacted direct-pass evidence dicts for confirmed authz findings."""
    if probe_result is None:
        return []
    if isinstance(probe_result, Mapping):
        raw_records = probe_result.get("findings") or []
    elif isinstance(probe_result, Sequence) and not isinstance(probe_result, (str, bytes)):
        raw_records = probe_result
    else:
        return []

    extracted: list[dict[str, Any]] = []
    for rec in raw_records:
        if not isinstance(rec, Mapping):
            continue
        verdict = str(rec.get("verdict") or "").strip()
        if verdict not in _CONFIRMED_AUTHZ_VERDICTS:
            continue
        existing = rec.get("direct_pass_evidence")
        if isinstance(existing, Mapping):
            dp = {
                **dict(existing),
                "response_snippet": _redact_body_preview(
                    str(existing.get("response_snippet") or "")
                )[:500],
                "comparisons": [
                    dict(c) for c in (existing.get("comparisons") or []) if isinstance(c, Mapping)
                ],
            }
        else:
            ev_list = rec.get("evidence") or []
            ev_step = ev_list[0] if isinstance(ev_list, Sequence) and ev_list else {}
            if not isinstance(ev_step, Mapping):
                ev_step = {}
            counter_raw = rec.get("counter_evidence") or []
            sanitized_ev = {
                **dict(ev_step),
                "body_preview": _redact_body_preview(str(ev_step.get("body_preview") or "")),
            }
            sanitized_counters = [
                {
                    **dict(c),
                    "body_preview": _redact_body_preview(str(c.get("body_preview") or "")),
                }
                for c in (counter_raw if isinstance(counter_raw, Sequence) else [])
                if isinstance(c, Mapping)
            ]
            dp = _build_direct_pass_evidence(
                verdict=verdict,
                method=str(rec.get("method") or "GET").upper(),
                route_path=str(rec.get("path") or ""),
                probed_path=str(rec.get("probed_path") or rec.get("path") or ""),
                evidence_step=sanitized_ev,
                counter_steps=sanitized_counters,
                reason=_redact_text(str(rec.get("reason") or "")),
            )
            if not dp["role"] and rec.get("role"):
                dp["role"] = str(rec["role"])
            if not dp["status_code"] and rec.get("status_code"):
                dp["status_code"] = int(rec["status_code"] or 0)

        if findings is not None:
            norm_route = _norm_route_for_match(str(dp.get("route_path") or ""))
            norm_probed = _norm_route_for_match(str(dp.get("path") or ""))
            dp_method = str(dp.get("method") or "").upper()
            matched_ids: list[str] = []
            for finding in findings:
                fid = _finding_attr(finding, "finding_id") or _finding_attr(finding, "id")
                if not fid:
                    continue
                f_method = str(_finding_attr(finding, "method") or "").strip().upper()
                if f_method and dp_method and dp_method != "ANY" and f_method != dp_method:
                    continue
                f_paths = _extract_finding_route_paths(finding)
                if any(_route_path_matches(fp, norm_route, norm_probed) for fp in f_paths):
                    fid_str = str(fid)
                    if fid_str not in matched_ids:
                        matched_ids.append(fid_str)
            dp["matched_finding_ids"] = matched_ids

        extracted.append(dp)
    return extracted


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
    routes_truncated = 0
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
        if len(deduped_routes) >= limit:
            routes_truncated += 1
            continue
        deduped_routes.append(route)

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
    spa_fallback_bodies: dict[str, str] = {}
    spa_probe_done: set[str] = set()

    def _matches_spa_fallback(resp: Mapping[str, Any], *, role: str = "unauth") -> bool:
        status = int(resp.get("status_code", 0) or 0)
        if not (200 <= status < 300) or not _is_html_response(resp):
            return False
        if not _is_complete_body_preview(resp):
            return False
        if role not in spa_probe_done:
            if not _is_accessible(resp):
                return False
            spa_probe_done.add(role)
            canary_path = f"/__shadowlens_nonexistent_{secrets.token_hex(3)}"
            canary_resp = _invoke_transport(
                transport,
                "GET",
                canary_path,
                headers=jar.as_headers(role),
                cookies=jar.as_cookies(role),
                json_body=None,
            )
            canary_status = int(canary_resp.get("status_code", 0) or 0)
            if (
                not canary_resp.get("error")
                and 200 <= canary_status < 300
                and _is_html_response(canary_resp)
                and _is_complete_body_preview(canary_resp)
            ):
                canon = _canonical_body(str(canary_resp.get("body_preview") or ""))
                if canon:
                    spa_fallback_bodies[role] = canon
        baseline = spa_fallback_bodies.get(role)
        if baseline is None:
            return False
        return _canonical_body(str(resp.get("body_preview") or "")) == baseline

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

        is_public = _is_intentionally_public_route(route, path)
        is_privileged = _is_privileged_route(route, path)
        preserve_sessions = is_public or bool(_SESSION_DESTROYING_ROUTE_RE.search(path))
        roles_to_probe: list[str] = (
            ["unauth"]
            if preserve_sessions
            else ["unauth"] + [r for r in auth_roles if r != "unauth"]
        )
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
            elif _matches_spa_fallback(unauth_resp, role="unauth"):
                verdict = "inconclusive"
                reason = "Response matched SPA HTML fallback returned for nonexistent path"
                evidence = [steps["unauth"]]
            else:
                verdict = "confirmed_unauth_exposure"
                reason = f"Unauthenticated {probe_method} {probed_path} returned HTTP {unauth_status} without auth guard"
                evidence = [steps["unauth"]]
                if admin_role and admin_role in steps:
                    counter_evidence = [steps[admin_role]]
        elif preserve_sessions and unauth_guarded and not (is_privileged or is_dynamic):
            verdict = "confirmed_guarded"
            reason = (
                f"Unauthenticated access blocked ({steps['unauth']['guard_reason']}); "
                "authenticated probe skipped to preserve live sessions"
            )
            evidence = [steps["unauth"]]
        elif preserve_sessions:
            verdict = "inconclusive"
            reason = (
                (
                    f"Unauthenticated access blocked ({steps['unauth']['guard_reason']}), "
                    "but privileged/dynamic authenticated probe skipped to preserve live sessions"
                )
                if unauth_guarded
                else (
                    f"Non-definitive unauth status ({unauth_status}); "
                    "authenticated probe skipped to preserve live sessions"
                )
            )
            evidence = [steps["unauth"]]
        else:
            # Unauth did not get 2xx data; check vertical privesc, horizontal IDOR, and guarded proof.
            role_spa_fallback = {
                r: _is_accessible(raw_resps[r]) and _matches_spa_fallback(raw_resps[r], role=r)
                for r in auth_roles
            }
            role_accessible = {
                r: _is_accessible(raw_resps[r]) and not role_spa_fallback[r]
                for r in auth_roles
            }

            admin_accessible = admin_role is not None and role_accessible.get(admin_role, False)
            breached_low_role = next(
                (r for r in low_priv_roles if role_accessible.get(r, False)),
                None,
            )

            idor_hit = False
            idor_reason: str | None = None
            if (
                is_dynamic
                and "user_a" in raw_resps
                and "user_b" in raw_resps
                and role_accessible.get("user_a", False)
                and role_accessible.get("user_b", False)
            ):
                idor_hit, idor_reason = _detect_horizontal_idor(
                    path=path,
                    user_a_resp=raw_resps["user_a"],
                    user_b_resp=raw_resps["user_b"],
                    user_a_id=user_a_id,
                    user_a_username=user_a_username,
                    user_b_id=user_b_id,
                    target_is_user_a_id=target_is_user_a_id,
                )

            body_b = (
                str(raw_resps["user_b"].get("body_preview") or "") if "user_b" in raw_resps else ""
            )
            user_b_self_scoped = bool(
                is_dynamic
                and "user_b" in raw_resps
                and role_accessible.get("user_b", False)
                and user_b_id is not None
                and str(user_b_id) != str(user_a_id)
                and _body_contains_identifier(body_b, user_b_id)
                and not _body_contains_identifier(body_b, user_a_id)
                and not _body_contains_identifier(body_b, user_a_username)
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
                and role_accessible.get("user_a", False)
                and (
                    steps["user_b"]["guarded"]
                    or int(raw_resps["user_b"].get("status_code", 0) or 0) == 404
                )
            ):
                verdict = "confirmed_guarded"
                reason = "Dynamic resource route allowed user_a and denied user_b"
                evidence = [steps["unauth"], steps["user_b"]]
                counter_evidence = [steps["user_a"]]
            elif unauth_guarded and is_privileged and not low_priv_roles:
                verdict = "inconclusive"
                reason = (
                    "Privileged route blocked unauthenticated access, but no low-privilege "
                    "session role was available to test vertical authorization"
                )
                evidence = [steps[r] for r in roles_to_probe]
            elif (
                unauth_guarded
                and is_dynamic
                and "user_a" in raw_resps
                and "user_b" in raw_resps
                and role_accessible.get("user_a", False)
                and role_accessible.get("user_b", False)
                and not user_b_self_scoped
            ):
                verdict = "inconclusive"
                reason = (
                    "Dynamic resource route returned accessible responses to both user_a and "
                    "user_b without definitive ownership proof"
                )
                evidence = [steps[r] for r in roles_to_probe]
            elif unauth_guarded and any(role_spa_fallback.get(r, False) for r in low_priv_roles):
                verdict = "inconclusive"
                reason = "Response matched SPA HTML fallback returned for nonexistent path"
                evidence = [steps[r] for r in roles_to_probe]
            elif unauth_guarded and any(
                not steps[r]["guarded"]
                and int(raw_resps[r].get("status_code", 0) or 0) in _NON_AUTH_ERROR_HTTP_STATUSES
                for r in low_priv_roles
            ):
                verdict = "inconclusive"
                reason = (
                    "Unauthenticated access was blocked, but authenticated probe returned a "
                    "non-auth HTTP error before authorization could be verified"
                )
                evidence = [steps[r] for r in roles_to_probe]
            elif (
                unauth_guarded
                and (is_privileged or is_dynamic)
                and any(
                    _is_business_error_or_validation_failure(raw_resps[r]) for r in low_priv_roles
                )
            ):
                verdict = "inconclusive"
                reason = (
                    "Unauthenticated access was blocked, but low-privilege probe returned a "
                    "validation or business error before authorization could be verified"
                )
                evidence = [steps[r] for r in roles_to_probe]
            elif unauth_guarded:
                verdict = "confirmed_guarded"
                reason = f"Unauthenticated access blocked ({steps['unauth']['guard_reason']})"
                evidence = [steps["unauth"]]
                if admin_accessible and admin_role:
                    counter_evidence = [steps[admin_role]]
                elif breached_low_role:
                    counter_evidence = [steps[breached_low_role]]
            elif unauth_status == 404 and (
                admin_accessible or any(role_accessible.get(r, False) for r in low_priv_roles)
            ):
                verdict = "confirmed_guarded"
                reason = "Route returned 404 to unauthenticated caller while accessible to authenticated role"
                evidence = [steps["unauth"]]
                allowed_role = (
                    admin_role
                    if admin_accessible
                    else next(r for r in low_priv_roles if role_accessible.get(r, False))
                )
                if allowed_role:
                    counter_evidence = [steps[allowed_role]]
            elif any(role_spa_fallback.get(r, False) for r in auth_roles):
                verdict = "inconclusive"
                reason = "Response matched SPA HTML fallback returned for nonexistent path"
                evidence = [steps[r] for r in roles_to_probe]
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
            if evidence:
                record["direct_pass_evidence"] = _build_direct_pass_evidence(
                    verdict=verdict,
                    method=probe_method,
                    route_path=path,
                    probed_path=probed_path,
                    evidence_step=evidence[0],
                    counter_steps=counter_evidence,
                    reason=record["reason"],
                )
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
            "routes_truncated": routes_truncated,
            **counts,
            "findings_count": len(findings),
        },
    }


# ---------------------------------------------------------------------------
# Multi-role session provisioning (isolated ManagedLiveStack only)
# ---------------------------------------------------------------------------

_SAFE_EPHEMERAL_USER_RE = re.compile(r"^[a-z0-9_]{3,32}$")
_SAFE_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_SAFE_HEX_RE = re.compile(r"^[0-9a-f]+$")
_AUTH_API_PREFIXES: tuple[str, ...] = ("/api/auth", "/api/users", "/api")
_DEFAULT_LOGIN_PATHS: tuple[str, ...] = (
    "/api/auth/login",
    "/api/users/login",
    "/auth/login",
    "/login",
    "/api/login",
    "/users/login",
    "/auth/token",
    "/api/auth/token",
)
_DEFAULT_REGISTER_PATHS: tuple[str, ...] = (
    "/api/auth/register",
    "/api/users/register",
    "/api/users",
    "/auth/register",
    "/register",
    "/api/register",
    "/signup",
    "/api/auth/signup",
    "/api/signup",
)
_LOGIN_ROUTE_TOKENS: tuple[str, ...] = ("login", "signin", "sign-in", "authenticate", "token")
_REGISTER_ROUTE_TOKENS: tuple[str, ...] = ("register", "signup", "sign-up")
_SEED_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "target",
        "vendor",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        "dist",
        ".audit_artifacts",
        ".next",
        "coverage",
        "test",
        "tests",
        "__tests__",
    }
)
_SEED_SQL_NAMES: frozenset[str] = frozenset(
    {"data.sql", "seed.sql", "seeds.sql", "init.sql", "demo.sql", "import.sql", "fixtures.sql"}
)
_SEED_CODE_NAMES: frozenset[str] = frozenset(
    {
        "seed.js",
        "seed.ts",
        "seed.mjs",
        "seed.cjs",
        "seeds.js",
        "seed.py",
        "seeds.py",
        "fixtures.py",
        "fixtures.js",
    }
)
_SEED_SQL_RE = re.compile(
    r"^(?:data|seed|seeds|init|demo|import|fixtures?)(?:[-_][a-z0-9]+)?\.sql$", re.IGNORECASE
)
_SEED_CODE_RE = re.compile(
    r"^(?:seed|seeds|fixtures?|demo)(?:[-_][a-z0-9]+)?\.(?:js|ts|mjs|cjs|py)$", re.IGNORECASE
)
_SEED_MAX_DEPTH = 6
_SEED_MAX_FILES = 24
_SEED_MAX_BYTES = 256 * 1024
_SEED_USER_TABLE_RE = re.compile(
    r"(?:^|_)(?:users?|accounts?|members?|auth_users?|sys_users?|app_users?|logins?)$",
    re.IGNORECASE,
)
_HASH_PREFIXES: tuple[str, ...] = (
    "$2a$",
    "$2b$",
    "$2y$",
    "$2x$",
    "$argon2",
    "$pbkdf2",
    "$scrypt",
    "$5$",
    "$6$",
    "pbkdf2:",
    "pbkdf2_",
    "scrypt:",
    "argon2:",
    "sha256$",
    "sha512$",
    "sha1$",
    "md5$",
    "{bcrypt}",
    "{pbkdf2}",
    "{scrypt}",
    "{argon2}",
    "{sha256}",
    "{md5}",
)
_HEX_DIGEST_RE = re.compile(
    r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{128}$"
)
_SQL_INSERT_RE = re.compile(
    r"\bINSERT\s+(?:OR\s+\w+\s+|IGNORE\s+)?INTO\s+([A-Za-z0-9_.\"`\[\]]+)\s*\(([^)]+)\)\s*VALUES\s*",
    re.IGNORECASE,
)
_ADMIN_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:admin|administrator|superadmin|superuser|owner|root|staff|manager)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)
_USER_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:user|member|customer|client|viewer|editor|standard|common|normal|regular|guest)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)
_JS_VAR_DECL_RE = re.compile(
    r"""(?:^|(?<=[;\n]))\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\r\n]{1,512})"""
)
_JS_QUOTED_LITERAL_RE = re.compile(r"""^(['"])((?:\\.|(?!\1)[^\\\r\n]){0,128})\1$""")
_JS_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_JS_OBJ_RE = re.compile(r"\{([^{}]{10,1200})\}")
_JS_KV_STR_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(username|user_name|userName|login|login_name|email|mail|"""
    r"""password|passwd|pwd|role|roles|role_name|roleName|role_key|user_role|userRole|"""
    r"""authority|type)['"]?\s*:\s*(['"])([^'"\\\r\n]{1,128})\2"""
)
_JS_KV_HASH_CALL_PREFIX_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(?:password|passwd|pwd)['"]?\s*:\s*(?:await\s+)?"""
    r"""(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*(?:hash|hashSync|hashPassword|hash_password|"""
    r"""scryptSync|encryptPassword|createPasswordHash)\s*\("""
)
_JS_KV_PW_EXPR_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(?:password|passwd|pwd)['"]?\s*:\s*([^,}\r\n]{1,256})"""
)
_JS_KV_VAR_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(username|user_name|userName|login|email|password|passwd|pwd|role)['"]?"""
    r"""\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)(?=\s*[,}\r\n])"""
)
_JS_KV_BOOL_ADMIN_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(?:isAdmin|is_admin|isSuperuser|is_superuser|admin)['"]?\s*:\s*(true|false|1|0)\b""",
    re.IGNORECASE,
)
_PY_HASH_CALL_NAMES: frozenset[str] = frozenset(
    {
        "hash",
        "hash_password",
        "hashpw",
        "generate_password_hash",
        "make_password",
        "encrypt_password",
    }
)


@dataclass(frozen=True)
class _SeedAccount:
    username: str | None
    email: str | None
    password: str
    role_hint: Literal["admin", "user"]
    role_from_field: bool
    source_file: str


def _is_external_staging_stack(stack: Any) -> bool:
    if str(getattr(stack, "mode", None) or "").strip().lower() == "external_staging":
        return True
    return _is_external_staging_transport(stack)


def _run_coro_sync(awaitable: Any) -> Any:
    return _run_awaitable_sync(awaitable)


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
            method=method,
            path=path,
            headers=headers,
            body=body,
            timeout=timeout,
        )
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout=timeout + 5.0)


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
            return _normalize_response(
                stack._probe_http_sync(method, path, headers=headers, body=body, timeout=timeout),
                0,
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
                res = _run_coro_sync(res)
            return (
                _normalize_response(res, 0)
                if isinstance(res, Mapping) or hasattr(res, "status_code")
                else {
                    "status_code": 0,
                    "headers": {},
                    "set_cookies": [],
                    "body_preview": "",
                    "error": "Invalid probe result",
                }
            )
        if hasattr(stack, "request") and callable(stack.request):
            res = stack.request(method, path, headers=headers, json_body=body)
            if inspect.isawaitable(res):
                res = _run_coro_sync(res)
            return _normalize_response(res, 0)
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
    routes = _extract_routes(route_matrix)
    login_prefixes = {
        lp.rsplit("/", 1)[0].lower()
        for lp in extra_paired_register_from_logins
        if "/" in lp and lp.rsplit("/", 1)[0]
    }
    paired_candidates: list[str] = []

    for route in routes:
        method = str(route.get("method") or "").strip().upper()
        path = str(route.get("path") or "").strip()
        if method not in {"POST", "ANY"} or not path.startswith("/"):
            continue
        if _is_dynamic_path(path) or any(ch in path for ch in ("{", "<", ":")):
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
                for prefix in _AUTH_API_PREFIXES:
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


def _looks_like_password_hash(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    low = s.lower()
    if any(low.startswith(prefix) for prefix in _HASH_PREFIXES):
        return True
    return bool(_HEX_DIGEST_RE.match(s))


def _clean_plaintext_password(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.lower().startswith("{noop}"):
        s = s[6:]
    if len(s) < 3 or len(s) > 128:
        return None
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        return None
    if _looks_like_password_hash(s):
        return None
    return s


def _classify_role_hint(
    *,
    role_val: str | None = None,
    admin_flag: bool | None = None,
    username: str | None = None,
    email: str | None = None,
) -> tuple[Literal["admin", "user"], bool]:
    if admin_flag is True:
        return "admin", True
    if isinstance(role_val, str) and role_val.strip():
        rv = role_val.strip()
        if _ADMIN_HINT_RE.search(rv):
            return "admin", True
        if _USER_HINT_RE.search(rv):
            return "user", True
    if admin_flag is False:
        return "user", True
    for hint_text in (username, email):
        if isinstance(hint_text, str) and _ADMIN_HINT_RE.search(hint_text):
            return "admin", False
    return "user", False


def _strip_sql_comments(sql: str) -> str:
    out: list[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if in_single:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'" and nxt == "'":
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
        elif in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
        elif ch == "-" and nxt == "-":
            while i < n and sql[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            out.append(ch)
            i += 1
    return "".join(out)


def _split_sql_values_tuples(text: str, start_idx: int) -> list[list[str | None]]:
    """Parse one or more SQL ``(...), (...);`` value tuples starting at ``start_idx``."""
    tuples: list[list[str | None]] = []
    i = start_idx
    n = len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n or text[i] != "(":
            break
        i += 1
        vals: list[str | None] = []
        buf: list[str] = []
        depth = 0
        in_quote = False
        was_quoted = False
        while i < n:
            ch = text[i]
            nxt = text[i + 1] if i + 1 < n else ""
            if in_quote:
                if ch == "\\" and i + 1 < n:
                    buf.append(nxt)
                    i += 2
                    continue
                if ch == "'" and nxt == "'":
                    buf.append("'")
                    i += 2
                    continue
                if ch == "'":
                    in_quote = False
                else:
                    buf.append(ch)
                i += 1
                continue
            if ch == "'":
                in_quote = True
                was_quoted = True
                i += 1
                continue
            if ch == "(":
                depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == ")":
                if depth == 0:
                    tok = "".join(buf).strip()
                    vals.append(
                        tok
                        if was_quoted
                        else (tok if tok.lower() in {"true", "false", "0", "1"} else None)
                    )
                    i += 1
                    break
                depth -= 1
                buf.append(ch)
                i += 1
                continue
            if ch == "," and depth == 0:
                tok = "".join(buf).strip()
                vals.append(
                    tok
                    if was_quoted
                    else (tok if tok.lower() in {"true", "false", "0", "1"} else None)
                )
                buf = []
                was_quoted = False
                i += 1
                continue
            buf.append(ch)
            i += 1
        if vals:
            tuples.append(vals)
        while i < n and text[i].isspace():
            i += 1
        if i < n and text[i] == ",":
            i += 1
            continue
        break
    return tuples


def _parse_sql_seed_accounts(content: str, rel_path: str) -> list[_SeedAccount]:
    accounts: list[_SeedAccount] = []
    cleaned = _strip_sql_comments(content)
    for match in _SQL_INSERT_RE.finditer(cleaned):
        raw_table = match.group(1).strip().strip('"`[]')
        table = raw_table.rsplit(".", 1)[-1].strip('"`[]')
        if not _SEED_USER_TABLE_RE.search(table):
            continue
        cols = [c.strip().strip('"`[]').lower() for c in match.group(2).split(",")]
        for row in _split_sql_values_tuples(cleaned, match.end()):
            if len(row) != len(cols):
                continue
            row_map = dict(zip(cols, row, strict=True))
            username = next(
                (
                    row_map[k]
                    for k in ("username", "user_name", "login", "login_name", "uname")
                    if row_map.get(k)
                ),
                None,
            )
            email = next(
                (row_map[k] for k in ("email", "e_mail", "mail") if row_map.get(k)),
                None,
            )
            if not username and not email:
                continue
            raw_pw = next(
                (
                    row_map[k]
                    for k in ("password", "passwd", "pwd", "pass", "password_hash")
                    if row_map.get(k)
                ),
                None,
            )
            password = _clean_plaintext_password(raw_pw)
            if not password:
                continue
            role_val = next(
                (
                    row_map[k]
                    for k in (
                        "role",
                        "roles",
                        "role_name",
                        "role_key",
                        "user_role",
                        "authority",
                        "authorities",
                        "type",
                        "user_type",
                        "scope",
                    )
                    if row_map.get(k)
                ),
                None,
            )
            admin_flag: bool | None = None
            for flag_col in ("is_admin", "is_superuser", "admin"):
                fv = row_map.get(flag_col)
                if fv is not None:
                    fl = fv.strip().lower()
                    if fl in {"true", "1"}:
                        admin_flag = True
                        break
                    if fl in {"false", "0"}:
                        admin_flag = False
            role_hint, role_from_field = _classify_role_hint(
                role_val=role_val,
                admin_flag=admin_flag,
                username=username,
                email=email,
            )
            accounts.append(
                _SeedAccount(
                    username=username,
                    email=email,
                    password=password,
                    role_hint=role_hint,
                    role_from_field=role_from_field,
                    source_file=rel_path,
                )
            )
    return accounts


def _strip_js_line_comment(expr: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(expr):
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"'}:
            in_quote = ch
        elif ch == "/" and idx + 1 < len(expr) and expr[idx + 1] == "/":
            return expr[:idx]
    return expr


def _strip_balanced_outer_parens(expr: str) -> str:
    cur = expr.strip()
    while len(cur) >= 2 and cur[0] == "(" and cur[-1] == ")":
        depth = 0
        in_quote: str | None = None
        escaped = False
        wraps_whole = True
        for idx, ch in enumerate(cur):
            if in_quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
                continue
            if ch in {"'", '"'}:
                in_quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(cur) - 1:
                    wraps_whole = False
                    break
        if wraps_whole and depth == 0:
            cur = cur[1:-1].strip()
        else:
            break
    return cur


def _split_js_fallback_branches(expr: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    in_quote: str | None = None
    escaped = False
    idx = 0
    n = len(expr)
    while idx < n:
        ch = expr[idx]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            idx += 1
            continue
        if ch in {"'", '"'}:
            in_quote = ch
            idx += 1
            continue
        if ch == "(":
            depth += 1
            idx += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            idx += 1
            continue
        if depth == 0 and idx + 1 < n and expr[idx : idx + 2] in {"||", "??"}:
            parts.append(expr[start:idx].strip())
            idx += 2
            start = idx
            continue
        idx += 1
    parts.append(expr[start:].strip())
    return parts


def _unescape_js_literal(raw: str, quote: str) -> str:
    return raw.replace(f"\\{quote}", quote).replace("\\\\", "\\")


def _resolve_js_literal_expr(expr: str, str_consts: Mapping[str, str]) -> str | None:
    cleaned = _strip_balanced_outer_parens(_strip_js_line_comment(expr))
    if not cleaned:
        return None
    branches = _split_js_fallback_branches(cleaned)
    if len(branches) > 1:
        for branch in branches:
            resolved = _resolve_js_literal_expr(branch, str_consts)
            if resolved:
                return resolved
        return None
    lit = _JS_QUOTED_LITERAL_RE.match(cleaned)
    if lit:
        val = _unescape_js_literal(lit.group(2), lit.group(1))
        return val if val else None
    if _JS_IDENT_RE.match(cleaned) and cleaned in str_consts:
        return str_consts[cleaned]
    return None


def _extract_first_js_call_arg(text: str, start_idx: int) -> str:
    depth = 0
    in_quote: str | None = None
    escaped = False
    for idx in range(start_idx, len(text)):
        ch = text[idx]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"'}:
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return text[start_idx:idx].strip()
            depth -= 1
        elif ch == "," and depth == 0:
            return text[start_idx:idx].strip()
    return text[start_idx:].strip()


def _parse_js_seed_accounts(content: str, rel_path: str) -> list[_SeedAccount]:
    accounts: list[_SeedAccount] = []
    str_consts: dict[str, str] = {}
    for m in _JS_VAR_DECL_RE.finditer(content):
        resolved = _resolve_js_literal_expr(m.group(2), str_consts)
        if resolved is not None:
            str_consts[m.group(1)] = resolved

    for obj_match in _JS_OBJ_RE.finditer(content):
        body = obj_match.group(1)
        fields: dict[str, str] = {}
        for km in _JS_KV_STR_RE.finditer(body):
            fields[km.group(1).lower()] = km.group(3)
        for vm in _JS_KV_VAR_RE.finditer(body):
            k = vm.group(1).lower()
            if k not in fields and vm.group(2) in str_consts:
                fields[k] = str_consts[vm.group(2)]
        raw_pw = fields.get("password") or fields.get("passwd") or fields.get("pwd")
        if not raw_pw:
            hm = _JS_KV_HASH_CALL_PREFIX_RE.search(body)
            if hm:
                raw_pw = _resolve_js_literal_expr(
                    _extract_first_js_call_arg(body, hm.end()), str_consts
                )
        if not raw_pw:
            em = _JS_KV_PW_EXPR_RE.search(body)
            if em:
                raw_pw = _resolve_js_literal_expr(em.group(1), str_consts)
        password = _clean_plaintext_password(raw_pw)
        if not password:
            continue
        username = next(
            (fields[k] for k in ("username", "user_name", "login", "login_name") if fields.get(k)),
            None,
        )
        email = fields.get("email") or fields.get("mail")
        if not username and not email:
            continue
        role_val = next(
            (
                fields[k]
                for k in (
                    "role",
                    "roles",
                    "role_name",
                    "rolename",
                    "role_key",
                    "user_role",
                    "userrole",
                    "authority",
                    "type",
                )
                if fields.get(k)
            ),
            None,
        )
        admin_flag: bool | None = None
        bm = _JS_KV_BOOL_ADMIN_RE.search(body)
        if bm:
            admin_flag = bm.group(1).lower() in {"true", "1"}
        role_hint, role_from_field = _classify_role_hint(
            role_val=role_val,
            admin_flag=admin_flag,
            username=username,
            email=email,
        )
        accounts.append(
            _SeedAccount(
                username=username,
                email=email,
                password=password,
                role_hint=role_hint,
                role_from_field=role_from_field,
                source_file=rel_path,
            )
        )
    return accounts


def _resolve_py_str(
    node: ast.AST, str_vars: Mapping[str, str], *, allow_hash_call: bool = False
) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (bytes, bytearray))
        and allow_hash_call
    ):
        return node.value.decode("utf-8", errors="ignore")
    if isinstance(node, ast.Name) and node.id in str_vars:
        return str_vars[node.id]
    if allow_hash_call and isinstance(node, ast.Call):
        fn_name = ""
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id.lower()
        elif isinstance(node.func, ast.Attribute):
            fn_name = node.func.attr.lower()
        if fn_name in _PY_HASH_CALL_NAMES and node.args:
            return _resolve_py_str(node.args[0], str_vars, allow_hash_call=True)
    return None


def _account_from_py_pairs(
    pairs: Mapping[str, ast.AST],
    str_vars: Mapping[str, str],
    rel_path: str,
) -> _SeedAccount | None:
    lowered = {k.lower(): v for k, v in pairs.items()}
    username = next(
        (
            _resolve_py_str(lowered[k], str_vars)
            for k in ("username", "user_name", "login", "login_name")
            if k in lowered
        ),
        None,
    )
    email = next(
        (_resolve_py_str(lowered[k], str_vars) for k in ("email", "mail") if k in lowered),
        None,
    )
    if not username and not email:
        return None
    raw_pw = next(
        (
            _resolve_py_str(lowered[k], str_vars, allow_hash_call=True)
            for k in ("password", "passwd", "pwd", "password_hash")
            if k in lowered
        ),
        None,
    )
    password = _clean_plaintext_password(raw_pw)
    if not password:
        return None
    role_val = next(
        (
            _resolve_py_str(lowered[k], str_vars)
            for k in ("role", "roles", "role_name", "role_key", "user_role", "authority", "type")
            if k in lowered
        ),
        None,
    )
    admin_flag: bool | None = None
    for flag_key in ("is_admin", "is_superuser", "admin"):
        node = lowered.get(flag_key)
        if isinstance(node, ast.Constant) and isinstance(node.value, bool):
            admin_flag = node.value
            break
    role_hint, role_from_field = _classify_role_hint(
        role_val=role_val,
        admin_flag=admin_flag,
        username=username,
        email=email,
    )
    return _SeedAccount(
        username=username,
        email=email,
        password=password,
        role_hint=role_hint,
        role_from_field=role_from_field,
        source_file=rel_path,
    )


def _parse_py_seed_accounts(content: str, rel_path: str) -> list[_SeedAccount]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    str_vars: dict[str, str] = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    str_vars[target.id] = node.value.value

    accounts: list[_SeedAccount] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            pairs: dict[str, ast.AST] = {}
            for k, v in zip(node.keys, node.values, strict=False):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    pairs[k.value] = v
            acc = _account_from_py_pairs(pairs, str_vars, rel_path)
            if acc is not None:
                accounts.append(acc)
        elif isinstance(node, ast.Call) and node.keywords:
            kw_pairs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            acc = _account_from_py_pairs(kw_pairs, str_vars, rel_path)
            if acc is not None:
                accounts.append(acc)
    return accounts


def _is_candidate_seed_file(filename: str) -> bool:
    low = filename.lower()
    if low == "__init__.py":
        return False
    if low in _SEED_SQL_NAMES or low in _SEED_CODE_NAMES:
        return True
    return bool(_SEED_SQL_RE.match(low) or _SEED_CODE_RE.match(low))


def _discover_seed_accounts(project_root: Path | None) -> tuple[list[_SeedAccount], list[str]]:
    """Bounded read-only workspace seed inspection for isolated ManagedLiveStack only."""
    if project_root is None:
        return [], []
    try:
        root = Path(project_root).resolve(strict=True)
    except OSError:
        return [], []
    if not root.is_dir():
        return [], []

    candidate_files: list[tuple[str, Path]] = []
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SEED_SKIP_DIRS and not d.startswith("."))
        rel_dir = Path(folder).relative_to(root)
        if len(rel_dir.parts) > _SEED_MAX_DEPTH:
            dirs[:] = []
            continue
        for fname in sorted(files):
            if not _is_candidate_seed_file(fname):
                continue
            fpath = Path(folder) / fname
            if fpath.is_symlink():
                continue
            try:
                resolved = fpath.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            rel = resolved.relative_to(root).as_posix()
            candidate_files.append((rel, resolved))
            if len(candidate_files) >= _SEED_MAX_FILES:
                break
        if len(candidate_files) >= _SEED_MAX_FILES:
            break

    accounts: list[_SeedAccount] = []
    seen_keys: set[tuple[str, str, str]] = set()
    scanned_files: list[str] = []

    for rel, path in candidate_files:
        try:
            with path.open("rb") as fh:
                raw = fh.read(_SEED_MAX_BYTES)
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="replace")
        low = path.name.lower()
        parsed: list[_SeedAccount]
        if low.endswith(".sql"):
            parsed = _parse_sql_seed_accounts(text, rel)
        elif low.endswith(".py"):
            parsed = _parse_py_seed_accounts(text, rel)
        else:
            parsed = _parse_js_seed_accounts(text, rel)
        if parsed:
            scanned_files.append(rel)
        for acc in parsed:
            dedupe_key = ((acc.username or "").lower(), (acc.email or "").lower(), acc.role_hint)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            accounts.append(acc)

    # Prefer explicit role-field matches ahead of username/email heuristics.
    accounts.sort(key=lambda a: (0 if a.role_from_field else 1, a.source_file))
    return accounts, scanned_files


def _find_managed_db_container(stack: Any) -> tuple[str | None, Any | None]:
    if _is_external_staging_stack(stack):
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


def _parse_set_cookies(set_cookies: Sequence[str]) -> dict[str, str]:
    jar: dict[str, str] = {}
    for raw in set_cookies:
        raw_text = str(raw or "")
        if not raw_text:
            continue
        if re.search(r";\s*max-age\s*=\s*0(?:\s*;|$)", raw_text, re.IGNORECASE):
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
            and clean_name.lower() not in _COOKIE_ATTR_NAMES
        ):
            jar[clean_name] = clean_val
    return jar


_GENERIC_USER_TABLES: tuple[str, ...] = (
    "users",
    "app_user",
    "sys_user",
    "portal_user",
    "ops_user",
    "accounts",
)
_SAFE_ROLE_VAL_RE = re.compile(r"^[A-Za-z0-9_ -]{1,32}$")
_SAFE_HASH_VAL_RE = re.compile(r"^[A-Za-z0-9$./+_=:-]{8,255}$")
_PBKDF2_SHA256_RE = re.compile(r"^pbkdf2_sha256\$(\d+)\$([^$]+)\$([^$]+)$")
_BCRYPT_PREFIX_RE = re.compile(r"^\$(2[aby])\$(\d{2})\$")
_SQL_SESSION_TABLE_RE = re.compile(
    r"(?:^|_)(?:sessions?|user_sessions?|auth_sessions?|ops_sessions?|login_sessions?)$",
    re.IGNORECASE,
)
_SQL_USER_TABLE_RE = re.compile(
    r"(?:^|_)(?:users?|accounts?|members?|auth_users?|sys_users?|app_users?|ops_users?|portal_users?)$",
    re.IGNORECASE,
)
_SQL_SESSION_TOKEN_COLS: tuple[str, ...] = ("token", "session_token", "session_id", "access_token")
_SQL_SESSION_USER_FK_COLS: tuple[str, ...] = ("user_id", "account_id", "uid")
_SQL_SESSION_EXPIRES_COLS: tuple[str, ...] = ("expires_at", "expire_time", "valid_until")
_SQL_SESSION_CREATED_COLS: tuple[str, ...] = ("created_at", "create_time")
_SQL_SESSION_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{2,64}$")
_SQL_USER_ID_NUMERIC_RE = re.compile(r"^\d{1,20}$")
_SQL_USER_ID_SAFE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_SQL_NUMERIC_TYPE_RE = re.compile(
    r"\b(?:tinyint|smallint|mediumint|int|integer|bigint|numeric|decimal|number|serial|bigserial|smallserial)\b",
    re.IGNORECASE,
)
_SQL_NON_NUMERIC_TYPE_RE = re.compile(r"\b(?:char|varchar|text|clob|uuid|binary)\b", re.IGNORECASE)
_SQL_ADMIN_ROLE_RE = re.compile(
    r"(?:^|[^a-z])(?:admin|administrator|superadmin|root)(?:[^a-z]|$)",
    re.IGNORECASE,
)
_JAVA_GET_HEADER_RE = re.compile(r"""\bgetHeader\s*\(\s*"([A-Za-z0-9_-]{2,64})"\s*\)""")
_IGNORED_JAVA_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "content-type",
        "accept",
        "user-agent",
        "host",
        "origin",
        "referer",
        "x-forwarded-for",
        "x-real-ip",
        "cookie",
        "set-cookie",
        "cache-control",
        "connection",
    }
)
_YAML_KV_RE = re.compile(r"^(\s*)([A-Za-z0-9_.-]+)\s*:\s*(.*)$")
_YAML_LIST_ITEM_RE = re.compile(r"^(\s*)-\s*(.+)$")
_SESSION_HDR_KEY_RE = re.compile(r"(?:^|\.)session\.(?:header-name|header_name|headername)$")
_SESSION_COOKIE_KEY_RE = re.compile(r"(?:^|\.)session\.(?:cookie-name|cookie_name|cookiename)$")
_DATA_LOCATIONS_KEY_RE = re.compile(
    r"^spring\.sql\.init\.(?:data-locations|data_locations|datalocations)$"
)
_UNSAFE_SPRING_LOC_RE = re.compile(r"[\r\n\x00;|&$`'\"<>]")
_SPRING_CONFIG_MAX_FILES = 20
_SPRING_CONFIG_MAX_BYTES = 256 * 1024
_JAVA_FILTER_MAX_FILES = 6
_JAVA_FILTER_MAX_BYTES = 64 * 1024
_JAVA_FILTER_FILE_RE = re.compile(r"(?:SessionInterceptor|AuthFilter).*\.java$", re.IGNORECASE)


def _strip_yaml_comment_and_quotes(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if text[0] in {"'", '"'}:
        quote = text[0]
        end = text.find(quote, 1)
        if end != -1:
            return text[1:end].strip()
    comment_idx = -1
    for idx, ch in enumerate(text):
        if ch == "#" and (idx == 0 or text[idx - 1].isspace()):
            comment_idx = idx
            break
    if comment_idx != -1:
        text = text[:comment_idx].strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        text = text[1:-1].strip()
    return text


def _split_data_locations(raw: str) -> list[str]:
    text = raw.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    out: list[str] = []
    for part in text.split(","):
        cleaned = _strip_yaml_comment_and_quotes(part)
        if cleaned and not _UNSAFE_SPRING_LOC_RE.search(cleaned):
            out.append(cleaned)
    return out


def _collect_bounded_spring_configs(root: Path) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SEED_SKIP_DIRS and not d.startswith("."))
        if len(Path(folder).relative_to(root).parts) > 5:
            dirs[:] = []
            continue
        for fname in sorted(files):
            lower = fname.lower()
            if not (
                lower.startswith("application") and lower.endswith((".yml", ".yaml", ".properties"))
            ):
                continue
            fpath = Path(folder) / fname
            if fpath.is_symlink():
                continue
            try:
                resolved = fpath.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            try:
                with resolved.open("rb") as fh:
                    raw = fh.read(_SPRING_CONFIG_MAX_BYTES)
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            results.append((resolved.relative_to(root).as_posix(), raw.decode("utf-8", errors="replace")))
            if len(results) >= _SPRING_CONFIG_MAX_FILES:
                return results
    return results


def _parse_spring_config_session_and_locations(
    configs: Sequence[tuple[str, str]],
) -> tuple[str | None, str | None, list[str]]:
    header_name: str | None = None
    cookie_name: str | None = None
    data_locations: list[str] = []

    ordered = sorted(
        configs,
        key=lambda item: (
            0 if Path(item[0]).name.lower() in {"application.yml", "application.yaml", "application.properties"} else 1,
            item[0],
        ),
    )
    for rel_path, content in ordered:
        lower_name = Path(rel_path).name.lower()
        if lower_name.endswith(".properties"):
            file_locs: list[str] = []
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith(("#", "!")):
                    continue
                sep_eq = line.find("=")
                sep_col = line.find(":")
                if sep_eq == -1 and sep_col == -1:
                    continue
                if sep_eq == -1:
                    sep = sep_col
                elif sep_col == -1:
                    sep = sep_eq
                else:
                    sep = min(sep_eq, sep_col)
                key = line[:sep].strip().lower()
                val = line[sep + 1 :].strip()
                if header_name is None and _SESSION_HDR_KEY_RE.search(key):
                    if _SQL_SESSION_HEADER_NAME_RE.match(val):
                        header_name = val
                elif cookie_name is None and _SESSION_COOKIE_KEY_RE.search(key):
                    if _SQL_SESSION_HEADER_NAME_RE.match(val):
                        cookie_name = val
                elif not data_locations and _DATA_LOCATIONS_KEY_RE.match(key):
                    file_locs.extend(_split_data_locations(val))
            if not data_locations and file_locs:
                data_locations = file_locs
            continue

        # Minimal indentation-aware YAML scan for session header/cookie and data-locations.
        stack: list[tuple[int, str]] = []
        data_loc_parent_indent: int | None = None
        file_locs = []
        for raw_line in content.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped in {"---", "..."}:
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if data_loc_parent_indent is not None:
                lm = _YAML_LIST_ITEM_RE.match(raw_line)
                if lm and len(lm.group(1)) >= data_loc_parent_indent:
                    item_val = _strip_yaml_comment_and_quotes(lm.group(2))
                    if item_val and not _UNSAFE_SPRING_LOC_RE.search(item_val):
                        file_locs.append(item_val)
                    continue
                if indent <= data_loc_parent_indent:
                    data_loc_parent_indent = None
            m = _YAML_KV_RE.match(raw_line)
            if not m:
                continue
            key = m.group(2).strip().lower()
            raw_val = m.group(3)
            while stack and stack[-1][0] >= indent:
                stack.pop()
            full_key = ".".join([k for _, k in stack] + [key])
            val = _strip_yaml_comment_and_quotes(raw_val)
            if not val:
                stack.append((indent, key))
                if not data_locations and _DATA_LOCATIONS_KEY_RE.match(full_key):
                    data_loc_parent_indent = indent
                continue
            if header_name is None and _SESSION_HDR_KEY_RE.search(full_key):
                if _SQL_SESSION_HEADER_NAME_RE.match(val):
                    header_name = val
            elif cookie_name is None and _SESSION_COOKIE_KEY_RE.search(full_key):
                if _SQL_SESSION_HEADER_NAME_RE.match(val):
                    cookie_name = val
            elif not data_locations and _DATA_LOCATIONS_KEY_RE.match(full_key):
                file_locs.extend(_split_data_locations(val))
        if not data_locations and file_locs:
            data_locations = file_locs

    return header_name, cookie_name, data_locations


def _scan_java_session_header(project_root: Path | None) -> str | None:
    if project_root is None:
        return None
    try:
        root = Path(project_root).resolve(strict=True)
    except OSError:
        return None
    if not root.is_dir():
        return None
    scanned = 0
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SEED_SKIP_DIRS and not d.startswith("."))
        if len(Path(folder).relative_to(root).parts) > 10:
            dirs[:] = []
            continue
        for fname in sorted(files):
            if not _JAVA_FILTER_FILE_RE.search(fname):
                continue
            fpath = Path(folder) / fname
            if fpath.is_symlink():
                continue
            try:
                resolved = fpath.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            try:
                with resolved.open("rb") as fh:
                    raw = fh.read(_JAVA_FILTER_MAX_BYTES)
            except OSError:
                continue
            scanned += 1
            text = raw.decode("utf-8", errors="replace")
            for match in _JAVA_GET_HEADER_RE.finditer(text):
                hdr = match.group(1).strip()
                if hdr.lower() not in _IGNORED_JAVA_HEADERS and _SQL_SESSION_HEADER_NAME_RE.match(hdr):
                    return hdr
            if scanned >= _JAVA_FILTER_MAX_FILES:
                return None
    return None


def _detect_session_transport_names(
    project_root: Path | None,
    *,
    spring_configs: Sequence[tuple[str, str]] | None = None,
) -> tuple[str | None, str | None, list[str]]:
    configs = list(spring_configs) if spring_configs is not None else []
    if spring_configs is None and project_root is not None:
        try:
            root = Path(project_root).resolve(strict=True)
            if root.is_dir():
                configs = _collect_bounded_spring_configs(root)
        except OSError:
            configs = []
    header_name, cookie_name, data_locations = _parse_spring_config_session_and_locations(configs)
    if header_name is None and project_root is not None:
        header_name = _scan_java_session_header(project_root)
    return header_name, cookie_name, data_locations


def _format_sql_user_fk_literal(uid: str, fk_data_type: str) -> str | None:
    cleaned = str(uid).strip()
    if not cleaned:
        return None
    dtype = str(fk_data_type or "")
    is_numeric = bool(_SQL_NUMERIC_TYPE_RE.search(dtype)) and not bool(
        _SQL_NON_NUMERIC_TYPE_RE.search(dtype)
    )
    if is_numeric:
        return cleaned if _SQL_USER_ID_NUMERIC_RE.match(cleaned) else None
    if _SQL_NON_NUMERIC_TYPE_RE.search(dtype):
        return f"'{cleaned}'" if _SQL_USER_ID_SAFE_RE.match(cleaned) else None
    if _SQL_USER_ID_NUMERIC_RE.match(cleaned):
        return cleaned
    return f"'{cleaned}'" if _SQL_USER_ID_SAFE_RE.match(cleaned) else None


def _exec_postgres_sql_b64(
    container: Any, db_name: str, db_password: str, sql: str
) -> tuple[int, str, str]:
    safe_db = db_name if _SAFE_DB_NAME_RE.match(db_name) else "app"
    sql_b64 = base64.b64encode(sql.encode("utf-8")).decode("ascii")
    res = container.exec_run(
        [
            "sh",
            "-ec",
            'printf %s "$SL_SQL_B64" | base64 -d | psql -At -F "\t" -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$SL_DB_NAME"',
        ],
        environment={
            "PGPASSWORD": db_password,
            "SL_SQL_B64": sql_b64,
            "SL_DB_NAME": safe_db,
        },
        demux=True,
    )
    raw = res.output if isinstance(res.output, tuple) else (res.output, b"")
    stdout = (raw[0] or b"").decode("utf-8", errors="replace").strip()
    stderr = (raw[1] or b"").decode("utf-8", errors="replace").strip()
    return int(res.exit_code), stdout, stderr


def _detect_hash_encoder(
    samples: Sequence[str], *, has_salt_column: bool
) -> tuple[Any | None, str]:
    """Return ``(hash_fn, label)`` for unambiguous sampled password hashes, or ``(None, reason)``."""
    cleaned = [s.strip() for s in samples if isinstance(s, str) and s.strip()]
    if not cleaned:
        return None, "no existing password hash samples to identify hash format"

    for sample in cleaned:
        bm = _BCRYPT_PREFIX_RE.match(sample)
        if bm:
            try:
                import bcrypt
            except ImportError:
                return None, "bcrypt library unavailable in runtime"
            sample_ver = bm.group(1)
            prefix = b"2a" if sample_ver == "2a" else b"2b"
            rounds = max(4, min(int(bm.group(2)), 12))

            def _bcrypt_hash(
                pw: str,
                _prefix: bytes = prefix,
                _rounds: int = rounds,
                _sample_ver: str = sample_ver,
            ) -> str:
                hashed = bcrypt.hashpw(
                    pw.encode("utf-8"), bcrypt.gensalt(rounds=_rounds, prefix=_prefix)
                ).decode("ascii")
                if _sample_ver == "2y" and hashed.startswith("$2b$"):
                    return "$2y$" + hashed[4:]
                return hashed

            return _bcrypt_hash, f"bcrypt(${sample_ver}$)"

        pm = _PBKDF2_SHA256_RE.match(sample)
        if pm:
            iters = int(pm.group(1))
            if not (1000 <= iters <= 600_000):
                return None, f"unsupported pbkdf2_sha256 iteration count ({iters})"
            sample_digest = pm.group(3)
            use_hex = bool(_HEX_DIGEST_RE.match(sample_digest))

            def _pbkdf2_hash(pw: str, _iters: int = iters, _hex: bool = use_hex) -> str:
                salt = secrets.token_hex(8)
                dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), _iters)
                encoded = dk.hex() if _hex else base64.b64encode(dk).decode("ascii")
                return f"pbkdf2_sha256${_iters}${salt}${encoded}"

            return _pbkdf2_hash, "pbkdf2_sha256"

    if any(re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{64}", s) for s in cleaned):
        if has_salt_column:
            return None, "ambiguous salted hex MD5/SHA256 hash order; skipping DB insert"
        return None, "ambiguous bare hex MD5/SHA256 hash format; skipping DB insert"

    return None, "unrecognized password hash format in existing rows"


def _seed_generic_sql_accounts(
    db_kind: Literal["mysql", "postgres"],
    container: Any,
    db_name: str,
    db_password: str,
    creds: Mapping[str, tuple[str, str]],
) -> tuple[dict[str, str], list[str]]:
    """Seed disposable MySQL/PostgreSQL accounts when table schema and hash format are unambiguous."""
    notes: list[str] = []
    exec_sql = _exec_mysql_sql_b64 if db_kind == "mysql" else _exec_postgres_sql_b64
    label = "MySQL" if db_kind == "mysql" else "PostgreSQL"

    table_list_sql = (
        "SHOW TABLES;"
        if db_kind == "mysql"
        else "SELECT tablename FROM pg_tables WHERE schemaname = 'public';"
    )
    rc, tables_out, _ = exec_sql(container, db_name, db_password, table_list_sql)
    if rc != 0:
        notes.append(f"Disposable {label} table inspection failed; skipping generic DB seeding")
        return {}, notes

    existing_tables = {
        line.strip().lower(): line.strip() for line in tables_out.splitlines() if line.strip()
    }
    target_table = next(
        (existing_tables[t] for t in _GENERIC_USER_TABLES if t in existing_tables),
        None,
    )
    if not target_table or not _SAFE_DB_NAME_RE.match(target_table):
        notes.append(f"No supported generic user table found in disposable {label}")
        return {}, notes

    col_sql = (
        "SELECT COLUMN_NAME, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COALESCE(EXTRA, ''), DATA_TYPE "
        f"FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{target_table}';"
        if db_kind == "mysql"
        else "SELECT column_name, is_nullable, COALESCE(column_default, ''), is_identity, data_type "
        f"FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '{target_table}';"
    )
    rc_c, cols_out, _ = exec_sql(container, db_name, db_password, col_sql)
    if rc_c != 0 or not cols_out:
        notes.append(f"Disposable {label} column inspection failed for {target_table}")
        return {}, notes

    cols: dict[str, dict[str, str]] = {}
    for line in cols_out.splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        cname = parts[0].strip()
        if not _SAFE_DB_NAME_RE.match(cname):
            continue
        cols[cname.lower()] = {
            "name": cname,
            "nullable": parts[1].strip().upper(),
            "default": parts[2].strip(),
            "extra": parts[3].strip().lower(),
            "data_type": parts[4].strip().lower(),
        }

    def _pick(*candidates: str) -> str | None:
        return next((cols[c]["name"] for c in candidates if c in cols), None)

    pk_col = _pick("id", "user_id")
    username_col = _pick("username", "user_name", "login", "login_name")
    email_col = _pick("email", "e_mail", "mail")
    pw_col = _pick("password_hash", "password", "passwd", "pwd", "hashed_password")
    salt_col = _pick("password_salt", "salt")
    role_col = _pick("role", "roles", "role_name", "role_key", "user_role")
    admin_flag_col = _pick("is_admin", "is_superuser", "admin")
    created_col = _pick("created_at", "create_time")
    updated_col = _pick("updated_at", "update_time")
    active_col = _pick("is_active", "active", "enabled")
    status_col = _pick("status")

    if not pw_col or (not username_col and not email_col):
        notes.append(
            f"Table '{target_table}' in disposable {label} lacks recognizable username/email or password columns"
        )
        return {}, notes

    sample_cols = [pw_col] + ([role_col] if role_col else [])
    rc_s, sample_out, _ = exec_sql(
        container,
        db_name,
        db_password,
        f"SELECT {', '.join(sample_cols)} FROM {target_table} WHERE {pw_col} IS NOT NULL LIMIT 10;",
    )
    if rc_s != 0:
        notes.append(f"Failed to sample password hashes from disposable {label}.{target_table}")
        return {}, notes

    pw_samples: list[str] = []
    role_samples: list[str] = []
    for line in sample_out.splitlines():
        parts = line.split("\t")
        if parts and parts[0].strip():
            pw_samples.append(parts[0].strip())
        if role_col and len(parts) >= 2 and parts[1].strip():
            role_samples.append(parts[1].strip())

    hash_fn, hash_desc = _detect_hash_encoder(pw_samples, has_salt_column=salt_col is not None)
    if hash_fn is None:
        notes.append(f"Skipped generic {label} seeding on '{target_table}': {hash_desc}")
        return {}, notes

    admin_role_val = next(
        (r for r in role_samples if _ADMIN_HINT_RE.search(r) and _SAFE_ROLE_VAL_RE.match(r)),
        "admin",
    )
    user_role_val = next(
        (r for r in role_samples if _USER_HINT_RE.search(r) and _SAFE_ROLE_VAL_RE.match(r)),
        "user",
    )
    if (
        role_col
        and cols[role_col.lower()]["nullable"] == "NO"
        and not cols[role_col.lower()]["default"]
    ):
        if not role_samples:
            notes.append(
                f"Skipped generic {label} seeding on '{target_table}': required role column has no sample values"
            )
            return {}, notes

    managed_names = {
        c.lower()
        for c in (
            pk_col,
            username_col,
            email_col,
            pw_col,
            role_col,
            admin_flag_col,
            created_col,
            updated_col,
            active_col,
            status_col,
        )
        if c
    }
    for cname_low, meta in cols.items():
        if meta["nullable"] != "NO" or meta["default"]:
            continue
        if "auto_increment" in meta["extra"] or meta["extra"] == "yes":
            continue
        if cname_low in managed_names:
            continue
        notes.append(
            f"Skipped generic {label} seeding on '{target_table}': unsupported required column '{meta['name']}'"
        )
        return {}, notes

    seeded_ids: dict[str, str] = {}
    for role, (username, password) in creds.items():
        if not _SAFE_EPHEMERAL_USER_RE.match(username):
            continue
        pw_hash = hash_fn(password)
        if not _SAFE_HASH_VAL_RE.match(pw_hash):
            continue
        insert_cols: list[str] = []
        insert_vals: list[str] = []
        if username_col:
            insert_cols.append(username_col)
            insert_vals.append(f"'{username}'")
        if email_col:
            insert_cols.append(email_col)
            insert_vals.append(f"'{username}@shadowlens.invalid'")
        insert_cols.append(pw_col)
        insert_vals.append(f"'{pw_hash}'")
        if role_col:
            rval = admin_role_val if role == "admin" else user_role_val
            if not _SAFE_ROLE_VAL_RE.match(rval):
                continue
            insert_cols.append(role_col)
            insert_vals.append(f"'{rval}'")
        if admin_flag_col:
            dt = cols[admin_flag_col.lower()]["data_type"]
            is_adm = role == "admin"
            if "bool" in dt:
                val = "TRUE" if is_adm else "FALSE"
            else:
                val = "1" if is_adm else "0"
            insert_cols.append(admin_flag_col)
            insert_vals.append(val)
        if (
            created_col
            and cols[created_col.lower()]["nullable"] == "NO"
            and not cols[created_col.lower()]["default"]
        ):
            insert_cols.append(created_col)
            insert_vals.append("NOW()")
        if (
            updated_col
            and cols[updated_col.lower()]["nullable"] == "NO"
            and not cols[updated_col.lower()]["default"]
        ):
            insert_cols.append(updated_col)
            insert_vals.append("NOW()")
        if (
            active_col
            and cols[active_col.lower()]["nullable"] == "NO"
            and not cols[active_col.lower()]["default"]
        ):
            dt = cols[active_col.lower()]["data_type"]
            insert_cols.append(active_col)
            insert_vals.append("TRUE" if "bool" in dt else "1")
        if (
            status_col
            and cols[status_col.lower()]["nullable"] == "NO"
            and not cols[status_col.lower()]["default"]
        ):
            dt = cols[status_col.lower()]["data_type"]
            insert_cols.append(status_col)
            insert_vals.append("'active'" if "char" in dt or "text" in dt else "1")

        if db_kind == "mysql":
            sql = (
                f"INSERT INTO {target_table} ({', '.join(insert_cols)}) "
                f"VALUES ({', '.join(insert_vals)}); SELECT LAST_INSERT_ID();"
            )
        else:
            ret_clause = f" RETURNING {pk_col}" if pk_col else ""
            sql = (
                f"INSERT INTO {target_table} ({', '.join(insert_cols)}) "
                f"VALUES ({', '.join(insert_vals)}){ret_clause};"
            )
        rc_i, out_i, _ = exec_sql(container, db_name, db_password, sql)
        if rc_i != 0:
            notes.append(
                f"Failed to seed ephemeral {role} account in disposable {label}.{target_table}"
            )
            continue
        uid = out_i.splitlines()[-1].strip() if out_i else ""
        seeded_ids[role] = uid if uid and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", uid) else username

    if seeded_ids:
        notes.append(
            f"Seeded ephemeral accounts in disposable {label}.{target_table} ({hash_desc}): {sorted(seeded_ids)}"
        )
    return seeded_ids, notes


def _inspect_sql_table_columns(
    exec_sql: Any,
    db_kind: Literal["mysql", "postgres"],
    container: Any,
    db_name: str,
    db_password: str,
    table_name: str,
) -> dict[str, dict[str, str]] | None:
    col_sql = (
        "SELECT COLUMN_NAME, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COALESCE(EXTRA, ''), DATA_TYPE "
        f"FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{table_name}';"
        if db_kind == "mysql"
        else "SELECT column_name, is_nullable, COALESCE(column_default, ''), is_identity, data_type "
        f"FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '{table_name}';"
    )
    rc_c, cols_out, _ = exec_sql(container, db_name, db_password, col_sql)
    if rc_c != 0 or not cols_out:
        return None
    cols: dict[str, dict[str, str]] = {}
    for line in cols_out.splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        cname = parts[0].strip()
        if not _SAFE_DB_NAME_RE.match(cname):
            continue
        cols[cname.lower()] = {
            "name": cname,
            "nullable": parts[1].strip().upper(),
            "default": parts[2].strip(),
            "extra": parts[3].strip().lower(),
            "data_type": parts[4].strip().lower(),
        }
    return cols


def _seed_generic_sql_sessions(
    db_kind: Literal["mysql", "postgres"],
    container: Any,
    db_name: str,
    db_password: str,
    *,
    project_root: Path | str | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Insert ephemeral session rows into a disposable MySQL/PostgreSQL session table.

    Used as a fallback when generic account seeding skips due to ambiguous password
    hash formats; never logs or returns plaintext tokens inside ``notes``.
    """
    notes: list[str] = []
    exec_sql = _exec_mysql_sql_b64 if db_kind == "mysql" else _exec_postgres_sql_b64
    label = "MySQL" if db_kind == "mysql" else "PostgreSQL"

    table_list_sql = (
        "SHOW TABLES;"
        if db_kind == "mysql"
        else "SELECT tablename FROM pg_tables WHERE schemaname = 'public';"
    )
    rc, tables_out, _ = exec_sql(container, db_name, db_password, table_list_sql)
    if rc != 0:
        notes.append(f"Disposable {label} table inspection failed; skipping session seeding")
        return {}, notes

    existing_tables = {
        line.strip().lower(): line.strip()
        for line in tables_out.splitlines()
        if line.strip() and _SAFE_DB_NAME_RE.match(line.strip())
    }
    session_table = next(
        (orig for low, orig in existing_tables.items() if _SQL_SESSION_TABLE_RE.search(low)),
        None,
    )
    user_table = next(
        (existing_tables[t] for t in _GENERIC_USER_TABLES if t in existing_tables),
        None,
    ) or next(
        (
            orig
            for low, orig in existing_tables.items()
            if _SQL_USER_TABLE_RE.search(low) and low != (session_table or "").lower()
        ),
        None,
    )
    if not session_table or not user_table:
        notes.append(f"No matching generic user/session table pair found in disposable {label}")
        return {}, notes

    sess_cols = _inspect_sql_table_columns(
        exec_sql, db_kind, container, db_name, db_password, session_table
    )
    user_cols = _inspect_sql_table_columns(
        exec_sql, db_kind, container, db_name, db_password, user_table
    )
    if not sess_cols or not user_cols:
        notes.append(
            f"Disposable {label} column inspection failed for session/user tables ({session_table}/{user_table})"
        )
        return {}, notes

    def _pick(cmap: dict[str, dict[str, str]], candidates: Sequence[str]) -> str | None:
        return next((cmap[c]["name"] for c in candidates if c in cmap), None)

    token_col = _pick(sess_cols, _SQL_SESSION_TOKEN_COLS)
    user_fk_col = _pick(sess_cols, _SQL_SESSION_USER_FK_COLS)
    expires_col = _pick(sess_cols, _SQL_SESSION_EXPIRES_COLS)
    created_col = _pick(sess_cols, _SQL_SESSION_CREATED_COLS)
    if not token_col or not user_fk_col:
        notes.append(
            f"Skipped generic {label} session seeding on '{session_table}': missing token or user FK column"
        )
        return {}, notes

    managed_sess = {
        c.lower() for c in (token_col, user_fk_col, expires_col, created_col) if c
    }
    for cname_low, meta in sess_cols.items():
        if meta["nullable"] != "NO" or meta["default"]:
            continue
        if "auto_increment" in meta["extra"] or meta["extra"] == "yes":
            continue
        if cname_low in managed_sess:
            continue
        notes.append(
            f"Skipped generic {label} session seeding on '{session_table}': unsupported required column '{meta['name']}'"
        )
        return {}, notes

    pk_col = _pick(user_cols, ("id", "user_id"))
    username_col = _pick(
        user_cols, ("username", "user_name", "login", "login_name", "email", "e_mail", "mail")
    )
    role_col = _pick(user_cols, ("role", "roles", "role_name", "role_key", "user_role"))
    admin_flag_col = _pick(user_cols, ("is_admin", "is_superuser", "admin"))
    if not pk_col or (not username_col and not role_col):
        notes.append(
            f"Skipped generic {label} session seeding on '{user_table}': lacks id and username/role columns"
        )
        return {}, notes

    header_name, cookie_name, _ = _detect_session_transport_names(
        Path(project_root) if project_root is not None else None
    )
    if not header_name and not cookie_name:
        notes.append(
            f"Skipped generic {label} session seeding on '{session_table}': no session header/cookie name detected"
        )
        return {}, notes

    select_cols = [pk_col]
    for c in (username_col, role_col, admin_flag_col):
        if c and c not in select_cols:
            select_cols.append(c)
    rc_u, users_out, _ = exec_sql(
        container,
        db_name,
        db_password,
        f"SELECT {', '.join(select_cols)} FROM {user_table} LIMIT 50;",
    )
    if rc_u != 0 or not users_out:
        notes.append(f"No existing user rows available in disposable {label}.{user_table}")
        return {}, notes

    fk_dtype = sess_cols[user_fk_col.lower()]["data_type"]
    admin_row: tuple[str, str, str] | None = None
    non_admin_rows: list[tuple[str, str, str]] = []
    seen_users: set[tuple[str, str]] = set()
    col_pos = {name: idx for idx, name in enumerate(select_cols)}
    for line in users_out.splitlines():
        parts = line.split("\t")
        if len(parts) < 1:
            continue
        raw_uid = parts[col_pos[pk_col]].strip()
        uid_sql = _format_sql_user_fk_literal(raw_uid, fk_dtype)
        if not uid_sql:
            continue
        uname = (
            parts[col_pos[username_col]].strip()
            if username_col and col_pos[username_col] < len(parts)
            else ""
        )
        rval = (
            parts[col_pos[role_col]].strip()
            if role_col and col_pos[role_col] < len(parts)
            else ""
        )
        flag_val = (
            parts[col_pos[admin_flag_col]].strip().lower()
            if admin_flag_col and col_pos[admin_flag_col] < len(parts)
            else ""
        )
        dedupe_key = (raw_uid, uname.lower())
        if dedupe_key in seen_users:
            continue
        seen_users.add(dedupe_key)
        is_admin = (
            bool(rval and _SQL_ADMIN_ROLE_RE.search(rval))
            or flag_val in {"1", "true", "t", "yes"}
            or uname.lower() == "admin"
        )
        if is_admin and admin_row is None:
            admin_row = (raw_uid, uid_sql, uname)
        elif not is_admin and len(non_admin_rows) < 2:
            non_admin_rows.append((raw_uid, uid_sql, uname))

    selected: list[tuple[str, str, str, str]] = []
    if admin_row is not None:
        selected.append(("admin", *admin_row))
    for role_name, row in zip(("user_a", "user_b"), non_admin_rows, strict=False):
        selected.append((role_name, *row))
    if not selected:
        notes.append(f"No valid user rows matched for session seeding in {label}.{user_table}")
        return {}, notes

    created_required = bool(
        created_col
        and sess_cols[created_col.lower()]["nullable"] == "NO"
        and not sess_cols[created_col.lower()]["default"]
    )
    seeded_sessions: dict[str, dict[str, Any]] = {}
    for role, raw_uid, uid_sql, uname in selected:
        token = f"sl_sess_{role}_{secrets.token_hex(16)}"
        ins_cols = [token_col, user_fk_col]
        ins_vals = [f"'{token}'", uid_sql]
        if expires_col:
            ins_cols.append(expires_col)
            ins_vals.append("TIMESTAMP '2099-12-31 23:59:59'")
        if created_required and created_col:
            ins_cols.append(created_col)
            ins_vals.append("CURRENT_TIMESTAMP")
        sql = f"INSERT INTO {session_table} ({', '.join(ins_cols)}) VALUES ({', '.join(ins_vals)});"
        rc_i, _, _ = exec_sql(container, db_name, db_password, sql)
        if rc_i != 0:
            notes.append(
                f"Failed to seed ephemeral {role} session in disposable {label}.{session_table}"
            )
            continue
        seeded_sessions[role] = {
            "headers": {header_name: token} if header_name else {},
            "cookies": {cookie_name: token} if cookie_name else {},
            "user_id": int(raw_uid) if raw_uid.isdigit() else raw_uid,
            "username": uname or None,
            "secrets": [token],
        }

    if seeded_sessions:
        notes.append(
            f"Seeded ephemeral sessions in disposable {label}.{session_table}: {sorted(seeded_sessions)}"
        )
    return seeded_sessions, notes


def _extract_login_credentials(
    resp: Mapping[str, Any],
) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    status = int(resp.get("status_code", 0) or 0)
    if resp.get("error") or status == 0 or status >= 400:
        return {}, {}, None
    guarded, _ = _classify_response_guard(resp)
    if guarded:
        return {}, {}, None

    raw_set_cookies = list(resp.get("set_cookies") or [])
    if not raw_set_cookies:
        sc_hdr = _header_lower(resp.get("headers") or {}, "set-cookie")
        if sc_hdr:
            raw_set_cookies = [sc_hdr]
    cookies = _parse_set_cookies(raw_set_cookies)
    headers: dict[str, str] = {}
    user_id: str | int | None = None

    if status in {301, 302, 303, 307, 308}:
        location = _header_lower(resp.get("headers") or {}, "location")
        if location and re.search(r"(?:error|fail|/login|/signin)", location, re.IGNORECASE):
            return {}, {}, None
        return ({}, cookies, None) if cookies else ({}, {}, None)

    body = str(resp.get("body_preview") or "").strip()
    if body.startswith("{"):
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code = parsed.get("code")
            if code is not None and code not in {0, 200, 201, "0", "200", "201"}:
                return {}, {}, None
            if parsed.get("success") is False or parsed.get("ok") is False:
                return {}, {}, None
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
    resp_session_hdr = _header_lower(resp.get("headers") or {}, "x-session-token").strip()
    if (
        resp_session_hdr
        and len(resp_session_hdr) >= 8
        and not any(ch.isspace() or ch == "\x00" for ch in resp_session_hdr)
        and "X-Session-Token" not in headers
    ):
        headers["X-Session-Token"] = resp_session_hdr
    return headers, cookies, user_id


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

    def _add(hdrs: dict[str, str] | None, payload: Any) -> None:
        ct = (hdrs or {}).get("Content-Type", "application/json")
        key_body = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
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
        _add(form_hdr, urllib.parse.urlencode(form_fields))

    if email:
        _add(None, {"email": email, "password": password})
    if username:
        _add(None, {"username": username, "password": password})
    if email:
        _add(None, {"user": {"email": email, "password": password}})
    if username:
        _add(None, {"user": {"username": username, "password": password}})
    if path_low.endswith("/login") and not is_ruoyi:
        _add(form_hdr, urllib.parse.urlencode({"username": primary_id, "password": password}))
        if email and email != primary_id:
            _add(form_hdr, urllib.parse.urlencode({"username": email, "password": password}))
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
    for path in login_paths:
        attempts = _build_login_payload_candidates(
            path,
            username=username,
            email=email,
            password=password,
            is_ruoyi=is_ruoyi,
        )
        is_discovered = path in discovered_paths
        for req_headers, req_body in attempts:
            resp = _stack_probe_sync(
                stack,
                "POST",
                path,
                headers=req_headers,
                body=req_body,
                timeout=8.0,
            )
            status = int(resp.get("status_code", 0) or 0)
            if status == 405 or (status == 404 and not is_discovered):
                break
            headers, cookies, uid = _extract_login_credentials(resp)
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
                return headers, cookies, uid, recipe
    return {}, {}, None, None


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
    headers, cookies, uid, _ = _attempt_http_login_with_recipe(
        stack,
        login_paths,
        username=username,
        email=email,
        password=password,
        is_ruoyi=is_ruoyi,
        discovered_paths=discovered_paths,
    )
    return headers, cookies, uid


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
    for path in register_paths:
        for payload in payloads:
            resp = _stack_probe_sync(
                stack,
                "POST",
                path,
                body=payload,
                timeout=8.0,
            )
            status = int(resp.get("status_code", 0) or 0)
            if status in {404, 405}:
                break
            if resp.get("error") or not (200 <= status < 300):
                continue
            guarded, _ = _classify_response_guard(resp)
            if guarded:
                continue
            headers, cookies, login_uid = _extract_login_credentials(resp)
            uid: str | int | None = login_uid
            body = str(resp.get("body_preview") or "").strip()
            if body.startswith("{"):
                try:
                    parsed = json.loads(body)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict):
                    code = parsed.get("code")
                    if code is not None and code not in {0, 200, 201, "0", "200", "201"}:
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
            return True, uid, headers, cookies
    return False, None, {}, {}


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


def provision_multirole_sessions(
    stack: Any,
    truth_table: Any = None,
    route_matrix: Any = None,
    *,
    seed_accounts: bool = True,
    project_root: Path | str | None = None,
    role_credentials: Mapping[str, Any] | None = None,
    preseeded_sessions: Mapping[str, Any] | None = None,
) -> MultiRoleSessionJar:
    """Bootstrap ``admin``, ``user_a``, and ``user_b`` sessions for an isolated or staging stack.

    Priority:
    0. Explicit ``role_credentials`` (headers/cookies or login credentials) for both
       ``managed_stack`` and ``external_staging``.
    1. Disposable MySQL (RuoYi or generic schema) / PostgreSQL (generic schema) auth
       seeding (for isolated ManagedLiveStack only).
    2. Bounded read-only workspace seed/fixture inspection (``data.sql``,
       ``seed.sql``, ``init.sql``, ``seed.js``, ``seed.py``, etc.) to detect
       demo/dev accounts and authenticate via real HTTP login requests (never
       executed when ``mode == 'external_staging'``).
    3. Generic HTTP registration + login route discovery from ``route_matrix``
       across flat JSON, nested ``{"user": {...}}`` JSON, and form-urlencoded.

    All explicit/discovered/generated passwords, cookies, and tokens are registered
    for redaction and are never exposed in ``to_public_dict()`` or notes.
    """
    jar = MultiRoleSessionJar()
    run_tag = secrets.token_hex(3)
    creds: dict[str, tuple[str, str]] = {}
    for role in ("admin", "user_a", "user_b"):
        uname = f"sl_{role}_{run_tag}"
        pw = secrets.token_urlsafe(12)
        creds[role] = (uname, pw)
        jar.add_redaction_secret(pw)

    blueprint = getattr(stack, "blueprint", None)
    is_ruoyi = bool(getattr(blueprint, "is_ruoyi", False))
    db_name = str(getattr(blueprint, "db_name", "app") or "app")
    if truth_table is not None:
        frameworks = _extract_truth_frameworks(truth_table)
        if "shiro" in frameworks and getattr(blueprint, "language", "") == "java":
            is_ruoyi = is_ruoyi or "ruoyi" in str(getattr(blueprint, "framework", "")).lower()

    is_external = _is_external_staging_stack(stack)
    login_paths = _extract_auth_paths(
        route_matrix,
        defaults=_DEFAULT_LOGIN_PATHS,
        tokens=_LOGIN_ROUTE_TOKENS,
    )
    discovered_login_paths = frozenset(
        _extract_auth_paths(
            route_matrix,
            defaults=(),
            tokens=_LOGIN_ROUTE_TOKENS,
            expand_unprefixed=False,
        )
    )

    # Priority 0: explicit role_credentials (applies to both managed_stack and external_staging).
    explicit_failed_roles: set[str] = set()
    if isinstance(role_credentials, Mapping):
        for role in ("admin", "user_a", "user_b"):
            spec = _normalize_role_credential_spec(role_credentials.get(role))
            if spec is None:
                continue
            if spec["password"]:
                jar.add_redaction_secret(spec["password"])
            for cv in spec["cookies"].values():
                jar.add_redaction_secret(cv)
            for hk, hv in spec["headers"].items():
                if _SENSITIVE_HEADER_RE.search(hk):
                    jar.add_redaction_secret(hv)
                    match = _AUTH_SCHEME_RE.match(hv.strip())
                    if match:
                        jar.add_redaction_secret(match.group(2).strip())

            ident = spec["username"] or spec["email"]
            if spec["headers"] or spec["cookies"]:
                jar.set_session(
                    role,
                    headers=spec["headers"] or None,
                    cookies=spec["cookies"] or None,
                    username=ident,
                )
                jar.notes.append(
                    f"Configured role '{role}' via explicit role_credentials headers/cookies"
                )
            elif ident and spec["password"]:
                headers, cookies, login_uid, recipe = _attempt_http_login_with_recipe(
                    stack,
                    login_paths,
                    username=spec["username"],
                    email=spec["email"],
                    password=spec["password"],
                    is_ruoyi=is_ruoyi,
                    discovered_paths=discovered_login_paths,
                )
                if headers or cookies:
                    jar.set_session(
                        role,
                        headers=headers,
                        cookies=cookies,
                        user_id=login_uid,
                        username=ident,
                    )
                    if recipe is not None:
                        jar.record_login_recipe(
                            role,
                            method=recipe["method"],
                            path=recipe["path"],
                            body=recipe["body"],
                            headers=recipe["headers"],
                            content_type=recipe["content_type"],
                            username=recipe["username"],
                        )
                    jar.notes.append(f"Authenticated role '{role}' via explicit role_credentials")
                else:
                    explicit_failed_roles.add(role)
                    jar.notes.append(f"Explicit role_credentials login failed for role '{role}'")

    seeded_user_ids: dict[str, str | int] = {}
    seed_accounts_found: list[_SeedAccount] = []
    if is_external:
        jar.notes.append(
            "External staging target: disposable DB seeding and workspace seed inspection disabled"
        )
    else:
        raw_root = (
            project_root
            if project_root is not None
            else (getattr(stack, "_project_root", None) or getattr(stack, "project_root", None))
        )

        def _apply_preseeded_sessions(sessions_map: Mapping[str, Any]) -> None:
            for role in ("admin", "user_a", "user_b"):
                if jar.get_session(role) is not None:
                    continue
                spec = sessions_map.get(role)
                if not isinstance(spec, Mapping):
                    continue
                p_headers = (
                    {
                        str(k): str(v)
                        for k, v in spec["headers"].items()
                        if str(k).strip() and str(v)
                    }
                    if isinstance(spec.get("headers"), Mapping)
                    else {}
                )
                p_cookies = (
                    {
                        str(k): str(v)
                        for k, v in spec["cookies"].items()
                        if str(k).strip() and str(v)
                    }
                    if isinstance(spec.get("cookies"), Mapping)
                    else {}
                )
                if not p_headers and not p_cookies:
                    continue
                for sec in spec.get("secrets") or ():
                    if isinstance(sec, str) and sec:
                        jar.add_redaction_secret(sec)
                for hk, hv in p_headers.items():
                    jar.add_redaction_secret(hv)
                    if _SENSITIVE_HEADER_RE.search(hk):
                        match = _AUTH_SCHEME_RE.match(hv.strip())
                        if match:
                            jar.add_redaction_secret(match.group(2).strip())
                for cv in p_cookies.values():
                    jar.add_redaction_secret(cv)
                jar.set_session(
                    role,
                    headers=p_headers or None,
                    cookies=p_cookies or None,
                    user_id=spec.get("user_id"),
                    username=spec.get("username"),
                )
                jar.notes.append(
                    f"Authenticated role '{role}' via disposable SQL session bootstrap"
                )

        if seed_accounts:
            preseeded = (
                preseeded_sessions
                if isinstance(preseeded_sessions, Mapping) and preseeded_sessions
                else getattr(stack, "preseeded_sessions", None)
            )
            if isinstance(preseeded, Mapping) and preseeded:
                _apply_preseeded_sessions(preseeded)

            unfilled_creds = {
                role: pair for role, pair in creds.items() if jar.get_session(role) is None
            }
            db_kind, db_container = _find_managed_db_container(stack)
            db_password = str(getattr(stack, "_db_password", "") or "")
            if db_kind == "mysql" and db_container is not None and db_password and unfilled_creds:
                mysql_ids, mysql_notes = _seed_ruoyi_mysql_accounts(
                    db_container, db_name, db_password, unfilled_creds
                )
                seeded_user_ids.update(mysql_ids)
                jar.notes.extend(mysql_notes)
                if not mysql_ids:
                    generic_ids, generic_notes = _seed_generic_sql_accounts(
                        "mysql", db_container, db_name, db_password, unfilled_creds
                    )
                    seeded_user_ids.update(generic_ids)
                    jar.notes.extend(generic_notes)
                    if not generic_ids:
                        sess_map, sess_notes = _seed_generic_sql_sessions(
                            "mysql", db_container, db_name, db_password, project_root=raw_root
                        )
                        jar.notes.extend(sess_notes)
                        if sess_map:
                            _apply_preseeded_sessions(sess_map)
            elif (
                db_kind == "postgres"
                and db_container is not None
                and db_password
                and unfilled_creds
            ):
                pg_ids, pg_notes = _seed_generic_sql_accounts(
                    "postgres", db_container, db_name, db_password, unfilled_creds
                )
                seeded_user_ids.update(pg_ids)
                jar.notes.extend(pg_notes)
                if not pg_ids:
                    sess_map, sess_notes = _seed_generic_sql_sessions(
                        "postgres", db_container, db_name, db_password, project_root=raw_root
                    )
                    jar.notes.extend(sess_notes)
                    if sess_map:
                        _apply_preseeded_sessions(sess_map)
            elif db_kind == "postgres" and unfilled_creds:
                jar.notes.append(
                    "No supported disposable PostgreSQL auth schema configured; attempting HTTP/seed bootstrap"
                )
        if raw_root is not None:
            seed_accounts_found, scanned_files = _discover_seed_accounts(Path(raw_root))
            for acc in seed_accounts_found:
                jar.add_redaction_secret(acc.password)
            if scanned_files:
                jar.notes.append(
                    f"Detected {len(seed_accounts_found)} candidate seed account(s) from "
                    f"{len(scanned_files)} read-only fixture file(s)"
                )

    register_paths = _extract_auth_paths(
        route_matrix,
        defaults=_DEFAULT_REGISTER_PATHS,
        tokens=_REGISTER_ROUTE_TOKENS,
        extra_paired_register_from_logins=login_paths,
        max_paths=16,
    )

    admin_candidates = [a for a in seed_accounts_found if a.role_hint == "admin"][:3]
    user_candidates = [a for a in seed_accounts_found if a.role_hint == "user"][:6]
    used_seed_keys: set[tuple[str, str]] = set()

    def _try_seed_login_for_role(role: str, candidates: Sequence[_SeedAccount]) -> bool:
        for acc in candidates:
            key = ((acc.username or "").lower(), (acc.email or "").lower())
            if key in used_seed_keys:
                continue
            headers, cookies, login_uid, recipe = _attempt_http_login_with_recipe(
                stack,
                login_paths,
                username=acc.username,
                email=acc.email,
                password=acc.password,
                is_ruoyi=is_ruoyi,
                discovered_paths=discovered_login_paths,
            )
            if headers or cookies:
                used_seed_keys.add(key)
                jar.set_session(
                    role,
                    headers=headers,
                    cookies=cookies,
                    user_id=login_uid,
                    username=acc.username or acc.email,
                )
                if recipe is not None:
                    jar.record_login_recipe(
                        role,
                        method=recipe["method"],
                        path=recipe["path"],
                        body=recipe["body"],
                        headers=recipe["headers"],
                        content_type=recipe["content_type"],
                        username=recipe["username"],
                    )
                jar.notes.append(
                    f"Authenticated role '{role}' via workspace seed fixture ({acc.source_file})"
                )
                return True
        return False

    for role in ("admin", "user_a", "user_b"):
        if jar.get_session(role) is not None:
            continue
        username, password = creds[role]
        uid: str | int | None = seeded_user_ids.get(role)

        # 1. If DB-seeded inside disposable MySQL/PostgreSQL, log in directly with ephemeral creds.
        if role in seeded_user_ids:
            headers, cookies, login_uid, recipe = _attempt_http_login_with_recipe(
                stack,
                login_paths,
                username=username,
                email=None,
                password=password,
                is_ruoyi=is_ruoyi,
                discovered_paths=discovered_login_paths,
            )
            if headers or cookies:
                jar.set_session(
                    role,
                    headers=headers,
                    cookies=cookies,
                    user_id=login_uid if login_uid is not None else uid,
                    username=username,
                )
                if recipe is not None:
                    jar.record_login_recipe(
                        role,
                        method=recipe["method"],
                        path=recipe["path"],
                        body=recipe["body"],
                        headers=recipe["headers"],
                        content_type=recipe["content_type"],
                        username=recipe["username"],
                    )
                continue

        # 2. Try read-only workspace seed accounts (isolated ManagedLiveStack only).
        if not is_external:
            pool = admin_candidates if role == "admin" else user_candidates
            if pool and _try_seed_login_for_role(role, pool):
                continue

        # 3. For non-admin roles on isolated stacks, try HTTP registration + login.
        if not is_external and seed_accounts and role not in seeded_user_ids and role != "admin":
            reg_ok, reg_uid, reg_headers, reg_cookies = _attempt_http_register(
                stack, register_paths, username, password
            )
            if reg_ok:
                if uid is None:
                    uid = reg_uid
                if reg_headers or reg_cookies:
                    jar.set_session(
                        role,
                        headers=reg_headers,
                        cookies=reg_cookies,
                        user_id=uid,
                        username=username,
                    )
                    jar.notes.append(f"Provisioned role '{role}' via HTTP registration")
                    continue
                headers, cookies, login_uid, recipe = _attempt_http_login_with_recipe(
                    stack,
                    login_paths,
                    username=username,
                    email=f"{username}@shadowlens.invalid",
                    password=password,
                    is_ruoyi=is_ruoyi,
                    discovered_paths=discovered_login_paths,
                )
                if headers or cookies:
                    jar.set_session(
                        role,
                        headers=headers,
                        cookies=cookies,
                        user_id=login_uid if login_uid is not None else uid,
                        username=username,
                    )
                    if recipe is not None:
                        jar.record_login_recipe(
                            role,
                            method=recipe["method"],
                            path=recipe["path"],
                            body=recipe["body"],
                            headers=recipe["headers"],
                            content_type=recipe["content_type"],
                            username=recipe["username"],
                        )
                    jar.notes.append(f"Provisioned role '{role}' via HTTP register + login")
                    continue

        reason = (
            "Explicit role_credentials login failed"
            if role in explicit_failed_roles and is_external
            else (
                "DB-seeded account login failed or unsupported login protocol"
                if role in seeded_user_ids
                else (
                    "External staging target: DB seeding and workspace seed inspection disabled"
                    if is_external
                    else "No supported DB auth schema, workspace seed login, or HTTP /register + /login succeeded"
                )
            )
        )
        jar.skipped_roles[role] = reason
        jar.notes.append(f"Skipped role '{role}': {reason}")

    return jar


__all__ = [
    "STANDARD_ROLES",
    "LoopBoundStackAdapter",
    "MultiRoleSessionJar",
    "extract_confirmed_authz_direct_pass",
    "probe_live_authz_matrix",
    "provision_multirole_sessions",
]
