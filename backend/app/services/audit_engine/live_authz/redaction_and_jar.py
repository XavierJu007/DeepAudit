"""Constants, secret redaction helpers, and MultiRoleSessionJar."""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from app.utils.redaction import redact_secrets

from . import _la_attr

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
            out = out.replace(secret, _la_attr('_REDACTED', _REDACTED))
        encoded = _la_attr('urllib', urllib).parse.quote(secret, safe='')
        if len(encoded) >= 6 and encoded != secret and (encoded in out):
            out = out.replace(encoded, _la_attr('_REDACTED', _REDACTED))
    return out


def _redact_text(text: str, secret_values: Sequence[str]=()) -> str:
    if not text:
        return ''
    out = _la_attr('_scrub_secret_literals', _scrub_secret_literals)(str(text), secret_values)
    out = _la_attr('_SENSITIVE_KV_TEXT_RE', _SENSITIVE_KV_TEXT_RE).sub(lambda m: m.group(0) if _la_attr('_ALREADY_REDACTED_VALUE_RE', _ALREADY_REDACTED_VALUE_RE).match(m.group(2)) else f"{m.group(1)}{_la_attr('_REDACTED', _REDACTED)}", out)
    out = _la_attr('_REDACTED_LEN_NORM_RE', _REDACTED_LEN_NORM_RE).sub(lambda m: f"{m.group('scheme')} {_la_attr('_REDACTED', _REDACTED)}" if m.group('scheme') else _la_attr('_REDACTED', _REDACTED), out)
    redacted: str = _la_attr('redact_secrets', redact_secrets)(out)
    return redacted


def _redact_cookie_header(value: str, *, is_set_cookie: bool=False) -> str:
    raw = str(value or '')
    if not raw:
        return ''
    parts = [p.strip() for p in raw.split(';')]
    cleaned: list[str] = []
    for idx, part in enumerate(parts):
        if not part:
            continue
        if '=' not in part:
            cleaned.append(part)
            continue
        name, _ = part.split('=', 1)
        if is_set_cookie and idx > 0 and (name.strip().lower() in _la_attr('_COOKIE_ATTR_NAMES', _COOKIE_ATTR_NAMES)):
            cleaned.append(part)
        else:
            cleaned.append(f"{name.strip()}={_la_attr('_REDACTED', _REDACTED)}")
    return '; '.join(cleaned)


def _redact_headers(headers: Mapping[str, Any] | None, secret_values: Sequence[str]=()) -> dict[str, Any]:
    if not headers:
        return {}
    out: dict[str, Any] = {}
    for k, v in headers.items():
        ks = str(k)
        kl = ks.lower()
        if kl == 'cookie':
            out[ks] = _la_attr('_redact_cookie_header', _redact_cookie_header)(str(v), is_set_cookie=False)
        elif kl == 'set-cookie':
            if isinstance(v, list):
                out[ks] = [_la_attr('_redact_cookie_header', _redact_cookie_header)(str(item), is_set_cookie=True) for item in v]
            else:
                out[ks] = _la_attr('_redact_cookie_header', _redact_cookie_header)(str(v), is_set_cookie=True)
        elif _la_attr('_SENSITIVE_HEADER_RE', _SENSITIVE_HEADER_RE).search(ks):
            out[ks] = [_la_attr('_REDACTED', _REDACTED) for _ in v] if isinstance(v, list) else _la_attr('_REDACTED', _REDACTED)
        elif isinstance(v, list):
            out[ks] = [_la_attr('_redact_text', _redact_text)(str(item), secret_values) for item in v]
        else:
            out[ks] = _la_attr('_redact_text', _redact_text)(str(v), secret_values)
    return out


def _redact_obj(obj: Any, secret_values: Sequence[str]=()) -> Any:
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            kl = ks.lower()
            if kl == 'cookie':
                out[ks] = _la_attr('_redact_cookie_header', _redact_cookie_header)(str(v), is_set_cookie=False)
            elif kl == 'set-cookie':
                if isinstance(v, list):
                    out[ks] = [_la_attr('_redact_cookie_header', _redact_cookie_header)(str(item), is_set_cookie=True) for item in v]
                else:
                    out[ks] = _la_attr('_redact_cookie_header', _redact_cookie_header)(str(v), is_set_cookie=True)
            elif _la_attr('_SENSITIVE_KEY_RE', _SENSITIVE_KEY_RE).search(ks):
                out[ks] = _la_attr('_REDACTED', _REDACTED)
            else:
                out[ks] = _la_attr('_redact_obj', _redact_obj)(v, secret_values)
        return out
    if isinstance(obj, list):
        return [_la_attr('_redact_obj', _redact_obj)(item, secret_values) for item in obj]
    if isinstance(obj, str):
        return _la_attr('_redact_text', _redact_text)(obj, secret_values)
    return obj


def _redact_body_preview(body_preview: str, secret_values: Sequence[str]=()) -> str:
    raw = str(body_preview or '')[:_la_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS)]
    if not raw:
        return ''
    stripped = raw.strip()
    if stripped.startswith(('{', '[')):
        try:
            parsed = _la_attr('json', json).loads(stripped)
            redacted = _la_attr('_redact_obj', _redact_obj)(parsed, secret_values)
            preview: str = _la_attr('_redact_text', _redact_text)(_la_attr('json', json).dumps(redacted, ensure_ascii=False), secret_values)[:_la_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS)]
            return preview
        except ValueError:
            pass
    fallback: str = _la_attr('_redact_text', _redact_text)(raw, secret_values)[:_la_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS)]
    return fallback


@dataclass
class MultiRoleSessionJar:
    """In-memory multi-role HTTP session store with strict redacted serialization."""
    notes: list[str] = field(default_factory=list)
    skipped_roles: dict[str, str] = field(default_factory=dict)
    _sessions: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)
    _extra_secrets: set[str] = field(default_factory=set, repr=False)
    _login_recipes: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)

    def __repr__(self) -> str:
        return f'MultiRoleSessionJar(roles={self.available_roles()!r}, skipped_roles={sorted(self.skipped_roles)!r})'

    @staticmethod
    def _normalize_role(role: str) -> str:
        key = str(role or '').strip().lower()
        if not _la_attr('_ROLE_NAME_RE', _ROLE_NAME_RE).match(key):
            raise ValueError(f'Invalid role name: {role!r}')
        return key

    def set_session(self, role: str, *, headers: Mapping[str, str] | None=None, cookies: Mapping[str, str] | None=None, user_id: str | int | None=None, username: str | None=None) -> None:
        role_key = self._normalize_role(role)
        safe_headers = _la_attr('_validate_header_or_cookie_map', _validate_header_or_cookie_map)(headers, label='headers')
        safe_cookies = _la_attr('_validate_header_or_cookie_map', _validate_header_or_cookie_map)(cookies, label='cookies')
        self._sessions[role_key] = {'headers': safe_headers, 'cookies': safe_cookies, 'user_id': user_id, 'username': str(username) if username is not None else None}
        self.skipped_roles.pop(role_key, None)

    def get_session(self, role: str) -> dict[str, Any] | None:
        """Return a copy of the stored role session (internal transport use only)."""
        role_key = str(role or '').strip().lower()
        sess = self._sessions.get(role_key)
        if sess is None:
            return None
        return {'headers': dict(sess['headers']), 'cookies': dict(sess['cookies']), 'user_id': sess['user_id'], 'username': sess['username']}

    def available_roles(self) -> list[str]:
        present = set(self._sessions)
        ordered = [r for r in _la_attr('STANDARD_ROLES', STANDARD_ROLES) if r in present]
        extras = sorted(present - set(_la_attr('STANDARD_ROLES', STANDARD_ROLES)))
        return ordered + extras

    def as_headers(self, role: str) -> dict[str, str]:
        role_key = str(role or '').strip().lower()
        sess = self._sessions.get(role_key)
        return dict(sess['headers']) if sess is not None else {}

    def as_cookies(self, role: str) -> dict[str, str]:
        role_key = str(role or '').strip().lower()
        sess = self._sessions.get(role_key)
        return dict(sess['cookies']) if sess is not None else {}

    def add_redaction_secret(self, value: str) -> None:
        """Register an ephemeral secret (e.g., generated password) for scrubbing."""
        text = str(value or '')
        if len(text) >= 4:
            self._extra_secrets.add(text)

    def _register_secrets_from_value(self, obj: Any) -> None:
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                if _la_attr('_SENSITIVE_KEY_RE', _SENSITIVE_KEY_RE).search(str(k)):
                    if isinstance(v, str):
                        self.add_redaction_secret(v)
                        match = _la_attr('_AUTH_SCHEME_RE', _AUTH_SCHEME_RE).match(v.strip())
                        if match:
                            self.add_redaction_secret(match.group(2).strip())
                else:
                    self._register_secrets_from_value(v)
        elif isinstance(obj, list):
            for item in obj:
                self._register_secrets_from_value(item)
        elif isinstance(obj, str):
            stripped = obj.strip()
            if stripped.startswith(('{', '[')):
                try:
                    self._register_secrets_from_value(_la_attr('json', json).loads(stripped))
                    return
                except ValueError:
                    pass
            if '=' in stripped and (not stripped.startswith('<')):
                for k, vals in _la_attr('urllib', urllib).parse.parse_qs(stripped, keep_blank_values=False).items():
                    if _la_attr('_SENSITIVE_KEY_RE', _SENSITIVE_KEY_RE).search(k):
                        for val in vals:
                            self.add_redaction_secret(val)

    def record_login_recipe(self, role: str, *, method: str, path: str, body: Any=None, headers: Mapping[str, str] | None=None, content_type: str | None=None, username: str | None=None) -> None:
        """Store an in-memory login request recipe for re-authenticating on fresh stacks."""
        role_key = self._normalize_role(role)
        norm_method = str(method or 'POST').strip().upper()
        if norm_method not in _la_attr('_ALLOWED_METHODS', _ALLOWED_METHODS):
            raise ValueError(f'Invalid login recipe method: {method!r}')
        norm_path = str(path or '').strip()
        if not norm_path or not norm_path.startswith('/') or any(ch in norm_path for ch in ('\r', '\n', '\x00')):
            raise ValueError(f'Invalid login recipe path: {path!r}')
        safe_headers = _la_attr('_validate_header_or_cookie_map', _validate_header_or_cookie_map)(headers, label='headers')
        safe_ct: str | None = None
        if content_type is not None:
            safe_ct = str(content_type).strip()
            if any(ch in safe_ct for ch in ('\r', '\n', '\x00')):
                raise ValueError('Control character forbidden in login recipe content_type')
            if not safe_ct:
                safe_ct = None
        recipe_headers: dict[str, str] = {}
        for hk, hv in safe_headers.items():
            hk_low = hk.lower()
            if hk_low in _la_attr('_RECIPE_STRIPPED_HEADERS', _RECIPE_STRIPPED_HEADERS) or _la_attr('_SENSITIVE_HEADER_RE', _SENSITIVE_HEADER_RE).search(hk):
                if hk_low != 'host':
                    self.add_redaction_secret(hv)
                    match = _la_attr('_AUTH_SCHEME_RE', _AUTH_SCHEME_RE).match(hv.strip())
                    if match:
                        self.add_redaction_secret(match.group(2).strip())
                continue
            recipe_headers[hk] = hv
        if body is not None:
            self._register_secrets_from_value(body)
        self._login_recipes[role_key] = {'method': norm_method, 'path': norm_path, 'body': _la_attr('json', json).loads(_la_attr('json', json).dumps(body)) if isinstance(body, (dict, list)) else body, 'headers': recipe_headers, 'content_type': safe_ct, 'username': str(username) if username is not None else None}

    def get_login_recipes(self) -> dict[str, dict[str, Any]]:
        """Return shallow copies of in-memory login recipes (internal replay only)."""
        out: dict[str, dict[str, Any]] = {}
        for role, recipe in self._login_recipes.items():
            body = recipe['body']
            out[role] = {**recipe, 'headers': dict(recipe['headers']), 'body': _la_attr('json', json).loads(_la_attr('json', json).dumps(body)) if isinstance(body, (dict, list)) else body}
        return out

    def replay_login_recipes(self, stack: Any) -> MultiRoleSessionJar:
        """Replay recorded login recipes against a fresh stack, never reusing stale cookies."""
        fresh_jar: MultiRoleSessionJar = _la_attr('MultiRoleSessionJar', MultiRoleSessionJar)()
        for secret in self._extra_secrets:
            fresh_jar.add_redaction_secret(secret)
        for role, recipe in self._login_recipes.items():
            req_headers = dict(recipe.get('headers') or {})
            ct = recipe.get('content_type')
            if ct and (not any(k.lower() == 'content-type' for k in req_headers)):
                req_headers['Content-Type'] = ct
            from .seed_extraction import _stack_probe_sync as _fallback_stack_probe
            resp = _la_attr('_stack_probe_sync', _fallback_stack_probe)(stack, recipe['method'], recipe['path'], headers=req_headers or None, body=recipe.get('body'), timeout=8.0)
            from .seed_extraction import _extract_login_credentials as _fallback_extract_creds
            headers, cookies, uid = _la_attr('_extract_login_credentials', _fallback_extract_creds)(resp)
            if headers or cookies:
                fresh_jar.set_session(role, headers=headers, cookies=cookies, user_id=uid, username=recipe.get('username'))
                fresh_jar.record_login_recipe(role, method=recipe['method'], path=recipe['path'], body=recipe.get('body'), headers=recipe.get('headers'), content_type=recipe.get('content_type'), username=recipe.get('username'))
                fresh_jar.notes.append(f"Replayed login recipe for role '{role}'")
            else:
                reason = 'Replayed login recipe failed on target stack'
                fresh_jar.skipped_roles[role] = reason
                fresh_jar.notes.append(f"Skipped role '{role}': {reason}")
        return fresh_jar

    def secret_values(self) -> list[str]:
        """Return all secret literals held in memory for redaction scrubbers."""
        found: set[str] = set(self._extra_secrets)
        for sess in self._sessions.values():
            for hv in sess['headers'].values():
                val = str(hv).strip()
                if len(val) >= 4:
                    found.add(val)
                match = _la_attr('_AUTH_SCHEME_RE', _AUTH_SCHEME_RE).match(val)
                if match:
                    token = match.group(2).strip()
                    if len(token) >= 4:
                        found.add(token)
            for cv in sess['cookies'].values():
                val = str(cv).strip()
                if len(val) >= 4:
                    found.add(val)
        return sorted(found, key=len, reverse=True)

    def to_public_dict(self) -> dict[str, Any]:
        """Return strictly redacted session metadata (names and flags only; zero values)."""
        secrets_list = self.secret_values()
        roles = self.available_roles()
        return {'roles': roles, 'sessions': {role: {'header_names': sorted(self._sessions[role]['headers'].keys()), 'cookie_names': sorted(self._sessions[role]['cookies'].keys()), 'has_user_id': self._sessions[role]['user_id'] is not None, 'has_username': bool(self._sessions[role]['username'])} for role in roles}, 'skipped_roles': {k: _la_attr('_redact_text', _redact_text)(v, secrets_list) for k, v in sorted(self.skipped_roles.items())}, 'notes': [_la_attr('_redact_text', _redact_text)(note, secrets_list) for note in self.notes]}
