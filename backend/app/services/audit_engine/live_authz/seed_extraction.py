"""SQL/JS/Python seed discovery, DB account/session seeding, and HTTP auth bootstrap helpers."""

from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import inspect
import json
import os
import re
import secrets
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from . import _la_attr
from .redaction_and_jar import _COOKIE_ATTR_NAMES
from .response_classifiers import (
    _classify_response_guard,
    _extract_routes,
    _header_lower,
    _is_dynamic_path,
    _is_external_staging_transport,
    _normalize_response,
    _run_awaitable_sync,
)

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
    if str(getattr(stack, 'mode', None) or '').strip().lower() == 'external_staging':
        return True
    is_ext: bool = _la_attr('_is_external_staging_transport', _is_external_staging_transport)(stack)
    return is_ext


def _run_coro_sync(awaitable: Any) -> Any:
    return _la_attr('_run_awaitable_sync', _run_awaitable_sync)(awaitable)


class LoopBoundStackAdapter:
    """Expose async ExternalStagingHttpTransport.probe_http synchronously to a worker thread."""
    mode = 'external_staging'
    is_external_staging = True

    def __init__(self, transport: Any, loop: asyncio.AbstractEventLoop) -> None:
        self._transport = transport
        self._loop = loop

    def _probe_http_sync(self, method: str, path: str, *, headers: dict[str, str] | None=None, body: Any=None, timeout: float=8.0) -> Any:
        coro = self._transport.probe_http(method=method, path=path, headers=headers, body=body, timeout=timeout)
        return _la_attr('asyncio', asyncio).run_coroutine_threadsafe(coro, self._loop).result(timeout=timeout + 5.0)


def _stack_probe_sync(stack: Any, method: str, path: str, *, headers: dict[str, str] | None=None, body: Any=None, timeout: float=8.0) -> dict[str, Any]:
    try:
        if hasattr(stack, '_probe_http_sync') and callable(stack._probe_http_sync):
            sync_resp: dict[str, Any] = _la_attr('_normalize_response', _normalize_response)(stack._probe_http_sync(method, path, headers=headers, body=body, timeout=timeout), 0)
            return sync_resp
        if hasattr(stack, 'probe_http') and callable(stack.probe_http):
            res = stack.probe_http(method=method, path=path, headers=headers, body=body, timeout=timeout)
            if _la_attr('inspect', inspect).isawaitable(res):
                res = _la_attr('_run_coro_sync', _run_coro_sync)(res)
            if isinstance(res, Mapping) or hasattr(res, 'status_code'):
                probe_resp: dict[str, Any] = _la_attr('_normalize_response', _normalize_response)(res, 0)
                return probe_resp
            return {'status_code': 0, 'headers': {}, 'set_cookies': [], 'body_preview': '', 'error': 'Invalid probe result'}
        if hasattr(stack, 'request') and callable(stack.request):
            res = stack.request(method, path, headers=headers, json_body=body)
            if _la_attr('inspect', inspect).isawaitable(res):
                res = _la_attr('_run_coro_sync', _run_coro_sync)(res)
            req_resp: dict[str, Any] = _la_attr('_normalize_response', _normalize_response)(res, 0)
            return req_resp
        return {'status_code': 0, 'headers': {}, 'set_cookies': [], 'body_preview': '', 'error': 'Stack provides no HTTP probe method'}
    except Exception as exc:
        return {'status_code': 0, 'headers': {}, 'set_cookies': [], 'body_preview': '', 'error': f'{type(exc).__name__}: {exc}'}


def _extract_auth_paths(route_matrix: Any, *, defaults: tuple[str, ...], tokens: tuple[str, ...], extra_paired_register_from_logins: Sequence[str]=(), expand_unprefixed: bool=True, max_paths: int=16) -> list[str]:
    found: list[str] = []
    expanded: list[str] = []
    routes = _la_attr('_extract_routes', _extract_routes)(route_matrix)
    login_prefixes = {lp.rsplit('/', 1)[0].lower() for lp in extra_paired_register_from_logins if '/' in lp and lp.rsplit('/', 1)[0]}
    paired_candidates: list[str] = []
    for route in routes:
        method = str(route.get('method') or '').strip().upper()
        path = str(route.get('path') or '').strip()
        if method not in {'POST', 'ANY'} or not path.startswith('/'):
            continue
        if _la_attr('_is_dynamic_path', _is_dynamic_path)(path) or any(ch in path for ch in ('{', '<', ':')):
            continue
        norm = path.rstrip('/') or '/'
        if norm == '/':
            continue
        low = norm.lower()
        last_seg = low.rsplit('/', 1)[-1]
        if last_seg in tokens or any(low == f'/{t}' or low.endswith(f'/{t}') for t in tokens):
            if norm not in found:
                found.append(norm)
            if expand_unprefixed and norm.count('/') == 1:
                for prefix in _la_attr('_AUTH_API_PREFIXES', _AUTH_API_PREFIXES):
                    prefixed = f'{prefix}{norm}'
                    if prefixed not in found and prefixed not in expanded:
                        expanded.append(prefixed)
        elif login_prefixes and last_seg == 'users' and (low in login_prefixes):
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
    return found[:max(1, max_paths)]


def _looks_like_password_hash(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    low = s.lower()
    if any(low.startswith(prefix) for prefix in _la_attr('_HASH_PREFIXES', _HASH_PREFIXES)):
        return True
    return bool(_la_attr('_HEX_DIGEST_RE', _HEX_DIGEST_RE).match(s))


def _clean_plaintext_password(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.lower().startswith('{noop}'):
        s = s[6:]
    if len(s) < 3 or len(s) > 128:
        return None
    if any(ch in s for ch in ('\r', '\n', '\x00')):
        return None
    if _la_attr('_looks_like_password_hash', _looks_like_password_hash)(s):
        return None
    return s


def _classify_role_hint(*, role_val: str | None=None, admin_flag: bool | None=None, username: str | None=None, email: str | None=None) -> tuple[Literal['admin', 'user'], bool]:
    if admin_flag is True:
        return ('admin', True)
    if isinstance(role_val, str) and role_val.strip():
        rv = role_val.strip()
        if _la_attr('_ADMIN_HINT_RE', _ADMIN_HINT_RE).search(rv):
            return ('admin', True)
        if _la_attr('_USER_HINT_RE', _USER_HINT_RE).search(rv):
            return ('user', True)
    if admin_flag is False:
        return ('user', True)
    for hint_text in (username, email):
        if isinstance(hint_text, str) and _la_attr('_ADMIN_HINT_RE', _ADMIN_HINT_RE).search(hint_text):
            return ('admin', False)
    return ('user', False)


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
    cleaned = _la_attr('_strip_sql_comments', _strip_sql_comments)(content)
    for match in _la_attr('_SQL_INSERT_RE', _SQL_INSERT_RE).finditer(cleaned):
        raw_table = match.group(1).strip().strip('"`[]')
        table = raw_table.rsplit('.', 1)[-1].strip('"`[]')
        if not _la_attr('_SEED_USER_TABLE_RE', _SEED_USER_TABLE_RE).search(table):
            continue
        cols = [c.strip().strip('"`[]').lower() for c in match.group(2).split(',')]
        for row in _la_attr('_split_sql_values_tuples', _split_sql_values_tuples)(cleaned, match.end()):
            if len(row) != len(cols):
                continue
            row_map = dict(zip(cols, row, strict=True))
            username = next((row_map[k] for k in ('username', 'user_name', 'login', 'login_name', 'uname') if row_map.get(k)), None)
            email = next((row_map[k] for k in ('email', 'e_mail', 'mail') if row_map.get(k)), None)
            if not username and (not email):
                continue
            raw_pw = next((row_map[k] for k in ('password', 'passwd', 'pwd', 'pass', 'password_hash') if row_map.get(k)), None)
            password = _la_attr('_clean_plaintext_password', _clean_plaintext_password)(raw_pw)
            if not password:
                continue
            role_val = next((row_map[k] for k in ('role', 'roles', 'role_name', 'role_key', 'user_role', 'authority', 'authorities', 'type', 'user_type', 'scope') if row_map.get(k)), None)
            admin_flag: bool | None = None
            for flag_col in ('is_admin', 'is_superuser', 'admin'):
                fv = row_map.get(flag_col)
                if fv is not None:
                    fl = fv.strip().lower()
                    if fl in {'true', '1'}:
                        admin_flag = True
                        break
                    if fl in {'false', '0'}:
                        admin_flag = False
            role_hint, role_from_field = _la_attr('_classify_role_hint', _classify_role_hint)(role_val=role_val, admin_flag=admin_flag, username=username, email=email)
            accounts.append(_la_attr('_SeedAccount', _SeedAccount)(username=username, email=email, password=password, role_hint=role_hint, role_from_field=role_from_field, source_file=rel_path))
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
    cleaned = _la_attr('_strip_balanced_outer_parens', _strip_balanced_outer_parens)(_la_attr('_strip_js_line_comment', _strip_js_line_comment)(expr))
    if not cleaned:
        return None
    branches = _la_attr('_split_js_fallback_branches', _split_js_fallback_branches)(cleaned)
    if len(branches) > 1:
        for branch in branches:
            resolved: str | None = _la_attr('_resolve_js_literal_expr', _resolve_js_literal_expr)(branch, str_consts)
            if resolved:
                return resolved
        return None
    lit = _la_attr('_JS_QUOTED_LITERAL_RE', _JS_QUOTED_LITERAL_RE).match(cleaned)
    if lit:
        val = _la_attr('_unescape_js_literal', _unescape_js_literal)(lit.group(2), lit.group(1))
        return val if val else None
    if _la_attr('_JS_IDENT_RE', _JS_IDENT_RE).match(cleaned) and cleaned in str_consts:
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
    for m in _la_attr('_JS_VAR_DECL_RE', _JS_VAR_DECL_RE).finditer(content):
        resolved = _la_attr('_resolve_js_literal_expr', _resolve_js_literal_expr)(m.group(2), str_consts)
        if resolved is not None:
            str_consts[m.group(1)] = resolved
    for obj_match in _la_attr('_JS_OBJ_RE', _JS_OBJ_RE).finditer(content):
        body = obj_match.group(1)
        fields: dict[str, str] = {}
        for km in _la_attr('_JS_KV_STR_RE', _JS_KV_STR_RE).finditer(body):
            fields[km.group(1).lower()] = km.group(3)
        for vm in _la_attr('_JS_KV_VAR_RE', _JS_KV_VAR_RE).finditer(body):
            k = vm.group(1).lower()
            if k not in fields and vm.group(2) in str_consts:
                fields[k] = str_consts[vm.group(2)]
        raw_pw = fields.get('password') or fields.get('passwd') or fields.get('pwd')
        if not raw_pw:
            hm = _la_attr('_JS_KV_HASH_CALL_PREFIX_RE', _JS_KV_HASH_CALL_PREFIX_RE).search(body)
            if hm:
                raw_pw = _la_attr('_resolve_js_literal_expr', _resolve_js_literal_expr)(_la_attr('_extract_first_js_call_arg', _extract_first_js_call_arg)(body, hm.end()), str_consts)
        if not raw_pw:
            em = _la_attr('_JS_KV_PW_EXPR_RE', _JS_KV_PW_EXPR_RE).search(body)
            if em:
                raw_pw = _la_attr('_resolve_js_literal_expr', _resolve_js_literal_expr)(em.group(1), str_consts)
        password = _la_attr('_clean_plaintext_password', _clean_plaintext_password)(raw_pw)
        if not password:
            continue
        username = next((fields[k] for k in ('username', 'user_name', 'login', 'login_name') if fields.get(k)), None)
        email = fields.get('email') or fields.get('mail')
        if not username and (not email):
            continue
        role_val = next((fields[k] for k in ('role', 'roles', 'role_name', 'rolename', 'role_key', 'user_role', 'userrole', 'authority', 'type') if fields.get(k)), None)
        admin_flag: bool | None = None
        bm = _la_attr('_JS_KV_BOOL_ADMIN_RE', _JS_KV_BOOL_ADMIN_RE).search(body)
        if bm:
            admin_flag = bm.group(1).lower() in {'true', '1'}
        role_hint, role_from_field = _la_attr('_classify_role_hint', _classify_role_hint)(role_val=role_val, admin_flag=admin_flag, username=username, email=email)
        accounts.append(_la_attr('_SeedAccount', _SeedAccount)(username=username, email=email, password=password, role_hint=role_hint, role_from_field=role_from_field, source_file=rel_path))
    return accounts


def _resolve_py_str(node: ast.AST, str_vars: Mapping[str, str], *, allow_hash_call: bool=False) -> str | None:
    if isinstance(node, _la_attr('ast', ast).Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, _la_attr('ast', ast).Constant) and isinstance(node.value, (bytes, bytearray)) and allow_hash_call:
        return node.value.decode('utf-8', errors='ignore')
    if isinstance(node, _la_attr('ast', ast).Name) and node.id in str_vars:
        return str_vars[node.id]
    if allow_hash_call and isinstance(node, _la_attr('ast', ast).Call):
        fn_name = ''
        if isinstance(node.func, _la_attr('ast', ast).Name):
            fn_name = node.func.id.lower()
        elif isinstance(node.func, _la_attr('ast', ast).Attribute):
            fn_name = node.func.attr.lower()
        if fn_name in _la_attr('_PY_HASH_CALL_NAMES', _PY_HASH_CALL_NAMES) and node.args:
            py_str: str | None = _la_attr('_resolve_py_str', _resolve_py_str)(node.args[0], str_vars, allow_hash_call=True)
            return py_str
    return None


def _account_from_py_pairs(pairs: Mapping[str, ast.AST], str_vars: Mapping[str, str], rel_path: str) -> _SeedAccount | None:
    lowered = {k.lower(): v for k, v in pairs.items()}
    username = next((_la_attr('_resolve_py_str', _resolve_py_str)(lowered[k], str_vars) for k in ('username', 'user_name', 'login', 'login_name') if k in lowered), None)
    email = next((_la_attr('_resolve_py_str', _resolve_py_str)(lowered[k], str_vars) for k in ('email', 'mail') if k in lowered), None)
    if not username and (not email):
        return None
    raw_pw = next((_la_attr('_resolve_py_str', _resolve_py_str)(lowered[k], str_vars, allow_hash_call=True) for k in ('password', 'passwd', 'pwd', 'password_hash') if k in lowered), None)
    password = _la_attr('_clean_plaintext_password', _clean_plaintext_password)(raw_pw)
    if not password:
        return None
    role_val = next((_la_attr('_resolve_py_str', _resolve_py_str)(lowered[k], str_vars) for k in ('role', 'roles', 'role_name', 'role_key', 'user_role', 'authority', 'type') if k in lowered), None)
    admin_flag: bool | None = None
    for flag_key in ('is_admin', 'is_superuser', 'admin'):
        node = lowered.get(flag_key)
        if isinstance(node, _la_attr('ast', ast).Constant) and isinstance(node.value, bool):
            admin_flag = node.value
            break
    role_hint, role_from_field = _la_attr('_classify_role_hint', _classify_role_hint)(role_val=role_val, admin_flag=admin_flag, username=username, email=email)
    account: _SeedAccount = _la_attr('_SeedAccount', _SeedAccount)(username=username, email=email, password=password, role_hint=role_hint, role_from_field=role_from_field, source_file=rel_path)
    return account


def _parse_py_seed_accounts(content: str, rel_path: str) -> list[_SeedAccount]:
    try:
        tree = _la_attr('ast', ast).parse(content)
    except SyntaxError:
        return []
    str_vars: dict[str, str] = {}
    for node in _la_attr('ast', ast).walk(tree):
        if isinstance(node, _la_attr('ast', ast).Assign) and isinstance(node.value, _la_attr('ast', ast).Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if isinstance(target, _la_attr('ast', ast).Name):
                    str_vars[target.id] = node.value.value
    accounts: list[_SeedAccount] = []
    for node in _la_attr('ast', ast).walk(tree):
        if isinstance(node, _la_attr('ast', ast).Dict):
            pairs: dict[str, ast.AST] = {}
            for k, v in zip(node.keys, node.values, strict=False):
                if isinstance(k, _la_attr('ast', ast).Constant) and isinstance(k.value, str):
                    pairs[k.value] = v
            acc = _la_attr('_account_from_py_pairs', _account_from_py_pairs)(pairs, str_vars, rel_path)
            if acc is not None:
                accounts.append(acc)
        elif isinstance(node, _la_attr('ast', ast).Call) and node.keywords:
            kw_pairs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            acc = _la_attr('_account_from_py_pairs', _account_from_py_pairs)(kw_pairs, str_vars, rel_path)
            if acc is not None:
                accounts.append(acc)
    return accounts


def _is_candidate_seed_file(filename: str) -> bool:
    low = filename.lower()
    if low == '__init__.py':
        return False
    if low in _la_attr('_SEED_SQL_NAMES', _SEED_SQL_NAMES) or low in _la_attr('_SEED_CODE_NAMES', _SEED_CODE_NAMES):
        return True
    return bool(_la_attr('_SEED_SQL_RE', _SEED_SQL_RE).match(low) or _la_attr('_SEED_CODE_RE', _SEED_CODE_RE).match(low))


def _discover_seed_accounts(project_root: Path | None) -> tuple[list[_SeedAccount], list[str]]:
    """Bounded read-only workspace seed inspection for isolated ManagedLiveStack only."""
    if project_root is None:
        return ([], [])
    try:
        root = Path(project_root).resolve(strict=True)
    except OSError:
        return ([], [])
    if not root.is_dir():
        return ([], [])
    candidate_files: list[tuple[str, Path]] = []
    for folder, dirs, files in _la_attr('os', os).walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _la_attr('_SEED_SKIP_DIRS', _SEED_SKIP_DIRS) and (not d.startswith('.')))
        rel_dir = Path(folder).relative_to(root)
        if len(rel_dir.parts) > _la_attr('_SEED_MAX_DEPTH', _SEED_MAX_DEPTH):
            dirs[:] = []
            continue
        for fname in sorted(files):
            if not _la_attr('_is_candidate_seed_file', _is_candidate_seed_file)(fname):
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
            if len(candidate_files) >= _la_attr('_SEED_MAX_FILES', _SEED_MAX_FILES):
                break
        if len(candidate_files) >= _la_attr('_SEED_MAX_FILES', _SEED_MAX_FILES):
            break
    accounts: list[_SeedAccount] = []
    seen_keys: set[tuple[str, str, str]] = set()
    scanned_files: list[str] = []
    for rel, path in candidate_files:
        try:
            with path.open('rb') as fh:
                raw = fh.read(_la_attr('_SEED_MAX_BYTES', _SEED_MAX_BYTES))
        except OSError:
            continue
        if b'\x00' in raw[:4096]:
            continue
        text = raw.decode('utf-8', errors='replace')
        low = path.name.lower()
        parsed: list[_SeedAccount]
        if low.endswith('.sql'):
            parsed = _la_attr('_parse_sql_seed_accounts', _parse_sql_seed_accounts)(text, rel)
        elif low.endswith('.py'):
            parsed = _la_attr('_parse_py_seed_accounts', _parse_py_seed_accounts)(text, rel)
        else:
            parsed = _la_attr('_parse_js_seed_accounts', _parse_js_seed_accounts)(text, rel)
        if parsed:
            scanned_files.append(rel)
        for acc in parsed:
            dedupe_key = ((acc.username or '').lower(), (acc.email or '').lower(), acc.role_hint)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            accounts.append(acc)
    accounts.sort(key=lambda a: (0 if a.role_from_field else 1, a.source_file))
    return (accounts, scanned_files)


def _find_managed_db_container(stack: Any) -> tuple[str | None, Any | None]:
    if _la_attr('_is_external_staging_stack', _is_external_staging_stack)(stack):
        return (None, None)
    containers = getattr(stack, '_containers', None) or []
    for container in containers:
        attrs = getattr(container, 'attrs', None) or {}
        labels = (attrs.get('Config') or {}).get('Labels') or attrs.get('Labels') or {}
        if labels.get('shadowlens.managed') != 'true':
            continue
        role = str(labels.get('shadowlens.role') or '').lower()
        if role in {'mysql', 'postgres'}:
            return (role, container)
    return (None, None)


def _exec_mysql_sql_b64(container: Any, db_name: str, db_password: str, sql: str) -> tuple[int, str, str]:
    safe_db = db_name if _la_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(db_name) else 'app'
    sql_b64 = _la_attr('base64', base64).b64encode(sql.encode('utf-8')).decode('ascii')
    res = container.exec_run(['sh', '-ec', 'printf %s "$SL_SQL_B64" | base64 -d | mysql -N -B --protocol=TCP -h 127.0.0.1 -uroot "$SL_DB_NAME"'], environment={'MYSQL_PWD': db_password, 'SL_SQL_B64': sql_b64, 'SL_DB_NAME': safe_db}, demux=True)
    raw = res.output if isinstance(res.output, tuple) else (res.output, b'')
    stdout = (raw[0] or b'').decode('utf-8', errors='replace').strip()
    stderr = (raw[1] or b'').decode('utf-8', errors='replace').strip()
    return (int(res.exit_code), stdout, stderr)


def _seed_ruoyi_mysql_accounts(container: Any, db_name: str, db_password: str, creds: Mapping[str, tuple[str, str]]) -> tuple[dict[str, str], list[str]]:
    """Seed ephemeral RuoYi ``sys_user`` + ``sys_user_role`` accounts inside a disposable MySQL container."""
    notes: list[str] = []
    rc, tables_out, _ = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, 'SHOW TABLES;')
    if rc != 0:
        notes.append('Disposable MySQL table inspection failed; skipping DB seeding')
        return ({}, notes)
    tables = {line.strip().lower() for line in tables_out.splitlines() if line.strip()}
    if not {'sys_user', 'sys_user_role'}.issubset(tables):
        notes.append('No supported RuoYi auth schema (sys_user/sys_user_role) in disposable MySQL')
        return ({}, notes)
    admin_role_id = '1'
    common_role_id = '2'
    if 'sys_role' in tables:
        rc_r, roles_out, _ = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, 'SELECT role_id, role_key FROM sys_role;')
        if rc_r == 0:
            for line in roles_out.splitlines():
                parts = line.split('\t')
                if len(parts) >= 2 and parts[0].strip().isdigit():
                    rid, rkey = (parts[0].strip(), parts[1].strip().lower())
                    if rkey == 'admin':
                        admin_role_id = rid
                    elif rkey in {'common', 'user', 'member'}:
                        common_role_id = rid
    lowpriv_role_id = common_role_id
    if {'sys_role_menu', 'sys_menu'}.issubset(tables) and admin_role_id.isdigit():
        rc_cnt, cnt_out, _ = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, f'SELECT COUNT(*) FROM sys_role_menu WHERE role_id = {admin_role_id};')
        if rc_cnt == 0 and cnt_out and (cnt_out.splitlines()[-1].strip() == '0'):
            rc_adm_m, _, _ = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, f'INSERT IGNORE INTO sys_role_menu (role_id, menu_id) SELECT {admin_role_id}, menu_id FROM sys_menu;')
            if rc_adm_m == 0:
                notes.append(f'Populated empty sys_role_menu for disposable admin role_id={admin_role_id}')
    if {'sys_role', 'sys_role_menu'}.issubset(tables):
        lp_key = f"sl_lp_{_la_attr('secrets', secrets).token_hex(3)}"
        rc_lp, out_lp, _ = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, f"INSERT INTO sys_role (role_name, role_key, role_sort, data_scope, status, del_flag, create_by, create_time) VALUES ('{lp_key}', '{lp_key}', 99, '5', '0', '0', 'shadowlens', NOW()); SELECT LAST_INSERT_ID();")
        if rc_lp == 0 and out_lp:
            lp_rid = out_lp.splitlines()[-1].strip()
            if lp_rid.isdigit():
                lowpriv_role_id = lp_rid
                notes.append('Created minimal low-privilege disposable role (0 menus) for non-admin accounts')
    seeded_ids: dict[str, str] = {}
    for role, (username, password) in creds.items():
        if not _la_attr('_SAFE_EPHEMERAL_USER_RE', _SAFE_EPHEMERAL_USER_RE).match(username):
            continue
        salt = _la_attr('secrets', secrets).token_hex(3)
        pw_hash = _la_attr('hashlib', hashlib).md5(f'{username}{password}{salt}'.encode()).hexdigest()
        if not _la_attr('_SAFE_HEX_RE', _SAFE_HEX_RE).match(salt) or not _la_attr('_SAFE_HEX_RE', _SAFE_HEX_RE).match(pw_hash):
            continue
        role_id = admin_role_id if role == 'admin' else lowpriv_role_id
        sql = f"INSERT INTO sys_user (login_name, user_name, user_type, password, salt, status, del_flag, create_by, create_time) VALUES ('{username}', '{username}', '00', '{pw_hash}', '{salt}', '0', '0', 'shadowlens', NOW()); SELECT LAST_INSERT_ID();"
        rc_u, out_u, _ = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, sql)
        if rc_u != 0 or not out_u:
            notes.append(f'Failed to seed ephemeral {role} account in disposable MySQL')
            continue
        uid = out_u.splitlines()[-1].strip()
        if not uid.isdigit():
            notes.append(f'Unexpected user_id after seeding {role} in disposable MySQL')
            continue
        rc_m, _, _ = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, f'INSERT INTO sys_user_role (user_id, role_id) VALUES ({uid}, {role_id});')
        if rc_m == 0:
            seeded_ids[role] = uid
        else:
            notes.append(f'Failed to assign role_id={role_id} to ephemeral {role} account')
    if seeded_ids:
        notes.append(f'Seeded ephemeral accounts in disposable MySQL: {sorted(seeded_ids)}')
    return (seeded_ids, notes)


def _parse_set_cookies(set_cookies: Sequence[str]) -> dict[str, str]:
    jar: dict[str, str] = {}
    for raw in set_cookies:
        raw_text = str(raw or '')
        if not raw_text:
            continue
        if _la_attr('re', re).search(';\\s*max-age\\s*=\\s*0(?:\\s*;|$)', raw_text, _la_attr('re', re).IGNORECASE):
            continue
        first = raw_text.split(';', 1)[0].strip()
        if '=' not in first:
            continue
        name, val = first.split('=', 1)
        clean_name = name.strip()
        clean_val = val.strip()
        if clean_name and clean_val and (clean_val.lower() not in {'deleted', 'null', 'none', '""'}) and (clean_name.lower() not in _la_attr('_COOKIE_ATTR_NAMES', _COOKIE_ATTR_NAMES)):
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
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1].strip()
    out: list[str] = []
    for part in text.split(','):
        cleaned = _la_attr('_strip_yaml_comment_and_quotes', _strip_yaml_comment_and_quotes)(part)
        if cleaned and (not _la_attr('_UNSAFE_SPRING_LOC_RE', _UNSAFE_SPRING_LOC_RE).search(cleaned)):
            out.append(cleaned)
    return out


def _collect_bounded_spring_configs(root: Path) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for folder, dirs, files in _la_attr('os', os).walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _la_attr('_SEED_SKIP_DIRS', _SEED_SKIP_DIRS) and (not d.startswith('.')))
        if len(Path(folder).relative_to(root).parts) > 5:
            dirs[:] = []
            continue
        for fname in sorted(files):
            lower = fname.lower()
            if not (lower.startswith('application') and lower.endswith(('.yml', '.yaml', '.properties'))):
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
                with resolved.open('rb') as fh:
                    raw = fh.read(_la_attr('_SPRING_CONFIG_MAX_BYTES', _SPRING_CONFIG_MAX_BYTES))
            except OSError:
                continue
            if b'\x00' in raw[:4096]:
                continue
            results.append((resolved.relative_to(root).as_posix(), raw.decode('utf-8', errors='replace')))
            if len(results) >= _la_attr('_SPRING_CONFIG_MAX_FILES', _SPRING_CONFIG_MAX_FILES):
                return results
    return results


def _parse_spring_config_session_and_locations(configs: Sequence[tuple[str, str]]) -> tuple[str | None, str | None, list[str]]:
    header_name: str | None = None
    cookie_name: str | None = None
    data_locations: list[str] = []
    ordered = sorted(configs, key=lambda item: (0 if Path(item[0]).name.lower() in {'application.yml', 'application.yaml', 'application.properties'} else 1, item[0]))
    for rel_path, content in ordered:
        lower_name = Path(rel_path).name.lower()
        if lower_name.endswith('.properties'):
            file_locs: list[str] = []
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith(('#', '!')):
                    continue
                sep_eq = line.find('=')
                sep_col = line.find(':')
                if sep_eq == -1 and sep_col == -1:
                    continue
                if sep_eq == -1:
                    sep = sep_col
                elif sep_col == -1:
                    sep = sep_eq
                else:
                    sep = min(sep_eq, sep_col)
                key = line[:sep].strip().lower()
                val = line[sep + 1:].strip()
                if header_name is None and _la_attr('_SESSION_HDR_KEY_RE', _SESSION_HDR_KEY_RE).search(key):
                    if _la_attr('_SQL_SESSION_HEADER_NAME_RE', _SQL_SESSION_HEADER_NAME_RE).match(val):
                        header_name = val
                elif cookie_name is None and _la_attr('_SESSION_COOKIE_KEY_RE', _SESSION_COOKIE_KEY_RE).search(key):
                    if _la_attr('_SQL_SESSION_HEADER_NAME_RE', _SQL_SESSION_HEADER_NAME_RE).match(val):
                        cookie_name = val
                elif not data_locations and _la_attr('_DATA_LOCATIONS_KEY_RE', _DATA_LOCATIONS_KEY_RE).match(key):
                    file_locs.extend(_la_attr('_split_data_locations', _split_data_locations)(val))
            if not data_locations and file_locs:
                data_locations = file_locs
            continue
        stack: list[tuple[int, str]] = []
        data_loc_parent_indent: int | None = None
        file_locs = []
        for raw_line in content.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith('#') or stripped in {'---', '...'}:
                continue
            indent = len(raw_line) - len(raw_line.lstrip(' '))
            if data_loc_parent_indent is not None:
                lm = _la_attr('_YAML_LIST_ITEM_RE', _YAML_LIST_ITEM_RE).match(raw_line)
                if lm and len(lm.group(1)) >= data_loc_parent_indent:
                    item_val = _la_attr('_strip_yaml_comment_and_quotes', _strip_yaml_comment_and_quotes)(lm.group(2))
                    if item_val and (not _la_attr('_UNSAFE_SPRING_LOC_RE', _UNSAFE_SPRING_LOC_RE).search(item_val)):
                        file_locs.append(item_val)
                    continue
                if indent <= data_loc_parent_indent:
                    data_loc_parent_indent = None
            m = _la_attr('_YAML_KV_RE', _YAML_KV_RE).match(raw_line)
            if not m:
                continue
            key = m.group(2).strip().lower()
            raw_val = m.group(3)
            while stack and stack[-1][0] >= indent:
                stack.pop()
            full_key = '.'.join([k for _, k in stack] + [key])
            val = _la_attr('_strip_yaml_comment_and_quotes', _strip_yaml_comment_and_quotes)(raw_val)
            if not val:
                stack.append((indent, key))
                if not data_locations and _la_attr('_DATA_LOCATIONS_KEY_RE', _DATA_LOCATIONS_KEY_RE).match(full_key):
                    data_loc_parent_indent = indent
                continue
            if header_name is None and _la_attr('_SESSION_HDR_KEY_RE', _SESSION_HDR_KEY_RE).search(full_key):
                if _la_attr('_SQL_SESSION_HEADER_NAME_RE', _SQL_SESSION_HEADER_NAME_RE).match(val):
                    header_name = val
            elif cookie_name is None and _la_attr('_SESSION_COOKIE_KEY_RE', _SESSION_COOKIE_KEY_RE).search(full_key):
                if _la_attr('_SQL_SESSION_HEADER_NAME_RE', _SQL_SESSION_HEADER_NAME_RE).match(val):
                    cookie_name = val
            elif not data_locations and _la_attr('_DATA_LOCATIONS_KEY_RE', _DATA_LOCATIONS_KEY_RE).match(full_key):
                file_locs.extend(_la_attr('_split_data_locations', _split_data_locations)(val))
        if not data_locations and file_locs:
            data_locations = file_locs
    return (header_name, cookie_name, data_locations)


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
    for folder, dirs, files in _la_attr('os', os).walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _la_attr('_SEED_SKIP_DIRS', _SEED_SKIP_DIRS) and (not d.startswith('.')))
        if len(Path(folder).relative_to(root).parts) > 10:
            dirs[:] = []
            continue
        for fname in sorted(files):
            if not _la_attr('_JAVA_FILTER_FILE_RE', _JAVA_FILTER_FILE_RE).search(fname):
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
                with resolved.open('rb') as fh:
                    raw = fh.read(_la_attr('_JAVA_FILTER_MAX_BYTES', _JAVA_FILTER_MAX_BYTES))
            except OSError:
                continue
            scanned += 1
            text = raw.decode('utf-8', errors='replace')
            for match in _la_attr('_JAVA_GET_HEADER_RE', _JAVA_GET_HEADER_RE).finditer(text):
                hdr: str = match.group(1).strip()
                if hdr.lower() not in _la_attr('_IGNORED_JAVA_HEADERS', _IGNORED_JAVA_HEADERS) and _la_attr('_SQL_SESSION_HEADER_NAME_RE', _SQL_SESSION_HEADER_NAME_RE).match(hdr):
                    return hdr
            if scanned >= _la_attr('_JAVA_FILTER_MAX_FILES', _JAVA_FILTER_MAX_FILES):
                return None
    return None


def _detect_session_transport_names(project_root: Path | None, *, spring_configs: Sequence[tuple[str, str]] | None=None) -> tuple[str | None, str | None, list[str]]:
    configs = list(spring_configs) if spring_configs is not None else []
    if spring_configs is None and project_root is not None:
        try:
            root = Path(project_root).resolve(strict=True)
            if root.is_dir():
                configs = _la_attr('_collect_bounded_spring_configs', _collect_bounded_spring_configs)(root)
        except OSError:
            configs = []
    header_name, cookie_name, data_locations = _la_attr('_parse_spring_config_session_and_locations', _parse_spring_config_session_and_locations)(configs)
    if header_name is None and project_root is not None:
        header_name = _la_attr('_scan_java_session_header', _scan_java_session_header)(project_root)
    return (header_name, cookie_name, data_locations)


def _format_sql_user_fk_literal(uid: str, fk_data_type: str) -> str | None:
    cleaned = str(uid).strip()
    if not cleaned:
        return None
    dtype = str(fk_data_type or '')
    is_numeric = bool(_la_attr('_SQL_NUMERIC_TYPE_RE', _SQL_NUMERIC_TYPE_RE).search(dtype)) and (not bool(_la_attr('_SQL_NON_NUMERIC_TYPE_RE', _SQL_NON_NUMERIC_TYPE_RE).search(dtype)))
    if is_numeric:
        return cleaned if _la_attr('_SQL_USER_ID_NUMERIC_RE', _SQL_USER_ID_NUMERIC_RE).match(cleaned) else None
    if _la_attr('_SQL_NON_NUMERIC_TYPE_RE', _SQL_NON_NUMERIC_TYPE_RE).search(dtype):
        return f"'{cleaned}'" if _la_attr('_SQL_USER_ID_SAFE_RE', _SQL_USER_ID_SAFE_RE).match(cleaned) else None
    if _la_attr('_SQL_USER_ID_NUMERIC_RE', _SQL_USER_ID_NUMERIC_RE).match(cleaned):
        return cleaned
    return f"'{cleaned}'" if _la_attr('_SQL_USER_ID_SAFE_RE', _SQL_USER_ID_SAFE_RE).match(cleaned) else None


def _exec_postgres_sql_b64(container: Any, db_name: str, db_password: str, sql: str) -> tuple[int, str, str]:
    safe_db = db_name if _la_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(db_name) else 'app'
    sql_b64 = _la_attr('base64', base64).b64encode(sql.encode('utf-8')).decode('ascii')
    res = container.exec_run(['sh', '-ec', 'printf %s "$SL_SQL_B64" | base64 -d | psql -At -F "\t" -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$SL_DB_NAME"'], environment={'PGPASSWORD': db_password, 'SL_SQL_B64': sql_b64, 'SL_DB_NAME': safe_db}, demux=True)
    raw = res.output if isinstance(res.output, tuple) else (res.output, b'')
    stdout = (raw[0] or b'').decode('utf-8', errors='replace').strip()
    stderr = (raw[1] or b'').decode('utf-8', errors='replace').strip()
    return (int(res.exit_code), stdout, stderr)


def _detect_hash_encoder(samples: Sequence[str], *, has_salt_column: bool) -> tuple[Any | None, str]:
    """Return ``(hash_fn, label)`` for unambiguous sampled password hashes, or ``(None, reason)``."""
    cleaned = [s.strip() for s in samples if isinstance(s, str) and s.strip()]
    if not cleaned:
        return (None, 'no existing password hash samples to identify hash format')
    for sample in cleaned:
        bm = _la_attr('_BCRYPT_PREFIX_RE', _BCRYPT_PREFIX_RE).match(sample)
        if bm:
            try:
                import bcrypt
            except ImportError:
                return (None, 'bcrypt library unavailable in runtime')
            sample_ver = bm.group(1)
            prefix = b'2a' if sample_ver == '2a' else b'2b'
            rounds = max(4, min(int(bm.group(2)), 12))

            def _bcrypt_hash(pw: str, _prefix: bytes=prefix, _rounds: int=rounds, _sample_ver: str=sample_ver) -> str:
                hashed = bcrypt.hashpw(pw.encode('utf-8'), bcrypt.gensalt(rounds=_rounds, prefix=_prefix)).decode('ascii')
                if _sample_ver == '2y' and hashed.startswith('$2b$'):
                    return '$2y$' + hashed[4:]
                return hashed
            return (_bcrypt_hash, f'bcrypt(${sample_ver}$)')
        pm = _la_attr('_PBKDF2_SHA256_RE', _PBKDF2_SHA256_RE).match(sample)
        if pm:
            iters = int(pm.group(1))
            if not 1000 <= iters <= 600000:
                return (None, f'unsupported pbkdf2_sha256 iteration count ({iters})')
            sample_digest = pm.group(3)
            use_hex = bool(_la_attr('_HEX_DIGEST_RE', _HEX_DIGEST_RE).match(sample_digest))

            def _pbkdf2_hash(pw: str, _iters: int=iters, _hex: bool=use_hex) -> str:
                salt = _la_attr('secrets', secrets).token_hex(8)
                dk = _la_attr('hashlib', hashlib).pbkdf2_hmac('sha256', pw.encode('utf-8'), salt.encode('utf-8'), _iters)
                encoded = dk.hex() if _hex else _la_attr('base64', base64).b64encode(dk).decode('ascii')
                return f'pbkdf2_sha256${_iters}${salt}${encoded}'
            return (_pbkdf2_hash, 'pbkdf2_sha256')
    if any(_la_attr('re', re).fullmatch('[0-9a-f]{32}|[0-9a-f]{64}', s) for s in cleaned):
        if has_salt_column:
            return (None, 'ambiguous salted hex MD5/SHA256 hash order; skipping DB insert')
        return (None, 'ambiguous bare hex MD5/SHA256 hash format; skipping DB insert')
    return (None, 'unrecognized password hash format in existing rows')


def _seed_generic_sql_accounts(db_kind: Literal['mysql', 'postgres'], container: Any, db_name: str, db_password: str, creds: Mapping[str, tuple[str, str]]) -> tuple[dict[str, str], list[str]]:
    """Seed disposable MySQL/PostgreSQL accounts when table schema and hash format are unambiguous."""
    notes: list[str] = []
    exec_sql = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64) if db_kind == 'mysql' else _la_attr('_exec_postgres_sql_b64', _exec_postgres_sql_b64)
    label = 'MySQL' if db_kind == 'mysql' else 'PostgreSQL'
    table_list_sql = 'SHOW TABLES;' if db_kind == 'mysql' else "SELECT tablename FROM pg_tables WHERE schemaname = 'public';"
    rc, tables_out, _ = exec_sql(container, db_name, db_password, table_list_sql)
    if rc != 0:
        notes.append(f'Disposable {label} table inspection failed; skipping generic DB seeding')
        return ({}, notes)
    existing_tables = {line.strip().lower(): line.strip() for line in tables_out.splitlines() if line.strip()}
    target_table = next((existing_tables[t] for t in _la_attr('_GENERIC_USER_TABLES', _GENERIC_USER_TABLES) if t in existing_tables), None)
    if not target_table or not _la_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(target_table):
        notes.append(f'No supported generic user table found in disposable {label}')
        return ({}, notes)
    col_sql = f"SELECT COLUMN_NAME, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COALESCE(EXTRA, ''), DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{target_table}';" if db_kind == 'mysql' else f"SELECT column_name, is_nullable, COALESCE(column_default, ''), is_identity, data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '{target_table}';"
    rc_c, cols_out, _ = exec_sql(container, db_name, db_password, col_sql)
    if rc_c != 0 or not cols_out:
        notes.append(f'Disposable {label} column inspection failed for {target_table}')
        return ({}, notes)
    cols: dict[str, dict[str, str]] = {}
    for line in cols_out.splitlines():
        parts = line.split('\t')
        if len(parts) < 5:
            continue
        cname = parts[0].strip()
        if not _la_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(cname):
            continue
        cols[cname.lower()] = {'name': cname, 'nullable': parts[1].strip().upper(), 'default': parts[2].strip(), 'extra': parts[3].strip().lower(), 'data_type': parts[4].strip().lower()}

    def _pick(*candidates: str) -> str | None:
        return next((cols[c]['name'] for c in candidates if c in cols), None)
    pk_col = _pick('id', 'user_id')
    username_col = _pick('username', 'user_name', 'login', 'login_name')
    email_col = _pick('email', 'e_mail', 'mail')
    pw_col = _pick('password_hash', 'password', 'passwd', 'pwd', 'hashed_password')
    salt_col = _pick('password_salt', 'salt')
    role_col = _pick('role', 'roles', 'role_name', 'role_key', 'user_role')
    admin_flag_col = _pick('is_admin', 'is_superuser', 'admin')
    created_col = _pick('created_at', 'create_time')
    updated_col = _pick('updated_at', 'update_time')
    active_col = _pick('is_active', 'active', 'enabled')
    status_col = _pick('status')
    if not pw_col or (not username_col and (not email_col)):
        notes.append(f"Table '{target_table}' in disposable {label} lacks recognizable username/email or password columns")
        return ({}, notes)
    sample_cols = [pw_col] + ([role_col] if role_col else [])
    rc_s, sample_out, _ = exec_sql(container, db_name, db_password, f"SELECT {', '.join(sample_cols)} FROM {target_table} WHERE {pw_col} IS NOT NULL LIMIT 10;")
    if rc_s != 0:
        notes.append(f'Failed to sample password hashes from disposable {label}.{target_table}')
        return ({}, notes)
    pw_samples: list[str] = []
    role_samples: list[str] = []
    for line in sample_out.splitlines():
        parts = line.split('\t')
        if parts and parts[0].strip():
            pw_samples.append(parts[0].strip())
        if role_col and len(parts) >= 2 and parts[1].strip():
            role_samples.append(parts[1].strip())
    hash_fn, hash_desc = _la_attr('_detect_hash_encoder', _detect_hash_encoder)(pw_samples, has_salt_column=salt_col is not None)
    if hash_fn is None:
        notes.append(f"Skipped generic {label} seeding on '{target_table}': {hash_desc}")
        return ({}, notes)
    admin_role_val = next((r for r in role_samples if _la_attr('_ADMIN_HINT_RE', _ADMIN_HINT_RE).search(r) and _la_attr('_SAFE_ROLE_VAL_RE', _SAFE_ROLE_VAL_RE).match(r)), 'admin')
    user_role_val = next((r for r in role_samples if _la_attr('_USER_HINT_RE', _USER_HINT_RE).search(r) and _la_attr('_SAFE_ROLE_VAL_RE', _SAFE_ROLE_VAL_RE).match(r)), 'user')
    if role_col and cols[role_col.lower()]['nullable'] == 'NO' and (not cols[role_col.lower()]['default']):
        if not role_samples:
            notes.append(f"Skipped generic {label} seeding on '{target_table}': required role column has no sample values")
            return ({}, notes)
    managed_names = {c.lower() for c in (pk_col, username_col, email_col, pw_col, role_col, admin_flag_col, created_col, updated_col, active_col, status_col) if c}
    for cname_low, meta in cols.items():
        if meta['nullable'] != 'NO' or meta['default']:
            continue
        if 'auto_increment' in meta['extra'] or meta['extra'] == 'yes':
            continue
        if cname_low in managed_names:
            continue
        notes.append(f"Skipped generic {label} seeding on '{target_table}': unsupported required column '{meta['name']}'")
        return ({}, notes)
    seeded_ids: dict[str, str] = {}
    for role, (username, password) in creds.items():
        if not _la_attr('_SAFE_EPHEMERAL_USER_RE', _SAFE_EPHEMERAL_USER_RE).match(username):
            continue
        pw_hash = hash_fn(password)
        if not _la_attr('_SAFE_HASH_VAL_RE', _SAFE_HASH_VAL_RE).match(pw_hash):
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
            rval = admin_role_val if role == 'admin' else user_role_val
            if not _la_attr('_SAFE_ROLE_VAL_RE', _SAFE_ROLE_VAL_RE).match(rval):
                continue
            insert_cols.append(role_col)
            insert_vals.append(f"'{rval}'")
        if admin_flag_col:
            dt = cols[admin_flag_col.lower()]['data_type']
            is_adm = role == 'admin'
            if 'bool' in dt:
                val = 'TRUE' if is_adm else 'FALSE'
            else:
                val = '1' if is_adm else '0'
            insert_cols.append(admin_flag_col)
            insert_vals.append(val)
        if created_col and cols[created_col.lower()]['nullable'] == 'NO' and (not cols[created_col.lower()]['default']):
            insert_cols.append(created_col)
            insert_vals.append('NOW()')
        if updated_col and cols[updated_col.lower()]['nullable'] == 'NO' and (not cols[updated_col.lower()]['default']):
            insert_cols.append(updated_col)
            insert_vals.append('NOW()')
        if active_col and cols[active_col.lower()]['nullable'] == 'NO' and (not cols[active_col.lower()]['default']):
            dt = cols[active_col.lower()]['data_type']
            insert_cols.append(active_col)
            insert_vals.append('TRUE' if 'bool' in dt else '1')
        if status_col and cols[status_col.lower()]['nullable'] == 'NO' and (not cols[status_col.lower()]['default']):
            dt = cols[status_col.lower()]['data_type']
            insert_cols.append(status_col)
            insert_vals.append("'active'" if 'char' in dt or 'text' in dt else '1')
        if db_kind == 'mysql':
            sql = f"INSERT INTO {target_table} ({', '.join(insert_cols)}) VALUES ({', '.join(insert_vals)}); SELECT LAST_INSERT_ID();"
        else:
            ret_clause = f' RETURNING {pk_col}' if pk_col else ''
            sql = f"INSERT INTO {target_table} ({', '.join(insert_cols)}) VALUES ({', '.join(insert_vals)}){ret_clause};"
        rc_i, out_i, _ = exec_sql(container, db_name, db_password, sql)
        if rc_i != 0:
            notes.append(f'Failed to seed ephemeral {role} account in disposable {label}.{target_table}')
            continue
        uid = out_i.splitlines()[-1].strip() if out_i else ''
        seeded_ids[role] = uid if uid and _la_attr('re', re).fullmatch('[A-Za-z0-9_-]{1,64}', uid) else username
    if seeded_ids:
        notes.append(f'Seeded ephemeral accounts in disposable {label}.{target_table} ({hash_desc}): {sorted(seeded_ids)}')
    return (seeded_ids, notes)


def _inspect_sql_table_columns(exec_sql: Any, db_kind: Literal['mysql', 'postgres'], container: Any, db_name: str, db_password: str, table_name: str) -> dict[str, dict[str, str]] | None:
    col_sql = f"SELECT COLUMN_NAME, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COALESCE(EXTRA, ''), DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{table_name}';" if db_kind == 'mysql' else f"SELECT column_name, is_nullable, COALESCE(column_default, ''), is_identity, data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '{table_name}';"
    rc_c, cols_out, _ = exec_sql(container, db_name, db_password, col_sql)
    if rc_c != 0 or not cols_out:
        return None
    cols: dict[str, dict[str, str]] = {}
    for line in cols_out.splitlines():
        parts = line.split('\t')
        if len(parts) < 5:
            continue
        cname = parts[0].strip()
        if not _la_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(cname):
            continue
        cols[cname.lower()] = {'name': cname, 'nullable': parts[1].strip().upper(), 'default': parts[2].strip(), 'extra': parts[3].strip().lower(), 'data_type': parts[4].strip().lower()}
    return cols


def _seed_generic_sql_sessions(db_kind: Literal['mysql', 'postgres'], container: Any, db_name: str, db_password: str, *, project_root: Path | str | None=None) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Insert ephemeral session rows into a disposable MySQL/PostgreSQL session table.

    Used as a fallback when generic account seeding skips due to ambiguous password
    hash formats; never logs or returns plaintext tokens inside ``notes``.
    """
    notes: list[str] = []
    exec_sql = _la_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64) if db_kind == 'mysql' else _la_attr('_exec_postgres_sql_b64', _exec_postgres_sql_b64)
    label = 'MySQL' if db_kind == 'mysql' else 'PostgreSQL'
    table_list_sql = 'SHOW TABLES;' if db_kind == 'mysql' else "SELECT tablename FROM pg_tables WHERE schemaname = 'public';"
    rc, tables_out, _ = exec_sql(container, db_name, db_password, table_list_sql)
    if rc != 0:
        notes.append(f'Disposable {label} table inspection failed; skipping session seeding')
        return ({}, notes)
    existing_tables = {line.strip().lower(): line.strip() for line in tables_out.splitlines() if line.strip() and _la_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(line.strip())}
    session_table = next((orig for low, orig in existing_tables.items() if _la_attr('_SQL_SESSION_TABLE_RE', _SQL_SESSION_TABLE_RE).search(low)), None)
    user_table = next((existing_tables[t] for t in _la_attr('_GENERIC_USER_TABLES', _GENERIC_USER_TABLES) if t in existing_tables), None) or next((orig for low, orig in existing_tables.items() if _la_attr('_SQL_USER_TABLE_RE', _SQL_USER_TABLE_RE).search(low) and low != (session_table or '').lower()), None)
    if not session_table or not user_table:
        notes.append(f'No matching generic user/session table pair found in disposable {label}')
        return ({}, notes)
    sess_cols = _la_attr('_inspect_sql_table_columns', _inspect_sql_table_columns)(exec_sql, db_kind, container, db_name, db_password, session_table)
    user_cols = _la_attr('_inspect_sql_table_columns', _inspect_sql_table_columns)(exec_sql, db_kind, container, db_name, db_password, user_table)
    if not sess_cols or not user_cols:
        notes.append(f'Disposable {label} column inspection failed for session/user tables ({session_table}/{user_table})')
        return ({}, notes)

    def _pick(cmap: dict[str, dict[str, str]], candidates: Sequence[str]) -> str | None:
        return next((cmap[c]['name'] for c in candidates if c in cmap), None)
    token_col = _pick(sess_cols, _la_attr('_SQL_SESSION_TOKEN_COLS', _SQL_SESSION_TOKEN_COLS))
    user_fk_col = _pick(sess_cols, _la_attr('_SQL_SESSION_USER_FK_COLS', _SQL_SESSION_USER_FK_COLS))
    expires_col = _pick(sess_cols, _la_attr('_SQL_SESSION_EXPIRES_COLS', _SQL_SESSION_EXPIRES_COLS))
    created_col = _pick(sess_cols, _la_attr('_SQL_SESSION_CREATED_COLS', _SQL_SESSION_CREATED_COLS))
    if not token_col or not user_fk_col:
        notes.append(f"Skipped generic {label} session seeding on '{session_table}': missing token or user FK column")
        return ({}, notes)
    managed_sess = {c.lower() for c in (token_col, user_fk_col, expires_col, created_col) if c}
    for cname_low, meta in sess_cols.items():
        if meta['nullable'] != 'NO' or meta['default']:
            continue
        if 'auto_increment' in meta['extra'] or meta['extra'] == 'yes':
            continue
        if cname_low in managed_sess:
            continue
        notes.append(f"Skipped generic {label} session seeding on '{session_table}': unsupported required column '{meta['name']}'")
        return ({}, notes)
    pk_col = _pick(user_cols, ('id', 'user_id'))
    username_col = _pick(user_cols, ('username', 'user_name', 'login', 'login_name', 'email', 'e_mail', 'mail'))
    role_col = _pick(user_cols, ('role', 'roles', 'role_name', 'role_key', 'user_role'))
    admin_flag_col = _pick(user_cols, ('is_admin', 'is_superuser', 'admin'))
    if not pk_col or (not username_col and (not role_col)):
        notes.append(f"Skipped generic {label} session seeding on '{user_table}': lacks id and username/role columns")
        return ({}, notes)
    header_name, cookie_name, _ = _la_attr('_detect_session_transport_names', _detect_session_transport_names)(Path(project_root) if project_root is not None else None)
    if not header_name and (not cookie_name):
        notes.append(f"Skipped generic {label} session seeding on '{session_table}': no session header/cookie name detected")
        return ({}, notes)
    select_cols = [pk_col]
    for c in (username_col, role_col, admin_flag_col):
        if c and c not in select_cols:
            select_cols.append(c)
    rc_u, users_out, _ = exec_sql(container, db_name, db_password, f"SELECT {', '.join(select_cols)} FROM {user_table} LIMIT 50;")
    if rc_u != 0 or not users_out:
        notes.append(f'No existing user rows available in disposable {label}.{user_table}')
        return ({}, notes)
    fk_dtype = sess_cols[user_fk_col.lower()]['data_type']
    admin_row: tuple[str, str, str] | None = None
    non_admin_rows: list[tuple[str, str, str]] = []
    seen_users: set[tuple[str, str]] = set()
    col_pos = {name: idx for idx, name in enumerate(select_cols)}
    for line in users_out.splitlines():
        parts = line.split('\t')
        if len(parts) < 1:
            continue
        raw_uid = parts[col_pos[pk_col]].strip()
        uid_sql = _la_attr('_format_sql_user_fk_literal', _format_sql_user_fk_literal)(raw_uid, fk_dtype)
        if not uid_sql:
            continue
        uname = parts[col_pos[username_col]].strip() if username_col and col_pos[username_col] < len(parts) else ''
        rval = parts[col_pos[role_col]].strip() if role_col and col_pos[role_col] < len(parts) else ''
        flag_val = parts[col_pos[admin_flag_col]].strip().lower() if admin_flag_col and col_pos[admin_flag_col] < len(parts) else ''
        dedupe_key = (raw_uid, uname.lower())
        if dedupe_key in seen_users:
            continue
        seen_users.add(dedupe_key)
        is_admin = bool(rval and _la_attr('_SQL_ADMIN_ROLE_RE', _SQL_ADMIN_ROLE_RE).search(rval)) or flag_val in {'1', 'true', 't', 'yes'} or uname.lower() == 'admin'
        if is_admin and admin_row is None:
            admin_row = (raw_uid, uid_sql, uname)
        elif not is_admin and len(non_admin_rows) < 2:
            non_admin_rows.append((raw_uid, uid_sql, uname))
    selected: list[tuple[str, str, str, str]] = []
    if admin_row is not None:
        selected.append(('admin', *admin_row))
    for role_name, row in zip(('user_a', 'user_b'), non_admin_rows, strict=False):
        selected.append((role_name, *row))
    if not selected:
        notes.append(f'No valid user rows matched for session seeding in {label}.{user_table}')
        return ({}, notes)
    created_required = bool(created_col and sess_cols[created_col.lower()]['nullable'] == 'NO' and (not sess_cols[created_col.lower()]['default']))
    seeded_sessions: dict[str, dict[str, Any]] = {}
    for role, raw_uid, uid_sql, uname in selected:
        token = f"sl_sess_{role}_{_la_attr('secrets', secrets).token_hex(16)}"
        ins_cols = [token_col, user_fk_col]
        ins_vals = [f"'{token}'", uid_sql]
        if expires_col:
            ins_cols.append(expires_col)
            ins_vals.append("TIMESTAMP '2099-12-31 23:59:59'")
        if created_required and created_col:
            ins_cols.append(created_col)
            ins_vals.append('CURRENT_TIMESTAMP')
        sql = f"INSERT INTO {session_table} ({', '.join(ins_cols)}) VALUES ({', '.join(ins_vals)});"
        rc_i, _, _ = exec_sql(container, db_name, db_password, sql)
        if rc_i != 0:
            notes.append(f'Failed to seed ephemeral {role} session in disposable {label}.{session_table}')
            continue
        seeded_sessions[role] = {'headers': {header_name: token} if header_name else {}, 'cookies': {cookie_name: token} if cookie_name else {}, 'user_id': int(raw_uid) if raw_uid.isdigit() else raw_uid, 'username': uname or None, 'secrets': [token]}
    if seeded_sessions:
        notes.append(f'Seeded ephemeral sessions in disposable {label}.{session_table}: {sorted(seeded_sessions)}')
    return (seeded_sessions, notes)


def _extract_login_credentials(resp: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    status = int(resp.get('status_code', 0) or 0)
    if resp.get('error') or status == 0 or status >= 400:
        return ({}, {}, None)
    guarded, _ = _la_attr('_classify_response_guard', _classify_response_guard)(resp)
    if guarded:
        return ({}, {}, None)
    raw_set_cookies = list(resp.get('set_cookies') or [])
    if not raw_set_cookies:
        sc_hdr = _la_attr('_header_lower', _header_lower)(resp.get('headers') or {}, 'set-cookie')
        if sc_hdr:
            raw_set_cookies = [sc_hdr]
    cookies = _la_attr('_parse_set_cookies', _parse_set_cookies)(raw_set_cookies)
    headers: dict[str, str] = {}
    user_id: str | int | None = None
    if status in {301, 302, 303, 307, 308}:
        location = _la_attr('_header_lower', _header_lower)(resp.get('headers') or {}, 'location')
        if location and _la_attr('re', re).search('(?:error|fail|/login|/signin)', location, _la_attr('re', re).IGNORECASE):
            return ({}, {}, None)
        return ({}, cookies, None) if cookies else ({}, {}, None)
    body = str(resp.get('body_preview') or '').strip()
    if body.startswith('{'):
        try:
            parsed = _la_attr('json', json).loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code = parsed.get('code')
            if code is not None and code not in {0, 200, 201, '0', '200', '201'}:
                return ({}, {}, None)
            if parsed.get('success') is False or parsed.get('ok') is False:
                return ({}, {}, None)
            containers: list[dict[str, Any]] = [parsed]
            for nested_key in ('user', 'data'):
                nested_val = parsed.get(nested_key)
                if isinstance(nested_val, dict):
                    containers.append(nested_val)
                    if nested_key == 'data' and isinstance(nested_val.get('user'), dict):
                        containers.append(nested_val['user'])
            for box in containers:
                for tkey in ('token', 'access_token', 'accessToken', 'jwt', 'auth_token', 'authToken', 'id_token'):
                    val = box.get(tkey)
                    if isinstance(val, str) and len(val.strip()) >= 8 and (not any(ch.isspace() or ch == '\x00' for ch in val.strip())):
                        headers['Authorization'] = f'Bearer {val.strip()}'
                        break
                if headers:
                    break
            if not headers:
                for box in containers:
                    for skey in ('session_id', 'sessionId'):
                        val = box.get(skey)
                        if isinstance(val, str) and len(val.strip()) >= 8 and (not any(ch.isspace() or ch == '\x00' for ch in val.strip())):
                            headers['X-Session-Token'] = val.strip()
                            break
                    if headers:
                        break
            for box in containers:
                for ikey in ('user_id', 'userId', 'id'):
                    val = box.get(ikey)
                    if isinstance(val, (str, int)) and (not isinstance(val, bool)) and str(val).strip():
                        user_id = val
                        break
                if user_id is not None:
                    break
    resp_session_hdr = _la_attr('_header_lower', _header_lower)(resp.get('headers') or {}, 'x-session-token').strip()
    if resp_session_hdr and len(resp_session_hdr) >= 8 and (not any(ch.isspace() or ch == '\x00' for ch in resp_session_hdr)) and ('X-Session-Token' not in headers):
        headers['X-Session-Token'] = resp_session_hdr
    return (headers, cookies, user_id)


def _build_login_payload_candidates(path: str, *, username: str | None, email: str | None, password: str, is_ruoyi: bool) -> list[tuple[dict[str, str] | None, Any]]:
    candidates: list[tuple[dict[str, str] | None, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(hdrs: dict[str, str] | None, payload: Any) -> None:
        ct = (hdrs or {}).get('Content-Type', 'application/json')
        key_body = payload if isinstance(payload, str) else _la_attr('json', json).dumps(payload, sort_keys=True)
        dedupe = (ct, key_body)
        if dedupe not in seen:
            seen.add(dedupe)
            candidates.append((hdrs, payload))
    form_hdr = {'Content-Type': 'application/x-www-form-urlencoded'}
    path_low = path.lower()
    primary_id = username or email or ''
    if is_ruoyi or path_low.endswith('/token'):
        form_fields = {'username': primary_id, 'password': password}
        if is_ruoyi:
            form_fields['rememberMe'] = 'false'
        _add(form_hdr, _la_attr('urllib', urllib).parse.urlencode(form_fields))
    if email:
        _add(None, {'email': email, 'password': password})
    if username:
        _add(None, {'username': username, 'password': password})
    if email:
        _add(None, {'user': {'email': email, 'password': password}})
    if username:
        _add(None, {'user': {'username': username, 'password': password}})
    if path_low.endswith('/login') and (not is_ruoyi):
        _add(form_hdr, _la_attr('urllib', urllib).parse.urlencode({'username': primary_id, 'password': password}))
        if email and email != primary_id:
            _add(form_hdr, _la_attr('urllib', urllib).parse.urlencode({'username': email, 'password': password}))
    return candidates


def _attempt_http_login_with_recipe(stack: Any, login_paths: Sequence[str], *, username: str | None, email: str | None, password: str, is_ruoyi: bool, discovered_paths: frozenset[str]=frozenset()) -> tuple[dict[str, str], dict[str, str], str | int | None, dict[str, Any] | None]:
    for path in login_paths:
        attempts = _la_attr('_build_login_payload_candidates', _build_login_payload_candidates)(path, username=username, email=email, password=password, is_ruoyi=is_ruoyi)
        is_discovered = path in discovered_paths
        for req_headers, req_body in attempts:
            resp = _la_attr('_stack_probe_sync', _stack_probe_sync)(stack, 'POST', path, headers=req_headers, body=req_body, timeout=8.0)
            status = int(resp.get('status_code', 0) or 0)
            if status == 405 or (status == 404 and (not is_discovered)):
                break
            headers, cookies, uid = _la_attr('_extract_login_credentials', _extract_login_credentials)(resp)
            if headers or cookies:
                ct = (req_headers or {}).get('Content-Type') or ('application/json' if isinstance(req_body, (dict, list)) else None)
                recipe = {'method': 'POST', 'path': path, 'body': req_body, 'headers': dict(req_headers or {}), 'content_type': ct, 'username': username or email}
                return (headers, cookies, uid, recipe)
    return ({}, {}, None, None)


def _attempt_http_login(stack: Any, login_paths: Sequence[str], *, username: str | None, email: str | None, password: str, is_ruoyi: bool, discovered_paths: frozenset[str]=frozenset()) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    headers, cookies, uid, _ = _la_attr('_attempt_http_login_with_recipe', _attempt_http_login_with_recipe)(stack, login_paths, username=username, email=email, password=password, is_ruoyi=is_ruoyi, discovered_paths=discovered_paths)
    return (headers, cookies, uid)


def _attempt_http_register(stack: Any, register_paths: Sequence[str], username: str, password: str) -> tuple[bool, str | int | None, dict[str, str], dict[str, str]]:
    email = f'{username}@shadowlens.invalid'
    payloads: tuple[Any, ...] = ({'username': username, 'email': email, 'password': password}, {'user': {'email': email, 'password': password, 'username': username}})
    for path in register_paths:
        for payload in payloads:
            resp = _la_attr('_stack_probe_sync', _stack_probe_sync)(stack, 'POST', path, body=payload, timeout=8.0)
            status = int(resp.get('status_code', 0) or 0)
            if status in {404, 405}:
                break
            if resp.get('error') or not 200 <= status < 300:
                continue
            guarded, _ = _la_attr('_classify_response_guard', _classify_response_guard)(resp)
            if guarded:
                continue
            headers, cookies, login_uid = _la_attr('_extract_login_credentials', _extract_login_credentials)(resp)
            uid: str | int | None = login_uid
            body = str(resp.get('body_preview') or '').strip()
            if body.startswith('{'):
                try:
                    parsed = _la_attr('json', json).loads(body)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict):
                    code = parsed.get('code')
                    if code is not None and code not in {0, 200, 201, '0', '200', '201'}:
                        continue
                    if parsed.get('success') is False or parsed.get('ok') is False:
                        continue
                    if uid is None:
                        boxes: list[dict[str, Any]] = [parsed]
                        for nk in ('user', 'data'):
                            nv = parsed.get(nk)
                            if isinstance(nv, dict):
                                boxes.append(nv)
                                if nk == 'data' and isinstance(nv.get('user'), dict):
                                    boxes.append(nv['user'])
                        for box in boxes:
                            for ikey in ('user_id', 'userId', 'id'):
                                val = box.get(ikey)
                                if isinstance(val, (str, int)) and (not isinstance(val, bool)) and str(val).strip():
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
