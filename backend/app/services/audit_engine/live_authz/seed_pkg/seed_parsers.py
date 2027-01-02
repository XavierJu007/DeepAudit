"""SQL and JavaScript/TypeScript seed file parsers and credential classification helpers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from . import _se_attr
from .constants import (
    _ADMIN_HINT_RE,
    _HASH_PREFIXES,
    _HEX_DIGEST_RE,
    _JS_IDENT_RE,
    _JS_KV_BOOL_ADMIN_RE,
    _JS_KV_HASH_CALL_PREFIX_RE,
    _JS_KV_PW_EXPR_RE,
    _JS_KV_STR_RE,
    _JS_KV_VAR_RE,
    _JS_OBJ_RE,
    _JS_QUOTED_LITERAL_RE,
    _JS_VAR_DECL_RE,
    _SEED_USER_TABLE_RE,
    _SQL_INSERT_RE,
    _USER_HINT_RE,
    _SeedAccount,
)


def _looks_like_password_hash(value: str) -> bool:
    s = value.strip()
    if not s:
        return True
    low = s.lower()
    if any(low.startswith(prefix) for prefix in _se_attr("_HASH_PREFIXES", _HASH_PREFIXES)):
        return True
    return bool(_se_attr("_HEX_DIGEST_RE", _HEX_DIGEST_RE).match(s))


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
    if _se_attr("_looks_like_password_hash", _looks_like_password_hash)(s):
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
        return ("admin", True)
    if isinstance(role_val, str) and role_val.strip():
        rv = role_val.strip()
        if _se_attr("_ADMIN_HINT_RE", _ADMIN_HINT_RE).search(rv):
            return ("admin", True)
        if _se_attr("_USER_HINT_RE", _USER_HINT_RE).search(rv):
            return ("user", True)
    if admin_flag is False:
        return ("user", True)
    for hint_text in (username, email):
        if isinstance(hint_text, str) and _se_attr("_ADMIN_HINT_RE", _ADMIN_HINT_RE).search(
            hint_text
        ):
            return ("admin", False)
    return ("user", False)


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
                was_quoted = (not was_quoted) and depth == 0 and not "".join(buf).strip()
                i += 1
                continue
            if ch == "(":
                depth += 1
                was_quoted = False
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
                was_quoted = False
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
            if not ch.isspace():
                was_quoted = False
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
    cleaned = _se_attr("_strip_sql_comments", _strip_sql_comments)(content)
    for match in _se_attr("_SQL_INSERT_RE", _SQL_INSERT_RE).finditer(cleaned):
        raw_table = match.group(1).strip().strip('"`[]')
        table = raw_table.rsplit(".", 1)[-1].strip('"`[]')
        if not _se_attr("_SEED_USER_TABLE_RE", _SEED_USER_TABLE_RE).search(table):
            continue
        cols = [c.strip().strip('"`[]').lower() for c in match.group(2).split(",")]
        for row in _se_attr("_split_sql_values_tuples", _split_sql_values_tuples)(
            cleaned, match.end()
        ):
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
            email = next((row_map[k] for k in ("email", "e_mail", "mail") if row_map.get(k)), None)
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
            password = _se_attr("_clean_plaintext_password", _clean_plaintext_password)(raw_pw)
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
            role_hint, role_from_field = _se_attr("_classify_role_hint", _classify_role_hint)(
                role_val=role_val, admin_flag=admin_flag, username=username, email=email
            )
            accounts.append(
                _se_attr("_SeedAccount", _SeedAccount)(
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
    cleaned = _se_attr("_strip_balanced_outer_parens", _strip_balanced_outer_parens)(
        _se_attr("_strip_js_line_comment", _strip_js_line_comment)(expr)
    )
    if not cleaned:
        return None
    branches = _se_attr("_split_js_fallback_branches", _split_js_fallback_branches)(cleaned)
    if len(branches) > 1:
        for branch in branches:
            resolved: str | None = _se_attr("_resolve_js_literal_expr", _resolve_js_literal_expr)(
                branch, str_consts
            )
            if resolved:
                return resolved
        return None
    lit = _se_attr("_JS_QUOTED_LITERAL_RE", _JS_QUOTED_LITERAL_RE).match(cleaned)
    if lit:
        val: str = _se_attr("_unescape_js_literal", _unescape_js_literal)(
            lit.group(2), lit.group(1)
        )
        return val if val else None
    if _se_attr("_JS_IDENT_RE", _JS_IDENT_RE).match(cleaned) and cleaned in str_consts:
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
    for m in _se_attr("_JS_VAR_DECL_RE", _JS_VAR_DECL_RE).finditer(content):
        resolved = _se_attr("_resolve_js_literal_expr", _resolve_js_literal_expr)(
            m.group(2), str_consts
        )
        if resolved is not None:
            str_consts[m.group(1)] = resolved
    for obj_match in _se_attr("_JS_OBJ_RE", _JS_OBJ_RE).finditer(content):
        body = obj_match.group(1)
        fields: dict[str, str] = {}
        for km in _se_attr("_JS_KV_STR_RE", _JS_KV_STR_RE).finditer(body):
            fields[km.group(1).lower()] = km.group(3)
        for vm in _se_attr("_JS_KV_VAR_RE", _JS_KV_VAR_RE).finditer(body):
            k = vm.group(1).lower()
            if k not in fields and vm.group(2) in str_consts:
                fields[k] = str_consts[vm.group(2)]
        raw_pw = fields.get("password") or fields.get("passwd") or fields.get("pwd")
        if not raw_pw:
            hm = _se_attr("_JS_KV_HASH_CALL_PREFIX_RE", _JS_KV_HASH_CALL_PREFIX_RE).search(body)
            if hm:
                raw_pw = _se_attr("_resolve_js_literal_expr", _resolve_js_literal_expr)(
                    _se_attr("_extract_first_js_call_arg", _extract_first_js_call_arg)(
                        body, hm.end()
                    ),
                    str_consts,
                )
        if not raw_pw:
            em = _se_attr("_JS_KV_PW_EXPR_RE", _JS_KV_PW_EXPR_RE).search(body)
            if em:
                raw_pw = _se_attr("_resolve_js_literal_expr", _resolve_js_literal_expr)(
                    em.group(1), str_consts
                )
        password = _se_attr("_clean_plaintext_password", _clean_plaintext_password)(raw_pw)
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
        bm = _se_attr("_JS_KV_BOOL_ADMIN_RE", _JS_KV_BOOL_ADMIN_RE).search(body)
        if bm:
            admin_flag = bm.group(1).lower() in {"true", "1"}
        role_hint, role_from_field = _se_attr("_classify_role_hint", _classify_role_hint)(
            role_val=role_val, admin_flag=admin_flag, username=username, email=email
        )
        accounts.append(
            _se_attr("_SeedAccount", _SeedAccount)(
                username=username,
                email=email,
                password=password,
                role_hint=role_hint,
                role_from_field=role_from_field,
                source_file=rel_path,
            )
        )
    return accounts


__all__ = [
    "_classify_role_hint",
    "_clean_plaintext_password",
    "_extract_first_js_call_arg",
    "_looks_like_password_hash",
    "_parse_js_seed_accounts",
    "_parse_sql_seed_accounts",
    "_resolve_js_literal_expr",
    "_split_js_fallback_branches",
    "_split_sql_values_tuples",
    "_strip_balanced_outer_parens",
    "_strip_js_line_comment",
    "_strip_sql_comments",
    "_unescape_js_literal",
]
