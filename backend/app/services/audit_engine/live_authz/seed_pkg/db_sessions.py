"""Disposable MySQL/PostgreSQL table inspection and fallback session row seeding."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from . import _se_attr
from .constants import (
    _GENERIC_USER_TABLES,
    _SAFE_DB_NAME_RE,
    _SQL_ADMIN_ROLE_RE,
    _SQL_NON_NUMERIC_TYPE_RE,
    _SQL_NUMERIC_TYPE_RE,
    _SQL_SESSION_CREATED_COLS,
    _SQL_SESSION_EXPIRES_COLS,
    _SQL_SESSION_TABLE_RE,
    _SQL_SESSION_TOKEN_COLS,
    _SQL_SESSION_USER_FK_COLS,
    _SQL_USER_ID_NUMERIC_RE,
    _SQL_USER_ID_SAFE_RE,
    _SQL_USER_TABLE_RE,
)
from .db_accounts import _exec_mysql_sql_b64, _exec_postgres_sql_b64
from .spring_config import _detect_session_transport_names


def _format_sql_user_fk_literal(uid: str, fk_data_type: str) -> str | None:
    cleaned = str(uid).strip()
    if not cleaned:
        return None
    dtype = str(fk_data_type or "")
    numeric_type_re = _se_attr("_SQL_NUMERIC_TYPE_RE", _SQL_NUMERIC_TYPE_RE)
    non_numeric_type_re = _se_attr("_SQL_NON_NUMERIC_TYPE_RE", _SQL_NON_NUMERIC_TYPE_RE)
    numeric_id_re = _se_attr("_SQL_USER_ID_NUMERIC_RE", _SQL_USER_ID_NUMERIC_RE)
    safe_id_re = _se_attr("_SQL_USER_ID_SAFE_RE", _SQL_USER_ID_SAFE_RE)
    is_numeric = bool(numeric_type_re.search(dtype)) and not bool(non_numeric_type_re.search(dtype))
    if is_numeric:
        return cleaned if numeric_id_re.match(cleaned) else None
    if non_numeric_type_re.search(dtype):
        return f"'{cleaned}'" if safe_id_re.match(cleaned) else None
    if numeric_id_re.match(cleaned):
        return cleaned
    return f"'{cleaned}'" if safe_id_re.match(cleaned) else None


def _inspect_sql_table_columns(
    exec_sql: Any,
    db_kind: Literal["mysql", "postgres"],
    container: Any,
    db_name: str,
    db_password: str,
    table_name: str,
) -> dict[str, dict[str, str]] | None:
    col_sql = (
        f"SELECT COLUMN_NAME, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COALESCE(EXTRA, ''), DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{table_name}';"
        if db_kind == "mysql"
        else f"SELECT column_name, is_nullable, COALESCE(column_default, ''), is_identity, data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '{table_name}';"
    )
    rc_c, cols_out, _ = exec_sql(container, db_name, db_password, col_sql)
    if rc_c != 0 or not cols_out:
        return None
    cols: dict[str, dict[str, str]] = {}
    safe_db_re = _se_attr("_SAFE_DB_NAME_RE", _SAFE_DB_NAME_RE)
    for line in cols_out.splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        cname = parts[0].strip()
        if not safe_db_re.match(cname):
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
    exec_sql = (
        _se_attr("_exec_mysql_sql_b64", _exec_mysql_sql_b64)
        if db_kind == "mysql"
        else _se_attr("_exec_postgres_sql_b64", _exec_postgres_sql_b64)
    )
    label = "MySQL" if db_kind == "mysql" else "PostgreSQL"
    table_list_sql = (
        "SHOW TABLES;"
        if db_kind == "mysql"
        else "SELECT tablename FROM pg_tables WHERE schemaname = 'public';"
    )
    rc, tables_out, _ = exec_sql(container, db_name, db_password, table_list_sql)
    if rc != 0:
        notes.append(f"Disposable {label} table inspection failed; skipping session seeding")
        return ({}, notes)
    safe_db_re = _se_attr("_SAFE_DB_NAME_RE", _SAFE_DB_NAME_RE)
    existing_tables = {
        line.strip().lower(): line.strip()
        for line in tables_out.splitlines()
        if line.strip() and safe_db_re.match(line.strip())
    }
    session_table_re = _se_attr("_SQL_SESSION_TABLE_RE", _SQL_SESSION_TABLE_RE)
    generic_user_tables = _se_attr("_GENERIC_USER_TABLES", _GENERIC_USER_TABLES)
    sql_user_table_re = _se_attr("_SQL_USER_TABLE_RE", _SQL_USER_TABLE_RE)
    session_table = next(
        (orig for low, orig in existing_tables.items() if session_table_re.search(low)), None
    )
    user_table = next(
        (existing_tables[t] for t in generic_user_tables if t in existing_tables), None
    ) or next(
        (
            orig
            for low, orig in existing_tables.items()
            if sql_user_table_re.search(low) and low != (session_table or "").lower()
        ),
        None,
    )
    if not session_table or not user_table:
        notes.append(f"No matching generic user/session table pair found in disposable {label}")
        return ({}, notes)
    inspect_cols = _se_attr("_inspect_sql_table_columns", _inspect_sql_table_columns)
    sess_cols = inspect_cols(exec_sql, db_kind, container, db_name, db_password, session_table)
    user_cols = inspect_cols(exec_sql, db_kind, container, db_name, db_password, user_table)
    if not sess_cols or not user_cols:
        notes.append(
            f"Disposable {label} column inspection failed for session/user tables ({session_table}/{user_table})"
        )
        return ({}, notes)

    def _pick(cmap: dict[str, dict[str, str]], candidates: Sequence[str]) -> str | None:
        return next((cmap[c]["name"] for c in candidates if c in cmap), None)

    token_col = _pick(sess_cols, _se_attr("_SQL_SESSION_TOKEN_COLS", _SQL_SESSION_TOKEN_COLS))
    user_fk_col = _pick(sess_cols, _se_attr("_SQL_SESSION_USER_FK_COLS", _SQL_SESSION_USER_FK_COLS))
    expires_col = _pick(sess_cols, _se_attr("_SQL_SESSION_EXPIRES_COLS", _SQL_SESSION_EXPIRES_COLS))
    created_col = _pick(sess_cols, _se_attr("_SQL_SESSION_CREATED_COLS", _SQL_SESSION_CREATED_COLS))
    if not token_col or not user_fk_col:
        notes.append(
            f"Skipped generic {label} session seeding on '{session_table}': missing token or user FK column"
        )
        return ({}, notes)
    managed_sess = {c.lower() for c in (token_col, user_fk_col, expires_col, created_col) if c}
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
        return ({}, notes)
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
        return ({}, notes)
    header_name, cookie_name, _ = _se_attr(
        "_detect_session_transport_names", _detect_session_transport_names
    )(Path(project_root) if project_root is not None else None)
    if not header_name and not cookie_name:
        notes.append(
            f"Skipped generic {label} session seeding on '{session_table}': no session header/cookie name detected"
        )
        return ({}, notes)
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
        return ({}, notes)
    fk_dtype = sess_cols[user_fk_col.lower()]["data_type"]
    admin_row: tuple[str, str, str] | None = None
    non_admin_rows: list[tuple[str, str, str]] = []
    seen_users: set[tuple[str, str]] = set()
    col_pos = {name: idx for idx, name in enumerate(select_cols)}
    format_fk = _se_attr("_format_sql_user_fk_literal", _format_sql_user_fk_literal)
    admin_role_re = _se_attr("_SQL_ADMIN_ROLE_RE", _SQL_ADMIN_ROLE_RE)
    for line in users_out.splitlines():
        parts = line.split("\t")
        if len(parts) < 1:
            continue
        raw_uid = parts[col_pos[pk_col]].strip()
        uid_sql = format_fk(raw_uid, fk_dtype)
        if not uid_sql:
            continue
        uname = (
            parts[col_pos[username_col]].strip()
            if username_col and col_pos[username_col] < len(parts)
            else ""
        )
        rval = (
            parts[col_pos[role_col]].strip() if role_col and col_pos[role_col] < len(parts) else ""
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
            bool(rval and admin_role_re.search(rval))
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
        return ({}, notes)
    created_required = bool(
        created_col
        and sess_cols[created_col.lower()]["nullable"] == "NO"
        and not sess_cols[created_col.lower()]["default"]
    )
    seeded_sessions: dict[str, dict[str, Any]] = {}
    for role, raw_uid, uid_sql, uname in selected:
        token = f"sl_sess_{role}_{_se_attr('secrets', secrets).token_hex(16)}"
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
    return (seeded_sessions, notes)


__all__ = [
    "_format_sql_user_fk_literal",
    "_inspect_sql_table_columns",
    "_seed_generic_sql_sessions",
]
