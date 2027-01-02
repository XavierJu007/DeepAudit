"""SQL/SQLite session seeding, RuoYi/generic auth bootstrap, and multi-role session delegation."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any

from ...live_authz_prober import (
    _SQL_ADMIN_ROLE_RE,
    _SQL_SESSION_CREATED_COLS,
    _SQL_SESSION_EXPIRES_COLS,
    _SQL_SESSION_TABLE_RE,
    _SQL_SESSION_TOKEN_COLS,
    _SQL_SESSION_USER_FK_COLS,
    _SQL_USER_TABLE_RE,
    MultiRoleSessionJar,
    _classify_response_guard,
    _detect_session_transport_names,
    _format_sql_user_fk_literal,
    _strip_sql_comments,
)
from . import _ls_attr
from .canary_and_probes import _stack_probe_sync
from .models_and_helpers import (
    _MAX_MANIFEST_BYTES,
    _SAFE_DB_NAME_RE,
    _SKIP_SCAN_DIRS,
    _collect_spring_configs,
    _safe_read_text,
    _safe_rel_posix,
)

_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


_SESSION_SQL_FILE_RE = re.compile(r"^(?:schema|data|init|seed).*\.sql$", re.I)


_SESSION_SEED_DATA_FILE_RE = re.compile(r"^(?:data|seed).*\.sql$", re.I)


_SQL_CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([`\"\[\]\w.]+)\s*\(", re.I
)


_SQL_INSERT_INTO_RE = re.compile(
    r"\bINSERT\s+(?:LOW_PRIORITY\s+|DELAYED\s+|HIGH_PRIORITY\s+)?"
    r"(?:IGNORE\s+|OR\s+(?:IGNORE|REPLACE|ABORT|FAIL|ROLLBACK)\s+)?"
    r"INTO\s+([`\"\[\]\w.]+)\s*\(([^)]+)\)\s*VALUES\s*",
    re.I,
)


_SQL_CONSTRAINT_START_RE = re.compile(
    r"^(?:PRIMARY|UNIQUE|KEY|INDEX|CONSTRAINT|FOREIGN|CHECK|FULLTEXT|SPATIAL)\b", re.I
)


_SQL_NOT_NULL_RE = re.compile(r"\bNOT\s+NULL\b", re.I)


_SQL_AUTO_ID_RE = re.compile(
    r"\b(?:AUTO_INCREMENT|IDENTITY|GENERATED|SERIAL|BIGSERIAL|SMALLSERIAL)\b", re.I
)


_SQL_HAS_DEFAULT_RE = re.compile(
    r"\b(?:DEFAULT|AUTO_INCREMENT|IDENTITY|GENERATED|SERIAL|BIGSERIAL|SMALLSERIAL)\b", re.I
)


_SESSION_SQL_MAX_FILES = 8


_SQLITE_DB_SUFFIXES: tuple[str, ...] = (".db", ".sqlite", ".sqlite3")


_SQLITE_MAX_DB_BYTES = 32 * 1024 * 1024


_SQLITE_MAX_DB_FILES = 6


_SQLITE_EPOCH_2099 = 4102444799


_SQLITE_TRANSPORT_SCAN_EXTS: tuple[str, ...] = (".py", ".go", ".js", ".ts", ".mjs", ".cjs")


_SQLITE_HDR_LOOKUP_RE = re.compile(
    r"""(?:\bheaders(?:\.get)?\s*[\[(]\s*|\.getHeader\s*\(\s*|\bHeader\.Get\s*\(\s*|\breq\.get\s*\(\s*)["']([A-Za-z0-9_-]{2,64})["']""",
    re.IGNORECASE,
)


_SQLITE_COOKIE_LOOKUP_RE = re.compile(
    r"""(?:\bcookies(?:\.get)?\s*[\[(]\s*|\bCookie\s*\(\s*|\bgetCookie\s*\(\s*)["']([A-Za-z0-9_-]{2,64})["']""",
    re.IGNORECASE,
)


_SQLITE_IGNORED_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "content-type",
        "content-length",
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
        "x-request-id",
        "x-requested-with",
    }
)


_SQLITE_SESSION_NAME_HINT_RE = re.compile(
    r"(?:session|sess|sid|token|auth)", re.IGNORECASE
)


_SQLITE_DDL_HINT_RE = re.compile(
    r"(?:jdbc:sqlite:|\bAUTOINCREMENT\b|\bINTEGER\s+PRIMARY\s+KEY\b)", re.IGNORECASE
)


_SQLITE_INT_TYPE_RE = re.compile(r"\b(?:int|integer|bigint|smallint|numeric)\b", re.IGNORECASE)


def _detect_sqlite_db_files(root: Path) -> list[Path]:
    """Locate bounded non-symlink SQLite database files under root, data/, db/, sql/, instance/."""
    try:
        resolved_root = root.resolve(strict=True)
    except OSError:
        return []
    found: list[Path] = []
    seen: set[Path] = set()
    for subdir in (resolved_root, resolved_root / 'data', resolved_root / 'db', resolved_root / 'sql', resolved_root / 'instance'):
        if subdir.is_symlink() or not subdir.is_dir():
            continue
        for entry in sorted(subdir.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.suffix.lower() not in _ls_attr('_SQLITE_DB_SUFFIXES', _SQLITE_DB_SUFFIXES):
                continue
            try:
                resolved = entry.resolve(strict=True)
                if not resolved.is_relative_to(resolved_root) or resolved in seen:
                    continue
                if resolved.stat().st_size > _ls_attr('_SQLITE_MAX_DB_BYTES', _SQLITE_MAX_DB_BYTES) or resolved.stat().st_size == 0:
                    continue
            except OSError:
                continue
            seen.add(resolved)
            found.append(resolved)
            if len(found) >= _ls_attr('_SQLITE_MAX_DB_FILES', _SQLITE_MAX_DB_FILES):
                return found
    return found


def _detect_generic_session_transport_names(root: Path) -> tuple[str | None, str | None]:
    """Scan bounded non-symlink source files for explicit session header/cookie lookups."""
    try:
        resolved_root = root.resolve(strict=True)
    except OSError:
        return (None, None)
    header_name: str | None = None
    cookie_name: str | None = None
    scanned = 0
    for folder, dirs, files in _ls_attr('os', os).walk(resolved_root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _ls_attr('_SKIP_SCAN_DIRS', _SKIP_SCAN_DIRS) and (not d.startswith('.')))
        if len(Path(folder).relative_to(resolved_root).parts) > 4:
            dirs[:] = []
            continue
        for fname in sorted(files):
            low = fname.lower()
            if not low.endswith(_ls_attr('_SQLITE_TRANSPORT_SCAN_EXTS', _SQLITE_TRANSPORT_SCAN_EXTS)) or low.startswith('test_') or low.endswith(('_test.go', '_test.py')):
                continue
            fpath = Path(folder) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            text = _ls_attr('_safe_read_text', _safe_read_text)(fpath, max_bytes=64 * 1024)
            if not text:
                continue
            scanned += 1
            if header_name is None:
                for m in _ls_attr('_SQLITE_HDR_LOOKUP_RE', _SQLITE_HDR_LOOKUP_RE).finditer(text):
                    cand = m.group(1).strip()
                    if cand.lower() not in _ls_attr('_SQLITE_IGNORED_HEADERS', _SQLITE_IGNORED_HEADERS) and _ls_attr('_SQLITE_SESSION_NAME_HINT_RE', _SQLITE_SESSION_NAME_HINT_RE).search(cand):
                        header_name = cand
                        break
            if cookie_name is None:
                for m in _ls_attr('_SQLITE_COOKIE_LOOKUP_RE', _SQLITE_COOKIE_LOOKUP_RE).finditer(text):
                    cand = m.group(1).strip()
                    if _ls_attr('_SQLITE_SESSION_NAME_HINT_RE', _SQLITE_SESSION_NAME_HINT_RE).search(cand):
                        cookie_name = cand
                        break
            if header_name and cookie_name or scanned >= 24:
                return (header_name, cookie_name)
    return (header_name, cookie_name)


def _select_session_seed_users(rows: Sequence[Mapping[str, Any]], *, fk_dtype: str) -> list[tuple[str, str, str, str]]:
    admin_row: tuple[str, str, str] | None = None
    non_admin_rows: list[tuple[str, str, str]] = []
    seen_users: set[tuple[str, str]] = set()
    for row_map in rows:
        raw_uid = row_map.get('id')
        if raw_uid is None:
            raw_uid = row_map.get('user_id')
        if raw_uid is None:
            continue
        raw_uid_str = str(raw_uid).strip()
        uid_sql = _ls_attr('_format_sql_user_fk_literal', _format_sql_user_fk_literal)(raw_uid_str, fk_dtype)
        if not uid_sql:
            continue
        uname = str(row_map.get('username') or row_map.get('user_name') or row_map.get('login') or row_map.get('login_name') or row_map.get('email') or '').strip()
        rval = str(row_map.get('role') or row_map.get('roles') or row_map.get('role_name') or row_map.get('role_key') or row_map.get('user_role') or '').strip()
        flag_val = str(row_map.get('is_admin') or row_map.get('is_superuser') or row_map.get('admin') or '').strip().lower()
        dedupe_key = (raw_uid_str, uname.lower())
        if dedupe_key in seen_users:
            continue
        seen_users.add(dedupe_key)
        is_admin = bool(rval and _ls_attr('_SQL_ADMIN_ROLE_RE', _SQL_ADMIN_ROLE_RE).search(rval)) or flag_val in {'1', 'true', 'yes'} or uname.lower() == 'admin'
        if is_admin and admin_row is None:
            admin_row = (raw_uid_str, uid_sql, uname)
        elif not is_admin and len(non_admin_rows) < 2:
            non_admin_rows.append((raw_uid_str, uid_sql, uname))
    selected: list[tuple[str, str, str, str]] = []
    if admin_row is not None:
        selected.append(('admin', *admin_row))
    for role_name, user_row in zip(('user_a', 'user_b'), non_admin_rows, strict=False):
        selected.append((role_name, *user_row))
    return selected


def _pick_session_table_spec(tables: Mapping[str, Mapping[str, dict[str, Any]]]) -> tuple[str, dict[str, dict[str, Any]], str, dict[str, Any]] | None:
    user_table_name: str | None = None
    user_cols: dict[str, dict[str, Any]] = {}
    session_table_name: str | None = None
    session_spec: dict[str, Any] = {}
    for tlow, raw_cols in tables.items():
        cols = {k: v for k, v in raw_cols.items() if k != '_table_name'}
        orig_name = raw_cols['_table_name']['name']
        if not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(orig_name):
            continue
        if user_table_name is None and _ls_attr('_SQL_USER_TABLE_RE', _SQL_USER_TABLE_RE).search(tlow):
            has_pk = 'id' in cols or 'user_id' in cols
            has_ident = any(k in cols for k in ('username', 'email', 'role'))
            if has_pk and has_ident:
                user_table_name = orig_name
                user_cols = cols
        if session_table_name is None and _ls_attr('_SQL_SESSION_TABLE_RE', _SQL_SESSION_TABLE_RE).search(tlow):
            token_col = next((cols[c]['name'] for c in _ls_attr('_SQL_SESSION_TOKEN_COLS', _SQL_SESSION_TOKEN_COLS) if c in cols), None)
            user_fk_col = next((cols[c]['name'] for c in _ls_attr('_SQL_SESSION_USER_FK_COLS', _SQL_SESSION_USER_FK_COLS) if c in cols), None)
            expires_col = next((cols[c]['name'] for c in _ls_attr('_SQL_SESSION_EXPIRES_COLS', _SQL_SESSION_EXPIRES_COLS) if c in cols), None)
            created_col = next((cols[c]['name'] for c in _ls_attr('_SQL_SESSION_CREATED_COLS', _SQL_SESSION_CREATED_COLS) if c in cols), None)
            if not token_col or not user_fk_col:
                continue
            managed = {c.lower() for c in (token_col, user_fk_col, expires_col, created_col) if c}
            unsupported = any((meta['not_null'] and (not meta['has_default']) for cname_low, meta in cols.items() if cname_low not in managed))
            if unsupported:
                continue
            session_table_name = orig_name
            session_spec = {'token_col': token_col, 'user_fk_col': user_fk_col, 'fk_data_type': cols[user_fk_col.lower()]['data_type'], 'expires_col': expires_col, 'expires_data_type': cols[expires_col.lower()]['data_type'] if expires_col else '', 'created_col': created_col, 'created_data_type': cols[created_col.lower()]['data_type'] if created_col else '', 'created_required': bool(created_col and cols[created_col.lower()]['not_null'] and (not cols[created_col.lower()]['has_default']))}
    if not user_table_name or not session_table_name:
        return None
    return (user_table_name, user_cols, session_table_name, session_spec)


def _inspect_sqlite_db_tables_and_users(db_path: Path) -> tuple[dict[str, dict[str, dict[str, Any]]], list[tuple[str, list[dict[str, Any]]]]] | None:
    """Safely inspect a SQLite DB file read-only with trusted_schema=OFF."""
    if db_path.is_symlink() or not db_path.is_file():
        return None
    try:
        if db_path.stat().st_size > _ls_attr('_SQLITE_MAX_DB_BYTES', _SQLITE_MAX_DB_BYTES) or db_path.stat().st_size == 0:
            return None
        uri = f"file:{_ls_attr('urllib', urllib).parse.quote(str(db_path.resolve(strict=True)))}?mode=ro"
        conn = _ls_attr('sqlite3', sqlite3).connect(uri, uri=True, timeout=5.0)
    except (OSError, sqlite3.Error):
        return None
    try:
        conn.execute('PRAGMA trusted_schema = OFF;')
        raw_tables = conn.execute("SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;").fetchall()
        tables: dict[str, dict[str, dict[str, Any]]] = {}
        for tname, ddl in raw_tables:
            if not isinstance(tname, str) or not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(tname):
                continue
            if 'virtual table' in str(ddl).lower():
                continue
            col_rows = conn.execute(f'PRAGMA table_info("{tname}");').fetchall()
            col_map: dict[str, dict[str, Any]] = {}
            for _cid, cname, ctype, notnull, dflt_value, pk in col_rows:
                if not isinstance(cname, str) or not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(cname):
                    continue
                ctype_low = str(ctype or '').lower()
                is_int_pk = bool(pk) and ctype_low == 'integer'
                col_map[cname.lower()] = {'name': cname, 'data_type': ctype_low, 'not_null': bool(notnull), 'has_default': dflt_value is not None or is_int_pk, 'auto_id': is_int_pk}
            if col_map:
                tables[tname.lower()] = {'_table_name': {'name': tname}, **col_map}
        picked = _ls_attr('_pick_session_table_spec', _pick_session_table_spec)(tables)
        if picked is None:
            return None
        user_table_name, user_cols, _session_table_name, _session_spec = picked
        if not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(user_table_name):
            return None
        user_col_names = [meta['name'] for meta in user_cols.values() if _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(meta['name'])]
        if not user_col_names:
            return None
        select_cols = ', '.join(f'"{c}"' for c in user_col_names)
        raw_users = conn.execute(f'SELECT {select_cols} FROM "{user_table_name}" LIMIT 50;').fetchall()
        user_rows = [{c.lower(): val for c, val in zip(user_col_names, row, strict=True)} for row in raw_users]
        return (tables, [(user_table_name, user_rows)])
    except sqlite3.Error:
        return None
    finally:
        with _ls_attr('suppress', suppress)(Exception):
            conn.close()


def _plan_sqlite_session_seed(root: Path, *, db_path: Path | None=None, header_name: str | None=None, cookie_name: str | None=None) -> dict[str, Any] | None:
    """Plan isolated SQLite session-table seeding from a .db/.sqlite/.sqlite3 file or init SQL DDL."""
    try:
        resolved_root = Path(root).resolve(strict=True)
    except OSError:
        return None
    if not resolved_root.is_dir():
        return None
    configs = _ls_attr('_collect_spring_configs', _collect_spring_configs)(resolved_root)
    det_hdr, det_ck, data_locations = _ls_attr('_detect_session_transport_names', _detect_session_transport_names)(resolved_root, spring_configs=configs)
    if header_name is None and cookie_name is None:
        header_name, cookie_name = (det_hdr, det_ck)
    if not header_name and (not cookie_name):
        g_hdr, g_ck = _ls_attr('_detect_generic_session_transport_names', _detect_generic_session_transport_names)(resolved_root)
        header_name = header_name or g_hdr
        cookie_name = cookie_name or g_ck
    if not header_name and (not cookie_name):
        return None
    candidates: list[Path] = []
    if db_path is not None:
        cand = Path(db_path)
        if not cand.is_symlink() and cand.is_file():
            try:
                resolved_cand = cand.resolve(strict=True)
                if resolved_cand.is_relative_to(resolved_root):
                    candidates.append(resolved_cand)
            except OSError:
                pass
    else:
        candidates = _ls_attr('_detect_sqlite_db_files', _detect_sqlite_db_files)(resolved_root)
    for cand in candidates:
        inspected = _ls_attr('_inspect_sqlite_db_tables_and_users', _inspect_sqlite_db_tables_and_users)(cand)
        if inspected is None:
            continue
        tables, user_sources = inspected
        picked = _ls_attr('_pick_session_table_spec', _pick_session_table_spec)(tables)
        if picked is None:
            continue
        _user_table_name, _user_cols, session_table_name, session_spec = picked
        user_rows = user_sources[0][1] if user_sources else []
        selected = _ls_attr('_select_session_seed_users', _select_session_seed_users)(user_rows, fk_dtype=session_spec['fk_data_type'])
        if not selected:
            continue
        rel_db = _ls_attr('_safe_rel_posix', _safe_rel_posix)(resolved_root, cand)
        return {'dialect': 'sqlite', 'db_path': rel_db, 'session_table': session_table_name, **session_spec, 'header_name': header_name, 'cookie_name': cookie_name, 'data_locations': data_locations, 'users': selected}
    sql_files = _ls_attr('_collect_bounded_sql_seed_files', _collect_bounded_sql_seed_files)(resolved_root)
    seen_rels = {rel for rel, _ in sql_files}
    for entry in sorted(resolved_root.iterdir(), key=lambda p: p.name.lower()):
        if len(sql_files) >= _ls_attr('_SESSION_SQL_MAX_FILES', _SESSION_SQL_MAX_FILES):
            break
        if entry.is_symlink() or not entry.is_file() or (not _ls_attr('_SESSION_SQL_FILE_RE', _SESSION_SQL_FILE_RE).match(entry.name)):
            continue
        rel = _ls_attr('_safe_rel_posix', _safe_rel_posix)(resolved_root, entry)
        if rel and rel not in seen_rels:
            text = _ls_attr('_safe_read_text', _safe_read_text)(entry, max_bytes=_ls_attr('_MAX_MANIFEST_BYTES', _MAX_MANIFEST_BYTES))
            if text:
                seen_rels.add(rel)
                sql_files.append((rel, text))
    if not sql_files:
        return None
    tables = _ls_attr('_parse_create_tables', _parse_create_tables)([text for _, text in sql_files])
    picked = _ls_attr('_pick_session_table_spec', _pick_session_table_spec)(tables)
    if picked is None:
        return None
    user_table_name, _user_cols, session_table_name, session_spec = picked
    data_files = [(rel, text) for rel, text in sql_files if _ls_attr('_SESSION_SEED_DATA_FILE_RE', _SESSION_SEED_DATA_FILE_RE).match(Path(rel).name)] or sql_files
    parsed_rows: list[dict[str, Any]] = []
    for _rel, text in data_files:
        cleaned = _ls_attr('_strip_sql_comments', _strip_sql_comments)(text)
        for match in _ls_attr('_SQL_INSERT_INTO_RE', _SQL_INSERT_INTO_RE).finditer(cleaned):
            if _ls_attr('_unquote_sql_ident', _unquote_sql_ident)(match.group(1)).lower() != user_table_name.lower():
                continue
            ins_cols = [_ls_attr('_unquote_sql_ident', _unquote_sql_ident)(c).lower() for c in match.group(2).split(',')]
            for row in _ls_attr('_parse_sql_tuples', _parse_sql_tuples)(cleaned, match.end()):
                if len(row) == len(ins_cols):
                    parsed_rows.append({col: val for col, (val, _quoted) in zip(ins_cols, row, strict=True)})
    selected = _ls_attr('_select_session_seed_users', _select_session_seed_users)(parsed_rows, fk_dtype=session_spec['fk_data_type'])
    if not selected:
        return None
    return {'dialect': 'sqlite', 'db_path': None, 'session_table': session_table_name, **session_spec, 'header_name': header_name, 'cookie_name': cookie_name, 'data_locations': data_locations, 'users': selected}


def _materialize_sqlite_session_seed(plan: Mapping[str, Any], *, target_db_path: Path | None=None) -> tuple[str, str, dict[str, dict[str, Any]]]:
    """Generate SQLite-safe session seed SQL and optionally insert rows into an isolated DB copy."""
    session_table = str(plan['session_table'])
    token_col = str(plan['token_col'])
    user_fk_col = str(plan['user_fk_col'])
    expires_col = plan.get('expires_col')
    expires_dtype = str(plan.get('expires_data_type') or '')
    created_col = plan.get('created_col')
    created_dtype = str(plan.get('created_data_type') or '')
    created_required = bool(plan.get('created_required'))
    header_name = plan.get('header_name')
    cookie_name = plan.get('cookie_name')
    for ident in (session_table, token_col, user_fk_col, expires_col, created_col):
        if ident is not None and (not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(str(ident))):
            raise ValueError(f'Unsafe SQL identifier in SQLite session seed plan: {ident!r}')
    expires_is_int = bool(_ls_attr('_SQLITE_INT_TYPE_RE', _SQLITE_INT_TYPE_RE).search(expires_dtype))
    created_is_int = bool(_ls_attr('_SQLITE_INT_TYPE_RE', _SQLITE_INT_TYPE_RE).search(created_dtype))
    now_epoch = int(_ls_attr('time', time).time())
    lines: list[str] = []
    param_rows: list[tuple[list[str], list[Any]]] = []
    sessions: dict[str, dict[str, Any]] = {}
    for role, raw_uid, uid_sql, uname in plan['users']:
        tok = f"sl_sess_{role}_{_ls_attr('secrets', secrets).token_hex(16)}"
        cols = [token_col, user_fk_col]
        sql_vals = [f"'{tok}'", str(uid_sql)]
        fk_param: Any = int(str(raw_uid).strip()) if _ls_attr('_SQLITE_INT_TYPE_RE', _SQLITE_INT_TYPE_RE).search(str(plan.get('fk_data_type') or '')) and str(raw_uid).strip().isdigit() else int(str(uid_sql).strip()) if str(uid_sql).strip().isdigit() else str(raw_uid).strip()
        params: list[Any] = [tok, fk_param]
        if expires_col:
            cols.append(str(expires_col))
            if expires_is_int:
                sql_vals.append(str(_ls_attr('_SQLITE_EPOCH_2099', _SQLITE_EPOCH_2099)))
                params.append(_ls_attr('_SQLITE_EPOCH_2099', _SQLITE_EPOCH_2099))
            else:
                sql_vals.append("'2099-12-31 23:59:59'")
                params.append('2099-12-31 23:59:59')
        if created_required and created_col:
            cols.append(str(created_col))
            if created_is_int:
                sql_vals.append(str(now_epoch))
                params.append(now_epoch)
            else:
                sql_vals.append('CURRENT_TIMESTAMP')
                params.append(_ls_attr('time', time).strftime('%Y-%m-%d %H:%M:%S', _ls_attr('time', time).gmtime(now_epoch)))
        lines.append(f'''INSERT INTO "{session_table}" ({', '.join(f'{c}' for c in cols)}) VALUES ({', '.join(sql_vals)});''')
        param_rows.append((cols, params))
        sessions[str(role)] = {'headers': {str(header_name): tok} if header_name else {}, 'cookies': {str(cookie_name): tok} if cookie_name else {}, 'user_id': int(raw_uid) if str(raw_uid).isdigit() else str(raw_uid), 'username': str(uname) or None, 'secrets': [tok]}
    if target_db_path is not None:
        dest = Path(target_db_path)
        if dest.is_symlink() or not dest.is_file():
            raise ValueError(f'Unsafe or missing SQLite seed target DB: {target_db_path}')
        conn = _ls_attr('sqlite3', sqlite3).connect(str(dest), timeout=5.0)
        try:
            conn.execute('PRAGMA trusted_schema = OFF;')
            with conn:
                for cols, params in param_rows:
                    col_sql = ', '.join(f'"{c}"' for c in cols)
                    placeholders = ', '.join('?' for _ in params)
                    conn.execute(f'INSERT INTO "{session_table}" ({col_sql}) VALUES ({placeholders})', params)
            jmode = conn.execute('PRAGMA journal_mode;').fetchone()
            if jmode and str(jmode[0]).lower() == 'wal':
                conn.execute('PRAGMA wal_checkpoint(TRUNCATE);')
        finally:
            conn.close()
    sql = '\n'.join(lines) + '\n'
    sql_b64 = _ls_attr('base64', base64).b64encode(sql.encode('utf-8')).decode('ascii')
    return (sql, sql_b64, sessions)


def _seed_sqlite_db_copy(source_db: Path, dest_db: Path, plan: Mapping[str, Any]) -> tuple[str, str, dict[str, dict[str, Any]]]:
    """Copy a regular non-symlink SQLite DB (plus optional WAL/SHM) and seed session rows in dest_db."""
    src = Path(source_db)
    if src.is_symlink() or not src.is_file():
        raise ValueError(f'Refusing to copy symlink or non-file SQLite DB: {source_db}')
    size = src.stat().st_size
    if size == 0 or size > _ls_attr('_SQLITE_MAX_DB_BYTES', _SQLITE_MAX_DB_BYTES):
        raise ValueError(f'SQLite DB size out of bounds ({size} bytes)')
    dst = Path(dest_db)
    if dst.is_symlink():
        raise ValueError(f'Refusing to write to symlink destination: {dest_db}')
    dst.parent.mkdir(parents=True, exist_ok=True)
    _ls_attr('shutil', shutil).copyfile(src, dst)
    for sidecar in ('-wal', '-shm'):
        sc_src = src.with_name(src.name + sidecar)
        if sc_src.is_file() and (not sc_src.is_symlink()) and (sc_src.stat().st_size <= _ls_attr('_SQLITE_MAX_DB_BYTES', _SQLITE_MAX_DB_BYTES)):
            _ls_attr('shutil', shutil).copyfile(sc_src, dst.with_name(dst.name + sidecar))
    return _ls_attr('_materialize_sqlite_session_seed', _materialize_sqlite_session_seed)(plan, target_db_path=dst)


def _collect_bounded_sql_seed_files(root: Path) -> list[tuple[str, str]]:
    """Collect up to 8 non-symlink schema/data/init/seed SQL files (max 256 KiB each)."""
    try:
        resolved_root = root.resolve(strict=True)
    except OSError:
        return []
    files: list[tuple[str, str]] = []
    seen: set[str] = set()
    for rel_dir in ('src/main/resources', 'sql', 'db'):
        subdir = resolved_root / rel_dir
        if subdir.is_symlink() or not subdir.is_dir():
            continue
        for entry in sorted(subdir.iterdir(), key=lambda p: p.name.lower()):
            if not _ls_attr('_SESSION_SQL_FILE_RE', _SESSION_SQL_FILE_RE).match(entry.name):
                continue
            if entry.is_symlink() or not entry.is_file():
                continue
            rel = _ls_attr('_safe_rel_posix', _safe_rel_posix)(resolved_root, entry)
            if not rel or rel in seen:
                continue
            text = _ls_attr('_safe_read_text', _safe_read_text)(entry, max_bytes=_ls_attr('_MAX_MANIFEST_BYTES', _MAX_MANIFEST_BYTES))
            if not text:
                continue
            seen.add(rel)
            files.append((rel, text))
            if len(files) >= _ls_attr('_SESSION_SQL_MAX_FILES', _SESSION_SQL_MAX_FILES):
                return files
    return files


def _unquote_sql_ident(raw: str) -> str:
    last = raw.strip().rsplit(".", 1)[-1].strip()
    return last.strip('`"[]')


def _extract_paren_block(sql: str, open_idx: int) -> tuple[str, int] | None:
    if open_idx >= len(sql) or sql[open_idx] != "(":
        return None
    depth = 0
    in_single = False
    in_double = False
    i = open_idx
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if in_single:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'" and nxt == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return sql[open_idx + 1 : i], i + 1
        i += 1
    return None


def _split_top_level_commas(body: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        nxt = body[i + 1] if i + 1 < n else ""
        if in_single:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(nxt)
                i += 2
                continue
            if ch == "'" and nxt == "'":
                buf.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
        elif ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            chunk = "".join(buf).strip()
            if chunk:
                parts.append(chunk)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_sql_tuples(text: str, start_idx: int) -> list[list[tuple[str | None, bool]]]:
    """Parse ``VALUES (...), (...);`` tuples preserving ``(value, was_quoted)``."""
    tuples: list[list[tuple[str | None, bool]]] = []
    i = start_idx
    n = len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n or text[i] != "(":
            break
        i += 1
        row: list[tuple[str | None, bool]] = []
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
                    if was_quoted:
                        row.append((tok, True))
                    elif not tok or tok.upper() == "NULL":
                        row.append((None, False))
                    else:
                        row.append((tok, False))
                    i += 1
                    break
                depth -= 1
                buf.append(ch)
                i += 1
                continue
            if ch == "," and depth == 0:
                tok = "".join(buf).strip()
                if was_quoted:
                    row.append((tok, True))
                elif not tok or tok.upper() == "NULL":
                    row.append((None, False))
                else:
                    row.append((tok, False))
                buf = []
                was_quoted = False
                i += 1
                continue
            buf.append(ch)
            i += 1
        if row:
            tuples.append(row)
        while i < n and text[i].isspace():
            i += 1
        if i < n and text[i] == ",":
            i += 1
            continue
        break
    return tuples


def _parse_create_tables(sql_texts: Sequence[str]) -> dict[str, dict[str, dict[str, Any]]]:
    tables: dict[str, dict[str, dict[str, Any]]] = {}
    for raw_sql in sql_texts:
        cleaned = _ls_attr('_strip_sql_comments', _strip_sql_comments)(raw_sql)
        for match in _ls_attr('_SQL_CREATE_TABLE_RE', _SQL_CREATE_TABLE_RE).finditer(cleaned):
            tname = _ls_attr('_unquote_sql_ident', _unquote_sql_ident)(match.group(1))
            if not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(tname):
                continue
            extracted = _ls_attr('_extract_paren_block', _extract_paren_block)(cleaned, match.end() - 1)
            if extracted is None:
                continue
            body, _ = extracted
            col_map: dict[str, dict[str, Any]] = {}
            for item in _ls_attr('_split_top_level_commas', _split_top_level_commas)(body):
                if _ls_attr('_SQL_CONSTRAINT_START_RE', _SQL_CONSTRAINT_START_RE).match(item):
                    continue
                col_match = _ls_attr('re', re).match('^\\s*([`"\\[\\]A-Za-z0-9_]+)\\s+(.+)$', item, _ls_attr('re', re).S)
                if not col_match:
                    continue
                cname = _ls_attr('_unquote_sql_ident', _unquote_sql_ident)(col_match.group(1))
                if not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(cname):
                    continue
                rest = col_match.group(2).strip()
                dtype_token = rest.split(None, 1)[0] if rest else ''
                col_map[cname.lower()] = {'name': cname, 'data_type': dtype_token.lower(), 'not_null': bool(_ls_attr('_SQL_NOT_NULL_RE', _SQL_NOT_NULL_RE).search(rest)), 'has_default': bool(_ls_attr('_SQL_HAS_DEFAULT_RE', _SQL_HAS_DEFAULT_RE).search(rest)), 'auto_id': bool(_ls_attr('_SQL_AUTO_ID_RE', _SQL_AUTO_ID_RE).search(rest))}
            if col_map:
                tables[tname.lower()] = {'_table_name': {'name': tname}, **col_map}
    return tables


def _plan_sql_session_seed(root: Path) -> dict[str, Any] | None:
    """Plan isolated H2/embedded SQL session-table seeding from bounded schema/data/config files."""
    sql_files = _ls_attr('_collect_bounded_sql_seed_files', _collect_bounded_sql_seed_files)(root)
    if not sql_files:
        return None
    tables = _ls_attr('_parse_create_tables', _parse_create_tables)([text for _, text in sql_files])
    if not tables:
        return None
    user_table_name: str | None = None
    user_cols: dict[str, dict[str, Any]] = {}
    session_table_name: str | None = None
    session_cols: dict[str, dict[str, Any]] = {}
    session_spec: dict[str, Any] = {}
    for tlow, raw_cols in tables.items():
        cols = {k: v for k, v in raw_cols.items() if k != '_table_name'}
        orig_name = raw_cols['_table_name']['name']
        if not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(orig_name):
            continue
        if user_table_name is None and _ls_attr('_SQL_USER_TABLE_RE', _SQL_USER_TABLE_RE).search(tlow):
            has_pk = 'id' in cols or 'user_id' in cols
            has_ident = any(k in cols for k in ('username', 'email', 'role'))
            if has_pk and has_ident:
                user_table_name = orig_name
                user_cols = cols
        if session_table_name is None and _ls_attr('_SQL_SESSION_TABLE_RE', _SQL_SESSION_TABLE_RE).search(tlow):
            token_col = next((cols[c]['name'] for c in _ls_attr('_SQL_SESSION_TOKEN_COLS', _SQL_SESSION_TOKEN_COLS) if c in cols), None)
            user_fk_col = next((cols[c]['name'] for c in _ls_attr('_SQL_SESSION_USER_FK_COLS', _SQL_SESSION_USER_FK_COLS) if c in cols), None)
            expires_col = next((cols[c]['name'] for c in _ls_attr('_SQL_SESSION_EXPIRES_COLS', _SQL_SESSION_EXPIRES_COLS) if c in cols), None)
            created_col = next((cols[c]['name'] for c in _ls_attr('_SQL_SESSION_CREATED_COLS', _SQL_SESSION_CREATED_COLS) if c in cols), None)
            if not token_col or not user_fk_col:
                continue
            managed = {c.lower() for c in (token_col, user_fk_col, expires_col, created_col) if c}
            unsupported = any((meta['not_null'] and (not meta['has_default']) for cname_low, meta in cols.items() if cname_low not in managed))
            if unsupported:
                continue
            session_table_name = orig_name
            session_cols = cols
            session_spec = {'token_col': token_col, 'user_fk_col': user_fk_col, 'fk_data_type': cols[user_fk_col.lower()]['data_type'], 'expires_col': expires_col, 'created_col': created_col, 'created_required': bool(created_col and cols[created_col.lower()]['not_null'] and (not cols[created_col.lower()]['has_default']))}
    if not user_table_name or not session_table_name or (not session_cols):
        return None
    configs = _ls_attr('_collect_spring_configs', _collect_spring_configs)(root)
    header_name, cookie_name, data_locations = _ls_attr('_detect_session_transport_names', _detect_session_transport_names)(root, spring_configs=configs)
    if not header_name and (not cookie_name):
        return None
    user_pk_low = 'id' if 'id' in user_cols else 'user_id'
    if user_pk_low not in user_cols:
        return None
    fk_dtype = session_spec['fk_data_type']
    data_files = [(rel, text) for rel, text in sql_files if _ls_attr('_SESSION_SEED_DATA_FILE_RE', _SESSION_SEED_DATA_FILE_RE).match(Path(rel).name)]
    if not data_files:
        data_files = sql_files
    admin_row: tuple[str, str, str] | None = None
    non_admin_rows: list[tuple[str, str, str]] = []
    seen_users: set[tuple[str, str]] = set()
    for _rel, text in data_files:
        cleaned = _ls_attr('_strip_sql_comments', _strip_sql_comments)(text)
        for match in _ls_attr('_SQL_INSERT_INTO_RE', _SQL_INSERT_INTO_RE).finditer(cleaned):
            ins_table = _ls_attr('_unquote_sql_ident', _unquote_sql_ident)(match.group(1))
            if ins_table.lower() != user_table_name.lower():
                continue
            ins_cols = [_ls_attr('_unquote_sql_ident', _unquote_sql_ident)(c).lower() for c in match.group(2).split(',')]
            for row in _ls_attr('_parse_sql_tuples', _parse_sql_tuples)(cleaned, match.end()):
                if len(row) != len(ins_cols):
                    continue
                row_map = {col: val for col, (val, _quoted) in zip(ins_cols, row, strict=True)}
                raw_uid = row_map.get('id') or row_map.get('user_id')
                if raw_uid is None:
                    continue
                uid_sql = _ls_attr('_format_sql_user_fk_literal', _format_sql_user_fk_literal)(raw_uid, fk_dtype)
                if not uid_sql:
                    continue
                uname = (row_map.get('username') or row_map.get('user_name') or row_map.get('login') or row_map.get('login_name') or row_map.get('email') or '').strip()
                rval = (row_map.get('role') or row_map.get('roles') or row_map.get('role_name') or row_map.get('role_key') or row_map.get('user_role') or '').strip()
                flag_val = (row_map.get('is_admin') or row_map.get('is_superuser') or row_map.get('admin') or '').strip().lower()
                dedupe_key = (raw_uid.strip(), uname.lower())
                if dedupe_key in seen_users:
                    continue
                seen_users.add(dedupe_key)
                is_admin = bool(rval and _ls_attr('_SQL_ADMIN_ROLE_RE', _SQL_ADMIN_ROLE_RE).search(rval)) or flag_val in {'1', 'true', 'yes'} or uname.lower() == 'admin'
                if is_admin and admin_row is None:
                    admin_row = (raw_uid.strip(), uid_sql, uname)
                elif not is_admin and len(non_admin_rows) < 2:
                    non_admin_rows.append((raw_uid.strip(), uid_sql, uname))
    selected: list[tuple[str, str, str, str]] = []
    if admin_row is not None:
        selected.append(('admin', *admin_row))
    for role_name, user_row in zip(('user_a', 'user_b'), non_admin_rows, strict=False):
        selected.append((role_name, *user_row))
    if not selected:
        return None
    if not data_locations:
        default_data = root / 'src/main/resources/data.sql'
        if default_data.is_file() and (not default_data.is_symlink()):
            data_locations = ['classpath:data.sql']
    corpus_hint = '\n'.join([*(text for _, text in configs), *(text for _, text in sql_files)])
    dialect = 'sqlite' if _ls_attr('_SQLITE_DDL_HINT_RE', _SQLITE_DDL_HINT_RE).search(corpus_hint) else 'ansi'
    return {'dialect': dialect, 'session_table': session_table_name, **session_spec, 'expires_data_type': session_cols[session_spec['expires_col'].lower()]['data_type'] if session_spec.get('expires_col') else '', 'created_data_type': session_cols[session_spec['created_col'].lower()]['data_type'] if session_spec.get('created_col') else '', 'header_name': header_name, 'cookie_name': cookie_name, 'data_locations': data_locations, 'users': selected}


def _materialize_sql_session_seed(plan: Mapping[str, Any]) -> tuple[str, str, dict[str, dict[str, Any]]]:
    """Generate random tokens, compatible INSERT SQL, base64 payload, and session specs."""
    if str(plan.get('dialect') or '').lower() == 'sqlite':
        return _ls_attr('_materialize_sqlite_session_seed', _materialize_sqlite_session_seed)(plan)
    session_table = str(plan['session_table'])
    token_col = str(plan['token_col'])
    user_fk_col = str(plan['user_fk_col'])
    expires_col = plan.get('expires_col')
    created_col = plan.get('created_col')
    created_required = bool(plan.get('created_required'))
    header_name = plan.get('header_name')
    cookie_name = plan.get('cookie_name')
    for ident in (session_table, token_col, user_fk_col, expires_col, created_col):
        if ident is not None and (not _ls_attr('_SQL_IDENT_RE', _SQL_IDENT_RE).match(str(ident))):
            raise ValueError(f'Unsafe SQL identifier in session seed plan: {ident!r}')
    lines: list[str] = []
    sessions: dict[str, dict[str, Any]] = {}
    for role, raw_uid, uid_sql, uname in plan['users']:
        tok = f"sl_sess_{role}_{_ls_attr('secrets', secrets).token_hex(16)}"
        cols = [token_col, user_fk_col]
        vals = [f"'{tok}'", str(uid_sql)]
        if expires_col:
            cols.append(str(expires_col))
            vals.append("TIMESTAMP '2099-12-31 23:59:59'")
        if created_required and created_col:
            cols.append(str(created_col))
            vals.append('CURRENT_TIMESTAMP')
        lines.append(f"INSERT INTO {session_table} ({', '.join(cols)}) VALUES ({', '.join(vals)});")
        sessions[str(role)] = {'headers': {str(header_name): tok} if header_name else {}, 'cookies': {str(cookie_name): tok} if cookie_name else {}, 'user_id': int(raw_uid) if str(raw_uid).isdigit() else str(raw_uid), 'username': str(uname) or None, 'secrets': [tok]}
    sql = '\n'.join(lines) + '\n'
    sql_b64 = _ls_attr('base64', base64).b64encode(sql.encode('utf-8')).decode('ascii')
    return (sql, sql_b64, sessions)


_SAFE_EPHEMERAL_USER_RE = re.compile(r"^[a-z0-9_]{3,32}$")


_SAFE_HEX_RE = re.compile(r"^[0-9a-f]+$")


_DEFAULT_LOGIN_PATHS: tuple[str, ...] = (
    "/login",
    "/api/auth/login",
    "/api/login",
    "/auth/login",
    "/auth/token",
    "/api/auth/token",
)


_DEFAULT_REGISTER_PATHS: tuple[str, ...] = (
    "/register",
    "/api/auth/register",
    "/api/register",
    "/auth/register",
    "/signup",
)


_COOKIE_ATTR_SKIP: frozenset[str] = frozenset(
    {"path", "domain", "expires", "max-age", "secure", "httponly", "samesite", "partitioned"}
)


def _extract_auth_paths(
    route_matrix: Any,
    *,
    defaults: tuple[str, ...],
    tokens: tuple[str, ...],
) -> list[str]:
    found: list[str] = []
    routes: list[Any] = []
    if isinstance(route_matrix, Mapping):
        routes = list(route_matrix.get("routes") or [])
    elif isinstance(route_matrix, list):
        routes = list(route_matrix)
    elif route_matrix is not None:
        routes = list(getattr(route_matrix, "routes", None) or [])

    for route in routes:
        if not isinstance(route, Mapping):
            continue
        method = str(route.get("method") or "").strip().upper()
        path = str(route.get("path") or "").strip()
        if method not in {"POST", "ANY"} or not path.startswith("/") or "{" in path or ":" in path:
            continue
        low = path.lower().rstrip("/")
        if any(low == t or low.endswith(f"/{t}") for t in tokens):
            if path not in found:
                found.append(path)
    for dflt in defaults:
        if dflt not in found:
            found.append(dflt)
    return found


def _find_managed_db_container(stack: Any) -> tuple[str | None, Any | None]:
    if getattr(stack, "mode", None) == "external_staging":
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


def _exec_mysql_sql_b64(container: Any, db_name: str, db_password: str, sql: str) -> tuple[int, str, str]:
    safe_db = db_name if _ls_attr('_SAFE_DB_NAME_RE', _SAFE_DB_NAME_RE).match(db_name) else 'app'
    sql_b64 = _ls_attr('base64', base64).b64encode(sql.encode('utf-8')).decode('ascii')
    res = container.exec_run(['sh', '-ec', 'printf %s "$SL_SQL_B64" | base64 -d | mysql -N -B --protocol=TCP -h 127.0.0.1 -uroot "$SL_DB_NAME"'], environment={'MYSQL_PWD': db_password, 'SL_SQL_B64': sql_b64, 'SL_DB_NAME': safe_db}, demux=True)
    raw = res.output if isinstance(res.output, tuple) else (res.output, b'')
    stdout = (raw[0] or b'').decode('utf-8', errors='replace').strip()
    stderr = (raw[1] or b'').decode('utf-8', errors='replace').strip()
    return (int(res.exit_code), stdout, stderr)


def _seed_ruoyi_mysql_accounts(container: Any, db_name: str, db_password: str, creds: Mapping[str, tuple[str, str]]) -> tuple[dict[str, str], list[str]]:
    """Seed ephemeral RuoYi ``sys_user`` + ``sys_user_role`` accounts inside a disposable MySQL container."""
    notes: list[str] = []
    rc, tables_out, _ = _ls_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, 'SHOW TABLES;')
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
        rc_r, roles_out, _ = _ls_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, 'SELECT role_id, role_key FROM sys_role;')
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
        rc_cnt, cnt_out, _ = _ls_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, f'SELECT COUNT(*) FROM sys_role_menu WHERE role_id = {admin_role_id};')
        if rc_cnt == 0 and cnt_out and (cnt_out.splitlines()[-1].strip() == '0'):
            rc_adm_m, _, _ = _ls_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, f'INSERT IGNORE INTO sys_role_menu (role_id, menu_id) SELECT {admin_role_id}, menu_id FROM sys_menu;')
            if rc_adm_m == 0:
                notes.append(f'Populated empty sys_role_menu for disposable admin role_id={admin_role_id}')
    if {'sys_role', 'sys_role_menu'}.issubset(tables):
        lp_key = f"sl_lp_{_ls_attr('secrets', secrets).token_hex(3)}"
        rc_lp, out_lp, _ = _ls_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, f"INSERT INTO sys_role (role_name, role_key, role_sort, data_scope, status, del_flag, create_by, create_time) VALUES ('{lp_key}', '{lp_key}', 99, '5', '0', '0', 'shadowlens', NOW()); SELECT LAST_INSERT_ID();")
        if rc_lp == 0 and out_lp:
            lp_rid = out_lp.splitlines()[-1].strip()
            if lp_rid.isdigit():
                lowpriv_role_id = lp_rid
                notes.append('Created minimal low-privilege disposable role (0 menus) for non-admin accounts')
    seeded_ids: dict[str, str] = {}
    for role, (username, password) in creds.items():
        if not _ls_attr('_SAFE_EPHEMERAL_USER_RE', _SAFE_EPHEMERAL_USER_RE).match(username):
            continue
        salt = _ls_attr('secrets', secrets).token_hex(3)
        pw_hash = _ls_attr('hashlib', hashlib).md5(f'{username}{password}{salt}'.encode()).hexdigest()
        if not _ls_attr('_SAFE_HEX_RE', _SAFE_HEX_RE).match(salt) or not _ls_attr('_SAFE_HEX_RE', _SAFE_HEX_RE).match(pw_hash):
            continue
        role_id = admin_role_id if role == 'admin' else lowpriv_role_id
        sql = f"INSERT INTO sys_user (login_name, user_name, user_type, password, salt, status, del_flag, create_by, create_time) VALUES ('{username}', '{username}', '00', '{pw_hash}', '{salt}', '0', '0', 'shadowlens', NOW()); SELECT LAST_INSERT_ID();"
        rc_u, out_u, _ = _ls_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, sql)
        if rc_u != 0 or not out_u:
            notes.append(f'Failed to seed ephemeral {role} account in disposable MySQL')
            continue
        uid = out_u.splitlines()[-1].strip()
        if not uid.isdigit():
            notes.append(f'Unexpected user_id after seeding {role} in disposable MySQL')
            continue
        rc_m, _, _ = _ls_attr('_exec_mysql_sql_b64', _exec_mysql_sql_b64)(container, db_name, db_password, f'INSERT INTO sys_user_role (user_id, role_id) VALUES ({uid}, {role_id});')
        if rc_m == 0:
            seeded_ids[role] = uid
        else:
            notes.append(f'Failed to assign role_id={role_id} to ephemeral {role} account')
    if seeded_ids:
        notes.append(f'Seeded ephemeral accounts in disposable MySQL: {sorted(seeded_ids)}')
    return (seeded_ids, notes)


def _parse_set_cookies(set_cookies: list[str]) -> dict[str, str]:
    jar: dict[str, str] = {}
    for raw in set_cookies:
        first = str(raw or '').split(';', 1)[0].strip()
        if '=' not in first:
            continue
        name, val = first.split('=', 1)
        clean_name = name.strip()
        clean_val = val.strip()
        if clean_name and clean_val and (clean_name.lower() not in _ls_attr('_COOKIE_ATTR_SKIP', _COOKIE_ATTR_SKIP)):
            jar[clean_name] = clean_val
    return jar


def _extract_login_credentials(resp: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    status = int(resp.get('status_code', 0) or 0)
    if resp.get('error') or status == 0 or status >= 400:
        return ({}, {}, None)
    guarded, _ = _ls_attr('_classify_response_guard', _classify_response_guard)(resp)
    if guarded:
        return ({}, {}, None)
    cookies = _ls_attr('_parse_set_cookies', _parse_set_cookies)(list(resp.get('set_cookies') or []))
    headers: dict[str, str] = {}
    user_id: str | int | None = None
    body = str(resp.get('body_preview') or '').strip()
    if body.startswith('{'):
        try:
            parsed = _ls_attr('json', json).loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code = parsed.get('code')
            if code is not None and code not in {0, 200, '0', '200'}:
                return ({}, {}, None)
            containers: list[dict[str, Any]] = [parsed]
            data_field = parsed.get('data')
            if isinstance(data_field, dict):
                containers.append(data_field)
            for box in containers:
                for tkey in ('access_token', 'accessToken', 'token', 'jwt'):
                    val = box.get(tkey)
                    if isinstance(val, str) and len(val.strip()) >= 8:
                        headers['Authorization'] = f'Bearer {val.strip()}'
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
                user_obj = box.get('user')
                if isinstance(user_obj, dict):
                    for ikey in ('user_id', 'userId', 'id'):
                        val = user_obj.get(ikey)
                        if isinstance(val, (str, int)) and (not isinstance(val, bool)) and str(val).strip():
                            user_id = val
                            break
    return (headers, cookies, user_id)


def _attempt_http_login(stack: Any, login_paths: list[str], username: str, password: str, *, is_ruoyi: bool) -> tuple[dict[str, str], dict[str, str], str | int | None]:
    for path in login_paths:
        attempts: list[tuple[dict[str, str] | None, Any]] = []
        if is_ruoyi or path.lower().endswith('/login'):
            attempts.append(({'Content-Type': 'application/x-www-form-urlencoded'}, _ls_attr('urllib', urllib).parse.urlencode({'username': username, 'password': password, 'rememberMe': 'false'})))
        attempts.append((None, {'username': username, 'password': password}))
        if path.lower().endswith('/token'):
            attempts.insert(0, ({'Content-Type': 'application/x-www-form-urlencoded'}, _ls_attr('urllib', urllib).parse.urlencode({'username': username, 'password': password})))
        for req_headers, req_body in attempts:
            resp = _ls_attr('_stack_probe_sync', _stack_probe_sync)(stack, 'POST', path, headers=req_headers, body=req_body, timeout=8.0)
            headers, cookies, uid = _ls_attr('_extract_login_credentials', _extract_login_credentials)(resp)
            if headers or cookies:
                return (headers, cookies, uid)
    return ({}, {}, None)


def _attempt_http_register(stack: Any, register_paths: list[str], username: str, password: str) -> tuple[bool, str | int | None]:
    for path in register_paths:
        resp = _ls_attr('_stack_probe_sync', _stack_probe_sync)(stack, 'POST', path, body={'username': username, 'email': f'{username}@shadowlens.invalid', 'password': password}, timeout=8.0)
        status = int(resp.get('status_code', 0) or 0)
        if resp.get('error') or not 200 <= status < 300:
            continue
        guarded, _ = _ls_attr('_classify_response_guard', _classify_response_guard)(resp)
        if guarded:
            continue
        uid: str | int | None = None
        body = str(resp.get('body_preview') or '').strip()
        if body.startswith('{'):
            try:
                parsed = _ls_attr('json', json).loads(body)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                code = parsed.get('code')
                if code is not None and code not in {0, 200, '0', '200'}:
                    continue
                data_field = parsed.get('data')
                data_box: dict[str, Any] = data_field if isinstance(data_field, dict) else {}
                for box in (parsed, data_box):
                    for ikey in ('user_id', 'userId', 'id'):
                        val = box.get(ikey)
                        if isinstance(val, (str, int)) and (not isinstance(val, bool)) and str(val).strip():
                            uid = val
                            break
        return (True, uid)
    return (False, None)


def provision_multirole_sessions(
    stack: Any,
    truth_table: Any = None,
    route_matrix: Any = None,
    *,
    seed_accounts: bool = True,
    project_root: Path | str | None = None,
    role_credentials: Mapping[str, Any] | None = None,
) -> MultiRoleSessionJar:
    """Delegate lazily to the upgraded multi-stack session provisioner in ``live_authz_prober``."""
    from ...live_authz_prober import provision_multirole_sessions as _impl

    return _impl(
        stack,
        truth_table=truth_table,
        route_matrix=route_matrix,
        seed_accounts=seed_accounts,
        project_root=project_root,
        role_credentials=role_credentials,
    )
