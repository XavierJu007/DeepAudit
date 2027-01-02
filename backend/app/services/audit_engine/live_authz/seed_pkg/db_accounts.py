"""Disposable MySQL/PostgreSQL container discovery, SQL exec, and account seeding."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from . import _se_attr
from .constants import (
    _ADMIN_HINT_RE,
    _BCRYPT_PREFIX_RE,
    _GENERIC_USER_TABLES,
    _HEX_DIGEST_RE,
    _PBKDF2_SHA256_RE,
    _SAFE_DB_NAME_RE,
    _SAFE_EPHEMERAL_USER_RE,
    _SAFE_HASH_VAL_RE,
    _SAFE_HEX_RE,
    _SAFE_ROLE_VAL_RE,
    _USER_HINT_RE,
)
from .http_auth import _is_external_staging_stack


def _find_managed_db_container(stack: Any) -> tuple[str | None, Any | None]:
    if _se_attr("_is_external_staging_stack", _is_external_staging_stack)(stack):
        return (None, None)
    containers = getattr(stack, "_containers", None) or []
    for container in containers:
        attrs = getattr(container, "attrs", None) or {}
        labels = (attrs.get("Config") or {}).get("Labels") or attrs.get("Labels") or {}
        if labels.get("shadowlens.managed") != "true":
            continue
        role = str(labels.get("shadowlens.role") or "").lower()
        if role in {"mysql", "postgres"}:
            return (role, container)
    return (None, None)


def _exec_mysql_sql_b64(
    container: Any, db_name: str, db_password: str, sql: str
) -> tuple[int, str, str]:
    safe_db = db_name if _se_attr("_SAFE_DB_NAME_RE", _SAFE_DB_NAME_RE).match(db_name) else "app"
    sql_b64 = _se_attr("base64", base64).b64encode(sql.encode("utf-8")).decode("ascii")
    res = container.exec_run(
        [
            "sh",
            "-ec",
            'printf %s "$SL_SQL_B64" | base64 -d | mysql -N -B --protocol=TCP -h 127.0.0.1 -uroot "$SL_DB_NAME"',
        ],
        environment={"MYSQL_PWD": db_password, "SL_SQL_B64": sql_b64, "SL_DB_NAME": safe_db},
        demux=True,
    )
    raw = res.output if isinstance(res.output, tuple) else (res.output, b"")
    stdout = (raw[0] or b"").decode("utf-8", errors="replace").strip()
    stderr = (raw[1] or b"").decode("utf-8", errors="replace").strip()
    return (int(res.exit_code), stdout, stderr)


def _exec_postgres_sql_b64(
    container: Any, db_name: str, db_password: str, sql: str
) -> tuple[int, str, str]:
    safe_db = db_name if _se_attr("_SAFE_DB_NAME_RE", _SAFE_DB_NAME_RE).match(db_name) else "app"
    sql_b64 = _se_attr("base64", base64).b64encode(sql.encode("utf-8")).decode("ascii")
    res = container.exec_run(
        [
            "sh",
            "-ec",
            'printf %s "$SL_SQL_B64" | base64 -d | psql -At -F "\t" -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$SL_DB_NAME"',
        ],
        environment={"PGPASSWORD": db_password, "SL_SQL_B64": sql_b64, "SL_DB_NAME": safe_db},
        demux=True,
    )
    raw = res.output if isinstance(res.output, tuple) else (res.output, b"")
    stdout = (raw[0] or b"").decode("utf-8", errors="replace").strip()
    stderr = (raw[1] or b"").decode("utf-8", errors="replace").strip()
    return (int(res.exit_code), stdout, stderr)


def _detect_hash_encoder(
    samples: Sequence[str], *, has_salt_column: bool
) -> tuple[Any | None, str]:
    """Return ``(hash_fn, label)`` for unambiguous sampled password hashes, or ``(None, reason)``."""
    cleaned = [s.strip() for s in samples if isinstance(s, str) and s.strip()]
    if not cleaned:
        return (None, "no existing password hash samples to identify hash format")
    bcrypt_re = _se_attr("_BCRYPT_PREFIX_RE", _BCRYPT_PREFIX_RE)
    pbkdf2_re = _se_attr("_PBKDF2_SHA256_RE", _PBKDF2_SHA256_RE)
    hex_digest_re = _se_attr("_HEX_DIGEST_RE", _HEX_DIGEST_RE)
    for sample in cleaned:
        bm = bcrypt_re.match(sample)
        if bm:
            try:
                import bcrypt
            except ImportError:
                return (None, "bcrypt library unavailable in runtime")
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

            return (_bcrypt_hash, f"bcrypt(${sample_ver}$)")
        pm = pbkdf2_re.match(sample)
        if pm:
            iters = int(pm.group(1))
            if not 1000 <= iters <= 600000:
                return (None, f"unsupported pbkdf2_sha256 iteration count ({iters})")
            sample_digest = pm.group(3)
            use_hex = bool(hex_digest_re.match(sample_digest))

            def _pbkdf2_hash(pw: str, _iters: int = iters, _hex: bool = use_hex) -> str:
                salt = _se_attr("secrets", secrets).token_hex(8)
                dk = _se_attr("hashlib", hashlib).pbkdf2_hmac(
                    "sha256", pw.encode("utf-8"), salt.encode("utf-8"), _iters
                )
                encoded = (
                    dk.hex() if _hex else _se_attr("base64", base64).b64encode(dk).decode("ascii")
                )
                return f"pbkdf2_sha256${_iters}${salt}${encoded}"

            return (_pbkdf2_hash, "pbkdf2_sha256")
    re_mod = _se_attr("re", re)
    if any(re_mod.fullmatch("[0-9a-f]{32}|[0-9a-f]{64}", s) for s in cleaned):
        if has_salt_column:
            return (None, "ambiguous salted hex MD5/SHA256 hash order; skipping DB insert")
        return (None, "ambiguous bare hex MD5/SHA256 hash format; skipping DB insert")
    return (None, "unrecognized password hash format in existing rows")


def _seed_ruoyi_mysql_accounts(
    container: Any,
    db_name: str,
    db_password: str,
    creds: Mapping[str, tuple[str, str]],
) -> tuple[dict[str, str], list[str]]:
    """Seed ephemeral RuoYi ``sys_user`` + ``sys_user_role`` accounts inside a disposable MySQL container."""
    notes: list[str] = []
    exec_mysql = _se_attr("_exec_mysql_sql_b64", _exec_mysql_sql_b64)
    rc, tables_out, _ = exec_mysql(container, db_name, db_password, "SHOW TABLES;")
    if rc != 0:
        notes.append("Disposable MySQL table inspection failed; skipping DB seeding")
        return ({}, notes)
    tables = {line.strip().lower() for line in tables_out.splitlines() if line.strip()}
    if not {"sys_user", "sys_user_role"}.issubset(tables):
        notes.append("No supported RuoYi auth schema (sys_user/sys_user_role) in disposable MySQL")
        return ({}, notes)
    admin_role_id = "1"
    common_role_id = "2"
    if "sys_role" in tables:
        rc_r, roles_out, _ = exec_mysql(
            container, db_name, db_password, "SELECT role_id, role_key FROM sys_role;"
        )
        if rc_r == 0:
            for line in roles_out.splitlines():
                parts = line.split("\t")
                if len(parts) >= 2 and parts[0].strip().isdigit():
                    rid, rkey = (parts[0].strip(), parts[1].strip().lower())
                    if rkey == "admin":
                        admin_role_id = rid
                    elif rkey in {"common", "user", "member"}:
                        common_role_id = rid
    lowpriv_role_id = common_role_id
    if {"sys_role_menu", "sys_menu"}.issubset(tables) and admin_role_id.isdigit():
        rc_cnt, cnt_out, _ = exec_mysql(
            container,
            db_name,
            db_password,
            f"SELECT COUNT(*) FROM sys_role_menu WHERE role_id = {admin_role_id};",
        )
        if rc_cnt == 0 and cnt_out and cnt_out.splitlines()[-1].strip() == "0":
            rc_adm_m, _, _ = exec_mysql(
                container,
                db_name,
                db_password,
                f"INSERT IGNORE INTO sys_role_menu (role_id, menu_id) SELECT {admin_role_id}, menu_id FROM sys_menu;",
            )
            if rc_adm_m == 0:
                notes.append(
                    f"Populated empty sys_role_menu for disposable admin role_id={admin_role_id}"
                )
    if {"sys_role", "sys_role_menu"}.issubset(tables):
        lp_key = f"sl_lp_{_se_attr('secrets', secrets).token_hex(3)}"
        rc_lp, out_lp, _ = exec_mysql(
            container,
            db_name,
            db_password,
            f"INSERT INTO sys_role (role_name, role_key, role_sort, data_scope, status, del_flag, create_by, create_time) VALUES ('{lp_key}', '{lp_key}', 99, '5', '0', '0', 'shadowlens', NOW()); SELECT LAST_INSERT_ID();",
        )
        if rc_lp == 0 and out_lp:
            lp_rid = out_lp.splitlines()[-1].strip()
            if lp_rid.isdigit():
                lowpriv_role_id = lp_rid
                notes.append(
                    "Created minimal low-privilege disposable role (0 menus) for non-admin accounts"
                )
    seeded_ids: dict[str, str] = {}
    safe_user_re = _se_attr("_SAFE_EPHEMERAL_USER_RE", _SAFE_EPHEMERAL_USER_RE)
    safe_hex_re = _se_attr("_SAFE_HEX_RE", _SAFE_HEX_RE)
    for role, (username, password) in creds.items():
        if not safe_user_re.match(username):
            continue
        salt = _se_attr("secrets", secrets).token_hex(3)
        pw_hash = (
            _se_attr("hashlib", hashlib).md5(f"{username}{password}{salt}".encode()).hexdigest()
        )
        if not safe_hex_re.match(salt) or not safe_hex_re.match(pw_hash):
            continue
        role_id = admin_role_id if role == "admin" else lowpriv_role_id
        sql = f"INSERT INTO sys_user (login_name, user_name, user_type, password, salt, status, del_flag, create_by, create_time) VALUES ('{username}', '{username}', '00', '{pw_hash}', '{salt}', '0', '0', 'shadowlens', NOW()); SELECT LAST_INSERT_ID();"
        rc_u, out_u, _ = exec_mysql(container, db_name, db_password, sql)
        if rc_u != 0 or not out_u:
            notes.append(f"Failed to seed ephemeral {role} account in disposable MySQL")
            continue
        uid = out_u.splitlines()[-1].strip()
        if not uid.isdigit():
            notes.append(f"Unexpected user_id after seeding {role} in disposable MySQL")
            continue
        rc_m, _, _ = exec_mysql(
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
    return (seeded_ids, notes)


def _seed_generic_sql_accounts(
    db_kind: Literal["mysql", "postgres"],
    container: Any,
    db_name: str,
    db_password: str,
    creds: Mapping[str, tuple[str, str]],
) -> tuple[dict[str, str], list[str]]:
    """Seed disposable MySQL/PostgreSQL accounts when table schema and hash format are unambiguous."""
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
        notes.append(f"Disposable {label} table inspection failed; skipping generic DB seeding")
        return ({}, notes)
    existing_tables = {
        line.strip().lower(): line.strip() for line in tables_out.splitlines() if line.strip()
    }
    generic_tables = _se_attr("_GENERIC_USER_TABLES", _GENERIC_USER_TABLES)
    safe_db_re = _se_attr("_SAFE_DB_NAME_RE", _SAFE_DB_NAME_RE)
    target_table = next((existing_tables[t] for t in generic_tables if t in existing_tables), None)
    if not target_table or not safe_db_re.match(target_table):
        notes.append(f"No supported generic user table found in disposable {label}")
        return ({}, notes)
    col_sql = (
        f"SELECT COLUMN_NAME, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COALESCE(EXTRA, ''), DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{target_table}';"
        if db_kind == "mysql"
        else f"SELECT column_name, is_nullable, COALESCE(column_default, ''), is_identity, data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '{target_table}';"
    )
    rc_c, cols_out, _ = exec_sql(container, db_name, db_password, col_sql)
    if rc_c != 0 or not cols_out:
        notes.append(f"Disposable {label} column inspection failed for {target_table}")
        return ({}, notes)
    cols: dict[str, dict[str, str]] = {}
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
        return ({}, notes)
    sample_cols = [pw_col] + ([role_col] if role_col else [])
    rc_s, sample_out, _ = exec_sql(
        container,
        db_name,
        db_password,
        f"SELECT {', '.join(sample_cols)} FROM {target_table} WHERE {pw_col} IS NOT NULL LIMIT 10;",
    )
    if rc_s != 0:
        notes.append(f"Failed to sample password hashes from disposable {label}.{target_table}")
        return ({}, notes)
    pw_samples: list[str] = []
    role_samples: list[str] = []
    for line in sample_out.splitlines():
        parts = line.split("\t")
        if parts and parts[0].strip():
            pw_samples.append(parts[0].strip())
        if role_col and len(parts) >= 2 and parts[1].strip():
            role_samples.append(parts[1].strip())
    hash_fn, hash_desc = _se_attr("_detect_hash_encoder", _detect_hash_encoder)(
        pw_samples, has_salt_column=salt_col is not None
    )
    if hash_fn is None:
        notes.append(f"Skipped generic {label} seeding on '{target_table}': {hash_desc}")
        return ({}, notes)
    admin_hint_re = _se_attr("_ADMIN_HINT_RE", _ADMIN_HINT_RE)
    user_hint_re = _se_attr("_USER_HINT_RE", _USER_HINT_RE)
    safe_role_re = _se_attr("_SAFE_ROLE_VAL_RE", _SAFE_ROLE_VAL_RE)
    admin_role_val = next(
        (r for r in role_samples if admin_hint_re.search(r) and safe_role_re.match(r)), "admin"
    )
    user_role_val = next(
        (r for r in role_samples if user_hint_re.search(r) and safe_role_re.match(r)), "user"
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
            return ({}, notes)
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
        return ({}, notes)
    seeded_ids: dict[str, str] = {}
    safe_user_re = _se_attr("_SAFE_EPHEMERAL_USER_RE", _SAFE_EPHEMERAL_USER_RE)
    safe_hash_re = _se_attr("_SAFE_HASH_VAL_RE", _SAFE_HASH_VAL_RE)
    re_mod = _se_attr("re", re)
    for role, (username, password) in creds.items():
        if not safe_user_re.match(username):
            continue
        pw_hash = hash_fn(password)
        if not safe_hash_re.match(pw_hash):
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
            if not safe_role_re.match(rval):
                continue
            insert_cols.append(role_col)
            insert_vals.append(f"'{rval}'")
        if admin_flag_col:
            dt = cols[admin_flag_col.lower()]["data_type"]
            is_adm = role == "admin"
            val = ("TRUE" if is_adm else "FALSE") if "bool" in dt else ("1" if is_adm else "0")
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
            sql = f"INSERT INTO {target_table} ({', '.join(insert_cols)}) VALUES ({', '.join(insert_vals)}); SELECT LAST_INSERT_ID();"
        else:
            ret_clause = f" RETURNING {pk_col}" if pk_col else ""
            sql = f"INSERT INTO {target_table} ({', '.join(insert_cols)}) VALUES ({', '.join(insert_vals)}){ret_clause};"
        rc_i, out_i, _ = exec_sql(container, db_name, db_password, sql)
        if rc_i != 0:
            notes.append(
                f"Failed to seed ephemeral {role} account in disposable {label}.{target_table}"
            )
            continue
        uid = out_i.splitlines()[-1].strip() if out_i else ""
        seeded_ids[role] = uid if uid and re_mod.fullmatch("[A-Za-z0-9_-]{1,64}", uid) else username
    if seeded_ids:
        notes.append(
            f"Seeded ephemeral accounts in disposable {label}.{target_table} ({hash_desc}): {sorted(seeded_ids)}"
        )
    return (seeded_ids, notes)


__all__ = [
    "_detect_hash_encoder",
    "_exec_mysql_sql_b64",
    "_exec_postgres_sql_b64",
    "_find_managed_db_container",
    "_seed_generic_sql_accounts",
    "_seed_ruoyi_mysql_accounts",
]
