"""Python AST seed parser and bounded read-only workspace seed account discovery."""

from __future__ import annotations

import ast
import os
from collections.abc import Mapping
from pathlib import Path

from . import _se_attr
from .constants import (
    _PY_HASH_CALL_NAMES,
    _SEED_CODE_NAMES,
    _SEED_CODE_RE,
    _SEED_MAX_BYTES,
    _SEED_MAX_DEPTH,
    _SEED_MAX_FILES,
    _SEED_SKIP_DIRS,
    _SEED_SQL_NAMES,
    _SEED_SQL_RE,
    _SeedAccount,
)
from .seed_parsers import (
    _classify_role_hint,
    _clean_plaintext_password,
    _parse_js_seed_accounts,
    _parse_sql_seed_accounts,
)


def _resolve_py_str(
    node: ast.AST,
    str_vars: Mapping[str, str],
    *,
    allow_hash_call: bool = False,
) -> str | None:
    ast_mod = _se_attr("ast", ast)
    if isinstance(node, ast_mod.Constant) and isinstance(node.value, str):
        return node.value
    if (
        isinstance(node, ast_mod.Constant)
        and isinstance(node.value, (bytes, bytearray))
        and allow_hash_call
    ):
        return node.value.decode("utf-8", errors="ignore")
    if isinstance(node, ast_mod.Name) and node.id in str_vars:
        return str_vars[node.id]
    if allow_hash_call and isinstance(node, ast_mod.Call):
        fn_name = ""
        if isinstance(node.func, ast_mod.Name):
            fn_name = node.func.id.lower()
        elif isinstance(node.func, ast_mod.Attribute):
            fn_name = node.func.attr.lower()
        if fn_name in _se_attr("_PY_HASH_CALL_NAMES", _PY_HASH_CALL_NAMES) and node.args:
            py_str: str | None = _se_attr("_resolve_py_str", _resolve_py_str)(
                node.args[0], str_vars, allow_hash_call=True
            )
            return py_str
    return None


def _account_from_py_pairs(
    pairs: Mapping[str, ast.AST],
    str_vars: Mapping[str, str],
    rel_path: str,
) -> _SeedAccount | None:
    lowered = {k.lower(): v for k, v in pairs.items()}
    resolve_py_str = _se_attr("_resolve_py_str", _resolve_py_str)
    username = next(
        (
            resolve_py_str(lowered[k], str_vars)
            for k in ("username", "user_name", "login", "login_name")
            if k in lowered
        ),
        None,
    )
    email = next(
        (resolve_py_str(lowered[k], str_vars) for k in ("email", "mail") if k in lowered),
        None,
    )
    if not username and not email:
        return None
    raw_pw = next(
        (
            resolve_py_str(lowered[k], str_vars, allow_hash_call=True)
            for k in ("password", "passwd", "pwd", "password_hash")
            if k in lowered
        ),
        None,
    )
    password = _se_attr("_clean_plaintext_password", _clean_plaintext_password)(raw_pw)
    if not password:
        return None
    role_val = next(
        (
            resolve_py_str(lowered[k], str_vars)
            for k in ("role", "roles", "role_name", "role_key", "user_role", "authority", "type")
            if k in lowered
        ),
        None,
    )
    admin_flag: bool | None = None
    ast_mod = _se_attr("ast", ast)
    for flag_key in ("is_admin", "is_superuser", "admin"):
        node = lowered.get(flag_key)
        if isinstance(node, ast_mod.Constant) and isinstance(node.value, bool):
            admin_flag = node.value
            break
    role_hint, role_from_field = _se_attr("_classify_role_hint", _classify_role_hint)(
        role_val=role_val, admin_flag=admin_flag, username=username, email=email
    )
    account: _SeedAccount = _se_attr("_SeedAccount", _SeedAccount)(
        username=username,
        email=email,
        password=password,
        role_hint=role_hint,
        role_from_field=role_from_field,
        source_file=rel_path,
    )
    return account


def _parse_py_seed_accounts(content: str, rel_path: str) -> list[_SeedAccount]:
    ast_mod = _se_attr("ast", ast)
    try:
        tree = ast_mod.parse(content)
    except SyntaxError:
        return []
    str_vars: dict[str, str] = {}
    for node in ast_mod.walk(tree):
        if (
            isinstance(node, ast_mod.Assign)
            and isinstance(node.value, ast_mod.Constant)
            and isinstance(node.value.value, str)
        ):
            for target in node.targets:
                if isinstance(target, ast_mod.Name):
                    str_vars[target.id] = node.value.value
    accounts: list[_SeedAccount] = []
    from_pairs = _se_attr("_account_from_py_pairs", _account_from_py_pairs)
    for node in ast_mod.walk(tree):
        if isinstance(node, ast_mod.Dict):
            pairs: dict[str, ast.AST] = {}
            for k, v in zip(node.keys, node.values, strict=False):
                if isinstance(k, ast_mod.Constant) and isinstance(k.value, str):
                    pairs[k.value] = v
            acc = from_pairs(pairs, str_vars, rel_path)
            if acc is not None:
                accounts.append(acc)
        elif isinstance(node, ast_mod.Call) and node.keywords:
            kw_pairs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            acc = from_pairs(kw_pairs, str_vars, rel_path)
            if acc is not None:
                accounts.append(acc)
    return accounts


def _is_candidate_seed_file(filename: str) -> bool:
    low = filename.lower()
    if low == "__init__.py":
        return False
    if low in _se_attr("_SEED_SQL_NAMES", _SEED_SQL_NAMES) or low in _se_attr(
        "_SEED_CODE_NAMES", _SEED_CODE_NAMES
    ):
        return True
    return bool(
        _se_attr("_SEED_SQL_RE", _SEED_SQL_RE).match(low)
        or _se_attr("_SEED_CODE_RE", _SEED_CODE_RE).match(low)
    )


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
    skip_dirs = _se_attr("_SEED_SKIP_DIRS", _SEED_SKIP_DIRS)
    max_depth = _se_attr("_SEED_MAX_DEPTH", _SEED_MAX_DEPTH)
    max_files = _se_attr("_SEED_MAX_FILES", _SEED_MAX_FILES)
    is_candidate = _se_attr("_is_candidate_seed_file", _is_candidate_seed_file)
    for folder, dirs, files in _se_attr("os", os).walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not d.startswith("."))
        rel_dir = Path(folder).relative_to(root)
        if len(rel_dir.parts) > max_depth:
            dirs[:] = []
            continue
        for fname in sorted(files):
            if not is_candidate(fname):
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
            if len(candidate_files) >= max_files:
                break
        if len(candidate_files) >= max_files:
            break
    accounts: list[_SeedAccount] = []
    seen_keys: set[tuple[str, str, str]] = set()
    scanned_files: list[str] = []
    max_bytes = _se_attr("_SEED_MAX_BYTES", _SEED_MAX_BYTES)
    for rel, path in candidate_files:
        try:
            with path.open("rb") as fh:
                raw = fh.read(max_bytes)
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="replace")
        low = path.name.lower()
        parsed: list[_SeedAccount]
        if low.endswith(".sql"):
            parsed = _se_attr("_parse_sql_seed_accounts", _parse_sql_seed_accounts)(text, rel)
        elif low.endswith(".py"):
            parsed = _se_attr("_parse_py_seed_accounts", _parse_py_seed_accounts)(text, rel)
        else:
            parsed = _se_attr("_parse_js_seed_accounts", _parse_js_seed_accounts)(text, rel)
        if parsed:
            scanned_files.append(rel)
        for acc in parsed:
            dedupe_key = ((acc.username or "").lower(), (acc.email or "").lower(), acc.role_hint)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            accounts.append(acc)
    accounts.sort(key=lambda a: (0 if a.role_from_field else 1, a.source_file))
    return (accounts, scanned_files)


__all__ = [
    "_account_from_py_pairs",
    "_discover_seed_accounts",
    "_is_candidate_seed_file",
    "_parse_py_seed_accounts",
    "_resolve_py_str",
]
