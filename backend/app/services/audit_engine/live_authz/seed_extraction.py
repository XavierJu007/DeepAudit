"""SQL/JS/Python seed discovery, DB account/session seeding, and HTTP auth bootstrap helpers.

Thin backward-compatible facade over :mod:`app.services.audit_engine.live_authz.seed_pkg`.
"""

from __future__ import annotations

import ast as ast
import asyncio as asyncio
import base64 as base64
import hashlib as hashlib
import inspect as inspect
import json as json
import os as os
import re as re
import secrets as secrets
import urllib.parse
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from dataclasses import dataclass as dataclass
from pathlib import Path as Path
from typing import Any as Any
from typing import Literal as Literal

from . import _la_attr as _la_attr
from .redaction_and_jar import _COOKIE_ATTR_NAMES as _COOKIE_ATTR_NAMES
from .response_classifiers import _classify_response_guard as _classify_response_guard
from .response_classifiers import _extract_routes as _extract_routes
from .response_classifiers import _header_lower as _header_lower
from .response_classifiers import _is_dynamic_path as _is_dynamic_path
from .response_classifiers import _is_external_staging_transport as _is_external_staging_transport
from .response_classifiers import _normalize_response as _normalize_response
from .response_classifiers import _run_awaitable_sync as _run_awaitable_sync
from .seed_pkg import _se_attr as _se_attr
from .seed_pkg.constants import _ADMIN_HINT_RE as _ADMIN_HINT_RE
from .seed_pkg.constants import _AUTH_API_PREFIXES as _AUTH_API_PREFIXES
from .seed_pkg.constants import _BCRYPT_PREFIX_RE as _BCRYPT_PREFIX_RE
from .seed_pkg.constants import _DATA_LOCATIONS_KEY_RE as _DATA_LOCATIONS_KEY_RE
from .seed_pkg.constants import _DEFAULT_LOGIN_PATHS as _DEFAULT_LOGIN_PATHS
from .seed_pkg.constants import _DEFAULT_REGISTER_PATHS as _DEFAULT_REGISTER_PATHS
from .seed_pkg.constants import _GENERIC_USER_TABLES as _GENERIC_USER_TABLES
from .seed_pkg.constants import _HASH_PREFIXES as _HASH_PREFIXES
from .seed_pkg.constants import _HEX_DIGEST_RE as _HEX_DIGEST_RE
from .seed_pkg.constants import _IGNORED_JAVA_HEADERS as _IGNORED_JAVA_HEADERS
from .seed_pkg.constants import _JAVA_FILTER_FILE_RE as _JAVA_FILTER_FILE_RE
from .seed_pkg.constants import _JAVA_FILTER_MAX_BYTES as _JAVA_FILTER_MAX_BYTES
from .seed_pkg.constants import _JAVA_FILTER_MAX_FILES as _JAVA_FILTER_MAX_FILES
from .seed_pkg.constants import _JAVA_GET_HEADER_RE as _JAVA_GET_HEADER_RE
from .seed_pkg.constants import _JS_IDENT_RE as _JS_IDENT_RE
from .seed_pkg.constants import _JS_KV_BOOL_ADMIN_RE as _JS_KV_BOOL_ADMIN_RE
from .seed_pkg.constants import _JS_KV_HASH_CALL_PREFIX_RE as _JS_KV_HASH_CALL_PREFIX_RE
from .seed_pkg.constants import _JS_KV_PW_EXPR_RE as _JS_KV_PW_EXPR_RE
from .seed_pkg.constants import _JS_KV_STR_RE as _JS_KV_STR_RE
from .seed_pkg.constants import _JS_KV_VAR_RE as _JS_KV_VAR_RE
from .seed_pkg.constants import _JS_OBJ_RE as _JS_OBJ_RE
from .seed_pkg.constants import _JS_QUOTED_LITERAL_RE as _JS_QUOTED_LITERAL_RE
from .seed_pkg.constants import _JS_VAR_DECL_RE as _JS_VAR_DECL_RE
from .seed_pkg.constants import _LOGIN_ROUTE_TOKENS as _LOGIN_ROUTE_TOKENS
from .seed_pkg.constants import _PBKDF2_SHA256_RE as _PBKDF2_SHA256_RE
from .seed_pkg.constants import _PY_HASH_CALL_NAMES as _PY_HASH_CALL_NAMES
from .seed_pkg.constants import _REGISTER_ROUTE_TOKENS as _REGISTER_ROUTE_TOKENS
from .seed_pkg.constants import _SAFE_DB_NAME_RE as _SAFE_DB_NAME_RE
from .seed_pkg.constants import _SAFE_EPHEMERAL_USER_RE as _SAFE_EPHEMERAL_USER_RE
from .seed_pkg.constants import _SAFE_HASH_VAL_RE as _SAFE_HASH_VAL_RE
from .seed_pkg.constants import _SAFE_HEX_RE as _SAFE_HEX_RE
from .seed_pkg.constants import _SAFE_ROLE_VAL_RE as _SAFE_ROLE_VAL_RE
from .seed_pkg.constants import _SEED_CODE_NAMES as _SEED_CODE_NAMES
from .seed_pkg.constants import _SEED_CODE_RE as _SEED_CODE_RE
from .seed_pkg.constants import _SEED_MAX_BYTES as _SEED_MAX_BYTES
from .seed_pkg.constants import _SEED_MAX_DEPTH as _SEED_MAX_DEPTH
from .seed_pkg.constants import _SEED_MAX_FILES as _SEED_MAX_FILES
from .seed_pkg.constants import _SEED_SKIP_DIRS as _SEED_SKIP_DIRS
from .seed_pkg.constants import _SEED_SQL_NAMES as _SEED_SQL_NAMES
from .seed_pkg.constants import _SEED_SQL_RE as _SEED_SQL_RE
from .seed_pkg.constants import _SEED_USER_TABLE_RE as _SEED_USER_TABLE_RE
from .seed_pkg.constants import _SESSION_COOKIE_KEY_RE as _SESSION_COOKIE_KEY_RE
from .seed_pkg.constants import _SESSION_HDR_KEY_RE as _SESSION_HDR_KEY_RE
from .seed_pkg.constants import _SPRING_CONFIG_MAX_BYTES as _SPRING_CONFIG_MAX_BYTES
from .seed_pkg.constants import _SPRING_CONFIG_MAX_FILES as _SPRING_CONFIG_MAX_FILES
from .seed_pkg.constants import _SQL_ADMIN_ROLE_RE as _SQL_ADMIN_ROLE_RE
from .seed_pkg.constants import _SQL_INSERT_RE as _SQL_INSERT_RE
from .seed_pkg.constants import _SQL_NON_NUMERIC_TYPE_RE as _SQL_NON_NUMERIC_TYPE_RE
from .seed_pkg.constants import _SQL_NUMERIC_TYPE_RE as _SQL_NUMERIC_TYPE_RE
from .seed_pkg.constants import _SQL_SESSION_CREATED_COLS as _SQL_SESSION_CREATED_COLS
from .seed_pkg.constants import _SQL_SESSION_EXPIRES_COLS as _SQL_SESSION_EXPIRES_COLS
from .seed_pkg.constants import _SQL_SESSION_HEADER_NAME_RE as _SQL_SESSION_HEADER_NAME_RE
from .seed_pkg.constants import _SQL_SESSION_TABLE_RE as _SQL_SESSION_TABLE_RE
from .seed_pkg.constants import _SQL_SESSION_TOKEN_COLS as _SQL_SESSION_TOKEN_COLS
from .seed_pkg.constants import _SQL_SESSION_USER_FK_COLS as _SQL_SESSION_USER_FK_COLS
from .seed_pkg.constants import _SQL_USER_ID_NUMERIC_RE as _SQL_USER_ID_NUMERIC_RE
from .seed_pkg.constants import _SQL_USER_ID_SAFE_RE as _SQL_USER_ID_SAFE_RE
from .seed_pkg.constants import _SQL_USER_TABLE_RE as _SQL_USER_TABLE_RE
from .seed_pkg.constants import _UNSAFE_SPRING_LOC_RE as _UNSAFE_SPRING_LOC_RE
from .seed_pkg.constants import _USER_HINT_RE as _USER_HINT_RE
from .seed_pkg.constants import _YAML_KV_RE as _YAML_KV_RE
from .seed_pkg.constants import _YAML_LIST_ITEM_RE as _YAML_LIST_ITEM_RE
from .seed_pkg.constants import _SeedAccount as _SeedAccount
from .seed_pkg.db_accounts import _detect_hash_encoder as _detect_hash_encoder
from .seed_pkg.db_accounts import _exec_mysql_sql_b64 as _exec_mysql_sql_b64
from .seed_pkg.db_accounts import _exec_postgres_sql_b64 as _exec_postgres_sql_b64
from .seed_pkg.db_accounts import _find_managed_db_container as _find_managed_db_container
from .seed_pkg.db_accounts import _seed_generic_sql_accounts as _seed_generic_sql_accounts
from .seed_pkg.db_accounts import _seed_ruoyi_mysql_accounts as _seed_ruoyi_mysql_accounts
from .seed_pkg.db_sessions import _format_sql_user_fk_literal as _format_sql_user_fk_literal
from .seed_pkg.db_sessions import _inspect_sql_table_columns as _inspect_sql_table_columns
from .seed_pkg.db_sessions import _seed_generic_sql_sessions as _seed_generic_sql_sessions
from .seed_pkg.http_auth import LoopBoundStackAdapter as LoopBoundStackAdapter
from .seed_pkg.http_auth import _attempt_http_login as _attempt_http_login
from .seed_pkg.http_auth import _attempt_http_login_with_recipe as _attempt_http_login_with_recipe
from .seed_pkg.http_auth import _attempt_http_register as _attempt_http_register
from .seed_pkg.http_auth import _build_login_payload_candidates as _build_login_payload_candidates
from .seed_pkg.http_auth import _extract_auth_paths as _extract_auth_paths
from .seed_pkg.http_auth import _extract_login_credentials as _extract_login_credentials
from .seed_pkg.http_auth import _extract_truth_frameworks as _extract_truth_frameworks
from .seed_pkg.http_auth import _is_external_staging_stack as _is_external_staging_stack
from .seed_pkg.http_auth import _normalize_role_credential_spec as _normalize_role_credential_spec
from .seed_pkg.http_auth import _parse_set_cookies as _parse_set_cookies
from .seed_pkg.http_auth import _run_coro_sync as _run_coro_sync
from .seed_pkg.http_auth import _stack_probe_sync as _stack_probe_sync
from .seed_pkg.seed_discovery import _account_from_py_pairs as _account_from_py_pairs
from .seed_pkg.seed_discovery import _discover_seed_accounts as _discover_seed_accounts
from .seed_pkg.seed_discovery import _is_candidate_seed_file as _is_candidate_seed_file
from .seed_pkg.seed_discovery import _parse_py_seed_accounts as _parse_py_seed_accounts
from .seed_pkg.seed_discovery import _resolve_py_str as _resolve_py_str
from .seed_pkg.seed_parsers import _classify_role_hint as _classify_role_hint
from .seed_pkg.seed_parsers import _clean_plaintext_password as _clean_plaintext_password
from .seed_pkg.seed_parsers import _extract_first_js_call_arg as _extract_first_js_call_arg
from .seed_pkg.seed_parsers import _looks_like_password_hash as _looks_like_password_hash
from .seed_pkg.seed_parsers import _parse_js_seed_accounts as _parse_js_seed_accounts
from .seed_pkg.seed_parsers import _parse_sql_seed_accounts as _parse_sql_seed_accounts
from .seed_pkg.seed_parsers import _resolve_js_literal_expr as _resolve_js_literal_expr
from .seed_pkg.seed_parsers import _split_js_fallback_branches as _split_js_fallback_branches
from .seed_pkg.seed_parsers import _split_sql_values_tuples as _split_sql_values_tuples
from .seed_pkg.seed_parsers import _strip_balanced_outer_parens as _strip_balanced_outer_parens
from .seed_pkg.seed_parsers import _strip_js_line_comment as _strip_js_line_comment
from .seed_pkg.seed_parsers import _strip_sql_comments as _strip_sql_comments
from .seed_pkg.seed_parsers import _unescape_js_literal as _unescape_js_literal
from .seed_pkg.spring_config import (
    _collect_bounded_spring_configs as _collect_bounded_spring_configs,
)
from .seed_pkg.spring_config import (
    _detect_session_transport_names as _detect_session_transport_names,
)
from .seed_pkg.spring_config import (
    _parse_spring_config_session_and_locations as _parse_spring_config_session_and_locations,
)
from .seed_pkg.spring_config import _scan_java_session_header as _scan_java_session_header
from .seed_pkg.spring_config import _split_data_locations as _split_data_locations
from .seed_pkg.spring_config import _strip_yaml_comment_and_quotes as _strip_yaml_comment_and_quotes

__all__ = [
    "Any",
    "Literal",
    "LoopBoundStackAdapter",
    "Mapping",
    "Path",
    "Sequence",
    "_ADMIN_HINT_RE",
    "_AUTH_API_PREFIXES",
    "_BCRYPT_PREFIX_RE",
    "_COOKIE_ATTR_NAMES",
    "_DATA_LOCATIONS_KEY_RE",
    "_DEFAULT_LOGIN_PATHS",
    "_DEFAULT_REGISTER_PATHS",
    "_GENERIC_USER_TABLES",
    "_HASH_PREFIXES",
    "_HEX_DIGEST_RE",
    "_IGNORED_JAVA_HEADERS",
    "_JAVA_FILTER_FILE_RE",
    "_JAVA_FILTER_MAX_BYTES",
    "_JAVA_FILTER_MAX_FILES",
    "_JAVA_GET_HEADER_RE",
    "_JS_IDENT_RE",
    "_JS_KV_BOOL_ADMIN_RE",
    "_JS_KV_HASH_CALL_PREFIX_RE",
    "_JS_KV_PW_EXPR_RE",
    "_JS_KV_STR_RE",
    "_JS_KV_VAR_RE",
    "_JS_OBJ_RE",
    "_JS_QUOTED_LITERAL_RE",
    "_JS_VAR_DECL_RE",
    "_LOGIN_ROUTE_TOKENS",
    "_PBKDF2_SHA256_RE",
    "_PY_HASH_CALL_NAMES",
    "_REGISTER_ROUTE_TOKENS",
    "_SAFE_DB_NAME_RE",
    "_SAFE_EPHEMERAL_USER_RE",
    "_SAFE_HASH_VAL_RE",
    "_SAFE_HEX_RE",
    "_SAFE_ROLE_VAL_RE",
    "_SEED_CODE_NAMES",
    "_SEED_CODE_RE",
    "_SEED_MAX_BYTES",
    "_SEED_MAX_DEPTH",
    "_SEED_MAX_FILES",
    "_SEED_SKIP_DIRS",
    "_SEED_SQL_NAMES",
    "_SEED_SQL_RE",
    "_SEED_USER_TABLE_RE",
    "_SESSION_COOKIE_KEY_RE",
    "_SESSION_HDR_KEY_RE",
    "_SPRING_CONFIG_MAX_BYTES",
    "_SPRING_CONFIG_MAX_FILES",
    "_SQL_ADMIN_ROLE_RE",
    "_SQL_INSERT_RE",
    "_SQL_NON_NUMERIC_TYPE_RE",
    "_SQL_NUMERIC_TYPE_RE",
    "_SQL_SESSION_CREATED_COLS",
    "_SQL_SESSION_EXPIRES_COLS",
    "_SQL_SESSION_HEADER_NAME_RE",
    "_SQL_SESSION_TABLE_RE",
    "_SQL_SESSION_TOKEN_COLS",
    "_SQL_SESSION_USER_FK_COLS",
    "_SQL_USER_ID_NUMERIC_RE",
    "_SQL_USER_ID_SAFE_RE",
    "_SQL_USER_TABLE_RE",
    "_SeedAccount",
    "_UNSAFE_SPRING_LOC_RE",
    "_USER_HINT_RE",
    "_YAML_KV_RE",
    "_YAML_LIST_ITEM_RE",
    "_account_from_py_pairs",
    "_attempt_http_login",
    "_attempt_http_login_with_recipe",
    "_attempt_http_register",
    "_build_login_payload_candidates",
    "_classify_response_guard",
    "_classify_role_hint",
    "_clean_plaintext_password",
    "_collect_bounded_spring_configs",
    "_detect_hash_encoder",
    "_detect_session_transport_names",
    "_discover_seed_accounts",
    "_exec_mysql_sql_b64",
    "_exec_postgres_sql_b64",
    "_extract_auth_paths",
    "_extract_first_js_call_arg",
    "_extract_login_credentials",
    "_extract_routes",
    "_extract_truth_frameworks",
    "_find_managed_db_container",
    "_format_sql_user_fk_literal",
    "_header_lower",
    "_inspect_sql_table_columns",
    "_is_candidate_seed_file",
    "_is_dynamic_path",
    "_is_external_staging_stack",
    "_is_external_staging_transport",
    "_la_attr",
    "_looks_like_password_hash",
    "_normalize_response",
    "_normalize_role_credential_spec",
    "_parse_js_seed_accounts",
    "_parse_py_seed_accounts",
    "_parse_set_cookies",
    "_parse_spring_config_session_and_locations",
    "_parse_sql_seed_accounts",
    "_resolve_js_literal_expr",
    "_resolve_py_str",
    "_run_awaitable_sync",
    "_run_coro_sync",
    "_scan_java_session_header",
    "_se_attr",
    "_seed_generic_sql_accounts",
    "_seed_generic_sql_sessions",
    "_seed_ruoyi_mysql_accounts",
    "_split_data_locations",
    "_split_js_fallback_branches",
    "_split_sql_values_tuples",
    "_stack_probe_sync",
    "_strip_balanced_outer_parens",
    "_strip_js_line_comment",
    "_strip_sql_comments",
    "_strip_yaml_comment_and_quotes",
    "_unescape_js_literal",
    "ast",
    "asyncio",
    "base64",
    "dataclass",
    "hashlib",
    "inspect",
    "json",
    "os",
    "re",
    "secrets",
    "urllib",
]
