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

import ast as ast
import asyncio as asyncio
import base64 as base64
import concurrent.futures
import hashlib as hashlib
import inspect as inspect
import json as json
import os as os
import re as re
import secrets as secrets
import time as time
import urllib.parse
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from dataclasses import dataclass as dataclass
from dataclasses import field as field
from pathlib import Path as Path
from typing import Any as Any
from typing import Literal as Literal

from app.utils.redaction import redact_secrets as redact_secrets

from .live_authz import _la_attr as _la_attr
from .live_authz.matrix_runner import probe_live_authz_matrix as probe_live_authz_matrix
from .live_authz.matrix_runner import provision_multirole_sessions as provision_multirole_sessions
from .live_authz.redaction_and_jar import _ADMIN_ROLE_NAMES as _ADMIN_ROLE_NAMES
from .live_authz.redaction_and_jar import _ALLOWED_METHODS as _ALLOWED_METHODS
from .live_authz.redaction_and_jar import _ALREADY_REDACTED_VALUE_RE as _ALREADY_REDACTED_VALUE_RE
from .live_authz.redaction_and_jar import _AUTH_ERROR_CODES as _AUTH_ERROR_CODES
from .live_authz.redaction_and_jar import _AUTH_ERROR_MSG_RE as _AUTH_ERROR_MSG_RE
from .live_authz.redaction_and_jar import _AUTH_SCHEME_RE as _AUTH_SCHEME_RE
from .live_authz.redaction_and_jar import _BUSINESS_ERROR_CODES as _BUSINESS_ERROR_CODES
from .live_authz.redaction_and_jar import _BUSINESS_ERROR_MSG_RE as _BUSINESS_ERROR_MSG_RE
from .live_authz.redaction_and_jar import _CANARY_PAYLOAD as _CANARY_PAYLOAD
from .live_authz.redaction_and_jar import _COOKIE_ATTR_NAMES as _COOKIE_ATTR_NAMES
from .live_authz.redaction_and_jar import _DYNAMIC_SEG_RE as _DYNAMIC_SEG_RE
from .live_authz.redaction_and_jar import _HTML_FORBIDDEN_MARKER_RE as _HTML_FORBIDDEN_MARKER_RE
from .live_authz.redaction_and_jar import _HTML_LOGIN_CUE_RE as _HTML_LOGIN_CUE_RE
from .live_authz.redaction_and_jar import _HTML_LOGIN_FORM_RE as _HTML_LOGIN_FORM_RE
from .live_authz.redaction_and_jar import _LOGIN_REDIRECT_RE as _LOGIN_REDIRECT_RE
from .live_authz.redaction_and_jar import _MAX_BODY_PREVIEW_CHARS as _MAX_BODY_PREVIEW_CHARS
from .live_authz.redaction_and_jar import _MUTATION_METHODS as _MUTATION_METHODS
from .live_authz.redaction_and_jar import (
    _NON_AUTH_ERROR_HTTP_STATUSES as _NON_AUTH_ERROR_HTTP_STATUSES,
)
from .live_authz.redaction_and_jar import _OWNERSHIP_PATH_RE as _OWNERSHIP_PATH_RE
from .live_authz.redaction_and_jar import _PRIVILEGED_GUARD_RE as _PRIVILEGED_GUARD_RE
from .live_authz.redaction_and_jar import _PRIVILEGED_PATH_RE as _PRIVILEGED_PATH_RE
from .live_authz.redaction_and_jar import _PUBLIC_SAFE_PATHS as _PUBLIC_SAFE_PATHS
from .live_authz.redaction_and_jar import _RECIPE_STRIPPED_HEADERS as _RECIPE_STRIPPED_HEADERS
from .live_authz.redaction_and_jar import _REDACTED as _REDACTED
from .live_authz.redaction_and_jar import _REDACTED_LEN_NORM_RE as _REDACTED_LEN_NORM_RE
from .live_authz.redaction_and_jar import _ROLE_NAME_RE as _ROLE_NAME_RE
from .live_authz.redaction_and_jar import (
    _SELF_PROFILE_ADMIN_EXCLUDE_RE as _SELF_PROFILE_ADMIN_EXCLUDE_RE,
)
from .live_authz.redaction_and_jar import _SELF_PROFILE_PATH_RE as _SELF_PROFILE_PATH_RE
from .live_authz.redaction_and_jar import _SENSITIVE_HEADER_RE as _SENSITIVE_HEADER_RE
from .live_authz.redaction_and_jar import _SENSITIVE_KEY_RE as _SENSITIVE_KEY_RE
from .live_authz.redaction_and_jar import _SENSITIVE_KV_TEXT_RE as _SENSITIVE_KV_TEXT_RE
from .live_authz.redaction_and_jar import (
    _SESSION_DESTROYING_ROUTE_RE as _SESSION_DESTROYING_ROUTE_RE,
)
from .live_authz.redaction_and_jar import _STRONG_DENIAL_MSG_RE as _STRONG_DENIAL_MSG_RE
from .live_authz.redaction_and_jar import _TRIVIAL_BODY_RE as _TRIVIAL_BODY_RE
from .live_authz.redaction_and_jar import STANDARD_ROLES as STANDARD_ROLES
from .live_authz.redaction_and_jar import MultiRoleSessionJar as MultiRoleSessionJar
from .live_authz.redaction_and_jar import Verdict as Verdict
from .live_authz.redaction_and_jar import _redact_body_preview as _redact_body_preview
from .live_authz.redaction_and_jar import _redact_cookie_header as _redact_cookie_header
from .live_authz.redaction_and_jar import _redact_headers as _redact_headers
from .live_authz.redaction_and_jar import _redact_obj as _redact_obj
from .live_authz.redaction_and_jar import _redact_text as _redact_text
from .live_authz.redaction_and_jar import _scrub_secret_literals as _scrub_secret_literals
from .live_authz.redaction_and_jar import (
    _validate_header_or_cookie_map as _validate_header_or_cookie_map,
)
from .live_authz.response_classifiers import _CONFIRMED_AUTHZ_VERDICTS as _CONFIRMED_AUTHZ_VERDICTS
from .live_authz.response_classifiers import _ROUTE_TOKEN_RE as _ROUTE_TOKEN_RE
from .live_authz.response_classifiers import _body_contains_identifier as _body_contains_identifier
from .live_authz.response_classifiers import _body_sha256 as _body_sha256
from .live_authz.response_classifiers import (
    _build_direct_pass_evidence as _build_direct_pass_evidence,
)
from .live_authz.response_classifiers import _build_evidence_step as _build_evidence_step
from .live_authz.response_classifiers import _canonical_body as _canonical_body
from .live_authz.response_classifiers import _classify_response_guard as _classify_response_guard
from .live_authz.response_classifiers import _detect_horizontal_idor as _detect_horizontal_idor
from .live_authz.response_classifiers import (
    _extract_finding_route_paths as _extract_finding_route_paths,
)
from .live_authz.response_classifiers import _extract_routes as _extract_routes
from .live_authz.response_classifiers import _finding_attr as _finding_attr
from .live_authz.response_classifiers import _header_lower as _header_lower
from .live_authz.response_classifiers import _invoke_transport as _invoke_transport
from .live_authz.response_classifiers import _is_accessible as _is_accessible
from .live_authz.response_classifiers import (
    _is_business_error_or_validation_failure as _is_business_error_or_validation_failure,
)
from .live_authz.response_classifiers import _is_complete_body_preview as _is_complete_body_preview
from .live_authz.response_classifiers import _is_dynamic_path as _is_dynamic_path
from .live_authz.response_classifiers import (
    _is_external_staging_transport as _is_external_staging_transport,
)
from .live_authz.response_classifiers import _is_html_response as _is_html_response
from .live_authz.response_classifiers import (
    _is_intentionally_public_route as _is_intentionally_public_route,
)
from .live_authz.response_classifiers import _is_privileged_route as _is_privileged_route
from .live_authz.response_classifiers import _norm_route_for_match as _norm_route_for_match
from .live_authz.response_classifiers import _normalize_response as _normalize_response
from .live_authz.response_classifiers import _route_path_matches as _route_path_matches
from .live_authz.response_classifiers import _run_awaitable_sync as _run_awaitable_sync
from .live_authz.response_classifiers import _substitute_canary_path as _substitute_canary_path
from .live_authz.response_classifiers import (
    extract_confirmed_authz_direct_pass as extract_confirmed_authz_direct_pass,
)
from .live_authz.seed_extraction import _ADMIN_HINT_RE as _ADMIN_HINT_RE
from .live_authz.seed_extraction import _AUTH_API_PREFIXES as _AUTH_API_PREFIXES
from .live_authz.seed_extraction import _BCRYPT_PREFIX_RE as _BCRYPT_PREFIX_RE
from .live_authz.seed_extraction import _DATA_LOCATIONS_KEY_RE as _DATA_LOCATIONS_KEY_RE
from .live_authz.seed_extraction import _DEFAULT_LOGIN_PATHS as _DEFAULT_LOGIN_PATHS
from .live_authz.seed_extraction import _DEFAULT_REGISTER_PATHS as _DEFAULT_REGISTER_PATHS
from .live_authz.seed_extraction import _GENERIC_USER_TABLES as _GENERIC_USER_TABLES
from .live_authz.seed_extraction import _HASH_PREFIXES as _HASH_PREFIXES
from .live_authz.seed_extraction import _HEX_DIGEST_RE as _HEX_DIGEST_RE
from .live_authz.seed_extraction import _IGNORED_JAVA_HEADERS as _IGNORED_JAVA_HEADERS
from .live_authz.seed_extraction import _JAVA_FILTER_FILE_RE as _JAVA_FILTER_FILE_RE
from .live_authz.seed_extraction import _JAVA_FILTER_MAX_BYTES as _JAVA_FILTER_MAX_BYTES
from .live_authz.seed_extraction import _JAVA_FILTER_MAX_FILES as _JAVA_FILTER_MAX_FILES
from .live_authz.seed_extraction import _JAVA_GET_HEADER_RE as _JAVA_GET_HEADER_RE
from .live_authz.seed_extraction import _JS_IDENT_RE as _JS_IDENT_RE
from .live_authz.seed_extraction import _JS_KV_BOOL_ADMIN_RE as _JS_KV_BOOL_ADMIN_RE
from .live_authz.seed_extraction import _JS_KV_HASH_CALL_PREFIX_RE as _JS_KV_HASH_CALL_PREFIX_RE
from .live_authz.seed_extraction import _JS_KV_PW_EXPR_RE as _JS_KV_PW_EXPR_RE
from .live_authz.seed_extraction import _JS_KV_STR_RE as _JS_KV_STR_RE
from .live_authz.seed_extraction import _JS_KV_VAR_RE as _JS_KV_VAR_RE
from .live_authz.seed_extraction import _JS_OBJ_RE as _JS_OBJ_RE
from .live_authz.seed_extraction import _JS_QUOTED_LITERAL_RE as _JS_QUOTED_LITERAL_RE
from .live_authz.seed_extraction import _JS_VAR_DECL_RE as _JS_VAR_DECL_RE
from .live_authz.seed_extraction import _LOGIN_ROUTE_TOKENS as _LOGIN_ROUTE_TOKENS
from .live_authz.seed_extraction import _PBKDF2_SHA256_RE as _PBKDF2_SHA256_RE
from .live_authz.seed_extraction import _PY_HASH_CALL_NAMES as _PY_HASH_CALL_NAMES
from .live_authz.seed_extraction import _REGISTER_ROUTE_TOKENS as _REGISTER_ROUTE_TOKENS
from .live_authz.seed_extraction import _SAFE_DB_NAME_RE as _SAFE_DB_NAME_RE
from .live_authz.seed_extraction import _SAFE_EPHEMERAL_USER_RE as _SAFE_EPHEMERAL_USER_RE
from .live_authz.seed_extraction import _SAFE_HASH_VAL_RE as _SAFE_HASH_VAL_RE
from .live_authz.seed_extraction import _SAFE_HEX_RE as _SAFE_HEX_RE
from .live_authz.seed_extraction import _SAFE_ROLE_VAL_RE as _SAFE_ROLE_VAL_RE
from .live_authz.seed_extraction import _SEED_CODE_NAMES as _SEED_CODE_NAMES
from .live_authz.seed_extraction import _SEED_CODE_RE as _SEED_CODE_RE
from .live_authz.seed_extraction import _SEED_MAX_BYTES as _SEED_MAX_BYTES
from .live_authz.seed_extraction import _SEED_MAX_DEPTH as _SEED_MAX_DEPTH
from .live_authz.seed_extraction import _SEED_MAX_FILES as _SEED_MAX_FILES
from .live_authz.seed_extraction import _SEED_SKIP_DIRS as _SEED_SKIP_DIRS
from .live_authz.seed_extraction import _SEED_SQL_NAMES as _SEED_SQL_NAMES
from .live_authz.seed_extraction import _SEED_SQL_RE as _SEED_SQL_RE
from .live_authz.seed_extraction import _SEED_USER_TABLE_RE as _SEED_USER_TABLE_RE
from .live_authz.seed_extraction import _SESSION_COOKIE_KEY_RE as _SESSION_COOKIE_KEY_RE
from .live_authz.seed_extraction import _SESSION_HDR_KEY_RE as _SESSION_HDR_KEY_RE
from .live_authz.seed_extraction import _SPRING_CONFIG_MAX_BYTES as _SPRING_CONFIG_MAX_BYTES
from .live_authz.seed_extraction import _SPRING_CONFIG_MAX_FILES as _SPRING_CONFIG_MAX_FILES
from .live_authz.seed_extraction import _SQL_ADMIN_ROLE_RE as _SQL_ADMIN_ROLE_RE
from .live_authz.seed_extraction import _SQL_INSERT_RE as _SQL_INSERT_RE
from .live_authz.seed_extraction import _SQL_NON_NUMERIC_TYPE_RE as _SQL_NON_NUMERIC_TYPE_RE
from .live_authz.seed_extraction import _SQL_NUMERIC_TYPE_RE as _SQL_NUMERIC_TYPE_RE
from .live_authz.seed_extraction import _SQL_SESSION_CREATED_COLS as _SQL_SESSION_CREATED_COLS
from .live_authz.seed_extraction import _SQL_SESSION_EXPIRES_COLS as _SQL_SESSION_EXPIRES_COLS
from .live_authz.seed_extraction import _SQL_SESSION_HEADER_NAME_RE as _SQL_SESSION_HEADER_NAME_RE
from .live_authz.seed_extraction import _SQL_SESSION_TABLE_RE as _SQL_SESSION_TABLE_RE
from .live_authz.seed_extraction import _SQL_SESSION_TOKEN_COLS as _SQL_SESSION_TOKEN_COLS
from .live_authz.seed_extraction import _SQL_SESSION_USER_FK_COLS as _SQL_SESSION_USER_FK_COLS
from .live_authz.seed_extraction import _SQL_USER_ID_NUMERIC_RE as _SQL_USER_ID_NUMERIC_RE
from .live_authz.seed_extraction import _SQL_USER_ID_SAFE_RE as _SQL_USER_ID_SAFE_RE
from .live_authz.seed_extraction import _SQL_USER_TABLE_RE as _SQL_USER_TABLE_RE
from .live_authz.seed_extraction import _UNSAFE_SPRING_LOC_RE as _UNSAFE_SPRING_LOC_RE
from .live_authz.seed_extraction import _USER_HINT_RE as _USER_HINT_RE
from .live_authz.seed_extraction import _YAML_KV_RE as _YAML_KV_RE
from .live_authz.seed_extraction import _YAML_LIST_ITEM_RE as _YAML_LIST_ITEM_RE
from .live_authz.seed_extraction import LoopBoundStackAdapter as LoopBoundStackAdapter
from .live_authz.seed_extraction import _account_from_py_pairs as _account_from_py_pairs
from .live_authz.seed_extraction import _attempt_http_login as _attempt_http_login
from .live_authz.seed_extraction import (
    _attempt_http_login_with_recipe as _attempt_http_login_with_recipe,
)
from .live_authz.seed_extraction import _attempt_http_register as _attempt_http_register
from .live_authz.seed_extraction import (
    _build_login_payload_candidates as _build_login_payload_candidates,
)
from .live_authz.seed_extraction import _classify_role_hint as _classify_role_hint
from .live_authz.seed_extraction import _clean_plaintext_password as _clean_plaintext_password
from .live_authz.seed_extraction import (
    _collect_bounded_spring_configs as _collect_bounded_spring_configs,
)
from .live_authz.seed_extraction import _detect_hash_encoder as _detect_hash_encoder
from .live_authz.seed_extraction import (
    _detect_session_transport_names as _detect_session_transport_names,
)
from .live_authz.seed_extraction import _discover_seed_accounts as _discover_seed_accounts
from .live_authz.seed_extraction import _exec_mysql_sql_b64 as _exec_mysql_sql_b64
from .live_authz.seed_extraction import _exec_postgres_sql_b64 as _exec_postgres_sql_b64
from .live_authz.seed_extraction import _extract_auth_paths as _extract_auth_paths
from .live_authz.seed_extraction import _extract_first_js_call_arg as _extract_first_js_call_arg
from .live_authz.seed_extraction import _extract_login_credentials as _extract_login_credentials
from .live_authz.seed_extraction import _extract_truth_frameworks as _extract_truth_frameworks
from .live_authz.seed_extraction import _find_managed_db_container as _find_managed_db_container
from .live_authz.seed_extraction import _format_sql_user_fk_literal as _format_sql_user_fk_literal
from .live_authz.seed_extraction import _inspect_sql_table_columns as _inspect_sql_table_columns
from .live_authz.seed_extraction import _is_candidate_seed_file as _is_candidate_seed_file
from .live_authz.seed_extraction import _is_external_staging_stack as _is_external_staging_stack
from .live_authz.seed_extraction import _looks_like_password_hash as _looks_like_password_hash
from .live_authz.seed_extraction import (
    _normalize_role_credential_spec as _normalize_role_credential_spec,
)
from .live_authz.seed_extraction import _parse_js_seed_accounts as _parse_js_seed_accounts
from .live_authz.seed_extraction import _parse_py_seed_accounts as _parse_py_seed_accounts
from .live_authz.seed_extraction import _parse_set_cookies as _parse_set_cookies
from .live_authz.seed_extraction import (
    _parse_spring_config_session_and_locations as _parse_spring_config_session_and_locations,
)
from .live_authz.seed_extraction import _parse_sql_seed_accounts as _parse_sql_seed_accounts
from .live_authz.seed_extraction import _resolve_js_literal_expr as _resolve_js_literal_expr
from .live_authz.seed_extraction import _resolve_py_str as _resolve_py_str
from .live_authz.seed_extraction import _run_coro_sync as _run_coro_sync
from .live_authz.seed_extraction import _scan_java_session_header as _scan_java_session_header
from .live_authz.seed_extraction import _seed_generic_sql_accounts as _seed_generic_sql_accounts
from .live_authz.seed_extraction import _seed_generic_sql_sessions as _seed_generic_sql_sessions
from .live_authz.seed_extraction import _seed_ruoyi_mysql_accounts as _seed_ruoyi_mysql_accounts
from .live_authz.seed_extraction import _SeedAccount as _SeedAccount
from .live_authz.seed_extraction import _split_data_locations as _split_data_locations
from .live_authz.seed_extraction import _split_js_fallback_branches as _split_js_fallback_branches
from .live_authz.seed_extraction import _split_sql_values_tuples as _split_sql_values_tuples
from .live_authz.seed_extraction import _stack_probe_sync as _stack_probe_sync
from .live_authz.seed_extraction import _strip_balanced_outer_parens as _strip_balanced_outer_parens
from .live_authz.seed_extraction import _strip_js_line_comment as _strip_js_line_comment
from .live_authz.seed_extraction import _strip_sql_comments as _strip_sql_comments
from .live_authz.seed_extraction import (
    _strip_yaml_comment_and_quotes as _strip_yaml_comment_and_quotes,
)
from .live_authz.seed_extraction import _unescape_js_literal as _unescape_js_literal

__all__ = [
    "ast", "asyncio", "base64", "concurrent", "hashlib", "inspect", "json", "os", "re",
    "secrets", "time", "urllib", "Mapping", "Sequence", "dataclass", "field", "Path", "Any",
    "Literal", "redact_secrets", "STANDARD_ROLES", "_MUTATION_METHODS", "_ALLOWED_METHODS",
    "_ADMIN_ROLE_NAMES", "_ROLE_NAME_RE", "_AUTH_SCHEME_RE", "_DYNAMIC_SEG_RE",
    "_SENSITIVE_HEADER_RE", "_SENSITIVE_KEY_RE", "_SENSITIVE_KV_TEXT_RE",
    "_RECIPE_STRIPPED_HEADERS", "_ALREADY_REDACTED_VALUE_RE", "_REDACTED_LEN_NORM_RE",
    "_COOKIE_ATTR_NAMES", "_LOGIN_REDIRECT_RE", "_HTML_LOGIN_FORM_RE", "_HTML_LOGIN_CUE_RE",
    "_HTML_FORBIDDEN_MARKER_RE", "_AUTH_ERROR_MSG_RE", "_STRONG_DENIAL_MSG_RE",
    "_AUTH_ERROR_CODES", "_NON_AUTH_ERROR_HTTP_STATUSES", "_BUSINESS_ERROR_CODES",
    "_BUSINESS_ERROR_MSG_RE", "_SELF_PROFILE_PATH_RE", "_SELF_PROFILE_ADMIN_EXCLUDE_RE",
    "_PRIVILEGED_PATH_RE", "_PRIVILEGED_GUARD_RE", "_OWNERSHIP_PATH_RE", "_PUBLIC_SAFE_PATHS",
    "_SESSION_DESTROYING_ROUTE_RE", "_TRIVIAL_BODY_RE", "_CANARY_PAYLOAD",
    "_MAX_BODY_PREVIEW_CHARS", "_REDACTED", "Verdict", "_validate_header_or_cookie_map",
    "_scrub_secret_literals", "_redact_text", "_redact_cookie_header", "_redact_headers",
    "_redact_obj", "_redact_body_preview", "MultiRoleSessionJar", "_extract_routes",
    "_is_external_staging_transport", "_run_awaitable_sync", "_normalize_response",
    "_invoke_transport", "_header_lower", "_is_complete_body_preview", "_is_html_response",
    "_classify_response_guard", "_is_business_error_or_validation_failure", "_is_accessible",
    "_is_dynamic_path", "_substitute_canary_path", "_is_intentionally_public_route",
    "_is_privileged_route", "_body_contains_identifier", "_canonical_body",
    "_detect_horizontal_idor", "_CONFIRMED_AUTHZ_VERDICTS", "_ROUTE_TOKEN_RE", "_body_sha256",
    "_build_direct_pass_evidence", "_finding_attr", "_norm_route_for_match",
    "_extract_finding_route_paths", "_route_path_matches",
    "extract_confirmed_authz_direct_pass", "_build_evidence_step", "_SAFE_EPHEMERAL_USER_RE",
    "_SAFE_DB_NAME_RE", "_SAFE_HEX_RE", "_AUTH_API_PREFIXES", "_DEFAULT_LOGIN_PATHS",
    "_DEFAULT_REGISTER_PATHS", "_LOGIN_ROUTE_TOKENS", "_REGISTER_ROUTE_TOKENS",
    "_SEED_SKIP_DIRS", "_SEED_SQL_NAMES", "_SEED_CODE_NAMES", "_SEED_SQL_RE", "_SEED_CODE_RE",
    "_SEED_MAX_DEPTH", "_SEED_MAX_FILES", "_SEED_MAX_BYTES", "_SEED_USER_TABLE_RE",
    "_HASH_PREFIXES", "_HEX_DIGEST_RE", "_SQL_INSERT_RE", "_ADMIN_HINT_RE", "_USER_HINT_RE",
    "_JS_VAR_DECL_RE", "_JS_QUOTED_LITERAL_RE", "_JS_IDENT_RE", "_JS_OBJ_RE", "_JS_KV_STR_RE",
    "_JS_KV_HASH_CALL_PREFIX_RE", "_JS_KV_PW_EXPR_RE", "_JS_KV_VAR_RE", "_JS_KV_BOOL_ADMIN_RE",
    "_PY_HASH_CALL_NAMES", "_SeedAccount", "_is_external_staging_stack", "_run_coro_sync",
    "LoopBoundStackAdapter", "_stack_probe_sync", "_extract_auth_paths",
    "_looks_like_password_hash", "_clean_plaintext_password", "_classify_role_hint",
    "_strip_sql_comments", "_split_sql_values_tuples", "_parse_sql_seed_accounts",
    "_strip_js_line_comment", "_strip_balanced_outer_parens", "_split_js_fallback_branches",
    "_unescape_js_literal", "_resolve_js_literal_expr", "_extract_first_js_call_arg",
    "_parse_js_seed_accounts", "_resolve_py_str", "_account_from_py_pairs",
    "_parse_py_seed_accounts", "_is_candidate_seed_file", "_discover_seed_accounts",
    "_find_managed_db_container", "_exec_mysql_sql_b64", "_seed_ruoyi_mysql_accounts",
    "_parse_set_cookies", "_GENERIC_USER_TABLES", "_SAFE_ROLE_VAL_RE", "_SAFE_HASH_VAL_RE",
    "_PBKDF2_SHA256_RE", "_BCRYPT_PREFIX_RE", "_SQL_SESSION_TABLE_RE", "_SQL_USER_TABLE_RE",
    "_SQL_SESSION_TOKEN_COLS", "_SQL_SESSION_USER_FK_COLS", "_SQL_SESSION_EXPIRES_COLS",
    "_SQL_SESSION_CREATED_COLS", "_SQL_SESSION_HEADER_NAME_RE", "_SQL_USER_ID_NUMERIC_RE",
    "_SQL_USER_ID_SAFE_RE", "_SQL_NUMERIC_TYPE_RE", "_SQL_NON_NUMERIC_TYPE_RE",
    "_SQL_ADMIN_ROLE_RE", "_JAVA_GET_HEADER_RE", "_IGNORED_JAVA_HEADERS", "_YAML_KV_RE",
    "_YAML_LIST_ITEM_RE", "_SESSION_HDR_KEY_RE", "_SESSION_COOKIE_KEY_RE",
    "_DATA_LOCATIONS_KEY_RE", "_UNSAFE_SPRING_LOC_RE", "_SPRING_CONFIG_MAX_FILES",
    "_SPRING_CONFIG_MAX_BYTES", "_JAVA_FILTER_MAX_FILES", "_JAVA_FILTER_MAX_BYTES",
    "_JAVA_FILTER_FILE_RE", "_strip_yaml_comment_and_quotes", "_split_data_locations",
    "_collect_bounded_spring_configs", "_parse_spring_config_session_and_locations",
    "_scan_java_session_header", "_detect_session_transport_names",
    "_format_sql_user_fk_literal", "_exec_postgres_sql_b64", "_detect_hash_encoder",
    "_seed_generic_sql_accounts", "_inspect_sql_table_columns", "_seed_generic_sql_sessions",
    "_extract_login_credentials", "_build_login_payload_candidates",
    "_attempt_http_login_with_recipe", "_attempt_http_login", "_attempt_http_register",
    "_extract_truth_frameworks", "_normalize_role_credential_spec", "probe_live_authz_matrix",
    "provision_multirole_sessions", "_la_attr",
]
