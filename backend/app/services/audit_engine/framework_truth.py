"""Deterministic Framework Ground-Truth Layer for ShadowLens audit agents.

Extracts verifiable framework configuration facts, global auth filter rules,
anonymous endpoint paths, feature flags, and MyBatis SQL binding sites from
local repositories across Java, Python, Go, and Node/TS stacks.

Self-contained module (stdlib + PyYAML only; zero internal ``audit_engine``
imports) to preserve the zero-cycle import invariant. Secret values are never
retained in plaintext, echoed in conflict messages, or serialized in public
dicts or prompt digests; credential comparisons use per-fact salted HMAC-SHA256
digests.
"""

from __future__ import annotations

from .framework_truth_pkg import _ft_attr as _ft_attr
from .framework_truth_pkg.conflicts import _CRED_CUE_RE as _CRED_CUE_RE
from .framework_truth_pkg.conflicts import _CRED_PAIR_RE as _CRED_PAIR_RE
from .framework_truth_pkg.conflicts import (
    _DEFAULT_DISABLED_ACK_RE as _DEFAULT_DISABLED_ACK_RE,
)
from .framework_truth_pkg.conflicts import _EXPLICIT_PWD_RE as _EXPLICIT_PWD_RE
from .framework_truth_pkg.conflicts import _NON_CRED_SEGMENTS as _NON_CRED_SEGMENTS
from .framework_truth_pkg.conflicts import _PLACEHOLDER_CRED_RE as _PLACEHOLDER_CRED_RE
from .framework_truth_pkg.conflicts import _STATIC_EXT_RE as _STATIC_EXT_RE
from .framework_truth_pkg.conflicts import _UNAUTH_CLAIM_RE as _UNAUTH_CLAIM_RE
from .framework_truth_pkg.conflicts import _URL_PATH_RE as _URL_PATH_RE
from .framework_truth_pkg.conflicts import (
    _check_catch_all_auth_conflicts as _check_catch_all_auth_conflicts,
)
from .framework_truth_pkg.conflicts import (
    _check_config_value_conflicts as _check_config_value_conflicts,
)
from .framework_truth_pkg.conflicts import (
    _check_credential_conflicts as _check_credential_conflicts,
)
from .framework_truth_pkg.conflicts import (
    _check_default_disabled_conflicts as _check_default_disabled_conflicts,
)
from .framework_truth_pkg.conflicts import _extract_claimed_paths as _extract_claimed_paths
from .framework_truth_pkg.conflicts import (
    _extract_finding_claim_text as _extract_finding_claim_text,
)
from .framework_truth_pkg.conflicts import _get_field as _get_field
from .framework_truth_pkg.conflicts import _is_scope_relevant as _is_scope_relevant
from .framework_truth_pkg.conflicts import _norm_repo_rel_path as _norm_repo_rel_path
from .framework_truth_pkg.conflicts import _scope_of_cred_key as _scope_of_cred_key
from .framework_truth_pkg.conflicts import (
    _unique_config_basenames as _unique_config_basenames,
)
from .framework_truth_pkg.conflicts import (
    check_finding_against_truth as check_finding_against_truth,
)
from .framework_truth_pkg.extractor import _cap_sql_sites as _cap_sql_sites
from .framework_truth_pkg.extractor import (
    emit_truth_sast_signals as emit_truth_sast_signals,
)
from .framework_truth_pkg.extractor import (
    extract_framework_truth as extract_framework_truth,
)
from .framework_truth_pkg.extractor import (
    format_truth_prompt_digest as format_truth_prompt_digest,
)
from .framework_truth_pkg.go_js_parsers import (
    _GO_ALLOW_ALL_ORIGINS_RE as _GO_ALLOW_ALL_ORIGINS_RE,
)
from .framework_truth_pkg.go_js_parsers import (
    _GO_ALLOW_CREDS_TRUE_RE as _GO_ALLOW_CREDS_TRUE_RE,
)
from .framework_truth_pkg.go_js_parsers import (
    _GO_ALLOW_ORIGIN_FUNC_RE as _GO_ALLOW_ORIGIN_FUNC_RE,
)
from .framework_truth_pkg.go_js_parsers import (
    _GO_ALLOW_ORIGINS_FIELD_RE as _GO_ALLOW_ORIGINS_FIELD_RE,
)
from .framework_truth_pkg.go_js_parsers import (
    _GO_ECHO_CORS_CFG_RE as _GO_ECHO_CORS_CFG_RE,
)
from .framework_truth_pkg.go_js_parsers import (
    _GO_ECHO_CORS_DEFAULT_RE as _GO_ECHO_CORS_DEFAULT_RE,
)
from .framework_truth_pkg.go_js_parsers import (
    _GO_GIN_CORS_DEFAULT_RE as _GO_GIN_CORS_DEFAULT_RE,
)
from .framework_truth_pkg.go_js_parsers import (
    _GO_GIN_CORS_NEW_RE as _GO_GIN_CORS_NEW_RE,
)
from .framework_truth_pkg.go_js_parsers import _GO_SERVER_BLOCK_RE as _GO_SERVER_BLOCK_RE
from .framework_truth_pkg.go_js_parsers import (
    _GO_TEMPLATE_IMPORT_RE as _GO_TEMPLATE_IMPORT_RE,
)
from .framework_truth_pkg.go_js_parsers import _GO_TLS_CALL_RE as _GO_TLS_CALL_RE
from .framework_truth_pkg.go_js_parsers import _GO_USE_CALL_RE as _GO_USE_CALL_RE
from .framework_truth_pkg.go_js_parsers import _GO_WILDCARD_STR_RE as _GO_WILDCARD_STR_RE
from .framework_truth_pkg.go_js_parsers import _JS_CORS_CALL_RE as _JS_CORS_CALL_RE
from .framework_truth_pkg.go_js_parsers import (
    _JS_CORS_CREDS_TRUE_RE as _JS_CORS_CREDS_TRUE_RE,
)
from .framework_truth_pkg.go_js_parsers import _JS_ROUTE_PATH_RE as _JS_ROUTE_PATH_RE
from .framework_truth_pkg.go_js_parsers import _JS_USE_CALL_RE as _JS_USE_CALL_RE
from .framework_truth_pkg.go_js_parsers import (
    _JS_WILDCARD_ORIGIN_RE as _JS_WILDCARD_ORIGIN_RE,
)
from .framework_truth_pkg.go_js_parsers import _NEST_APP_GUARD_RE as _NEST_APP_GUARD_RE
from .framework_truth_pkg.go_js_parsers import (
    _NEST_GLOBAL_GUARD_RE as _NEST_GLOBAL_GUARD_RE,
)
from .framework_truth_pkg.go_js_parsers import _NEST_PUBLIC_RE as _NEST_PUBLIC_RE
from .framework_truth_pkg.go_js_parsers import (
    _NEST_VALIDATION_PIPE_RE as _NEST_VALIDATION_PIPE_RE,
)
from .framework_truth_pkg.go_js_parsers import _PROXY_ENTRY_RE as _PROXY_ENTRY_RE
from .framework_truth_pkg.go_js_parsers import _parse_go_file as _parse_go_file
from .framework_truth_pkg.go_js_parsers import _parse_js_ts_file as _parse_js_ts_file
from .framework_truth_pkg.go_js_parsers import _parse_package_json as _parse_package_json
from .framework_truth_pkg.java_parsers import _JAVA_ANON_RE as _JAVA_ANON_RE
from .framework_truth_pkg.java_parsers import (
    _JAVA_CLASS_MAPPING_RE as _JAVA_CLASS_MAPPING_RE,
)
from .framework_truth_pkg.java_parsers import (
    _JAVA_CONFIG_EXACT_SUFFIXES as _JAVA_CONFIG_EXACT_SUFFIXES,
)
from .framework_truth_pkg.java_parsers import _JAVA_CONFIG_SCOPES as _JAVA_CONFIG_SCOPES
from .framework_truth_pkg.java_parsers import _JAVA_MAP_PUT_RE as _JAVA_MAP_PUT_RE
from .framework_truth_pkg.java_parsers import (
    _JAVA_MAPPING_VALUE_RE as _JAVA_MAPPING_VALUE_RE,
)
from .framework_truth_pkg.java_parsers import (
    _JAVA_METHOD_ANNOT_RE as _JAVA_METHOD_ANNOT_RE,
)
from .framework_truth_pkg.java_parsers import _JAVA_QUOTED_STR_RE as _JAVA_QUOTED_STR_RE
from .framework_truth_pkg.java_parsers import _MYBATIS_INTERP_RE as _MYBATIS_INTERP_RE
from .framework_truth_pkg.java_parsers import _MYBATIS_PARAM_RE as _MYBATIS_PARAM_RE
from .framework_truth_pkg.java_parsers import _SERVLET_REG_RE as _SERVLET_REG_RE
from .framework_truth_pkg.java_parsers import _SHIRO_AUTH_TOKENS as _SHIRO_AUTH_TOKENS
from .framework_truth_pkg.java_parsers import _SPRING_ANY_REQ_RE as _SPRING_ANY_REQ_RE
from .framework_truth_pkg.java_parsers import (
    _SPRING_CSRF_DISABLE_RE as _SPRING_CSRF_DISABLE_RE,
)
from .framework_truth_pkg.java_parsers import _SPRING_MATCHER_RE as _SPRING_MATCHER_RE
from .framework_truth_pkg.java_parsers import (
    _extract_quoted_paths as _extract_quoted_paths,
)
from .framework_truth_pkg.java_parsers import (
    _fallback_yaml_parse as _fallback_yaml_parse,
)
from .framework_truth_pkg.java_parsers import _flatten_yaml_node as _flatten_yaml_node
from .framework_truth_pkg.java_parsers import (
    _is_relevant_java_config_key as _is_relevant_java_config_key,
)
from .framework_truth_pkg.java_parsers import (
    _java_framework_for_key as _java_framework_for_key,
)
from .framework_truth_pkg.java_parsers import _parse_java_file as _parse_java_file
from .framework_truth_pkg.java_parsers import _parse_mybatis_xml as _parse_mybatis_xml
from .framework_truth_pkg.java_parsers import (
    _parse_properties_file as _parse_properties_file,
)
from .framework_truth_pkg.java_parsers import _parse_yaml_file as _parse_yaml_file
from .framework_truth_pkg.java_parsers import _record_java_kv as _record_java_kv
from .framework_truth_pkg.java_parsers import (
    _shiro_expr_requires_auth as _shiro_expr_requires_auth,
)
from .framework_truth_pkg.models import _AUTH_MW_RE as _AUTH_MW_RE
from .framework_truth_pkg.models import _DEFENSE_FLAG_TOKENS as _DEFENSE_FLAG_TOKENS
from .framework_truth_pkg.models import _ENV_PLACEHOLDER_RE as _ENV_PLACEHOLDER_RE
from .framework_truth_pkg.models import _FEATURE_FLAG_TOKENS as _FEATURE_FLAG_TOKENS
from .framework_truth_pkg.models import _HIGH_SEVERITIES as _HIGH_SEVERITIES
from .framework_truth_pkg.models import _MAX_FILE_BYTES as _MAX_FILE_BYTES
from .framework_truth_pkg.models import _MAX_SCAN_FILES as _MAX_SCAN_FILES
from .framework_truth_pkg.models import _MAX_SNIPPET_CHARS as _MAX_SNIPPET_CHARS
from .framework_truth_pkg.models import _MAX_SQL_SITES as _MAX_SQL_SITES
from .framework_truth_pkg.models import _SECRET_KEY_RE as _SECRET_KEY_RE
from .framework_truth_pkg.models import _SKIP_DIRS as _SKIP_DIRS
from .framework_truth_pkg.models import ConfigFact as ConfigFact
from .framework_truth_pkg.models import ConflictCode as ConflictCode
from .framework_truth_pkg.models import FilterRule as FilterRule
from .framework_truth_pkg.models import FrameworkTruthTable as FrameworkTruthTable
from .framework_truth_pkg.models import SqlBindingKind as SqlBindingKind
from .framework_truth_pkg.models import SqlBindingSite as SqlBindingSite
from .framework_truth_pkg.models import TruthConflict as TruthConflict
from .framework_truth_pkg.models import _ant_pattern_to_regex as _ant_pattern_to_regex
from .framework_truth_pkg.models import _classify_flag_kind as _classify_flag_kind
from .framework_truth_pkg.models import _digest_value as _digest_value
from .framework_truth_pkg.models import _is_secret_key as _is_secret_key
from .framework_truth_pkg.models import (
    _iter_balanced_call_args as _iter_balanced_call_args,
)
from .framework_truth_pkg.models import _iter_repo_files as _iter_repo_files
from .framework_truth_pkg.models import _join_route_paths as _join_route_paths
from .framework_truth_pkg.models import _line_of_offset as _line_of_offset
from .framework_truth_pkg.models import _make_config_fact as _make_config_fact
from .framework_truth_pkg.models import _mask_value as _mask_value
from .framework_truth_pkg.models import _norm_key as _norm_key
from .framework_truth_pkg.models import _normalize_path as _normalize_path
from .framework_truth_pkg.models import _path_matches_pattern as _path_matches_pattern
from .framework_truth_pkg.models import _read_text_safe as _read_text_safe
from .framework_truth_pkg.models import _record_feature_flag as _record_feature_flag
from .framework_truth_pkg.models import (
    _record_permissive_cors as _record_permissive_cors,
)
from .framework_truth_pkg.models import (
    _scalar_to_str_and_bool as _scalar_to_str_and_bool,
)
from .framework_truth_pkg.models import _split_top_level_args as _split_top_level_args
from .framework_truth_pkg.models import _strip_c_comments as _strip_c_comments
from .framework_truth_pkg.models import _strip_xml_comments as _strip_xml_comments
from .framework_truth_pkg.python_parser import _ast_literal_or_name as _ast_literal_or_name
from .framework_truth_pkg.python_parser import _parse_python_file as _parse_python_file

__all__ = [
    "ConfigFact", "ConflictCode", "FilterRule", "FrameworkTruthTable", "SqlBindingKind",
    "SqlBindingSite", "TruthConflict", "check_finding_against_truth", "emit_truth_sast_signals",
    "extract_framework_truth", "format_truth_prompt_digest", "_ft_attr",
    "_AUTH_MW_RE", "_CRED_CUE_RE", "_CRED_PAIR_RE", "_DEFAULT_DISABLED_ACK_RE",
    "_DEFENSE_FLAG_TOKENS", "_ENV_PLACEHOLDER_RE", "_EXPLICIT_PWD_RE", "_FEATURE_FLAG_TOKENS",
    "_GO_ALLOW_ALL_ORIGINS_RE", "_GO_ALLOW_CREDS_TRUE_RE", "_GO_ALLOW_ORIGINS_FIELD_RE",
    "_GO_ALLOW_ORIGIN_FUNC_RE", "_GO_ECHO_CORS_CFG_RE", "_GO_ECHO_CORS_DEFAULT_RE",
    "_GO_GIN_CORS_DEFAULT_RE", "_GO_GIN_CORS_NEW_RE", "_GO_SERVER_BLOCK_RE",
    "_GO_TEMPLATE_IMPORT_RE", "_GO_TLS_CALL_RE", "_GO_USE_CALL_RE", "_GO_WILDCARD_STR_RE",
    "_HIGH_SEVERITIES", "_JAVA_ANON_RE", "_JAVA_CLASS_MAPPING_RE", "_JAVA_CONFIG_EXACT_SUFFIXES",
    "_JAVA_CONFIG_SCOPES", "_JAVA_MAPPING_VALUE_RE", "_JAVA_MAP_PUT_RE", "_JAVA_METHOD_ANNOT_RE",
    "_JAVA_QUOTED_STR_RE", "_JS_CORS_CALL_RE", "_JS_CORS_CREDS_TRUE_RE", "_JS_ROUTE_PATH_RE",
    "_JS_USE_CALL_RE", "_JS_WILDCARD_ORIGIN_RE", "_MAX_FILE_BYTES", "_MAX_SCAN_FILES",
    "_MAX_SNIPPET_CHARS", "_MAX_SQL_SITES", "_MYBATIS_INTERP_RE", "_MYBATIS_PARAM_RE",
    "_NEST_APP_GUARD_RE", "_NEST_GLOBAL_GUARD_RE", "_NEST_PUBLIC_RE", "_NEST_VALIDATION_PIPE_RE",
    "_NON_CRED_SEGMENTS", "_PLACEHOLDER_CRED_RE", "_PROXY_ENTRY_RE", "_SECRET_KEY_RE",
    "_SERVLET_REG_RE", "_SHIRO_AUTH_TOKENS", "_SKIP_DIRS", "_SPRING_ANY_REQ_RE",
    "_SPRING_CSRF_DISABLE_RE", "_SPRING_MATCHER_RE", "_STATIC_EXT_RE", "_UNAUTH_CLAIM_RE",
    "_URL_PATH_RE", "_ant_pattern_to_regex", "_ast_literal_or_name", "_cap_sql_sites",
    "_check_catch_all_auth_conflicts", "_check_config_value_conflicts",
    "_check_credential_conflicts", "_check_default_disabled_conflicts", "_classify_flag_kind",
    "_digest_value", "_extract_claimed_paths", "_extract_finding_claim_text",
    "_extract_quoted_paths", "_fallback_yaml_parse", "_flatten_yaml_node", "_get_field",
    "_is_relevant_java_config_key", "_is_scope_relevant", "_is_secret_key",
    "_iter_balanced_call_args", "_iter_repo_files", "_java_framework_for_key",
    "_join_route_paths", "_line_of_offset", "_make_config_fact", "_mask_value",
    "_norm_key", "_norm_repo_rel_path", "_normalize_path", "_parse_go_file",
    "_parse_java_file", "_parse_js_ts_file", "_parse_mybatis_xml", "_parse_package_json",
    "_parse_properties_file", "_parse_python_file", "_parse_yaml_file", "_path_matches_pattern",
    "_read_text_safe", "_record_feature_flag", "_record_java_kv", "_record_permissive_cors",
    "_scalar_to_str_and_bool", "_scope_of_cred_key", "_shiro_expr_requires_auth",
    "_split_top_level_args", "_strip_c_comments", "_strip_xml_comments",
    "_unique_config_basenames",
]
