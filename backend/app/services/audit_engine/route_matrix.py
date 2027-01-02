"""Deterministic multi-language Route x Authz Matrix extractor facade.

Extracts HTTP routes and authorization guards across Python (FastAPI, Flask,
Django), TS/JS (Express, Fastify, Next.js API routes, NestJS), Go (Gin, Echo,
Chi, net/http), and Java (Spring) without LLM calls.
"""

from __future__ import annotations

from app.services.audit_engine.protocol_modeling import (
    empty_modern_protocols as empty_modern_protocols,
)
from app.services.audit_engine.protocol_modeling import (
    model_modern_protocols as model_modern_protocols,
)

from .route_matrix_pkg import _rm_attr as _rm_attr
from .route_matrix_pkg.go_extractor import (
    _GO_MAX_MOUNT_DEPTH as _GO_MAX_MOUNT_DEPTH,
)
from .route_matrix_pkg.go_extractor import (
    _GO_MAX_MOUNT_VARIANTS as _GO_MAX_MOUNT_VARIANTS,
)
from .route_matrix_pkg.go_extractor import (
    _GO_ROUTE_METHODS as _GO_ROUTE_METHODS,
)
from .route_matrix_pkg.go_extractor import (
    _GO_SCOPE_NODE_TYPES as _GO_SCOPE_NODE_TYPES,
)
from .route_matrix_pkg.go_extractor import (
    _GO_VALIDATION_RE as _GO_VALIDATION_RE,
)
from .route_matrix_pkg.go_extractor import (
    _apply_go_group_mounts as _apply_go_group_mounts,
)
from .route_matrix_pkg.go_extractor import (
    _extract_go_routes as _extract_go_routes,
)
from .route_matrix_pkg.go_extractor import (
    _go_extract_guards as _go_extract_guards,
)
from .route_matrix_pkg.go_extractor import (
    _go_fn_params as _go_fn_params,
)
from .route_matrix_pkg.go_extractor import (
    _go_route_framework as _go_route_framework,
)
from .route_matrix_pkg.go_extractor import (
    _go_unquote as _go_unquote,
)
from .route_matrix_pkg.go_extractor import (
    _go_visible_group_state as _go_visible_group_state,
)
from .route_matrix_pkg.java_extractor import (
    _JAVA_METHOD_MAP as _JAVA_METHOD_MAP,
)
from .route_matrix_pkg.java_extractor import (
    _extract_java_routes as _extract_java_routes,
)
from .route_matrix_pkg.java_extractor import (
    _java_annotations as _java_annotations,
)
from .route_matrix_pkg.java_extractor import (
    _java_classify_auth_annotation as _java_classify_auth_annotation,
)
from .route_matrix_pkg.java_extractor import (
    _java_mapping_methods as _java_mapping_methods,
)
from .route_matrix_pkg.java_extractor import (
    _java_mapping_paths as _java_mapping_paths,
)
from .route_matrix_pkg.js_ts_extractor import (
    _JS_ROUTE_METHODS as _JS_ROUTE_METHODS,
)
from .route_matrix_pkg.js_ts_extractor import (
    _JS_VALIDATION_RE as _JS_VALIDATION_RE,
)
from .route_matrix_pkg.js_ts_extractor import (
    _NEXT_HTTP_HANDLERS as _NEXT_HTTP_HANDLERS,
)
from .route_matrix_pkg.js_ts_extractor import (
    _NEXT_ROUTE_RE as _NEXT_ROUTE_RE,
)
from .route_matrix_pkg.js_ts_extractor import (
    _extract_js_ts_routes as _extract_js_ts_routes,
)
from .route_matrix_pkg.js_ts_extractor import (
    _ts_body_guards_and_validation as _ts_body_guards_and_validation,
)
from .route_matrix_pkg.js_ts_extractor import (
    _ts_callee as _ts_callee,
)
from .route_matrix_pkg.js_ts_extractor import (
    _ts_extract_decorators as _ts_extract_decorators,
)
from .route_matrix_pkg.js_ts_extractor import (
    _ts_extract_guards_from_expr as _ts_extract_guards_from_expr,
)
from .route_matrix_pkg.js_ts_extractor import (
    _ts_next_route_path as _ts_next_route_path,
)
from .route_matrix_pkg.js_ts_extractor import (
    _ts_unquote as _ts_unquote,
)
from .route_matrix_pkg.matrix_builder import (
    _DEFAULT_MAX_ZIP_BYTES as _DEFAULT_MAX_ZIP_BYTES,
)
from .route_matrix_pkg.matrix_builder import (
    _MAX_SOURCE_FILE_BYTES as _MAX_SOURCE_FILE_BYTES,
)
from .route_matrix_pkg.matrix_builder import (
    _MAX_ZIP_ENTRIES as _MAX_ZIP_ENTRIES,
)
from .route_matrix_pkg.matrix_builder import (
    _SKIP_DIRS as _SKIP_DIRS,
)
from .route_matrix_pkg.matrix_builder import (
    _SOURCE_SUFFIXES as _SOURCE_SUFFIXES,
)
from .route_matrix_pkg.matrix_builder import (
    _TEST_FILE_RE as _TEST_FILE_RE,
)
from .route_matrix_pkg.matrix_builder import (
    _collect_source_files as _collect_source_files,
)
from .route_matrix_pkg.matrix_builder import (
    _is_test_file as _is_test_file,
)
from .route_matrix_pkg.matrix_builder import (
    _safe_extract_zip as _safe_extract_zip,
)
from .route_matrix_pkg.matrix_builder import (
    extract_route_matrix as extract_route_matrix,
)
from .route_matrix_pkg.matrix_builder import (
    extract_route_matrix_from_zip as extract_route_matrix_from_zip,
)
from .route_matrix_pkg.models_and_scoring import (
    _AUTHENTICATED_RE as _AUTHENTICATED_RE,
)
from .route_matrix_pkg.models_and_scoring import (
    _DYNAMIC_SEG_RE as _DYNAMIC_SEG_RE,
)
from .route_matrix_pkg.models_and_scoring import (
    _EXPLICIT_AUTHZ_RE as _EXPLICIT_AUTHZ_RE,
)
from .route_matrix_pkg.models_and_scoring import (
    _HIGH_RISK_PATH_RE as _HIGH_RISK_PATH_RE,
)
from .route_matrix_pkg.models_and_scoring import (
    _HTTP_METHODS as _HTTP_METHODS,
)
from .route_matrix_pkg.models_and_scoring import (
    _NAMESPACE_SEGS as _NAMESPACE_SEGS,
)
from .route_matrix_pkg.models_and_scoring import (
    _PUBLIC_COMMENT_RE as _PUBLIC_COMMENT_RE,
)
from .route_matrix_pkg.models_and_scoring import (
    _PUBLIC_SEGMENTS as _PUBLIC_SEGMENTS,
)
from .route_matrix_pkg.models_and_scoring import (
    _PUBLIC_SUFFIXES as _PUBLIC_SUFFIXES,
)
from .route_matrix_pkg.models_and_scoring import (
    _PUBLIC_SYMBOL_RE as _PUBLIC_SYMBOL_RE,
)
from .route_matrix_pkg.models_and_scoring import (
    _SENSITIVE_PATH_RE as _SENSITIVE_PATH_RE,
)
from .route_matrix_pkg.models_and_scoring import (
    _STATE_CHANGING_METHODS as _STATE_CHANGING_METHODS,
)
from .route_matrix_pkg.models_and_scoring import (
    _VERSION_SEG_RE as _VERSION_SEG_RE,
)
from .route_matrix_pkg.models_and_scoring import (
    _classify_guard_symbol as _classify_guard_symbol,
)
from .route_matrix_pkg.models_and_scoring import (
    _compute_risk_score as _compute_risk_score,
)
from .route_matrix_pkg.models_and_scoring import (
    _dedupe as _dedupe,
)
from .route_matrix_pkg.models_and_scoring import (
    _finalize_routes as _finalize_routes,
)
from .route_matrix_pkg.models_and_scoring import (
    _GoGroupInfo as _GoGroupInfo,
)
from .route_matrix_pkg.models_and_scoring import (
    _GoGroupMountEdge as _GoGroupMountEdge,
)
from .route_matrix_pkg.models_and_scoring import (
    _has_public_comment as _has_public_comment,
)
from .route_matrix_pkg.models_and_scoring import (
    _is_public_path as _is_public_path,
)
from .route_matrix_pkg.models_and_scoring import (
    _is_public_symbol as _is_public_symbol,
)
from .route_matrix_pkg.models_and_scoring import (
    _join_paths as _join_paths,
)
from .route_matrix_pkg.models_and_scoring import (
    _normalize_group_prefix as _normalize_group_prefix,
)
from .route_matrix_pkg.models_and_scoring import (
    _PyIncludeEdge as _PyIncludeEdge,
)
from .route_matrix_pkg.models_and_scoring import (
    _PyRouterDef as _PyRouterDef,
)
from .route_matrix_pkg.models_and_scoring import (
    _RawRoute as _RawRoute,
)
from .route_matrix_pkg.models_and_scoring import (
    _recommended_action as _recommended_action,
)
from .route_matrix_pkg.models_and_scoring import (
    _ts_collect_comments as _ts_collect_comments,
)
from .route_matrix_pkg.models_and_scoring import (
    _ts_has_public_comment as _ts_has_public_comment,
)
from .route_matrix_pkg.models_and_scoring import (
    empty_route_matrix as empty_route_matrix,
)
from .route_matrix_pkg.python_extractor import (
    _PY_PRIMITIVE_TYPES as _PY_PRIMITIVE_TYPES,
)
from .route_matrix_pkg.python_extractor import (
    _PY_ROUTE_METHODS as _PY_ROUTE_METHODS,
)
from .route_matrix_pkg.python_extractor import (
    _PY_VALIDATION_RE as _PY_VALIDATION_RE,
)
from .route_matrix_pkg.python_extractor import (
    _apply_py_include_edges as _apply_py_include_edges,
)
from .route_matrix_pkg.python_extractor import (
    _extract_python_routes as _extract_python_routes,
)
from .route_matrix_pkg.python_extractor import (
    _py_body_guards_and_validation as _py_body_guards_and_validation,
)
from .route_matrix_pkg.python_extractor import (
    _py_dotted as _py_dotted,
)
from .route_matrix_pkg.python_extractor import (
    _py_extract_dep_guards as _py_extract_dep_guards,
)
from .route_matrix_pkg.python_extractor import (
    _py_has_fastapi_validation as _py_has_fastapi_validation,
)
from .route_matrix_pkg.python_extractor import (
    _py_kwarg as _py_kwarg,
)
from .route_matrix_pkg.python_extractor import (
    _py_resolve_module_file as _py_resolve_module_file,
)
from .route_matrix_pkg.python_extractor import (
    _py_router_prefix_and_guards as _py_router_prefix_and_guards,
)
from .route_matrix_pkg.python_extractor import (
    _py_str as _py_str,
)
from .route_matrix_pkg.python_extractor import (
    _py_str_list as _py_str_list,
)

__all__ = [
    "empty_modern_protocols",
    "model_modern_protocols",
    "_rm_attr",
    "_SKIP_DIRS",
    "_TEST_FILE_RE",
    "_SOURCE_SUFFIXES",
    "_MAX_SOURCE_FILE_BYTES",
    "_MAX_ZIP_ENTRIES",
    "_DEFAULT_MAX_ZIP_BYTES",
    "_HTTP_METHODS",
    "_STATE_CHANGING_METHODS",
    "_EXPLICIT_AUTHZ_RE",
    "_AUTHENTICATED_RE",
    "_PUBLIC_SYMBOL_RE",
    "_PUBLIC_COMMENT_RE",
    "_PUBLIC_SEGMENTS",
    "_PUBLIC_SUFFIXES",
    "_SENSITIVE_PATH_RE",
    "_HIGH_RISK_PATH_RE",
    "_DYNAMIC_SEG_RE",
    "_NAMESPACE_SEGS",
    "_VERSION_SEG_RE",
    "_PY_ROUTE_METHODS",
    "_PY_PRIMITIVE_TYPES",
    "_PY_VALIDATION_RE",
    "_JS_ROUTE_METHODS",
    "_JS_VALIDATION_RE",
    "_GO_ROUTE_METHODS",
    "_GO_VALIDATION_RE",
    "_GO_SCOPE_NODE_TYPES",
    "_GO_MAX_MOUNT_DEPTH",
    "_GO_MAX_MOUNT_VARIANTS",
    "_JAVA_METHOD_MAP",
    "_NEXT_ROUTE_RE",
    "_NEXT_HTTP_HANDLERS",
    "_RawRoute",
    "_PyRouterDef",
    "_PyIncludeEdge",
    "_GoGroupInfo",
    "_GoGroupMountEdge",
    "empty_route_matrix",
    "_dedupe",
    "_join_paths",
    "_normalize_group_prefix",
    "_is_public_path",
    "_classify_guard_symbol",
    "_is_public_symbol",
    "_has_public_comment",
    "_ts_collect_comments",
    "_ts_has_public_comment",
    "_is_test_file",
    "_recommended_action",
    "_compute_risk_score",
    "_finalize_routes",
    "_py_dotted",
    "_py_str",
    "_py_str_list",
    "_py_extract_dep_guards",
    "_py_kwarg",
    "_py_has_fastapi_validation",
    "_py_body_guards_and_validation",
    "_py_router_prefix_and_guards",
    "_py_resolve_module_file",
    "_extract_python_routes",
    "_apply_py_include_edges",
    "_ts_unquote",
    "_ts_callee",
    "_ts_extract_guards_from_expr",
    "_ts_body_guards_and_validation",
    "_ts_next_route_path",
    "_ts_extract_decorators",
    "_extract_js_ts_routes",
    "_go_unquote",
    "_go_extract_guards",
    "_go_fn_params",
    "_go_route_framework",
    "_go_visible_group_state",
    "_extract_go_routes",
    "_apply_go_group_mounts",
    "_java_annotations",
    "_java_mapping_paths",
    "_java_mapping_methods",
    "_java_classify_auth_annotation",
    "_extract_java_routes",
    "_collect_source_files",
    "extract_route_matrix",
    "_safe_extract_zip",
    "extract_route_matrix_from_zip",
]
