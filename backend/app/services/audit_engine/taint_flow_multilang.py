"""Fast intra-procedural multi-language Tree-sitter taint flow analysis.

Covers 8 language families (11 Tree-sitter grammars):
- python
- javascript / typescript
- java / kotlin
- csharp
- go
- php
- c / cpp
- rust

Performs sequential AST-based def-use tracking, variable aliasing, object-field
propagation, string concat/interpolation tracking, return flow, sanitizer
killing, C/C++ memory/format unsafe construct detection, Rust unsafe/Command
analysis, and optional bottom-up ``callee_summaries`` propagation.

Thin backward-compatible facade over :mod:`app.services.audit_engine.taint_multilang`.
"""

from __future__ import annotations

from tree_sitter import Node, Parser
from tree_sitter_language_pack import get_parser

from .interproc_dispatch import (
    canonicalize_access_path,
    extract_field_literals,
)
from .sanitizer_semantics import SanitizerAssessment, assess_sanitizer
from .taint_multilang import _tm_attr
from .taint_multilang.ast_helpers import (
    _THREAD_LOCAL,
    _call_target_and_args,
    _count_errors,
    _extract_params_from_sig,
    _extract_rust_command_chain,
    _extract_rust_extractor_bindings,
    _extract_rust_sqlx_chain,
    _find_body_node,
    _get_parser,
    _is_string_literal_node,
    _node_text,
    _normalize_lang,
    _normalize_var_key,
    _parse_fragment,
    _rust_parse_numeric_type,
    _split_sig_params,
    _string_literal_value,
    _summary_get,
)
from .taint_multilang.models import (
    _AUTH_CHECK_RE,
    _BLOCK_NODE_TYPES,
    _BODY_FIELD_NAMES,
    _BOUNDS_CHECK_RE,
    _COMMENT_TYPES,
    _EARLY_EXIT_TYPES,
    _FUNC_NODE_TYPES,
    _IF_NODE_TYPES,
    _LANG_MAP,
    _NON_CONTAINING_PATH_SAN_LABELS,
    _PATH_CHECK_RE,
    _SANITIZER_CALLS,
    _SANITIZER_METHOD_SUFFIXES,
    _SHELL_BINS,
    _UNBOUNDED_SCANF_RE,
    _WEAK_TRANSFORM_CALL_NAMES,
    MultiLangTaintResult,
)
from .taint_multilang.runner import (
    _collect_csharp_entry_params_and_attrs,
    _collect_php_entry_params,
    _collect_rust_entry_params_and_attrs,
    analyze_function_taint,
)
from .taint_multilang.sink_tables import (
    _C_FORMAT_FUNCS,
    _C_SANITIZING_COPY,
    _C_SCANF_FUNCS,
    _C_UNSAFE_SINKS,
    _CS_ATTR_STRIP_RE,
    _CS_HTTP_ATTR_RE,
    _CS_PARAM_BIND_ATTR_RE,
    _CS_REQUEST_SOURCE_RE,
    _CS_TRYPARSE_RE,
    _CSHARP_SINKS,
    _GO_SINKS,
    _JS_SINKS,
    _JVM_SINKS,
    _PHP_INCLUDE_NODE_TYPES,
    _PHP_INT_CAST_TYPES,
    _PHP_NAMED_PLACEHOLDER_RE,
    _PHP_REQUEST_METHODS,
    _PHP_SINKS,
    _PHP_SQL_METHODS,
    _PHP_SUPERGLOBALS,
    _PY_REQUEST_ATTRS,
    _PY_SINKS,
    _RUST_ARRAY_ALLOWLIST_RE,
    _RUST_EXTRACTOR_TYPES,
    _RUST_INLINE_FMT_VAR_RE,
    _RUST_NUMERIC_TYPES,
    _RUST_ROUTE_ATTR_RE,
    _RUST_SINKS,
    _SQL_METHOD_NAMES,
)
from .taint_multilang.walker import _TaintAnalyzer

__all__ = [
    "MultiLangTaintResult",
    "analyze_function_taint",
    "_tm_attr",
    "_TaintAnalyzer",
    "Node",
    "Parser",
    "get_parser",
    "canonicalize_access_path",
    "extract_field_literals",
    "SanitizerAssessment",
    "assess_sanitizer",
    "_THREAD_LOCAL",
    "_LANG_MAP",
    "_COMMENT_TYPES",
    "_SHELL_BINS",
    "_AUTH_CHECK_RE",
    "_PATH_CHECK_RE",
    "_BOUNDS_CHECK_RE",
    "_UNBOUNDED_SCANF_RE",
    "_FUNC_NODE_TYPES",
    "_BODY_FIELD_NAMES",
    "_BLOCK_NODE_TYPES",
    "_IF_NODE_TYPES",
    "_EARLY_EXIT_TYPES",
    "_SANITIZER_CALLS",
    "_SANITIZER_METHOD_SUFFIXES",
    "_WEAK_TRANSFORM_CALL_NAMES",
    "_NON_CONTAINING_PATH_SAN_LABELS",
    "_PY_SINKS",
    "_JS_SINKS",
    "_JVM_SINKS",
    "_CSHARP_SINKS",
    "_CS_REQUEST_SOURCE_RE",
    "_CS_HTTP_ATTR_RE",
    "_CS_PARAM_BIND_ATTR_RE",
    "_CS_TRYPARSE_RE",
    "_CS_ATTR_STRIP_RE",
    "_GO_SINKS",
    "_PHP_SINKS",
    "_PHP_SUPERGLOBALS",
    "_PHP_INT_CAST_TYPES",
    "_PHP_INCLUDE_NODE_TYPES",
    "_PHP_SQL_METHODS",
    "_PHP_REQUEST_METHODS",
    "_PHP_NAMED_PLACEHOLDER_RE",
    "_RUST_SINKS",
    "_RUST_EXTRACTOR_TYPES",
    "_RUST_NUMERIC_TYPES",
    "_RUST_INLINE_FMT_VAR_RE",
    "_RUST_ARRAY_ALLOWLIST_RE",
    "_RUST_ROUTE_ATTR_RE",
    "_PY_REQUEST_ATTRS",
    "_C_UNSAFE_SINKS",
    "_C_SANITIZING_COPY",
    "_C_FORMAT_FUNCS",
    "_C_SCANF_FUNCS",
    "_SQL_METHOD_NAMES",
    "_normalize_lang",
    "_get_parser",
    "_count_errors",
    "_parse_fragment",
    "_node_text",
    "_split_sig_params",
    "_extract_rust_extractor_bindings",
    "_extract_params_from_sig",
    "_summary_get",
    "_is_string_literal_node",
    "_string_literal_value",
    "_normalize_var_key",
    "_call_target_and_args",
    "_extract_rust_command_chain",
    "_extract_rust_sqlx_chain",
    "_rust_parse_numeric_type",
    "_find_body_node",
    "_collect_csharp_entry_params_and_attrs",
    "_collect_php_entry_params",
    "_collect_rust_entry_params_and_attrs",
]
