"""AST parameter extractors, callee signature helpers, and intra-procedural flow walker.

Thin backward-compatible facade over :mod:`app.services.audit_engine.interproc.extractors`.
"""

from __future__ import annotations

import re as re
from collections import defaultdict as defaultdict
from pathlib import Path as Path
from typing import Any as Any

from tree_sitter import Node as Node

from ..interproc_dispatch import (
    canonicalize_access_path as canonicalize_access_path,
)
from ..interproc_dispatch import (
    extract_field_literals as extract_field_literals,
)
from ..interproc_dispatch import (
    field_paths_match as field_paths_match,
)
from ..interproc_dispatch import (
    join_access_path as join_access_path,
)
from ..sanitizer_semantics import assess_sanitizer as assess_sanitizer
from ..taint_flow_multilang import (
    _BOUNDS_CHECK_RE as _BOUNDS_CHECK_RE,
)
from ..taint_flow_multilang import (
    _C_FORMAT_FUNCS as _C_FORMAT_FUNCS,
)
from ..taint_flow_multilang import (
    _C_SANITIZING_COPY as _C_SANITIZING_COPY,
)
from ..taint_flow_multilang import (
    _C_UNSAFE_SINKS as _C_UNSAFE_SINKS,
)
from ..taint_flow_multilang import (
    _COMMENT_TYPES as _COMMENT_TYPES,
)
from ..taint_flow_multilang import (
    _CS_REQUEST_SOURCE_RE as _CS_REQUEST_SOURCE_RE,
)
from ..taint_flow_multilang import (
    _CS_TRYPARSE_RE as _CS_TRYPARSE_RE,
)
from ..taint_flow_multilang import (
    _CSHARP_SINKS as _CSHARP_SINKS,
)
from ..taint_flow_multilang import (
    _EARLY_EXIT_TYPES as _EARLY_EXIT_TYPES,
)
from ..taint_flow_multilang import (
    _GO_SINKS as _GO_SINKS,
)
from ..taint_flow_multilang import (
    _IF_NODE_TYPES as _IF_NODE_TYPES,
)
from ..taint_flow_multilang import (
    _JS_SINKS as _JS_SINKS,
)
from ..taint_flow_multilang import (
    _JVM_SINKS as _JVM_SINKS,
)
from ..taint_flow_multilang import (
    _NON_CONTAINING_PATH_SAN_LABELS as _NON_CONTAINING_PATH_SAN_LABELS,
)
from ..taint_flow_multilang import (
    _PHP_INCLUDE_NODE_TYPES as _PHP_INCLUDE_NODE_TYPES,
)
from ..taint_flow_multilang import (
    _PHP_INT_CAST_TYPES as _PHP_INT_CAST_TYPES,
)
from ..taint_flow_multilang import (
    _PHP_NAMED_PLACEHOLDER_RE as _PHP_NAMED_PLACEHOLDER_RE,
)
from ..taint_flow_multilang import (
    _PHP_REQUEST_METHODS as _PHP_REQUEST_METHODS,
)
from ..taint_flow_multilang import (
    _PHP_SINKS as _PHP_SINKS,
)
from ..taint_flow_multilang import (
    _PHP_SQL_METHODS as _PHP_SQL_METHODS,
)
from ..taint_flow_multilang import (
    _PHP_SUPERGLOBALS as _PHP_SUPERGLOBALS,
)
from ..taint_flow_multilang import (
    _PY_REQUEST_ATTRS as _PY_REQUEST_ATTRS,
)
from ..taint_flow_multilang import (
    _PY_SINKS as _PY_SINKS,
)
from ..taint_flow_multilang import (
    _RUST_ARRAY_ALLOWLIST_RE as _RUST_ARRAY_ALLOWLIST_RE,
)
from ..taint_flow_multilang import (
    _RUST_INLINE_FMT_VAR_RE as _RUST_INLINE_FMT_VAR_RE,
)
from ..taint_flow_multilang import (
    _RUST_SINKS as _RUST_SINKS,
)
from ..taint_flow_multilang import (
    _SANITIZER_CALLS as _SANITIZER_CALLS,
)
from ..taint_flow_multilang import (
    _SANITIZER_METHOD_SUFFIXES as _SANITIZER_METHOD_SUFFIXES,
)
from ..taint_flow_multilang import (
    _SHELL_BINS as _SHELL_BINS,
)
from ..taint_flow_multilang import (
    _SQL_METHOD_NAMES as _SQL_METHOD_NAMES,
)
from ..taint_flow_multilang import (
    _WEAK_TRANSFORM_CALL_NAMES as _WEAK_TRANSFORM_CALL_NAMES,
)
from ..taint_flow_multilang import (
    _call_target_and_args as _call_target_and_args,
)
from ..taint_flow_multilang import (
    _extract_params_from_sig as _extract_params_from_sig,
)
from ..taint_flow_multilang import (
    _extract_rust_command_chain as _extract_rust_command_chain,
)
from ..taint_flow_multilang import (
    _extract_rust_sqlx_chain as _extract_rust_sqlx_chain,
)
from ..taint_flow_multilang import (
    _is_string_literal_node as _is_string_literal_node,
)
from ..taint_flow_multilang import (
    _node_text as _node_text,
)
from ..taint_flow_multilang import (
    _normalize_var_key as _normalize_var_key,
)
from ..taint_flow_multilang import (
    _rust_parse_numeric_type as _rust_parse_numeric_type,
)
from ..taint_flow_multilang import (
    _string_literal_value as _string_literal_value,
)
from . import _it_attr as _it_attr
from .extractors import _ex_attr as _ex_attr
from .extractors.params import (
    _build_callee_signature as _build_callee_signature,
)
from .extractors.params import (
    _extract_param_names as _extract_param_names,
)
from .extractors.params import (
    _extract_params_from_ast as _extract_params_from_ast,
)
from .extractors.params import (
    _map_callee_return as _map_callee_return,
)
from .extractors.params import (
    _merge_entry_flows as _merge_entry_flows,
)
from .extractors.walker import _FunctionFlowWalker as _FunctionFlowWalker
from .models import (
    _ALLOWLIST_COND_RE as _ALLOWLIST_COND_RE,
)
from .models import (
    _C_TYPES_RE as _C_TYPES_RE,
)
from .models import (
    _CALL_NODE_TYPES as _CALL_NODE_TYPES,
)
from .models import (
    _EXTRA_CSHARP_SINKS as _EXTRA_CSHARP_SINKS,
)
from .models import (
    _EXTRA_GO_SINKS as _EXTRA_GO_SINKS,
)
from .models import (
    _EXTRA_JVM_SINKS as _EXTRA_JVM_SINKS,
)
from .models import (
    _FUNC_DECL_TYPES as _FUNC_DECL_TYPES,
)
from .models import (
    _IMPLICIT_SOURCE as _IMPLICIT_SOURCE,
)
from .models import (
    _NON_KILLING_SAN_LABELS as _NON_KILLING_SAN_LABELS,
)
from .models import (
    _PATH_CONTAINMENT_COND_RE as _PATH_CONTAINMENT_COND_RE,
)
from .models import (
    _SEVERITY_BY_SINK as _SEVERITY_BY_SINK,
)
from .models import (
    _SKIP_PARAM_NAMES as _SKIP_PARAM_NAMES,
)
from .models import (
    _EdgeTarget as _EdgeTarget,
)
from .models import (
    _field_excluded as _field_excluded,
)
from .models import (
    _FieldEdge as _FieldEdge,
)
from .models import (
    _FlowValue as _FlowValue,
)
from .models import (
    _FuncMeta as _FuncMeta,
)
from .models import (
    _line_snippet as _line_snippet,
)
from .models import (
    _sanitizer_applies_to_sink as _sanitizer_applies_to_sink,
)

__all__ = [
    "_ex_attr",
    "_it_attr",
    "_extract_params_from_ast",
    "_extract_param_names",
    "_build_callee_signature",
    "_merge_entry_flows",
    "_map_callee_return",
    "_FunctionFlowWalker",
    "re",
    "defaultdict",
    "Path",
    "Any",
    "Node",
    "canonicalize_access_path",
    "extract_field_literals",
    "field_paths_match",
    "join_access_path",
    "assess_sanitizer",
    "_BOUNDS_CHECK_RE",
    "_C_FORMAT_FUNCS",
    "_C_SANITIZING_COPY",
    "_C_UNSAFE_SINKS",
    "_COMMENT_TYPES",
    "_CS_REQUEST_SOURCE_RE",
    "_CS_TRYPARSE_RE",
    "_CSHARP_SINKS",
    "_EARLY_EXIT_TYPES",
    "_GO_SINKS",
    "_IF_NODE_TYPES",
    "_JS_SINKS",
    "_JVM_SINKS",
    "_NON_CONTAINING_PATH_SAN_LABELS",
    "_PHP_INCLUDE_NODE_TYPES",
    "_PHP_INT_CAST_TYPES",
    "_PHP_NAMED_PLACEHOLDER_RE",
    "_PHP_REQUEST_METHODS",
    "_PHP_SINKS",
    "_PHP_SQL_METHODS",
    "_PHP_SUPERGLOBALS",
    "_PY_REQUEST_ATTRS",
    "_PY_SINKS",
    "_RUST_ARRAY_ALLOWLIST_RE",
    "_RUST_INLINE_FMT_VAR_RE",
    "_RUST_SINKS",
    "_SANITIZER_CALLS",
    "_SANITIZER_METHOD_SUFFIXES",
    "_SHELL_BINS",
    "_SQL_METHOD_NAMES",
    "_WEAK_TRANSFORM_CALL_NAMES",
    "_call_target_and_args",
    "_extract_params_from_sig",
    "_extract_rust_command_chain",
    "_extract_rust_sqlx_chain",
    "_is_string_literal_node",
    "_node_text",
    "_normalize_var_key",
    "_rust_parse_numeric_type",
    "_string_literal_value",
    "_ALLOWLIST_COND_RE",
    "_C_TYPES_RE",
    "_CALL_NODE_TYPES",
    "_EXTRA_CSHARP_SINKS",
    "_EXTRA_GO_SINKS",
    "_EXTRA_JVM_SINKS",
    "_FUNC_DECL_TYPES",
    "_IMPLICIT_SOURCE",
    "_NON_KILLING_SAN_LABELS",
    "_PATH_CONTAINMENT_COND_RE",
    "_SEVERITY_BY_SINK",
    "_SKIP_PARAM_NAMES",
    "_EdgeTarget",
    "_field_excluded",
    "_FieldEdge",
    "_FlowValue",
    "_FuncMeta",
    "_line_snippet",
    "_sanitizer_applies_to_sink",
]
