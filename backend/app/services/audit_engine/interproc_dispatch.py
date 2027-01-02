"""Field-sensitive access paths, virtual dispatch / DI resolution, and closure capture extraction.

Kept strictly standalone (stdlib + tree-sitter only) so both
``taint_flow_multilang`` and ``interproc_taint`` can import from it without
introducing import cycles.

Thin backward-compatible facade over :mod:`app.services.audit_engine.interproc_dispatch_pkg`.
"""

from __future__ import annotations

from tree_sitter import Node as Node

from .interproc_dispatch_pkg import _disp_attr as _disp_attr
from .interproc_dispatch_pkg.access_paths import (
    AccessPath as AccessPath,
)
from .interproc_dispatch_pkg.access_paths import (
    _node_text as _node_text,
)
from .interproc_dispatch_pkg.access_paths import (
    _normalize_getter_name as _normalize_getter_name,
)
from .interproc_dispatch_pkg.access_paths import (
    _strip_quotes as _strip_quotes,
)
from .interproc_dispatch_pkg.access_paths import (
    _tokenize_access_chain as _tokenize_access_chain,
)
from .interproc_dispatch_pkg.access_paths import (
    access_paths_match as access_paths_match,
)
from .interproc_dispatch_pkg.access_paths import (
    canonicalize_access_path as canonicalize_access_path,
)
from .interproc_dispatch_pkg.access_paths import (
    extract_field_literals as extract_field_literals,
)
from .interproc_dispatch_pkg.access_paths import (
    field_paths_match as field_paths_match,
)
from .interproc_dispatch_pkg.access_paths import (
    join_access_path as join_access_path,
)
from .interproc_dispatch_pkg.access_paths import (
    parse_access_path as parse_access_path,
)
from .interproc_dispatch_pkg.access_paths import (
    split_access_path as split_access_path,
)
from .interproc_dispatch_pkg.closure_extract import (
    _iter_param_idents as _iter_param_idents,
)
from .interproc_dispatch_pkg.closure_extract import (
    _walk_shallow_bindings as _walk_shallow_bindings,
)
from .interproc_dispatch_pkg.closure_extract import (
    extract_closure_hops as extract_closure_hops,
)
from .interproc_dispatch_pkg.constants import (
    _COMMENT_TYPES as _COMMENT_TYPES,
)
from .interproc_dispatch_pkg.constants import (
    _CS_CLASS_DECL_RE as _CS_CLASS_DECL_RE,
)
from .interproc_dispatch_pkg.constants import (
    _CS_DI_GENERIC_RE as _CS_DI_GENERIC_RE,
)
from .interproc_dispatch_pkg.constants import (
    _CS_DI_TYPEOF_RE as _CS_DI_TYPEOF_RE,
)
from .interproc_dispatch_pkg.constants import (
    _CS_FIELD_ASSIGN_RE as _CS_FIELD_ASSIGN_RE,
)
from .interproc_dispatch_pkg.constants import (
    _CS_FIELD_DECL_RE as _CS_FIELD_DECL_RE,
)
from .interproc_dispatch_pkg.constants import (
    _GETTER_RE as _GETTER_RE,
)
from .interproc_dispatch_pkg.constants import (
    _GO_FIELD_RE as _GO_FIELD_RE,
)
from .interproc_dispatch_pkg.constants import (
    _GO_IFACE_METHOD_RE as _GO_IFACE_METHOD_RE,
)
from .interproc_dispatch_pkg.constants import (
    _GO_INTERFACE_RE as _GO_INTERFACE_RE,
)
from .interproc_dispatch_pkg.constants import (
    _GO_METHOD_RE as _GO_METHOD_RE,
)
from .interproc_dispatch_pkg.constants import (
    _GO_STRUCT_RE as _GO_STRUCT_RE,
)
from .interproc_dispatch_pkg.constants import (
    _IDENT_RE as _IDENT_RE,
)
from .interproc_dispatch_pkg.constants import (
    _IS_GETTER_RE as _IS_GETTER_RE,
)
from .interproc_dispatch_pkg.constants import (
    _JAVA_AUTOWIRED_FIELD_RE as _JAVA_AUTOWIRED_FIELD_RE,
)
from .interproc_dispatch_pkg.constants import (
    _JAVA_CLASS_DECL_RE as _JAVA_CLASS_DECL_RE,
)
from .interproc_dispatch_pkg.constants import (
    _JAVA_FIELD_DECL_RE as _JAVA_FIELD_DECL_RE,
)
from .interproc_dispatch_pkg.constants import (
    _JAVA_METHOD_RE as _JAVA_METHOD_RE,
)
from .interproc_dispatch_pkg.constants import (
    _JAVA_SKIP_BASES as _JAVA_SKIP_BASES,
)
from .interproc_dispatch_pkg.constants import (
    _JAVA_SPRING_BEAN_RE as _JAVA_SPRING_BEAN_RE,
)
from .interproc_dispatch_pkg.constants import (
    _KEY_LOOKUP_METHODS as _KEY_LOOKUP_METHODS,
)
from .interproc_dispatch_pkg.constants import (
    _MAX_DISPATCH_IMPLS as _MAX_DISPATCH_IMPLS,
)
from .interproc_dispatch_pkg.constants import (
    _PHP_CLASS_DECL_RE as _PHP_CLASS_DECL_RE,
)
from .interproc_dispatch_pkg.constants import (
    _PY_CLASS_DECL_RE as _PY_CLASS_DECL_RE,
)
from .interproc_dispatch_pkg.constants import (
    _PY_DEF_RE as _PY_DEF_RE,
)
from .interproc_dispatch_pkg.constants import (
    _PY_FASTAPI_DEPENDS_RE as _PY_FASTAPI_DEPENDS_RE,
)
from .interproc_dispatch_pkg.constants import (
    _PY_RETURN_NEW_RE as _PY_RETURN_NEW_RE,
)
from .interproc_dispatch_pkg.constants import (
    _QUOTED_STR_RE as _QUOTED_STR_RE,
)
from .interproc_dispatch_pkg.constants import (
    _RUST_IMPL_FOR_RE as _RUST_IMPL_FOR_RE,
)
from .interproc_dispatch_pkg.constants import (
    _RUST_TRAIT_RE as _RUST_TRAIT_RE,
)
from .interproc_dispatch_pkg.constants import (
    _TRANSPARENT_CHAIN_METHODS as _TRANSPARENT_CHAIN_METHODS,
)
from .interproc_dispatch_pkg.constants import (
    _TS_CLASS_DECL_RE as _TS_CLASS_DECL_RE,
)
from .interproc_dispatch_pkg.constants import (
    _TS_CTOR_PARAM_RE as _TS_CTOR_PARAM_RE,
)
from .interproc_dispatch_pkg.constants import (
    _TS_INJECTABLE_RE as _TS_INJECTABLE_RE,
)
from .interproc_dispatch_pkg.constants import (
    _TS_NEST_PROVIDER_RE as _TS_NEST_PROVIDER_RE,
)
from .interproc_dispatch_pkg.constants import (
    _TS_PROP_DECL_RE as _TS_PROP_DECL_RE,
)
from .interproc_dispatch_pkg.dispatch_resolver import (
    DispatchResolver as DispatchResolver,
)
from .interproc_dispatch_pkg.type_syntax import (
    DispatchEdge as DispatchEdge,
)
from .interproc_dispatch_pkg.type_syntax import (
    _extract_balanced_parens as _extract_balanced_parens,
)
from .interproc_dispatch_pkg.type_syntax import (
    _extract_brace_block as _extract_brace_block,
)
from .interproc_dispatch_pkg.type_syntax import (
    _extract_py_block as _extract_py_block,
)
from .interproc_dispatch_pkg.type_syntax import (
    _extract_sig_paren as _extract_sig_paren,
)
from .interproc_dispatch_pkg.type_syntax import (
    _parse_typed_params as _parse_typed_params,
)
from .interproc_dispatch_pkg.type_syntax import (
    _split_type_list as _split_type_list,
)
from .interproc_dispatch_pkg.type_syntax import (
    _strip_generic as _strip_generic,
)

__all__ = [
    "AccessPath",
    "DispatchEdge",
    "DispatchResolver",
    "Node",
    "access_paths_match",
    "canonicalize_access_path",
    "extract_closure_hops",
    "extract_field_literals",
    "field_paths_match",
    "join_access_path",
    "parse_access_path",
    "split_access_path",
    "_disp_attr",
    "_COMMENT_TYPES",
    "_IDENT_RE",
    "_QUOTED_STR_RE",
    "_GETTER_RE",
    "_IS_GETTER_RE",
    "_KEY_LOOKUP_METHODS",
    "_TRANSPARENT_CHAIN_METHODS",
    "_GO_INTERFACE_RE",
    "_GO_IFACE_METHOD_RE",
    "_GO_METHOD_RE",
    "_GO_FIELD_RE",
    "_GO_STRUCT_RE",
    "_JAVA_CLASS_DECL_RE",
    "_JAVA_SPRING_BEAN_RE",
    "_JAVA_AUTOWIRED_FIELD_RE",
    "_JAVA_FIELD_DECL_RE",
    "_JAVA_METHOD_RE",
    "_TS_CLASS_DECL_RE",
    "_TS_INJECTABLE_RE",
    "_TS_CTOR_PARAM_RE",
    "_TS_NEST_PROVIDER_RE",
    "_TS_PROP_DECL_RE",
    "_PY_CLASS_DECL_RE",
    "_PY_FASTAPI_DEPENDS_RE",
    "_PY_RETURN_NEW_RE",
    "_PY_DEF_RE",
    "_CS_CLASS_DECL_RE",
    "_CS_DI_GENERIC_RE",
    "_CS_DI_TYPEOF_RE",
    "_CS_FIELD_ASSIGN_RE",
    "_CS_FIELD_DECL_RE",
    "_PHP_CLASS_DECL_RE",
    "_RUST_IMPL_FOR_RE",
    "_RUST_TRAIT_RE",
    "_JAVA_SKIP_BASES",
    "_MAX_DISPATCH_IMPLS",
    "_node_text",
    "_strip_quotes",
    "_normalize_getter_name",
    "_tokenize_access_chain",
    "_iter_param_idents",
    "_walk_shallow_bindings",
    "_strip_generic",
    "_split_type_list",
    "_extract_brace_block",
    "_extract_balanced_parens",
    "_extract_py_block",
    "_extract_sig_paren",
    "_parse_typed_params",
]
