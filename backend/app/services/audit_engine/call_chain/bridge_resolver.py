"""Polymorphic, DI, middleware, event, and framework bridge resolution mixin.

Thin backward-compatible facade over :mod:`app.services.audit_engine.call_chain.bridge_resolver_pkg`.
"""

from __future__ import annotations

import posixpath as posixpath
import re as re
from collections import defaultdict as defaultdict
from collections import deque as deque
from collections.abc import Sequence as Sequence

from ..call_chain_bridges import (
    apply_cross_service_bridges as apply_cross_service_bridges,
)
from ..call_chain_bridges import (
    apply_csharp_bridges as apply_csharp_bridges,
)
from ..call_chain_bridges import (
    apply_go_bridges as apply_go_bridges,
)
from ..call_chain_bridges import (
    apply_graphql_trpc_ws_bridges as apply_graphql_trpc_ws_bridges,
)
from ..call_chain_bridges import (
    apply_java_bridges as apply_java_bridges,
)
from ..call_chain_bridges import (
    apply_node_php_bridges as apply_node_php_bridges,
)
from ..call_chain_bridges import (
    apply_python_bridges as apply_python_bridges,
)
from ..call_chain_bridges import (
    apply_ruby_bridges as apply_ruby_bridges,
)
from ..call_chain_bridges import (
    apply_rust_bridges as apply_rust_bridges,
)
from . import _cc_attr as _cc_attr
from .bridge_resolver_pkg import _br_attr as _br_attr
from .bridge_resolver_pkg.di_wiring import (
    build_di_middleware_and_events as _build_di_middleware_and_events_impl,
)
from .bridge_resolver_pkg.polymorphic import (
    build_polymorphic_edges as _build_polymorphic_edges_impl,
)
from .bridge_resolver_pkg.symbol_lookup import (
    build_ambiguous_edges as _build_ambiguous_edges_impl,
)
from .bridge_resolver_pkg.symbol_lookup import (
    find_preferred_symbol as _find_preferred_symbol_impl,
)
from .bridge_resolver_pkg.symbol_lookup import (
    link_member_call as _link_member_call_impl,
)
from .bridge_resolver_pkg.symbol_lookup import (
    link_middleware_target as _link_middleware_target_impl,
)
from .bridge_resolver_pkg.symbol_lookup import (
    resolve_rust_handler_ref as _resolve_rust_handler_ref_impl,
)
from .bridge_resolver_pkg.symbol_lookup import (
    resolve_rust_module_target as _resolve_rust_module_target_impl,
)
from .bridge_resolver_pkg.symbol_lookup import (
    resolve_type_ids as _resolve_type_ids_impl,
)
from .models import (
    _AXUM_ROUTE_CALL_RE as _AXUM_ROUTE_CALL_RE,
)
from .models import (
    _AXUM_VERB_HANDLER_RE as _AXUM_VERB_HANDLER_RE,
)
from .models import (
    _C_FNPTR_ASSIGN_RE as _C_FNPTR_ASSIGN_RE,
)
from .models import (
    _C_FNPTR_INIT_RE as _C_FNPTR_INIT_RE,
)
from .models import (
    _C_HEADER_EXTS as _C_HEADER_EXTS,
)
from .models import (
    _CPP_CLASS_RE as _CPP_CLASS_RE,
)
from .models import (
    _CS_ATTR_STRIP_RE as _CS_ATTR_STRIP_RE,
)
from .models import (
    _CS_CLASS_RE as _CS_CLASS_RE,
)
from .models import (
    _CS_CTOR_ASSIGN_RE as _CS_CTOR_ASSIGN_RE,
)
from .models import (
    _CS_CTRL_ATTR_RE as _CS_CTRL_ATTR_RE,
)
from .models import (
    _CS_FIELD_RE as _CS_FIELD_RE,
)
from .models import (
    _CS_NAMESPACE_RE as _CS_NAMESPACE_RE,
)
from .models import (
    _CS_PRIMARY_CTOR_RE as _CS_PRIMARY_CTOR_RE,
)
from .models import (
    _CS_ROUTE_ATTR_RE as _CS_ROUTE_ATTR_RE,
)
from .models import (
    _CS_SKIP_BASES as _CS_SKIP_BASES,
)
from .models import (
    _EVENT_EMIT_RE as _EVENT_EMIT_RE,
)
from .models import (
    _EVENT_LISTEN_RE as _EVENT_LISTEN_RE,
)
from .models import (
    _GO_IFACE_METHOD_RE as _GO_IFACE_METHOD_RE,
)
from .models import (
    _GO_RECV_RE as _GO_RECV_RE,
)
from .models import (
    _GO_STRUCT_FIELD_RE as _GO_STRUCT_FIELD_RE,
)
from .models import (
    _JS_CALL_RE as _JS_CALL_RE,
)
from .models import (
    _JS_THEN_RE as _JS_THEN_RE,
)
from .models import (
    _JS_TIMER_RE as _JS_TIMER_RE,
)
from .models import (
    _JVM_ASYNC_METHOD_REF_RE as _JVM_ASYNC_METHOD_REF_RE,
)
from .models import (
    _JVM_AUTOWIRED_RE as _JVM_AUTOWIRED_RE,
)
from .models import (
    _JVM_CLASS_RE as _JVM_CLASS_RE,
)
from .models import (
    _JVM_CTOR_ASSIGN_RE as _JVM_CTOR_ASSIGN_RE,
)
from .models import (
    _JVM_FIELD_RE as _JVM_FIELD_RE,
)
from .models import (
    _LARAVEL_MW_RE as _LARAVEL_MW_RE,
)
from .models import (
    _LARAVEL_ROUTE_RE as _LARAVEL_ROUTE_RE,
)
from .models import (
    _NEST_MW_RE as _NEST_MW_RE,
)
from .models import (
    _NEST_ROUTE_RE as _NEST_ROUTE_RE,
)
from .models import (
    _NEXT_APP_ROUTE_RE as _NEXT_APP_ROUTE_RE,
)
from .models import (
    _NEXT_PAGES_API_RE as _NEXT_PAGES_API_RE,
)
from .models import (
    _PHP_CLASS_RE as _PHP_CLASS_RE,
)
from .models import (
    _PHP_PARAM_TYPE_RE as _PHP_PARAM_TYPE_RE,
)
from .models import (
    _PHP_PROP_RE as _PHP_PROP_RE,
)
from .models import (
    _PHP_THIS_ASSIGN_RE as _PHP_THIS_ASSIGN_RE,
)
from .models import (
    _PHP_WEB_SOURCE_RE as _PHP_WEB_SOURCE_RE,
)
from .models import (
    _PY_CLASS_RE as _PY_CLASS_RE,
)
from .models import (
    _PY_DEPENDS_RE as _PY_DEPENDS_RE,
)
from .models import (
    _PY_PARAM_TYPE_RE as _PY_PARAM_TYPE_RE,
)
from .models import (
    _PY_SELF_ASSIGN_RE as _PY_SELF_ASSIGN_RE,
)
from .models import (
    _PY_VAR_NEW_RE as _PY_VAR_NEW_RE,
)
from .models import (
    _RUST_IMPL_TRAIT_RE as _RUST_IMPL_TRAIT_RE,
)
from .models import (
    _RUST_LET_ANN_RE as _RUST_LET_ANN_RE,
)
from .models import (
    _RUST_LET_INIT_RE as _RUST_LET_INIT_RE,
)
from .models import (
    _RUST_PARAM_RE as _RUST_PARAM_RE,
)
from .models import (
    _RUST_ROUTE_ATTR_RE as _RUST_ROUTE_ATTR_RE,
)
from .models import (
    _RUST_STRUCT_FIELD_RE as _RUST_STRUCT_FIELD_RE,
)
from .models import (
    _SKIP_JS_CB_CALLEES as _SKIP_JS_CB_CALLEES,
)
from .models import (
    _SPRING_EVENT_ANN_RE as _SPRING_EVENT_ANN_RE,
)
from .models import (
    _SPRING_FILTER_BASE_RE as _SPRING_FILTER_BASE_RE,
)
from .models import (
    _SPRING_PUB_NEW_RE as _SPRING_PUB_NEW_RE,
)
from .models import (
    _SPRING_PUB_VAR_RE as _SPRING_PUB_VAR_RE,
)
from .models import (
    _SPRING_ROUTE_DECORATOR_RE as _SPRING_ROUTE_DECORATOR_RE,
)
from .models import (
    _TS_CLASS_RE as _TS_CLASS_RE,
)
from .models import (
    _TS_FIELD_RE as _TS_FIELD_RE,
)
from .models import (
    _TS_ROUTE_ARGS_RE as _TS_ROUTE_ARGS_RE,
)
from .models import (
    _TS_THIS_NEW_RE as _TS_THIS_NEW_RE,
)
from .models import (
    _TS_USE_MW_RE as _TS_USE_MW_RE,
)
from .models import (
    _TS_VAR_NEW_RE as _TS_VAR_NEW_RE,
)
from .models import (
    GENERIC_UTILITY_NAMES as GENERIC_UTILITY_NAMES,
)
from .models import (
    SupergraphEdge as SupergraphEdge,
)
from .models import (
    _CallSupergraphHostMixin as _CallSupergraphHostMixin,
)
from .models import (
    _extract_balanced_call_args as _extract_balanced_call_args,
)
from .models import (
    _parse_py_bases as _parse_py_bases,
)
from .models import (
    _split_top_level_commas as _split_top_level_commas,
)
from .models import (
    _split_type_list as _split_type_list,
)
from .models import (
    _strip_generics as _strip_generics,
)
from .models import (
    _strip_php_type as _strip_php_type,
)
from .models import (
    _strip_rust_path as _strip_rust_path,
)
from .models import (
    _strip_rust_type as _strip_rust_type,
)
from .models import (
    _SymbolNode as _SymbolNode,
)


class _BridgeResolverMixin(_CallSupergraphHostMixin):
    """Mixin providing CHA, DI, middleware, event, and bridge edge construction."""

    def _build_polymorphic_edges(self, *, max_impls_per_interface: int) -> None:
        _build_polymorphic_edges_impl(self, max_impls_per_interface=max_impls_per_interface)

    def _resolve_type_ids(self, file_path: str, type_name: str, lang_family: str) -> list[str]:
        return _resolve_type_ids_impl(self, file_path, type_name, lang_family)

    def _link_member_call(
        self,
        caller_id: str,
        caller_file: str,
        callee_name: str,
        type_names: list[str],
        line: int,
        lang_family: str,
        max_impls_per_interface: int,
    ) -> bool:
        return _link_member_call_impl(
            self,
            caller_id,
            caller_file,
            callee_name,
            type_names,
            line,
            lang_family,
            max_impls_per_interface,
        )

    def _build_di_middleware_and_events(
        self,
        file_lang: dict[str, str],
        unresolved_edges: list[tuple[str, str, str, str | None, int]],
        *,
        max_impls_per_interface: int,
        resolved_qualified_edges: Sequence[tuple[str, str, str, str, int]] = (),
    ) -> None:
        _build_di_middleware_and_events_impl(
            self,
            file_lang,
            unresolved_edges,
            max_impls_per_interface=max_impls_per_interface,
            resolved_qualified_edges=resolved_qualified_edges,
        )

    def _resolve_rust_module_target(
        self, from_file: str, qualifier: str, callee_name: str
    ) -> str | None:
        return _resolve_rust_module_target_impl(self, from_file, qualifier, callee_name)

    def _resolve_rust_handler_ref(self, from_file: str, handler_ref: str) -> str | None:
        return _resolve_rust_handler_ref_impl(self, from_file, handler_ref)

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None:
        return _find_preferred_symbol_impl(self, from_file, name)

    def _link_middleware_target(
        self, caller_id: str, caller_file: str, target_name: str, line: int
    ) -> None:
        _link_middleware_target_impl(self, caller_id, caller_file, target_name, line)

    def _build_ambiguous_edges(
        self,
        unresolved_edges: list[tuple[str, str, str, str | None, int]],
        *,
        max_impls_per_interface: int,
    ) -> None:
        _build_ambiguous_edges_impl(
            self, unresolved_edges, max_impls_per_interface=max_impls_per_interface
        )


__all__ = [
    "GENERIC_UTILITY_NAMES", "SupergraphEdge", "_BridgeResolverMixin", "_CallSupergraphHostMixin",
    "_SymbolNode", "_br_attr", "_cc_attr", "apply_cross_service_bridges", "apply_go_bridges",
    "apply_java_bridges", "apply_node_php_bridges", "apply_python_bridges", "defaultdict",
    "deque", "posixpath", "re", "Sequence", "_AXUM_ROUTE_CALL_RE", "_AXUM_VERB_HANDLER_RE",
    "_CPP_CLASS_RE", "_CS_ATTR_STRIP_RE", "_CS_CLASS_RE", "_CS_CTOR_ASSIGN_RE", "_CS_CTRL_ATTR_RE",
    "_CS_FIELD_RE", "_CS_NAMESPACE_RE", "_CS_PRIMARY_CTOR_RE", "_CS_ROUTE_ATTR_RE",
    "_CS_SKIP_BASES", "_C_FNPTR_ASSIGN_RE", "_C_FNPTR_INIT_RE", "_C_HEADER_EXTS",
    "_EVENT_EMIT_RE", "_EVENT_LISTEN_RE", "_GO_IFACE_METHOD_RE", "_GO_RECV_RE",
    "_GO_STRUCT_FIELD_RE", "_JS_CALL_RE", "_JS_THEN_RE", "_JS_TIMER_RE",
    "_JVM_ASYNC_METHOD_REF_RE", "_JVM_AUTOWIRED_RE", "_JVM_CLASS_RE", "_JVM_CTOR_ASSIGN_RE",
    "_JVM_FIELD_RE", "_LARAVEL_MW_RE", "_LARAVEL_ROUTE_RE", "_NEST_MW_RE", "_NEST_ROUTE_RE",
    "_NEXT_APP_ROUTE_RE", "_NEXT_PAGES_API_RE", "_PHP_CLASS_RE", "_PHP_PARAM_TYPE_RE",
    "_PHP_PROP_RE", "_PHP_THIS_ASSIGN_RE", "_PHP_WEB_SOURCE_RE", "_PY_CLASS_RE", "_PY_DEPENDS_RE",
    "_PY_PARAM_TYPE_RE", "_PY_SELF_ASSIGN_RE", "_PY_VAR_NEW_RE", "_RUST_IMPL_TRAIT_RE",
    "_RUST_LET_ANN_RE", "_RUST_LET_INIT_RE", "_RUST_PARAM_RE", "_RUST_ROUTE_ATTR_RE",
    "_RUST_STRUCT_FIELD_RE", "_SKIP_JS_CB_CALLEES", "_SPRING_EVENT_ANN_RE",
    "_SPRING_FILTER_BASE_RE", "_SPRING_PUB_NEW_RE", "_SPRING_PUB_VAR_RE",
    "_SPRING_ROUTE_DECORATOR_RE", "_TS_CLASS_RE", "_TS_FIELD_RE", "_TS_ROUTE_ARGS_RE",
    "_TS_THIS_NEW_RE", "_TS_USE_MW_RE", "_TS_VAR_NEW_RE", "_extract_balanced_call_args",
    "_parse_py_bases", "_split_top_level_commas", "_split_type_list", "_strip_generics",
    "_strip_php_type", "_strip_rust_path", "_strip_rust_type",
]
