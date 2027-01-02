"""Orchestration of DI, middleware, event bus, fnptr, and cross-language bridge wiring."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from typing import TYPE_CHECKING

from ...call_chain_bridges import (
    apply_cross_service_bridges,
    apply_csharp_bridges,
    apply_go_bridges,
    apply_graphql_trpc_ws_bridges,
    apply_java_bridges,
    apply_node_php_bridges,
    apply_python_bridges,
    apply_ruby_bridges,
    apply_rust_bridges,
)
from ..models import (
    _GO_RECV_RE,
    _SPRING_ROUTE_DECORATOR_RE,
    GENERIC_UTILITY_NAMES,
    SupergraphEdge,
    _strip_generics,
    _SymbolNode,
)
from . import _br_attr
from .di_annotations import collect_class_and_route_annotations, collect_symbol_annotations
from .events_and_async import collect_events_async_and_filters

if TYPE_CHECKING:
    from .symbol_lookup import _BridgeHost


def _wire_event_and_spring_edges(
    host: _BridgeHost,
    emitters: dict[str, list[tuple[str, int]]],
    listeners: dict[str, list[tuple[str, int]]],
    spring_emitters: dict[str, list[tuple[str, int]]],
    spring_listeners: dict[str, list[tuple[str, int]]],
    spring_async_ids: set[str],
    spring_filter_mids: list[str],
    *,
    max_impls_per_interface: int,
) -> None:
    # Wire literal event_topic edges.
    for topic, emits in emitters.items():
        subs = listeners.get(topic)
        if not subs:
            continue
        for src_id, lineno in emits:
            for dst_id, _ in subs[:max_impls_per_interface]:
                host._add_edge(
                    SupergraphEdge(
                        src_id=src_id,
                        dst_id=dst_id,
                        edge_kind="event_topic",
                        line=lineno,
                        confidence=0.8,
                        detail=f"topic:{topic}",
                    )
                )

    # Wire Spring @EventListener <-> publishEvent edges.
    for ev_type, emits in spring_emitters.items():
        subs = spring_listeners.get(ev_type)
        if not subs:
            continue
        for src_id, lineno in emits:
            for dst_id, _ in subs[:max_impls_per_interface]:
                host._add_edge(
                    SupergraphEdge(
                        src_id=src_id,
                        dst_id=dst_id,
                        edge_kind="event_topic",
                        line=lineno,
                        confidence=0.86,
                        detail=f"spring_event:{ev_type}",
                    )
                )

    # Upgrade calls targeting Spring @Async methods to async_task.
    if spring_async_ids:
        for async_id in spring_async_ids:
            for edge in list(host.in_edges.get(async_id, ())):
                if edge.edge_kind == "direct":
                    host._upgrade_or_add_edge(
                        edge.src_id,
                        async_id,
                        "async_task",
                        edge.line,
                        confidence=0.9,
                        detail="spring_async",
                    )

    # Wire Spring global HandlerInterceptor / OncePerRequestFilter to controller entrypoints.
    if spring_filter_mids:
        jvm_entries = [
            sid
            for sid, sym in host.symbols.items()
            if sym.language in {"java", "kotlin"}
            and sym.kind in {"method", "function", "route"}
            and (
                sym.is_entrypoint
                or sym.kind == "route"
                or _SPRING_ROUTE_DECORATOR_RE.search(
                    " ".join(str(d) for d in sym.decorators) + "\n" + sym.signature
                )
            )
        ][:40]
        for ep_id in jvm_entries:
            ep_sym = host.symbols[ep_id]
            for mw_id in spring_filter_mids[:8]:
                if ep_id != mw_id and host._add_edge(
                    SupergraphEdge(
                        src_id=ep_id,
                        dst_id=mw_id,
                        edge_kind="middleware",
                        line=ep_sym.line_start,
                        confidence=0.82,
                        detail=f"spring_filter:{host.symbols[mw_id].qualified_name}",
                    )
                ):
                    host._route_middleware[ep_id].append(mw_id)


def _wire_native_fnptr_calls(
    host: _BridgeHost,
    unresolved_edges: list[tuple[str, str, str, str | None, int]],
    *,
    max_impls_per_interface: int,
) -> None:
    if not host._c_fnptr_targets:
        return
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)
    for caller_id, _caller_file, callee_name, qualifier, line in unresolved_edges:
        caller = host.symbols[caller_id]
        if caller.family != "native" or callee_name in generic_names:
            continue
        targets: list[str] = []
        if qualifier:
            q_var = qualifier.split(".", 1)[0].split("->", 1)[0].strip()
            targets.extend(host._c_fnptr_var_targets.get((q_var, callee_name), ()))
        if not targets:
            targets.extend(host._c_fnptr_targets.get(callee_name, ()))
        for dst_id in targets[:max_impls_per_interface]:
            host._add_edge(
                SupergraphEdge(
                    src_id=caller_id,
                    dst_id=dst_id,
                    edge_kind="polymorphic_impl",
                    line=line,
                    confidence=0.8,
                    detail=f"fnptr:{callee_name}",
                )
            )


def _infer_qualifier_types(
    host: _BridgeHost,
    caller_id: str,
    caller_file: str,
    qualifier: str,
    var_types: dict[tuple[str, str], list[str]],
) -> tuple[str | None, list[str]]:
    caller = host.symbols[caller_id]
    clean_qual = qualifier.strip()
    inferred: list[str] = []
    field_name: str | None = None

    def _owner_cids() -> list[str]:
        if not caller.parent_name:
            return []
        same_file = [
            cid
            for cid in host.classes_by_name.get(caller.parent_name, ())
            if host.symbols[cid].file_path == caller_file
        ]
        return same_file or host._resolve_type_ids(caller_file, caller.parent_name, caller.family)

    # self.foo / this.foo
    if clean_qual.startswith(("self.", "this.")):
        field_name = clean_qual.split(".", 1)[1].split(".", 1)[0]
        for cid in _owner_cids():
            inferred.extend(host._di_field_types.get((cid, field_name), ()))
    # $this->foo / this->foo (PHP)
    elif clean_qual.startswith(("$this->", "this->")):
        field_name = clean_qual.split("->", 1)[1].split("->", 1)[0]
        for cid in _owner_cids():
            inferred.extend(host._di_field_types.get((cid, field_name), ()))
    elif "." not in clean_qual and "->" not in clean_qual:
        var_name = (
            clean_qual[1:]
            if caller.language == "php" and clean_qual.startswith("$")
            else clean_qual
        )
        field_name = var_name
        inferred.extend(var_types.get((caller_id, var_name), ()))
        for cid in _owner_cids():
            inferred.extend(host._di_field_types.get((cid, var_name), ()))
    elif "." in clean_qual:
        # e.g. Go receiver field access (`h.svc`) or nested object field (`ctrl.service`).
        parts = clean_qual.split(".", 1)
        owner_var, field_name = parts[0], parts[1].split(".", 1)[0]
        owner_types = list(var_types.get((caller_id, owner_var), ()))
        if not owner_types and caller.parent_name:
            owner_types = [caller.parent_name]
        if not owner_types and caller.language == "go":
            if m := _GO_RECV_RE.search(caller.signature):
                owner_types = [m.group(1)]
        for ot in owner_types:
            for tid in host._resolve_type_ids(caller_file, ot, caller.family):
                inferred.extend(host._di_field_types.get((tid, field_name), ()))
    return field_name, inferred


def build_di_middleware_and_events(
    host: _BridgeHost,
    file_lang: dict[str, str],
    unresolved_edges: list[tuple[str, str, str, str | None, int]],
    *,
    max_impls_per_interface: int,
    resolved_qualified_edges: Sequence[tuple[str, str, str, str, int]] = (),
) -> None:
    """Extract DI/middleware/events and wire language and cross-service bridges."""
    go_bridges_fn = _br_attr("apply_go_bridges", apply_go_bridges)
    py_bridges_fn = _br_attr("apply_python_bridges", apply_python_bridges)
    node_php_bridges_fn = _br_attr("apply_node_php_bridges", apply_node_php_bridges)
    java_bridges_fn = _br_attr("apply_java_bridges", apply_java_bridges)
    xs_bridges_fn = _br_attr("apply_cross_service_bridges", apply_cross_service_bridges)
    csharp_bridges_fn = _br_attr("apply_csharp_bridges", apply_csharp_bridges)
    ruby_bridges_fn = _br_attr("apply_ruby_bridges", apply_ruby_bridges)
    rust_bridges_fn = _br_attr("apply_rust_bridges", apply_rust_bridges)
    proto_bridges_fn = _br_attr("apply_graphql_trpc_ws_bridges", apply_graphql_trpc_ws_bridges)
    strip_generics_fn = _br_attr("_strip_generics", _strip_generics)

    host._max_impls_per_interface = max_impls_per_interface
    emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
    listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
    spring_emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
    spring_listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
    spring_async_ids: set[str] = set()
    spring_filter_mids: list[str] = []
    var_types: dict[tuple[str, str], list[str]] = defaultdict(list)
    mw_by_file: dict[str, list[str]] = defaultdict(list)
    file_lines: dict[str, list[str]] = {}
    syms_by_file: dict[str, list[_SymbolNode]] = {}

    def record_field(scope_key: str, field_name: str, type_name: str) -> None:
        clean = strip_generics_fn(type_name)
        if (
            clean
            and clean in host.classes_by_name
            and clean not in host._di_field_types[scope_key, field_name]
        ):
            host._di_field_types[scope_key, field_name].append(clean)

    def record_var(sym_id: str, var_name: str, type_name: str) -> None:
        clean = strip_generics_fn(type_name)
        if clean and clean in host.classes_by_name and clean not in var_types[sym_id, var_name]:
            var_types[sym_id, var_name].append(clean)

    for rel, lang in file_lang.items():
        lines = host._read_lines(rel)
        if not lines:
            continue
        source = "\n".join(lines)
        sids = host.by_file.get(rel, [])
        file_lines[rel] = lines
        syms_by_file[rel] = [host.symbols[sid] for sid in sids]
        local_classes = {
            host.symbols[sid].name: sid
            for sid in sids
            if host.symbols[sid].kind in {"class", "interface", "struct"}
        }

        collect_symbol_annotations(
            host, rel, lang, lines, sids, local_classes, record_field, record_var
        )
        collect_class_and_route_annotations(
            host,
            rel,
            lang,
            source,
            lines,
            sids,
            local_classes,
            record_field,
            record_var,
            mw_by_file,
        )

        # Link file-level middleware to routes in same file.
        if mw_by_file.get(rel):
            for sid in sids:
                sym = host.symbols[sid]
                if sym.is_entrypoint or sym.kind == "route":
                    for mw_name in mw_by_file[rel]:
                        host._link_middleware_target(sid, rel, mw_name, sym.line_start)

        collect_events_async_and_filters(
            host,
            rel,
            lang,
            source,
            lines,
            sids,
            local_classes,
            var_types,
            emitters,
            listeners,
            spring_emitters,
            spring_listeners,
            spring_async_ids,
            spring_filter_mids,
        )

    _wire_event_and_spring_edges(
        host,
        emitters,
        listeners,
        spring_emitters,
        spring_listeners,
        spring_async_ids,
        spring_filter_mids,
        max_impls_per_interface=max_impls_per_interface,
    )

    # Delegate TS/Node & PHP enterprise bridges before DI unresolved-edge wiring
    # so NestJS constructor/@Inject field bindings participate in DI resolution.
    node_php_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)

    _wire_native_fnptr_calls(
        host, unresolved_edges, max_impls_per_interface=max_impls_per_interface
    )

    # Wire unresolved calls via field / constructor / var DI types.
    for caller_id, caller_file, callee_name, qualifier, line in unresolved_edges:
        if not qualifier:
            continue
        caller = host.symbols[caller_id]
        if caller.language == "rust":
            rust_dst = host._resolve_rust_module_target(caller_file, qualifier, callee_name)
            if rust_dst is not None and rust_dst != caller_id:
                host._add_edge(
                    SupergraphEdge(
                        src_id=caller_id,
                        dst_id=rust_dst,
                        edge_kind="direct",
                        line=line,
                        confidence=0.94,
                        detail=f"rust_mod:{qualifier}::{callee_name}",
                    )
                )
                continue
        _field_name, inferred_types = _infer_qualifier_types(
            host, caller_id, caller_file, qualifier, var_types
        )
        if inferred_types:
            host._link_member_call(
                caller_id,
                caller_file,
                callee_name,
                inferred_types,
                line,
                caller.family,
                max_impls_per_interface,
            )

    # Upgrade resolved member calls on explicit DI fields/params (self.x / this.x / $this->x
    # / bare Java fields & Go interface params) to di_binding so multi-hop chain provenance
    # accurately marks injected dispatch.
    for caller_id, caller_file, dst_id, qualifier, line in resolved_qualified_edges:
        field_name, inferred_types = _infer_qualifier_types(
            host, caller_id, caller_file, qualifier, var_types
        )
        if not inferred_types or not field_name:
            continue
        for edge in host.out_edges.get(caller_id, ()):
            if edge.dst_id == dst_id and edge.line == line and edge.edge_kind == "direct":
                edge.edge_kind = "di_binding"
                edge.detail = f"di:{field_name}->{','.join(inferred_types[:2])}"
        for edge in host.in_edges.get(dst_id, ()):
            if edge.src_id == caller_id and edge.line == line and edge.edge_kind == "direct":
                edge.edge_kind = "di_binding"
                edge.detail = f"di:{field_name}->{','.join(inferred_types[:2])}"

    # Delegate language and cross-service RPC/MQ/K8s bridges after DI wiring so
    # closures, views, AOP aspects, Quartz jobs, modern web frameworks, and microservice
    # bridges observe resolved edges.
    go_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)
    py_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)
    java_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)
    csharp_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)
    ruby_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)
    rust_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)
    proto_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)
    xs_bridges_fn(host, file_lines=file_lines, syms_by_file=syms_by_file)
