"""Symbol lookup, type/member linking, Rust path resolution, and ambiguous edge helpers."""

from __future__ import annotations

import posixpath
from typing import TYPE_CHECKING, Any, Protocol

from ..models import (
    GENERIC_UTILITY_NAMES,
    EdgeKind,
    SupergraphEdge,
    _strip_generics,
    _SymbolNode,
)
from . import _br_attr

if TYPE_CHECKING:
    from pathlib import Path


class _BridgeHost(Protocol):
    """Structural contract satisfied by ``_BridgeResolverMixin`` / ``CallSupergraph``."""

    repo_root: Path
    symbols: dict[str, _SymbolNode]
    by_file: dict[str, list[str]]
    by_name: dict[str, list[str]]
    classes_by_name: dict[str, list[str]]
    methods_by_class: dict[str, dict[str, list[str]]]
    class_impls: dict[str, list[str]]
    imports_by_file: dict[str, list[tuple[str | None, str | None, str | None, str | None]]]
    out_edges: dict[str, list[SupergraphEdge]]
    in_edges: dict[str, list[SupergraphEdge]]
    _edge_keys: set[tuple[str, str, str]]
    _file_lines: dict[str, list[str]]
    _di_field_types: dict[tuple[str, str], list[str]]
    _route_middleware: dict[str, list[str]]
    _bridge_guards: dict[str, list[dict[str, Any]]]
    _bridge_metadata: dict[str, list[dict[str, Any]]]
    _max_impls_per_interface: int
    _c_fnptr_targets: dict[str, list[str]]
    _c_fnptr_var_targets: dict[tuple[str, str], list[str]]
    _cs_namespaces: dict[str, str]

    def _add_edge(self, edge: SupergraphEdge) -> bool: ...

    def add_bridge_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: EdgeKind,
        line: int,
        *,
        confidence: float = 0.85,
        detail: str = "",
        evidence: str = "",
        approximate: bool = False,
        upgrade_direct: bool = False,
        record_middleware: bool | None = None,
    ) -> bool: ...

    def add_bridge_guard(
        self,
        symbol_id: str,
        *,
        kind: str,
        file_path: str,
        line: int,
        symbol: str = "",
        detail: str = "",
    ) -> None: ...

    def _upgrade_or_add_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: EdgeKind,
        line: int,
        confidence: float = 0.88,
        detail: str = "",
    ) -> bool: ...

    def _read_lines(self, rel_path: str) -> list[str]: ...

    def _enclosing_symbol(self, file_path: str, line: int) -> _SymbolNode | None: ...

    def _resolve_type_ids(self, file_path: str, type_name: str, lang_family: str) -> list[str]: ...

    def _link_member_call(
        self,
        caller_id: str,
        caller_file: str,
        callee_name: str,
        type_names: list[str],
        line: int,
        lang_family: str,
        max_impls_per_interface: int,
    ) -> bool: ...

    def _resolve_rust_module_target(
        self, from_file: str, qualifier: str, callee_name: str
    ) -> str | None: ...

    def _resolve_rust_handler_ref(self, from_file: str, handler_ref: str) -> str | None: ...

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None: ...

    def _link_middleware_target(
        self, caller_id: str, caller_file: str, target_name: str, line: int
    ) -> None: ...


def resolve_type_ids(
    host: _BridgeHost, file_path: str, type_name: str, lang_family: str
) -> list[str]:
    clean = _br_attr("_strip_generics", _strip_generics)(type_name)
    candidates = host.classes_by_name.get(clean, ())
    if not candidates:
        return []
    imported_files = {res for _, _, _, res in host.imports_by_file.get(file_path, ()) if res}
    src_ns = host._cs_namespaces.get(file_path) if lang_family == "csharp" else None
    src_dir = posixpath.dirname(file_path)
    preferred = [
        cid
        for cid in candidates
        if host.symbols[cid].file_path == file_path
        or host.symbols[cid].file_path in imported_files
        or (
            host.symbols[cid].language == "go"
            and posixpath.dirname(host.symbols[cid].file_path) == src_dir
        )
        or (src_ns and host._cs_namespaces.get(host.symbols[cid].file_path) == src_ns)
    ]
    if preferred:
        return preferred[:4]
    return [cid for cid in candidates if host.symbols[cid].family == lang_family][:4]


def link_member_call(
    host: _BridgeHost,
    caller_id: str,
    caller_file: str,
    callee_name: str,
    type_names: list[str],
    line: int,
    lang_family: str,
    max_impls_per_interface: int,
) -> bool:
    linked = False
    for tname in type_names:
        for cid in host._resolve_type_ids(caller_file, tname, lang_family):
            # Direct method on the declared type (interface/base or concrete).
            mids = host.methods_by_class.get(cid, {}).get(callee_name, ())
            if mids:
                for mid in mids[:max_impls_per_interface]:
                    if host._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=mid,
                            edge_kind="di_binding",
                            line=line,
                            confidence=0.88,
                            detail=f"{host.symbols[cid].name}.{callee_name}",
                        )
                    ):
                        linked = True
                continue
            # Method defined only on a concrete subclass implementing the declared base.
            for sub_id in host.class_impls.get(cid, ())[:max_impls_per_interface]:
                for sub_mid in host.methods_by_class.get(sub_id, {}).get(callee_name, ()):
                    if host._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=sub_mid,
                            edge_kind="di_binding",
                            line=line,
                            confidence=0.75,
                            detail=f"{host.symbols[sub_id].name}.{callee_name}",
                        )
                    ):
                        linked = True
    return linked


def resolve_rust_module_target(
    host: _BridgeHost, from_file: str, qualifier: str, callee_name: str
) -> str | None:
    raw_parts = [p.strip() for p in qualifier.split("::") if p.strip()]
    if not raw_parts:
        return None
    from_dir = posixpath.dirname(from_file)
    candidates: list[str] = []
    if raw_parts[0] == "crate":
        rel_parts = raw_parts[1:]
        if rel_parts:
            bases = [posixpath.join("src", *rel_parts), posixpath.join(*rel_parts)]
        elif from_file in {"src/lib.rs", "src/main.rs", "lib.rs", "main.rs"}:
            bases = [from_file]
        else:
            bases = ["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"]
    elif raw_parts[0] == "self":
        rel_parts = raw_parts[1:]
        bases = [posixpath.join(from_dir, *rel_parts)] if rel_parts else [from_file]
    elif raw_parts[0] == "super":
        base_dir = from_dir
        idx = 0
        while idx < len(raw_parts) and raw_parts[idx] == "super":
            base_dir = posixpath.dirname(base_dir)
            idx += 1
        bases = [posixpath.join(base_dir, *raw_parts[idx:])]
    else:
        bases = [
            posixpath.join("src", *raw_parts),
            posixpath.join(*raw_parts),
            posixpath.join(from_dir, *raw_parts),
        ]
    for base in bases:
        norm = posixpath.normpath(base)
        if norm.endswith(".rs"):
            candidates.append(norm)
        else:
            candidates.extend([f"{norm}.rs", posixpath.join(norm, "mod.rs")])
    matched_files = [f for f in dict.fromkeys(candidates) if f in host.by_file]
    if not matched_files:
        suffix_parts = [p for p in raw_parts if p not in {"crate", "self", "super"}]
        if suffix_parts:
            tail = "/".join(suffix_parts)
            suffixes = (f"/{tail}.rs", f"/{tail}/mod.rs")
            matched_files = [
                rel
                for rel in host.by_file
                if rel.endswith(".rs")
                and (rel in {f"{tail}.rs", f"{tail}/mod.rs"} or rel.endswith(suffixes))
            ]
    if len(matched_files) != 1:
        return None
    for sid in host.by_file[matched_files[0]]:
        sym = host.symbols[sid]
        if sym.name == callee_name and sym.kind in {"function", "method"}:
            return sid
    return None


def resolve_rust_handler_ref(host: _BridgeHost, from_file: str, handler_ref: str) -> str | None:
    if "::" in handler_ref:
        qual, name = handler_ref.rsplit("::", 1)
        return host._resolve_rust_module_target(from_file, qual, name)
    return host._find_preferred_symbol(from_file, handler_ref)


def find_preferred_symbol(host: _BridgeHost, from_file: str, name: str) -> str | None:
    cands = host.by_name.get(name, ())
    if not cands:
        return None
    imported = {res for _, _, _, res in host.imports_by_file.get(from_file, ()) if res}
    for sid in cands:
        if host.symbols[sid].file_path == from_file:
            return sid
    for sid in cands:
        if host.symbols[sid].file_path in imported:
            return sid
    return cands[0]


def link_middleware_target(
    host: _BridgeHost, caller_id: str, caller_file: str, target_name: str, line: int
) -> None:
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)
    if target_name in generic_names:
        return
    dst_id = host._find_preferred_symbol(caller_file, target_name)
    if dst_id and dst_id != caller_id:
        host._add_edge(
            SupergraphEdge(
                src_id=caller_id,
                dst_id=dst_id,
                edge_kind="middleware",
                line=line,
                confidence=0.9,
                detail=target_name,
            )
        )
        host._route_middleware[caller_id].append(dst_id)


def build_ambiguous_edges(
    host: _BridgeHost,
    unresolved_edges: list[tuple[str, str, str, str | None, int]],
    *,
    max_impls_per_interface: int,
) -> None:
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)
    for caller_id, caller_file, callee_name, _qualifier, line in unresolved_edges:
        if callee_name in generic_names:
            continue
        # Skip if already augmented by DI/middleware/event on same line for same callee name.
        if any(
            e.line == line and host.symbols[e.dst_id].name == callee_name
            for e in host.out_edges.get(caller_id, ())
        ):
            continue
        caller = host.symbols[caller_id]
        caller_dir = posixpath.dirname(caller_file)
        imported = {res for _, _, _, res in host.imports_by_file.get(caller_file, ()) if res}
        cands = [
            sid
            for sid in host.by_name.get(callee_name, ())
            if sid != caller_id
            and not host.symbols[sid].is_declaration
            and host.symbols[sid].kind in {"function", "method", "route"}
            and host.symbols[sid].family == caller.family
            and (
                host.symbols[sid].file_path in imported
                or posixpath.dirname(host.symbols[sid].file_path) == caller_dir
            )
        ]
        if 2 <= len(cands) <= min(4, max_impls_per_interface):
            for dst_id in cands:
                host._add_edge(
                    SupergraphEdge(
                        src_id=caller_id,
                        dst_id=dst_id,
                        edge_kind="ambiguous_candidate",
                        line=line,
                        confidence=0.45,
                        detail=f"ambiguous:{callee_name}",
                    )
                )
