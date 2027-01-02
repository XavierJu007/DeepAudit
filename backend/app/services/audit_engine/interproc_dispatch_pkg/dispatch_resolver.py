"""Cross-language virtual dispatch and dependency-injection resolver."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from . import _disp_attr
from .constants import _MAX_DISPATCH_IMPLS
from .source_parsers import parse_dispatch_sources
from .type_syntax import (
    DispatchEdge,
    _extract_sig_paren,
    _parse_typed_params,
    _strip_generic,
)


@dataclass(slots=True)
class DispatchResolver:
    """Cross-language virtual dispatch and DI resolver bounded by ``max_impls``."""

    max_impls: int = _MAX_DISPATCH_IMPLS
    impls_by_interface: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    di_impls_by_interface: dict[str, list[tuple[str, str]]] = field(
        default_factory=lambda: defaultdict(list)
    )  # iface -> [(impl_name, framework)]
    interface_names: set[str] = field(default_factory=set)
    spring_beans: set[str] = field(default_factory=set)
    nestjs_injectables: set[str] = field(default_factory=set)
    fastapi_factories: dict[str, str] = field(default_factory=dict)  # factory_fn -> ConcreteClass
    depends_bindings: dict[tuple[str, str], tuple[str, str]] = field(
        default_factory=dict
    )  # (func_name, param_name) -> (provider_name, target_class_or_fn)
    param_types: dict[tuple[str, str, str], str] = field(
        default_factory=dict
    )  # (file_path, func_name, param_name) -> type_name
    field_types: dict[tuple[str, str], str] = field(
        default_factory=dict
    )  # (class_name, field_name) -> type_name
    methods_by_class: dict[tuple[str, str], list[str]] = field(
        default_factory=lambda: defaultdict(list)
    )  # (class_name, method_name) -> [symbol_id]
    functions_by_name: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    abstract_symbol_ids: set[str] = field(default_factory=set)
    edges_by_src: dict[str, list[DispatchEdge]] = field(default_factory=lambda: defaultdict(list))

    @classmethod
    def build(
        cls,
        symbols: dict[str, Any],
        node_ids: set[str],
        sym_rel_paths: dict[str, str],
        sym_langs: dict[str, str],
        file_lines_cache: dict[str, list[str]],
        raw_out_edges: dict[str, list[Any]] | None = None,
        *,
        max_impls: int = _MAX_DISPATCH_IMPLS,
    ) -> DispatchResolver:
        resolver = cls(max_impls=max(1, int(max_impls)))
        resolver._index_symbols(symbols, node_ids, file_lines_cache)
        resolver._parse_sources(file_lines_cache, sym_rel_paths, sym_langs, node_ids)
        resolver._resolve_all_edges(
            symbols,
            node_ids,
            sym_rel_paths,
            sym_langs,
            file_lines_cache,
            raw_out_edges or {},
        )
        return resolver

    def _index_symbols(
        self,
        symbols: dict[str, Any],
        node_ids: set[str],
        file_lines_cache: dict[str, list[str]],
    ) -> None:
        for sid in sorted(node_ids):
            sym = symbols.get(sid)
            if sym is None:
                continue
            name = str(getattr(sym, "name", "") or "")
            parent = getattr(sym, "parent_name", None)
            if parent:
                self.methods_by_class[(str(parent), name)].append(sid)
            else:
                self.functions_by_name[name].append(sid)
            # Mark interface/abstract method declarations without a concrete body.
            rel = str(getattr(sym, "file_path", "") or "").replace("\\", "/").lstrip("./")
            lines = file_lines_cache.get(rel, [])
            ls = max(1, int(getattr(sym, "line_start", 1) or 1))
            le = min(len(lines), max(ls, int(getattr(sym, "line_end", ls) or ls))) if lines else ls
            if lines and 1 <= ls <= len(lines):
                body_txt = "\n".join(lines[ls - 1 : le]).strip()
                if body_txt.endswith(";") and "{" not in body_txt:
                    self.abstract_symbol_ids.add(sid)

    def _register_impl(self, iface: str, impl: str, *, di_framework: str = "") -> None:
        if not iface or not impl or iface == impl:
            return
        impls = self.impls_by_interface[iface]
        if impl not in impls:
            impls.append(impl)
        if di_framework:
            di_list = self.di_impls_by_interface[iface]
            pair = (impl, di_framework)
            if pair not in di_list:
                di_list.append(pair)

    def _parse_sources(
        self,
        file_lines_cache: dict[str, list[str]],
        sym_rel_paths: dict[str, str],
        sym_langs: dict[str, str],
        node_ids: set[str],
    ) -> None:
        parse_dispatch_sources(self, file_lines_cache, sym_rel_paths, sym_langs, node_ids)

    def _candidate_impls(self, type_name: str) -> list[tuple[str, str, str]]:
        """Return bounded ``[(impl_name, edge_kind, framework)]`` for ``type_name``."""
        strip_fn: Callable[[str], str] = _disp_attr("_strip_generic", _strip_generic)
        base = strip_fn(type_name)
        if not base:
            return []
        ordered: list[tuple[str, str, str]] = []
        seen: set[str] = set()

        # DI-registered / bean-annotated implementations come first.
        for impl, fw in sorted(self.di_impls_by_interface.get(base, ())):
            if impl not in seen:
                seen.add(impl)
                ordered.append((impl, "di_injection", fw))

        # Inheritance / structural interface implementations.
        for impl in sorted(self.impls_by_interface.get(base, ())):
            if impl not in seen:
                seen.add(impl)
                is_di = impl in self.spring_beans or impl in self.nestjs_injectables
                fw = (
                    "spring"
                    if impl in self.spring_beans
                    else "nestjs"
                    if impl in self.nestjs_injectables
                    else ""
                )
                ordered.append((impl, "di_injection" if is_di else "virtual_dispatch", fw))

        # Direct concrete class binding (e.g. FastAPI Depends(MyService) or @Injectable class).
        if not ordered and any(k[0] == base for k in self.methods_by_class):
            is_di = base in self.spring_beans or base in self.nestjs_injectables
            fw = (
                "spring"
                if base in self.spring_beans
                else "nestjs"
                if base in self.nestjs_injectables
                else ""
            )
            ordered.append((base, "di_injection" if is_di else "virtual_dispatch", fw))

        return ordered[: self.max_impls]

    def resolve_receiver_impls(
        self,
        *,
        file_path: str,
        caller_name: str,
        caller_parent: str | None,
        caller_signature: str,
        receiver_name: str,
        method_name: str,
    ) -> list[tuple[str, str, str, str, str]]:
        """Resolve ``receiver.method(...)`` -> ``[(dst_id, edge_kind, framework, iface, impl)]``."""
        strip_fn: Callable[[str], str] = _disp_attr("_strip_generic", _strip_generic)
        extract_sig_fn: Callable[[str], str] = _disp_attr("_extract_sig_paren", _extract_sig_paren)
        parse_params_fn: Callable[[str, str], dict[str, str]] = _disp_attr(
            "_parse_typed_params", _parse_typed_params
        )

        clean_recv = receiver_name.strip().lstrip("$*&")
        for prefix in ("this.", "self.", "$this->"):
            if clean_recv.startswith(prefix):
                clean_recv = clean_recv[len(prefix) :]
        recv_leaf = clean_recv.rsplit(".", 1)[-1]

        target_type = ""
        explicit_di_fw = ""

        # Check FastAPI Depends binding directly on caller param.
        dep = self.depends_bindings.get((caller_name, recv_leaf))
        if dep is not None:
            _prov, target_cls = dep
            target_type = target_cls
            explicit_di_fw = "fastapi"

        if not target_type:
            target_type = self.param_types.get((file_path, caller_name, recv_leaf), "")
        if not target_type and caller_signature:
            sig_params = parse_params_fn(extract_sig_fn(caller_signature), "")
            if recv_leaf in sig_params:
                target_type = sig_params[recv_leaf]
        if not target_type and caller_parent:
            target_type = self.field_types.get((caller_parent, recv_leaf), "")
        if not target_type and recv_leaf in self.impls_by_interface:
            target_type = recv_leaf

        if not target_type:
            return []

        results: list[tuple[str, str, str, str, str]] = []
        seen_dst: set[str] = set()
        for impl_name, edge_kind, fw in self._candidate_impls(target_type):
            if explicit_di_fw:
                edge_kind = "di_injection"
                fw = explicit_di_fw
            for dst_id in self.methods_by_class.get((impl_name, method_name), ()):
                if dst_id in self.abstract_symbol_ids or dst_id in seen_dst:
                    continue
                seen_dst.add(dst_id)
                results.append((dst_id, edge_kind, fw, strip_fn(target_type), impl_name))
                if len(results) >= self.max_impls:
                    return results
        return results

    def _resolve_all_edges(
        self,
        symbols: dict[str, Any],
        node_ids: set[str],
        sym_rel_paths: dict[str, str],
        sym_langs: dict[str, str],
        file_lines_cache: dict[str, list[str]],
        raw_out_edges: dict[str, list[Any]],
    ) -> None:
        call_re = re.compile(
            r"\b(?:this\.|self\.|\$this->)?([A-Za-z_]\w*)\s*(?:\.|->)\s*([A-Za-z_]\w*)\s*\("
        )
        seen_pair: set[tuple[str, str]] = set()

        for src_id in sorted(node_ids):
            sym = symbols.get(src_id)
            if sym is None:
                continue
            rel = sym_rel_paths.get(src_id, "")
            if not rel:
                continue
            lines = file_lines_cache.get(rel, [])
            if not lines:
                continue
            caller_name = str(getattr(sym, "name", "") or "")
            caller_parent = getattr(sym, "parent_name", None)
            caller_sig = str(getattr(sym, "signature", "") or "")
            ls = max(1, int(getattr(sym, "line_start", 1) or 1))
            le = min(len(lines), max(ls, int(getattr(sym, "line_end", ls) or ls)))
            body = "\n".join(lines[ls - 1 : le])

            # 1) FastAPI Depends(factory) edge so factory -> caller dependency is visible.
            for (fn_name, _pname), (prov_leaf, _target_cls) in self.depends_bindings.items():
                if fn_name != caller_name:
                    continue
                for prov_id in self.functions_by_name.get(prov_leaf, ()):
                    if prov_id != src_id and (src_id, prov_id) not in seen_pair:
                        seen_pair.add((src_id, prov_id))
                        self.edges_by_src[src_id].append(
                            DispatchEdge(
                                src_id=src_id,
                                dst_id=prov_id,
                                edge_kind="di_injection",
                                line=ls,
                                confidence=0.88,
                                interface_name=prov_leaf,
                                impl_name=prov_leaf,
                                method_name=prov_leaf,
                                framework="fastapi",
                                detail=f"Depends({prov_leaf})",
                            )
                        )

            # 2) Expand existing abstract/interface edges from CallSupergraph to concrete impls.
            for edge in raw_out_edges.get(src_id, ()):
                dst_id = str(getattr(edge, "dst_id", "") or "")
                dst_sym = symbols.get(dst_id)
                if dst_sym is None:
                    continue
                dst_parent = str(getattr(dst_sym, "parent_name", "") or "")
                dst_method = str(getattr(dst_sym, "name", "") or "")
                if not dst_parent:
                    continue
                if (
                    dst_parent not in self.impls_by_interface
                    and dst_parent not in self.interface_names
                ):
                    continue
                if (
                    dst_id not in self.abstract_symbol_ids
                    and dst_parent not in self.interface_names
                ):
                    continue
                eline = int(getattr(edge, "line", ls) or ls)
                for impl_name, ekind, fw in self._candidate_impls(dst_parent):
                    for impl_sid in self.methods_by_class.get((impl_name, dst_method), ()):
                        if impl_sid == src_id or impl_sid in self.abstract_symbol_ids:
                            continue
                        if (src_id, impl_sid) in seen_pair:
                            continue
                        seen_pair.add((src_id, impl_sid))
                        self.edges_by_src[src_id].append(
                            DispatchEdge(
                                src_id=src_id,
                                dst_id=impl_sid,
                                edge_kind=ekind,
                                line=eline,
                                confidence=0.85 if ekind == "di_injection" else 0.8,
                                interface_name=dst_parent,
                                impl_name=impl_name,
                                method_name=dst_method,
                                framework=fw,
                                detail=f"{dst_parent}.{dst_method} -> {impl_name}.{dst_method}",
                            )
                        )

            # 3) Resolve receiver.method(...) calls using DI/inheritance/Go interface maps.
            for m in call_re.finditer(body):
                recv_name, method_name = m.group(1), m.group(2)
                abs_line = ls + body[: m.start()].count("\n")
                resolved = self.resolve_receiver_impls(
                    file_path=rel,
                    caller_name=caller_name,
                    caller_parent=caller_parent,
                    caller_signature=caller_sig,
                    receiver_name=recv_name,
                    method_name=method_name,
                )
                for dst_id, ekind, fw, iface, impl in resolved:
                    if dst_id == src_id or (src_id, dst_id) in seen_pair:
                        continue
                    seen_pair.add((src_id, dst_id))
                    self.edges_by_src[src_id].append(
                        DispatchEdge(
                            src_id=src_id,
                            dst_id=dst_id,
                            edge_kind=ekind,
                            line=abs_line,
                            confidence=0.85 if ekind == "di_injection" else 0.8,
                            interface_name=iface,
                            impl_name=impl,
                            method_name=method_name,
                            framework=fw,
                            detail=f"{iface}.{method_name} -> {impl}.{method_name}",
                        )
                    )
