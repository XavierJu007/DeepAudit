"""Polymorphic, DI, middleware, event, and framework bridge resolution mixin."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict, deque
from collections.abc import Sequence

from ..call_chain_bridges import (
    apply_cross_service_bridges,
    apply_go_bridges,
    apply_java_bridges,
    apply_node_php_bridges,
    apply_python_bridges,
)
from . import _cc_attr
from .models import (
    _AXUM_ROUTE_CALL_RE,
    _AXUM_VERB_HANDLER_RE,
    _C_FNPTR_ASSIGN_RE,
    _C_FNPTR_INIT_RE,
    _C_HEADER_EXTS,
    _CPP_CLASS_RE,
    _CS_ATTR_STRIP_RE,
    _CS_CLASS_RE,
    _CS_CTOR_ASSIGN_RE,
    _CS_CTRL_ATTR_RE,
    _CS_FIELD_RE,
    _CS_NAMESPACE_RE,
    _CS_PRIMARY_CTOR_RE,
    _CS_ROUTE_ATTR_RE,
    _CS_SKIP_BASES,
    _EVENT_EMIT_RE,
    _EVENT_LISTEN_RE,
    _GO_IFACE_METHOD_RE,
    _GO_RECV_RE,
    _GO_STRUCT_FIELD_RE,
    _JS_CALL_RE,
    _JS_THEN_RE,
    _JS_TIMER_RE,
    _JVM_ASYNC_METHOD_REF_RE,
    _JVM_AUTOWIRED_RE,
    _JVM_CLASS_RE,
    _JVM_CTOR_ASSIGN_RE,
    _JVM_FIELD_RE,
    _LARAVEL_MW_RE,
    _LARAVEL_ROUTE_RE,
    _NEST_MW_RE,
    _NEST_ROUTE_RE,
    _NEXT_APP_ROUTE_RE,
    _NEXT_PAGES_API_RE,
    _PHP_CLASS_RE,
    _PHP_PARAM_TYPE_RE,
    _PHP_PROP_RE,
    _PHP_THIS_ASSIGN_RE,
    _PHP_WEB_SOURCE_RE,
    _PY_CLASS_RE,
    _PY_DEPENDS_RE,
    _PY_PARAM_TYPE_RE,
    _PY_SELF_ASSIGN_RE,
    _PY_VAR_NEW_RE,
    _RUST_IMPL_TRAIT_RE,
    _RUST_LET_ANN_RE,
    _RUST_LET_INIT_RE,
    _RUST_PARAM_RE,
    _RUST_ROUTE_ATTR_RE,
    _RUST_STRUCT_FIELD_RE,
    _SKIP_JS_CB_CALLEES,
    _SPRING_EVENT_ANN_RE,
    _SPRING_FILTER_BASE_RE,
    _SPRING_PUB_NEW_RE,
    _SPRING_PUB_VAR_RE,
    _SPRING_ROUTE_DECORATOR_RE,
    _TS_CLASS_RE,
    _TS_FIELD_RE,
    _TS_ROUTE_ARGS_RE,
    _TS_THIS_NEW_RE,
    _TS_USE_MW_RE,
    _TS_VAR_NEW_RE,
    GENERIC_UTILITY_NAMES,
    SupergraphEdge,
    _CallSupergraphHostMixin,
    _extract_balanced_call_args,
    _parse_py_bases,
    _split_top_level_commas,
    _split_type_list,
    _strip_generics,
    _strip_php_type,
    _strip_rust_path,
    _strip_rust_type,
    _SymbolNode,
)


class _BridgeResolverMixin(_CallSupergraphHostMixin):
    """Mixin providing CHA, DI, middleware, event, and bridge edge construction."""

    def _build_polymorphic_edges(self, *, max_impls_per_interface: int) -> None:
        _parse_py_bases_fn = _cc_attr('_parse_py_bases', _parse_py_bases)
        _split_type_list_fn = _cc_attr('_split_type_list', _split_type_list)
        _strip_generics_fn = _cc_attr('_strip_generics', _strip_generics)
        direct_subclasses: dict[str, set[str]] = defaultdict(set)
        interface_methods: dict[str, set[str]] = {}

        # Pre-index C# namespaces (both file-scoped and block-scoped) for type disambiguation.
        for sym in self.symbols.values():
            if sym.language == "csharp" and sym.file_path not in self._cs_namespaces:
                lines = self._read_lines(sym.file_path)
                if lines and (ns_m := _CS_NAMESPACE_RE.search("\n".join(lines))):
                    self._cs_namespaces[sym.file_path] = ns_m.group(1)

        # 1. Explicit inheritance / implements across Python, TS/JS, Java/Kotlin, C#.
        for cid, node in self.symbols.items():
            if node.kind not in {"class", "interface", "struct"}:
                continue
            header = node.signature
            if node.language == "go" and node.kind == "interface":
                lines = self._read_lines(node.file_path)
                req_methods: set[str] = {
                    m for m in self.methods_by_class.get(cid, {}) if m not in GENERIC_UTILITY_NAMES
                }
                for ln in range(node.line_start + 1, min(len(lines), node.line_end) + 1):
                    line_txt = lines[ln - 1].strip()
                    if line_txt.startswith(("}", "//", "/*")):
                        continue
                    if m := _GO_IFACE_METHOD_RE.match(line_txt):
                        mname = m.group(1)
                        if mname not in GENERIC_UTILITY_NAMES:
                            req_methods.add(mname)
                if req_methods:
                    interface_methods[cid] = req_methods
                continue

            base_names: list[str] = []
            if node.language == "python":
                if m := _PY_CLASS_RE.match(header):
                    base_names = _parse_py_bases_fn(m.group(2))
            elif node.language in {"typescript", "javascript"}:
                if m := _TS_CLASS_RE.search(header):
                    base_names.extend(_split_type_list_fn(m.group(2)))
                    base_names.extend(_split_type_list_fn(m.group(3)))
            elif node.language in {"java", "kotlin"}:
                if m := _JVM_CLASS_RE.search(header):
                    base_names.extend(_split_type_list_fn(m.group(2)))
                    base_names.extend(_split_type_list_fn(m.group(3)))
                    base_names.extend(_split_type_list_fn(m.group(4)))
            elif node.language == "csharp":
                if m := _CS_CLASS_RE.search(header):
                    for part in _split_top_level_commas(m.group(2)):
                        cleaned = _strip_generics_fn(part)
                        if (
                            cleaned
                            and cleaned not in _CS_SKIP_BASES
                            and re.match(r"^[A-Za-z_]\w*$", cleaned)
                        ):
                            base_names.append(cleaned)
            elif node.language in {"cpp", "c"}:
                if m := _CPP_CLASS_RE.search(header):
                    for part in m.group(2).split(","):
                        cleaned = re.sub(r"\b(?:public|protected|private|virtual)\b", "", part)
                        cleaned = cleaned.strip().rsplit("::", 1)[-1]
                        cleaned = _strip_generics_fn(cleaned)
                        if cleaned and re.match(r"^[A-Za-z_]\w*$", cleaned):
                            base_names.append(cleaned)
            elif node.language == "php":
                if m := _PHP_CLASS_RE.search(header):
                    for raw_list in (m.group(2), m.group(3)):
                        if not raw_list:
                            continue
                        for part in raw_list.split(","):
                            cleaned = _strip_php_type(part)
                            if cleaned and re.match(r"^[A-Za-z_]\w*$", cleaned):
                                base_names.append(cleaned)

            if not base_names:
                continue
            imported_files = {
                res for _, _, _, res in self.imports_by_file.get(node.file_path, ()) if res
            }
            node_ns = self._cs_namespaces.get(node.file_path) if node.language == "csharp" else None
            for base_name in base_names:
                candidates = self.classes_by_name.get(base_name, ())
                preferred = [
                    b
                    for b in candidates
                    if b != cid
                    and (
                        self.symbols[b].file_path == node.file_path
                        or self.symbols[b].file_path in imported_files
                        or (
                            node_ns
                            and self._cs_namespaces.get(self.symbols[b].file_path) == node_ns
                        )
                    )
                ]
                chosen = preferred or [
                    b for b in candidates if b != cid and self.symbols[b].family == node.family
                ]
                for base_id in chosen[:max_impls_per_interface]:
                    direct_subclasses[base_id].add(cid)

        # 2. Go structural interface satisfaction (method-set superset).
        if interface_methods:
            go_structs = [
                sid
                for sid, sym in self.symbols.items()
                if sym.language == "go" and sym.kind == "struct"
            ]
            struct_method_sets = {
                sid: {
                    name
                    for name in self.methods_by_class.get(sid, {})
                    if name not in GENERIC_UTILITY_NAMES
                }
                for sid in go_structs
            }
            for iface_id, req in interface_methods.items():
                matched = 0
                for struct_id in go_structs:
                    if struct_id == iface_id:
                        continue
                    if req.issubset(struct_method_sets[struct_id]):
                        direct_subclasses[iface_id].add(struct_id)
                        matched += 1
                        if matched >= max_impls_per_interface:
                            break

        # 2b. Rust `impl Trait for Struct`.
        for rel, sids in self.by_file.items():
            if not rel.endswith(".rs") or not sids:
                continue
            lines = self._read_lines(rel)
            if not lines:
                continue
            imported_files = {res for _, _, _, res in self.imports_by_file.get(rel, ()) if res}
            for m in _RUST_IMPL_TRAIT_RE.finditer("\n".join(lines)):
                trait_name = _strip_rust_path(m.group(1))
                struct_name = _strip_rust_path(m.group(2))
                if not trait_name or not struct_name:
                    continue
                trait_cands = [
                    cid
                    for cid in self.classes_by_name.get(trait_name, ())
                    if self.symbols[cid].language == "rust"
                ]
                pref_traits = [
                    cid
                    for cid in trait_cands
                    if self.symbols[cid].file_path == rel
                    or self.symbols[cid].file_path in imported_files
                ]
                struct_cands = [
                    cid
                    for cid in self.classes_by_name.get(struct_name, ())
                    if self.symbols[cid].language == "rust"
                ]
                pref_structs = [
                    cid
                    for cid in struct_cands
                    if self.symbols[cid].file_path == rel
                    or self.symbols[cid].file_path in imported_files
                ]
                for tid in (pref_traits or trait_cands)[:max_impls_per_interface]:
                    for sid in (pref_structs or struct_cands)[:max_impls_per_interface]:
                        if tid != sid:
                            direct_subclasses[tid].add(sid)

        # 3. Transitive closure + base.method -> concrete_impl.method edges.
        for base_id in list(direct_subclasses):
            visited: list[str] = []
            seen = {base_id}
            queue = deque(sorted(direct_subclasses[base_id]))
            while queue and len(visited) < max_impls_per_interface:
                sub_id = queue.popleft()
                if sub_id in seen:
                    continue
                seen.add(sub_id)
                visited.append(sub_id)
                for nested in sorted(direct_subclasses.get(sub_id, ())):
                    if nested not in seen:
                        queue.append(nested)
            self.class_impls[base_id] = visited
            base_node = self.symbols[base_id]
            base_methods = self.methods_by_class.get(base_id, {})
            for mname, base_mids in base_methods.items():
                if mname in GENERIC_UTILITY_NAMES:
                    continue
                for base_mid in base_mids:
                    added = 0
                    for sub_id in visited:
                        if added >= max_impls_per_interface:
                            break
                        sub_node = self.symbols[sub_id]
                        for sub_mid in self.methods_by_class.get(sub_id, {}).get(mname, ()):
                            sub_method = self.symbols[sub_mid]
                            if sub_method.is_declaration:
                                continue
                            if self._add_edge(
                                SupergraphEdge(
                                    src_id=base_mid,
                                    dst_id=sub_mid,
                                    edge_kind="polymorphic_impl",
                                    line=sub_method.line_start,
                                    confidence=0.85,
                                    detail=f"{base_node.name}.{mname} -> {sub_node.name}.{mname}",
                                )
                            ):
                                added += 1
                                if added >= max_impls_per_interface:
                                    break

        # 4. C/C++ header-to-source declaration -> definition binding & function-pointer bindings.
        include_users: dict[str, set[str]] = defaultdict(set)
        for src_file, imps in self.imports_by_file.items():
            for _, _, _, res in imps:
                if res and posixpath.splitext(res)[1].lower() in _C_HEADER_EXTS:
                    include_users[res].add(src_file)

        c_defs_by_key: dict[tuple[str, str], list[str]] = defaultdict(list)
        c_fn_names: dict[str, list[str]] = defaultdict(list)
        for sid, sym in self.symbols.items():
            if sym.family != "native" or sym.kind not in {"function", "method"}:
                continue
            if not sym.is_declaration:
                c_defs_by_key[(sym.name, sym.parent_name or "")].append(sid)
                if sym.name not in GENERIC_UTILITY_NAMES:
                    c_fn_names[sym.name].append(sid)

        for sid, sym in self.symbols.items():
            if (
                sym.family != "native"
                or not sym.is_declaration
                or sym.kind not in {"function", "method"}
            ):
                continue
            ext = posixpath.splitext(sym.file_path)[1].lower()
            if ext not in _C_HEADER_EXTS:
                continue
            header_stem = posixpath.splitext(sym.file_path)[0]
            users = include_users.get(sym.file_path, set())
            added = 0
            for def_id in c_defs_by_key.get((sym.name, sym.parent_name or ""), ()):
                def_node = self.symbols[def_id]
                if def_node.file_path == sym.file_path:
                    continue
                if posixpath.splitext(def_node.file_path)[0] == header_stem or (
                    def_node.file_path in users
                ):
                    if self._add_edge(
                        SupergraphEdge(
                            src_id=sid,
                            dst_id=def_id,
                            edge_kind="polymorphic_impl",
                            line=def_node.line_start,
                            confidence=0.92,
                            detail=f"header_impl:{sym.file_path}->{def_node.file_path}",
                        )
                    ):
                        added += 1
                        if added >= max_impls_per_interface:
                            break

        if c_fn_names:
            for rel, sids in self.by_file.items():
                if not sids or self.symbols[sids[0]].family != "native":
                    continue
                lines = self._read_lines(rel)
                if not lines:
                    continue
                source = "\n".join(lines)
                for m in _C_FNPTR_ASSIGN_RE.finditer(source):
                    var_name, field_name, fn_name = m.groups()
                    if field_name in GENERIC_UTILITY_NAMES or fn_name not in c_fn_names:
                        continue
                    for target_id in c_fn_names[fn_name][:4]:
                        if target_id not in self._c_fnptr_var_targets[(var_name, field_name)]:
                            self._c_fnptr_var_targets[(var_name, field_name)].append(target_id)
                        if target_id not in self._c_fnptr_targets[field_name]:
                            self._c_fnptr_targets[field_name].append(target_id)
                for m in _C_FNPTR_INIT_RE.finditer(source):
                    field_name, fn_name = m.groups()
                    if field_name in GENERIC_UTILITY_NAMES or fn_name not in c_fn_names:
                        continue
                    for target_id in c_fn_names[fn_name][:4]:
                        if target_id not in self._c_fnptr_targets[field_name]:
                            self._c_fnptr_targets[field_name].append(target_id)

    def _resolve_type_ids(self, file_path: str, type_name: str, lang_family: str) -> list[str]:
        clean = _strip_generics(type_name)
        candidates = self.classes_by_name.get(clean, ())
        if not candidates:
            return []
        imported_files = {res for _, _, _, res in self.imports_by_file.get(file_path, ()) if res}
        src_ns = self._cs_namespaces.get(file_path) if lang_family == "csharp" else None
        src_dir = posixpath.dirname(file_path)
        preferred = [
            cid
            for cid in candidates
            if self.symbols[cid].file_path == file_path
            or self.symbols[cid].file_path in imported_files
            or (
                self.symbols[cid].language == "go"
                and posixpath.dirname(self.symbols[cid].file_path) == src_dir
            )
            or (src_ns and self._cs_namespaces.get(self.symbols[cid].file_path) == src_ns)
        ]
        if preferred:
            return preferred[:4]
        return [cid for cid in candidates if self.symbols[cid].family == lang_family][:4]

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
        linked = False
        for tname in type_names:
            for cid in self._resolve_type_ids(caller_file, tname, lang_family):
                # Direct method on the declared type (interface/base or concrete).
                mids = self.methods_by_class.get(cid, {}).get(callee_name, ())
                if mids:
                    for mid in mids[:max_impls_per_interface]:
                        if self._add_edge(
                            SupergraphEdge(
                                src_id=caller_id,
                                dst_id=mid,
                                edge_kind="di_binding",
                                line=line,
                                confidence=0.88,
                                detail=f"{self.symbols[cid].name}.{callee_name}",
                            )
                        ):
                            linked = True
                    continue
                # Method defined only on a concrete subclass implementing the declared base.
                for sub_id in self.class_impls.get(cid, ())[:max_impls_per_interface]:
                    for sub_mid in self.methods_by_class.get(sub_id, {}).get(callee_name, ()):
                        if self._add_edge(
                            SupergraphEdge(
                                src_id=caller_id,
                                dst_id=sub_mid,
                                edge_kind="di_binding",
                                line=line,
                                confidence=0.75,
                                detail=f"{self.symbols[sub_id].name}.{callee_name}",
                            )
                        ):
                            linked = True
        return linked

    def _build_di_middleware_and_events(
        self,
        file_lang: dict[str, str],
        unresolved_edges: list[tuple[str, str, str, str | None, int]],
        *,
        max_impls_per_interface: int,
        resolved_qualified_edges: Sequence[tuple[str, str, str, str, int]] = (),
    ) -> None:
        _go_bridges_fn = _cc_attr('apply_go_bridges', apply_go_bridges)
        _py_bridges_fn = _cc_attr('apply_python_bridges', apply_python_bridges)
        _node_php_bridges_fn = _cc_attr('apply_node_php_bridges', apply_node_php_bridges)
        _java_bridges_fn = _cc_attr('apply_java_bridges', apply_java_bridges)
        _xs_bridges_fn = _cc_attr('apply_cross_service_bridges', apply_cross_service_bridges)
        self._max_impls_per_interface = max_impls_per_interface
        emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
        listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
        spring_emitters: dict[str, list[tuple[str, int]]] = defaultdict(list)
        spring_listeners: dict[str, list[tuple[str, int]]] = defaultdict(list)
        spring_async_ids: set[str] = set()
        spring_filter_mids: list[str] = []
        var_types: dict[tuple[str, str], list[str]] = defaultdict(
            list
        )  # (caller_symbol_id, var) -> types
        mw_by_file: dict[str, list[str]] = defaultdict(list)
        file_lines: dict[str, list[str]] = {}
        syms_by_file: dict[str, list[_SymbolNode]] = {}

        def record_field(scope_key: str, field_name: str, type_name: str) -> None:
            clean = _strip_generics(type_name)
            if (
                clean
                and clean in self.classes_by_name
                and clean not in self._di_field_types[scope_key, field_name]
            ):
                self._di_field_types[scope_key, field_name].append(clean)

        def record_var(sym_id: str, var_name: str, type_name: str) -> None:
            clean = _strip_generics(type_name)
            if clean and clean in self.classes_by_name and clean not in var_types[sym_id, var_name]:
                var_types[sym_id, var_name].append(clean)

        for rel, lang in file_lang.items():
            lines = self._read_lines(rel)
            if not lines:
                continue
            source = "\n".join(lines)
            sids = self.by_file.get(rel, ())
            file_lines[rel] = lines
            syms_by_file[rel] = [self.symbols[sid] for sid in sids]
            # Map class name -> class symbol_id for field assignments.
            local_classes = {
                self.symbols[sid].name: sid
                for sid in sids
                if self.symbols[sid].kind in {"class", "interface", "struct"}
            }

            # 1. Per-symbol param annotations, DI bindings, Depends/Security middleware.
            for sid in sids:
                sym = self.symbols[sid]
                if sym.kind in {"function", "method", "route"}:
                    if lang == "python":
                        # Function parameter type hints & Depends/Security.
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            sig_params = paren.group(1)
                            for pname, tname in _PY_PARAM_TYPE_RE.findall(sig_params):
                                record_var(sid, pname, tname)
                                if (
                                    sym.parent_name
                                    and sym.parent_name in local_classes
                                    and sym.name == "__init__"
                                ):
                                    record_field(local_classes[sym.parent_name], pname, tname)
                            for dep_target in _PY_DEPENDS_RE.findall(sig_params):
                                dep_name = dep_target.rsplit(".", 1)[-1]
                                self._link_middleware_target(sid, rel, dep_name, sym.line_start)
                        # Scan body for self.x = ..., local x = Cls(...), Depends(...) in body.
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        param_type_map: dict[str, str] = {}
                        for pname, tname in _PY_PARAM_TYPE_RE.findall(sym.signature):
                            param_type_map[pname] = _strip_generics(tname)
                        for offset, bline in enumerate(body_lines):
                            lineno = sym.line_start + offset
                            for m in _PY_SELF_ASSIGN_RE.finditer(bline):
                                fname, ann, ctor, rhs_var = m.groups()
                                inferred = (
                                    ann
                                    or ctor
                                    or (param_type_map.get(rhs_var or "") if rhs_var else None)
                                )
                                if inferred and sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], fname, inferred)
                            if var_m := _PY_VAR_NEW_RE.match(bline):
                                vname, ann, ctor = var_m.groups()
                                if ann:
                                    record_var(sid, vname, ann)
                                if ctor:
                                    record_var(sid, vname, ctor)
                            for dep_target in _PY_DEPENDS_RE.findall(bline):
                                self._link_middleware_target(
                                    sid, rel, dep_target.rsplit(".", 1)[-1], lineno
                                )
                    elif lang in {"typescript", "javascript"}:
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            sig_params = paren.group(1)
                            for pname, tname in _TS_FIELD_RE.findall(sig_params):
                                if sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], pname, tname)
                                record_var(sid, pname, tname)
                            for pname, tname in _PY_PARAM_TYPE_RE.findall(sig_params):
                                record_var(sid, pname, tname)
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        for bline in body_lines:
                            for fname, ctor in _TS_THIS_NEW_RE.findall(bline):
                                if sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], fname, ctor)
                            for vname, ann, ctor in _TS_VAR_NEW_RE.findall(bline):
                                if ann:
                                    record_var(sid, vname, ann)
                                record_var(sid, vname, ctor)
                    elif lang in {"java", "kotlin"}:
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            for part in paren.group(1).split(","):
                                toks = part.strip().split()
                                if len(toks) >= 2:
                                    record_var(sid, toks[-1].rstrip(")"), toks[-2])
                                    if (
                                        sym.parent_name in local_classes
                                        and sym.name == sym.parent_name
                                    ):
                                        record_field(
                                            local_classes[sym.parent_name],
                                            toks[-1].rstrip(")"),
                                            toks[-2],
                                        )
                    elif lang == "csharp":
                        cleaned_sig = _CS_ATTR_STRIP_RE.sub("", sym.signature)
                        if paren := re.search(r"\((.*)\)", cleaned_sig, re.S):
                            for part in _split_top_level_commas(paren.group(1)):
                                toks = part.split("=", 1)[0].strip().split()
                                if len(toks) >= 2:
                                    pname = toks[-1].rstrip(")")
                                    ptype = _strip_generics(toks[-2].rstrip("?"))
                                    record_var(sid, pname, ptype)
                                    if (
                                        sym.parent_name in local_classes
                                        and sym.name == sym.parent_name
                                    ):
                                        record_field(
                                            local_classes[sym.parent_name],
                                            pname,
                                            ptype,
                                        )
                    elif lang == "go":
                        if paren := re.search(
                            r"\bfunc\s*(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*\(([^)]*)\)|^\s*[A-Za-z_]\w*\s*\(([^)]*)\)",
                            sym.signature,
                        ):
                            sig_params = paren.group(1) or paren.group(2) or ""
                            for part in sig_params.split(","):
                                toks = part.strip().split()
                                if len(toks) >= 2:
                                    record_var(sid, toks[0], toks[-1].lstrip("*"))
                    elif lang == "php":
                        param_type_map = {}
                        if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                            for tname, pname in _PHP_PARAM_TYPE_RE.findall(paren.group(1)):
                                clean_t = _strip_php_type(tname)
                                param_type_map[pname] = clean_t
                                record_var(sid, pname, clean_t)
                                if sym.parent_name in local_classes and sym.name == "__construct":
                                    record_field(local_classes[sym.parent_name], pname, clean_t)
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        for bline in body_lines:
                            for fname, ctor, rhs_var in _PHP_THIS_ASSIGN_RE.findall(bline):
                                inferred = (
                                    _strip_php_type(ctor)
                                    if ctor
                                    else (param_type_map.get(rhs_var or "") if rhs_var else None)
                                )
                                if inferred and sym.parent_name in local_classes:
                                    record_field(local_classes[sym.parent_name], fname, inferred)
                    elif lang == "rust":
                        open_idx = sym.signature.find("(")
                        if open_idx >= 0:
                            sig_params = _extract_balanced_call_args(sym.signature, open_idx)
                            for part in _split_top_level_commas(sig_params):
                                if rust_pm := _RUST_PARAM_RE.match(part):
                                    pname, raw_t = rust_pm.groups()
                                    if pname != "self":
                                        record_var(sid, pname, _strip_rust_type(raw_t))
                        body_lines = lines[
                            max(0, sym.line_start - 1) : min(len(lines), sym.line_end)
                        ]
                        for bline in body_lines:
                            for vname, raw_t in _RUST_LET_ANN_RE.findall(bline):
                                record_var(sid, vname, _strip_rust_type(raw_t))
                            for vname, ctor in _RUST_LET_INIT_RE.findall(bline):
                                record_var(sid, vname, _strip_rust_path(ctor))

            # 2. Class-level field annotations (TS/JS, Java/Kotlin).
            if lang in {"typescript", "javascript"}:
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for fname, tname in _TS_FIELD_RE.findall(chunk):
                        record_field(cid, fname, tname)
                # Express router.use(mw) and route middleware args.
                for m in _TS_USE_MW_RE.finditer(source):
                    for raw_arg in m.group(1).split(","):
                        name = raw_arg.strip().rsplit(".", 1)[-1]
                        if (
                            re.match(r"^[A-Za-z_$][\w$]*$", name)
                            and name not in GENERIC_UTILITY_NAMES
                        ):
                            mw_by_file[rel].append(name)
                for m in _TS_ROUTE_ARGS_RE.finditer(source):
                    lineno = source.count("\n", 0, m.start()) + 1
                    args = [a.strip() for a in m.group(1).split(",") if a.strip()]
                    if not args:
                        continue
                    handler_tok = args[-1].split("(", 1)[0].strip().rsplit(".", 1)[-1]
                    route_id = (
                        self._find_preferred_symbol(rel, handler_tok)
                        if re.match(r"^[A-Za-z_$][\w$]*$", handler_tok)
                        else None
                    )
                    if route_id is not None:
                        self.symbols[route_id].is_entrypoint = True
                    else:
                        route_sym = self._enclosing_symbol(rel, lineno)
                        route_id = route_sym.symbol_id if route_sym else None
                    if route_id and len(args) >= 2:
                        for mw_arg in args[:-1]:
                            mw_name = mw_arg.split("(", 1)[0].strip().rsplit(".", 1)[-1]
                            if re.match(r"^[A-Za-z_$][\w$]*$", mw_name):
                                self._link_middleware_target(route_id, rel, mw_name, lineno)
                # NestJS @Controller / @Get|@Post|... + @UseGuards/@UseInterceptors/@UsePipes
                is_nest_app_route = bool(_NEXT_APP_ROUTE_RE.search(rel))
                is_nest_pages_api = bool(_NEXT_PAGES_API_RE.search(rel))
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    c_dec_blob = " ".join(str(d) for d in cnode.decorators)
                    c_header = "\n".join(
                        lines[max(0, cnode.line_start - 3) : min(len(lines), cnode.line_start + 1)]
                    )
                    class_mws: list[str] = []
                    for mw_match in _NEST_MW_RE.finditer(c_dec_blob + "\n" + c_header):
                        for raw_mw in mw_match.group(1).split(","):
                            tok = raw_mw.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
                            if re.match(r"^[A-Za-z_$][\w$]*$", tok):
                                class_mws.append(tok)
                    for mlist in self.methods_by_class.get(cid, {}).values():
                        for mid in mlist:
                            msym = self.symbols[mid]
                            m_blob = (
                                " ".join(str(d) for d in msym.decorators)
                                + "\n"
                                + "\n".join(
                                    lines[
                                        max(0, msym.line_start - 3) : min(
                                            len(lines), msym.line_start
                                        )
                                    ]
                                )
                            )
                            if _NEST_ROUTE_RE.search(m_blob):
                                msym.is_entrypoint = True
                                all_mws = list(class_mws)
                                for mw_match in _NEST_MW_RE.finditer(m_blob):
                                    for raw_mw in mw_match.group(1).split(","):
                                        tok = (
                                            raw_mw.strip()
                                            .split("(", 1)[0]
                                            .strip()
                                            .rsplit(".", 1)[-1]
                                        )
                                        if re.match(r"^[A-Za-z_$][\w$]*$", tok):
                                            all_mws.append(tok)
                                for mw_name in dict.fromkeys(all_mws):
                                    self._link_middleware_target(mid, rel, mw_name, msym.line_start)
                if is_nest_app_route or is_nest_pages_api:
                    allowed_names = (
                        {"GET", "POST", "PUT", "PATCH", "DELETE"}
                        if is_nest_app_route
                        else {"handler", "default"}
                    )
                    for sid in sids:
                        sym = self.symbols[sid]
                        if sym.kind in {"function", "method"} and sym.name in allowed_names:
                            sym.is_entrypoint = True
            elif lang in {"java", "kotlin"}:
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for tname, fname in _JVM_AUTOWIRED_RE.findall(chunk):
                        record_field(cid, fname, tname)
                    for tname, fname in _JVM_FIELD_RE.findall(chunk):
                        record_field(cid, fname, tname)
                    # Constructor injection when field name differs from parameter name.
                    for ctor_id in self.methods_by_class.get(cid, {}).get(cnode.name, ()):
                        csym = self.symbols[ctor_id]
                        if paren := re.search(r"\((.*)\)", csym.signature, re.S):
                            param_types: dict[str, str] = {}
                            for part in paren.group(1).split(","):
                                toks = part.strip().split()
                                if len(toks) >= 2:
                                    param_types[toks[-1].rstrip(")")] = toks[-2]
                            body_chunk = "\n".join(
                                lines[max(0, csym.line_start - 1) : min(len(lines), csym.line_end)]
                            )
                            for fname, pname in _JVM_CTOR_ASSIGN_RE.findall(body_chunk):
                                if pname in param_types:
                                    record_field(cid, fname, param_types[pname])
            elif lang == "csharp":
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    c_blob = " ".join(str(d) for d in cnode.decorators) + "\n" + cnode.signature
                    if _CS_CTRL_ATTR_RE.search(c_blob):
                        cnode.is_entrypoint = True
                    # C# 12 primary constructor parameters bind directly as DI dependencies.
                    if pc_m := _CS_PRIMARY_CTOR_RE.search(cnode.signature):
                        for part in _split_top_level_commas(pc_m.group(1)):
                            toks = part.split("=", 1)[0].strip().split()
                            if len(toks) >= 2:
                                record_field(
                                    cid,
                                    toks[-1].rstrip(")"),
                                    _strip_generics(toks[-2].rstrip("?")),
                                )
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for tname, fname in _CS_FIELD_RE.findall(chunk):
                        record_field(cid, fname, tname)
                    for ctor_id in self.methods_by_class.get(cid, {}).get(cnode.name, ()):
                        csym = self.symbols[ctor_id]
                        cleaned_csig = _CS_ATTR_STRIP_RE.sub("", csym.signature)
                        if paren := re.search(r"\((.*)\)", cleaned_csig, re.S):
                            param_types = {}
                            for part in _split_top_level_commas(paren.group(1)):
                                toks = part.split("=", 1)[0].strip().split()
                                if len(toks) >= 2:
                                    param_types[toks[-1].rstrip(")")] = _strip_generics(
                                        toks[-2].rstrip("?")
                                    )
                            body_chunk = "\n".join(
                                lines[max(0, csym.line_start - 1) : min(len(lines), csym.line_end)]
                            )
                            for fname, pname in _CS_CTOR_ASSIGN_RE.findall(body_chunk):
                                if pname in param_types:
                                    record_field(cid, fname, param_types[pname])
                    for mlist in self.methods_by_class.get(cid, {}).values():
                        for mid in mlist:
                            msym = self.symbols[mid]
                            m_blob = (
                                " ".join(str(d) for d in msym.decorators) + "\n" + msym.signature
                            )
                            if _CS_ROUTE_ATTR_RE.search(m_blob):
                                msym.is_entrypoint = True
            elif lang == "go":
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    if cnode.kind != "struct":
                        continue
                    for bline in lines[
                        max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)
                    ]:
                        if go_fm := _GO_STRUCT_FIELD_RE.match(bline):
                            fname, ftype = go_fm.groups()
                            if fname not in {"type", "struct", "func"}:
                                record_field(cid, fname, ftype)
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.kind in {"method", "function"}:
                        if rm := re.search(
                            r"\(\s*([A-Za-z_]\w*)\s+\*?([A-Za-z_]\w*)\s*\)", sym.signature
                        ):
                            record_var(sid, rm.group(1), rm.group(2))
            elif lang == "php":
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    chunk = "\n".join(
                        lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]
                    )
                    for tname, fname in _PHP_PROP_RE.findall(chunk):
                        record_field(cid, fname, _strip_php_type(tname))
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.kind in {"function", "method"} and not sym.is_entrypoint:
                        body_txt = "\n".join(
                            lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)]
                        )
                        if _PHP_WEB_SOURCE_RE.search(body_txt):
                            sym.is_entrypoint = True
            elif lang == "rust":
                for _cname, cid in local_classes.items():
                    cnode = self.symbols[cid]
                    if cnode.kind != "struct":
                        continue
                    for bline in lines[
                        max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)
                    ]:
                        if rust_fm := _RUST_STRUCT_FIELD_RE.match(bline):
                            fname, raw_t = rust_fm.groups()
                            record_field(cid, fname, _strip_rust_type(raw_t))
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.kind in {"function", "method"}:
                        dec_blob = " ".join(str(d) for d in sym.decorators) + "\n" + "\n".join(
                            lines[max(0, sym.line_start - 4) : max(0, sym.line_start - 1)]
                        )
                        if _RUST_ROUTE_ATTR_RE.search(dec_blob):
                            sym.is_entrypoint = True
                for rm in _AXUM_ROUTE_CALL_RE.finditer(source):
                    lineno = source.count("\n", 0, rm.start()) + 1
                    args_text = _extract_balanced_call_args(source, rm.end() - 1)
                    encl = self._enclosing_symbol(rel, lineno)
                    for hm in _AXUM_VERB_HANDLER_RE.finditer(args_text):
                        handler_ref = hm.group(1)
                        dst_id = self._resolve_rust_handler_ref(rel, handler_ref)
                        if dst_id is not None:
                            self.symbols[dst_id].is_entrypoint = True
                            if encl is not None and encl.symbol_id != dst_id:
                                self._add_edge(
                                    SupergraphEdge(
                                        src_id=encl.symbol_id,
                                        dst_id=dst_id,
                                        edge_kind="direct",
                                        line=lineno,
                                        confidence=0.92,
                                        detail=f"axum_route:{handler_ref}",
                                    )
                                )

            # Link file-level middleware to routes in same file.
            if mw_by_file.get(rel):
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.is_entrypoint or sym.kind == "route":
                        for mw_name in mw_by_file[rel]:
                            self._link_middleware_target(sid, rel, mw_name, sym.line_start)

            # 3. Literal event bus emit/subscribe pairs + async/callback/framework middleware.
            for lineno, line_text in enumerate(lines, 1):
                for m in _EVENT_EMIT_RE.finditer(line_text):
                    topic = m.group(1).strip()
                    caller = self._enclosing_symbol(rel, lineno)
                    if topic and caller:
                        emitters[topic].append((caller.symbol_id, lineno))
                for m in _EVENT_LISTEN_RE.finditer(line_text):
                    topic = m.group(1).strip()
                    cb = m.group(2)
                    if not topic:
                        continue
                    target_sid = None
                    if cb:
                        cb_name = cb.rsplit(".", 1)[-1]
                        target_sid = self._find_preferred_symbol(rel, cb_name)
                    if target_sid is None:
                        encl = self._enclosing_symbol(rel, lineno)
                        target_sid = encl.symbol_id if encl else None
                    if target_sid:
                        listeners[topic].append((target_sid, lineno))

                # 3a. JS/TS promises, timers, and callback identifiers passed to helpers
                if lang in {"javascript", "typescript"}:
                    caller = self._enclosing_symbol(rel, lineno)
                    if caller is not None:
                        for m in _JS_THEN_RE.finditer(line_text):
                            cb_name = m.group(1).rsplit(".", 1)[-1]
                            if cb_name in GENERIC_UTILITY_NAMES or cb_name in {"function", "async"}:
                                continue
                            dst_id = self._find_preferred_symbol(rel, cb_name)
                            if (
                                dst_id
                                and dst_id != caller.symbol_id
                                and self.symbols[dst_id].kind in {"function", "method"}
                            ):
                                self._upgrade_or_add_edge(
                                    caller.symbol_id,
                                    dst_id,
                                    "callback",
                                    lineno,
                                    confidence=0.85,
                                    detail=f"promise_cb:{cb_name}",
                                )
                        for m in _JS_TIMER_RE.finditer(line_text):
                            cb_name = m.group(1).rsplit(".", 1)[-1]
                            if cb_name in GENERIC_UTILITY_NAMES or cb_name in {"function", "async"}:
                                continue
                            dst_id = self._find_preferred_symbol(rel, cb_name)
                            if (
                                dst_id
                                and dst_id != caller.symbol_id
                                and self.symbols[dst_id].kind in {"function", "method"}
                            ):
                                self._upgrade_or_add_edge(
                                    caller.symbol_id,
                                    dst_id,
                                    "async_task",
                                    lineno,
                                    confidence=0.85,
                                    detail=f"js_timer:{cb_name}",
                                )
                        imported_js = {
                            res for _, _, _, res in self.imports_by_file.get(rel, ()) if res
                        }
                        for m in _JS_CALL_RE.finditer(line_text):
                            callee_bare = m.group(1).rsplit(".", 1)[-1]
                            if callee_bare in _SKIP_JS_CB_CALLEES:
                                continue
                            for raw_arg in m.group(2).split(","):
                                arg_tok = raw_arg.strip()
                                if (
                                    not re.match(r"^[A-Za-z_$][\w$]*$", arg_tok)
                                    or arg_tok in GENERIC_UTILITY_NAMES
                                    or arg_tok in {"req", "res", "next", "err", "error", "data"}
                                ):
                                    continue
                                for cand in self.by_name.get(arg_tok, ()):
                                    csym = self.symbols[cand]
                                    if (
                                        cand != caller.symbol_id
                                        and csym.kind in {"function", "method"}
                                        and csym.family == caller.family
                                        and (csym.file_path == rel or csym.file_path in imported_js)
                                    ):
                                        self._upgrade_or_add_edge(
                                            caller.symbol_id,
                                            cand,
                                            "callback",
                                            lineno,
                                            confidence=0.72,
                                            detail=f"callback:{arg_tok}",
                                        )
                                        break

                # 3d. Java/Kotlin Spring publishEvent(...) & CompletableFuture/executor async refs
                elif lang in {"java", "kotlin"}:
                    for m in _SPRING_PUB_NEW_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is not None:
                            spring_emitters[m.group(1)].append((caller.symbol_id, lineno))
                    for m in _SPRING_PUB_VAR_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is not None:
                            for tname in var_types.get((caller.symbol_id, m.group(1)), ()):
                                spring_emitters[tname].append((caller.symbol_id, lineno))
                    for m in _JVM_ASYNC_METHOD_REF_RE.finditer(line_text):
                        caller = self._enclosing_symbol(rel, lineno)
                        if caller is None:
                            continue
                        target_owner, method_name = m.groups()
                        jvm_dst_id: str | None = None
                        if target_owner == "this" and caller.parent_name:
                            owner_cid = local_classes.get(caller.parent_name)
                            if owner_cid:
                                mids = self.methods_by_class.get(owner_cid, {}).get(method_name, ())
                                jvm_dst_id = mids[0] if mids else None
                        if jvm_dst_id is None:
                            owner_types = var_types.get((caller.symbol_id, target_owner), [])
                            if not owner_types and caller.parent_name in local_classes:
                                owner_types = list(
                                    self._di_field_types.get(
                                        (local_classes[caller.parent_name], target_owner), ()
                                    )
                                )
                            if not owner_types and target_owner in self.classes_by_name:
                                owner_types = [target_owner]
                            for ot in owner_types:
                                for tid in self._resolve_type_ids(rel, ot, caller.family):
                                    mids = self.methods_by_class.get(tid, {}).get(method_name, ())
                                    if mids:
                                        jvm_dst_id = mids[0]
                                        break
                                if jvm_dst_id:
                                    break
                        if jvm_dst_id is None:
                            jvm_dst_id = self._find_preferred_symbol(rel, method_name)
                        if jvm_dst_id and jvm_dst_id != caller.symbol_id:
                            self._upgrade_or_add_edge(
                                caller.symbol_id,
                                jvm_dst_id,
                                "async_task",
                                lineno,
                                confidence=0.88,
                                detail=f"jvm_async:{target_owner}::{method_name}",
                            )

            # 3e. File-level framework middleware & Spring @Async / @EventListener discovery.
            if lang == "php" and "Route::" in source:
                for rm in _LARAVEL_ROUTE_RE.finditer(source):
                    stmt = rm.group(1)
                    lineno = source.count("\n", 0, rm.start()) + 1
                    route_id = None
                    if arr_m := re.search(
                        r"\[\s*\\?([A-Za-z_\\][\w\\]*)::class\s*,\s*['\"]([A-Za-z_]\w*)['\"]\s*\]",
                        stmt,
                    ):
                        ctrl_name = _strip_php_type(arr_m.group(1))
                        meth_name = arr_m.group(2)
                        for cid in self.classes_by_name.get(ctrl_name, ()):
                            mids = self.methods_by_class.get(cid, {}).get(meth_name, ())
                            if mids:
                                route_id = mids[0]
                                break
                    elif str_m := re.search(r"['\"]([A-Za-z_\\][\w\\]*)@([A-Za-z_]\w*)['\"]", stmt):
                        ctrl_name = _strip_php_type(str_m.group(1))
                        meth_name = str_m.group(2)
                        for cid in self.classes_by_name.get(ctrl_name, ()):
                            mids = self.methods_by_class.get(cid, {}).get(meth_name, ())
                            if mids:
                                route_id = mids[0]
                                break
                    if route_id is not None:
                        self.symbols[route_id].is_entrypoint = True
                        for mw_m in _LARAVEL_MW_RE.finditer(stmt):
                            for raw_mw in re.findall(
                                r"['\"]([A-Za-z_][\w.:-]*)['\"]", mw_m.group(1)
                            ):
                                mw_tok = raw_mw.split(":", 1)[0].rsplit(".", 1)[-1]
                                if mw_tok:
                                    self._link_middleware_target(route_id, rel, mw_tok, lineno)

            elif lang in {"java", "kotlin"}:
                for sid in sids:
                    sym = self.symbols[sid]
                    if sym.kind in {"class", "interface"}:
                        if _SPRING_FILTER_BASE_RE.search(sym.signature):
                            for mname in ("preHandle", "doFilterInternal", "doFilter"):
                                spring_filter_mids.extend(
                                    self.methods_by_class.get(sid, {}).get(mname, ())
                                )
                    elif sym.kind in {"method", "function"}:
                        dec_blob = " ".join(str(d) for d in sym.decorators) + "\n" + sym.signature
                        if _SPRING_ROUTE_DECORATOR_RE.search(dec_blob):
                            sym.is_entrypoint = True
                        if "@Async" in dec_blob:
                            spring_async_ids.add(sid)
                        ev_m = _SPRING_EVENT_ANN_RE.search(dec_blob)
                        if ev_m:
                            ev_type = ev_m.group(1)
                            if not ev_type:
                                if paren := re.search(
                                    r"\(([^)]*)\)",
                                    re.sub(r"@[A-Za-z_]\w*\s*\([^)]*\)", "", sym.signature),
                                ):
                                    first_param = paren.group(1).split(",", 1)[0].strip().split()
                                    if first_param:
                                        ev_type = _strip_generics(first_param[0])
                            if ev_type and re.match(r"^[A-Z][A-Za-z0-9_]*$", ev_type):
                                spring_listeners[ev_type].append((sid, sym.line_start))

        # Wire literal event_topic edges.
        for topic, emits in emitters.items():
            subs = listeners.get(topic)
            if not subs:
                continue
            for src_id, lineno in emits:
                for dst_id, _ in subs[:max_impls_per_interface]:
                    self._add_edge(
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
                    self._add_edge(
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
                for edge in list(self.in_edges.get(async_id, ())):
                    if edge.edge_kind == "direct":
                        self._upgrade_or_add_edge(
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
                for sid, sym in self.symbols.items()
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
                ep_sym = self.symbols[ep_id]
                for mw_id in spring_filter_mids[:8]:
                    if ep_id != mw_id and self._add_edge(
                        SupergraphEdge(
                            src_id=ep_id,
                            dst_id=mw_id,
                            edge_kind="middleware",
                            line=ep_sym.line_start,
                            confidence=0.82,
                            detail=f"spring_filter:{self.symbols[mw_id].qualified_name}",
                        )
                    ):
                        self._route_middleware[ep_id].append(mw_id)

        # Delegate TS/Node & PHP enterprise bridges before DI unresolved-edge wiring
        # so NestJS constructor/@Inject field bindings participate in DI resolution.
        _node_php_bridges_fn(self, file_lines=file_lines, syms_by_file=syms_by_file)

        # Wire C/C++ function-pointer calls to bound target functions.
        if self._c_fnptr_targets:
            for caller_id, _caller_file, callee_name, qualifier, line in unresolved_edges:
                caller = self.symbols[caller_id]
                if caller.family != "native" or callee_name in GENERIC_UTILITY_NAMES:
                    continue
                targets: list[str] = []
                if qualifier:
                    q_var = qualifier.split(".", 1)[0].split("->", 1)[0].strip()
                    targets.extend(self._c_fnptr_var_targets.get((q_var, callee_name), ()))
                if not targets:
                    targets.extend(self._c_fnptr_targets.get(callee_name, ()))
                for dst_id in targets[:max_impls_per_interface]:
                    self._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=dst_id,
                            edge_kind="polymorphic_impl",
                            line=line,
                            confidence=0.8,
                            detail=f"fnptr:{callee_name}",
                        )
                    )

        def infer_qualifier_types(
            caller_id: str, caller_file: str, qualifier: str
        ) -> tuple[str | None, list[str]]:
            caller = self.symbols[caller_id]
            clean_qual = qualifier.strip()
            inferred: list[str] = []
            field_name: str | None = None

            def _owner_cids() -> list[str]:
                if not caller.parent_name:
                    return []
                same_file = [
                    cid
                    for cid in self.classes_by_name.get(caller.parent_name, ())
                    if self.symbols[cid].file_path == caller_file
                ]
                return same_file or self._resolve_type_ids(
                    caller_file, caller.parent_name, caller.family
                )

            # self.foo / this.foo
            if clean_qual.startswith(("self.", "this.")):
                field_name = clean_qual.split(".", 1)[1].split(".", 1)[0]
                for cid in _owner_cids():
                    inferred.extend(self._di_field_types.get((cid, field_name), ()))
            # $this->foo / this->foo (PHP)
            elif clean_qual.startswith(("$this->", "this->")):
                field_name = clean_qual.split("->", 1)[1].split("->", 1)[0]
                for cid in _owner_cids():
                    inferred.extend(self._di_field_types.get((cid, field_name), ()))
            elif "." not in clean_qual and "->" not in clean_qual:
                var_name = (
                    clean_qual[1:]
                    if caller.language == "php" and clean_qual.startswith("$")
                    else clean_qual
                )
                field_name = var_name
                inferred.extend(var_types.get((caller_id, var_name), ()))
                for cid in _owner_cids():
                    inferred.extend(self._di_field_types.get((cid, var_name), ()))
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
                    for tid in self._resolve_type_ids(caller_file, ot, caller.family):
                        inferred.extend(self._di_field_types.get((tid, field_name), ()))
            return field_name, inferred

        # Wire unresolved calls via field / constructor / var DI types.
        for caller_id, caller_file, callee_name, qualifier, line in unresolved_edges:
            if not qualifier:
                continue
            caller = self.symbols[caller_id]
            if caller.language == "rust":
                rust_dst = self._resolve_rust_module_target(caller_file, qualifier, callee_name)
                if rust_dst is not None and rust_dst != caller_id:
                    self._add_edge(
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
            _field_name, inferred_types = infer_qualifier_types(caller_id, caller_file, qualifier)
            if inferred_types:
                self._link_member_call(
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
            field_name, inferred_types = infer_qualifier_types(caller_id, caller_file, qualifier)
            if not inferred_types or not field_name:
                continue
            for edge in self.out_edges.get(caller_id, ()):
                if edge.dst_id == dst_id and edge.line == line and edge.edge_kind == "direct":
                    edge.edge_kind = "di_binding"
                    edge.detail = f"di:{field_name}->{','.join(inferred_types[:2])}"
            for edge in self.in_edges.get(dst_id, ()):
                if edge.src_id == caller_id and edge.line == line and edge.edge_kind == "direct":
                    edge.edge_kind = "di_binding"
                    edge.detail = f"di:{field_name}->{','.join(inferred_types[:2])}"

        # Delegate Go, Python, Java, and cross-service RPC/MQ/K8s bridges after DI wiring so
        # closures, views, AOP aspects, Quartz jobs, and microservice bridges observe resolved edges.
        _go_bridges_fn(self, file_lines=file_lines, syms_by_file=syms_by_file)
        _py_bridges_fn(self, file_lines=file_lines, syms_by_file=syms_by_file)
        _java_bridges_fn(self, file_lines=file_lines, syms_by_file=syms_by_file)
        _xs_bridges_fn(self, file_lines=file_lines, syms_by_file=syms_by_file)

    def _resolve_rust_module_target(
        self, from_file: str, qualifier: str, callee_name: str
    ) -> str | None:
        raw_parts = [p.strip() for p in qualifier.split("::") if p.strip()]
        if not raw_parts:
            return None
        from_dir = posixpath.dirname(from_file)
        candidates: list[str] = []
        if raw_parts[0] == "crate":
            rel_parts = raw_parts[1:]
            bases = [posixpath.join("src", *rel_parts), posixpath.join(*rel_parts)]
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
        matched_files = [
            f for f in dict.fromkeys(candidates) if f in self.by_file
        ]
        if not matched_files:
            suffix_parts = [p for p in raw_parts if p not in {"crate", "self", "super"}]
            if suffix_parts:
                tail = "/".join(suffix_parts)
                suffixes = (f"/{tail}.rs", f"/{tail}/mod.rs")
                matched_files = [
                    rel
                    for rel in self.by_file
                    if rel.endswith(".rs")
                    and (rel in {f"{tail}.rs", f"{tail}/mod.rs"} or rel.endswith(suffixes))
                ]
        if len(matched_files) != 1:
            return None
        for sid in self.by_file[matched_files[0]]:
            sym = self.symbols[sid]
            if sym.name == callee_name and sym.kind in {"function", "method"}:
                return sid
        return None

    def _resolve_rust_handler_ref(self, from_file: str, handler_ref: str) -> str | None:
        if "::" in handler_ref:
            qual, name = handler_ref.rsplit("::", 1)
            return self._resolve_rust_module_target(from_file, qual, name)
        return self._find_preferred_symbol(from_file, handler_ref)

    def _find_preferred_symbol(self, from_file: str, name: str) -> str | None:
        cands = self.by_name.get(name, ())
        if not cands:
            return None
        imported = {res for _, _, _, res in self.imports_by_file.get(from_file, ()) if res}
        for sid in cands:
            if self.symbols[sid].file_path == from_file:
                return sid
        for sid in cands:
            if self.symbols[sid].file_path in imported:
                return sid
        return cands[0]

    def _link_middleware_target(
        self, caller_id: str, caller_file: str, target_name: str, line: int
    ) -> None:
        if target_name in GENERIC_UTILITY_NAMES:
            return
        dst_id = self._find_preferred_symbol(caller_file, target_name)
        if dst_id and dst_id != caller_id:
            self._add_edge(
                SupergraphEdge(
                    src_id=caller_id,
                    dst_id=dst_id,
                    edge_kind="middleware",
                    line=line,
                    confidence=0.9,
                    detail=target_name,
                )
            )
            self._route_middleware[caller_id].append(dst_id)

    def _build_ambiguous_edges(
        self,
        unresolved_edges: list[tuple[str, str, str, str | None, int]],
        *,
        max_impls_per_interface: int,
    ) -> None:
        _generic_names = _cc_attr('GENERIC_UTILITY_NAMES', GENERIC_UTILITY_NAMES)
        for caller_id, caller_file, callee_name, _qualifier, line in unresolved_edges:
            if callee_name in _generic_names:
                continue
            # Skip if already augmented by DI/middleware/event on same line for same callee name.
            if any(
                e.line == line and self.symbols[e.dst_id].name == callee_name
                for e in self.out_edges.get(caller_id, ())
            ):
                continue
            caller = self.symbols[caller_id]
            caller_dir = posixpath.dirname(caller_file)
            imported = {res for _, _, _, res in self.imports_by_file.get(caller_file, ()) if res}
            cands = [
                sid
                for sid in self.by_name.get(callee_name, ())
                if sid != caller_id
                and not self.symbols[sid].is_declaration
                and self.symbols[sid].kind in {"function", "method", "route"}
                and self.symbols[sid].family == caller.family
                and (
                    self.symbols[sid].file_path in imported
                    or posixpath.dirname(self.symbols[sid].file_path) == caller_dir
                )
            ]
            if 2 <= len(cands) <= min(4, max_impls_per_interface):
                for dst_id in cands:
                    self._add_edge(
                        SupergraphEdge(
                            src_id=caller_id,
                            dst_id=dst_id,
                            edge_kind="ambiguous_candidate",
                            line=line,
                            confidence=0.45,
                            detail=f"ambiguous:{callee_name}",
                        )
                    )
