"""CHA inheritance, Go/Rust structural impls, and native header/fnptr binding."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict, deque
from typing import TYPE_CHECKING

from ..models import (
    _C_FNPTR_ASSIGN_RE,
    _C_FNPTR_INIT_RE,
    _C_HEADER_EXTS,
    _CPP_CLASS_RE,
    _CS_CLASS_RE,
    _CS_NAMESPACE_RE,
    _CS_SKIP_BASES,
    _GO_IFACE_METHOD_RE,
    _JVM_CLASS_RE,
    _PHP_CLASS_RE,
    _PY_CLASS_RE,
    _RUST_IMPL_TRAIT_RE,
    _TS_CLASS_RE,
    GENERIC_UTILITY_NAMES,
    SupergraphEdge,
    _parse_py_bases,
    _split_top_level_commas,
    _split_type_list,
    _strip_generics,
    _strip_php_type,
    _strip_rust_path,
)
from . import _br_attr

if TYPE_CHECKING:
    from .symbol_lookup import _BridgeHost


def _index_explicit_inheritance(
    host: _BridgeHost,
    direct_subclasses: dict[str, set[str]],
    interface_methods: dict[str, set[str]],
    *,
    max_impls_per_interface: int,
) -> None:
    parse_py_bases_fn = _br_attr("_parse_py_bases", _parse_py_bases)
    split_type_list_fn = _br_attr("_split_type_list", _split_type_list)
    strip_generics_fn = _br_attr("_strip_generics", _strip_generics)
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)

    # Pre-index C# namespaces (both file-scoped and block-scoped) for type disambiguation.
    for sym in host.symbols.values():
        if sym.language == "csharp" and sym.file_path not in host._cs_namespaces:
            lines = host._read_lines(sym.file_path)
            if lines and (ns_m := _CS_NAMESPACE_RE.search("\n".join(lines))):
                host._cs_namespaces[sym.file_path] = ns_m.group(1)

    for cid, node in host.symbols.items():
        if node.kind not in {"class", "interface", "struct"}:
            continue
        header = node.signature
        if node.language == "go" and node.kind == "interface":
            lines = host._read_lines(node.file_path)
            req_methods: set[str] = {
                m for m in host.methods_by_class.get(cid, {}) if m not in generic_names
            }
            for ln in range(node.line_start + 1, min(len(lines), node.line_end) + 1):
                line_txt = lines[ln - 1].strip()
                if line_txt.startswith(("}", "//", "/*")):
                    continue
                if m := _GO_IFACE_METHOD_RE.match(line_txt):
                    mname = m.group(1)
                    if mname not in generic_names:
                        req_methods.add(mname)
            if req_methods:
                interface_methods[cid] = req_methods
            continue

        base_names: list[str] = []
        if node.language == "python":
            if m := _PY_CLASS_RE.match(header):
                base_names = parse_py_bases_fn(m.group(2))
        elif node.language in {"typescript", "javascript"}:
            if m := _TS_CLASS_RE.search(header):
                base_names.extend(split_type_list_fn(m.group(2)))
                base_names.extend(split_type_list_fn(m.group(3)))
        elif node.language in {"java", "kotlin"}:
            if m := _JVM_CLASS_RE.search(header):
                base_names.extend(split_type_list_fn(m.group(2)))
                base_names.extend(split_type_list_fn(m.group(3)))
                base_names.extend(split_type_list_fn(m.group(4)))
        elif node.language == "csharp":
            if m := _CS_CLASS_RE.search(header):
                for part in _split_top_level_commas(m.group(2)):
                    cleaned = strip_generics_fn(part)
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
                    cleaned = strip_generics_fn(cleaned)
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
        imported_files = {res for _, _, _, res in host.imports_by_file.get(node.file_path, ()) if res}
        node_ns = host._cs_namespaces.get(node.file_path) if node.language == "csharp" else None
        for base_name in base_names:
            candidates = host.classes_by_name.get(base_name, ())
            preferred = [
                b
                for b in candidates
                if b != cid
                and (
                    host.symbols[b].file_path == node.file_path
                    or host.symbols[b].file_path in imported_files
                    or (node_ns and host._cs_namespaces.get(host.symbols[b].file_path) == node_ns)
                )
            ]
            chosen = preferred or [
                b for b in candidates if b != cid and host.symbols[b].family == node.family
            ]
            for base_id in chosen[:max_impls_per_interface]:
                direct_subclasses[base_id].add(cid)


def _index_go_and_rust_impls(
    host: _BridgeHost,
    direct_subclasses: dict[str, set[str]],
    interface_methods: dict[str, set[str]],
    *,
    max_impls_per_interface: int,
) -> None:
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)

    # Go structural interface satisfaction (method-set superset).
    if interface_methods:
        go_structs = [
            sid
            for sid, sym in host.symbols.items()
            if sym.language == "go" and sym.kind == "struct"
        ]
        struct_method_sets = {
            sid: {name for name in host.methods_by_class.get(sid, {}) if name not in generic_names}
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

    # Rust `impl Trait for Struct`.
    for rel, sids in host.by_file.items():
        if not rel.endswith(".rs") or not sids:
            continue
        lines = host._read_lines(rel)
        if not lines:
            continue
        imported_files = {res for _, _, _, res in host.imports_by_file.get(rel, ()) if res}
        for m in _RUST_IMPL_TRAIT_RE.finditer("\n".join(lines)):
            trait_name = _strip_rust_path(m.group(1))
            struct_name = _strip_rust_path(m.group(2))
            if not trait_name or not struct_name:
                continue
            trait_cands = [
                cid
                for cid in host.classes_by_name.get(trait_name, ())
                if host.symbols[cid].language == "rust"
            ]
            pref_traits = [
                cid
                for cid in trait_cands
                if host.symbols[cid].file_path == rel
                or host.symbols[cid].file_path in imported_files
            ]
            struct_cands = [
                cid
                for cid in host.classes_by_name.get(struct_name, ())
                if host.symbols[cid].language == "rust"
            ]
            pref_structs = [
                cid
                for cid in struct_cands
                if host.symbols[cid].file_path == rel
                or host.symbols[cid].file_path in imported_files
            ]
            for tid in (pref_traits or trait_cands)[:max_impls_per_interface]:
                for sid in (pref_structs or struct_cands)[:max_impls_per_interface]:
                    if tid != sid:
                        direct_subclasses[tid].add(sid)


def _emit_transitive_polymorphic_edges(
    host: _BridgeHost,
    direct_subclasses: dict[str, set[str]],
    *,
    max_impls_per_interface: int,
) -> None:
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)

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
        host.class_impls[base_id] = visited
        base_node = host.symbols[base_id]
        base_methods = host.methods_by_class.get(base_id, {})
        for mname, base_mids in base_methods.items():
            if mname in generic_names:
                continue
            for base_mid in base_mids:
                added = 0
                for sub_id in visited:
                    if added >= max_impls_per_interface:
                        break
                    sub_node = host.symbols[sub_id]
                    for sub_mid in host.methods_by_class.get(sub_id, {}).get(mname, ()):
                        sub_method = host.symbols[sub_mid]
                        if sub_method.is_declaration:
                            continue
                        if host._add_edge(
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


def _bind_native_headers_and_fnptrs(
    host: _BridgeHost, *, max_impls_per_interface: int
) -> None:
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)

    include_users: dict[str, set[str]] = defaultdict(set)
    for src_file, imps in host.imports_by_file.items():
        for _, _, _, res in imps:
            if res and posixpath.splitext(res)[1].lower() in _C_HEADER_EXTS:
                include_users[res].add(src_file)

    c_defs_by_key: dict[tuple[str, str], list[str]] = defaultdict(list)
    c_fn_names: dict[str, list[str]] = defaultdict(list)
    for sid, sym in host.symbols.items():
        if sym.family != "native" or sym.kind not in {"function", "method"}:
            continue
        if not sym.is_declaration:
            c_defs_by_key[(sym.name, sym.parent_name or "")].append(sid)
            if sym.name not in generic_names:
                c_fn_names[sym.name].append(sid)

    for sid, sym in host.symbols.items():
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
            def_node = host.symbols[def_id]
            if def_node.file_path == sym.file_path:
                continue
            if posixpath.splitext(def_node.file_path)[0] == header_stem or (
                def_node.file_path in users
            ):
                if host._add_edge(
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

    if not c_fn_names:
        return
    for rel, sids in host.by_file.items():
        if not sids or host.symbols[sids[0]].family != "native":
            continue
        lines = host._read_lines(rel)
        if not lines:
            continue
        source = "\n".join(lines)
        for m in _C_FNPTR_ASSIGN_RE.finditer(source):
            var_name, field_name, fn_name = m.groups()
            if field_name in generic_names or fn_name not in c_fn_names:
                continue
            for target_id in c_fn_names[fn_name][:4]:
                if target_id not in host._c_fnptr_var_targets[(var_name, field_name)]:
                    host._c_fnptr_var_targets[(var_name, field_name)].append(target_id)
                if target_id not in host._c_fnptr_targets[field_name]:
                    host._c_fnptr_targets[field_name].append(target_id)
        for m in _C_FNPTR_INIT_RE.finditer(source):
            field_name, fn_name = m.groups()
            if field_name in generic_names or fn_name not in c_fn_names:
                continue
            for target_id in c_fn_names[fn_name][:4]:
                if target_id not in host._c_fnptr_targets[field_name]:
                    host._c_fnptr_targets[field_name].append(target_id)


def build_polymorphic_edges(host: _BridgeHost, *, max_impls_per_interface: int) -> None:
    """Build explicit CHA, Go/Rust structural impl, transitive, and native header/fnptr edges."""
    direct_subclasses: dict[str, set[str]] = defaultdict(set)
    interface_methods: dict[str, set[str]] = {}
    _index_explicit_inheritance(
        host,
        direct_subclasses,
        interface_methods,
        max_impls_per_interface=max_impls_per_interface,
    )
    _index_go_and_rust_impls(
        host,
        direct_subclasses,
        interface_methods,
        max_impls_per_interface=max_impls_per_interface,
    )
    _emit_transitive_polymorphic_edges(
        host,
        direct_subclasses,
        max_impls_per_interface=max_impls_per_interface,
    )
    _bind_native_headers_and_fnptrs(host, max_impls_per_interface=max_impls_per_interface)
