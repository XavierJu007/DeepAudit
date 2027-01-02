"""Language-specific source parsers for inheritance, structural interfaces, and DI bindings."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Protocol

from .constants import (
    _CS_CLASS_DECL_RE,
    _CS_DI_GENERIC_RE,
    _CS_DI_TYPEOF_RE,
    _CS_FIELD_ASSIGN_RE,
    _CS_FIELD_DECL_RE,
    _GO_FIELD_RE,
    _GO_IFACE_METHOD_RE,
    _GO_INTERFACE_RE,
    _GO_METHOD_RE,
    _GO_STRUCT_RE,
    _JAVA_AUTOWIRED_FIELD_RE,
    _JAVA_CLASS_DECL_RE,
    _JAVA_FIELD_DECL_RE,
    _JAVA_SPRING_BEAN_RE,
    _PHP_CLASS_DECL_RE,
    _PY_CLASS_DECL_RE,
    _PY_DEF_RE,
    _PY_FASTAPI_DEPENDS_RE,
    _PY_RETURN_NEW_RE,
    _RUST_IMPL_FOR_RE,
    _RUST_TRAIT_RE,
    _TS_CLASS_DECL_RE,
    _TS_CTOR_PARAM_RE,
    _TS_INJECTABLE_RE,
    _TS_NEST_PROVIDER_RE,
    _TS_PROP_DECL_RE,
)
from .type_syntax import (
    _extract_balanced_parens,
    _extract_brace_block,
    _extract_py_block,
    _parse_typed_params,
    _split_type_list,
    _strip_generic,
)

_SUFFIX_LANG_MAP = {
    ".py": "python",
    ".java": "java",
    ".kt": "kotlin",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".go": "go",
    ".cs": "csharp",
    ".php": "php",
    ".rs": "rust",
}


class _DispatchCollector(Protocol):
    interface_names: set[str]
    spring_beans: set[str]
    nestjs_injectables: set[str]
    fastapi_factories: dict[str, str]
    depends_bindings: dict[tuple[str, str], tuple[str, str]]
    param_types: dict[tuple[str, str, str], str]
    field_types: dict[tuple[str, str], str]

    def _register_impl(self, iface: str, impl: str, *, di_framework: str = "") -> None: ...


def _parse_go_source(
    collector: _DispatchCollector,
    src: str,
    go_interfaces: dict[str, set[str]],
    go_struct_methods: dict[str, set[str]],
) -> None:
    for m in _GO_INTERFACE_RE.finditer(src):
        iname, body = m.group(1), m.group(2)
        methods = set(_GO_IFACE_METHOD_RE.findall(body))
        if methods:
            go_interfaces[iname] = methods
            collector.interface_names.add(iname)
    for m in _GO_METHOD_RE.finditer(src):
        sname, mname = m.group(1), m.group(2)
        go_struct_methods[sname].add(mname)
    for m in _GO_STRUCT_RE.finditer(src):
        sname, body = m.group(1), m.group(2)
        for fm in _GO_FIELD_RE.finditer(body):
            collector.field_types[(sname, fm.group(1))] = _strip_generic(fm.group(2))


def _preceding_annos(src: str, pos: int) -> str:
    start = max(0, pos - 512)
    chunk = src[start:pos]
    depth = 0
    for i in range(len(chunk) - 1, -1, -1):
        ch = chunk[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in {";", "}", "{"}:
            return chunk[i + 1 :]
    return chunk


def _parse_java_source(collector: _DispatchCollector, rel: str, lang: str, src: str) -> None:
    for m in _JAVA_CLASS_DECL_RE.finditer(src):
        annos, kind, cname, ext, impls = (
            m.group(1) or _preceding_annos(src, m.start()),
            m.group(2),
            m.group(3),
            m.group(4),
            m.group(5),
        )
        if kind == "interface":
            collector.interface_names.add(cname)
        is_bean = bool(_JAVA_SPRING_BEAN_RE.search(annos))
        if is_bean:
            collector.spring_beans.add(cname)
        bases = _split_type_list(ext) + _split_type_list(impls)
        for base in bases:
            collector._register_impl(
                base,
                cname,
                di_framework="spring" if is_bean else "",
            )
        # Extract body slice (brace balanced) for field types & ctor DI.
        body = _extract_brace_block(src, m.end() - 1)
        if kind != "interface":
            for fm in _JAVA_AUTOWIRED_FIELD_RE.finditer(body):
                collector.field_types[(cname, fm.group(2))] = fm.group(1)
            for fm in _JAVA_FIELD_DECL_RE.finditer(body):
                collector.field_types.setdefault((cname, fm.group(2)), fm.group(1))
            if "(" in body and cname in body:
                ctor_re = re.compile(rf"\b{re.escape(cname)}\s*\(([^)]*)\)\s*\{{")
                for cm in ctor_re.finditer(body):
                    cparams = _parse_typed_params(cm.group(1), lang)
                    cbody = _extract_brace_block(body, cm.end() - 1)
                    for pname, ptype in cparams.items():
                        collector.param_types[(rel, cname, pname)] = ptype
                    for am in _CS_FIELD_ASSIGN_RE.finditer(cbody):
                        f_name, p_name = am.group(1), am.group(2)
                        if p_name in cparams:
                            collector.field_types[(cname, f_name)] = cparams[p_name]


def _parse_ts_source(collector: _DispatchCollector, rel: str, src: str) -> None:
    for m in _TS_CLASS_DECL_RE.finditer(src):
        annos, kind, cname, ext, impls = (
            m.group(1) or _preceding_annos(src, m.start()),
            m.group(2),
            m.group(3),
            m.group(4),
            m.group(5),
        )
        if kind == "interface":
            collector.interface_names.add(cname)
        is_inj = bool(_TS_INJECTABLE_RE.search(annos))
        if is_inj:
            collector.nestjs_injectables.add(cname)
        for base in _split_type_list(ext) + _split_type_list(impls):
            collector._register_impl(
                base,
                cname,
                di_framework="nestjs" if is_inj else "",
            )
        body = _extract_brace_block(src, m.end() - 1)
        for pm in _TS_PROP_DECL_RE.finditer(body):
            collector.field_types.setdefault((cname, pm.group(1)), pm.group(2))
        ctor_m = re.search(r"\bconstructor\s*\(([^)]*)\)", body)
        if ctor_m:
            for cm in _TS_CTOR_PARAM_RE.finditer(ctor_m.group(1)):
                token, pname, ptype = cm.group(1), cm.group(2), cm.group(3)
                collector.field_types[(cname, pname)] = ptype
                collector.param_types[(rel, "constructor", pname)] = ptype
                if token:
                    collector.field_types[(cname, pname)] = token.strip("'\"")
    for pm in _TS_NEST_PROVIDER_RE.finditer(src):
        collector._register_impl(pm.group(1), pm.group(2), di_framework="nestjs")


def _parse_python_source(collector: _DispatchCollector, rel: str, src: str) -> None:
    for m in _PY_CLASS_DECL_RE.finditer(src):
        cname = m.group(1)
        for base in _split_type_list(m.group(2)):
            if base not in {"ABC", "Protocol", "object", "BaseModel"}:
                collector._register_impl(base, cname)
    for dm in _PY_DEF_RE.finditer(src):
        fname = dm.group(1)
        params_raw = _extract_balanced_parens(src, dm.end() - 1)
        after_params = dm.end() + len(params_raw)
        block = _extract_py_block(src, after_params)
        ret_m = _PY_RETURN_NEW_RE.search(block)
        if ret_m and fname not in {"__init__"}:
            cand_cls = ret_m.group(1)
            if cand_cls and cand_cls[0].isupper():
                collector.fastapi_factories[fname] = cand_cls
        for dep_m in _PY_FASTAPI_DEPENDS_RE.finditer(params_raw):
            if dep_m.group(1):
                pname, ptype, prov = dep_m.group(1), dep_m.group(2) or "", dep_m.group(3)
            else:
                pname, ptype, prov = dep_m.group(4), dep_m.group(5) or "", dep_m.group(6)
            prov_leaf = prov.rsplit(".", 1)[-1]
            target_cls = collector.fastapi_factories.get(prov_leaf, prov_leaf)
            collector.depends_bindings[(fname, pname)] = (prov_leaf, target_cls)
            if ptype:
                collector.param_types[(rel, fname, pname)] = _strip_generic(ptype)
            elif target_cls:
                collector.param_types[(rel, fname, pname)] = target_cls


def _parse_csharp_source(collector: _DispatchCollector, rel: str, src: str) -> None:
    for m in _CS_CLASS_DECL_RE.finditer(src):
        kind, cname, base_raw = m.group(1), m.group(2), m.group(3)
        if kind == "interface":
            collector.interface_names.add(cname)
        for base in _split_type_list(base_raw):
            collector._register_impl(base, cname)
        brace_pos = src.find("{", m.end())
        if brace_pos != -1 and brace_pos - m.end() < 80:
            body = _extract_brace_block(src, brace_pos)
            for fm in _CS_FIELD_DECL_RE.finditer(body):
                collector.field_types.setdefault((cname, fm.group(2)), fm.group(1))
            if "(" in body and cname in body:
                ctor_re = re.compile(rf"\b{re.escape(cname)}\s*\(([^)]*)\)\s*\{{")
                for cm in ctor_re.finditer(body):
                    cparams = _parse_typed_params(cm.group(1), "csharp")
                    cbody = _extract_brace_block(body, cm.end() - 1)
                    for pname, ptype in cparams.items():
                        collector.param_types[(rel, cname, pname)] = ptype
                    for am in _CS_FIELD_ASSIGN_RE.finditer(cbody):
                        f_name, p_name = am.group(1), am.group(2)
                        if p_name in cparams:
                            collector.field_types[(cname, f_name)] = cparams[p_name]
    for m in _CS_DI_GENERIC_RE.finditer(src):
        collector._register_impl(
            _strip_generic(m.group(1)),
            _strip_generic(m.group(2)),
            di_framework="dotnet_di",
        )
    for m in _CS_DI_TYPEOF_RE.finditer(src):
        collector._register_impl(
            _strip_generic(m.group(1)),
            _strip_generic(m.group(2)),
            di_framework="dotnet_di",
        )


def _parse_php_source(collector: _DispatchCollector, src: str) -> None:
    for m in _PHP_CLASS_DECL_RE.finditer(src):
        kind, cname, ext, impls = m.group(1), m.group(2), m.group(3), m.group(4)
        if kind == "interface":
            collector.interface_names.add(cname)
        for base in _split_type_list(ext) + _split_type_list(impls):
            collector._register_impl(base, cname)


def _parse_rust_source(collector: _DispatchCollector, src: str) -> None:
    for m in _RUST_TRAIT_RE.finditer(src):
        collector.interface_names.add(m.group(1))
    for m in _RUST_IMPL_FOR_RE.finditer(src):
        collector._register_impl(_strip_generic(m.group(1)), _strip_generic(m.group(2)))


def parse_dispatch_sources(
    collector: _DispatchCollector,
    file_lines_cache: dict[str, list[str]],
    sym_rel_paths: dict[str, str],
    sym_langs: dict[str, str],
    node_ids: set[str],
) -> None:
    """Populate inheritance, Go structural interfaces, and DI bindings across source files."""
    file_lang: dict[str, str] = {}
    for sid in node_ids:
        rel = sym_rel_paths.get(sid)
        lang = sym_langs.get(sid)
        if rel and lang and rel not in file_lang:
            file_lang[rel] = lang

    go_interfaces: dict[str, set[str]] = {}
    go_struct_methods: dict[str, set[str]] = defaultdict(set)

    for rel in sorted(file_lines_cache):
        lines = file_lines_cache[rel]
        if not lines:
            continue
        lang = file_lang.get(rel, "") or _SUFFIX_LANG_MAP.get(Path(rel).suffix.lower(), "")
        if not lang:
            continue
        src = "\n".join(lines)

        if lang == "go":
            _parse_go_source(collector, src, go_interfaces, go_struct_methods)
        elif lang in {"java", "kotlin"}:
            _parse_java_source(collector, rel, lang, src)
        elif lang in {"typescript", "javascript"}:
            _parse_ts_source(collector, rel, src)
        elif lang == "python":
            _parse_python_source(collector, rel, src)
        elif lang == "csharp":
            _parse_csharp_source(collector, rel, src)
        elif lang == "php":
            _parse_php_source(collector, src)
        elif lang == "rust":
            _parse_rust_source(collector, src)

    # Second pass for Python FastAPI Depends where factory was defined in another file.
    for (fname, pname), (prov_leaf, target_cls) in list(collector.depends_bindings.items()):
        resolved = collector.fastapi_factories.get(prov_leaf, target_cls)
        collector.depends_bindings[(fname, pname)] = (prov_leaf, resolved)

    # Go structural interface satisfaction.
    for iname, req_methods in sorted(go_interfaces.items()):
        for sname, have_methods in sorted(go_struct_methods.items()):
            if req_methods.issubset(have_methods):
                collector._register_impl(iname, sname)
