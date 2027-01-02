"""Per-symbol parameter/local DI extraction and class-level framework route annotations."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TYPE_CHECKING

from ..models import (
    _AXUM_ROUTE_CALL_RE,
    _AXUM_VERB_HANDLER_RE,
    _CS_ATTR_STRIP_RE,
    _CS_CTOR_ASSIGN_RE,
    _CS_CTRL_ATTR_RE,
    _CS_FIELD_RE,
    _CS_PRIMARY_CTOR_RE,
    _CS_ROUTE_ATTR_RE,
    _GO_STRUCT_FIELD_RE,
    _JVM_AUTOWIRED_RE,
    _JVM_CTOR_ASSIGN_RE,
    _JVM_FIELD_RE,
    _NEST_MW_RE,
    _NEST_ROUTE_RE,
    _NEXT_APP_ROUTE_RE,
    _NEXT_PAGES_API_RE,
    _PHP_PARAM_TYPE_RE,
    _PHP_PROP_RE,
    _PHP_THIS_ASSIGN_RE,
    _PHP_WEB_SOURCE_RE,
    _PY_DEPENDS_RE,
    _PY_PARAM_TYPE_RE,
    _PY_SELF_ASSIGN_RE,
    _PY_VAR_NEW_RE,
    _RUST_LET_ANN_RE,
    _RUST_LET_INIT_RE,
    _RUST_PARAM_RE,
    _RUST_ROUTE_ATTR_RE,
    _RUST_STRUCT_FIELD_RE,
    _TS_FIELD_RE,
    _TS_ROUTE_ARGS_RE,
    _TS_THIS_NEW_RE,
    _TS_USE_MW_RE,
    _TS_VAR_NEW_RE,
    GENERIC_UTILITY_NAMES,
    SupergraphEdge,
    _extract_balanced_call_args,
    _split_top_level_commas,
    _strip_generics,
    _strip_php_type,
    _strip_rust_path,
    _strip_rust_type,
)
from . import _br_attr

if TYPE_CHECKING:
    from .symbol_lookup import _BridgeHost

_TypeRecorder = Callable[[str, str, str], None]


def collect_symbol_annotations(
    host: _BridgeHost,
    rel: str,
    lang: str,
    lines: list[str],
    sids: list[str],
    local_classes: dict[str, str],
    record_field: _TypeRecorder,
    record_var: _TypeRecorder,
) -> None:
    """Collect per-symbol parameter annotations, local DI vars, and Python Depends middleware."""
    strip_generics_fn = _br_attr("_strip_generics", _strip_generics)

    for sid in sids:
        sym = host.symbols[sid]
        if sym.kind not in {"function", "method", "route"}:
            continue
        if lang == "python":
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
                    host._link_middleware_target(sid, rel, dep_name, sym.line_start)
            body_lines = lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)]
            param_type_map: dict[str, str] = {}
            for pname, tname in _PY_PARAM_TYPE_RE.findall(sym.signature):
                param_type_map[pname] = strip_generics_fn(tname)
            for offset, bline in enumerate(body_lines):
                lineno = sym.line_start + offset
                for m in _PY_SELF_ASSIGN_RE.finditer(bline):
                    fname, ann, ctor, rhs_var = m.groups()
                    inferred = (
                        ann
                        or ctor
                        or (param_type_map.get(rhs_var or "") if rhs_var else None)
                    )
                    if inferred and sym.parent_name and sym.parent_name in local_classes:
                        record_field(local_classes[sym.parent_name], fname, inferred)
                if var_m := _PY_VAR_NEW_RE.match(bline):
                    vname, ann, ctor = var_m.groups()
                    if ann:
                        record_var(sid, vname, ann)
                    if ctor:
                        record_var(sid, vname, ctor)
                for dep_target in _PY_DEPENDS_RE.findall(bline):
                    host._link_middleware_target(sid, rel, dep_target.rsplit(".", 1)[-1], lineno)
        elif lang in {"typescript", "javascript"}:
            if paren := re.search(r"\((.*)\)", sym.signature, re.S):
                sig_params = paren.group(1)
                for pname, tname in _TS_FIELD_RE.findall(sig_params):
                    if sym.parent_name and sym.parent_name in local_classes:
                        record_field(local_classes[sym.parent_name], pname, tname)
                    record_var(sid, pname, tname)
                for pname, tname in _PY_PARAM_TYPE_RE.findall(sig_params):
                    record_var(sid, pname, tname)
            body_lines = lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)]
            for bline in body_lines:
                for fname, ctor in _TS_THIS_NEW_RE.findall(bline):
                    if sym.parent_name and sym.parent_name in local_classes:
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
                            sym.parent_name
                            and sym.parent_name in local_classes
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
                        ptype = strip_generics_fn(toks[-2].rstrip("?"))
                        record_var(sid, pname, ptype)
                        if (
                            sym.parent_name
                            and sym.parent_name in local_classes
                            and sym.name == sym.parent_name
                        ):
                            record_field(local_classes[sym.parent_name], pname, ptype)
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
                    if (
                        sym.parent_name
                        and sym.parent_name in local_classes
                        and sym.name == "__construct"
                    ):
                        record_field(local_classes[sym.parent_name], pname, clean_t)
            body_lines = lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)]
            for bline in body_lines:
                for fname, ctor, rhs_var in _PHP_THIS_ASSIGN_RE.findall(bline):
                    inferred = (
                        _strip_php_type(ctor)
                        if ctor
                        else (param_type_map.get(rhs_var or "") if rhs_var else None)
                    )
                    if inferred and sym.parent_name and sym.parent_name in local_classes:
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
            body_lines = lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)]
            for bline in body_lines:
                for vname, raw_t in _RUST_LET_ANN_RE.findall(bline):
                    record_var(sid, vname, _strip_rust_type(raw_t))
                for vname, ctor in _RUST_LET_INIT_RE.findall(bline):
                    record_var(sid, vname, _strip_rust_path(ctor))


def _collect_ts_class_and_routes(
    host: _BridgeHost,
    rel: str,
    source: str,
    lines: list[str],
    sids: list[str],
    local_classes: dict[str, str],
    record_field: _TypeRecorder,
    mw_by_file: dict[str, list[str]],
) -> None:
    generic_names = _br_attr("GENERIC_UTILITY_NAMES", GENERIC_UTILITY_NAMES)

    for _cname, cid in local_classes.items():
        cnode = host.symbols[cid]
        chunk = "\n".join(lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)])
        for fname, tname in _TS_FIELD_RE.findall(chunk):
            record_field(cid, fname, tname)
    # Express router.use(mw) and route middleware args.
    for m in _TS_USE_MW_RE.finditer(source):
        for raw_arg in m.group(1).split(","):
            name = raw_arg.strip().rsplit(".", 1)[-1]
            if re.match(r"^[A-Za-z_$][\w$]*$", name) and name not in generic_names:
                mw_by_file[rel].append(name)
    for m in _TS_ROUTE_ARGS_RE.finditer(source):
        lineno = source.count("\n", 0, m.start()) + 1
        args = [a.strip() for a in m.group(1).split(",") if a.strip()]
        if not args:
            continue
        handler_tok = args[-1].split("(", 1)[0].strip().rsplit(".", 1)[-1]
        route_id = (
            host._find_preferred_symbol(rel, handler_tok)
            if re.match(r"^[A-Za-z_$][\w$]*$", handler_tok)
            else None
        )
        if route_id is not None:
            host.symbols[route_id].is_entrypoint = True
        else:
            route_sym = host._enclosing_symbol(rel, lineno)
            route_id = route_sym.symbol_id if route_sym else None
        if route_id and len(args) >= 2:
            for mw_arg in args[:-1]:
                mw_name = mw_arg.split("(", 1)[0].strip().rsplit(".", 1)[-1]
                if re.match(r"^[A-Za-z_$][\w$]*$", mw_name):
                    host._link_middleware_target(route_id, rel, mw_name, lineno)
    # NestJS @Controller / @Get|@Post|... + @UseGuards/@UseInterceptors/@UsePipes
    is_nest_app_route = bool(_NEXT_APP_ROUTE_RE.search(rel))
    is_nest_pages_api = bool(_NEXT_PAGES_API_RE.search(rel))
    for _cname, cid in local_classes.items():
        cnode = host.symbols[cid]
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
        for mlist in host.methods_by_class.get(cid, {}).values():
            for mid in mlist:
                msym = host.symbols[mid]
                m_blob = (
                    " ".join(str(d) for d in msym.decorators)
                    + "\n"
                    + "\n".join(
                        lines[max(0, msym.line_start - 3) : min(len(lines), msym.line_start)]
                    )
                )
                if _NEST_ROUTE_RE.search(m_blob):
                    msym.is_entrypoint = True
                    all_mws = list(class_mws)
                    for mw_match in _NEST_MW_RE.finditer(m_blob):
                        for raw_mw in mw_match.group(1).split(","):
                            tok = raw_mw.strip().split("(", 1)[0].strip().rsplit(".", 1)[-1]
                            if re.match(r"^[A-Za-z_$][\w$]*$", tok):
                                all_mws.append(tok)
                    for mw_name in dict.fromkeys(all_mws):
                        host._link_middleware_target(mid, rel, mw_name, msym.line_start)
    if is_nest_app_route or is_nest_pages_api:
        allowed_names = (
            {"GET", "POST", "PUT", "PATCH", "DELETE"}
            if is_nest_app_route
            else {"handler", "default"}
        )
        for sid in sids:
            sym = host.symbols[sid]
            if sym.kind in {"function", "method"} and sym.name in allowed_names:
                sym.is_entrypoint = True


def collect_class_and_route_annotations(
    host: _BridgeHost,
    rel: str,
    lang: str,
    source: str,
    lines: list[str],
    sids: list[str],
    local_classes: dict[str, str],
    record_field: _TypeRecorder,
    record_var: _TypeRecorder,
    mw_by_file: dict[str, list[str]],
) -> None:
    """Collect class-level field DI bindings, constructor injection, and framework routes."""
    strip_generics_fn = _br_attr("_strip_generics", _strip_generics)

    if lang in {"typescript", "javascript"}:
        _collect_ts_class_and_routes(
            host, rel, source, lines, sids, local_classes, record_field, mw_by_file
        )
    elif lang in {"java", "kotlin"}:
        for _cname, cid in local_classes.items():
            cnode = host.symbols[cid]
            chunk = "\n".join(lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)])
            for tname, fname in _JVM_AUTOWIRED_RE.findall(chunk):
                record_field(cid, fname, tname)
            for tname, fname in _JVM_FIELD_RE.findall(chunk):
                record_field(cid, fname, tname)
            # Constructor injection when field name differs from parameter name.
            for ctor_id in host.methods_by_class.get(cid, {}).get(cnode.name, ()):
                csym = host.symbols[ctor_id]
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
            cnode = host.symbols[cid]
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
                            strip_generics_fn(toks[-2].rstrip("?")),
                        )
            chunk = "\n".join(lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)])
            for tname, fname in _CS_FIELD_RE.findall(chunk):
                record_field(cid, fname, tname)
            for ctor_id in host.methods_by_class.get(cid, {}).get(cnode.name, ()):
                csym = host.symbols[ctor_id]
                cleaned_csig = _CS_ATTR_STRIP_RE.sub("", csym.signature)
                if paren := re.search(r"\((.*)\)", cleaned_csig, re.S):
                    param_types = {}
                    for part in _split_top_level_commas(paren.group(1)):
                        toks = part.split("=", 1)[0].strip().split()
                        if len(toks) >= 2:
                            param_types[toks[-1].rstrip(")")] = strip_generics_fn(
                                toks[-2].rstrip("?")
                            )
                    body_chunk = "\n".join(
                        lines[max(0, csym.line_start - 1) : min(len(lines), csym.line_end)]
                    )
                    for fname, pname in _CS_CTOR_ASSIGN_RE.findall(body_chunk):
                        if pname in param_types:
                            record_field(cid, fname, param_types[pname])
            for mlist in host.methods_by_class.get(cid, {}).values():
                for mid in mlist:
                    msym = host.symbols[mid]
                    m_blob = " ".join(str(d) for d in msym.decorators) + "\n" + msym.signature
                    if _CS_ROUTE_ATTR_RE.search(m_blob):
                        msym.is_entrypoint = True
    elif lang == "go":
        for _cname, cid in local_classes.items():
            cnode = host.symbols[cid]
            if cnode.kind != "struct":
                continue
            for bline in lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]:
                if go_fm := _GO_STRUCT_FIELD_RE.match(bline):
                    fname, ftype = go_fm.groups()
                    if fname not in {"type", "struct", "func"}:
                        record_field(cid, fname, ftype)
        for sid in sids:
            sym = host.symbols[sid]
            if sym.kind in {"method", "function"}:
                if rm := re.search(r"\(\s*([A-Za-z_]\w*)\s+\*?([A-Za-z_]\w*)\s*\)", sym.signature):
                    record_var(sid, rm.group(1), rm.group(2))
    elif lang == "php":
        for _cname, cid in local_classes.items():
            cnode = host.symbols[cid]
            chunk = "\n".join(lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)])
            for tname, fname in _PHP_PROP_RE.findall(chunk):
                record_field(cid, fname, _strip_php_type(tname))
        for sid in sids:
            sym = host.symbols[sid]
            if sym.kind in {"function", "method"} and not sym.is_entrypoint:
                body_txt = "\n".join(
                    lines[max(0, sym.line_start - 1) : min(len(lines), sym.line_end)]
                )
                if _PHP_WEB_SOURCE_RE.search(body_txt):
                    sym.is_entrypoint = True
    elif lang == "rust":
        for _cname, cid in local_classes.items():
            cnode = host.symbols[cid]
            if cnode.kind != "struct":
                continue
            for bline in lines[max(0, cnode.line_start - 1) : min(len(lines), cnode.line_end)]:
                if rust_fm := _RUST_STRUCT_FIELD_RE.match(bline):
                    fname, raw_t = rust_fm.groups()
                    record_field(cid, fname, _strip_rust_type(raw_t))
        for sid in sids:
            sym = host.symbols[sid]
            if sym.kind in {"function", "method"}:
                dec_blob = (
                    " ".join(str(d) for d in sym.decorators)
                    + "\n"
                    + "\n".join(lines[max(0, sym.line_start - 4) : max(0, sym.line_start - 1)])
                )
                if _RUST_ROUTE_ATTR_RE.search(dec_blob):
                    sym.is_entrypoint = True
        for rm in _AXUM_ROUTE_CALL_RE.finditer(source):
            lineno = source.count("\n", 0, rm.start()) + 1
            args_text = _extract_balanced_call_args(source, rm.end() - 1)
            encl = host._enclosing_symbol(rel, lineno)
            for hm in _AXUM_VERB_HANDLER_RE.finditer(args_text):
                handler_ref = hm.group(1)
                dst_id = host._resolve_rust_handler_ref(rel, handler_ref)
                if dst_id is not None:
                    host.symbols[dst_id].is_entrypoint = True
                    if encl is not None and encl.symbol_id != dst_id:
                        host._add_edge(
                            SupergraphEdge(
                                src_id=encl.symbol_id,
                                dst_id=dst_id,
                                edge_kind="direct",
                                line=lineno,
                                confidence=0.92,
                                detail=f"axum_route:{handler_ref}",
                            )
                        )
