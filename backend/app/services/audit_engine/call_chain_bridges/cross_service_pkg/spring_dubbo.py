"""Spring Cloud OpenFeign and Apache Dubbo cross-service RPC bridges."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from . import _csb_attr
from .constants import (
    _DUBBO_IMPORT_RE,
    _DUBBO_REF_RE,
    _DUBBO_SERVICE_RE,
    _FEIGN_CLIENT_RE,
    _JAVA_IMPLEMENTS_RE,
    _SPRING_CTRL_RE,
    _SPRING_REQ_MAP_RE,
    MAX_EDGES_PER_FAMILY,
)
from .repo_graph import _add_edge, _record_metadata
from .text_utils import (
    _canonicalize_route_path,
    _extract_attr_str,
    _extract_spring_route,
    _header_chunk,
    _join_http_path,
)


def _apply_spring_feign_bridges(
    graph: Any,
    jvm_files: list[tuple[str, list[Any], list[str], str]],
    *,
    max_impls: int,
) -> int:
    """Link ``@FeignClient`` interface methods to matching Spring controller providers."""
    max_edges = _csb_attr("MAX_EDGES_PER_FAMILY", MAX_EDGES_PER_FAMILY)
    header_chunk = _csb_attr("_header_chunk", _header_chunk)
    extract_attr_str = _csb_attr("_extract_attr_str", _extract_attr_str)
    extract_spring_route = _csb_attr("_extract_spring_route", _extract_spring_route)
    join_http_path = _csb_attr("_join_http_path", _join_http_path)
    canonicalize_route_path = _csb_attr("_canonicalize_route_path", _canonicalize_route_path)
    add_edge = _csb_attr("_add_edge", _add_edge)
    record_metadata = _csb_attr("_record_metadata", _record_metadata)

    # Collect Feign client methods and Spring HTTP provider methods.
    feign_methods: list[dict[str, Any]] = []
    feign_type_methods: dict[str, dict[str, str]] = defaultdict(dict)
    providers_by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rel, syms, _lines, clean_source in jvm_files:
        clean_lines = clean_source.splitlines()
        class_nodes = [s for s in syms if s.kind in {"class", "interface"}]
        for cls in class_nodes:
            cls_header = header_chunk(clean_lines, cls.line_start, cls.line_end)
            feign_m = _FEIGN_CLIENT_RE.search(cls_header)
            is_feign = feign_m is not None
            is_ctrl = (not is_feign) and bool(_SPRING_CTRL_RE.search(cls_header))

            cls_prefix = ""
            if feign_m is not None:
                cls_prefix = extract_attr_str(
                    feign_m.group("args"), "path", allow_positional=False
                )
                if not cls_prefix:
                    req_m = _SPRING_REQ_MAP_RE.search(cls_header)
                    if req_m:
                        cls_prefix = extract_attr_str(req_m.group("args"), "value", "path")
                service_name = extract_attr_str(feign_m.group("args"), "name", "value")
            else:
                service_name = ""
                req_m = _SPRING_REQ_MAP_RE.search(cls_header)
                if req_m:
                    cls_prefix = extract_attr_str(req_m.group("args"), "value", "path")

            class_mids = [
                mid
                for mlist in graph.methods_by_class.get(cls.symbol_id, {}).values()
                for mid in mlist
                if mid in graph.symbols
            ]
            if not class_mids:
                class_mids = [
                    s.symbol_id
                    for s in syms
                    if s.kind in {"method", "function"}
                    and s.parent_name == cls.name
                    and cls.line_start <= s.line_start <= cls.line_end
                ]

            for mid in class_mids:
                msym = graph.symbols[mid]
                m_header = header_chunk(clean_lines, msym.line_start, msym.line_end)
                route = extract_spring_route(m_header)
                if route is None:
                    continue
                http_method, sub_path = route
                full_path = join_http_path(cls_prefix, sub_path)
                canon_path = canonicalize_route_path(full_path)
                if canon_path == "/" and not sub_path and not cls_prefix:
                    continue

                if is_feign:
                    feign_methods.append(
                        {
                            "symbol_id": mid,
                            "class_name": cls.name,
                            "method_name": msym.name,
                            "service_name": service_name,
                            "http_method": http_method,
                            "full_path": full_path,
                            "canon_path": canon_path,
                            "file_path": rel,
                            "line": msym.line_start,
                        }
                    )
                    feign_type_methods[cls.name][msym.name] = mid
                elif is_ctrl and not msym.is_declaration:
                    providers_by_path[canon_path].append(
                        {
                            "symbol_id": mid,
                            "class_name": cls.name,
                            "method_name": msym.name,
                            "http_method": http_method,
                            "full_path": full_path,
                            "file_path": rel,
                            "line": msym.line_start,
                        }
                    )

    if not feign_methods or not providers_by_path:
        return 0

    # Ensure callers invoking injected FeignClient fields have an edge to the Feign interface method.
    if feign_type_methods:
        feign_type_names = set(feign_type_methods)
        field_decl_re = re.compile(
            r"\b(?:"
            + "|".join(re.escape(t) for t in sorted(feign_type_names))
            + r")\s+([A-Za-z_][A-Za-z0-9_]*)\s*[;,=)]"
        )
        for _rel, syms, _lines, clean_source in jvm_files:
            clean_lines = clean_source.splitlines()
            for cls in syms:
                if cls.kind not in {"class", "interface"} or cls.name in feign_type_names:
                    continue
                cls_body = "\n".join(
                    clean_lines[max(0, cls.line_start - 1) : min(len(clean_lines), cls.line_end)]
                )
                field_to_feign: dict[str, str] = {}
                for tname in feign_type_names:
                    for fm in re.finditer(
                        rf"\b{re.escape(tname)}\s+([A-Za-z_][A-Za-z0-9_]*)\s*[;,=)]",
                        cls_body,
                    ):
                        field_to_feign[fm.group(1)] = tname
                if not field_to_feign and not field_decl_re.search(cls_body):
                    continue
                for mlist in graph.methods_by_class.get(cls.symbol_id, {}).values():
                    for caller_id in mlist:
                        csym = graph.symbols[caller_id]
                        if csym.is_declaration:
                            continue
                        m_body = "\n".join(
                            clean_lines[
                                max(0, csym.line_start - 1) : min(len(clean_lines), csym.line_end)
                            ]
                        )
                        for fname, tname in field_to_feign.items():
                            for cm in re.finditer(
                                rf"\b{re.escape(fname)}\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                                m_body,
                            ):
                                target_mid = feign_type_methods[tname].get(cm.group(1))
                                if target_mid and target_mid != caller_id:
                                    call_line = csym.line_start + m_body.count("\n", 0, cm.start())
                                    add_edge(
                                        graph,
                                        caller_id,
                                        target_mid,
                                        "di_binding",
                                        call_line,
                                        confidence=0.9,
                                        detail=f"feign_client:{tname}.{cm.group(1)}",
                                    )

    edges_added = 0
    for fitem in feign_methods:
        if edges_added >= max_edges:
            break
        candidates = [
            p
            for p in providers_by_path.get(fitem["canon_path"], ())
            if p["symbol_id"] != fitem["symbol_id"]
            and (
                fitem["http_method"] == "ANY"
                or p["http_method"] == "ANY"
                or fitem["http_method"] == p["http_method"]
            )
            and (fitem["canon_path"] != "/" or fitem["method_name"] == p["method_name"])
        ]
        if not candidates:
            continue
        svc_tokens = [
            tok for tok in re.split(r"[-_./]+", fitem["service_name"].lower()) if len(tok) >= 3
        ]

        def _prov_score(
            prov: dict[str, Any], tokens: list[str] = svc_tokens
        ) -> tuple[int, str, int]:
            hay = f"{prov['file_path']} {prov['class_name']}".lower()
            svc_match = 0 if (tokens and any(tok in hay for tok in tokens)) else 1
            return (svc_match, prov["file_path"], prov["line"])

        candidates.sort(key=_prov_score)
        for prov in candidates[:max_impls]:
            if edges_added >= max_edges:
                break
            detail = f"feign:{fitem['http_method']} {fitem['full_path']}"
            if fitem["service_name"]:
                detail += f" [{fitem['service_name']}]"
            if add_edge(
                graph,
                fitem["symbol_id"],
                prov["symbol_id"],
                "rpc_call",
                fitem["line"],
                confidence=0.9,
                detail=detail,
            ):
                edges_added += 1
            record_metadata(
                graph,
                "cross_service_bridges",
                {
                    "family": "spring_feign",
                    "protocol": "http_rpc",
                    "service": fitem["service_name"],
                    "route": f"{fitem['http_method']} {fitem['full_path']}",
                    "src_file": fitem["file_path"],
                    "src_symbol": graph.symbols[fitem["symbol_id"]].qualified_name,
                    "dst_file": prov["file_path"],
                    "dst_symbol": graph.symbols[prov["symbol_id"]].qualified_name,
                    "line": fitem["line"],
                },
            )
    return edges_added


def _apply_dubbo_bridges(
    graph: Any,
    jvm_files: list[tuple[str, list[Any], list[str], str]],
    *,
    max_impls: int,
) -> int:
    """Link Apache Dubbo ``@DubboReference``/``@Reference`` consumers to ``@DubboService``/``@Service`` providers."""
    max_edges = _csb_attr("MAX_EDGES_PER_FAMILY", MAX_EDGES_PER_FAMILY)
    header_chunk = _csb_attr("_header_chunk", _header_chunk)
    extract_attr_str = _csb_attr("_extract_attr_str", _extract_attr_str)
    add_edge = _csb_attr("_add_edge", _add_edge)
    record_metadata = _csb_attr("_record_metadata", _record_metadata)

    providers_by_iface: dict[str, list[dict[str, Any]]] = defaultdict(list)
    consumers: list[dict[str, Any]] = []

    for rel, syms, _lines, clean_source in jvm_files:
        clean_lines = clean_source.splitlines()
        has_dubbo_import = bool(_DUBBO_IMPORT_RE.search(clean_source))
        for cls in syms:
            if cls.kind not in {"class", "interface"}:
                continue
            cls_header = header_chunk(clean_lines, cls.line_start, cls.line_end)
            svc_m = _DUBBO_SERVICE_RE.search(cls_header)
            if svc_m and cls.kind == "class":
                ann_name = svc_m.group("ann")
                args = svc_m.group("args") or ""
                has_dubbo_attrs = bool(
                    re.search(r"\b(?:interfaceClass|version|group|protocol)\s*=", args)
                )
                if ann_name == "DubboService" or has_dubbo_import or has_dubbo_attrs:
                    ifaces: list[str] = []
                    ic_m = re.search(r"\binterfaceClass\s*=\s*([A-Z][A-Za-z0-9_]*)\.class", args)
                    if ic_m:
                        ifaces.append(ic_m.group(1))
                    impl_m = _JAVA_IMPLEMENTS_RE.search(cls_header)
                    if impl_m:
                        for raw_iface in impl_m.group(1).split(","):
                            cleaned = re.sub(r"<[^>]*>", "", raw_iface).strip().rsplit(".", 1)[-1]
                            if cleaned and cleaned not in ifaces and cleaned != "Serializable":
                                ifaces.append(cleaned)
                    version = extract_attr_str(args, "version", allow_positional=False)
                    group = extract_attr_str(args, "group", allow_positional=False)
                    for iface in ifaces:
                        providers_by_iface[iface].append(
                            {
                                "class_id": cls.symbol_id,
                                "class_name": cls.name,
                                "file_path": rel,
                                "version": version,
                                "group": group,
                            }
                        )

            cls_body = "\n".join(
                clean_lines[max(0, cls.line_start - 1) : min(len(clean_lines), cls.line_end)]
            )
            for ref_m in _DUBBO_REF_RE.finditer(cls_body):
                ann_name = ref_m.group("ann")
                args = ref_m.group("args") or ""
                has_dubbo_attrs = bool(
                    re.search(r"\b(?:interfaceClass|version|group|check|url)\s*=", args)
                )
                if ann_name == "Reference" and not (has_dubbo_import or has_dubbo_attrs):
                    # Defer check: allow legacy @Reference only if matching Dubbo provider exists later.
                    needs_provider_confirm = True
                else:
                    needs_provider_confirm = False
                ic_m = re.search(r"\binterfaceClass\s*=\s*([A-Z][A-Za-z0-9_]*)\.class", args)
                iface_type = ic_m.group(1) if ic_m else ref_m.group("type")
                consumers.append(
                    {
                        "class_id": cls.symbol_id,
                        "class_name": cls.name,
                        "file_path": rel,
                        "field_name": ref_m.group("field"),
                        "iface_type": iface_type,
                        "version": extract_attr_str(args, "version", allow_positional=False),
                        "group": extract_attr_str(args, "group", allow_positional=False),
                        "needs_provider_confirm": needs_provider_confirm,
                        "clean_lines": clean_lines,
                    }
                )

    if not providers_by_iface or not consumers:
        return 0

    edges_added = 0
    for cons in consumers:
        if edges_added >= max_edges:
            break
        providers = providers_by_iface.get(cons["iface_type"], ())
        if not providers:
            continue
        compatible: list[dict[str, Any]] = []
        for prov in providers:
            if prov["class_id"] == cons["class_id"]:
                continue
            if cons["version"] and prov["version"] and cons["version"] != prov["version"]:
                continue
            if cons["group"] and prov["group"] and cons["group"] != prov["group"]:
                continue
            compatible.append(prov)
        if not compatible:
            continue

        clean_lines = cons["clean_lines"]
        field_name = cons["field_name"]
        call_re = re.compile(rf"\b{re.escape(field_name)}\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        for mlist in graph.methods_by_class.get(cons["class_id"], {}).values():
            for caller_id in mlist:
                csym = graph.symbols[caller_id]
                if csym.is_declaration:
                    continue
                m_body = "\n".join(
                    clean_lines[max(0, csym.line_start - 1) : min(len(clean_lines), csym.line_end)]
                )
                for cm in call_re.finditer(m_body):
                    if edges_added >= max_edges:
                        break
                    mname = cm.group(1)
                    call_line = csym.line_start + m_body.count("\n", 0, cm.start())
                    for prov in compatible[:max_impls]:
                        for prov_mid in graph.methods_by_class.get(prov["class_id"], {}).get(
                            mname, ()
                        ):
                            psym = graph.symbols[prov_mid]
                            if psym.is_declaration or prov_mid == caller_id:
                                continue
                            detail = f"dubbo:{cons['iface_type']}.{mname}"
                            if prov["version"]:
                                detail += f"@{prov['version']}"
                            if add_edge(
                                graph,
                                caller_id,
                                prov_mid,
                                "rpc_call",
                                call_line,
                                confidence=0.92,
                                detail=detail,
                                upgrade_direct=True,
                            ):
                                edges_added += 1
                            record_metadata(
                                graph,
                                "cross_service_bridges",
                                {
                                    "family": "apache_dubbo",
                                    "protocol": "dubbo_rpc",
                                    "interface": cons["iface_type"],
                                    "method": mname,
                                    "version": prov["version"],
                                    "src_file": cons["file_path"],
                                    "src_symbol": csym.qualified_name,
                                    "dst_file": prov["file_path"],
                                    "dst_symbol": psym.qualified_name,
                                    "line": call_line,
                                },
                            )
    return edges_added
