"""gRPC .proto schema parser and Go/Java/Python RPC bridge resolver."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from . import _csb_attr
from .constants import (
    _PROTO_PACKAGE_RE,
    _PROTO_RPC_RE,
    _PROTO_SERVICE_RE,
    MAX_EDGES_PER_FAMILY,
    MAX_PROTO_FILES,
    MAX_WALK_FILES,
)
from .repo_graph import _add_edge, _read_bounded_text, _record_metadata, _walk_repo_files
from .text_utils import (
    _camel_to_snake,
    _extract_balanced_block,
    _header_chunk,
    _lowercase_first,
    strip_comments_preserve_lines,
)


def parse_proto_services(
    repo_root: Path,
    *,
    max_files: int | None = None,
) -> list[dict[str, Any]]:
    """Deterministically parse ``.proto`` ``service`` and ``rpc`` definitions under ``repo_root``."""
    proto_limit = _csb_attr("MAX_PROTO_FILES", MAX_PROTO_FILES) if max_files is None else max_files
    walk_limit = _csb_attr("MAX_WALK_FILES", MAX_WALK_FILES)
    walk_repo_files = _csb_attr("_walk_repo_files", _walk_repo_files)
    read_bounded_text = _csb_attr("_read_bounded_text", _read_bounded_text)
    strip_comments = _csb_attr("strip_comments_preserve_lines", strip_comments_preserve_lines)
    extract_balanced_block = _csb_attr("_extract_balanced_block", _extract_balanced_block)

    proto_defs: list[dict[str, Any]] = []
    proto_count = 0
    for rel, fpath in walk_repo_files(repo_root, max_files=walk_limit, skip_tests=True):
        if not rel.lower().endswith(".proto"):
            continue
        proto_count += 1
        if proto_count > proto_limit:
            break
        raw = read_bounded_text(fpath)
        if not raw:
            continue
        clean = strip_comments(raw, style="c")
        pkg_m = _PROTO_PACKAGE_RE.search(clean)
        pkg_name = pkg_m.group(1) if pkg_m else ""
        for svc_m in _PROTO_SERVICE_RE.finditer(clean):
            svc_name = svc_m.group(1)
            open_idx = svc_m.end() - 1
            body, _close = extract_balanced_block(clean, open_idx, "{", "}")
            body_start_line = clean.count("\n", 0, open_idx) + 1
            rpcs: list[dict[str, Any]] = []
            for rpc_m in _PROTO_RPC_RE.finditer(body):
                rpc_line = body_start_line + body.count("\n", 0, rpc_m.start())
                rpcs.append(
                    {
                        "name": rpc_m.group(1),
                        "request_type": rpc_m.group(2),
                        "response_type": rpc_m.group(3),
                        "line": rpc_line,
                    }
                )
            if rpcs:
                proto_defs.append(
                    {
                        "file_path": rel,
                        "package": pkg_name,
                        "service": svc_name,
                        "rpcs": rpcs,
                    }
                )
    return proto_defs


def _apply_grpc_proto_bridges(
    graph: Any,
    *,
    repo_root: Path,
    clean_by_file: dict[str, tuple[str, list[Any], str]],
    max_impls: int,
) -> int:
    """Link Go/Java/Python gRPC clients to server handlers via ``.proto`` service/rpc schemas."""
    max_edges = _csb_attr("MAX_EDGES_PER_FAMILY", MAX_EDGES_PER_FAMILY)
    parse_protos = _csb_attr("parse_proto_services", parse_proto_services)
    header_chunk = _csb_attr("_header_chunk", _header_chunk)
    lowercase_first = _csb_attr("_lowercase_first", _lowercase_first)
    camel_to_snake = _csb_attr("_camel_to_snake", _camel_to_snake)
    add_edge = _csb_attr("_add_edge", _add_edge)
    record_metadata = _csb_attr("_record_metadata", _record_metadata)

    proto_defs = parse_protos(repo_root)
    if not proto_defs:
        return 0

    # Map service_name -> {rpc_name: proto_rel_path}
    rpc_catalog: dict[str, dict[str, str]] = defaultdict(dict)
    for pdef in proto_defs:
        svc = pdef["service"]
        for rpc in pdef["rpcs"]:
            rpc_catalog[svc].setdefault(rpc["name"], pdef["file_path"])

    service_names = sorted(rpc_catalog)
    servers_by_rpc: dict[tuple[str, str], list[str]] = defaultdict(list)

    # Pre-collect Go Register<Service>Server(srv, &Impl{}) bindings across files.
    go_registered_structs: dict[str, set[str]] = defaultdict(set)
    for _rel, (lang, _syms, clean_src) in clean_by_file.items():
        if lang != "go":
            continue
        for svc in service_names:
            for reg_m in re.finditer(
                rf"\bRegister{re.escape(svc)}Server\s*\([^,]+,\s*&?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)",
                clean_src,
            ):
                go_registered_structs[svc].add(reg_m.group(1))

    # Pass 1: Locate server handler methods across Go, Java/Kotlin, and Python.
    for _rel, (lang, syms, clean_src) in clean_by_file.items():
        clean_lines = clean_src.splitlines()
        if lang == "go":
            for sym in syms:
                if sym.kind != "struct":
                    continue
                struct_body = "\n".join(
                    clean_lines[max(0, sym.line_start - 1) : min(len(clean_lines), sym.line_end)]
                )
                for svc in service_names:
                    matches_svc = (
                        bool(
                            re.search(
                                rf"\b(?:Unimplemented|Unsafe){re.escape(svc)}Server\b",
                                struct_body,
                            )
                        )
                        or sym.name in go_registered_structs.get(svc, ())
                        or (
                            svc.lower() in sym.name.lower()
                            and "server" in sym.name.lower()
                            and "grpc" in clean_src.lower()
                        )
                    )
                    if not matches_svc:
                        continue
                    for rpc_name in rpc_catalog[svc]:
                        for mid in graph.methods_by_class.get(sym.symbol_id, {}).get(rpc_name, ()):
                            msym = graph.symbols[mid]
                            if (
                                not msym.is_declaration
                                and mid not in servers_by_rpc[(svc, rpc_name)]
                            ):
                                servers_by_rpc[(svc, rpc_name)].append(mid)
                                msym.is_entrypoint = True

        elif lang in {"java", "kotlin"}:
            for sym in syms:
                if sym.kind != "class":
                    continue
                hdr = header_chunk(clean_lines, sym.line_start, sym.line_end)
                for svc in service_names:
                    if not re.search(rf"\b{re.escape(svc)}ImplBase\b", hdr):
                        continue
                    for rpc_name in rpc_catalog[svc]:
                        java_names = {lowercase_first(rpc_name), rpc_name}
                        for candidate_name in java_names:
                            for mid in graph.methods_by_class.get(sym.symbol_id, {}).get(
                                candidate_name, ()
                            ):
                                msym = graph.symbols[mid]
                                if (
                                    not msym.is_declaration
                                    and mid not in servers_by_rpc[(svc, rpc_name)]
                                ):
                                    servers_by_rpc[(svc, rpc_name)].append(mid)
                                    msym.is_entrypoint = True

        elif lang == "python":
            py_registered_servicer_classes: dict[str, set[str]] = defaultdict(set)
            for svc in service_names:
                for reg_m in re.finditer(
                    rf"\badd_{re.escape(svc)}Servicer_to_server\s*\(\s*([A-Za-z_]\w*)\s*\(",
                    clean_src,
                ):
                    py_registered_servicer_classes[svc].add(reg_m.group(1))
            for sym in syms:
                if sym.kind != "class":
                    continue
                hdr = header_chunk(clean_lines, sym.line_start, sym.line_end)
                for svc in service_names:
                    is_servicer = bool(re.search(rf"\b{re.escape(svc)}Servicer\b", hdr)) or (
                        sym.name in py_registered_servicer_classes.get(svc, ())
                    )
                    if not is_servicer:
                        continue
                    for rpc_name in rpc_catalog[svc]:
                        py_names = {rpc_name, camel_to_snake(rpc_name)}
                        for candidate_name in py_names:
                            for mid in graph.methods_by_class.get(sym.symbol_id, {}).get(
                                candidate_name, ()
                            ):
                                msym = graph.symbols[mid]
                                if (
                                    not msym.is_declaration
                                    and mid not in servers_by_rpc[(svc, rpc_name)]
                                ):
                                    servers_by_rpc[(svc, rpc_name)].append(mid)
                                    msym.is_entrypoint = True

    if not servers_by_rpc:
        return 0

    # Pass 2: Locate client call sites across Go, Java/Kotlin, and Python and wire rpc_call edges.
    edges_added = 0
    for rel, (lang, syms, clean_src) in clean_by_file.items():
        if edges_added >= max_edges:
            break
        if lang not in {"go", "java", "kotlin", "python"}:
            continue
        clean_lines = clean_src.splitlines()

        for svc in service_names:
            rpcs = rpc_catalog[svc]
            if not any((svc, r) in servers_by_rpc for r in rpcs):
                continue

            client_vars: set[str] = set()
            direct_chain_patterns: list[re.Pattern[str]] = []

            if lang == "go":
                for m in re.finditer(
                    rf"\b([A-Za-z_]\w*)\s*:?=\s*(?:[A-Za-z_]\w*\.)?New{re.escape(svc)}Client\s*\(",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for m in re.finditer(
                    rf"\b([A-Za-z_]\w*)\s+\*?(?:[A-Za-z_]\w*\.)?{re.escape(svc)}Client\b",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for rpc_name in rpcs:
                    direct_chain_patterns.append(
                        re.compile(
                            rf"\bNew{re.escape(svc)}Client\s*\([^)]*\)\s*\.\s*({re.escape(rpc_name)})\s*\("
                        )
                    )

            elif lang in {"java", "kotlin"}:
                for m in re.finditer(
                    rf"\b{re.escape(svc)}(?:Blocking|Future)?Stub\s+([A-Za-z_]\w*)\b",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for m in re.finditer(
                    rf"\b([A-Za-z_]\w*)\s*=\s*{re.escape(svc)}Grpc\.new(?:Blocking|Future)?Stub\s*\(",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for rpc_name in rpcs:
                    j_alt = f"{re.escape(lowercase_first(rpc_name))}|{re.escape(rpc_name)}"
                    direct_chain_patterns.append(
                        re.compile(
                            rf"\b{re.escape(svc)}Grpc\.new(?:Blocking|Future)?Stub\s*\([^)]*\)\s*\.\s*({j_alt})\s*\("
                        )
                    )

            elif lang == "python":
                for m in re.finditer(
                    rf"\b(?:self\.)?([A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*(?:[A-Za-z_][\w.]*\.)?{re.escape(svc)}Stub\s*\(",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for m in re.finditer(
                    rf"\b([A-Za-z_]\w*)\s*:\s*(?:[A-Za-z_][\w.]*\.)?{re.escape(svc)}Stub\b",
                    clean_src,
                ):
                    client_vars.add(m.group(1))
                for rpc_name in rpcs:
                    direct_chain_patterns.append(
                        re.compile(
                            rf"\b{re.escape(svc)}Stub\s*\([^)]*\)\s*\.\s*({re.escape(rpc_name)})\s*\("
                        )
                    )

            if not client_vars and not direct_chain_patterns:
                continue

            for sym in syms:
                if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
                    continue
                body = "\n".join(
                    clean_lines[max(0, sym.line_start - 1) : min(len(clean_lines), sym.line_end)]
                )
                if not body.strip():
                    continue
                for rpc_name, proto_rel in rpcs.items():
                    dst_ids = servers_by_rpc.get((svc, rpc_name), ())
                    if not dst_ids:
                        continue
                    call_names = (
                        {lowercase_first(rpc_name), rpc_name}
                        if lang in {"java", "kotlin"}
                        else {rpc_name}
                    )
                    matched_line: int | None = None
                    if client_vars:
                        vars_pat = "|".join(re.escape(v) for v in sorted(client_vars))
                        meth_pat = "|".join(re.escape(n) for n in sorted(call_names))
                        cm = re.search(
                            rf"\b(?:self\.|this\.)?(?:{vars_pat})\s*\.\s*(?:{meth_pat})\s*\(",
                            body,
                        )
                        if cm:
                            matched_line = sym.line_start + body.count("\n", 0, cm.start())
                    if matched_line is None:
                        for pat in direct_chain_patterns:
                            dm = pat.search(body)
                            if dm and dm.group(1) in call_names:
                                matched_line = sym.line_start + body.count("\n", 0, dm.start())
                                break
                    if matched_line is None:
                        continue
                    for dst_id in dst_ids[:max_impls]:
                        if dst_id == sym.symbol_id or edges_added >= max_edges:
                            continue
                        detail = f"grpc:{svc}.{rpc_name} ({proto_rel})"
                        if add_edge(
                            graph,
                            sym.symbol_id,
                            dst_id,
                            "rpc_call",
                            matched_line,
                            confidence=0.92,
                            detail=detail,
                        ):
                            edges_added += 1
                        record_metadata(
                            graph,
                            "cross_service_bridges",
                            {
                                "family": "grpc",
                                "protocol": "grpc",
                                "proto_file": proto_rel,
                                "service": svc,
                                "rpc": rpc_name,
                                "src_file": rel,
                                "src_symbol": sym.qualified_name,
                                "dst_file": graph.symbols[dst_id].file_path,
                                "dst_symbol": graph.symbols[dst_id].qualified_name,
                                "line": matched_line,
                            },
                        )
    return edges_added
