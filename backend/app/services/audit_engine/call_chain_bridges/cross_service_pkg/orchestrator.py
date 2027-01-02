"""Entry point wiring all 5 cross-service RPC, MQ, and K8s bridge families."""

from __future__ import annotations

import posixpath
from pathlib import Path
from typing import Any

from . import _csb_attr
from .grpc_bridges import _apply_grpc_proto_bridges
from .infra_manifests import scan_infra_manifests
from .mq_bridges import _apply_mq_bridges
from .repo_graph import _file_symbols, _get_lines, _record_metadata
from .spring_dubbo import _apply_dubbo_bridges, _apply_spring_feign_bridges
from .text_utils import strip_comments_preserve_lines


def apply_cross_service_bridges(
    graph: Any,
    *,
    file_lines: dict[str, list[str]],
    syms_by_file: dict[str, list[Any]],
) -> dict[str, Any]:
    """Wire all 5 cross-service RPC/MQ/K8s bridges onto a duck-typed ``CallSupergraph``."""
    file_symbols = _csb_attr("_file_symbols", _file_symbols)
    get_lines = _csb_attr("_get_lines", _get_lines)
    strip_comments = _csb_attr("strip_comments_preserve_lines", strip_comments_preserve_lines)
    apply_feign = _csb_attr("_apply_spring_feign_bridges", _apply_spring_feign_bridges)
    apply_dubbo = _csb_attr("_apply_dubbo_bridges", _apply_dubbo_bridges)
    apply_grpc = _csb_attr("_apply_grpc_proto_bridges", _apply_grpc_proto_bridges)
    scan_infra = _csb_attr("scan_infra_manifests", scan_infra_manifests)
    record_metadata = _csb_attr("_record_metadata", _record_metadata)
    apply_mq = _csb_attr("_apply_mq_bridges", _apply_mq_bridges)

    max_impls = max(1, int(getattr(graph, "_max_impls_per_interface", 8) or 8))
    all_files = list(
        dict.fromkeys([*file_lines.keys(), *syms_by_file.keys(), *graph.by_file.keys()])
    )

    jvm_files: list[tuple[str, list[Any], list[str], str]] = []
    clean_by_file: dict[str, tuple[str, list[Any], str]] = {}

    for rel in all_files:
        syms = file_symbols(graph, syms_by_file, rel)
        lines = get_lines(graph, file_lines, rel)
        if not lines:
            continue
        if syms:
            lang = syms[0].language
        else:
            ext = posixpath.splitext(rel)[1].lower()
            lang = {
                ".java": "java",
                ".kt": "kotlin",
                ".kts": "kotlin",
                ".go": "go",
                ".py": "python",
                ".ts": "typescript",
                ".tsx": "typescript",
                ".js": "javascript",
                ".jsx": "javascript",
            }.get(ext, "")
        if not lang:
            continue
        raw_source = "\n".join(lines)
        style = "hash" if lang == "python" else "c"
        clean_source = strip_comments(raw_source, style=style)
        clean_by_file[rel] = (lang, syms, clean_source)
        if lang in {"java", "kotlin"}:
            jvm_files.append((rel, syms, lines, clean_source))

    feign_edges = apply_feign(graph, jvm_files, max_impls=max_impls)
    dubbo_edges = apply_dubbo(graph, jvm_files, max_impls=max_impls)

    repo_root = getattr(graph, "repo_root", None)
    grpc_edges = 0
    infra_findings: list[dict[str, Any]] = []
    if isinstance(repo_root, Path) and repo_root.is_dir():
        grpc_edges = apply_grpc(
            graph, repo_root=repo_root, clean_by_file=clean_by_file, max_impls=max_impls
        )
        infra_findings = scan_infra(repo_root)
        for item in infra_findings:
            record_metadata(graph, "infra_manifest_risks", item)

    mq_edges = apply_mq(graph, clean_by_file, max_impls=max_impls)

    return {
        "feign_edges": feign_edges,
        "dubbo_edges": dubbo_edges,
        "grpc_edges": grpc_edges,
        "mq_edges": mq_edges,
        "infra_findings": len(infra_findings),
    }
