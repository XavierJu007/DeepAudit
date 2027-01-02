"""Orchestration runner for deterministic modern protocol and AI/MCP modeling."""

from __future__ import annotations

import ast
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from . import _pm_attr
from .ai_mcp_scanner import _scan_ai_mcp
from .common import _add_finding, _collect_files, empty_modern_protocols
from .constants import _SOURCE_SUFFIXES
from .graphql_scanner import _parse_graphql_sdl, _scan_graphql_text
from .grpc_scanner import _parse_proto, _scan_grpc_source
from .websocket_scanner import _scan_websocket


def model_modern_protocols(project_root: Path, *, max_files: int = 500) -> dict[str, Any]:
    """Deterministically model GraphQL, WebSocket, gRPC, and AI/MCP security surfaces."""
    empty_fn: Callable[[], dict[str, Any]] = _pm_attr(
        "empty_modern_protocols", empty_modern_protocols
    )
    if not project_root or max_files <= 0:
        return empty_fn()

    collect_files = _pm_attr("_collect_files", _collect_files)
    files = collect_files(project_root, max_files)
    if not files:
        return empty_fn()

    parse_graphql_sdl = _pm_attr("_parse_graphql_sdl", _parse_graphql_sdl)
    parse_proto = _pm_attr("_parse_proto", _parse_proto)
    scan_graphql_text = _pm_attr("_scan_graphql_text", _scan_graphql_text)
    source_suffixes = _pm_attr("_SOURCE_SUFFIXES", _SOURCE_SUFFIXES)
    scan_websocket = _pm_attr("_scan_websocket", _scan_websocket)
    scan_grpc_source = _pm_attr("_scan_grpc_source", _scan_grpc_source)
    scan_ai_mcp = _pm_attr("_scan_ai_mcp", _scan_ai_mcp)
    add_finding = _pm_attr("_add_finding", _add_finding)

    result = empty_fn()
    findings: list[dict[str, Any]] = result["findings"]
    seen: set[str] = set()
    gql_detected = False
    first_gql_file = ""

    for rel, full in files:
        try:
            text = full.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        suffix = PurePosixPath(rel).suffix.lower()

        if suffix in {".graphql", ".gql"}:
            gql_detected = True
            first_gql_file = first_gql_file or rel
            schema = parse_graphql_sdl(rel, text)
            result["graphql"]["schemas"].append(schema)
            continue

        if suffix == ".proto":
            result["grpc"]["services"].extend(parse_proto(rel, text))
            continue

        tree: ast.AST | None = None
        if suffix == ".py":
            try:
                tree = ast.parse(text)
            except SyntaxError:
                tree = None

        if scan_graphql_text(rel, text, suffix, result["graphql"], findings, seen, tree=tree):
            gql_detected = True
            first_gql_file = first_gql_file or rel

        if suffix in source_suffixes:
            scan_websocket(rel, text, suffix, result["websocket"], findings, seen)
            scan_grpc_source(rel, text, suffix, result["grpc"], findings, seen)
            scan_ai_mcp(rel, text, suffix, result["ai_mcp"], findings, seen, tree=tree)

    has_limits = bool(result["graphql"]["limit_markers"])
    result["graphql"]["query_limits_configured"] = has_limits
    if gql_detected and not has_limits:
        add_finding(
            findings,
            seen,
            protocol="graphql",
            rule_id="GQL-MISSING-QUERY-LIMITS",
            severity="medium",
            title="GraphQL service lacks query depth, cost, or alias limits",
            file_path=first_gql_file or ".",
            line=1,
            evidence="No depth/complexity/alias limit markers detected",
            remediation="Configure query depth, complexity/cost, and alias limits to prevent nested/batch DoS.",
            cwe="CWE-770",
        )

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(
        key=lambda f: (sev_rank.get(f["severity"], 9), f["protocol"], f["file_path"], f["line"])
    )
    result["summary_counts"] = {
        "graphql_schemas": len(result["graphql"]["schemas"]),
        "graphql_resolvers": len(result["graphql"]["resolvers"]),
        "websocket_endpoints": len(result["websocket"]["endpoints"]),
        "websocket_handlers": len(result["websocket"]["message_handlers"]),
        "grpc_services": len(result["grpc"]["services"]),
        "grpc_servers": len(result["grpc"]["servers"]),
        "llm_calls": len(result["ai_mcp"]["llm_calls"]),
        "mcp_servers": len(result["ai_mcp"]["mcp_servers"]),
        "mcp_tools": len(result["ai_mcp"]["mcp_tools"]),
        "total_findings": len(findings),
        "critical": sum(1 for f in findings if f["severity"] == "critical"),
        "high": sum(1 for f in findings if f["severity"] == "high"),
        "medium": sum(1 for f in findings if f["severity"] == "medium"),
        "low": sum(1 for f in findings if f["severity"] == "low"),
    }
    return result
