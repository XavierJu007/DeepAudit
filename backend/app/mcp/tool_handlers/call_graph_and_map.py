"""MCP handlers for project map, call-chain tracing, reverse slice, diff cone, and call graph."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import ProjectPermission
from app.mcp.protocol import (
    INVALID_PARAMS,
    UNTRUSTED_DATA_NOTICE,
    MCPError,
    sanitize_mcp_text,
)
from app.models.user import User
from app.services.nornelle_whitebox import (
    compute_project_diff_cone,
    compute_project_reverse_slice,
    export_project_call_graph,
)
from app.utils.async_utils import run_joined_in_thread

from . import _mt_attr
from .common import (
    _optional_bool,
    _optional_int,
    _optional_str,
    _optional_str_list,
    _require_permission,
    _require_str,
    _translate_http_error,
)
from .specs import TraceDirection
from .workspace import (
    _open_zip_workspace,
    _rel_path_from_roots,
    _resolve_project_and_v2_task,
    _strip_roots_dict,
    _strip_roots_text,
    _validate_rel_filter_path,
)


async def _exec_shadowlens_project_map(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _optional_str(args, "project_id")
    task_id = _optional_str(args, "task_id")
    project, task = await _mt_attr("_resolve_project_and_v2_task", _resolve_project_and_v2_task)(
        db, current_user, project_id, task_id
    )

    raw_repo_stats = task.repo_stats if task is not None else None
    repo_stats: dict[str, Any] = raw_repo_stats if isinstance(raw_repo_stats, dict) else {}
    raw_recon = repo_stats.get("recon_model")
    recon_model: dict[str, Any] = raw_recon if isinstance(raw_recon, dict) else {}

    raw_baseline = recon_model.get("baseline_project_map")
    if not isinstance(raw_baseline, dict):
        fallback_baseline = repo_stats.get("baseline_project_map")
        raw_baseline = fallback_baseline if isinstance(fallback_baseline, dict) else None
    raw_project_map = (
        repo_stats.get("project_map") if isinstance(repo_stats.get("project_map"), dict) else None
    )
    raw_reconciliation = (
        repo_stats.get("entrypoint_reconciliation")
        if isinstance(repo_stats.get("entrypoint_reconciliation"), dict)
        else None
    )
    raw_flows = repo_stats.get("high_risk_flows")
    high_risk_flows = list(raw_flows) if isinstance(raw_flows, list) else []

    raw_anomalies = recon_model.get("business_logic_anomalies")
    if not isinstance(raw_anomalies, list):
        fallback_anomalies = repo_stats.get("business_logic_anomalies")
        raw_anomalies = fallback_anomalies if isinstance(fallback_anomalies, list) else []

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project.id,
        "task_id": task.id if task is not None else None,
        "task_status": task.status if task is not None else None,
        "engine_version": task.engine_version if task is not None else None,
        "has_project_map": bool(raw_baseline or raw_project_map),
        "baseline_project_map": raw_baseline,
        "project_map": raw_project_map,
        "entrypoint_reconciliation": raw_reconciliation,
        "high_risk_flows": high_risk_flows,
        "business_logic_anomalies": list(raw_anomalies),
    }


def _trace_call_chain_sync(
    workspace_dir: Path,
    roots: tuple[Path, ...],
    *,
    symbol: str | None,
    file_path: str | None,
    entrypoint: str | None,
    sink: str | None,
    direction: TraceDirection,
    max_hops: int,
    max_paths: int,
) -> dict[str, Any]:
    from app.services.audit_engine.call_chain_engine import CallSupergraph
    from app.services.audit_engine.intelligence.indexer import CodeIndex

    with CodeIndex(workspace_dir) as code_index:
        code_index.build()
        graph = CallSupergraph.from_code_index(code_index)

        discovered_sinks = graph.discover_builtin_sinks(max_sinks=120)
        target_sinks: list[dict[str, Any]] = []
        if sink:
            sink_q = sink.lower()
            seen_sink_locs: set[tuple[str, int]] = set()
            for item in discovered_sinks:
                item_file = _rel_path_from_roots(item.get("file_path"), roots)
                item_line = int(item.get("line") or 1)
                enc = graph._enclosing_symbol(item_file, item_line)
                haystacks = [
                    str(item.get("pattern_id") or "").lower(),
                    str(item.get("cwe_id") or "").lower(),
                    item_file.lower(),
                ]
                if enc is not None:
                    haystacks.extend((enc.name.lower(), enc.qualified_name.lower()))
                if any(sink_q in text for text in haystacks if text):
                    target_sinks.append(item)
                    seen_sink_locs.add((item_file, item_line))

            added_symbol_sinks = 0
            for sym in graph.symbols.values():
                if sym.kind not in {"function", "method", "route"}:
                    continue
                if (
                    sink_q in sym.name.lower()
                    or sink_q in sym.qualified_name.lower()
                    or sink_q in sym.file_path.lower()
                ):
                    loc = (sym.file_path, sym.line_start)
                    if loc not in seen_sink_locs:
                        seen_sink_locs.add(loc)
                        target_sinks.append(
                            {
                                "file_path": sym.file_path,
                                "line": sym.line_start,
                                "pattern_id": f"symbol:{sym.qualified_name}",
                                "cwe_id": None,
                                "severity": "medium",
                            }
                        )
                        added_symbol_sinks += 1
                        if added_symbol_sinks >= 30:
                            break
        else:
            target_sinks = discovered_sinks

        extra_entrypoints: list[str] = []
        ep_q = entrypoint.lower() if entrypoint else None
        if ep_q:
            for sid, sym in graph.symbols.items():
                if sym.kind not in {"function", "method", "route"}:
                    continue
                if (
                    ep_q in sym.name.lower()
                    or ep_q in sym.qualified_name.lower()
                    or ep_q in sym.file_path.lower()
                ):
                    extra_entrypoints.append(sid)

        raw_chains = graph.trace_multi_hop_chains(
            entrypoints=extra_entrypoints,
            sinks=target_sinks,
            max_hops=max_hops,
            max_chains=max(max_paths * 3, 60),
        )

        sym_q = symbol.lower() if symbol else None
        filtered_chains = []
        for chain in raw_chains:
            if ep_q:
                ep_match = (
                    ep_q in (chain.entrypoint_label or "").lower()
                    or ep_q in (chain.entrypoint_file or "").lower()
                    or (
                        bool(chain.hops)
                        and (
                            ep_q in str(chain.hops[0].get("symbol") or "").lower()
                            or ep_q in str(chain.hops[0].get("file_path") or "").lower()
                        )
                    )
                )
                if not ep_match:
                    continue
            if sym_q:
                hop_match = any(
                    (
                        sym_q in str(hop.get("symbol") or "").lower()
                        or sym_q in str(hop.get("file_path") or "").lower()
                    )
                    and (
                        file_path is None
                        or _rel_path_from_roots(hop.get("file_path"), roots) == file_path
                    )
                    for hop in chain.hops
                )
                if not hop_match:
                    continue
            elif file_path is not None:
                if file_path not in {_rel_path_from_roots(f, roots) for f in chain.files}:
                    continue
            filtered_chains.append(chain)

        serialized_paths: list[dict[str, Any]] = []
        for chain in filtered_chains[:max_paths]:
            serialized_paths.append(
                {
                    "kind": "entrypoint_to_sink",
                    "chain_id": chain.chain_id,
                    "entrypoint": _strip_roots_text(chain.entrypoint_label, roots),
                    "entrypoint_file": _rel_path_from_roots(chain.entrypoint_file, roots),
                    "sink": _strip_roots_text(chain.sink_label, roots),
                    "sink_file": _rel_path_from_roots(chain.sink_file, roots),
                    "sink_line": chain.sink_line,
                    "hop_count": chain.hop_count,
                    "severity": chain.severity,
                    "pattern_id": chain.pattern_id,
                    "cwe_id": chain.cwe_id,
                    "edge_kinds": list(chain.edge_kinds),
                    "files": [_rel_path_from_roots(f, roots) for f in chain.files],
                    "hops": [
                        {
                            "symbol": _strip_roots_text(str(hop.get("symbol") or ""), roots),
                            "file_path": _rel_path_from_roots(hop.get("file_path"), roots),
                            "line": hop.get("line"),
                            "line_start": hop.get("line_start"),
                            "line_end": hop.get("line_end"),
                            "edge_kind": hop.get("edge_kind"),
                        }
                        for hop in chain.hops
                    ],
                    "guards_along_chain": [
                        {
                            "file_path": _rel_path_from_roots(g.get("file_path"), roots),
                            "line": g.get("line"),
                            "symbol": _strip_roots_text(str(g.get("symbol") or ""), roots),
                            "kind": g.get("kind"),
                            "detail": _strip_roots_text(str(g.get("detail") or ""), roots),
                        }
                        for g in chain.guards_along_chain
                    ],
                }
            )

        symbol_trace: dict[str, Any] | None = None
        total_paths = len(filtered_chains)
        if symbol:
            raw_trace = graph.trace_symbol(
                symbol,
                file_path=file_path,
                direction=direction,
                max_hops=max_hops,
                max_nodes=80,
            )
            trace_paths = [
                [_strip_roots_text(step, roots) for step in path_steps]
                for path_steps in (raw_trace.get("paths") or [])[:max_paths]
            ]
            symbol_trace = _strip_roots_dict(
                {
                    "found": bool(raw_trace.get("found")),
                    "root": raw_trace.get("root"),
                    "nodes": raw_trace.get("nodes") or [],
                    "edges": raw_trace.get("edges") or [],
                    "paths": trace_paths,
                    "edge_kinds": raw_trace.get("edge_kinds") or [],
                    "guards": raw_trace.get("guards") or [],
                    "truncated": bool(raw_trace.get("truncated")),
                },
                roots,
            )
            if not serialized_paths and trace_paths:
                serialized_paths = [
                    {
                        "kind": "symbol_path",
                        "hop_count": len(steps),
                        "steps": steps,
                    }
                    for steps in trace_paths[:max_paths]
                ]
                total_paths = len(raw_trace.get("paths") or [])

        return _strip_roots_dict(
            {
                "source_available": True,
                "mode": "symbol" if symbol else "entrypoint_to_sink",
                "filters": {
                    "symbol": symbol,
                    "file_path": file_path,
                    "entrypoint": entrypoint,
                    "sink": sink,
                    "direction": direction,
                    "max_hops": max_hops,
                    "max_paths": max_paths,
                },
                "graph_stats": {
                    "symbols": len(graph.symbols),
                    "entrypoints": len(graph.entrypoints),
                    "sinks_discovered": len(discovered_sinks),
                },
                "total_paths": total_paths,
                "returned": len(serialized_paths),
                "paths": serialized_paths,
                "symbol_trace": symbol_trace,
            },
            roots,
        )


async def _exec_shadowlens_trace_call_chain(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    symbol = _optional_str(args, "symbol", max_len=200)
    file_path = _validate_rel_filter_path(_optional_str(args, "file_path", max_len=500))
    entrypoint = _optional_str(args, "entrypoint", max_len=200)
    sink = _optional_str(args, "sink", max_len=200)
    raw_direction = _optional_str(args, "direction", max_len=16) or "both"
    direction: TraceDirection
    if raw_direction == "incoming":
        direction = "incoming"
    elif raw_direction == "outgoing":
        direction = "outgoing"
    elif raw_direction == "both":
        direction = "both"
    else:
        raise MCPError(INVALID_PARAMS, f"Invalid direction: {raw_direction}")
    max_hops = _optional_int(args, "max_hops", default=6, minimum=1, maximum=12)
    max_paths = _optional_int(args, "max_paths", default=20, minimum=1, maximum=50)

    project = await _mt_attr("_require_permission", _require_permission)(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    open_ws = _mt_attr("_open_zip_workspace", _open_zip_workspace)
    trace_sync = _mt_attr("_trace_call_chain_sync", _trace_call_chain_sync)
    run_joined_fn = _mt_attr("run_joined_in_thread", run_joined_in_thread)

    async with open_ws(project) as opened:
        if opened is None:
            reason = (
                "Project ZIP archive is not available."
                if project.source_type == "zip"
                else (
                    "Call-chain ZIP analysis requires a ZIP archive "
                    f"(project source_type='{project.source_type}')."
                )
            )
            return {
                "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
                "project_id": project.id,
                "source_available": False,
                "reason": reason,
                "mode": "unavailable",
                "filters": {
                    "symbol": symbol,
                    "file_path": file_path,
                    "entrypoint": entrypoint,
                    "sink": sink,
                    "direction": direction,
                    "max_hops": max_hops,
                    "max_paths": max_paths,
                },
                "graph_stats": {"symbols": 0, "entrypoints": 0, "sinks_discovered": 0},
                "total_paths": 0,
                "returned": 0,
                "paths": [],
                "symbol_trace": None,
            }

        workspace_dir, roots = opened
        try:
            result = await run_joined_fn(
                trace_sync,
                workspace_dir,
                roots,
                symbol=symbol,
                file_path=file_path,
                entrypoint=entrypoint,
                sink=sink,
                direction=direction,
                max_hops=max_hops,
                max_paths=max_paths,
            )
        except Exception as exc:
            raise MCPError(
                -32603,
                sanitize_mcp_text(_strip_roots_text(f"Failed to trace call chain: {exc}", roots)),
            ) from None

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project.id,
        **result,
    }


async def _exec_shadowlens_reverse_slice(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    project = await _mt_attr("_require_permission", _require_permission)(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    raw_headers = args.get("headers")
    headers: dict[str, str] = {}
    if raw_headers is not None:
        if not isinstance(raw_headers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_headers.items()
        ):
            raise MCPError(INVALID_PARAMS, "Parameter 'headers' must be a string-to-string object.")
        headers = raw_headers
    req_payload = {
        "project_id": project_id,
        "request_id": _optional_str(args, "request_id", max_len=128) or "",
        "method": _optional_str(args, "method", max_len=16) or "GET",
        "path": _optional_str(args, "path", max_len=2048) or "/",
        "status_code": _optional_int(args, "status_code", default=0, minimum=0, maximum=599),
        "block_reason": _optional_str(args, "block_reason", max_len=500) or "",
        "waf_matched": _optional_bool(args, "waf_matched", default=False),
        "param_names": _optional_str_list(args, "param_names", max_items=64) or [],
        "headers": headers,
        "max_depth": _optional_int(args, "max_depth", default=6, minimum=1, maximum=16),
        "branch": _optional_str(args, "branch", max_len=255),
    }
    reverse_slice_fn = _mt_attr("compute_project_reverse_slice", compute_project_reverse_slice)
    try:
        result = await reverse_slice_fn(
            db, project, current_user, req_payload, source="shadowlens_mcp"
        )
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    except ValueError as exc:
        raise MCPError(INVALID_PARAMS, str(exc)) from None
    return {"untrusted_data_notice": UNTRUSTED_DATA_NOTICE, **result}


async def _exec_shadowlens_diff_cone(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    raw_diff = args.get("unified_diff")
    if not isinstance(raw_diff, str) or not raw_diff.strip():
        raise MCPError(INVALID_PARAMS, "Parameter 'unified_diff' must be a non-empty string.")
    project = await _mt_attr("_require_permission", _require_permission)(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    req_payload = {
        "project_id": project_id,
        "unified_diff": raw_diff,
        "branch": _optional_str(args, "branch", max_len=255),
        "max_reverse_hops": _optional_int(
            args, "max_reverse_hops", default=8, minimum=0, maximum=32
        ),
        "max_forward_hops": _optional_int(
            args, "max_forward_hops", default=8, minimum=0, maximum=32
        ),
        "max_nodes": _optional_int(args, "max_nodes", default=2048, minimum=1, maximum=16384),
    }
    diff_cone_fn = _mt_attr("compute_project_diff_cone", compute_project_diff_cone)
    try:
        result = await diff_cone_fn(db, project, current_user, req_payload)
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    except ValueError as exc:
        raise MCPError(INVALID_PARAMS, str(exc)) from None
    return {"untrusted_data_notice": UNTRUSTED_DATA_NOTICE, **result}


async def _exec_shadowlens_get_call_graph(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    branch = _optional_str(args, "branch", max_len=255)
    max_symbols = _optional_int(args, "max_symbols", default=4000, minimum=1, maximum=20000)
    max_edges = _optional_int(args, "max_edges", default=12000, minimum=1, maximum=60000)
    project = await _mt_attr("_require_permission", _require_permission)(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    export_cg_fn = _mt_attr("export_project_call_graph", export_project_call_graph)
    try:
        result = await export_cg_fn(
            db, project, current_user, branch=branch, max_symbols=max_symbols, max_edges=max_edges
        )
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    except ValueError as exc:
        raise MCPError(INVALID_PARAMS, str(exc)) from None
    return {"untrusted_data_notice": UNTRUSTED_DATA_NOTICE, **result}
