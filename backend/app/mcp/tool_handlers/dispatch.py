"""Allowlisted MCP tool dispatcher and response envelope builder."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.mcp.protocol import (
    INVALID_PARAMS,
    MCPError,
    build_tool_response,
    sanitize_mcp_payload,
)
from app.models.user import User

from . import _mt_attr
from .call_graph_and_map import (
    _exec_shadowlens_diff_cone,
    _exec_shadowlens_get_call_graph,
    _exec_shadowlens_project_map,
    _exec_shadowlens_reverse_slice,
    _exec_shadowlens_trace_call_chain,
)
from .core_queries import (
    _exec_get_engine_health,
    _exec_get_finding_evidence,
    _exec_get_project_findings,
    _exec_get_route_matrix,
    _exec_list_projects,
)
from .reports_and_scans import (
    _exec_shadowlens_export_report,
    _exec_shadowlens_governance_overview,
    _exec_shadowlens_instant_scan,
    _exec_shadowlens_prove_sanitizer_bypass,
)
from .sca_and_variants import (
    _exec_shadowlens_reachable_sca,
    _exec_shadowlens_variant_sweep,
)
from .triage_and_diff import (
    _exec_get_task_diff,
    _exec_shadowlens_compare_tasks,
    _exec_shadowlens_get_verified_patches,
    _exec_submit_finding_review,
)


async def execute_tool_payload(
    name: str,
    arguments: dict[str, Any] | None,
    db: AsyncSession,
    current_user: User,
) -> dict[str, Any]:
    """Execute one of the 20 allowlisted tools and return its sanitized dict payload."""
    if arguments is None:
        args: dict[str, Any] = {}
    elif isinstance(arguments, dict):
        args = arguments
    else:
        raise MCPError(INVALID_PARAMS, "Tool arguments must be a JSON object.")

    if name == "list_projects":
        payload = await _mt_attr("_exec_list_projects", _exec_list_projects)(args, db, current_user)
    elif name == "get_project_findings":
        payload = await _mt_attr("_exec_get_project_findings", _exec_get_project_findings)(
            args, db, current_user
        )
    elif name == "get_finding_evidence":
        payload = await _mt_attr("_exec_get_finding_evidence", _exec_get_finding_evidence)(
            args, db, current_user
        )
    elif name == "get_route_matrix":
        payload = await _mt_attr("_exec_get_route_matrix", _exec_get_route_matrix)(
            args, db, current_user
        )
    elif name == "get_task_diff":
        payload = await _mt_attr("_exec_get_task_diff", _exec_get_task_diff)(args, db, current_user)
    elif name == "get_engine_health":
        payload = await _mt_attr("_exec_get_engine_health", _exec_get_engine_health)()
    elif name == "submit_finding_review":
        payload = await _mt_attr("_exec_submit_finding_review", _exec_submit_finding_review)(
            args, db, current_user
        )
    elif name == "shadowlens_project_map":
        payload = await _mt_attr("_exec_shadowlens_project_map", _exec_shadowlens_project_map)(
            args, db, current_user
        )
    elif name == "shadowlens_trace_call_chain":
        payload = await _mt_attr(
            "_exec_shadowlens_trace_call_chain", _exec_shadowlens_trace_call_chain
        )(args, db, current_user)
    elif name == "shadowlens_reachable_sca":
        payload = await _mt_attr("_exec_shadowlens_reachable_sca", _exec_shadowlens_reachable_sca)(
            args, db, current_user
        )
    elif name == "shadowlens_variant_sweep":
        payload = await _mt_attr("_exec_shadowlens_variant_sweep", _exec_shadowlens_variant_sweep)(
            args, db, current_user
        )
    elif name == "shadowlens_export_report":
        payload = await _mt_attr("_exec_shadowlens_export_report", _exec_shadowlens_export_report)(
            args, db, current_user
        )
    elif name == "shadowlens_instant_scan":
        payload = await _mt_attr("_exec_shadowlens_instant_scan", _exec_shadowlens_instant_scan)(
            args
        )
    elif name == "shadowlens_governance_overview":
        payload = await _mt_attr(
            "_exec_shadowlens_governance_overview", _exec_shadowlens_governance_overview
        )(db, current_user)
    elif name == "shadowlens_get_verified_patches":
        payload = await _mt_attr(
            "_exec_shadowlens_get_verified_patches", _exec_shadowlens_get_verified_patches
        )(args, db, current_user)
    elif name == "shadowlens_reverse_slice":
        payload = await _mt_attr("_exec_shadowlens_reverse_slice", _exec_shadowlens_reverse_slice)(
            args, db, current_user
        )
    elif name == "shadowlens_diff_cone":
        payload = await _mt_attr("_exec_shadowlens_diff_cone", _exec_shadowlens_diff_cone)(
            args, db, current_user
        )
    elif name == "shadowlens_get_call_graph":
        payload = await _mt_attr(
            "_exec_shadowlens_get_call_graph", _exec_shadowlens_get_call_graph
        )(args, db, current_user)
    elif name == "shadowlens_compare_tasks":
        payload = await _mt_attr("_exec_shadowlens_compare_tasks", _exec_shadowlens_compare_tasks)(
            args, db, current_user
        )
    elif name == "shadowlens_prove_sanitizer_bypass":
        payload = await _mt_attr(
            "_exec_shadowlens_prove_sanitizer_bypass", _exec_shadowlens_prove_sanitizer_bypass
        )(args)
    else:
        raise MCPError(INVALID_PARAMS, f"Unknown tool: {name}")

    sanitized = _mt_attr("sanitize_mcp_payload", sanitize_mcp_payload)(payload)
    if isinstance(sanitized, dict):
        return sanitized
    return {"value": sanitized}


async def call_tool(
    name: str,
    arguments: dict[str, Any] | None,
    db: AsyncSession,
    current_user: User,
) -> dict[str, Any]:
    """Execute a tool and wrap its sanitized payload into an MCP tools/call result."""
    payload = await _mt_attr("execute_tool_payload", execute_tool_payload)(
        name, arguments, db, current_user
    )
    return _mt_attr("build_tool_response", build_tool_response)(payload, already_sanitized=True)
