"""REST bridge endpoints for Nornelle whitebox queries, status, cache control, and self-check."""

from __future__ import annotations

import importlib
import inspect
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ValidationError
from pydantic_core import ErrorDetails
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.config import settings
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    is_system_admin,
    require_project_permission,
)
from app.db.session import get_db
from app.models.project import Project
from app.models.user import User
from app.services.nornelle_stream_hub import (
    DEFAULT_STREAM_PATH_GRPC,
    STREAM_CAPABILITIES,
    NornelleStreamASGIApp,
    encode_grpc_frame,
    nornelle_stream_hub,
    now_rfc3339,
    redact_safe_text,
    try_decode_grpc_frame,
)

router = APIRouter()

_BRIDGE_CAPABILITIES: tuple[str, ...] = (
    *STREAM_CAPABILITIES,
    "call_graph",
    "verifypack_writeback",
    "mcp_http",
)


def _format_validation_errors(exc: ValidationError) -> list[ErrorDetails]:
    return exc.errors(include_input=False, include_url=False)


async def _read_json_object(request: Request, *, allow_empty: bool = False) -> dict[str, Any]:
    raw = await request.body()
    if not raw.strip():
        if allow_empty:
            return {}
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    try:
        data = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    return data


@router.post("/projects/{project_id}/reverse-slice")
async def project_reverse_slice(
    project_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Compute a reverse slice from route/entry context for an authorized project."""
    project, _ = await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    body = await _read_json_object(request)
    body_pid = body.get("project_id")
    if isinstance(body_pid, str) and body_pid.strip() and body_pid.strip() != project_id:
        raise HTTPException(status_code=400, detail="project_id mismatch")
    body["project_id"] = project_id

    from app.services.nornelle_whitebox import (
        ReverseSliceRequestModel,
        compute_project_reverse_slice_with_meta,
    )

    try:
        req_model = ReverseSliceRequestModel.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=_format_validation_errors(exc)) from exc

    started = time.perf_counter()
    try:
        result, cache_hit = await compute_project_reverse_slice_with_meta(
            db, project, current_user, req_model, source="shadowlens_rest"
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    nornelle_stream_hub.record_reverse_slice(
        project_id=project_id, latency_ms=elapsed_ms, cache_hit=bool(cache_hit)
    )
    return result


@router.post("/projects/{project_id}/diff-cone")
async def project_diff_cone(
    project_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Compute an incremental diff impact cone for an authorized project."""
    project, _ = await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    body = await _read_json_object(request)
    body_pid = body.get("project_id")
    if isinstance(body_pid, str) and body_pid.strip() and body_pid.strip() != project_id:
        raise HTTPException(status_code=400, detail="project_id mismatch")
    body["project_id"] = project_id

    from app.services.nornelle_whitebox import (
        DiffConeRequestModel,
        compute_project_diff_cone_with_meta,
    )

    try:
        req_model = DiffConeRequestModel.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=_format_validation_errors(exc)) from exc

    started = time.perf_counter()
    try:
        result, cache_hit = await compute_project_diff_cone_with_meta(
            db, project, current_user, req_model
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    nornelle_stream_hub.record_diff_cone(
        project_id=project_id, latency_ms=elapsed_ms, cache_hit=bool(cache_hit)
    )
    return result


@router.get("/projects/{project_id}/call-graph")
async def project_call_graph(
    project_id: str,
    branch: str | None = Query(None),
    max_symbols: int = Query(4000, ge=1, le=20000),
    max_edges: int = Query(12000, ge=1, le=60000),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Export a bounded symbol/call graph for an authorized project."""
    project, _ = await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW
    )
    from app.services.nornelle_whitebox import export_project_call_graph

    try:
        return await export_project_call_graph(
            db,
            project,
            current_user,
            branch=branch,
            max_symbols=max_symbols,
            max_edges=max_edges,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/integrations/nornelle/status")
async def get_nornelle_status(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Return Nornelle integration endpoints, tenant-scoped stream metrics, and cache stats."""
    from app.services.nornelle_whitebox import get_whitebox_cache_stats

    admin = is_system_admin(current_user)
    allowed_project_ids: set[str] | None = None
    if not admin:
        allowed_project_ids = set(
            (
                await db.scalars(
                    select(Project.id).where(accessible_projects_filter(current_user))
                )
            ).all()
        )

    snap_params = inspect.signature(nornelle_stream_hub.snapshot_status).parameters
    if "is_admin" in snap_params:
        stream_status = nornelle_stream_hub.snapshot_status(
            viewer_user_id=None if admin else current_user.id,
            allowed_project_ids=allowed_project_ids,
            is_admin=admin,
        )
    else:
        raw_status = nornelle_stream_hub.snapshot_status()
        if admin:
            stream_status = raw_status
        else:
            scoped_sessions = [
                sess
                for sess in (raw_status.get("sessions") or ())
                if isinstance(sess, dict) and sess.get("user_id") == current_user.id
            ]
            scoped_events = [
                ev
                for ev in (raw_status.get("recent_events") or ())
                if isinstance(ev, dict)
                and allowed_project_ids is not None
                and ev.get("project_id") in allowed_project_ids
            ]
            stream_status = {
                **raw_status,
                "active_connections": len(scoped_sessions),
                "sessions": scoped_sessions,
                "recent_events": scoped_events,
            }

    api_prefix = settings.API_V1_STR
    return {
        "protocol_version": "v7.0",
        "endpoints": {
            "stream_ndjson": f"{api_prefix}/stream",
            "stream_grpc": DEFAULT_STREAM_PATH_GRPC,
            "mcp_http": f"{api_prefix}/mcp",
            "reverse_slice": f"{api_prefix}/projects/{{id}}/reverse-slice",
            "diff_cone": f"{api_prefix}/projects/{{id}}/diff-cone",
            "call_graph": f"{api_prefix}/projects/{{id}}/call-graph",
        },
        "capabilities": list(_BRIDGE_CAPABILITIES),
        "stream": stream_status,
        "cache": get_whitebox_cache_stats(),
    }


@router.post("/integrations/nornelle/cache/clear")
async def clear_nornelle_cache(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Clear whitebox cache globally (admin) or for a single project (SCAN permission)."""
    body = await _read_json_object(request, allow_empty=True)
    raw_pid = body.get("project_id")
    if raw_pid is not None and not isinstance(raw_pid, str):
        raise HTTPException(status_code=422, detail="project_id must be a string")
    project_id = raw_pid.strip() if isinstance(raw_pid, str) and raw_pid.strip() else None

    if project_id is None:
        if not is_system_admin(current_user):
            raise HTTPException(status_code=403, detail="权限不足")
    else:
        await require_project_permission(db, project_id, current_user, ProjectPermission.SCAN)

    from app.services.nornelle_whitebox import (
        clear_whitebox_cache,
        get_whitebox_cache_stats,
    )

    cleared = clear_whitebox_cache(project_id)
    return {"cleared": int(cleared), "cache": get_whitebox_cache_stats()}


@router.post("/integrations/nornelle/self-check")
async def nornelle_self_check(
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Run subsystem health checks for the Nornelle bridge."""
    del current_user
    checks: list[dict[str, str]] = []

    # 1. Stream ASGI handlers & gRPC framing codec
    try:
        NornelleStreamASGIApp("ndjson")
        NornelleStreamASGIApp("grpc")
        encoded = encode_grpc_frame(b"{}")
        decoded = try_decode_grpc_frame(bytearray(encoded))
        if decoded != b"{}":
            raise ValueError("gRPC frame round-trip mismatch")
        checks.append(
            {
                "name": "stream_handlers",
                "status": "pass",
                "detail": "ndjson and grpc ASGI handlers ready; framing round-trip ok",
            }
        )
    except Exception as exc:
        checks.append(
            {
                "name": "stream_handlers",
                "status": "fail",
                "detail": redact_safe_text(exc),
            }
        )

    # 2. MCP tool registry
    try:
        from app.mcp.tools import list_tool_specs

        specs = list_tool_specs()
        count = len(specs)
        checks.append(
            {
                "name": "mcp_tools",
                "status": "pass" if count > 0 else "warn",
                "detail": f"{count} MCP tools registered",
            }
        )
    except Exception as exc:
        checks.append(
            {
                "name": "mcp_tools",
                "status": "fail",
                "detail": redact_safe_text(exc),
            }
        )

    # 3. route_matrix & call_chain_engine modules
    for mod_name, check_name in (
        ("app.services.audit_engine.route_matrix", "route_matrix"),
        ("app.services.audit_engine.call_chain_engine", "call_chain_engine"),
    ):
        try:
            importlib.import_module(mod_name)
            checks.append(
                {
                    "name": check_name,
                    "status": "pass",
                    "detail": f"{check_name} module importable",
                }
            )
        except Exception as exc:
            checks.append(
                {
                    "name": check_name,
                    "status": "fail",
                    "detail": redact_safe_text(exc),
                }
            )

    # 4. Whitebox cache health
    try:
        from app.services.nornelle_whitebox import get_whitebox_cache_stats

        stats = get_whitebox_cache_stats()
        if not isinstance(stats, dict) or "entries" not in stats or "max_entries" not in stats:
            raise ValueError("unexpected cache stats payload")
        checks.append(
            {
                "name": "whitebox_cache",
                "status": "pass",
                "detail": redact_safe_text(
                    f"entries={stats.get('entries')}/{stats.get('max_entries')} "
                    f"hit_rate={stats.get('hit_rate', 0)}"
                ),
            }
        )
    except Exception as exc:
        checks.append(
            {
                "name": "whitebox_cache",
                "status": "fail",
                "detail": redact_safe_text(exc),
            }
        )

    return {
        "ok": all(item["status"] != "fail" for item in checks),
        "checked_at": now_rfc3339(),
        "checks": checks,
    }
