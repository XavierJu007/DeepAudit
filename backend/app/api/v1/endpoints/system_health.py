"""System runtime health diagnostics and analysis cache management endpoints."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.db.session import get_db
from app.models.user import User
from app.services.audit_log_service import record_audit_event
from app.services.runtime_doctor import (
    collect_runtime_health,
    export_diagnostic_bundle,
    purge_analysis_cache,
)

router = APIRouter()


@router.get("/runtime-health")
async def get_runtime_health(
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Return Engine Doctor runtime health diagnostics for authenticated users."""
    del current_user
    return await asyncio.to_thread(collect_runtime_health)


@router.get("/runtime-health/export")
async def export_runtime_health(
    current_user: User = Depends(deps.get_current_user),
) -> JSONResponse:
    """Download a redacted JSON diagnostic bundle."""
    del current_user
    bundle = await asyncio.to_thread(export_diagnostic_bundle)
    return JSONResponse(
        content=bundle,
        headers={
            "Content-Disposition": 'attachment; filename="shadowlens-diagnostics.json"',
        },
    )


@router.delete("/analysis-cache")
async def delete_analysis_cache(
    request: Request,
    project_id: str | None = Query(None, max_length=128),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_admin),
) -> Any:
    """Purge analysis cache entries globally or for a specific project (admin only)."""
    normalized_project = project_id.strip() if project_id else None
    result = await asyncio.to_thread(purge_analysis_cache, normalized_project)
    scope = result["scope"]
    await record_audit_event(
        db,
        action="cache.purge",
        resource_type="analysis_cache",
        resource_id=normalized_project or "all",
        actor=current_user,
        status="success",
        ip_address=request.client.host if request.client else None,
        summary=f"Cleared analysis cache ({scope})",
        details=result,
        commit=True,
    )
    return result
