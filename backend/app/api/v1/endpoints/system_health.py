"""System runtime health diagnostics and analysis cache management endpoints."""

from __future__ import annotations

import asyncio
import copy
import os
import platform
import time
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.config import settings
from app.db.session import get_db
from app.models.agent_task import AgentTask
from app.models.user import User
from app.services import runtime_doctor
from app.services.audit_engine.sandbox import cleanup_managed_sandboxes
from app.services.audit_log_service import record_audit_event
from app.services.runtime_doctor import (
    _sanitize_text,
    collect_runtime_health,
    export_diagnostic_bundle,
    purge_analysis_cache,
)
from app.utils.redaction import redact_log_value

router = APIRouter()

RUNTIME_HEALTH_CACHE_TTL_SECONDS = 15.0
_health_cache_lock: asyncio.Lock | None = None
_health_cache_lock_loop: asyncio.AbstractEventLoop | None = None
_health_cache_key: tuple[Any, ...] | None = None
_health_cache_ts: float = 0.0
_health_cache_value: dict[str, Any] | None = None


def _get_health_cache_lock() -> asyncio.Lock:
    global _health_cache_lock, _health_cache_lock_loop
    loop = asyncio.get_running_loop()
    if _health_cache_lock is None or _health_cache_lock_loop is not loop:
        _health_cache_lock = asyncio.Lock()
        _health_cache_lock_loop = loop
    return _health_cache_lock


def _runtime_health_cache_fingerprint() -> tuple[Any, ...]:
    return (
        id(collect_runtime_health),
        id(runtime_doctor.collect_runtime_health),
        id(getattr(runtime_doctor, "create_docker_client", None)),
        id(getattr(getattr(runtime_doctor, "shutil", None), "which", None)),
        id(getattr(runtime_doctor, "get_managed_sandbox_counts", None)),
        os.environ.get("SHADOWLENS_ANALYSIS_CACHE_DIR", ""),
    )


def clear_runtime_health_cache() -> None:
    global _health_cache_key, _health_cache_ts, _health_cache_value
    _health_cache_key = None
    _health_cache_ts = 0.0
    _health_cache_value = None


async def _get_cached_runtime_health() -> dict[str, Any]:
    global _health_cache_key, _health_cache_ts, _health_cache_value
    key = _runtime_health_cache_fingerprint()
    now = time.monotonic()
    if (
        _health_cache_value is not None
        and _health_cache_key == key
        and (now - _health_cache_ts) < RUNTIME_HEALTH_CACHE_TTL_SECONDS
    ):
        return copy.deepcopy(_health_cache_value)

    async with _get_health_cache_lock():
        key = _runtime_health_cache_fingerprint()
        now = time.monotonic()
        if (
            _health_cache_value is not None
            and _health_cache_key == key
            and (now - _health_cache_ts) < RUNTIME_HEALTH_CACHE_TTL_SECONDS
        ):
            return copy.deepcopy(_health_cache_value)
        result = await asyncio.to_thread(collect_runtime_health)
        _health_cache_key = key
        _health_cache_ts = time.monotonic()
        _health_cache_value = copy.deepcopy(result)
        return result


@router.get("/runtime-health")
async def get_runtime_health(
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Return Engine Doctor runtime health diagnostics (cached & single-flight coalesced)."""
    del current_user
    return await _get_cached_runtime_health()


@router.get("/runtime-health/export")
async def export_runtime_health(
    current_user: User = Depends(deps.get_current_user),
) -> JSONResponse:
    """Download a redacted JSON diagnostic bundle (reusing single-flight cached health)."""
    del current_user
    if export_diagnostic_bundle is not runtime_doctor.export_diagnostic_bundle:
        bundle = await asyncio.to_thread(export_diagnostic_bundle)
    else:
        health = await _get_cached_runtime_health()
        bundle = redact_log_value(
            {
                "bundle_version": "1",
                "app_name": settings.PROJECT_NAME,
                "app_version": settings.SHADOWLENS_CORE_VERSION,
                "python_version": platform.python_version(),
                "platform": f"{platform.system()} {platform.machine()}".strip(),
                **health,
            }
        )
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
    clear_runtime_health_cache()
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


@router.post("/sandboxes/cleanup")
async def cleanup_sandboxes(
    request: Request,
    max_age_seconds: float = Query(7200.0, ge=60.0, le=86400.0 * 30),
    remove_stopped: bool = Query(True),
    cleanup_temp_dirs: bool = Query(True),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_admin),
) -> Any:
    """Clean up orphaned managed sandbox containers, volumes, and temp dirs (admin only)."""
    running_rows = await db.scalars(
        select(AgentTask.id).where(AgentTask.status.in_(("running", "initializing")))
    )
    active_task_ids = {str(tid) for tid in running_rows if tid}
    raw_result = await cleanup_managed_sandboxes(
        max_age_seconds=max_age_seconds,
        active_task_ids=active_task_ids,
        remove_stopped=remove_stopped,
        cleanup_temp_dirs=cleanup_temp_dirs,
    )
    clear_runtime_health_cache()
    result = {
        "containers_removed": int(raw_result.get("containers_removed", 0)),
        "volumes_removed": int(raw_result.get("volumes_removed", 0)),
        "networks_removed": int(raw_result.get("networks_removed", 0)),
        "temp_dirs_removed": int(raw_result.get("temp_dirs_removed", 0)),
        "errors": [_sanitize_text(str(err)) for err in (raw_result.get("errors") or ())],
    }
    await record_audit_event(
        db,
        action="sandbox.cleanup",
        resource_type="sandbox",
        resource_id="managed",
        actor=current_user,
        status="success",
        ip_address=request.client.host if request.client else None,
        summary=(
            f"Cleaned managed sandboxes "
            f"(containers={result['containers_removed']}, "
            f"volumes={result['volumes_removed']}, "
            f"networks={result['networks_removed']}, "
            f"temp_dirs={result['temp_dirs_removed']})"
        ),
        details=result,
        commit=True,
    )
    return result
