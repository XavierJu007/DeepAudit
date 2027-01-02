"""Project human triage memory listing and entry deletion handlers."""

from __future__ import annotations

import asyncio
from typing import Annotated, Any, Literal, cast

from fastapi import Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import get_db
from app.models.user import User
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.audit_log_service import record_audit_event
from app.utils.redaction import redact_secrets

from . import _pj_attr


async def get_project_triage_memory(
    project_id: str,
    verdict: Literal["confirmed", "false_positive"] | None = Query(default=None),
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """List persisted human triage memory entries and stats for a project."""
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目研判记忆"
    )
    mem = _pj_attr("ProjectSecurityMemory", ProjectSecurityMemory)()
    asyncio_mod = _pj_attr("asyncio", asyncio)
    redact_fn = _pj_attr("redact_secrets", redact_secrets)
    try:
        items = await asyncio_mod.to_thread(
            mem.list_triage_memory, project.id, verdict=verdict, limit=limit
        )
        total = await asyncio_mod.to_thread(mem.count_triage_memory, project.id, verdict=verdict)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=cast(str, redact_fn(str(exc)))) from None
    stats = await asyncio_mod.to_thread(mem.get_project_memory_stats, project.id)
    return {
        "project_id": project.id,
        "items": items,
        "total": total,
        "has_more": total > len(items),
        "stats": stats,
    }


async def delete_project_triage_memory_entry(
    project_id: str,
    entry_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Delete a single persisted triage memory entry for a project."""
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权删除项目研判记忆",
    )
    mem = _pj_attr("ProjectSecurityMemory", ProjectSecurityMemory)()
    asyncio_mod = _pj_attr("asyncio", asyncio)
    redact_fn = _pj_attr("redact_secrets", redact_secrets)
    try:
        deleted = await asyncio_mod.to_thread(mem.delete_triage_memory_entry, project.id, entry_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=cast(str, redact_fn(str(exc)))) from None
    if not deleted:
        raise HTTPException(status_code=404, detail="研判记忆条目不存在")

    numeric_entry_id = int(entry_id)
    await _pj_attr("record_audit_event", record_audit_event)(
        db,
        action="project.triage_memory.delete",
        resource_type="triage_memory",
        resource_id=str(numeric_entry_id),
        actor=current_user,
        status="success",
        summary=f"删除项目研判记忆条目: {project.name} #{numeric_entry_id}",
        details={"project_id": project.id, "entry_id": numeric_entry_id},
        commit=False,
    )
    await db.commit()
    return {
        "deleted": True,
        "project_id": project.id,
        "entry_id": numeric_entry_id,
    }


__all__ = ["delete_project_triage_memory_entry", "get_project_triage_memory"]
