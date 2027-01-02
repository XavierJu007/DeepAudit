"""Variant sweep workbench endpoint across primary and authorized sibling repositories."""

from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    get_project_effective_role,
    has_project_permission,
)
from app.db.session import get_db
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.variant_sweeper import (
    VariantMatch,
    derive_variant_pattern,
    sweep_workspace_variants,
)

from . import _rw_attr
from .schemas import VariantSweepRequest, VariantSweepResponse
from .workspace import _get_authorized_task, _get_task_finding, open_project_workspace

router = APIRouter()
MAX_SIBLING_PROJECTS = 20


@router.post("/{task_id}/findings/{finding_id}/variant-sweep", response_model=VariantSweepResponse)
async def finding_variant_sweep(
    task_id: str,
    finding_id: str,
    payload: VariantSweepRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Sweep the current repository and optionally authorized sibling projects for variant bugs."""
    task, project = await _rw_attr("_get_authorized_task", _get_authorized_task)(
        db,
        task_id,
        current_user,
        permissions=(ProjectPermission.VIEW, ProjectPermission.SCAN),
        detail="无权对此任务执行变体狩猎",
    )
    finding = await _rw_attr("_get_task_finding", _get_task_finding)(db, task_id, finding_id)

    try:
        pattern_used, is_ast_grep = _rw_attr("derive_variant_pattern", derive_variant_pattern)(
            finding, payload.custom_pattern
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    all_matches: list[VariantMatch] = []
    engine_used: Literal["ast_grep", "regex_index"] = "regex_index"
    asyncio_mod = _rw_attr("asyncio", asyncio)
    open_ws_fn = _rw_attr("open_project_workspace", open_project_workspace)
    sweep_fn = _rw_attr("sweep_workspace_variants", sweep_workspace_variants)

    async with open_ws_fn(db, project, current_user, task=task) as workspace_root:
        engine_name, primary_matches = await asyncio_mod.to_thread(
            sweep_fn,
            workspace_root,
            pattern=pattern_used,
            is_ast_grep_pattern=is_ast_grep,
            project_id=project.id,
            project_name=project.name,
            origin_project_id=project.id,
            origin_file_path=finding.file_path,
            origin_line_start=finding.line_start,
            origin_line_end=finding.line_end,
            max_matches=payload.max_matches,
        )
        engine_used = "ast_grep" if engine_name == "ast_grep" else "regex_index"
        all_matches.extend(primary_matches)

    if payload.include_sibling_projects:
        sibling_rows = list(
            (
                await db.execute(
                    select(Project)
                    .where(
                        _rw_attr("accessible_projects_filter", accessible_projects_filter)(
                            current_user
                        ),
                        Project.id != project.id,
                        Project.is_active.is_(True),
                    )
                    .order_by(Project.updated_at.desc(), Project.id.asc())
                    .limit(_rw_attr("MAX_SIBLING_PROJECTS", MAX_SIBLING_PROJECTS))
                )
            )
            .scalars()
            .all()
        )
        get_role_fn = _rw_attr("get_project_effective_role", get_project_effective_role)
        has_perm_fn = _rw_attr("has_project_permission", has_project_permission)
        for sibling in sibling_rows:
            sib_role = await get_role_fn(db, sibling, current_user)
            if not has_perm_fn(sib_role, ProjectPermission.VIEW):
                continue
            try:
                async with open_ws_fn(db, sibling, current_user) as sib_root:
                    _, sib_matches = await asyncio_mod.to_thread(
                        sweep_fn,
                        sib_root,
                        pattern=pattern_used,
                        is_ast_grep_pattern=is_ast_grep,
                        project_id=sibling.id,
                        project_name=sibling.name,
                        origin_project_id=project.id,
                        origin_file_path=finding.file_path,
                        origin_line_start=finding.line_start,
                        origin_line_end=finding.line_end,
                        max_matches=payload.max_matches,
                    )
                    all_matches.extend(sib_matches)
            except HTTPException:
                # Skip sibling projects without uploaded ZIP or inaccessible repository cleanly.
                continue

    all_matches.sort(
        key=lambda m: (
            -m.score,
            m.project_id != project.id,
            m.file_path,
            m.line_start,
        )
    )
    return {
        "pattern_used": pattern_used,
        "engine": engine_used,
        "matches": [m.to_dict() for m in all_matches[: payload.max_matches]],
        "promoted_count": 0,
    }


__all__ = [
    "MAX_SIBLING_PROJECTS",
    "finding_variant_sweep",
    "router",
]
