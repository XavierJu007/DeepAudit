"""Scheduled project audit management and manual run-now routes."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import get_db
from app.models.automation import ProjectSchedule
from app.models.user import User
from app.services.audit_log_service import record_audit_event
from app.services.outbound_notify import delete_automation_domain, set_automation_domain
from app.services.schedule_service import (
    compute_next_run,
    create_scheduled_agent_task,
    validate_cron_expr,
)

from . import _auto_attr
from .common import (
    _clean_name,
    _clean_optional_branch,
    _client_ip,
    _dispatch_task_async,
    _serialize_schedule,
)
from .schemas import (
    DeleteResponse,
    RunNowResponse,
    ScheduleCreateRequest,
    ScheduleResponse,
    ScheduleUpdateRequest,
)

router = APIRouter()


@router.get("/projects/{project_id}/schedules", response_model=list[ScheduleResponse])
async def list_project_schedules(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[ScheduleResponse]:
    await _auto_attr("require_project_permission", require_project_permission)(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目定时任务"
    )
    rows = (
        await db.scalars(
            select(ProjectSchedule)
            .where(ProjectSchedule.project_id == project_id)
            .order_by(ProjectSchedule.created_at.desc())
        )
    ).all()
    return [_serialize_schedule(row) for row in rows]


@router.post("/projects/{project_id}/schedules", response_model=ScheduleResponse, status_code=201)
async def create_project_schedule(
    project_id: str,
    payload: ScheduleCreateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> ScheduleResponse:
    await _auto_attr("require_project_permission", require_project_permission)(
        db, project_id, current_user, ProjectPermission.EDIT_PROJECT, detail="无权创建项目定时任务"
    )
    name = _clean_name(payload.name)
    cron_expr = payload.cron_expr.strip()
    try:
        validate_cron_expr(cron_expr)
        next_run_at = compute_next_run(cron_expr, datetime.now(UTC)) if payload.enabled else None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"无效的 Cron 表达式: {exc}") from None

    branch = _clean_optional_branch(payload.branch)
    schedule = ProjectSchedule(
        id=str(uuid.uuid4()),
        project_id=project_id,
        name=name,
        cron_expr=cron_expr,
        branch=branch,
        audit_profile=payload.audit_profile,
        enabled=bool(payload.enabled),
        next_run_at=next_run_at,
        created_by=current_user.id,
    )
    db.add(schedule)
    await db.flush()
    await record_audit_event(
        db,
        action="schedule.create",
        resource_type="project_schedule",
        resource_id=schedule.id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Created schedule '{schedule.name}' ({schedule.cron_expr}) for project {project_id}",
        details={
            "project_id": project_id,
            "cron_expr": schedule.cron_expr,
            "enabled": schedule.enabled,
            "audit_profile": schedule.audit_profile,
            "audit_domain": payload.audit_domain,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(schedule)
    set_automation_domain(project_id, "schedules", schedule.id, payload.audit_domain)
    return _serialize_schedule(schedule)


@router.patch("/projects/{project_id}/schedules/{schedule_id}", response_model=ScheduleResponse)
async def update_project_schedule(
    project_id: str,
    schedule_id: str,
    payload: ScheduleUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> ScheduleResponse:
    await _auto_attr("require_project_permission", require_project_permission)(
        db, project_id, current_user, ProjectPermission.EDIT_PROJECT, detail="无权修改项目定时任务"
    )
    schedule = await db.scalar(
        select(ProjectSchedule).where(
            ProjectSchedule.id == schedule_id,
            ProjectSchedule.project_id == project_id,
        )
    )
    if schedule is None:
        raise HTTPException(status_code=404, detail="定时任务不存在")

    fields = payload.model_fields_set
    cron_changed = False
    enabled_changed = False
    if "name" in fields and payload.name is not None:
        schedule.name = _clean_name(payload.name)
    if "branch" in fields:
        schedule.branch = _clean_optional_branch(payload.branch)
    if "audit_profile" in fields and payload.audit_profile is not None:
        schedule.audit_profile = payload.audit_profile
    if "cron_expr" in fields and payload.cron_expr is not None:
        cron_expr = payload.cron_expr.strip()
        try:
            validate_cron_expr(cron_expr)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"无效的 Cron 表达式: {exc}") from None
        cron_changed = cron_expr != schedule.cron_expr
        schedule.cron_expr = cron_expr
    if "enabled" in fields and payload.enabled is not None:
        enabled_changed = bool(payload.enabled) != bool(schedule.enabled)
        schedule.enabled = bool(payload.enabled)

    if not schedule.enabled:
        schedule.next_run_at = None
    elif cron_changed or enabled_changed or schedule.next_run_at is None:
        try:
            schedule.next_run_at = compute_next_run(schedule.cron_expr, datetime.now(UTC))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"无效的 Cron 表达式: {exc}") from None

    await record_audit_event(
        db,
        action="schedule.update",
        resource_type="project_schedule",
        resource_id=schedule.id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Updated schedule '{schedule.name}' for project {project_id}",
        details={"project_id": project_id, "fields": sorted(fields)},
        commit=False,
    )
    await db.commit()
    await db.refresh(schedule)
    if "audit_domain" in fields and payload.audit_domain is not None:
        set_automation_domain(project_id, "schedules", schedule.id, payload.audit_domain)
    return _serialize_schedule(schedule)


@router.delete("/projects/{project_id}/schedules/{schedule_id}", response_model=DeleteResponse)
async def delete_project_schedule(
    project_id: str,
    schedule_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> DeleteResponse:
    await _auto_attr("require_project_permission", require_project_permission)(
        db, project_id, current_user, ProjectPermission.EDIT_PROJECT, detail="无权删除项目定时任务"
    )
    schedule = await db.scalar(
        select(ProjectSchedule).where(
            ProjectSchedule.id == schedule_id,
            ProjectSchedule.project_id == project_id,
        )
    )
    if schedule is None:
        raise HTTPException(status_code=404, detail="定时任务不存在")
    name = schedule.name
    await db.delete(schedule)
    await record_audit_event(
        db,
        action="schedule.delete",
        resource_type="project_schedule",
        resource_id=schedule_id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Deleted schedule '{name}' from project {project_id}",
        details={"project_id": project_id, "schedule_id": schedule_id},
        commit=False,
    )
    await db.commit()
    delete_automation_domain(project_id, "schedules", schedule_id)
    return DeleteResponse(deleted=True, id=schedule_id)


@router.post(
    "/projects/{project_id}/schedules/{schedule_id}/run-now",
    response_model=RunNowResponse,
    status_code=202,
)
async def run_project_schedule_now(
    project_id: str,
    schedule_id: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> RunNowResponse:
    project, _ = await _auto_attr("require_project_permission", require_project_permission)(
        db, project_id, current_user, ProjectPermission.SCAN, detail="无权触发项目定时审计"
    )
    schedule = await db.scalar(
        select(ProjectSchedule).where(
            ProjectSchedule.id == schedule_id,
            ProjectSchedule.project_id == project_id,
        )
    )
    if schedule is None:
        raise HTTPException(status_code=404, detail="定时任务不存在")

    now = datetime.now(UTC)
    task = create_scheduled_agent_task(
        db,
        schedule,
        project,
        creator_id=current_user.id,
        now=now,
        advance_next_run=False,
    )
    await db.flush()
    schedule.last_task_id = task.id
    await record_audit_event(
        db,
        action="schedule.run_now",
        resource_type="agent_task",
        resource_id=task.id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Manually triggered schedule '{schedule.name}' on project {project_id}",
        details={"project_id": project_id, "schedule_id": schedule.id, "task_id": task.id},
        commit=False,
    )
    await db.commit()
    await db.refresh(task)

    background_tasks.add_task(_auto_attr("_dispatch_task_async", _dispatch_task_async), task.id)
    return RunNowResponse(schedule_id=schedule.id, task_id=task.id, status="queued")
