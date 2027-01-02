"""Project CRUD, listing, recycle-bin, and aggregate statistics handlers."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import Depends, HTTPException, Query
from sqlalchemy import func, or_, union_all
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy.orm import selectinload

from app.api import deps
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    is_system_admin,
    require_project_permission,
    resolve_project_role,
)
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, AgentTaskStatus
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services.audit_log_service import record_audit_event
from app.services.code_stats import _invalidate_cached_code_stats
from app.services.zip_storage import delete_project_zip

from . import _pj_attr
from .schemas import (
    ProjectCreate,
    ProjectResponse,
    ProjectUpdate,
    StatsResponse,
    _OptionalResponse,
    _require_git_url,
    _serialize_project,
)


async def create_project(
    *,
    db: AsyncSession = Depends(get_db),
    project_in: ProjectCreate,
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Create new project.
    """
    json_mod = _pj_attr("json", json)

    # 根据 source_type 设置默认值
    source_type = project_in.source_type or "repository"
    if source_type == "repository" and project_in.repository_url is not None:
        await _pj_attr("_require_git_url", _require_git_url)(
            project_in.repository_url, project_in.repository_type
        )

    project = Project(
        name=project_in.name,
        source_type=source_type,
        repository_url=project_in.repository_url if source_type == "repository" else None,
        repository_type=project_in.repository_type or "other"
        if source_type == "repository"
        else "other",
        description=project_in.description,
        default_branch=project_in.default_branch or "main",
        programming_languages=json_mod.dumps(project_in.programming_languages or []),
        owner_id=current_user.id,
    )
    db.add(project)
    await db.flush()
    await _pj_attr("record_audit_event", record_audit_event)(
        db,
        action="project.create",
        resource_type="project",
        resource_id=project.id,
        actor=current_user,
        status="success",
        summary=f"创建项目: {project.name}",
        details={"name": project.name, "source_type": project.source_type},
        commit=False,
    )
    await db.commit()
    await db.refresh(
        project, attribute_names=["id", "created_at", "updated_at", "is_active", "owner"]
    )
    return _pj_attr("_serialize_project", _serialize_project)(project, "owner")


async def read_projects(
    db: AsyncSession = Depends(get_db),
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    include_deleted: bool = False,
    current_user: User = Depends(deps.get_current_user),
    search: Annotated[str | None, Query()] = None,
    source_type: Annotated[str | None, Query()] = None,
    response: _OptionalResponse = None,
    scope: Annotated[Literal["mine", "all"], Query()] = "all",
) -> Any:
    """
    Retrieve projects for current user.
    """
    access_filter = _pj_attr("accessible_projects_filter", accessible_projects_filter)
    is_admin_fn = _pj_attr("is_system_admin", is_system_admin)
    resolve_role_fn = _pj_attr("resolve_project_role", resolve_project_role)
    serialize_fn = _pj_attr("_serialize_project", _serialize_project)

    filters = [access_filter(current_user, scope=scope)]
    if not include_deleted:
        filters.append(Project.is_active.is_(True))
    elif not is_admin_fn(current_user):
        # include_deleted must not expose another owner's recycle bin.
        filters.append(or_(Project.is_active.is_(True), Project.owner_id == current_user.id))
    if source_type in ("repository", "zip"):
        filters.append(Project.source_type == source_type)
    term = (search or "").strip()
    if term:
        escaped = term.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        pattern = f"%{escaped}%"
        filters.append(
            or_(
                Project.name.ilike(pattern, escape="\\"),
                Project.description.ilike(pattern, escape="\\"),
                Project.repository_url.ilike(pattern, escape="\\"),
            )
        )

    if response is not None:
        total = await db.scalar(select(func.count(Project.id)).where(*filters))
        response.headers["X-Total-Count"] = str(total)

    query = (
        select(Project)
        .options(selectinload(Project.owner))
        .where(*filters)
        .order_by(Project.created_at.desc(), Project.id.desc())
        .offset(skip)
        .limit(limit)
    )
    result = await db.execute(query)
    projects = result.scalars().all()
    member_roles: dict[str, str] = {}
    shared_ids = [p.id for p in projects if p.owner_id != current_user.id]
    if shared_ids and not is_admin_fn(current_user):
        memberships = await db.execute(
            select(ProjectMember.project_id, ProjectMember.role).where(
                ProjectMember.project_id.in_(shared_ids), ProjectMember.user_id == current_user.id
            )
        )
        member_roles = dict(memberships.tuples().all())
    return [
        serialize_fn(p, resolve_role_fn(p, current_user, member_roles.get(p.id))) for p in projects
    ]


async def read_deleted_projects(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Retrieve deleted (soft-deleted) projects for current user.
    """
    query = select(Project).options(selectinload(Project.owner)).where(Project.is_active.is_(False))
    if not _pj_attr("is_system_admin", is_system_admin)(current_user):
        query = query.where(Project.owner_id == current_user.id)
    projects = await db.scalars(query.order_by(Project.updated_at.desc()))
    resolve_role_fn = _pj_attr("resolve_project_role", resolve_project_role)
    serialize_fn = _pj_attr("_serialize_project", _serialize_project)
    return [serialize_fn(p, resolve_role_fn(p, current_user)) for p in projects]


async def get_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    scope: Annotated[Literal["mine", "all"], Query()] = "all",
) -> Any:
    """Get statistics for accessible projects."""
    # System admins can have instance-wide scope. Aggregate in SQL without materializing
    # every issue, finding or task ID in the API process.
    visible = _pj_attr("accessible_projects_filter", accessible_projects_filter)(
        current_user, scope=scope
    )
    active_project_ids = select(Project.id).where(visible, Project.is_active.is_(True))
    total_projects, active_projects = (
        await db.execute(
            select(func.count(Project.id), func.count().filter(Project.is_active.is_(True))).where(
                visible
            )
        )
    ).one()

    audit_scope = AuditTask.project_id.in_(active_project_ids)
    agent_scope = AgentTask.project_id.in_(active_project_ids)
    tasks = union_all(
        select(AuditTask.status, AuditTask.quality_score).where(audit_scope),
        select(AgentTask.status, AgentTask.quality_score).where(agent_scope),
    ).subquery()
    completed = tasks.c.status == AgentTaskStatus.COMPLETED
    total_tasks, completed_tasks, avg_quality_score = (
        await db.execute(
            select(
                func.count(),
                func.count().filter(completed),
                func.avg(tasks.c.quality_score).filter(completed, tasks.c.quality_score > 0),
            ).select_from(tasks)
        )
    ).one()

    issues = union_all(
        select((AuditIssue.status == "resolved").label("resolved"))
        .join(AuditTask, AuditIssue.task_id == AuditTask.id)
        .where(audit_scope),
        select(AgentFinding.status.in_(("fixed", "wont_fix", "false_positive")))
        .join(AgentTask, AgentFinding.task_id == AgentTask.id)
        .where(agent_scope),
    ).subquery()
    total_issues, resolved_issues = (
        await db.execute(
            select(func.count(), func.count().filter(issues.c.resolved)).select_from(issues)
        )
    ).one()

    return {
        "total_projects": total_projects,
        "active_projects": active_projects,
        "total_tasks": total_tasks,
        "completed_tasks": completed_tasks,
        "total_issues": total_issues,
        "resolved_issues": resolved_issues,
        "avg_quality_score": avg_quality_score or 0.0,
    }


async def read_project(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Get project by ID.
    """
    project, role = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.VIEW, load_owner=True, detail="无权查看此项目"
    )

    return _pj_attr("_serialize_project", _serialize_project)(project, role)


async def update_project(
    id: str,
    *,
    db: AsyncSession = Depends(get_db),
    project_in: ProjectUpdate,
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Update project.
    """
    json_mod = _pj_attr("json", json)

    project, role = await _pj_attr("require_project_permission", require_project_permission)(
        db,
        id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        load_owner=True,
        detail="无权更新此项目",
    )

    update_data = project_in.model_dump(exclude_unset=True)
    if "name" in update_data and (
        not isinstance(update_data["name"], str) or not update_data["name"].strip()
    ):
        raise HTTPException(status_code=400, detail="项目名称不能为空")
    if {"source_type", "repository_type", "repository_url"} & update_data.keys():
        url = update_data.get("repository_url", project.repository_url)
        source_type = update_data.get("source_type", project.source_type)
        if source_type == "zip":
            update_data["repository_url"] = None
        elif url is not None:
            await _pj_attr("_require_git_url", _require_git_url)(
                url, update_data.get("repository_type", project.repository_type)
            )
    if "programming_languages" in update_data and update_data["programming_languages"] is not None:
        update_data["programming_languages"] = json_mod.dumps(update_data["programming_languages"])

    for field, value in update_data.items():
        setattr(project, field, value)

    project.updated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(project)
    return _pj_attr("_serialize_project", _serialize_project)(project, role)


async def delete_project(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Soft delete project.
    """
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db, id, current_user, ProjectPermission.DELETE_PROJECT, detail="无权删除此项目"
    )

    project.is_active = False
    project.updated_at = datetime.now(UTC)
    await _pj_attr("record_audit_event", record_audit_event)(
        db,
        action="project.delete",
        resource_type="project",
        resource_id=project.id,
        actor=current_user,
        status="success",
        summary=f"将项目移入回收站: {project.name}",
        details={"name": project.name, "soft_delete": True},
        commit=False,
    )
    await db.commit()
    return {"message": "项目已删除"}


async def restore_project(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Restore soft-deleted project.
    """
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db,
        id,
        current_user,
        ProjectPermission.DELETE_PROJECT,
        allow_inactive=True,
        detail="无权恢复此项目",
    )

    project.is_active = True
    project.updated_at = datetime.now(UTC)
    await _pj_attr("record_audit_event", record_audit_event)(
        db,
        action="project.restore",
        resource_type="project",
        resource_id=project.id,
        actor=current_user,
        status="success",
        summary=f"恢复项目: {project.name}",
        details={"name": project.name},
        commit=False,
    )
    await db.commit()
    return {"message": "项目已恢复"}


async def permanently_delete_project(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Permanently delete project.
    """
    project, _ = await _pj_attr("require_project_permission", require_project_permission)(
        db,
        id,
        current_user,
        ProjectPermission.DELETE_PROJECT,
        allow_inactive=True,
        detail="无权永久删除此项目",
    )

    project_id = project.id
    project_name = project.name
    project_source_type = project.source_type
    await db.delete(project)
    await _pj_attr("record_audit_event", record_audit_event)(
        db,
        action="project.permanent_delete",
        resource_type="project",
        resource_id=project_id,
        actor=current_user,
        status="success",
        summary=f"永久删除项目: {project_name}",
        details={"name": project_name, "source_type": project_source_type},
        commit=False,
    )
    await db.commit()

    # Clean up any attached ZIP archive (including archives left over after a source_type change)
    # only after the DB deletion has committed.
    _pj_attr("_invalidate_cached_code_stats", _invalidate_cached_code_stats)(project_id)
    try:
        await _pj_attr("delete_project_zip", delete_project_zip)(project_id)
    except Exception as e:
        print(f"[Warning] 删除ZIP文件失败: {e}")

    return {"message": "项目已永久删除"}


__all__ = [
    "ProjectResponse",
    "StatsResponse",
    "create_project",
    "delete_project",
    "get_stats",
    "permanently_delete_project",
    "read_deleted_projects",
    "read_project",
    "read_projects",
    "restore_project",
    "update_project",
]
