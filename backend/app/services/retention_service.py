"""Data retention preview and FK-safe execution service."""

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_task import (
    AgentCheckpoint,
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditSastSignal,
    AuditSlice,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.audit_log import SecurityAuditLog
from app.models.project import Project, ProjectMember
from app.models.task_control import TaskControlEvent
from app.models.user import User
from app.services.audit_engine.sandbox.analysis_cache import AnalysisCacheManager
from app.services.audit_engine.semantic_cache import SemanticCache
from app.services.audit_log_service import record_audit_event
from app.services.zip_storage import stage_project_zip_deletions

TERMINAL_TASK_STATUSES = ("completed", "partial", "failed", "cancelled", "canceled")


def _thresholds(
    task_days: int | None,
    recycle_bin_days: int | None,
    audit_log_days: int | None,
) -> dict[str, int | None]:
    return {
        "task_days": task_days,
        "recycle_bin_days": recycle_bin_days,
        "audit_log_days": audit_log_days,
    }


def _audit_task_filter(now: datetime, task_days: int):
    cutoff = now - timedelta(days=task_days)
    return and_(
        AuditTask.status.in_(TERMINAL_TASK_STATUSES),
        func.coalesce(AuditTask.completed_at, AuditTask.created_at) < cutoff,
    )


def _agent_task_filter(now: datetime, task_days: int):
    cutoff = now - timedelta(days=task_days)
    return and_(
        AgentTask.status.in_(TERMINAL_TASK_STATUSES),
        func.coalesce(AgentTask.completed_at, AgentTask.updated_at, AgentTask.created_at) < cutoff,
    )


def _project_filter(now: datetime, recycle_bin_days: int):
    cutoff = now - timedelta(days=recycle_bin_days)
    return and_(
        Project.is_active.is_(False),
        func.coalesce(Project.updated_at, Project.created_at) < cutoff,
    )


def _audit_log_filter(now: datetime, audit_log_days: int):
    cutoff = now - timedelta(days=audit_log_days)
    return SecurityAuditLog.created_at < cutoff


async def _delete_audit_tasks(db: AsyncSession, task_ids: list[str]) -> None:
    if not task_ids:
        return
    await db.execute(delete(AuditIssue).where(AuditIssue.task_id.in_(task_ids)))
    await db.execute(delete(AuditTask).where(AuditTask.id.in_(task_ids)))


async def _delete_agent_tasks(db: AsyncSession, task_ids: list[str]) -> None:
    if not task_ids:
        return
    for child_model in (
        AgentEvent,
        AgentFinding,
        AgentCheckpoint,
        AgentTreeNode,
        AuditBlackboardNote,
        AuditSlice,
        AuditSastSignal,
        TaskControlEvent,
    ):
        await db.execute(delete(child_model).where(child_model.task_id.in_(task_ids)))
    await db.execute(delete(AgentTask).where(AgentTask.id.in_(task_ids)))


async def preview_retention(
    db: AsyncSession,
    *,
    task_days: int | None = 90,
    recycle_bin_days: int | None = 30,
    audit_log_days: int | None = 180,
) -> dict[str, Any]:
    """Count rows eligible for retention cleanup without modifying data."""
    now = datetime.now(UTC)

    audit_tasks_count = (
        int(
            await db.scalar(
                select(func.count(AuditTask.id)).where(_audit_task_filter(now, task_days))
            )
            or 0
        )
        if task_days is not None
        else 0
    )
    agent_tasks_count = (
        int(
            await db.scalar(
                select(func.count(AgentTask.id)).where(_agent_task_filter(now, task_days))
            )
            or 0
        )
        if task_days is not None
        else 0
    )
    recycle_bin_count = (
        int(
            await db.scalar(
                select(func.count(Project.id)).where(_project_filter(now, recycle_bin_days))
            )
            or 0
        )
        if recycle_bin_days is not None
        else 0
    )
    audit_logs_count = (
        int(
            await db.scalar(
                select(func.count(SecurityAuditLog.id)).where(
                    _audit_log_filter(now, audit_log_days)
                )
            )
            or 0
        )
        if audit_log_days is not None
        else 0
    )

    return {
        "audit_tasks": audit_tasks_count,
        "agent_tasks": agent_tasks_count,
        "recycle_bin_projects": recycle_bin_count,
        "audit_logs": audit_logs_count,
        "total": audit_tasks_count + agent_tasks_count + recycle_bin_count + audit_logs_count,
        "thresholds": _thresholds(task_days, recycle_bin_days, audit_log_days),
    }


async def execute_retention(
    db: AsyncSession,
    *,
    task_days: int | None = 90,
    recycle_bin_days: int | None = 30,
    audit_log_days: int | None = 180,
    actor: User | None = None,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Delete expired records in FK-safe order and record a retention.run audit event."""
    now = datetime.now(UTC)
    thresholds = _thresholds(task_days, recycle_bin_days, audit_log_days)

    # 1. Expired terminal audit tasks (before purging projects so counts match preview).
    audit_task_ids: list[str] = []
    if task_days is not None:
        audit_task_ids = list(
            (await db.scalars(select(AuditTask.id).where(_audit_task_filter(now, task_days)))).all()
        )
        await _delete_audit_tasks(db, audit_task_ids)

    # 2. Expired terminal agent tasks.
    agent_task_ids: list[str] = []
    if task_days is not None:
        agent_task_ids = list(
            (await db.scalars(select(AgentTask.id).where(_agent_task_filter(now, task_days)))).all()
        )
        await _delete_agent_tasks(db, agent_task_ids)

    # 3. Expired soft-deleted projects and any remaining dependent rows.
    project_ids: list[str] = []
    if recycle_bin_days is not None:
        project_ids = list(
            (
                await db.scalars(
                    select(Project.id)
                    .where(_project_filter(now, recycle_bin_days))
                    .order_by(Project.id)
                    .with_for_update()
                )
            ).all()
        )
        if project_ids:
            remaining_audit_ids = list(
                (
                    await db.scalars(
                        select(AuditTask.id).where(AuditTask.project_id.in_(project_ids))
                    )
                ).all()
            )
            await _delete_audit_tasks(db, remaining_audit_ids)

            remaining_agent_ids = list(
                (
                    await db.scalars(
                        select(AgentTask.id).where(AgentTask.project_id.in_(project_ids))
                    )
                ).all()
            )
            await _delete_agent_tasks(db, remaining_agent_ids)

            await db.execute(delete(ProjectMember).where(ProjectMember.project_id.in_(project_ids)))
            await db.execute(delete(Project).where(Project.id.in_(project_ids)))

    # 4. Expired security audit logs (before appending the new retention.run entry).
    deleted_audit_logs = 0
    if audit_log_days is not None:
        log_result = await db.execute(
            delete(SecurityAuditLog).where(_audit_log_filter(now, audit_log_days))
        )
        deleted_audit_logs = int(log_result.rowcount or 0)

    deleted = {
        "audit_tasks": len(audit_task_ids),
        "agent_tasks": len(agent_task_ids),
        "recycle_bin_projects": len(project_ids),
        "audit_logs": deleted_audit_logs,
    }
    total_deleted = sum(deleted.values())

    await record_audit_event(
        db,
        action="retention.run",
        resource_type="database",
        summary=f"Executed data retention cleanup ({total_deleted} records removed)",
        actor=actor,
        status="success",
        ip_address=ip_address,
        details={"deleted": deleted, "total_deleted": total_deleted, "thresholds": thresholds},
        commit=False,
    )

    await db.flush()
    if project_ids:
        with stage_project_zip_deletions(project_ids):
            await db.commit()
    else:
        await db.commit()

    cache_purge = AnalysisCacheManager().purge_expired()
    semantic_max_age_days = thresholds.get("task_days")
    if semantic_max_age_days is None:
        semantic_max_age_days = 90
    semantic_purge = SemanticCache().purge(max_age_days=semantic_max_age_days)

    return {
        "deleted": deleted,
        "total_deleted": total_deleted,
        "thresholds": thresholds,
        "analysis_cache_deleted_entries": cache_purge["deleted_entries"],
        "analysis_cache_freed_bytes": cache_purge["freed_bytes"],
        "semantic_cache_deleted_entries": semantic_purge["deleted_entries"],
        "semantic_cache_freed_bytes": semantic_purge["freed_bytes"],
    }
