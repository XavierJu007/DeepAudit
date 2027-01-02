"""Data retention preview and FK-safe execution service."""

import asyncio
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from sqlalchemy import and_, delete, func, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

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
from app.models.finding_review import FindingReview
from app.models.project import Project, ProjectMember
from app.models.task_control import TaskControlEvent
from app.models.user import User
from app.models.v31_intelligence import RepoIndexSnapshot
from app.services.audit_engine.sandbox.analysis_cache import AnalysisCacheManager
from app.services.audit_engine.semantic_cache import SemanticCache
from app.services.audit_log_service import record_audit_event
from app.services.code_stats import _invalidate_cached_code_stats
from app.services.suppression_store import delete_project_suppressions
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


def _audit_task_filter(now: datetime, task_days: int) -> ColumnElement[bool]:
    cutoff = now - timedelta(days=task_days)
    return and_(
        AuditTask.status.in_(TERMINAL_TASK_STATUSES),
        func.coalesce(AuditTask.completed_at, AuditTask.created_at) < cutoff,
    )


def _agent_task_filter(now: datetime, task_days: int) -> ColumnElement[bool]:
    cutoff = now - timedelta(days=task_days)
    return and_(
        AgentTask.status.in_(TERMINAL_TASK_STATUSES),
        func.coalesce(AgentTask.completed_at, AgentTask.updated_at, AgentTask.created_at) < cutoff,
    )


def _project_filter(now: datetime, recycle_bin_days: int) -> ColumnElement[bool]:
    cutoff = now - timedelta(days=recycle_bin_days)
    return and_(
        Project.is_active.is_(False),
        func.coalesce(Project.updated_at, Project.created_at) < cutoff,
    )


def _audit_log_filter(now: datetime, audit_log_days: int) -> ColumnElement[bool]:
    cutoff = now - timedelta(days=audit_log_days)
    return SecurityAuditLog.created_at < cutoff


async def _delete_audit_tasks(db: AsyncSession, task_ids: list[str]) -> None:
    if not task_ids:
        return
    await db.execute(delete(FindingReview).where(FindingReview.task_id.in_(task_ids)))
    await db.execute(delete(AuditIssue).where(AuditIssue.task_id.in_(task_ids)))
    await db.execute(delete(AuditTask).where(AuditTask.id.in_(task_ids)))


async def _delete_agent_tasks(db: AsyncSession, task_ids: list[str]) -> None:
    if not task_ids:
        return
    await db.execute(delete(FindingReview).where(FindingReview.task_id.in_(task_ids)))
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


def _index_cache_dir() -> Path:
    configured = os.environ.get("SHADOWLENS_INDEX_CACHE_DIR", "").strip()
    base = Path(configured) if configured else Path(tempfile.gettempdir()) / "shadowlens_index_cache"
    return base.resolve(strict=False)


def _unlink_index_db_if_confined(raw_path: str, cache_dir: Path) -> None:
    candidate = Path(raw_path)
    if candidate.is_symlink() or not candidate.is_file():
        return
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(cache_dir) or resolved.suffix not in {".sqlite", ".db"}:
        return
    for suffix in ("", "-wal", "-shm"):
        target = Path(f"{resolved}{suffix}")
        if not target.is_symlink() and target.is_file():
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass


def _purge_caches_and_project_artifacts(
    *,
    project_ids: list[str],
    index_db_paths: list[str],
    semantic_max_age_days: int,
) -> tuple[dict[str, int], dict[str, int]]:
    analysis_mgr = AnalysisCacheManager()
    semantic_cache = SemanticCache()

    cache_deleted = 0
    cache_freed = 0
    semantic_deleted = 0
    semantic_freed = 0

    for project_id in project_ids:
        _invalidate_cached_code_stats(project_id)
        delete_project_suppressions(project_id)
        proj_analysis = analysis_mgr.purge_project_cache(project_id)
        cache_deleted += proj_analysis["deleted_entries"]
        cache_freed += proj_analysis["freed_bytes"]
        proj_semantic = semantic_cache.purge(project_key=project_id)
        semantic_deleted += proj_semantic["deleted_entries"]
        semantic_freed += proj_semantic["freed_bytes"]

    if index_db_paths:
        cache_dir = _index_cache_dir()
        for raw_path in index_db_paths:
            _unlink_index_db_if_confined(raw_path, cache_dir)

    expired_analysis = analysis_mgr.purge_expired()
    cache_deleted += expired_analysis["deleted_entries"]
    cache_freed += expired_analysis["freed_bytes"]

    expired_semantic = semantic_cache.purge(max_age_days=semantic_max_age_days)
    semantic_deleted += expired_semantic["deleted_entries"]
    semantic_freed += expired_semantic["freed_bytes"]

    return (
        {"deleted_entries": cache_deleted, "freed_bytes": cache_freed},
        {"deleted_entries": semantic_deleted, "freed_bytes": semantic_freed},
    )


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
    index_db_paths: list[str] = []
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

            candidate_index_paths = list(
                dict.fromkeys(
                    p
                    for p in (
                        await db.scalars(
                            select(RepoIndexSnapshot.index_db_path).where(
                                RepoIndexSnapshot.project_id.in_(project_ids)
                            )
                        )
                    ).all()
                    if isinstance(p, str) and p.strip()
                )
            )
            if candidate_index_paths:
                still_used = set(
                    (
                        await db.scalars(
                            select(RepoIndexSnapshot.index_db_path).where(
                                RepoIndexSnapshot.index_db_path.in_(candidate_index_paths),
                                RepoIndexSnapshot.project_id.notin_(project_ids),
                            )
                        )
                    ).all()
                )
                index_db_paths = [p for p in candidate_index_paths if p not in still_used]

            await db.execute(
                delete(RepoIndexSnapshot).where(RepoIndexSnapshot.project_id.in_(project_ids))
            )
            await db.execute(
                delete(FindingReview).where(FindingReview.project_id.in_(project_ids))
            )
            await db.execute(delete(ProjectMember).where(ProjectMember.project_id.in_(project_ids)))
            await db.execute(delete(Project).where(Project.id.in_(project_ids)))

    # 4. Expired security audit logs (before appending the new retention.run entry).
    deleted_audit_logs = 0
    if audit_log_days is not None:
        log_result = await db.execute(
            delete(SecurityAuditLog).where(_audit_log_filter(now, audit_log_days))
        )
        deleted_audit_logs = int(cast(CursorResult[Any], log_result).rowcount or 0)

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

    semantic_max_age_days = thresholds.get("task_days")
    if semantic_max_age_days is None:
        semantic_max_age_days = 90
    cache_purge, semantic_purge = await asyncio.to_thread(
        _purge_caches_and_project_artifacts,
        project_ids=project_ids,
        index_db_paths=index_db_paths,
        semantic_max_age_days=semantic_max_age_days,
    )

    return {
        "deleted": deleted,
        "total_deleted": total_deleted,
        "thresholds": thresholds,
        "analysis_cache_deleted_entries": cache_purge["deleted_entries"],
        "analysis_cache_freed_bytes": cache_purge["freed_bytes"],
        "semantic_cache_deleted_entries": semantic_purge["deleted_entries"],
        "semantic_cache_freed_bytes": semantic_purge["freed_bytes"],
    }
