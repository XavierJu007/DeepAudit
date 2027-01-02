"""Database export endpoint handler."""

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from fastapi import Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy.orm import selectinload

from app.api import deps
from app.core.encryption import without_embedding_key, without_ssh_key
from app.db.session import get_db
from app.models.agent_task import AgentTask
from app.models.analysis import InstantAnalysis
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig

from .agent_backup import _export_agent_row
from .schemas import DatabaseExportResponse, logger


async def export_database(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    导出当前用户的所有数据
    包括：项目、任务、问题、即时分析、用户配置
    """
    try:
        # 1. 获取用户的所有项目
        projects_result = await db.execute(
            select(Project)
            .where(Project.owner_id == current_user.id)
            .options(
                selectinload(Project.agent_tasks).selectinload(AgentTask.findings),
                selectinload(Project.agent_tasks).selectinload(AgentTask.slices),
                selectinload(Project.agent_tasks).selectinload(AgentTask.sast_signals),
            )
        )
        projects = projects_result.scalars().all()
        agent_tasks = [task for project in projects for task in project.agent_tasks]

        # 2. 获取用户的所有任务
        tasks_result = await db.execute(
            select(AuditTask)
            .where(AuditTask.created_by == current_user.id)
            .options(selectinload(AuditTask.issues))
        )
        tasks = tasks_result.scalars().all()

        # 3. 获取用户的所有问题（通过任务关联）
        task_ids = [task.id for task in tasks]
        issues: Sequence[AuditIssue] = []
        if task_ids:
            issues_result = await db.execute(
                select(AuditIssue).where(AuditIssue.task_id.in_(task_ids))
            )
            issues = issues_result.scalars().all()

        # 4. 获取用户的即时分析记录
        analyses_result = await db.execute(
            select(InstantAnalysis).where(InstantAnalysis.user_id == current_user.id)
        )
        analyses = analyses_result.scalars().all()

        # 5. 获取用户的配置
        config_result = await db.execute(
            select(UserConfig).where(UserConfig.user_id == current_user.id)
        )
        config = config_result.scalar_one_or_none()

        # 6. 获取用户参与的项目（作为成员）
        members_result = await db.execute(
            select(ProjectMember)
            .where(ProjectMember.user_id == current_user.id)
            .options(selectinload(ProjectMember.project))
        )
        members = members_result.scalars().all()

        # 7. 构建导出数据
        export_date = datetime.now(UTC).isoformat()
        export_data: dict[str, Any] = {
            "version": "2.0",
            "export_date": export_date,
            "user": {
                "id": current_user.id,
                "email": current_user.email,
                "full_name": current_user.full_name,
            },
            "projects": [
                {
                    "id": p.id,
                    "name": p.name,
                    "description": p.description,
                    "source_type": p.source_type,
                    "repository_url": p.repository_url,
                    "repository_type": p.repository_type,
                    "default_branch": p.default_branch,
                    "programming_languages": json.loads(p.programming_languages)
                    if p.programming_languages
                    else [],
                    "is_active": p.is_active,
                    "created_at": p.created_at.isoformat() if p.created_at else None,
                    "updated_at": p.updated_at.isoformat() if p.updated_at else None,
                }
                for p in projects
            ],
            "tasks": [
                {
                    "id": t.id,
                    "project_id": t.project_id,
                    "task_type": t.task_type,
                    "status": t.status,
                    "branch_name": t.branch_name,
                    "exclude_patterns": json.loads(t.exclude_patterns)
                    if t.exclude_patterns
                    else [],
                    "total_files": t.total_files,
                    "scanned_files": t.scanned_files,
                    "total_lines": t.total_lines,
                    "issues_count": t.issues_count,
                    "quality_score": t.quality_score,
                    "started_at": t.started_at.isoformat() if t.started_at else None,
                    "completed_at": t.completed_at.isoformat() if t.completed_at else None,
                    "created_at": t.created_at.isoformat() if t.created_at else None,
                }
                for t in tasks
            ],
            "issues": [
                {
                    "id": i.id,
                    "task_id": i.task_id,
                    "file_path": i.file_path,
                    "line_number": i.line_number,
                    "column_number": i.column_number,
                    "issue_type": i.issue_type,
                    "severity": i.severity,
                    "title": i.title,
                    "message": i.message,
                    "description": i.description,
                    "suggestion": i.suggestion,
                    "code_snippet": i.code_snippet,
                    "ai_explanation": i.ai_explanation,
                    "status": i.status,
                    "created_at": i.created_at.isoformat() if i.created_at else None,
                }
                for i in issues
            ],
            "agent_tasks": [_export_agent_row(task) for task in agent_tasks],
            "audit_slices": [
                _export_agent_row(audit_slice)
                for task in agent_tasks
                for audit_slice in task.slices
            ],
            "audit_sast_signals": [
                _export_agent_row(signal) for task in agent_tasks for signal in task.sast_signals
            ],
            "agent_findings": [
                _export_agent_row(finding) for task in agent_tasks for finding in task.findings
            ],
            "instant_analyses": [
                {
                    "id": a.id,
                    "language": a.language,
                    "analysis_result": json.loads(a.analysis_result) if a.analysis_result else {},
                    "issues_count": a.issues_count,
                    "quality_score": a.quality_score,
                    "analysis_time": a.analysis_time,
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                }
                for a in analyses
            ],
            "user_config": {
                "llm_config": json.loads(config.llm_config) if config and config.llm_config else {},
                "other_config": without_ssh_key(
                    without_embedding_key(json.loads(config.other_config))
                )
                if config and config.other_config
                else {},
            }
            if config
            else {},
            "project_members": [
                {
                    "id": m.id,
                    "project_id": m.project_id,
                    "role": m.role,
                    "permissions": json.loads(m.permissions) if m.permissions else {},
                    "joined_at": m.joined_at.isoformat() if m.joined_at else None,
                }
                for m in members
            ],
        }

        return DatabaseExportResponse(
            export_date=export_date, user_id=current_user.id, data=export_data
        )

    except Exception:
        logger.exception("导出数据失败")
        raise HTTPException(status_code=500, detail="导出数据失败") from None


__all__ = ["export_database"]
