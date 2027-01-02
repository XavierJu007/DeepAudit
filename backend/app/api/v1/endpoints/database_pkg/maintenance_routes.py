"""Database clear, stats, health, and retention endpoint handlers."""

from typing import Any

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.db.session import get_db
from app.models.analysis import InstantAnalysis
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.retention_service import execute_retention, preview_retention
from app.services.zip_storage import stage_project_zip_deletions

from .schemas import (
    DatabaseHealthResponse,
    DatabaseStatsResponse,
    RetentionPolicyRequest,
    logger,
)


async def clear_database(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    清空当前用户的所有数据
    注意：此操作不可恢复，请谨慎使用
    """
    try:
        deleted_count = {
            "projects": 0,
            "tasks": 0,
            "issues": 0,
            "analyses": 0,
            "config": 0,
        }

        # 1. 删除用户的所有问题（通过任务）
        tasks_result = await db.execute(
            select(AuditTask).where(AuditTask.created_by == current_user.id)
        )
        tasks = tasks_result.scalars().all()
        task_ids = [task.id for task in tasks]

        if task_ids:
            issues_result = await db.execute(
                select(AuditIssue).where(AuditIssue.task_id.in_(task_ids))
            )
            issues = issues_result.scalars().all()
            for issue in issues:
                await db.delete(issue)
            deleted_count["issues"] = len(issues)

        # 2. 删除用户的所有任务
        for task in tasks:
            await db.delete(task)
        deleted_count["tasks"] = len(tasks)

        # 3. 删除用户的所有项目
        projects_result = await db.execute(
            select(Project).where(Project.owner_id == current_user.id).with_for_update()
        )
        projects = projects_result.scalars().all()
        project_ids = [project.id for project in projects]
        for project in projects:
            await db.delete(project)
        deleted_count["projects"] = len(projects)

        # 4. 删除用户的即时分析
        analyses_result = await db.execute(
            select(InstantAnalysis).where(InstantAnalysis.user_id == current_user.id)
        )
        analyses = analyses_result.scalars().all()
        for analysis in analyses:
            await db.delete(analysis)
        deleted_count["analyses"] = len(analyses)

        # 5. 删除用户配置
        config_result = await db.execute(
            select(UserConfig).where(UserConfig.user_id == current_user.id)
        )
        config = config_result.scalar_one_or_none()
        if config:
            await db.delete(config)
            deleted_count["config"] = 1

        # 6. 删除用户的项目成员关系（作为成员）
        members_result = await db.execute(
            select(ProjectMember).where(ProjectMember.user_id == current_user.id)
        )
        members = members_result.scalars().all()
        for member in members:
            await db.delete(member)

        await db.flush()
        with stage_project_zip_deletions(project_ids):
            await db.commit()

        return {"message": "数据已清空", "deleted": deleted_count}

    except Exception:
        logger.exception("清空数据失败")
        await db.rollback()
        raise HTTPException(status_code=500, detail="清空数据失败") from None


async def get_database_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    获取当前用户的数据库统计信息
    """
    try:
        # 1. 项目统计
        projects_result = await db.execute(
            select(Project).where(Project.owner_id == current_user.id)
        )
        projects = projects_result.scalars().all()
        total_projects = len(projects)
        active_projects = len([p for p in projects if p.is_active])

        # 2. 任务统计
        tasks_result = await db.execute(
            select(AuditTask).where(AuditTask.created_by == current_user.id)
        )
        tasks = tasks_result.scalars().all()
        total_tasks = len(tasks)
        completed_tasks = len([t for t in tasks if t.status == "completed"])
        pending_tasks = len([t for t in tasks if t.status == "pending"])
        running_tasks = len([t for t in tasks if t.status == "running"])
        failed_tasks = len([t for t in tasks if t.status == "failed"])

        # 3. 问题统计
        task_ids = [task.id for task in tasks]
        total_issues = 0
        open_issues = 0
        resolved_issues = 0
        critical_issues = 0
        high_issues = 0
        medium_issues = 0
        low_issues = 0

        if task_ids:
            issues_result = await db.execute(
                select(AuditIssue).where(AuditIssue.task_id.in_(task_ids))
            )
            issues = issues_result.scalars().all()
            total_issues = len(issues)
            open_issues = len([i for i in issues if i.status == "open"])
            resolved_issues = len([i for i in issues if i.status == "resolved"])
            critical_issues = len([i for i in issues if i.severity == "critical"])
            high_issues = len([i for i in issues if i.severity == "high"])
            medium_issues = len([i for i in issues if i.severity == "medium"])
            low_issues = len([i for i in issues if i.severity == "low"])

        # 4. 即时分析统计
        analyses_result = await db.execute(
            select(InstantAnalysis).where(InstantAnalysis.user_id == current_user.id)
        )
        analyses = analyses_result.scalars().all()
        total_analyses = len(analyses)

        # 5. 项目成员统计
        members_result = await db.execute(
            select(ProjectMember).where(ProjectMember.user_id == current_user.id)
        )
        members = members_result.scalars().all()
        total_members = len(members)

        # 6. 配置检查
        config_result = await db.execute(
            select(UserConfig).where(UserConfig.user_id == current_user.id)
        )
        has_config = config_result.scalar_one_or_none() is not None

        return DatabaseStatsResponse(
            total_projects=total_projects,
            active_projects=active_projects,
            total_tasks=total_tasks,
            completed_tasks=completed_tasks,
            pending_tasks=pending_tasks,
            running_tasks=running_tasks,
            failed_tasks=failed_tasks,
            total_issues=total_issues,
            open_issues=open_issues,
            resolved_issues=resolved_issues,
            critical_issues=critical_issues,
            high_issues=high_issues,
            medium_issues=medium_issues,
            low_issues=low_issues,
            total_analyses=total_analyses,
            total_members=total_members,
            has_config=has_config,
        )

    except Exception:
        logger.exception("获取统计信息失败")
        raise HTTPException(status_code=500, detail="获取统计信息失败") from None


async def check_database_health(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    检查数据库健康状态
    """
    try:
        issues = []
        warnings = []
        database_connected = True
        total_records = 0
        last_backup_date = None

        # 1. 检查数据库连接
        try:
            await db.execute(select(1))
        except Exception as e:
            database_connected = False
            issues.append(f"数据库连接失败: {str(e)}")

        if database_connected:
            # 2. 统计总记录数
            try:
                projects_count = len(
                    (await db.execute(select(Project).where(Project.owner_id == current_user.id)))
                    .scalars()
                    .all()
                )

                tasks_count = len(
                    (
                        await db.execute(
                            select(AuditTask).where(AuditTask.created_by == current_user.id)
                        )
                    )
                    .scalars()
                    .all()
                )

                analyses_count = len(
                    (
                        await db.execute(
                            select(InstantAnalysis).where(
                                InstantAnalysis.user_id == current_user.id
                            )
                        )
                    )
                    .scalars()
                    .all()
                )

                total_records = projects_count + tasks_count + analyses_count
            except Exception as e:
                warnings.append(f"统计记录数时出错: {str(e)}")

            # 3. 检查数据完整性
            try:
                # 检查孤立的任务（项目不存在）
                tasks_result = await db.execute(
                    select(AuditTask).where(AuditTask.created_by == current_user.id)
                )
                tasks = tasks_result.scalars().all()
                orphan_tasks = 0
                for task in tasks:
                    project = await db.get(Project, task.project_id)
                    if not project:
                        orphan_tasks += 1

                if orphan_tasks > 0:
                    warnings.append(f"发现 {orphan_tasks} 个孤立任务（关联的项目不存在）")

                # 检查孤立的问题（任务不存在）
                if tasks:
                    task_ids = [task.id for task in tasks]
                    issues_result = await db.execute(
                        select(AuditIssue).where(AuditIssue.task_id.in_(task_ids))
                    )
                    issues_list = issues_result.scalars().all()
                    orphan_issues = 0
                    for issue in issues_list:
                        issue_task = await db.get(AuditTask, issue.task_id)
                        if not issue_task:
                            orphan_issues += 1

                    if orphan_issues > 0:
                        warnings.append(f"发现 {orphan_issues} 个孤立问题（关联的任务不存在）")
            except Exception as e:
                warnings.append(f"数据完整性检查时出错: {str(e)}")

        # 4. 确定健康状态
        if not database_connected or issues:
            status = "error"
        elif warnings:
            status = "warning"
        else:
            status = "healthy"

        return DatabaseHealthResponse(
            status=status,
            database_connected=database_connected,
            total_records=total_records,
            last_backup_date=last_backup_date,
            issues=issues,
            warnings=warnings,
        )

    except Exception:
        logger.exception("健康检查失败")
        raise HTTPException(status_code=500, detail="健康检查失败") from None


async def preview_data_retention(
    policy: RetentionPolicyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_admin),
) -> Any:
    """预览数据保留策略将清理的记录数（仅管理员）"""
    del current_user
    return await preview_retention(
        db,
        task_days=policy.task_days,
        recycle_bin_days=policy.recycle_bin_days,
        audit_log_days=policy.audit_log_days,
    )


async def execute_data_retention(
    policy: RetentionPolicyRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_admin),
) -> Any:
    """执行数据保留策略清理（仅管理员）"""
    return await execute_retention(
        db,
        task_days=policy.task_days,
        recycle_bin_days=policy.recycle_bin_days,
        audit_log_days=policy.audit_log_days,
        actor=current_user,
        ip_address=request.client.host if request and request.client else None,
    )


__all__ = [
    "check_database_health",
    "clear_database",
    "execute_data_retention",
    "get_database_stats",
    "preview_data_retention",
]
