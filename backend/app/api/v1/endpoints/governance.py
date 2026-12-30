"""REST API for project suppression rules, health trends, and reachable SCA."""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import not_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.api.v1.endpoints.patch_verification import _run_with_project_workspace
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, CriticVerdict, FindingStatus
from app.models.user import User
from app.services.finding_diff import compute_project_health_trend, normalize_agent_finding
from app.services.reachable_sca import analyze_reachable_sca
from app.services.suppression_store import (
    delete_suppression,
    get_active_suppression_map,
    list_suppressions,
    upsert_suppression,
)

router = APIRouter()


class SuppressionUpsertRequest(BaseModel):
    fingerprint: str | None = Field(default=None, max_length=128)
    task_id: str | None = Field(default=None, max_length=36)
    finding_id: str | None = Field(default=None, max_length=36)
    status: Literal["false_positive", "accepted_risk", "wont_fix"]
    reason: str = Field(default="", max_length=4000)
    expires_at: datetime | str | None = None
    finding_title: str = Field(default="", max_length=500)
    file_path: str = Field(default="", max_length=500)
    rule_type: str = Field(default="", max_length=128)
    issue_domain: Literal["security", "quality", "performance"] = "security"


@router.get("/{project_id}/suppressions")
async def get_project_suppressions(
    project_id: str,
    active_only: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """List suppression rules configured for a project."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目忽略规则"
    )
    items = list_suppressions(project_id, active_only=active_only)
    return {"project_id": project_id, "items": items, "total": len(items)}


@router.post("/{project_id}/suppressions")
async def create_or_update_project_suppression(
    project_id: str,
    payload: SuppressionUpsertRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Create or update a suppression rule by fingerprint or (task_id, finding_id)."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.TRIAGE, detail="无权管理项目忽略规则"
    )

    fingerprint = (payload.fingerprint or "").strip()
    finding_title = payload.finding_title
    file_path = payload.file_path
    rule_type = payload.rule_type
    issue_domain = payload.issue_domain

    if not fingerprint:
        if not payload.task_id or not payload.finding_id:
            raise HTTPException(
                status_code=400,
                detail="必须提供 fingerprint，或同时提供 task_id 与 finding_id",
            )
        finding = (
            await db.execute(
                select(AgentFinding)
                .join(AgentTask, AgentFinding.task_id == AgentTask.id)
                .where(
                    AgentTask.project_id == project_id,
                    AgentTask.id == payload.task_id,
                    AgentFinding.id == payload.finding_id,
                )
            )
        ).scalar_one_or_none()
        if finding is None:
            raise HTTPException(status_code=404, detail="未在当前项目中找到指定漏洞记录")
        normalized = normalize_agent_finding(finding)
        fingerprint = normalized["fingerprint"]
        finding_title = finding_title or normalized["title"]
        file_path = file_path or normalized["file_path"]
        rule_type = rule_type or str(normalized.get("category") or "")
        issue_domain = normalized.get("issue_domain") or issue_domain

    expires_str = (
        payload.expires_at.isoformat()
        if isinstance(payload.expires_at, datetime)
        else payload.expires_at
    )
    try:
        rule = upsert_suppression(
            project_id,
            fingerprint=fingerprint,
            status=payload.status,
            reason=payload.reason,
            expires_at=expires_str,
            created_by=current_user.id,
            finding_title=finding_title,
            file_path=file_path,
            rule_type=rule_type,
            issue_domain=issue_domain,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)[:200]) from None
    return rule


@router.delete("/{project_id}/suppressions/{rule_id}")
async def remove_project_suppression(
    project_id: str,
    rule_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Delete a suppression rule by ID."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.TRIAGE, detail="无权删除项目忽略规则"
    )
    if not delete_suppression(project_id, rule_id):
        raise HTTPException(status_code=404, detail="忽略规则不存在")
    return {"deleted": True, "id": rule_id}


@router.get("/{project_id}/health-trend")
async def get_project_health_trend(
    project_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Return chronological health trend points with active suppressions applied."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目健康趋势"
    )
    tasks = (
        (
            await db.execute(
                select(AgentTask)
                .where(AgentTask.project_id == project_id)
                .order_by(AgentTask.created_at.desc(), AgentTask.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    task_ids = [t.id for t in tasks]
    findings_by_task: dict[str, list[AgentFinding]] = {tid: [] for tid in task_ids}
    if task_ids:
        active_findings = (
            (
                await db.execute(
                    select(AgentFinding).where(
                        AgentFinding.task_id.in_(task_ids),
                        or_(
                            AgentFinding.critic_verdict.is_(None),
                            AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP,
                        ),
                        or_(
                            AgentFinding.status.is_(None),
                            not_(
                                AgentFinding.status.in_(
                                    (FindingStatus.FALSE_POSITIVE, CriticVerdict.REJECTED_FP)
                                )
                            ),
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        for finding in active_findings:
            findings_by_task[finding.task_id].append(finding)

    active_suppressions = set(get_active_suppression_map(project_id).keys())
    records = [
        {
            "task_id": task.id,
            "created_at": task.created_at,
            "audit_plan": task.audit_plan,
            "status": task.status,
            "findings": findings_by_task.get(task.id, ()),
        }
        for task in tasks
    ]
    points = compute_project_health_trend(records, suppressed_fingerprints=active_suppressions)
    return {"project_id": project_id, "points": points}


@router.get("/{project_id}/reachable-sca")
async def get_project_reachable_sca(
    project_id: str,
    online_osv: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Run offline-first reachable SCA on a project's ZIP archive or repository."""
    project, _ = await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目可达性分析"
    )

    async def _run(workspace_dir: Path) -> dict[str, Any]:
        return await asyncio.to_thread(
            analyze_reachable_sca, workspace_dir, online_osv=online_osv
        )

    result = await _run_with_project_workspace(db, project, current_user, _run)
    return {"project_id": project_id, **result}
