"""REST API for project suppression rules, health trends, and reachable SCA."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, not_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.api.v1.endpoints.patch_verification import _run_with_project_workspace
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    require_project_permission,
)
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.audit_domain import (
    ISSUE_DOMAINS,
    classify_finding_domain,
    normalize_issue_domain,
)
from app.services.finding_diff import (
    SEVERITIES,
    compute_finding_fingerprint,
    compute_project_health_trend,
    normalize_agent_finding,
    normalize_rel_path,
    normalize_severity,
)
from app.services.reachable_sca import analyze_reachable_sca
from app.services.suppression_store import (
    delete_suppression,
    get_active_suppression_map,
    list_suppressions,
    upsert_suppression,
)
from app.utils.redaction import redact_secrets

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


_TOP_PRIORITY_SEVERITY_RANK = {"critical": 0, "high": 1}
_TOP_PRIORITY_TIER_RANK = {
    VerificationTier.TIER_A_LIVE_VERIFIED: 0,
    VerificationTier.TIER_A_POC: 1,
    VerificationTier.LEGACY_VERIFIED: 2,
    VerificationTier.TIER_B_SCRIPT: 3,
    VerificationTier.TIER_C_STATIC: 4,
    VerificationTier.UNVERIFIED: 5,
    VerificationTier.UNREPRODUCIBLE: 6,
}
_SCA_SUMMARY_KEYS = (
    "total_dependencies",
    "total_vulnerabilities",
    "reachable_confirmed",
    "imported_only",
    "unreachable_dependency",
)


def _extract_reachable_sca_summary(repo_stats: Any) -> dict[str, Any] | None:
    if not isinstance(repo_stats, dict):
        return None
    sca_block = repo_stats.get("reachable_sca")
    if not isinstance(sca_block, dict):
        recon_model = repo_stats.get("recon_model")
        if isinstance(recon_model, dict):
            sca_block = recon_model.get("reachable_sca")
    if not isinstance(sca_block, dict):
        return None
    summary = sca_block.get("summary")
    return summary if isinstance(summary, dict) else None


def _timestamp_key(value: datetime | None) -> float:
    if value is None:
        return 0.0
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.timestamp()


@router.get("/overview/governance")
async def get_global_governance_overview(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Return global security/quality/performance posture across accessible projects."""
    by_domain = dict.fromkeys(ISSUE_DOMAINS, 0)
    by_severity = dict.fromkeys(SEVERITIES, 0)
    reachable_sca_summary = {**dict.fromkeys(_SCA_SUMMARY_KEYS, 0), "projects_with_sca": 0}

    project_rows = (
        await db.execute(
            select(Project.id, Project.name).where(
                accessible_projects_filter(current_user),
                Project.is_active.is_(True),
            )
        )
    ).all()
    if not project_rows:
        return {
            "total_projects": 0,
            "active_findings": 0,
            "suppressed_findings": 0,
            "suppression_reduction_pct": 0.0,
            "by_domain": by_domain,
            "by_severity": by_severity,
            "reachable_sca_summary": reachable_sca_summary,
            "top_priority_findings": [],
        }

    project_names = {row.id: row.name for row in project_rows}
    project_ids = list(project_names.keys())
    suppression_maps = {pid: get_active_suppression_map(pid) for pid in project_ids}

    # Latest completed/partial task per project in a single windowed SQL query.
    ranked_tasks = (
        select(
            AgentTask.project_id.label("project_id"),
            AgentTask.repo_stats.label("repo_stats"),
            func.row_number()
            .over(
                partition_by=AgentTask.project_id,
                order_by=(AgentTask.created_at.desc(), AgentTask.id.desc()),
            )
            .label("rn"),
        )
        .where(
            AgentTask.project_id.in_(project_ids),
            AgentTask.status.in_((AgentTaskStatus.COMPLETED, AgentTaskStatus.PARTIAL)),
        )
        .subquery()
    )
    latest_task_rows = (
        await db.execute(
            select(ranked_tasks.c.project_id, ranked_tasks.c.repo_stats).where(
                ranked_tasks.c.rn == 1
            )
        )
    ).all()
    for row in latest_task_rows:
        summary = _extract_reachable_sca_summary(row.repo_stats)
        if summary is None:
            continue
        reachable_sca_summary["projects_with_sca"] += 1
        for key in _SCA_SUMMARY_KEYS:
            reachable_sca_summary[key] += int(summary.get(key) or 0)

    # Single batched SQL query for all non-rejected findings across accessible projects.
    finding_rows = (
        await db.execute(
            select(
                AgentFinding.id,
                AgentFinding.task_id,
                AgentTask.project_id,
                AgentFinding.vulnerability_type,
                AgentFinding.cwe_id,
                AgentFinding.code_snippet,
                AgentFinding.title,
                AgentFinding.description,
                AgentFinding.severity,
                AgentFinding.file_path,
                AgentFinding.line_start,
                AgentFinding.verification_tier,
                AgentFinding.finding_metadata,
                AgentFinding.created_at,
            )
            .join(AgentTask, AgentFinding.task_id == AgentTask.id)
            .where(
                AgentTask.project_id.in_(project_ids),
                or_(
                    AgentFinding.critic_verdict.is_(None),
                    AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP,
                ),
                or_(
                    AgentFinding.status.is_(None),
                    not_(AgentFinding.status.in_((FindingStatus.FALSE_POSITIVE, "rejected_fp"))),
                ),
            )
        )
    ).all()

    active_findings = 0
    suppressed_findings = 0
    priority_candidates: list[tuple[tuple[int, int, float, str], dict[str, Any]]] = []

    for row in finding_rows:
        active_map = suppression_maps.get(row.project_id) or {}
        fp = compute_finding_fingerprint(
            {
                "file_path": row.file_path,
                "vulnerability_type": row.vulnerability_type,
                "cwe_id": row.cwe_id,
                "code_snippet": row.code_snippet,
                "title": row.title,
                "description": row.description,
            }
        )
        if fp in active_map:
            suppressed_findings += 1
            continue

        active_findings += 1
        meta = row.finding_metadata if isinstance(row.finding_metadata, dict) else {}
        raw_domain = meta.get("issue_domain")
        if raw_domain is not None and str(raw_domain).strip():
            issue_domain = normalize_issue_domain(raw_domain)
        else:
            issue_domain = classify_finding_domain(
                {"vulnerability_type": row.vulnerability_type or ""}
            )
        by_domain[issue_domain] += 1

        severity = normalize_severity(row.severity)
        by_severity[severity] += 1

        if severity in _TOP_PRIORITY_SEVERITY_RANK:
            tier = row.verification_tier or VerificationTier.UNVERIFIED
            raw_title = row.title or row.description or row.vulnerability_type or ""
            priority_candidates.append(
                (
                    (
                        _TOP_PRIORITY_SEVERITY_RANK[severity],
                        _TOP_PRIORITY_TIER_RANK.get(tier, 9),
                        -_timestamp_key(row.created_at),
                        row.id,
                    ),
                    {
                        "id": row.id,
                        "task_id": row.task_id,
                        "project_id": row.project_id,
                        "project_name": project_names.get(row.project_id, ""),
                        "title": redact_secrets(str(raw_title)) if raw_title else "",
                        "severity": severity,
                        "issue_domain": issue_domain,
                        "file_path": normalize_rel_path(row.file_path),
                        "line_start": row.line_start,
                        "verification_tier": tier,
                    },
                )
            )

    priority_candidates.sort(key=lambda item: item[0])
    total_considered = active_findings + suppressed_findings
    suppression_reduction_pct = (
        round((suppressed_findings / total_considered) * 100.0, 1) if total_considered else 0.0
    )

    return {
        "total_projects": len(project_ids),
        "active_findings": active_findings,
        "suppressed_findings": suppressed_findings,
        "suppression_reduction_pct": suppression_reduction_pct,
        "by_domain": by_domain,
        "by_severity": by_severity,
        "reachable_sca_summary": reachable_sca_summary,
        "top_priority_findings": [item[1] for item in priority_candidates[:8]],
    }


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
