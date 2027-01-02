"""PR/MR review token resolution and publication route."""

from __future__ import annotations

import json
from typing import cast

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.encryption import SENSITIVE_OTHER_FIELDS, decrypt_config
from app.core.permissions import ProjectPermission, is_system_admin, require_project_permission
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
)
from app.models.automation import ProjectWebhook
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import compute_finding_fingerprint
from app.services.outbound_notify import dispatch_task_alerts
from app.services.pr_review_service import (
    build_pr_review_plan,
    is_trusted_pr_api_base,
    publish_pr_review,
)
from app.services.suppression_store import get_active_suppression_map
from app.services.webhook_service import decrypt_webhook_credential
from app.utils.repo_utils import repository_token

from . import _auto_attr
from .common import _client_ip
from .schemas import PRReviewRequest

router = APIRouter()


async def _resolve_pr_review_token(
    db: AsyncSession,
    project_id: str,
    provider: str,
    current_user: User,
) -> str | None:
    webhooks = (
        await db.scalars(
            select(ProjectWebhook)
            .where(
                ProjectWebhook.project_id == project_id,
                ProjectWebhook.provider == provider,
                ProjectWebhook.enabled.is_(True),
                ProjectWebhook.encrypted_pr_token.is_not(None),
            )
            .order_by(ProjectWebhook.updated_at.desc(), ProjectWebhook.created_at.desc())
        )
    ).all()
    for wh in webhooks:
        token = decrypt_webhook_credential(wh.encrypted_pr_token)
        if token:
            return token

    cfg_row = await db.scalar(select(UserConfig).where(UserConfig.user_id == current_user.id))
    other_cfg: dict[str, object] = {}
    if cfg_row and cfg_row.other_config:
        try:
            loaded = json.loads(cfg_row.other_config)
            if isinstance(loaded, dict):
                other_cfg = decrypt_config(loaded, SENSITIVE_OTHER_FIELDS)
        except ValueError:
            other_cfg = {}
    return repository_token(provider, other_cfg, is_superuser=is_system_admin(current_user))


@router.post("/agent-tasks/{task_id}/pr-review")
async def create_task_pr_review(
    task_id: str,
    payload: PRReviewRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, object]:
    task = await db.get(AgentTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="审计任务不存在")
    required_perm = ProjectPermission.VIEW if payload.dry_run else ProjectPermission.EDIT_PROJECT
    await _auto_attr("require_project_permission", require_project_permission)(
        db,
        task.project_id,
        current_user,
        required_perm,
        detail="无权执行 PR/MR 评审",
    )

    findings = list(
        (await db.scalars(select(AgentFinding).where(AgentFinding.task_id == task.id))).all()
    )
    baseline_fps: set[str] | None = None
    if payload.baseline_task_id:
        baseline_task = await db.get(AgentTask, payload.baseline_task_id)
        if baseline_task is None or baseline_task.project_id != task.project_id:
            raise HTTPException(status_code=404, detail="基线任务不存在")
        baseline_findings = (
            await db.scalars(
                select(AgentFinding).where(
                    AgentFinding.task_id == baseline_task.id,
                    AgentFinding.critic_verdict.is_(None)
                    | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                    AgentFinding.status.is_(None)
                    | AgentFinding.status.not_in((FindingStatus.FALSE_POSITIVE, "rejected_fp")),
                )
            )
        ).all()
        baseline_fps = {compute_finding_fingerprint(item) for item in baseline_findings}
    elif payload.only_new:
        baseline_stmt = select(AgentTask).where(
            AgentTask.project_id == task.project_id,
            AgentTask.status == AgentTaskStatus.COMPLETED,
            AgentTask.id != task.id,
        )
        if task.created_at is not None:
            baseline_stmt = baseline_stmt.where(AgentTask.created_at <= task.created_at)
        baseline_stmt = baseline_stmt.order_by(
            AgentTask.created_at.desc(), AgentTask.id.desc()
        ).limit(1)
        baseline_task = await db.scalar(baseline_stmt)
        if baseline_task is not None:
            baseline_findings = (
                await db.scalars(
                    select(AgentFinding).where(
                        AgentFinding.task_id == baseline_task.id,
                        AgentFinding.critic_verdict.is_(None)
                        | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                        AgentFinding.status.is_(None)
                        | AgentFinding.status.not_in((FindingStatus.FALSE_POSITIVE, "rejected_fp")),
                    )
                )
            ).all()
            baseline_fps = {compute_finding_fingerprint(item) for item in baseline_findings}

    suppressed_fingerprints = set(payload.suppressed_fingerprints or ()) | set(
        get_active_suppression_map(task.project_id).keys()
    )

    plan = build_pr_review_plan(
        findings,
        baseline_fingerprints=baseline_fps,
        suppressed_fingerprints=suppressed_fingerprints,
        only_new=payload.only_new,
        max_inline_comments=payload.max_inline_comments,
        commit_sha=payload.commit_sha or task.commit_sha,
    )

    token: str | None = None
    if not payload.dry_run:
        if payload.api_base and not is_trusted_pr_api_base(payload.api_base, payload.provider):
            raise HTTPException(
                status_code=400,
                detail="自定义 PR API 地址不在可信白名单中，拒绝发送已保存的访问令牌",
            )
        token = await _resolve_pr_review_token(db, task.project_id, payload.provider, current_user)
        if not token:
            raise HTTPException(status_code=400, detail="未配置 PR/MR 访问令牌")

    try:
        result = cast(
            dict[str, object],
            await _auto_attr("publish_pr_review", publish_pr_review)(
                plan,
                provider=payload.provider,
                repo=payload.repo,
                pr_number=payload.pr_number,
                token=token,
                api_base=payload.api_base,
                dry_run=payload.dry_run,
                post_commit_status=payload.post_commit_status,
            ),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None

    if not payload.dry_run:
        await record_audit_event(
            db,
            action="pr_review.publish",
            resource_type="agent_task",
            resource_id=task.id,
            actor=current_user,
            ip_address=_client_ip(request),
            summary=f"Published {payload.provider} review for {payload.repo}#{payload.pr_number}",
            details={
                "project_id": task.project_id,
                "provider": payload.provider,
                "pr_number": payload.pr_number,
                "inline_comments_count": result["inline_comments_count"],
                "commit_status": result["commit_status"],
            },
            commit=True,
        )
        try:
            await _auto_attr("dispatch_task_alerts", dispatch_task_alerts)(
                task.project_id,
                {
                    "task_id": task.id,
                    "task_name": task.name or task.id,
                    "status": "completed",
                    "audit_domain": (task.audit_plan or {}).get("audit_domain") or "security",
                    "findings_count": len(plan.get("active_findings") or []),
                    "critical_count": sum(
                        1
                        for f in (plan.get("active_findings") or [])
                        if str(f.get("severity") or "").lower() == "critical"
                    ),
                    "high_count": sum(
                        1
                        for f in (plan.get("active_findings") or [])
                        if str(f.get("severity") or "").lower() == "high"
                    ),
                    "new_findings_count": len(plan.get("active_findings") or []),
                    "pr_number": payload.pr_number,
                    "repo": payload.repo,
                    "inline_comments_count": result["inline_comments_count"],
                    "commit_status": result["commit_status"],
                },
                event="pr_review_posted",
            )
        except Exception:
            pass
    return result
