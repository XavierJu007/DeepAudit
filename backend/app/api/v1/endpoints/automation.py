"""REST API for CI/CD webhooks (GitHub/GitLab) and scheduled project audits."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import null, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.config import settings
from app.core.encryption import encrypt_sensitive_data
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import get_db
from app.models.agent_task import AgentTask, AgentTaskStatus, AuditProfile, EngineMode
from app.models.automation import ProjectSchedule, ProjectWebhook
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.workspace_loader import _validate_git_ref
from app.services.audit_log_service import record_audit_event
from app.services.schedule_service import (
    compute_next_run,
    create_scheduled_agent_task,
    validate_cron_expr,
)
from app.services.webhook_service import (
    decrypt_webhook_credential,
    mask_webhook_credential,
    normalize_commit_sha,
    parse_pr_webhook_payload,
    verify_github_signature,
    verify_gitlab_token,
)

router = APIRouter()

_SUPPORTED_PROVIDERS = frozenset({"github", "gitlab"})
_VALID_PROFILES = frozenset(
    {AuditProfile.QUICK, AuditProfile.STANDARD, AuditProfile.DEEP, AuditProfile.ENSEMBLE}
)
_MAX_WEBHOOK_BODY_BYTES = 5 * 1024 * 1024


class WebhookCreateRequest(BaseModel):
    provider: Literal["github", "gitlab"]
    name: str = Field(..., min_length=1, max_length=128)
    secret: str = Field(..., min_length=8, max_length=512)
    pr_token: str | None = Field(default=None, max_length=512)
    auto_comment_pr: bool = False
    enabled: bool = True
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] = AuditProfile.STANDARD
    target_branch: str | None = Field(default=None, max_length=128)


class WebhookUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    secret: str | None = Field(default=None, min_length=8, max_length=512)
    pr_token: str | None = Field(default=None, max_length=512)
    clear_pr_token: bool = False
    auto_comment_pr: bool | None = None
    enabled: bool | None = None
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] | None = None
    target_branch: str | None = Field(default=None, max_length=128)


class WebhookResponse(BaseModel):
    id: str
    project_id: str
    provider: str
    name: str
    has_secret: bool
    has_pr_token: bool
    secret_preview: str | None
    pr_token_preview: str | None
    auto_comment_pr: bool
    enabled: bool
    audit_profile: str
    target_branch: str | None
    callback_path: str
    last_triggered_at: datetime | None
    last_status: str | None
    last_task_id: str | None
    created_by: str | None
    created_at: datetime | None
    updated_at: datetime | None


class ScheduleCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    cron_expr: str = Field(..., min_length=9, max_length=64)
    branch: str | None = Field(default=None, max_length=128)
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] = AuditProfile.STANDARD
    enabled: bool = True


class ScheduleUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    cron_expr: str | None = Field(default=None, min_length=9, max_length=64)
    branch: str | None = Field(default=None, max_length=128)
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] | None = None
    enabled: bool | None = None


class ScheduleResponse(BaseModel):
    id: str
    project_id: str
    name: str
    cron_expr: str
    branch: str | None
    audit_profile: str
    enabled: bool
    last_run_at: datetime | None
    next_run_at: datetime | None
    last_status: str | None
    last_task_id: str | None
    created_by: str | None
    created_at: datetime | None
    updated_at: datetime | None


class DeleteResponse(BaseModel):
    deleted: bool
    id: str


class RunNowResponse(BaseModel):
    schedule_id: str
    task_id: str
    status: str


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _clean_name(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise HTTPException(status_code=400, detail="名称无效")
    return cleaned


def _clean_optional_branch(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    try:
        return _validate_git_ref(stripped)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"无效分支名称: {exc}") from None


def _serialize_webhook(wh: ProjectWebhook) -> WebhookResponse:
    return WebhookResponse(
        id=wh.id,
        project_id=wh.project_id,
        provider=wh.provider,
        name=wh.name,
        has_secret=bool(wh.encrypted_secret),
        has_pr_token=bool(wh.encrypted_pr_token),
        secret_preview=mask_webhook_credential(wh.encrypted_secret),
        pr_token_preview=mask_webhook_credential(wh.encrypted_pr_token),
        auto_comment_pr=bool(wh.auto_comment_pr),
        enabled=bool(wh.enabled),
        audit_profile=wh.audit_profile,
        target_branch=wh.target_branch,
        callback_path=f"{settings.API_V1_STR}/webhooks/{wh.provider}/{wh.project_id}",
        last_triggered_at=wh.last_triggered_at,
        last_status=wh.last_status,
        last_task_id=wh.last_task_id,
        created_by=wh.created_by,
        created_at=wh.created_at,
        updated_at=wh.updated_at,
    )


def _serialize_schedule(schedule: ProjectSchedule) -> ScheduleResponse:
    return ScheduleResponse(
        id=schedule.id,
        project_id=schedule.project_id,
        name=schedule.name,
        cron_expr=schedule.cron_expr,
        branch=schedule.branch,
        audit_profile=schedule.audit_profile,
        enabled=bool(schedule.enabled),
        last_run_at=schedule.last_run_at,
        next_run_at=schedule.next_run_at,
        last_status=schedule.last_status,
        last_task_id=schedule.last_task_id,
        created_by=schedule.created_by,
        created_at=schedule.created_at,
        updated_at=schedule.updated_at,
    )


async def _dispatch_task_async(task_id: str) -> None:
    """Thin lazy wrapper so tests can monkeypatch execution cleanly."""
    from app.api.v1.endpoints.agent_tasks import _execute_agent_task

    await _execute_agent_task(task_id)


@router.get("/projects/{project_id}/webhooks", response_model=list[WebhookResponse])
async def list_project_webhooks(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[WebhookResponse]:
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目 Webhook"
    )
    rows = (
        await db.scalars(
            select(ProjectWebhook)
            .where(ProjectWebhook.project_id == project_id)
            .order_by(ProjectWebhook.created_at.desc())
        )
    ).all()
    return [_serialize_webhook(wh) for wh in rows]


@router.post("/projects/{project_id}/webhooks", response_model=WebhookResponse, status_code=201)
async def create_project_webhook(
    project_id: str,
    payload: WebhookCreateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> WebhookResponse:
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.EDIT_PROJECT, detail="无权创建项目 Webhook"
    )
    name = _clean_name(payload.name)
    target_branch = _clean_optional_branch(payload.target_branch)
    encrypted_token = (
        encrypt_sensitive_data(payload.pr_token.strip())
        if payload.pr_token and payload.pr_token.strip()
        else None
    )
    webhook = ProjectWebhook(
        id=str(uuid.uuid4()),
        project_id=project_id,
        provider=payload.provider,
        name=name,
        encrypted_secret=encrypt_sensitive_data(payload.secret),
        encrypted_pr_token=encrypted_token,
        auto_comment_pr=bool(payload.auto_comment_pr),
        enabled=bool(payload.enabled),
        audit_profile=payload.audit_profile,
        target_branch=target_branch,
        created_by=current_user.id,
    )
    db.add(webhook)
    await db.flush()
    await record_audit_event(
        db,
        action="webhook.create",
        resource_type="project_webhook",
        resource_id=webhook.id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Created {webhook.provider} webhook '{webhook.name}' for project {project_id}",
        details={
            "project_id": project_id,
            "provider": webhook.provider,
            "auto_comment_pr": webhook.auto_comment_pr,
            "enabled": webhook.enabled,
            "audit_profile": webhook.audit_profile,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(webhook)
    return _serialize_webhook(webhook)


@router.patch("/projects/{project_id}/webhooks/{webhook_id}", response_model=WebhookResponse)
async def update_project_webhook(
    project_id: str,
    webhook_id: str,
    payload: WebhookUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> WebhookResponse:
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.EDIT_PROJECT, detail="无权修改项目 Webhook"
    )
    webhook = await db.scalar(
        select(ProjectWebhook).where(
            ProjectWebhook.id == webhook_id,
            ProjectWebhook.project_id == project_id,
        )
    )
    if webhook is None:
        raise HTTPException(status_code=404, detail="Webhook 不存在")

    fields = payload.model_fields_set
    if "name" in fields and payload.name is not None:
        webhook.name = _clean_name(payload.name)
    if "enabled" in fields and payload.enabled is not None:
        webhook.enabled = bool(payload.enabled)
    if "auto_comment_pr" in fields and payload.auto_comment_pr is not None:
        webhook.auto_comment_pr = bool(payload.auto_comment_pr)
    if "audit_profile" in fields and payload.audit_profile is not None:
        webhook.audit_profile = payload.audit_profile
    if "target_branch" in fields:
        webhook.target_branch = _clean_optional_branch(payload.target_branch)
    if "secret" in fields and payload.secret is not None:
        webhook.encrypted_secret = encrypt_sensitive_data(payload.secret)
    if payload.clear_pr_token:
        webhook.encrypted_pr_token = None
    elif "pr_token" in fields and payload.pr_token is not None:
        cleaned_token = payload.pr_token.strip()
        webhook.encrypted_pr_token = (
            encrypt_sensitive_data(cleaned_token) if cleaned_token else None
        )

    await record_audit_event(
        db,
        action="webhook.update",
        resource_type="project_webhook",
        resource_id=webhook.id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Updated webhook '{webhook.name}' for project {project_id}",
        details={
            "project_id": project_id,
            "fields": sorted(fields),
            "rotated_secret": "secret" in fields and payload.secret is not None,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(webhook)
    return _serialize_webhook(webhook)


@router.delete("/projects/{project_id}/webhooks/{webhook_id}", response_model=DeleteResponse)
async def delete_project_webhook(
    project_id: str,
    webhook_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> DeleteResponse:
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.EDIT_PROJECT, detail="无权删除项目 Webhook"
    )
    webhook = await db.scalar(
        select(ProjectWebhook).where(
            ProjectWebhook.id == webhook_id,
            ProjectWebhook.project_id == project_id,
        )
    )
    if webhook is None:
        raise HTTPException(status_code=404, detail="Webhook 不存在")
    name = webhook.name
    await db.delete(webhook)
    await record_audit_event(
        db,
        action="webhook.delete",
        resource_type="project_webhook",
        resource_id=webhook_id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Deleted webhook '{name}' from project {project_id}",
        details={"project_id": project_id, "webhook_id": webhook_id},
        commit=False,
    )
    await db.commit()
    return DeleteResponse(deleted=True, id=webhook_id)


@router.post("/webhooks/{provider}/{project_id}", status_code=202)
async def receive_project_webhook(
    provider: str,
    project_id: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Public HMAC/token-authenticated webhook receiver triggering incremental audits."""
    normalized_provider = provider.strip().lower()
    if normalized_provider not in _SUPPORTED_PROVIDERS:
        raise HTTPException(status_code=400, detail="不支持的 Webhook 提供方")

    raw_body = await request.body()
    if len(raw_body) > _MAX_WEBHOOK_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Webhook payload 过大")

    if normalized_provider == "github":
        auth_header = request.headers.get("X-Hub-Signature-256")
        event_header = request.headers.get("X-GitHub-Event")
    else:
        auth_header = request.headers.get("X-Gitlab-Token")
        event_header = request.headers.get("X-Gitlab-Event")

    if not auth_header:
        raise HTTPException(status_code=401, detail="缺少 Webhook 签名或令牌")

    candidates = list(
        (
            await db.scalars(
                select(ProjectWebhook).where(
                    ProjectWebhook.project_id == project_id,
                    ProjectWebhook.provider == normalized_provider,
                    ProjectWebhook.enabled.is_(True),
                )
            )
        ).all()
    )

    matched: ProjectWebhook | None = None
    for candidate in candidates:
        secret = decrypt_webhook_credential(candidate.encrypted_secret)
        if not secret:
            continue
        is_valid = (
            verify_github_signature(secret, raw_body, auth_header)
            if normalized_provider == "github"
            else verify_gitlab_token(secret, auth_header)
        )
        if is_valid and matched is None:
            matched = candidate

    if matched is None:
        raise HTTPException(status_code=401, detail="Webhook 签名校验失败")

    try:
        payload = json.loads(raw_body)
    except ValueError:
        raise HTTPException(status_code=400, detail="无效的 JSON payload") from None
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Webhook payload 必须是 JSON 对象")

    now = datetime.now(UTC)
    pr_event = parse_pr_webhook_payload(normalized_provider, event_header, payload)
    if pr_event is None:
        matched.last_triggered_at = now
        matched.last_status = "ignored"
        await db.commit()
        return JSONResponse(
            status_code=202,
            content={"accepted": False, "status": "ignored", "task_id": None},
        )

    if matched.target_branch and pr_event.base_ref != matched.target_branch:
        matched.last_triggered_at = now
        matched.last_status = "ignored_branch"
        await db.commit()
        return JSONResponse(
            status_code=202,
            content={"accepted": False, "status": "ignored_branch", "task_id": None},
        )

    try:
        safe_base_ref = _validate_git_ref(pr_event.base_ref)
        safe_branch = _validate_git_ref(pr_event.branch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"无效的 Git 分支或引用: {exc}") from None

    safe_head_sha = normalize_commit_sha(pr_event.head_sha)
    project = await db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="项目不存在")

    creator_id = matched.created_by or project.owner_id
    profile = (
        matched.audit_profile if matched.audit_profile in _VALID_PROFILES else AuditProfile.STANDARD
    )
    task = AgentTask(
        project_id=project.id,
        name=f"[PR #{pr_event.pr_number}] {matched.name}",
        engine_version="v2",
        engine_mode=EngineMode.STANDARD,
        audit_profile=profile,
        branch_name=safe_branch,
        diff_base=safe_base_ref,
        commit_sha=safe_head_sha,
        status=AgentTaskStatus.PENDING,
        token_budget=null(),
        max_cost_usd=null(),
        timeout_seconds=null(),
        security_score=None,
        created_by=creator_id,
        provenance={
            "source": "webhook",
            "provider": normalized_provider,
            "webhook_id": matched.id,
            "pr_number": pr_event.pr_number,
            "base_ref": safe_base_ref,
            "branch": safe_branch,
            "head_sha": safe_head_sha,
            "repo_full_name": pr_event.repo_full_name,
        },
    )
    db.add(task)
    await db.flush()
    matched.last_triggered_at = now
    matched.last_status = "queued"
    matched.last_task_id = task.id
    await record_audit_event(
        db,
        action="webhook.trigger",
        resource_type="agent_task",
        resource_id=task.id,
        ip_address=_client_ip(request),
        summary=f"Webhook '{matched.name}' triggered incremental audit for PR #{pr_event.pr_number}",
        details={
            "project_id": project.id,
            "webhook_id": matched.id,
            "provider": normalized_provider,
            "pr_number": pr_event.pr_number,
            "diff_base": safe_base_ref,
            "branch_name": safe_branch,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(task)

    background_tasks.add_task(_dispatch_task_async, task.id)
    return JSONResponse(
        status_code=202,
        content={
            "accepted": True,
            "status": "queued",
            "task_id": task.id,
            "pr_number": pr_event.pr_number,
            "diff_base": safe_base_ref,
            "branch_name": safe_branch,
        },
    )


@router.get("/projects/{project_id}/schedules", response_model=list[ScheduleResponse])
async def list_project_schedules(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[ScheduleResponse]:
    await require_project_permission(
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
    await require_project_permission(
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
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(schedule)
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
    await require_project_permission(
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
    return _serialize_schedule(schedule)


@router.delete("/projects/{project_id}/schedules/{schedule_id}", response_model=DeleteResponse)
async def delete_project_schedule(
    project_id: str,
    schedule_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> DeleteResponse:
    await require_project_permission(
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
    project, _ = await require_project_permission(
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

    background_tasks.add_task(_dispatch_task_async, task.id)
    return RunNowResponse(schedule_id=schedule.id, task_id=task.id, status="queued")
