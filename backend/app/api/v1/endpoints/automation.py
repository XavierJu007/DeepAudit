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
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    encrypt_sensitive_data,
)
from app.core.permissions import (
    ProjectPermission,
    is_system_admin,
    require_project_permission,
)
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AuditProfile,
    CriticVerdict,
    EngineMode,
    FindingStatus,
)
from app.models.automation import ProjectSchedule, ProjectWebhook
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_engine.audit_domain import AuditDomain
from app.services.audit_engine.workspace_loader import _validate_git_ref
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import compute_finding_fingerprint
from app.services.outbound_notify import (
    AlertEvent,
    AlertProvider,
    AlertSeverity,
    create_alert_channel,
    delete_alert_channel,
    delete_automation_domain,
    dispatch_task_alerts,
    get_alert_channel,
    get_automation_domain,
    list_alert_channels,
    send_alert_channel,
    serialize_alert_channel,
    set_automation_domain,
    update_alert_channel,
)
from app.services.pr_review_service import (
    build_pr_review_plan,
    is_trusted_pr_api_base,
    publish_pr_review,
)
from app.services.schedule_service import (
    compute_next_run,
    create_scheduled_agent_task,
    validate_cron_expr,
)
from app.services.suppression_store import get_active_suppression_map
from app.services.webhook_service import (
    build_webhook_task_audit_plan,
    decrypt_webhook_credential,
    mask_webhook_credential,
    normalize_commit_sha,
    parse_pr_webhook_payload,
    verify_github_signature,
    verify_gitlab_token,
)
from app.utils.repo_utils import repository_token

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
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] = "standard"
    audit_domain: AuditDomain = "security"
    target_branch: str | None = Field(default=None, max_length=128)


class WebhookUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    secret: str | None = Field(default=None, min_length=8, max_length=512)
    pr_token: str | None = Field(default=None, max_length=512)
    clear_pr_token: bool = False
    auto_comment_pr: bool | None = None
    enabled: bool | None = None
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] | None = None
    audit_domain: AuditDomain | None = None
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
    audit_domain: AuditDomain = "security"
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
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] = "standard"
    audit_domain: AuditDomain = "security"
    enabled: bool = True


class ScheduleUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    cron_expr: str | None = Field(default=None, min_length=9, max_length=64)
    branch: str | None = Field(default=None, max_length=128)
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] | None = None
    audit_domain: AuditDomain | None = None
    enabled: bool | None = None


class ScheduleResponse(BaseModel):
    id: str
    project_id: str
    name: str
    cron_expr: str
    branch: str | None
    audit_profile: str
    audit_domain: AuditDomain = "security"
    enabled: bool
    last_run_at: datetime | None
    next_run_at: datetime | None
    last_status: str | None
    last_task_id: str | None
    created_by: str | None
    created_at: datetime | None
    updated_at: datetime | None


def _default_alert_events() -> list[AlertEvent]:
    return ["audit_completed"]


def _default_alert_domains() -> list[AuditDomain]:
    return ["all"]


class AlertChannelCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    provider: AlertProvider
    url: str = Field(..., min_length=1, max_length=2048)
    secret: str | None = Field(default=None, max_length=512)
    enabled: bool = True
    events: list[AlertEvent] = Field(default_factory=_default_alert_events)
    domains: list[AuditDomain] = Field(default_factory=_default_alert_domains)
    min_severity: AlertSeverity = "high"
    only_if_new_findings: bool = False


class AlertChannelUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    provider: AlertProvider | None = None
    url: str | None = Field(default=None, min_length=1, max_length=2048)
    secret: str | None = Field(default=None, max_length=512)
    clear_secret: bool = False
    enabled: bool | None = None
    events: list[AlertEvent] | None = None
    domains: list[AuditDomain] | None = None
    min_severity: AlertSeverity | None = None
    only_if_new_findings: bool | None = None


class AlertChannelResponse(BaseModel):
    id: str
    project_id: str
    name: str
    provider: str
    url_masked: str
    has_secret: bool
    secret_preview: str | None
    enabled: bool
    events: list[str]
    domains: list[str]
    min_severity: str
    only_if_new_findings: bool
    created_at: str | None
    updated_at: str | None


class PRReviewRequest(BaseModel):
    provider: Literal["github", "gitlab"]
    repo: str = Field(..., min_length=3, max_length=256)
    pr_number: int = Field(..., gt=0)
    commit_sha: str | None = Field(default=None, max_length=64)
    api_base: str | None = Field(default=None, max_length=512)
    baseline_task_id: str | None = Field(default=None, max_length=64)
    suppressed_fingerprints: list[str] | None = None
    dry_run: bool = True
    only_new: bool = True
    post_commit_status: bool = False
    max_inline_comments: int = Field(default=20, ge=0, le=100)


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
        audit_domain=get_automation_domain(wh.project_id, "webhooks", wh.id),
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
        audit_domain=get_automation_domain(schedule.project_id, "schedules", schedule.id),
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
            "audit_domain": payload.audit_domain,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(webhook)
    set_automation_domain(project_id, "webhooks", webhook.id, payload.audit_domain)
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
    if "audit_domain" in fields and payload.audit_domain is not None:
        set_automation_domain(project_id, "webhooks", webhook.id, payload.audit_domain)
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
    delete_automation_domain(project_id, "webhooks", webhook_id)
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
    if project is None or not project.is_active:
        raise HTTPException(status_code=404, detail="项目不存在")

    creator_id = matched.created_by or project.owner_id
    profile = (
        matched.audit_profile if matched.audit_profile in _VALID_PROFILES else AuditProfile.STANDARD
    )
    audit_plan = build_webhook_task_audit_plan(matched)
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
        audit_plan=audit_plan,
        provenance={
            "source": "webhook",
            "provider": normalized_provider,
            "webhook_id": matched.id,
            "pr_number": pr_event.pr_number,
            "base_ref": safe_base_ref,
            "branch": safe_branch,
            "head_sha": safe_head_sha,
            "repo_full_name": pr_event.repo_full_name,
            "audit_domain": audit_plan["audit_domain"],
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


@router.get(
    "/projects/{project_id}/alert-channels",
    response_model=list[AlertChannelResponse],
)
async def list_project_alert_channels(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[AlertChannelResponse]:
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目告警渠道"
    )
    return [AlertChannelResponse(**serialize_alert_channel(ch)) for ch in list_alert_channels(project_id)]


@router.post(
    "/projects/{project_id}/alert-channels",
    response_model=AlertChannelResponse,
    status_code=201,
)
async def create_project_alert_channel(
    project_id: str,
    payload: AlertChannelCreateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> AlertChannelResponse:
    await require_project_permission(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权创建项目告警渠道",
    )
    try:
        record = create_alert_channel(
            project_id,
            name=_clean_name(payload.name),
            provider=payload.provider,
            url=payload.url,
            secret=payload.secret,
            enabled=payload.enabled,
            events=payload.events,
            domains=payload.domains,
            min_severity=payload.min_severity,
            only_if_new_findings=payload.only_if_new_findings,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    serialized = serialize_alert_channel(record)
    await record_audit_event(
        db,
        action="alert_channel.create",
        resource_type="project_alert_channel",
        resource_id=record["id"],
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Created {record['provider']} alert channel '{record['name']}' for project {project_id}",
        details={
            "project_id": project_id,
            "provider": record["provider"],
            "enabled": record["enabled"],
            "events": record["events"],
            "domains": record["domains"],
            "min_severity": record["min_severity"],
        },
        commit=True,
    )
    return AlertChannelResponse(**serialized)


@router.patch(
    "/projects/{project_id}/alert-channels/{channel_id}",
    response_model=AlertChannelResponse,
)
async def update_project_alert_channel(
    project_id: str,
    channel_id: str,
    payload: AlertChannelUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> AlertChannelResponse:
    await require_project_permission(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权修改项目告警渠道",
    )
    fields = payload.model_fields_set
    updates: dict[str, object] = {}
    for field_name in (
        "name",
        "provider",
        "url",
        "secret",
        "enabled",
        "events",
        "domains",
        "min_severity",
        "only_if_new_findings",
    ):
        if field_name in fields:
            val = getattr(payload, field_name)
            updates[field_name] = _clean_name(val) if field_name == "name" and val is not None else val

    try:
        updated = update_alert_channel(
            project_id,
            channel_id,
            updates=updates,
            clear_secret=payload.clear_secret,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if updated is None:
        raise HTTPException(status_code=404, detail="告警渠道不存在")

    serialized = serialize_alert_channel(updated)
    await record_audit_event(
        db,
        action="alert_channel.update",
        resource_type="project_alert_channel",
        resource_id=channel_id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Updated alert channel '{updated['name']}' for project {project_id}",
        details={"project_id": project_id, "fields": sorted(fields)},
        commit=True,
    )
    return AlertChannelResponse(**serialized)


@router.delete(
    "/projects/{project_id}/alert-channels/{channel_id}",
    response_model=DeleteResponse,
)
async def delete_project_alert_channel(
    project_id: str,
    channel_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> DeleteResponse:
    await require_project_permission(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权删除项目告警渠道",
    )
    if not delete_alert_channel(project_id, channel_id):
        raise HTTPException(status_code=404, detail="告警渠道不存在")
    await record_audit_event(
        db,
        action="alert_channel.delete",
        resource_type="project_alert_channel",
        resource_id=channel_id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Deleted alert channel {channel_id} from project {project_id}",
        details={"project_id": project_id, "channel_id": channel_id},
        commit=True,
    )
    return DeleteResponse(deleted=True, id=channel_id)


@router.post("/projects/{project_id}/alert-channels/{channel_id}/test")
async def test_project_alert_channel(
    project_id: str,
    channel_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, object]:
    await require_project_permission(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权测试项目告警渠道",
    )
    channel = get_alert_channel(project_id, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="告警渠道不存在")
    sample_summary = {
        "task_id": "test",
        "task_name": "ShadowLens Alert Channel Test",
        "status": "completed",
        "audit_domain": "security",
        "findings_count": 1,
        "critical_count": 0,
        "high_count": 1,
        "medium_count": 0,
        "low_count": 0,
        "new_findings_count": 1,
    }
    return await send_alert_channel(
        channel,
        sample_summary,
        event="audit_completed",
        project_id=project_id,
    )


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
    await require_project_permission(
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
        result = await publish_pr_review(
            plan,
            provider=payload.provider,
            repo=payload.repo,
            pr_number=payload.pr_number,
            token=token,
            api_base=payload.api_base,
            dry_run=payload.dry_run,
            post_commit_status=payload.post_commit_status,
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
            await dispatch_task_alerts(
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
