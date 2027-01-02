"""CI/CD webhook management and public receiver routes."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import null, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.encryption import encrypt_sensitive_data
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import get_db
from app.models.agent_task import AgentTask, AgentTaskStatus, AuditProfile, EngineMode
from app.models.automation import ProjectWebhook
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.workspace_loader import _validate_git_ref
from app.services.audit_log_service import record_audit_event
from app.services.outbound_notify import delete_automation_domain, set_automation_domain
from app.services.webhook_service import (
    build_webhook_task_audit_plan,
    decrypt_webhook_credential,
    normalize_commit_sha,
    parse_pr_webhook_payload,
    verify_github_signature,
    verify_gitlab_token,
)

from . import _auto_attr
from .common import (
    _MAX_WEBHOOK_BODY_BYTES,
    _SUPPORTED_PROVIDERS,
    _VALID_PROFILES,
    _clean_name,
    _clean_optional_branch,
    _client_ip,
    _dispatch_task_async,
    _serialize_webhook,
)
from .schemas import (
    DeleteResponse,
    WebhookCreateRequest,
    WebhookResponse,
    WebhookUpdateRequest,
)

router = APIRouter()


@router.get("/projects/{project_id}/webhooks", response_model=list[WebhookResponse])
async def list_project_webhooks(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[WebhookResponse]:
    await _auto_attr("require_project_permission", require_project_permission)(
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
    await _auto_attr("require_project_permission", require_project_permission)(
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
    await _auto_attr("require_project_permission", require_project_permission)(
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
    await _auto_attr("require_project_permission", require_project_permission)(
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
    max_body_bytes = _auto_attr("_MAX_WEBHOOK_BODY_BYTES", _MAX_WEBHOOK_BODY_BYTES)
    if len(raw_body) > max_body_bytes:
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
    except (ValueError, RecursionError):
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

    background_tasks.add_task(_auto_attr("_dispatch_task_async", _dispatch_task_async), task.id)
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
