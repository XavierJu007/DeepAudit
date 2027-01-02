"""Shared constants, validation, serialization, and dispatch helpers for automation endpoints."""

from __future__ import annotations

from fastapi import HTTPException, Request

from app.core.config import settings
from app.models.agent_task import AuditProfile
from app.models.automation import ProjectSchedule, ProjectWebhook
from app.services.audit_engine.workspace_loader import _validate_git_ref
from app.services.outbound_notify import get_automation_domain
from app.services.webhook_service import mask_webhook_credential

from . import _auto_attr
from .schemas import ScheduleResponse, WebhookResponse

_SUPPORTED_PROVIDERS = frozenset({"github", "gitlab"})
_VALID_PROFILES = frozenset(
    {AuditProfile.QUICK, AuditProfile.STANDARD, AuditProfile.DEEP, AuditProfile.ENSEMBLE}
)
_MAX_WEBHOOK_BODY_BYTES = 5 * 1024 * 1024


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
    active_settings = _auto_attr("settings", settings)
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
        callback_path=f"{active_settings.API_V1_STR}/webhooks/{wh.provider}/{wh.project_id}",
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
