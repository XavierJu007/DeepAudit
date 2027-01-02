"""Pydantic request and response schemas for automation endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.services.audit_engine.audit_domain import AuditDomain
from app.services.outbound_notify import (
    AlertEvent,
    AlertProvider,
    AlertSeverity,
)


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
