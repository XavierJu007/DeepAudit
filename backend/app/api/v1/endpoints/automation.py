"""REST API for CI/CD webhooks (GitHub/GitLab) and scheduled project audits."""

from __future__ import annotations

import json as json
import uuid as uuid
from datetime import UTC as UTC
from datetime import datetime as datetime
from typing import Literal as Literal

from fastapi import APIRouter
from fastapi import BackgroundTasks as BackgroundTasks
from fastapi import Depends as Depends
from fastapi import HTTPException as HTTPException
from fastapi import Request as Request
from fastapi.responses import JSONResponse as JSONResponse
from pydantic import BaseModel as BaseModel
from pydantic import Field as Field
from sqlalchemy import null as null
from sqlalchemy import select as select
from sqlalchemy.ext.asyncio import AsyncSession as AsyncSession

from app.api import deps as deps
from app.core.config import settings as settings
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS as SENSITIVE_OTHER_FIELDS,
)
from app.core.encryption import (
    decrypt_config as decrypt_config,
)
from app.core.encryption import (
    encrypt_sensitive_data as encrypt_sensitive_data,
)
from app.core.permissions import (
    ProjectPermission as ProjectPermission,
)
from app.core.permissions import (
    is_system_admin as is_system_admin,
)
from app.core.permissions import (
    require_project_permission as require_project_permission,
)
from app.db.session import get_db as get_db
from app.models.agent_task import (
    AgentFinding as AgentFinding,
)
from app.models.agent_task import (
    AgentTask as AgentTask,
)
from app.models.agent_task import (
    AgentTaskStatus as AgentTaskStatus,
)
from app.models.agent_task import (
    AuditProfile as AuditProfile,
)
from app.models.agent_task import (
    CriticVerdict as CriticVerdict,
)
from app.models.agent_task import (
    EngineMode as EngineMode,
)
from app.models.agent_task import (
    FindingStatus as FindingStatus,
)
from app.models.automation import (
    ProjectSchedule as ProjectSchedule,
)
from app.models.automation import (
    ProjectWebhook as ProjectWebhook,
)
from app.models.project import Project as Project
from app.models.user import User as User
from app.models.user_config import UserConfig as UserConfig
from app.services.audit_engine.audit_domain import AuditDomain as AuditDomain
from app.services.audit_engine.workspace_loader import _validate_git_ref as _validate_git_ref
from app.services.audit_log_service import record_audit_event as record_audit_event
from app.services.finding_diff import compute_finding_fingerprint as compute_finding_fingerprint
from app.services.outbound_notify import (
    AlertEvent as AlertEvent,
)
from app.services.outbound_notify import (
    AlertProvider as AlertProvider,
)
from app.services.outbound_notify import (
    AlertSeverity as AlertSeverity,
)
from app.services.outbound_notify import (
    create_alert_channel as create_alert_channel,
)
from app.services.outbound_notify import (
    delete_alert_channel as delete_alert_channel,
)
from app.services.outbound_notify import (
    delete_automation_domain as delete_automation_domain,
)
from app.services.outbound_notify import (
    dispatch_task_alerts as dispatch_task_alerts,
)
from app.services.outbound_notify import (
    get_alert_channel as get_alert_channel,
)
from app.services.outbound_notify import (
    get_automation_domain as get_automation_domain,
)
from app.services.outbound_notify import (
    list_alert_channels as list_alert_channels,
)
from app.services.outbound_notify import (
    send_alert_channel as send_alert_channel,
)
from app.services.outbound_notify import (
    serialize_alert_channel as serialize_alert_channel,
)
from app.services.outbound_notify import (
    set_automation_domain as set_automation_domain,
)
from app.services.outbound_notify import (
    update_alert_channel as update_alert_channel,
)
from app.services.pr_review_service import (
    build_pr_review_plan as build_pr_review_plan,
)
from app.services.pr_review_service import (
    is_trusted_pr_api_base as is_trusted_pr_api_base,
)
from app.services.pr_review_service import (
    publish_pr_review as publish_pr_review,
)
from app.services.schedule_service import (
    compute_next_run as compute_next_run,
)
from app.services.schedule_service import (
    create_scheduled_agent_task as create_scheduled_agent_task,
)
from app.services.schedule_service import (
    validate_cron_expr as validate_cron_expr,
)
from app.services.suppression_store import get_active_suppression_map as get_active_suppression_map
from app.services.webhook_service import (
    build_webhook_task_audit_plan as build_webhook_task_audit_plan,
)
from app.services.webhook_service import (
    decrypt_webhook_credential as decrypt_webhook_credential,
)
from app.services.webhook_service import (
    mask_webhook_credential as mask_webhook_credential,
)
from app.services.webhook_service import (
    normalize_commit_sha as normalize_commit_sha,
)
from app.services.webhook_service import (
    parse_pr_webhook_payload as parse_pr_webhook_payload,
)
from app.services.webhook_service import (
    verify_github_signature as verify_github_signature,
)
from app.services.webhook_service import (
    verify_gitlab_token as verify_gitlab_token,
)
from app.utils.repo_utils import repository_token as repository_token

from .automation_pkg.alert_channels import (
    create_project_alert_channel as create_project_alert_channel,
)
from .automation_pkg.alert_channels import (
    delete_project_alert_channel as delete_project_alert_channel,
)
from .automation_pkg.alert_channels import (
    list_project_alert_channels as list_project_alert_channels,
)
from .automation_pkg.alert_channels import router as _alert_channels_router
from .automation_pkg.alert_channels import (
    test_project_alert_channel as test_project_alert_channel,
)
from .automation_pkg.alert_channels import (
    update_project_alert_channel as update_project_alert_channel,
)
from .automation_pkg.common import (
    _MAX_WEBHOOK_BODY_BYTES as _MAX_WEBHOOK_BODY_BYTES,
)
from .automation_pkg.common import (
    _SUPPORTED_PROVIDERS as _SUPPORTED_PROVIDERS,
)
from .automation_pkg.common import (
    _VALID_PROFILES as _VALID_PROFILES,
)
from .automation_pkg.common import (
    _clean_name as _clean_name,
)
from .automation_pkg.common import (
    _clean_optional_branch as _clean_optional_branch,
)
from .automation_pkg.common import (
    _client_ip as _client_ip,
)
from .automation_pkg.common import (
    _dispatch_task_async as _dispatch_task_async,
)
from .automation_pkg.common import (
    _serialize_schedule as _serialize_schedule,
)
from .automation_pkg.common import (
    _serialize_webhook as _serialize_webhook,
)
from .automation_pkg.pr_review import (
    _resolve_pr_review_token as _resolve_pr_review_token,
)
from .automation_pkg.pr_review import (
    create_task_pr_review as create_task_pr_review,
)
from .automation_pkg.pr_review import router as _pr_review_router
from .automation_pkg.schedules import (
    create_project_schedule as create_project_schedule,
)
from .automation_pkg.schedules import (
    delete_project_schedule as delete_project_schedule,
)
from .automation_pkg.schedules import (
    list_project_schedules as list_project_schedules,
)
from .automation_pkg.schedules import router as _schedules_router
from .automation_pkg.schedules import (
    run_project_schedule_now as run_project_schedule_now,
)
from .automation_pkg.schedules import (
    update_project_schedule as update_project_schedule,
)
from .automation_pkg.schemas import (
    AlertChannelCreateRequest as AlertChannelCreateRequest,
)
from .automation_pkg.schemas import (
    AlertChannelResponse as AlertChannelResponse,
)
from .automation_pkg.schemas import (
    AlertChannelUpdateRequest as AlertChannelUpdateRequest,
)
from .automation_pkg.schemas import (
    DeleteResponse as DeleteResponse,
)
from .automation_pkg.schemas import (
    PRReviewRequest as PRReviewRequest,
)
from .automation_pkg.schemas import (
    RunNowResponse as RunNowResponse,
)
from .automation_pkg.schemas import (
    ScheduleCreateRequest as ScheduleCreateRequest,
)
from .automation_pkg.schemas import (
    ScheduleResponse as ScheduleResponse,
)
from .automation_pkg.schemas import (
    ScheduleUpdateRequest as ScheduleUpdateRequest,
)
from .automation_pkg.schemas import (
    WebhookCreateRequest as WebhookCreateRequest,
)
from .automation_pkg.schemas import (
    WebhookResponse as WebhookResponse,
)
from .automation_pkg.schemas import (
    WebhookUpdateRequest as WebhookUpdateRequest,
)
from .automation_pkg.schemas import (
    _default_alert_domains as _default_alert_domains,
)
from .automation_pkg.schemas import (
    _default_alert_events as _default_alert_events,
)
from .automation_pkg.webhooks import (
    create_project_webhook as create_project_webhook,
)
from .automation_pkg.webhooks import (
    delete_project_webhook as delete_project_webhook,
)
from .automation_pkg.webhooks import (
    list_project_webhooks as list_project_webhooks,
)
from .automation_pkg.webhooks import (
    receive_project_webhook as receive_project_webhook,
)
from .automation_pkg.webhooks import router as _webhooks_router
from .automation_pkg.webhooks import (
    update_project_webhook as update_project_webhook,
)

router = APIRouter()
router.include_router(_webhooks_router)
router.include_router(_schedules_router)
router.include_router(_alert_channels_router)
router.include_router(_pr_review_router)
