"""Task schemas, shared helpers, and task lifecycle endpoints."""

from __future__ import annotations

import asyncio
import json
import logging
import posixpath
import re
from collections.abc import Callable, Sequence
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import partial
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Annotated, Any, Literal, cast
from uuid import uuid4

from fastapi import BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from sqlalchemy import func, null, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.encryption import decrypt_sensitive_data, encrypt_sensitive_data
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    is_system_admin,
    require_project_permission,
    require_task_mutation_permission,
)
from app.db.session import async_session_factory, get_db
from app.models.agent_task import (
    AgentCheckpoint,
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTaskPhase,
    AgentTaskStatus,
    AgentTreeNode,
    AuditProfile,
    AuditSlice,
    CriticVerdict,
    EngineMode,
    FindingStatus,
    VerificationTier,
)
from app.models.project import Project
from app.models.prompt_template import PromptTemplate
from app.models.user import User
from app.services.audit_engine.agents.prompts import normalize_output_language
from app.services.audit_engine.blind_reproducer import (
    LiveVerificationConfig,
    RoleCredentialSpec,
    is_private_staging_env_allowed,
    redact_blind_repro_payload,
    sanitize_live_verification_for_response,
    serialize_live_verification_for_storage,
)
from app.services.audit_engine.ensemble import (
    EnsembleConfig,
    default_ensemble_config,
    encrypt_ensemble_config,
    sanitize_ensemble_config,
    validate_ensemble_config,
)
from app.services.audit_engine.persistence import (
    _cancel_events,
    _load_user_config_bundle,
    _running_asyncio_tasks,
    is_task_cancelled,
    locked_run_task,
    normalize_audit_domain,
    normalize_issue_domain,
    request_task_cancel,
    run_v2_task_worker,
    task_timeout_seconds,
    worker_identity,
)
from app.services.audit_engine.pipeline import (
    ROLE_MODEL_KEYS,
    _steering_callback_var,
    sanitize_role_models,
)
from app.services.audit_engine.workspace_loader import (
    load_project_workspace,
    validate_branch_name,
)
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import compute_finding_fingerprint
from app.services.git_ssh_service import GitSSHOperations, run_git_clone
from app.services.llm import LLMService
from app.services.llm.types import trusted_model_endpoint, validate_model_name
from app.services.suppression_store import get_active_suppression_map
from app.services.task_steering_service import (
    VALID_CONTROL_ACTIONS,
    consume_pending_steering_events,
    enqueue_control_event,
    list_control_events,
)
from app.utils.redaction import redact_log_value
from app.utils.repo_utils import repository_token

from . import _at_attr

logger = logging.getLogger(__name__)


_REPO_ROOT = Path(__file__).resolve().parents[6]


_EVENT_REPLAY_BATCH_SIZE = 500


_scheduled_run_id: ContextVar[str | None] = ContextVar("scheduled_audit_run_id", default=None)


_TERMINAL_TASK_STATUSES = {
    AgentTaskStatus.COMPLETED,
    AgentTaskStatus.PARTIAL,
    AgentTaskStatus.FAILED,
    AgentTaskStatus.CANCELLED,
}


_VALID_FINDING_STATUSES = {
    FindingStatus.NEW,
    FindingStatus.ANALYZING,
    FindingStatus.NEEDS_REVIEW,
    FindingStatus.CONFIRMED,
    FindingStatus.VERIFIED,
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.ACCEPTED_RISK,
    FindingStatus.FIXED,
    FindingStatus.WONT_FIX,
    FindingStatus.CLOSED,
    FindingStatus.DUPLICATE,
    "ignored",
    "rejected_fp",
}


_VALID_REASONING_EFFORTS = frozenset({"", "none", "low", "medium", "high", "xhigh", "max"})


_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def _infer_audit_domain(
    name: str | None = None, content: str | None = None
) -> Literal["security", "quality", "performance", "all"]:
    try:
        from app.services.audit_engine.audit_domain import infer_domain_from_prompt_template

        return infer_domain_from_prompt_template(name=name, content=content)
    except ImportError:
        pass
    for text in ((name or "").strip().lower(), (content or "").strip().lower()):
        if not text:
            continue
        if "代码质量审计" in text or "code quality" in text:
            return "quality"
        if "性能优化审计" in text or "performance optimization" in text:
            return "performance"
        if "安全专项审计" in text or "security audit" in text:
            return "security"
        if "默认代码审计" in text:
            return "all"
    return "security"


def _validate_task_role_models(value: dict[str, dict[str, Any]] | None) -> dict[str, dict[str, Any]] | None:
    if value is None:
        return None
    cleaned: dict[str, dict[str, Any]] = {}
    for role, raw_spec in value.items():
        role_key = str(role or '').strip()
        if role_key not in _at_attr('ROLE_MODEL_KEYS', ROLE_MODEL_KEYS):
            raise ValueError(f'不支持的角色模型路由键: {role_key}')
        if raw_spec is None:
            continue
        if not isinstance(raw_spec, dict):
            raise ValueError(f'角色 {role_key} 的模型配置必须是对象')
        entry: dict[str, Any] = {}
        if 'provider' in raw_spec:
            provider = str(raw_spec.get('provider') or '').strip()
            entry['provider'] = _at_attr('LLMService', LLMService)._parse_provider(provider).value if provider else ''
        if 'model' in raw_spec:
            model = str(raw_spec.get('model') or '').strip()
            entry['model'] = _at_attr('validate_model_name', validate_model_name)(model) if model else ''
        if 'baseUrl' in raw_spec or 'base_url' in raw_spec:
            raw_base = raw_spec.get('baseUrl') if 'baseUrl' in raw_spec else raw_spec.get('base_url')
            base_url = str(raw_base or '').strip()
            entry['baseUrl'] = _at_attr('trusted_model_endpoint', trusted_model_endpoint)(base_url) or '' if base_url else ''
        if 'apiKey' in raw_spec or 'api_key' in raw_spec:
            raw_key = raw_spec.get('apiKey') if 'apiKey' in raw_spec else raw_spec.get('api_key')
            entry['apiKey'] = str(raw_key).strip() if raw_key is not None else ''
        if 'reasoningEffort' in raw_spec or 'reasoning_effort' in raw_spec:
            raw_eff = raw_spec.get('reasoningEffort') if 'reasoningEffort' in raw_spec else raw_spec.get('reasoning_effort')
            effort = str(raw_eff or '').strip()
            if effort not in _at_attr('_VALID_REASONING_EFFORTS', _VALID_REASONING_EFFORTS):
                raise ValueError(f'无效的推理强度: {effort}')
            entry['reasoningEffort'] = effort
        cleaned[role_key] = entry
    return cleaned


def _encrypt_task_role_models(role_models: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    encrypted: dict[str, dict[str, Any]] = {}
    for role, spec in role_models.items():
        copied = dict(spec)
        for key_field in ('apiKey', 'api_key'):
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw.strip():
                copied[key_field] = _at_attr('encrypt_sensitive_data', encrypt_sensitive_data)(raw.strip())
        encrypted[role] = copied
    return encrypted


def _normalize_expand_file_path(raw: str) -> str:
    if not isinstance(raw, str):
        raise HTTPException(status_code=400, detail='文件路径必须是字符串')
    text = raw.strip()
    if not text or any(ch in text for ch in ('\x00', '\r', '\n')):
        raise HTTPException(status_code=400, detail='非法的文件路径')
    if text.startswith(('/', '\\')) or _at_attr('_DRIVE_PREFIX_RE', _DRIVE_PREFIX_RE).match(text) or PurePosixPath(text).is_absolute() or PureWindowsPath(text).is_absolute():
        raise HTTPException(status_code=400, detail=f'禁止使用绝对路径: {text}')
    slashed = text.replace('\\', '/')
    parts = [part for part in slashed.split('/') if part]
    if any(part == '..' for part in parts):
        raise HTTPException(status_code=400, detail=f'禁止路径穿越: {text}')
    normalized: str = _at_attr('posixpath', posixpath).normpath(slashed)
    if normalized in {'', '.', '..'} or normalized.startswith(('../', '/')):
        raise HTTPException(status_code=400, detail=f'非法的文件路径: {text}')
    return normalized


class AgentTaskCreate(BaseModel):
    project_id: str = Field(..., description='项目 ID')
    name: str | None = Field(None, description='任务名称')
    description: str | None = Field(None, description='任务描述')
    engine_mode: Literal['standard', 'deep_joern', 'deep_codeql'] = 'standard'
    audit_profile: Literal['quick', 'standard', 'deep', 'ensemble'] | None = 'deep'
    audit_domain: Literal['security', 'quality', 'performance', 'all'] | None = None
    ensemble_config: EnsembleConfig | None = None
    max_concurrency: int = Field(2, ge=1, le=16)
    audit_scope: dict[str, Any] | None = None
    target_vulnerabilities: list[str] | None = None
    verification_level: str = Field('sandbox')
    branch_name: str | None = None
    diff_base: str | None = Field(default=None, max_length=255)
    exclude_patterns: list[str] | None = None
    target_files: list[str] | None = None
    max_iterations: int = Field(50, ge=1, le=200)
    token_budget: int | None = Field(None, ge=0)
    max_cost_usd: float | None = Field(default=None, ge=0)
    timeout_seconds: int | None = Field(None, ge=0, le=86400)
    auto_dual_proof: bool = False
    auto_resume: bool = True
    output_language: str | None = Field(default=None, max_length=32)
    prompt_template_id: str | None = Field(default=None, max_length=64)
    role_models: dict[str, dict[str, Any]] | None = None
    dual_critic_high_severity: bool = True
    force_full_reaudit: bool = False
    live_verification: LiveVerificationConfig | None = None

    @field_validator('audit_profile')
    @classmethod
    def default_profile(
        cls, value: Literal['quick', 'standard', 'deep', 'ensemble'] | None
    ) -> Literal['quick', 'standard', 'deep', 'ensemble']:
        return value or 'deep'

    @field_validator('role_models')
    @classmethod
    def check_role_models(
        cls, value: dict[str, dict[str, Any]] | None
    ) -> dict[str, dict[str, Any]] | None:
        return cast(
            dict[str, dict[str, Any]] | None,
            _at_attr('_validate_task_role_models', _validate_task_role_models)(value),
        )

    @field_validator('ensemble_config', mode='before')
    @classmethod
    def check_ensemble_config(cls, value: Any) -> dict[str, Any] | None:
        return cast(
            dict[str, Any] | None,
            _at_attr('validate_ensemble_config', validate_ensemble_config)(value),
        )


class AgentTaskResumeRequest(BaseModel):
    checkpoint_id: str | None = None
    token_budget: int | None = Field(default=None, ge=0)
    additional_token_budget: int | None = Field(default=None, ge=1000)
    timeout_seconds: int | None = Field(default=None, ge=0, le=86400)


class ExpandSlicesRequest(BaseModel):
    slice_ids: list[str] = Field(default_factory=list)
    file_paths: list[str] = Field(default_factory=list)


class ExpandSlicesResponse(BaseModel):
    task_id: str
    expanded_slice_ids: list[str] = Field(default_factory=list)
    status: str


class AgentTaskResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    created_by: str | None = None
    name: str | None = None
    description: str | None = None
    task_type: str = 'agent_audit'
    status: str
    current_phase: str | None = None
    current_step: str | None = None
    engine_version: str = 'v2'
    engine_mode: str = EngineMode.STANDARD
    audit_profile: str = AuditProfile.STANDARD
    audit_domain: Literal['security', 'quality', 'performance', 'all'] = Field('security', validation_alias=AliasChoices('audit_domain', AliasPath('audit_plan', 'audit_domain')))
    max_concurrency: int = 2
    auto_resume: bool = Field(True, validation_alias=AliasChoices('auto_resume', AliasPath('audit_plan', 'auto_resume')))
    token_budget: int | None = None
    max_cost_usd: float | None = None
    timeout_seconds: int | None = None
    commit_sha: str | None = None
    diff_base: str | None = None
    provenance: dict[str, Any] | None = None
    repo_stats: dict[str, Any] | None = None
    attack_surface_summary: dict[str, Any] | None = None
    slices_total: int = 0
    slices_completed: int = 0
    signals_total: int = 0
    signals_triaged: int = 0
    findings_rejected_fp: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    tokens_cached: int = 0
    estimated_cost_usd: float | None = None
    total_files: int = 0
    indexed_files: int = 0
    analyzed_files: int = 0
    files_with_findings: int = 0
    total_chunks: int = 0
    findings_count: int = 0
    suppressed_findings_count: int = 0
    verified_count: int = 0
    false_positive_count: int = 0
    total_iterations: int = 0
    tool_calls_count: int = 0
    tokens_used: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    quality_score: float = 0.0
    security_score: float | None = None
    progress_percentage: float = 0.0
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    active_duration_ms: int | None = Field(None, validation_alias=AliasChoices('active_duration_ms', AliasPath('audit_plan', 'active_duration_ms')))
    run_started_at: datetime | None = Field(None, validation_alias=AliasChoices('run_started_at', AliasPath('audit_plan', 'run_started_at')), description='UTC anchor for advancing active_duration_ms between running snapshots.')
    audit_scope: dict[str, Any] | None = None
    target_vulnerabilities: list[str] | None = None
    verification_level: str | None = None
    exclude_patterns: list[str] | None = None
    target_files: list[str] | None = None
    dual_critic_high_severity: bool = Field(True, validation_alias=AliasChoices('dual_critic_high_severity', AliasPath('audit_plan', 'dual_critic_high_severity')))
    force_full_reaudit: bool = Field(False, validation_alias=AliasChoices('force_full_reaudit', AliasPath('audit_plan', 'force_full_reaudit')))
    role_models: dict[str, dict[str, Any]] | None = Field(None, validation_alias=AliasChoices('role_models', AliasPath('audit_plan', 'role_models')))
    ensemble_config: dict[str, Any] | None = Field(None, validation_alias=AliasChoices('ensemble_config', AliasPath('audit_plan', 'ensemble_config')))
    live_verification: dict[str, Any] | None = Field(None, validation_alias=AliasChoices('live_verification', AliasPath('agent_config', 'live_verification')))
    error_message: str | None = None

    @field_validator('audit_domain', mode='before')
    @classmethod
    def _default_audit_domain(
        cls, value: Any
    ) -> Literal['security', 'quality', 'performance', 'all']:
        return cast(
            Literal['security', 'quality', 'performance', 'all'],
            _at_attr('normalize_audit_domain', normalize_audit_domain)(value),
        )

    @field_validator('dual_critic_high_severity', mode='before')
    @classmethod
    def _default_dual_critic(cls, value: Any) -> bool:
        return True if value is None else bool(value)

    @field_validator('force_full_reaudit', mode='before')
    @classmethod
    def _default_force_reaudit(cls, value: Any) -> bool:
        return False if value is None else bool(value)

    @field_validator('role_models', mode='after')
    @classmethod
    def _strip_role_model_secrets(
        cls, value: dict[str, dict[str, Any]] | None
    ) -> dict[str, dict[str, Any]] | None:
        return cast(
            dict[str, dict[str, Any]] | None,
            _at_attr('sanitize_role_models', sanitize_role_models)(value),
        )

    @field_validator('ensemble_config', mode='after')
    @classmethod
    def _strip_ensemble_config_secrets(
        cls, value: dict[str, Any] | None
    ) -> dict[str, Any] | None:
        return cast(
            dict[str, Any] | None,
            _at_attr('sanitize_ensemble_config', sanitize_ensemble_config)(value),
        )

    @field_validator('live_verification', mode='after')
    @classmethod
    def _strip_live_verification_secrets(
        cls, value: dict[str, Any] | None
    ) -> dict[str, Any] | None:
        return cast(
            dict[str, Any] | None,
            _at_attr('sanitize_live_verification_for_response', sanitize_live_verification_for_response)(value),
        )

    @model_validator(mode='after')
    def _normalize_legacy_partial(self) -> AgentTaskResponse:
        if self.engine_version == 'v2' and self.status == AgentTaskStatus.COMPLETED:
            has_reasons = bool((self.attack_surface_summary or {}).get('interruption_reasons'))
            skipped_scope = int((self.repo_stats or {}).get('slices_skipped_scope') or 0)
            effective_total = max(0, self.slices_total - skipped_scope)
            incomplete_slices = effective_total > 0 and self.slices_completed < effective_total
            if self.error_message or has_reasons or incomplete_slices:
                self.status = AgentTaskStatus.PARTIAL
                if self.progress_percentage >= 100.0:
                    if effective_total > 0:
                        self.progress_percentage = round(min(99.0, max(0.0, self.slices_completed / effective_total * 100.0)), 1)
                    else:
                        self.progress_percentage = min(self.progress_percentage, 95.0)
        return self


class AgentFindingResponse(BaseModel):
    id: str
    candidate_id: str | None = None
    task_id: str
    vulnerability_type: str
    severity: str
    title: str
    description: str | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    code_snippet: str | None = None
    code_context: str | None = None
    grounding_status: str | None = None
    reachability: str | None = None
    status: str = FindingStatus.NEW
    is_verified: bool = False
    has_poc: bool = False
    poc_code: str | None = None
    suggestion: str | None = None
    fix_code: str | None = None
    ai_explanation: str | None = None
    ai_confidence: float | None = None
    cwe_id: str | None = None
    original_severity: str | None = None
    evidence_chain: list[dict[str, Any]] | None = None
    hard_gate_passed: bool | None = None
    critic_verdict: str | None = None
    critic_confidence: float | None = None
    critic_reasoning: str | None = None
    counter_evidence: list[dict[str, Any]] | None = None
    attack_preconditions: str | None = None
    verification_tier: str = VerificationTier.UNVERIFIED
    verification_status: str | None = None
    blind_repro: dict[str, Any] | None = None
    ensemble_meta: dict[str, Any] | None = None
    issue_domain: Literal['security', 'quality', 'performance'] = 'security'
    domain_metrics: dict[str, Any] | None = None
    framework_caveat: bool = False
    poc_output: str | None = None
    poc_steps: list[str] | None = None
    verification_artifact: dict[str, Any] | None = None
    expected_observation: str | None = None
    dataflow_path: list[dict[str, Any]] | None = None
    slice_id: str | None = None
    signal_id: str | None = None
    fix_description: str | None = None
    historical_review: dict[str, Any] | None = None
    needs_reconfirmation: bool = False
    translations: dict[str, dict[str, Any]] | None = None
    fingerprint: str | None = None
    suppressed: bool = False
    suppression_rule: dict[str, Any] | None = None
    finding_metadata: dict[str, Any] | None = None
    created_at: datetime

    @field_validator('finding_metadata', mode='after')
    @classmethod
    def _strip_finding_metadata_secrets(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if not isinstance(value, dict):
            return None
        copied = dict(value)
        if isinstance(copied.get('blind_repro'), dict):
            copied['blind_repro'] = _at_attr('redact_blind_repro_payload', redact_blind_repro_payload)(copied['blind_repro'])
        return cast(dict[str, Any] | None, _at_attr('redact_log_value', redact_log_value)(copied))


class FindingLocalizeRequest(BaseModel):
    locale: str | None = Field(default=None, max_length=32)
    finding_ids: list[str] | None = None
    force: bool = False


class FindingLocalizeResponse(BaseModel):
    locale: str
    translated_count: int
    skipped_count: int
    findings: list[AgentFindingResponse]


class FindingUpdateRequest(BaseModel):
    status: str
    note: str | None = Field(default=None, max_length=2000)
    triage_reason: str | None = Field(default=None, max_length=200)
    triage_note: str | None = Field(default=None, max_length=2000)
    remember_fp: bool = False
    memory_days: int | None = Field(default=None, ge=1, le=365)
    apply_to_project_baseline: bool = False
    suppression_reason: str | None = Field(default=None, max_length=1000)
    suppression_expires_at: str | None = Field(default=None, max_length=64)
    external_source: str | None = Field(default=None, max_length=64)
    verification_tier: (
        Literal["unverified", "tier_c_static", "tier_b_script", "tier_a_live_verified"] | None
    ) = None
    poc_code: str | None = Field(default=None, max_length=32000)
    poc_output: str | None = Field(default=None, max_length=32000)
    verifypack_id: str | None = Field(default=None, max_length=128)
    verifypack_summary: str | None = Field(default=None, max_length=2000)
    trigger_patch_verify: bool = False


class VerifyPatchRequest(BaseModel):
    test_command: list[str] | None = None
    timeout_seconds: int = Field(default=120, ge=5, le=300)


class ChainVerifyLiveRequest(BaseModel):
    mode: Literal["managed_stack", "external_staging"] | None = None
    staging_url: str | None = None
    allow_private_staging: bool | None = None
    max_steps: int = Field(default=5, ge=1, le=10)


class DistillRuleRequest(BaseModel):
    verdict: Literal["confirmed", "false_positive"]
    triage_reason: str = Field(default="", max_length=200)


class BlindReproduceRequest(BaseModel):
    mode: Literal["managed_stack", "external_staging"] | None = None
    staging_url: str | None = None
    staging_credentials: dict[str, str] | None = None
    role_credentials: dict[str, RoleCredentialSpec] | None = None
    allow_private_staging: bool | None = None
    allow_dependency_cache: bool | None = None
    max_steps_per_finding: int | None = Field(default=None, ge=2, le=16)
    enable_enrichment_retry: bool | None = None


class BlindReproduceResponse(BaseModel):
    task_id: str
    finding_id: str
    verdict: str
    verification_tier: str
    status: str
    is_verified: bool
    framework_caveat: bool = False
    blind_repro: dict[str, Any]
    finding: AgentFindingResponse


class TaskControlRequest(BaseModel):
    action: str
    directive: str | None = Field(default=None, max_length=2000)
    engine: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, max_length=500)


class TaskControlEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    task_id: str
    project_id: str
    actor_id: str | None = None
    action: str
    payload: dict[str, Any] | None = None
    status: str
    applied_at: datetime | None = None
    created_at: datetime


class FindingReviewResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    finding_kind: str
    finding_id: str
    task_id: str
    project_id: str
    reviewer_id: str | None = None
    reviewer_name: str | None = None
    from_status: str | None = None
    to_status: str
    note: str | None = None
    created_at: datetime


class AuditSliceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    task_id: str
    slice_key: str
    slice_type: str
    title: str
    priority: str
    target_files: list[str] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    signal_ids: list[str] = Field(default_factory=list)
    status: str
    assigned_agent_id: str | None = None
    findings_count: int = 0
    duration_ms: int | None = 0


class AuditSastSignalResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    task_id: str
    tool_name: str
    rule_id: str
    cwe_id: str | None = None
    severity: str
    file_path: str
    line_start: int | None = None
    line_end: int | None = None
    message: str
    snippet: str | None = None
    cluster_key: str | None = None
    triage_status: str
    linked_finding_id: str | None = None


class AuditBlackboardNoteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    task_id: str
    note_type: str
    note_key: str
    payload: dict[str, Any]
    author_agent_id: str | None = None
    created_at: datetime


class AgentEventResponse(BaseModel):
    id: str
    task_id: str
    event_type: str
    type: str | None = None
    agent_id: str | None = None
    agent_role: str | None = None
    phase: str | None = None
    message: str | None = None
    payload: dict[str, Any] | None = None
    tool_name: str | None = None
    tool_input: Any | None = None
    tool_output: Any | None = None
    tool_duration_ms: int | None = None
    finding_id: str | None = None
    tokens_used: int = 0
    metadata: dict[str, Any] | None = None
    sequence: int
    timestamp: datetime


class AgentTreeNodeResponse(BaseModel):
    id: str
    agent_id: str
    agent_name: str
    agent_type: str
    role: str | None = None
    slice_id: str | None = None
    parent_agent_id: str | None = None
    depth: int = 0
    task_description: str | None = None
    knowledge_modules: list[str] | None = None
    status: str = "created"
    result_summary: str | None = None
    findings_count: int = 0
    iterations: int = 0
    tokens_used: int = 0
    tool_calls: int = 0
    duration_ms: int | None = None
    children: list[AgentTreeNodeResponse] = Field(default_factory=list)


class AgentTreeResponse(BaseModel):
    task_id: str
    root_agent_id: str | None = None
    total_agents: int = 0
    running_agents: int = 0
    completed_agents: int = 0
    failed_agents: int = 0
    total_findings: int = 0
    nodes: list[AgentTreeNodeResponse] = Field(default_factory=list)


class CheckpointResponse(BaseModel):
    id: str
    agent_id: str
    agent_name: str
    agent_type: str
    iteration: int = 0
    status: str
    total_tokens: int = 0
    tool_calls: int = 0
    findings_count: int = 0
    checkpoint_type: str = "auto"
    checkpoint_name: str | None = None
    created_at: datetime | None = None


class CheckpointDetailResponse(CheckpointResponse):
    task_id: str
    parent_agent_id: str | None = None
    state_data: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] | None = None


class TaskSummaryResponse(BaseModel):
    task_id: str
    status: str
    audit_domain: Literal["security", "quality", "performance", "all"] = "security"
    progress_percentage: float
    security_score: float
    quality_score: float
    statistics: dict[str, int]
    severity_distribution: dict[str, int]
    vulnerability_types: dict[str, dict[str, int]]
    duration_seconds: float | None = None
    quality_hotspots: dict[str, Any] | None = None
    performance_hotspots: dict[str, Any] | None = None


async def _get_project_root(project: Project, task_id: str, branch_name: str | None=None, github_token: str | None=None, gitlab_token: str | None=None, gitea_token: str | None=None, ssh_private_key: str | None=None, event_emitter: Any | None=None, cancel_check: Callable[[], bool] | None=None, with_fingerprint: bool=False, workspace_id: str | None=None, *, bitbucket_token: str | None=None, gitblit_token: str | None=None) -> str | tuple[str, str]:
    """Resolve and stage a project workspace cleanly (tested directly by security regressions)."""
    del event_emitter
    return cast(str | tuple[str, str], await _at_attr('load_project_workspace', load_project_workspace)(project, task_id, branch_name=branch_name, github_token=github_token, gitlab_token=gitlab_token, gitea_token=gitea_token, bitbucket_token=bitbucket_token, gitblit_token=gitblit_token, ssh_private_key=ssh_private_key, cancel_check=cancel_check or (lambda: _at_attr('is_task_cancelled', is_task_cancelled)(task_id)), git_clone_fn=_at_attr('run_git_clone', run_git_clone), with_fingerprint=with_fingerprint, workspace_id=workspace_id))


async def _run_agent_task(task_id: str, timeout_seconds: float | None, *, resume: bool=False, checkpoint_id: str | None=None) -> None:
    """Thin hook for task execution (patchable by unit/reliability tests)."""
    del timeout_seconds
    run_id = _at_attr('_scheduled_run_id', _scheduled_run_id).get() or str(uuid4())
    loader = partial(_at_attr('_get_project_root', _get_project_root), workspace_id=run_id, with_fingerprint=True)
    await _at_attr('run_v2_task_worker', run_v2_task_worker)(task_id, _at_attr('async_session_factory', async_session_factory), workspace_loader=loader, resume=resume, checkpoint_id=checkpoint_id, scheduled_run_id=run_id)


async def _execute_agent_task(task_id: str, *, resume: bool=False, checkpoint_id: str | None=None) -> None:
    """Supervise background v2 task execution with hard timeout and guaranteed task registry cleanup."""
    async with _at_attr('async_session_factory', async_session_factory)() as db:
        task = await db.get(AgentTask, task_id)
        if task is None or task.status in _at_attr('_TERMINAL_TASK_STATUSES', _TERMINAL_TASK_STATUSES):
            return
        timeout_seconds = _at_attr('task_timeout_seconds', task_timeout_seconds)(task)

    async def _on_steering_check(_phase: str) -> list[dict[str, Any]]:
        async with _at_attr('async_session_factory', async_session_factory)() as db:
            return cast(list[dict[str, Any]], await _at_attr('consume_pending_steering_events', consume_pending_steering_events)(db, task_id))
    options = {'resume': True, 'checkpoint_id': checkpoint_id} if resume else {}
    run_id = str(uuid4())
    token = _at_attr('_scheduled_run_id', _scheduled_run_id).set(run_id)
    steering_token = _at_attr('_steering_callback_var', _steering_callback_var).set((task_id, _on_steering_check))
    try:
        worker = _at_attr('asyncio', asyncio).create_task(_at_attr('_run_agent_task', _run_agent_task)(task_id, timeout_seconds, **options))
    finally:
        _at_attr('_steering_callback_var', _steering_callback_var).reset(steering_token)
        _at_attr('_scheduled_run_id', _scheduled_run_id).reset(token)
    try:
        done, _ = await _at_attr('asyncio', asyncio).wait((worker,), timeout=timeout_seconds)
        if done:
            worker.result()
            return
        async with _at_attr('async_session_factory', async_session_factory)() as db:
            task = await _at_attr('locked_run_task', locked_run_task)(db, task_id, run_id)
            if task is not None:
                task.status = AgentTaskStatus.FAILED
                task.error_message = f'任务执行超过 {int(timeout_seconds)} 秒上限'
                task.completed_at = datetime.now(UTC)
                await db.commit()
    except asyncio.CancelledError:
        pass
    finally:
        if not worker.done():
            worker.cancel()
            await _at_attr('asyncio', asyncio).gather(worker, return_exceptions=True)


async def _get_authorized_task(db: AsyncSession, task_id: str, current_user: User, *, permission: ProjectPermission=ProjectPermission.VIEW, allow_creator_member: bool=False, for_update: bool=False) -> tuple[AgentTask, Project]:
    task = await db.get(AgentTask, task_id, with_for_update=for_update)
    if task is None:
        raise HTTPException(status_code=404, detail='任务不存在')
    if allow_creator_member:
        project, _ = await _at_attr('require_task_mutation_permission', require_task_mutation_permission)(db, task.project_id, task.created_by, current_user, detail='无权操作此任务')
    else:
        project, _ = await _at_attr('require_project_permission', require_project_permission)(db, task.project_id, current_user, permission, detail='无权访问此任务')
    return (task, project)


def _require_private_staging_allowed(allow_private_staging: bool | None, current_user: User) -> None:
    if allow_private_staging is True and (not _at_attr('is_system_admin', is_system_admin)(current_user)) and (not _at_attr('is_private_staging_env_allowed', is_private_staging_env_allowed)()):
        raise HTTPException(status_code=403, detail='仅系统管理员或启用 SHADOWLENS_ALLOW_PRIVATE_STAGING=1 的服务实例允许访问内网或本地 staging 目标')


def _task_tree_hash(task: AgentTask) -> str | None:
    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    value = plan.get("source_fingerprint") or task.commit_sha
    return str(value).strip()[:64] or None if value else None


def _finding_row_to_dict(finding: AgentFinding) -> dict[str, Any]:
    meta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
    return {
        "id": finding.id,
        "finding_id": finding.id,
        "candidate_id": meta.get("candidate_id"),
        "fingerprint": finding.fingerprint,
        "title": finding.title,
        "vulnerability_type": finding.vulnerability_type,
        "cwe_id": finding.cwe_id,
        "severity": finding.severity,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "function_name": finding.function_name,
        "symbol_name": finding.function_name,
        "code_snippet": finding.code_snippet,
        "code_context": finding.code_context,
        "evidence_chain": finding.evidence_chain,
        "description": finding.description,
        "summary": finding.description,
        "fix_diff": finding.fix_code,
        "poc_script": finding.poc_code,
        "reproduction_steps": finding.poc_steps,
        "expected_observation": meta.get("expected_observation"),
        "verification_tier": finding.verification_tier,
        "verification_status": meta.get("verification_status"),
        "critic_verdict": finding.critic_verdict,
    }


async def _stage_task_workspace(project: Project, task: AgentTask, current_user: User, workspace_id: str) -> Path:
    user_bundle = await _at_attr('_load_user_config_bundle', _load_user_config_bundle)(_at_attr('async_session_factory', async_session_factory), current_user.id)
    other_cfg = user_bundle.get('otherConfig') or {}
    is_admin = _at_attr('is_system_admin', is_system_admin)(current_user)
    ssh_private_key = None
    if other_cfg.get('sshPrivateKey') and _at_attr('GitSSHOperations', GitSSHOperations).is_ssh_url(project.repository_url or ''):
        ssh_private_key = _at_attr('decrypt_sensitive_data', decrypt_sensitive_data)(other_cfg.get('sshPrivateKey', ''))
    loaded = await _at_attr('_get_project_root', _get_project_root)(project, task.id, branch_name=task.branch_name, github_token=_at_attr('repository_token', repository_token)('github', other_cfg, is_superuser=is_admin), gitlab_token=_at_attr('repository_token', repository_token)('gitlab', other_cfg, is_superuser=is_admin), gitea_token=_at_attr('repository_token', repository_token)('gitea', other_cfg, is_superuser=is_admin), bitbucket_token=_at_attr('repository_token', repository_token)('bitbucket', other_cfg, is_superuser=is_admin), gitblit_token=_at_attr('repository_token', repository_token)('gitblit', other_cfg, is_superuser=is_admin), ssh_private_key=ssh_private_key, workspace_id=workspace_id)
    return Path(loaded[0] if isinstance(loaded, tuple) else loaded)


def _serialize_finding(finding: AgentFinding, fp_annotation: dict[str, Any] | None=None, *, active_suppression_map: dict[str, dict[str, Any]] | None=None) -> AgentFindingResponse:
    raw_steps = finding.poc_steps
    if isinstance(raw_steps, str):
        try:
            raw_steps = _at_attr('json', json).loads(raw_steps)
        except Exception:
            raw_steps = [raw_steps]
    steps = [str(s) for s in raw_steps] if isinstance(raw_steps, list) else None
    raw_chain = finding.evidence_chain
    if isinstance(raw_chain, str):
        try:
            raw_chain = _at_attr('json', json).loads(raw_chain)
        except Exception:
            raw_chain = None
    raw_counter = finding.counter_evidence
    if isinstance(raw_counter, str):
        try:
            raw_counter = _at_attr('json', json).loads(raw_counter)
        except Exception:
            raw_counter = None
    raw_dataflow = finding.dataflow_path
    if isinstance(raw_dataflow, str):
        try:
            raw_dataflow = _at_attr('json', json).loads(raw_dataflow)
        except Exception:
            raw_dataflow = None
    raw_meta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
    meta = dict(raw_meta)
    vr = finding.verification_result if isinstance(finding.verification_result, dict) else {}
    fingerprint = _at_attr('compute_finding_fingerprint', compute_finding_fingerprint)(finding)
    suppression_rule: dict[str, Any] | None = None
    suppressed = False
    if active_suppression_map is not None:
        matched_rule = active_suppression_map.get(fingerprint)
        if matched_rule is not None:
            suppressed = True
            suppression_rule = dict(matched_rule)
            meta['suppression'] = {'active': True, **matched_rule}
        else:
            meta.pop('suppression', None)
    raw_translations = meta.get('translations')
    translations = raw_translations if isinstance(raw_translations, dict) and raw_translations else None
    raw_artifact = meta.get('verification_artifact')
    verification_artifact = raw_artifact if isinstance(raw_artifact, dict) else None
    expected_observation: str | None
    raw_expected = meta.get('expected_observation')
    if isinstance(raw_expected, str) and raw_expected:
        expected_observation = raw_expected
    elif verification_artifact and isinstance(verification_artifact.get('expected_observation'), str):
        expected_observation = verification_artifact['expected_observation'] or None
    else:
        expected_observation = None
    raw_blind_repro = meta.get('blind_repro') if isinstance(meta.get('blind_repro'), dict) else vr.get('blind_repro')
    blind_repro = _at_attr('redact_blind_repro_payload', redact_blind_repro_payload)(raw_blind_repro) if isinstance(raw_blind_repro, dict) else None
    if 'framework_caveat' in meta:
        framework_caveat = bool(meta['framework_caveat'])
    elif 'framework_caveat' in vr:
        framework_caveat = bool(vr['framework_caveat'])
    else:
        framework_caveat = finding.verification_tier == VerificationTier.TIER_B_SCRIPT
    verification_status = meta.get('verification_status') or vr.get('verification_status')
    raw_ensemble_meta = meta.get('ensemble_meta')
    ensemble_meta = raw_ensemble_meta if isinstance(raw_ensemble_meta, dict) else None
    issue_domain = _at_attr('normalize_issue_domain', normalize_issue_domain)(meta.get('issue_domain'))
    raw_domain_metrics = meta.get('domain_metrics')
    domain_metrics = raw_domain_metrics if isinstance(raw_domain_metrics, dict) else None
    return AgentFindingResponse(id=finding.id, candidate_id=meta.get('candidate_id'), task_id=finding.task_id, vulnerability_type=finding.vulnerability_type, severity=finding.severity, title=finding.title, description=finding.description, file_path=finding.file_path, line_start=finding.line_start, line_end=finding.line_end, code_snippet=finding.code_snippet, code_context=finding.code_context, grounding_status=meta.get('grounding_status'), reachability=meta.get('reachability'), status=finding.status or FindingStatus.NEW, is_verified=bool(finding.is_verified), has_poc=bool(finding.has_poc), poc_code=finding.poc_code, suggestion=finding.suggestion, fix_code=finding.fix_code, ai_explanation=finding.ai_explanation, ai_confidence=finding.ai_confidence, cwe_id=finding.cwe_id, original_severity=finding.original_severity, evidence_chain=raw_chain if isinstance(raw_chain, list) else None, hard_gate_passed=finding.hard_gate_passed, critic_verdict=finding.critic_verdict, critic_confidence=finding.critic_confidence, critic_reasoning=finding.critic_reasoning, counter_evidence=raw_counter if isinstance(raw_counter, list) else None, attack_preconditions=finding.attack_preconditions, verification_tier=finding.verification_tier or VerificationTier.UNVERIFIED, verification_status=verification_status, blind_repro=blind_repro, ensemble_meta=ensemble_meta, issue_domain=issue_domain, domain_metrics=domain_metrics, framework_caveat=framework_caveat, poc_output=finding.poc_output, poc_steps=steps, verification_artifact=verification_artifact, expected_observation=expected_observation, dataflow_path=raw_dataflow if isinstance(raw_dataflow, list) else None, slice_id=finding.slice_id, signal_id=finding.signal_id, fix_description=finding.fix_description or finding.suggestion, historical_review=(fp_annotation or {}).get('historical_review'), needs_reconfirmation=bool((fp_annotation or {}).get('needs_reconfirmation', False)), translations=translations, fingerprint=fingerprint, suppressed=suppressed, suppression_rule=suppression_rule, finding_metadata=meta or None, created_at=finding.created_at or datetime.now(UTC))


def _serialize_event(ev: AgentEvent) -> AgentEventResponse:
    meta = ev.event_metadata if isinstance(ev.event_metadata, dict) else {}
    return AgentEventResponse(
        id=ev.id,
        task_id=ev.task_id,
        event_type=ev.event_type,
        type=ev.event_type,
        agent_id=ev.agent_id,
        agent_role=meta.get("agent_role"),
        phase=ev.phase,
        message=ev.message,
        payload=ev.payload if isinstance(ev.payload, dict) else None,
        tool_name=ev.tool_name,
        tool_input=ev.tool_input,
        tool_output=ev.tool_output,
        tool_duration_ms=ev.tool_duration_ms,
        finding_id=ev.finding_id,
        tokens_used=ev.tokens_used or 0,
        metadata=meta or None,
        sequence=ev.sequence or 0,
        timestamp=ev.created_at or datetime.now(UTC),
    )


def _build_tree_response(task_id: str, rows: list[AgentTreeNode]) -> AgentTreeResponse:
    node_map: dict[str, AgentTreeNodeResponse] = {}
    for r in rows:
        node_map[r.agent_id] = AgentTreeNodeResponse(
            id=r.id,
            agent_id=r.agent_id,
            agent_name=r.agent_name,
            agent_type=r.agent_type,
            role=r.role or r.agent_type,
            slice_id=r.slice_id,
            parent_agent_id=r.parent_agent_id,
            depth=r.depth or 0,
            task_description=r.task_description,
            knowledge_modules=r.knowledge_modules
            if isinstance(r.knowledge_modules, list)
            else None,
            status=r.status or "created",
            result_summary=r.result_summary,
            findings_count=r.findings_count or 0,
            iterations=r.iterations or 0,
            tokens_used=r.tokens_used or 0,
            tool_calls=r.tool_calls or 0,
            duration_ms=r.duration_ms,
            children=[],
        )

    roots: list[AgentTreeNodeResponse] = []
    for node in node_map.values():
        parent = node_map.get(node.parent_agent_id) if node.parent_agent_id else None
        if parent is not None and parent.agent_id != node.agent_id:
            parent.children.append(node)
        else:
            roots.append(node)

    return AgentTreeResponse(
        task_id=task_id,
        root_agent_id=roots[0].agent_id if roots else None,
        total_agents=len(node_map),
        running_agents=sum(1 for n in node_map.values() if n.status == "running"),
        completed_agents=sum(1 for n in node_map.values() if n.status == "completed"),
        failed_agents=sum(1 for n in node_map.values() if n.status in {"failed", "error"}),
        total_findings=sum(n.findings_count for n in node_map.values()),
        nodes=roots,
    )


async def create_agent_task(request: AgentTaskCreate, background_tasks: BackgroundTasks, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user), http_request: Request=cast(Request, None)) -> Any:
    project, _ = await _at_attr('require_project_permission', require_project_permission)(db, request.project_id, current_user, _at_attr('ProjectPermission', ProjectPermission).SCAN)
    if request.branch_name and (not _at_attr('validate_branch_name', validate_branch_name)(request.branch_name)):
        raise HTTPException(status_code=400, detail='无效的分支名称')
    accept_language = http_request.headers.get('accept-language') if http_request is not None else None
    resolved_output_language = _at_attr('normalize_output_language', normalize_output_language)(request.output_language) or _at_attr('normalize_output_language', normalize_output_language)(accept_language)
    audit_plan: dict[str, Any] = {'auto_resume': request.auto_resume}
    if request.auto_dual_proof:
        audit_plan['auto_dual_proof'] = True
    if resolved_output_language:
        audit_plan['output_language'] = resolved_output_language
    if request.role_models:
        audit_plan['role_models'] = _at_attr('_encrypt_task_role_models', _encrypt_task_role_models)(request.role_models)
    if request.audit_profile == AuditProfile.ENSEMBLE:
        raw_ens = request.ensemble_config.model_dump(exclude_none=True) if request.ensemble_config is not None else _at_attr('default_ensemble_config', default_ensemble_config)()
        validated_ens = _at_attr('validate_ensemble_config', validate_ensemble_config)(raw_ens)
        if validated_ens is not None:
            audit_plan['ensemble_config'] = _at_attr('encrypt_ensemble_config', encrypt_ensemble_config)(validated_ens)
    elif request.ensemble_config is not None:
        validated_ens = _at_attr('validate_ensemble_config', validate_ensemble_config)(request.ensemble_config.model_dump(exclude_none=True))
        if validated_ens is not None:
            audit_plan['ensemble_config'] = _at_attr('encrypt_ensemble_config', encrypt_ensemble_config)(validated_ens)
    if 'dual_critic_high_severity' in request.model_fields_set:
        audit_plan['dual_critic_high_severity'] = request.dual_critic_high_severity
    if request.force_full_reaudit:
        audit_plan['force_full_reaudit'] = True
    selected_template: PromptTemplate | None = None
    requested_template_id = (request.prompt_template_id or '').strip()
    if requested_template_id:
        selected_template = await db.scalar(select(PromptTemplate).where(PromptTemplate.id == requested_template_id))
        if selected_template is None or not selected_template.is_active:
            raise HTTPException(status_code=404, detail='提示词模板不存在或未启用')
        if not selected_template.is_system and selected_template.created_by != current_user.id:
            raise HTTPException(status_code=403, detail='无权使用此提示词模板')
        audit_plan['prompt_template_id'] = selected_template.id
        audit_plan['prompt_template_name'] = selected_template.name
    if request.audit_domain is not None:
        resolved_audit_domain = request.audit_domain
    elif selected_template is not None:
        tmpl_content = selected_template.content_zh or selected_template.content_en if not resolved_output_language or resolved_output_language.lower().startswith('zh') else selected_template.content_en or selected_template.content_zh
        resolved_audit_domain = _at_attr('_infer_audit_domain', _infer_audit_domain)(selected_template.name, tmpl_content)
    else:
        resolved_audit_domain = 'security'
    audit_plan['audit_domain'] = resolved_audit_domain
    agent_config: dict[str, Any] | None = None
    if request.live_verification is not None:
        _at_attr('_require_private_staging_allowed', _require_private_staging_allowed)(request.live_verification.allow_private_staging, current_user)
        stored_live = _at_attr('serialize_live_verification_for_storage', serialize_live_verification_for_storage)(request.live_verification)
        if stored_live is not None:
            agent_config = {'live_verification': stored_live}
    task = AgentTask(id=str(uuid4()), project_id=project.id, name=request.name or f'{project.name} 白盒审计', description=request.description, status=AgentTaskStatus.PENDING, current_phase=AgentTaskPhase.BASELINE, engine_version='v2', engine_mode=request.engine_mode, audit_profile=request.audit_profile, max_concurrency=request.max_concurrency, audit_scope=request.audit_scope, target_vulnerabilities=request.target_vulnerabilities, verification_level=request.verification_level or 'sandbox', branch_name=request.branch_name, diff_base=request.diff_base.strip() if request.diff_base and request.diff_base.strip() else None, exclude_patterns=request.exclude_patterns, target_files=request.target_files, agent_config=agent_config, max_iterations=request.max_iterations, token_budget=request.token_budget or null(), max_cost_usd=request.max_cost_usd if request.max_cost_usd is not None else null(), timeout_seconds=request.timeout_seconds or null(), audit_plan=audit_plan or None, security_score=None, created_by=current_user.id)
    db.add(task)
    await db.flush()
    await _at_attr('record_audit_event', record_audit_event)(db, action='agent_task.create', resource_type='agent_task', resource_id=task.id, actor=current_user, status='success', summary=f'创建 Agent 审计任务: {task.name}', details={'project_id': project.id, 'engine_mode': task.engine_mode, 'audit_profile': task.audit_profile, 'audit_domain': resolved_audit_domain, **({'live_verification_mode': request.live_verification.mode} if request.live_verification is not None else {}), **({'prompt_template_id': selected_template.id, 'prompt_template_name': selected_template.name} if selected_template is not None else {})}, commit=False)
    await db.commit()
    await db.refresh(task)
    background_tasks.add_task(_at_attr('_execute_agent_task', _execute_agent_task), task.id)
    logger.info('Created v2 agent task %s for project %s', task.id, project.name)
    return task


async def _task_responses(db: AsyncSession, tasks: Sequence[AgentTask]) -> list[AgentTaskResponse]:
    responses = [AgentTaskResponse.model_validate(task) for task in tasks]
    missing = {r.id: r for r in responses if r.engine_version == 'v2' and r.active_duration_ms is None}
    if missing:
        durations = await db.execute(select(AgentTreeNode.task_id, AgentTreeNode.duration_ms).where(AgentTreeNode.task_id.in_(missing), AgentTreeNode.agent_id == 'orchestrator'))
        for task_id, duration in durations:
            missing[task_id].active_duration_ms = duration
    task_ids = [r.id for r in responses]
    if task_ids:
        project_ids = {r.project_id for r in responses if r.project_id}
        active_maps = {pid: _at_attr('get_active_suppression_map', get_active_suppression_map)(pid) for pid in project_ids}
        task_project_map = {r.id: r.project_id for r in responses}
        finding_rows = (await db.execute(select(AgentFinding.task_id, AgentFinding.file_path, AgentFinding.vulnerability_type, AgentFinding.cwe_id, AgentFinding.code_snippet, AgentFinding.title, AgentFinding.description, AgentFinding.severity, AgentFinding.is_verified, AgentFinding.status).where(AgentFinding.task_id.in_(task_ids), AgentFinding.critic_verdict.is_(None) | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP)))).all()
        proj: dict[str, dict[str, int]] = {}
        for row in finding_rows:
            bucket = proj.setdefault(row.task_id, {'active': 0, 'suppressed': 0, 'verified': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0})
            active_map = active_maps.get(task_project_map[row.task_id]) or {}
            fp = _at_attr('compute_finding_fingerprint', compute_finding_fingerprint)({'file_path': row.file_path, 'vulnerability_type': row.vulnerability_type, 'cwe_id': row.cwe_id, 'code_snippet': row.code_snippet, 'title': row.title, 'description': row.description})
            if fp in active_map:
                bucket['suppressed'] += 1
                continue
            bucket['active'] += 1
            if row.is_verified:
                bucket['verified'] += 1
            sev = str(row.severity or '').strip().lower()
            if sev in {'critical', 'high', 'medium', 'low'}:
                bucket[sev] += 1
        for resp in responses:
            resp_bucket = proj.get(resp.id)
            if resp_bucket is None:
                continue
            resp.suppressed_findings_count = resp_bucket['suppressed']
            resp.findings_count = resp_bucket['active']
            resp.verified_count = resp_bucket['verified']
            resp.critical_count = resp_bucket['critical']
            resp.high_count = resp_bucket['high']
            resp.medium_count = resp_bucket['medium']
            resp.low_count = resp_bucket['low']
    return responses


async def list_agent_tasks(project_id: str | None=None, status: str | None=None, skip: int=Query(0, ge=0), limit: int=Query(20, ge=1, le=100), db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user), scope: Annotated[Literal['mine', 'all'], Query()]='all') -> Any:
    stmt = (
        select(AgentTask)
        .join(Project, AgentTask.project_id == Project.id)
        .where(
            _at_attr('accessible_projects_filter', accessible_projects_filter)(current_user, scope=scope),
            Project.is_active.is_(True),
        )
    )
    if project_id:
        stmt = stmt.where(AgentTask.project_id == project_id)
    if status:
        stmt = stmt.where(AgentTask.status == status)
    stmt = stmt.order_by(AgentTask.created_at.desc()).offset(skip).limit(limit)
    return await _at_attr('_task_responses', _task_responses)(db, (await db.scalars(stmt)).all())


async def get_agent_task(task_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> Any:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user)
    response, = await _at_attr('_task_responses', _task_responses)(db, [task])
    return response


async def start_agent_task(task_id: str, background_tasks: BackgroundTasks, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, str]:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).SCAN)
    if (task.engine_version or 'v1') != 'v2':
        raise HTTPException(status_code=400, detail='历史 v1 审计任务为只读记录，请新建 v2 审计任务')
    if task_id in _at_attr('_running_asyncio_tasks', _running_asyncio_tasks) and (not _at_attr('_running_asyncio_tasks', _running_asyncio_tasks)[task_id].done()) or task.status in {AgentTaskStatus.RUNNING, AgentTaskStatus.INITIALIZING}:
        return {'message': '任务已在运行中', 'task_id': task_id}
    if task.status != AgentTaskStatus.PENDING:
        raise HTTPException(status_code=400, detail=f'当前状态无法启动: {task.status}')
    background_tasks.add_task(_at_attr('_execute_agent_task', _execute_agent_task), task_id)
    return {'message': '任务已启动', 'task_id': task_id}


async def resume_agent_task(task_id: str, background_tasks: BackgroundTasks, body: AgentTaskResumeRequest | None=None, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, Any]:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).SCAN, for_update=True)
    if task.engine_version != 'v2':
        raise HTTPException(status_code=400, detail='历史 v1 审计任务为只读记录')
    plan = task.audit_plan or {}
    if task.status == AgentTaskStatus.RUNNING or (task.status == AgentTaskStatus.PENDING and plan.get('resume_requested') is True):
        raise HTTPException(status_code=409, detail='任务已在运行中或已提交恢复请求')
    if task.status == AgentTaskStatus.COMPLETED:
        incomplete = await db.scalar(select(AuditSlice.id).where(AuditSlice.task_id == task_id, AuditSlice.status.in_(['pending', 'running', 'failed'])).limit(1))
        skipped_scope = int((task.repo_stats or {}).get('slices_skipped_scope') or 0)
        effective_total = max(0, (task.slices_total or 0) - skipped_scope)
        if not (incomplete or task.error_message or plan.get('resumable') or ((task.slices_completed or 0) < effective_total)):
            raise HTTPException(status_code=400, detail='任务已完整完成，无需断点续跑')
    elif task.status not in {AgentTaskStatus.PARTIAL, AgentTaskStatus.FAILED, AgentTaskStatus.CANCELLED, AgentTaskStatus.PAUSED}:
        raise HTTPException(status_code=400, detail=f'当前状态无法断点续跑: {task.status}')
    body = body or AgentTaskResumeRequest()
    if body.checkpoint_id is not None:
        exists = await db.scalar(select(_at_attr('AgentCheckpoint', AgentCheckpoint).id).where(_at_attr('AgentCheckpoint', AgentCheckpoint).task_id == task_id, _at_attr('AgentCheckpoint', AgentCheckpoint).id == body.checkpoint_id))
        if not exists:
            raise HTTPException(status_code=404, detail='检查点不存在')
    spent = task.tokens_used or 0
    budget = task.token_budget
    if 'token_budget' in body.model_fields_set:
        budget = body.token_budget or None
    elif body.additional_token_budget is not None:
        budget = spent + body.additional_token_budget
    elif task.token_budget and task.status in {AgentTaskStatus.PARTIAL, AgentTaskStatus.COMPLETED}:
        outcome = await db.scalar(select(AgentTreeNode.status).where(AgentTreeNode.task_id == task_id, AgentTreeNode.agent_id == 'orchestrator'))
        if outcome == 'budget_exhausted' or (outcome is None and (task.error_message or '').startswith('Token 预算已耗尽')):
            budget = None
    queued = {**plan, **_at_attr('worker_identity', worker_identity)(), 'auto_retry_count': 0, 'auto_resume_rounds': 0, 'startup_auto_resume_count': 0, 'run_id': None, 'run_started_at': datetime.now(UTC).isoformat(), 'resume_requested': True, 'requested_checkpoint_id': body.checkpoint_id}
    next_timeout = task.timeout_seconds
    if 'timeout_seconds' in body.model_fields_set:
        next_timeout = body.timeout_seconds or None
    elif task.status == AgentTaskStatus.FAILED and task.error_message and ('秒上限' in task.error_message or 'timed out' in task.error_message.lower()):
        next_timeout = None
    result = cast(
        CursorResult[Any],
        await db.execute(update(AgentTask).where(AgentTask.id == task_id, AgentTask.status == task.status).values(status=AgentTaskStatus.RUNNING, error_message=None, completed_at=None, audit_plan=queued, token_budget=budget, timeout_seconds=next_timeout)),
    )
    if result.rowcount != 1:
        raise HTTPException(status_code=409, detail='任务状态已变更，请勿重复恢复')
    await db.commit()
    background_tasks.add_task(_at_attr('_execute_agent_task', _execute_agent_task), task_id, resume=True, checkpoint_id=body.checkpoint_id)
    return {'message': '已从最近检查点恢复任务', 'task_id': task_id, 'token_budget': budget}


async def expand_agent_task_slices(task_id: str, body: ExpandSlicesRequest, background_tasks: BackgroundTasks, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> ExpandSlicesResponse:
    """Promote skipped_scope/skipped_budget slices or add focused repo-relative file_paths and resume."""
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).SCAN, for_update=True)
    if task.engine_version != 'v2':
        raise HTTPException(status_code=400, detail='历史 v1 审计任务为只读记录')
    plan = dict(task.audit_plan or {})
    if task.status == AgentTaskStatus.RUNNING or (task.status == AgentTaskStatus.PENDING and plan.get('resume_requested') is True) or (task_id in _at_attr('_running_asyncio_tasks', _running_asyncio_tasks) and (not _at_attr('_running_asyncio_tasks', _running_asyncio_tasks)[task_id].done())):
        raise HTTPException(status_code=409, detail='任务正在运行中，无法并发扩展切片')
    if task.status not in {AgentTaskStatus.COMPLETED, AgentTaskStatus.PARTIAL, AgentTaskStatus.FAILED, AgentTaskStatus.CANCELLED, AgentTaskStatus.PAUSED}:
        raise HTTPException(status_code=400, detail=f'当前状态无法扩展切片: {task.status}')
    requested_slice_ids = list(dict.fromkeys(str(sid).strip() for sid in body.slice_ids or [] if isinstance(sid, str) and sid.strip()))
    clean_file_paths = list(dict.fromkeys(_at_attr('_normalize_expand_file_path', _normalize_expand_file_path)(fp) for fp in body.file_paths or []))
    if not requested_slice_ids and (not clean_file_paths):
        raise HTTPException(status_code=400, detail='请至少提供一个待扩展切片或仓库相对文件路径')
    expanded_slice_ids: list[str] = []
    expanded_slice_keys: list[str] = []
    requested_set = set(requested_slice_ids)
    if requested_slice_ids:
        matched_rows = (await db.scalars(select(AuditSlice).where(AuditSlice.task_id == task_id, AuditSlice.status.in_(['skipped_scope', 'skipped_budget']), or_(AuditSlice.id.in_(requested_slice_ids), AuditSlice.slice_key.in_(requested_slice_ids))))).all()
        for row in matched_rows:
            row.status = 'pending'
            row.assigned_agent_id = None
            row.completed_at = None
            expanded_slice_keys.append(row.slice_key)
            expanded_slice_ids.append(row.id if row.id in requested_set else row.slice_key)
    created_new_slice = False
    if clean_file_paths:
        expand_key = f'expand-{uuid4().hex[:10]}'
        title_preview = ', '.join(clean_file_paths[:2]) + (f' (+{len(clean_file_paths) - 2})' if len(clean_file_paths) > 2 else '')
        new_slice = AuditSlice(id=str(uuid4()), task_id=task_id, slice_key=expand_key, slice_type='variant_expansion', title=f'Expanded focus: {title_preview}'[:500], priority='P1', target_files=clean_file_paths, entry_points=[], signal_ids=[], status='pending')
        db.add(new_slice)
        expanded_slice_keys.append(new_slice.slice_key)
        expanded_slice_ids.append(new_slice.id)
        created_new_slice = True
    if not expanded_slice_ids:
        raise HTTPException(status_code=400, detail='未找到匹配的跳过切片（skipped_scope / skipped_budget）')
    await db.flush()
    remaining_skipped_scope = int(await db.scalar(select(func.count()).select_from(AuditSlice).where(AuditSlice.task_id == task_id, AuditSlice.status == 'skipped_scope')) or 0)
    next_slices_total = (task.slices_total or 0) + (1 if created_new_slice else 0)
    next_repo_stats = dict(task.repo_stats or {})
    if remaining_skipped_scope or 'slices_skipped_scope' in next_repo_stats:
        next_repo_stats['slices_skipped_scope'] = remaining_skipped_scope
    queued = {**plan, **_at_attr('worker_identity', worker_identity)(), 'auto_retry_count': 0, 'auto_resume_rounds': 0, 'startup_auto_resume_count': 0, 'run_id': None, 'run_started_at': datetime.now(UTC).isoformat(), 'resume_requested': True, 'requested_checkpoint_id': None, 'expand_requested': True, 'expanded_slice_keys': sorted(set(plan.get('expanded_slice_keys') or []) | set(expanded_slice_keys))}
    result = cast(
        CursorResult[Any],
        await db.execute(update(AgentTask).where(AgentTask.id == task_id, AgentTask.status == task.status).values(status=AgentTaskStatus.RUNNING, error_message=None, completed_at=None, audit_plan=queued, slices_total=next_slices_total, repo_stats=next_repo_stats or None)),
    )
    if result.rowcount != 1:
        raise HTTPException(status_code=409, detail='任务状态已变更，请勿重复提交扩展')
    await _at_attr('record_audit_event', record_audit_event)(db, action='agent_task.expand_slices', resource_type='agent_task', resource_id=task.id, actor=current_user, status='success', summary=f'追加深挖审计切片: {len(expanded_slice_ids)} 项', details={'project_id': task.project_id, 'expanded_count': len(expanded_slice_ids), 'file_paths_count': len(clean_file_paths)}, commit=False)
    await db.commit()
    background_tasks.add_task(_at_attr('_execute_agent_task', _execute_agent_task), task_id, resume=True)
    return ExpandSlicesResponse(task_id=task_id, expanded_slice_ids=expanded_slice_ids, status=AgentTaskStatus.RUNNING)


async def cancel_agent_task(task_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, str]:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, allow_creator_member=True, for_update=True)
    local_cancel = _at_attr('_cancel_events', _cancel_events).get(task_id)
    result = cast(
        CursorResult[Any],
        await db.execute(update(AgentTask).where(AgentTask.id == task.id, AgentTask.status.not_in(_at_attr('_TERMINAL_TASK_STATUSES', _TERMINAL_TASK_STATUSES))).values(status=AgentTaskStatus.CANCELLED, completed_at=datetime.now(UTC))),
    )
    if result.rowcount:
        await _at_attr('record_audit_event', record_audit_event)(db, action='agent_task.cancel', resource_type='agent_task', resource_id=task.id, actor=current_user, status='success', summary=f'取消 Agent 审计任务: {task.name or task.id}', details={'project_id': task.project_id}, commit=False)
    await db.commit()
    if result.rowcount and local_cancel is not None and (_at_attr('_cancel_events', _cancel_events).get(task_id) is local_cancel):
        _at_attr('request_task_cancel', request_task_cancel)(task_id)
    return {'message': '任务已取消', 'task_id': task_id}


async def create_agent_task_control(task_id: str, body: TaskControlRequest, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> TaskControlEventResponse:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).SCAN)
    action = body.action.strip().upper()
    if action not in _at_attr('VALID_CONTROL_ACTIONS', VALID_CONTROL_ACTIONS):
        raise HTTPException(status_code=400, detail=f"无效的控制动作: {body.action} (允许: {', '.join(_at_attr('VALID_CONTROL_ACTIONS', VALID_CONTROL_ACTIONS))})")
    payload = {key: value for key, value in (('directive', body.directive), ('engine', body.engine), ('reason', body.reason)) if value is not None}
    local_cancel = _at_attr('_cancel_events', _cancel_events).get(task_id)
    event = await _at_attr('enqueue_control_event', enqueue_control_event)(db, task=task, actor=current_user, action=action, payload=payload or None)
    if event.action == 'CANCEL' and local_cancel is not None and (_at_attr('_cancel_events', _cancel_events).get(task_id) is local_cancel):
        _at_attr('request_task_cancel', request_task_cancel)(task_id)
    return TaskControlEventResponse.model_validate(event)


async def list_agent_task_controls(task_id: str, limit: int=Query(100, ge=1, le=500), db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> list[TaskControlEventResponse]:
    await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, permission=_at_attr('ProjectPermission', ProjectPermission).VIEW)
    events = await _at_attr('list_control_events', list_control_events)(db, task_id, limit=limit)
    return [TaskControlEventResponse.model_validate(ev) for ev in events]


async def delete_agent_task(task_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(deps.get_current_user)) -> dict[str, str]:
    task, _ = await _at_attr('_get_authorized_task', _get_authorized_task)(db, task_id, current_user, allow_creator_member=True)
    _at_attr('request_task_cancel', request_task_cancel)(task_id)
    await db.delete(task)
    await db.commit()
    return {'message': '任务已删除', 'task_id': task_id}
