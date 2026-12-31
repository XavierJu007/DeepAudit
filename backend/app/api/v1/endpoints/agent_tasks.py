"""DeepAudit Agent v2 Audit Tasks REST & SSE API (with read-only legacy v1 compatibility)."""

from __future__ import annotations

import asyncio
import json
import logging
import posixpath
import re
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import partial
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Annotated, Any, Literal
from urllib.parse import quote
from uuid import uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from sqlalchemy import Select, case, func, null, or_, select, true, tuple_, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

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
    AuditBlackboardNote,
    AuditProfile,
    AuditSastSignal,
    AuditSlice,
    CriticVerdict,
    EngineMode,
    FindingStatus,
    VerificationTier,
)
from app.models.finding_review import FindingReview
from app.models.project import Project
from app.models.prompt_template import PromptTemplate
from app.models.user import User
from app.services.audit_engine.agents.prompts import normalize_output_language
from app.services.audit_engine.blind_reproducer import (
    ExternalStagingHttpTransport,
    LiveVerificationConfig,
    ManagedStackHttpTransport,
    RoleCredentialSpec,
    apply_blind_repro_to_finding_row,
    deserialize_live_verification_from_storage,
    is_private_staging_env_allowed,
    redact_blind_repro_payload,
    run_composite_chain_live_verification,
    run_single_finding_blind_reproduction,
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
from app.services.audit_engine.live_authz_prober import (
    LoopBoundStackAdapter,
    provision_multirole_sessions,
)
from app.services.audit_engine.patch_auto_verifier import verify_single_finding_patch
from app.services.audit_engine.persistence import (
    _TERMINAL_EVENTS,
    _cancel_events,
    _decrypt_role_models,
    _load_user_config_bundle,
    _running_asyncio_tasks,
    build_json_report,
    build_markdown_report,
    compute_verification_breakdown,
    extract_domain_hotspots,
    get_task_bus,
    is_task_cancelled,
    locked_run_task,
    normalize_audit_domain,
    normalize_issue_domain,
    request_task_cancel,
    run_v2_task_worker,
    runtime_event_to_sse_dict,
    stream_activity_log,
    task_timeout_seconds,
    worker_identity,
)
from app.services.audit_engine.pipeline import (
    ROLE_MODEL_KEYS,
    _steering_callback_var,
    build_role_llm_service,
    merge_role_models,
    sanitize_role_models,
)
from app.services.audit_engine.project_security_memory import (
    ProjectSecurityMemory,
    _clean_triage_text,
)
from app.services.audit_engine.route_matrix import extract_route_matrix
from app.services.audit_engine.rule_distiller import distill_finding_to_private_pack
from app.services.audit_engine.sandbox import ManagedLiveStack, detect_stack_blueprint
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    validate_branch_name,
    validate_git_url,
)
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import (
    compute_finding_fingerprint,
    compute_task_diff,
    normalize_agent_finding,
)
from app.services.finding_localization_service import localize_findings_with_llm
from app.services.fp_memory_service import annotate_findings_with_fp_memory, build_fp_memory_fields
from app.services.git_ssh_service import GitSSHOperations, run_git_clone
from app.services.llm import LLMService
from app.services.llm.types import trusted_model_endpoint, validate_model_name
from app.services.nornelle_stream_hub import (
    nornelle_stream_hub,
    publish_nornelle_event_sync_or_async,
)
from app.services.sarif_export import export_task_sarif
from app.services.suppression_store import (
    VALID_SUPPRESSION_STATUSES,
    get_active_suppression_map,
    upsert_suppression,
)
from app.services.task_steering_service import (
    VALID_CONTROL_ACTIONS,
    consume_pending_steering_events,
    enqueue_control_event,
    list_control_events,
)
from app.utils.redaction import redact_log_value, redact_secrets
from app.utils.repo_utils import repository_token

logger = logging.getLogger(__name__)
router = APIRouter()

_REPO_ROOT = Path(__file__).resolve().parents[5]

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


def _validate_task_role_models(
    value: dict[str, dict[str, Any]] | None,
) -> dict[str, dict[str, Any]] | None:
    if value is None:
        return None
    cleaned: dict[str, dict[str, Any]] = {}
    for role, raw_spec in value.items():
        role_key = str(role or "").strip()
        if role_key not in ROLE_MODEL_KEYS:
            raise ValueError(f"不支持的角色模型路由键: {role_key}")
        if raw_spec is None:
            continue
        if not isinstance(raw_spec, dict):
            raise ValueError(f"角色 {role_key} 的模型配置必须是对象")
        entry: dict[str, Any] = {}
        if "provider" in raw_spec:
            provider = str(raw_spec.get("provider") or "").strip()
            entry["provider"] = LLMService._parse_provider(provider).value if provider else ""
        if "model" in raw_spec:
            model = str(raw_spec.get("model") or "").strip()
            entry["model"] = validate_model_name(model) if model else ""
        if "baseUrl" in raw_spec or "base_url" in raw_spec:
            raw_base = (
                raw_spec.get("baseUrl") if "baseUrl" in raw_spec else raw_spec.get("base_url")
            )
            base_url = str(raw_base or "").strip()
            entry["baseUrl"] = (trusted_model_endpoint(base_url) or "") if base_url else ""
        if "apiKey" in raw_spec or "api_key" in raw_spec:
            raw_key = raw_spec.get("apiKey") if "apiKey" in raw_spec else raw_spec.get("api_key")
            entry["apiKey"] = str(raw_key).strip() if raw_key is not None else ""
        if "reasoningEffort" in raw_spec or "reasoning_effort" in raw_spec:
            raw_eff = (
                raw_spec.get("reasoningEffort")
                if "reasoningEffort" in raw_spec
                else raw_spec.get("reasoning_effort")
            )
            effort = str(raw_eff or "").strip()
            if effort not in _VALID_REASONING_EFFORTS:
                raise ValueError(f"无效的推理强度: {effort}")
            entry["reasoningEffort"] = effort
        cleaned[role_key] = entry
    return cleaned


def _encrypt_task_role_models(
    role_models: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    encrypted: dict[str, dict[str, Any]] = {}
    for role, spec in role_models.items():
        copied = dict(spec)
        for key_field in ("apiKey", "api_key"):
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw.strip():
                copied[key_field] = encrypt_sensitive_data(raw.strip())
        encrypted[role] = copied
    return encrypted


def _normalize_expand_file_path(raw: str) -> str:
    if not isinstance(raw, str):
        raise HTTPException(status_code=400, detail="文件路径必须是字符串")
    text = raw.strip()
    if not text or any(ch in text for ch in ("\x00", "\r", "\n")):
        raise HTTPException(status_code=400, detail="非法的文件路径")
    if (
        text.startswith(("/", "\\"))
        or _DRIVE_PREFIX_RE.match(text)
        or PurePosixPath(text).is_absolute()
        or PureWindowsPath(text).is_absolute()
    ):
        raise HTTPException(status_code=400, detail=f"禁止使用绝对路径: {text}")
    slashed = text.replace("\\", "/")
    parts = [part for part in slashed.split("/") if part]
    if any(part == ".." for part in parts):
        raise HTTPException(status_code=400, detail=f"禁止路径穿越: {text}")
    normalized = posixpath.normpath(slashed)
    if normalized in {"", ".", ".."} or normalized.startswith(("../", "/")):
        raise HTTPException(status_code=400, detail=f"非法的文件路径: {text}")
    return normalized


# ============ Schemas ============


class AgentTaskCreate(BaseModel):
    project_id: str = Field(..., description="项目 ID")
    name: str | None = Field(None, description="任务名称")
    description: str | None = Field(None, description="任务描述")
    engine_mode: Literal["standard", "deep_joern", "deep_codeql"] = EngineMode.STANDARD
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] | None = AuditProfile.DEEP
    audit_domain: Literal["security", "quality", "performance", "all"] | None = None
    ensemble_config: EnsembleConfig | None = None
    max_concurrency: int = Field(2, ge=1, le=16)
    audit_scope: dict[str, Any] | None = None
    target_vulnerabilities: list[str] | None = None
    verification_level: str = Field("sandbox")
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

    @field_validator("audit_profile")
    @classmethod
    def default_profile(cls, value):
        return value or AuditProfile.DEEP

    @field_validator("role_models")
    @classmethod
    def check_role_models(cls, value):
        return _validate_task_role_models(value)

    @field_validator("ensemble_config", mode="before")
    @classmethod
    def check_ensemble_config(cls, value):
        return validate_ensemble_config(value)


class AgentTaskResumeRequest(BaseModel):
    checkpoint_id: str | None = None
    token_budget: int | None = Field(None, ge=0)
    additional_token_budget: int | None = Field(None, ge=1000)
    timeout_seconds: int | None = Field(None, ge=0, le=86400)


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
    task_type: str = "agent_audit"
    status: str
    current_phase: str | None = None
    current_step: str | None = None
    engine_version: str = "v2"
    engine_mode: str = EngineMode.STANDARD
    audit_profile: str = AuditProfile.STANDARD
    audit_domain: Literal["security", "quality", "performance", "all"] = Field(
        "security",
        validation_alias=AliasChoices("audit_domain", AliasPath("audit_plan", "audit_domain")),
    )
    max_concurrency: int = 2
    auto_resume: bool = Field(
        True,
        validation_alias=AliasChoices("auto_resume", AliasPath("audit_plan", "auto_resume")),
    )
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
    active_duration_ms: int | None = Field(
        None,
        validation_alias=AliasChoices(
            "active_duration_ms", AliasPath("audit_plan", "active_duration_ms")
        ),
    )
    run_started_at: datetime | None = Field(
        None,
        validation_alias=AliasChoices("run_started_at", AliasPath("audit_plan", "run_started_at")),
        description="UTC anchor for advancing active_duration_ms between running snapshots.",
    )
    audit_scope: dict[str, Any] | None = None
    target_vulnerabilities: list[str] | None = None
    verification_level: str | None = None
    exclude_patterns: list[str] | None = None
    target_files: list[str] | None = None
    dual_critic_high_severity: bool = Field(
        True,
        validation_alias=AliasChoices(
            "dual_critic_high_severity", AliasPath("audit_plan", "dual_critic_high_severity")
        ),
    )
    force_full_reaudit: bool = Field(
        False,
        validation_alias=AliasChoices(
            "force_full_reaudit", AliasPath("audit_plan", "force_full_reaudit")
        ),
    )
    role_models: dict[str, dict[str, Any]] | None = Field(
        None,
        validation_alias=AliasChoices("role_models", AliasPath("audit_plan", "role_models")),
    )
    ensemble_config: dict[str, Any] | None = Field(
        None,
        validation_alias=AliasChoices("ensemble_config", AliasPath("audit_plan", "ensemble_config")),
    )
    live_verification: dict[str, Any] | None = Field(
        None,
        validation_alias=AliasChoices(
            "live_verification", AliasPath("agent_config", "live_verification")
        ),
    )
    error_message: str | None = None

    @field_validator("audit_domain", mode="before")
    @classmethod
    def _default_audit_domain(cls, value):
        return normalize_audit_domain(value)

    @field_validator("dual_critic_high_severity", mode="before")
    @classmethod
    def _default_dual_critic(cls, value):
        return True if value is None else bool(value)

    @field_validator("force_full_reaudit", mode="before")
    @classmethod
    def _default_force_reaudit(cls, value):
        return False if value is None else bool(value)

    @field_validator("role_models", mode="after")
    @classmethod
    def _strip_role_model_secrets(cls, value):
        return sanitize_role_models(value)

    @field_validator("ensemble_config", mode="after")
    @classmethod
    def _strip_ensemble_config_secrets(cls, value):
        return sanitize_ensemble_config(value)

    @field_validator("live_verification", mode="after")
    @classmethod
    def _strip_live_verification_secrets(cls, value):
        return sanitize_live_verification_for_response(value)

    @model_validator(mode="after")
    def _normalize_legacy_partial(self) -> AgentTaskResponse:
        if self.engine_version == "v2" and self.status == AgentTaskStatus.COMPLETED:
            has_reasons = bool((self.attack_surface_summary or {}).get("interruption_reasons"))
            skipped_scope = int((self.repo_stats or {}).get("slices_skipped_scope") or 0)
            effective_total = max(0, self.slices_total - skipped_scope)
            incomplete_slices = effective_total > 0 and self.slices_completed < effective_total
            if self.error_message or has_reasons or incomplete_slices:
                self.status = AgentTaskStatus.PARTIAL
                if self.progress_percentage >= 100.0:
                    if effective_total > 0:
                        self.progress_percentage = round(
                            min(99.0, max(0.0, (self.slices_completed / effective_total) * 100.0)),
                            1,
                        )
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
    issue_domain: Literal["security", "quality", "performance"] = "security"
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

    @field_validator("finding_metadata", mode="after")
    @classmethod
    def _strip_finding_metadata_secrets(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if not isinstance(value, dict):
            return None
        copied = dict(value)
        if isinstance(copied.get("blind_repro"), dict):
            copied["blind_repro"] = redact_blind_repro_payload(copied["blind_repro"])
        return redact_log_value(copied)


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


# ============ Security & Execution Helpers ============


async def _get_project_root(
    project: Project,
    task_id: str,
    branch_name: str | None = None,
    github_token: str | None = None,
    gitlab_token: str | None = None,
    gitea_token: str | None = None,
    ssh_private_key: str | None = None,
    event_emitter: Any | None = None,
    cancel_check: Callable[[], bool] | None = None,
    with_fingerprint: bool = False,
    workspace_id: str | None = None,
    *,
    bitbucket_token: str | None = None,
    gitblit_token: str | None = None,
) -> str | tuple[str, str]:
    """Resolve and stage a project workspace cleanly (tested directly by security regressions)."""
    del event_emitter
    return await load_project_workspace(
        project,
        task_id,
        branch_name=branch_name,
        github_token=github_token,
        gitlab_token=gitlab_token,
        gitea_token=gitea_token,
        bitbucket_token=bitbucket_token,
        gitblit_token=gitblit_token,
        ssh_private_key=ssh_private_key,
        cancel_check=cancel_check or (lambda: is_task_cancelled(task_id)),
        git_clone_fn=run_git_clone,
        with_fingerprint=with_fingerprint,
        workspace_id=workspace_id,
    )


async def _run_agent_task(
    task_id: str,
    timeout_seconds: float | None,
    *,
    resume: bool = False,
    checkpoint_id: str | None = None,
) -> None:
    """Thin hook for task execution (patchable by unit/reliability tests)."""
    del timeout_seconds
    run_id = _scheduled_run_id.get() or str(uuid4())
    loader = partial(_get_project_root, workspace_id=run_id, with_fingerprint=True)
    await run_v2_task_worker(
        task_id,
        async_session_factory,
        workspace_loader=loader,
        resume=resume,
        checkpoint_id=checkpoint_id,
        scheduled_run_id=run_id,
    )


async def _execute_agent_task(
    task_id: str, *, resume: bool = False, checkpoint_id: str | None = None
) -> None:
    """Supervise background v2 task execution with hard timeout and guaranteed task registry cleanup."""
    async with async_session_factory() as db:
        task = await db.get(AgentTask, task_id)
        if task is None or task.status in _TERMINAL_TASK_STATUSES:
            return
        timeout_seconds = task_timeout_seconds(task)

    async def _on_steering_check(_phase: str) -> list[dict[str, Any]]:
        async with async_session_factory() as db:
            return await consume_pending_steering_events(db, task_id)

    options = {"resume": True, "checkpoint_id": checkpoint_id} if resume else {}
    run_id = str(uuid4())
    token = _scheduled_run_id.set(run_id)
    steering_token = _steering_callback_var.set((task_id, _on_steering_check))
    try:
        worker = asyncio.create_task(_run_agent_task(task_id, timeout_seconds, **options))
    finally:
        _steering_callback_var.reset(steering_token)
        _scheduled_run_id.reset(token)
    try:
        done, _ = await asyncio.wait((worker,), timeout=timeout_seconds)
        if done:
            worker.result()
            return
        async with async_session_factory() as db:
            task = await locked_run_task(db, task_id, run_id)
            if task is not None:
                task.status = AgentTaskStatus.FAILED
                task.error_message = f"任务执行超过 {int(timeout_seconds)} 秒上限"
                task.completed_at = datetime.now(UTC)
                await db.commit()
    except asyncio.CancelledError:
        pass
    finally:
        if not worker.done():
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)


async def _get_authorized_task(
    db: AsyncSession,
    task_id: str,
    current_user: User,
    *,
    permission: ProjectPermission = ProjectPermission.VIEW,
    allow_creator_member: bool = False,
    for_update: bool = False,
) -> tuple[AgentTask, Project]:
    task = await db.get(AgentTask, task_id, with_for_update=for_update)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    if allow_creator_member:
        project, _ = await require_task_mutation_permission(
            db, task.project_id, task.created_by, current_user, detail="无权操作此任务"
        )
    else:
        project, _ = await require_project_permission(
            db, task.project_id, current_user, permission, detail="无权访问此任务"
        )
    return task, project


def _require_private_staging_allowed(
    allow_private_staging: bool | None,
    current_user: User,
) -> None:
    if (
        allow_private_staging is True
        and not is_system_admin(current_user)
        and not is_private_staging_env_allowed()
    ):
        raise HTTPException(
            status_code=403,
            detail="仅系统管理员或启用 SHADOWLENS_ALLOW_PRIVATE_STAGING=1 的服务实例允许访问内网或本地 staging 目标",
        )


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


async def _stage_task_workspace(
    project: Project,
    task: AgentTask,
    current_user: User,
    workspace_id: str,
) -> Path:
    user_bundle = await _load_user_config_bundle(async_session_factory, current_user.id)
    other_cfg = user_bundle.get("otherConfig") or {}
    is_admin = is_system_admin(current_user)
    ssh_private_key = None
    if project.repository_type == "gitblit" and GitSSHOperations.is_ssh_url(
        project.repository_url or ""
    ):
        ssh_private_key = decrypt_sensitive_data(other_cfg.get("sshPrivateKey", ""))
    loaded = await _get_project_root(
        project,
        task.id,
        branch_name=task.branch_name,
        github_token=repository_token("github", other_cfg, is_superuser=is_admin),
        gitlab_token=repository_token("gitlab", other_cfg, is_superuser=is_admin),
        gitea_token=repository_token("gitea", other_cfg, is_superuser=is_admin),
        bitbucket_token=repository_token("bitbucket", other_cfg, is_superuser=is_admin),
        gitblit_token=repository_token("gitblit", other_cfg, is_superuser=is_admin),
        ssh_private_key=ssh_private_key,
        workspace_id=workspace_id,
    )
    return Path(loaded[0] if isinstance(loaded, tuple) else loaded)


def _serialize_finding(
    finding: AgentFinding,
    fp_annotation: dict[str, Any] | None = None,
    *,
    active_suppression_map: dict[str, dict[str, Any]] | None = None,
) -> AgentFindingResponse:
    raw_steps = finding.poc_steps
    if isinstance(raw_steps, str):
        try:
            raw_steps = json.loads(raw_steps)
        except Exception:
            raw_steps = [raw_steps]
    steps = [str(s) for s in raw_steps] if isinstance(raw_steps, list) else None

    raw_chain = finding.evidence_chain
    if isinstance(raw_chain, str):
        try:
            raw_chain = json.loads(raw_chain)
        except Exception:
            raw_chain = None

    raw_counter = finding.counter_evidence
    if isinstance(raw_counter, str):
        try:
            raw_counter = json.loads(raw_counter)
        except Exception:
            raw_counter = None

    raw_dataflow = finding.dataflow_path
    if isinstance(raw_dataflow, str):
        try:
            raw_dataflow = json.loads(raw_dataflow)
        except Exception:
            raw_dataflow = None

    raw_meta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
    meta = dict(raw_meta)
    vr = finding.verification_result if isinstance(finding.verification_result, dict) else {}
    fingerprint = compute_finding_fingerprint(finding)
    suppression_rule: dict[str, Any] | None = None
    suppressed = False
    if active_suppression_map is not None:
        matched_rule = active_suppression_map.get(fingerprint)
        if matched_rule is not None:
            suppressed = True
            suppression_rule = dict(matched_rule)
            meta["suppression"] = {"active": True, **matched_rule}
        else:
            meta.pop("suppression", None)
    raw_translations = meta.get("translations")
    translations = (
        raw_translations if isinstance(raw_translations, dict) and raw_translations else None
    )
    raw_artifact = meta.get("verification_artifact")
    verification_artifact = raw_artifact if isinstance(raw_artifact, dict) else None
    raw_expected = meta.get("expected_observation")
    if isinstance(raw_expected, str) and raw_expected:
        expected_observation = raw_expected
    elif verification_artifact and isinstance(
        verification_artifact.get("expected_observation"), str
    ):
        expected_observation = verification_artifact["expected_observation"] or None
    else:
        expected_observation = None
    raw_blind_repro = (
        meta.get("blind_repro")
        if isinstance(meta.get("blind_repro"), dict)
        else vr.get("blind_repro")
    )
    blind_repro = (
        redact_blind_repro_payload(raw_blind_repro) if isinstance(raw_blind_repro, dict) else None
    )
    if "framework_caveat" in meta:
        framework_caveat = bool(meta["framework_caveat"])
    elif "framework_caveat" in vr:
        framework_caveat = bool(vr["framework_caveat"])
    else:
        framework_caveat = finding.verification_tier == VerificationTier.TIER_B_SCRIPT
    verification_status = meta.get("verification_status") or vr.get("verification_status")
    raw_ensemble_meta = meta.get("ensemble_meta")
    ensemble_meta = raw_ensemble_meta if isinstance(raw_ensemble_meta, dict) else None
    issue_domain = normalize_issue_domain(meta.get("issue_domain"))
    raw_domain_metrics = meta.get("domain_metrics")
    domain_metrics = raw_domain_metrics if isinstance(raw_domain_metrics, dict) else None
    return AgentFindingResponse(
        id=finding.id,
        candidate_id=meta.get("candidate_id"),
        task_id=finding.task_id,
        vulnerability_type=finding.vulnerability_type,
        severity=finding.severity,
        title=finding.title,
        description=finding.description,
        file_path=finding.file_path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        code_snippet=finding.code_snippet,
        code_context=finding.code_context,
        grounding_status=meta.get("grounding_status"),
        reachability=meta.get("reachability"),
        status=finding.status or FindingStatus.NEW,
        is_verified=bool(finding.is_verified),
        has_poc=bool(finding.has_poc),
        poc_code=finding.poc_code,
        suggestion=finding.suggestion,
        fix_code=finding.fix_code,
        ai_explanation=finding.ai_explanation,
        ai_confidence=finding.ai_confidence,
        cwe_id=finding.cwe_id,
        original_severity=finding.original_severity,
        evidence_chain=raw_chain if isinstance(raw_chain, list) else None,
        hard_gate_passed=finding.hard_gate_passed,
        critic_verdict=finding.critic_verdict,
        critic_confidence=finding.critic_confidence,
        critic_reasoning=finding.critic_reasoning,
        counter_evidence=raw_counter if isinstance(raw_counter, list) else None,
        attack_preconditions=finding.attack_preconditions,
        verification_tier=finding.verification_tier or VerificationTier.UNVERIFIED,
        verification_status=verification_status,
        blind_repro=blind_repro,
        ensemble_meta=ensemble_meta,
        issue_domain=issue_domain,
        domain_metrics=domain_metrics,
        framework_caveat=framework_caveat,
        poc_output=finding.poc_output,
        poc_steps=steps,
        verification_artifact=verification_artifact,
        expected_observation=expected_observation,
        dataflow_path=raw_dataflow if isinstance(raw_dataflow, list) else None,
        slice_id=finding.slice_id,
        signal_id=finding.signal_id,
        fix_description=finding.fix_description or finding.suggestion,
        historical_review=(fp_annotation or {}).get("historical_review"),
        needs_reconfirmation=bool((fp_annotation or {}).get("needs_reconfirmation", False)),
        translations=translations,
        fingerprint=fingerprint,
        suppressed=suppressed,
        suppression_rule=suppression_rule,
        finding_metadata=meta or None,
        created_at=finding.created_at or datetime.now(UTC),
    )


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


# ============ REST Endpoints ============


@router.post("/", response_model=AgentTaskResponse)
async def create_agent_task(
    request: AgentTaskCreate,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    http_request: Request = None,
) -> Any:
    project, _ = await require_project_permission(
        db, request.project_id, current_user, ProjectPermission.SCAN
    )
    if request.branch_name and not validate_branch_name(request.branch_name):
        raise HTTPException(status_code=400, detail="无效的分支名称")

    accept_language = (
        http_request.headers.get("accept-language") if http_request is not None else None
    )
    resolved_output_language = normalize_output_language(
        request.output_language
    ) or normalize_output_language(accept_language)
    audit_plan: dict[str, Any] = {"auto_resume": request.auto_resume}
    if request.auto_dual_proof:
        audit_plan["auto_dual_proof"] = True
    if resolved_output_language:
        audit_plan["output_language"] = resolved_output_language
    if request.role_models:
        audit_plan["role_models"] = _encrypt_task_role_models(request.role_models)
    if request.audit_profile == AuditProfile.ENSEMBLE:
        raw_ens = (
            request.ensemble_config.model_dump(exclude_none=True)
            if request.ensemble_config is not None
            else default_ensemble_config()
        )
        validated_ens = validate_ensemble_config(raw_ens)
        if validated_ens is not None:
            audit_plan["ensemble_config"] = encrypt_ensemble_config(validated_ens)
    elif request.ensemble_config is not None:
        validated_ens = validate_ensemble_config(
            request.ensemble_config.model_dump(exclude_none=True)
        )
        if validated_ens is not None:
            audit_plan["ensemble_config"] = encrypt_ensemble_config(validated_ens)
    if "dual_critic_high_severity" in request.model_fields_set:
        audit_plan["dual_critic_high_severity"] = request.dual_critic_high_severity
    if request.force_full_reaudit:
        audit_plan["force_full_reaudit"] = True

    selected_template: PromptTemplate | None = None
    requested_template_id = (request.prompt_template_id or "").strip()
    if requested_template_id:
        selected_template = await db.scalar(
            select(PromptTemplate).where(PromptTemplate.id == requested_template_id)
        )
        if selected_template is None or not selected_template.is_active:
            raise HTTPException(status_code=404, detail="提示词模板不存在或未启用")
        if not selected_template.is_system and selected_template.created_by != current_user.id:
            raise HTTPException(status_code=403, detail="无权使用此提示词模板")
        audit_plan["prompt_template_id"] = selected_template.id
        audit_plan["prompt_template_name"] = selected_template.name

    if request.audit_domain is not None:
        resolved_audit_domain = request.audit_domain
    elif selected_template is not None:
        tmpl_content = (
            (selected_template.content_zh or selected_template.content_en)
            if (not resolved_output_language or resolved_output_language.lower().startswith("zh"))
            else (selected_template.content_en or selected_template.content_zh)
        )
        resolved_audit_domain = _infer_audit_domain(selected_template.name, tmpl_content)
    else:
        resolved_audit_domain = "security"
    audit_plan["audit_domain"] = resolved_audit_domain

    agent_config: dict[str, Any] | None = None
    if request.live_verification is not None:
        _require_private_staging_allowed(
            request.live_verification.allow_private_staging, current_user
        )
        stored_live = serialize_live_verification_for_storage(request.live_verification)
        if stored_live is not None:
            agent_config = {"live_verification": stored_live}

    task = AgentTask(
        id=str(uuid4()),
        project_id=project.id,
        name=request.name or f"{project.name} 白盒审计",
        description=request.description,
        status=AgentTaskStatus.PENDING,
        current_phase=AgentTaskPhase.BASELINE,
        engine_version="v2",
        engine_mode=request.engine_mode,
        audit_profile=request.audit_profile,
        max_concurrency=request.max_concurrency,
        audit_scope=request.audit_scope,
        target_vulnerabilities=request.target_vulnerabilities,
        verification_level=request.verification_level or "sandbox",
        branch_name=request.branch_name,
        diff_base=request.diff_base.strip()
        if request.diff_base and request.diff_base.strip()
        else None,
        exclude_patterns=request.exclude_patterns,
        target_files=request.target_files,
        agent_config=agent_config,
        max_iterations=request.max_iterations,
        # Explicit SQL NULLs override the legacy ORM insert defaults.
        token_budget=request.token_budget or null(),
        max_cost_usd=request.max_cost_usd if request.max_cost_usd is not None else null(),
        timeout_seconds=request.timeout_seconds or null(),
        audit_plan=audit_plan or None,
        security_score=None,
        created_by=current_user.id,
    )
    db.add(task)
    await db.flush()
    await record_audit_event(
        db,
        action="agent_task.create",
        resource_type="agent_task",
        resource_id=task.id,
        actor=current_user,
        status="success",
        summary=f"创建 Agent 审计任务: {task.name}",
        details={
            "project_id": project.id,
            "engine_mode": task.engine_mode,
            "audit_profile": task.audit_profile,
            "audit_domain": resolved_audit_domain,
            **(
                {"live_verification_mode": request.live_verification.mode}
                if request.live_verification is not None
                else {}
            ),
            **(
                {
                    "prompt_template_id": selected_template.id,
                    "prompt_template_name": selected_template.name,
                }
                if selected_template is not None
                else {}
            ),
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(task)

    background_tasks.add_task(_execute_agent_task, task.id)
    logger.info("Created v2 agent task %s for project %s", task.id, project.name)
    return task


async def _task_responses(db: AsyncSession, tasks: Sequence[AgentTask]) -> list[AgentTaskResponse]:
    responses = [AgentTaskResponse.model_validate(task) for task in tasks]
    missing = {
        r.id: r for r in responses if r.engine_version == "v2" and r.active_duration_ms is None
    }
    if missing:
        durations = await db.execute(
            select(AgentTreeNode.task_id, AgentTreeNode.duration_ms).where(
                AgentTreeNode.task_id.in_(missing), AgentTreeNode.agent_id == "orchestrator"
            )
        )
        for task_id, duration in durations:
            missing[task_id].active_duration_ms = duration

    task_ids = [r.id for r in responses]
    if task_ids:
        project_ids = {r.project_id for r in responses if r.project_id}
        active_maps = {pid: get_active_suppression_map(pid) for pid in project_ids}
        task_project_map = {r.id: r.project_id for r in responses}
        finding_rows = (
            await db.execute(
                select(
                    AgentFinding.task_id,
                    AgentFinding.file_path,
                    AgentFinding.vulnerability_type,
                    AgentFinding.cwe_id,
                    AgentFinding.code_snippet,
                    AgentFinding.title,
                    AgentFinding.description,
                    AgentFinding.severity,
                    AgentFinding.is_verified,
                    AgentFinding.status,
                ).where(
                    AgentFinding.task_id.in_(task_ids),
                    AgentFinding.critic_verdict.is_(None)
                    | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                )
            )
        ).all()
        proj: dict[str, dict[str, int]] = {}
        for row in finding_rows:
            bucket = proj.setdefault(
                row.task_id,
                {
                    "active": 0,
                    "suppressed": 0,
                    "verified": 0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                },
            )
            active_map = active_maps.get(task_project_map[row.task_id]) or {}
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
                bucket["suppressed"] += 1
                continue
            bucket["active"] += 1
            if row.is_verified:
                bucket["verified"] += 1
            sev = str(row.severity or "").strip().lower()
            if sev in {"critical", "high", "medium", "low"}:
                bucket[sev] += 1
        for resp in responses:
            bucket = proj.get(resp.id)
            if bucket is None:
                continue
            resp.suppressed_findings_count = bucket["suppressed"]
            resp.findings_count = bucket["active"]
            resp.verified_count = bucket["verified"]
            resp.critical_count = bucket["critical"]
            resp.high_count = bucket["high"]
            resp.medium_count = bucket["medium"]
            resp.low_count = bucket["low"]
    return responses


@router.get("/", response_model=list[AgentTaskResponse])
async def list_agent_tasks(
    project_id: str | None = None,
    status: str | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    scope: Annotated[Literal["mine", "all"], Query()] = "all",
) -> Any:
    stmt = (
        select(AgentTask)
        .join(Project, AgentTask.project_id == Project.id)
        .where(accessible_projects_filter(current_user, scope=scope))
    )
    if project_id:
        stmt = stmt.where(AgentTask.project_id == project_id)
    if status:
        stmt = stmt.where(AgentTask.status == status)
    stmt = stmt.order_by(AgentTask.created_at.desc()).offset(skip).limit(limit)
    return await _task_responses(db, (await db.scalars(stmt)).all())


@router.get("/{task_id}", response_model=AgentTaskResponse)
async def get_agent_task(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    task, _ = await _get_authorized_task(db, task_id, current_user)
    (response,) = await _task_responses(db, [task])
    return response


@router.post("/{task_id}/start")
async def start_agent_task(
    task_id: str,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, str]:
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permission=ProjectPermission.SCAN
    )
    if (task.engine_version or "v1") != "v2":
        raise HTTPException(
            status_code=400, detail="历史 v1 审计任务为只读记录，请新建 v2 审计任务"
        )
    if (task_id in _running_asyncio_tasks and not _running_asyncio_tasks[task_id].done()) or (
        task.status in {AgentTaskStatus.RUNNING, AgentTaskStatus.INITIALIZING}
    ):
        return {"message": "任务已在运行中", "task_id": task_id}
    if task.status != AgentTaskStatus.PENDING:
        raise HTTPException(status_code=400, detail=f"当前状态无法启动: {task.status}")
    background_tasks.add_task(_execute_agent_task, task_id)
    return {"message": "任务已启动", "task_id": task_id}


@router.post("/{task_id}/resume")
async def resume_agent_task(
    task_id: str,
    background_tasks: BackgroundTasks,
    body: AgentTaskResumeRequest | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permission=ProjectPermission.SCAN, for_update=True
    )
    if task.engine_version != "v2":
        raise HTTPException(status_code=400, detail="历史 v1 审计任务为只读记录")
    plan = task.audit_plan or {}
    if task.status == AgentTaskStatus.RUNNING or (
        task.status == AgentTaskStatus.PENDING and plan.get("resume_requested") is True
    ):
        raise HTTPException(status_code=409, detail="任务已在运行中或已提交恢复请求")
    if task.status == AgentTaskStatus.COMPLETED:
        incomplete = await db.scalar(
            select(AuditSlice.id)
            .where(
                AuditSlice.task_id == task_id,
                AuditSlice.status.in_(["pending", "running", "failed"]),
            )
            .limit(1)
        )
        skipped_scope = int((task.repo_stats or {}).get("slices_skipped_scope") or 0)
        effective_total = max(0, (task.slices_total or 0) - skipped_scope)
        if not (
            incomplete
            or task.error_message
            or plan.get("resumable")
            or (task.slices_completed or 0) < effective_total
        ):
            raise HTTPException(status_code=400, detail="任务已完整完成，无需断点续跑")
    elif task.status not in {
        AgentTaskStatus.PARTIAL,
        AgentTaskStatus.FAILED,
        AgentTaskStatus.CANCELLED,
        AgentTaskStatus.PAUSED,
    }:
        raise HTTPException(status_code=400, detail=f"当前状态无法断点续跑: {task.status}")

    body = body or AgentTaskResumeRequest()
    if body.checkpoint_id is not None:
        exists = await db.scalar(
            select(AgentCheckpoint.id).where(
                AgentCheckpoint.task_id == task_id,
                AgentCheckpoint.id == body.checkpoint_id,
            )
        )
        if not exists:
            raise HTTPException(status_code=404, detail="检查点不存在")
    spent = task.tokens_used or 0
    budget = task.token_budget
    if "token_budget" in body.model_fields_set:
        budget = body.token_budget or None
    elif body.additional_token_budget is not None:
        budget = spent + body.additional_token_budget
    elif task.token_budget and task.status in {
        AgentTaskStatus.PARTIAL,
        AgentTaskStatus.COMPLETED,
    }:
        # The public status also represents partial and budget-exhausted runs.
        outcome = await db.scalar(
            select(AgentTreeNode.status).where(
                AgentTreeNode.task_id == task_id,
                AgentTreeNode.agent_id == "orchestrator",
            )
        )
        if outcome == "budget_exhausted" or (
            outcome is None and (task.error_message or "").startswith("Token 预算已耗尽")
        ):
            budget = None
    queued = {
        **plan,
        **worker_identity(),
        "auto_retry_count": 0,
        "auto_resume_rounds": 0,
        "startup_auto_resume_count": 0,
        "run_id": None,
        "run_started_at": datetime.now(UTC).isoformat(),
        "resume_requested": True,
        "requested_checkpoint_id": body.checkpoint_id,
    }
    next_timeout = task.timeout_seconds
    if "timeout_seconds" in body.model_fields_set:
        next_timeout = body.timeout_seconds or None
    elif (
        task.status == AgentTaskStatus.FAILED
        and task.error_message
        and ("秒上限" in task.error_message or "timed out" in task.error_message.lower())
    ):
        next_timeout = None
    result = await db.execute(
        update(AgentTask)
        .where(AgentTask.id == task_id, AgentTask.status == task.status)
        .values(
            status=AgentTaskStatus.RUNNING,
            error_message=None,
            completed_at=None,
            audit_plan=queued,
            token_budget=budget,
            timeout_seconds=next_timeout,
        )
    )
    if result.rowcount != 1:
        raise HTTPException(status_code=409, detail="任务状态已变更，请勿重复恢复")
    await db.commit()
    background_tasks.add_task(
        _execute_agent_task, task_id, resume=True, checkpoint_id=body.checkpoint_id
    )
    return {"message": "已从最近检查点恢复任务", "task_id": task_id, "token_budget": budget}


@router.post("/{task_id}/expand-slices", response_model=ExpandSlicesResponse)
async def expand_agent_task_slices(
    task_id: str,
    body: ExpandSlicesRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> ExpandSlicesResponse:
    """Promote skipped_scope/skipped_budget slices or add focused repo-relative file_paths and resume."""
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permission=ProjectPermission.SCAN, for_update=True
    )
    if task.engine_version != "v2":
        raise HTTPException(status_code=400, detail="历史 v1 审计任务为只读记录")

    plan = dict(task.audit_plan or {})
    if (
        task.status == AgentTaskStatus.RUNNING
        or (task.status == AgentTaskStatus.PENDING and plan.get("resume_requested") is True)
        or (task_id in _running_asyncio_tasks and not _running_asyncio_tasks[task_id].done())
    ):
        raise HTTPException(status_code=409, detail="任务正在运行中，无法并发扩展切片")
    if task.status not in {
        AgentTaskStatus.COMPLETED,
        AgentTaskStatus.PARTIAL,
        AgentTaskStatus.FAILED,
        AgentTaskStatus.CANCELLED,
        AgentTaskStatus.PAUSED,
    }:
        raise HTTPException(status_code=400, detail=f"当前状态无法扩展切片: {task.status}")

    requested_slice_ids = list(
        dict.fromkeys(
            str(sid).strip()
            for sid in (body.slice_ids or [])
            if isinstance(sid, str) and sid.strip()
        )
    )
    clean_file_paths = list(
        dict.fromkeys(_normalize_expand_file_path(fp) for fp in (body.file_paths or []))
    )
    if not requested_slice_ids and not clean_file_paths:
        raise HTTPException(status_code=400, detail="请至少提供一个待扩展切片或仓库相对文件路径")

    expanded_slice_ids: list[str] = []
    expanded_slice_keys: list[str] = []
    requested_set = set(requested_slice_ids)

    if requested_slice_ids:
        matched_rows = (
            await db.scalars(
                select(AuditSlice).where(
                    AuditSlice.task_id == task_id,
                    AuditSlice.status.in_(["skipped_scope", "skipped_budget"]),
                    or_(
                        AuditSlice.id.in_(requested_slice_ids),
                        AuditSlice.slice_key.in_(requested_slice_ids),
                    ),
                )
            )
        ).all()
        for row in matched_rows:
            row.status = "pending"
            row.assigned_agent_id = None
            row.completed_at = None
            expanded_slice_keys.append(row.slice_key)
            expanded_slice_ids.append(row.id if row.id in requested_set else row.slice_key)

    created_new_slice = False
    if clean_file_paths:
        expand_key = f"expand-{uuid4().hex[:10]}"
        title_preview = ", ".join(clean_file_paths[:2]) + (
            f" (+{len(clean_file_paths) - 2})" if len(clean_file_paths) > 2 else ""
        )
        new_slice = AuditSlice(
            id=str(uuid4()),
            task_id=task_id,
            slice_key=expand_key,
            slice_type="variant_expansion",
            title=f"Expanded focus: {title_preview}"[:500],
            priority="P1",
            target_files=clean_file_paths,
            entry_points=[],
            signal_ids=[],
            status="pending",
        )
        db.add(new_slice)
        expanded_slice_keys.append(new_slice.slice_key)
        expanded_slice_ids.append(new_slice.id)
        created_new_slice = True

    if not expanded_slice_ids:
        raise HTTPException(
            status_code=400, detail="未找到匹配的跳过切片（skipped_scope / skipped_budget）"
        )

    await db.flush()
    remaining_skipped_scope = int(
        (
            await db.scalar(
                select(func.count())
                .select_from(AuditSlice)
                .where(
                    AuditSlice.task_id == task_id,
                    AuditSlice.status == "skipped_scope",
                )
            )
        )
        or 0
    )
    next_slices_total = (task.slices_total or 0) + (1 if created_new_slice else 0)
    next_repo_stats = dict(task.repo_stats or {})
    if remaining_skipped_scope or "slices_skipped_scope" in next_repo_stats:
        next_repo_stats["slices_skipped_scope"] = remaining_skipped_scope

    queued = {
        **plan,
        **worker_identity(),
        "auto_retry_count": 0,
        "auto_resume_rounds": 0,
        "startup_auto_resume_count": 0,
        "run_id": None,
        "run_started_at": datetime.now(UTC).isoformat(),
        "resume_requested": True,
        "requested_checkpoint_id": None,
        "expand_requested": True,
        "expanded_slice_keys": sorted(
            set(plan.get("expanded_slice_keys") or []) | set(expanded_slice_keys)
        ),
    }

    result = await db.execute(
        update(AgentTask)
        .where(AgentTask.id == task_id, AgentTask.status == task.status)
        .values(
            status=AgentTaskStatus.RUNNING,
            error_message=None,
            completed_at=None,
            audit_plan=queued,
            slices_total=next_slices_total,
            repo_stats=next_repo_stats or None,
        )
    )
    if result.rowcount != 1:
        raise HTTPException(status_code=409, detail="任务状态已变更，请勿重复提交扩展")

    await record_audit_event(
        db,
        action="agent_task.expand_slices",
        resource_type="agent_task",
        resource_id=task.id,
        actor=current_user,
        status="success",
        summary=f"追加深挖审计切片: {len(expanded_slice_ids)} 项",
        details={
            "project_id": task.project_id,
            "expanded_count": len(expanded_slice_ids),
            "file_paths_count": len(clean_file_paths),
        },
        commit=False,
    )
    await db.commit()
    background_tasks.add_task(_execute_agent_task, task_id, resume=True)
    return ExpandSlicesResponse(
        task_id=task_id,
        expanded_slice_ids=expanded_slice_ids,
        status=AgentTaskStatus.RUNNING,
    )


@router.post("/{task_id}/cancel")
async def cancel_agent_task(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, str]:
    task, _ = await _get_authorized_task(
        db, task_id, current_user, allow_creator_member=True, for_update=True
    )
    local_cancel = _cancel_events.get(task_id)
    result = await db.execute(
        update(AgentTask)
        .where(
            AgentTask.id == task.id,
            AgentTask.status.not_in(_TERMINAL_TASK_STATUSES),
        )
        .values(status=AgentTaskStatus.CANCELLED, completed_at=datetime.now(UTC))
    )
    if result.rowcount:
        await record_audit_event(
            db,
            action="agent_task.cancel",
            resource_type="agent_task",
            resource_id=task.id,
            actor=current_user,
            status="success",
            summary=f"取消 Agent 审计任务: {task.name or task.id}",
            details={"project_id": task.project_id},
            commit=False,
        )
    await db.commit()
    if result.rowcount and local_cancel is not None and _cancel_events.get(task_id) is local_cancel:
        request_task_cancel(task_id)
    return {"message": "任务已取消", "task_id": task_id}


@router.post("/{task_id}/control", response_model=TaskControlEventResponse)
async def create_agent_task_control(
    task_id: str,
    body: TaskControlRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> TaskControlEventResponse:
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permission=ProjectPermission.SCAN
    )
    action = body.action.strip().upper()
    if action not in VALID_CONTROL_ACTIONS:
        raise HTTPException(
            status_code=400,
            detail=f"无效的控制动作: {body.action} (允许: {', '.join(VALID_CONTROL_ACTIONS)})",
        )
    payload = {
        key: value
        for key, value in (
            ("directive", body.directive),
            ("engine", body.engine),
            ("reason", body.reason),
        )
        if value is not None
    }
    local_cancel = _cancel_events.get(task_id)
    event = await enqueue_control_event(
        db,
        task=task,
        actor=current_user,
        action=action,
        payload=payload or None,
    )
    if (
        event.action == "CANCEL"
        and local_cancel is not None
        and _cancel_events.get(task_id) is local_cancel
    ):
        request_task_cancel(task_id)
    return TaskControlEventResponse.model_validate(event)


@router.get("/{task_id}/control", response_model=list[TaskControlEventResponse])
async def list_agent_task_controls(
    task_id: str,
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[TaskControlEventResponse]:
    await _get_authorized_task(db, task_id, current_user, permission=ProjectPermission.VIEW)
    events = await list_control_events(db, task_id, limit=limit)
    return [TaskControlEventResponse.model_validate(ev) for ev in events]


@router.delete("/{task_id}")
async def delete_agent_task(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, str]:
    task, _ = await _get_authorized_task(db, task_id, current_user, allow_creator_member=True)
    request_task_cancel(task_id)
    await db.delete(task)
    await db.commit()
    return {"message": "任务已删除", "task_id": task_id}


@router.get("/{task_id}/findings", response_model=list[AgentFindingResponse])
async def list_agent_findings(
    task_id: str,
    severity: str | None = None,
    vulnerability_type: str | None = None,
    is_verified: bool | None = None,
    include_rejected: bool = False,
    include_suppressed: bool = True,
    verification_tier: str | None = None,
    critic_verdict: str | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[AgentFindingResponse]:
    task, _ = await _get_authorized_task(db, task_id, current_user)
    active_suppression_map = get_active_suppression_map(task.project_id)
    stmt = select(AgentFinding).where(AgentFinding.task_id == task_id)
    if not include_rejected and critic_verdict != CriticVerdict.REJECTED_FP:
        stmt = stmt.where(
            (AgentFinding.critic_verdict.is_(None))
            | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP)
        )
    if severity:
        stmt = stmt.where(func.lower(AgentFinding.severity) == severity.lower())
    if vulnerability_type:
        stmt = stmt.where(AgentFinding.vulnerability_type == vulnerability_type)
    if is_verified is not None:
        stmt = stmt.where(AgentFinding.is_verified == is_verified)
    if verification_tier:
        stmt = stmt.where(AgentFinding.verification_tier == verification_tier)
    if critic_verdict:
        stmt = stmt.where(AgentFinding.critic_verdict == critic_verdict)

    sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    stmt = stmt.order_by(sev_rank, AgentFinding.created_at.desc())
    if not include_suppressed and active_suppression_map:
        all_rows = (await db.execute(stmt)).scalars().all()
        filtered = [
            row
            for row in all_rows
            if compute_finding_fingerprint(row) not in active_suppression_map
        ]
        rows = filtered[skip : skip + limit]
    else:
        rows = (await db.execute(stmt.offset(skip).limit(limit))).scalars().all()
    annotations = await annotate_findings_with_fp_memory(
        db, task.project_id, rows, current_tree_hash=_task_tree_hash(task)
    )
    return [
        _serialize_finding(
            r,
            annotations.get(r.id),
            active_suppression_map=active_suppression_map,
        )
        for r in rows
    ]


@router.post("/{task_id}/findings/localize", response_model=FindingLocalizeResponse)
async def localize_agent_findings(
    task_id: str,
    body: FindingLocalizeRequest,
    http_request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> FindingLocalizeResponse:
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permission=ProjectPermission.TRIAGE
    )
    target_locale = (
        normalize_output_language(body.locale)
        or normalize_output_language(http_request.headers.get("accept-language"))
        or "zh-CN"
    )
    stmt = select(AgentFinding).where(AgentFinding.task_id == task_id)
    if body.finding_ids:
        stmt = stmt.where(AgentFinding.id.in_(body.finding_ids))
    sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    stmt = stmt.order_by(sev_rank, AgentFinding.created_at.desc())
    rows = list((await db.execute(stmt)).scalars().all())
    if not rows:
        return FindingLocalizeResponse(
            locale=target_locale,
            translated_count=0,
            skipped_count=0,
            findings=[],
        )

    user_bundle = await _load_user_config_bundle(async_session_factory, current_user.id)
    try:
        llm_service = LLMService(user_config=user_bundle)
        translated_count, skipped_count = await localize_findings_with_llm(
            rows, llm_service, target_locale=target_locale, force=body.force
        )
    except Exception as exc:
        logger.warning(
            "Failed to localize findings for task %s: %s",
            task_id,
            redact_secrets(str(exc)),
        )
        raise HTTPException(
            status_code=400,
            detail="漏洞本地化翻译失败，请检查模型配置或稍后重试",
        ) from None

    if translated_count > 0:
        await db.commit()
        for row in rows:
            await db.refresh(row)

    annotations = await annotate_findings_with_fp_memory(
        db, task.project_id, rows, current_tree_hash=_task_tree_hash(task)
    )
    return FindingLocalizeResponse(
        locale=target_locale,
        translated_count=translated_count,
        skipped_count=skipped_count,
        findings=[_serialize_finding(r, annotations.get(r.id)) for r in rows],
    )


@router.get("/{task_id}/findings/{finding_id}", response_model=AgentFindingResponse)
async def get_agent_finding(
    task_id: str,
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> AgentFindingResponse:
    task, _ = await _get_authorized_task(db, task_id, current_user)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail="发现不存在")
    annotations = await annotate_findings_with_fp_memory(
        db, task.project_id, [finding], current_tree_hash=_task_tree_hash(task)
    )
    return _serialize_finding(
        finding,
        annotations.get(finding.id),
        active_suppression_map=get_active_suppression_map(task.project_id),
    )


@router.patch("/{task_id}/findings/{finding_id}", response_model=AgentFindingResponse)
async def update_agent_finding(
    task_id: str,
    finding_id: str,
    body: FindingUpdateRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> AgentFindingResponse:
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permission=ProjectPermission.TRIAGE
    )
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail="发现不存在")
    if body.status not in _VALID_FINDING_STATUSES:
        raise HTTPException(status_code=400, detail=f"无效的状态: {body.status}")

    previous_status = finding.status
    finding.status = body.status
    ext_source = (
        (_clean_triage_text(body.external_source, max_len=64).lower() or None)
        if body.external_source
        else None
    )
    if body.status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED}:
        finding.is_verified = True
        if finding.verified_at is None:
            finding.verified_at = datetime.now(UTC)
        if body.verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED or (
            ext_source == "nornelle" and body.verification_tier is None
        ):
            finding.verification_tier = VerificationTier.TIER_A_LIVE_VERIFIED
            meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
            meta["verification_status"] = "live_confirmed"
            finding.finding_metadata = meta
            vr = (
                dict(finding.verification_result)
                if isinstance(finding.verification_result, dict)
                else {}
            )
            vr["verification_status"] = "live_confirmed"
            finding.verification_result = vr
        elif body.verification_tier is not None:
            finding.verification_tier = body.verification_tier
        if body.poc_code and body.poc_code.strip():
            finding.poc_code = redact_secrets(body.poc_code.strip())[:32000]
            finding.has_poc = True
        if body.poc_output and body.poc_output.strip():
            finding.poc_output = redact_secrets(body.poc_output.strip())[:32000]
    elif body.status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}:
        finding.is_verified = False

    note = body.note.strip() if body.note and body.note.strip() else None
    clean_triage_reason = (
        _clean_triage_text(body.triage_reason, max_len=200)
        if body.triage_reason is not None
        else None
    )
    clean_triage_note = (
        _clean_triage_text(body.triage_note, max_len=2000) if body.triage_note is not None else None
    )
    if clean_triage_reason is not None or clean_triage_note is not None:
        meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
        if clean_triage_reason is not None:
            meta["triage_reason"] = clean_triage_reason
        if clean_triage_note is not None:
            meta["triage_note"] = clean_triage_note
        finding.finding_metadata = meta

    has_external_meta = bool(
        ext_source
        or (body.verifypack_id and body.verifypack_id.strip())
        or (body.verifypack_summary and body.verifypack_summary.strip())
    )
    if has_external_meta:
        meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
        meta["external_verification"] = {
            "source": ext_source or "external",
            "verifypack_id": _clean_triage_text(body.verifypack_id or "", max_len=128) or None,
            "summary": _clean_triage_text(
                redact_secrets(body.verifypack_summary or ""), max_len=2000
            )
            or None,
            "verdict": body.status,
            "verification_tier": finding.verification_tier,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        finding.finding_metadata = meta

    project_id = task.project_id
    applied_rule: dict[str, Any] | None = None
    if body.apply_to_project_baseline and body.status in VALID_SUPPRESSION_STATUSES:
        normalized = normalize_agent_finding(finding)
        reason = (
            body.suppression_reason
            if body.suppression_reason is not None
            else (clean_triage_note or note or clean_triage_reason or "")
        )
        try:
            applied_rule = upsert_suppression(
                project_id,
                fingerprint=normalized["fingerprint"],
                status=body.status,
                reason=reason,
                expires_at=body.suppression_expires_at,
                created_by=current_user.id,
                finding_title=normalized["title"],
                file_path=normalized["file_path"],
                rule_type=str(normalized.get("category") or ""),
                issue_domain=normalized["issue_domain"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)[:200]) from None
        meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
        meta["suppression"] = {"active": True, **applied_rule}
        finding.finding_metadata = meta

    tree_hash = _task_tree_hash(task)
    triage_verdict: str | None = None
    if body.status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED}:
        triage_verdict = "confirmed"
    elif body.status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}:
        triage_verdict = "false_positive"

    if triage_verdict is not None:
        mem_note = (
            clean_triage_note
            if clean_triage_note is not None
            else _clean_triage_text(note or "", max_len=2000)
        )
        try:
            await asyncio.to_thread(
                ProjectSecurityMemory().record_triage_feedback,
                project_id,
                _finding_row_to_dict(finding),
                triage_verdict,
                triage_reason=clean_triage_reason or "",
                note=mem_note,
            )
        except Exception as exc:
            logger.warning(
                "Non-fatal triage memory write failure for project %s finding %s: %s",
                project_id,
                finding.id,
                redact_secrets(str(exc)),
            )

    if body.status != previous_status or note or body.remember_fp:
        fp_fields = build_fp_memory_fields(
            finding_item=finding,
            to_status=finding.status,
            remember_fp=body.remember_fp,
            memory_days=body.memory_days,
            tree_hash=tree_hash,
        )
        db.add(
            FindingReview(
                finding_kind="agent_finding",
                finding_id=finding.id,
                task_id=task_id,
                project_id=project_id,
                reviewer_id=current_user.id,
                from_status=previous_status,
                to_status=finding.status,
                note=note,
                **fp_fields,
            )
        )
        await record_audit_event(
            db,
            action="finding.review",
            resource_type="agent_finding",
            resource_id=finding.id,
            actor=current_user,
            status="success",
            summary=f"复核发现 {finding.id}: {previous_status} -> {finding.status}",
            details={
                "task_id": task_id,
                "project_id": project_id,
                "from_status": previous_status,
                "to_status": finding.status,
                "has_note": bool(note),
                "memory_enabled": fp_fields["memory_enabled"],
                "applied_to_project_baseline": applied_rule is not None,
            },
            commit=False,
        )

    await db.flush()
    all_findings = (
        (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id)))
        .scalars()
        .all()
    )
    task.false_positive_count = sum(
        1
        for f in all_findings
        if f.status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}
        or f.critic_verdict == CriticVerdict.REJECTED_FP
    )
    task.verified_count = sum(
        1 for f in all_findings if f.is_verified and f.critic_verdict != CriticVerdict.REJECTED_FP
    )
    await db.commit()
    await db.refresh(finding)
    if has_external_meta:
        nornelle_stream_hub.record_verifypack_writeback(
            project_id=project_id,
            task_id=task_id,
            finding_id=finding.id,
            status=finding.status,
            promoted_tier=finding.verification_tier,
            external_source=ext_source or "external",
        )
    publish_nornelle_event_sync_or_async(
        project_id,
        "finding_feedback",
        {
            "task_id": task_id,
            "finding_id": finding.id,
            "status": finding.status,
            "verification_tier": finding.verification_tier,
            "external_source": ext_source,
        },
    )
    if (
        body.trigger_patch_verify
        and body.status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED}
        and (finding.fix_code or "").strip()
    ):
        background_tasks.add_task(
            _background_verify_finding_patch, task_id, finding.id, current_user.id
        )
    annotations = await annotate_findings_with_fp_memory(
        db, project_id, [finding], current_tree_hash=tree_hash
    )
    return _serialize_finding(
        finding,
        annotations.get(finding.id),
        active_suppression_map=get_active_suppression_map(project_id),
    )


@router.post(
    "/{task_id}/findings/{finding_id}/blind-reproduce",
    response_model=BlindReproduceResponse,
)
async def blind_reproduce_agent_finding(
    task_id: str,
    finding_id: str,
    body: BlindReproduceRequest | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> BlindReproduceResponse:
    """Run zero-source blind live reproduction for a single finding (with optional config overrides)."""
    task, project = await _get_authorized_task(db, task_id, current_user, allow_creator_member=True)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail="发现不存在")

    stored_raw = (
        task.agent_config.get("live_verification") if isinstance(task.agent_config, dict) else None
    )
    try:
        base_cfg = (
            deserialize_live_verification_from_storage(stored_raw)
            if stored_raw is not None
            else LiveVerificationConfig(mode="disabled")
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"无效的实境验证配置: {exc}") from exc

    merged_data = base_cfg.model_dump()
    if body is not None:
        _require_private_staging_allowed(body.allow_private_staging, current_user)
        overrides = body.model_dump(exclude_none=True)
        # Never forward stored staging/role credentials to a different override staging_url.
        staging_url_changed = "staging_url" in overrides and (
            overrides["staging_url"] or ""
        ).strip().rstrip("/") != (base_cfg.staging_url or "").strip().rstrip("/")
        if staging_url_changed and "staging_credentials" not in overrides:
            merged_data["staging_credentials"] = None
        if staging_url_changed and "role_credentials" not in overrides:
            merged_data["role_credentials"] = None
        merged_data.update(overrides)

    try:
        effective_cfg = LiveVerificationConfig.model_validate(merged_data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"实境验证参数校验失败: {exc}") from exc

    if effective_cfg.mode == "external_staging":
        _require_private_staging_allowed(effective_cfg.allow_private_staging, current_user)

    if effective_cfg.mode == "disabled":
        raise HTTPException(
            status_code=400,
            detail="请指定复现模式 (managed_stack 或 external_staging) 或在任务中启用实境验证",
        )

    user_bundle = await _load_user_config_bundle(async_session_factory, current_user.id)
    llm_cfg = user_bundle.get("llmConfig") or {}
    other_cfg = user_bundle.get("otherConfig") or {}
    llm_service = LLMService(user_config=user_bundle)

    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    task_role_models = (
        _decrypt_role_models(plan.get("role_models"))
        if isinstance(plan.get("role_models"), dict)
        else None
    )
    user_role_models = (
        llm_cfg.get("roleModels") if isinstance(llm_cfg.get("roleModels"), dict) else None
    )
    role_routing = (
        llm_cfg.get("roleRouting") if isinstance(llm_cfg.get("roleRouting"), dict) else {}
    )
    merged_roles = merge_role_models(user_role_models, task_role_models)
    repro_llm = (
        build_role_llm_service(
            llm_service,
            "reproducer",
            role_models=merged_roles or None,
            legacy_role_routing=role_routing,
        )
        or llm_service
    )

    output_language = normalize_output_language(
        plan.get("output_language") or other_cfg.get("outputLanguage")
    )

    workspace_id: str | None = None
    project_root: Path | None = None
    needs_workspace = effective_cfg.mode == "managed_stack" or effective_cfg.enable_enrichment_retry
    try:
        if needs_workspace:
            workspace_id = f"repro-{uuid4().hex[:12]}"
            is_admin = is_system_admin(current_user)
            ssh_private_key = None
            if project.repository_type == "gitblit" and GitSSHOperations.is_ssh_url(
                project.repository_url or ""
            ):
                ssh_private_key = decrypt_sensitive_data(other_cfg.get("sshPrivateKey", ""))
            try:
                loaded = await _get_project_root(
                    project,
                    task_id,
                    branch_name=task.branch_name,
                    github_token=repository_token("github", other_cfg, is_superuser=is_admin),
                    gitlab_token=repository_token("gitlab", other_cfg, is_superuser=is_admin),
                    gitea_token=repository_token("gitea", other_cfg, is_superuser=is_admin),
                    bitbucket_token=repository_token("bitbucket", other_cfg, is_superuser=is_admin),
                    gitblit_token=repository_token("gitblit", other_cfg, is_superuser=is_admin),
                    ssh_private_key=ssh_private_key,
                    workspace_id=workspace_id,
                )
                project_root = Path(loaded[0] if isinstance(loaded, tuple) else loaded)
            except Exception as exc:
                if effective_cfg.mode == "managed_stack":
                    logger.warning(
                        "Workspace unavailable for managed_stack blind-reproduce on task %s: %s",
                        task_id,
                        redact_secrets(str(exc)),
                    )
                project_root = None

        repro_result = await run_single_finding_blind_reproduction(
            finding,
            config=effective_cfg,
            llm_service=repro_llm,
            task_id=task_id,
            project_root=project_root,
            output_language=output_language,
        )
    finally:
        if workspace_id is not None:
            cleanup_workspace(workspace_id)

    apply_blind_repro_to_finding_row(finding, repro_result)
    await db.flush()

    all_findings = (
        (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id)))
        .scalars()
        .all()
    )
    active_findings = [f for f in all_findings if f.critic_verdict != CriticVerdict.REJECTED_FP]
    task.verified_count = sum(1 for f in active_findings if f.is_verified)
    repo_stats = dict(task.repo_stats or {})
    telemetry = (
        dict(repo_stats.get("stage_telemetry"))
        if isinstance(repo_stats.get("stage_telemetry"), dict)
        else {}
    )
    existing_vb = (
        dict(telemetry.get("verification_breakdown"))
        if isinstance(telemetry.get("verification_breakdown"), dict)
        else {}
    )
    telemetry["verification_breakdown"] = {
        **existing_vb,
        **compute_verification_breakdown(active_findings),
    }
    repo_stats["stage_telemetry"] = telemetry
    task.repo_stats = repo_stats

    await record_audit_event(
        db,
        action="finding.blind_reproduce",
        resource_type="agent_finding",
        resource_id=finding.id,
        actor=current_user,
        status="success",
        summary=f"实境盲测复现发现 {finding.id}: {repro_result.verdict}",
        details={
            "task_id": task_id,
            "project_id": task.project_id,
            "mode": effective_cfg.mode,
            "verdict": repro_result.verdict,
            "verification_tier": finding.verification_tier,
            "attempts": repro_result.attempts,
            "enrichment_used": repro_result.enrichment_used,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(finding)
    annotations = await annotate_findings_with_fp_memory(
        db, task.project_id, [finding], current_tree_hash=_task_tree_hash(task)
    )
    serialized = _serialize_finding(finding, annotations.get(finding.id))
    return BlindReproduceResponse(
        task_id=task_id,
        finding_id=finding.id,
        verdict=repro_result.verdict,
        verification_tier=serialized.verification_tier,
        status=serialized.status,
        is_verified=serialized.is_verified,
        framework_caveat=serialized.framework_caveat,
        blind_repro=serialized.blind_repro or repro_result.to_public_dict(),
        finding=serialized,
    )


def _apply_patch_verification_outcome(finding: AgentFinding, outcome_dict: dict[str, Any]) -> None:
    meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
    meta["patch_verification"] = outcome_dict
    patch_status = str(outcome_dict.get("patch_status") or "").strip()
    if patch_status:
        meta["patch_status"] = patch_status
    patch_summary = outcome_dict.get("summary_excerpt")
    if isinstance(patch_summary, str) and patch_summary.strip():
        meta["patch_summary"] = patch_summary.strip()
    meta["patch_repaired"] = bool(outcome_dict.get("repaired", False))
    applied_diff_sha256 = outcome_dict.get("applied_diff_sha256")
    if isinstance(applied_diff_sha256, str) and applied_diff_sha256.strip():
        meta["applied_diff_sha256"] = applied_diff_sha256.strip()
    finding.finding_metadata = meta
    vr = dict(finding.verification_result) if isinstance(finding.verification_result, dict) else {}
    vr["patch_verification"] = outcome_dict
    finding.verification_result = vr


async def _background_verify_finding_patch(task_id: str, finding_id: str, user_id: str) -> None:
    workspace_id = f"patch-{uuid4().hex[:12]}"
    try:
        async with async_session_factory() as db:
            task = await db.get(AgentTask, task_id)
            if task is None:
                return
            project = await db.get(Project, task.project_id)
            finding = await db.get(AgentFinding, finding_id)
            user = await db.get(User, user_id)
            if (
                project is None
                or finding is None
                or finding.task_id != task_id
                or user is None
                or not (finding.fix_code or "").strip()
            ):
                return
            project_id = task.project_id
            finding_dict = _finding_row_to_dict(finding)
            project_root = await _stage_task_workspace(project, task, user, workspace_id)
        outcome = await asyncio.to_thread(
            verify_single_finding_patch,
            finding_dict,
            project_root,
            test_command=None,
            timeout_seconds=120,
        )
        outcome_dict = outcome.to_dict()
        async with async_session_factory() as db:
            task = await db.get(AgentTask, task_id)
            finding = await db.get(AgentFinding, finding_id)
            user = await db.get(User, user_id)
            if task is None or finding is None or finding.task_id != task_id or user is None:
                return
            _apply_patch_verification_outcome(finding, outcome_dict)
            await record_audit_event(
                db,
                action="finding.verify_patch",
                resource_type="agent_finding",
                resource_id=finding.id,
                actor=user,
                status="success",
                summary=f"补丁验证 {finding.id}: {outcome_dict['patch_status']}",
                details={
                    "task_id": task_id,
                    "project_id": project_id,
                    "patch_status": outcome_dict["patch_status"],
                    "tests_passed": outcome_dict["tests_passed"],
                    "background": True,
                },
                commit=False,
            )
            await db.commit()
        publish_nornelle_event_sync_or_async(
            project_id,
            "patch_verification_completed",
            {
                "task_id": task_id,
                "finding_id": finding_id,
                "patch_status": outcome_dict.get("patch_status"),
                "tests_passed": outcome_dict.get("tests_passed"),
            },
        )
    except Exception as exc:
        logger.warning(
            "Background patch verification failed for task %s finding %s: %s",
            task_id,
            finding_id,
            redact_secrets(str(exc)),
        )
    finally:
        cleanup_workspace(workspace_id)


@router.post("/{task_id}/findings/{finding_id}/verify-patch")
async def verify_agent_finding_patch(
    task_id: str,
    finding_id: str,
    body: VerifyPatchRequest | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Verify a finding's fix_diff in an isolated workspace copy and persist the outcome."""
    task, project = await _get_authorized_task(db, task_id, current_user, allow_creator_member=True)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail="发现不存在")

    finding_dict = _finding_row_to_dict(finding)
    timeout_seconds = body.timeout_seconds if body is not None else 120
    test_command = body.test_command if body is not None else None

    workspace_id = f"patch-{uuid4().hex[:12]}"
    try:
        try:
            project_root = await _stage_task_workspace(project, task, current_user, workspace_id)
        except Exception as exc:
            raise HTTPException(
                status_code=400,
                detail=redact_secrets(f"无法加载任务工作区: {exc}"),
            ) from exc
        outcome = await asyncio.to_thread(
            verify_single_finding_patch,
            finding_dict,
            project_root,
            test_command=test_command,
            timeout_seconds=timeout_seconds,
        )
    finally:
        cleanup_workspace(workspace_id)

    outcome_dict = outcome.to_dict()
    _apply_patch_verification_outcome(finding, outcome_dict)

    await record_audit_event(
        db,
        action="finding.verify_patch",
        resource_type="agent_finding",
        resource_id=finding.id,
        actor=current_user,
        status="success",
        summary=f"补丁验证 {finding.id}: {outcome_dict['patch_status']}",
        details={
            "task_id": task_id,
            "project_id": task.project_id,
            "patch_status": outcome_dict["patch_status"],
            "tests_passed": outcome_dict["tests_passed"],
        },
        commit=False,
    )
    await db.commit()
    return outcome_dict


@router.post("/{task_id}/chains/{chain_id}/verify-live")
async def verify_composite_chain_live(
    task_id: str,
    chain_id: str,
    body: ChainVerifyLiveRequest | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Run live state-threaded verification for a composed attack chain."""
    task, project = await _get_authorized_task(db, task_id, current_user, allow_creator_member=True)

    summary_map = (
        dict(task.attack_surface_summary) if isinstance(task.attack_surface_summary, dict) else {}
    )
    repo_stats_map = dict(task.repo_stats) if isinstance(task.repo_stats, dict) else {}
    source_chains = summary_map.get("composed_attack_chains")
    if not isinstance(source_chains, list):
        source_chains = repo_stats_map.get("composed_attack_chains")
    if not isinstance(source_chains, list):
        raise HTTPException(status_code=404, detail="组合攻击链不存在")

    target_idx = next(
        (
            idx
            for idx, item in enumerate(source_chains)
            if isinstance(item, dict) and str(item.get("chain_id") or "") == chain_id
        ),
        None,
    )
    if target_idx is None:
        raise HTTPException(status_code=404, detail="组合攻击链不存在")
    chain = source_chains[target_idx]

    stored_raw = (
        task.agent_config.get("live_verification") if isinstance(task.agent_config, dict) else None
    )
    try:
        base_cfg = (
            deserialize_live_verification_from_storage(stored_raw)
            if stored_raw is not None
            else LiveVerificationConfig(mode="disabled")
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"无效的实境验证配置: {exc}") from exc

    merged_data = base_cfg.model_dump()
    max_steps = 5
    if body is not None:
        _require_private_staging_allowed(body.allow_private_staging, current_user)
        max_steps = body.max_steps
        overrides = body.model_dump(exclude_none=True, exclude={"max_steps"})
        if "staging_url" in overrides and (overrides["staging_url"] or "").strip().rstrip("/") != (
            base_cfg.staging_url or ""
        ).strip().rstrip("/"):
            merged_data["staging_credentials"] = None
            merged_data["role_credentials"] = None
        merged_data.update(overrides)

    try:
        effective_cfg = LiveVerificationConfig.model_validate(merged_data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"实境验证参数校验失败: {exc}") from exc
    if effective_cfg.mode == "external_staging":
        _require_private_staging_allowed(effective_cfg.allow_private_staging, current_user)
    if effective_cfg.mode == "disabled":
        raise HTTPException(
            status_code=400,
            detail="请指定验证模式 (managed_stack 或 external_staging) 或在任务中启用实境验证",
        )

    rows = (
        (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id)))
        .scalars()
        .all()
    )
    findings_by_id: dict[str, dict[str, Any]] = {}
    for row in rows:
        item = _finding_row_to_dict(row)
        findings_by_id[row.id] = item
        cand_id = item.get("candidate_id")
        if isinstance(cand_id, str) and cand_id:
            findings_by_id[cand_id] = item

    if effective_cfg.mode == "external_staging":
        try:
            transport = ExternalStagingHttpTransport(
                effective_cfg.staging_url or "",
                allow_private_staging=effective_cfg.allow_private_staging,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail=redact_secrets(f"无效的外部验证目标: {exc}")
            ) from exc
        async with transport:
            ext_sessions: Any = None
            if effective_cfg.role_credentials:
                try:
                    adapter = LoopBoundStackAdapter(transport, asyncio.get_running_loop())
                    ext_sessions = await asyncio.to_thread(
                        provision_multirole_sessions,
                        adapter,
                        None,
                        None,
                        seed_accounts=False,
                        role_credentials=effective_cfg.role_credentials,
                    )
                except Exception as exc:
                    logger.warning(
                        "Role credential provisioning unavailable for chain %s on task %s: %s",
                        chain_id,
                        task_id,
                        redact_secrets(str(exc)),
                    )
                    ext_sessions = None
            updated_chain = await run_composite_chain_live_verification(
                chain,
                findings_by_id,
                transport,
                sessions=ext_sessions,
                max_steps=max_steps,
            )
    else:
        workspace_id = f"chain-{uuid4().hex[:12]}"
        framework_truth = summary_map.get("framework_truth")
        stack = None
        try:
            try:
                project_root = await _stage_task_workspace(
                    project, task, current_user, workspace_id
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=400, detail=redact_secrets(f"无法加载任务工作区: {exc}")
                ) from exc
            blueprint = await asyncio.to_thread(
                detect_stack_blueprint, project_root, framework_truth=framework_truth
            )
            if blueprint is None:
                raise HTTPException(status_code=400, detail="未检测到可启动的应用运行栈蓝图")
            stack = ManagedLiveStack(
                blueprint,
                project_root,
                task_id=task.id,
                allow_dependency_cache=effective_cfg.allow_dependency_cache,
                framework_truth=framework_truth,
            )
            try:
                await stack.start()
            except Exception as exc:
                raise HTTPException(
                    status_code=400,
                    detail=redact_secrets(f"运行栈启动失败: {exc}"),
                ) from exc
            transport = ManagedStackHttpTransport(stack)
            sessions: Any = None
            try:
                route_matrix = await asyncio.to_thread(extract_route_matrix, project_root)
                sessions = await asyncio.to_thread(
                    provision_multirole_sessions,
                    stack,
                    framework_truth,
                    route_matrix,
                    project_root=project_root,
                    role_credentials=effective_cfg.role_credentials,
                )
            except Exception as exc:
                logger.warning(
                    "Session provisioning unavailable for chain %s on task %s: %s",
                    chain_id,
                    task_id,
                    redact_secrets(str(exc)),
                )
                sessions = None
            updated_chain = await run_composite_chain_live_verification(
                chain,
                findings_by_id,
                transport,
                sessions=sessions,
                max_steps=max_steps,
            )
        finally:
            if stack is not None:
                await stack.close()
            cleanup_workspace(workspace_id)

    sanitized_chain = redact_blind_repro_payload(updated_chain)
    next_chains = list(source_chains)
    next_chains[target_idx] = sanitized_chain
    summary_map["composed_attack_chains"] = next_chains
    task.attack_surface_summary = summary_map
    if isinstance(repo_stats_map.get("composed_attack_chains"), list):
        repo_chains = list(repo_stats_map["composed_attack_chains"])
        for idx, item in enumerate(repo_chains):
            if isinstance(item, dict) and str(item.get("chain_id") or "") == chain_id:
                repo_chains[idx] = sanitized_chain
                break
        repo_stats_map["composed_attack_chains"] = repo_chains
        task.repo_stats = repo_stats_map

    await record_audit_event(
        db,
        action="chain.verify_live",
        resource_type="agent_task",
        resource_id=task.id,
        actor=current_user,
        status="success",
        summary=f"组合攻击链实境验证 {chain_id}: {sanitized_chain.get('verification_status')}",
        details={
            "task_id": task_id,
            "project_id": task.project_id,
            "chain_id": chain_id,
            "mode": effective_cfg.mode,
            "live_verified": bool(sanitized_chain.get("live_verified")),
        },
        commit=False,
    )
    await db.commit()
    return sanitized_chain


@router.post("/{task_id}/findings/{finding_id}/distill-rule")
async def distill_agent_finding_rule(
    task_id: str,
    finding_id: str,
    body: DistillRuleRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Distill a human-triaged finding into an isolated private-pack YAML rule."""
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permission=ProjectPermission.TRIAGE
    )
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail="发现不存在")
    try:
        result = await asyncio.to_thread(
            distill_finding_to_private_pack,
            _finding_row_to_dict(finding),
            verdict=body.verdict,
            triage_reason=body.triage_reason,
            repo_root=_REPO_ROOT,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=redact_secrets(str(exc))) from exc

    await record_audit_event(
        db,
        action="finding.distill_rule",
        resource_type="agent_finding",
        resource_id=finding.id,
        actor=current_user,
        status="success",
        summary=f"沉淀私有规则 {result.get('rule_id')} ({body.verdict})",
        details={
            "task_id": task_id,
            "project_id": task.project_id,
            "verdict": body.verdict,
            "rule_id": result.get("rule_id"),
            "rule_kind": result.get("rule_kind"),
        },
        commit=False,
    )
    await db.commit()
    return result


@router.get("/{task_id}/security-memory")
async def get_task_security_memory(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Return project-level HITL triage security memory entries and stats."""
    task, _ = await _get_authorized_task(
        db, task_id, current_user, permission=ProjectPermission.VIEW
    )
    mem = ProjectSecurityMemory()
    items = await asyncio.to_thread(mem.list_project_triage_memories, task.project_id)
    stats = await asyncio.to_thread(mem.get_project_memory_stats, task.project_id)
    return {
        "project_id": task.project_id,
        "items": items,
        "stats": stats,
    }


@router.get("/{task_id}/findings/{finding_id}/reviews", response_model=list[FindingReviewResponse])
async def list_agent_finding_reviews(
    task_id: str,
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[FindingReviewResponse]:
    await _get_authorized_task(db, task_id, current_user, permission=ProjectPermission.VIEW)
    finding = await db.get(AgentFinding, finding_id)
    if finding is None or finding.task_id != task_id:
        raise HTTPException(status_code=404, detail="发现不存在")
    rows = (
        await db.execute(
            select(FindingReview, User.full_name, User.email)
            .outerjoin(User, FindingReview.reviewer_id == User.id)
            .where(
                FindingReview.finding_kind == "agent_finding",
                FindingReview.finding_id == finding_id,
                FindingReview.task_id == task_id,
            )
            .order_by(FindingReview.created_at.asc(), FindingReview.id.asc())
        )
    ).all()
    return [
        FindingReviewResponse(
            id=review.id,
            finding_kind=review.finding_kind,
            finding_id=review.finding_id,
            task_id=review.task_id,
            project_id=review.project_id,
            reviewer_id=review.reviewer_id,
            reviewer_name=full_name or email,
            from_status=review.from_status,
            to_status=review.to_status,
            note=review.note,
            created_at=review.created_at,
        )
        for review, full_name, email in rows
    ]


@router.get("/{task_id}/slices", response_model=list[AuditSliceResponse])
async def list_agent_slices(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    await _get_authorized_task(db, task_id, current_user)
    status_rank = case(
        (AuditSlice.status == "running", 1),
        (AuditSlice.status == "completed", 2),
        (AuditSlice.status == "pending", 3),
        (AuditSlice.status == "failed", 4),
        (AuditSlice.status == "skipped_budget", 5),
        (AuditSlice.status == "skipped_scope", 6),
        else_=7,
    )
    prio_rank = case(
        (AuditSlice.priority == "P0", 1),
        (AuditSlice.priority == "P1", 2),
        (AuditSlice.priority == "P2", 3),
        else_=4,
    )
    rows = (
        (
            await db.execute(
                select(AuditSlice)
                .where(AuditSlice.task_id == task_id)
                .order_by(status_rank, prio_rank, AuditSlice.created_at.asc())
            )
        )
        .scalars()
        .all()
    )
    return rows


@router.get("/{task_id}/signals", response_model=list[AuditSastSignalResponse])
async def list_agent_signals(
    task_id: str,
    tool_name: str | None = None,
    triage_status: str | None = None,
    severity: str | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    await _get_authorized_task(db, task_id, current_user)
    stmt = select(AuditSastSignal).where(AuditSastSignal.task_id == task_id)
    if tool_name:
        stmt = stmt.where(AuditSastSignal.tool_name == tool_name)
    if triage_status:
        stmt = stmt.where(AuditSastSignal.triage_status == triage_status)
    if severity:
        stmt = stmt.where(func.lower(AuditSastSignal.severity) == severity.lower())
    stmt = stmt.order_by(AuditSastSignal.created_at.asc()).offset(skip).limit(limit)
    return (await db.execute(stmt)).scalars().all()


@router.get("/{task_id}/blackboard", response_model=list[AuditBlackboardNoteResponse])
async def list_agent_blackboard(
    task_id: str,
    note_type: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    await _get_authorized_task(db, task_id, current_user)
    stmt = select(AuditBlackboardNote).where(AuditBlackboardNote.task_id == task_id)
    if note_type:
        stmt = stmt.where(AuditBlackboardNote.note_type == note_type)
    stmt = stmt.order_by(AuditBlackboardNote.created_at.asc())
    return (await db.execute(stmt)).scalars().all()


@router.get("/{task_id}/tree", response_model=AgentTreeResponse)
@router.get("/{task_id}/agent-tree", response_model=AgentTreeResponse)
async def get_agent_tree(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> AgentTreeResponse:
    await _get_authorized_task(db, task_id, current_user)
    rows = (
        (
            await db.execute(
                select(AgentTreeNode)
                .where(AgentTreeNode.task_id == task_id)
                .order_by(AgentTreeNode.depth.asc(), AgentTreeNode.created_at.asc())
            )
        )
        .scalars()
        .all()
    )
    return _build_tree_response(task_id, rows)


@router.get("/{task_id}/events/list", response_model=list[AgentEventResponse])
async def list_agent_events(
    task_id: str,
    response: Response,
    after_sequence: int = Query(0, ge=0),
    before_sequence: int | None = Query(None, ge=1),
    limit: int = Query(500, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[AgentEventResponse]:
    await _get_authorized_task(db, task_id, current_user)
    task_events = AgentEvent.task_id == task_id
    total = await db.scalar(select(func.count()).select_from(AgentEvent).where(task_events))
    response.headers["X-Total-Count"] = str(total)
    history = select(AgentEvent).where(task_events)
    if before_sequence is not None and after_sequence == 0:
        page = history.where(AgentEvent.sequence < before_sequence).order_by(
            AgentEvent.sequence.desc(), AgentEvent.id.desc()
        )
        rows = (await db.scalars(page.limit(limit))).all()
        return [_serialize_event(row) for row in reversed(rows)]

    page = history.where(AgentEvent.sequence > after_sequence).order_by(AgentEvent.sequence.asc())
    return [_serialize_event(row) for row in await db.scalars(page.limit(limit))]


@router.get("/{task_id}/events/export")
async def export_agent_events(
    task_id: str,
    format: Literal["json", "markdown"] = Query("json"),
    agent_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> StreamingResponse:
    task, _ = await _get_authorized_task(db, task_id, current_user)
    extension, media_type = (
        ("json", "application/json") if format == "json" else ("md", "text/markdown")
    )
    filename = f"deepaudit-activity-log-{quote(task.id[:8], safe='')}.{extension}"
    return StreamingResponse(
        stream_activity_log(db, task, format, agent_id),
        media_type=f"{media_type}; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


async def _replay_event_history(
    history: Select[tuple[AgentEvent]],
    end_seq: int,
    end_id: str,
) -> AsyncIterator[AgentEvent]:
    # Sequence is not unique for legacy rows. Use the id to break ties across pages.
    event_key = tuple_(AgentEvent.sequence, AgentEvent.id)
    page_query = (
        history.where(event_key <= (end_seq, end_id))
        .order_by(AgentEvent.sequence, AgentEvent.id)
        .limit(_EVENT_REPLAY_BATCH_SIZE)
    )
    query = page_query
    while True:
        async with async_session_factory() as db:
            page = (await db.scalars(query)).all()
        for event in page:
            yield event
        if len(page) < _EVENT_REPLAY_BATCH_SIZE or page[-1].id == end_id:
            return
        last = page[-1]
        query = page_query.where(event_key > (last.sequence, last.id))


@router.get("/{task_id}/events")
@router.get("/{task_id}/stream")
async def stream_agent_events(
    task_id: str,
    after_sequence: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> StreamingResponse:
    # Authentication also uses get_db. Release that same connection before streaming.
    async with db:
        await _get_authorized_task(db, task_id, current_user)

    async def event_generator():
        # Subscribe first so events emitted during the journal read are queued for delivery.
        bus = get_task_bus(task_id)
        queue = bus.subscribe() if bus else None
        try:
            history = select(AgentEvent).where(
                AgentEvent.task_id == task_id, AgentEvent.sequence > after_sequence
            )
            # Read status and the replay boundary in one snapshot. Newer events come from the queue.
            latest = (
                history.with_only_columns(AgentEvent.sequence, AgentEvent.id)
                .order_by(AgentEvent.sequence.desc(), AgentEvent.id.desc())
                .limit(1)
                .subquery()
            )
            async with async_session_factory() as replay:
                snapshot = (
                    await replay.execute(
                        select(AgentTask.status, latest.c.sequence, latest.c.id)
                        .outerjoin_from(AgentTask, latest, true())
                        .where(AgentTask.id == task_id)
                    )
                ).one_or_none()
            if snapshot is None:
                return
            initial_status, end_seq, end_id = snapshot
            last_seq = after_sequence
            if end_seq is not None:
                async for event in _replay_event_history(history, end_seq, end_id):
                    last_seq = event.sequence
                    terminal = event.event_type in _TERMINAL_EVENTS
                    if terminal and (
                        initial_status not in _TERMINAL_TASK_STATUSES or event.id != end_id
                    ):
                        continue
                    data = _serialize_event(event).model_dump_json()
                    yield f"id: {last_seq}\nevent: {event.event_type}\ndata: {data}\n\n"
                    if terminal:
                        return
            if initial_status in _TERMINAL_TASK_STATUSES:
                end_frame = {
                    "id": f"{task_id}-end",
                    "task_id": task_id,
                    "event_type": "task_end",
                    "type": "task_end",
                    "status": initial_status,
                    "sequence": last_seq,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
                yield f"event: task_end\ndata: {json.dumps(end_frame, ensure_ascii=False)}\n\n"
                return
            if queue is None:
                return
            while True:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=15.0)
                except TimeoutError:
                    hb = {
                        "event_type": "heartbeat",
                        "type": "heartbeat",
                        "task_id": task_id,
                        "timestamp": datetime.now(UTC).isoformat(),
                    }
                    yield f"event: heartbeat\ndata: {json.dumps(hb)}\n\n"
                    if get_task_bus(task_id) is None:
                        return
                    continue

                if ev.sequence and ev.sequence <= last_seq:
                    continue
                frame = runtime_event_to_sse_dict(ev)
                last_seq = max(last_seq, int(frame.get("sequence") or 0))
                yield (
                    f"id: {last_seq}\n"
                    f"event: {frame['event_type']}\n"
                    f"data: {json.dumps(frame, ensure_ascii=False)}\n\n"
                )
                if frame["event_type"] in _TERMINAL_EVENTS:
                    return
        finally:
            if queue is not None:
                bus.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/{task_id}/summary", response_model=TaskSummaryResponse)
async def get_agent_task_summary(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> TaskSummaryResponse:
    task, _ = await _get_authorized_task(db, task_id, current_user)
    findings = (
        (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id)))
        .scalars()
        .all()
    )
    active = [f for f in findings if f.critic_verdict != CriticVerdict.REJECTED_FP]

    vuln_types: dict[str, dict[str, int]] = {}
    for f in active:
        bucket = vuln_types.setdefault(f.vulnerability_type, {"total": 0, "verified": 0})
        bucket["total"] += 1
        if f.is_verified:
            bucket["verified"] += 1

    duration = (
        (task.completed_at - task.started_at).total_seconds()
        if task.completed_at and task.started_at
        else None
    )
    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    domain_hotspots = extract_domain_hotspots(task)
    return TaskSummaryResponse(
        task_id=task.id,
        status=task.status,
        audit_domain=normalize_audit_domain(plan.get("audit_domain")),
        progress_percentage=task.progress_percentage,
        security_score=float(task.security_score or 0.0),
        quality_score=float(task.quality_score or 0.0),
        statistics={
            "total_files": task.total_files or 0,
            "indexed_files": task.indexed_files or 0,
            "analyzed_files": task.analyzed_files or 0,
            "files_with_findings": task.files_with_findings or 0,
            "total_chunks": task.total_chunks or 0,
            "findings_count": len(active),
            "verified_count": sum(1 for f in active if f.is_verified),
            "false_positive_count": task.false_positive_count or 0,
        },
        severity_distribution={
            "critical": sum(1 for f in active if (f.severity or "").lower() == "critical"),
            "high": sum(1 for f in active if (f.severity or "").lower() == "high"),
            "medium": sum(1 for f in active if (f.severity or "").lower() == "medium"),
            "low": sum(1 for f in active if (f.severity or "").lower() == "low"),
        },
        vulnerability_types=vuln_types,
        duration_seconds=duration,
        quality_hotspots=domain_hotspots.get("quality_hotspots"),
        performance_hotspots=domain_hotspots.get("performance_hotspots"),
    )


@router.get("/{task_id}/checkpoints", response_model=list[CheckpointResponse])
async def list_agent_checkpoints(
    task_id: str,
    agent_id: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> list[CheckpointResponse]:
    await _get_authorized_task(db, task_id, current_user)
    stmt = (
        select(AgentCheckpoint)
        .options(defer(AgentCheckpoint.state_data), defer(AgentCheckpoint.checkpoint_metadata))
        .where(AgentCheckpoint.task_id == task_id)
    )
    if agent_id:
        stmt = stmt.where(AgentCheckpoint.agent_id == agent_id)
    stmt = stmt.order_by(AgentCheckpoint.created_at.desc(), AgentCheckpoint.id.desc()).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        CheckpointResponse(
            id=r.id,
            agent_id=r.agent_id,
            agent_name=r.agent_name,
            agent_type=r.agent_type,
            iteration=r.iteration or 0,
            status=r.status,
            total_tokens=r.total_tokens or 0,
            tool_calls=r.tool_calls or 0,
            findings_count=r.findings_count or 0,
            checkpoint_type=r.checkpoint_type or "auto",
            checkpoint_name=r.checkpoint_name,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.get("/{task_id}/checkpoints/{checkpoint_id}", response_model=CheckpointDetailResponse)
async def get_agent_checkpoint(
    task_id: str,
    checkpoint_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> CheckpointDetailResponse:
    await _get_authorized_task(db, task_id, current_user)
    row = await db.get(AgentCheckpoint, checkpoint_id)
    if row is None or row.task_id != task_id:
        raise HTTPException(status_code=404, detail="检查点不存在")
    try:
        state_data = json.loads(row.state_data) if row.state_data else {}
    except Exception:
        state_data = {"raw": row.state_data}
    safe_state = redact_log_value(
        state_data if isinstance(state_data, dict) else {"value": state_data}
    )
    safe_metadata = (
        redact_log_value(row.checkpoint_metadata) if row.checkpoint_metadata is not None else None
    )
    return CheckpointDetailResponse(
        id=row.id,
        task_id=row.task_id,
        agent_id=row.agent_id,
        agent_name=row.agent_name,
        agent_type=row.agent_type,
        parent_agent_id=row.parent_agent_id,
        iteration=row.iteration or 0,
        status=row.status,
        total_tokens=row.total_tokens or 0,
        tool_calls=row.tool_calls or 0,
        findings_count=row.findings_count or 0,
        checkpoint_type=row.checkpoint_type or "auto",
        checkpoint_name=row.checkpoint_name,
        created_at=row.created_at,
        state_data=safe_state,
        metadata=safe_metadata,
    )


_EXCLUDED_AGENT_STATUSES = (FindingStatus.FALSE_POSITIVE, "rejected_fp")


def _active_agent_findings_stmt(task_id: str) -> Select[tuple[AgentFinding]]:
    """Exclude rejected/false-positive findings from active diff and SARIF exports."""
    return select(AgentFinding).where(
        AgentFinding.task_id == task_id,
        AgentFinding.critic_verdict.is_(None)
        | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
        AgentFinding.status.is_(None) | AgentFinding.status.not_in(_EXCLUDED_AGENT_STATUSES),
    )


def _sarif_content_disposition(filename: str) -> str:
    encoded_filename = quote(filename, safe="")
    if encoded_filename == filename:
        return f'attachment; filename="{filename}"'
    return f"attachment; filename*=UTF-8''{encoded_filename}"


def _filter_findings_preserving_suppressed(
    findings: Sequence[AgentFinding],
    suppressed_map: Mapping[str, Mapping[str, Any]],
) -> list[AgentFinding]:
    kept: list[AgentFinding] = []
    for item in findings:
        status = str(item.status or "").strip().lower()
        if status not in _EXCLUDED_AGENT_STATUSES:
            kept.append(item)
            continue
        if suppressed_map and compute_finding_fingerprint(item) in suppressed_map:
            kept.append(item)
    return kept


def _non_rejected_agent_findings_stmt(task_id: str) -> Select[tuple[AgentFinding]]:
    """Fetch non-Critic-rejected findings so active suppressions remain traceable."""
    return select(AgentFinding).where(
        AgentFinding.task_id == task_id,
        AgentFinding.critic_verdict.is_(None)
        | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
    )


@router.get("/{task_id}/diff")
async def get_agent_task_diff(
    task_id: str,
    baseline_task_id: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Compare active (non-rejected/non-FP) findings against a baseline completed task."""
    task, _ = await _get_authorized_task(db, task_id, current_user)

    if baseline_task_id is not None:
        baseline_task = await db.get(AgentTask, baseline_task_id)
        if baseline_task is None or baseline_task.project_id != task.project_id:
            raise HTTPException(status_code=404, detail="基线任务不存在")
    else:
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
        baseline_task = (await db.execute(baseline_stmt)).scalars().first()

    suppressed_map = get_active_suppression_map(task.project_id)
    current_findings = _filter_findings_preserving_suppressed(
        (await db.execute(_non_rejected_agent_findings_stmt(task.id))).scalars().all(),
        suppressed_map,
    )
    baseline_findings = (
        (await db.execute(_active_agent_findings_stmt(baseline_task.id))).scalars().all()
        if baseline_task is not None
        else []
    )
    current_norm = [normalize_agent_finding(item) for item in current_findings]
    baseline_norm = [normalize_agent_finding(item) for item in baseline_findings]
    suppressed_fingerprints = set(suppressed_map.keys())
    diff_result = compute_task_diff(
        baseline_norm,
        current_norm,
        baseline_task_id=baseline_task.id if baseline_task is not None else None,
        current_task_id=task.id,
        suppressed_fingerprints=suppressed_fingerprints,
    )
    from app.services.audit_engine.impact_cone import compare_findings_to_baseline

    impact_cone = (
        task.repo_stats.get("impact_cone")
        if isinstance(task.repo_stats, dict)
        and isinstance(task.repo_stats.get("impact_cone"), dict)
        else None
    )
    diff_result["baseline_diff"] = compare_findings_to_baseline(
        current_norm,
        baseline_norm,
        impact_cone=impact_cone,
    )
    return diff_result


@router.get(
    "/{task_id}/export/sarif",
    responses={200: {"content": {"application/sarif+json": {}}}},
)
async def export_agent_task_sarif(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> JSONResponse:
    """Export active (non-rejected/non-FP) agent findings as redacted SARIF 2.1.0."""
    task, _ = await _get_authorized_task(db, task_id, current_user)
    sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    suppressed_map = get_active_suppression_map(task.project_id)
    findings = _filter_findings_preserving_suppressed(
        (
            await db.execute(
                _non_rejected_agent_findings_stmt(task.id).order_by(
                    sev_rank, AgentFinding.created_at.desc()
                )
            )
        )
        .scalars()
        .all(),
        suppressed_map,
    )
    filename = f"shadowlens-agent-{task.id}.sarif"
    return JSONResponse(
        content=export_task_sarif(task, findings, kind="agent", suppressed_map=suppressed_map),
        media_type="application/sarif+json",
        headers={"Content-Disposition": _sarif_content_disposition(filename)},
    )


def _partition_report_finding_dicts(
    findings: Sequence[AgentFinding],
    suppressed_map: Mapping[str, Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split non-rejected findings into active and live-suppressed report dicts."""
    active_dicts: list[dict[str, Any]] = []
    suppressed_dicts: list[dict[str, Any]] = []
    for finding in findings:
        if finding.critic_verdict == CriticVerdict.REJECTED_FP:
            continue
        fp = compute_finding_fingerprint(
            {
                "file_path": finding.file_path,
                "vulnerability_type": finding.vulnerability_type,
                "cwe_id": finding.cwe_id,
                "code_snippet": finding.code_snippet,
                "title": finding.title,
                "description": finding.description,
            }
        )
        item = _serialize_finding(finding).model_dump()
        item["fingerprint"] = fp
        item["fix_diff"] = finding.fix_code
        item["verification_result"] = finding.verification_result
        matched_rule = suppressed_map.get(fp)
        if matched_rule is None:
            item["suppressed"] = False
            item["suppression_rule"] = None
            active_dicts.append(item)
            continue
        sup_rule = {
            **dict(matched_rule),
            "status": matched_rule.get("status") or item.get("status") or "suppressed",
            "reason": matched_rule.get("reason") or "",
            "expires_at": matched_rule.get("expires_at") or "",
        }
        item["suppressed"] = True
        item["suppression_rule"] = sup_rule
        meta = dict(item["finding_metadata"]) if isinstance(item.get("finding_metadata"), dict) else {}
        meta["suppression"] = {"active": True, **sup_rule}
        item["finding_metadata"] = meta
        suppressed_dicts.append(item)
    return active_dicts, suppressed_dicts


def _reanchor_patch_to_workspace(workspace_root: Path, clean_patch: str) -> str | None:
    """Ensure clean_patch passes ``git apply --check`` against workspace_root, fuzzy-reanchoring target files if needed."""
    import shutil
    import tempfile

    from app.services.audit_engine.patch_auto_verifier import (
        _build_exact_workspace_diff,
        _collect_modified_rel_paths,
        _passes_git_apply_check,
        _try_fuzzy_unified_diff_apply,
    )
    from app.services.patch_verification_service import _safe_resolve_under_root

    if _passes_git_apply_check(workspace_root, clean_patch):
        return clean_patch
    rel_paths = _collect_modified_rel_paths(clean_patch)
    if not rel_paths:
        return None
    try:
        src_root = workspace_root.resolve(strict=True)
    except OSError:
        return None
    with tempfile.TemporaryDirectory(prefix="shadowlens-bundle-reanchor-") as td:
        tmp_copy = Path(td).resolve(strict=True)
        for rel in rel_paths:
            try:
                src_file = _safe_resolve_under_root(src_root, rel)
                dst_file = _safe_resolve_under_root(tmp_copy, rel)
            except ValueError:
                return None
            if not src_file.is_file():
                continue
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
        ok, _msg = _try_fuzzy_unified_diff_apply(tmp_copy, clean_patch)
        if not ok:
            return None
        reanchored = _build_exact_workspace_diff(src_root, tmp_copy, clean_patch)
        if reanchored and _passes_git_apply_check(src_root, reanchored):
            return reanchored
    return None


def _build_bundle_patch_text(
    active_dicts: Sequence[Mapping[str, Any]],
    *,
    repo_stats: Mapping[str, Any] | None = None,
    workspace_root: Path | None = None,
) -> str:
    """Canonicalize, validate, optionally re-anchor to workspace, and merge active unified diffs."""
    from app.services.html_report_generator import (
        _build_patch_verification_index,
        extract_patch_status,
    )
    from app.services.patch_verification_service import (
        build_unified_patch_bundle,
        canonicalize_unified_diff_hunks,
    )

    pv_by_id = _build_patch_verification_index(repo_stats)
    check_workspace = (
        workspace_root is not None and Path(workspace_root).is_dir()
    )
    valid_entries: list[tuple[str, str, str]] = []
    has_patch_status = False
    for item in active_dicts:
        raw_patch = item.get("fix_diff") or item.get("fix_code")
        if not isinstance(raw_patch, str) or not raw_patch.strip():
            continue
        fid = str(item.get("finding_id") or item.get("id") or "finding").strip() or "finding"
        try:
            clean_patch = canonicalize_unified_diff_hunks(raw_patch)
            build_unified_patch_bundle([(fid, clean_patch)])
        except ValueError:
            continue
        if check_workspace:
            assert workspace_root is not None
            reanchored = _reanchor_patch_to_workspace(Path(workspace_root), clean_patch)
            if reanchored is None:
                continue
            clean_patch = reanchored
        status = extract_patch_status(item, pv_by_id=pv_by_id)
        if status:
            has_patch_status = True
        valid_entries.append((fid, status, clean_patch))
    if not valid_entries:
        return ""
    if not has_patch_status:
        return build_unified_patch_bundle([(fid, patch) for fid, _, patch in valid_entries])
    verified_count = sum(1 for _, status, _ in valid_entries if status == "patch_verified")
    unverified_count = len(valid_entries) - verified_count
    blocks: list[str] = []
    for fid, status, patch in valid_entries:
        safe_id = str(fid).replace("\r", " ").replace("\n", " ").strip() or "finding"
        tag = (
            "verified (patch_verified)"
            if status == "patch_verified"
            else (f"unverified ({status})" if status else "unverified (not_run)")
        )
        body = patch.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
        blocks.append(f"# ShadowLens Finding: {safe_id} | Patch Status: {tag}\n{body}\n")
    header = (
        "# ShadowLens Unified Fixes Patch\n"
        f"# Verified patches: {verified_count} | Unverified patches: {unverified_count}\n"
    )
    return header + "\n" + "\n".join(blocks)


async def _build_bundle_workspace_artifacts(
    project: Project,
    task: AgentTask,
    current_user: User,
    active_dicts: Sequence[Mapping[str, Any]],
    repo_stats: Mapping[str, Any] | None,
) -> tuple[dict[str, Any] | None, str]:
    """Load the project workspace once to build SBOM and workspace-verified 07_fixes.patch."""
    if project.source_type != "zip" and not (
        project.source_type == "repository" and project.repository_url
    ):
        return None, _build_bundle_patch_text(active_dicts, repo_stats=repo_stats)
    from app.services.sbom_service import generate_cyclonedx_sbom

    workspace_id = f"bundle-artifacts-{uuid4().hex}"
    sbom_doc: dict[str, Any] | None = None
    patch_text = ""
    workspace_loaded = False
    try:
        loaded = (
            await _stage_task_workspace(project, task, current_user, workspace_id)
            if project.source_type == "repository"
            else await _get_project_root(
                project,
                task.id,
                branch_name=task.branch_name,
                workspace_id=workspace_id,
            )
        )
        workspace_path = Path(loaded[0] if isinstance(loaded, tuple) else loaded)
        workspace_loaded = True
        patch_text = await asyncio.to_thread(
            _build_bundle_patch_text,
            active_dicts,
            repo_stats=repo_stats,
            workspace_root=workspace_path,
        )
        try:
            sbom_doc = await asyncio.to_thread(
                generate_cyclonedx_sbom, workspace_path, project.name
            )
        except Exception as exc:
            logger.warning(
                "Omitting SBOM from deliverable bundle for task %s: %s",
                task.id,
                redact_secrets(str(exc)),
            )
        return sbom_doc, patch_text
    except Exception as exc:
        logger.warning(
            "Bundle workspace load failed for task %s: %s",
            task.id,
            redact_secrets(str(exc)),
        )
        if not workspace_loaded:
            patch_text = _build_bundle_patch_text(active_dicts, repo_stats=repo_stats)
        return None, patch_text
    finally:
        await asyncio.to_thread(cleanup_workspace, workspace_id)


async def _try_build_bundle_sbom(
    project: Project,
    task: AgentTask,
    current_user: User,
) -> dict[str, Any] | None:
    """Optionally attach a CycloneDX VEX SBOM when the project workspace loads cleanly."""
    if project.source_type != "zip" and not (
        project.source_type == "repository" and project.repository_url
    ):
        return None
    from app.services.sbom_service import generate_cyclonedx_sbom

    workspace_id = f"bundle-sbom-{uuid4().hex}"
    try:
        loaded = (
            await _stage_task_workspace(project, task, current_user, workspace_id)
            if project.source_type == "repository"
            else await _get_project_root(
                project,
                task.id,
                branch_name=task.branch_name,
                workspace_id=workspace_id,
            )
        )
        workspace_path = Path(loaded[0] if isinstance(loaded, tuple) else loaded)
        return await asyncio.to_thread(generate_cyclonedx_sbom, workspace_path, project.name)
    except Exception as exc:
        logger.warning(
            "Omitting SBOM from deliverable bundle for task %s: %s",
            task.id,
            redact_secrets(str(exc)),
        )
        return None
    finally:
        await asyncio.to_thread(cleanup_workspace, workspace_id)


@router.get("/{task_id}/report")
@router.get("/{task_id}/export")
async def generate_audit_report(
    task_id: str,
    format: Literal["markdown", "json", "pdf", "html", "slides", "csv", "bundle"] = Query(
        "markdown"
    ),
    locale: str = "zh",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
):
    task, project = await _get_authorized_task(db, task_id, current_user)
    sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    findings = (
        (
            await db.execute(
                select(AgentFinding)
                .where(AgentFinding.task_id == task_id)
                .order_by(sev_rank, AgentFinding.created_at.desc())
            )
        )
        .scalars()
        .all()
    )

    audit_domain = normalize_audit_domain((task.audit_plan or {}).get("audit_domain"))
    repo_stats = task.repo_stats if isinstance(task.repo_stats, dict) else None

    if format == "json":
        return build_json_report(task, project.name, findings)

    if format == "markdown":
        markdown = build_markdown_report(task, project.name, findings, locale=locale)
        filename = f"audit-report-{task.id[:8]}.md"
        return Response(
            content=markdown.encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": _sarif_content_disposition(filename)},
        )

    suppressed_map = get_active_suppression_map(task.project_id)
    active_dicts, suppressed_dicts = _partition_report_finding_dicts(findings, suppressed_map)
    task_payload: dict[str, Any] = {
        "id": task.id,
        "project_name": project.name,
        "engine_version": task.engine_version,
        "engine_mode": task.engine_mode,
        "audit_profile": task.audit_profile,
        "audit_domain": audit_domain,
        "status": task.status,
        "branch_name": task.branch_name,
        "commit_sha": task.commit_sha,
        "diff_base": task.diff_base,
        "provenance": task.provenance,
        "security_score": task.security_score,
        "quality_score": task.quality_score,
        "analyzed_files": task.analyzed_files,
        "total_files": task.total_files,
        "completed_at": task.completed_at,
        "started_at": task.started_at,
        "created_at": task.created_at,
    }

    if format == "html":
        from app.services.html_report_generator import (
            HTML_REPORT_CSP,
            generate_interactive_html_report,
        )

        html_doc = generate_interactive_html_report(
            task_payload,
            active_dicts,
            repo_stats=repo_stats,
            locale=locale,
            audit_domain=audit_domain,
            suppressed_findings=suppressed_dicts,
        )
        filename = f"shadowlens-report-{task.id[:8]}.html"
        return HTMLResponse(
            content=html_doc,
            headers={
                "Content-Disposition": _sarif_content_disposition(filename),
                "Content-Security-Policy": HTML_REPORT_CSP,
                "X-Content-Type-Options": "nosniff",
            },
        )

    if format == "pdf":
        from app.services.report_generator import ReportGenerator

        pdf_bytes = await asyncio.to_thread(
            ReportGenerator.generate_agent_report,
            task_payload,
            active_dicts,
            project=project.name,
            locale=locale,
            audit_domain=audit_domain,
            suppressed_findings=suppressed_dicts,
            repo_stats=repo_stats,
        )
        filename = f"shadowlens-report-{task.id[:8]}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": _sarif_content_disposition(filename)},
        )

    if format == "slides":
        from app.services.executive_slide_generator import generate_executive_slides
        from app.services.html_report_generator import HTML_REPORT_CSP

        slides_html = generate_executive_slides(
            task_payload,
            active_dicts,
            suppressed_findings=suppressed_dicts,
            repo_stats=repo_stats,
            audit_domain=audit_domain,
            locale=locale,
        )
        filename = f"shadowlens-slides-{task.id[:8]}.html"
        return HTMLResponse(
            content=slides_html,
            headers={
                "Content-Disposition": _sarif_content_disposition(filename),
                "Content-Security-Policy": HTML_REPORT_CSP,
                "X-Content-Type-Options": "nosniff",
            },
        )

    if format == "csv":
        from app.services.deliverable_bundle import build_findings_csv

        csv_bytes = build_findings_csv(
            active_dicts,
            suppressed_findings=suppressed_dicts,
            locale=locale,
        )
        filename = f"shadowlens-tracker-{task.id[:8]}.csv"
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": _sarif_content_disposition(filename)},
        )

    # format == "bundle"
    from app.services.deliverable_bundle import build_deliverable_zip
    from app.services.executive_slide_generator import generate_executive_slides
    from app.services.html_report_generator import generate_interactive_html_report
    from app.services.report_generator import ReportGenerator

    html_doc = generate_interactive_html_report(
        task_payload,
        active_dicts,
        repo_stats=repo_stats,
        locale=locale,
        audit_domain=audit_domain,
        suppressed_findings=suppressed_dicts,
    )
    slides_html = generate_executive_slides(
        task_payload,
        active_dicts,
        suppressed_findings=suppressed_dicts,
        repo_stats=repo_stats,
        audit_domain=audit_domain,
        locale=locale,
    )
    markdown_doc = build_markdown_report(task, project.name, findings, locale=locale)
    sarif_findings = _filter_findings_preserving_suppressed(
        [f for f in findings if f.critic_verdict != CriticVerdict.REJECTED_FP],
        suppressed_map,
    )
    sarif_doc = export_task_sarif(task, sarif_findings, kind="agent", suppressed_map=suppressed_map)

    pdf_bytes: bytes | None = None
    try:
        pdf_bytes = await asyncio.to_thread(
            ReportGenerator.generate_agent_report,
            task_payload,
            active_dicts,
            project=project.name,
            locale=locale,
            audit_domain=audit_domain,
            suppressed_findings=suppressed_dicts,
            repo_stats=repo_stats,
        )
    except OSError as exc:
        logger.warning(
            "WeasyPrint native libraries unavailable; omitting PDF from bundle for task %s: %s",
            task.id,
            redact_secrets(str(exc)),
        )

    sbom_doc, patch_text = await _build_bundle_workspace_artifacts(
        project, task, current_user, active_dicts, repo_stats
    )
    zip_bytes = build_deliverable_zip(
        task=task_payload,
        project_name=project.name,
        active_findings=active_dicts,
        suppressed_findings=suppressed_dicts,
        repo_stats=repo_stats,
        audit_domain=audit_domain,
        locale=locale,
        html_doc=html_doc,
        pdf_bytes=pdf_bytes,
        slides_html=slides_html,
        markdown_doc=markdown_doc,
        sarif_doc=sarif_doc,
        patch_text=patch_text,
        sbom_doc=sbom_doc,
    )
    filename = f"shadowlens-deliverables-{task.id[:8]}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": _sarif_content_disposition(filename)},
    )


__all__ = [
    "router",
    "_get_project_root",
    "_execute_agent_task",
    "_run_agent_task",
    "_running_asyncio_tasks",
    "run_git_clone",
    "validate_git_url",
    "validate_branch_name",
]
