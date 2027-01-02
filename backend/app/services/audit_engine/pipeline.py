"""Public database-free entry point and phase snapshots for audit workers."""

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from copy import deepcopy
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, DirectoryPath, Field, field_validator

from app.services.llm import LLMService

from .agents.prompts import normalize_output_language
from .blackboard import AuditSlice as AuditSlice
from .blackboard import CandidateFinding, SastSignal
from .runtime import TaskEventBus
from .runtime.gateway import ModelRole

ADAPTIVE_TIER_ROLE_KEYS: tuple[str, ...] = (
    "hunter_fast",
    "hunter_deep",
    "critic_fast",
    "critic_deep",
)
ROLE_MODEL_KEYS: tuple[str, ...] = (
    "architect",
    "hunter",
    "critic",
    "critic_secondary",
    "verifier",
    "reproducer",
    "copilot",
    *ADAPTIVE_TIER_ROLE_KEYS,
)
_GATEWAY_ROLE_KEYS: tuple[str, ...] = ("architect", "hunter", "critic", "verifier")
_COMPLEX_SLICE_TYPES: frozenset[str] = frozenset({"call_chain", "second_order", "business_logic"})
_HIGH_SEVERITIES: frozenset[str] = frozenset({"critical", "high"})

Phase = Literal["baseline", "architect", "hunting", "critic", "verification", "reporting"]
AuditStatus = Literal[
    "running", "completed", "partial", "failed", "cancelled", "budget_exhausted", "timed_out"
]


class AuditPipelineConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_root: DirectoryPath
    task_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1)
    run_id: str | None = None
    task_dir: Path | None = Field(
        default=None, description="Optional task-owned directory for retained tool artifacts."
    )
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] = "deep"
    audit_domain: Literal["security", "quality", "performance", "all"] = "security"
    ensemble_config: dict[str, Any] | None = None
    ensemble_pass_llms: list[dict[str, Any]] | None = None
    engine_mode: Literal["standard", "deep_joern", "deep_codeql"] = "standard"
    exclude_patterns: list[str] = Field(default_factory=list)
    target_files: list[str] | None = None
    target_vulnerabilities: list[str] | None = None
    use_sandbox: bool = True
    enable_hybrid_joern: bool = True
    hybrid_joern_top_n: int = Field(default=3, ge=0, le=10)
    use_offline_vuln_db: bool = True
    enable_verifier: bool = True
    verification_level: Literal["static", "sandbox"] = "sandbox"
    max_concurrency: int = Field(default=2, ge=1, le=16)
    token_budget: int | None = Field(default=None, ge=0)
    max_cost_usd: float | None = Field(default=None, ge=0)
    diff_base: str | None = None
    commit_sha: str | None = None
    role_routing: dict[str, dict[str, str | None]] = Field(default_factory=dict)
    role_models: dict[str, dict[str, Any]] | None = None
    dual_critic_high_severity: bool = False
    enable_project_security_memory: bool = True
    force_full_reaudit: bool = False
    project_id: str | None = None
    secondary_critic_llm: Any = None
    reproducer_llm: Any = None
    role_overrides: dict[Any, Any] | None = None
    live_verification: dict[str, Any] | None = None
    timeout_seconds: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    tool_timeout_seconds: float = Field(default=60.0, gt=0, allow_inf_nan=False)
    agent_timeout_seconds: float | None = Field(default=1800, gt=0, allow_inf_nan=False)
    resume_state: dict[str, Any] | None = None
    max_auto_retries: int = Field(default=1, ge=0, le=3)
    auto_retry_backoff_seconds: float = Field(default=3.0, ge=0.0, le=60.0)
    raise_on_error: bool = False
    automatic_resume: bool = False
    require_engine: bool = False
    audit_temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_hunter_iterations: int | None = Field(default=None, ge=1, le=200)
    streaming_pipeline: bool = True
    enable_arbitration: bool = True
    enable_llm_summaries: bool = True
    auto_dual_proof: bool = False
    output_language: Literal["zh-CN", "en-US"] | None = None
    prompt_template_id: str | None = None
    prompt_template_name: str | None = None
    prompt_template_content: str | None = None

    @field_validator("output_language", mode="before")
    @classmethod
    def _normalize_output_language(cls, value: Any) -> Literal["zh-CN", "en-US"] | None:
        return normalize_output_language(value)

    @field_validator("timeout_seconds", "agent_timeout_seconds", mode="before")
    @classmethod
    def unlimited_timeout(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            value = float(stripped)
        return None if value == 0 else value

    @field_validator("target_files")
    @classmethod
    def empty_selection_is_full_repo(cls, value: list[str] | None) -> list[str] | None:
        return value or None


def _compact_agent_checkpoint(ckpt: dict[str, Any], status: str = "completed") -> dict[str, Any]:
    return {
        "version": ckpt.get("version", 1),
        "task_id": ckpt.get("task_id"),
        "agent_id": ckpt.get("agent_id"),
        "role": ckpt.get("role"),
        "status": status,
        "slice_id": ckpt.get("slice_id"),
        "finding_ids": ckpt.get("finding_ids", []),
        "auto_retry_count": ckpt.get("auto_retry_count", 0),
    }


class AgentTreeNodeRecord(BaseModel):
    agent_id: str
    parent_agent_id: str | None = None
    role: str
    name: str
    slice_id: str | None = None
    depth: int = 0
    status: str = "running"
    iterations: int = 0
    tool_calls: int = 0
    tokens_used: int = 0
    findings_count: int = 0
    duration_ms: int = 0
    result_summary: str = ""
    checkpoint_state: dict[str, Any] = Field(default_factory=dict)

    def orchestrator_checkpoint(self) -> dict[str, Any]:
        ckpt = self.checkpoint_state
        if self.agent_id != "orchestrator" and (
            (self.role == "hunter" and self.slice_id is not None)
            or self.status in {"running", "completed", "superseded"}
        ):
            ckpt = _compact_agent_checkpoint(ckpt, self.status)
        return {**self.model_dump(exclude={"checkpoint_state"}), "checkpoint_state": ckpt}


class AuditCoverage(BaseModel):
    slices_total: int = 0
    slices_completed: int = 0
    slices_skipped_budget: int = 0
    signals_total: int = 0
    signals_triaged: int = 0
    findings_confirmed: int = 0
    findings_rejected_fp: int = 0
    degraded: bool = False
    degraded_reason: str | None = None
    engine_selection: dict[str, Any] | None = None


class AuditUsage(BaseModel):
    prompt_tokens: int = Field(default=0, ge=0)
    cached_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    reasoning_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    cost_usd: float | None = Field(None, ge=0)


class AuditPipelineResult(BaseModel):
    task_id: str
    phase: Phase
    status: AuditStatus
    repo_stats: dict[str, Any]
    blackboard_notes: dict[str, Any]
    slices: list[AuditSlice]
    signals: list[SastSignal]
    findings: list[CandidateFinding]
    agent_nodes: list[AgentTreeNodeRecord]
    coverage: AuditCoverage
    usage: AuditUsage
    security_score: float | None = None
    warnings: list[str]
    error: str | None = None


StateSync = Callable[[AuditPipelineResult], Awaitable[None]]
CheckpointSaver = Callable[[dict[str, Any]], Awaitable[None]]
SteeringCheck = Callable[[Phase], Awaitable[list[dict[str, Any]]]]

# Task-scoped steering hook bound by background task runners that cannot change
# external provider/persistence signatures.
_steering_callback_var: ContextVar[tuple[str, SteeringCheck] | None] = ContextVar(
    "audit_steering_callback", default=None
)


def _canonicalize_role_spec(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    mapping = (
        ("provider", ("provider", "llmProvider")),
        ("model", ("model", "llmModel")),
        ("baseUrl", ("baseUrl", "base_url", "llmBaseUrl")),
        ("apiKey", ("apiKey", "api_key", "llmApiKey")),
        ("reasoningEffort", ("reasoningEffort", "reasoning_effort", "llmReasoningEffort")),
    )
    out: dict[str, str] = {}
    for canonical, aliases in mapping:
        for alias in aliases:
            val = raw.get(alias)
            if isinstance(val, str) and val.strip():
                out[canonical] = val.strip()
                break
    return out


def merge_role_models(*sources: dict[str, Any] | None) -> dict[str, dict[str, str]]:
    """Merge per-role model override dicts in ascending priority order."""
    merged: dict[str, dict[str, str]] = {}
    for source in sources:
        if not isinstance(source, dict):
            continue
        for role_name, raw_spec in source.items():
            role = str(role_name or "").strip()
            if role not in ROLE_MODEL_KEYS:
                continue
            spec = _canonicalize_role_spec(raw_spec)
            if not spec:
                continue
            target = merged.setdefault(role, {})
            for field_name, field_value in spec.items():
                if field_value:
                    target[field_name] = field_value
    return merged


def sanitize_role_models(
    role_models: dict[str, Any] | None,
) -> dict[str, dict[str, str]] | None:
    """Return a copy of role_models with per-role API keys stripped for safe logging/display."""
    if not isinstance(role_models, dict):
        return None
    sanitized: dict[str, dict[str, str]] = {}
    for role_name, raw_spec in role_models.items():
        role = str(role_name or "").strip()
        if role not in ROLE_MODEL_KEYS:
            continue
        spec = _canonicalize_role_spec(raw_spec)
        spec.pop("apiKey", None)
        if spec:
            sanitized[role] = spec
    return sanitized or None


def _construct_role_llm_service(
    llm_service: LLMService,
    spec: dict[str, str],
) -> LLMService:
    base_user_config = getattr(llm_service, "_user_config", None) or {}
    shared_scope = getattr(llm_service, "_masking_scope", None)
    adapter_factory = getattr(llm_service, "adapter_factory", None)
    cloned = deepcopy(base_user_config)
    llm_cfg = cloned.setdefault("llmConfig", {})
    try:
        primary_provider = llm_service.config.provider.value
    except Exception:
        primary_provider = (llm_cfg.get("llmProvider") or "").strip().lower()

    provider = spec.get("provider", "")
    model = spec.get("model", "")
    base_url = spec.get("baseUrl", "")
    api_key = spec.get("apiKey", "")
    reasoning_effort = spec.get("reasoningEffort", "")

    if provider:
        parsed_provider = LLMService._parse_provider(provider).value
        if primary_provider and parsed_provider != primary_provider:
            for field in ("llmApiKey", "llmModel", "llmBaseUrl", "llmCustomHeaders"):
                llm_cfg.pop(field, None)
        llm_cfg["llmProvider"] = parsed_provider
    if model:
        llm_cfg["llmModel"] = model
    if base_url:
        llm_cfg["llmBaseUrl"] = base_url
    if api_key:
        llm_cfg["llmApiKey"] = api_key
    if reasoning_effort:
        llm_cfg["llmReasoningEffort"] = reasoning_effort

    routed = LLMService(user_config=cloned, masking_scope=shared_scope)
    if adapter_factory is not None:
        routed.adapter_factory = adapter_factory
    return routed


def _has_llm_override(spec: dict[str, str]) -> bool:
    return bool(
        spec.get("model")
        or spec.get("provider")
        or spec.get("baseUrl")
        or spec.get("reasoningEffort")
    )


def build_role_llm_overrides(
    llm_service: LLMService,
    *,
    role_models: dict[str, dict[str, Any]] | None = None,
    legacy_role_routing: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[ModelRole, LLMService], LLMService | None]:
    """Construct per-role LLMService overrides only when an override configures model/provider/baseUrl.

    Adaptive tier keys (``hunter_fast``, ``hunter_deep``, ``critic_fast``, ``critic_deep``) are
    accepted in ``role_models`` without widening ``ModelRole``; construct them via
    ``build_adaptive_tier_llms`` so existing gateway override callers remain unchanged.
    """
    merged = merge_role_models(legacy_role_routing, role_models)
    if not merged:
        return {}, None

    overrides: dict[ModelRole, LLMService] = {}
    for role_name in _GATEWAY_ROLE_KEYS:
        spec = merged.get(role_name)
        if not spec or not _has_llm_override(spec):
            continue
        overrides[ModelRole(role_name)] = _construct_role_llm_service(llm_service, spec)

    secondary_critic_llm: LLMService | None = None
    secondary_spec = merged.get("critic_secondary")
    if secondary_spec and (
        secondary_spec.get("model")
        or secondary_spec.get("provider")
        or secondary_spec.get("baseUrl")
    ):
        secondary_critic_llm = _construct_role_llm_service(llm_service, secondary_spec)

    return overrides, secondary_critic_llm


def build_adaptive_tier_llms(
    llm_service: LLMService,
    *,
    role_models: dict[str, dict[str, Any]] | None = None,
    legacy_role_routing: dict[str, dict[str, Any]] | None = None,
) -> dict[str, LLMService]:
    """Construct optional fast/deep tiered LLMServices for hunter and critic routing."""
    merged = merge_role_models(legacy_role_routing, role_models)
    if not merged:
        return {}
    tier_llms: dict[str, LLMService] = {}
    for tier_key in ADAPTIVE_TIER_ROLE_KEYS:
        spec = merged.get(tier_key)
        if spec and _has_llm_override(spec):
            tier_llms[tier_key] = _construct_role_llm_service(llm_service, spec)
    return tier_llms


def select_adaptive_role_llm(
    role: str,
    overrides: Mapping[Any, LLMService] | None,
    default_llm: LLMService,
    *,
    tier_llms: Mapping[str, LLMService] | None = None,
    slice_priority: str = "P1",
    slice_type: str = "",
    hop_count: int = 0,
    severity: str = "",
    critic_disagreement: bool = False,
) -> LLMService:
    """Route complex hunter/critic work to deep tiers and routine work to fast tiers with safe fallback."""
    role_key = role.value if isinstance(role, ModelRole) else str(role or "").strip().lower()
    is_complex = (
        str(slice_priority or "").strip().upper() == "P0"
        or str(slice_type or "").strip().lower() in _COMPLEX_SLICE_TYPES
        or int(hop_count or 0) >= 3
        or str(severity or "").strip().lower() in _HIGH_SEVERITIES
        or bool(critic_disagreement)
    )
    if role_key in {"hunter", "critic"}:
        tier_key = f"{role_key}_{'deep' if is_complex else 'fast'}"
        if tier_llms and tier_key in tier_llms and tier_llms[tier_key] is not None:
            return tier_llms[tier_key]
        if overrides and tier_key in overrides and overrides[tier_key] is not None:
            return overrides[tier_key]
    if overrides:
        try:
            enum_role = ModelRole(role_key)
        except ValueError:
            enum_role = None
        if enum_role is not None and enum_role in overrides and overrides[enum_role] is not None:
            return overrides[enum_role]
        if role_key in overrides and overrides[role_key] is not None:
            return overrides[role_key]
    return default_llm


def build_ensemble_pass_llms(
    llm_service: LLMService,
    ensemble_config: dict[str, Any] | None = None,
    *,
    role_models: dict[str, dict[str, str]] | None = None,
    base_temperature: float = 0.0,
    output_language: str | None = None,
) -> list[dict[str, Any]]:
    """Construct runtime pass descriptors (with LLMService instances) for Ensemble mode."""
    from .ensemble import resolve_ensemble_pass_plan

    try:
        default_provider = llm_service.config.provider.value
    except Exception:
        default_provider = "default"
    try:
        default_model = llm_service.config.model or "default"
    except Exception:
        default_model = "default"

    plan = resolve_ensemble_pass_plan(
        ensemble_config,
        default_provider=default_provider,
        default_model=default_model,
        base_temperature=base_temperature,
        role_models=role_models,
        output_language=output_language,
    )
    entries: list[dict[str, Any]] = []
    for item in plan:
        pass_llm = (
            _construct_role_llm_service(llm_service, item.model_spec)
            if (_has_llm_override(item.model_spec) or bool(item.model_spec.get("apiKey")))
            else llm_service
        )
        entries.append(
            {
                "pass_index": item.pass_index,
                "label": item.label,
                "provider": item.provider,
                "model": item.model,
                "temperature": item.temperature,
                "slice_order_strategy": item.slice_order_strategy,
                "perspective_hint": item.perspective_hint,
                "llm_service": pass_llm,
            }
        )
    return entries


def build_role_llm_service(
    llm_service: LLMService,
    role_name: str,
    *,
    role_models: dict[str, dict[str, Any]] | None = None,
    legacy_role_routing: dict[str, dict[str, Any]] | None = None,
) -> LLMService | None:
    """Construct a single per-role LLMService override when configured."""
    merged = merge_role_models(legacy_role_routing, role_models)
    spec = merged.get(role_name)
    if not spec or not _has_llm_override(spec):
        return None
    return _construct_role_llm_service(llm_service, spec)


async def run_standalone_audit(
    config: AuditPipelineConfig,
    llm_service: LLMService,
    *,
    event_bus: TaskEventBus | None = None,
    cancel_event: asyncio.Event | None = None,
    on_state_sync: StateSync | None = None,
    on_checkpoint: CheckpointSaver | None = None,
    on_steering_check: SteeringCheck | None = None,
) -> AuditPipelineResult:
    """Await on_state_sync(snapshot) at each phase boundary and after resource teardown.

    Snapshots contain every candidate, including rejections and outstanding reviews. A set
    cancel_event returns a cancelled result. Cancelling the calling task propagates after cleanup.
    """
    from .agents.orchestrator import AuditOrchestrator

    effective_config = config
    extra_overrides: dict[ModelRole, LLMService] = {}
    if isinstance(config.role_overrides, dict):
        for key, svc in config.role_overrides.items():
            role_key = key if isinstance(key, ModelRole) else ModelRole(str(key))
            extra_overrides[role_key] = svc
    elif config.role_models:
        extra_overrides, secondary = build_role_llm_overrides(
            llm_service,
            role_models=config.role_models,
            legacy_role_routing=config.role_routing,
        )
        updates: dict[str, Any] = {}
        if config.secondary_critic_llm is None and secondary is not None:
            updates["secondary_critic_llm"] = secondary
        if config.reproducer_llm is None:
            repro = build_role_llm_service(
                llm_service,
                "reproducer",
                role_models=config.role_models,
                legacy_role_routing=config.role_routing,
            )
            if repro is not None:
                updates["reproducer_llm"] = repro
        if config.audit_profile == "ensemble" and not config.ensemble_pass_llms:
            updates["ensemble_pass_llms"] = build_ensemble_pass_llms(
                llm_service,
                config.ensemble_config,
                role_models=config.role_models,
                base_temperature=config.audit_temperature,
                output_language=config.output_language,
            )
        if updates:
            effective_config = config.model_copy(update=updates)
    elif config.audit_profile == "ensemble" and not config.ensemble_pass_llms:
        effective_config = config.model_copy(
            update={
                "ensemble_pass_llms": build_ensemble_pass_llms(
                    llm_service,
                    config.ensemble_config,
                    base_temperature=config.audit_temperature,
                    output_language=config.output_language,
                )
            }
        )

    orchestrator = AuditOrchestrator(
        effective_config,
        llm_service,
        event_bus=event_bus,
        cancel_event=cancel_event,
        on_state_sync=on_state_sync,
        on_checkpoint=on_checkpoint,
        on_steering_check=on_steering_check,
    )
    if extra_overrides:
        orchestrator.gateway._overrides.update(extra_overrides)
    return await orchestrator.run()
