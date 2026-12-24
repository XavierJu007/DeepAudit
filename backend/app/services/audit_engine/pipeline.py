"""Public database-free entry point and phase snapshots for audit workers."""

import asyncio
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from pathlib import Path
from typing import Literal
from uuid import uuid4

from app.services.llm import LLMService
from pydantic import BaseModel, ConfigDict, DirectoryPath, Field, field_validator

from .agents.prompts import normalize_output_language
from .blackboard import AuditSlice, CandidateFinding, SastSignal
from .runtime import TaskEventBus
from .runtime.gateway import TokenTotals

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
        None, description="Optional task-owned directory for retained tool artifacts."
    )
    audit_profile: Literal["quick", "standard", "deep"] = "deep"
    engine_mode: Literal["standard", "deep_joern", "deep_codeql"] = "standard"
    exclude_patterns: list[str] = Field(default_factory=list)
    target_files: list[str] | None = None
    target_vulnerabilities: list[str] | None = None
    use_sandbox: bool = True
    use_offline_vuln_db: bool = True
    enable_verifier: bool = True
    verification_level: Literal["static", "sandbox"] = "sandbox"
    max_concurrency: int = Field(2, ge=1, le=16)
    token_budget: int | None = Field(None, ge=0)
    max_cost_usd: float | None = Field(None, ge=0)
    diff_base: str | None = None
    commit_sha: str | None = None
    role_routing: dict[str, dict[str, str | None]] = Field(default_factory=dict)
    timeout_seconds: float | None = Field(None, gt=0, allow_inf_nan=False)
    tool_timeout_seconds: float = Field(60.0, gt=0, allow_inf_nan=False)
    agent_timeout_seconds: float | None = Field(1800, gt=0, allow_inf_nan=False)
    resume_state: dict | None = None
    max_auto_retries: int = Field(1, ge=0, le=3)
    auto_retry_backoff_seconds: float = Field(3.0, ge=0.0, le=60.0)
    raise_on_error: bool = False
    automatic_resume: bool = False
    require_engine: bool = False
    audit_temperature: float = Field(0.0, ge=0.0, le=2.0)
    max_hunter_iterations: int | None = Field(None, ge=1, le=200)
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
    def _normalize_output_language(cls, value):
        return normalize_output_language(value)

    @field_validator("timeout_seconds", "agent_timeout_seconds", mode="before")
    @classmethod
    def unlimited_timeout(cls, value):
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            value = float(stripped)
        return None if value == 0 else value

    @field_validator("target_files")
    @classmethod
    def empty_selection_is_full_repo(cls, value):
        return value or None


def _compact_agent_checkpoint(ckpt: dict, status: str = "completed") -> dict:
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
    checkpoint_state: dict = Field(default_factory=dict)

    def orchestrator_checkpoint(self) -> dict:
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
    engine_selection: dict | None = None


class AuditUsage(TokenTotals):
    cost_usd: float | None = Field(None, ge=0)


class AuditPipelineResult(BaseModel):
    task_id: str
    phase: Phase
    status: AuditStatus
    repo_stats: dict
    blackboard_notes: dict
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
CheckpointSaver = Callable[[dict], Awaitable[None]]
SteeringCheck = Callable[[Phase], Awaitable[list[dict]]]

# Task-scoped steering hook bound by background task runners that cannot change
# external provider/persistence signatures.
_steering_callback_var: ContextVar[tuple[str, SteeringCheck] | None] = ContextVar(
    "audit_steering_callback", default=None
)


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

    return await AuditOrchestrator(
        config,
        llm_service,
        event_bus=event_bus,
        cancel_event=cancel_event,
        on_state_sync=on_state_sync,
        on_checkpoint=on_checkpoint,
        on_steering_check=on_steering_check,
    ).run()
