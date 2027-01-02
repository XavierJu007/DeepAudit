"""Observability Telemetry Heatmap & Dual-Mode Benchmark Lab REST endpoints (Wave 12C)."""

from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.permissions import ProjectPermission, require_project_permission
from app.db.session import get_db
from app.models.agent_task import AgentTask
from app.models.user import User
from app.services.audit_engine.benchmark_lab import (
    DEFAULT_COMPARE_LIMIT,
    MAX_BENCHMARK_HISTORY,
    MAX_COMPARE_LIMIT,
    BenchmarkAlreadyRunningError,
    BenchmarkSuite,
    build_model_prompt_comparison,
    list_offline_benchmark_runs,
    run_benchmark_suite_locked,
)
from app.services.audit_engine.telemetry_analytics import build_task_telemetry_heatmap

router = APIRouter()


# ============ Telemetry Heatmap Schemas ============


class StageBreakdownItem(BaseModel):
    stage: str
    duration_ms: int = 0
    tokens_total: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    tokens_cached: int = 0
    node_count: int = 0


class RoleBreakdownItem(BaseModel):
    role: str
    duration_ms: int = 0
    tokens_total: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    tokens_cached: int = 0
    node_count: int = 0


class SliceHeatmapItem(BaseModel):
    slice_id: str
    slice_key: str
    title: str
    status: str
    priority: str
    duration_ms: int = 0
    tokens_total: int = 0
    findings_count: int = 0
    reused_memory: bool = False


class SlowToolItem(BaseModel):
    tool_name: str
    call_count: int = 0
    avg_ms: float = 0.0
    p95_ms: int = 0
    max_ms: int = 0
    timeout_count: int = 0
    error_count: int = 0


class TelemetryEfficiencySummary(BaseModel):
    tokens_per_active_finding: float | None = None
    cache_hit_ratio: float = 0.0
    slices_skipped_memory: int = 0
    estimated_tokens_saved: int = 0
    memory_cache_hits: int = 0
    memory_reused_files: int = 0


class TelemetryHeatmapResponse(BaseModel):
    task_id: str
    status: str
    duration_ms: int = 0
    tokens_used: int = 0
    tokens_prompt: int = 0
    tokens_completion: int = 0
    tokens_cached: int = 0
    stage_breakdown: list[StageBreakdownItem] = Field(default_factory=list)
    role_breakdown: list[RoleBreakdownItem] = Field(default_factory=list)
    slice_heatmap: list[SliceHeatmapItem] = Field(default_factory=list)
    slow_tools: list[SlowToolItem] = Field(default_factory=list)
    efficiency: TelemetryEfficiencySummary


# ============ Benchmark Lab Schemas ============


class BenchmarkLanguageMetrics(BaseModel):
    total: int = 0
    tp: int = 0
    fn: int = 0
    tn: int = 0
    fp: int = 0
    recall: float = 0.0
    precision: float = 0.0
    guard_precision: float = 0.0


class BenchmarkFailedCase(BaseModel):
    case_id: str
    family: str
    issues: list[str] = Field(default_factory=list)


class BenchmarkCallChainMetrics(BaseModel):
    total_cases: int = 0
    vulnerable_cases: int = 0
    negative_controls: int = 0
    tp: int = 0
    fn: int = 0
    tn: int = 0
    fp: int = 0
    recall: float = 0.0
    precision: float = 0.0
    guard_precision: float = 0.0
    runtime_seconds: float = 0.0
    per_language: dict[str, BenchmarkLanguageMetrics] = Field(default_factory=dict)
    failed_cases: list[BenchmarkFailedCase] = Field(default_factory=list)


class BenchmarkSmokeCheckItem(BaseModel):
    id: str
    name: str
    passed: bool
    duration_ms: int = 0
    detail: str = ""


class BenchmarkV31FrontierMetrics(BaseModel):
    version: str = "v31.0"
    passed: bool = False
    checks: dict[str, Any] = Field(default_factory=dict)
    metrics: dict[str, Any] = Field(default_factory=dict)


class BenchmarkRunSummary(BaseModel):
    passed_checks: int = 0
    total_checks: int = 0
    smoke_passed: int = 0
    smoke_total: int = 0
    v31_frontier: BenchmarkV31FrontierMetrics | None = None
    all_passed: bool = False


class BenchmarkV14StackMetrics(BaseModel):
    tp: int = 0
    fn: int = 0
    tn: int = 0
    fp: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0


class BenchmarkV14MatchedTp(BaseModel):
    id: str
    stack: str
    category: str = ""
    severity: str = ""
    detector_kind: str = ""
    file_path: str = ""


class BenchmarkV14FalsePositive(BaseModel):
    id: str
    stack: str
    kind: str = ""
    file_path: str = ""
    reason: str = ""


class BenchmarkV14CorpusMetrics(BaseModel):
    total_true_positives: int = 0
    total_negative_controls: int = 0
    total_truth_probes: int = 0
    tp: int = 0
    fn: int = 0
    tn: int = 0
    fp: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    high_crit_recall: float = 0.0
    negative_control_fp_rate: float = 0.0
    truth_conflict_catch_rate: float = 0.0
    second_order_recall: float = 0.0
    business_logic_recall: float = 0.0
    gadget_recall: float = 0.0
    fullstack_gap_recall: float = 0.0
    per_stack: dict[str, BenchmarkV14StackMetrics] = Field(default_factory=dict)
    matched_tps: list[BenchmarkV14MatchedTp] = Field(default_factory=list)
    missed_tps: list[BenchmarkV14MatchedTp] = Field(default_factory=list)
    false_positives: list[BenchmarkV14FalsePositive] = Field(default_factory=list)
    duration_ms: int = 0


class BenchmarkV26BucketMetrics(BaseModel):
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    total_tps: int = 0
    decoy_count: int = 0
    decoy_rejected: int = 0
    recall: float = 0.0
    precision: float = 0.0
    f1: float = 0.0
    fp_decoy_rejection_rate: float = 0.0


class BenchmarkV26OverallMetrics(BenchmarkV26BucketMetrics):
    duration_ms: int = 0


class BenchmarkV26FailedCase(BaseModel):
    case_id: str
    domain: str
    language: str
    analyzer: str = ""
    kind: str = ""
    detail: str = ""


class BenchmarkV26Delta(BaseModel):
    recall_delta: float = 0.0
    precision_delta: float = 0.0
    f1_delta: float = 0.0
    fp_rejection_delta: float = 0.0
    prior_run_id: str = ""


class BenchmarkV26AdversarialMetrics(BaseModel):
    per_domain: dict[str, BenchmarkV26BucketMetrics] = Field(default_factory=dict)
    per_language: dict[str, BenchmarkV26BucketMetrics] = Field(default_factory=dict)
    per_analyzer: dict[str, BenchmarkV26BucketMetrics] = Field(default_factory=dict)
    overall: BenchmarkV26OverallMetrics = Field(default_factory=BenchmarkV26OverallMetrics)
    failed_cases: list[BenchmarkV26FailedCase] = Field(default_factory=list)
    passed: bool = False
    delta_vs_prior: BenchmarkV26Delta | None = None


class BenchmarkRunResponse(BaseModel):
    run_id: str
    created_at: str
    suite: BenchmarkSuite = "offline"
    status: Literal["passed", "failed"]
    duration_ms: int = 0
    call_chain: BenchmarkCallChainMetrics = Field(default_factory=BenchmarkCallChainMetrics)
    smoke_checks: list[BenchmarkSmokeCheckItem] = Field(default_factory=list)
    v14_corpus: BenchmarkV14CorpusMetrics | None = None
    v26_adversarial: BenchmarkV26AdversarialMetrics | None = None
    v31_frontier: BenchmarkV31FrontierMetrics | None = None
    summary: BenchmarkRunSummary


class BenchmarkRunsListResponse(BaseModel):
    runs: list[BenchmarkRunResponse] = Field(default_factory=list)
    running: bool = False
    max_history: int = MAX_BENCHMARK_HISTORY


class BenchmarkComparisonGroup(BaseModel):
    model: str
    prompt_template_name: str
    audit_profile: str
    engine_mode: str
    runs_count: int = 0
    completed_count: int = 0
    active_findings: int = 0
    rejected_fp_count: int = 0
    fp_reject_rate: float = 0.0
    dynamic_verified_count: int = 0
    dynamic_proof_rate: float = 0.0
    total_tokens: int = 0
    tokens_per_finding: float | None = None
    avg_duration_ms: int = 0
    memory_skipped_slices: int = 0


class BenchmarkComparisonResponse(BaseModel):
    groups: list[BenchmarkComparisonGroup] = Field(default_factory=list)
    total_tasks_analyzed: int = 0


# ============ Endpoints ============


@router.get(
    "/agent-tasks/{task_id}/telemetry-heatmap",
    response_model=TelemetryHeatmapResponse,
)
async def get_task_telemetry_heatmap(
    task_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> TelemetryHeatmapResponse:
    """Return zero-migration telemetry heatmap analytics for an authorized AgentTask."""
    task = await db.get(AgentTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    await require_project_permission(
        db,
        task.project_id,
        current_user,
        ProjectPermission.VIEW,
        detail="无权查看此任务遥测数据",
    )
    payload = await build_task_telemetry_heatmap(db, task)
    return TelemetryHeatmapResponse.model_validate(payload)


@router.get(
    "/benchmark-lab/runs",
    response_model=BenchmarkRunsListResponse,
)
async def get_benchmark_lab_runs(
    suite: BenchmarkSuite | None = Query(default=None),
    current_user: User = Depends(deps.get_current_user),
) -> BenchmarkRunsListResponse:
    """Return persisted offline benchmark run history (Mode A)."""
    del current_user
    payload = await asyncio.to_thread(list_offline_benchmark_runs, suite=suite)
    return BenchmarkRunsListResponse.model_validate(payload)


@router.post(
    "/benchmark-lab/run-offline",
    response_model=BenchmarkRunResponse,
)
async def trigger_offline_benchmark(
    suite: BenchmarkSuite = Query(default="offline"),
    current_user: User = Depends(deps.get_current_admin),
) -> BenchmarkRunResponse:
    """Trigger the deterministic offline benchmark suite (Mode A, admin only; HTTP 409 if running)."""
    del current_user
    try:
        payload = await run_benchmark_suite_locked(suite=suite)
    except BenchmarkAlreadyRunningError as exc:
        raise HTTPException(status_code=409, detail="离线基准评测正在运行中，请稍候") from exc
    return BenchmarkRunResponse.model_validate(payload)


@router.get(
    "/benchmark-lab/compare",
    response_model=BenchmarkComparisonResponse,
)
async def get_benchmark_lab_comparison(
    project_id: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=DEFAULT_COMPARE_LIMIT, ge=1, le=MAX_COMPARE_LIMIT),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> BenchmarkComparisonResponse:
    """Aggregate RBAC-accessible AgentTask runs by (model, prompt_template, profile, engine)."""
    payload = await build_model_prompt_comparison(
        db,
        current_user,
        project_id=project_id,
        limit=limit,
    )
    return BenchmarkComparisonResponse.model_validate(payload)
