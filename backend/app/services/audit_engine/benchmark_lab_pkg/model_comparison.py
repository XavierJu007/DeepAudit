"""Mode B: Model / Prompt A/B Historical Comparison (Strict RBAC)."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    require_project_permission,
)
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditSlice,
    CriticVerdict,
)
from app.models.project import Project
from app.models.user import User

from ..telemetry_analytics import sanitize_telemetry_text
from .storage import (
    _DYNAMIC_VERIFIED_TIERS,
    DEFAULT_COMPARE_LIMIT,
    MAX_COMPARE_LIMIT,
)


def _extract_task_model(task: AgentTask) -> str:
    provenance: dict[str, Any] = task.provenance if isinstance(task.provenance, dict) else {}
    llm_cfg: dict[str, Any] = task.llm_config if isinstance(task.llm_config, dict) else {}
    audit_plan: dict[str, Any] = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    for candidate in (
        provenance.get("model"),
        llm_cfg.get("model"),
        llm_cfg.get("llmModel"),
        audit_plan.get("model"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            cleaned = sanitize_telemetry_text(candidate, max_len=120)
            if cleaned:
                return cleaned
    return "unknown"


def _extract_prompt_template_name(task: AgentTask) -> str:
    provenance: dict[str, Any] = task.provenance if isinstance(task.provenance, dict) else {}
    audit_plan: dict[str, Any] = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    agent_cfg: dict[str, Any] = task.agent_config if isinstance(task.agent_config, dict) else {}
    for candidate in (
        provenance.get("prompt_template_name"),
        audit_plan.get("prompt_template_name"),
        agent_cfg.get("prompt_template_name"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            cleaned = sanitize_telemetry_text(candidate, max_len=120)
            if cleaned:
                return cleaned
    return "default"


def _task_duration_ms(task: AgentTask, orch_duration_ms: int | None) -> int:
    audit_plan: dict[str, Any] = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    raw_active = audit_plan.get("active_duration_ms")
    if isinstance(raw_active, (int, float)) and not isinstance(raw_active, bool) and raw_active > 0:
        return int(round(raw_active))
    if orch_duration_ms is not None and orch_duration_ms > 0:
        return int(orch_duration_ms)
    if task.started_at is not None and task.completed_at is not None:
        start = task.started_at if task.started_at.tzinfo else task.started_at.replace(tzinfo=UTC)
        end = (
            task.completed_at if task.completed_at.tzinfo else task.completed_at.replace(tzinfo=UTC)
        )
        delta_ms = int(round((end - start).total_seconds() * 1000))
        if delta_ms > 0:
            return delta_ms
    return 0


async def build_model_prompt_comparison(
    db: AsyncSession,
    current_user: User,
    *,
    project_id: str | None = None,
    limit: int = DEFAULT_COMPARE_LIMIT,
) -> dict[str, Any]:
    """Aggregate RBAC-accessible AgentTask history by (model, prompt_template, profile, engine)."""
    clean_project_id = (
        project_id.strip() if isinstance(project_id, str) and project_id.strip() else None
    )
    if clean_project_id is not None:
        await require_project_permission(
            db,
            clean_project_id,
            current_user,
            ProjectPermission.VIEW,
            detail="无权查看此项目的基准对比",
        )

    bounded_limit = max(1, min(int(limit or DEFAULT_COMPARE_LIMIT), MAX_COMPARE_LIMIT))
    stmt = (
        select(AgentTask)
        .join(Project, AgentTask.project_id == Project.id)
        .where(
            accessible_projects_filter(current_user),
            Project.is_active.is_(True),
        )
    )
    if clean_project_id is not None:
        stmt = stmt.where(AgentTask.project_id == clean_project_id)
    stmt = stmt.order_by(AgentTask.created_at.desc()).limit(bounded_limit)

    tasks = (await db.scalars(stmt)).all()
    if not tasks:
        return {"groups": [], "total_tasks_analyzed": 0}

    task_ids = [t.id for t in tasks]

    findings_rows = (
        await db.execute(
            select(
                AgentFinding.task_id,
                AgentFinding.critic_verdict,
                AgentFinding.verification_tier,
            ).where(AgentFinding.task_id.in_(task_ids))
        )
    ).all()
    findings_by_task: dict[str, list[tuple[str | None, str | None]]] = defaultdict(list)
    for tid, verdict, tier in findings_rows:
        findings_by_task[str(tid)].append((verdict, tier))

    orch_rows = (
        await db.execute(
            select(AgentTreeNode.task_id, AgentTreeNode.duration_ms).where(
                AgentTreeNode.task_id.in_(task_ids),
                AgentTreeNode.agent_id == "orchestrator",
            )
        )
    ).all()
    orch_duration_by_task: dict[str, int] = {
        str(tid): int(dur) for tid, dur in orch_rows if dur is not None
    }

    slice_rows = (
        await db.execute(
            select(
                AuditSlice.task_id,
                AuditSlice.status,
                AuditSlice.assigned_agent_id,
            ).where(AuditSlice.task_id.in_(task_ids))
        )
    ).all()
    reused_slices_by_task: dict[str, int] = defaultdict(int)
    for tid, sl_status, assigned_id in slice_rows:
        if (sl_status or "").strip().lower() == "skipped_memory" or (
            assigned_id or ""
        ).strip().lower() == "project-security-memory":
            reused_slices_by_task[str(tid)] += 1

    grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for task in tasks:
        task_id = str(task.id)
        key = (
            _extract_task_model(task),
            _extract_prompt_template_name(task),
            sanitize_telemetry_text(task.audit_profile or "standard", max_len=32).lower()
            or "standard",
            sanitize_telemetry_text(task.engine_mode or "standard", max_len=32).lower()
            or "standard",
        )
        bucket = grouped.get(key)
        if bucket is None:
            bucket = {
                "model": key[0],
                "prompt_template_name": key[1],
                "audit_profile": key[2],
                "engine_mode": key[3],
                "runs_count": 0,
                "completed_count": 0,
                "active_findings": 0,
                "rejected_fp_count": 0,
                "dynamic_verified_count": 0,
                "total_tokens": 0,
                "durations": [],
                "memory_skipped_slices": 0,
            }
            grouped[key] = bucket

        bucket["runs_count"] += 1
        if (task.status or "").strip().lower() == AgentTaskStatus.COMPLETED:
            bucket["completed_count"] += 1

        task_findings = findings_by_task.get(task_id)
        if task_findings:
            for verdict, tier in task_findings:
                if (verdict or "").strip().lower() == CriticVerdict.REJECTED_FP:
                    bucket["rejected_fp_count"] += 1
                else:
                    bucket["active_findings"] += 1
                    if (tier or "").strip().lower() in _DYNAMIC_VERIFIED_TIERS:
                        bucket["dynamic_verified_count"] += 1
        else:
            rejected = max(0, int(task.findings_rejected_fp or 0))
            active = max(0, int(task.findings_count or 0) - rejected)
            bucket["rejected_fp_count"] += rejected
            bucket["active_findings"] += active

        toks = max(0, int(task.tokens_used or 0))
        if toks == 0:
            toks = max(0, int(task.tokens_prompt or 0)) + max(0, int(task.tokens_completion or 0))
        bucket["total_tokens"] += toks

        dur_ms = _task_duration_ms(task, orch_duration_by_task.get(task_id))
        if dur_ms > 0:
            bucket["durations"].append(dur_ms)

        repo_stats: dict[str, Any] = task.repo_stats if isinstance(task.repo_stats, dict) else {}
        stats_skipped = repo_stats.get("slices_skipped_memory")
        stats_skipped_int = (
            max(0, int(stats_skipped))
            if isinstance(stats_skipped, (int, float)) and not isinstance(stats_skipped, bool)
            else 0
        )
        bucket["memory_skipped_slices"] += max(
            stats_skipped_int, reused_slices_by_task.get(task_id, 0)
        )

    groups: list[dict[str, Any]] = []
    for bucket in grouped.values():
        active_f = int(bucket["active_findings"])
        rejected_fp = int(bucket["rejected_fp_count"])
        dynamic_v = int(bucket["dynamic_verified_count"])
        total_candidates = active_f + rejected_fp
        durations = bucket["durations"]

        groups.append(
            {
                "model": bucket["model"],
                "prompt_template_name": bucket["prompt_template_name"],
                "audit_profile": bucket["audit_profile"],
                "engine_mode": bucket["engine_mode"],
                "runs_count": int(bucket["runs_count"]),
                "completed_count": int(bucket["completed_count"]),
                "active_findings": active_f,
                "rejected_fp_count": rejected_fp,
                "fp_reject_rate": (
                    round(rejected_fp / total_candidates, 4) if total_candidates > 0 else 0.0
                ),
                "dynamic_verified_count": dynamic_v,
                "dynamic_proof_rate": (round(dynamic_v / active_f, 4) if active_f > 0 else 0.0),
                "total_tokens": int(bucket["total_tokens"]),
                "tokens_per_finding": (
                    round(bucket["total_tokens"] / active_f, 1) if active_f > 0 else None
                ),
                "avg_duration_ms": (
                    int(round(sum(durations) / len(durations))) if durations else 0
                ),
                "memory_skipped_slices": int(bucket["memory_skipped_slices"]),
            }
        )

    groups.sort(
        key=lambda g: (
            -g["runs_count"],
            -g["active_findings"],
            g["model"],
            g["prompt_template_name"],
            g["audit_profile"],
            g["engine_mode"],
        )
    )
    return {
        "groups": groups,
        "total_tasks_analyzed": len(tasks),
    }


__all__ = [
    "_extract_prompt_template_name",
    "_extract_task_model",
    "_task_duration_ms",
    "build_model_prompt_comparison",
]
