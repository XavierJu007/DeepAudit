"""Task-local registries, locking, clamping, redaction, config encryption, and run claiming."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Literal, cast, overload
from uuid import uuid4

from sqlalchemy import ColumnElement, Executable, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

# isort: split
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
    encrypt_sensitive_data,
)
from app.core.permissions import ProjectPermission, user_has_project_permission_by_id
from app.models.agent_task import (
    AgentEvent,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    CriticVerdict,
    VerificationTier,
)
from app.models.project import Project
from app.models.user_config import UserConfig
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints
from app.utils.redaction import redact_secrets

from ..blackboard import models as board_models
from ..blind_reproducer import (
    strip_live_verification_secrets,
)
from ..pipeline import (
    AuditPipelineResult,
)
from ..runtime import RuntimeEvent, TaskEventBus
from ..runtime.gateway import is_recoverable_error
from . import _ps_attr

logger = logging.getLogger(__name__)

# Task-local runtime registries (per-process active tasks)
_running_asyncio_tasks: dict[str, asyncio.Task[Any]] = {}
_task_buses: dict[str, TaskEventBus] = {}
_cancel_events: dict[str, asyncio.Event] = {}
_process_nonce = uuid4().int >> 65
_PRESENCE_LOCK = -0x444155444954


def worker_instance_id() -> int:
    return _ps_attr("_process_nonce", _process_nonce) ^ os.getpid()


def worker_identity() -> dict[str, int]:
    return {
        "worker_instance": _ps_attr("worker_instance_id", worker_instance_id)(),
        "worker_pid": os.getpid(),
    }


@asynccontextmanager
async def worker_presence(db: AsyncSession) -> AsyncIterator[bool]:
    """A session lock lets startup distinguish live PostgreSQL workers from crashed ones."""
    if db.get_bind().dialect.name != "postgresql":
        yield True
        return
    key = _ps_attr("worker_instance_id", worker_instance_id)()
    async with cast(AsyncEngine, db.bind).connect() as connection:
        await connection.scalar(select(func.pg_advisory_lock(key)))
        first = cast(
            bool,
            await connection.scalar(
                select(func.pg_try_advisory_lock(_ps_attr("_PRESENCE_LOCK", _PRESENCE_LOCK)))
            ),
        )
        await connection.scalar(
            select(func.pg_advisory_lock_shared(_ps_attr("_PRESENCE_LOCK", _PRESENCE_LOCK)))
        )
        if first:
            await connection.scalar(
                select(func.pg_advisory_unlock(_ps_attr("_PRESENCE_LOCK", _PRESENCE_LOCK)))
            )
        await connection.commit()
        try:
            yield first
        finally:
            await connection.scalar(select(func.pg_advisory_unlock(key)))
            await connection.scalar(
                select(func.pg_advisory_unlock_shared(_ps_attr("_PRESENCE_LOCK", _PRESENCE_LOCK)))
            )
            await connection.commit()


_LIVE_ONLY_EVENTS = {"thinking_delta", "reasoning_delta"}
_LIVE_CHECKPOINT_TYPES = ("start", "turn", "tool_result", "write_intent")
_TERMINAL_EVENTS = {"task_complete", "task_cancel", "task_error", "task_end"}
_VALID_AUDIT_DOMAINS: frozenset[Literal["security", "quality", "performance", "all"]] = frozenset(
    {"security", "quality", "performance", "all"}
)
_VALID_ISSUE_DOMAINS: frozenset[Literal["security", "quality", "performance"]] = frozenset(
    {"security", "quality", "performance"}
)
_DOMAIN_REPORT_TITLES: dict[str, tuple[str, str]] = {
    "security": ("安全审计报告", "Security Audit Report"),
    "quality": ("代码质量审计报告", "Code Quality Audit Report"),
    "performance": ("性能审计报告", "Performance Audit Report"),
    "all": ("全维度审计报告", "Full-Stack Audit Report"),
}


async def _dispatch_task_alerts_safely(
    project_id: str,
    alert_summary: dict[str, Any],
    *,
    event: str,
) -> None:
    try:
        from app.services.outbound_notify import dispatch_task_alerts

        await dispatch_task_alerts(project_id, alert_summary, event=event)
    except Exception:
        logger.warning(
            "Non-fatal alert dispatch failure for project %s task %s",
            project_id,
            alert_summary.get("task_id"),
            exc_info=True,
        )


def normalize_audit_domain(raw: Any) -> Literal["security", "quality", "performance", "all"]:
    text = str(raw or "").strip().lower()
    if text in _VALID_AUDIT_DOMAINS:
        return text
    return "security"


def normalize_issue_domain(raw: Any) -> Literal["security", "quality", "performance"]:
    text = str(raw or "").strip().lower()
    if text in _VALID_ISSUE_DOMAINS:
        return text
    return "security"


def extract_domain_hotspots(task: AgentTask) -> dict[str, dict[str, Any]]:
    """Extract quality/performance hotspot summaries from repo_stats, recon_model, or summary."""
    raw_repo_stats = getattr(task, "repo_stats", None)
    repo_stats = raw_repo_stats if isinstance(raw_repo_stats, dict) else {}
    raw_recon_model = repo_stats.get("recon_model")
    recon_model = raw_recon_model if isinstance(raw_recon_model, dict) else {}
    raw_summary = getattr(task, "attack_surface_summary", None)
    summary = raw_summary if isinstance(raw_summary, dict) else {}
    out: dict[str, dict[str, Any]] = {}
    for key in ("quality_hotspots", "performance_hotspots"):
        for source in (repo_stats, recon_model, summary):
            val = source.get(key)
            if isinstance(val, dict) and val:
                out[key] = val
                break
    return out


_STATUS_MAP = {
    "running": AgentTaskStatus.RUNNING,
    "completed": AgentTaskStatus.COMPLETED,
    "partial": AgentTaskStatus.PARTIAL,
    "budget_exhausted": AgentTaskStatus.PARTIAL,
    "cancelled": AgentTaskStatus.CANCELLED,
    "timed_out": AgentTaskStatus.FAILED,
    "failed": AgentTaskStatus.FAILED,
}


def is_task_cancelled(task_id: str) -> bool:
    ev = _ps_attr("_cancel_events", _cancel_events).get(task_id)
    return bool(ev and ev.is_set())


def get_task_bus(task_id: str) -> TaskEventBus | None:
    return _ps_attr("_task_buses", _task_buses).get(task_id)


def task_timeout_seconds(task: AgentTask) -> float | None:
    timeout = task.timeout_seconds
    return timeout if timeout is not None and timeout > 0 else None


def request_task_cancel(task_id: str) -> bool:
    ev = _ps_attr("_cancel_events", _cancel_events).get(task_id)
    if ev is not None:
        ev.set()
    running = _ps_attr("_running_asyncio_tasks", _running_asyncio_tasks).get(task_id)
    if running and not running.done():
        running.cancel()
        return True
    return ev is not None


def _run_match(task_id: str, run_id: str, statuses: Sequence[str]) -> tuple[Any, ...]:
    return (
        AgentTask.id == task_id,
        AgentTask.audit_plan["run_id"].as_string() == run_id,
        AgentTask.status.in_(statuses),
    )


async def _lock_task_row(db: AsyncSession, task_id: str, match: Sequence[Any]) -> AgentTask | None:
    lock: Executable
    if db.get_bind().dialect.name == "sqlite":
        # SQLite ignores FOR UPDATE. Acquire the writer lock before reading the row.
        lock = (
            update(AgentTask)
            .where(*match)
            .values(updated_at=AgentTask.updated_at)
            .returning(AgentTask.id)
        )
    else:
        lock = select(AgentTask.id).where(*match).with_for_update()
    if await db.scalar(lock) is None:
        return None
    return await db.get(AgentTask, task_id, populate_existing=True)


async def locked_run_task(
    db: AsyncSession,
    task_id: str,
    run_id: str,
    statuses: Sequence[str] = (AgentTaskStatus.RUNNING,),
) -> AgentTask | None:
    """Fence writes in the same transaction as the ownership check."""
    return await _ps_attr("_lock_task_row", _lock_task_row)(
        db, task_id, _ps_attr("_run_match", _run_match)(task_id, run_id, statuses)
    )


class _InactiveRun(asyncio.CancelledError):
    """The database rejected this worker's write after cancellation or a new claim."""


async def _checkpoint_task(
    db: AsyncSession, task_id: str, run_id: str | None, status: str
) -> AgentTask | None:
    if run_id is None:
        task = await _ps_attr("_lock_task_row", _lock_task_row)(
            db, task_id, (AgentTask.id == task_id,)
        )
        if task and (task.audit_plan or {}).get("run_id"):
            raise _InactiveRun
        if task and task.status == AgentTaskStatus.CANCELLED and status != "cancelled":
            raise _InactiveRun
        return task
    allowed = (
        (AgentTaskStatus.RUNNING, status)
        if status in {"cancelled", "failed"}
        else (AgentTaskStatus.RUNNING,)
    )
    task = await _ps_attr("locked_run_task", locked_run_task)(db, task_id, run_id, allowed)
    if task is None:
        raise _InactiveRun
    return task


def runtime_event_to_sse_dict(event: RuntimeEvent) -> dict[str, Any]:
    """Serialize a live RuntimeEvent into the exact JSON frame expected by frontend useAgentAuditState."""
    payload = dict(event.payload or {})
    raw_artifact = payload.get("artifact")
    artifact = raw_artifact if isinstance(raw_artifact, dict) else {}
    event_type = event.event_type
    message = event.message
    if event_type == "progress" and event.message in {
        "baseline",
        "architect",
        "hunting",
        "critic",
        "verification",
        "reporting",
    }:
        sse_type = "phase_start"
    elif event_type == "artifact_submitted":
        art = payload.get("artifact_type") or artifact.get("artifact_type") or ""
        if art == "candidate_finding":
            sse_type = "finding_new"
            message = payload.get("title") or artifact.get("title") or message
        elif art == "slice_complete":
            sse_type = "slice_complete"
            message = artifact.get("summary") or message
        elif art == "critic_review":
            verdict = payload.get("verdict") or artifact.get("verdict") or ""
            sse_type = "finding_rejected_fp" if verdict == "rejected_fp" else "finding_update"
            fid = payload.get("finding_id") or artifact.get("finding_id") or ""
            message = f"{verdict.upper()} · {fid}" if verdict else message
        elif art == "verification_record":
            sse_type = "finding_verified"
            tier = payload.get("verification_tier") or artifact.get("verification_tier") or ""
            status = payload.get("verification_status") or artifact.get("verification_status") or ""
            fid = payload.get("finding_id") or artifact.get("finding_id") or ""
            message = f"{status.upper()} ({tier}) · {fid}" if (status or tier) else message
        else:
            sse_type = event_type
    else:
        sse_type = event_type

    finding_id = payload.get("finding_id") or artifact.get("finding_id")
    return {
        "id": f"{event.task_id}-{event.sequence}",
        "task_id": event.task_id,
        "event_type": sse_type,
        "type": sse_type,
        "agent_id": event.agent_id,
        "agent_role": event.agent_role,
        "phase": event.phase,
        "message": message,
        "payload": payload,
        "tool_name": payload.get("tool_name") or payload.get("name"),
        "tool_input": payload.get("arguments") or payload.get("input"),
        "tool_output": payload.get("output") or payload.get("preview"),
        "tool_duration_ms": payload.get("duration_ms"),
        "finding_id": finding_id,
        "tokens_used": payload.get("tokens_used") or 0,
        "metadata": payload,
        "sequence": event.sequence,
        "timestamp": event.timestamp.isoformat()
        if event.timestamp
        else _ps_attr("datetime", datetime).now(UTC).isoformat(),
    }


def _clean_pg_value(value: Any) -> Any:
    """Recursively strip NUL bytes which PostgreSQL TEXT/JSON reject."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {
            str(k).replace("\x00", ""): _ps_attr("_clean_pg_value", _clean_pg_value)(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_ps_attr("_clean_pg_value", _clean_pg_value)(v) for v in value]
    if isinstance(value, tuple):
        return [_ps_attr("_clean_pg_value", _clean_pg_value)(v) for v in value]
    return value


@overload
def _clamp(value: str, limit: int) -> str: ...
@overload
def _clamp(value: str | None, limit: int) -> str | None: ...
def _clamp(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    cleaned = str(value).replace("\x00", "")
    return cleaned[:limit] if len(cleaned) > limit else cleaned


_INTERRUPTED_AGENT_STATUSES = {"failed", "max_iterations", "timed_out", "budget_exhausted"}
_MAX_INTERRUPTION_REASON_CHARS = 220
_ROLE_LABELS = {
    "architect": "Architect",
    "hunter": "Hunter",
    "critic": "Critic",
    "verifier": "Verifier",
    "orchestrator": "Orchestrator",
}


def _humanize_interruption_reason(
    status: str,
    raw_summary: str | None,
    iterations: int = 0,
    *,
    zh: bool = True,
) -> str:
    """Normalize and redact an agent interruption summary for display."""
    cleaned = re.sub(r"\s+", " ", redact_secrets((raw_summary or "").strip())).strip()
    if len(cleaned) > _MAX_INTERRUPTION_REASON_CHARS:
        cleaned = cleaned[: _MAX_INTERRUPTION_REASON_CHARS - 1].rstrip() + "…"

    if status == "max_iterations" and (not cleaned or cleaned == "max_iterations"):
        return (
            f"达到最大迭代轮数上限（{iterations} 轮），未在限定轮数内完成提交"
            if zh
            else f"Reached max iterations ({iterations}) without completing submission"
        )
    if cleaned == "Agent time limit exceeded":
        return (
            "单 Agent 执行超时 (Agent time limit exceeded)" if zh else "Agent time limit exceeded"
        )
    if cleaned == "Agent stalled on repeated tool calls":
        return (
            "连续重复调用相同工具陷入停滞 (Agent stalled on repeated tool calls)"
            if zh
            else "Agent stalled on repeated tool calls"
        )
    if cleaned.startswith("Missing required "):
        return f"未提交必需结果 ({cleaned})" if zh else cleaned
    if cleaned.startswith("Interrupted write "):
        return f"写入操作意外中断 ({cleaned})" if zh else cleaned
    if cleaned:
        return cleaned
    if status == "timed_out":
        return "执行超时" if zh else "Timed out"
    if status == "budget_exhausted":
        return "预算耗尽" if zh else "Budget exhausted"
    return f"异常终止 ({status})" if zh else f"Interrupted ({status})"


def _collect_interruption_reasons(
    snapshot: AuditPipelineResult,
    *,
    zh: bool = True,
) -> list[dict[str, Any]]:
    """Extract structured, redacted interruption records from agent nodes, slices, or warnings."""
    reasons: list[dict[str, Any]] = []
    for node in snapshot.agent_nodes:
        if node.role == "orchestrator" or node.agent_id == "orchestrator":
            continue
        if node.status not in _INTERRUPTED_AGENT_STATUSES:
            continue
        reasons.append(
            {
                "agent_id": node.agent_id,
                "agent_name": node.name,
                "role": node.role,
                "status": node.status,
                "slice_id": node.slice_id,
                "iterations": int(node.iterations or 0),
                "reason": _ps_attr("_humanize_interruption_reason", _humanize_interruption_reason)(
                    node.status,
                    node.result_summary,
                    int(node.iterations or 0),
                    zh=zh,
                ),
            }
        )
    if reasons or snapshot.status != "partial":
        return reasons

    for sl in snapshot.slices:
        if sl.status == "failed":
            reasons.append(
                {
                    "agent_id": sl.assigned_agent_id,
                    "agent_name": sl.title or sl.slice_id,
                    "role": "hunter",
                    "status": "failed",
                    "slice_id": sl.slice_id,
                    "iterations": 0,
                    "reason": (
                        f"切片「{sl.title or sl.slice_id}」未完成"
                        if zh
                        else f"Slice '{sl.title or sl.slice_id}' failed"
                    ),
                }
            )
    for warning in snapshot.warnings:
        text = str(warning or "").strip()
        if not text or "自动断点重试" in text or "自动续跑" in text:
            continue
        reasons.append(
            {
                "agent_id": None,
                "agent_name": None,
                "role": None,
                "status": "warning",
                "slice_id": None,
                "iterations": 0,
                "reason": _ps_attr("_humanize_interruption_reason", _humanize_interruption_reason)(
                    "failed", text, zh=zh
                ),
            }
        )
    return reasons


def _format_partial_error_message(
    snapshot: AuditPipelineResult,
    reasons: list[dict[str, Any]],
    *,
    zh: bool = True,
) -> str:
    """Build a concise partial-completion banner message that explains why the audit stopped."""
    parts: list[str] = []
    skipped_scope = int((snapshot.repo_stats or {}).get("slices_skipped_scope") or 0)
    if skipped_scope == 0 and snapshot.slices:
        skipped_scope = sum(1 for s in snapshot.slices if s.status == "skipped_scope")
    effective_total = max(0, snapshot.coverage.slices_total - skipped_scope)
    if effective_total > 0:
        parts.append(
            f"已完成 {snapshot.coverage.slices_completed}/{effective_total} 个切片"
            if zh
            else f"completed {snapshot.coverage.slices_completed}/{effective_total} slices"
        )
    snippets: list[str] = []
    seen: set[str] = set()
    for item in reasons:
        role = _ROLE_LABELS.get(str(item.get("role") or ""), str(item.get("role") or ""))
        name = str(item.get("agent_name") or "").strip()
        reason_text = str(item.get("reason") or "").strip()
        if not reason_text:
            continue
        if role and name:
            label = f"[{role} · {name}] {reason_text}"
        elif name:
            label = f"[{name}] {reason_text}"
        else:
            label = reason_text
        if label in seen:
            continue
        seen.add(label)
        snippets.append(label)
        if len(snippets) >= 2:
            break
    if snippets:
        joined = "；".join(snippets) if zh else "; ".join(snippets)
        if len(reasons) > 2:
            joined = (
                f"{joined} 等共 {len(reasons)} 项异常"
                if zh
                else f"{joined} (+{len(reasons) - 2} more)"
            )
        parts.append(f"中断原因：{joined}" if zh else f"Reason: {joined}")

    if zh:
        detail = f"（{'；'.join(parts)}）" if parts else ""
        return f"审计尚未完整完成{detail}，可点击断点续跑继续审计。"
    detail = f" ({'; '.join(parts)})" if parts else ""
    return f"Audit finished partially{detail}. Click Resume to continue from the latest checkpoint."


def sanitize_agent_config(agent_config: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a sanitized copy of task.agent_config with staging credentials/ciphertext stripped."""
    return strip_live_verification_secrets(agent_config)


def _is_candidate_verified(cand: board_models.CandidateFinding) -> bool:
    if cand.critic_verdict == CriticVerdict.REJECTED_FP:
        return False
    tier = cand.verification_tier
    v_status = cand.verification_status
    if tier == VerificationTier.UNREPRODUCIBLE or v_status in {
        "unreproducible",
        "report_incomplete",
    }:
        return False
    if tier == VerificationTier.TIER_A_LIVE_VERIFIED or v_status == "live_confirmed":
        return True
    if tier == VerificationTier.TIER_A_POC:
        return v_status in {"confirmed", "live_confirmed", None}
    return v_status == "confirmed"


def compute_verification_breakdown(findings: Sequence[Any]) -> dict[str, int]:
    """Count active (non-rejected_fp) findings by verification tier including v13 live tiers."""
    counts = {
        "tier_a_live_verified": 0,
        "tier_a_poc": 0,
        "tier_b_script": 0,
        "tier_c_static": 0,
        "unreproducible": 0,
        "unverified": 0,
    }
    for item in findings:
        critic = (
            item.get("critic_verdict")
            if isinstance(item, dict)
            else getattr(item, "critic_verdict", None)
        )
        if critic == CriticVerdict.REJECTED_FP:
            continue
        tier = str(
            (
                item.get("verification_tier")
                if isinstance(item, dict)
                else getattr(item, "verification_tier", None)
            )
            or VerificationTier.UNVERIFIED
        )
        if tier in counts:
            counts[tier] += 1
        else:
            counts["unverified"] += 1
    return counts


def _keep_committed_progress(selected: dict[str, Any], latest: dict[str, Any]) -> dict[str, Any]:
    """Use the selected conversation where work is outstanding, keeping later writes and charges."""
    if latest.get("source_revision") != selected.get("source_revision") or (
        latest.get("source_fingerprint")
        and selected.get("source_fingerprint") != latest["source_fingerprint"]
    ):
        return latest
    for aid, saved in selected.get("nodes", {}).items():
        current = latest["nodes"].get(aid)
        key = saved.get("slice_id")
        ckpt = selected.get("slice_checkpoints", {}).get(key) or saved.get("checkpoint_state") or {}
        if (
            not current
            or ckpt.get("agent_id") != aid
            or ckpt.get("version") != 1
            or not ckpt.get("state")
            or current["status"] in {"completed", "superseded"}
        ):
            continue
        # Never rewind across a completed tool call or an unresolved write intent.
        current_ckpt = latest["slice_checkpoints"].get(key) or current["checkpoint_state"]
        current_state = current_ckpt.get("state", {})
        if (
            current_ckpt.get("agent_id", aid) != aid
            or current["tool_calls"] > saved["tool_calls"]
            or current_state.get("in_flight_write")
        ):
            continue
        latest["nodes"][aid] = saved
        if key in latest["slice_checkpoints"]:
            latest["slice_checkpoints"][key] = ckpt
    return latest


def _encrypt_role_models(role_models: Any) -> Any:
    if not isinstance(role_models, dict):
        return role_models
    encrypted: dict[str, Any] = {}
    for role, spec in role_models.items():
        if not isinstance(spec, dict):
            encrypted[role] = spec
            continue
        copied = dict(spec)
        for key_field in ("apiKey", "api_key"):
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw.strip():
                copied[key_field] = encrypt_sensitive_data(raw.strip())
        encrypted[role] = copied
    return encrypted


def _decrypt_role_models(role_models: Any) -> Any:
    if not isinstance(role_models, dict):
        return role_models
    decrypted: dict[str, Any] = {}
    for role, spec in role_models.items():
        if not isinstance(spec, dict):
            decrypted[role] = spec
            continue
        copied = dict(spec)
        for key_field in ("apiKey", "api_key"):
            raw = copied.get(key_field)
            if isinstance(raw, str) and raw:
                copied[key_field] = decrypt_sensitive_data(raw)
        decrypted[role] = copied
    return decrypted


async def _load_user_config_bundle(
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    user_id: str | None,
) -> dict[str, Any]:
    if not user_id:
        return {"llmConfig": {}, "otherConfig": {}}
    async with session_factory() as db:
        await load_runtime_allowed_endpoints(db)
        result = await db.execute(select(UserConfig).where(UserConfig.user_id == user_id))
        row = result.scalar_one_or_none()
        if row is None:
            return {"llmConfig": {}, "otherConfig": {}}
        try:
            llm_cfg = decrypt_config(json.loads(row.llm_config or "{}"), SENSITIVE_LLM_FIELDS)
            if isinstance(llm_cfg.get("roleModels"), dict):
                llm_cfg["roleModels"] = _ps_attr("_decrypt_role_models", _decrypt_role_models)(
                    llm_cfg["roleModels"]
                )
        except Exception:
            llm_cfg = {}
        try:
            other_cfg = decrypt_config(json.loads(row.other_config or "{}"), SENSITIVE_OTHER_FIELDS)
        except Exception:
            other_cfg = {}
        return {"llmConfig": llm_cfg, "otherConfig": other_cfg}


async def _claim_run(
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    task_id: str,
    run_id: str,
    *,
    resume: bool,
    scheduled: bool,
) -> tuple[AgentTask, Any, Any, int] | None:
    eligible: ColumnElement[bool] = AgentTask.status.in_([AgentTaskStatus.PENDING])
    if resume:
        eligible = (AgentTask.status == AgentTaskStatus.RUNNING) & AgentTask.audit_plan[
            "resume_requested"
        ].as_boolean()
        if not scheduled:
            eligible = or_(
                eligible,
                AgentTask.status.in_(
                    [
                        AgentTaskStatus.FAILED,
                        AgentTaskStatus.CANCELLED,
                        AgentTaskStatus.PAUSED,
                        AgentTaskStatus.PARTIAL,
                        AgentTaskStatus.COMPLETED,
                    ]
                ),
            )
    now = _ps_attr("datetime", datetime).now(UTC)
    async with session_factory() as db:
        task = await db.scalar(
            update(AgentTask)
            .where(
                AgentTask.id == task_id,
                AgentTask.engine_version == "v2",
                eligible,
            )
            .values(
                status=AgentTaskStatus.RUNNING,
                started_at=func.coalesce(AgentTask.started_at, now),
                completed_at=None,
                error_message=None,
            )
            .returning(AgentTask)
        )
        if task is None:
            return None
        plan = dict(task.audit_plan or {})
        queued = plan.pop("resume_requested", False)
        checkpoint_id = plan.pop("requested_checkpoint_id", None)
        active = plan.get("active_duration_ms")
        if active is None and resume:
            active = await db.scalar(
                select(AgentTreeNode.duration_ms).where(
                    AgentTreeNode.task_id == task_id, AgentTreeNode.agent_id == "orchestrator"
                )
            )
        task.audit_plan = {
            **plan,
            **_ps_attr("worker_identity", worker_identity)(),
            "run_id": run_id,
            "auto_retry_count": plan.get("auto_retry_count", 0),
            "run_started_at": now.isoformat(),
            "active_duration_ms": int(active or 0),
        }
        if not resume:
            task.current_phase = "baseline"
        last_sequence = await db.scalar(
            select(func.max(AgentEvent.sequence)).where(AgentEvent.task_id == task_id)
        )
        await db.commit()
        return task, queued, checkpoint_id, last_sequence or 0


def _should_auto_resume_partial(
    pipeline_result: AuditPipelineResult | None,
    *,
    cancel_event: asyncio.Event,
    auto_resume_enabled: bool,
    auto_resume_rounds: int,
    max_rounds: int,
) -> tuple[bool, int, tuple[str, ...]]:
    """Return whether a partial v2 audit run should automatically resume from its checkpoint."""
    if (
        pipeline_result is None
        or pipeline_result.status != "partial"
        or cancel_event.is_set()
        or not auto_resume_enabled
        or auto_resume_rounds >= max_rounds
    ):
        return False, 0, ()
    for node in pipeline_result.agent_nodes:
        if node.status == "failed" and not is_recoverable_error(node.result_summary or ""):
            return False, 0, ()
    # Intentional profile exclusions ("skipped_scope") and budget caps ("skipped_budget")
    # are NEVER treated as incomplete slices requiring automatic resume.
    unfinished_slices = [
        s for s in pipeline_result.slices if s.status in {"failed", "running", "pending"}
    ]
    unfinished_critics = [
        f
        for f in pipeline_result.findings
        if getattr(f, "hard_gate_passed", False) and getattr(f, "critic_verdict", None) is None
    ]
    verifier_failed = any(
        n.role == "verifier" and n.status in {"failed", "max_iterations"}
        for n in pipeline_result.agent_nodes
    )
    unfinished_verifiers = (
        [
            f
            for f in pipeline_result.findings
            if getattr(f, "critic_verdict", None) in {"accepted", "downgraded"}
            and getattr(f, "verification_status", None) in {None, "", "unverified"}
        ]
        if verifier_failed
        else []
    )
    if not unfinished_slices and not unfinished_critics and not unfinished_verifiers:
        return False, 0, ()
    sig = tuple(
        sorted(
            [
                *(f"slice:{s.slice_id}" for s in unfinished_slices),
                *(f"critic:{f.finding_id}" for f in unfinished_critics),
                *(f"verifier:{f.finding_id}" for f in unfinished_verifiers),
            ]
        )
    )
    return True, len(sig), sig


async def _authorized_worker_project(
    db: AsyncSession, project_id: str, creator_id: str
) -> tuple[Project, bool]:
    project = await db.get(Project, project_id)
    if project is None:
        raise ValueError("关联项目不存在")
    allowed, is_admin = await user_has_project_permission_by_id(
        db, project, creator_id, ProjectPermission.SCAN
    )
    if not allowed:
        raise ValueError("无权审计此项目")
    return project, is_admin


_EVENT_EXPORT_BATCH_SIZE = 250
