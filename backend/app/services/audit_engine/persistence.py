"""Task-local runtime registry, DB persistence bridge, and Markdown/JSON report builders for v2 audits."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from sqlalchemy import and_, delete, func, insert, literal, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

# isort: split
from app.core.config import settings
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
    encrypt_sensitive_data,
)
from app.core.permissions import ProjectPermission, user_has_project_permission_by_id
from app.models.agent_task import (
    AgentCheckpoint,
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditSastSignal,
    AuditSlice,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.project import Project
from app.models.prompt_template import PromptTemplate
from app.models.user_config import UserConfig
from app.services.finding_diff import compute_finding_fingerprint
from app.services.finding_localization_service import localized_finding_attr
from app.services.git_ssh_service import GitSSHOperations
from app.services.llm import LLMError, LLMService
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints
from app.services.llm.factory import LLMFactory
from app.services.llm.types import FatalLLMError
from app.services.masking import resolve_effective_policy
from app.services.nornelle_stream_hub import publish_nornelle_event_sync_or_async
from app.services.report_locale import ReportLocale
from app.services.suppression_store import get_active_suppression_map
from app.utils.redaction import redact_log_value, redact_secrets
from app.utils.repo_utils import repository_token

from .agents.budget import AuditTokenBudget
from .agents.prompts import is_chinese_output, normalize_output_language
from .audit_domain import classify_finding_domain
from .blackboard import models as board_models
from .blackboard.store import apply_blackboard_delta
from .blind_reproducer import (
    redact_blind_repro_payload,
    sanitize_live_verification_for_response,
    strip_live_verification_secrets,
)
from .ensemble import (
    decrypt_ensemble_config,
    sanitize_ensemble_config,
)
from .extensions import get_audit_engine_provider
from .pipeline import (
    AgentTreeNodeRecord,
    AuditPipelineConfig,
    AuditPipelineResult,
    _compact_agent_checkpoint,
    build_ensemble_pass_llms,
    build_role_llm_overrides,
    build_role_llm_service,
    merge_role_models,
    run_standalone_audit,
    sanitize_role_models,
)
from .runtime import RuntimeEvent, TaskEventBus
from .runtime.gateway import is_recoverable_error
from .workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    resolve_git_commit_sha,
    workspace_fingerprint,
)

logger = logging.getLogger(__name__)

# Task-local runtime registries (per-process active tasks)
_running_asyncio_tasks: dict[str, asyncio.Task] = {}
_task_buses: dict[str, TaskEventBus] = {}
_cancel_events: dict[str, asyncio.Event] = {}
_process_nonce = uuid4().int >> 65
_PRESENCE_LOCK = -0x444155444954


def worker_instance_id() -> int:
    return _process_nonce ^ os.getpid()


def worker_identity() -> dict[str, int]:
    return {"worker_instance": worker_instance_id(), "worker_pid": os.getpid()}


@asynccontextmanager
async def worker_presence(db):
    """A session lock lets startup distinguish live PostgreSQL workers from crashed ones."""
    if db.get_bind().dialect.name != "postgresql":
        yield True
        return
    key = worker_instance_id()
    async with db.bind.connect() as connection:
        await connection.scalar(select(func.pg_advisory_lock(key)))
        first = await connection.scalar(select(func.pg_try_advisory_lock(_PRESENCE_LOCK)))
        await connection.scalar(select(func.pg_advisory_lock_shared(_PRESENCE_LOCK)))
        if first:
            await connection.scalar(select(func.pg_advisory_unlock(_PRESENCE_LOCK)))
        await connection.commit()
        try:
            yield first
        finally:
            await connection.scalar(select(func.pg_advisory_unlock(key)))
            await connection.scalar(select(func.pg_advisory_unlock_shared(_PRESENCE_LOCK)))
            await connection.commit()


_LIVE_ONLY_EVENTS = {"thinking_delta", "reasoning_delta"}
_LIVE_CHECKPOINT_TYPES = ("start", "turn", "tool_result", "write_intent")
_TERMINAL_EVENTS = {"task_complete", "task_cancel", "task_error", "task_end"}
_VALID_AUDIT_DOMAINS = frozenset({"security", "quality", "performance", "all"})
_VALID_ISSUE_DOMAINS = frozenset({"security", "quality", "performance"})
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
    return text if text in _VALID_AUDIT_DOMAINS else "security"  # type: ignore[return-value]


def normalize_issue_domain(raw: Any) -> Literal["security", "quality", "performance"]:
    text = str(raw or "").strip().lower()
    return text if text in _VALID_ISSUE_DOMAINS else "security"  # type: ignore[return-value]


def extract_domain_hotspots(task: AgentTask) -> dict[str, dict[str, Any]]:
    """Extract quality/performance hotspot summaries from repo_stats, recon_model, or summary."""
    raw_repo_stats = getattr(task, "repo_stats", None)
    repo_stats = raw_repo_stats if isinstance(raw_repo_stats, dict) else {}
    recon_model = (
        repo_stats.get("recon_model") if isinstance(repo_stats.get("recon_model"), dict) else {}
    )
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
    ev = _cancel_events.get(task_id)
    return bool(ev and ev.is_set())


def get_task_bus(task_id: str) -> TaskEventBus | None:
    return _task_buses.get(task_id)


def task_timeout_seconds(task: AgentTask) -> float | None:
    timeout = task.timeout_seconds
    return timeout if timeout is not None and timeout > 0 else None


def request_task_cancel(task_id: str) -> bool:
    ev = _cancel_events.get(task_id)
    if ev is not None:
        ev.set()
    running = _running_asyncio_tasks.get(task_id)
    if running and not running.done():
        running.cancel()
        return True
    return ev is not None


def _run_match(task_id, run_id, statuses):
    return (
        AgentTask.id == task_id,
        AgentTask.audit_plan["run_id"].as_string() == run_id,
        AgentTask.status.in_(statuses),
    )


async def _lock_task_row(db, task_id, match):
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


async def locked_run_task(db, task_id, run_id, statuses=(AgentTaskStatus.RUNNING,)):
    """Fence writes in the same transaction as the ownership check."""
    return await _lock_task_row(db, task_id, _run_match(task_id, run_id, statuses))


class _InactiveRun(asyncio.CancelledError):
    """The database rejected this worker's write after cancellation or a new claim."""


async def _checkpoint_task(db, task_id, run_id, status):
    if run_id is None:
        task = await _lock_task_row(db, task_id, (AgentTask.id == task_id,))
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
    task = await locked_run_task(db, task_id, run_id, allowed)
    if task is None:
        raise _InactiveRun
    return task


def runtime_event_to_sse_dict(event: RuntimeEvent) -> dict[str, Any]:
    """Serialize a live RuntimeEvent into the exact JSON frame expected by frontend useAgentAuditState."""
    payload = dict(event.payload or {})
    artifact = payload.get("artifact") if isinstance(payload.get("artifact"), dict) else {}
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
        else datetime.now(UTC).isoformat(),
    }


def _clean_pg_value(value: Any) -> Any:
    """Recursively strip NUL bytes which PostgreSQL TEXT/JSON reject."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {str(k).replace("\x00", ""): _clean_pg_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_pg_value(v) for v in value]
    if isinstance(value, tuple):
        return [_clean_pg_value(v) for v in value]
    return value


def _clamp(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    cleaned = str(value).replace("\x00", "")
    return cleaned[:limit] if len(cleaned) > limit else cleaned


async def _add_checkpoint(db, task: AgentTask, record: dict) -> None:
    # Both callers hold the task row lock through the journal and node updates.
    agent_id = _clamp(record["agent_id"], 50)
    kind = _clamp(record.get("checkpoint_type", "auto"), 30)
    live_scope = (
        AgentCheckpoint.task_id == task.id,
        AgentCheckpoint.agent_id == agent_id,
        AgentCheckpoint.checkpoint_type.in_(_LIVE_CHECKPOINT_TYPES),
    )
    live_id = None
    state = record["state_data"]
    plan = task.audit_plan or {}
    metadata = record.get("metadata")
    revision = plan.get("source_revision")
    revision_scope = (
        (AgentCheckpoint.checkpoint_metadata["source_revision"].as_string() == revision,)
        if revision
        else ()
    )
    live_scope += revision_scope
    if revision:
        metadata = {**(metadata or {}), "source_revision": revision}
    masking_enabled = (
        bool(plan["masking_enabled"])
        if "masking_enabled" in plan
        else bool((task.provenance or {}).get("masking_enabled", False))
    )
    metadata = {
        **(metadata or {}),
        "masking": {
            "enabled": masking_enabled,
            "policy_version": "v1",
            "format_version": "v1",
        },
    }
    if agent_id == "orchestrator" and "blackboard" in state and plan.get("source_fingerprint"):
        state = {
            **state,
            "source_fingerprint": plan["source_fingerprint"],
            "source_revision": revision,
        }
    if agent_id != "orchestrator":
        if kind in _LIVE_CHECKPOINT_TYPES:
            live_id = await db.scalar(
                select(AgentCheckpoint.id)
                .where(*live_scope)
                .order_by(AgentCheckpoint.created_at.desc(), AgentCheckpoint.id.desc())
                .limit(1)
            )
        elif kind == "completed":
            state = _compact_agent_checkpoint(state)
            await db.execute(delete(AgentCheckpoint).where(*live_scope))
    elif kind == "review":
        review_name = _clamp(record.get("checkpoint_name"), 255)
        live_id = await db.scalar(
            select(AgentCheckpoint.id)
            .where(
                AgentCheckpoint.task_id == task.id,
                AgentCheckpoint.agent_id == "orchestrator",
                AgentCheckpoint.checkpoint_type == "review",
                AgentCheckpoint.checkpoint_name == review_name,
                *revision_scope,
            )
            .order_by(AgentCheckpoint.created_at.desc(), AgentCheckpoint.id.desc())
            .limit(1)
        )
    values = {
        "iteration": record.get("iteration", 0),
        "status": _clamp(record["status"], 30),
        "total_tokens": record.get("total_tokens", 0),
        "tool_calls": record.get("tool_calls", 0),
        "findings_count": record.get("findings_count", 0),
        "checkpoint_type": kind,
        "checkpoint_name": _clamp(record.get("checkpoint_name"), 255),
        "state_data": json.dumps(_clean_pg_value(state), ensure_ascii=False, allow_nan=False),
        "checkpoint_metadata": _clean_pg_value(metadata),
        "created_at": datetime.now(UTC),
    }
    if live_id is not None:
        await db.execute(
            update(AgentCheckpoint).where(AgentCheckpoint.id == live_id).values(**values)
        )
    else:
        db.add(
            AgentCheckpoint(
                task_id=task.id,
                agent_id=agent_id,
                agent_name=_clamp(record["agent_name"], 255),
                agent_type=_clamp(record["agent_type"], 50),
                parent_agent_id=_clamp(record.get("parent_agent_id"), 50),
                **values,
            )
        )
    count = plan.get("checkpoint_count")
    if count is None or (agent_id != "orchestrator" and kind == "completed"):
        await db.flush()
        count = await db.scalar(
            select(func.count())
            .select_from(AgentCheckpoint)
            .where(AgentCheckpoint.task_id == task.id)
        )
    elif live_id is None:
        count += 1
    task.audit_plan = {
        **plan,
        "auto_retry_count": plan.get("auto_retry_count", 0),
        "checkpoint_count": count,
        "resumable": record["agent_id"] != "orchestrator" or record["status"] != "completed",
    }


def _write_slice(db, task_id, s: board_models.AuditSlice, row):
    slice_key = _clamp(s.slice_id, 255) or s.slice_id[:255]
    if row is None:
        row = AuditSlice(
            id=str(uuid4()),
            task_id=task_id,
            slice_key=slice_key,
            slice_type=_clamp(s.slice_type, 32) or "module",
            title=_clamp(s.title, 500) or slice_key,
        )
        db.add(row)
    row.slice_type = _clamp(s.slice_type, 32) or "module"
    row.title = _clamp(s.title, 500) or slice_key
    row.priority = _clamp(s.priority, 2) or "P1"
    row.target_files = _clean_pg_value(list(s.target_files))
    row.entry_points = _clean_pg_value(list(s.entry_points))
    row.signal_ids = _clean_pg_value(list(s.signal_ids))
    row.status = _clamp(s.status, 32) or "pending"
    row.assigned_agent_id = _clamp(s.assigned_agent_id, 64)
    row.findings_count = int(s.findings_count or 0)
    row.duration_ms = int(s.duration_ms or 0)
    if s.status == "completed" and row.completed_at is None:
        row.completed_at = datetime.now(UTC)
    return row


def _write_node(db, task_id, node: AgentTreeNodeRecord, row, slice_id):
    if row is None:
        row = AgentTreeNode(task_id=task_id, agent_id=_clamp(node.agent_id, 50))
        db.add(row)
    row.agent_name = _clamp(node.name, 255)
    row.agent_type = row.role = _clamp(node.role, 50)
    row.parent_agent_id = _clamp(node.parent_agent_id, 50)
    row.depth, row.slice_id = node.depth, slice_id
    row.status = _clamp(node.status, 30)
    row.result_summary = _clean_pg_value(node.result_summary)
    row.findings_count, row.iterations = node.findings_count, node.iterations
    row.tool_calls, row.tokens_used, row.duration_ms = (
        node.tool_calls,
        node.tokens_used,
        node.duration_ms,
    )
    state = node.checkpoint_state
    if node.status == "completed" and node.agent_id != "orchestrator":
        state = _compact_agent_checkpoint(state)
    row.checkpoint_state = _clean_pg_value(state)


def _checkpoint_node(record: dict) -> AgentTreeNodeRecord:
    state = record["state_data"]
    meta = record.get("metadata") or {}
    run_state = state.get("state", {})
    return AgentTreeNodeRecord(
        agent_id=record["agent_id"],
        name=record["agent_name"],
        role=record["agent_type"],
        parent_agent_id=record.get("parent_agent_id"),
        slice_id=state.get("slice_id") or meta.get("slice_id"),
        depth=meta.get("depth", 1),
        status=record["status"],
        iterations=record.get("iteration", 0),
        tool_calls=record.get("tool_calls", 0),
        tokens_used=record.get("total_tokens", 0),
        findings_count=record.get("findings_count", 0),
        duration_ms=meta.get("duration_ms", run_state.get("duration_ms", 0)),
        result_summary=meta.get("result_summary")
        or run_state.get("error")
        or run_state.get("final_text", ""),
        checkpoint_state=state,
    )


async def persist_checkpoint(
    session_factory, task_id: str, record: dict, *, snapshot=None, run_id=None
) -> None:
    """Commit the journal and its materialized state together."""
    if snapshot is not None:
        await sync_pipeline_state(
            session_factory, task_id, snapshot, checkpoint=record, run_id=run_id
        )
        return
    async with session_factory() as db:
        task = await _checkpoint_task(db, task_id, run_id, record["status"])
        if task is None:
            return
        await _add_checkpoint(db, task, record)
        if record.get("checkpoint_type") == "slice_state":
            elapsed = record["metadata"]["active_duration_ms"]
            task.audit_plan = {
                **task.audit_plan,
                "active_duration_ms": max(elapsed, task.audit_plan.get("active_duration_ms", 0)),
                "run_started_at": datetime.now(UTC).isoformat(),
            }
            for value in record["metadata"]["blackboard_delta"]["slices"].values():
                item = board_models.AuditSlice.model_validate(value)
                row = await db.scalar(
                    select(AuditSlice).where(
                        AuditSlice.task_id == task_id,
                        AuditSlice.slice_key == _clamp(item.slice_id, 255),
                    )
                )
                was_completed = bool(row and row.status == "completed")
                if row is None:
                    task.slices_total += 1
                _write_slice(db, task_id, item, row)
                task.slices_completed += int(item.status == "completed") - int(was_completed)
        elif record["agent_id"] != "orchestrator":
            node = _checkpoint_node(record)
            row = await db.scalar(
                select(AgentTreeNode).where(
                    AgentTreeNode.task_id == task_id,
                    AgentTreeNode.agent_id == _clamp(node.agent_id, 50),
                )
            )
            slice_row = (
                await db.scalar(
                    select(AuditSlice).where(
                        AuditSlice.task_id == task_id, AuditSlice.slice_key == node.slice_id
                    )
                )
                if node.slice_id
                else None
            )
            if slice_row and node.status == "running" and slice_row.status != "completed":
                slice_row.status, slice_row.assigned_agent_id = "running", node.agent_id
            _write_node(db, task_id, node, row, slice_row.id if slice_row else None)
            if usage := record.get("task_usage"):
                task.tokens_used, task.tokens_prompt = usage["total_tokens"], usage["prompt_tokens"]
                task.tokens_completion, task.tokens_cached = (
                    usage["completion_tokens"],
                    usage["cached_tokens"],
                )
        await db.commit()


async def persist_runtime_event(
    session_factory: Callable, event: RuntimeEvent, *, run_id=None
) -> None:
    """Persist durable runtime events to agent_events (skipping high-volume token deltas)."""
    if event.event_type in _LIVE_ONLY_EVENTS:
        return
    frame = runtime_event_to_sse_dict(event)
    try:
        async with session_factory() as db:
            values = {
                "id": str(uuid4()),
                "task_id": event.task_id,
                "event_type": _clamp(frame["event_type"], 50) or "info",
                "phase": _clamp(frame["phase"], 50),
                "message": _clean_pg_value(frame["message"]),
                "agent_id": _clamp(frame["agent_id"], 64),
                "payload": _clean_pg_value(frame["payload"]),
                "tool_name": _clamp(frame["tool_name"], 100),
                "tool_input": _clean_pg_value(frame["tool_input"]),
                "tool_output": _clean_pg_value(frame["tool_output"]),
                "tool_duration_ms": frame["tool_duration_ms"],
                "finding_id": _clamp(frame["finding_id"], 36),
                "tokens_used": int(frame["tokens_used"] or 0),
                "event_metadata": _clean_pg_value(
                    {"agent_role": event.agent_role, **(frame["payload"] or {})}
                ),
                "sequence": event.sequence,
            }
            if run_id is None:
                db.add(AgentEvent(**values))
            else:
                # Serialize the append against a new claim or cancellation in a single
                # statement. The final event follows its matching terminal snapshot.
                outcome = (event.payload or {}).get("status")
                terminal = event.event_type in ("task_complete", "error") and outcome in _STATUS_MAP
                statuses = (
                    (AgentTaskStatus.RUNNING, _STATUS_MAP[outcome])
                    if terminal
                    else (AgentTaskStatus.RUNNING,)
                )
                table = AgentEvent.__table__
                columns = [literal(value, type_=table.c[key].type) for key, value in values.items()]
                owned = (
                    select(*columns)
                    .select_from(AgentTask)
                    .where(*_run_match(event.task_id, run_id, statuses))
                    .with_for_update(read=True)
                )
                written = await db.scalar(
                    insert(table).from_select(list(values), owned).returning(table.c.id)
                )
                if written is None and not terminal:
                    raise _InactiveRun
            await db.commit()
    except Exception:
        logger.exception(
            "Failed to persist runtime event %s for task %s", event.event_type, event.task_id
        )


async def _sync_notes(db, task_id, notes, delta):
    """Reconcile just the touched keys. Custom rules are a list and may share a name."""
    values = []
    filters = []
    for field, kind, fallback in (
        ("defense_primitives", "defense", "defense"),
        ("function_summaries", "function_summary", "fn"),
    ):
        records = notes.get(field) or (notes.get("defenses") if kind == "defense" else {}) or {}
        keys = records if delta is None else delta.get(field, {})
        if not keys:
            continue
        changed_keys = (
            {_clamp(str(key), 500) or fallback for key in keys} if delta is not None else None
        )
        for key, payload in records.items():
            note_key = _clamp(str(key), 500) or fallback
            if changed_keys is not None and note_key not in changed_keys:
                continue
            author = payload.get("author_agent_id") if isinstance(payload, dict) else None
            values.append((kind, note_key, payload, author))
        if changed_keys is not None:
            filters.append(
                (AuditBlackboardNote.note_type == kind)
                & AuditBlackboardNote.note_key.in_(changed_keys)
            )

    if delta is None or "taint_spec" in delta:
        filters.append(AuditBlackboardNote.note_type == "taint_spec")
        spec = notes.get("taint_spec") or {}
        if any(spec.get(k) for k in ("sources", "sinks", "sanitizers", "notes")):
            values.append(("taint_spec", "project_taint_spec", spec, None))
    if delta is None or "custom_rules" in delta:
        filters.append(AuditBlackboardNote.note_type == "custom_rule")
        for idx, note in enumerate(notes.get("custom_rules") or []):
            payload = note.get("payload", note) if isinstance(note, dict) else {"value": note}
            key = _clamp(str(payload.get("rule_name") or f"rule-{idx}"), 500)
            values.append(
                (
                    "custom_rule",
                    key,
                    payload,
                    note.get("author_agent_id") if isinstance(note, dict) else None,
                )
            )

    query = select(AuditBlackboardNote).where(AuditBlackboardNote.task_id == task_id)
    if delta is not None:
        if not filters:
            return
        query = query.where(or_(*filters))
    existing = defaultdict(deque)
    for row in await db.scalars(
        query.order_by(AuditBlackboardNote.created_at, AuditBlackboardNote.id)
    ):
        existing[row.note_type, row.note_key].append(row)
    for kind, key, payload, author in values:
        rows = existing[kind, key]
        if rows:
            row = rows.popleft()
        else:
            row = AuditBlackboardNote(
                task_id=task_id, note_type=kind, note_key=key, created_at=datetime.now(UTC)
            )
            db.add(row)
        row.payload = _clean_pg_value(payload)
        row.author_agent_id = _clamp(author, 64)
    for rows in existing.values():
        for obsolete in rows:
            await db.delete(obsolete)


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
                "reason": _humanize_interruption_reason(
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
                "reason": _humanize_interruption_reason("failed", text, zh=zh),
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
    tier = cand.verification_tier or VerificationTier.UNVERIFIED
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


async def sync_pipeline_state(
    session_factory: Callable,
    task_id: str,
    snapshot: AuditPipelineResult,
    *,
    checkpoint: dict | None = None,
    run_id: str | None = None,
) -> None:
    """Synchronize an AuditPipelineResult phase snapshot into PostgreSQL tables."""
    sampled_at = datetime.now(UTC)
    async with session_factory() as db:
        task = await _checkpoint_task(db, task_id, run_id, snapshot.status)
        if task is None:
            return
        prev_status = task.status
        active_suppressions = get_active_suppression_map(task.project_id) if task.project_id else {}

        # 1. Upsert slices and maintain slice_key -> DB UUID map
        existing_slices = {
            row.slice_key: row
            for row in (await db.execute(select(AuditSlice).where(AuditSlice.task_id == task_id)))
            .scalars()
            .all()
        }
        slice_id_map: dict[str, str] = {}
        for s in snapshot.slices:
            key = _clamp(s.slice_id, 255)
            row = _write_slice(db, task_id, s, existing_slices.get(key))
            existing_slices[key] = row
            slice_id_map[s.slice_id] = row.id
        # The planner can merge provisional Architect slices after their first durable write.
        current_slice_ids = set(slice_id_map.values())
        obsolete = [
            row.id
            for row in existing_slices.values()
            if row.status == "pending" and row.id not in current_slice_ids
        ]
        if obsolete:
            await db.execute(delete(AuditSlice).where(AuditSlice.id.in_(obsolete)))

        # 2. Upsert SAST signals and maintain signal_id -> DB UUID map
        existing_signals = {
            (row.raw_metadata or {}).get("signal_id", row.id): row
            for row in (
                await db.execute(select(AuditSastSignal).where(AuditSastSignal.task_id == task_id))
            )
            .scalars()
            .all()
        }
        signal_id_map: dict[str, str] = {}
        for sig in snapshot.signals:
            row = existing_signals.get(sig.signal_id)
            if row is None:
                row = AuditSastSignal(
                    id=str(uuid4()),
                    task_id=task_id,
                    tool_name=_clamp(sig.tool_name, 100) or "sast",
                    rule_id=_clamp(sig.rule_id, 255) or "unknown",
                    severity=_clamp(sig.severity, 20) or "medium",
                    file_path=_clamp(sig.file_path, 500) or "",
                    message=_clean_pg_value(sig.message) or "",
                )
                db.add(row)
                existing_signals[sig.signal_id] = row
            row.cwe_id = _clamp(sig.cwe_id, 32)
            row.severity = _clamp(sig.severity, 20) or "medium"
            row.line_start = sig.line_start
            row.line_end = sig.line_end
            row.message = _clean_pg_value(sig.message) or ""
            row.snippet = _clean_pg_value(sig.snippet)
            row.cluster_key = _clamp(sig.cluster_key, 500)
            row.triage_status = _clamp(sig.triage_status, 32) or "pending"
            row.raw_metadata = _clean_pg_value(
                {"signal_id": sig.signal_id, "linked_candidate_id": sig.linked_finding_id}
            )
            signal_id_map[sig.signal_id] = row.id

        await db.flush()

        # 3. Upsert findings (preserving accepted, downgraded, unreviewed, and rejected_fp)
        repo_stats_payload = _clean_pg_value(dict(snapshot.repo_stats or {}))
        gate_dict = (
            repo_stats_payload.get("live_confirmation_gate")
            if isinstance(repo_stats_payload.get("live_confirmation_gate"), dict)
            else None
        )
        gate_states = (
            gate_dict.get("finding_states")
            if gate_dict and isinstance(gate_dict.get("finding_states"), dict)
            else {}
        )
        gate_is_verified = (
            gate_dict.get("finding_is_verified")
            if gate_dict and isinstance(gate_dict.get("finding_is_verified"), dict)
            else {}
        )
        patch_verification_map = (
            repo_stats_payload.get("patch_verification")
            if isinstance(repo_stats_payload.get("patch_verification"), dict)
            else {}
        )
        persisted_verified_count = 0
        suppressed_candidate_ids: set[str] = set()
        active_candidate_entries: list[tuple[str, str]] = []
        existing_findings = {
            (row.finding_metadata or {}).get("candidate_id", row.id): row
            for row in (
                await db.execute(select(AgentFinding).where(AgentFinding.task_id == task_id))
            )
            .scalars()
            .all()
        }
        finding_id_map: dict[str, str] = {}
        new_finding_events: list[dict[str, Any]] = []
        untitled_fallback = (
            "未命名漏洞发现"
            if is_chinese_output((task.audit_plan or {}).get("output_language"))
            else "Untitled finding"
        )
        for cand in snapshot.findings:
            row = existing_findings.get(cand.finding_id)
            is_new_finding = row is None
            prev_title = row.title if row is not None else None
            prev_description = row.description if row is not None else None
            prev_meta = (
                row.finding_metadata
                if row is not None and isinstance(row.finding_metadata, dict)
                else {}
            )
            if row is None:
                row = AgentFinding(
                    id=str(uuid4()),
                    task_id=task_id,
                    vulnerability_type=_clamp(cand.vulnerability_type, 100) or "other",
                    severity=_clamp(cand.severity.lower(), 20) or "medium",
                    title=_clamp(cand.title, 500) or untitled_fallback,
                )
                db.add(row)
                existing_findings[cand.finding_id] = row

            chain_dicts = _clean_pg_value([step.model_dump() for step in cand.evidence_chain])
            primary_snippet = chain_dicts[-1].get("code_snippet") if chain_dicts else None
            preconditions = (
                "\n".join(cand.attack_preconditions)
                if isinstance(cand.attack_preconditions, list)
                else cand.attack_preconditions
            )
            tier = cand.verification_tier or VerificationTier.UNVERIFIED
            if cand.critic_verdict == CriticVerdict.REJECTED_FP:
                is_verified = False
                confirmation_state: str | None = "rejected_fp" if gate_dict is not None else None
            else:
                if cand.finding_id in gate_is_verified:
                    is_verified = bool(gate_is_verified[cand.finding_id])
                else:
                    is_verified = _is_candidate_verified(cand)
                if cand.finding_id in gate_states:
                    confirmation_state = str(gate_states[cand.finding_id])
                elif gate_dict is not None:
                    confirmation_state = "confirmed" if is_verified else "needs_review"
                else:
                    confirmation_state = None
            human_triaged = {
                FindingStatus.FIXED,
                FindingStatus.WONT_FIX,
                FindingStatus.ACCEPTED_RISK,
                FindingStatus.CLOSED,
                FindingStatus.CONFIRMED,
            }
            if row.status in human_triaged:
                status = row.status
            elif cand.critic_verdict == CriticVerdict.REJECTED_FP:
                status = FindingStatus.FALSE_POSITIVE
            elif (
                tier == VerificationTier.UNREPRODUCIBLE
                or cand.verification_status
                in {
                    "unreproducible",
                    "report_incomplete",
                }
                or confirmation_state == "needs_review"
            ):
                status = FindingStatus.NEEDS_REVIEW
            elif is_verified:
                status = FindingStatus.VERIFIED
            elif (
                cand.critic_verdict == CriticVerdict.DOWNGRADED
                or cand.reachability == "internal_unproven"
            ):
                status = FindingStatus.NEEDS_REVIEW
            else:
                status = FindingStatus.NEW

            row.vulnerability_type = _clamp(cand.vulnerability_type, 100) or "other"
            row.severity = _clamp(cand.severity.lower(), 20) or "medium"
            row.original_severity = _clamp((cand.original_severity or cand.severity).lower(), 20)
            row.title = _clamp(cand.title, 500) or untitled_fallback
            row.description = _clean_pg_value(cand.summary or cand.title)
            row.file_path = _clamp(cand.file_path, 500)
            row.line_start = cand.line_start
            row.line_end = cand.line_end
            row.function_name = _clamp(cand.symbol_name, 255)
            row.code_snippet = _clean_pg_value(primary_snippet)
            row.code_context = _clean_pg_value(cand.code_context)
            row.cwe_id = _clamp(cand.cwe_id, 32)
            row.evidence_chain = chain_dicts
            row.dataflow_path = (
                [
                    {
                        "step": s["step"],
                        "role": s["role"],
                        "file_path": s["file_path"],
                        "line_start": s["line_start"],
                        "line_end": s["line_end"],
                        "symbol": s.get("symbol"),
                        "explanation": s.get("explanation"),
                    }
                    for s in chain_dicts
                ]
                if chain_dicts
                else None
            )
            row.hard_gate_passed = cand.hard_gate_passed
            row.critic_verdict = _clamp(cand.critic_verdict, 32)
            row.critic_confidence = cand.critic_confidence
            row.critic_reasoning = _clean_pg_value(cand.critic_reasoning)
            row.counter_evidence = _clean_pg_value(list(cand.counter_evidence))
            row.attack_preconditions = _clean_pg_value(preconditions) or None
            row.verification_tier = (
                _clamp(cand.verification_tier or VerificationTier.UNVERIFIED, 32)
                or VerificationTier.UNVERIFIED
            )
            row.is_verified = is_verified
            row.status = _clamp(status, 30) or FindingStatus.NEW
            row.has_poc = bool(cand.poc_script)
            row.poc_code = _clean_pg_value(cand.poc_script)
            row.poc_output = (
                None
                if row.verification_tier == VerificationTier.TIER_C_STATIC
                else _clean_pg_value(cand.poc_output)
            )
            row.poc_steps = (
                _clean_pg_value(list(cand.reproduction_steps)) if cand.reproduction_steps else None
            )
            row.suggestion = _clean_pg_value(cand.remediation_guide)
            row.fix_description = _clean_pg_value(cand.remediation_guide)
            row.fix_code = _clean_pg_value(cand.fix_diff)
            row.slice_id = slice_id_map.get(cand.slice_id) if cand.slice_id else None
            row.signal_id = signal_id_map.get(cand.signal_id) if cand.signal_id else None
            row.fingerprint = _clamp(cand.fingerprint or row.generate_fingerprint(), 64)
            framework_caveat = row.verification_tier == VerificationTier.TIER_B_SCRIPT
            safe_blind_repro = (
                redact_blind_repro_payload(cand.blind_repro)
                if isinstance(cand.blind_repro, dict)
                else None
            )
            next_meta: dict[str, Any] = {
                "candidate_id": cand.finding_id,
                "author_agent_id": cand.author_agent_id,
                "verification_status": cand.verification_status,
                "hard_gate_errors": list(cand.hard_gate_errors),
                "grounding_status": cand.grounding_status,
                "reachability": cand.reachability,
                "caller_checked": cand.caller_checked,
                "defense_checked": cand.defense_checked,
                "framework_caveat": framework_caveat,
            }
            if confirmation_state is not None:
                next_meta["confirmation_state"] = confirmation_state
            if cand.verification_artifact is not None:
                next_meta["verification_artifact"] = cand.verification_artifact
            if cand.expected_observation is not None:
                next_meta["expected_observation"] = cand.expected_observation
            if safe_blind_repro is not None:
                next_meta["blind_repro"] = safe_blind_repro
            if isinstance(cand.ensemble_meta, dict):
                next_meta["ensemble_meta"] = cand.ensemble_meta
            elif isinstance(prev_meta.get("ensemble_meta"), dict):
                next_meta["ensemble_meta"] = prev_meta["ensemble_meta"]
            raw_issue_domain = getattr(cand, "issue_domain", None)
            if raw_issue_domain is not None:
                next_meta["issue_domain"] = normalize_issue_domain(raw_issue_domain)
            else:
                next_meta["issue_domain"] = normalize_issue_domain(prev_meta.get("issue_domain"))
            raw_domain_metrics = getattr(cand, "domain_metrics", None)
            if isinstance(raw_domain_metrics, dict):
                next_meta["domain_metrics"] = raw_domain_metrics
            elif isinstance(prev_meta.get("domain_metrics"), dict):
                next_meta["domain_metrics"] = prev_meta["domain_metrics"]
            pv_entry = patch_verification_map.get(cand.finding_id)
            if pv_entry is None and row.id:
                pv_entry = patch_verification_map.get(row.id)
            if not isinstance(pv_entry, dict) and isinstance(cand.verification_artifact, dict):
                art_pv = cand.verification_artifact.get("patch_verification")
                if isinstance(art_pv, dict):
                    pv_entry = art_pv
            effective_pv = (
                pv_entry
                if isinstance(pv_entry, dict)
                else (
                    prev_meta.get("patch_verification")
                    if isinstance(prev_meta.get("patch_verification"), dict)
                    else None
                )
            )
            if effective_pv is not None:
                next_meta["patch_verification"] = effective_pv
                pv_status = str(effective_pv.get("patch_status") or "").strip()
                if pv_status:
                    next_meta["patch_status"] = pv_status
                pv_summary = effective_pv.get("summary_excerpt")
                if pv_summary is None:
                    pv_summary = effective_pv.get("patch_summary")
                if isinstance(pv_summary, str) and pv_summary.strip():
                    next_meta["patch_summary"] = pv_summary.strip()
                if "repaired" in effective_pv or "patch_repaired" in effective_pv:
                    next_meta["patch_repaired"] = bool(
                        effective_pv.get("repaired")
                        if "repaired" in effective_pv
                        else effective_pv.get("patch_repaired")
                    )
                pv_sha = effective_pv.get("applied_diff_sha256")
                if isinstance(pv_sha, str) and pv_sha.strip():
                    next_meta["applied_diff_sha256"] = pv_sha.strip()
            cached_translations = prev_meta.get("translations")
            if (
                isinstance(cached_translations, dict)
                and cached_translations
                and prev_title == row.title
                and prev_description == row.description
            ):
                next_meta["translations"] = cached_translations
            cand_fp = compute_finding_fingerprint(
                {
                    "file_path": row.file_path,
                    "vulnerability_type": row.vulnerability_type,
                    "cwe_id": row.cwe_id,
                    "code_snippet": row.code_snippet,
                    "title": row.title,
                    "description": row.description,
                }
            )
            supp_rule = active_suppressions.get(cand_fp) if active_suppressions else None
            if supp_rule is not None:
                next_meta["suppression"] = {"active": True, **supp_rule}
                if cand.critic_verdict != CriticVerdict.REJECTED_FP:
                    suppressed_candidate_ids.add(cand.finding_id)
            elif cand.critic_verdict != CriticVerdict.REJECTED_FP:
                active_candidate_entries.append((cand_fp, str(row.severity or "").lower()))
            row.finding_metadata = _clean_pg_value(next_meta)

            prev_vr = (
                dict(row.verification_result) if isinstance(row.verification_result, dict) else {}
            )
            prev_vr.update(
                {
                    "verification_tier": row.verification_tier,
                    "verification_status": cand.verification_status,
                    "framework_caveat": framework_caveat,
                }
            )
            if safe_blind_repro is not None:
                prev_vr["blind_repro"] = safe_blind_repro
            if isinstance(pv_entry, dict):
                prev_vr["patch_verification"] = pv_entry
            row.verification_result = _clean_pg_value(prev_vr)

            if is_verified and row.verified_at is None:
                row.verified_at = datetime.now(UTC)
            if row.is_verified and cand.finding_id not in suppressed_candidate_ids:
                persisted_verified_count += 1
            if is_new_finding and cand.critic_verdict != CriticVerdict.REJECTED_FP:
                new_finding_events.append(
                    {
                        "task_id": task_id,
                        "finding_id": row.id,
                        "title": redact_secrets(row.title or "")[:200],
                        "severity": row.severity,
                        "vulnerability_type": row.vulnerability_type,
                        "file_path": row.file_path,
                        "verification_tier": row.verification_tier,
                    }
                )
            finding_id_map[cand.finding_id] = row.id

        # Link triaged signals to persisted finding IDs
        for sig in snapshot.signals:
            if sig.linked_finding_id and sig.linked_finding_id in finding_id_map:
                sig_row = existing_signals.get(sig.signal_id)
                if sig_row is not None:
                    sig_row.linked_finding_id = finding_id_map[sig.linked_finding_id]

        # 4. Sync blackboard notes
        notes = snapshot.blackboard_notes or {}
        defenses_map = notes.get("defense_primitives") or notes.get("defenses") or {}
        delta = ((checkpoint or {}).get("metadata") or {}).get("blackboard_delta")
        await _sync_notes(db, task_id, notes, delta)

        # 5. Upsert AgentTreeNodes
        existing_nodes = {
            row.agent_id: row
            for row in (
                await db.execute(select(AgentTreeNode).where(AgentTreeNode.task_id == task_id))
            )
            .scalars()
            .all()
        }
        for node in snapshot.agent_nodes:
            aid = _clamp(node.agent_id, 50) or node.agent_id[:50]
            _write_node(db, task_id, node, existing_nodes.get(aid), slice_id_map.get(node.slice_id))
            if node.agent_id == "orchestrator":
                plan = task.audit_plan or {}
                task.audit_plan = {
                    **plan,
                    "active_duration_ms": max(
                        int(plan.get("active_duration_ms") or 0), int(node.duration_ms or 0)
                    ),
                    # The active total includes this sample. Interpolate only time after it.
                    "run_started_at": sampled_at.isoformat()
                    if snapshot.status == "running"
                    else plan.get("run_started_at"),
                }

        # 6. Update AgentTask aggregates
        non_rejected_findings = [
            f for f in snapshot.findings if f.critic_verdict != CriticVerdict.REJECTED_FP
        ]
        active_findings = [
            f for f in non_rejected_findings if f.finding_id not in suppressed_candidate_ids
        ]
        suppressed_count = len(non_rejected_findings) - len(active_findings)
        rejected_findings = [
            f for f in snapshot.findings if f.critic_verdict == CriticVerdict.REJECTED_FP
        ]
        analyzed_files = {
            path for s in snapshot.slices if s.status == "completed" for path in s.target_files
        }
        files_with_findings = {f.file_path for f in active_findings if f.file_path}

        zh = normalize_output_language((task.audit_plan or {}).get("output_language")) != "en-US"
        interruption_reasons = (
            _collect_interruption_reasons(snapshot, zh=zh)
            if snapshot.status in {"partial", "budget_exhausted", "failed", "timed_out"}
            else []
        )
        task.status = _STATUS_MAP.get(snapshot.status, AgentTaskStatus.RUNNING)
        task.current_phase = snapshot.phase
        task.current_step = f"阶段: {snapshot.phase}"
        if snapshot.slices:
            skipped_scope_count = sum(1 for s in snapshot.slices if s.status == "skipped_scope")
            if skipped_scope_count or "slices_skipped_scope" in repo_stats_payload:
                repo_stats_payload["slices_skipped_scope"] = skipped_scope_count
        breakdown = compute_verification_breakdown(active_findings)
        telemetry_dict = (
            dict(repo_stats_payload.get("stage_telemetry"))
            if isinstance(repo_stats_payload.get("stage_telemetry"), dict)
            else {}
        )
        existing_vb = (
            dict(telemetry_dict.get("verification_breakdown"))
            if isinstance(telemetry_dict.get("verification_breakdown"), dict)
            else {}
        )
        merged_vb = {**existing_vb, **breakdown}
        telemetry_dict["verification_breakdown"] = merged_vb
        repo_stats_payload["stage_telemetry"] = telemetry_dict
        task.repo_stats = repo_stats_payload
        summary_payload: dict[str, Any] = {
            "languages": (snapshot.repo_stats or {}).get("languages", {}),
            "entrypoints_count": sum(len(s.entry_points) for s in snapshot.slices),
            "defenses_count": len(defenses_map),
            "warnings": _clean_pg_value(list(snapshot.warnings)),
            "active_findings_count": len(active_findings),
            "suppressed_count": suppressed_count,
        }
        if interruption_reasons:
            summary_payload["interruption_reasons"] = _clean_pg_value(interruption_reasons)
        recon_model = (
            repo_stats_payload.get("recon_model")
            if isinstance(repo_stats_payload.get("recon_model"), dict)
            else None
        )
        if recon_model is not None:
            for hotspot_key in ("quality_hotspots", "performance_hotspots"):
                hotspot_val = recon_model.get(hotspot_key)
                if (
                    hotspot_key not in repo_stats_payload
                    and isinstance(hotspot_val, dict)
                    and hotspot_val
                ):
                    repo_stats_payload[hotspot_key] = hotspot_val
        for mirror_key in (
            "code_stats",
            "framework_truth",
            "second_order_bridges",
            "business_logic_hypotheses",
            "gadget_reachability",
            "fullstack_gaps",
            "live_authz_probe",
            "live_confirmation_gate",
            "quality_hotspots",
            "performance_hotspots",
        ):
            if mirror_key in repo_stats_payload and repo_stats_payload[mirror_key] is not None:
                summary_payload[mirror_key] = _clean_pg_value(repo_stats_payload[mirror_key])
        task.attack_surface_summary = summary_payload
        task.total_files = int((snapshot.repo_stats or {}).get("total_files", 0) or 0)
        task.indexed_files = task.total_files
        task.analyzed_files = len(analyzed_files)
        task.files_with_findings = len(files_with_findings)
        task.slices_total = snapshot.coverage.slices_total
        task.slices_completed = snapshot.coverage.slices_completed
        task.signals_total = snapshot.coverage.signals_total
        task.signals_triaged = snapshot.coverage.signals_triaged

        task.findings_count = len(active_findings)
        task.verified_count = persisted_verified_count
        task.false_positive_count = len(rejected_findings)
        task.findings_rejected_fp = len(rejected_findings)
        task.critical_count = sum(1 for f in active_findings if f.severity.lower() == "critical")
        task.high_count = sum(1 for f in active_findings if f.severity.lower() == "high")
        task.medium_count = sum(1 for f in active_findings if f.severity.lower() == "medium")
        task.low_count = sum(1 for f in active_findings if f.severity.lower() == "low")

        task.total_iterations = sum(n.iterations for n in snapshot.agent_nodes)
        task.tool_calls_count = sum(n.tool_calls for n in snapshot.agent_nodes)
        task.tokens_prompt = snapshot.usage.prompt_tokens
        task.tokens_completion = snapshot.usage.completion_tokens
        task.tokens_cached = snapshot.usage.cached_tokens
        task.tokens_used = snapshot.usage.total_tokens
        task.estimated_cost_usd = snapshot.usage.cost_usd
        if snapshot.security_score is not None:
            task.security_score = float(snapshot.security_score)
            task.quality_score = float(snapshot.security_score)
        else:
            task.security_score = None
        if snapshot.error:
            task.error_message = _clean_pg_value(snapshot.error)
        elif snapshot.status == "budget_exhausted":
            cost_used = snapshot.usage.cost_usd or 0.0
            if task.max_cost_usd is not None and cost_used >= task.max_cost_usd:
                task.error_message = (
                    f"费用预算已耗尽（已消耗 ${cost_used:.4f} / ${task.max_cost_usd:.4f}，"
                    f"Token {task.tokens_used:,}），已完成 {task.slices_completed}/{task.slices_total} 个切片；"
                    "可点击断点续跑继续审计。"
                    if zh
                    else f"Cost budget exhausted (${cost_used:.4f} / ${task.max_cost_usd:.4f}, "
                    f"{task.tokens_used:,} tokens), completed {task.slices_completed}/{task.slices_total} slices. "
                    "Click Resume to continue from the latest checkpoint."
                )
            else:
                budget_cap = f" / {task.token_budget:,}" if task.token_budget else ""
                task.error_message = (
                    f"Token 预算已耗尽（已消耗 {task.tokens_used:,}{budget_cap}），"
                    f"已完成 {task.slices_completed}/{task.slices_total} 个切片；"
                    "可点击断点续跑继续审计。"
                    if zh
                    else f"Token budget exhausted ({task.tokens_used:,}{budget_cap} tokens), "
                    f"completed {task.slices_completed}/{task.slices_total} slices. "
                    "Click Resume to continue from the latest checkpoint."
                )
        elif snapshot.status == "partial":
            task.error_message = _clean_pg_value(
                _format_partial_error_message(snapshot, interruption_reasons, zh=zh)
            )
        else:
            task.error_message = None
        if (
            task.status
            in {
                AgentTaskStatus.COMPLETED,
                AgentTaskStatus.PARTIAL,
                AgentTaskStatus.FAILED,
                AgentTaskStatus.CANCELLED,
            }
            and task.completed_at is None
        ):
            task.completed_at = datetime.now(UTC)

        alert_dispatch_info: tuple[str, str, dict[str, Any]] | None = None
        if (
            task.status
            in {
                AgentTaskStatus.COMPLETED,
                AgentTaskStatus.PARTIAL,
                AgentTaskStatus.FAILED,
            }
            and prev_status != task.status
            and task.project_id
        ):
            prior_task_id = await db.scalar(
                select(AgentTask.id)
                .where(
                    AgentTask.project_id == task.project_id,
                    AgentTask.status == AgentTaskStatus.COMPLETED,
                    AgentTask.id != task.id,
                )
                .order_by(AgentTask.created_at.desc(), AgentTask.id.desc())
                .limit(1)
            )
            if prior_task_id is not None:
                prior_rows = (
                    await db.execute(
                        select(
                            AgentFinding.file_path,
                            AgentFinding.vulnerability_type,
                            AgentFinding.cwe_id,
                            AgentFinding.code_snippet,
                            AgentFinding.title,
                            AgentFinding.description,
                        ).where(
                            AgentFinding.task_id == prior_task_id,
                            AgentFinding.critic_verdict.is_(None)
                            | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                        )
                    )
                ).all()
                prior_fps = {
                    compute_finding_fingerprint(
                        {
                            "file_path": pr.file_path,
                            "vulnerability_type": pr.vulnerability_type,
                            "cwe_id": pr.cwe_id,
                            "code_snippet": pr.code_snippet,
                            "title": pr.title,
                            "description": pr.description,
                        }
                    )
                    for pr in prior_rows
                }
                new_entries = [
                    (fp, sev) for fp, sev in active_candidate_entries if fp not in prior_fps
                ]
            else:
                new_entries = list(active_candidate_entries)
            new_findings_count = len(new_entries)
            new_critical_high_count = sum(
                1 for _, sev in new_entries if sev in {"critical", "high"}
            )
            alert_event = (
                "audit_failed" if task.status == AgentTaskStatus.FAILED else "audit_completed"
            )
            alert_dispatch_info = (
                task.project_id,
                alert_event,
                {
                    "task_id": task.id,
                    "task_name": task.name or task.id,
                    "status": task.status,
                    "audit_domain": normalize_audit_domain(
                        (task.audit_plan or {}).get("audit_domain")
                    ),
                    "findings_count": len(active_findings),
                    "active_findings_count": len(active_findings),
                    "suppressed_count": suppressed_count,
                    "critical_count": task.critical_count,
                    "high_count": task.high_count,
                    "medium_count": task.medium_count,
                    "low_count": task.low_count,
                    "new_findings_count": new_findings_count,
                    "new_critical_high_count": new_critical_high_count,
                    "error_message": task.error_message,
                },
            )

        terminal_status_event: tuple[str, dict[str, Any]] | None = None
        if (
            task.status in {AgentTaskStatus.COMPLETED, AgentTaskStatus.FAILED}
            and prev_status != task.status
            and task.project_id
        ):
            terminal_status_event = (
                task.project_id,
                {
                    "task_id": task.id,
                    "task_name": task.name or task.id,
                    "previous_status": prev_status,
                    "status": task.status,
                    "findings_count": len(active_findings),
                    "critical_count": task.critical_count,
                    "high_count": task.high_count,
                    "medium_count": task.medium_count,
                    "low_count": task.low_count,
                    "error_message": redact_secrets(task.error_message)[:500]
                    if task.error_message
                    else None,
                },
            )
        stream_project_id = task.project_id
        if checkpoint is not None:
            await _add_checkpoint(db, task, checkpoint)
        await db.commit()
    if stream_project_id:
        for finding_summary in new_finding_events:
            publish_nornelle_event_sync_or_async(
                stream_project_id, "finding_discovered", finding_summary
            )
    if terminal_status_event is not None:
        proj_id, status_payload = terminal_status_event
        publish_nornelle_event_sync_or_async(proj_id, "task_status_changed", status_payload)
    if alert_dispatch_info is not None:
        proj_id, alert_event, alert_summary = alert_dispatch_info
        await _dispatch_task_alerts_safely(proj_id, alert_summary, event=alert_event)
        if (
            alert_event == "audit_completed"
            and int(alert_summary.get("new_critical_high_count") or 0) > 0
        ):
            await _dispatch_task_alerts_safely(proj_id, alert_summary, event="new_critical_high")


async def _last_write_budget(db, agent_id: str, scope) -> dict | None:
    # A completed agent's terminal write contains its final settled call ledger.
    data = await db.scalar(
        select(AgentCheckpoint.state_data)
        .where(
            *scope,
            AgentCheckpoint.agent_id == agent_id,
            AgentCheckpoint.checkpoint_type == "write_result",
        )
        .order_by(AgentCheckpoint.created_at.desc(), AgentCheckpoint.id.desc())
        .limit(1)
    )
    return json.loads(data).get("budget") if data else None


async def _state_from_tables(db, task: AgentTask) -> dict:
    """Recover the original blackboard identities from pre-journal v2 rows."""

    async def rows(model):
        return (await db.scalars(select(model).where(model.task_id == task.id))).all()

    def fields(row, model):
        return {
            name: getattr(row, name)
            for name in model.model_fields
            if getattr(row, name, None) is not None
        }

    slices = await rows(AuditSlice)
    signals = await rows(AuditSastSignal)
    findings = await rows(AgentFinding)
    slice_keys = {s.id: s.slice_key for s in slices}
    assigned_slices = {s.assigned_agent_id: s.slice_key for s in slices if s.assigned_agent_id}
    signal_keys = {s.id: (s.raw_metadata or {}).get("signal_id", s.id) for s in signals}
    finding_keys = {f.id: (f.finding_metadata or {}).get("candidate_id", f.id) for f in findings}
    board = {
        "task_id": task.id,
        "slices": {},
        "signals": {},
        "findings": {},
        "defense_primitives": {},
        "function_summaries": {},
        "custom_rules": [],
        "entry_points": [],
    }
    for s in slices:
        board["slices"][s.slice_key] = {
            **fields(s, board_models.AuditSlice),
            "slice_id": s.slice_key,
        }
    board["entry_points"] = list(dict.fromkeys(p for s in slices for p in s.entry_points or []))
    for s in signals:
        key = signal_keys[s.id]
        board["signals"][key] = {
            **fields(s, board_models.SastSignal),
            "signal_id": key,
            "cluster_key": s.cluster_key or s.rule_id,
            "line_start": s.line_start or 1,
            "line_end": s.line_end or s.line_start or 1,
            "linked_finding_id": (s.raw_metadata or {}).get("linked_candidate_id")
            or finding_keys.get(s.linked_finding_id),
        }
    for f in findings:
        key = finding_keys[f.id]
        meta = f.finding_metadata or {}
        board["findings"][key] = {
            **fields(f, board_models.CandidateFinding),
            "finding_id": key,
            "author_agent_id": meta.get("author_agent_id") or "hunter",
            "slice_id": slice_keys.get(f.slice_id),
            "signal_id": signal_keys.get(f.signal_id),
            "summary": f.description or "",
            "symbol_name": f.function_name,
            "remediation_guide": f.suggestion,
            "fix_diff": f.fix_code,
            "verification_status": meta.get("verification_status")
            or ("confirmed" if f.is_verified else None),
            "hard_gate_errors": meta.get("hard_gate_errors", []),
            "poc_script": f.poc_code,
            "reproduction_steps": f.poc_steps or [],
            "expected_observation": meta.get("expected_observation"),
            "verification_artifact": meta.get("verification_artifact"),
            "ensemble_meta": meta.get("ensemble_meta")
            if isinstance(meta.get("ensemble_meta"), dict)
            else None,
            "issue_domain": normalize_issue_domain(meta.get("issue_domain")),
            "domain_metrics": meta.get("domain_metrics")
            if isinstance(meta.get("domain_metrics"), dict)
            else None,
            "blind_repro": meta.get("blind_repro")
            or (
                f.verification_result.get("blind_repro")
                if isinstance(f.verification_result, dict)
                else None
            ),
        }
    for n in await rows(AuditBlackboardNote):
        if n.note_type == "defense":
            board["defense_primitives"][n.payload.get("id", n.note_key)] = n.payload
        elif n.note_type == "function_summary":
            board["function_summaries"][n.payload.get("symbol_key", n.note_key)] = n.payload
        elif n.note_type == "custom_rule":
            board["custom_rules"].append(
                {"author_agent_id": n.author_agent_id, "payload": n.payload}
            )
        elif n.note_type == "taint_spec":
            board["taint_spec"] = n.payload

    nodes, slice_checkpoints = {}, {}
    budget = AuditTokenBudget(task.token_budget)
    budget.cost_known = not task.tokens_used or task.estimated_cost_usd is not None
    budget.has_observed_cost = task.estimated_cost_usd is not None
    for n in await rows(AgentTreeNode):
        ckpt = n.checkpoint_state or {}
        key = slice_keys.get(n.slice_id) or ckpt.get("slice_id") or assigned_slices.get(n.agent_id)
        values = fields(n, AgentTreeNodeRecord)
        values.update(
            role=n.role or n.agent_type, name=n.agent_name, slice_id=key, checkpoint_state=ckpt
        )
        nodes[n.agent_id] = AgentTreeNodeRecord(**values).model_dump()
        if n.status == "completed" and ckpt.get("version") == 1 and not ckpt.get("budget"):
            if ledger := await _last_write_budget(
                db, n.agent_id, (AgentCheckpoint.task_id == task.id,)
            ):
                budget.restore(ledger, allow_cap_increase=True)
        if ckpt.get("version") == 1 and ckpt.get("state"):
            if ckpt.get("budget"):
                budget.restore(ckpt["budget"], allow_cap_increase=True)
            if (
                key
                and n.status != "completed"
                and board["slices"].get(key, {}).get("status") != "completed"
            ):
                slice_checkpoints[key] = {**ckpt, "status": n.status, "slice_id": key}
    # Older workers sometimes stored aggregate usage only. Add only the unrepresented spend.
    used = budget.usage
    missing = (task.tokens_used or 0) - used.total_tokens
    ledger = budget.snapshot()
    if missing > 0:
        ledger["calls"]["legacy-usage"] = {
            "agent_id": "orchestrator",
            "settled": True,
            "usage": {
                "total_tokens": missing,
                "prompt_tokens": max(0, (task.tokens_prompt or 0) - used.prompt_tokens),
                "completion_tokens": max(0, (task.tokens_completion or 0) - used.completion_tokens),
                "cached_tokens": max(0, (task.tokens_cached or 0) - used.cached_tokens),
                "cost_usd": max(0, (task.estimated_cost_usd or 0) - used.cost_usd),
            },
        }
    return {
        "version": 2,
        "phase": task.current_phase or "baseline",
        "status": task.status,
        "blackboard": board,
        "repo_stats": task.repo_stats or {},
        "p0_signals": sorted(
            {key for s in slices if s.priority == "P0" for key in s.signal_ids or []}
        ),
        "warnings": (task.attack_surface_summary or {}).get("warnings", []),
        "nodes": nodes,
        "budget": ledger,
        "slice_checkpoints": slice_checkpoints,
        "baseline_completed": bool(slices or signals or "baseline_sast" in (task.repo_stats or {})),
        "architect_completed": bool(slices),
    }


async def load_resume_state(
    session_factory, task_id: str, checkpoint_id: str | None = None
) -> dict | None:
    async with session_factory() as db:
        task = await db.get(AgentTask, task_id)
        if task is None or task.engine_version != "v2":
            return None
        scope = [AgentCheckpoint.task_id == task_id]
        selected = None
        if checkpoint_id is not None:
            selected = await db.get(AgentCheckpoint, checkpoint_id)
            if selected is None or selected.task_id != task_id:
                return None
            scope.append(AgentCheckpoint.created_at <= selected.created_at)
        revision = (task.audit_plan or {}).get("source_revision")
        if revision is not None:
            if selected is not None:
                revision = (selected.checkpoint_metadata or {}).get("source_revision")
            scope.append(
                AgentCheckpoint.checkpoint_metadata["source_revision"].as_string() == revision
            )
        newest = AgentCheckpoint.created_at.desc(), AgentCheckpoint.id.desc()
        root = selected
        if root is None or root.agent_id != "orchestrator" or root.checkpoint_type == "slice_state":
            root = await db.scalar(
                select(AgentCheckpoint)
                .where(
                    *scope,
                    AgentCheckpoint.agent_id == "orchestrator",
                    AgentCheckpoint.checkpoint_type != "slice_state",
                )
                .order_by(*newest)
                .limit(1)
            )
        if root:
            state = json.loads(root.state_data)
        else:
            state = await _state_from_tables(db, task)

        # A crash may interrupt a slice after a tool write but before its phase/slice checkpoint.
        writes = select(AgentCheckpoint.checkpoint_metadata).where(
            *scope, AgentCheckpoint.checkpoint_type.in_(("write_result", "slice_state"))
        )
        scope.append(AgentCheckpoint.agent_id != "orchestrator")
        journal_scope = list(scope)
        if root:
            after_root = AgentCheckpoint.created_at > root.created_at
            writes = writes.where(after_root)
            # A sibling's last live intent/turn can precede the root that omitted its conversation.
            running = [
                aid
                for aid, n in state.get("nodes", {}).items()
                if aid != "orchestrator"
                and n.get("status", "running") == "running"
                and not (n.get("checkpoint_state") or {}).get("state")
            ]
            journal_scope.append(or_(after_root, AgentCheckpoint.agent_id.in_(running)))
        deltas = []
        elapsed = 0
        history = await db.stream_scalars(writes.order_by(*newest))
        try:
            async for meta in history:
                if meta:
                    elapsed = max(elapsed, meta.get("active_duration_ms", 0))
                if meta and "blackboard" in meta:
                    state["blackboard"] = meta["blackboard"]
                    break
                if meta and "blackboard_delta" in meta:
                    deltas.append(meta["blackboard_delta"])
        finally:
            await history.close()
        for delta in reversed(deltas):
            apply_blackboard_delta(state["blackboard"], delta)
        ranked = (
            select(
                AgentCheckpoint.id,
                func.row_number()
                .over(partition_by=AgentCheckpoint.agent_id, order_by=newest)
                .label("rank"),
            )
            .where(*journal_scope)
            .subquery()
        )
        latest = await db.scalars(
            select(AgentCheckpoint)
            .join(ranked, ranked.c.id == AgentCheckpoint.id)
            .where(ranked.c.rank == 1)
            .order_by(AgentCheckpoint.created_at)
        )
        budget = AuditTokenBudget(task.token_budget)
        if state.get("budget"):
            budget.restore(state["budget"], allow_cap_increase=True)
        slice_checkpoints = state.setdefault("slice_checkpoints", {})
        for row in latest:
            ckpt = json.loads(row.state_data)
            node = _checkpoint_node(
                {**row.to_dict(), "metadata": row.checkpoint_metadata, "state_data": ckpt}
            )
            state.setdefault("nodes", {})[node.agent_id] = node.model_dump()
            ledger = ckpt.get("budget")
            if row.checkpoint_type == "completed" and not ledger:
                ledger = await _last_write_budget(db, node.agent_id, scope)
            if ledger:
                budget.restore(ledger, allow_cap_increase=True)
            if node.slice_id and row.status == "completed":
                slice_checkpoints.pop(node.slice_id, None)
            elif node.slice_id:
                slice_checkpoints[node.slice_id] = ckpt
        for key, item in state.get("blackboard", {}).get("slices", {}).items():
            if item["status"] == "completed":
                slice_checkpoints.pop(key, None)
        plan = task.audit_plan or {}
        expanded_keys = set(plan.get("expanded_slice_keys") or [])
        if expanded_keys or plan.get("expand_requested"):
            pending_rows = (
                await db.scalars(
                    select(AuditSlice).where(
                        AuditSlice.task_id == task_id,
                        AuditSlice.status == "pending",
                    )
                )
            ).all()
            board_slices = state.setdefault("blackboard", {}).setdefault("slices", {})
            for srow in pending_rows:
                if expanded_keys and srow.slice_key not in expanded_keys:
                    continue
                existing_slice = board_slices.get(srow.slice_key)
                if isinstance(existing_slice, dict):
                    existing_slice["status"] = "pending"
                    existing_slice["assigned_agent_id"] = None
                else:
                    board_slices[srow.slice_key] = {
                        "slice_id": srow.slice_key,
                        "slice_type": srow.slice_type or "variant_expansion",
                        "title": srow.title or srow.slice_key,
                        "priority": srow.priority or "P1",
                        "target_files": list(srow.target_files or []),
                        "entry_points": list(srow.entry_points or []),
                        "signal_ids": list(srow.signal_ids or []),
                        "status": "pending",
                        "assigned_agent_id": None,
                        "findings_count": int(srow.findings_count or 0),
                        "duration_ms": int(srow.duration_ms or 0),
                    }
                slice_checkpoints.pop(srow.slice_key, None)
        root_node = state.get("nodes", {}).get("orchestrator")
        if root_node is not None:
            # A write result may have synchronized a newer duration than the last root checkpoint.
            if checkpoint_id is None:
                elapsed = max(elapsed, int((task.audit_plan or {}).get("active_duration_ms") or 0))
            root_node["duration_ms"] = max(root_node.get("duration_ms") or 0, elapsed)
        state["budget"] = budget.snapshot()
        return state


def _keep_committed_progress(selected: dict, latest: dict) -> dict:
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
    session_factory: Callable, user_id: str | None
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
                llm_cfg["roleModels"] = _decrypt_role_models(llm_cfg["roleModels"])
        except Exception:
            llm_cfg = {}
        try:
            other_cfg = decrypt_config(json.loads(row.other_config or "{}"), SENSITIVE_OTHER_FIELDS)
        except Exception:
            other_cfg = {}
        return {"llmConfig": llm_cfg, "otherConfig": other_cfg}


async def _claim_run(session_factory, task_id, run_id, *, resume, scheduled):
    eligible = AgentTask.status.in_([AgentTaskStatus.PENDING])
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
    now = datetime.now(UTC)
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
            **worker_identity(),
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


async def _pin_source(session_factory, task_id, run_id, fingerprint, resume_state):
    """Replace source-bound materializations and anchor replay atomically on a revision change."""
    async with session_factory() as db:
        task = await locked_run_task(db, task_id, run_id)
        if task is None:
            raise asyncio.CancelledError
        plan = task.audit_plan or {}
        if plan.get("source_fingerprint") == fingerprint:
            return resume_state, None
        previous = plan.get("source_fingerprint") or (resume_state or {}).get("source_fingerprint")
        task.audit_plan = {**plan, "source_fingerprint": fingerprint}
        warning = None
        board = (resume_state or {}).get("blackboard", {})
        unpinned = (
            not previous
            and resume_state
            and (
                plan.get("checkpoint_count")
                or resume_state.get("baseline_completed")
                or resume_state.get("architect_completed")
                or resume_state.get("repo_stats")
                or resume_state.get("nodes")
                or any((board.get("taint_spec") or {}).values())
                or any(
                    value
                    for key, value in board.items()
                    if key not in {"task_id", "version", "taint_spec"}
                )
            )
        )
        if (previous and previous != fingerprint) or unpinned:
            warning = (
                f"Source fingerprint changed from {previous} to {fingerprint}."
                if previous
                else "The previous checkpoint has no source fingerprint."
            )
            warning += " Restarting the audit on the current source."
            for model in (
                AgentFinding,
                AuditSastSignal,
                AgentTreeNode,
                AuditSlice,
                AuditBlackboardNote,
            ):
                await db.execute(delete(model).where(model.task_id == task_id))
            task.repo_stats, task.attack_surface_summary = {}, {"warnings": [warning]}
            task.current_phase, task.current_step = "baseline", None
            task.security_score, task.quality_score = None, 0.0
            task.total_files = task.indexed_files = task.analyzed_files = (
                task.files_with_findings
            ) = 0
            task.slices_total = task.slices_completed = task.signals_total = (
                task.signals_triaged
            ) = 0
            task.findings_count = task.verified_count = task.false_positive_count = (
                task.findings_rejected_fp
            ) = 0
            task.critical_count = task.high_count = task.medium_count = task.low_count = 0
            task.total_iterations = task.tool_calls_count = 0
            budget = (resume_state or {}).get("budget")
            resume_state = await _state_from_tables(db, task)
            if budget is not None:
                resume_state["budget"] = budget
            root = AgentTreeNodeRecord(
                agent_id="orchestrator",
                role="orchestrator",
                name="Audit orchestrator",
                duration_ms=plan.get("active_duration_ms") or 0,
            )
            resume_state["nodes"]["orchestrator"] = root.model_dump()
            revision = str(uuid4())
            resume_state.update(source_fingerprint=fingerprint, source_revision=revision)
            task.audit_plan = {**task.audit_plan, "source_revision": revision}
            await _add_checkpoint(
                db,
                task,
                {
                    "agent_id": root.agent_id,
                    "agent_name": root.name,
                    "agent_type": root.role,
                    "status": "running",
                    "checkpoint_type": "phase",
                    "checkpoint_name": "source_changed",
                    "state_data": resume_state,
                },
            )
        await db.commit()
        return resume_state, warning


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
        s
        for s in pipeline_result.slices
        if s.status in {"failed", "running", "pending"} and s.status != "skipped_scope"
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


async def run_v2_task_worker(
    task_id: str,
    session_factory: Callable,
    *,
    workspace_loader: Callable | None = None,
    resume: bool = False,
    checkpoint_id: str | None = None,
    scheduled_run_id: str | None = None,
) -> None:
    """Execute one v2 AgentTask end-to-end with DB synchronization and guaranteed cleanup."""
    run_id = scheduled_run_id or str(uuid4())
    claim = await _claim_run(
        session_factory, task_id, run_id, resume=resume, scheduled=scheduled_run_id is not None
    )
    if claim is None:
        return
    task, queued, requested_checkpoint, last_sequence = claim
    if queued:
        checkpoint_id = requested_checkpoint
    loader = workspace_loader or partial(
        load_project_workspace, workspace_id=run_id, with_fingerprint=True
    )
    # Only the database owner may receive local cancellation or release this slot.
    worker = _running_asyncio_tasks[task_id] = asyncio.current_task()
    cancel_event = _cancel_events[task_id] = asyncio.Event()

    async def sink(event: RuntimeEvent) -> None:
        try:
            await persist_runtime_event(session_factory, event, run_id=run_id)
        except _InactiveRun:
            cancel_event.set()
            raise

    bus = TaskEventBus(task_id, sink=sink, initial_sequence=last_sequence)
    _task_buses[task_id] = bus

    owned_adapters: dict[Any, Any] = {}

    def task_adapter(config):
        key = LLMFactory._get_cache_key(config)
        adapter = owned_adapters.get(key)
        if adapter is None:
            adapter = LLMFactory.create_adapter(config, use_cache=False)
            owned_adapters[key] = adapter
        return adapter

    try:
        async with session_factory() as db:
            project, is_admin = await _authorized_worker_project(
                db, task.project_id, task.created_by
            )
            plan = task.audit_plan or {}
            auto_retry_count = plan["auto_retry_count"]
            auto_resume_enabled = bool(plan.get("auto_resume", True))
            auto_resume_rounds = int(plan.get("auto_resume_rounds") or 0)

            agent_cfg = task.agent_config if isinstance(task.agent_config, dict) else {}
            task_meta = {
                "engine_mode": task.engine_mode or "standard",
                "audit_profile": task.audit_profile or "deep",
                "audit_domain": normalize_audit_domain(plan.get("audit_domain")),
                "max_concurrency": task.max_concurrency or 2,
                "token_budget": task.token_budget,
                "max_cost_usd": task.max_cost_usd,
                "diff_base": task.diff_base,
                "timeout_seconds": task_timeout_seconds(task),
                "exclude_patterns": task.exclude_patterns or [],
                "target_files": task.target_files,
                "target_vulnerabilities": task.target_vulnerabilities,
                "verification_level": "static"
                if (task.verification_level or "sandbox") == "analysis_only"
                else "sandbox",
                "branch_name": task.branch_name,
                "created_by": task.created_by,
                "auto_dual_proof": bool(plan.get("auto_dual_proof", False)),
                "output_language": plan.get("output_language"),
                "prompt_template_id": plan.get("prompt_template_id"),
                "role_models": plan.get("role_models")
                if isinstance(plan.get("role_models"), dict)
                else None,
                "ensemble_config": plan.get("ensemble_config")
                if isinstance(plan.get("ensemble_config"), dict)
                else None,
                "dual_critic_high_severity": plan.get("dual_critic_high_severity"),
                "enable_project_security_memory": plan.get("enable_project_security_memory"),
                "force_full_reaudit": bool(plan.get("force_full_reaudit", False)),
                "live_verification": agent_cfg.get("live_verification")
                if isinstance(agent_cfg.get("live_verification"), dict)
                else None,
            }

        user_bundle = await _load_user_config_bundle(session_factory, task_meta["created_by"])
        llm_cfg = user_bundle.get("llmConfig") or {}
        other_cfg = user_bundle.get("otherConfig", {})
        effective_output_language = (
            normalize_output_language(task_meta["output_language"])
            or normalize_output_language(other_cfg.get("outputLanguage"))
            or normalize_output_language(getattr(settings, "OUTPUT_LANGUAGE", "zh-CN"))
            or "zh-CN"
        )
        prompt_template_id: str | None = None
        prompt_template_name: str | None = None
        prompt_template_content: str | None = None
        requested_template_id = (task_meta["prompt_template_id"] or "").strip()
        if requested_template_id:
            async with session_factory() as db:
                tmpl = await db.scalar(
                    select(PromptTemplate).where(PromptTemplate.id == requested_template_id)
                )
            if (
                tmpl is not None
                and tmpl.is_active
                and (tmpl.is_system or tmpl.created_by == task_meta["created_by"])
            ):
                resolved_body = (
                    (tmpl.content_zh or tmpl.content_en)
                    if is_chinese_output(effective_output_language)
                    else (tmpl.content_en or tmpl.content_zh)
                )
                if resolved_body and resolved_body.strip():
                    prompt_template_id = tmpl.id
                    prompt_template_name = tmpl.name
                    prompt_template_content = resolved_body.strip()
        ssh_private_key = None
        if project.repository_type == "gitblit" and GitSSHOperations.is_ssh_url(
            project.repository_url or ""
        ):
            ssh_private_key = decrypt_sensitive_data(other_cfg.get("sshPrivateKey", ""))
        llm_service = LLMService(user_config=user_bundle)
        llm_service.adapter_factory = task_adapter
        masking_policy, _enforcement, _forced_secrets = resolve_effective_policy(
            other_cfg.get("maskingConfig"), base_url=llm_service.config.base_url
        )
        effective_max_cost_usd = task_meta["max_cost_usd"]
        if effective_max_cost_usd is None and llm_cfg.get("maxCostUsd") is not None:
            effective_max_cost_usd = float(llm_cfg["maxCostUsd"])
        if effective_max_cost_usd is None:
            effective_max_cost_usd = settings.SHADOWLENS_DEFAULT_MAX_COST_USD
        raw_retries = llm_cfg.get("maxRetries")
        if raw_retries is None:
            raw_retries = settings.SHADOWLENS_DEFAULT_MAX_RETRIES
        effective_max_auto_retries = max(0, min(3, int(raw_retries)))
        role_routing = (
            llm_cfg.get("roleRouting") if isinstance(llm_cfg.get("roleRouting"), dict) else {}
        )
        user_role_models = (
            llm_cfg.get("roleModels") if isinstance(llm_cfg.get("roleModels"), dict) else None
        )
        task_role_models = (
            _decrypt_role_models(task_meta["role_models"])
            if isinstance(task_meta["role_models"], dict)
            else None
        )
        merged_role_models = merge_role_models(user_role_models, task_role_models)
        role_overrides, secondary_critic_llm = build_role_llm_overrides(
            llm_service,
            role_models=merged_role_models or None,
            legacy_role_routing=role_routing,
        )
        reproducer_llm = build_role_llm_service(
            llm_service,
            "reproducer",
            role_models=merged_role_models or None,
            legacy_role_routing=role_routing,
        )
        sanitized_role_models = sanitize_role_models(merged_role_models)
        persisted_role_models = (
            _encrypt_role_models(merged_role_models) if merged_role_models else None
        )
        decrypted_ensemble_cfg = (
            decrypt_ensemble_config(task_meta["ensemble_config"])
            if isinstance(task_meta["ensemble_config"], dict)
            else None
        )
        sanitized_ensemble_cfg = sanitize_ensemble_config(decrypted_ensemble_cfg)
        ensemble_pass_llms = (
            build_ensemble_pass_llms(
                llm_service,
                decrypted_ensemble_cfg,
                role_models=merged_role_models or None,
                base_temperature=0.0,
                output_language=effective_output_language,
            )
            if task_meta["audit_profile"] == "ensemble"
            else None
        )
        effective_dual_critic = (
            bool(task_meta["dual_critic_high_severity"])
            if task_meta["dual_critic_high_severity"] is not None
            else bool(
                llm_cfg.get("dualCriticHighSeverity")
                if llm_cfg.get("dualCriticHighSeverity") is not None
                else True
            )
        )
        effective_enable_memory = (
            bool(task_meta["enable_project_security_memory"])
            if task_meta["enable_project_security_memory"] is not None
            else bool(
                llm_cfg.get("enableProjectSecurityMemory")
                if llm_cfg.get("enableProjectSecurityMemory") is not None
                else True
            )
        )
        effective_force_full_reaudit = bool(task_meta["force_full_reaudit"])

        # The orchestrator serializes each state sync with its journal callback. Commit
        # both in one transaction, so a resumed tool result always has its board writes.
        pending_snapshot = None

        async def on_sync(snapshot: AuditPipelineResult) -> None:
            nonlocal pending_snapshot
            pending_snapshot = snapshot

        async def on_checkpoint(record: dict) -> None:
            nonlocal pending_snapshot
            snapshot, pending_snapshot = pending_snapshot, None
            if snapshot is not None and snapshot.status == "failed":
                # Only the worker knows whether another attempt will be scheduled.
                snapshot = snapshot.model_copy(update={"status": "running"})
            try:
                await persist_checkpoint(
                    session_factory, task_id, record, snapshot=snapshot, run_id=run_id
                )
            except _InactiveRun:
                cancel_event.set()
                raise

        resume_state = (
            await load_resume_state(session_factory, task_id, checkpoint_id) if resume else None
        )
        if checkpoint_id is not None:
            if resume_state is None:
                raise ValueError("检查点不存在")
            latest = await load_resume_state(session_factory, task_id)
            resume_state = _keep_committed_progress(resume_state, latest)
        automatic_resume = False
        stalled_rounds = 0
        last_failed_signature: tuple[str, ...] | None = None
        last_completed_count = -1
        max_auto_resume_rounds = settings.AGENT_AUTO_RESUME_MAX_ROUNDS
        while True:
            try:
                if cancel_event.is_set():
                    raise asyncio.CancelledError
                if automatic_resume:
                    # The retry still uses the original creator's credentials.
                    async with session_factory() as db:
                        project, is_admin = await _authorized_worker_project(
                            db, project.id, task_meta["created_by"]
                        )
                workspace = await loader(
                    project,
                    task_id,
                    branch_name=task_meta["branch_name"],
                    github_token=repository_token("github", other_cfg, is_superuser=is_admin),
                    gitlab_token=repository_token("gitlab", other_cfg, is_superuser=is_admin),
                    gitea_token=repository_token("gitea", other_cfg, is_superuser=is_admin),
                    bitbucket_token=repository_token("bitbucket", other_cfg, is_superuser=is_admin),
                    gitblit_token=repository_token("gitblit", other_cfg, is_superuser=is_admin),
                    ssh_private_key=ssh_private_key,
                    cancel_check=cancel_event.is_set,
                )
                if isinstance(workspace, tuple):
                    project_root, fingerprint = workspace
                else:
                    project_root = workspace
                    fingerprint = await asyncio.to_thread(workspace_fingerprint, Path(project_root))
                resume_state, warning = await _pin_source(
                    session_factory, task_id, run_id, fingerprint, resume_state
                )
                if warning:
                    await bus.publish(
                        RuntimeEvent(
                            task_id=task_id,
                            agent_id="orchestrator",
                            agent_role="orchestrator",
                            phase="baseline",
                            event_type="warning",
                            message=warning,
                        )
                    )
                timeouts = llm_service.get_agent_timeout_config()
                commit_sha = await asyncio.to_thread(resolve_git_commit_sha, Path(project_root))
                provider = get_audit_engine_provider(builtin_runner=run_standalone_audit)
                provenance: dict[str, Any] = {
                    "core_version": settings.SHADOWLENS_CORE_VERSION,
                    "commit_sha": commit_sha,
                    "branch_name": task_meta["branch_name"],
                    "diff_base": task_meta["diff_base"],
                    "model": llm_service.config.model,
                    "provider": llm_service.config.provider.value,
                    "masking_enabled": bool(masking_policy.enabled),
                    "policy_version": "v1",
                    "engine_mode": task_meta["engine_mode"],
                    "audit_profile": task_meta["audit_profile"],
                    "audit_domain": task_meta["audit_domain"],
                    "output_language": effective_output_language,
                    **(
                        {"ensemble_config": sanitized_ensemble_cfg}
                        if task_meta["audit_profile"] == "ensemble"
                        and sanitized_ensemble_cfg is not None
                        else {}
                    ),
                    **(
                        {
                            "prompt_template_id": prompt_template_id,
                            "prompt_template_name": prompt_template_name,
                        }
                        if prompt_template_id is not None
                        else {}
                    ),
                }
                pack_summary = getattr(provider, "pack_summary", None)
                if isinstance(pack_summary, dict):
                    if pack_summary.get("pack_id"):
                        provenance["pack_id"] = pack_summary["pack_id"]
                    if pack_summary.get("version"):
                        provenance["pack_version"] = pack_summary["version"]
                async with session_factory() as db:
                    owned_task = await locked_run_task(db, task_id, run_id)
                    if owned_task is None:
                        raise asyncio.CancelledError
                    owned_task.commit_sha = commit_sha
                    owned_task.provenance = _clean_pg_value(provenance)
                    updated_plan: dict[str, Any] = {
                        **(owned_task.audit_plan or {}),
                        "audit_domain": task_meta["audit_domain"],
                        "masking_enabled": bool(masking_policy.enabled),
                        "dual_critic_high_severity": effective_dual_critic,
                        "enable_project_security_memory": effective_enable_memory,
                        "force_full_reaudit": effective_force_full_reaudit,
                    }
                    if persisted_role_models:
                        updated_plan["role_models"] = persisted_role_models
                    owned_task.audit_plan = updated_plan
                    await db.commit()
                pipeline_cfg = AuditPipelineConfig(
                    agent_timeout_seconds=timeouts["sub_agent_timeout"] or None,
                    tool_timeout_seconds=timeouts["tool_timeout"],
                    project_root=Path(project_root),
                    task_id=task_id,
                    run_id=run_id,
                    project_id=project.id,
                    audit_profile=task_meta["audit_profile"],
                    audit_domain=task_meta["audit_domain"],
                    engine_mode=task_meta["engine_mode"],
                    verification_level=task_meta["verification_level"],
                    max_concurrency=task_meta["max_concurrency"],
                    token_budget=task_meta["token_budget"],
                    max_cost_usd=effective_max_cost_usd,
                    diff_base=task_meta["diff_base"],
                    commit_sha=commit_sha,
                    role_routing=role_routing,
                    role_models=sanitized_role_models,
                    ensemble_config=sanitized_ensemble_cfg,
                    ensemble_pass_llms=ensemble_pass_llms,
                    role_overrides=role_overrides or None,
                    dual_critic_high_severity=effective_dual_critic,
                    enable_project_security_memory=effective_enable_memory,
                    force_full_reaudit=effective_force_full_reaudit,
                    secondary_critic_llm=secondary_critic_llm,
                    reproducer_llm=reproducer_llm,
                    live_verification=task_meta["live_verification"],
                    max_auto_retries=effective_max_auto_retries,
                    auto_retry_backoff_seconds=(
                        0.0
                        if "PYTEST_CURRENT_TEST" in os.environ
                        else min(60.0, settings.AGENT_AUTO_RESUME_COOLDOWN_SECONDS)
                    ),
                    timeout_seconds=task_meta["timeout_seconds"],
                    resume_state=resume_state,
                    exclude_patterns=task_meta["exclude_patterns"],
                    target_files=task_meta["target_files"],
                    target_vulnerabilities=task_meta["target_vulnerabilities"],
                    raise_on_error=True,
                    automatic_resume=automatic_resume,
                    auto_dual_proof=task_meta["auto_dual_proof"],
                    output_language=effective_output_language,
                    prompt_template_id=prompt_template_id,
                    prompt_template_name=prompt_template_name,
                    prompt_template_content=prompt_template_content,
                )
                pipeline_result = await provider.run(
                    pipeline_cfg,
                    llm_service,
                    event_bus=bus,
                    cancel_event=cancel_event,
                    on_state_sync=on_sync,
                    on_checkpoint=on_checkpoint,
                )
                should_resume, remaining, failed_sig = _should_auto_resume_partial(
                    pipeline_result,
                    cancel_event=cancel_event,
                    auto_resume_enabled=auto_resume_enabled,
                    auto_resume_rounds=auto_resume_rounds,
                    max_rounds=max_auto_resume_rounds,
                )
                if not should_resume:
                    break
                completed_now = (
                    sum(1 for s in pipeline_result.slices if s.status == "completed")
                    + sum(
                        1
                        for f in pipeline_result.findings
                        if getattr(f, "critic_verdict", None) is not None
                    )
                    + sum(
                        1
                        for f in pipeline_result.findings
                        if getattr(f, "verification_status", None) in {"confirmed", "inconclusive"}
                    )
                )
                if (
                    last_failed_signature is not None
                    and failed_sig == last_failed_signature
                    and completed_now <= last_completed_count
                ):
                    stalled_rounds += 1
                    if stalled_rounds >= 2:
                        break
                else:
                    stalled_rounds = 0
                last_failed_signature = failed_sig
                last_completed_count = completed_now
                auto_resume_rounds += 1
                automatic_resume = True
                async with session_factory() as db:
                    task = await locked_run_task(
                        db,
                        task_id,
                        run_id,
                        statuses=(AgentTaskStatus.RUNNING, AgentTaskStatus.PARTIAL),
                    )
                    if task is None:
                        raise asyncio.CancelledError
                    task.audit_plan = {
                        **(task.audit_plan or {}),
                        "auto_resume_rounds": auto_resume_rounds,
                        "run_started_at": datetime.now(UTC).isoformat(),
                        "resumable": True,
                    }
                    task.status, task.error_message, task.completed_at = (
                        AgentTaskStatus.RUNNING,
                        None,
                        None,
                    )
                    await db.commit()
                resume_label = (
                    "未完成切片/任务项"
                    if any(item.startswith("slice:") for item in failed_sig)
                    else "未完成复核/验证项"
                )
                await bus.publish(
                    RuntimeEvent(
                        task_id=task_id,
                        agent_id="orchestrator",
                        agent_role="orchestrator",
                        phase="hunting",
                        event_type="warning",
                        message=(
                            f"检测到 {remaining} 个{resume_label}（可恢复中断），"
                            f"正在从最近检查点自动续跑 ({auto_resume_rounds}/{max_auto_resume_rounds})..."
                        ),
                    )
                )
                cooldown = (
                    0.0
                    if "PYTEST_CURRENT_TEST" in os.environ
                    else min(30.0, settings.AGENT_AUTO_RESUME_COOLDOWN_SECONDS * auto_resume_rounds)
                )
                if cooldown > 0:
                    try:
                        await asyncio.wait_for(cancel_event.wait(), timeout=cooldown)
                        raise asyncio.CancelledError
                    except TimeoutError:
                        pass
                resume_state = await load_resume_state(session_factory, task_id)
                continue
            except Exception as exc:
                if cancel_event.is_set():
                    raise asyncio.CancelledError from exc
                if isinstance(exc, LLMError):
                    fatal = FatalLLMError.from_provider(exc, llm_service.config)
                    if fatal is not None:
                        raise fatal from None
                if auto_retry_count >= effective_max_auto_retries or not is_recoverable_error(exc):
                    raise
                auto_retry_count += 1
                automatic_resume = True
                async with session_factory() as db:
                    task = await locked_run_task(
                        db,
                        task_id,
                        run_id,
                        statuses=(AgentTaskStatus.RUNNING, AgentTaskStatus.PARTIAL),
                    )
                    if task is None:
                        raise asyncio.CancelledError from exc
                    task.audit_plan = {**(task.audit_plan or {}), "auto_retry_count": 1}
                    task.status, task.error_message, task.completed_at = (
                        AgentTaskStatus.RUNNING,
                        None,
                        None,
                    )
                    await db.commit()
                await bus.publish(
                    RuntimeEvent(
                        task_id=task_id,
                        agent_id="orchestrator",
                        agent_role="orchestrator",
                        phase="reporting",
                        event_type="warning",
                        message="任务发生异常中断，正在从最近检查点自动断点重试 (1/1)...",
                    )
                )
                resume_state = await load_resume_state(session_factory, task_id)
    except asyncio.CancelledError:
        async with session_factory() as db:
            task = await locked_run_task(db, task_id, run_id)
            if task is not None:
                task.status = AgentTaskStatus.CANCELLED
                task.completed_at = datetime.now(UTC)
                await db.commit()
        await bus.publish(
            RuntimeEvent(
                task_id=task_id,
                agent_id="orchestrator",
                agent_role="orchestrator",
                phase="reporting",
                event_type="error",
                message="任务已取消",
                payload={"status": "cancelled"},
            )
        )
        raise
    except Exception as exc:
        logger.exception("v2 audit task %s failed: %s", task_id, exc)
        state = await load_resume_state(session_factory, task_id)
        failed_alert_info: tuple[str, dict[str, Any]] | None = None
        async with session_factory() as db:
            task = await locked_run_task(db, task_id, run_id)
            if task is None:
                return
            task.status = AgentTaskStatus.FAILED
            task.error_message = _clean_pg_value(str(exc)) or type(exc).__name__
            task.completed_at = datetime.now(UTC)
            if state is not None:
                state.update(status="failed", error=str(exc) or type(exc).__name__)
                state["nodes"] = {
                    aid: AgentTreeNodeRecord.model_validate(n).orchestrator_checkpoint()
                    for aid, n in state.get("nodes", {}).items()
                }
                await _add_checkpoint(
                    db,
                    task,
                    {
                        "agent_id": "orchestrator",
                        "agent_name": "Audit orchestrator",
                        "agent_type": "orchestrator",
                        "status": "failed",
                        "checkpoint_type": "error",
                        "checkpoint_name": "worker_error",
                        "state_data": state,
                    },
                )
            if task.project_id:
                failed_alert_info = (
                    task.project_id,
                    {
                        "task_id": task.id,
                        "task_name": task.name or task.id,
                        "status": AgentTaskStatus.FAILED,
                        "audit_domain": normalize_audit_domain(
                            (task.audit_plan or {}).get("audit_domain")
                        ),
                        "findings_count": int(task.findings_count or 0),
                        "active_findings_count": int(task.findings_count or 0),
                        "suppressed_count": 0,
                        "critical_count": int(task.critical_count or 0),
                        "high_count": int(task.high_count or 0),
                        "medium_count": int(task.medium_count or 0),
                        "low_count": int(task.low_count or 0),
                        "new_findings_count": 0,
                        "error_message": task.error_message,
                    },
                )
            await db.commit()
        if failed_alert_info is not None:
            proj_id, alert_summary = failed_alert_info
            publish_nornelle_event_sync_or_async(
                proj_id,
                "task_status_changed",
                {
                    "task_id": task_id,
                    "task_name": alert_summary["task_name"],
                    "status": AgentTaskStatus.FAILED,
                    "findings_count": alert_summary["findings_count"],
                    "critical_count": alert_summary["critical_count"],
                    "high_count": alert_summary["high_count"],
                    "medium_count": alert_summary["medium_count"],
                    "low_count": alert_summary["low_count"],
                    "error_message": redact_secrets(alert_summary["error_message"])[:500]
                    if alert_summary.get("error_message")
                    else None,
                },
            )
            await _dispatch_task_alerts_safely(proj_id, alert_summary, event="audit_failed")
        await bus.publish(
            RuntimeEvent(
                task_id=task_id,
                agent_id="orchestrator",
                agent_role="orchestrator",
                phase="reporting",
                event_type="error",
                message=str(exc) or type(exc).__name__,
                payload={"status": "failed"},
            )
        )
    finally:
        try:
            for adapter in list(owned_adapters.values()):
                try:
                    await adapter.close()
                except Exception:
                    logger.warning(
                        "Could not close a v2 model adapter for task %s", task_id, exc_info=True
                    )
        finally:
            cleanup_workspace(run_id)
            if _task_buses.get(task_id) is bus:
                _task_buses.pop(task_id)
            if _cancel_events.get(task_id) is cancel_event:
                _cancel_events.pop(task_id)
            if _running_asyncio_tasks.get(task_id) is worker:
                _running_asyncio_tasks.pop(task_id)


_EVENT_EXPORT_BATCH_SIZE = 250


def _activity_log_query(task_id: str, agent_id: str | None):
    def recorded(key: str):
        return func.coalesce(
            func.nullif(AgentEvent.payload[key].as_string(), ""),
            func.nullif(AgentEvent.event_metadata[key].as_string(), ""),
        )

    stored_id = func.coalesce(func.nullif(AgentEvent.agent_id, ""), recorded("agent_id"))
    stored_name = func.coalesce(recorded("agent_name"), recorded("agent"))
    actor = func.coalesce(stored_id, stored_name)
    # LiveTrace maps a legacy name to a tree ID only if that name identifies one agent.
    unique_names = (
        select(AgentTreeNode.agent_name, func.min(AgentTreeNode.agent_id).label("agent_id"))
        .where(AgentTreeNode.task_id == task_id)
        .group_by(AgentTreeNode.agent_name)
        .having(func.count() == 1)
        .subquery()
    )
    resolved_id = func.coalesce(AgentTreeNode.agent_id, unique_names.c.agent_id, stored_id)
    query = (
        select(
            AgentEvent.sequence,
            AgentEvent.created_at.label("timestamp"),
            AgentEvent.event_type,
            AgentEvent.phase,
            resolved_id.label("agent_id"),
            func.coalesce(stored_name, AgentTreeNode.agent_name, unique_names.c.agent_name).label(
                "agent_name"
            ),
            AgentEvent.message,
            AgentEvent.tool_name,
            AgentEvent.tool_input,
            AgentEvent.tool_output,
            AgentEvent.tool_duration_ms,
            AgentEvent.tokens_used,
            AgentEvent.event_metadata.label("metadata"),
        )
        .select_from(AgentEvent)
        .outerjoin(
            AgentTreeNode, and_(AgentTreeNode.task_id == task_id, AgentTreeNode.agent_id == actor)
        )
        .outerjoin(unique_names, unique_names.c.agent_name == actor)
        .where(AgentEvent.task_id == task_id)
    )
    if agent_id is not None:
        query = query.where(func.coalesce(resolved_id, stored_name) == agent_id)
    # The count and cursor see the same rows even when a running audit appends events.
    total = query.with_only_columns(func.count()).correlate(None).scalar_subquery()
    return query.add_columns(total.label("total_events")).order_by(
        AgentEvent.sequence.asc(), AgentEvent.id.asc()
    )


def _backticks(text: str, minimum: int) -> str:
    longest = max((len(match[0]) for match in re.finditer(r"`+", text)), default=0)
    return "`" * max(minimum, longest + 1)


def _log_inline(value: Any) -> str:
    if value is None or value == "":
        return "—"
    text = " ".join(str(value).splitlines())
    fence = _backticks(text, 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _markdown_log_event(event: dict[str, Any]) -> str:
    agent = _log_inline(event["agent_name"] or event["agent_id"])
    if event["agent_id"] and event["agent_name"] and event["agent_name"] != event["agent_id"]:
        agent += f" ({_log_inline(event['agent_id'])})"
    lines = [
        f"\n## Event #{event['sequence']} — {_log_inline(event['event_type'])}\n",
        f"- Timestamp: {_log_inline(event['timestamp'])}",
        f"- Phase: {_log_inline(event['phase'])}",
        f"- Agent: {agent}",
    ]
    if event["tool_name"] is not None:
        lines.append(f"- Tool: {_log_inline(event['tool_name'])}")
    if event["tool_duration_ms"] is not None:
        lines.append(f"- Duration: {event['tool_duration_ms']} ms")
    if event["tokens_used"] is not None:
        lines.append(f"- Tokens used: {event['tokens_used']}")
    for field, label in (
        ("message", "Message"),
        ("tool_input", "Tool input"),
        ("tool_output", "Tool output"),
        ("metadata", "Metadata"),
    ):
        value = event[field]
        if value is not None:
            is_text = isinstance(value, str)
            content = value if is_text else json.dumps(value, ensure_ascii=False, indent=2)
            fence = _backticks(content, 3)
            lines.extend(
                ["", f"**{label}**", "", fence + ("text" if is_text else "json"), content, fence]
            )
    return "\n".join(lines) + "\n"


async def stream_activity_log(
    db: AsyncSession,
    task: AgentTask,
    format: Literal["json", "markdown"],
    agent_id: str | None,
) -> AsyncIterator[str]:
    query = _activity_log_query(task.id, agent_id).execution_options(
        yield_per=_EVENT_EXPORT_BATCH_SIZE
    )
    rows = (await db.stream(query)).mappings()
    try:
        row = await anext(rows, None)
        metadata = redact_log_value(
            {
                "task_id": task.id,
                "task_status": task.status,
                "exported_at": datetime.now(UTC).isoformat(),
                "filter_agent_id": agent_id,
                "total_events": row["total_events"] if row else 0,
            }
        )
        if format == "json":
            yield '{"metadata": ' + json.dumps(metadata, ensure_ascii=False) + ', "events": ['
        else:
            yield (
                "# ShadowLens Activity Log\n\n"
                f"- Task ID: {_log_inline(metadata['task_id'])}\n"
                f"- Status: {_log_inline(metadata['task_status'])}\n"
                f"- Exported at: {_log_inline(metadata['exported_at'])}\n"
                f"- Agent filter: {_log_inline(metadata['filter_agent_id']) if agent_id is not None else 'All agents'}\n"
                f"- Total events: {metadata['total_events']}\n"
            )
        separator = "\n"
        while row is not None:
            event = dict(row)
            del event["total_events"]
            timestamp = event["timestamp"]
            if timestamp is not None:
                event["timestamp"] = (
                    timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=UTC)
                ).isoformat()
            event = redact_log_value(event)
            if format == "json":
                yield separator + json.dumps(event, ensure_ascii=False)
                separator = ",\n"
            else:
                yield _markdown_log_event(event)
            row = await anext(rows, None)
        if format == "json":
            yield "\n]}\n"
    finally:
        await rows.close()


def _partition_report_findings(
    task: AgentTask, findings: list[AgentFinding]
) -> tuple[list[AgentFinding], list[AgentFinding], list[AgentFinding], dict[str, int]]:
    project_id = getattr(task, "project_id", None)
    active_suppressions = get_active_suppression_map(project_id) if project_id else {}
    non_rejected = [f for f in findings if f.critic_verdict != CriticVerdict.REJECTED_FP]
    rejected = [f for f in findings if f.critic_verdict == CriticVerdict.REJECTED_FP]
    active: list[AgentFinding] = []
    suppressed: list[AgentFinding] = []
    by_domain = {"security": 0, "quality": 0, "performance": 0}
    for f in non_rejected:
        if active_suppressions and compute_finding_fingerprint(f) in active_suppressions:
            suppressed.append(f)
            continue
        active.append(f)
        meta = f.finding_metadata if isinstance(f.finding_metadata, dict) else {}
        dom = classify_finding_domain(
            {
                **({"issue_domain": meta["issue_domain"]} if meta.get("issue_domain") else {}),
                "vulnerability_type": getattr(f, "vulnerability_type", "") or "",
            }
        )
        by_domain[dom] += 1
    return active, suppressed, rejected, by_domain


def build_json_report(
    task: AgentTask, project_name: str, findings: list[AgentFinding]
) -> dict[str, Any]:
    """Build structured JSON audit report covering both v2 evidence chains and legacy v1 rows."""
    active, suppressed, rejected, by_domain = _partition_report_findings(task, findings)
    duration = (
        int((task.completed_at - task.started_at).total_seconds())
        if task.completed_at and task.started_at
        else None
    )

    def norm_sev(sev: str | None) -> str:
        return (sev or "").strip().lower()

    raw_plan = getattr(task, "audit_plan", None)
    plan = raw_plan if isinstance(raw_plan, dict) else {}
    audit_domain = normalize_audit_domain(plan.get("audit_domain"))
    domain_hotspots = extract_domain_hotspots(task)
    verification_breakdown = compute_verification_breakdown(active)
    raw_agent_cfg = getattr(task, "agent_config", None)
    safe_live_cfg = (
        sanitize_live_verification_for_response(raw_agent_cfg.get("live_verification"))
        if isinstance(raw_agent_cfg, dict) and raw_agent_cfg.get("live_verification") is not None
        else None
    )

    def _finding_blind_repro(f: AgentFinding) -> dict[str, Any] | None:
        meta = f.finding_metadata if isinstance(f.finding_metadata, dict) else {}
        vr = f.verification_result if isinstance(f.verification_result, dict) else {}
        raw = (
            meta.get("blind_repro")
            if isinstance(meta.get("blind_repro"), dict)
            else vr.get("blind_repro")
        )
        return redact_blind_repro_payload(raw) if isinstance(raw, dict) else None

    def _finding_framework_caveat(f: AgentFinding) -> bool:
        meta = f.finding_metadata if isinstance(f.finding_metadata, dict) else {}
        if "framework_caveat" in meta:
            return bool(meta["framework_caveat"])
        vr = f.verification_result if isinstance(f.verification_result, dict) else {}
        if "framework_caveat" in vr:
            return bool(vr["framework_caveat"])
        return f.verification_tier == VerificationTier.TIER_B_SCRIPT

    return {
        "report_metadata": {
            "task_id": task.id,
            "project_id": task.project_id,
            "project_name": project_name,
            "engine_version": task.engine_version or "v1",
            "engine_mode": task.engine_mode or "standard",
            "audit_profile": task.audit_profile or "standard",
            "audit_domain": audit_domain,
            "suppressed_count": len(suppressed),
            "active_findings_count": len(active),
            "by_domain": by_domain,
            "generated_at": datetime.now(UTC).isoformat(),
            "task_status": task.status,
            "duration_seconds": duration,
            **({"live_verification": safe_live_cfg} if safe_live_cfg is not None else {}),
        },
        "summary": {
            "security_score": task.security_score,
            "total_files_analyzed": task.analyzed_files or 0,
            "total_findings": len(active),
            "active_findings_count": len(active),
            "suppressed_count": len(suppressed),
            "by_domain": by_domain,
            "verified_findings": sum(1 for f in active if f.is_verified),
            "findings_rejected_fp": len(rejected),
            "slices_total": task.slices_total or 0,
            "slices_completed": task.slices_completed or 0,
            "signals_total": task.signals_total or 0,
            "signals_triaged": task.signals_triaged or 0,
            "verification_breakdown": verification_breakdown,
            "severity_distribution": {
                "critical": sum(1 for f in active if norm_sev(f.severity) == "critical"),
                "high": sum(1 for f in active if norm_sev(f.severity) == "high"),
                "medium": sum(1 for f in active if norm_sev(f.severity) == "medium"),
                "low": sum(1 for f in active if norm_sev(f.severity) == "low"),
            },
            "agent_metrics": {
                "total_iterations": task.total_iterations or 0,
                "tool_calls": task.tool_calls_count or 0,
                "tokens_used": task.tokens_used or 0,
                "tokens_prompt": task.tokens_prompt or 0,
                "tokens_completion": task.tokens_completion or 0,
                "tokens_cached": task.tokens_cached or 0,
                "estimated_cost_usd": task.estimated_cost_usd,
            },
            **domain_hotspots,
        },
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "original_severity": f.original_severity,
                "vulnerability_type": f.vulnerability_type,
                "cwe_id": f.cwe_id,
                "description": f.description,
                "file_path": f.file_path,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "code_snippet": f.code_snippet,
                "status": f.status,
                "is_verified": bool(f.is_verified),
                "verification_tier": f.verification_tier,
                "framework_caveat": _finding_framework_caveat(f),
                "blind_repro": _finding_blind_repro(f),
                "hard_gate_passed": f.hard_gate_passed,
                "critic_verdict": f.critic_verdict,
                "critic_confidence": f.critic_confidence,
                "critic_reasoning": f.critic_reasoning,
                "evidence_chain": f.evidence_chain or [],
                "attack_preconditions": f.attack_preconditions,
                "suggestion": f.suggestion,
                "fix_code": f.fix_code,
                "issue_domain": normalize_issue_domain(
                    (f.finding_metadata or {}).get("issue_domain")
                    if isinstance(f.finding_metadata, dict)
                    else None
                ),
                "domain_metrics": (
                    f.finding_metadata.get("domain_metrics")
                    if isinstance(f.finding_metadata, dict)
                    and isinstance(f.finding_metadata.get("domain_metrics"), dict)
                    else None
                ),
            }
            for f in active
        ],
    }


def build_markdown_report(
    task: AgentTask, project_name: str, findings: list[AgentFinding], *, locale: str = "zh"
) -> str:
    """Build rich Markdown audit report with cross-file evidence chains and Critic verdicts."""
    t = ReportLocale(locale)
    scope = (
        t("定向深扫", "Targeted Scan")
        if task.target_files
        else t("全仓深扫", "Full Repository Scan")
    )
    active, suppressed, rejected, by_domain = _partition_report_findings(task, findings)
    rejected_count = len(rejected)
    vb = compute_verification_breakdown(active)
    review = t(
        "（已验证 `{verified}`，Critic 拦截误报 `{rejected}`）",
        " (Verified `{verified}`, Rejected by Critic as false positives `{rejected}`)",
    ).format(verified=sum(1 for f in active if f.is_verified), rejected=rejected_count)
    provenance = getattr(task, "provenance", None)
    commit_sha = getattr(task, "commit_sha", None) or (
        provenance.get("commit_sha") if isinstance(provenance, dict) else None
    )
    raw_plan = getattr(task, "audit_plan", None)
    plan = raw_plan if isinstance(raw_plan, dict) else {}
    audit_domain = normalize_audit_domain(plan.get("audit_domain"))
    zh_title, en_title = _DOMAIN_REPORT_TITLES.get(audit_domain, _DOMAIN_REPORT_TITLES["security"])
    lines = [
        f"# ShadowLens {t(zh_title, en_title)} — {project_name}",
        "",
        f"- **{t('任务 ID', 'Task ID')}**: `{task.id}`",
        f"- **{t('引擎版本', 'Engine Version')}**: `{task.engine_version or 'v1'}` ({task.engine_mode or 'standard'} / {scope})",
        *(
            [f"- **{t('审计维度', 'Audit Domain')}**: `{audit_domain}`"]
            if audit_domain != "security"
            else []
        ),
        f"- **{t('任务状态', 'Task Status')}**: `{task.status}`",
        f"- **{t('安全评分', 'Security Score')}**: `{task.security_score if task.security_score is not None else 'N/A'}`",
        f"- **{t('有效漏洞数', 'Active Findings')}**: `{len(active)}`{review}",
        f"- **{t('已忽略发现数', 'Suppressed Findings')}**: `{len(suppressed)}`",
        (
            f"- **{t('维度分布', 'By Domain')}**: "
            f"`security={by_domain['security']}`, "
            f"`quality={by_domain['quality']}`, "
            f"`performance={by_domain['performance']}`"
        ),
        (
            f"- **{t('验证分层统计', 'Verification Breakdown')}**: "
            f"`tier_a_live_verified={vb['tier_a_live_verified']}`, "
            f"`tier_a_poc={vb['tier_a_poc']}`, "
            f"`tier_b_script={vb['tier_b_script']}`, "
            f"`tier_c_static={vb['tier_c_static']}`, "
            f"`unreproducible={vb['unreproducible']}`, "
            f"`unverified={vb['unverified']}`"
        ),
        f"- **{t('覆盖率', 'Coverage')}**: {t('切片', 'Slices')} `{task.slices_completed or 0}/{task.slices_total or 0}` | {t('SAST 信号', 'SAST Signals')} `{task.signals_triaged or 0}/{task.signals_total or 0}`",
    ]
    if commit_sha:
        lines.append(f"- **{t('提交 SHA', 'Commit SHA')}**: `{commit_sha}`")
    if isinstance(provenance, dict) and provenance:
        safe_prov = redact_log_value(provenance)
        lines.append(
            f"- **{t('审计溯源', 'Provenance')}**: "
            f"`{json.dumps(safe_prov, ensure_ascii=False, sort_keys=True)}`"
        )
    if task.error_message:
        lines.append(
            f"- **{t('任务提示', 'Task Note')}**: {redact_secrets(str(task.error_message))}"
        )
    lines.extend(["", "---", "", f"## {t('漏洞明细', 'Finding Details')}", ""])
    if not active:
        if (task.slices_completed or 0) == 0 and (task.slices_total or 0) > 0:
            lines.append(
                t(
                    "本次审计未能完成任何切片（请检查 Token 预算或错误提示），暂无有效漏洞结论。",
                    "No slices were completed. Check the token budget or error messages. No conclusion can be drawn about vulnerabilities.",
                )
            )
        else:
            lines.append(
                t(
                    "本次审计未发现有效安全漏洞。",
                    "No active security findings were identified in this audit.",
                )
            )
        return "\n".join(lines) + "\n"

    for idx, f in enumerate(active, start=1):
        if f.file_path and f.line_start:
            span = (
                f"{f.line_start}-{f.line_end}"
                if f.line_end and f.line_end != f.line_start
                else f"{f.line_start}"
            )
            loc = f"{f.file_path}:{span}"
        else:
            loc = f.file_path or "N/A"
        f_title = localized_finding_attr(f, "title", locale) or f.title
        f_description = localized_finding_attr(f, "description", locale)
        f_reasoning = localized_finding_attr(f, "critic_reasoning", locale)
        f_suggestion = localized_finding_attr(f, "suggestion", locale)
        chain = localized_finding_attr(f, "evidence_chain", locale) or []
        lines.extend(
            [
                f"### {idx}. [{(f.severity or 'low').upper()}] {f_title}",
                "",
                f"- **{t('类型 / CWE', 'Type / CWE')}**: `{f.vulnerability_type}`"
                + (f" (`{f.cwe_id}`)" if f.cwe_id else ""),
                f"- **{t('主位置', 'Primary Location')}**: `{loc}`",
                f"- **{t('验证级别', 'Verification Tier')}**: `{f.verification_tier or 'unverified'}` | **{t('Critic 裁决', 'Critic Verdict')}**: `{f.critic_verdict or 'N/A'}`",
                "",
            ]
        )
        f_meta = f.finding_metadata if isinstance(f.finding_metadata, dict) else {}
        f_domain = normalize_issue_domain(f_meta.get("issue_domain"))
        if f_domain != "security":
            lines.insert(-1, f"- **{t('问题维度', 'Issue Domain')}**: `{f_domain}`")
            f_metrics = f_meta.get("domain_metrics")
            if isinstance(f_metrics, dict) and f_metrics:
                safe_metrics = redact_log_value(f_metrics)
                lines.insert(
                    -1,
                    f"- **{t('维度指标', 'Domain Metrics')}**: `{json.dumps(safe_metrics, ensure_ascii=False, sort_keys=True)}`",
                )
        f_vr = f.verification_result if isinstance(f.verification_result, dict) else {}
        raw_blind = (
            f_meta.get("blind_repro")
            if isinstance(f_meta.get("blind_repro"), dict)
            else f_vr.get("blind_repro")
        )
        safe_blind = redact_blind_repro_payload(raw_blind) if isinstance(raw_blind, dict) else None
        if safe_blind:
            verdict_val = safe_blind.get("verdict") or "unknown"
            mode_val = safe_blind.get("mode") or "unknown"
            summary_val = safe_blind.get("evidence_summary") or safe_blind.get("error") or ""
            lines.extend(
                [
                    f"- **{t('无源码实境盲测复现', 'Blind Live Reproduction')}**: `{verdict_val}` (`{mode_val}`)"
                    + (f" — {summary_val}" if summary_val else ""),
                    "",
                ]
            )
        has_caveat = (
            bool(f_meta.get("framework_caveat"))
            if "framework_caveat" in f_meta
            else f.verification_tier == VerificationTier.TIER_B_SCRIPT
        )
        if has_caveat:
            lines.extend(
                [
                    f"> **{t('框架级复现提示', 'Framework Caveat')}**: "
                    + t(
                        "当前为 `tier_b_script` 脚本级验证，尚未经过运行中框架的实境 HTTP 盲测升级为 `tier_a_live_verified`。",
                        "Verified via `tier_b_script` harness only; not yet upgraded to `tier_a_live_verified` against a live running framework.",
                    ),
                    "",
                ]
            )
        if f_description:
            lines.extend([f"**{t('漏洞说明', 'Description')}**: {f_description}", ""])
        if f_reasoning:
            lines.extend([f"**{t('红蓝对抗审查结论', 'Adversarial Review')}**: {f_reasoning}", ""])
        counter_ev = getattr(f, "counter_evidence", None)
        if counter_ev:
            safe_ev = redact_log_value(counter_ev)
            lines.extend(
                [
                    f"**{t('反证记录', 'Counter-Evidence')}**:",
                    "```json",
                    json.dumps(safe_ev, ensure_ascii=False, indent=2),
                    "```",
                    "",
                ]
            )
        if chain:
            lines.append(f"**{t('跨文件证据链', 'Cross-File Evidence Chain')}**:")
            lines.append("")
            for step in chain:
                step_num = step.get("step", "")
                role = step.get("role", "propagator")
                spath = step.get("file_path", "")
                sline = step.get("line_start", "")
                sym = f" `{step['symbol']}`" if step.get("symbol") else ""
                expl = step.get("explanation", "")
                lines.append(f"{step_num}. **[{role}]** `{spath}:{sline}`{sym} — {expl}")
                if step.get("code_snippet"):
                    lines.extend(["```", str(step["code_snippet"]), "```"])
            lines.append("")
        elif f.code_snippet:
            lines.extend(["```", f.code_snippet, "```", ""])
        if f_suggestion:
            lines.extend([f"**{t('修复建议', 'Remediation')}**: {f_suggestion}", ""])
        if f.fix_code:
            lines.extend(
                [
                    f"**{t('修复补丁', 'Patch')}**:",
                    "```diff",
                    redact_secrets(str(f.fix_code)),
                    "```",
                    "",
                ]
            )
        lines.append("---")
        lines.append("")
    return "\n".join(lines)
