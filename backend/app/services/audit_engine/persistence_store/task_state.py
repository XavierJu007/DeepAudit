"""Checkpoint persistence, resume-state hydration, source pinning, and worker runner."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Awaitable, Callable, Sequence
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

from pydantic import BaseModel
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

# isort: split
from app.core.config import settings
from app.core.encryption import (
    decrypt_sensitive_data,
)
from app.models.agent_task import (
    AgentCheckpoint,
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditSastSignal,
    AuditSlice,
)
from app.models.prompt_template import PromptTemplate
from app.services.git_ssh_service import GitSSHOperations
from app.services.llm import LLMError, LLMService
from app.services.llm.base_adapter import BaseLLMAdapter
from app.services.llm.factory import LLMFactory
from app.services.llm.types import FatalLLMError, LLMConfig
from app.services.masking import resolve_effective_policy
from app.services.nornelle_stream_hub import publish_nornelle_event_sync_or_async
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

from ..agents.budget import AuditTokenBudget
from ..agents.prompts import is_chinese_output, normalize_output_language
from ..blackboard import models as board_models
from ..blackboard.store import apply_blackboard_delta
from ..ensemble import (
    decrypt_ensemble_config,
    sanitize_ensemble_config,
)
from ..extensions import get_audit_engine_provider
from ..pipeline import (
    AgentTreeNodeRecord,
    AuditPipelineConfig,
    AuditPipelineResult,
    build_ensemble_pass_llms,
    build_role_llm_overrides,
    build_role_llm_service,
    merge_role_models,
    run_standalone_audit,
    sanitize_role_models,
)
from ..runtime import RuntimeEvent, TaskEventBus
from ..runtime.gateway import is_recoverable_error
from ..workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    resolve_git_commit_sha,
    workspace_fingerprint,
)
from . import _ps_attr
from .events_and_artifacts import (
    _add_checkpoint,
    _checkpoint_node,
    _write_node,
    _write_slice,
    persist_runtime_event,
)
from .findings_store import sync_pipeline_state
from .helpers import (
    _authorized_worker_project,
    _cancel_events,
    _checkpoint_task,
    _claim_run,
    _clamp,
    _clean_pg_value,
    _decrypt_role_models,
    _dispatch_task_alerts_safely,
    _encrypt_role_models,
    _InactiveRun,
    _keep_committed_progress,
    _load_user_config_bundle,
    _running_asyncio_tasks,
    _should_auto_resume_partial,
    _task_buses,
    locked_run_task,
    logger,
    normalize_audit_domain,
    normalize_issue_domain,
    task_timeout_seconds,
)


async def persist_checkpoint(
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    task_id: str,
    record: dict[str, Any],
    *,
    snapshot: AuditPipelineResult | None = None,
    run_id: str | None = None,
) -> None:
    """Commit the journal and its materialized state together."""
    if snapshot is not None:
        await _ps_attr("sync_pipeline_state", sync_pipeline_state)(
            session_factory, task_id, snapshot, checkpoint=record, run_id=run_id
        )
        return
    async with session_factory() as db:
        task = await _ps_attr("_checkpoint_task", _checkpoint_task)(
            db, task_id, run_id, record["status"]
        )
        if task is None:
            return
        await _ps_attr("_add_checkpoint", _add_checkpoint)(db, task, record)
        if record.get("checkpoint_type") == "slice_state":
            elapsed = record["metadata"]["active_duration_ms"]
            current_plan = task.audit_plan
            # v2 tasks are always launched with an audit_plan (run_v2_task_worker reads it).
            assert current_plan is not None
            task.audit_plan = {
                **current_plan,
                "active_duration_ms": max(elapsed, current_plan.get("active_duration_ms", 0)),
                "run_started_at": _ps_attr("datetime", datetime).now(UTC).isoformat(),
            }
            for value in record["metadata"]["blackboard_delta"]["slices"].values():
                item = board_models.AuditSlice.model_validate(value)
                row = await db.scalar(
                    select(AuditSlice).where(
                        AuditSlice.task_id == task_id,
                        AuditSlice.slice_key == _ps_attr("_clamp", _clamp)(item.slice_id, 255),
                    )
                )
                was_completed = bool(row and row.status == "completed")
                if row is None:
                    task.slices_total += 1
                _ps_attr("_write_slice", _write_slice)(db, task_id, item, row)
                task.slices_completed += int(item.status == "completed") - int(was_completed)
        elif record["agent_id"] != "orchestrator":
            node = _ps_attr("_checkpoint_node", _checkpoint_node)(record)
            row = await db.scalar(
                select(AgentTreeNode).where(
                    AgentTreeNode.task_id == task_id,
                    AgentTreeNode.agent_id == _ps_attr("_clamp", _clamp)(node.agent_id, 50),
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
            _ps_attr("_write_node", _write_node)(
                db, task_id, node, row, slice_row.id if slice_row else None
            )
            if usage := record.get("task_usage"):
                task.tokens_used, task.tokens_prompt = usage["total_tokens"], usage["prompt_tokens"]
                task.tokens_completion, task.tokens_cached = (
                    usage["completion_tokens"],
                    usage["cached_tokens"],
                )
        await db.commit()


async def _last_write_budget(
    db: AsyncSession, agent_id: str, scope: Sequence[Any]
) -> dict[str, Any] | None:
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


async def _state_from_tables(db: AsyncSession, task: AgentTask) -> dict[str, Any]:
    """Recover the original blackboard identities from pre-journal v2 rows."""

    async def rows(model: Any) -> Sequence[Any]:
        return (await db.scalars(select(model).where(model.task_id == task.id))).all()

    def fields(row: Any, model: type[BaseModel]) -> dict[str, Any]:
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
    board: dict[str, Any] = {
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
            "issue_domain": _ps_attr("normalize_issue_domain", normalize_issue_domain)(
                meta.get("issue_domain")
            ),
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
            if ledger := await _ps_attr("_last_write_budget", _last_write_budget)(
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
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    task_id: str,
    checkpoint_id: str | None = None,
) -> dict[str, Any] | None:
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
            state: dict[str, Any] = json.loads(root.state_data)
        else:
            state = await _ps_attr("_state_from_tables", _state_from_tables)(db, task)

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
            node = _ps_attr("_checkpoint_node", _checkpoint_node)(
                {**row.to_dict(), "metadata": row.checkpoint_metadata, "state_data": ckpt}
            )
            state.setdefault("nodes", {})[node.agent_id] = node.model_dump()
            ledger = ckpt.get("budget")
            if row.checkpoint_type == "completed" and not ledger:
                ledger = await _ps_attr("_last_write_budget", _last_write_budget)(
                    db, node.agent_id, scope
                )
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


async def _pin_source(
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    task_id: str,
    run_id: str,
    fingerprint: str | None,
    resume_state: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Replace source-bound materializations and anchor replay atomically on a revision change."""
    async with session_factory() as db:
        task = await _ps_attr("locked_run_task", locked_run_task)(db, task_id, run_id)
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
            resume_state = await _ps_attr("_state_from_tables", _state_from_tables)(db, task)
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
            await _ps_attr("_add_checkpoint", _add_checkpoint)(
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


async def run_v2_task_worker(
    task_id: str,
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    *,
    workspace_loader: Callable[..., Awaitable[str | Path | tuple[str | Path, str | None]]]
    | None = None,
    resume: bool = False,
    checkpoint_id: str | None = None,
    scheduled_run_id: str | None = None,
) -> None:
    """Execute one v2 AgentTask end-to-end with DB synchronization and guaranteed cleanup."""
    run_id = scheduled_run_id or str(uuid4())
    claim = await _ps_attr("_claim_run", _claim_run)(
        session_factory, task_id, run_id, resume=resume, scheduled=scheduled_run_id is not None
    )
    if claim is None:
        return
    claimed_task, queued, requested_checkpoint, last_sequence = claim
    if queued:
        checkpoint_id = requested_checkpoint
    loader = workspace_loader or partial(
        load_project_workspace, workspace_id=run_id, with_fingerprint=True
    )
    # Only the database owner may receive local cancellation or release this slot.
    # asyncio.current_task() is never None here: this coroutine always runs inside a Task.
    worker = _ps_attr("_running_asyncio_tasks", _running_asyncio_tasks)[task_id] = cast(
        "asyncio.Task[Any]", asyncio.current_task()
    )
    cancel_event = _ps_attr("_cancel_events", _cancel_events)[task_id] = asyncio.Event()

    async def sink(event: RuntimeEvent) -> None:
        try:
            await _ps_attr("persist_runtime_event", persist_runtime_event)(
                session_factory, event, run_id=run_id
            )
        except _InactiveRun:
            cancel_event.set()
            raise

    bus = TaskEventBus(task_id, sink=sink, initial_sequence=last_sequence)
    _ps_attr("_task_buses", _task_buses)[task_id] = bus

    owned_adapters: dict[str, BaseLLMAdapter] = {}

    def task_adapter(config: LLMConfig) -> BaseLLMAdapter:
        key = _ps_attr("LLMFactory", LLMFactory)._get_cache_key(config)
        adapter = owned_adapters.get(key)
        if adapter is None:
            adapter = _ps_attr("LLMFactory", LLMFactory).create_adapter(config, use_cache=False)
            owned_adapters[key] = adapter
        return adapter

    try:
        async with session_factory() as db:
            project, is_admin = await _ps_attr(
                "_authorized_worker_project", _authorized_worker_project
            )(db, claimed_task.project_id, claimed_task.created_by)
            plan = claimed_task.audit_plan or {}
            auto_retry_count = plan["auto_retry_count"]
            auto_resume_enabled = bool(plan.get("auto_resume", True))
            auto_resume_rounds = int(plan.get("auto_resume_rounds") or 0)

            agent_cfg = (
                claimed_task.agent_config if isinstance(claimed_task.agent_config, dict) else {}
            )
            task_meta: dict[str, Any] = {
                "engine_mode": claimed_task.engine_mode or "standard",
                "audit_profile": claimed_task.audit_profile or "deep",
                "audit_domain": _ps_attr("normalize_audit_domain", normalize_audit_domain)(
                    plan.get("audit_domain")
                ),
                "max_concurrency": claimed_task.max_concurrency or 2,
                "token_budget": claimed_task.token_budget,
                "max_cost_usd": claimed_task.max_cost_usd,
                "diff_base": claimed_task.diff_base,
                "timeout_seconds": _ps_attr("task_timeout_seconds", task_timeout_seconds)(
                    claimed_task
                ),
                "exclude_patterns": claimed_task.exclude_patterns or [],
                "target_files": claimed_task.target_files,
                "target_vulnerabilities": claimed_task.target_vulnerabilities,
                "verification_level": "static"
                if (claimed_task.verification_level or "sandbox") == "analysis_only"
                else "sandbox",
                "branch_name": claimed_task.branch_name,
                "created_by": claimed_task.created_by,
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

        user_bundle = await _ps_attr("_load_user_config_bundle", _load_user_config_bundle)(
            session_factory, task_meta["created_by"]
        )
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
        llm_service = _ps_attr("LLMService", LLMService)(user_config=user_bundle)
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
        raw_role_routing = llm_cfg.get("roleRouting")
        role_routing: dict[str, dict[str, str | None]] = (
            raw_role_routing if isinstance(raw_role_routing, dict) else {}
        )
        user_role_models = (
            llm_cfg.get("roleModels") if isinstance(llm_cfg.get("roleModels"), dict) else None
        )
        task_role_models = (
            _ps_attr("_decrypt_role_models", _decrypt_role_models)(task_meta["role_models"])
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
            _ps_attr("_encrypt_role_models", _encrypt_role_models)(merged_role_models)
            if merged_role_models
            else None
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

        async def on_checkpoint(record: dict[str, Any]) -> None:
            nonlocal pending_snapshot
            snapshot, pending_snapshot = pending_snapshot, None
            if snapshot is not None and snapshot.status == "failed":
                # Only the worker knows whether another attempt will be scheduled.
                snapshot = snapshot.model_copy(update={"status": "running"})
            try:
                await _ps_attr("persist_checkpoint", persist_checkpoint)(
                    session_factory, task_id, record, snapshot=snapshot, run_id=run_id
                )
            except _InactiveRun:
                cancel_event.set()
                raise

        resume_state = (
            await _ps_attr("load_resume_state", load_resume_state)(
                session_factory, task_id, checkpoint_id
            )
            if resume
            else None
        )
        if checkpoint_id is not None:
            if resume_state is None:
                raise ValueError("检查点不存在")
            latest = await _ps_attr("load_resume_state", load_resume_state)(
                session_factory, task_id
            )
            # The selected checkpoint was just loaded from this v2 task, so the latest state exists.
            assert latest is not None
            resume_state = _ps_attr("_keep_committed_progress", _keep_committed_progress)(
                resume_state, latest
            )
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
                        project, is_admin = await _ps_attr(
                            "_authorized_worker_project", _authorized_worker_project
                        )(db, project.id, task_meta["created_by"])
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
                resume_state, warning = await _ps_attr("_pin_source", _pin_source)(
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
                commit_sha = await asyncio.to_thread(
                    _ps_attr("resolve_git_commit_sha", resolve_git_commit_sha), Path(project_root)
                )
                provider = _ps_attr("get_audit_engine_provider", get_audit_engine_provider)(
                    builtin_runner=_ps_attr("run_standalone_audit", run_standalone_audit)
                )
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
                    owned_task = await _ps_attr("locked_run_task", locked_run_task)(
                        db, task_id, run_id
                    )
                    if owned_task is None:
                        raise asyncio.CancelledError
                    owned_task.commit_sha = commit_sha
                    owned_task.provenance = _ps_attr("_clean_pg_value", _clean_pg_value)(provenance)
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
                should_resume, remaining, failed_sig = _ps_attr(
                    "_should_auto_resume_partial", _should_auto_resume_partial
                )(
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
                    task = await _ps_attr("locked_run_task", locked_run_task)(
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
                        "run_started_at": _ps_attr("datetime", datetime).now(UTC).isoformat(),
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
                resume_state = await _ps_attr("load_resume_state", load_resume_state)(
                    session_factory, task_id
                )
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
                    task = await _ps_attr("locked_run_task", locked_run_task)(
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
                resume_state = await _ps_attr("load_resume_state", load_resume_state)(
                    session_factory, task_id
                )
    except asyncio.CancelledError:
        async with session_factory() as db:
            task = await _ps_attr("locked_run_task", locked_run_task)(db, task_id, run_id)
            if task is not None:
                task.status = AgentTaskStatus.CANCELLED
                task.completed_at = _ps_attr("datetime", datetime).now(UTC)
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
        safe_err = (
            _ps_attr("_clean_pg_value", _clean_pg_value)(redact_secrets(str(exc)))
            or type(exc).__name__
        )
        logger.exception("v2 audit task %s failed: %s", task_id, safe_err)
        state = await _ps_attr("load_resume_state", load_resume_state)(session_factory, task_id)
        failed_alert_info: tuple[str, dict[str, Any]] | None = None
        async with session_factory() as db:
            task = await _ps_attr("locked_run_task", locked_run_task)(db, task_id, run_id)
            if task is None:
                return
            task.status = AgentTaskStatus.FAILED
            task.error_message = safe_err
            task.completed_at = _ps_attr("datetime", datetime).now(UTC)
            if state is not None:
                state.update(status="failed", error=safe_err)
                state["nodes"] = {
                    aid: AgentTreeNodeRecord.model_validate(n).orchestrator_checkpoint()
                    for aid, n in state.get("nodes", {}).items()
                }
                await _ps_attr("_add_checkpoint", _add_checkpoint)(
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
                        "audit_domain": _ps_attr("normalize_audit_domain", normalize_audit_domain)(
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
            _ps_attr("publish_nornelle_event_sync_or_async", publish_nornelle_event_sync_or_async)(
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
            await _ps_attr("_dispatch_task_alerts_safely", _dispatch_task_alerts_safely)(
                proj_id, alert_summary, event="audit_failed"
            )
        await bus.publish(
            RuntimeEvent(
                task_id=task_id,
                agent_id="orchestrator",
                agent_role="orchestrator",
                phase="reporting",
                event_type="error",
                message=safe_err,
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
            if _ps_attr("_task_buses", _task_buses).get(task_id) is bus:
                _ps_attr("_task_buses", _task_buses).pop(task_id)
            if _ps_attr("_cancel_events", _cancel_events).get(task_id) is cancel_event:
                _ps_attr("_cancel_events", _cancel_events).pop(task_id)
            if _ps_attr("_running_asyncio_tasks", _running_asyncio_tasks).get(task_id) is worker:
                _ps_attr("_running_asyncio_tasks", _running_asyncio_tasks).pop(task_id)
