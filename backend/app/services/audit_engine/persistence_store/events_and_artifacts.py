"""Event/checkpoint DB primitives, activity log streaming, and JSON/Markdown report builders."""

from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from typing import Any, Literal, cast
from uuid import uuid4

from sqlalchemy import (
    ColumnElement,
    Select,
    Table,
    and_,
    delete,
    func,
    insert,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy.ext.asyncio import AsyncSession

# isort: split
from app.models.agent_task import (
    AgentCheckpoint,
    AgentEvent,
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AgentTreeNode,
    AuditBlackboardNote,
    AuditSlice,
    CriticVerdict,
    VerificationTier,
)
from app.services.finding_diff import compute_finding_fingerprint
from app.services.finding_localization_service import localized_finding_attr
from app.services.report_locale import ReportLocale
from app.services.suppression_store import get_active_suppression_map
from app.utils.redaction import redact_log_value, redact_secrets

from ..audit_domain import classify_finding_domain
from ..blackboard import models as board_models
from ..blind_reproducer import (
    redact_blind_repro_payload,
    sanitize_live_verification_for_response,
)
from ..pipeline import (
    AgentTreeNodeRecord,
    _compact_agent_checkpoint,
)
from ..runtime import RuntimeEvent
from . import _ps_attr
from .helpers import (
    _DOMAIN_REPORT_TITLES,
    _EVENT_EXPORT_BATCH_SIZE,
    _LIVE_CHECKPOINT_TYPES,
    _LIVE_ONLY_EVENTS,
    _STATUS_MAP,
    _clamp,
    _clean_pg_value,
    _InactiveRun,
    _run_match,
    compute_verification_breakdown,
    extract_domain_hotspots,
    logger,
    normalize_audit_domain,
    normalize_issue_domain,
    runtime_event_to_sse_dict,
)


async def _add_checkpoint(db: AsyncSession, task: AgentTask, record: dict[str, Any]) -> None:
    # Both callers hold the task row lock through the journal and node updates.
    agent_id = _ps_attr("_clamp", _clamp)(record["agent_id"], 50)
    kind = _ps_attr("_clamp", _clamp)(record.get("checkpoint_type", "auto"), 30)
    live_scope: tuple[Any, ...] = (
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
        review_name = _ps_attr("_clamp", _clamp)(record.get("checkpoint_name"), 255)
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
        "status": _ps_attr("_clamp", _clamp)(record["status"], 30),
        "total_tokens": record.get("total_tokens", 0),
        "tool_calls": record.get("tool_calls", 0),
        "findings_count": record.get("findings_count", 0),
        "checkpoint_type": kind,
        "checkpoint_name": _ps_attr("_clamp", _clamp)(record.get("checkpoint_name"), 255),
        "state_data": json.dumps(
            _ps_attr("_clean_pg_value", _clean_pg_value)(state), ensure_ascii=False, allow_nan=False
        ),
        "checkpoint_metadata": _ps_attr("_clean_pg_value", _clean_pg_value)(metadata),
        "created_at": _ps_attr("datetime", datetime).now(UTC),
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
                agent_name=_ps_attr("_clamp", _clamp)(record["agent_name"], 255),
                agent_type=_ps_attr("_clamp", _clamp)(record["agent_type"], 50),
                parent_agent_id=_ps_attr("_clamp", _clamp)(record.get("parent_agent_id"), 50),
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


def _write_slice(
    db: AsyncSession, task_id: str, s: board_models.AuditSlice, row: AuditSlice | None
) -> AuditSlice:
    slice_key = _ps_attr("_clamp", _clamp)(s.slice_id, 255) or s.slice_id[:255]
    if row is None:
        row = AuditSlice(
            id=str(uuid4()),
            task_id=task_id,
            slice_key=slice_key,
            slice_type=_ps_attr("_clamp", _clamp)(s.slice_type, 32) or "module",
            title=_ps_attr("_clamp", _clamp)(s.title, 500) or slice_key,
        )
        db.add(row)
    row.slice_type = _ps_attr("_clamp", _clamp)(s.slice_type, 32) or "module"
    row.title = _ps_attr("_clamp", _clamp)(s.title, 500) or slice_key
    row.priority = _ps_attr("_clamp", _clamp)(s.priority, 2) or "P1"
    row.target_files = _ps_attr("_clean_pg_value", _clean_pg_value)(list(s.target_files))
    row.entry_points = _ps_attr("_clean_pg_value", _clean_pg_value)(list(s.entry_points))
    row.signal_ids = _ps_attr("_clean_pg_value", _clean_pg_value)(list(s.signal_ids))
    row.status = _ps_attr("_clamp", _clamp)(s.status, 32) or "pending"
    row.assigned_agent_id = _ps_attr("_clamp", _clamp)(s.assigned_agent_id, 64)
    row.findings_count = int(s.findings_count or 0)
    row.duration_ms = int(s.duration_ms or 0)
    if s.status == "completed" and row.completed_at is None:
        row.completed_at = _ps_attr("datetime", datetime).now(UTC)
    return row


def _write_node(
    db: AsyncSession,
    task_id: str,
    node: AgentTreeNodeRecord,
    row: AgentTreeNode | None,
    slice_id: str | None,
) -> None:
    if row is None:
        row = AgentTreeNode(task_id=task_id, agent_id=_ps_attr("_clamp", _clamp)(node.agent_id, 50))
        db.add(row)
    row.agent_name = _ps_attr("_clamp", _clamp)(node.name, 255)
    row.agent_type = row.role = _ps_attr("_clamp", _clamp)(node.role, 50)
    row.parent_agent_id = _ps_attr("_clamp", _clamp)(node.parent_agent_id, 50)
    row.depth, row.slice_id = node.depth, slice_id
    row.status = _ps_attr("_clamp", _clamp)(node.status, 30)
    row.result_summary = _ps_attr("_clean_pg_value", _clean_pg_value)(node.result_summary)
    row.findings_count, row.iterations = node.findings_count, node.iterations
    row.tool_calls, row.tokens_used, row.duration_ms = (
        node.tool_calls,
        node.tokens_used,
        node.duration_ms,
    )
    state = node.checkpoint_state
    if node.status == "completed" and node.agent_id != "orchestrator":
        state = _compact_agent_checkpoint(state)
    row.checkpoint_state = _ps_attr("_clean_pg_value", _clean_pg_value)(state)


def _checkpoint_node(record: dict[str, Any]) -> AgentTreeNodeRecord:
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


async def persist_runtime_event(
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    event: RuntimeEvent,
    *,
    run_id: str | None = None,
) -> None:
    """Persist durable runtime events to agent_events (skipping high-volume token deltas)."""
    if event.event_type in _LIVE_ONLY_EVENTS:
        return
    frame = _ps_attr("runtime_event_to_sse_dict", runtime_event_to_sse_dict)(event)
    try:
        async with session_factory() as db:
            values = {
                "id": str(uuid4()),
                "task_id": event.task_id,
                "event_type": _ps_attr("_clamp", _clamp)(frame["event_type"], 50) or "info",
                "phase": _ps_attr("_clamp", _clamp)(frame["phase"], 50),
                "message": _ps_attr("_clean_pg_value", _clean_pg_value)(frame["message"]),
                "agent_id": _ps_attr("_clamp", _clamp)(frame["agent_id"], 64),
                "payload": _ps_attr("_clean_pg_value", _clean_pg_value)(frame["payload"]),
                "tool_name": _ps_attr("_clamp", _clamp)(frame["tool_name"], 100),
                "tool_input": _ps_attr("_clean_pg_value", _clean_pg_value)(frame["tool_input"]),
                "tool_output": _ps_attr("_clean_pg_value", _clean_pg_value)(frame["tool_output"]),
                "tool_duration_ms": frame["tool_duration_ms"],
                "finding_id": _ps_attr("_clamp", _clamp)(frame["finding_id"], 36),
                "tokens_used": int(frame["tokens_used"] or 0),
                "event_metadata": _ps_attr("_clean_pg_value", _clean_pg_value)(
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
                    (AgentTaskStatus.RUNNING, _STATUS_MAP[cast(str, outcome)])
                    if terminal
                    else (AgentTaskStatus.RUNNING,)
                )
                table = cast(Table, AgentEvent.__table__)
                columns = [literal(value, type_=table.c[key].type) for key, value in values.items()]
                owned = (
                    select(*columns)
                    .select_from(AgentTask)
                    .where(*_ps_attr("_run_match", _run_match)(event.task_id, run_id, statuses))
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


async def _sync_notes(
    db: AsyncSession, task_id: str, notes: dict[str, Any], delta: dict[str, Any] | None
) -> None:
    """Reconcile just the touched keys. Custom rules are a list and may share a name."""
    values: list[tuple[str, str | None, Any, Any]] = []
    filters: list[ColumnElement[bool]] = []
    for field, kind, fallback in (
        ("defense_primitives", "defense", "defense"),
        ("function_summaries", "function_summary", "fn"),
    ):
        records = notes.get(field) or (notes.get("defenses") if kind == "defense" else {}) or {}
        keys = records if delta is None else delta.get(field, {})
        if not keys:
            continue
        changed_keys = (
            {_ps_attr("_clamp", _clamp)(str(key), 500) or fallback for key in keys}
            if delta is not None
            else None
        )
        for key, payload in records.items():
            note_key = _ps_attr("_clamp", _clamp)(str(key), 500) or fallback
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
            key = _ps_attr("_clamp", _clamp)(str(payload.get("rule_name") or f"rule-{idx}"), 500)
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
    existing: defaultdict[tuple[str, str | None], deque[AuditBlackboardNote]] = defaultdict(deque)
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
                task_id=task_id,
                note_type=kind,
                note_key=key,
                created_at=_ps_attr("datetime", datetime).now(UTC),
            )
            db.add(row)
        row.payload = _ps_attr("_clean_pg_value", _clean_pg_value)(payload)
        row.author_agent_id = _ps_attr("_clamp", _clamp)(author, 64)
    for rows in existing.values():
        for obsolete in rows:
            await db.delete(obsolete)


def _activity_log_query(task_id: str, agent_id: str | None) -> Select[Any]:
    def recorded(key: str) -> ColumnElement[Any]:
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
    fence = _ps_attr("_backticks", _backticks)(text, 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _markdown_log_event(event: dict[str, Any]) -> str:
    agent = _ps_attr("_log_inline", _log_inline)(event["agent_name"] or event["agent_id"])
    if event["agent_id"] and event["agent_name"] and event["agent_name"] != event["agent_id"]:
        agent += f" ({_ps_attr('_log_inline', _log_inline)(event['agent_id'])})"
    lines = [
        f"\n## Event #{event['sequence']} — {_ps_attr('_log_inline', _log_inline)(event['event_type'])}\n",
        f"- Timestamp: {_ps_attr('_log_inline', _log_inline)(event['timestamp'])}",
        f"- Phase: {_ps_attr('_log_inline', _log_inline)(event['phase'])}",
        f"- Agent: {agent}",
    ]
    if event["tool_name"] is not None:
        lines.append(f"- Tool: {_ps_attr('_log_inline', _log_inline)(event['tool_name'])}")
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
            fence = _ps_attr("_backticks", _backticks)(content, 3)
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
    query = _ps_attr("_activity_log_query", _activity_log_query)(
        task.id, agent_id
    ).execution_options(yield_per=_ps_attr("_EVENT_EXPORT_BATCH_SIZE", _EVENT_EXPORT_BATCH_SIZE))
    rows = (await db.stream(query)).mappings()
    try:
        row = await anext(rows, None)
        metadata = redact_log_value(
            {
                "task_id": task.id,
                "task_status": task.status,
                "exported_at": _ps_attr("datetime", datetime).now(UTC).isoformat(),
                "filter_agent_id": agent_id,
                "total_events": row["total_events"] if row else 0,
            }
        )
        if format == "json":
            yield '{"metadata": ' + json.dumps(metadata, ensure_ascii=False) + ', "events": ['
        else:
            yield (
                "# ShadowLens Activity Log\n\n"
                f"- Task ID: {_ps_attr('_log_inline', _log_inline)(metadata['task_id'])}\n"
                f"- Status: {_ps_attr('_log_inline', _log_inline)(metadata['task_status'])}\n"
                f"- Exported at: {_ps_attr('_log_inline', _log_inline)(metadata['exported_at'])}\n"
                f"- Agent filter: {_ps_attr('_log_inline', _log_inline)(metadata['filter_agent_id']) if agent_id is not None else 'All agents'}\n"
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
                yield _ps_attr("_markdown_log_event", _markdown_log_event)(event)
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
        meta: dict[str, Any] = f.finding_metadata if isinstance(f.finding_metadata, dict) else {}
        dom = classify_finding_domain(
            {
                **({"issue_domain": meta["issue_domain"]} if meta.get("issue_domain") else {}),
                "vulnerability_type": getattr(f, "vulnerability_type", "") or "",
            }
        )
        by_domain[dom] += 1
    return active, suppressed, rejected, by_domain


def _redact_report_text(value: Any) -> str | None:
    if value is None:
        return None
    return redact_secrets(str(value))


def _redact_evidence_step(step: Any) -> Any:
    if not isinstance(step, dict):
        return redact_secrets(step) if isinstance(step, str) else redact_log_value(step)
    # Keep multiline formatting on explanation/code_snippet (which may contain valid JSON),
    # while redacting all other fields and credential keys through redact_log_value.
    non_text = {k: v for k, v in step.items() if k not in {"explanation", "code_snippet"}}
    cleaned_rest = redact_log_value(non_text)
    cleaned: dict[Any, Any] = {}
    for key, val in step.items():
        if key in {"explanation", "code_snippet"}:
            cleaned[key] = None if val is None else redact_secrets(str(val))
        else:
            redacted_key = redact_secrets(key) if isinstance(key, str) else key
            cleaned[redacted_key] = (
                cleaned_rest[redacted_key]
                if isinstance(cleaned_rest, dict) and redacted_key in cleaned_rest
                else redact_log_value(val)
            )
    return cleaned


def _redact_evidence_chain(chain: Any) -> Any:
    if not chain:
        return []
    if isinstance(chain, list):
        return [_redact_evidence_step(step) for step in chain]
    if isinstance(chain, str):
        return redact_secrets(chain)
    return redact_log_value(chain)


def _redact_attack_preconditions(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        return redact_secrets(value)
    return redact_log_value(value)


def build_json_report(
    task: AgentTask, project_name: str, findings: list[AgentFinding]
) -> dict[str, Any]:
    """Build structured JSON audit report covering both v2 evidence chains and legacy v1 rows."""
    active, suppressed, rejected, by_domain = _ps_attr(
        "_partition_report_findings", _partition_report_findings
    )(task, findings)
    duration = (
        int((task.completed_at - task.started_at).total_seconds())
        if task.completed_at and task.started_at
        else None
    )

    def norm_sev(sev: str | None) -> str:
        return (sev or "").strip().lower()

    raw_plan = getattr(task, "audit_plan", None)
    plan = raw_plan if isinstance(raw_plan, dict) else {}
    audit_domain = _ps_attr("normalize_audit_domain", normalize_audit_domain)(
        plan.get("audit_domain")
    )
    raw_domain_hotspots = _ps_attr("extract_domain_hotspots", extract_domain_hotspots)(task)
    domain_hotspots = (
        redact_log_value(raw_domain_hotspots) if isinstance(raw_domain_hotspots, dict) else {}
    )
    verification_breakdown = _ps_attr(
        "compute_verification_breakdown", compute_verification_breakdown
    )(active)
    raw_agent_cfg = getattr(task, "agent_config", None)
    safe_live_cfg = (
        sanitize_live_verification_for_response(raw_agent_cfg.get("live_verification"))
        if isinstance(raw_agent_cfg, dict) and raw_agent_cfg.get("live_verification") is not None
        else None
    )
    if isinstance(safe_live_cfg, dict) and isinstance(safe_live_cfg.get("staging_url"), str):
        safe_live_cfg = {
            **safe_live_cfg,
            "staging_url": redact_secrets(safe_live_cfg["staging_url"]),
        }

    def _finding_blind_repro(f: AgentFinding) -> dict[str, Any] | None:
        meta: dict[str, Any] = f.finding_metadata if isinstance(f.finding_metadata, dict) else {}
        vr: dict[str, Any] = (
            f.verification_result if isinstance(f.verification_result, dict) else {}
        )
        raw = (
            meta.get("blind_repro")
            if isinstance(meta.get("blind_repro"), dict)
            else vr.get("blind_repro")
        )
        return redact_blind_repro_payload(raw) if isinstance(raw, dict) else None

    def _finding_framework_caveat(f: AgentFinding) -> bool:
        meta: dict[str, Any] = f.finding_metadata if isinstance(f.finding_metadata, dict) else {}
        if "framework_caveat" in meta:
            return bool(meta["framework_caveat"])
        vr: dict[str, Any] = (
            f.verification_result if isinstance(f.verification_result, dict) else {}
        )
        if "framework_caveat" in vr:
            return bool(vr["framework_caveat"])
        return f.verification_tier == VerificationTier.TIER_B_SCRIPT

    return {
        "report_metadata": {
            "task_id": task.id,
            "project_id": task.project_id,
            "project_name": redact_secrets(str(project_name)),
            "engine_version": task.engine_version or "v1",
            "engine_mode": task.engine_mode or "standard",
            "audit_profile": task.audit_profile or "standard",
            "audit_domain": audit_domain,
            "suppressed_count": len(suppressed),
            "active_findings_count": len(active),
            "by_domain": by_domain,
            "generated_at": _ps_attr("datetime", datetime).now(UTC).isoformat(),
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
                "title": _redact_report_text(f.title),
                "severity": f.severity,
                "original_severity": f.original_severity,
                "vulnerability_type": f.vulnerability_type,
                "cwe_id": f.cwe_id,
                "description": _redact_report_text(f.description),
                "file_path": _redact_report_text(f.file_path),
                "line_start": f.line_start,
                "line_end": f.line_end,
                "code_snippet": _redact_report_text(f.code_snippet),
                "status": f.status,
                "is_verified": bool(f.is_verified),
                "verification_tier": f.verification_tier,
                "framework_caveat": _finding_framework_caveat(f),
                "blind_repro": _finding_blind_repro(f),
                "hard_gate_passed": f.hard_gate_passed,
                "critic_verdict": f.critic_verdict,
                "critic_confidence": f.critic_confidence,
                "critic_reasoning": _redact_report_text(f.critic_reasoning),
                "evidence_chain": _redact_evidence_chain(f.evidence_chain),
                "attack_preconditions": _redact_attack_preconditions(f.attack_preconditions),
                "suggestion": _redact_report_text(f.suggestion),
                "fix_code": _redact_report_text(f.fix_code),
                "issue_domain": _ps_attr("normalize_issue_domain", normalize_issue_domain)(
                    (f.finding_metadata or {}).get("issue_domain")
                    if isinstance(f.finding_metadata, dict)
                    else None
                ),
                "domain_metrics": (
                    redact_log_value(f.finding_metadata.get("domain_metrics"))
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
    active, suppressed, rejected, by_domain = _ps_attr(
        "_partition_report_findings", _partition_report_findings
    )(task, findings)
    rejected_count = len(rejected)
    vb = _ps_attr("compute_verification_breakdown", compute_verification_breakdown)(active)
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
    audit_domain = _ps_attr("normalize_audit_domain", normalize_audit_domain)(
        plan.get("audit_domain")
    )
    zh_title, en_title = _DOMAIN_REPORT_TITLES.get(audit_domain, _DOMAIN_REPORT_TITLES["security"])
    safe_project_name = redact_secrets(str(project_name))
    lines = [
        f"# ShadowLens {t(zh_title, en_title)} — {safe_project_name}",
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
        lines.append(f"- **{t('提交 SHA', 'Commit SHA')}**: `{redact_secrets(str(commit_sha))}`")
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
        safe_file_path = _redact_report_text(f.file_path)
        if safe_file_path and f.line_start:
            span = (
                f"{f.line_start}-{f.line_end}"
                if f.line_end and f.line_end != f.line_start
                else f"{f.line_start}"
            )
            loc = f"{safe_file_path}:{span}"
        else:
            loc = safe_file_path or "N/A"
        f_title = _redact_report_text(localized_finding_attr(f, "title", locale) or f.title) or ""
        f_description = _redact_report_text(localized_finding_attr(f, "description", locale))
        f_reasoning = _redact_report_text(localized_finding_attr(f, "critic_reasoning", locale))
        f_suggestion = _redact_report_text(localized_finding_attr(f, "suggestion", locale))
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
        f_meta: dict[str, Any] = f.finding_metadata if isinstance(f.finding_metadata, dict) else {}
        f_domain = _ps_attr("normalize_issue_domain", normalize_issue_domain)(
            f_meta.get("issue_domain")
        )
        if f_domain != "security":
            lines.insert(-1, f"- **{t('问题维度', 'Issue Domain')}**: `{f_domain}`")
            f_metrics = f_meta.get("domain_metrics")
            if isinstance(f_metrics, dict) and f_metrics:
                safe_metrics = redact_log_value(f_metrics)
                lines.insert(
                    -1,
                    f"- **{t('维度指标', 'Domain Metrics')}**: `{json.dumps(safe_metrics, ensure_ascii=False, sort_keys=True)}`",
                )
        f_vr: dict[str, Any] = (
            f.verification_result if isinstance(f.verification_result, dict) else {}
        )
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
                if not isinstance(step, dict):
                    lines.append(f"- {redact_secrets(str(step))}")
                    continue
                step_num = step.get("step", "")
                role = step.get("role", "propagator")
                spath = _redact_report_text(step.get("file_path")) or ""
                sline = step.get("line_start", "")
                raw_sym = step.get("symbol")
                sym = f" `{redact_secrets(str(raw_sym))}`" if raw_sym else ""
                expl = _redact_report_text(step.get("explanation")) or ""
                lines.append(f"{step_num}. **[{role}]** `{spath}:{sline}`{sym} — {expl}")
                if step.get("code_snippet"):
                    lines.extend(["```", redact_secrets(str(step["code_snippet"])), "```"])
            lines.append("")
        elif f.code_snippet:
            lines.extend(["```", redact_secrets(str(f.code_snippet)), "```", ""])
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
