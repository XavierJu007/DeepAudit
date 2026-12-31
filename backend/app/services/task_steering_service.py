"""Service helpers for persistent operator steering and control of agent audit tasks."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_task import AgentTask
from app.models.task_control import TaskControlEvent
from app.models.user import User
from app.services.audit_log_service import record_audit_event
from app.utils.redaction import redact_secrets

VALID_CONTROL_ACTIONS: tuple[str, ...] = (
    "PAUSE",
    "RESUME",
    "STEER",
    "RUN_ENGINE",
    "SKIP_ENGINE",
    "CANCEL",
)
_ACTION_SET = frozenset(VALID_CONTROL_ACTIONS)
_MAX_DIRECTIVE_CHARS = 2000
_MAX_REASON_CHARS = 500
_MAX_ENGINE_CHARS = 64


def _normalize_action(action: str) -> str:
    normalized = (action or "").strip().upper()
    if normalized not in _ACTION_SET:
        raise ValueError(
            f"Invalid control action: {action!r}. Expected one of {', '.join(VALID_CONTROL_ACTIONS)}"
        )
    return normalized


def _sanitize_payload(payload: dict[str, Any] | None) -> dict[str, Any] | None:
    if not payload:
        return None
    clean: dict[str, Any] = {}
    for key, value in payload.items():
        if value is None:
            continue
        if key == "directive":
            text = redact_secrets(str(value).strip())[:_MAX_DIRECTIVE_CHARS]
            if text:
                clean[key] = text
        elif key == "reason":
            text = redact_secrets(str(value).strip())[:_MAX_REASON_CHARS]
            if text:
                clean[key] = text
        elif key == "engine":
            text = str(value).strip().lower()[:_MAX_ENGINE_CHARS]
            if text:
                clean[key] = text
        elif isinstance(value, str):
            clean[key] = redact_secrets(value.strip())[:_MAX_DIRECTIVE_CHARS]
        else:
            clean[key] = value
    return clean or None


def serialize_control_event(event: TaskControlEvent) -> dict[str, Any]:
    """Serialize a TaskControlEvent ORM row to a JSON-friendly dictionary."""
    return {
        "id": event.id,
        "task_id": event.task_id,
        "project_id": event.project_id,
        "actor_id": event.actor_id,
        "action": event.action,
        "payload": event.payload,
        "status": event.status,
        "applied_at": event.applied_at.isoformat() if event.applied_at else None,
        "created_at": event.created_at.isoformat() if event.created_at else None,
    }


async def enqueue_control_event(
    db: AsyncSession,
    *,
    task: AgentTask,
    actor: User | None,
    action: str,
    payload: dict[str, Any] | None = None,
) -> TaskControlEvent:
    """Validate, sanitize, persist, and audit-log a new task control event."""
    normalized = _normalize_action(action)
    clean_payload = _sanitize_payload(payload)
    event = TaskControlEvent(
        task_id=task.id,
        project_id=task.project_id,
        actor_id=actor.id if actor is not None else None,
        action=normalized,
        payload=clean_payload,
        status="pending",
    )
    db.add(event)
    await db.flush()
    await record_audit_event(
        db,
        action="task.control",
        resource_type="agent_task",
        resource_id=task.id,
        actor=actor,
        status="success",
        summary=f"Task control {normalized}: {task.name or task.id}",
        details={
            "project_id": task.project_id,
            "control_event_id": event.id,
            "control_action": normalized,
            "engine": (clean_payload or {}).get("engine"),
            "has_directive": bool((clean_payload or {}).get("directive")),
            "reason": (clean_payload or {}).get("reason"),
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(event)
    return event


async def list_control_events(
    db: AsyncSession,
    task_id: str,
    limit: int = 100,
) -> list[TaskControlEvent]:
    """Return control events for a task in chronological order."""
    stmt = (
        select(TaskControlEvent)
        .where(TaskControlEvent.task_id == task_id)
        .order_by(TaskControlEvent.created_at.asc(), TaskControlEvent.id.asc())
        .limit(limit)
    )
    return list((await db.scalars(stmt)).all())


async def consume_pending_steering_events(
    db: AsyncSession,
    task_id: str,
) -> list[dict[str, Any]]:
    """Atomically claim pending control events for a task and return serialized dicts."""
    rows = list(
        (
            await db.scalars(
                select(TaskControlEvent)
                .where(
                    TaskControlEvent.task_id == task_id,
                    TaskControlEvent.status == "pending",
                )
                .order_by(TaskControlEvent.created_at.asc(), TaskControlEvent.id.asc())
            )
        ).all()
    )
    if not rows:
        return []

    now = datetime.now(UTC)
    candidate_ids = [row.id for row in rows]
    claimed_ids = set(
        (
            await db.scalars(
                update(TaskControlEvent)
                .where(
                    TaskControlEvent.id.in_(candidate_ids),
                    TaskControlEvent.status == "pending",
                )
                .values(status="applied", applied_at=now)
                .returning(TaskControlEvent.id)
            )
        ).all()
    )
    if not claimed_ids:
        await db.rollback()
        return []

    await db.commit()
    consumed: list[dict[str, Any]] = []
    for row in rows:
        if row.id in claimed_ids:
            row.status = "applied"
            row.applied_at = now
            consumed.append(serialize_control_event(row))
    return consumed
