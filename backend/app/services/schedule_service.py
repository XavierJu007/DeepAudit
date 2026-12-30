"""Deterministic 5-field cron matcher and multi-worker-safe audit schedule ticker."""

from __future__ import annotations

import asyncio
import calendar
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, null, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_task import AgentTask, AgentTaskStatus, AuditProfile, EngineMode
from app.models.automation import ProjectSchedule
from app.models.project import Project
from app.services.audit_engine.audit_domain import normalize_audit_domain
from app.services.outbound_notify import get_automation_domain

logger = logging.getLogger(__name__)

_SCHEDULER_LOCK_ID = 0x534C534348454431
_sqlite_scheduler_lock = asyncio.Lock()
_background_tasks: set[asyncio.Task[Any]] = set()
_VALID_PROFILES = frozenset(
    {AuditProfile.QUICK, AuditProfile.STANDARD, AuditProfile.DEEP, AuditProfile.ENSEMBLE}
)
_MAX_LOOKAHEAD_YEARS = 8


@dataclass(frozen=True)
class ParsedCron:
    """Validated 5-field cron schedule."""

    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]
    dom_wildcard: bool
    dow_wildcard: bool


def _parse_int(token: str, min_val: int, max_val: int, field_name: str) -> int:
    if not token.isdigit():
        raise ValueError(f"Invalid {field_name} value: {token!r}")
    value = int(token)
    if value < min_val or value > max_val:
        raise ValueError(f"{field_name} value out of range ({min_val}-{max_val}): {value}")
    return value


def _parse_field(
    raw: str, min_val: int, max_val: int, field_name: str, *, is_dow: bool = False
) -> tuple[frozenset[int], bool]:
    if not raw:
        raise ValueError(f"Empty {field_name} field")
    wildcard = raw == "*"
    values: set[int] = set()
    for part in raw.split(","):
        if not part:
            raise ValueError(f"Empty list element in {field_name}: {raw!r}")
        if "/" in part:
            pieces = part.split("/")
            if len(pieces) != 2 or not pieces[0] or not pieces[1]:
                raise ValueError(f"Invalid step syntax in {field_name}: {part!r}")
            range_part, step_part = pieces
            step = _parse_int(step_part, 1, max_val - min_val + 1, f"{field_name} step")
            if range_part == "*":
                start, end = min_val, max_val
            elif "-" in range_part:
                bounds = range_part.split("-")
                if len(bounds) != 2:
                    raise ValueError(f"Invalid range syntax in {field_name}: {range_part!r}")
                start = _parse_int(bounds[0], min_val, max_val, field_name)
                end = _parse_int(bounds[1], min_val, max_val, field_name)
                if start > end:
                    raise ValueError(f"Range start exceeds end in {field_name}: {range_part!r}")
            else:
                raise ValueError(f"Invalid stepped range in {field_name}: {part!r}")
            for val in range(start, end + 1, step):
                values.add(0 if is_dow and val == 7 else val)
        elif part == "*":
            for val in range(min_val, max_val + 1):
                values.add(0 if is_dow and val == 7 else val)
        elif "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2:
                raise ValueError(f"Invalid range syntax in {field_name}: {part!r}")
            start = _parse_int(bounds[0], min_val, max_val, field_name)
            end = _parse_int(bounds[1], min_val, max_val, field_name)
            if start > end:
                raise ValueError(f"Range start exceeds end in {field_name}: {part!r}")
            for val in range(start, end + 1):
                values.add(0 if is_dow and val == 7 else val)
        else:
            val = _parse_int(part, min_val, max_val, field_name)
            values.add(0 if is_dow and val == 7 else val)
    if not values:
        raise ValueError(f"No valid values in {field_name}: {raw!r}")
    return frozenset(values), wildcard


def validate_cron_expr(cron_expr: str) -> ParsedCron:
    """Validate and parse a standard 5-field cron expression."""
    if not isinstance(cron_expr, str):
        raise ValueError("Cron expression must be a string")
    fields = cron_expr.strip().split()
    if len(fields) != 5:
        raise ValueError("Cron expression must have exactly 5 fields")
    minutes, _ = _parse_field(fields[0], 0, 59, "minute")
    hours, _ = _parse_field(fields[1], 0, 23, "hour")
    days, dom_wildcard = _parse_field(fields[2], 1, 31, "day-of-month")
    months, _ = _parse_field(fields[3], 1, 12, "month")
    weekdays, dow_wildcard = _parse_field(fields[4], 0, 7, "day-of-week", is_dow=True)
    return ParsedCron(
        minutes=minutes,
        hours=hours,
        days=days,
        months=months,
        weekdays=weekdays,
        dom_wildcard=dom_wildcard,
        dow_wildcard=dow_wildcard,
    )


def _day_matches(parsed: ParsedCron, dt: datetime) -> bool:
    cron_dow = (dt.weekday() + 1) % 7
    dom_match = dt.day in parsed.days
    dow_match = cron_dow in parsed.weekdays
    if not parsed.dom_wildcard and not parsed.dow_wildcard:
        return dom_match or dow_match
    return dom_match and dow_match


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def compute_next_run(cron_expr: str, after_dt: datetime) -> datetime:
    """Compute the next UTC run time strictly after after_dt."""
    parsed = validate_cron_expr(cron_expr)
    base = _ensure_utc(after_dt)
    candidate = base.replace(second=0, microsecond=0) + timedelta(minutes=1)
    max_year = candidate.year + _MAX_LOOKAHEAD_YEARS

    while candidate.year <= max_year:
        if candidate.month not in parsed.months:
            if candidate.month == 12:
                candidate = candidate.replace(
                    year=candidate.year + 1, month=1, day=1, hour=0, minute=0
                )
            else:
                candidate = candidate.replace(month=candidate.month + 1, day=1, hour=0, minute=0)
            continue

        if not _day_matches(parsed, candidate):
            days_in_month = calendar.monthrange(candidate.year, candidate.month)[1]
            if candidate.day == days_in_month:
                if candidate.month == 12:
                    candidate = candidate.replace(
                        year=candidate.year + 1, month=1, day=1, hour=0, minute=0
                    )
                else:
                    candidate = candidate.replace(
                        month=candidate.month + 1, day=1, hour=0, minute=0
                    )
            else:
                candidate = candidate.replace(day=candidate.day + 1, hour=0, minute=0)
            continue

        if candidate.hour not in parsed.hours:
            next_hour = min((h for h in parsed.hours if h > candidate.hour), default=None)
            if next_hour is None:
                candidate = (candidate + timedelta(days=1)).replace(hour=0, minute=0)
            else:
                candidate = candidate.replace(hour=next_hour, minute=0)
            continue

        if candidate.minute not in parsed.minutes:
            next_minute = min((m for m in parsed.minutes if m > candidate.minute), default=None)
            if next_minute is None:
                candidate = (candidate + timedelta(hours=1)).replace(minute=0)
            else:
                candidate = candidate.replace(minute=next_minute)
            continue

        return candidate

    raise ValueError(
        f"Cron expression has no matching run time within {_MAX_LOOKAHEAD_YEARS} years"
    )


def dispatch_v2_task(task_id: str) -> None:
    """Spawn background execution for a scheduled v2 AgentTask."""

    async def _runner() -> None:
        from app.api.v1.endpoints.agent_tasks import _execute_agent_task

        await _execute_agent_task(task_id)

    task = asyncio.create_task(_runner())
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


def create_scheduled_agent_task(
    db: AsyncSession,
    schedule: ProjectSchedule,
    project: Project,
    *,
    creator_id: str,
    now: datetime,
    advance_next_run: bool,
    audit_domain: str | None = None,
) -> AgentTask:
    """Create a pending v2 AgentTask from a schedule and update schedule tracking fields."""
    profile = (
        schedule.audit_profile
        if schedule.audit_profile in _VALID_PROFILES
        else AuditProfile.STANDARD
    )
    resolved_domain = (
        normalize_audit_domain(audit_domain)
        if audit_domain is not None
        else get_automation_domain(schedule.project_id, "schedules", schedule.id)
    )
    task = AgentTask(
        project_id=project.id,
        name=f"[Schedule] {schedule.name}",
        engine_version="v2",
        engine_mode=EngineMode.STANDARD,
        audit_profile=profile,
        branch_name=schedule.branch,
        status=AgentTaskStatus.PENDING,
        # Explicit SQL NULLs override legacy ORM insert defaults (matching agent_tasks.py).
        token_budget=null(),
        max_cost_usd=null(),
        timeout_seconds=null(),
        security_score=None,
        created_by=creator_id,
        audit_plan={"audit_domain": resolved_domain},
        provenance={
            "source": "schedule",
            "schedule_id": schedule.id,
            "schedule_name": schedule.name,
            "audit_domain": resolved_domain,
        },
    )
    db.add(task)
    schedule.last_run_at = now
    schedule.last_status = "queued"
    if advance_next_run:
        schedule.next_run_at = compute_next_run(schedule.cron_expr, now)
    return task


async def _dispatch_task(
    task_id: str,
    dispatcher: Callable[[str], Awaitable[Any] | Any] | None,
) -> None:
    if dispatcher is None:
        dispatch_v2_task(task_id)
        return
    result = dispatcher(task_id)
    if asyncio.iscoroutine(result):
        await result


async def _run_tick(
    session_factory: Callable[[], Any],
    current_time: datetime,
    dispatcher: Callable[[str], Awaitable[Any] | Any] | None,
) -> dict[str, Any]:
    task_ids: list[str] = []
    skipped = 0
    checked = 0

    async with session_factory() as db:
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            acquired = await db.scalar(select(func.pg_try_advisory_xact_lock(_SCHEDULER_LOCK_ID)))
            if not acquired:
                return {
                    "locked": False,
                    "checked": 0,
                    "triggered": 0,
                    "skipped": 0,
                    "task_ids": [],
                }

        due_schedules = list(
            (
                await db.scalars(
                    select(ProjectSchedule)
                    .where(
                        ProjectSchedule.enabled.is_(True),
                        ProjectSchedule.next_run_at.is_not(None),
                        ProjectSchedule.next_run_at <= current_time,
                    )
                    .order_by(ProjectSchedule.next_run_at.asc())
                )
            ).all()
        )
        checked = len(due_schedules)

        for schedule in due_schedules:
            project = await db.get(Project, schedule.project_id)
            if project is None:
                skipped += 1
                schedule.last_status = "skipped_missing_project"
                schedule.next_run_at = None
                continue
            try:
                validate_cron_expr(schedule.cron_expr)
            except ValueError:
                logger.warning("Disabling schedule %s with invalid cron expression", schedule.id)
                skipped += 1
                schedule.last_status = "invalid_cron"
                schedule.enabled = False
                schedule.next_run_at = None
                continue

            creator_id = schedule.created_by or project.owner_id
            task = create_scheduled_agent_task(
                db,
                schedule,
                project,
                creator_id=creator_id,
                now=current_time,
                advance_next_run=True,
            )
            await db.flush()
            schedule.last_task_id = task.id
            task_ids.append(task.id)

        await db.commit()

    for task_id in task_ids:
        try:
            await _dispatch_task(task_id, dispatcher)
        except Exception:
            logger.exception("Failed to dispatch scheduled agent task %s", task_id)

    return {
        "locked": True,
        "checked": checked,
        "triggered": len(task_ids),
        "skipped": skipped,
        "task_ids": task_ids,
    }


async def tick_due_schedules(
    session_factory: Callable[[], Any],
    *,
    now: datetime | None = None,
    dispatcher: Callable[[str], Awaitable[Any] | Any] | None = None,
) -> dict[str, Any]:
    """Claim and trigger due ProjectSchedule rows with cross-worker locking."""
    current_time = _ensure_utc(now) if now is not None else datetime.now(UTC)

    async with session_factory() as probe_db:
        is_postgres = probe_db.get_bind().dialect.name == "postgresql"

    if is_postgres:
        return await _run_tick(session_factory, current_time, dispatcher)

    async with _sqlite_scheduler_lock:
        return await _run_tick(session_factory, current_time, dispatcher)
