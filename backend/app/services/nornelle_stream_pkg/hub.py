"""Live stream session state, RBAC-scoped event fan-out hub, and background publisher."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass, field
from typing import Any

from app.core.permissions import ProjectPermission, user_has_project_permission_by_id
from app.db.session import AsyncSessionLocal
from app.models.project import Project

from . import _nsh_attr
from .protocol_and_framing import (
    _MAX_SUMMARY_CHARS,
    _PERM_CACHE_TTL_SECONDS,
    _RECENT_EVENTS_MAXLEN,
    _SESSION_QUEUE_MAXSIZE,
    DEFAULT_MAX_FRAME_BYTES,
    _encode_envelope,
    _format_event_summary,
    _normalize_max_frame_bytes,
    logger,
    now_rfc3339,
    redact_safe_text,
)

_bg_publish_tasks: set[asyncio.Task[Any]] = set()


def _new_session_queue() -> asyncio.Queue[bytes | None]:
    maxsize = int(_nsh_attr("_SESSION_QUEUE_MAXSIZE", _SESSION_QUEUE_MAXSIZE))
    return asyncio.Queue(maxsize=maxsize)


@dataclass
class _StreamSessionState:
    session_id: str
    user_id: str
    is_superuser: bool
    transport: str
    connected_at: str
    max_frame_bytes: int
    queue: asyncio.Queue[bytes | None] = field(default_factory=_new_session_queue)
    frames_in: int = 0
    frames_out: int = 0
    heartbeats_in: int = 0
    heartbeats_out: int = 0
    perm_cache: dict[str, tuple[float, bool]] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "user_id": self.user_id,
            "transport": self.transport,
            "connected_at": self.connected_at,
            "frames_in": self.frames_in,
            "frames_out": self.frames_out,
            "heartbeats_in": self.heartbeats_in,
            "heartbeats_out": self.heartbeats_out,
        }


class NornelleStreamHub:
    """Tracks live Nornelle stream sessions, RBAC-scoped fan-out, and telemetry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, _StreamSessionState] = {}
        maxlen = int(_nsh_attr("_RECENT_EVENTS_MAXLEN", _RECENT_EVENTS_MAXLEN))
        self._recent_events: deque[dict[str, str]] = deque(maxlen=maxlen)
        self._frames_in = 0
        self._frames_out = 0
        self._heartbeats_in = 0
        self._heartbeats_out = 0
        self._reverse_slice_count = 0
        self._reverse_slice_total_ms = 0.0
        self._reverse_slice_cache_hits = 0
        self._diff_cone_count = 0
        self._verifypack_writebacks = 0

    def register_session(
        self,
        *,
        user_id: str,
        is_superuser: bool,
        transport: str,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
    ) -> _StreamSessionState:
        now_fn: Callable[[], str] = _nsh_attr("now_rfc3339", now_rfc3339)
        norm_fn: Callable[[int], int] = _nsh_attr(
            "_normalize_max_frame_bytes", _normalize_max_frame_bytes
        )
        session = _StreamSessionState(
            session_id=uuid.uuid4().hex[:16],
            user_id=user_id,
            is_superuser=is_superuser,
            transport=transport,
            connected_at=now_fn(),
            max_frame_bytes=norm_fn(max_frame_bytes),
        )
        with self._lock:
            self._sessions[session.session_id] = session
        return session

    def unregister_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def has_active_sessions(self) -> bool:
        with self._lock:
            return bool(self._sessions)

    def record_frame_in(self, session: _StreamSessionState, *, heartbeat: bool = False) -> None:
        with self._lock:
            session.frames_in += 1
            self._frames_in += 1
            if heartbeat:
                session.heartbeats_in += 1
                self._heartbeats_in += 1

    def record_frame_out(self, session: _StreamSessionState, *, heartbeat: bool = False) -> None:
        with self._lock:
            session.frames_out += 1
            self._frames_out += 1
            if heartbeat:
                session.heartbeats_out += 1
                self._heartbeats_out += 1

    def _append_recent_event(self, event_type: str, project_id: str, summary: str) -> None:
        redact_fn: Callable[..., str] = _nsh_attr("redact_safe_text", redact_safe_text)
        now_fn: Callable[[], str] = _nsh_attr("now_rfc3339", now_rfc3339)
        max_summary = int(_nsh_attr("_MAX_SUMMARY_CHARS", _MAX_SUMMARY_CHARS))
        self._recent_events.append(
            {
                "event_type": redact_fn(event_type, max_len=64),
                "project_id": redact_fn(project_id, max_len=128),
                "timestamp": now_fn(),
                "summary": redact_fn(summary, max_len=max_summary),
            }
        )

    def record_verifypack_writeback(
        self,
        *,
        project_id: str,
        task_id: str,
        finding_id: str,
        status: str,
        promoted_tier: str | None = None,
        external_source: str = "external",
    ) -> None:
        summary_parts = [
            f"status={status}",
            f"source={external_source}",
            f"task={task_id}",
            f"finding={finding_id}",
        ]
        if promoted_tier:
            summary_parts.append(f"tier={promoted_tier}")
        with self._lock:
            self._verifypack_writebacks += 1
            self._append_recent_event("verifypack_writeback", project_id, " ".join(summary_parts))

    def record_reverse_slice(
        self, *, project_id: str, latency_ms: float, cache_hit: bool = False
    ) -> None:
        safe_latency = max(0.0, float(latency_ms))
        with self._lock:
            self._reverse_slice_count += 1
            self._reverse_slice_total_ms += safe_latency
            if cache_hit:
                self._reverse_slice_cache_hits += 1
            self._append_recent_event(
                "reverse_slice",
                project_id,
                f"latency_ms={safe_latency:.1f} cache_hit={str(bool(cache_hit)).lower()}",
            )

    def record_diff_cone(
        self, *, project_id: str, latency_ms: float, cache_hit: bool = False
    ) -> None:
        safe_latency = max(0.0, float(latency_ms))
        with self._lock:
            self._diff_cone_count += 1
            self._append_recent_event(
                "diff_cone",
                project_id,
                f"latency_ms={safe_latency:.1f} cache_hit={str(bool(cache_hit)).lower()}",
            )

    async def publish_project_event(
        self, project_id: str, event_type: str, payload: dict[str, Any]
    ) -> int:
        """Deliver a project-scoped event only to sessions with VIEW permission."""
        summary_fn: Callable[[str, dict[str, Any]], str] = _nsh_attr(
            "_format_event_summary", _format_event_summary
        )
        session_factory = _nsh_attr("AsyncSessionLocal", AsyncSessionLocal)
        project_cls = _nsh_attr("Project", Project)
        has_perm_fn: Callable[..., Awaitable[tuple[bool, bool]]] = _nsh_attr(
            "user_has_project_permission_by_id", user_has_project_permission_by_id
        )
        perm_enum = _nsh_attr("ProjectPermission", ProjectPermission)
        perm_ttl = float(_nsh_attr("_PERM_CACHE_TTL_SECONDS", _PERM_CACHE_TTL_SECONDS))
        now_fn: Callable[[], str] = _nsh_attr("now_rfc3339", now_rfc3339)
        encode_fn: Callable[[dict[str, Any], str, int], tuple[bytes, bool]] = _nsh_attr(
            "_encode_envelope", _encode_envelope
        )
        log: logging.Logger = _nsh_attr("logger", logger)

        clean_project_id = str(project_id or "").strip()
        clean_event_type = str(event_type or "").strip()
        safe_payload = payload if isinstance(payload, dict) else {}

        if clean_event_type != "verifypack_writeback":
            with self._lock:
                self._append_recent_event(
                    clean_event_type,
                    clean_project_id,
                    summary_fn(clean_event_type, safe_payload),
                )

        if not clean_project_id or not clean_event_type:
            return 0

        with self._lock:
            sessions = list(self._sessions.values())
        if not sessions:
            return 0

        now_mono = time.monotonic()
        authorized: list[_StreamSessionState] = []
        pending_check: list[_StreamSessionState] = []

        for session in sessions:
            cached = session.perm_cache.get(clean_project_id)
            if cached is not None and cached[0] > now_mono:
                if cached[1]:
                    authorized.append(session)
            else:
                pending_check.append(session)

        if pending_check:
            async with session_factory() as db:
                project = await db.get(project_cls, clean_project_id, populate_existing=True)
                expires_at = time.monotonic() + perm_ttl
                if project is None:
                    for session in pending_check:
                        session.perm_cache[clean_project_id] = (expires_at, False)
                else:
                    for session in pending_check:
                        allowed, is_admin = await has_perm_fn(
                            db, project, session.user_id, perm_enum.VIEW
                        )
                        session.is_superuser = is_admin
                        session.perm_cache[clean_project_id] = (expires_at, allowed)
                        if allowed:
                            authorized.append(session)

        if not authorized:
            return 0

        envelope: dict[str, Any] = {
            "kind": "event",
            "project_id": clean_project_id,
            "timestamp": now_fn(),
            "payload": {**safe_payload, "event_type": clean_event_type},
        }
        delivered = 0
        for session in authorized:
            with self._lock:
                if session.session_id not in self._sessions:
                    continue
            wire, fell_back = encode_fn(envelope, session.transport, session.max_frame_bytes)
            if fell_back:
                continue
            try:
                session.queue.put_nowait(wire)
            except asyncio.QueueFull:
                log.warning(
                    "Dropping stream event=%s for slow session=%s",
                    clean_event_type,
                    session.session_id,
                )
                continue
            self.record_frame_out(session)
            delivered += 1
        return delivered

    def snapshot_status(
        self,
        *,
        viewer_user_id: str | None = None,
        allowed_project_ids: Collection[str] | None = None,
        is_admin: bool | None = None,
    ) -> dict[str, Any]:
        """Return strictly redacted stream hub metrics and recent events.

        When ``is_admin`` is ``False`` or caller scoping arguments are supplied,
        ``sessions`` is filtered to ``viewer_user_id`` (with ``active_connections``
        reflecting visible sessions) and ``recent_events`` is filtered to
        ``allowed_project_ids`` (empty when omitted). Unscoped calls (all
        arguments ``None``) or ``is_admin=True`` return the full hub snapshot.
        """
        scoped = is_admin is False or (
            is_admin is not True and (viewer_user_id is not None or allowed_project_ids is not None)
        )
        allowed_set = (
            {str(pid) for pid in allowed_project_ids} if allowed_project_ids is not None else None
        )
        with self._lock:
            avg_ms = (
                round(self._reverse_slice_total_ms / self._reverse_slice_count, 2)
                if self._reverse_slice_count > 0
                else 0.0
            )
            if scoped:
                sessions = [
                    sess.to_public_dict()
                    for sess in self._sessions.values()
                    if viewer_user_id is not None and sess.user_id == viewer_user_id
                ]
                recent_events = [
                    dict(item)
                    for item in self._recent_events
                    if allowed_set is not None and item.get("project_id") in allowed_set
                ]
                active_connections = len(sessions)
            else:
                sessions = [sess.to_public_dict() for sess in self._sessions.values()]
                recent_events = [dict(item) for item in self._recent_events]
                active_connections = len(self._sessions)
            return {
                "active_connections": active_connections,
                "sessions": sessions,
                "frames_in": self._frames_in,
                "frames_out": self._frames_out,
                "heartbeats_in": self._heartbeats_in,
                "heartbeats_out": self._heartbeats_out,
                "reverse_slice_count": self._reverse_slice_count,
                "reverse_slice_avg_ms": avg_ms,
                "reverse_slice_cache_hits": self._reverse_slice_cache_hits,
                "diff_cone_count": self._diff_cone_count,
                "verifypack_writebacks": self._verifypack_writebacks,
                "recent_events": recent_events,
            }

    def reset_for_tests(self) -> None:
        """Reset all in-memory sessions, counters, and recent events."""
        with self._lock:
            self._sessions.clear()
            self._recent_events.clear()
            self._frames_in = 0
            self._frames_out = 0
            self._heartbeats_in = 0
            self._heartbeats_out = 0
            self._reverse_slice_count = 0
            self._reverse_slice_total_ms = 0.0
            self._reverse_slice_cache_hits = 0
            self._diff_cone_count = 0
            self._verifypack_writebacks = 0
        bg_tasks: set[asyncio.Task[Any]] = _nsh_attr("_bg_publish_tasks", _bg_publish_tasks)
        bg_tasks.clear()


nornelle_stream_hub = NornelleStreamHub()


def publish_nornelle_event_sync_or_async(
    project_id: str, event_type: str, payload: dict[str, Any]
) -> None:
    """Best-effort scheduler for project event delivery on the active event loop."""
    hub: NornelleStreamHub = _nsh_attr("nornelle_stream_hub", nornelle_stream_hub)
    bg_tasks: set[asyncio.Task[Any]] = _nsh_attr("_bg_publish_tasks", _bg_publish_tasks)
    log: logging.Logger = _nsh_attr("logger", logger)
    redact_fn: Callable[..., str] = _nsh_attr("redact_safe_text", redact_safe_text)

    try:
        if not hub.has_active_sessions():
            return
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return

    try:
        task = loop.create_task(hub.publish_project_event(project_id, event_type, payload))
    except RuntimeError:
        return

    bg_tasks.add(task)

    def _on_done(done_task: asyncio.Task[Any]) -> None:
        bg_tasks.discard(done_task)
        if not done_task.cancelled():
            exc = done_task.exception()
            if exc is not None:
                log.warning("Background Nornelle stream publish failed: %s", redact_fn(exc))

    task.add_done_callback(_on_done)
