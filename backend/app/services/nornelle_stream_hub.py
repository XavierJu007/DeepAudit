"""Full-duplex real-time Nornelle stream hub and raw ASGI framing handlers.

Supports two wire transports matching Nornelle's ``v700_stream_protocol.go``:
- ``ndjson``: newline-delimited JSON (``mcp-ndjson-v1``) over HTTP/1.1 or HTTP/2.
- ``grpc``: uncompressed 5-byte length-prefixed JSON frames (``application/grpc+json``).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import struct
import threading
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from fastapi import HTTPException
from pydantic import ValidationError

from app.api.deps import get_current_user
from app.core.permissions import (
    ProjectPermission,
    is_system_admin,
    require_project_permission,
    user_has_project_permission_by_id,
)
from app.db.session import AsyncSessionLocal
from app.models.project import Project
from app.models.user import User
from app.utils.redaction import redact_secrets

logger = logging.getLogger(__name__)

DEFAULT_MAX_FRAME_BYTES = 1 * 1024 * 1024
MAX_ALLOWED_FRAME_BYTES = 4 * 1024 * 1024
GRPC_FRAME_HEADER_BYTES = 5

STREAM_TRANSPORT_NDJSON = "ndjson"
STREAM_TRANSPORT_GRPC = "grpc"
STREAM_PROTOCOL_NDJSON = "mcp-ndjson-v1"
STREAM_PROTOCOL_GRPC = "grpc+json"
DEFAULT_STREAM_PATH_GRPC = "/shadowlens.v1.StreamService/LiveStream"
STREAM_CAPABILITIES: tuple[str, ...] = ("heartbeat", "reverse_slice", "diff_cone", "events")

_SESSION_QUEUE_MAXSIZE = 256
_MAX_INFLIGHT_WHITEBOX_RPCS = 8
_RECENT_EVENTS_MAXLEN = 25
_MAX_CONSECUTIVE_BLANK_LINES = 64
_PERM_CACHE_TTL_SECONDS = 15.0
_MAX_SUMMARY_CHARS = 240
_MAX_ERROR_CHARS = 512

_NDJSON_CONTENT_TYPES = frozenset({"application/x-ndjson", "application/ndjson", "application/json"})
_GRPC_CONTENT_TYPES = frozenset({"application/grpc", "application/grpc+json"})

_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s\"'`<>)\]},;]+", re.I)
_HOST_PATH_RE = re.compile(
    r"(?:(?<![\w])/(?:Users|home|root|var|tmp|etc|opt|srv|private|Volumes)/[^\s\"'`<>)\]},;]+"
    r"|[A-Za-z]:\\[^\s\"'`<>)\]},;]+)"
)
_WHITESPACE_RE = re.compile(r"\s+")

_bg_publish_tasks: set[asyncio.Task[Any]] = set()


class StreamProtocolError(ValueError):
    """Raised when an inbound or outbound stream frame is malformed."""


class StreamFrameTooLargeError(StreamProtocolError):
    """Raised when a stream frame exceeds the configured byte limit."""


class StreamUnsupportedCompressionError(StreamProtocolError):
    """Raised when a gRPC frame sets a non-zero compression flag."""


def now_rfc3339() -> str:
    """Return current UTC time formatted as RFC3339/ISO-8601 with ``Z`` suffix."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def redact_safe_text(value: Any, *, max_len: int = _MAX_SUMMARY_CHARS) -> str:
    """Scrub secrets, URLs, and host absolute paths from telemetry and error strings."""
    text = str(value or "")
    text = redact_secrets(text)
    text = _URL_RE.sub("[URL]", text)
    text = _HOST_PATH_RE.sub("[PATH]", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if len(text) > max_len:
        return text[:max_len]
    return text


def _normalize_max_frame_bytes(max_bytes: int) -> int:
    if max_bytes <= 0 or max_bytes > MAX_ALLOWED_FRAME_BYTES:
        return DEFAULT_MAX_FRAME_BYTES
    return max_bytes


def encode_grpc_frame(payload: bytes, max_bytes: int = DEFAULT_MAX_FRAME_BYTES) -> bytes:
    """Encode an uncompressed gRPC length-prefixed frame (0x00 + 4-byte BE length + payload)."""
    limit = _normalize_max_frame_bytes(max_bytes)
    if len(payload) > limit:
        raise StreamFrameTooLargeError(f"frame length {len(payload)} exceeds limit {limit}")
    return struct.pack(">BI", 0, len(payload)) + payload


def try_decode_grpc_frame(
    buf: bytearray, max_bytes: int = DEFAULT_MAX_FRAME_BYTES
) -> bytes | None:
    """Pop one uncompressed gRPC frame from ``buf`` if complete, else return ``None``.

    Rejects compressed frames (flag != 0) and oversized declared lengths before
    allocating payload bytes.
    """
    limit = _normalize_max_frame_bytes(max_bytes)
    if len(buf) < GRPC_FRAME_HEADER_BYTES:
        return None
    flag, length = struct.unpack_from(">BI", buf, 0)
    if flag != 0:
        raise StreamUnsupportedCompressionError(f"compressed gRPC frames unsupported: flag={flag}")
    if length > limit:
        raise StreamFrameTooLargeError(f"frame length {length} exceeds limit {limit}")
    frame_total = GRPC_FRAME_HEADER_BYTES + length
    if len(buf) < frame_total:
        return None
    payload = bytes(buf[GRPC_FRAME_HEADER_BYTES:frame_total])
    del buf[:frame_total]
    return payload


def _encode_envelope(
    message: dict[str, Any], transport: str, max_bytes: int
) -> tuple[bytes, bool]:
    """Serialize ``message`` into wire bytes for ``transport``.

    Returns ``(wire_bytes, fell_back_to_error)``.
    """
    limit = _normalize_max_frame_bytes(max_bytes)
    raw = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > limit:
        err_msg: dict[str, Any] = {
            "kind": "error",
            "timestamp": now_rfc3339(),
            "error": f"response frame exceeds max size ({limit} bytes)",
        }
        if message.get("id"):
            err_msg["id"] = str(message["id"])
        if message.get("project_id"):
            err_msg["project_id"] = str(message["project_id"])
        raw = json.dumps(err_msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if transport == STREAM_TRANSPORT_GRPC:
            return encode_grpc_frame(raw, limit), True
        return raw + b"\n", True

    if transport == STREAM_TRANSPORT_GRPC:
        return encode_grpc_frame(raw, limit), False
    return raw + b"\n", False


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors(include_input=False, include_url=False)[:5]:
        loc = ".".join(str(item) for item in err.get("loc", ()))
        msg = redact_safe_text(err.get("msg", "invalid value"), max_len=120)
        parts.append(f"{loc}: {msg}" if loc else msg)
    return redact_safe_text("; ".join(parts) or "invalid request payload", max_len=_MAX_ERROR_CHARS)


def _format_event_summary(event_type: str, payload: dict[str, Any]) -> str:
    bits: list[str] = [event_type]
    for key in ("status", "promoted_tier", "external_source", "task_id", "finding_id"):
        val = payload.get(key)
        if isinstance(val, (str, int, float, bool)) and str(val).strip():
            bits.append(f"{key}={val}")
    return redact_safe_text(" ".join(bits))


@dataclass
class _StreamSessionState:
    session_id: str
    user_id: str
    is_superuser: bool
    transport: str
    connected_at: str
    max_frame_bytes: int
    queue: asyncio.Queue[bytes | None] = field(
        default_factory=lambda: asyncio.Queue(maxsize=_SESSION_QUEUE_MAXSIZE)
    )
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
        self._recent_events: deque[dict[str, str]] = deque(maxlen=_RECENT_EVENTS_MAXLEN)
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
        session = _StreamSessionState(
            session_id=uuid.uuid4().hex[:16],
            user_id=user_id,
            is_superuser=is_superuser,
            transport=transport,
            connected_at=now_rfc3339(),
            max_frame_bytes=_normalize_max_frame_bytes(max_frame_bytes),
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
        self._recent_events.append(
            {
                "event_type": redact_safe_text(event_type, max_len=64),
                "project_id": redact_safe_text(project_id, max_len=128),
                "timestamp": now_rfc3339(),
                "summary": redact_safe_text(summary, max_len=_MAX_SUMMARY_CHARS),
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
        clean_project_id = str(project_id or "").strip()
        clean_event_type = str(event_type or "").strip()
        safe_payload = payload if isinstance(payload, dict) else {}

        if clean_event_type != "verifypack_writeback":
            with self._lock:
                self._append_recent_event(
                    clean_event_type,
                    clean_project_id,
                    _format_event_summary(clean_event_type, safe_payload),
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
            async with AsyncSessionLocal() as db:
                project = await db.get(Project, clean_project_id, populate_existing=True)
                expires_at = time.monotonic() + _PERM_CACHE_TTL_SECONDS
                if project is None:
                    for session in pending_check:
                        session.perm_cache[clean_project_id] = (expires_at, False)
                else:
                    for session in pending_check:
                        allowed, is_admin = await user_has_project_permission_by_id(
                            db, project, session.user_id, ProjectPermission.VIEW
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
            "timestamp": now_rfc3339(),
            "payload": {**safe_payload, "event_type": clean_event_type},
        }
        delivered = 0
        for session in authorized:
            with self._lock:
                if session.session_id not in self._sessions:
                    continue
            wire, fell_back = _encode_envelope(
                envelope, session.transport, session.max_frame_bytes
            )
            if fell_back:
                continue
            try:
                session.queue.put_nowait(wire)
            except asyncio.QueueFull:
                logger.warning(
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
            is_admin is not True
            and (viewer_user_id is not None or allowed_project_ids is not None)
        )
        allowed_set = (
            {str(pid) for pid in allowed_project_ids}
            if allowed_project_ids is not None
            else None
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
        _bg_publish_tasks.clear()


nornelle_stream_hub = NornelleStreamHub()


def publish_nornelle_event_sync_or_async(
    project_id: str, event_type: str, payload: dict[str, Any]
) -> None:
    """Best-effort scheduler for project event delivery on the active event loop."""
    try:
        if not nornelle_stream_hub.has_active_sessions():
            return
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return

    try:
        task = loop.create_task(
            nornelle_stream_hub.publish_project_event(project_id, event_type, payload)
        )
    except RuntimeError:
        return

    _bg_publish_tasks.add(task)

    def _on_done(done_task: asyncio.Task[Any]) -> None:
        _bg_publish_tasks.discard(done_task)
        if not done_task.cancelled():
            exc = done_task.exception()
            if exc is not None:
                logger.warning("Background Nornelle stream publish failed: %s", redact_safe_text(exc))

    task.add_done_callback(_on_done)


def _header_map(scope: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_name, raw_value in scope.get("headers") or ():
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        headers[name] = value
    return headers


def _extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


async def _send_json_error(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    detail: str,
    *,
    transport: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
    grpc_status: bytes | None = None,
    grpc_message: str | None = None,
) -> None:
    body = json.dumps({"detail": detail}, ensure_ascii=False).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"cache-control", b"no-store"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    if transport == STREAM_TRANSPORT_GRPC and grpc_status is not None:
        headers.append((b"grpc-status", grpc_status))
        if grpc_message:
            headers.append((b"grpc-message", quote(grpc_message, safe="").encode("ascii")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


class NornelleStreamASGIApp:
    """Raw ASGI endpoint serving full-duplex NDJSON or gRPC-JSON streams."""

    def __init__(
        self,
        transport: str = STREAM_TRANSPORT_NDJSON,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        max_concurrent_rpcs: int = _MAX_INFLIGHT_WHITEBOX_RPCS,
    ) -> None:
        norm = transport.strip().lower()
        if norm not in (STREAM_TRANSPORT_NDJSON, STREAM_TRANSPORT_GRPC):
            raise ValueError(f"Unsupported stream transport: {transport}")
        self.transport = norm
        self.max_frame_bytes = _normalize_max_frame_bytes(max_frame_bytes)
        self.max_concurrent_rpcs = max(1, int(max_concurrent_rpcs))

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return

        method = (scope.get("method") or "").upper()
        if method != "POST":
            await _send_json_error(
                send,
                405,
                "Method Not Allowed",
                transport=self.transport,
                extra_headers=[(b"allow", b"POST")],
                grpc_status=b"12",
                grpc_message="method not allowed",
            )
            return

        headers = _header_map(scope)
        token = _extract_bearer_token(headers.get("authorization"))
        if not token:
            await _send_json_error(
                send,
                401,
                "无法验证凭据",
                transport=self.transport,
                extra_headers=[(b"www-authenticate", b"Bearer")],
                grpc_status=b"16",
                grpc_message="unauthenticated",
            )
            return

        async with AsyncSessionLocal() as db:
            try:
                current_user = await get_current_user(db=db, token=token)
            except HTTPException as exc:
                if exc.status_code in (401, 404):
                    await _send_json_error(
                        send,
                        401,
                        "无法验证凭据",
                        transport=self.transport,
                        extra_headers=[(b"www-authenticate", b"Bearer")],
                        grpc_status=b"16",
                        grpc_message="unauthenticated",
                    )
                    return
                await _send_json_error(
                    send,
                    exc.status_code,
                    redact_safe_text(exc.detail, max_len=200),
                    transport=self.transport,
                    grpc_status=b"7",
                    grpc_message="permission denied",
                )
                return

        if not self._is_valid_content_type(headers.get("content-type")):
            await _send_json_error(
                send,
                415,
                "Unsupported Media Type",
                transport=self.transport,
                grpc_status=b"3",
                grpc_message="unsupported media type",
            )
            return

        extensions = scope.get("extensions") or {}
        supports_trailers = (
            self.transport == STREAM_TRANSPORT_GRPC and "http.response.trailers" in extensions
        )

        if self.transport == STREAM_TRANSPORT_GRPC:
            response_headers = [
                (b"content-type", b"application/grpc+json"),
                (b"cache-control", b"no-store"),
            ]
        else:
            response_headers = [
                (b"content-type", b"application/x-ndjson"),
                (b"x-shadowlens-protocol", STREAM_PROTOCOL_NDJSON.encode("ascii")),
                (b"cache-control", b"no-store"),
            ]

        start_event: dict[str, Any] = {
            "type": "http.response.start",
            "status": 200,
            "headers": response_headers,
        }
        if supports_trailers:
            start_event["trailers"] = True
        await send(start_event)

        session = nornelle_stream_hub.register_session(
            user_id=str(current_user.id),
            is_superuser=is_system_admin(current_user),
            transport=self.transport,
            max_frame_bytes=self.max_frame_bytes,
        )

        in_flight: set[asyncio.Task[None]] = set()
        writer_task: asyncio.Task[None] | None = None
        writer_failed = asyncio.Event()
        disconnected = False
        grpc_status = b"0"
        grpc_message = ""

        async def _writer_loop() -> None:
            try:
                while True:
                    wire = await session.queue.get()
                    if wire is None:
                        break
                    await send({"type": "http.response.body", "body": wire, "more_body": True})
            except asyncio.CancelledError:
                writer_failed.set()
                raise
            except Exception as exc:
                writer_failed.set()
                logger.debug(
                    "Nornelle stream writer terminated for session=%s: %s",
                    session.session_id,
                    redact_safe_text(exc, max_len=160),
                )

        async def _put_queue(item: bytes | None) -> bool:
            if writer_failed.is_set():
                return False
            try:
                session.queue.put_nowait(item)
                return True
            except asyncio.QueueFull:
                pass
            put_task = asyncio.create_task(session.queue.put(item))
            fail_task = asyncio.create_task(writer_failed.wait())
            try:
                done, pending = await asyncio.wait(
                    {put_task, fail_task}, return_when=asyncio.FIRST_COMPLETED
                )
                for p in pending:
                    p.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
                if put_task in done and not put_task.cancelled():
                    put_task.result()
                    return not writer_failed.is_set()
                return False
            except BaseException:
                for t in (put_task, fail_task):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(put_task, fail_task, return_exceptions=True)
                raise

        async def _enqueue(message: dict[str, Any], *, heartbeat: bool = False) -> None:
            wire, fell_back = _encode_envelope(message, self.transport, self.max_frame_bytes)
            if not await _put_queue(wire):
                return
            nornelle_stream_hub.record_frame_out(session, heartbeat=heartbeat and not fell_back)

        try:
            # Flush stream_ready immediately BEFORE awaiting the first request body chunk.
            ready_message = {
                "kind": "event",
                "timestamp": now_rfc3339(),
                "payload": {
                    "event_type": "stream_ready",
                    "protocol": (
                        STREAM_PROTOCOL_GRPC
                        if self.transport == STREAM_TRANSPORT_GRPC
                        else STREAM_PROTOCOL_NDJSON
                    ),
                    "capabilities": list(STREAM_CAPABILITIES),
                },
            }
            ready_wire, _ = _encode_envelope(ready_message, self.transport, self.max_frame_bytes)
            await send({"type": "http.response.body", "body": ready_wire, "more_body": True})
            nornelle_stream_hub.record_frame_out(session)

            writer_task = asyncio.create_task(_writer_loop())

            buf = bytearray()
            blank_lines = 0

            async def _dispatch_raw_frame(raw_frame: bytes) -> None:
                nornelle_stream_hub.record_frame_in(session, heartbeat=False)
                try:
                    msg = json.loads(raw_frame.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    await _enqueue(
                        {
                            "kind": "error",
                            "timestamp": now_rfc3339(),
                            "error": "invalid JSON frame",
                        }
                    )
                    return

                if not isinstance(msg, dict):
                    await _enqueue(
                        {
                            "kind": "error",
                            "timestamp": now_rfc3339(),
                            "error": "stream message must be a JSON object",
                        }
                    )
                    return

                msg_id = str(msg.get("id") or "").strip()
                project_id = str(msg.get("project_id") or "").strip()
                kind = msg.get("kind")
                if not isinstance(kind, str) or not kind.strip():
                    err_envelope: dict[str, Any] = {
                        "kind": "error",
                        "timestamp": now_rfc3339(),
                        "error": "message kind is required",
                    }
                    if msg_id:
                        err_envelope["id"] = msg_id
                    if project_id:
                        err_envelope["project_id"] = project_id
                    await _enqueue(err_envelope)
                    return

                kind = kind.strip()
                if kind == "heartbeat":
                    with nornelle_stream_hub._lock:
                        session.heartbeats_in += 1
                        nornelle_stream_hub._heartbeats_in += 1
                    await _enqueue(
                        {"kind": "heartbeat", "timestamp": now_rfc3339()},
                        heartbeat=True,
                    )
                    return

                if kind in ("reverse_slice_request", "diff_cone_request"):
                    if len(in_flight) >= self.max_concurrent_rpcs:
                        err_envelope = {
                            "kind": "error",
                            "timestamp": now_rfc3339(),
                            "error": (
                                f"too many concurrent whitebox requests "
                                f"(limit {self.max_concurrent_rpcs})"
                            ),
                        }
                        if msg_id:
                            err_envelope["id"] = msg_id
                        if project_id:
                            err_envelope["project_id"] = project_id
                        await _enqueue(err_envelope)
                        return
                    task = asyncio.create_task(
                        self._handle_whitebox_rpc(session, kind, msg, _enqueue)
                    )
                    in_flight.add(task)
                    task.add_done_callback(in_flight.discard)
                    return

                err_envelope = {
                    "kind": "error",
                    "timestamp": now_rfc3339(),
                    "error": redact_safe_text(f"unsupported message kind: {kind}", max_len=160),
                }
                if msg_id:
                    err_envelope["id"] = msg_id
                if project_id:
                    err_envelope["project_id"] = project_id
                await _enqueue(err_envelope)

            async def _receive_once() -> dict[str, Any]:
                return await receive()

            while True:
                if writer_failed.is_set():
                    disconnected = True
                    break
                recv_task: asyncio.Task[dict[str, Any]] = asyncio.create_task(_receive_once())
                fail_task = asyncio.create_task(writer_failed.wait())
                try:
                    done, pending = await asyncio.wait(
                        {recv_task, fail_task}, return_when=asyncio.FIRST_COMPLETED
                    )
                    for p in pending:
                        p.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                except BaseException:
                    for t in (recv_task, fail_task):
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(recv_task, fail_task, return_exceptions=True)
                    raise
                if writer_failed.is_set() or recv_task not in done or recv_task.cancelled():
                    disconnected = True
                    break
                event = recv_task.result()
                event_type = event.get("type")
                if event_type == "http.disconnect":
                    disconnected = True
                    break
                if event_type != "http.request":
                    continue

                chunk = event.get("body") or b""
                more_body = bool(event.get("more_body", False))

                try:
                    if chunk:
                        if self.transport == STREAM_TRANSPORT_GRPC:
                            frames = self._feed_grpc_chunk(buf, chunk)
                        else:
                            frames, blank_lines = self._feed_ndjson_chunk(buf, chunk, blank_lines)
                        for raw_frame in frames:
                            if writer_failed.is_set():
                                disconnected = True
                                break
                            await _dispatch_raw_frame(raw_frame)
                        if disconnected or writer_failed.is_set():
                            disconnected = True
                            break

                    if not more_body:
                        if self.transport == STREAM_TRANSPORT_GRPC:
                            if buf:
                                raise StreamProtocolError("truncated gRPC frame")
                        else:
                            trailing = bytes(buf).strip()
                            buf.clear()
                            if trailing:
                                if len(trailing) > self.max_frame_bytes:
                                    raise StreamFrameTooLargeError(
                                        f"ndjson line exceeds {self.max_frame_bytes} bytes"
                                    )
                                await _dispatch_raw_frame(trailing)
                        break
                except StreamProtocolError as exc:
                    grpc_status = b"3"
                    grpc_message = redact_safe_text(str(exc), max_len=160)
                    await _enqueue(
                        {
                            "kind": "error",
                            "timestamp": now_rfc3339(),
                            "error": grpc_message,
                        }
                    )
                    break

            if not disconnected and not writer_failed.is_set() and in_flight:
                await asyncio.gather(*list(in_flight), return_exceptions=True)

            if not disconnected and not writer_failed.is_set() and writer_task is not None:
                enqueued_eof = await _put_queue(None)
                if enqueued_eof:
                    await writer_task
                writer_task = None

                if enqueued_eof and not writer_failed.is_set():
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                    if supports_trailers:
                        trailer_headers = [(b"grpc-status", grpc_status)]
                        if grpc_status != b"0" and grpc_message:
                            trailer_headers.append(
                                (b"grpc-message", quote(grpc_message, safe="").encode("ascii"))
                            )
                        await send(
                            {
                                "type": "http.response.trailers",
                                "headers": trailer_headers,
                                "more_trailers": False,
                            }
                        )
        finally:
            cleanup_tasks: list[asyncio.Task[Any]] = list(in_flight)
            if writer_task is not None and not writer_task.done():
                cleanup_tasks.append(writer_task)
            for task in cleanup_tasks:
                task.cancel()
            if cleanup_tasks:
                await asyncio.gather(*cleanup_tasks, return_exceptions=True)
            nornelle_stream_hub.unregister_session(session.session_id)

    def _is_valid_content_type(self, raw_content_type: str | None) -> bool:
        if self.transport == STREAM_TRANSPORT_GRPC:
            if not raw_content_type:
                return False
            media_type = raw_content_type.split(";", 1)[0].strip().lower()
            return media_type in _GRPC_CONTENT_TYPES

        if not raw_content_type:
            return True
        media_type = raw_content_type.split(";", 1)[0].strip().lower()
        return not media_type or media_type in _NDJSON_CONTENT_TYPES

    def _feed_grpc_chunk(self, buf: bytearray, chunk: bytes) -> list[bytes]:
        frames: list[bytes] = []
        view = memoryview(chunk)
        pos = 0
        total = len(view)
        while pos < total:
            if len(buf) < GRPC_FRAME_HEADER_BYTES:
                take = min(GRPC_FRAME_HEADER_BYTES - len(buf), total - pos)
                buf.extend(view[pos : pos + take])
                pos += take
                if len(buf) < GRPC_FRAME_HEADER_BYTES:
                    break
                flag, length = struct.unpack_from(">BI", buf, 0)
                if flag != 0:
                    raise StreamUnsupportedCompressionError(
                        f"compressed gRPC frames unsupported: flag={flag}"
                    )
                if length > self.max_frame_bytes:
                    raise StreamFrameTooLargeError(
                        f"frame length {length} exceeds limit {self.max_frame_bytes}"
                    )
                if length == 0:
                    frame = try_decode_grpc_frame(buf, self.max_frame_bytes)
                    if frame is not None:
                        frames.append(frame)
                    continue

            _, length = struct.unpack_from(">BI", buf, 0)
            needed = (GRPC_FRAME_HEADER_BYTES + length) - len(buf)
            take = min(needed, total - pos)
            buf.extend(view[pos : pos + take])
            pos += take
            if take == needed:
                frame = try_decode_grpc_frame(buf, self.max_frame_bytes)
                if frame is not None:
                    frames.append(frame)
        return frames

    def _feed_ndjson_chunk(
        self, buf: bytearray, chunk: bytes, blank_lines: int
    ) -> tuple[list[bytes], int]:
        frames: list[bytes] = []
        limit = self.max_frame_bytes
        pos = 0
        total = len(chunk)
        while pos < total:
            nl = chunk.find(b"\n", pos)
            if nl == -1:
                rem = total - pos
                if len(buf) + rem > limit + 1:
                    raise StreamFrameTooLargeError(f"ndjson line exceeds {limit} bytes")
                buf.extend(chunk[pos:])
                if len(buf) == limit + 1 and not buf.endswith(b"\r"):
                    raise StreamFrameTooLargeError(f"ndjson line exceeds {limit} bytes")
                break

            seg_len = nl - pos
            if len(buf) + seg_len > limit + 1:
                raise StreamFrameTooLargeError(f"ndjson line exceeds {limit} bytes")
            if buf:
                buf.extend(chunk[pos:nl])
                trimmed = bytes(buf).strip()
                buf.clear()
            else:
                trimmed = chunk[pos:nl].strip()
            pos = nl + 1

            if len(trimmed) > limit:
                raise StreamFrameTooLargeError(f"ndjson line exceeds {limit} bytes")
            if not trimmed:
                blank_lines += 1
                if blank_lines > _MAX_CONSECUTIVE_BLANK_LINES:
                    raise StreamProtocolError("too many consecutive empty lines")
                continue
            blank_lines = 0
            frames.append(trimmed)
        return frames, blank_lines

    async def _handle_whitebox_rpc(
        self,
        session: _StreamSessionState,
        kind: str,
        msg: dict[str, Any],
        enqueue: Callable[..., Awaitable[None]],
    ) -> None:
        msg_id = str(msg.get("id") or "").strip()
        raw_payload = msg.get("payload")
        env_project_id = str(msg.get("project_id") or "").strip()
        body_project_id = (
            str(raw_payload.get("project_id") or "").strip()
            if isinstance(raw_payload, dict)
            else ""
        )

        async def _send_error(error_text: str, project_id: str = "") -> None:
            envelope: dict[str, Any] = {
                "kind": "error",
                "timestamp": now_rfc3339(),
                "error": redact_safe_text(error_text, max_len=_MAX_ERROR_CHARS),
            }
            if msg_id:
                envelope["id"] = msg_id
            if project_id:
                envelope["project_id"] = project_id
            await enqueue(envelope)

        if not isinstance(raw_payload, dict):
            await _send_error("payload must be a JSON object", env_project_id)
            return

        if env_project_id and body_project_id and env_project_id != body_project_id:
            await _send_error("project_id mismatch", env_project_id)
            return

        project_id = env_project_id or body_project_id
        if not project_id:
            await _send_error("project_id is required")
            return

        from app.services.nornelle_whitebox import (
            DiffConeRequestModel,
            ReverseSliceRequestModel,
            compute_project_diff_cone_with_meta,
            compute_project_reverse_slice_with_meta,
        )

        req_data = {**raw_payload, "project_id": project_id}
        req_model: ReverseSliceRequestModel | DiffConeRequestModel
        try:
            if kind == "reverse_slice_request":
                req_model = ReverseSliceRequestModel.model_validate(req_data)
            else:
                req_model = DiffConeRequestModel.model_validate(req_data)
        except ValidationError as exc:
            await _send_error(_format_validation_error(exc), project_id)
            return

        started = time.perf_counter()
        try:
            async with AsyncSessionLocal() as db:
                user = await db.get(User, session.user_id, populate_existing=True)
                if user is None or not user.is_active:
                    await _send_error("无法验证凭据", project_id)
                    return
                project, _ = await require_project_permission(
                    db, project_id, user, ProjectPermission.VIEW
                )
                if isinstance(req_model, ReverseSliceRequestModel):
                    result, cache_hit = await compute_project_reverse_slice_with_meta(
                        db, project, user, req_model, source="shadowlens_stream"
                    )
                    resp_kind = "reverse_slice_response"
                else:
                    result, cache_hit = await compute_project_diff_cone_with_meta(
                        db, project, user, req_model
                    )
                    resp_kind = "diff_cone_response"
        except HTTPException as exc:
            await _send_error(str(exc.detail), project_id)
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Nornelle stream RPC failed kind=%s project=%s", kind, project_id)
            await _send_error(str(exc), project_id)
            return

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if kind == "reverse_slice_request":
            nornelle_stream_hub.record_reverse_slice(
                project_id=project_id, latency_ms=elapsed_ms, cache_hit=bool(cache_hit)
            )
        else:
            nornelle_stream_hub.record_diff_cone(
                project_id=project_id, latency_ms=elapsed_ms, cache_hit=bool(cache_hit)
            )

        resp_envelope: dict[str, Any] = {
            "kind": resp_kind,
            "project_id": project_id,
            "timestamp": now_rfc3339(),
            "payload": result,
        }
        if msg_id:
            resp_envelope["id"] = msg_id
        await enqueue(resp_envelope)
