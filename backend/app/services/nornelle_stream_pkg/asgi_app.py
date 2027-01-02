"""Raw ASGI endpoint app serving full-duplex NDJSON and gRPC-JSON Nornelle streams."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote

from app.core.permissions import is_system_admin
from app.models.user import User

from . import _nsh_attr
from .asgi_http import authenticate_stream_request
from .hub import NornelleStreamHub, _StreamSessionState, nornelle_stream_hub
from .protocol_and_framing import (
    _MAX_INFLIGHT_WHITEBOX_RPCS,
    DEFAULT_MAX_FRAME_BYTES,
    STREAM_CAPABILITIES,
    STREAM_PROTOCOL_GRPC,
    STREAM_PROTOCOL_NDJSON,
    STREAM_TRANSPORT_GRPC,
    STREAM_TRANSPORT_NDJSON,
    StreamFrameTooLargeError,
    StreamProtocolError,
    _encode_envelope,
    _normalize_max_frame_bytes,
    feed_grpc_chunk,
    feed_ndjson_chunk,
    is_valid_stream_content_type,
    logger,
    now_rfc3339,
    redact_safe_text,
)
from .whitebox_rpc import execute_whitebox_rpc


async def _await_unless_writer_failed(
    primary_task: asyncio.Task[Any], writer_failed: asyncio.Event
) -> tuple[bool, Any]:
    """Wait for ``primary_task`` unless ``writer_failed`` signals first."""
    fail_task = asyncio.create_task(writer_failed.wait())
    try:
        done, pending = await asyncio.wait(
            {primary_task, fail_task}, return_when=asyncio.FIRST_COMPLETED
        )
        for p in pending:
            p.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if writer_failed.is_set() or primary_task not in done or primary_task.cancelled():
            return False, None
        return True, primary_task.result()
    except BaseException:
        for t in (primary_task, fail_task):
            if not t.done():
                t.cancel()
        await asyncio.gather(primary_task, fail_task, return_exceptions=True)
        raise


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
        norm_fn: Callable[[int], int] = _nsh_attr(
            "_normalize_max_frame_bytes", _normalize_max_frame_bytes
        )
        self.transport = norm
        self.max_frame_bytes = norm_fn(max_frame_bytes)
        self.max_concurrent_rpcs = max(1, int(max_concurrent_rpcs))

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return

        current_user = await authenticate_stream_request(
            scope,
            send,
            transport=self.transport,
            content_type_validator=self._is_valid_content_type,
        )
        if current_user is None:
            return

        hub: NornelleStreamHub = _nsh_attr("nornelle_stream_hub", nornelle_stream_hub)
        is_admin_fn: Callable[[User], bool] = _nsh_attr("is_system_admin", is_system_admin)
        encode_fn: Callable[[dict[str, Any], str, int], tuple[bytes, bool]] = _nsh_attr(
            "_encode_envelope", _encode_envelope
        )
        now_fn: Callable[[], str] = _nsh_attr("now_rfc3339", now_rfc3339)
        redact_fn: Callable[..., str] = _nsh_attr("redact_safe_text", redact_safe_text)
        log: logging.Logger = _nsh_attr("logger", logger)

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

        session = hub.register_session(
            user_id=str(current_user.id),
            is_superuser=is_admin_fn(current_user),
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
                log.debug(
                    "Nornelle stream writer terminated for session=%s: %s",
                    session.session_id,
                    redact_fn(exc, max_len=160),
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
            ok, _ = await _await_unless_writer_failed(put_task, writer_failed)
            return ok

        async def _enqueue(message: dict[str, Any], *, heartbeat: bool = False) -> None:
            wire, fell_back = encode_fn(message, self.transport, self.max_frame_bytes)
            if not await _put_queue(wire):
                return
            active_hub: NornelleStreamHub = _nsh_attr("nornelle_stream_hub", nornelle_stream_hub)
            active_hub.record_frame_out(session, heartbeat=heartbeat and not fell_back)

        try:
            # Flush stream_ready immediately BEFORE awaiting the first request body chunk.
            ready_message = {
                "kind": "event",
                "timestamp": now_fn(),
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
            ready_wire, _ = encode_fn(ready_message, self.transport, self.max_frame_bytes)
            await send({"type": "http.response.body", "body": ready_wire, "more_body": True})
            hub.record_frame_out(session)

            writer_task = asyncio.create_task(_writer_loop())

            buf = bytearray()
            blank_lines = 0

            async def _dispatch_raw_frame(raw_frame: bytes) -> None:
                active_hub: NornelleStreamHub = _nsh_attr(
                    "nornelle_stream_hub", nornelle_stream_hub
                )
                active_hub.record_frame_in(session, heartbeat=False)
                try:
                    msg = json.loads(raw_frame.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    await _enqueue(
                        {
                            "kind": "error",
                            "timestamp": now_fn(),
                            "error": "invalid JSON frame",
                        }
                    )
                    return

                if not isinstance(msg, dict):
                    await _enqueue(
                        {
                            "kind": "error",
                            "timestamp": now_fn(),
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
                        "timestamp": now_fn(),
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
                    with active_hub._lock:
                        session.heartbeats_in += 1
                        active_hub._heartbeats_in += 1
                    await _enqueue(
                        {"kind": "heartbeat", "timestamp": now_fn()},
                        heartbeat=True,
                    )
                    return

                if kind in ("reverse_slice_request", "diff_cone_request"):
                    if len(in_flight) >= self.max_concurrent_rpcs:
                        err_envelope = {
                            "kind": "error",
                            "timestamp": now_fn(),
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
                    "timestamp": now_fn(),
                    "error": redact_fn(f"unsupported message kind: {kind}", max_len=160),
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
                ok, raw_event = await _await_unless_writer_failed(recv_task, writer_failed)
                if not ok:
                    disconnected = True
                    break
                event: dict[str, Any] = raw_event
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
                    grpc_message = redact_fn(str(exc), max_len=160)
                    await _enqueue(
                        {
                            "kind": "error",
                            "timestamp": now_fn(),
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
            active_hub: NornelleStreamHub = _nsh_attr("nornelle_stream_hub", nornelle_stream_hub)
            active_hub.unregister_session(session.session_id)

    def _is_valid_content_type(self, raw_content_type: str | None) -> bool:
        return is_valid_stream_content_type(self.transport, raw_content_type)

    def _feed_grpc_chunk(self, buf: bytearray, chunk: bytes) -> list[bytes]:
        return feed_grpc_chunk(buf, chunk, self.max_frame_bytes)

    def _feed_ndjson_chunk(
        self, buf: bytearray, chunk: bytes, blank_lines: int
    ) -> tuple[list[bytes], int]:
        return feed_ndjson_chunk(buf, chunk, blank_lines, self.max_frame_bytes)

    async def _handle_whitebox_rpc(
        self,
        session: _StreamSessionState,
        kind: str,
        msg: dict[str, Any],
        enqueue: Callable[..., Awaitable[None]],
    ) -> None:
        await execute_whitebox_rpc(session, kind, msg, enqueue)
