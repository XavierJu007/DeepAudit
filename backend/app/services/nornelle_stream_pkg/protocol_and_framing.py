"""Stream protocol constants, exceptions, redaction, and NDJSON/gRPC framing."""

from __future__ import annotations

import json
import logging
import re
import struct
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from app.utils.redaction import redact_secrets

from . import _nsh_attr

logger = logging.getLogger("app.services.nornelle_stream_hub")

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

_NDJSON_CONTENT_TYPES = frozenset(
    {"application/x-ndjson", "application/ndjson", "application/json"}
)
_GRPC_CONTENT_TYPES = frozenset({"application/grpc", "application/grpc+json"})

_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s\"'`<>)\]},;]+", re.I)
_HOST_PATH_RE = re.compile(
    r"(?:(?<![\w])/(?:Users|home|root|var|tmp|etc|opt|srv|private|Volumes)/[^\s\"'`<>)\]},;]+"
    r"|[A-Za-z]:\\[^\s\"'`<>)\]},;]+)"
)
_WHITESPACE_RE = re.compile(r"\s+")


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
    redact_fn: Callable[[str], str] = _nsh_attr("redact_secrets", redact_secrets)
    url_re: re.Pattern[str] = _nsh_attr("_URL_RE", _URL_RE)
    host_path_re: re.Pattern[str] = _nsh_attr("_HOST_PATH_RE", _HOST_PATH_RE)
    ws_re: re.Pattern[str] = _nsh_attr("_WHITESPACE_RE", _WHITESPACE_RE)
    text = str(value or "")
    text = redact_fn(text)
    text = url_re.sub("[URL]", text)
    text = host_path_re.sub("[PATH]", text)
    text = ws_re.sub(" ", text).strip()
    if len(text) > max_len:
        return text[:max_len]
    return text


def _normalize_max_frame_bytes(max_bytes: int) -> int:
    if max_bytes <= 0 or max_bytes > MAX_ALLOWED_FRAME_BYTES:
        return DEFAULT_MAX_FRAME_BYTES
    return max_bytes


def encode_grpc_frame(payload: bytes, max_bytes: int = DEFAULT_MAX_FRAME_BYTES) -> bytes:
    """Encode an uncompressed gRPC length-prefixed frame (0x00 + 4-byte BE length + payload)."""
    norm_fn: Callable[[int], int] = _nsh_attr(
        "_normalize_max_frame_bytes", _normalize_max_frame_bytes
    )
    limit = norm_fn(max_bytes)
    if len(payload) > limit:
        raise StreamFrameTooLargeError(f"frame length {len(payload)} exceeds limit {limit}")
    return struct.pack(">BI", 0, len(payload)) + payload


def try_decode_grpc_frame(buf: bytearray, max_bytes: int = DEFAULT_MAX_FRAME_BYTES) -> bytes | None:
    """Pop one uncompressed gRPC frame from ``buf`` if complete, else return ``None``.

    Rejects compressed frames (flag != 0) and oversized declared lengths before
    allocating payload bytes.
    """
    norm_fn: Callable[[int], int] = _nsh_attr(
        "_normalize_max_frame_bytes", _normalize_max_frame_bytes
    )
    limit = norm_fn(max_bytes)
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


def _encode_envelope(message: dict[str, Any], transport: str, max_bytes: int) -> tuple[bytes, bool]:
    """Serialize ``message`` into wire bytes for ``transport``.

    Returns ``(wire_bytes, fell_back_to_error)``.
    """
    norm_fn: Callable[[int], int] = _nsh_attr(
        "_normalize_max_frame_bytes", _normalize_max_frame_bytes
    )
    now_fn: Callable[[], str] = _nsh_attr("now_rfc3339", now_rfc3339)
    enc_fn: Callable[[bytes, int], bytes] = _nsh_attr("encode_grpc_frame", encode_grpc_frame)

    limit = norm_fn(max_bytes)
    raw = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > limit:
        err_msg: dict[str, Any] = {
            "kind": "error",
            "timestamp": now_fn(),
            "error": f"response frame exceeds max size ({limit} bytes)",
        }
        if message.get("id"):
            err_msg["id"] = str(message["id"])
        if message.get("project_id"):
            err_msg["project_id"] = str(message["project_id"])
        raw = json.dumps(err_msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if transport == STREAM_TRANSPORT_GRPC:
            return enc_fn(raw, limit), True
        return raw + b"\n", True

    if transport == STREAM_TRANSPORT_GRPC:
        return enc_fn(raw, limit), False
    return raw + b"\n", False


def _format_validation_error(exc: ValidationError) -> str:
    redact_fn: Callable[..., str] = _nsh_attr("redact_safe_text", redact_safe_text)
    max_error = int(_nsh_attr("_MAX_ERROR_CHARS", _MAX_ERROR_CHARS))
    parts: list[str] = []
    for err in exc.errors(include_input=False, include_url=False)[:5]:
        loc = ".".join(str(item) for item in err.get("loc", ()))
        msg = redact_fn(err.get("msg", "invalid value"), max_len=120)
        parts.append(f"{loc}: {msg}" if loc else msg)
    return redact_fn("; ".join(parts) or "invalid request payload", max_len=max_error)


def _format_event_summary(event_type: str, payload: dict[str, Any]) -> str:
    redact_fn: Callable[..., str] = _nsh_attr("redact_safe_text", redact_safe_text)
    bits: list[str] = [event_type]
    for key in ("status", "promoted_tier", "external_source", "task_id", "finding_id"):
        val = payload.get(key)
        if isinstance(val, (str, int, float, bool)) and str(val).strip():
            bits.append(f"{key}={val}")
    return redact_fn(" ".join(bits))


def is_valid_stream_content_type(transport: str, raw_content_type: str | None) -> bool:
    """Validate the HTTP Content-Type header for the configured stream transport."""
    if transport == STREAM_TRANSPORT_GRPC:
        if not raw_content_type:
            return False
        media_type = raw_content_type.split(";", 1)[0].strip().lower()
        return media_type in _GRPC_CONTENT_TYPES

    if not raw_content_type:
        return True
    media_type = raw_content_type.split(";", 1)[0].strip().lower()
    return not media_type or media_type in _NDJSON_CONTENT_TYPES


def feed_grpc_chunk(buf: bytearray, chunk: bytes, max_frame_bytes: int) -> list[bytes]:
    """Incrementally buffer and decode gRPC length-prefixed frames from ``chunk``."""
    decode_fn: Callable[[bytearray, int], bytes | None] = _nsh_attr(
        "try_decode_grpc_frame", try_decode_grpc_frame
    )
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
            if length > max_frame_bytes:
                raise StreamFrameTooLargeError(
                    f"frame length {length} exceeds limit {max_frame_bytes}"
                )
            if length == 0:
                frame = decode_fn(buf, max_frame_bytes)
                if frame is not None:
                    frames.append(frame)
                continue

        _, length = struct.unpack_from(">BI", buf, 0)
        needed = (GRPC_FRAME_HEADER_BYTES + length) - len(buf)
        take = min(needed, total - pos)
        buf.extend(view[pos : pos + take])
        pos += take
        if take == needed:
            frame = decode_fn(buf, max_frame_bytes)
            if frame is not None:
                frames.append(frame)
    return frames


def feed_ndjson_chunk(
    buf: bytearray, chunk: bytes, blank_lines: int, max_frame_bytes: int
) -> tuple[list[bytes], int]:
    """Incrementally split NDJSON lines from ``chunk`` with line-size and blank-line limits."""
    max_blanks = int(_nsh_attr("_MAX_CONSECUTIVE_BLANK_LINES", _MAX_CONSECUTIVE_BLANK_LINES))
    frames: list[bytes] = []
    limit = max_frame_bytes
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
            if blank_lines > max_blanks:
                raise StreamProtocolError("too many consecutive empty lines")
            continue
        blank_lines = 0
        frames.append(trimmed)
    return frames, blank_lines
