"""Full-duplex real-time Nornelle stream hub and raw ASGI framing handlers.

Supports two wire transports matching Nornelle's ``v700_stream_protocol.go``:
- ``ndjson``: newline-delimited JSON (``mcp-ndjson-v1``) over HTTP/1.1 or HTTP/2.
- ``grpc``: uncompressed 5-byte length-prefixed JSON frames (``application/grpc+json``).

Implementation lives in ``nornelle_stream_pkg/``; this module is a thin
backward-compatible facade re-exporting public APIs, internal helpers, and
monkeypatchable collaborator bindings.
"""

from __future__ import annotations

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

from .nornelle_stream_pkg import _nsh_attr
from .nornelle_stream_pkg.asgi_app import NornelleStreamASGIApp
from .nornelle_stream_pkg.asgi_http import (
    _extract_bearer_token,
    _header_map,
    _send_json_error,
    authenticate_stream_request,
)
from .nornelle_stream_pkg.hub import (
    NornelleStreamHub,
    _bg_publish_tasks,
    _StreamSessionState,
    nornelle_stream_hub,
    publish_nornelle_event_sync_or_async,
)
from .nornelle_stream_pkg.protocol_and_framing import (
    _GRPC_CONTENT_TYPES,
    _HOST_PATH_RE,
    _MAX_CONSECUTIVE_BLANK_LINES,
    _MAX_ERROR_CHARS,
    _MAX_INFLIGHT_WHITEBOX_RPCS,
    _MAX_SUMMARY_CHARS,
    _NDJSON_CONTENT_TYPES,
    _PERM_CACHE_TTL_SECONDS,
    _RECENT_EVENTS_MAXLEN,
    _SESSION_QUEUE_MAXSIZE,
    _URL_RE,
    _WHITESPACE_RE,
    DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_STREAM_PATH_GRPC,
    GRPC_FRAME_HEADER_BYTES,
    MAX_ALLOWED_FRAME_BYTES,
    STREAM_CAPABILITIES,
    STREAM_PROTOCOL_GRPC,
    STREAM_PROTOCOL_NDJSON,
    STREAM_TRANSPORT_GRPC,
    STREAM_TRANSPORT_NDJSON,
    StreamFrameTooLargeError,
    StreamProtocolError,
    StreamUnsupportedCompressionError,
    _encode_envelope,
    _format_event_summary,
    _format_validation_error,
    _normalize_max_frame_bytes,
    encode_grpc_frame,
    feed_grpc_chunk,
    feed_ndjson_chunk,
    is_valid_stream_content_type,
    logger,
    now_rfc3339,
    redact_safe_text,
    try_decode_grpc_frame,
)
from .nornelle_stream_pkg.whitebox_rpc import execute_whitebox_rpc

__all__ = [
    "AsyncSessionLocal",
    "DEFAULT_MAX_FRAME_BYTES",
    "DEFAULT_STREAM_PATH_GRPC",
    "GRPC_FRAME_HEADER_BYTES",
    "MAX_ALLOWED_FRAME_BYTES",
    "NornelleStreamASGIApp",
    "NornelleStreamHub",
    "Project",
    "ProjectPermission",
    "STREAM_CAPABILITIES",
    "STREAM_PROTOCOL_GRPC",
    "STREAM_PROTOCOL_NDJSON",
    "STREAM_TRANSPORT_GRPC",
    "STREAM_TRANSPORT_NDJSON",
    "StreamFrameTooLargeError",
    "StreamProtocolError",
    "StreamUnsupportedCompressionError",
    "User",
    "_GRPC_CONTENT_TYPES",
    "_HOST_PATH_RE",
    "_MAX_CONSECUTIVE_BLANK_LINES",
    "_MAX_ERROR_CHARS",
    "_MAX_INFLIGHT_WHITEBOX_RPCS",
    "_MAX_SUMMARY_CHARS",
    "_NDJSON_CONTENT_TYPES",
    "_PERM_CACHE_TTL_SECONDS",
    "_RECENT_EVENTS_MAXLEN",
    "_SESSION_QUEUE_MAXSIZE",
    "_StreamSessionState",
    "_URL_RE",
    "_WHITESPACE_RE",
    "_bg_publish_tasks",
    "_encode_envelope",
    "_extract_bearer_token",
    "_format_event_summary",
    "_format_validation_error",
    "_header_map",
    "_normalize_max_frame_bytes",
    "_nsh_attr",
    "_send_json_error",
    "authenticate_stream_request",
    "encode_grpc_frame",
    "execute_whitebox_rpc",
    "feed_grpc_chunk",
    "feed_ndjson_chunk",
    "get_current_user",
    "is_system_admin",
    "is_valid_stream_content_type",
    "logger",
    "nornelle_stream_hub",
    "now_rfc3339",
    "publish_nornelle_event_sync_or_async",
    "redact_safe_text",
    "redact_secrets",
    "require_project_permission",
    "try_decode_grpc_frame",
    "user_has_project_permission_by_id",
]
