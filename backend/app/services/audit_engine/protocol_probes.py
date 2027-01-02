"""Isolated, same-origin live security probes for GraphQL, WebSocket, gRPC, and MCP.

Implementation lives in ``protocol_probes_pkg/``; this module is a thin
backward-compatible facade re-exporting the public API and internal helpers.
"""

from __future__ import annotations

from app.utils.redaction import redact_secrets as redact_secrets

from .protocol_modeling import (
    detect_tool_description_poisoning as detect_tool_description_poisoning,
)
from .protocol_probes_pkg.common import (
    _DANGEROUS_BINARIES as _DANGEROUS_BINARIES,
)
from .protocol_probes_pkg.common import (
    _DANGEROUS_CMD_SUBSTRINGS as _DANGEROUS_CMD_SUBSTRINGS,
)
from .protocol_probes_pkg.common import (
    _LOOPBACK_HOSTS as _LOOPBACK_HOSTS,
)
from .protocol_probes_pkg.common import (
    _MAX_SAMPLE_CHARS as _MAX_SAMPLE_CHARS,
)
from .protocol_probes_pkg.common import (
    _SENSITIVE_KEY_MARKERS as _SENSITIVE_KEY_MARKERS,
)
from .protocol_probes_pkg.common import (
    _SHELL_BINARIES as _SHELL_BINARIES,
)
from .protocol_probes_pkg.common import (
    PurePosixPath_name as PurePosixPath_name,
)
from .protocol_probes_pkg.common import (
    _build_same_origin_url as _build_same_origin_url,
)
from .protocol_probes_pkg.common import (
    _make_finding as _make_finding,
)
from .protocol_probes_pkg.common import (
    _parse_ws_url as _parse_ws_url,
)
from .protocol_probes_pkg.common import (
    _redact_obj as _redact_obj,
)
from .protocol_probes_pkg.common import (
    _validate_entry_cmd as _validate_entry_cmd,
)
from .protocol_probes_pkg.graphql_probe import (
    _MAX_GQL_RESPONSE_BYTES as _MAX_GQL_RESPONSE_BYTES,
)
from .protocol_probes_pkg.graphql_probe import (
    _bounded_gql_post as _bounded_gql_post,
)
from .protocol_probes_pkg.graphql_probe import (
    _safe_json as _safe_json,
)
from .protocol_probes_pkg.graphql_probe import (
    probe_graphql_live as probe_graphql_live,
)
from .protocol_probes_pkg.grpc_probe import (
    _decode_reflection_services as _decode_reflection_services,
)
from .protocol_probes_pkg.grpc_probe import (
    _decode_varint as _decode_varint,
)
from .protocol_probes_pkg.grpc_probe import (
    _detect_grpc_transport as _detect_grpc_transport,
)
from .protocol_probes_pkg.grpc_probe import (
    _run_grpcurl_list as _run_grpcurl_list,
)
from .protocol_probes_pkg.grpc_probe import (
    probe_grpc_reflection_live as probe_grpc_reflection_live,
)
from .protocol_probes_pkg.mcp_sandbox_probe import (
    _MAX_MCP_READ_BYTES as _MAX_MCP_READ_BYTES,
)
from .protocol_probes_pkg.mcp_sandbox_probe import (
    _MCP_EXCLUDE_PATTERNS as _MCP_EXCLUDE_PATTERNS,
)
from .protocol_probes_pkg.mcp_sandbox_probe import (
    _MCP_TOOL_CAP_PATTERNS as _MCP_TOOL_CAP_PATTERNS,
)
from .protocol_probes_pkg.mcp_sandbox_probe import (
    _audit_live_tools as _audit_live_tools,
)
from .protocol_probes_pkg.mcp_sandbox_probe import (
    _mcp_rpc_messages as _mcp_rpc_messages,
)
from .protocol_probes_pkg.mcp_sandbox_probe import (
    _parse_jsonrpc_lines as _parse_jsonrpc_lines,
)
from .protocol_probes_pkg.mcp_sandbox_probe import (
    _run_mcp_docker_sync as _run_mcp_docker_sync,
)
from .protocol_probes_pkg.mcp_sandbox_probe import (
    probe_mcp_sandbox_live as probe_mcp_sandbox_live,
)
from .protocol_probes_pkg.websocket_probe import (
    _MAX_WS_FRAME_BYTES as _MAX_WS_FRAME_BYTES,
)
from .protocol_probes_pkg.websocket_probe import (
    _WS_GUID as _WS_GUID,
)
from .protocol_probes_pkg.websocket_probe import (
    _build_ws_frame as _build_ws_frame,
)
from .protocol_probes_pkg.websocket_probe import (
    _close_ws_writer as _close_ws_writer,
)
from .protocol_probes_pkg.websocket_probe import (
    _read_ws_frame as _read_ws_frame,
)
from .protocol_probes_pkg.websocket_probe import (
    _test_ws_message as _test_ws_message,
)
from .protocol_probes_pkg.websocket_probe import (
    _ws_handshake as _ws_handshake,
)
from .protocol_probes_pkg.websocket_probe import (
    probe_websocket_live as probe_websocket_live,
)
from .sandbox._workspace import project_archive as project_archive
from .sandbox.client import create_docker_client as create_docker_client
from .sandbox.manager import (
    _drain_buffered_stream as _drain_buffered_stream,
)
from .sandbox.manager import (
    _iter_exec_frames as _iter_exec_frames,
)

__all__ = [
    "redact_secrets",
    "detect_tool_description_poisoning",
    "project_archive",
    "create_docker_client",
    "_drain_buffered_stream",
    "_iter_exec_frames",
    "_WS_GUID",
    "_MAX_WS_FRAME_BYTES",
    "_MAX_SAMPLE_CHARS",
    "_MAX_MCP_READ_BYTES",
    "_SENSITIVE_KEY_MARKERS",
    "_LOOPBACK_HOSTS",
    "_DANGEROUS_CMD_SUBSTRINGS",
    "_DANGEROUS_BINARIES",
    "_SHELL_BINARIES",
    "_MCP_EXCLUDE_PATTERNS",
    "_MCP_TOOL_CAP_PATTERNS",
    "_MAX_GQL_RESPONSE_BYTES",
    "_redact_obj",
    "_build_same_origin_url",
    "_parse_ws_url",
    "_validate_entry_cmd",
    "PurePosixPath_name",
    "_make_finding",
    "probe_graphql_live",
    "_bounded_gql_post",
    "_safe_json",
    "_build_ws_frame",
    "_read_ws_frame",
    "_close_ws_writer",
    "_ws_handshake",
    "probe_websocket_live",
    "_test_ws_message",
    "_decode_varint",
    "_decode_reflection_services",
    "_detect_grpc_transport",
    "_run_grpcurl_list",
    "probe_grpc_reflection_live",
    "_audit_live_tools",
    "_mcp_rpc_messages",
    "_parse_jsonrpc_lines",
    "_run_mcp_docker_sync",
    "probe_mcp_sandbox_live",
]
