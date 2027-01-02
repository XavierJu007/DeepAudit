"""Static Phase 0 security modeling for modern protocols and AI/MCP surfaces.

Covers GraphQL, WebSocket / Socket.IO, gRPC (.proto + server configs), and
AI/LLM + MCP server/tool security without LLM calls or secret disclosure.

Implementation lives in ``protocol_modeling_pkg/``; this module is a thin
backward-compatible facade re-exporting the public API and internal helpers.
"""

from __future__ import annotations

from app.utils.redaction import redact_secrets as redact_secrets

from .protocol_modeling_pkg import _pm_attr as _pm_attr
from .protocol_modeling_pkg.ai_mcp_scanner import (
    _audit_mcp_tool as _audit_mcp_tool,
)
from .protocol_modeling_pkg.ai_mcp_scanner import (
    _scan_ai_mcp as _scan_ai_mcp,
)
from .protocol_modeling_pkg.common import (
    _add_finding as _add_finding,
)
from .protocol_modeling_pkg.common import (
    _collect_files as _collect_files,
)
from .protocol_modeling_pkg.common import (
    _detect_capabilities as _detect_capabilities,
)
from .protocol_modeling_pkg.common import (
    _extract_brace_block as _extract_brace_block,
)
from .protocol_modeling_pkg.common import (
    _finding_id as _finding_id,
)
from .protocol_modeling_pkg.common import (
    _is_id_arg as _is_id_arg,
)
from .protocol_modeling_pkg.common import (
    _line_of as _line_of,
)
from .protocol_modeling_pkg.common import (
    _py_const_str as _py_const_str,
)
from .protocol_modeling_pkg.common import (
    _py_dotted as _py_dotted,
)
from .protocol_modeling_pkg.common import (
    _safe_evidence as _safe_evidence,
)
from .protocol_modeling_pkg.common import (
    _window as _window,
)
from .protocol_modeling_pkg.common import (
    detect_tool_description_poisoning as detect_tool_description_poisoning,
)
from .protocol_modeling_pkg.common import (
    empty_modern_protocols as empty_modern_protocols,
)
from .protocol_modeling_pkg.constants import (
    _AUTH_RE as _AUTH_RE,
)
from .protocol_modeling_pkg.constants import (
    _CONFIG_SUFFIXES as _CONFIG_SUFFIXES,
)
from .protocol_modeling_pkg.constants import (
    _GQL_IMPORT_RE as _GQL_IMPORT_RE,
)
from .protocol_modeling_pkg.constants import (
    _GQL_INTROSPECTION_DEV_GUARD_RE as _GQL_INTROSPECTION_DEV_GUARD_RE,
)
from .protocol_modeling_pkg.constants import (
    _GQL_INTROSPECTION_ON_RE as _GQL_INTROSPECTION_ON_RE,
)
from .protocol_modeling_pkg.constants import (
    _GQL_LIMIT_RE as _GQL_LIMIT_RE,
)
from .protocol_modeling_pkg.constants import (
    _ID_ARG_RE as _ID_ARG_RE,
)
from .protocol_modeling_pkg.constants import (
    _INVISIBLE_UNICODE_RE as _INVISIBLE_UNICODE_RE,
)
from .protocol_modeling_pkg.constants import (
    _LLM_PATTERNS as _LLM_PATTERNS,
)
from .protocol_modeling_pkg.constants import (
    _LOOPBACK_RE as _LOOPBACK_RE,
)
from .protocol_modeling_pkg.constants import (
    _MAX_EVIDENCE_CHARS as _MAX_EVIDENCE_CHARS,
)
from .protocol_modeling_pkg.constants import (
    _MAX_FILE_BYTES as _MAX_FILE_BYTES,
)
from .protocol_modeling_pkg.constants import (
    _MCP_RESTRICTION_RE as _MCP_RESTRICTION_RE,
)
from .protocol_modeling_pkg.constants import (
    _MCP_VALIDATION_RE as _MCP_VALIDATION_RE,
)
from .protocol_modeling_pkg.constants import (
    _MODEL_SUFFIXES as _MODEL_SUFFIXES,
)
from .protocol_modeling_pkg.constants import (
    _OWNER_CHECK_RE as _OWNER_CHECK_RE,
)
from .protocol_modeling_pkg.constants import (
    _POISONING_PATTERNS as _POISONING_PATTERNS,
)
from .protocol_modeling_pkg.constants import (
    _PROMPT_TAINT_RE as _PROMPT_TAINT_RE,
)
from .protocol_modeling_pkg.constants import (
    _SECRET_FILE_RE as _SECRET_FILE_RE,
)
from .protocol_modeling_pkg.constants import (
    _SINK_PATTERNS as _SINK_PATTERNS,
)
from .protocol_modeling_pkg.constants import (
    _SKIP_DIRS as _SKIP_DIRS,
)
from .protocol_modeling_pkg.constants import (
    _SOURCE_SUFFIXES as _SOURCE_SUFFIXES,
)
from .protocol_modeling_pkg.constants import (
    _TEST_FILE_RE as _TEST_FILE_RE,
)
from .protocol_modeling_pkg.constants import (
    _WS_AUTH_RE as _WS_AUTH_RE,
)
from .protocol_modeling_pkg.constants import (
    _WS_ORIGIN_ALLOW_ALL_RE as _WS_ORIGIN_ALLOW_ALL_RE,
)
from .protocol_modeling_pkg.constants import (
    _WS_ORIGIN_CHECK_RE as _WS_ORIGIN_CHECK_RE,
)
from .protocol_modeling_pkg.constants import (
    _WS_PAYLOAD_RE as _WS_PAYLOAD_RE,
)
from .protocol_modeling_pkg.graphql_scanner import (
    _parse_graphql_sdl as _parse_graphql_sdl,
)
from .protocol_modeling_pkg.graphql_scanner import (
    _py_analyze_graphql as _py_analyze_graphql,
)
from .protocol_modeling_pkg.graphql_scanner import (
    _scan_graphql_text as _scan_graphql_text,
)
from .protocol_modeling_pkg.grpc_scanner import (
    _parse_proto as _parse_proto,
)
from .protocol_modeling_pkg.grpc_scanner import (
    _scan_grpc_source as _scan_grpc_source,
)
from .protocol_modeling_pkg.runner import (
    model_modern_protocols as model_modern_protocols,
)
from .protocol_modeling_pkg.websocket_scanner import (
    _scan_websocket as _scan_websocket,
)

__all__ = [
    "empty_modern_protocols",
    "detect_tool_description_poisoning",
    "model_modern_protocols",
    "redact_secrets",
    "_pm_attr",
    "_SKIP_DIRS",
    "_TEST_FILE_RE",
    "_SECRET_FILE_RE",
    "_SOURCE_SUFFIXES",
    "_CONFIG_SUFFIXES",
    "_MODEL_SUFFIXES",
    "_MAX_FILE_BYTES",
    "_MAX_EVIDENCE_CHARS",
    "_AUTH_RE",
    "_OWNER_CHECK_RE",
    "_ID_ARG_RE",
    "_LOOPBACK_RE",
    "_GQL_IMPORT_RE",
    "_GQL_INTROSPECTION_ON_RE",
    "_GQL_INTROSPECTION_DEV_GUARD_RE",
    "_GQL_LIMIT_RE",
    "_WS_ORIGIN_ALLOW_ALL_RE",
    "_WS_ORIGIN_CHECK_RE",
    "_WS_AUTH_RE",
    "_SINK_PATTERNS",
    "_WS_PAYLOAD_RE",
    "_LLM_PATTERNS",
    "_PROMPT_TAINT_RE",
    "_MCP_VALIDATION_RE",
    "_MCP_RESTRICTION_RE",
    "_POISONING_PATTERNS",
    "_INVISIBLE_UNICODE_RE",
    "_safe_evidence",
    "_finding_id",
    "_add_finding",
    "_line_of",
    "_window",
    "_extract_brace_block",
    "_is_id_arg",
    "_detect_capabilities",
    "_collect_files",
    "_parse_graphql_sdl",
    "_py_dotted",
    "_py_const_str",
    "_py_analyze_graphql",
    "_scan_graphql_text",
    "_scan_websocket",
    "_parse_proto",
    "_scan_grpc_source",
    "_audit_mcp_tool",
    "_scan_ai_mcp",
]
