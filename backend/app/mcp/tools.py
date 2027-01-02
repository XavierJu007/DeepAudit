"""Read-mostly ShadowLens MCP tools (exact allowlist of 20 tools)."""

from __future__ import annotations

import asyncio
import base64
import codecs
import difflib
import hashlib
import json
import os
import re
import shutil
import tempfile
import uuid
import zipfile
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

from fastapi import HTTPException
from sqlalchemy import case, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.encryption import SENSITIVE_OTHER_FIELDS, decrypt_config, decrypt_sensitive_data
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    is_system_admin,
    require_project_permission,
    resolve_project_role,
)
from app.mcp.protocol import (
    CONFLICT,
    INVALID_PARAMS,
    NOT_FOUND,
    PERMISSION_DENIED,
    UNTRUSTED_DATA_NOTICE,
    MCPError,
    build_tool_response,
    sanitize_mcp_payload,
    sanitize_mcp_text,
)
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.finding_review import FindingReview
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import ArchiveError, extract_zip
from app.services.audit_log_service import record_audit_event
from app.services.finding_diff import (
    compute_task_diff,
    normalize_agent_finding,
    normalize_audit_issue,
    normalize_rel_path,
    normalize_severity,
)
from app.services.nornelle_stream_hub import (
    nornelle_stream_hub,
    publish_nornelle_event_sync_or_async,
)
from app.services.nornelle_whitebox import (
    _PRESERVED_SOURCE_ROOTS,
    compute_project_diff_cone,
    compute_project_reverse_slice,
    export_project_call_graph,
)
from app.services.runtime_doctor import collect_runtime_health
from app.services.zip_storage import open_project_zip
from app.utils.async_utils import prepare_in_thread, run_joined_in_thread
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

_VALID_FINDING_KINDS = ("agent_finding", "audit_issue")
_VALID_DIFF_KINDS = ("agent", "audit")
_VALID_TRACE_DIRECTIONS = ("incoming", "outgoing", "both")
_VALID_REACHABILITY_VALUES = ("reachable", "imported_only", "unreachable")
_REACHABILITY_RANK = {"reachable": 3, "imported_only": 2, "unreachable": 1}
_MAX_VARIANT_SIBLING_PROJECTS = 20
_VALID_EXPORT_FORMATS = ("markdown", "json", "html", "slides", "csv", "pdf", "bundle")
_BINARY_EXPORT_FORMATS = frozenset({"pdf", "bundle"})
_EXPORT_FORMAT_EXT = {
    "markdown": "md",
    "json": "json",
    "html": "html",
    "slides": "html",
    "csv": "csv",
    "pdf": "pdf",
    "bundle": "zip",
}
_VALID_EXPORT_LOCALES = ("zh-CN", "en-US")
_VALID_INSTANT_DOMAINS = ("security", "quality", "performance", "all")
_MAX_INSTANT_CODE_LEN = 200_000
_MAX_MCP_INLINE_BASE64_BYTES = 2 * 1024 * 1024
_MAX_SYMBOLIC_CODE_LEN = 16_000
_SYMBOLIC_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SYMBOLIC_SINK_KIND_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_VALID_SYMBOLIC_LANGUAGES = frozenset(
    {"python", "javascript", "typescript", "java", "go", "php", "rust", "csharp", "c", "cpp"}
)
_MAX_MCP_INLINE_TEXT_BYTES = 512 * 1024
_TEXT_PREVIEW_CHARS = 2000
_BINARY_PREVIEW_BYTES = 256
_CONTENT_DISPOSITION_FILENAME_RE = re.compile(r'filename="?([^";]+)"?', re.I)

_AGENT_FINDING_STATUSES = frozenset(
    {
        FindingStatus.NEW,
        FindingStatus.ANALYZING,
        FindingStatus.NEEDS_REVIEW,
        FindingStatus.CONFIRMED,
        FindingStatus.VERIFIED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.FIXED,
        FindingStatus.WONT_FIX,
        FindingStatus.CLOSED,
        FindingStatus.DUPLICATE,
        "ignored",
        "rejected_fp",
    }
)
_AUDIT_ISSUE_STATUSES = frozenset(
    {
        "open",
        "needs_review",
        "confirmed",
        "suspicious",
        "false_positive",
        "accepted_risk",
        "resolved",
        "closed",
    }
)
_EXCLUDED_AGENT_STATUSES = (FindingStatus.FALSE_POSITIVE, "rejected_fp")
_SEVERITY_RANK = {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 4,
    "info": 5,
}

TOOL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "list_projects",
        "description": "List active ShadowLens projects visible to the authenticated user.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "search": {"type": "string", "maxLength": 200},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_project_findings",
        "description": (
            "Return redacted summaries of AgentFinding and AuditIssue records for a project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                },
                "status": {"type": "string", "minLength": 1, "maxLength": 64},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            "required": ["project_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_finding_evidence",
        "description": (
            "Return redacted evidence, remediation, unified diff, and anchored code snippet "
            "for a single finding."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding_kind": {"type": "string", "enum": list(_VALID_FINDING_KINDS)},
                "finding_id": {"type": "string", "minLength": 1},
            },
            "required": ["finding_kind", "finding_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_route_matrix",
        "description": (
            "Extract the deterministic Route x Authz matrix for an authorized project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
            },
            "required": ["project_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_task_diff",
        "description": (
            "Compare findings between a task and a baseline task inside the same project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "task_id": {"type": "string", "minLength": 1},
                "baseline_task_id": {"type": "string", "minLength": 1},
                "kind": {"type": "string", "enum": list(_VALID_DIFF_KINDS), "default": "agent"},
            },
            "required": ["project_id", "task_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_engine_health",
        "description": (
            "Return redacted Engine Doctor runtime health diagnostics (no host paths or sockets)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "submit_finding_review",
        "description": (
            "Transition a finding's triage status with optimistic concurrency locking "
            "(requires project TRIAGE permission)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding_kind": {"type": "string", "enum": list(_VALID_FINDING_KINDS)},
                "finding_id": {"type": "string", "minLength": 1},
                "to_status": {"type": "string", "minLength": 1, "maxLength": 64},
                "expected_status": {"type": "string", "minLength": 1, "maxLength": 64},
                "note": {"type": "string", "maxLength": 2000},
                "external_source": {"type": "string", "maxLength": 64},
                "verifypack_id": {"type": "string", "maxLength": 128},
                "poc_output": {"type": "string", "maxLength": 32000},
                "verification_tier": {
                    "type": "string",
                    "enum": [
                        "unverified",
                        "tier_c_static",
                        "tier_b_script",
                        "tier_a_live_verified",
                    ],
                },
            },
            "required": ["finding_kind", "finding_id", "to_status", "expected_status"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_project_map",
        "description": (
            "Return persisted baseline_project_map, Architect project_map, entrypoint "
            "reconciliation, high-risk flows, and business logic anomalies for a task or "
            "the latest v2 task of an authorized project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "task_id": {"type": "string", "minLength": 1},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_trace_call_chain",
        "description": (
            "Build a CodeIndex and CallSupergraph from an authorized project's ZIP archive "
            "and trace bounded multi-hop call paths matching optional symbol, entrypoint, "
            "or sink filters."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "symbol": {"type": "string", "minLength": 1, "maxLength": 200},
                "file_path": {"type": "string", "minLength": 1, "maxLength": 500},
                "entrypoint": {"type": "string", "minLength": 1, "maxLength": 200},
                "sink": {"type": "string", "minLength": 1, "maxLength": 200},
                "direction": {
                    "type": "string",
                    "enum": list(_VALID_TRACE_DIRECTIONS),
                    "default": "both",
                },
                "max_hops": {"type": "integer", "minimum": 1, "maximum": 12, "default": 6},
                "max_paths": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
            },
            "required": ["project_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_reachable_sca",
        "description": (
            "Return Reachable SCA dependency CVE classifications (reachable, imported_only, "
            "unreachable) from persisted recon_model data or via live refresh over the "
            "project ZIP archive."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "task_id": {"type": "string", "minLength": 1},
                "reachability": {
                    "type": "string",
                    "enum": list(_VALID_REACHABILITY_VALUES),
                },
                "live_refresh": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_variant_sweep",
        "description": (
            "Sweep authorized project archives for sibling vulnerability variants using a "
            "finding_id or a validated search pattern."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "finding_id": {"type": "string", "minLength": 1},
                "pattern": {"type": "string", "minLength": 1, "maxLength": 256},
                "target_project_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "maxItems": _MAX_VARIANT_SIBLING_PROJECTS,
                },
                "include_sibling_projects": {"type": "boolean", "default": False},
                "max_matches": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_export_report",
        "description": (
            "Export an authorized Agent audit task report in markdown, json, html, slides, "
            "csv, pdf, or deliverable bundle format. Text and JSON responses default to a "
            "512 KiB inline cap (set include_content=false for metadata + preview only); "
            "binary formats return safe metadata and a small preview unless "
            "include_base64=true. Optional max_bytes is capped at 2 MiB."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "minLength": 1},
                "format": {"type": "string", "enum": list(_VALID_EXPORT_FORMATS)},
                "locale": {
                    "type": "string",
                    "enum": list(_VALID_EXPORT_LOCALES),
                    "default": "zh-CN",
                },
                "include_base64": {"type": "boolean", "default": False},
                "include_content": {"type": "boolean", "default": True},
                "max_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": _MAX_MCP_INLINE_BASE64_BYTES,
                    "description": (
                        "Maximum inline payload size in bytes (<= 2 MiB; defaults to 512 KiB "
                        "for text/json formats and 2 MiB for binary base64)."
                    ),
                },
            },
            "required": ["task_id", "format"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_instant_scan",
        "description": (
            "Run deterministic AST and semantic 3-domain pre-analysis (security, quality, "
            "performance, or all) on a code snippet without invoking an LLM."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "minLength": 1, "maxLength": _MAX_INSTANT_CODE_LEN},
                "language": {"type": "string", "minLength": 1, "maxLength": 32},
                "audit_domain": {
                    "type": "string",
                    "enum": list(_VALID_INSTANT_DOMAINS),
                    "default": "security",
                },
            },
            "required": ["code", "language"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_governance_overview",
        "description": (
            "Return the global security, quality, and performance governance posture scoped "
            "to projects accessible by the authenticated user."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_get_verified_patches",
        "description": (
            "Return redacted unified diff patches (fix_diff) and patch verification statuses "
            "for active findings in an authorized Agent audit task."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "minLength": 1},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_reverse_slice",
        "description": (
            "Compute a deterministic reverse slice (route, handler, guards, sinks, and "
            "code snippet) for an HTTP request against an authorized project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "request_id": {"type": "string", "maxLength": 128},
                "method": {"type": "string", "maxLength": 16, "default": "GET"},
                "path": {"type": "string", "maxLength": 2048, "default": "/"},
                "status_code": {"type": "integer", "minimum": 0, "maximum": 599, "default": 0},
                "block_reason": {"type": "string", "maxLength": 500},
                "waf_matched": {"type": "boolean", "default": False},
                "param_names": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "maxItems": 64,
                },
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 16, "default": 6},
                "branch": {"type": "string", "maxLength": 255},
            },
            "required": ["project_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_diff_cone",
        "description": (
            "Compute the bidirectional impact cone (changed files, impacted symbols, routes, "
            "and sinks) for a unified diff against an authorized project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "unified_diff": {"type": "string", "minLength": 1},
                "branch": {"type": "string", "maxLength": 255},
                "max_reverse_hops": {"type": "integer", "minimum": 0, "maximum": 32, "default": 8},
                "max_forward_hops": {"type": "integer", "minimum": 0, "maximum": 32, "default": 8},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": 16384, "default": 2048},
            },
            "required": ["project_id", "unified_diff"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_get_call_graph",
        "description": (
            "Export the bounded symbol call graph (symbols, edges, routes, and sinks) for "
            "an authorized project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "branch": {"type": "string", "maxLength": 255},
                "max_symbols": {"type": "integer", "minimum": 1, "maximum": 20000, "default": 4000},
                "max_edges": {"type": "integer", "minimum": 1, "maximum": 60000, "default": 12000},
            },
            "required": ["project_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_compare_tasks",
        "description": (
            "Compare two Agent audit tasks within the same authorized project and return "
            "redacted regression lifecycle counts (new, fixed, persisted, reopened, "
            "verified patches) alongside structural diffs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "minLength": 1},
                "baseline_task_id": {"type": "string", "minLength": 1},
            },
            "required": ["task_id", "baseline_task_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "shadowlens_prove_sanitizer_bypass",
        "description": (
            "Run deterministic symbolic constraint proving (Z3 with safe AST fallback, "
            "zero eval/exec) on a bounded code snippet to check whether sanitizer/guard "
            "predicates admit a sink bypass or prove guarded unsat."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "minLength": 1, "maxLength": _MAX_SYMBOLIC_CODE_LEN},
                "sink_kind": {"type": "string", "minLength": 1, "maxLength": 64},
                "language": {
                    "type": "string",
                    "enum": sorted(_VALID_SYMBOLIC_LANGUAGES),
                    "default": "python",
                },
                "var_name": {"type": "string", "minLength": 1, "maxLength": 128},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 5000, "default": 1500},
            },
            "required": ["code", "sink_kind"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
)


def list_tool_specs() -> list[dict[str, Any]]:
    """Return the exact list of advertised MCP tool specifications."""
    return [dict(spec) for spec in TOOL_SPECS]


def _translate_http_error(exc: HTTPException) -> MCPError:
    detail = str(exc.detail) if exc.detail is not None else "Request failed"
    if exc.status_code == 404:
        return MCPError(NOT_FOUND, detail)
    if exc.status_code in (401, 403):
        return MCPError(PERMISSION_DENIED, detail)
    if exc.status_code == 409:
        return MCPError(CONFLICT, detail)
    if exc.status_code in (400, 422):
        return MCPError(INVALID_PARAMS, detail)
    return MCPError(-32603, detail)


async def _require_permission(
    db: AsyncSession,
    project_id: str,
    current_user: User,
    permission: ProjectPermission,
) -> Project:
    try:
        project, _ = await require_project_permission(db, project_id, current_user, permission)
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    return project


def _require_str(args: dict[str, Any], key: str, *, max_len: int | None = None) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be a non-empty string.")
    text = value.strip()
    if max_len is not None and len(text) > max_len:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' exceeds max length {max_len}.")
    return text


def _optional_str(args: dict[str, Any], key: str, *, max_len: int | None = None) -> str | None:
    if key not in args or args[key] is None:
        return None
    value = args[key]
    if not isinstance(value, str):
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be a string.")
    text = value.strip()
    if max_len is not None and len(text) > max_len:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' exceeds max length {max_len}.")
    return text or None


def _optional_int(
    args: dict[str, Any],
    key: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
    clamp_max: bool = False,
) -> int:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if type(value) is not int:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be an integer.")
    if value < minimum:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be >= {minimum}.")
    if value > maximum:
        if clamp_max:
            return maximum
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be <= {maximum}.")
    return value


def _optional_bool(args: dict[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if type(value) is not bool:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be a boolean.")
    return value


def _optional_str_list(
    args: dict[str, Any],
    key: str,
    *,
    max_items: int,
    max_item_len: int = 128,
) -> list[str] | None:
    if key not in args or args[key] is None:
        return None
    value = args[key]
    if not isinstance(value, list):
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must be an array of strings.")
    if len(value) > max_items:
        raise MCPError(INVALID_PARAMS, f"Parameter '{key}' exceeds max items {max_items}.")
    items: list[str] = []
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, str) or not entry.strip():
            raise MCPError(INVALID_PARAMS, f"Parameter '{key}' must contain non-empty strings.")
        cleaned = entry.strip()
        if len(cleaned) > max_item_len:
            raise MCPError(
                INVALID_PARAMS, f"Entries in '{key}' must not exceed {max_item_len} characters."
            )
        if cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return items


def _timestamp_key(value: Any) -> float:
    if not isinstance(value, datetime):
        return 0.0
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC).timestamp()
    return value.astimezone(UTC).timestamp()


def _anchor_snippet(code_snippet: str | None, line_start: int | None) -> str | None:
    if not code_snippet:
        return None
    lines = code_snippet.splitlines()
    if not lines:
        return None
    start = line_start if isinstance(line_start, int) and line_start > 0 else 1
    return "\n".join(f"L{start + idx}: {line}" for idx, line in enumerate(lines))


def _safe_rel_path(path: str | None) -> str:
    if not path:
        return ""
    return normalize_rel_path(sanitize_mcp_text(str(path)))


def _safe_normalize_agent(finding: AgentFinding) -> dict[str, Any]:
    summary = normalize_agent_finding(finding)
    summary["file_path"] = _safe_rel_path(finding.file_path)
    return summary


def _safe_normalize_audit(issue: AuditIssue) -> dict[str, Any]:
    summary = normalize_audit_issue(issue)
    summary["file_path"] = _safe_rel_path(issue.file_path)
    return summary


def _build_remediation_diff(
    file_path: str, code_snippet: str | None, fix_code: str | None
) -> str | None:
    if not code_snippet or not fix_code:
        return None
    rel = file_path or "target"
    diff_lines = list(
        difflib.unified_diff(
            code_snippet.splitlines(),
            fix_code.splitlines(),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
            lineterm="",
        )
    )
    return "\n".join(diff_lines) if diff_lines else None


def _strip_url_userinfo(url: str | None) -> str | None:
    if not url:
        return url
    parsed = urlsplit(url)
    if parsed.scheme.lower() in ("http", "https") and "@" in parsed.netloc:
        _, _, hostport = parsed.netloc.rpartition("@")
        return urlunsplit((parsed.scheme, hostport, parsed.path, parsed.query, parsed.fragment))
    return url


def _extract_url_secrets(url: str | None) -> list[str]:
    if not url:
        return []
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or "@" not in parsed.netloc:
        return []
    secrets: list[str] = []
    userinfo, _, _ = parsed.netloc.rpartition("@")
    for candidate in (userinfo, parsed.username, parsed.password):
        if candidate:
            secrets.append(candidate)
            decoded = unquote(candidate)
            if decoded and decoded != candidate:
                secrets.append(decoded)
    return secrets


async def _exec_list_projects(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    limit = _optional_int(args, "limit", default=50, minimum=1, maximum=200)
    search = _optional_str(args, "search", max_len=200)

    filters = [
        accessible_projects_filter(current_user, scope="all"),
        Project.is_active.is_(True),
    ]
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        pattern = f"%{escaped}%"
        filters.append(Project.name.ilike(pattern, escape="\\"))

    total = int(await db.scalar(select(func.count(Project.id)).where(*filters)) or 0)
    projects = (
        (
            await db.execute(
                select(Project)
                .where(*filters)
                .order_by(Project.created_at.desc(), Project.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )

    member_roles: dict[str, str] = {}
    shared_ids = [p.id for p in projects if p.owner_id != current_user.id]
    if shared_ids and not is_system_admin(current_user):
        rows = await db.execute(
            select(ProjectMember.project_id, ProjectMember.role).where(
                ProjectMember.project_id.in_(shared_ids),
                ProjectMember.user_id == current_user.id,
            )
        )
        member_roles = dict(iter(rows))

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "total": total,
        "projects": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "source_type": p.source_type,
                "repository_type": p.repository_type,
                "repository_url": _strip_url_userinfo(p.repository_url),
                "default_branch": p.default_branch,
                "current_user_role": resolve_project_role(p, current_user, member_roles.get(p.id)),
                "created_at": p.created_at.isoformat() if p.created_at else None,
                "updated_at": p.updated_at.isoformat() if p.updated_at else None,
            }
            for p in projects
        ],
    }


async def _exec_get_project_findings(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    severity = _optional_str(args, "severity", max_len=32)
    status = _optional_str(args, "status", max_len=64)
    limit = _optional_int(args, "limit", default=50, minimum=1, maximum=100, clamp_max=True)

    await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

    norm_severity = severity.lower() if severity else None
    if norm_severity and norm_severity not in _SEVERITY_RANK:
        raise MCPError(INVALID_PARAMS, f"Invalid severity filter: {severity}")
    norm_status = status.lower() if status else None

    agent_filters = [AgentTask.project_id == project_id]
    audit_filters = [AuditTask.project_id == project_id]
    if norm_severity:
        agent_filters.append(func.lower(AgentFinding.severity) == norm_severity)
        audit_filters.append(func.lower(AuditIssue.severity) == norm_severity)
    if norm_status:
        agent_filters.append(func.lower(AgentFinding.status) == norm_status)
        audit_filters.append(func.lower(AuditIssue.status) == norm_status)

    agent_total = int(
        await db.scalar(
            select(func.count(AgentFinding.id))
            .join(AgentTask, AgentTask.id == AgentFinding.task_id)
            .where(*agent_filters)
        )
        or 0
    )
    audit_total = int(
        await db.scalar(
            select(func.count(AuditIssue.id))
            .join(AuditTask, AuditTask.id == AuditIssue.task_id)
            .where(*audit_filters)
        )
        or 0
    )

    agent_sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    audit_sev_rank = case(
        (func.lower(AuditIssue.severity) == "critical", 1),
        (func.lower(AuditIssue.severity) == "high", 2),
        (func.lower(AuditIssue.severity) == "medium", 3),
        (func.lower(AuditIssue.severity) == "low", 4),
        else_=5,
    )

    agent_rows = (
        (
            await db.execute(
                select(AgentFinding)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(*agent_filters)
                .order_by(agent_sev_rank, AgentFinding.created_at.desc(), AgentFinding.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    audit_rows = (
        (
            await db.execute(
                select(AuditIssue)
                .join(AuditTask, AuditTask.id == AuditIssue.task_id)
                .where(*audit_filters)
                .order_by(audit_sev_rank, AuditIssue.created_at.desc(), AuditIssue.id.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )

    combined: list[tuple[tuple[int, float, str], dict[str, Any]]] = []
    for row in agent_rows:
        norm = _safe_normalize_agent(row)
        sev = normalize_severity(norm["severity"])
        combined.append(
            (
                (_SEVERITY_RANK.get(sev, 5), -_timestamp_key(row.created_at), row.id),
                {
                    "finding_kind": "agent_finding",
                    "id": row.id,
                    "task_id": row.task_id,
                    "project_id": project_id,
                    "title": norm["title"],
                    "severity": sev,
                    "category": norm["category"],
                    "cwe_id": norm["cwe_id"],
                    "status": row.status,
                    "file_path": norm["file_path"],
                    "line_start": row.line_start,
                    "line_end": row.line_end,
                    "grounding_status": norm["grounding_status"],
                    "critic_verdict": row.critic_verdict,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                },
            )
        )
    for row in audit_rows:
        norm = _safe_normalize_audit(row)
        sev = normalize_severity(norm["severity"])
        combined.append(
            (
                (_SEVERITY_RANK.get(sev, 5), -_timestamp_key(row.created_at), row.id),
                {
                    "finding_kind": "audit_issue",
                    "id": row.id,
                    "task_id": row.task_id,
                    "project_id": project_id,
                    "title": norm["title"],
                    "severity": sev,
                    "category": norm["category"],
                    "cwe_id": norm["cwe_id"],
                    "status": row.status,
                    "file_path": norm["file_path"],
                    "line_start": row.line_number,
                    "line_end": row.line_end,
                    "grounding_status": row.grounding_status,
                    "critic_verdict": None,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                },
            )
        )

    combined.sort(key=lambda item: item[0])
    findings = [item[1] for item in combined[:limit]]
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project_id,
        "total": agent_total + audit_total,
        "returned": len(findings),
        "findings": findings,
    }


async def _exec_get_finding_evidence(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    finding_kind = _require_str(args, "finding_kind")
    if finding_kind not in _VALID_FINDING_KINDS:
        raise MCPError(INVALID_PARAMS, f"Invalid finding_kind: {finding_kind}")
    finding_id = _require_str(args, "finding_id")

    if finding_kind == "agent_finding":
        row = (
            await db.execute(
                select(AgentFinding, AgentTask.project_id)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(AgentFinding.id == finding_id)
            )
        ).first()
        if row is None:
            raise MCPError(NOT_FOUND, f"Finding not found: {finding_id}")
        finding, project_id = row
        await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

        rel_path = _safe_rel_path(finding.file_path)
        meta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
        return {
            "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
            "finding_kind": "agent_finding",
            "id": finding.id,
            "task_id": finding.task_id,
            "project_id": project_id,
            "title": finding.title,
            "severity": normalize_severity(finding.severity),
            "original_severity": finding.original_severity,
            "category": finding.vulnerability_type,
            "cwe_id": finding.cwe_id,
            "status": finding.status,
            "description": finding.description,
            "file_path": rel_path,
            "line_start": finding.line_start,
            "line_end": finding.line_end,
            "source": finding.source,
            "sink": finding.sink,
            "dataflow_path": finding.dataflow_path,
            "evidence_chain": finding.evidence_chain,
            "counter_evidence": finding.counter_evidence,
            "grounding_status": meta.get("grounding_status"),
            "hard_gate_passed": finding.hard_gate_passed,
            "critic_verdict": finding.critic_verdict,
            "critic_confidence": finding.critic_confidence,
            "critic_reasoning": finding.critic_reasoning,
            "attack_preconditions": finding.attack_preconditions,
            "verification_tier": finding.verification_tier,
            "is_verified": bool(finding.is_verified),
            "code_snippet": finding.code_snippet,
            "anchored_code_snippet": _anchor_snippet(finding.code_snippet, finding.line_start),
            "code_context": finding.code_context,
            "suggestion": finding.suggestion,
            "remediation": finding.fix_description or finding.suggestion,
            "fix_code": finding.fix_code,
            "diff": _build_remediation_diff(rel_path, finding.code_snippet, finding.fix_code),
            "ai_explanation": finding.ai_explanation,
            "references": finding.references,
            "created_at": finding.created_at.isoformat() if finding.created_at else None,
        }

    row = (
        await db.execute(
            select(AuditIssue, AuditTask.project_id)
            .join(AuditTask, AuditTask.id == AuditIssue.task_id)
            .where(AuditIssue.id == finding_id)
        )
    ).first()
    if row is None:
        raise MCPError(NOT_FOUND, f"Issue not found: {finding_id}")
    issue, project_id = row
    await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

    rel_path = _safe_rel_path(issue.file_path)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "finding_kind": "audit_issue",
        "id": issue.id,
        "task_id": issue.task_id,
        "project_id": project_id,
        "title": issue.title or issue.message or issue.issue_type,
        "severity": normalize_severity(issue.severity),
        "category": issue.issue_type,
        "cwe_id": None,
        "status": issue.status,
        "description": issue.description or issue.message,
        "file_path": rel_path,
        "line_start": issue.line_number,
        "line_end": issue.line_end,
        "evidence_chain": None,
        "counter_evidence": issue.counter_evidence,
        "grounding_status": issue.grounding_status,
        "confidence": issue.confidence,
        "code_snippet": issue.code_snippet,
        "anchored_code_snippet": _anchor_snippet(issue.code_snippet, issue.line_number),
        "code_context": issue.code_context,
        "suggestion": issue.suggestion,
        "remediation": issue.suggestion,
        "fix_code": issue.fix_code,
        "diff": _build_remediation_diff(rel_path, issue.code_snippet, issue.fix_code),
        "ai_explanation": issue.ai_explanation,
        "created_at": issue.created_at.isoformat() if issue.created_at else None,
    }


async def _exec_get_route_matrix(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.services.audit_engine import route_matrix as route_matrix_svc

    project_id = _require_str(args, "project_id")
    project = await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

    matrix: dict[str, Any]
    if project.source_type == "zip":
        try:
            async with open_project_zip(project_id, project.owner_id) as archive:
                matrix = await run_joined_in_thread(
                    route_matrix_svc.extract_route_matrix_from_zip, archive
                )
        except FileNotFoundError:
            matrix = route_matrix_svc.empty_route_matrix()
        except Exception as exc:
            raise MCPError(
                -32603, sanitize_mcp_text(f"Failed to analyze project archive: {exc}")
            ) from None
    elif project.source_type == "repository":
        if not project.repository_url:
            matrix = route_matrix_svc.empty_route_matrix()
        else:
            if not await asyncio.to_thread(
                validate_git_url, project.repository_url, project.repository_type
            ):
                raise MCPError(INVALID_PARAMS, "Invalid or disallowed repository URL.")

            from app.services.audit_engine.workspace_loader import (
                _WORKSPACE_ROOT,
                cleanup_workspace,
                load_project_workspace,
            )

            config = await db.scalar(
                select(UserConfig).where(UserConfig.user_id == current_user.id)
            )
            other_config: dict[str, Any] = {}
            ssh_private_key: str | None = None
            if config and config.other_config:
                other_config = decrypt_config(
                    json.loads(config.other_config), SENSITIVE_OTHER_FIELDS
                )
                if other_config.get("sshPrivateKey"):
                    ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])

            repo_type = project.repository_type or "other"
            is_admin = is_system_admin(current_user)
            temp_id = f"mcp-rm-{uuid.uuid4().hex}"
            github_token = (
                repository_token("github", other_config, is_superuser=is_admin)
                if repo_type == "github"
                else None
            )
            gitlab_token = (
                repository_token("gitlab", other_config, is_superuser=is_admin)
                if repo_type == "gitlab"
                else None
            )
            gitea_token = (
                repository_token("gitea", other_config, is_superuser=is_admin)
                if repo_type == "gitea"
                else None
            )
            bitbucket_token = (
                repository_token("bitbucket", other_config, is_superuser=is_admin)
                if repo_type == "bitbucket"
                else None
            )
            gitblit_token = (
                repository_token("gitblit", other_config, is_superuser=is_admin)
                if repo_type == "gitblit"
                else None
            )
            active_secrets: list[str] = _extract_url_secrets(project.repository_url)
            for tok in (
                github_token,
                gitlab_token,
                gitea_token,
                bitbucket_token,
                gitblit_token,
                ssh_private_key,
            ):
                if tok:
                    active_secrets.append(tok)
                    if ":" in tok:
                        active_secrets.extend(part for part in tok.split(":", 1) if part)
            workspace_path: Path | None = None
            try:
                staged = await load_project_workspace(
                    project,
                    temp_id,
                    branch_name=project.default_branch or "main",
                    github_token=github_token,
                    gitlab_token=gitlab_token,
                    gitea_token=gitea_token,
                    bitbucket_token=bitbucket_token,
                    gitblit_token=gitblit_token,
                    ssh_private_key=ssh_private_key,
                )
                workspace_path = Path(staged[0] if isinstance(staged, tuple) else staged)
                matrix = await run_joined_in_thread(
                    route_matrix_svc.extract_route_matrix, workspace_path
                )
            except Exception as exc:
                roots: tuple[Path, ...] = (_WORKSPACE_ROOT / temp_id, _WORKSPACE_ROOT)
                if workspace_path is not None:
                    roots = (workspace_path, *roots)
                raw_detail = _strip_roots_text(str(exc), roots).replace(temp_id, "[WORKSPACE]")
                detail = sanitize_mcp_text(
                    f"Failed to analyze repository: {raw_detail}", *active_secrets
                )
                if "/tmp/" in detail:
                    detail = "Failed to analyze repository."
                raise MCPError(-32603, detail) from None
            finally:
                await run_joined_in_thread(cleanup_workspace, temp_id)
    else:
        matrix = route_matrix_svc.empty_route_matrix()

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project_id,
        "source_type": project.source_type,
        **matrix,
    }


async def _exec_get_task_diff(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    task_id = _require_str(args, "task_id")
    baseline_task_id = _optional_str(args, "baseline_task_id")
    kind = _optional_str(args, "kind") or "agent"
    if kind not in _VALID_DIFF_KINDS:
        raise MCPError(INVALID_PARAMS, f"Invalid diff kind: {kind}")

    await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

    if kind == "agent":
        task = await db.get(AgentTask, task_id)
        if task is None or task.project_id != project_id:
            raise MCPError(NOT_FOUND, f"Agent task not found in project: {task_id}")
        if baseline_task_id is not None:
            baseline_task = await db.get(AgentTask, baseline_task_id)
            if baseline_task is None or baseline_task.project_id != project_id:
                raise MCPError(NOT_FOUND, f"Baseline task not found in project: {baseline_task_id}")
        else:
            baseline_stmt = select(AgentTask).where(
                AgentTask.project_id == project_id,
                AgentTask.status == AgentTaskStatus.COMPLETED,
                AgentTask.id != task.id,
            )
            if task.created_at is not None:
                baseline_stmt = baseline_stmt.where(AgentTask.created_at <= task.created_at)
            baseline_stmt = baseline_stmt.order_by(
                AgentTask.created_at.desc(), AgentTask.id.desc()
            ).limit(1)
            baseline_task = (await db.execute(baseline_stmt)).scalars().first()

        def _active_stmt(target_task_id: str):
            return select(AgentFinding).where(
                AgentFinding.task_id == target_task_id,
                AgentFinding.critic_verdict.is_(None)
                | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                AgentFinding.status.is_(None)
                | AgentFinding.status.not_in(_EXCLUDED_AGENT_STATUSES),
            )

        current_items = (await db.execute(_active_stmt(task.id))).scalars().all()
        baseline_items = (
            (await db.execute(_active_stmt(baseline_task.id))).scalars().all()
            if baseline_task is not None
            else []
        )
        diff = compute_task_diff(
            [_safe_normalize_agent(item) for item in baseline_items],
            [_safe_normalize_agent(item) for item in current_items],
            baseline_task_id=baseline_task.id if baseline_task is not None else None,
            current_task_id=task.id,
        )
    else:
        task = await db.get(AuditTask, task_id)
        if task is None or task.project_id != project_id:
            raise MCPError(NOT_FOUND, f"Audit task not found in project: {task_id}")
        if baseline_task_id is not None:
            baseline_task = await db.get(AuditTask, baseline_task_id)
            if baseline_task is None or baseline_task.project_id != project_id:
                raise MCPError(NOT_FOUND, f"Baseline task not found in project: {baseline_task_id}")
        else:
            baseline_stmt = select(AuditTask).where(
                AuditTask.project_id == project_id,
                AuditTask.status == "completed",
                AuditTask.id != task.id,
            )
            if task.created_at is not None:
                baseline_stmt = baseline_stmt.where(AuditTask.created_at <= task.created_at)
            baseline_stmt = baseline_stmt.order_by(
                AuditTask.created_at.desc(), AuditTask.id.desc()
            ).limit(1)
            baseline_task = (await db.execute(baseline_stmt)).scalars().first()

        current_items = (
            (await db.execute(select(AuditIssue).where(AuditIssue.task_id == task.id)))
            .scalars()
            .all()
        )
        baseline_items = (
            (await db.execute(select(AuditIssue).where(AuditIssue.task_id == baseline_task.id)))
            .scalars()
            .all()
            if baseline_task is not None
            else []
        )
        diff = compute_task_diff(
            [_safe_normalize_audit(item) for item in baseline_items],
            [_safe_normalize_audit(item) for item in current_items],
            baseline_task_id=baseline_task.id if baseline_task is not None else None,
            current_task_id=task.id,
        )

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project_id,
        "kind": kind,
        **diff,
    }


async def _exec_get_engine_health() -> dict[str, Any]:
    health = await asyncio.to_thread(collect_runtime_health)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        **health,
    }


async def _exec_submit_finding_review(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    finding_kind = _require_str(args, "finding_kind")
    if finding_kind not in _VALID_FINDING_KINDS:
        raise MCPError(INVALID_PARAMS, f"Invalid finding_kind: {finding_kind}")
    finding_id = _require_str(args, "finding_id")
    to_status = _require_str(args, "to_status", max_len=64)
    expected_status = _require_str(args, "expected_status", max_len=64)
    note = _optional_str(args, "note", max_len=2000)
    raw_ext_source = _optional_str(args, "external_source", max_len=64)
    ext_source = raw_ext_source.lower() if raw_ext_source else None
    verifypack_id = _optional_str(args, "verifypack_id", max_len=128)
    poc_output = _optional_str(args, "poc_output", max_len=32000)
    verification_tier = _optional_str(args, "verification_tier", max_len=32)
    valid_tiers = {
        VerificationTier.UNVERIFIED,
        VerificationTier.TIER_C_STATIC,
        VerificationTier.TIER_B_SCRIPT,
        VerificationTier.TIER_A_LIVE_VERIFIED,
    }
    if verification_tier is not None and verification_tier not in valid_tiers:
        raise MCPError(INVALID_PARAMS, f"Invalid verification_tier: {verification_tier}")

    valid_statuses = (
        _AGENT_FINDING_STATUSES if finding_kind == "agent_finding" else _AUDIT_ISSUE_STATUSES
    )
    if to_status not in valid_statuses:
        raise MCPError(
            INVALID_PARAMS,
            f"Invalid status '{to_status}' for {finding_kind}.",
        )

    now = datetime.now(UTC)
    promoted_tier: str | None = None
    has_external_meta = bool(ext_source or verifypack_id)
    if finding_kind == "agent_finding":
        row = (
            await db.execute(
                select(AgentFinding, AgentTask)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(AgentFinding.id == finding_id)
            )
        ).first()
        if row is None:
            raise MCPError(NOT_FOUND, f"Finding not found: {finding_id}")
        finding, task = row
        await _require_permission(db, task.project_id, current_user, ProjectPermission.TRIAGE)

        if finding.status != expected_status:
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{finding.status}'.",
                {"expected_status": expected_status, "current_status": finding.status},
            )

        update_values: dict[str, Any] = {"status": to_status}
        promoted_tier = finding.verification_tier or VerificationTier.UNVERIFIED
        meta = dict(finding.finding_metadata) if isinstance(finding.finding_metadata, dict) else {}
        meta_dirty = False
        if to_status in {FindingStatus.CONFIRMED, FindingStatus.VERIFIED}:
            update_values["is_verified"] = True
            if finding.verified_at is None:
                update_values["verified_at"] = now
            if verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED or (
                ext_source == "nornelle" and verification_tier is None
            ):
                promoted_tier = VerificationTier.TIER_A_LIVE_VERIFIED
                update_values["verification_tier"] = promoted_tier
                meta["verification_status"] = "live_confirmed"
                meta_dirty = True
                vr = (
                    dict(finding.verification_result)
                    if isinstance(finding.verification_result, dict)
                    else {}
                )
                vr["verification_status"] = "live_confirmed"
                update_values["verification_result"] = vr
            elif verification_tier is not None:
                promoted_tier = verification_tier
                update_values["verification_tier"] = promoted_tier
            if poc_output:
                update_values["poc_output"] = redact_secrets(poc_output)[:32000]
        elif to_status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}:
            update_values["is_verified"] = False

        if has_external_meta:
            meta["external_verification"] = {
                "source": ext_source or "external",
                "verifypack_id": verifypack_id,
                "summary": None,
                "verdict": to_status,
                "verification_tier": promoted_tier,
                "updated_at": now.isoformat(),
            }
            meta_dirty = True
        if meta_dirty:
            update_values["finding_metadata"] = meta

        res = await db.execute(
            update(AgentFinding)
            .where(AgentFinding.id == finding_id, AgentFinding.status == expected_status)
            .values(**update_values)
        )
        if res.rowcount != 1:
            current_status = await db.scalar(
                select(AgentFinding.status).where(AgentFinding.id == finding_id)
            )
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{current_status}'.",
                {"expected_status": expected_status, "current_status": current_status},
            )

        all_findings = (
            (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id)))
            .scalars()
            .all()
        )
        task.false_positive_count = sum(
            1
            for item in all_findings
            if item.status in {FindingStatus.FALSE_POSITIVE, "rejected_fp"}
            or item.critic_verdict == CriticVerdict.REJECTED_FP
        )
        task.verified_count = sum(
            1
            for item in all_findings
            if item.is_verified and item.critic_verdict != CriticVerdict.REJECTED_FP
        )
        project_id = task.project_id
        task_id = task.id
    else:
        row = (
            await db.execute(
                select(AuditIssue, AuditTask)
                .join(AuditTask, AuditTask.id == AuditIssue.task_id)
                .where(AuditIssue.id == finding_id)
            )
        ).first()
        if row is None:
            raise MCPError(NOT_FOUND, f"Issue not found: {finding_id}")
        issue, task = row
        await _require_permission(db, task.project_id, current_user, ProjectPermission.TRIAGE)

        if issue.status != expected_status:
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{issue.status}'.",
                {"expected_status": expected_status, "current_status": issue.status},
            )

        update_values = {"status": to_status}
        if to_status == "resolved":
            update_values["resolved_by"] = current_user.id
            update_values["resolved_at"] = now

        res = await db.execute(
            update(AuditIssue)
            .where(AuditIssue.id == finding_id, AuditIssue.status == expected_status)
            .values(**update_values)
        )
        if res.rowcount != 1:
            current_status = await db.scalar(
                select(AuditIssue.status).where(AuditIssue.id == finding_id)
            )
            raise MCPError(
                CONFLICT,
                f"Status conflict: expected '{expected_status}', current is '{current_status}'.",
                {"expected_status": expected_status, "current_status": current_status},
            )

        project_id = task.project_id
        task_id = task.id

    review = FindingReview(
        finding_kind=finding_kind,
        finding_id=finding_id,
        task_id=task_id,
        project_id=project_id,
        reviewer_id=current_user.id,
        from_status=expected_status,
        to_status=to_status,
        note=note,
    )
    db.add(review)
    await db.flush()
    await record_audit_event(
        db,
        action="finding.review",
        resource_type=finding_kind,
        resource_id=finding_id,
        actor=current_user,
        status="success",
        summary=f"Review {finding_kind} {finding_id}: {expected_status} -> {to_status}",
        details={
            "task_id": task_id,
            "project_id": project_id,
            "from_status": expected_status,
            "to_status": to_status,
            "has_note": bool(note),
            "via": "mcp",
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(review)
    if has_external_meta:
        nornelle_stream_hub.record_verifypack_writeback(
            project_id=project_id,
            task_id=task_id,
            finding_id=finding_id,
            status=to_status,
            promoted_tier=promoted_tier,
            external_source=ext_source or "external",
        )
    publish_nornelle_event_sync_or_async(
        project_id,
        "finding_feedback",
        {
            "task_id": task_id,
            "finding_id": finding_id,
            "status": to_status,
            "verification_tier": promoted_tier,
            "external_source": ext_source,
        },
    )

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "review_id": review.id,
        "finding_kind": finding_kind,
        "finding_id": finding_id,
        "task_id": task_id,
        "project_id": project_id,
        "from_status": expected_status,
        "to_status": to_status,
        "note": note,
        "created_at": review.created_at.isoformat() if review.created_at else None,
    }


def _unwrap_single_root(base_path: str | Path) -> Path:
    base = Path(base_path)
    items = os.listdir(base)
    real_items = [item for item in items if item not in {"__MACOSX", ".DS_Store"}]
    if ".git" not in items and len(real_items) == 1:
        single_item = base / real_items[0]
        if (
            not single_item.is_symlink()
            and single_item.is_dir()
            and single_item.name.lower() not in _PRESERVED_SOURCE_ROOTS
        ):
            return single_item
    return base


def _extract_archive_file(
    archive_file: Any,
    dest_dir: str,
    *,
    cancel_check: Callable[[], bool] | None = None,
) -> Path:
    with zipfile.ZipFile(archive_file, "r") as zf:
        extract_zip(zf, dest_dir, cancel_check=cancel_check)
    return _unwrap_single_root(dest_dir)


def _root_variants(roots: tuple[Path, ...]) -> list[str]:
    variants: list[str] = []
    seen: set[str] = set()
    for root in roots:
        for candidate in (root.resolve(strict=False), root):
            for raw in (str(candidate), str(candidate).replace("\\", "/")):
                cleaned = raw.rstrip("/\\")
                if len(cleaned) > 1 and cleaned not in seen:
                    seen.add(cleaned)
                    variants.append(cleaned)
    variants.sort(key=len, reverse=True)
    return variants


def _strip_roots_text(text: str, roots: tuple[Path, ...]) -> str:
    cleaned = text
    for variant in _root_variants(roots):
        if variant in cleaned:
            cleaned = cleaned.replace(variant + "/", "").replace(variant + "\\", "")
            cleaned = cleaned.replace(variant, "[WORKSPACE]")
    return cleaned


def _strip_roots_recursive(value: Any, roots: tuple[Path, ...]) -> Any:
    if not roots:
        return value
    if isinstance(value, dict):
        return {
            _strip_roots_text(str(k), roots): _strip_roots_recursive(v, roots)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_strip_roots_recursive(item, roots) for item in value]
    if isinstance(value, str):
        return _strip_roots_text(value, roots)
    return value


def _rel_path_from_roots(path: str | None, roots: tuple[Path, ...] = ()) -> str:
    if not path:
        return ""
    stripped = _strip_roots_text(str(path), roots)
    if stripped.startswith("[WORKSPACE]/"):
        stripped = stripped.removeprefix("[WORKSPACE]/")
    return _safe_rel_path(stripped)


def _validate_rel_filter_path(path: str | None) -> str | None:
    if path is None:
        return None
    normalized = path.replace("\\", "/").strip()
    if not normalized or "\x00" in normalized:
        raise MCPError(INVALID_PARAMS, "Parameter 'file_path' must be a valid relative path.")
    parsed = PurePosixPath(normalized)
    if parsed.is_absolute() or ":" in normalized.split("/", 1)[0] or ".." in parsed.parts:
        raise MCPError(INVALID_PARAMS, "Parameter 'file_path' must be a repo-relative POSIX path.")
    clean = normalize_rel_path(normalized)
    if not clean or clean in {".", ".."} or clean.startswith("../"):
        raise MCPError(INVALID_PARAMS, "Parameter 'file_path' must be a repo-relative POSIX path.")
    return clean


@asynccontextmanager
async def _open_zip_workspace(
    project: Project,
) -> AsyncIterator[tuple[Path, tuple[Path, ...]] | None]:
    if project.source_type != "zip":
        yield None
        return
    src_tmp = await asyncio.to_thread(tempfile.mkdtemp, prefix="shadowlens-mcp-src-")
    tmp_path = Path(src_tmp)
    workspace_dir: Path | None = None
    try:
        try:
            async with open_project_zip(project.id, project.owner_id) as archive:
                workspace_dir = await prepare_in_thread(_extract_archive_file, archive, src_tmp)
        except FileNotFoundError:
            workspace_dir = None
        except (ArchiveError, zipfile.BadZipFile, ValueError) as exc:
            raise MCPError(
                INVALID_PARAMS,
                sanitize_mcp_text(f"Project ZIP archive is invalid: {exc}"),
            ) from None
        if workspace_dir is None:
            yield None
        else:
            yield workspace_dir, (workspace_dir, tmp_path)
    finally:
        await run_joined_in_thread(shutil.rmtree, src_tmp, True)


async def _resolve_project_and_v2_task(
    db: AsyncSession,
    current_user: User,
    project_id: str | None,
    task_id: str | None,
) -> tuple[Project, AgentTask | None]:
    if not project_id and not task_id:
        raise MCPError(INVALID_PARAMS, "Provide either 'project_id' or 'task_id'.")

    if project_id is not None:
        project = await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)
        if task_id is not None:
            task = await db.get(AgentTask, task_id)
            if task is None or task.project_id != project.id:
                raise MCPError(NOT_FOUND, f"Agent task not found in project: {task_id}")
            return project, task
        stmt = (
            select(AgentTask)
            .where(AgentTask.project_id == project.id, AgentTask.engine_version == "v2")
            .order_by(AgentTask.created_at.desc(), AgentTask.id.desc())
            .limit(1)
        )
        task = (await db.execute(stmt)).scalars().first()
        return project, task

    assert task_id is not None
    task = await db.get(AgentTask, task_id)
    if task is None:
        raise MCPError(NOT_FOUND, f"Agent task not found: {task_id}")
    project = await _require_permission(db, task.project_id, current_user, ProjectPermission.VIEW)
    return project, task


async def _exec_shadowlens_project_map(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _optional_str(args, "project_id")
    task_id = _optional_str(args, "task_id")
    project, task = await _resolve_project_and_v2_task(db, current_user, project_id, task_id)

    repo_stats = task.repo_stats if task is not None and isinstance(task.repo_stats, dict) else {}
    recon_model = (
        repo_stats.get("recon_model") if isinstance(repo_stats.get("recon_model"), dict) else {}
    )

    raw_baseline = recon_model.get("baseline_project_map")
    if not isinstance(raw_baseline, dict):
        raw_baseline = (
            repo_stats.get("baseline_project_map")
            if isinstance(repo_stats.get("baseline_project_map"), dict)
            else None
        )
    raw_project_map = (
        repo_stats.get("project_map") if isinstance(repo_stats.get("project_map"), dict) else None
    )
    raw_reconciliation = (
        repo_stats.get("entrypoint_reconciliation")
        if isinstance(repo_stats.get("entrypoint_reconciliation"), dict)
        else None
    )
    raw_flows = repo_stats.get("high_risk_flows")
    high_risk_flows = list(raw_flows) if isinstance(raw_flows, list) else []

    raw_anomalies = recon_model.get("business_logic_anomalies")
    if not isinstance(raw_anomalies, list):
        raw_anomalies = (
            repo_stats.get("business_logic_anomalies")
            if isinstance(repo_stats.get("business_logic_anomalies"), list)
            else []
        )

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project.id,
        "task_id": task.id if task is not None else None,
        "task_status": task.status if task is not None else None,
        "engine_version": task.engine_version if task is not None else None,
        "has_project_map": bool(raw_baseline or raw_project_map),
        "baseline_project_map": raw_baseline,
        "project_map": raw_project_map,
        "entrypoint_reconciliation": raw_reconciliation,
        "high_risk_flows": high_risk_flows,
        "business_logic_anomalies": list(raw_anomalies),
    }


def _trace_call_chain_sync(
    workspace_dir: Path,
    roots: tuple[Path, ...],
    *,
    symbol: str | None,
    file_path: str | None,
    entrypoint: str | None,
    sink: str | None,
    direction: str,
    max_hops: int,
    max_paths: int,
) -> dict[str, Any]:
    from app.services.audit_engine.call_chain_engine import CallSupergraph
    from app.services.audit_engine.intelligence.indexer import CodeIndex

    with CodeIndex(workspace_dir) as code_index:
        code_index.build()
        graph = CallSupergraph.from_code_index(code_index)

        discovered_sinks = graph.discover_builtin_sinks(max_sinks=120)
        target_sinks: list[dict[str, Any]] = []
        if sink:
            sink_q = sink.lower()
            seen_sink_locs: set[tuple[str, int]] = set()
            for item in discovered_sinks:
                item_file = _rel_path_from_roots(item.get("file_path"), roots)
                item_line = int(item.get("line") or 1)
                enc = graph._enclosing_symbol(item_file, item_line)
                haystacks = [
                    str(item.get("pattern_id") or "").lower(),
                    str(item.get("cwe_id") or "").lower(),
                    item_file.lower(),
                ]
                if enc is not None:
                    haystacks.extend((enc.name.lower(), enc.qualified_name.lower()))
                if any(sink_q in text for text in haystacks if text):
                    target_sinks.append(item)
                    seen_sink_locs.add((item_file, item_line))

            added_symbol_sinks = 0
            for sym in graph.symbols.values():
                if sym.kind not in {"function", "method", "route"}:
                    continue
                if (
                    sink_q in sym.name.lower()
                    or sink_q in sym.qualified_name.lower()
                    or sink_q in sym.file_path.lower()
                ):
                    loc = (sym.file_path, sym.line_start)
                    if loc not in seen_sink_locs:
                        seen_sink_locs.add(loc)
                        target_sinks.append(
                            {
                                "file_path": sym.file_path,
                                "line": sym.line_start,
                                "pattern_id": f"symbol:{sym.qualified_name}",
                                "cwe_id": None,
                                "severity": "medium",
                            }
                        )
                        added_symbol_sinks += 1
                        if added_symbol_sinks >= 30:
                            break
        else:
            target_sinks = discovered_sinks

        extra_entrypoints: list[str] = []
        ep_q = entrypoint.lower() if entrypoint else None
        if ep_q:
            for sid, sym in graph.symbols.items():
                if sym.kind not in {"function", "method", "route"}:
                    continue
                if (
                    ep_q in sym.name.lower()
                    or ep_q in sym.qualified_name.lower()
                    or ep_q in sym.file_path.lower()
                ):
                    extra_entrypoints.append(sid)

        raw_chains = graph.trace_multi_hop_chains(
            entrypoints=extra_entrypoints,
            sinks=target_sinks,
            max_hops=max_hops,
            max_chains=max(max_paths * 3, 60),
        )

        sym_q = symbol.lower() if symbol else None
        filtered_chains = []
        for chain in raw_chains:
            if ep_q:
                ep_match = (
                    ep_q in (chain.entrypoint_label or "").lower()
                    or ep_q in (chain.entrypoint_file or "").lower()
                    or (
                        bool(chain.hops)
                        and (
                            ep_q in str(chain.hops[0].get("symbol") or "").lower()
                            or ep_q in str(chain.hops[0].get("file_path") or "").lower()
                        )
                    )
                )
                if not ep_match:
                    continue
            if sym_q:
                hop_match = any(
                    (
                        sym_q in str(hop.get("symbol") or "").lower()
                        or sym_q in str(hop.get("file_path") or "").lower()
                    )
                    and (
                        file_path is None
                        or _rel_path_from_roots(hop.get("file_path"), roots) == file_path
                    )
                    for hop in chain.hops
                )
                if not hop_match:
                    continue
            elif file_path is not None:
                if file_path not in {_rel_path_from_roots(f, roots) for f in chain.files}:
                    continue
            filtered_chains.append(chain)

        serialized_paths: list[dict[str, Any]] = []
        for chain in filtered_chains[:max_paths]:
            serialized_paths.append(
                {
                    "kind": "entrypoint_to_sink",
                    "chain_id": chain.chain_id,
                    "entrypoint": _strip_roots_text(chain.entrypoint_label, roots),
                    "entrypoint_file": _rel_path_from_roots(chain.entrypoint_file, roots),
                    "sink": _strip_roots_text(chain.sink_label, roots),
                    "sink_file": _rel_path_from_roots(chain.sink_file, roots),
                    "sink_line": chain.sink_line,
                    "hop_count": chain.hop_count,
                    "severity": chain.severity,
                    "pattern_id": chain.pattern_id,
                    "cwe_id": chain.cwe_id,
                    "edge_kinds": list(chain.edge_kinds),
                    "files": [_rel_path_from_roots(f, roots) for f in chain.files],
                    "hops": [
                        {
                            "symbol": _strip_roots_text(str(hop.get("symbol") or ""), roots),
                            "file_path": _rel_path_from_roots(hop.get("file_path"), roots),
                            "line": hop.get("line"),
                            "line_start": hop.get("line_start"),
                            "line_end": hop.get("line_end"),
                            "edge_kind": hop.get("edge_kind"),
                        }
                        for hop in chain.hops
                    ],
                    "guards_along_chain": [
                        {
                            "file_path": _rel_path_from_roots(g.get("file_path"), roots),
                            "line": g.get("line"),
                            "symbol": _strip_roots_text(str(g.get("symbol") or ""), roots),
                            "kind": g.get("kind"),
                            "detail": _strip_roots_text(str(g.get("detail") or ""), roots),
                        }
                        for g in chain.guards_along_chain
                    ],
                }
            )

        symbol_trace: dict[str, Any] | None = None
        total_paths = len(filtered_chains)
        if symbol:
            raw_trace = graph.trace_symbol(
                symbol,
                file_path=file_path,
                direction=direction,  # type: ignore[arg-type]
                max_hops=max_hops,
                max_nodes=80,
            )
            trace_paths = [
                [_strip_roots_text(step, roots) for step in path_steps]
                for path_steps in (raw_trace.get("paths") or [])[:max_paths]
            ]
            symbol_trace = _strip_roots_recursive(
                {
                    "found": bool(raw_trace.get("found")),
                    "root": raw_trace.get("root"),
                    "nodes": raw_trace.get("nodes") or [],
                    "edges": raw_trace.get("edges") or [],
                    "paths": trace_paths,
                    "edge_kinds": raw_trace.get("edge_kinds") or [],
                    "guards": raw_trace.get("guards") or [],
                    "truncated": bool(raw_trace.get("truncated")),
                },
                roots,
            )
            if not serialized_paths and trace_paths:
                serialized_paths = [
                    {
                        "kind": "symbol_path",
                        "hop_count": len(steps),
                        "steps": steps,
                    }
                    for steps in trace_paths[:max_paths]
                ]
                total_paths = len(raw_trace.get("paths") or [])

        return _strip_roots_recursive(
            {
                "source_available": True,
                "mode": "symbol" if symbol else "entrypoint_to_sink",
                "filters": {
                    "symbol": symbol,
                    "file_path": file_path,
                    "entrypoint": entrypoint,
                    "sink": sink,
                    "direction": direction,
                    "max_hops": max_hops,
                    "max_paths": max_paths,
                },
                "graph_stats": {
                    "symbols": len(graph.symbols),
                    "entrypoints": len(graph.entrypoints),
                    "sinks_discovered": len(discovered_sinks),
                },
                "total_paths": total_paths,
                "returned": len(serialized_paths),
                "paths": serialized_paths,
                "symbol_trace": symbol_trace,
            },
            roots,
        )


async def _exec_shadowlens_trace_call_chain(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    symbol = _optional_str(args, "symbol", max_len=200)
    file_path = _validate_rel_filter_path(_optional_str(args, "file_path", max_len=500))
    entrypoint = _optional_str(args, "entrypoint", max_len=200)
    sink = _optional_str(args, "sink", max_len=200)
    direction = _optional_str(args, "direction", max_len=16) or "both"
    if direction not in _VALID_TRACE_DIRECTIONS:
        raise MCPError(INVALID_PARAMS, f"Invalid direction: {direction}")
    max_hops = _optional_int(args, "max_hops", default=6, minimum=1, maximum=12)
    max_paths = _optional_int(args, "max_paths", default=20, minimum=1, maximum=50)

    project = await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)

    async with _open_zip_workspace(project) as opened:
        if opened is None:
            reason = (
                "Project ZIP archive is not available."
                if project.source_type == "zip"
                else (
                    "Call-chain ZIP analysis requires a ZIP archive "
                    f"(project source_type='{project.source_type}')."
                )
            )
            return {
                "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
                "project_id": project.id,
                "source_available": False,
                "reason": reason,
                "mode": "unavailable",
                "filters": {
                    "symbol": symbol,
                    "file_path": file_path,
                    "entrypoint": entrypoint,
                    "sink": sink,
                    "direction": direction,
                    "max_hops": max_hops,
                    "max_paths": max_paths,
                },
                "graph_stats": {"symbols": 0, "entrypoints": 0, "sinks_discovered": 0},
                "total_paths": 0,
                "returned": 0,
                "paths": [],
                "symbol_trace": None,
            }

        workspace_dir, roots = opened
        try:
            result = await run_joined_in_thread(
                _trace_call_chain_sync,
                workspace_dir,
                roots,
                symbol=symbol,
                file_path=file_path,
                entrypoint=entrypoint,
                sink=sink,
                direction=direction,
                max_hops=max_hops,
                max_paths=max_paths,
            )
        except Exception as exc:
            raise MCPError(
                -32603,
                sanitize_mcp_text(_strip_roots_text(f"Failed to trace call chain: {exc}", roots)),
            ) from None

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project.id,
        **result,
    }


def _normalize_sca_entry(item: dict[str, Any], roots: tuple[Path, ...] = ()) -> dict[str, Any]:
    reachability = str(item.get("reachability") or "unreachable").strip().lower()
    if reachability not in _REACHABILITY_RANK:
        reachability = "unreachable"
    raw_evidence = item.get("reachability_evidence")
    evidence = (
        [_strip_roots_text(str(ref), roots) for ref in raw_evidence if str(ref).strip()]
        if isinstance(raw_evidence, list)
        else []
    )
    return {
        "id": str(item.get("id") or ""),
        "ecosystem": str(item.get("ecosystem") or ""),
        "package": str(item.get("package") or ""),
        "installed_version": str(item.get("installed_version") or ""),
        "fixed_version": str(item.get("fixed_version") or ""),
        "severity": normalize_severity(item.get("severity")),
        "cvss": item.get("cvss"),
        "cwe_ids": list(item.get("cwe_ids") or ()),
        "manifest_path": _rel_path_from_roots(item.get("manifest_path"), roots),
        "summary": _strip_roots_text(str(item.get("summary") or ""), roots),
        "remediation": _strip_roots_text(str(item.get("remediation") or ""), roots),
        "reachability": reachability,
        "reachability_evidence": evidence,
        "reachability_reason": _strip_roots_text(str(item.get("reachability_reason") or ""), roots),
    }


def _live_reachable_sca_sync(
    workspace_dir: Path,
    roots: tuple[Path, ...],
) -> list[dict[str, Any]]:
    from app.services.audit_engine.call_chain_engine import CallSupergraph
    from app.services.audit_engine.intelligence.indexer import CodeIndex
    from app.services.audit_engine.reachable_sca import classify_cve_reachability
    from app.services.audit_engine.vuln_db.scanner import scan_dependencies_offline
    from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore

    raw_cves = scan_dependencies_offline(workspace_dir, store=OfflineVulnDbStore())
    if not raw_cves:
        return []

    with CodeIndex(workspace_dir) as code_index:
        code_index.build()
        graph = CallSupergraph.from_code_index(code_index)
        classified = classify_cve_reachability(
            workspace_dir,
            raw_cves,
            code_index=code_index,
            call_supergraph=graph,
        )

    normalized = [_normalize_sca_entry(item, roots) for item in classified]
    normalized.sort(
        key=lambda item: (
            -_REACHABILITY_RANK.get(item["reachability"], 0),
            _SEVERITY_RANK.get(item["severity"], 5),
            -(float(item["cvss"]) if isinstance(item.get("cvss"), (int, float)) else 0.0),
            item["id"],
        )
    )
    return normalized


async def _exec_shadowlens_reachable_sca(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _optional_str(args, "project_id")
    task_id = _optional_str(args, "task_id")
    reachability_filter = _optional_str(args, "reachability", max_len=32)
    if reachability_filter is not None:
        reachability_filter = reachability_filter.lower()
        if reachability_filter not in _REACHABILITY_RANK:
            raise MCPError(INVALID_PARAMS, f"Invalid reachability filter: {reachability_filter}")
    live_refresh = _optional_bool(args, "live_refresh", default=False)
    limit = _optional_int(args, "limit", default=50, minimum=1, maximum=100, clamp_max=True)

    project, task = await _resolve_project_and_v2_task(db, current_user, project_id, task_id)
    repo_stats = task.repo_stats if task is not None and isinstance(task.repo_stats, dict) else {}
    recon_model = (
        repo_stats.get("recon_model") if isinstance(repo_stats.get("recon_model"), dict) else None
    )
    persisted_cves = (
        recon_model.get("dependency_cves")
        if recon_model is not None and isinstance(recon_model.get("dependency_cves"), list)
        else None
    )

    source = "persisted_recon"
    source_available = True
    reason: str | None = None
    all_cves: list[dict[str, Any]] = []

    if not live_refresh and persisted_cves is not None:
        all_cves = [_normalize_sca_entry(item) for item in persisted_cves if isinstance(item, dict)]
    else:
        source = "live_zip_refresh"
        async with _open_zip_workspace(project) as opened:
            if opened is None:
                source = "unavailable"
                source_available = False
                reason = (
                    "Project ZIP archive is not available for live Reachable SCA refresh."
                    if project.source_type == "zip"
                    else (
                        "Live Reachable SCA refresh requires a ZIP archive "
                        f"(project source_type='{project.source_type}')."
                    )
                )
            else:
                workspace_dir, roots = opened
                try:
                    all_cves = await run_joined_in_thread(
                        _live_reachable_sca_sync, workspace_dir, roots
                    )
                except Exception as exc:
                    raise MCPError(
                        -32603,
                        sanitize_mcp_text(
                            _strip_roots_text(f"Failed to run Reachable SCA: {exc}", roots)
                        ),
                    ) from None

    summary = {
        "total": len(all_cves),
        "reachable": sum(1 for item in all_cves if item["reachability"] == "reachable"),
        "imported_only": sum(1 for item in all_cves if item["reachability"] == "imported_only"),
        "unreachable": sum(1 for item in all_cves if item["reachability"] == "unreachable"),
    }
    filtered = (
        [item for item in all_cves if item["reachability"] == reachability_filter]
        if reachability_filter is not None
        else all_cves
    )
    returned_cves = filtered[:limit]

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": project.id,
        "task_id": task.id if task is not None else None,
        "source": source,
        "source_available": source_available,
        "reason": reason,
        "summary": summary,
        "returned": len(returned_cves),
        "cves": returned_cves,
    }


async def _exec_shadowlens_variant_sweep(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.services.audit_engine.variant_sweeper import (
        derive_variant_pattern,
        sweep_workspace_variants,
        validate_custom_pattern,
    )

    project_id = _optional_str(args, "project_id")
    finding_id = _optional_str(args, "finding_id")
    custom_pattern = _optional_str(args, "pattern", max_len=256)
    target_project_ids = _optional_str_list(
        args, "target_project_ids", max_items=_MAX_VARIANT_SIBLING_PROJECTS
    )
    include_sibling_projects = _optional_bool(args, "include_sibling_projects", default=False)
    max_matches = _optional_int(args, "max_matches", default=50, minimum=1, maximum=100)

    if not finding_id and not custom_pattern:
        raise MCPError(INVALID_PARAMS, "Provide either 'finding_id' or 'pattern'.")
    if not finding_id and not project_id and not target_project_ids:
        raise MCPError(
            INVALID_PARAMS,
            "Provide 'project_id' or 'target_project_ids' when 'finding_id' is omitted.",
        )

    origin_project: Project | None = None
    origin_file_path: str | None = None
    origin_line_start: int | None = None
    origin_line_end: int | None = None

    if project_id is not None:
        origin_project = await _require_permission(
            db, project_id, current_user, ProjectPermission.VIEW
        )

    if finding_id is not None:
        row = (
            await db.execute(
                select(AgentFinding, AgentTask.project_id)
                .join(AgentTask, AgentTask.id == AgentFinding.task_id)
                .where(AgentFinding.id == finding_id)
            )
        ).first()
        if row is None:
            raise MCPError(NOT_FOUND, f"Finding not found: {finding_id}")
        finding, finding_project_id = row
        if origin_project is not None and finding_project_id != origin_project.id:
            raise MCPError(NOT_FOUND, f"Finding not found in project: {finding_id}")
        if origin_project is None:
            origin_project = await _require_permission(
                db, finding_project_id, current_user, ProjectPermission.VIEW
            )
        try:
            pattern_used, is_ast_grep = derive_variant_pattern(finding, custom_pattern)
        except ValueError as exc:
            raise MCPError(INVALID_PARAMS, str(exc)) from None
        origin_file_path = finding.file_path
        origin_line_start = finding.line_start
        origin_line_end = finding.line_end
    else:
        assert custom_pattern is not None
        try:
            pattern_used, is_ast_grep = validate_custom_pattern(custom_pattern)
        except ValueError as exc:
            raise MCPError(INVALID_PARAMS, str(exc)) from None

    target_projects: list[Project] = []
    seen_targets: set[str] = set()

    if target_project_ids is not None:
        for tid in target_project_ids:
            proj = await _require_permission(db, tid, current_user, ProjectPermission.VIEW)
            if proj.id not in seen_targets:
                seen_targets.add(proj.id)
                target_projects.append(proj)
    elif origin_project is not None:
        seen_targets.add(origin_project.id)
        target_projects.append(origin_project)

    if include_sibling_projects:
        sibling_filters = [
            accessible_projects_filter(current_user, scope="all"),
            Project.is_active.is_(True),
        ]
        if seen_targets:
            sibling_filters.append(Project.id.not_in(seen_targets))
        sibling_rows = (
            (
                await db.execute(
                    select(Project)
                    .where(*sibling_filters)
                    .order_by(Project.updated_at.desc(), Project.id.asc())
                    .limit(_MAX_VARIANT_SIBLING_PROJECTS)
                )
            )
            .scalars()
            .all()
        )
        for sibling in sibling_rows:
            try:
                verified, _ = await require_project_permission(
                    db, sibling.id, current_user, ProjectPermission.VIEW
                )
            except HTTPException:
                continue
            if verified.id not in seen_targets:
                seen_targets.add(verified.id)
                target_projects.append(verified)

    origin_project_id = origin_project.id if origin_project is not None else ""
    all_matches: list[dict[str, Any]] = []
    scanned_projects: list[str] = []
    skipped_projects: list[str] = []
    engine_used = "regex_index"

    for target in target_projects:
        async with _open_zip_workspace(target) as opened:
            if opened is None:
                skipped_projects.append(target.id)
                continue
            workspace_dir, roots = opened
            try:
                engine_name, raw_matches = await run_joined_in_thread(
                    sweep_workspace_variants,
                    workspace_dir,
                    pattern=pattern_used,
                    is_ast_grep_pattern=is_ast_grep,
                    project_id=target.id,
                    project_name=target.name,
                    origin_project_id=origin_project_id,
                    origin_file_path=origin_file_path,
                    origin_line_start=origin_line_start,
                    origin_line_end=origin_line_end,
                    max_matches=max_matches,
                )
            except Exception as exc:
                raise MCPError(
                    -32603,
                    sanitize_mcp_text(_strip_roots_text(f"Variant sweep failed: {exc}", roots)),
                ) from None
            scanned_projects.append(target.id)
            if engine_name == "ast_grep":
                engine_used = "ast_grep"
            for match in raw_matches:
                all_matches.append(
                    {
                        "project_id": match.project_id,
                        "project_name": match.project_name,
                        "file_path": _rel_path_from_roots(match.file_path, roots),
                        "line_start": match.line_start,
                        "line_end": match.line_end,
                        "snippet": _strip_roots_text(match.snippet, roots),
                        "score": match.score,
                    }
                )

    all_matches.sort(
        key=lambda item: (
            -float(item["score"]),
            item["project_id"] != origin_project_id,
            item["file_path"],
            int(item["line_start"]),
        )
    )
    capped = all_matches[:max_matches]

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "origin_project_id": origin_project_id or None,
        "finding_id": finding_id,
        "pattern_used": pattern_used,
        "engine": engine_used,
        "projects_scanned": scanned_projects,
        "projects_skipped": skipped_projects,
        "total_matches": len(all_matches),
        "returned": len(capped),
        "matches": capped,
    }


def _utf8_preview(raw_bytes: bytes, max_chars: int = _TEXT_PREVIEW_CHARS) -> str:
    sample = raw_bytes[: max_chars * 4 + 3]
    if len(raw_bytes) > len(sample):
        text = codecs.getincrementaldecoder("utf-8")(errors="replace").decode(
            sample, final=False
        )
    else:
        text = sample.decode("utf-8", errors="replace")
    return text[:max_chars]


async def _exec_shadowlens_export_report(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from urllib.parse import quote, unquote

    from app.api.v1.endpoints.agent_tasks import generate_audit_report

    task_id = _require_str(args, "task_id")
    fmt = _require_str(args, "format").lower()
    if fmt not in _VALID_EXPORT_FORMATS:
        raise MCPError(INVALID_PARAMS, f"Invalid export format: {fmt}")
    locale = _optional_str(args, "locale", max_len=16) or "zh-CN"
    if locale not in _VALID_EXPORT_LOCALES:
        raise MCPError(INVALID_PARAMS, f"Invalid locale: {locale}")
    include_base64 = _optional_bool(args, "include_base64", default=False)
    include_content = _optional_bool(args, "include_content", default=True)
    default_max_bytes = (
        _MAX_MCP_INLINE_BASE64_BYTES
        if fmt in _BINARY_EXPORT_FORMATS
        else _MAX_MCP_INLINE_TEXT_BYTES
    )
    max_bytes = _optional_int(
        args,
        "max_bytes",
        default=default_max_bytes,
        minimum=1,
        maximum=_MAX_MCP_INLINE_BASE64_BYTES,
    )

    try:
        exported = await generate_audit_report(
            task_id=task_id,
            format=fmt,  # type: ignore[arg-type]
            locale=locale,
            db=db,
            current_user=current_user,
        )
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    except OSError as exc:
        raise MCPError(
            -32603, sanitize_mcp_text(f"Export failed for format '{fmt}': {exc}")
        ) from None

    ext = _EXPORT_FORMAT_EXT[fmt]
    default_filename = f"shadowlens-report-{task_id[:8]}.{ext}"
    base: dict[str, Any] = {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "task_id": task_id,
        "format": fmt,
        "locale": locale,
    }

    if fmt == "json":
        raw_bytes = json.dumps(exported, ensure_ascii=False, default=str).encode("utf-8")
        content_type = "application/json"
        filename = default_filename
    else:
        headers = getattr(exported, "headers", {}) or {}
        content_type = str(
            getattr(exported, "media_type", None)
            or headers.get("content-type")
            or "application/octet-stream"
        )
        disposition = str(headers.get("content-disposition") or "")
        filename = default_filename
        utf8_marker = "filename*=UTF-8''"
        if utf8_marker in disposition:
            filename = unquote(disposition.split(utf8_marker, 1)[1].split(";", 1)[0].strip())
        else:
            match = _CONTENT_DISPOSITION_FILENAME_RE.search(disposition)
            if match:
                filename = match.group(1).strip()
        raw_body = getattr(exported, "body", b"")
        raw_bytes = raw_body if isinstance(raw_body, bytes) else bytes(raw_body)

    digest = hashlib.sha256(raw_bytes).hexdigest()
    download_path = (
        f"/api/v1/agent-tasks/{quote(task_id, safe='')}/export?format={fmt}&locale={locale}"
    )
    meta: dict[str, Any] = {
        **base,
        "content_type": content_type,
        "filename": filename,
        "size_bytes": len(raw_bytes),
        "sha256": digest,
        "download_path": download_path,
    }

    if fmt in _BINARY_EXPORT_FORMATS:
        meta["is_binary"] = True
        if include_content and include_base64 and len(raw_bytes) <= max_bytes:
            meta["content_base64"] = base64.b64encode(raw_bytes).decode("ascii")
            meta["truncated"] = False
        else:
            meta["base64_preview"] = base64.b64encode(
                raw_bytes[:_BINARY_PREVIEW_BYTES]
            ).decode("ascii")
            meta["truncated"] = True
        return meta

    meta["is_binary"] = False
    if not include_content or len(raw_bytes) > max_bytes:
        meta["content_preview"] = _utf8_preview(
            raw_bytes, max_chars=min(_TEXT_PREVIEW_CHARS, max_bytes)
        )
        meta["truncated"] = True
        return meta

    meta["content"] = exported if fmt == "json" else raw_bytes.decode("utf-8", errors="replace")
    meta["truncated"] = False
    return meta


async def _exec_shadowlens_instant_scan(args: dict[str, Any]) -> dict[str, Any]:
    from app.api.v1.endpoints.scan import (
        _resolve_instant_language,
        _run_deterministic_instant_analysis,
    )

    code = _require_str(args, "code", max_len=_MAX_INSTANT_CODE_LEN)
    language = _require_str(args, "language", max_len=32)
    audit_domain = (_optional_str(args, "audit_domain", max_len=16) or "security").lower()
    if audit_domain not in _VALID_INSTANT_DOMAINS:
        raise MCPError(INVALID_PARAMS, f"Invalid audit_domain: {audit_domain}")

    default_name, _ = _resolve_instant_language(language)
    raw_findings = await asyncio.to_thread(
        _run_deterministic_instant_analysis, code, language, audit_domain
    )

    findings: list[dict[str, Any]] = []
    by_domain: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for item in raw_findings:
        copied = dict(item)
        raw_path = str(copied.get("file_path") or "").replace("\\", "/")
        copied["file_path"] = PurePosixPath(raw_path).name if raw_path else default_name
        dom = str(copied.get("issue_domain") or "security")
        sev = normalize_severity(copied.get("severity"))
        by_domain[dom] = by_domain.get(dom, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        findings.append(copied)

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "language": language,
        "audit_domain": audit_domain,
        "llm_used": False,
        "total_findings": len(findings),
        "findings_by_domain": by_domain,
        "findings_by_severity": by_severity,
        "findings": findings,
    }


async def _exec_shadowlens_governance_overview(
    db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.api.v1.endpoints.governance import get_global_governance_overview

    overview = await get_global_governance_overview(db=db, current_user=current_user)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        **overview,
    }


async def _exec_shadowlens_get_verified_patches(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    task_id = _require_str(args, "task_id")
    task = await db.get(AgentTask, task_id)
    if task is None:
        raise MCPError(NOT_FOUND, f"Agent task not found: {task_id}")
    await _require_permission(db, task.project_id, current_user, ProjectPermission.VIEW)

    sev_rank = case(
        (func.lower(AgentFinding.severity) == "critical", 1),
        (func.lower(AgentFinding.severity) == "high", 2),
        (func.lower(AgentFinding.severity) == "medium", 3),
        (func.lower(AgentFinding.severity) == "low", 4),
        else_=5,
    )
    findings = (
        (
            await db.execute(
                select(AgentFinding)
                .where(
                    AgentFinding.task_id == task.id,
                    AgentFinding.critic_verdict.is_(None)
                    | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
                    AgentFinding.status.is_(None)
                    | AgentFinding.status.not_in(_EXCLUDED_AGENT_STATUSES),
                )
                .order_by(sev_rank, AgentFinding.created_at.desc(), AgentFinding.id.desc())
            )
        )
        .scalars()
        .all()
    )

    repo_stats = task.repo_stats if isinstance(task.repo_stats, dict) else {}
    raw_pv_map = repo_stats.get("patch_verification")
    pv_map = raw_pv_map if isinstance(raw_pv_map, dict) else {}

    patches: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    verified_count = 0

    for finding in findings:
        meta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
        vr = finding.verification_result if isinstance(finding.verification_result, dict) else {}
        candidate_id = str(meta.get("candidate_id") or "").strip() or None
        pv_entry = pv_map.get(finding.id)
        if not isinstance(pv_entry, dict) and candidate_id:
            pv_entry = pv_map.get(candidate_id)
        if not isinstance(pv_entry, dict):
            pv_entry = meta.get("patch_verification")
        if not isinstance(pv_entry, dict):
            pv_entry = vr.get("patch_verification")
        if not isinstance(pv_entry, dict):
            pv_entry = None

        raw_diff = finding.fix_code
        if (not isinstance(raw_diff, str) or not raw_diff.strip()) and pv_entry is not None:
            raw_diff = pv_entry.get("applied_diff")
        fix_diff = raw_diff if isinstance(raw_diff, str) and raw_diff.strip() else None

        if fix_diff is None and pv_entry is None:
            continue

        patch_status = (
            str(pv_entry.get("patch_status") or "unverified")
            if pv_entry is not None
            else "unverified"
        )
        status_counts[patch_status] = status_counts.get(patch_status, 0) + 1
        if patch_status == "patch_verified":
            verified_count += 1

        patches.append(
            {
                "finding_id": finding.id,
                "candidate_id": candidate_id,
                "title": finding.title,
                "severity": normalize_severity(finding.severity),
                "category": finding.vulnerability_type,
                "file_path": _safe_rel_path(finding.file_path),
                "line_start": finding.line_start,
                "line_end": finding.line_end,
                "status": finding.status,
                "fix_diff": fix_diff,
                "patch_status": patch_status,
                "patch_verification": pv_entry,
            }
        )

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "task_id": task.id,
        "project_id": task.project_id,
        "total_patches": len(patches),
        "verified_count": verified_count,
        "patch_verification_summary": status_counts,
        "patches": patches,
    }


async def _exec_shadowlens_reverse_slice(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    project = await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)
    raw_headers = args.get("headers")
    headers: dict[str, str] = {}
    if raw_headers is not None:
        if not isinstance(raw_headers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_headers.items()
        ):
            raise MCPError(INVALID_PARAMS, "Parameter 'headers' must be a string-to-string object.")
        headers = raw_headers
    req_payload = {
        "project_id": project_id,
        "request_id": _optional_str(args, "request_id", max_len=128) or "",
        "method": _optional_str(args, "method", max_len=16) or "GET",
        "path": _optional_str(args, "path", max_len=2048) or "/",
        "status_code": _optional_int(args, "status_code", default=0, minimum=0, maximum=599),
        "block_reason": _optional_str(args, "block_reason", max_len=500) or "",
        "waf_matched": _optional_bool(args, "waf_matched", default=False),
        "param_names": _optional_str_list(args, "param_names", max_items=64) or [],
        "headers": headers,
        "max_depth": _optional_int(args, "max_depth", default=6, minimum=1, maximum=16),
        "branch": _optional_str(args, "branch", max_len=255),
    }
    try:
        result = await compute_project_reverse_slice(
            db, project, current_user, req_payload, source="shadowlens_mcp"
        )
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    except ValueError as exc:
        raise MCPError(INVALID_PARAMS, str(exc)) from None
    return {"untrusted_data_notice": UNTRUSTED_DATA_NOTICE, **result}


async def _exec_shadowlens_diff_cone(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    raw_diff = args.get("unified_diff")
    if not isinstance(raw_diff, str) or not raw_diff.strip():
        raise MCPError(INVALID_PARAMS, "Parameter 'unified_diff' must be a non-empty string.")
    project = await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)
    req_payload = {
        "project_id": project_id,
        "unified_diff": raw_diff,
        "branch": _optional_str(args, "branch", max_len=255),
        "max_reverse_hops": _optional_int(
            args, "max_reverse_hops", default=8, minimum=0, maximum=32
        ),
        "max_forward_hops": _optional_int(
            args, "max_forward_hops", default=8, minimum=0, maximum=32
        ),
        "max_nodes": _optional_int(args, "max_nodes", default=2048, minimum=1, maximum=16384),
    }
    try:
        result = await compute_project_diff_cone(db, project, current_user, req_payload)
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    except ValueError as exc:
        raise MCPError(INVALID_PARAMS, str(exc)) from None
    return {"untrusted_data_notice": UNTRUSTED_DATA_NOTICE, **result}


async def _exec_shadowlens_get_call_graph(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    project_id = _require_str(args, "project_id")
    branch = _optional_str(args, "branch", max_len=255)
    max_symbols = _optional_int(args, "max_symbols", default=4000, minimum=1, maximum=20000)
    max_edges = _optional_int(args, "max_edges", default=12000, minimum=1, maximum=60000)
    project = await _require_permission(db, project_id, current_user, ProjectPermission.VIEW)
    try:
        result = await export_project_call_graph(
            db, project, current_user, branch=branch, max_symbols=max_symbols, max_edges=max_edges
        )
    except HTTPException as exc:
        raise _translate_http_error(exc) from None
    except ValueError as exc:
        raise MCPError(INVALID_PARAMS, str(exc)) from None
    return {"untrusted_data_notice": UNTRUSTED_DATA_NOTICE, **result}


async def _exec_shadowlens_compare_tasks(
    args: dict[str, Any], db: AsyncSession, current_user: User
) -> dict[str, Any]:
    from app.services.audit_engine.impact_cone import compare_findings_to_baseline

    task_id = _require_str(args, "task_id")
    baseline_task_id = _require_str(args, "baseline_task_id")

    task = await db.get(AgentTask, task_id)
    if task is None:
        raise MCPError(NOT_FOUND, f"Agent task not found: {task_id}")
    await _require_permission(db, task.project_id, current_user, ProjectPermission.VIEW)

    baseline_task = await db.get(AgentTask, baseline_task_id)
    if baseline_task is None or baseline_task.project_id != task.project_id:
        raise MCPError(NOT_FOUND, f"Baseline task not found in project: {baseline_task_id}")

    def _non_rejected_stmt(target_task_id: str):
        return select(AgentFinding).where(
            AgentFinding.task_id == target_task_id,
            AgentFinding.critic_verdict.is_(None)
            | (AgentFinding.critic_verdict != CriticVerdict.REJECTED_FP),
        )

    current_all = (await db.execute(_non_rejected_stmt(task.id))).scalars().all()
    baseline_all = (await db.execute(_non_rejected_stmt(baseline_task.id))).scalars().all()

    def _is_active(item: AgentFinding) -> bool:
        st = str(item.status or "").strip().lower()
        return st not in _EXCLUDED_AGENT_STATUSES

    current_active = [item for item in current_all if _is_active(item)]
    baseline_active = [item for item in baseline_all if _is_active(item)]

    task_diff = compute_task_diff(
        [_safe_normalize_agent(item) for item in baseline_active],
        [_safe_normalize_agent(item) for item in current_active],
        baseline_task_id=baseline_task.id,
        current_task_id=task.id,
    )

    def _to_lifecycle_dict(item: AgentFinding) -> dict[str, Any]:
        return {
            **_safe_normalize_agent(item),
            "status": item.status,
            "file_path": _safe_rel_path(item.file_path),
            "line_start": item.line_start,
            "code_snippet": redact_secrets(item.code_snippet or "") if item.code_snippet else "",
        }

    lifecycle = compare_findings_to_baseline(
        [_to_lifecycle_dict(item) for item in current_all],
        [_to_lifecycle_dict(item) for item in baseline_all],
    )

    repo_stats = task.repo_stats if isinstance(task.repo_stats, dict) else {}
    raw_pv_map = repo_stats.get("patch_verification")
    pv_map = raw_pv_map if isinstance(raw_pv_map, dict) else {}
    verified_patch_count = 0
    for finding in current_active:
        meta = finding.finding_metadata if isinstance(finding.finding_metadata, dict) else {}
        vr = finding.verification_result if isinstance(finding.verification_result, dict) else {}
        candidate_id = str(meta.get("candidate_id") or "").strip()
        pv_entry = pv_map.get(finding.id) or (pv_map.get(candidate_id) if candidate_id else None)
        if not isinstance(pv_entry, dict):
            pv_entry = meta.get("patch_verification")
        if not isinstance(pv_entry, dict):
            pv_entry = vr.get("patch_verification")
        if (
            isinstance(pv_entry, dict)
            and str(pv_entry.get("patch_status") or "").strip().lower() == "patch_verified"
        ):
            verified_patch_count += 1

    lc_summary = lifecycle.get("summary") or {}
    diff_summary = task_diff.get("summary") or {}
    reopened_count = int(lc_summary.get("regressed") or 0)
    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        "project_id": task.project_id,
        "task_id": task.id,
        "baseline_task_id": baseline_task.id,
        "summary": {
            "baseline_total": int(diff_summary.get("baseline_total") or 0),
            "current_total": int(diff_summary.get("current_total") or 0),
            "new_count": int(diff_summary.get("new_count") or 0),
            "fixed_count": int(diff_summary.get("fixed_count") or 0),
            "persisted_count": int(diff_summary.get("persistent_count") or 0),
            "reopened_count": reopened_count,
            "verified_patch_count": verified_patch_count,
        },
        "diff": task_diff,
        "lifecycle": lifecycle,
    }


async def _exec_shadowlens_prove_sanitizer_bypass(args: dict[str, Any]) -> dict[str, Any]:
    from app.services.audit_engine.symbolic_constraint_prover import (
        prove_code_path_constraints,
    )

    code = _require_str(args, "code", max_len=_MAX_SYMBOLIC_CODE_LEN)
    sink_kind = _require_str(args, "sink_kind", max_len=64).lower()
    if not _SYMBOLIC_SINK_KIND_RE.match(sink_kind):
        raise MCPError(INVALID_PARAMS, f"Invalid sink_kind format: {sink_kind}")

    language = (_optional_str(args, "language", max_len=32) or "python").lower()
    if language not in _VALID_SYMBOLIC_LANGUAGES:
        raise MCPError(INVALID_PARAMS, f"Unsupported language: {language}")

    var_name = _optional_str(args, "var_name", max_len=128)
    if var_name is not None and not _SYMBOLIC_VAR_NAME_RE.match(var_name):
        raise MCPError(INVALID_PARAMS, f"Invalid var_name identifier: {var_name}")

    timeout_ms = _optional_int(args, "timeout_ms", default=1500, minimum=100, maximum=5000)

    try:
        result = await asyncio.to_thread(
            prove_code_path_constraints,
            code,
            sink_kind,
            language=language,
            var_name=var_name,
            timeout_ms=timeout_ms,
        )
    except ValueError as exc:
        raise MCPError(INVALID_PARAMS, str(exc)) from None

    return {
        "untrusted_data_notice": UNTRUSTED_DATA_NOTICE,
        **result.to_dict(),
    }


async def execute_tool_payload(
    name: str,
    arguments: dict[str, Any] | None,
    db: AsyncSession,
    current_user: User,
) -> dict[str, Any]:
    """Execute one of the 20 allowlisted tools and return its sanitized dict payload."""
    if arguments is None:
        args: dict[str, Any] = {}
    elif isinstance(arguments, dict):
        args = arguments
    else:
        raise MCPError(INVALID_PARAMS, "Tool arguments must be a JSON object.")

    if name == "list_projects":
        payload = await _exec_list_projects(args, db, current_user)
    elif name == "get_project_findings":
        payload = await _exec_get_project_findings(args, db, current_user)
    elif name == "get_finding_evidence":
        payload = await _exec_get_finding_evidence(args, db, current_user)
    elif name == "get_route_matrix":
        payload = await _exec_get_route_matrix(args, db, current_user)
    elif name == "get_task_diff":
        payload = await _exec_get_task_diff(args, db, current_user)
    elif name == "get_engine_health":
        payload = await _exec_get_engine_health()
    elif name == "submit_finding_review":
        payload = await _exec_submit_finding_review(args, db, current_user)
    elif name == "shadowlens_project_map":
        payload = await _exec_shadowlens_project_map(args, db, current_user)
    elif name == "shadowlens_trace_call_chain":
        payload = await _exec_shadowlens_trace_call_chain(args, db, current_user)
    elif name == "shadowlens_reachable_sca":
        payload = await _exec_shadowlens_reachable_sca(args, db, current_user)
    elif name == "shadowlens_variant_sweep":
        payload = await _exec_shadowlens_variant_sweep(args, db, current_user)
    elif name == "shadowlens_export_report":
        payload = await _exec_shadowlens_export_report(args, db, current_user)
    elif name == "shadowlens_instant_scan":
        payload = await _exec_shadowlens_instant_scan(args)
    elif name == "shadowlens_governance_overview":
        payload = await _exec_shadowlens_governance_overview(db, current_user)
    elif name == "shadowlens_get_verified_patches":
        payload = await _exec_shadowlens_get_verified_patches(args, db, current_user)
    elif name == "shadowlens_reverse_slice":
        payload = await _exec_shadowlens_reverse_slice(args, db, current_user)
    elif name == "shadowlens_diff_cone":
        payload = await _exec_shadowlens_diff_cone(args, db, current_user)
    elif name == "shadowlens_get_call_graph":
        payload = await _exec_shadowlens_get_call_graph(args, db, current_user)
    elif name == "shadowlens_compare_tasks":
        payload = await _exec_shadowlens_compare_tasks(args, db, current_user)
    elif name == "shadowlens_prove_sanitizer_bypass":
        payload = await _exec_shadowlens_prove_sanitizer_bypass(args)
    else:
        raise MCPError(INVALID_PARAMS, f"Unknown tool: {name}")

    return sanitize_mcp_payload(payload)


async def call_tool(
    name: str,
    arguments: dict[str, Any] | None,
    db: AsyncSession,
    current_user: User,
) -> dict[str, Any]:
    """Execute a tool and wrap its sanitized payload into an MCP tools/call result."""
    payload = await execute_tool_payload(name, arguments, db, current_user)
    return build_tool_response(payload, already_sanitized=True)
