"""MCP tool allowlist constants, JSON schemas, and specification listing."""

from __future__ import annotations

import re
from typing import Any, Literal

from app.models.agent_task import FindingStatus

from . import _mt_attr

TraceDirection = Literal["incoming", "outgoing", "both"]
ExportFormat = Literal["markdown", "json", "html", "slides", "csv", "pdf", "bundle"]

_VALID_FINDING_KINDS = ("agent_finding", "audit_issue")
_VALID_DIFF_KINDS = ("agent", "audit")
_VALID_TRACE_DIRECTIONS = ("incoming", "outgoing", "both")
_VALID_REACHABILITY_VALUES = ("reachable", "imported_only", "unreachable")
_REACHABILITY_RANK = {"reachable": 3, "imported_only": 2, "unreachable": 1}
_MAX_VARIANT_SIBLING_PROJECTS = 20
_VALID_EXPORT_FORMATS = ("markdown", "json", "html", "slides", "csv", "pdf", "bundle")
_EXPORT_FORMAT_MAP: dict[str, ExportFormat] = {
    "markdown": "markdown",
    "json": "json",
    "html": "html",
    "slides": "slides",
    "csv": "csv",
    "pdf": "pdf",
    "bundle": "bundle",
}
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
    specs = _mt_attr("TOOL_SPECS", TOOL_SPECS)
    return [dict(spec) for spec in specs]
