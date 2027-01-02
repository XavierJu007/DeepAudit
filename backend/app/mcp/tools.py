"""Read-mostly ShadowLens MCP tools facade (exact allowlist of 20 tools)."""

from __future__ import annotations

import shutil as shutil
import tempfile as tempfile

from app.core.permissions import (
    ProjectPermission as ProjectPermission,
)
from app.core.permissions import (
    require_project_permission as require_project_permission,
)
from app.mcp.protocol import (
    CONFLICT as CONFLICT,
)
from app.mcp.protocol import (
    INVALID_PARAMS as INVALID_PARAMS,
)
from app.mcp.protocol import (
    NOT_FOUND as NOT_FOUND,
)
from app.mcp.protocol import (
    PERMISSION_DENIED as PERMISSION_DENIED,
)
from app.mcp.protocol import (
    UNTRUSTED_DATA_NOTICE as UNTRUSTED_DATA_NOTICE,
)
from app.mcp.protocol import (
    MCPError as MCPError,
)
from app.mcp.protocol import (
    build_tool_response as build_tool_response,
)
from app.mcp.protocol import (
    sanitize_mcp_payload as sanitize_mcp_payload,
)
from app.mcp.protocol import (
    sanitize_mcp_text as sanitize_mcp_text,
)
from app.models.finding_review import FindingReview as FindingReview
from app.services.archive import ArchiveError as ArchiveError
from app.services.archive import extract_zip as extract_zip
from app.services.audit_log_service import record_audit_event as record_audit_event
from app.services.finding_diff import (
    compute_task_diff as compute_task_diff,
)
from app.services.finding_diff import (
    normalize_agent_finding as normalize_agent_finding,
)
from app.services.finding_diff import (
    normalize_audit_issue as normalize_audit_issue,
)
from app.services.finding_diff import (
    normalize_rel_path as normalize_rel_path,
)
from app.services.finding_diff import (
    normalize_severity as normalize_severity,
)
from app.services.nornelle_stream_hub import (
    nornelle_stream_hub as nornelle_stream_hub,
)
from app.services.nornelle_stream_hub import (
    publish_nornelle_event_sync_or_async as publish_nornelle_event_sync_or_async,
)
from app.services.nornelle_whitebox import (
    _PRESERVED_SOURCE_ROOTS as _PRESERVED_SOURCE_ROOTS,
)
from app.services.nornelle_whitebox import (
    compute_project_diff_cone as compute_project_diff_cone,
)
from app.services.nornelle_whitebox import (
    compute_project_reverse_slice as compute_project_reverse_slice,
)
from app.services.nornelle_whitebox import (
    export_project_call_graph as export_project_call_graph,
)
from app.services.runtime_doctor import collect_runtime_health as collect_runtime_health
from app.services.zip_storage import open_project_zip as open_project_zip
from app.utils.async_utils import (
    prepare_in_thread as prepare_in_thread,
)
from app.utils.async_utils import (
    run_joined_in_thread as run_joined_in_thread,
)
from app.utils.git_transport import validate_git_url as validate_git_url
from app.utils.redaction import redact_secrets as redact_secrets
from app.utils.repo_utils import repository_token as repository_token

from .tool_handlers import _mt_attr as _mt_attr
from .tool_handlers.call_graph_and_map import (
    _exec_shadowlens_diff_cone,
    _exec_shadowlens_get_call_graph,
    _exec_shadowlens_project_map,
    _exec_shadowlens_reverse_slice,
    _exec_shadowlens_trace_call_chain,
    _trace_call_chain_sync,
)
from .tool_handlers.common import (
    _anchor_snippet,
    _build_remediation_diff,
    _extract_url_secrets,
    _optional_bool,
    _optional_int,
    _optional_str,
    _optional_str_list,
    _require_permission,
    _require_str,
    _safe_normalize_agent,
    _safe_normalize_audit,
    _safe_rel_path,
    _strip_url_userinfo,
    _timestamp_key,
    _translate_http_error,
)
from .tool_handlers.core_queries import (
    _exec_get_engine_health,
    _exec_get_finding_evidence,
    _exec_get_project_findings,
    _exec_get_route_matrix,
    _exec_list_projects,
)
from .tool_handlers.dispatch import call_tool, execute_tool_payload
from .tool_handlers.reports_and_scans import (
    _exec_shadowlens_export_report,
    _exec_shadowlens_governance_overview,
    _exec_shadowlens_instant_scan,
    _exec_shadowlens_prove_sanitizer_bypass,
    _utf8_preview,
)
from .tool_handlers.sca_and_variants import (
    _exec_shadowlens_reachable_sca,
    _exec_shadowlens_variant_sweep,
    _live_reachable_sca_sync,
    _normalize_sca_entry,
)
from .tool_handlers.specs import (
    _AGENT_FINDING_STATUSES,
    _AUDIT_ISSUE_STATUSES,
    _BINARY_EXPORT_FORMATS,
    _BINARY_PREVIEW_BYTES,
    _CONTENT_DISPOSITION_FILENAME_RE,
    _EXCLUDED_AGENT_STATUSES,
    _EXPORT_FORMAT_EXT,
    _MAX_INSTANT_CODE_LEN,
    _MAX_MCP_INLINE_BASE64_BYTES,
    _MAX_MCP_INLINE_TEXT_BYTES,
    _MAX_SYMBOLIC_CODE_LEN,
    _MAX_VARIANT_SIBLING_PROJECTS,
    _REACHABILITY_RANK,
    _SEVERITY_RANK,
    _SYMBOLIC_SINK_KIND_RE,
    _SYMBOLIC_VAR_NAME_RE,
    _TEXT_PREVIEW_CHARS,
    _VALID_DIFF_KINDS,
    _VALID_EXPORT_FORMATS,
    _VALID_EXPORT_LOCALES,
    _VALID_FINDING_KINDS,
    _VALID_INSTANT_DOMAINS,
    _VALID_REACHABILITY_VALUES,
    _VALID_SYMBOLIC_LANGUAGES,
    _VALID_TRACE_DIRECTIONS,
    TOOL_SPECS,
    list_tool_specs,
)
from .tool_handlers.triage_and_diff import (
    _exec_get_task_diff,
    _exec_shadowlens_compare_tasks,
    _exec_shadowlens_get_verified_patches,
    _exec_submit_finding_review,
)
from .tool_handlers.workspace import (
    _extract_archive_file,
    _open_zip_workspace,
    _rel_path_from_roots,
    _resolve_project_and_v2_task,
    _root_variants,
    _strip_roots_recursive,
    _strip_roots_text,
    _unwrap_single_root,
    _validate_rel_filter_path,
)

__all__ = [
    "ArchiveError",
    "CONFLICT",
    "FindingReview",
    "INVALID_PARAMS",
    "MCPError",
    "NOT_FOUND",
    "PERMISSION_DENIED",
    "ProjectPermission",
    "TOOL_SPECS",
    "UNTRUSTED_DATA_NOTICE",
    "_AGENT_FINDING_STATUSES",
    "_AUDIT_ISSUE_STATUSES",
    "_BINARY_EXPORT_FORMATS",
    "_BINARY_PREVIEW_BYTES",
    "_CONTENT_DISPOSITION_FILENAME_RE",
    "_EXCLUDED_AGENT_STATUSES",
    "_EXPORT_FORMAT_EXT",
    "_MAX_INSTANT_CODE_LEN",
    "_MAX_MCP_INLINE_BASE64_BYTES",
    "_MAX_MCP_INLINE_TEXT_BYTES",
    "_MAX_SYMBOLIC_CODE_LEN",
    "_MAX_VARIANT_SIBLING_PROJECTS",
    "_PRESERVED_SOURCE_ROOTS",
    "_REACHABILITY_RANK",
    "_SEVERITY_RANK",
    "_SYMBOLIC_SINK_KIND_RE",
    "_SYMBOLIC_VAR_NAME_RE",
    "_TEXT_PREVIEW_CHARS",
    "_VALID_DIFF_KINDS",
    "_VALID_EXPORT_FORMATS",
    "_VALID_EXPORT_LOCALES",
    "_VALID_FINDING_KINDS",
    "_VALID_INSTANT_DOMAINS",
    "_VALID_REACHABILITY_VALUES",
    "_VALID_SYMBOLIC_LANGUAGES",
    "_VALID_TRACE_DIRECTIONS",
    "_anchor_snippet",
    "_build_remediation_diff",
    "_exec_get_engine_health",
    "_exec_get_finding_evidence",
    "_exec_get_project_findings",
    "_exec_get_route_matrix",
    "_exec_get_task_diff",
    "_exec_list_projects",
    "_exec_shadowlens_compare_tasks",
    "_exec_shadowlens_diff_cone",
    "_exec_shadowlens_export_report",
    "_exec_shadowlens_get_call_graph",
    "_exec_shadowlens_get_verified_patches",
    "_exec_shadowlens_governance_overview",
    "_exec_shadowlens_instant_scan",
    "_exec_shadowlens_project_map",
    "_exec_shadowlens_prove_sanitizer_bypass",
    "_exec_shadowlens_reachable_sca",
    "_exec_shadowlens_reverse_slice",
    "_exec_shadowlens_trace_call_chain",
    "_exec_shadowlens_variant_sweep",
    "_exec_submit_finding_review",
    "_extract_archive_file",
    "_extract_url_secrets",
    "_live_reachable_sca_sync",
    "_mt_attr",
    "_normalize_sca_entry",
    "_open_zip_workspace",
    "_optional_bool",
    "_optional_int",
    "_optional_str",
    "_optional_str_list",
    "_rel_path_from_roots",
    "_require_permission",
    "_require_str",
    "_resolve_project_and_v2_task",
    "_root_variants",
    "_safe_normalize_agent",
    "_safe_normalize_audit",
    "_safe_rel_path",
    "_strip_roots_recursive",
    "_strip_roots_text",
    "_strip_url_userinfo",
    "_timestamp_key",
    "_trace_call_chain_sync",
    "_translate_http_error",
    "_unwrap_single_root",
    "_utf8_preview",
    "_validate_rel_filter_path",
    "build_tool_response",
    "call_tool",
    "collect_runtime_health",
    "compute_project_diff_cone",
    "compute_project_reverse_slice",
    "compute_task_diff",
    "execute_tool_payload",
    "export_project_call_graph",
    "extract_zip",
    "list_tool_specs",
    "normalize_agent_finding",
    "normalize_audit_issue",
    "normalize_rel_path",
    "normalize_severity",
    "nornelle_stream_hub",
    "open_project_zip",
    "prepare_in_thread",
    "publish_nornelle_event_sync_or_async",
    "record_audit_event",
    "redact_secrets",
    "repository_token",
    "require_project_permission",
    "run_joined_in_thread",
    "sanitize_mcp_payload",
    "sanitize_mcp_text",
    "shutil",
    "tempfile",
    "validate_git_url",
]
