"""ShadowLens developer CLI facade (audit, diff, sarif, pr-review, pr-audit, export, instant, governance, patches, doctor, mcp-serve).

Thin backward-compatible facade re-exporting all public and private symbols from
:mod:`app.cli.commands`.
"""

from __future__ import annotations

import subprocess as subprocess
import sys
from collections.abc import Callable
from typing import Any

from app.cli.commands import _cli_attr as _cli_attr
from app.cli.commands.constants import (
    _BINARY_EXPORT_FORMATS as _BINARY_EXPORT_FORMATS,
)
from app.cli.commands.constants import (
    _EXCLUDED_AGENT_STATUSES as _EXCLUDED_AGENT_STATUSES,
)
from app.cli.commands.constants import (
    _EXT_TO_LANGUAGE as _EXT_TO_LANGUAGE,
)
from app.cli.commands.constants import (
    _GIT_REF_RE as _GIT_REF_RE,
)
from app.cli.commands.constants import (
    _LEVEL_TO_SEVERITY as _LEVEL_TO_SEVERITY,
)
from app.cli.commands.constants import (
    _SUCCESS_TASK_STATUSES as _SUCCESS_TASK_STATUSES,
)
from app.cli.commands.constants import (
    _SUPPRESSED_STATUSES as _SUPPRESSED_STATUSES,
)
from app.cli.commands.constants import (
    _TERMINAL_TASK_STATUSES as _TERMINAL_TASK_STATUSES,
)
from app.cli.commands.constants import (
    VALID_AUDIT_DOMAINS as VALID_AUDIT_DOMAINS,
)
from app.cli.commands.constants import (
    VALID_EXPORT_FORMATS as VALID_EXPORT_FORMATS,
)
from app.cli.commands.constants import (
    VALID_SEVERITIES as VALID_SEVERITIES,
)
from app.cli.commands.diff_gate import (
    _run_compare as _run_compare,
)
from app.cli.commands.diff_gate import (
    _run_diff as _run_diff,
)
from app.cli.commands.diff_gate import (
    _run_sarif as _run_sarif,
)
from app.cli.commands.dispatch import main as main
from app.cli.commands.export_commands import (
    _run_export as _run_export,
)
from app.cli.commands.export_commands import (
    _run_export_ide_diagnostics as _run_export_ide_diagnostics,
)
from app.cli.commands.export_commands import (
    _run_export_patch as _run_export_patch,
)
from app.cli.commands.export_commands import (
    _run_export_sarif as _run_export_sarif,
)
from app.cli.commands.export_commands import (
    _run_patches as _run_patches,
)
from app.cli.commands.findings_gate import (
    _escape_md_cell as _escape_md_cell,
)
from app.cli.commands.findings_gate import (
    _extract_compare_findings as _extract_compare_findings,
)
from app.cli.commands.findings_gate import (
    _extract_diff_findings as _extract_diff_findings,
)
from app.cli.commands.findings_gate import (
    _extract_sarif_findings as _extract_sarif_findings,
)
from app.cli.commands.findings_gate import (
    _is_sarif_suppressed as _is_sarif_suppressed,
)
from app.cli.commands.findings_gate import (
    _load_pr_findings_json as _load_pr_findings_json,
)
from app.cli.commands.findings_gate import (
    _parse_fail_on as _parse_fail_on,
)
from app.cli.commands.findings_gate import (
    _render_gate_markdown as _render_gate_markdown,
)
from app.cli.commands.http_io import (
    _api_v1_prefix as _api_v1_prefix,
)
from app.cli.commands.http_io import (
    _as_dict as _as_dict,
)
from app.cli.commands.http_io import (
    _as_list as _as_list,
)
from app.cli.commands.http_io import (
    _attach_patch_verification as _attach_patch_verification,
)
from app.cli.commands.http_io import (
    _CliParser as _CliParser,
)
from app.cli.commands.http_io import (
    _fetch_task_and_findings as _fetch_task_and_findings,
)
from app.cli.commands.http_io import (
    _infer_language as _infer_language,
)
from app.cli.commands.http_io import (
    _make_client as _make_client,
)
from app.cli.commands.http_io import (
    _mcp_endpoint_url as _mcp_endpoint_url,
)
from app.cli.commands.http_io import (
    _request_bytes as _request_bytes,
)
from app.cli.commands.http_io import (
    _request_json as _request_json,
)
from app.cli.commands.http_io import (
    _resolve_base_url as _resolve_base_url,
)
from app.cli.commands.http_io import (
    _resolve_token as _resolve_token,
)
from app.cli.commands.http_io import (
    _safe_url_for_log as _safe_url_for_log,
)
from app.cli.commands.http_io import (
    _scrub as _scrub,
)
from app.cli.commands.http_io import (
    _write_output_file as _write_output_file,
)
from app.cli.commands.ops_commands import (
    _run_benchmark as _run_benchmark,
)
from app.cli.commands.ops_commands import (
    _run_doctor as _run_doctor,
)
from app.cli.commands.ops_commands import (
    _run_governance as _run_governance,
)
from app.cli.commands.ops_commands import (
    _run_mcp_serve as _run_mcp_serve,
)
from app.cli.commands.parser import _build_parser as _build_parser
from app.cli.commands.pr_commands import (
    _collect_git_changed_files as _collect_git_changed_files,
)
from app.cli.commands.pr_commands import (
    _run_pr_audit as _run_pr_audit,
)
from app.cli.commands.pr_commands import (
    _run_pr_review as _run_pr_review,
)
from app.cli.commands.pr_commands import (
    _validate_git_ref as _validate_git_ref,
)
from app.cli.commands.scan_audit import (
    _run_audit as _run_audit,
)
from app.cli.commands.scan_audit import (
    _run_instant as _run_instant,
)
from app.cli.commands.scan_audit import (
    _run_scan as _run_scan,
)
from app.mcp.protocol import (
    sanitize_mcp_payload as sanitize_mcp_payload,
)
from app.mcp.protocol import (
    sanitize_mcp_text as sanitize_mcp_text,
)
from app.mcp.stdio_server import (
    DEFAULT_API_URL as DEFAULT_API_URL,
)
from app.mcp.stdio_server import (
    run_stdio_server as run_stdio_server,
)
from app.services.audit_engine.sandbox import (
    cleanup_managed_sandboxes as cleanup_managed_sandboxes,
)
from app.services.ide_diagnostics_exporter import (
    export_ide_diagnostics as export_ide_diagnostics,
)
from app.services.pr_audit_renderer import (
    build_pr_annotations as build_pr_annotations,
)
from app.services.pr_audit_renderer import (
    evaluate_pr_gate as evaluate_pr_gate,
)
from app.services.pr_audit_renderer import (
    render_pr_markdown as render_pr_markdown,
)
from app.services.sarif_export import (
    export_task_sarif as export_task_sarif,
)

collect_runtime_health: Callable[[], dict[str, Any]] | None = None

__all__ = [
    "DEFAULT_API_URL",
    "VALID_AUDIT_DOMAINS",
    "VALID_EXPORT_FORMATS",
    "VALID_SEVERITIES",
    "_BINARY_EXPORT_FORMATS",
    "_CliParser",
    "_EXCLUDED_AGENT_STATUSES",
    "_EXT_TO_LANGUAGE",
    "_GIT_REF_RE",
    "_LEVEL_TO_SEVERITY",
    "_SUCCESS_TASK_STATUSES",
    "_SUPPRESSED_STATUSES",
    "_TERMINAL_TASK_STATUSES",
    "_api_v1_prefix",
    "_as_dict",
    "_as_list",
    "_attach_patch_verification",
    "_build_parser",
    "_cli_attr",
    "_collect_git_changed_files",
    "_escape_md_cell",
    "_extract_compare_findings",
    "_extract_diff_findings",
    "_extract_sarif_findings",
    "_fetch_task_and_findings",
    "_infer_language",
    "_is_sarif_suppressed",
    "_load_pr_findings_json",
    "_make_client",
    "_mcp_endpoint_url",
    "_parse_fail_on",
    "_render_gate_markdown",
    "_request_bytes",
    "_request_json",
    "_resolve_base_url",
    "_resolve_token",
    "_run_audit",
    "_run_benchmark",
    "_run_compare",
    "_run_diff",
    "_run_doctor",
    "_run_export",
    "_run_export_ide_diagnostics",
    "_run_export_patch",
    "_run_export_sarif",
    "_run_governance",
    "_run_instant",
    "_run_mcp_serve",
    "_run_patches",
    "_run_pr_audit",
    "_run_pr_review",
    "_run_scan",
    "_run_sarif",
    "_safe_url_for_log",
    "_scrub",
    "_validate_git_ref",
    "_write_output_file",
    "build_pr_annotations",
    "cleanup_managed_sandboxes",
    "collect_runtime_health",
    "evaluate_pr_gate",
    "export_ide_diagnostics",
    "export_task_sarif",
    "main",
    "render_pr_markdown",
    "run_stdio_server",
    "sanitize_mcp_payload",
    "sanitize_mcp_text",
    "subprocess",
]

if __name__ == "__main__":
    sys.exit(main())
