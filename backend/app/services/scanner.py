"""仓库扫描服务 - 支持 GitHub、GitLab、Gitea、Bitbucket 和 Gitblit 仓库扫描.

Implementation lives in ``scanner_pkg/``; this module is a thin backward-compatible
facade re-exporting public APIs, internal helpers, and monkeypatchable collaborator
bindings.
"""

from __future__ import annotations

import httpx

# isort: split
from app.core.config import settings
from app.core.permissions import ProjectPermission, user_has_project_permission_by_id
from app.models.audit import AuditIssue, AuditTask, source_position
from app.models.project import Project
from app.services.audit_engine.grounding import (
    RepoSymbolIndex,
    anchor_finding_in_memory,
    anchor_finding_to_disk,
    build_cross_file_context,
    build_cross_file_context_in_memory,
    ensure_remediation_and_diff,
    evaluate_balanced_fp_gate,
)
from app.services.audit_engine.recon_model import build_recon_model, format_recon_prompt_context
from app.services.audit_engine.runtime.gateway import estimate_usage_cost_usd
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    resolve_git_commit_sha,
    resolve_git_diff_scope,
)
from app.services.git_ssh_service import (
    CheckoutFile,
    GitSSHOperations,
    is_valid_branch_name,
    read_checkout_files,
    run_git_clone,
    run_git_remote,
    ssh_key_environment,
)
from app.services.llm.service import LLMService, OutputLimitError
from app.services.llm.types import FatalLLMError
from app.utils.async_utils import prepare_in_thread
from app.utils.file_extensions import (
    TEXT_EXTENSIONS,
    get_language_from_path,
    is_text_file,
)
from app.utils.git_transport import git_http_client, gitblit_http_remote, validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import (
    bitbucket_api_base,
    bitbucket_auth_header,
    parse_repository_url,
    repository_token,
    trusted_repository_origin,
)

from .scanner_pkg import _sc_attr
from .scanner_pkg.control_and_config import (
    _REAL_ASYNC_CLIENT,
    EXCLUDE_PATTERNS,
    MAX_CONSECUTIVE_FAILURES,
    MAX_LIST_PAGES,
    FileTooLargeError,
    ListingTruncatedError,
    ScanInputError,
    TaskControlManager,
    _accepts_kwarg,
    _merge_scan_config_json,
    _merge_usage,
    _normalize_counter_evidence,
    _read_local_file,
    _repo_issue_fields,
    _ScanCancelled,
    _ScanOneResult,
    _ScanTotals,
    _service_provenance,
    build_file_audit_prompt_with_recon,
    get_analysis_config,
    logger,
    record_scan_failure,
    scan_quality,
    should_exclude,
    task_control,
)
from .scanner_pkg.file_scan_runner import run_file_scan
from .scanner_pkg.issue_pipeline import (
    _process_issue_quality,
    _save_scan_file,
    analyze_scan_file,
)
from .scanner_pkg.provider_http import (
    _bitbucket_repository_api,
    _bitbucket_values,
    _check_bitbucket_api_url,
    bitbucket_api,
    fetch_all_pages,
    fetch_file_content,
    gitea_api,
    github_api,
    gitlab_api,
)
from .scanner_pkg.provider_repos import (
    get_bitbucket_branches,
    get_bitbucket_files,
    get_gitblit_branches,
    get_gitblit_files,
    get_gitea_branches,
    get_gitea_files,
    get_github_branches,
    get_github_files,
    get_gitlab_branches,
    get_gitlab_files,
)
from .scanner_pkg.repo_scan_task import scan_repo_task

__all__ = [
    "AuditIssue",
    "AuditTask",
    "CheckoutFile",
    "EXCLUDE_PATTERNS",
    "FatalLLMError",
    "FileTooLargeError",
    "GitSSHOperations",
    "LLMService",
    "ListingTruncatedError",
    "MAX_CONSECUTIVE_FAILURES",
    "MAX_LIST_PAGES",
    "OutputLimitError",
    "Project",
    "ProjectPermission",
    "RepoSymbolIndex",
    "ScanInputError",
    "TEXT_EXTENSIONS",
    "TaskControlManager",
    "_REAL_ASYNC_CLIENT",
    "_ScanCancelled",
    "_ScanOneResult",
    "_ScanTotals",
    "_accepts_kwarg",
    "_bitbucket_repository_api",
    "_bitbucket_values",
    "_check_bitbucket_api_url",
    "_merge_scan_config_json",
    "_merge_usage",
    "_normalize_counter_evidence",
    "_process_issue_quality",
    "_read_local_file",
    "_repo_issue_fields",
    "_save_scan_file",
    "_sc_attr",
    "_service_provenance",
    "analyze_scan_file",
    "anchor_finding_in_memory",
    "anchor_finding_to_disk",
    "bitbucket_api",
    "bitbucket_api_base",
    "bitbucket_auth_header",
    "build_cross_file_context",
    "build_cross_file_context_in_memory",
    "build_file_audit_prompt_with_recon",
    "build_recon_model",
    "cleanup_workspace",
    "ensure_remediation_and_diff",
    "estimate_usage_cost_usd",
    "evaluate_balanced_fp_gate",
    "fetch_all_pages",
    "fetch_file_content",
    "format_recon_prompt_context",
    "get_analysis_config",
    "get_bitbucket_branches",
    "get_bitbucket_files",
    "get_gitblit_branches",
    "get_gitblit_files",
    "get_gitea_branches",
    "get_gitea_files",
    "get_github_branches",
    "get_github_files",
    "get_gitlab_branches",
    "get_gitlab_files",
    "get_language_from_path",
    "git_http_client",
    "gitblit_http_remote",
    "gitea_api",
    "github_api",
    "gitlab_api",
    "httpx",
    "is_text_file",
    "is_valid_branch_name",
    "load_project_workspace",
    "logger",
    "parse_repository_url",
    "prepare_in_thread",
    "read_checkout_files",
    "record_scan_failure",
    "redact_secrets",
    "repository_token",
    "resolve_git_commit_sha",
    "resolve_git_diff_scope",
    "run_file_scan",
    "run_git_clone",
    "run_git_remote",
    "scan_quality",
    "scan_repo_task",
    "settings",
    "should_exclude",
    "source_position",
    "ssh_key_environment",
    "task_control",
    "trusted_repository_origin",
    "user_has_project_permission_by_id",
    "validate_git_url",
]
