"""Automated patch verification for top live-confirmed findings.

Reuses the hardened patch validation, workspace permissioning, log redaction,
and isolated Docker execution primitives from ``app.services.patch_verification_service``
(``cap_drop=["ALL"]``, ``no-new-privileges:true``, ``network_mode="none"``,
``read_only=True``, bounded tmpfs, non-root uid 65534, strict path confinement,
and bounded timeouts).
"""

from __future__ import annotations

import ast as ast
import asyncio as asyncio
import concurrent.futures
import difflib as difflib
import errno as errno
import hashlib as hashlib
import inspect as inspect
import os as os
import py_compile as py_compile
import re as re
import shlex as shlex
import shutil as shutil
import stat as stat
import subprocess as subprocess
import sys as sys
import tempfile as tempfile
import time as time
import urllib.parse
from collections import Counter as Counter
from collections.abc import Callable as Callable
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from dataclasses import dataclass as dataclass
from pathlib import Path as Path
from pathlib import PurePosixPath as PurePosixPath
from typing import Any as Any

import docker.errors
import requests.exceptions

from app.services.audit_engine.sandbox.client import create_docker_client as create_docker_client
from app.services.patch_verification_service import _BENIGN_DIFF_METADATA as _BENIGN_DIFF_METADATA
from app.services.patch_verification_service import (
    _FORBIDDEN_PATCH_HEADERS as _FORBIDDEN_PATCH_HEADERS,
)
from app.services.patch_verification_service import _HUNK_HEADER_RE as _HUNK_HEADER_RE
from app.services.patch_verification_service import BUILTIN_TEST_PRESETS as BUILTIN_TEST_PRESETS
from app.services.patch_verification_service import MAX_PATCH_BYTES as MAX_PATCH_BYTES
from app.services.patch_verification_service import MAX_TIMEOUT_SECONDS as MAX_TIMEOUT_SECONDS
from app.services.patch_verification_service import MIN_TIMEOUT_SECONDS as MIN_TIMEOUT_SECONDS
from app.services.patch_verification_service import _chmod_workspace_copy as _chmod_workspace_copy
from app.services.patch_verification_service import _parse_unified_diff as _parse_unified_diff
from app.services.patch_verification_service import (
    _run_isolated_container as _run_isolated_container,
)
from app.services.patch_verification_service import (
    _safe_resolve_under_root as _safe_resolve_under_root,
)
from app.services.patch_verification_service import (
    _truncate_and_redact_log as _truncate_and_redact_log,
)
from app.services.patch_verification_service import (
    _validate_patch_rel_path as _validate_patch_rel_path,
)
from app.services.patch_verification_service import (
    canonicalize_unified_diff_hunks as canonicalize_unified_diff_hunks,
)
from app.services.patch_verification_service import validate_command_argv as validate_command_argv
from app.utils.redaction import redact_secrets as redact_secrets

from .patch_verify import _pv_attr as _pv_attr
from .patch_verify.diff_normalization import _AUTH_SCHEME_RE as _AUTH_SCHEME_RE
from .patch_verify.diff_normalization import _BARE_HUNK_HEADER_RE as _BARE_HUNK_HEADER_RE
from .patch_verify.diff_normalization import _COPY_EXCLUDED_DIRS as _COPY_EXCLUDED_DIRS
from .patch_verify.diff_normalization import _DEFAULT_MAX_COPY_BYTES as _DEFAULT_MAX_COPY_BYTES
from .patch_verify.diff_normalization import _DEFAULT_MAX_COPY_FILES as _DEFAULT_MAX_COPY_FILES
from .patch_verify.diff_normalization import _DIFF_FENCE_RE as _DIFF_FENCE_RE
from .patch_verify.diff_normalization import _EMBEDDED_DIFF_FENCE_RE as _EMBEDDED_DIFF_FENCE_RE
from .patch_verify.diff_normalization import _GO_BASE_MOUNT_PATH as _GO_BASE_MOUNT_PATH
from .patch_verify.diff_normalization import (
    _GO_OFFLINE_FAILURE_EXCLUDE_MARKERS as _GO_OFFLINE_FAILURE_EXCLUDE_MARKERS,
)
from .patch_verify.diff_normalization import (
    _GO_OFFLINE_UNAVAILABLE_MARKERS as _GO_OFFLINE_UNAVAILABLE_MARKERS,
)
from .patch_verify.diff_normalization import _LIVE_CONFIRMED_TIERS as _LIVE_CONFIRMED_TIERS
from .patch_verify.diff_normalization import _MAX_REPAIR_FILE_BYTES as _MAX_REPAIR_FILE_BYTES
from .patch_verify.diff_normalization import _MAX_REPAIR_FILES as _MAX_REPAIR_FILES
from .patch_verify.diff_normalization import _PREWARM_BASE_GO_VOLUME as _PREWARM_BASE_GO_VOLUME
from .patch_verify.diff_normalization import _PREWARM_BASE_LABEL_KEY as _PREWARM_BASE_LABEL_KEY
from .patch_verify.diff_normalization import _PY_MARKER_RE as _PY_MARKER_RE
from .patch_verify.diff_normalization import _ROLE_PICK_PATTERNS as _ROLE_PICK_PATTERNS
from .patch_verify.diff_normalization import _SCRIPT_FALLBACK_TIERS as _SCRIPT_FALLBACK_TIERS
from .patch_verify.diff_normalization import _SCRIPT_FENCE_RE as _SCRIPT_FENCE_RE
from .patch_verify.diff_normalization import _SCRIPT_SYNTAX_ERROR_RE as _SCRIPT_SYNTAX_ERROR_RE
from .patch_verify.diff_normalization import _SEVERITY_RANK as _SEVERITY_RANK
from .patch_verify.diff_normalization import _SHELL_START_RE as _SHELL_START_RE
from .patch_verify.diff_normalization import _TARGET_SEVERITIES as _TARGET_SEVERITIES
from .patch_verify.diff_normalization import _TIER_RANK as _TIER_RANK
from .patch_verify.diff_normalization import _UNAUTH_ROLE_RE as _UNAUTH_ROLE_RE
from .patch_verify.diff_normalization import PATCH_APPLY_ERROR as PATCH_APPLY_ERROR
from .patch_verify.diff_normalization import PATCH_FAILED as PATCH_FAILED
from .patch_verify.diff_normalization import PATCH_INCONCLUSIVE as PATCH_INCONCLUSIVE
from .patch_verify.diff_normalization import PATCH_SKIPPED as PATCH_SKIPPED
from .patch_verify.diff_normalization import PATCH_STILL_VULNERABLE as PATCH_STILL_VULNERABLE
from .patch_verify.diff_normalization import PATCH_TESTS_FAILED as PATCH_TESTS_FAILED
from .patch_verify.diff_normalization import PATCH_VERIFIED as PATCH_VERIFIED
from .patch_verify.diff_normalization import PatchVerificationOutcome as PatchVerificationOutcome
from .patch_verify.diff_normalization import (
    _all_removed_lines_match_uniquely as _all_removed_lines_match_uniquely,
)
from .patch_verify.diff_normalization import _anchor_hunk_lines as _anchor_hunk_lines
from .patch_verify.diff_normalization import _collect_session_secrets as _collect_session_secrets
from .patch_verify.diff_normalization import _copy_repo_bounded as _copy_repo_bounded
from .patch_verify.diff_normalization import (
    _find_go_prewarm_base_volume as _find_go_prewarm_base_volume,
)
from .patch_verify.diff_normalization import (
    _is_go_offline_module_unavailable as _is_go_offline_module_unavailable,
)
from .patch_verify.diff_normalization import _is_hunk_header_line as _is_hunk_header_line
from .patch_verify.diff_normalization import _looks_like_unified_diff as _looks_like_unified_diff
from .patch_verify.diff_normalization import _normalize_space_change as _normalize_space_change
from .patch_verify.diff_normalization import (
    _normalize_unified_diff_for_workspace as _normalize_unified_diff_for_workspace,
)
from .patch_verify.diff_normalization import _read_target_file_lines as _read_target_file_lines
from .patch_verify.diff_normalization import (
    _resolve_patch_session_auth as _resolve_patch_session_auth,
)
from .patch_verify.diff_normalization import _resolve_unified_fix_diff as _resolve_unified_fix_diff
from .patch_verify.diff_normalization import _run_awaitable_sync as _run_awaitable_sync
from .patch_verify.diff_normalization import _scrub_text_with_sessions as _scrub_text_with_sessions
from .patch_verify.diff_normalization import _strip_single_diff_fence as _strip_single_diff_fence
from .patch_verify.fuzzy_apply import _adjust_added_indent as _adjust_added_indent
from .patch_verify.fuzzy_apply import _find_subsequence_matches as _find_subsequence_matches
from .patch_verify.fuzzy_apply import _leading_ws as _leading_ws
from .patch_verify.fuzzy_apply import _match_and_apply_fuzzy_hunk as _match_and_apply_fuzzy_hunk
from .patch_verify.fuzzy_apply import _normalize_fuzzy_line as _normalize_fuzzy_line
from .patch_verify.fuzzy_apply import _parse_raw_diff_entries as _parse_raw_diff_entries
from .patch_verify.fuzzy_apply import _read_target_file_raw as _read_target_file_raw
from .patch_verify.fuzzy_apply import _removed_block_is_unique as _removed_block_is_unique
from .patch_verify.fuzzy_apply import _removed_runs_are_unique as _removed_runs_are_unique
from .patch_verify.fuzzy_apply import (
    _rewrite_hunk_lines_with_indent as _rewrite_hunk_lines_with_indent,
)
from .patch_verify.fuzzy_apply import _try_fuzzy_unified_diff_apply as _try_fuzzy_unified_diff_apply
from .patch_verify.llm_repair import _call_repair_llm_service as _call_repair_llm_service
from .patch_verify.llm_repair import _collect_repair_snippets as _collect_repair_snippets
from .patch_verify.llm_repair import _extract_clean_unified_diff as _extract_clean_unified_diff
from .patch_verify.llm_repair import _extract_llm_content as _extract_llm_content
from .patch_verify.llm_repair import _open_regular_file_no_follow as _open_regular_file_no_follow
from .patch_verify.llm_repair import _read_repair_target_files as _read_repair_target_files
from .patch_verify.llm_repair import repair_failed_patch_with_llm as repair_failed_patch_with_llm
from .patch_verify.llm_repair import repair_patch_diff_once as repair_patch_diff_once
from .patch_verify.runner import _BOUND_PORT_LITERAL_RE as _BOUND_PORT_LITERAL_RE
from .patch_verify.runner import _BOUND_PORT_VAR_RE as _BOUND_PORT_VAR_RE
from .patch_verify.runner import _HTTP_STATUS_LINE_RE as _HTTP_STATUS_LINE_RE
from .patch_verify.runner import _INPROCESS_APP_RE as _INPROCESS_APP_RE
from .patch_verify.runner import _INT_CONST_RE as _INT_CONST_RE
from .patch_verify.runner import _LOOPBACK_HTTP_PORT_RE as _LOOPBACK_HTTP_PORT_RE
from .patch_verify.runner import _NON_ASSERTING_MARKER_RE as _NON_ASSERTING_MARKER_RE
from .patch_verify.runner import _RED_BLUE_PATH as _RED_BLUE_PATH
from .patch_verify.runner import _RED_BLUE_SANDBOX_IMAGE as _RED_BLUE_SANDBOX_IMAGE
from .patch_verify.runner import _RED_BLUE_SANDBOX_PYTHON as _RED_BLUE_SANDBOX_PYTHON
from .patch_verify.runner import _SANDBOX_UNAVAILABLE_MSG as _SANDBOX_UNAVAILABLE_MSG
from .patch_verify.runner import _build_clean_applied_diff as _build_clean_applied_diff
from .patch_verify.runner import _build_exact_workspace_diff as _build_exact_workspace_diff
from .patch_verify.runner import (
    _build_loopback_bootstrap_script as _build_loopback_bootstrap_script,
)
from .patch_verify.runner import _check_patched_syntax as _check_patched_syntax
from .patch_verify.runner import _collect_modified_rel_paths as _collect_modified_rel_paths
from .patch_verify.runner import _detect_language_and_test_spec as _detect_language_and_test_spec
from .patch_verify.runner import _detect_loopback_port as _detect_loopback_port
from .patch_verify.runner import _exec_red_blue_script as _exec_red_blue_script
from .patch_verify.runner import _has_matching_files as _has_matching_files
from .patch_verify.runner import _has_node_tests as _has_node_tests
from .patch_verify.runner import _invoke_poc_runner as _invoke_poc_runner
from .patch_verify.runner import _is_non_retryable_patch_error as _is_non_retryable_patch_error
from .patch_verify.runner import _passes_git_apply_check as _passes_git_apply_check
from .patch_verify.runner import _prepare_poc_script as _prepare_poc_script
from .patch_verify.runner import (
    _resolve_red_blue_python_runtime as _resolve_red_blue_python_runtime,
)
from .patch_verify.runner import _resolve_red_blue_runtime as _resolve_red_blue_runtime
from .patch_verify.runner import _run_tests as _run_tests
from .patch_verify.runner import _script_is_non_asserting as _script_is_non_asserting
from .patch_verify.runner import _scrubbed_script_env as _scrubbed_script_env
from .patch_verify.runner import _validate_and_apply_git_patch as _validate_and_apply_git_patch
from .patch_verify.runner import auto_verify_top_patches as auto_verify_top_patches
from .patch_verify.runner import (
    verify_finding_patch_script_red_blue as verify_finding_patch_script_red_blue,
)
from .patch_verify.runner import verify_single_finding_patch as verify_single_finding_patch

__all__ = [
    "ast", "asyncio", "concurrent", "difflib", "errno", "hashlib", "inspect", "os",
    "py_compile", "re", "shlex", "shutil", "stat", "subprocess", "sys", "tempfile", "time",
    "urllib", "Counter", "Callable", "Mapping", "Sequence", "dataclass", "Path",
    "PurePosixPath", "Any", "docker", "requests", "create_docker_client",
    "_BENIGN_DIFF_METADATA", "_FORBIDDEN_PATCH_HEADERS", "_HUNK_HEADER_RE",
    "BUILTIN_TEST_PRESETS", "MAX_PATCH_BYTES", "MAX_TIMEOUT_SECONDS", "MIN_TIMEOUT_SECONDS",
    "_chmod_workspace_copy", "_parse_unified_diff", "_run_isolated_container",
    "_safe_resolve_under_root", "_truncate_and_redact_log", "_validate_patch_rel_path",
    "canonicalize_unified_diff_hunks", "validate_command_argv", "redact_secrets",
    "PATCH_VERIFIED", "PATCH_FAILED", "PATCH_APPLY_ERROR", "PATCH_TESTS_FAILED",
    "PATCH_STILL_VULNERABLE", "PATCH_INCONCLUSIVE", "PATCH_SKIPPED", "_LIVE_CONFIRMED_TIERS",
    "_SCRIPT_FALLBACK_TIERS", "_TARGET_SEVERITIES", "_SEVERITY_RANK", "_TIER_RANK",
    "_SCRIPT_FENCE_RE", "_SCRIPT_SYNTAX_ERROR_RE", "_SHELL_START_RE", "_PY_MARKER_RE",
    "_COPY_EXCLUDED_DIRS", "_DEFAULT_MAX_COPY_FILES", "_DEFAULT_MAX_COPY_BYTES",
    "_DIFF_FENCE_RE", "_EMBEDDED_DIFF_FENCE_RE", "_MAX_REPAIR_FILE_BYTES", "_MAX_REPAIR_FILES",
    "_AUTH_SCHEME_RE", "_UNAUTH_ROLE_RE", "_ROLE_PICK_PATTERNS", "_PREWARM_BASE_GO_VOLUME",
    "_PREWARM_BASE_LABEL_KEY", "_GO_BASE_MOUNT_PATH", "_GO_OFFLINE_FAILURE_EXCLUDE_MARKERS",
    "_GO_OFFLINE_UNAVAILABLE_MARKERS", "_find_go_prewarm_base_volume",
    "_is_go_offline_module_unavailable", "_strip_single_diff_fence", "_BARE_HUNK_HEADER_RE",
    "_is_hunk_header_line", "_looks_like_unified_diff", "_read_target_file_lines",
    "_normalize_space_change", "_anchor_hunk_lines", "_normalize_unified_diff_for_workspace",
    "_resolve_unified_fix_diff", "_collect_session_secrets", "_scrub_text_with_sessions",
    "_resolve_patch_session_auth", "PatchVerificationOutcome", "_copy_repo_bounded",
    "_all_removed_lines_match_uniquely", "_run_awaitable_sync", "_normalize_fuzzy_line",
    "_leading_ws", "_adjust_added_indent", "_find_subsequence_matches",
    "_parse_raw_diff_entries", "_read_target_file_raw", "_removed_block_is_unique",
    "_rewrite_hunk_lines_with_indent", "_removed_runs_are_unique",
    "_match_and_apply_fuzzy_hunk", "_try_fuzzy_unified_diff_apply", "_collect_repair_snippets",
    "_extract_llm_content", "_extract_clean_unified_diff", "_open_regular_file_no_follow",
    "_read_repair_target_files", "_call_repair_llm_service", "repair_failed_patch_with_llm",
    "repair_patch_diff_once", "_is_non_retryable_patch_error", "_validate_and_apply_git_patch",
    "_has_matching_files", "_detect_language_and_test_spec", "_has_node_tests",
    "_invoke_poc_runner", "_run_tests", "verify_single_finding_patch", "_prepare_poc_script",
    "_scrubbed_script_env", "_collect_modified_rel_paths", "_check_patched_syntax",
    "_SANDBOX_UNAVAILABLE_MSG", "_RED_BLUE_SANDBOX_IMAGE", "_RED_BLUE_SANDBOX_PYTHON",
    "_RED_BLUE_PATH", "_LOOPBACK_HTTP_PORT_RE", "_INPROCESS_APP_RE", "_INT_CONST_RE",
    "_BOUND_PORT_LITERAL_RE", "_BOUND_PORT_VAR_RE", "_HTTP_STATUS_LINE_RE",
    "_NON_ASSERTING_MARKER_RE", "_build_exact_workspace_diff", "_passes_git_apply_check",
    "_build_clean_applied_diff", "_script_is_non_asserting", "_detect_loopback_port",
    "_build_loopback_bootstrap_script", "_resolve_red_blue_runtime",
    "_resolve_red_blue_python_runtime", "_exec_red_blue_script",
    "verify_finding_patch_script_red_blue", "auto_verify_top_patches", "_pv_attr",
]
