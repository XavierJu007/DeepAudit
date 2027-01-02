"""Isolated patch verification service using strict unified diffs and hardened Docker runs.

Implementation lives in ``patch_verify_service_pkg/``; this module is a thin
backward-compatible facade re-exporting public APIs, internal helpers, and
monkeypatchable dependency hooks.
"""

from __future__ import annotations

from app.core.config import settings as settings
from app.models.patch_verification import PatchVerificationRun as PatchVerificationRun
from app.models.patch_verification import ProjectTestProfile as ProjectTestProfile
from app.models.user import User as User
from app.services.audit_engine.sandbox.analysis_cache import (
    compute_source_tree_hash as compute_source_tree_hash,
)
from app.services.audit_engine.sandbox.client import create_docker_client as create_docker_client
from app.services.audit_log_service import record_audit_event as record_audit_event
from app.utils.redaction import redact_secrets as redact_secrets

from .patch_verify_service_pkg import _pvs_attr as _pvs_attr
from .patch_verify_service_pkg.constants_and_validators import (
    _ALLOWED_SANDBOX_IMAGE_RES as _ALLOWED_SANDBOX_IMAGE_RES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _BENIGN_DIFF_METADATA as _BENIGN_DIFF_METADATA,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _BLOCKED_MARKER as _BLOCKED_MARKER,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _BUILTIN_ALLOWED_DOCKER_IMAGES as _BUILTIN_ALLOWED_DOCKER_IMAGES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _CANON_BARE_HUNK_RE as _CANON_BARE_HUNK_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _CANON_DIFF_FENCE_RE as _CANON_DIFF_FENCE_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _DOCKER_IMAGE_RE as _DOCKER_IMAGE_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _DRIVE_LETTER_RE as _DRIVE_LETTER_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _FORBIDDEN_EVAL_FLAGS as _FORBIDDEN_EVAL_FLAGS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _FORBIDDEN_EVAL_PREFIXES as _FORBIDDEN_EVAL_PREFIXES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _FORBIDDEN_PATCH_HEADERS as _FORBIDDEN_PATCH_HEADERS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _FORBIDDEN_SHELL_BASENAMES as _FORBIDDEN_SHELL_BASENAMES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _FORBIDDEN_SHELL_TOKENS as _FORBIDDEN_SHELL_TOKENS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _HUNK_HEADER_RE as _HUNK_HEADER_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _NODE_EXEC_RE as _NODE_EXEC_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _NODE_SHORT_EVAL_RE as _NODE_SHORT_EVAL_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _PATCH_VERIFY_MAX_FSIZE_BYTES as _PATCH_VERIFY_MAX_FSIZE_BYTES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _PATCH_VERIFY_MAX_NOFILE as _PATCH_VERIFY_MAX_NOFILE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _POC_RUNTIMES as _POC_RUNTIMES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _PY_EXEC_RE as _PY_EXEC_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _PY_SHORT_EVAL_RE as _PY_SHORT_EVAL_RE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _VULN_CONFIRMED_MARKER as _VULN_CONFIRMED_MARKER,
)
from .patch_verify_service_pkg.constants_and_validators import (
    BUILTIN_TEST_PRESETS as BUILTIN_TEST_PRESETS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    DEFAULT_TIMEOUT_SECONDS as DEFAULT_TIMEOUT_SECONDS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    MAX_ARG_CHARS as MAX_ARG_CHARS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    MAX_ARGV_LEN as MAX_ARGV_LEN,
)
from .patch_verify_service_pkg.constants_and_validators import (
    MAX_LOG_BYTES as MAX_LOG_BYTES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    MAX_PATCH_BYTES as MAX_PATCH_BYTES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    MAX_RAW_LOG_READ_BYTES as MAX_RAW_LOG_READ_BYTES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    MAX_TIMEOUT_SECONDS as MAX_TIMEOUT_SECONDS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    MIN_TIMEOUT_SECONDS as MIN_TIMEOUT_SECONDS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_FIX_INCOMPLETE as OUTCOME_FIX_INCOMPLETE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_NO_TEST_PROFILE as OUTCOME_NO_TEST_PROFILE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_PATCH_APPLIED_NO_TESTS as OUTCOME_PATCH_APPLIED_NO_TESTS,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_PATCH_NOT_APPLICABLE as OUTCOME_PATCH_NOT_APPLICABLE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_POC_NOT_REPRODUCED as OUTCOME_POC_NOT_REPRODUCED,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_REGRESSION_DETECTED as OUTCOME_REGRESSION_DETECTED,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_SANDBOX_UNAVAILABLE as OUTCOME_SANDBOX_UNAVAILABLE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_TESTS_PASSED as OUTCOME_TESTS_PASSED,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_TIMED_OUT as OUTCOME_TIMED_OUT,
)
from .patch_verify_service_pkg.constants_and_validators import (
    OUTCOME_VERIFIED_FIX as OUTCOME_VERIFIED_FIX,
)
from .patch_verify_service_pkg.constants_and_validators import (
    POC_AFTER_BLOCKED as POC_AFTER_BLOCKED,
)
from .patch_verify_service_pkg.constants_and_validators import (
    POC_BEFORE_VULNERABLE as POC_BEFORE_VULNERABLE,
)
from .patch_verify_service_pkg.constants_and_validators import (
    TRUNCATION_SUFFIX as TRUNCATION_SUFFIX,
)
from .patch_verify_service_pkg.constants_and_validators import (
    VALID_OUTCOMES as VALID_OUTCOMES,
)
from .patch_verify_service_pkg.constants_and_validators import (
    DualProofResult as DualProofResult,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _has_control_chars as _has_control_chars,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _is_allowed_docker_image as _is_allowed_docker_image,
)
from .patch_verify_service_pkg.constants_and_validators import (
    _sanitize_header_id as _sanitize_header_id,
)
from .patch_verify_service_pkg.constants_and_validators import (
    list_builtin_presets as list_builtin_presets,
)
from .patch_verify_service_pkg.constants_and_validators import (
    validate_command_argv as validate_command_argv,
)
from .patch_verify_service_pkg.constants_and_validators import (
    validate_docker_image as validate_docker_image,
)
from .patch_verify_service_pkg.constants_and_validators import (
    validate_working_subdir as validate_working_subdir,
)
from .patch_verify_service_pkg.container_runner import (
    _chmod_workspace_copy as _chmod_workspace_copy,
)
from .patch_verify_service_pkg.container_runner import (
    _combine_excerpts as _combine_excerpts,
)
from .patch_verify_service_pkg.container_runner import (
    _copy_workspace as _copy_workspace,
)
from .patch_verify_service_pkg.container_runner import (
    _execute_in_temp_workspace as _execute_in_temp_workspace,
)
from .patch_verify_service_pkg.container_runner import (
    _is_wait_timeout_error as _is_wait_timeout_error,
)
from .patch_verify_service_pkg.container_runner import (
    _remove_verification_container as _remove_verification_container,
)
from .patch_verify_service_pkg.container_runner import (
    _run_isolated_container as _run_isolated_container,
)
from .patch_verify_service_pkg.container_runner import (
    _safe_container_logs as _safe_container_logs,
)
from .patch_verify_service_pkg.container_runner import (
    _start_local_verification_container as _start_local_verification_container,
)
from .patch_verify_service_pkg.container_runner import (
    _truncate_and_redact_log as _truncate_and_redact_log,
)
from .patch_verify_service_pkg.container_runner import (
    _validate_extra_ro_volumes as _validate_extra_ro_volumes,
)
from .patch_verify_service_pkg.container_runner import (
    _verification_ulimits as _verification_ulimits,
)
from .patch_verify_service_pkg.container_runner import logger as logger
from .patch_verify_service_pkg.diff_engine import (
    _apply_hunks_to_lines as _apply_hunks_to_lines,
)
from .patch_verify_service_pkg.diff_engine import (
    _FilePatch as _FilePatch,
)
from .patch_verify_service_pkg.diff_engine import (
    _Hunk as _Hunk,
)
from .patch_verify_service_pkg.diff_engine import (
    _parse_unified_diff as _parse_unified_diff,
)
from .patch_verify_service_pkg.diff_engine import (
    _safe_resolve_under_root as _safe_resolve_under_root,
)
from .patch_verify_service_pkg.diff_engine import (
    _validate_patch_rel_path as _validate_patch_rel_path,
)
from .patch_verify_service_pkg.diff_engine import (
    apply_unified_patch_strict as apply_unified_patch_strict,
)
from .patch_verify_service_pkg.diff_engine import (
    build_unified_patch_bundle as build_unified_patch_bundle,
)
from .patch_verify_service_pkg.diff_engine import (
    canonicalize_unified_diff_hunks as canonicalize_unified_diff_hunks,
)
from .patch_verify_service_pkg.dual_proof import (
    _resolve_dual_proof_test_spec as _resolve_dual_proof_test_spec,
)
from .patch_verify_service_pkg.dual_proof import (
    run_dual_proof_verification as run_dual_proof_verification,
)
from .patch_verify_service_pkg.persistence_runners import (
    _new_patch_verification_run as _new_patch_verification_run,
)
from .patch_verify_service_pkg.persistence_runners import (
    _resolve_execution_spec as _resolve_execution_spec,
)
from .patch_verify_service_pkg.persistence_runners import (
    persist_dual_proof_verification as persist_dual_proof_verification,
)
from .patch_verify_service_pkg.persistence_runners import (
    run_patch_verification as run_patch_verification,
)

__all__ = [
    "BUILTIN_TEST_PRESETS",
    "DEFAULT_TIMEOUT_SECONDS",
    "DualProofResult",
    "MAX_ARGV_LEN",
    "MAX_ARG_CHARS",
    "MAX_LOG_BYTES",
    "MAX_PATCH_BYTES",
    "MAX_RAW_LOG_READ_BYTES",
    "MAX_TIMEOUT_SECONDS",
    "MIN_TIMEOUT_SECONDS",
    "OUTCOME_FIX_INCOMPLETE",
    "OUTCOME_NO_TEST_PROFILE",
    "OUTCOME_PATCH_APPLIED_NO_TESTS",
    "OUTCOME_PATCH_NOT_APPLICABLE",
    "OUTCOME_POC_NOT_REPRODUCED",
    "OUTCOME_REGRESSION_DETECTED",
    "OUTCOME_SANDBOX_UNAVAILABLE",
    "OUTCOME_TESTS_PASSED",
    "OUTCOME_TIMED_OUT",
    "OUTCOME_VERIFIED_FIX",
    "POC_AFTER_BLOCKED",
    "POC_BEFORE_VULNERABLE",
    "PatchVerificationRun",
    "ProjectTestProfile",
    "TRUNCATION_SUFFIX",
    "User",
    "VALID_OUTCOMES",
    "_ALLOWED_SANDBOX_IMAGE_RES",
    "_BENIGN_DIFF_METADATA",
    "_BLOCKED_MARKER",
    "_BUILTIN_ALLOWED_DOCKER_IMAGES",
    "_CANON_BARE_HUNK_RE",
    "_CANON_DIFF_FENCE_RE",
    "_DOCKER_IMAGE_RE",
    "_DRIVE_LETTER_RE",
    "_FORBIDDEN_EVAL_FLAGS",
    "_FORBIDDEN_EVAL_PREFIXES",
    "_FORBIDDEN_PATCH_HEADERS",
    "_FORBIDDEN_SHELL_BASENAMES",
    "_FORBIDDEN_SHELL_TOKENS",
    "_FilePatch",
    "_HUNK_HEADER_RE",
    "_Hunk",
    "_NODE_EXEC_RE",
    "_NODE_SHORT_EVAL_RE",
    "_PATCH_VERIFY_MAX_FSIZE_BYTES",
    "_PATCH_VERIFY_MAX_NOFILE",
    "_POC_RUNTIMES",
    "_PY_EXEC_RE",
    "_PY_SHORT_EVAL_RE",
    "_VULN_CONFIRMED_MARKER",
    "_apply_hunks_to_lines",
    "_chmod_workspace_copy",
    "_combine_excerpts",
    "_copy_workspace",
    "_execute_in_temp_workspace",
    "_has_control_chars",
    "_is_allowed_docker_image",
    "_is_wait_timeout_error",
    "_new_patch_verification_run",
    "_parse_unified_diff",
    "_pvs_attr",
    "_remove_verification_container",
    "_resolve_dual_proof_test_spec",
    "_resolve_execution_spec",
    "_run_isolated_container",
    "_safe_container_logs",
    "_safe_resolve_under_root",
    "_sanitize_header_id",
    "_start_local_verification_container",
    "_truncate_and_redact_log",
    "_validate_extra_ro_volumes",
    "_validate_patch_rel_path",
    "_verification_ulimits",
    "apply_unified_patch_strict",
    "build_unified_patch_bundle",
    "canonicalize_unified_diff_hunks",
    "compute_source_tree_hash",
    "create_docker_client",
    "list_builtin_presets",
    "logger",
    "persist_dual_proof_verification",
    "record_audit_event",
    "redact_secrets",
    "run_dual_proof_verification",
    "run_patch_verification",
    "settings",
    "validate_command_argv",
    "validate_docker_image",
    "validate_working_subdir",
]
