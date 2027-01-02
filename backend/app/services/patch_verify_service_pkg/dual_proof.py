"""Four-phase PoC + patch dual-proof verification inside isolated Docker sandboxes."""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.services.audit_engine.sandbox.analysis_cache import compute_source_tree_hash
from app.services.audit_engine.sandbox.client import create_docker_client
from app.utils.redaction import redact_secrets

from . import _pvs_attr
from .constants_and_validators import (
    _BLOCKED_MARKER,
    _POC_RUNTIMES,
    _VULN_CONFIRMED_MARKER,
    BUILTIN_TEST_PRESETS,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_PATCH_BYTES,
    MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
    OUTCOME_FIX_INCOMPLETE,
    OUTCOME_PATCH_NOT_APPLICABLE,
    OUTCOME_POC_NOT_REPRODUCED,
    OUTCOME_REGRESSION_DETECTED,
    OUTCOME_SANDBOX_UNAVAILABLE,
    OUTCOME_TIMED_OUT,
    OUTCOME_VERIFIED_FIX,
    POC_AFTER_BLOCKED,
    POC_BEFORE_VULNERABLE,
    DualProofResult,
    validate_command_argv,
    validate_docker_image,
    validate_working_subdir,
)
from .container_runner import (
    _chmod_workspace_copy,
    _combine_excerpts,
    _copy_workspace,
    _run_isolated_container,
)
from .diff_engine import apply_unified_patch_strict


def _resolve_dual_proof_test_spec(
    test_profile: dict[str, Any] | None,
    default_timeout: int,
) -> tuple[str | None, list[str] | None, str, int]:
    """Validate optional unit-test profile for phase 4; network is always disabled."""
    if not test_profile:
        return None, None, ".", default_timeout
    presets = _pvs_attr("BUILTIN_TEST_PRESETS", BUILTIN_TEST_PRESETS)
    preset_key = test_profile.get("preset")
    preset_cfg = presets.get(preset_key) if preset_key else None
    if preset_key and preset_cfg is None:
        raise ValueError("Unknown test preset")

    raw_argv = test_profile.get("command_argv")
    if raw_argv is None and preset_cfg is not None:
        raw_argv = list(preset_cfg["command_argv"])
    subdir = _pvs_attr("validate_working_subdir", validate_working_subdir)(
        test_profile.get("working_subdir")
    )
    raw_timeout = test_profile.get("timeout_seconds")
    timeout = max(
        MIN_TIMEOUT_SECONDS,
        min(MAX_TIMEOUT_SECONDS, int(raw_timeout if raw_timeout is not None else default_timeout)),
    )
    if not raw_argv:
        return None, None, subdir, timeout

    raw_image = test_profile.get("docker_image")
    if (raw_image is None or not str(raw_image).strip()) and preset_cfg is not None:
        raw_image = preset_cfg["docker_image"]
    image = _pvs_attr("validate_docker_image", validate_docker_image)(str(raw_image or ""))
    argv = _pvs_attr("validate_command_argv", validate_command_argv)(list(raw_argv))
    return image, argv, subdir, timeout


def run_dual_proof_verification(
    workspace_dir: Path,
    patch_text: str,
    poc_script: str,
    poc_language: str = "python",
    *,
    test_profile: dict[str, Any] | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    docker_image: str | None = None,
    docker_client_factory: Callable[[], Any] | None = None,
) -> DualProofResult:
    """Run four-phase PoC + patch dual-proof verification inside isolated Docker containers."""
    poc_runtimes = _pvs_attr("_POC_RUNTIMES", _POC_RUNTIMES)
    lang_key = (poc_language or "").strip().lower()
    runtime = poc_runtimes.get(lang_key)
    if runtime is None:
        raise ValueError(f"Unsupported PoC language: {poc_language}")
    if not isinstance(poc_script, str) or not poc_script.strip():
        raise ValueError("PoC script is empty")
    if len(poc_script.encode("utf-8")) > MAX_PATCH_BYTES:
        raise ValueError("PoC script exceeds maximum allowed size")

    validate_image = _pvs_attr("validate_docker_image", validate_docker_image)
    resolve_test_spec = _pvs_attr("_resolve_dual_proof_test_spec", _resolve_dual_proof_test_spec)
    compute_hash = _pvs_attr("compute_source_tree_hash", compute_source_tree_hash)
    copy_workspace = _pvs_attr("_copy_workspace", _copy_workspace)
    chmod_copy = _pvs_attr("_chmod_workspace_copy", _chmod_workspace_copy)
    apply_patch = _pvs_attr("apply_unified_patch_strict", apply_unified_patch_strict)
    run_container = _pvs_attr("_run_isolated_container", _run_isolated_container)
    combine_excerpts = _pvs_attr("_combine_excerpts", _combine_excerpts)
    client_factory = (
        docker_client_factory
        if docker_client_factory is not None
        else _pvs_attr("create_docker_client", create_docker_client)
    )

    default_image, poc_filename, poc_argv = runtime
    poc_image = validate_image(docker_image) if docker_image else default_image
    clamped_timeout = max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, int(timeout_seconds)))
    test_image, test_argv, test_subdir, test_timeout = resolve_test_spec(
        test_profile, clamped_timeout
    )

    source_root = Path(workspace_dir)
    source_tree_hash = compute_hash(source_root)
    patch_sha256 = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()
    started = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="shadowlens-dp-") as tmp_root:
        tmp_path = Path(tmp_root)
        poc_dir = tmp_path / "poc"
        poc_dir.mkdir(mode=0o755)
        poc_file = poc_dir / poc_filename
        poc_file.write_text(poc_script, encoding="utf-8")
        os.chmod(poc_dir, 0o755)
        os.chmod(poc_file, 0o644)

        # Phase 1: execute PoC against unmodified workspace copy.
        before_copy = tmp_path / "before"
        copy_workspace(source_root, before_copy)
        chmod_copy(before_copy)
        b_status, b_exit, _b_ms, b_msg, b_stdout, b_stderr = run_container(
            image=poc_image,
            command_argv=poc_argv,
            workspace_copy=before_copy,
            working_subdir=".",
            timeout_seconds=clamped_timeout,
            docker_client_factory=client_factory,
            purpose="dual-proof-before",
            poc_dir=poc_dir,
        )
        before_excerpt = combine_excerpts(b_stdout, b_stderr)
        if b_status != "ok":
            outcome = OUTCOME_TIMED_OUT if b_status == "timed_out" else OUTCOME_SANDBOX_UNAVAILABLE
            return DualProofResult(
                outcome=outcome,
                poc_before_excerpt=before_excerpt,
                exit_code=b_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary=redact_secrets(b_msg)[:512],
                stdout_excerpt=b_stdout,
                stderr_excerpt=b_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        before_combined = f"{b_stdout}\n{b_stderr}"
        before_reproduced = (_VULN_CONFIRMED_MARKER in before_combined) or (
            b_exit == 0 and _BLOCKED_MARKER not in before_combined
        )
        if not before_reproduced:
            return DualProofResult(
                outcome=OUTCOME_POC_NOT_REPRODUCED,
                poc_before_outcome=OUTCOME_POC_NOT_REPRODUCED,
                poc_before_excerpt=before_excerpt,
                exit_code=b_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary="PoC did not reproduce vulnerability on unmodified source",
                stdout_excerpt=b_stdout,
                stderr_excerpt=b_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        # Phase 2: strictly apply patch to a clean workspace copy.
        after_copy = tmp_path / "after"
        copy_workspace(source_root, after_copy)
        applied, patch_msg = apply_patch(after_copy, patch_text)
        if not applied:
            return DualProofResult(
                outcome=OUTCOME_PATCH_NOT_APPLICABLE,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_before_excerpt=before_excerpt,
                exit_code=None,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary=f"Patch could not be applied: {patch_msg}",
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        # Phase 3: run exact same PoC on patched copy.
        chmod_copy(after_copy)
        a_status, a_exit, _a_ms, a_msg, a_stdout, a_stderr = run_container(
            image=poc_image,
            command_argv=poc_argv,
            workspace_copy=after_copy,
            working_subdir=".",
            timeout_seconds=clamped_timeout,
            docker_client_factory=client_factory,
            purpose="dual-proof-after",
            poc_dir=poc_dir,
        )
        after_excerpt = combine_excerpts(a_stdout, a_stderr)
        if a_status != "ok":
            outcome = OUTCOME_TIMED_OUT if a_status == "timed_out" else OUTCOME_SANDBOX_UNAVAILABLE
            return DualProofResult(
                outcome=outcome,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_before_excerpt=before_excerpt,
                poc_after_excerpt=after_excerpt,
                exit_code=a_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary=redact_secrets(a_msg)[:512],
                stdout_excerpt=a_stdout,
                stderr_excerpt=a_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        after_combined = f"{a_stdout}\n{a_stderr}"
        after_blocked = (a_exit != 0) or (
            _BLOCKED_MARKER in after_combined and _VULN_CONFIRMED_MARKER not in after_combined
        )
        if not after_blocked:
            return DualProofResult(
                outcome=OUTCOME_FIX_INCOMPLETE,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_after_outcome=OUTCOME_FIX_INCOMPLETE,
                poc_before_excerpt=before_excerpt,
                poc_after_excerpt=after_excerpt,
                exit_code=a_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary="Patch applied, but PoC still succeeded on patched source",
                stdout_excerpt=a_stdout,
                stderr_excerpt=a_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        # Phase 4: run optional unit tests on a clean patched copy.
        if test_image and test_argv:
            test_copy = tmp_path / "tests"
            copy_workspace(source_root, test_copy)
            t_applied, t_patch_msg = apply_patch(test_copy, patch_text)
            if not t_applied:
                return DualProofResult(
                    outcome=OUTCOME_PATCH_NOT_APPLICABLE,
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    poc_before_excerpt=before_excerpt,
                    poc_after_excerpt=after_excerpt,
                    exit_code=None,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary=f"Patch could not be applied for tests: {t_patch_msg}",
                    source_tree_hash=source_tree_hash,
                    patch_sha256=patch_sha256,
                )
            chmod_copy(test_copy)
            t_status, t_exit, _t_ms, t_msg, t_stdout, t_stderr = run_container(
                image=test_image,
                command_argv=test_argv,
                workspace_copy=test_copy,
                working_subdir=test_subdir,
                timeout_seconds=test_timeout,
                docker_client_factory=client_factory,
                purpose="dual-proof-tests",
            )
            if t_status == "timed_out":
                return DualProofResult(
                    outcome=OUTCOME_TIMED_OUT,
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    poc_before_excerpt=before_excerpt,
                    poc_after_excerpt=after_excerpt,
                    exit_code=t_exit,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary=redact_secrets(t_msg)[:512],
                    stdout_excerpt=t_stdout,
                    stderr_excerpt=t_stderr,
                    source_tree_hash=source_tree_hash,
                    patch_sha256=patch_sha256,
                )
            if t_status == "unavailable":
                return DualProofResult(
                    outcome=OUTCOME_SANDBOX_UNAVAILABLE,
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    poc_before_excerpt=before_excerpt,
                    poc_after_excerpt=after_excerpt,
                    exit_code=t_exit,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary=redact_secrets(t_msg)[:512],
                    stdout_excerpt=t_stdout,
                    stderr_excerpt=t_stderr,
                    source_tree_hash=source_tree_hash,
                    patch_sha256=patch_sha256,
                )
            if t_status != "ok" or t_exit != 0:
                return DualProofResult(
                    outcome=OUTCOME_REGRESSION_DETECTED,
                    poc_before_outcome=POC_BEFORE_VULNERABLE,
                    poc_after_outcome=POC_AFTER_BLOCKED,
                    poc_before_excerpt=before_excerpt,
                    poc_after_excerpt=after_excerpt,
                    exit_code=t_exit,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    summary=redact_secrets(t_msg or f"PoC blocked, but test suite exited {t_exit}")[
                        :512
                    ],
                    stdout_excerpt=t_stdout,
                    stderr_excerpt=t_stderr,
                    source_tree_hash=source_tree_hash,
                    patch_sha256=patch_sha256,
                )
            return DualProofResult(
                outcome=OUTCOME_VERIFIED_FIX,
                poc_before_outcome=POC_BEFORE_VULNERABLE,
                poc_after_outcome=POC_AFTER_BLOCKED,
                poc_before_excerpt=before_excerpt,
                poc_after_excerpt=after_excerpt,
                exit_code=t_exit,
                duration_ms=int((time.monotonic() - started) * 1000),
                summary="PoC reproduced before patch, blocked after patch, and test suite passed",
                stdout_excerpt=t_stdout,
                stderr_excerpt=t_stderr,
                source_tree_hash=source_tree_hash,
                patch_sha256=patch_sha256,
            )

        return DualProofResult(
            outcome=OUTCOME_VERIFIED_FIX,
            poc_before_outcome=POC_BEFORE_VULNERABLE,
            poc_after_outcome=POC_AFTER_BLOCKED,
            poc_before_excerpt=before_excerpt,
            poc_after_excerpt=after_excerpt,
            exit_code=a_exit,
            duration_ms=int((time.monotonic() - started) * 1000),
            summary="PoC reproduced before patch and blocked after patch",
            stdout_excerpt=a_stdout,
            stderr_excerpt=a_stderr,
            source_tree_hash=source_tree_hash,
            patch_sha256=patch_sha256,
        )
