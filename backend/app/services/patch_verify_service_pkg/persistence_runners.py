"""Async database-backed runners for test-profile and dual-proof patch verification."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, cast

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.patch_verification import PatchVerificationRun, ProjectTestProfile
from app.models.user import User
from app.services.audit_engine.sandbox.analysis_cache import compute_source_tree_hash
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.audit_log_service import record_audit_event
from app.utils.redaction import redact_secrets

from . import _pvs_attr
from .constants_and_validators import (
    BUILTIN_TEST_PRESETS,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
    OUTCOME_NO_TEST_PROFILE,
    OUTCOME_PATCH_APPLIED_NO_TESTS,
    OUTCOME_TESTS_PASSED,
    OUTCOME_VERIFIED_FIX,
    validate_command_argv,
    validate_docker_image,
    validate_working_subdir,
)
from .container_runner import _execute_in_temp_workspace
from .dual_proof import run_dual_proof_verification


def _new_patch_verification_run(
    *,
    id: str,
    project_id: str,
    finding_kind: str | None,
    finding_id: str | None,
    task_id: str | None,
    profile_id: str | None,
    profile_name: str | None,
    actor_id: str | None,
    source_tree_hash: str | None,
    patch_sha256: str | None,
    outcome: str,
    exit_code: int | None,
    duration_ms: int,
    summary: str,
    stdout_excerpt: str,
    stderr_excerpt: str,
    verification_mode: str | None = None,
    poc_before_outcome: str | None = None,
    poc_after_outcome: str | None = None,
    poc_before_excerpt: str | None = None,
    poc_after_excerpt: str | None = None,
) -> PatchVerificationRun:
    """Instantiate PatchVerificationRun with explicit typed kwargs for legacy declarative Base."""
    ctor = cast(
        Callable[..., PatchVerificationRun],
        _pvs_attr("PatchVerificationRun", PatchVerificationRun),
    )
    kwargs: dict[str, Any] = {
        "id": id,
        "project_id": project_id,
        "finding_kind": finding_kind,
        "finding_id": finding_id,
        "task_id": task_id,
        "profile_id": profile_id,
        "profile_name": profile_name,
        "actor_id": actor_id,
        "source_tree_hash": source_tree_hash,
        "patch_sha256": patch_sha256,
        "outcome": outcome,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "summary": summary,
        "stdout_excerpt": stdout_excerpt,
        "stderr_excerpt": stderr_excerpt,
    }
    if verification_mode is not None:
        kwargs.update(
            verification_mode=verification_mode,
            poc_before_outcome=poc_before_outcome,
            poc_after_outcome=poc_after_outcome,
            poc_before_excerpt=poc_before_excerpt,
            poc_after_excerpt=poc_after_excerpt,
        )
    return ctor(**kwargs)


def _resolve_execution_spec(
    profile: ProjectTestProfile | None,
    preset: str | None,
) -> tuple[bool, str | None, str | None, list[str] | None, str, int, bool]:
    """Resolve (has_profile_or_preset, profile_name, image, argv, subdir, timeout, network_disabled)."""
    validate_subdir = _pvs_attr("validate_working_subdir", validate_working_subdir)
    validate_image = _pvs_attr("validate_docker_image", validate_docker_image)
    validate_argv = _pvs_attr("validate_command_argv", validate_command_argv)
    presets = _pvs_attr("BUILTIN_TEST_PRESETS", BUILTIN_TEST_PRESETS)

    raw_argv: list[Any] | None
    if profile is not None and profile.enabled:
        profile_command_argv = cast(Sequence[Any] | None, profile.command_argv)
        raw_argv = list(profile_command_argv) if profile_command_argv is not None else None
        subdir = validate_subdir(cast(str | None, profile.working_subdir))
        timeout_raw = cast(int | None, profile.timeout_seconds)
        timeout = max(
            MIN_TIMEOUT_SECONDS,
            min(MAX_TIMEOUT_SECONDS, int(timeout_raw or DEFAULT_TIMEOUT_SECONDS)),
        )
        # Always enforce network_disabled=True regardless of persisted profile flags.
        network_disabled = True
        profile_name = cast(str | None, profile.name)
        if not raw_argv:
            return True, profile_name, None, None, subdir, timeout, network_disabled
        image = validate_image(cast(str, profile.docker_image))
        argv = validate_argv(raw_argv)
        return True, profile_name, image, argv, subdir, timeout, network_disabled

    if preset is not None:
        preset_cfg = presets.get(preset)
        if preset_cfg is None:
            raise ValueError("Unknown test preset")
        raw_argv = (
            list(preset_cfg["command_argv"]) if preset_cfg.get("command_argv") is not None else None
        )
        if not raw_argv:
            return True, preset, None, None, ".", DEFAULT_TIMEOUT_SECONDS, True
        image = validate_image(preset_cfg["docker_image"])
        argv = validate_argv(raw_argv)
        return True, preset, image, argv, ".", DEFAULT_TIMEOUT_SECONDS, True

    return False, None, None, None, ".", DEFAULT_TIMEOUT_SECONDS, True


async def run_patch_verification(
    db: AsyncSession,
    *,
    project_id: str,
    workspace_dir: Path,
    patch_text: str,
    actor: User | None = None,
    profile: ProjectTestProfile | None = None,
    preset: str | None = None,
    finding_kind: str | None = None,
    finding_id: str | None = None,
    task_id: str | None = None,
    docker_client_factory: Callable[[], Any] | None = None,
    ip_address: str | None = None,
) -> PatchVerificationRun:
    """Verify a unified patch in an isolated copy and hardened Docker container, persisting the run."""
    resolve_spec = _pvs_attr("_resolve_execution_spec", _resolve_execution_spec)
    compute_hash = _pvs_attr("compute_source_tree_hash", compute_source_tree_hash)
    execute_ws = _pvs_attr("_execute_in_temp_workspace", _execute_in_temp_workspace)
    audit_log = _pvs_attr("record_audit_event", record_audit_event)
    client_factory = (
        docker_client_factory
        if docker_client_factory is not None
        else _pvs_attr("create_docker_client", create_docker_client)
    )

    (
        has_profile_or_preset,
        profile_name,
        docker_image,
        command_argv,
        working_subdir,
        timeout_seconds,
        network_disabled,
    ) = resolve_spec(profile, preset)

    source_root = Path(workspace_dir)
    source_tree_hash = await asyncio.to_thread(compute_hash, source_root)
    patch_sha256 = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()

    (
        outcome,
        exit_code,
        duration_ms,
        summary,
        stdout_excerpt,
        stderr_excerpt,
    ) = await asyncio.to_thread(
        execute_ws,
        project_id=project_id,
        source_root=source_root,
        patch_text=patch_text,
        docker_image=docker_image,
        command_argv=command_argv,
        working_subdir=working_subdir,
        timeout_seconds=timeout_seconds,
        network_disabled=network_disabled,
        has_profile_or_preset=has_profile_or_preset,
        docker_client_factory=client_factory,
    )

    run = _new_patch_verification_run(
        id=str(uuid.uuid4()),
        project_id=project_id,
        finding_kind=finding_kind,
        finding_id=finding_id,
        task_id=task_id,
        profile_id=cast(str | None, profile.id)
        if (profile is not None and profile.enabled)
        else None,
        profile_name=profile_name,
        actor_id=cast(str | None, actor.id) if actor is not None else None,
        source_tree_hash=source_tree_hash,
        patch_sha256=patch_sha256,
        outcome=outcome,
        exit_code=exit_code,
        duration_ms=duration_ms,
        summary=redact_secrets(summary)[:512],
        stdout_excerpt=stdout_excerpt,
        stderr_excerpt=stderr_excerpt,
    )
    db.add(run)
    await db.flush()

    audit_status = (
        "success"
        if outcome
        in {OUTCOME_TESTS_PASSED, OUTCOME_NO_TEST_PROFILE, OUTCOME_PATCH_APPLIED_NO_TESTS}
        else "failure"
    )
    await audit_log(
        db,
        action="patch.verify",
        resource_type="project",
        resource_id=project_id,
        actor=actor,
        status=audit_status,
        ip_address=ip_address,
        summary=f"Patch verification finished with outcome {outcome}",
        details={
            "run_id": run.id,
            "profile_id": run.profile_id,
            "profile_name": profile_name,
            "finding_kind": finding_kind,
            "finding_id": finding_id,
            "task_id": task_id,
            "source_tree_hash": source_tree_hash,
            "patch_sha256": patch_sha256,
            "outcome": outcome,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(run)
    return run


async def persist_dual_proof_verification(
    db: AsyncSession,
    *,
    project_id: str,
    workspace_dir: Path,
    patch_text: str,
    poc_script: str,
    poc_language: str = "python",
    actor: User | None = None,
    profile: ProjectTestProfile | None = None,
    preset: str | None = None,
    finding_kind: str | None = None,
    finding_id: str | None = None,
    task_id: str | None = None,
    docker_client_factory: Callable[[], Any] | None = None,
    ip_address: str | None = None,
) -> PatchVerificationRun:
    """Execute dual-proof verification in a worker thread, persist the run, and log an audit event."""
    presets = _pvs_attr("BUILTIN_TEST_PRESETS", BUILTIN_TEST_PRESETS)
    run_dp = _pvs_attr("run_dual_proof_verification", run_dual_proof_verification)
    audit_log = _pvs_attr("record_audit_event", record_audit_event)
    client_factory = (
        docker_client_factory
        if docker_client_factory is not None
        else _pvs_attr("create_docker_client", create_docker_client)
    )

    test_profile: dict[str, Any] | None = None
    profile_name: str | None = None
    timeout_seconds = DEFAULT_TIMEOUT_SECONDS
    if profile is not None and profile.enabled:
        profile_name = cast(str | None, profile.name)
        timeout_raw = cast(int | None, profile.timeout_seconds)
        timeout_seconds = int(timeout_raw or DEFAULT_TIMEOUT_SECONDS)
        profile_command_argv = cast(Sequence[Any] | None, profile.command_argv)
        test_profile = {
            "docker_image": cast(str, profile.docker_image),
            "command_argv": list(profile_command_argv) if profile_command_argv is not None else [],
            "working_subdir": cast(str | None, profile.working_subdir),
            "timeout_seconds": timeout_seconds,
            "network_disabled": True,
        }
    elif preset is not None:
        preset_cfg = presets.get(preset)
        if preset_cfg is None:
            raise ValueError("Unknown test preset")
        profile_name = preset
        test_profile = {
            "preset": preset,
            "docker_image": preset_cfg["docker_image"],
            "command_argv": list(preset_cfg["command_argv"]),
            "working_subdir": ".",
            "timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
            "network_disabled": True,
        }

    result = await asyncio.to_thread(
        run_dp,
        Path(workspace_dir),
        patch_text,
        poc_script,
        poc_language,
        test_profile=test_profile,
        timeout_seconds=timeout_seconds,
        docker_client_factory=client_factory,
    )

    run = _new_patch_verification_run(
        id=str(uuid.uuid4()),
        project_id=project_id,
        finding_kind=finding_kind,
        finding_id=finding_id,
        task_id=task_id,
        profile_id=cast(str | None, profile.id)
        if (profile is not None and profile.enabled)
        else None,
        profile_name=profile_name,
        actor_id=cast(str | None, actor.id) if actor is not None else None,
        source_tree_hash=result.source_tree_hash,
        patch_sha256=result.patch_sha256,
        verification_mode=result.verification_mode,
        poc_before_outcome=result.poc_before_outcome,
        poc_after_outcome=result.poc_after_outcome,
        poc_before_excerpt=result.poc_before_excerpt,
        poc_after_excerpt=result.poc_after_excerpt,
        outcome=result.outcome,
        exit_code=result.exit_code,
        duration_ms=result.duration_ms,
        summary=redact_secrets(result.summary)[:512],
        stdout_excerpt=result.stdout_excerpt,
        stderr_excerpt=result.stderr_excerpt,
    )
    db.add(run)
    await db.flush()

    await audit_log(
        db,
        action="patch.verify_dual_proof",
        resource_type="project",
        resource_id=project_id,
        actor=actor,
        status="success" if result.outcome == OUTCOME_VERIFIED_FIX else "failure",
        ip_address=ip_address,
        summary=f"Dual-proof verification finished with outcome {result.outcome}",
        details={
            "run_id": run.id,
            "profile_id": run.profile_id,
            "profile_name": profile_name,
            "finding_kind": finding_kind,
            "finding_id": finding_id,
            "task_id": task_id,
            "poc_language": poc_language,
            "poc_before_outcome": result.poc_before_outcome,
            "poc_after_outcome": result.poc_after_outcome,
            "source_tree_hash": result.source_tree_hash,
            "patch_sha256": result.patch_sha256,
            "outcome": result.outcome,
            "exit_code": result.exit_code,
            "duration_ms": result.duration_ms,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(run)
    return run
