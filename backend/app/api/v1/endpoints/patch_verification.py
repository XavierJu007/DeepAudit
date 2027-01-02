"""REST API for project test profiles and isolated patch verification runs."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
import uuid
import zipfile
from collections.abc import Awaitable, Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
)
from app.core.permissions import (
    ProjectPermission,
    is_system_admin,
    require_project_permission,
)
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask
from app.models.patch_verification import PatchVerificationRun, ProjectTestProfile
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import ArchiveError, extract_zip
from app.services.audit_engine.workspace_loader import cleanup_workspace, load_project_workspace
from app.services.audit_log_service import record_audit_event
from app.services.patch_verification_service import (
    BUILTIN_TEST_PRESETS,
    MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
    OUTCOME_VERIFIED_FIX,
    build_unified_patch_bundle,
    list_builtin_presets,
    persist_dual_proof_verification,
    run_patch_verification,
    validate_command_argv,
    validate_docker_image,
    validate_working_subdir,
)
from app.services.zip_storage import open_project_zip
from app.utils.async_utils import prepare_in_thread
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

router = APIRouter()


class TestPresetResponse(BaseModel):
    preset: str
    docker_image: str
    command_argv: list[str]
    description: str


class ProjectTestProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    name: str
    preset: str | None = None
    docker_image: str
    command_argv: list[str]
    working_subdir: str
    timeout_seconds: int
    network_disabled: bool
    enabled: bool
    created_by: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class TestProfilesListResponse(BaseModel):
    presets: list[TestPresetResponse]
    profiles: list[ProjectTestProfileResponse]


class TestProfileUpsertRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    preset: str | None = Field(default=None, max_length=64)
    docker_image: str | None = Field(default=None, max_length=255)
    command_argv: list[str] | None = None
    working_subdir: str | None = Field(default=".", max_length=256)
    timeout_seconds: int = Field(default=120, ge=MIN_TIMEOUT_SECONDS, le=MAX_TIMEOUT_SECONDS)
    network_disabled: bool = True
    enabled: bool = True


class DeleteProfileResponse(BaseModel):
    deleted: bool
    id: str


class VerifyPatchRequest(BaseModel):
    patch: str = Field(..., min_length=1, max_length=2_000_000)
    profile_id: str | None = Field(default=None, max_length=36)
    preset: str | None = Field(default=None, max_length=64)
    finding_kind: str | None = Field(default=None, max_length=32)
    finding_id: str | None = Field(default=None, max_length=36)
    task_id: str | None = Field(default=None, max_length=36)


class VerifyDualProofRequest(BaseModel):
    patch: str = Field(..., min_length=1, max_length=2_000_000)
    poc_script: str = Field(..., min_length=1, max_length=2_000_000)
    poc_language: str = Field(default="python", min_length=1, max_length=32)
    profile_id: str | None = Field(default=None, max_length=36)
    preset: str | None = Field(default=None, max_length=64)
    finding_kind: str | None = Field(default=None, max_length=32)
    finding_id: str | None = Field(default=None, max_length=36)
    task_id: str | None = Field(default=None, max_length=36)


class PatchVerificationRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    finding_kind: str | None = None
    finding_id: str | None = None
    task_id: str | None = None
    profile_id: str | None = None
    profile_name: str | None = None
    actor_id: str | None = None
    source_tree_hash: str | None = None
    patch_sha256: str | None = None
    verification_mode: str = "tests_only"
    poc_before_outcome: str | None = None
    poc_after_outcome: str | None = None
    poc_before_excerpt: str | None = None
    poc_after_excerpt: str | None = None
    outcome: str
    exit_code: int | None = None
    duration_ms: int
    summary: str
    stdout_excerpt: str | None = None
    stderr_excerpt: str | None = None
    created_at: datetime | None = None


def _unwrap_single_root(base_path: str) -> Path:
    items = os.listdir(base_path)
    real_items = [item for item in items if item not in {"__MACOSX", ".DS_Store"}]
    if ".git" not in items and len(real_items) == 1:
        single_item = os.path.join(base_path, real_items[0])
        if not os.path.islink(single_item) and os.path.isdir(single_item):
            return Path(single_item)
    return Path(base_path)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _extract_archive_file(
    archive_file: Any,
    dest_dir: str,
    *,
    cancel_check: Callable[[], bool] | None = None,
) -> Path:
    with zipfile.ZipFile(archive_file, "r") as zf:
        extract_zip(zf, dest_dir, cancel_check=cancel_check)
    return _unwrap_single_root(dest_dir)


@router.get("/{project_id}/test-profiles", response_model=TestProfilesListResponse)
async def list_project_test_profiles(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """List built-in test presets and configured profiles for a project."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目测试配置"
    )
    rows = (
        (
            await db.execute(
                select(ProjectTestProfile)
                .where(ProjectTestProfile.project_id == project_id)
                .order_by(ProjectTestProfile.name.asc())
            )
        )
        .scalars()
        .all()
    )
    return {
        "presets": list_builtin_presets(),
        "profiles": list(rows),
    }


@router.post("/{project_id}/test-profiles", response_model=ProjectTestProfileResponse)
async def upsert_project_test_profile(
    project_id: str,
    payload: TestProfileUpsertRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Create or update a project test profile by (project_id, name)."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.EDIT_PROJECT, detail="无权修改项目测试配置"
    )

    name = payload.name.strip()
    if not name or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise HTTPException(status_code=400, detail="测试配置名称无效")

    preset_cfg: dict[str, Any] | None = None
    if payload.preset is not None:
        preset_key = payload.preset.strip()
        if not preset_key or preset_key not in BUILTIN_TEST_PRESETS:
            raise HTTPException(status_code=400, detail="未知的测试预设")
        preset_cfg = BUILTIN_TEST_PRESETS[preset_key]
        resolved_preset: str | None = preset_key
    else:
        resolved_preset = None

    raw_image = payload.docker_image
    if (raw_image is None or not raw_image.strip()) and preset_cfg is not None:
        raw_image = preset_cfg["docker_image"]
    if not raw_image or not raw_image.strip():
        raise HTTPException(status_code=400, detail="必须提供 docker_image 或有效的 preset")

    try:
        docker_image = validate_docker_image(raw_image)
        if payload.command_argv is None and preset_cfg is not None:
            command_argv = validate_command_argv(list(preset_cfg["command_argv"]))
        elif payload.command_argv:
            command_argv = validate_command_argv(payload.command_argv)
        else:
            command_argv = []
        working_subdir = validate_working_subdir(payload.working_subdir)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=redact_secrets(str(exc))[:200]) from None

    existing = (
        await db.execute(
            select(ProjectTestProfile).where(
                ProjectTestProfile.project_id == project_id,
                ProjectTestProfile.name == name,
            )
        )
    ).scalar_one_or_none()

    if existing is not None:
        existing.preset = resolved_preset
        existing.docker_image = docker_image
        existing.command_argv = command_argv
        existing.working_subdir = working_subdir
        existing.timeout_seconds = payload.timeout_seconds
        existing.network_disabled = payload.network_disabled
        existing.enabled = payload.enabled
        profile = existing
    else:
        profile = ProjectTestProfile(
            id=str(uuid.uuid4()),
            project_id=project_id,
            name=name,
            preset=resolved_preset,
            docker_image=docker_image,
            command_argv=command_argv,
            working_subdir=working_subdir,
            timeout_seconds=payload.timeout_seconds,
            network_disabled=payload.network_disabled,
            enabled=payload.enabled,
            created_by=current_user.id,
        )
        db.add(profile)

    await db.flush()
    await record_audit_event(
        db,
        action="test_profile.upsert",
        resource_type="project_test_profile",
        resource_id=profile.id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Upserted test profile '{profile.name}' for project {project_id}",
        details={
            "project_id": project_id,
            "profile_id": profile.id,
            "name": profile.name,
            "preset": profile.preset,
            "docker_image": profile.docker_image,
            "working_subdir": profile.working_subdir,
            "timeout_seconds": profile.timeout_seconds,
            "network_disabled": profile.network_disabled,
            "enabled": profile.enabled,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(profile)
    return profile


@router.delete("/{project_id}/test-profiles/{profile_id}", response_model=DeleteProfileResponse)
async def delete_project_test_profile(
    project_id: str,
    profile_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Delete a configured project test profile."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.EDIT_PROJECT, detail="无权删除项目测试配置"
    )
    profile = (
        await db.execute(
            select(ProjectTestProfile).where(
                ProjectTestProfile.id == profile_id,
                ProjectTestProfile.project_id == project_id,
            )
        )
    ).scalar_one_or_none()
    if profile is None:
        raise HTTPException(status_code=404, detail="测试配置不存在")

    name = profile.name
    await db.delete(profile)
    await record_audit_event(
        db,
        action="test_profile.delete",
        resource_type="project_test_profile",
        resource_id=profile_id,
        actor=current_user,
        ip_address=_client_ip(request),
        summary=f"Deleted test profile '{name}' from project {project_id}",
        details={"project_id": project_id, "profile_id": profile_id, "name": name},
        commit=False,
    )
    await db.commit()
    return {"deleted": True, "id": profile_id}


async def _resolve_profile_and_preset(
    db: AsyncSession,
    project_id: str,
    profile_id: str | None,
    preset: str | None,
) -> ProjectTestProfile | None:
    profile: ProjectTestProfile | None = None
    if profile_id:
        profile = (
            await db.execute(
                select(ProjectTestProfile).where(
                    ProjectTestProfile.id == profile_id,
                    ProjectTestProfile.project_id == project_id,
                )
            )
        ).scalar_one_or_none()
        if profile is None:
            raise HTTPException(status_code=404, detail="测试配置不存在")
    if preset is not None and preset not in BUILTIN_TEST_PRESETS:
        raise HTTPException(status_code=400, detail="未知的测试预设")
    return profile


async def _run_with_project_workspace(
    db: AsyncSession,
    project: Any,
    current_user: User,
    runner: Callable[[Path], Awaitable[Any]],
) -> Any:
    if project.source_type == "zip":
        src_tmp = tempfile.mkdtemp(prefix="shadowlens-pv-src-")
        try:
            async with open_project_zip(project.id, project.owner_id) as archive:
                workspace_dir = await prepare_in_thread(_extract_archive_file, archive, src_tmp)
            try:
                return await runner(workspace_dir)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail=redact_secrets(str(exc))[:200]
                ) from None
        except HTTPException:
            raise
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="项目 ZIP 文件不存在") from None
        except (ArchiveError, zipfile.BadZipFile, ValueError) as exc:
            raise HTTPException(
                status_code=400,
                detail=f"ZIP 文件无效或包含不安全内容: {redact_secrets(str(exc))[:160]}",
            ) from None
        finally:
            await asyncio.to_thread(shutil.rmtree, src_tmp, True)

    if project.source_type == "repository" and project.repository_url:
        if not await asyncio.to_thread(
            validate_git_url, project.repository_url, project.repository_type
        ):
            raise HTTPException(status_code=400, detail="无效或未获授权的仓库 URL")

        config_res = await db.execute(
            select(UserConfig).where(UserConfig.user_id == current_user.id)
        )
        config = config_res.scalar_one_or_none()
        other_config: dict[str, Any] = {}
        ssh_private_key: str | None = None
        if config and config.other_config:
            other_config = decrypt_config(json.loads(config.other_config), SENSITIVE_OTHER_FIELDS)
            if other_config.get("sshPrivateKey"):
                ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])

        repo_type = project.repository_type or "other"
        is_super = is_system_admin(current_user)
        workspace_id = f"patch-verify-{uuid.uuid4().hex}"
        try:
            workspace_path = await load_project_workspace(
                project,
                workspace_id,
                github_token=repository_token("github", other_config, is_superuser=is_super)
                if repo_type == "github"
                else None,
                gitlab_token=repository_token("gitlab", other_config, is_superuser=is_super)
                if repo_type == "gitlab"
                else None,
                gitea_token=repository_token("gitea", other_config, is_superuser=is_super)
                if repo_type == "gitea"
                else None,
                bitbucket_token=repository_token("bitbucket", other_config, is_superuser=is_super)
                if repo_type == "bitbucket"
                else None,
                gitblit_token=repository_token("gitblit", other_config, is_superuser=is_super)
                if repo_type == "gitblit"
                else None,
                ssh_private_key=ssh_private_key,
                workspace_id=workspace_id,
            )
            return await runner(
                Path(workspace_path[0] if isinstance(workspace_path, tuple) else workspace_path)
            )
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_secrets(str(exc))[:200]) from None
        except RuntimeError as exc:
            detail = redact_secrets(str(exc)).replace(workspace_id, "<workspace>")[:200]
            if "/tmp/" in detail:
                detail = "无法拉取仓库以执行补丁验证"
            raise HTTPException(status_code=502, detail=detail) from None
        finally:
            await asyncio.to_thread(cleanup_workspace, workspace_id)

    raise HTTPException(status_code=400, detail="项目未配置可验证的源码")


@router.post("/{project_id}/verify-patch", response_model=PatchVerificationRunResponse)
async def verify_project_patch(
    project_id: str,
    payload: VerifyPatchRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Apply a candidate patch to an isolated copy of the project and run allowlisted tests."""
    project, _ = await require_project_permission(
        db, project_id, current_user, ProjectPermission.TRIAGE, detail="无权验证此项目补丁"
    )
    profile = await _resolve_profile_and_preset(db, project_id, payload.profile_id, payload.preset)
    ip_address = _client_ip(request)

    async def _run(workspace_dir: Path) -> PatchVerificationRun:
        return await run_patch_verification(
            db,
            project_id=project.id,
            workspace_dir=workspace_dir,
            patch_text=payload.patch,
            actor=current_user,
            profile=profile,
            preset=payload.preset,
            finding_kind=payload.finding_kind,
            finding_id=payload.finding_id,
            task_id=payload.task_id,
            ip_address=ip_address,
        )

    return await _run_with_project_workspace(db, project, current_user, _run)


@router.post("/{project_id}/verify-dual-proof", response_model=PatchVerificationRunResponse)
async def verify_project_dual_proof(
    project_id: str,
    payload: VerifyDualProofRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Run four-phase PoC + patch dual-proof verification inside isolated Docker sandboxes."""
    project, _ = await require_project_permission(
        db, project_id, current_user, ProjectPermission.SCAN, detail="无权执行双证验证"
    )
    profile = await _resolve_profile_and_preset(db, project_id, payload.profile_id, payload.preset)
    ip_address = _client_ip(request)

    async def _run(workspace_dir: Path) -> PatchVerificationRun:
        return await persist_dual_proof_verification(
            db,
            project_id=project.id,
            workspace_dir=workspace_dir,
            patch_text=payload.patch,
            poc_script=payload.poc_script,
            poc_language=payload.poc_language,
            actor=current_user,
            profile=profile,
            preset=payload.preset,
            finding_kind=payload.finding_kind,
            finding_id=payload.finding_id,
            task_id=payload.task_id,
            ip_address=ip_address,
        )

    return await _run_with_project_workspace(db, project, current_user, _run)


@router.get("/{project_id}/tasks/{task_id}/export-patch")
async def export_task_patch_bundle(
    project_id: str,
    task_id: str,
    finding_id: str | None = Query(default=None, max_length=36),
    verified_only: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Response:
    """Export validated git-apply-compatible unified diffs for findings in an agent task."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权导出项目补丁"
    )
    task = await db.get(AgentTask, task_id)
    if task is None or task.project_id != project_id:
        raise HTTPException(status_code=404, detail="任务不存在")

    stmt = select(AgentFinding).where(AgentFinding.task_id == task_id)
    if finding_id:
        stmt = stmt.where(AgentFinding.id == finding_id)
    stmt = stmt.order_by(AgentFinding.created_at.asc(), AgentFinding.id.asc())
    findings = (await db.execute(stmt)).scalars().all()
    candidates = [f for f in findings if (f.fix_code or "").strip()]

    if verified_only and candidates:
        candidate_ids = [f.id for f in candidates]
        verified_rows = (
            (
                await db.execute(
                    select(PatchVerificationRun.finding_id).where(
                        PatchVerificationRun.project_id == project_id,
                        PatchVerificationRun.outcome == OUTCOME_VERIFIED_FIX,
                        PatchVerificationRun.finding_id.in_(candidate_ids),
                        or_(
                            PatchVerificationRun.finding_kind.is_(None),
                            PatchVerificationRun.finding_kind == "agent_finding",
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        verified_set = {fid for fid in verified_rows if fid}
        candidates = [f for f in candidates if f.id in verified_set]

    try:
        bundle = build_unified_patch_bundle(
            [(f.id, f.fix_code) for f in candidates if f.fix_code]
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=redact_secrets(str(exc))[:200]) from None

    safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "", task_id[:8]) or "export"
    return Response(
        content=bundle,
        media_type="text/x-patch",
        headers={"Content-Disposition": f'attachment; filename="shadowlens-{safe_prefix}.patch"'},
    )


@router.get("/{project_id}/verification-runs", response_model=list[PatchVerificationRunResponse])
async def list_project_verification_runs(
    project_id: str,
    finding_id: str | None = Query(default=None, max_length=36),
    limit: int = Query(default=50, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """List patch verification runs recorded for a project."""
    await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看补丁验证记录"
    )
    stmt = select(PatchVerificationRun).where(PatchVerificationRun.project_id == project_id)
    if finding_id:
        stmt = stmt.where(PatchVerificationRun.finding_id == finding_id)
    stmt = stmt.order_by(PatchVerificationRun.created_at.desc()).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return list(rows)
