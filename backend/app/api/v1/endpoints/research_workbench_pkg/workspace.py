"""Authorization, lookup, and workspace materialization helpers for research workbench."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import uuid
import zipfile
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
)
from app.core.permissions import (
    ProjectPermission,
    get_project_effective_role,
    has_project_permission,
    is_system_admin,
)
from app.models.agent_task import AgentFinding, AgentTask
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import ArchiveError, extract_zip
from app.services.audit_engine.workspace_loader import (
    _WORKSPACE_ROOT,
    cleanup_workspace,
    load_project_workspace,
)
from app.services.zip_storage import open_project_zip
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

from . import _rw_attr


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _get_authorized_task(
    db: AsyncSession,
    task_id: str,
    current_user: User,
    *,
    permissions: Sequence[ProjectPermission] = (ProjectPermission.VIEW,),
    detail: str = "无权访问此任务",
) -> tuple[AgentTask, Project]:
    task = await db.get(AgentTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    project = await db.get(Project, task.project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="项目不存在")
    role = await _rw_attr("get_project_effective_role", get_project_effective_role)(
        db, project, current_user
    )
    has_perm = _rw_attr("has_project_permission", has_project_permission)
    if role is None or not any(has_perm(role, perm) for perm in permissions):
        raise HTTPException(status_code=403, detail=detail)
    return task, project


async def _get_task_finding(
    db: AsyncSession,
    task_id: str,
    finding_id: str,
) -> AgentFinding:
    finding = (
        await db.execute(
            select(AgentFinding).where(
                AgentFinding.id == finding_id,
                AgentFinding.task_id == task_id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="漏洞发现不存在")
    return finding


def _unwrap_single_root(base_path: str | Path) -> Path:
    base = Path(base_path)
    items = os.listdir(base)
    real_items = [item for item in items if item not in {"__MACOSX", ".DS_Store"}]
    if ".git" not in items and len(real_items) == 1:
        single_item = base / real_items[0]
        if not single_item.is_symlink() and single_item.is_dir():
            return single_item
    return base


def _extract_archive_file(archive_file: Any, dest_dir: str) -> Path:
    with zipfile.ZipFile(archive_file, "r") as zf:
        _rw_attr("extract_zip", extract_zip)(zf, dest_dir)
    unwrapped: Path = _rw_attr("_unwrap_single_root", _unwrap_single_root)(dest_dir)
    return unwrapped


def _find_existing_task_workspace(task: AgentTask | None) -> Path | None:
    if task is None:
        return None
    plan = task.audit_plan if isinstance(task.audit_plan, dict) else {}
    candidates = [plan.get("run_id"), task.id]
    workspace_root = _rw_attr("_WORKSPACE_ROOT", _WORKSPACE_ROOT)
    try:
        base_root = workspace_root.resolve(strict=False)
    except OSError:
        return None
    unwrap_fn = _rw_attr("_unwrap_single_root", _unwrap_single_root)
    for raw_key in candidates:
        if not isinstance(raw_key, str) or not raw_key.strip():
            continue
        key = raw_key.strip()
        if "/" in key or "\\" in key or ".." in key or "\x00" in key:
            continue
        candidate = workspace_root / key
        if candidate.is_symlink() or not candidate.is_dir():
            continue
        resolved = candidate.resolve(strict=False)
        if not resolved.is_relative_to(base_root):
            continue
        try:
            if os.listdir(resolved):
                unwrapped: Path = unwrap_fn(resolved)
                return unwrapped
        except OSError:
            continue
    return None


@asynccontextmanager
async def open_project_workspace(
    db: AsyncSession,
    project: Project,
    current_user: User,
    *,
    task: AgentTask | None = None,
) -> AsyncIterator[Path]:
    """Reuse an active materialized task workspace or extract a temporary read-only copy."""
    existing = _rw_attr("_find_existing_task_workspace", _find_existing_task_workspace)(task)
    if existing is not None:
        yield existing
        return

    asyncio_mod = _rw_attr("asyncio", asyncio)
    redact_fn = _rw_attr("redact_secrets", redact_secrets)

    if project.source_type == "zip":
        try:
            with tempfile.TemporaryDirectory(prefix="shadowlens-rw-src-") as src_tmp:
                async with _rw_attr("open_project_zip", open_project_zip)(
                    project.id, project.owner_id
                ) as archive:
                    workspace_dir = await asyncio_mod.to_thread(
                        _rw_attr("_extract_archive_file", _extract_archive_file),
                        archive,
                        src_tmp,
                    )
                yield workspace_dir
                return
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="项目 ZIP 文件不存在") from None
        except (ArchiveError, zipfile.BadZipFile, ValueError) as exc:
            raise HTTPException(
                status_code=400,
                detail=f"ZIP 文件无效或包含不安全内容: {redact_fn(str(exc))[:160]}",
            ) from None

    if project.source_type == "repository" and project.repository_url:
        if not await asyncio_mod.to_thread(
            _rw_attr("validate_git_url", validate_git_url),
            project.repository_url,
            project.repository_type,
        ):
            raise HTTPException(status_code=400, detail="无效或未获授权的仓库 URL")

        config_row = (
            await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
        ).scalar_one_or_none()
        other_config: dict[str, Any] = {}
        ssh_private_key: str | None = None
        if config_row and config_row.other_config:
            other_config = _rw_attr("decrypt_config", decrypt_config)(
                json.loads(config_row.other_config),
                _rw_attr("SENSITIVE_OTHER_FIELDS", SENSITIVE_OTHER_FIELDS),
            )
            if other_config.get("sshPrivateKey"):
                ssh_private_key = _rw_attr("decrypt_sensitive_data", decrypt_sensitive_data)(
                    other_config["sshPrivateKey"]
                )

        repo_type = project.repository_type or "other"
        is_super = _rw_attr("is_system_admin", is_system_admin)(current_user)
        repo_token_fn = _rw_attr("repository_token", repository_token)
        workspace_id = f"rw-{uuid.uuid4().hex}"
        try:
            workspace_path = await _rw_attr("load_project_workspace", load_project_workspace)(
                project,
                workspace_id,
                branch_name=task.branch_name if task is not None else project.default_branch,
                github_token=repo_token_fn("github", other_config, is_superuser=is_super)
                if repo_type == "github"
                else None,
                gitlab_token=repo_token_fn("gitlab", other_config, is_superuser=is_super)
                if repo_type == "gitlab"
                else None,
                gitea_token=repo_token_fn("gitea", other_config, is_superuser=is_super)
                if repo_type == "gitea"
                else None,
                bitbucket_token=repo_token_fn("bitbucket", other_config, is_superuser=is_super)
                if repo_type == "bitbucket"
                else None,
                gitblit_token=repo_token_fn("gitblit", other_config, is_superuser=is_super)
                if repo_type == "gitblit"
                else None,
                ssh_private_key=ssh_private_key,
                workspace_id=workspace_id,
            )
            yield Path(workspace_path[0] if isinstance(workspace_path, tuple) else workspace_path)
            return
        except RuntimeError as exc:
            detail = redact_fn(str(exc)).replace(workspace_id, "<workspace>")[:200]
            if "/tmp/" in detail:
                detail = "无法拉取仓库源码"
            raise HTTPException(status_code=502, detail=detail) from None
        finally:
            await asyncio_mod.to_thread(
                _rw_attr("cleanup_workspace", cleanup_workspace), workspace_id
            )

    raise HTTPException(status_code=400, detail="项目未配置可访问的源码")


__all__ = [
    "_client_ip",
    "_extract_archive_file",
    "_find_existing_task_workspace",
    "_get_authorized_task",
    "_get_task_finding",
    "_unwrap_single_root",
    "open_project_workspace",
]
