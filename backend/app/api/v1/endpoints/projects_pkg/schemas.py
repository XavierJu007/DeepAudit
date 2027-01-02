"""Pydantic schemas and shared helper utilities for project endpoints."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from typing import TYPE_CHECKING, Any, cast

from fastapi import HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
)
from app.core.permissions import compute_project_capabilities, is_system_admin
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.code_stats import get_cached_project_code_stats
from app.utils.git_transport import validate_git_url
from app.utils.repo_utils import repository_token

from . import _pj_attr

if TYPE_CHECKING:
    _OptionalRequest = Request | None
    _OptionalResponse = Response | None
else:
    _OptionalRequest = Request
    _OptionalResponse = Response


async def _require_git_url(url: str | None, repo_type: str | None) -> None:
    """Validate repository URL and transport policy before outbound Git access."""
    validate_fn = _pj_attr("validate_git_url", validate_git_url)
    asyncio_mod = _pj_attr("asyncio", asyncio)
    if not url or not await asyncio_mod.to_thread(validate_fn, url, repo_type):
        raise HTTPException(status_code=400, detail="无效或未获授权的仓库 URL")


class ProjectCreate(BaseModel):
    name: str
    source_type: str | None = "repository"  # 'repository' 或 'zip'
    repository_url: str | None = None
    repository_type: str | None = "other"  # github, gitlab, other
    description: str | None = None
    default_branch: str | None = "main"
    programming_languages: list[str] | None = None


class ProjectUpdate(BaseModel):
    name: str | None = None
    source_type: str | None = None
    repository_url: str | None = None
    repository_type: str | None = None
    description: str | None = None
    default_branch: str | None = None
    programming_languages: list[str] | None = None


class OwnerSchema(BaseModel):
    id: str
    email: str | None = None
    full_name: str | None = None
    avatar_url: str | None = None
    role: str | None = None

    model_config = ConfigDict(from_attributes=True)


class ProjectResponse(BaseModel):
    id: str
    name: str
    description: str | None = None
    source_type: str | None = "repository"  # 'repository' 或 'zip'
    repository_url: str | None = None
    repository_type: str | None = None  # github, gitlab, other
    default_branch: str | None = None
    programming_languages: str | None = None
    owner_id: str
    is_active: bool
    created_at: datetime
    updated_at: datetime | None = None
    owner: OwnerSchema | None = None
    current_user_role: str | None = None
    capabilities: dict[str, bool] | None = None
    code_stats: dict[str, Any] | None = None

    model_config = ConfigDict(from_attributes=True)


class StatsResponse(BaseModel):
    total_projects: int
    active_projects: int
    total_tasks: int
    completed_tasks: int
    total_issues: int
    resolved_issues: int
    avg_quality_score: float = 0.0


class ScanRequest(BaseModel):
    file_paths: list[str] | None = None
    full_scan: bool = True
    exclude_patterns: list[str] | None = None
    branch_name: str | None = None
    diff_base: str | None = None
    rule_set_id: str | None = None
    prompt_template_id: str | None = None


class ZipFileMetaResponse(BaseModel):
    has_file: bool
    original_filename: str | None = None
    file_size: int | None = None
    uploaded_at: str | None = None


def _serialize_project(project: Project, effective_role: str | None) -> ProjectResponse:
    """Serialize a Project ORM row with resolved role capabilities and cached code stats."""
    response = ProjectResponse.model_validate(project)
    response.current_user_role = effective_role
    response.capabilities = cast(
        dict[str, bool] | None,
        _pj_attr("compute_project_capabilities", compute_project_capabilities)(effective_role),
    )
    response.code_stats = cast(
        dict[str, Any] | None,
        _pj_attr("get_cached_project_code_stats", get_cached_project_code_stats)(project.id),
    )
    return response


async def _load_user_other_config(db: AsyncSession, user_id: str) -> dict[str, Any]:
    """Load and decrypt ``UserConfig.other_config`` for a user."""
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == user_id))
    config = result.scalar_one_or_none()
    if not config or not config.other_config:
        return {}
    json_mod = _pj_attr("json", json)
    sensitive_fields = _pj_attr("SENSITIVE_OTHER_FIELDS", SENSITIVE_OTHER_FIELDS)
    decrypt_cfg = _pj_attr("decrypt_config", decrypt_config)
    return cast(dict[str, Any], decrypt_cfg(json_mod.loads(config.other_config), sensitive_fields))


def _repo_workspace_credentials(
    project: Project, current_user: User, other_config: dict[str, Any]
) -> dict[str, Any]:
    """Build provider token and SSH private key kwargs for workspace loading."""
    ssh_private_key: str | None = None
    if other_config.get("sshPrivateKey"):
        ssh_private_key = cast(
            str | None,
            _pj_attr("decrypt_sensitive_data", decrypt_sensitive_data)(
                other_config["sshPrivateKey"]
            ),
        )
    repo_type = project.repository_type or "other"
    is_super = bool(_pj_attr("is_system_admin", is_system_admin)(current_user))
    token_fn = _pj_attr("repository_token", repository_token)
    return {
        "github_token": token_fn("github", other_config, is_superuser=is_super)
        if repo_type == "github"
        else None,
        "gitlab_token": token_fn("gitlab", other_config, is_superuser=is_super)
        if repo_type == "gitlab"
        else None,
        "gitea_token": token_fn("gitea", other_config, is_superuser=is_super)
        if repo_type == "gitea"
        else None,
        "bitbucket_token": token_fn("bitbucket", other_config, is_superuser=is_super)
        if repo_type == "bitbucket"
        else None,
        "gitblit_token": token_fn("gitblit", other_config, is_superuser=is_super)
        if repo_type == "gitblit"
        else None,
        "ssh_private_key": ssh_private_key,
    }


__all__ = [
    "OwnerSchema",
    "ProjectCreate",
    "ProjectResponse",
    "ProjectUpdate",
    "ScanRequest",
    "StatsResponse",
    "ZipFileMetaResponse",
    "_OptionalRequest",
    "_OptionalResponse",
    "_load_user_other_config",
    "_repo_workspace_credentials",
    "_require_git_url",
    "_serialize_project",
]
