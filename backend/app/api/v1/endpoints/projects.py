import asyncio
import json
import os
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, BinaryIO, Literal

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, or_, union_all
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy.orm import selectinload

from app.api import deps
from app.core.config import settings
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
)
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    compute_project_capabilities,
    is_system_admin,
    require_project_permission,
    resolve_project_role,
)
from app.db.session import AsyncSessionLocal, get_db
from app.models.agent_task import AgentFinding, AgentTask, AgentTaskStatus
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import MAX_ARCHIVE_BYTES
from app.services.audit_engine.project_security_memory import ProjectSecurityMemory
from app.services.audit_engine.route_matrix import (
    empty_route_matrix,
    extract_route_matrix,
    extract_route_matrix_from_zip,
)
from app.services.audit_engine.workspace_loader import cleanup_workspace, load_project_workspace
from app.services.audit_log_service import record_audit_event
from app.services.code_stats import (
    _invalidate_cached_code_stats,
    compute_code_stats_from_zip,
    get_cached_project_code_stats,
)
from app.services.git_ssh_service import GitSSHOperations
from app.services.llm.allowlist_store import load_runtime_allowed_endpoints
from app.services.sbom_service import (
    build_empty_cyclonedx_sbom,
    generate_cyclonedx_sbom,
    safe_sbom_filename,
)
from app.services.scanner import (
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
    is_text_file,
    scan_repo_task,
    should_exclude,
)
from app.services.zip_storage import (
    delete_project_zip,
    get_project_zip_meta,
    is_valid_project_id,
    open_project_zip,
    save_project_zip,
)
from app.utils.async_utils import prepare_in_thread
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

router = APIRouter()

if TYPE_CHECKING:
    _OptionalRequest = Request | None
    _OptionalResponse = Response | None
else:
    _OptionalRequest = Request
    _OptionalResponse = Response


async def _require_git_url(url: str | None, repo_type: str | None) -> None:
    if not url or not await asyncio.to_thread(validate_git_url, url, repo_type):
        raise HTTPException(status_code=400, detail="无效或未获授权的仓库 URL")


# Schemas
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


def _serialize_project(project: Project, effective_role: str | None) -> ProjectResponse:
    response = ProjectResponse.model_validate(project)
    response.current_user_role = effective_role
    response.capabilities = compute_project_capabilities(effective_role)
    response.code_stats = get_cached_project_code_stats(project.id)
    return response


class StatsResponse(BaseModel):
    total_projects: int
    active_projects: int
    total_tasks: int
    completed_tasks: int
    total_issues: int
    resolved_issues: int
    avg_quality_score: float = 0.0


@router.post("/", response_model=ProjectResponse)
async def create_project(
    *,
    db: AsyncSession = Depends(get_db),
    project_in: ProjectCreate,
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Create new project.
    """
    import json

    # 根据 source_type 设置默认值
    source_type = project_in.source_type or "repository"
    if source_type == "repository" and project_in.repository_url is not None:
        await _require_git_url(project_in.repository_url, project_in.repository_type)

    project = Project(
        name=project_in.name,
        source_type=source_type,
        repository_url=project_in.repository_url if source_type == "repository" else None,
        repository_type=project_in.repository_type or "other"
        if source_type == "repository"
        else "other",
        description=project_in.description,
        default_branch=project_in.default_branch or "main",
        programming_languages=json.dumps(project_in.programming_languages or []),
        owner_id=current_user.id,
    )
    db.add(project)
    await db.flush()
    await record_audit_event(
        db,
        action="project.create",
        resource_type="project",
        resource_id=project.id,
        actor=current_user,
        status="success",
        summary=f"创建项目: {project.name}",
        details={"name": project.name, "source_type": project.source_type},
        commit=False,
    )
    await db.commit()
    await db.refresh(
        project, attribute_names=["id", "created_at", "updated_at", "is_active", "owner"]
    )
    return _serialize_project(project, "owner")


@router.get("/", response_model=list[ProjectResponse])
async def read_projects(
    db: AsyncSession = Depends(get_db),
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    include_deleted: bool = False,
    current_user: User = Depends(deps.get_current_user),
    search: Annotated[str | None, Query()] = None,
    source_type: Annotated[str | None, Query()] = None,
    response: _OptionalResponse = None,
    scope: Annotated[Literal["mine", "all"], Query()] = "all",
) -> Any:
    """
    Retrieve projects for current user.
    """
    filters = [accessible_projects_filter(current_user, scope=scope)]
    if not include_deleted:
        filters.append(Project.is_active.is_(True))
    elif not is_system_admin(current_user):
        # include_deleted must not expose another owner's recycle bin.
        filters.append(or_(Project.is_active.is_(True), Project.owner_id == current_user.id))
    if source_type in ("repository", "zip"):
        filters.append(Project.source_type == source_type)
    term = (search or "").strip()
    if term:
        escaped = term.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        pattern = f"%{escaped}%"
        filters.append(
            or_(
                Project.name.ilike(pattern, escape="\\"),
                Project.description.ilike(pattern, escape="\\"),
                Project.repository_url.ilike(pattern, escape="\\"),
            )
        )

    if response is not None:
        total = await db.scalar(select(func.count(Project.id)).where(*filters))
        response.headers["X-Total-Count"] = str(total)

    query = (
        select(Project)
        .options(selectinload(Project.owner))
        .where(*filters)
        .order_by(Project.created_at.desc(), Project.id.desc())
        .offset(skip)
        .limit(limit)
    )
    result = await db.execute(query)
    projects = result.scalars().all()
    member_roles: dict[str, str] = {}
    shared_ids = [p.id for p in projects if p.owner_id != current_user.id]
    if shared_ids and not is_system_admin(current_user):
        memberships = await db.execute(
            select(ProjectMember.project_id, ProjectMember.role).where(
                ProjectMember.project_id.in_(shared_ids), ProjectMember.user_id == current_user.id
            )
        )
        member_roles = dict(memberships.tuples().all())
    return [
        _serialize_project(p, resolve_project_role(p, current_user, member_roles.get(p.id)))
        for p in projects
    ]


@router.get("/deleted", response_model=list[ProjectResponse])
async def read_deleted_projects(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Retrieve deleted (soft-deleted) projects for current user.
    """
    query = select(Project).options(selectinload(Project.owner)).where(Project.is_active.is_(False))
    if not is_system_admin(current_user):
        query = query.where(Project.owner_id == current_user.id)
    projects = await db.scalars(query.order_by(Project.updated_at.desc()))
    return [_serialize_project(p, resolve_project_role(p, current_user)) for p in projects]


@router.get("/stats", response_model=StatsResponse)
async def get_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    scope: Annotated[Literal["mine", "all"], Query()] = "all",
) -> Any:
    """Get statistics for accessible projects."""
    # System admins can have instance-wide scope. Aggregate in SQL without materializing
    # every issue, finding or task ID in the API process.
    visible = accessible_projects_filter(current_user, scope=scope)
    active_project_ids = select(Project.id).where(visible, Project.is_active.is_(True))
    total_projects, active_projects = (
        await db.execute(
            select(func.count(Project.id), func.count().filter(Project.is_active.is_(True))).where(
                visible
            )
        )
    ).one()

    audit_scope = AuditTask.project_id.in_(active_project_ids)
    agent_scope = AgentTask.project_id.in_(active_project_ids)
    tasks = union_all(
        select(AuditTask.status, AuditTask.quality_score).where(audit_scope),
        select(AgentTask.status, AgentTask.quality_score).where(agent_scope),
    ).subquery()
    completed = tasks.c.status == AgentTaskStatus.COMPLETED
    total_tasks, completed_tasks, avg_quality_score = (
        await db.execute(
            select(
                func.count(),
                func.count().filter(completed),
                func.avg(tasks.c.quality_score).filter(completed, tasks.c.quality_score > 0),
            ).select_from(tasks)
        )
    ).one()

    issues = union_all(
        select((AuditIssue.status == "resolved").label("resolved"))
        .join(AuditTask, AuditIssue.task_id == AuditTask.id)
        .where(audit_scope),
        select(AgentFinding.status.in_(("fixed", "wont_fix", "false_positive")))
        .join(AgentTask, AgentFinding.task_id == AgentTask.id)
        .where(agent_scope),
    ).subquery()
    total_issues, resolved_issues = (
        await db.execute(
            select(func.count(), func.count().filter(issues.c.resolved)).select_from(issues)
        )
    ).one()

    return {
        "total_projects": total_projects,
        "active_projects": active_projects,
        "total_tasks": total_tasks,
        "completed_tasks": completed_tasks,
        "total_issues": total_issues,
        "resolved_issues": resolved_issues,
        "avg_quality_score": avg_quality_score or 0.0,
    }


@router.get("/{id}", response_model=ProjectResponse)
async def read_project(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Get project by ID.
    """
    project, role = await require_project_permission(
        db, id, current_user, ProjectPermission.VIEW, load_owner=True, detail="无权查看此项目"
    )

    return _serialize_project(project, role)


@router.put("/{id}", response_model=ProjectResponse)
async def update_project(
    id: str,
    *,
    db: AsyncSession = Depends(get_db),
    project_in: ProjectUpdate,
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Update project.
    """
    import json

    project, role = await require_project_permission(
        db,
        id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        load_owner=True,
        detail="无权更新此项目",
    )

    update_data = project_in.model_dump(exclude_unset=True)
    if {"source_type", "repository_type", "repository_url"} & update_data.keys():
        url = update_data.get("repository_url", project.repository_url)
        source_type = update_data.get("source_type", project.source_type)
        if source_type == "zip":
            update_data["repository_url"] = None
        elif url is not None:
            await _require_git_url(url, update_data.get("repository_type", project.repository_type))
    if "programming_languages" in update_data and update_data["programming_languages"] is not None:
        update_data["programming_languages"] = json.dumps(update_data["programming_languages"])

    for field, value in update_data.items():
        setattr(project, field, value)

    project.updated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(project)
    return _serialize_project(project, role)


@router.delete("/{id}")
async def delete_project(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Soft delete project.
    """
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.DELETE_PROJECT, detail="无权删除此项目"
    )

    project.is_active = False
    project.updated_at = datetime.now(UTC)
    await record_audit_event(
        db,
        action="project.delete",
        resource_type="project",
        resource_id=project.id,
        actor=current_user,
        status="success",
        summary=f"将项目移入回收站: {project.name}",
        details={"name": project.name, "soft_delete": True},
        commit=False,
    )
    await db.commit()
    return {"message": "项目已删除"}


@router.post("/{id}/restore")
async def restore_project(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Restore soft-deleted project.
    """
    project, _ = await require_project_permission(
        db,
        id,
        current_user,
        ProjectPermission.DELETE_PROJECT,
        allow_inactive=True,
        detail="无权恢复此项目",
    )

    project.is_active = True
    project.updated_at = datetime.now(UTC)
    await record_audit_event(
        db,
        action="project.restore",
        resource_type="project",
        resource_id=project.id,
        actor=current_user,
        status="success",
        summary=f"恢复项目: {project.name}",
        details={"name": project.name},
        commit=False,
    )
    await db.commit()
    return {"message": "项目已恢复"}


@router.delete("/{id}/permanent")
async def permanently_delete_project(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Permanently delete project.
    """
    project, _ = await require_project_permission(
        db,
        id,
        current_user,
        ProjectPermission.DELETE_PROJECT,
        allow_inactive=True,
        detail="无权永久删除此项目",
    )

    project_id = project.id
    project_name = project.name
    project_source_type = project.source_type
    await db.delete(project)
    await record_audit_event(
        db,
        action="project.permanent_delete",
        resource_type="project",
        resource_id=project_id,
        actor=current_user,
        status="success",
        summary=f"永久删除项目: {project_name}",
        details={"name": project_name, "source_type": project_source_type},
        commit=False,
    )
    await db.commit()

    # Clean up any attached ZIP archive (including archives left over after a source_type change)
    # only after the DB deletion has committed.
    _invalidate_cached_code_stats(project_id)
    try:
        await delete_project_zip(project_id)
    except Exception as e:
        print(f"[Warning] 删除ZIP文件失败: {e}")

    return {"message": "项目已永久删除"}


@router.get("/{id}/files")
async def get_project_files(
    id: str,
    branch: str | None = None,
    exclude_patterns: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Get list of files in the project.
    可选参数:
    - branch: 指定仓库分支（仅对仓库类型项目有效）
    - exclude_patterns: JSON 格式的排除模式数组，如 ["node_modules/**", "*.log"]
    """
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    # 解析排除模式
    parsed_exclude_patterns = []
    if exclude_patterns:
        try:
            parsed_exclude_patterns = json.loads(exclude_patterns)
        except json.JSONDecodeError:
            pass

    files = []

    if project.source_type == "zip":
        # Handle ZIP project
        try:
            async with open_project_zip(id, project.owner_id) as archive:
                with zipfile.ZipFile(archive) as zip_ref:
                    for file_info in zip_ref.infolist():
                        name = file_info.filename
                        if (
                            not file_info.is_dir()
                            and not should_exclude(name, parsed_exclude_patterns)
                            and is_text_file(name)
                        ):
                            files.append({"path": name, "size": file_info.file_size})
        except FileNotFoundError:
            return []
        except Exception as e:
            print(f"Error reading zip file: {redact_secrets(str(e))}")
            raise HTTPException(status_code=500, detail="无法读取项目文件") from None

    elif project.source_type == "repository":
        # Handle Repository project
        if not project.repository_url:
            return []
        await _require_git_url(project.repository_url, project.repository_type)

        # Get tokens from user config
        from sqlalchemy.future import select

        result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
        config = result.scalar_one_or_none()

        other_config = {}
        ssh_private_key = None

        if config and config.other_config:
            other_config = decrypt_config(json.loads(config.other_config), SENSITIVE_OTHER_FIELDS)
            if other_config.get("sshPrivateKey"):
                ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])

        # 检查是否为SSH URL
        is_ssh_url = GitSSHOperations.is_ssh_url(project.repository_url)
        repo_type = project.repository_type or "other"
        target_branch = branch or project.default_branch or "main"

        try:
            if is_ssh_url:
                # 使用SSH方式获取文件列表
                if not ssh_private_key:
                    raise HTTPException(
                        status_code=400,
                        detail="仓库使用SSH URL，但未配置SSH密钥。请先在设置中生成SSH密钥。",
                    )

                print(f"🔐 使用SSH方式获取文件列表: {project.repository_url}")
                files_with_content = await prepare_in_thread(
                    GitSSHOperations.get_repo_files_via_ssh,
                    project.repository_url,
                    ssh_private_key,
                    target_branch,
                    parsed_exclude_patterns,
                    max_file_size=settings.MAX_FILE_SIZE_BYTES if repo_type == "gitblit" else None,
                )
                files = [
                    {
                        "path": f["path"],
                        "size": f["size"] if repo_type == "gitblit" else len(f["content"]),
                    }
                    for f in files_with_content
                ]
            else:
                # 使用API方式获取文件列表
                token = repository_token(
                    repo_type, other_config, is_superuser=is_system_admin(current_user)
                )
                scanner_token: Any = token

                if repo_type == "gitblit":
                    gitblit_files = await get_gitblit_files(
                        project.repository_url,
                        target_branch,
                        scanner_token,
                        parsed_exclude_patterns,
                    )
                    files = [{"path": f["path"], "size": f["size"]} for f in gitblit_files]
                else:
                    if repo_type == "github":
                        # 传入用户自定义排除模式
                        repo_files = await get_github_files(
                            project.repository_url,
                            target_branch,
                            scanner_token,
                            parsed_exclude_patterns,
                        )
                    elif repo_type == "gitlab":
                        # 传入用户自定义排除模式
                        repo_files = await get_gitlab_files(
                            project.repository_url,
                            target_branch,
                            scanner_token,
                            parsed_exclude_patterns,
                        )
                    elif repo_type == "gitea":
                        repo_files = await get_gitea_files(
                            project.repository_url,
                            target_branch,
                            scanner_token,
                            parsed_exclude_patterns,
                        )
                    elif repo_type == "bitbucket":
                        repo_files = await get_bitbucket_files(
                            project.repository_url, target_branch, token, parsed_exclude_patterns
                        )
                    else:
                        raise HTTPException(status_code=400, detail="不支持的仓库类型")
                    files = [{"path": f["path"], "size": 0} for f in repo_files]
        except HTTPException:
            raise
        except Exception as e:
            print(f"Error fetching repo files: {redact_secrets(str(e))}")
            raise HTTPException(status_code=500, detail="无法获取仓库文件") from None

    return files


@router.get("/{id}/route-matrix")
async def get_project_route_matrix(
    id: str,
    branch: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Extract deterministic Route x Authz matrix for a ZIP or repository project."""
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    if project.source_type == "zip":
        try:
            async with open_project_zip(id, project.owner_id) as archive:
                matrix = await asyncio.to_thread(extract_route_matrix_from_zip, archive)
        except FileNotFoundError:
            matrix = empty_route_matrix()
        except (ValueError, zipfile.BadZipFile) as exc:
            raise HTTPException(
                status_code=400,
                detail=f"ZIP 文件无效或包含不安全内容: {redact_secrets(str(exc))[:160]}",
            ) from None
        except Exception as exc:
            print(f"Error extracting route matrix from zip: {redact_secrets(str(exc))}")
            raise HTTPException(status_code=500, detail="无法提取项目路由矩阵") from None
        return {"project_id": id, "source_type": project.source_type, **matrix}

    if project.source_type == "repository":
        if not project.repository_url:
            return {
                "project_id": id,
                "source_type": project.source_type,
                **empty_route_matrix(),
            }
        await _require_git_url(project.repository_url, project.repository_type)

        result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
        config = result.scalar_one_or_none()
        other_config: dict[str, Any] = {}
        ssh_private_key: str | None = None
        if config and config.other_config:
            other_config = decrypt_config(json.loads(config.other_config), SENSITIVE_OTHER_FIELDS)
            if other_config.get("sshPrivateKey"):
                ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])

        repo_type = project.repository_type or "other"
        is_super = is_system_admin(current_user)
        workspace_id = f"route-matrix-{uuid.uuid4().hex}"
        try:
            workspace_path = await load_project_workspace(
                project,
                workspace_id,
                branch_name=branch,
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
            workspace_dir = (
                workspace_path[0] if isinstance(workspace_path, tuple) else workspace_path
            )
            matrix = await asyncio.to_thread(extract_route_matrix, Path(workspace_dir))
        except HTTPException:
            raise
        except RuntimeError as exc:
            detail = redact_secrets(str(exc)).replace(workspace_id, "<workspace>")[:200]
            if "/tmp/" in detail:
                detail = "无法拉取仓库以提取路由矩阵"
            raise HTTPException(status_code=502, detail=detail) from None
        except Exception as exc:
            print(f"Error extracting route matrix from repository: {redact_secrets(str(exc))}")
            raise HTTPException(status_code=502, detail="无法拉取仓库以提取路由矩阵") from None
        finally:
            await asyncio.to_thread(cleanup_workspace, workspace_id)

        return {"project_id": id, "source_type": project.source_type, **matrix}

    return {"project_id": id, "source_type": project.source_type, **empty_route_matrix()}


def _extract_task_code_stats(attack_surface_summary: Any, repo_stats: Any) -> dict[str, Any] | None:
    for container in (attack_surface_summary, repo_stats):
        if not isinstance(container, dict):
            continue
        cs = container.get("code_stats")
        if isinstance(cs, dict) and cs and cs.get("available") is not False:
            return {"available": True, **cs}
    return None


@router.get("/{id}/code-stats")
async def get_project_code_stats(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Return deterministic code volume (LOC) statistics for a project."""
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    if project.source_type == "zip":
        try:
            async with open_project_zip(project.id, project.owner_id) as archive:
                return await asyncio.to_thread(
                    compute_code_stats_from_zip,
                    archive,
                    cache_key=project.id,
                )
        except FileNotFoundError:
            return {"available": False, "reason": "zip_missing"}
        except (ValueError, zipfile.BadZipFile) as exc:
            raise HTTPException(
                status_code=400,
                detail=f"ZIP 文件无效或包含不安全内容: {redact_secrets(str(exc))[:160]}",
            ) from None
        except Exception as exc:
            print(f"Error computing code stats from zip: {redact_secrets(str(exc))}")
            raise HTTPException(status_code=500, detail="无法统计项目代码量") from None

    rows = await db.execute(
        select(AgentTask.attack_surface_summary, AgentTask.repo_stats)
        .where(AgentTask.project_id == project.id)
        .order_by(AgentTask.created_at.desc(), AgentTask.id.desc())
        .limit(20)
    )
    for attack_surface_summary, repo_stats in rows:
        stats = _extract_task_code_stats(attack_surface_summary, repo_stats)
        if stats is not None:
            return stats
    return {"available": False, "reason": "not_analyzed"}


def _sbom_json_response(bom: dict[str, Any], project_name: str) -> JSONResponse:
    safe_name = safe_sbom_filename(project_name)
    return JSONResponse(
        content=bom,
        media_type="application/vnd.cyclonedx+json",
        headers={
            "Content-Disposition": f'attachment; filename="shadowlens-{safe_name}-sbom.cdx.json"',
            "X-SBOM-Components": str(len(bom.get("components", []))),
            "X-SBOM-Vulnerabilities": str(len(bom.get("vulnerabilities", []))),
        },
    )


@router.get("/{id}/sbom")
async def get_project_sbom(
    id: str,
    branch: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> JSONResponse:
    """Export deterministic CycloneDX 1.5 JSON SBOM + VEX for a project."""
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    if project.source_type not in {"zip", "repository"}:
        return _sbom_json_response(build_empty_cyclonedx_sbom(project.name), project.name)

    if project.source_type == "repository":
        if not project.repository_url:
            return _sbom_json_response(build_empty_cyclonedx_sbom(project.name), project.name)
        await _require_git_url(project.repository_url, project.repository_type)
        result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
        config = result.scalar_one_or_none()
        other_config: dict[str, Any] = {}
        ssh_private_key: str | None = None
        if config and config.other_config:
            other_config = decrypt_config(json.loads(config.other_config), SENSITIVE_OTHER_FIELDS)
            if other_config.get("sshPrivateKey"):
                ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])
        repo_type = project.repository_type or "other"
        is_super = is_system_admin(current_user)
        loader_kwargs: dict[str, Any] = {
            "branch_name": branch,
            "github_token": repository_token("github", other_config, is_superuser=is_super)
            if repo_type == "github"
            else None,
            "gitlab_token": repository_token("gitlab", other_config, is_superuser=is_super)
            if repo_type == "gitlab"
            else None,
            "gitea_token": repository_token("gitea", other_config, is_superuser=is_super)
            if repo_type == "gitea"
            else None,
            "bitbucket_token": repository_token("bitbucket", other_config, is_superuser=is_super)
            if repo_type == "bitbucket"
            else None,
            "gitblit_token": repository_token("gitblit", other_config, is_superuser=is_super)
            if repo_type == "gitblit"
            else None,
            "ssh_private_key": ssh_private_key,
        }
    else:
        loader_kwargs = {}

    workspace_id = f"sbom-{uuid.uuid4().hex}"
    try:
        try:
            workspace_path = await load_project_workspace(
                project,
                workspace_id,
                workspace_id=workspace_id,
                **loader_kwargs,
            )
        except RuntimeError as exc:
            if project.source_type == "zip" and "项目 ZIP 文件不存在" in str(exc):
                return _sbom_json_response(build_empty_cyclonedx_sbom(project.name), project.name)
            detail = redact_secrets(str(exc)).replace(workspace_id, "<workspace>")[:200]
            if project.source_type == "zip":
                raise HTTPException(
                    status_code=400, detail=detail or "无法解压项目文件以生成 SBOM"
                ) from None
            if "/tmp/" in detail:
                detail = "无法拉取仓库以生成 SBOM"
            raise HTTPException(status_code=502, detail=detail) from None
        workspace_dir = workspace_path[0] if isinstance(workspace_path, tuple) else workspace_path
        bom = await asyncio.to_thread(generate_cyclonedx_sbom, Path(workspace_dir), project.name)
    except HTTPException:
        raise
    except Exception as exc:
        print(f"Error generating SBOM for project: {redact_secrets(str(exc))}")
        status_code = 400 if project.source_type == "zip" else 502
        msg = "无法生成项目 SBOM"
        raise HTTPException(status_code=status_code, detail=msg) from None
    finally:
        await asyncio.to_thread(cleanup_workspace, workspace_id)

    return _sbom_json_response(bom, project.name)


class ScanRequest(BaseModel):
    file_paths: list[str] | None = None
    full_scan: bool = True
    exclude_patterns: list[str] | None = None
    branch_name: str | None = None
    diff_base: str | None = None
    rule_set_id: str | None = None
    prompt_template_id: str | None = None


@router.post("/{id}/scan")
async def scan_project(
    id: str,
    background_tasks: BackgroundTasks,
    scan_request: ScanRequest | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    Start a scan task.
    """
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.SCAN, detail="无权扫描此项目"
    )

    if project.source_type == "repository":
        await _require_git_url(project.repository_url, project.repository_type)

    if scan_request:
        from app.api.v1.endpoints.scan import validate_prompt_and_rule_access

        await validate_prompt_and_rule_access(
            db,
            current_user,
            prompt_template_id=scan_request.prompt_template_id,
            rule_set_id=scan_request.rule_set_id,
        )

    await load_runtime_allowed_endpoints(db)

    # 获取分支和排除模式
    branch_name = scan_request.branch_name if scan_request else None
    exclude_patterns = scan_request.exclude_patterns if scan_request else None

    # Create Task Record
    task = AuditTask(
        project_id=project.id,
        created_by=current_user.id,
        task_type="repository",
        status="pending",
        branch_name=branch_name or project.default_branch or "main",
        diff_base=(scan_request.diff_base.strip() or None)
        if scan_request and scan_request.diff_base
        else None,
        exclude_patterns=json.dumps(exclude_patterns or []),
        scan_config=json.dumps(scan_request.model_dump()) if scan_request else "{}",
    )
    db.add(task)
    await db.flush()
    await record_audit_event(
        db,
        action="task.create",
        resource_type="audit_task",
        resource_id=task.id,
        actor=current_user,
        status="success",
        summary=f"创建扫描任务: {project.name}",
        details={
            "project_id": project.id,
            "task_type": task.task_type,
            "branch_name": task.branch_name,
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(task)

    # 获取用户配置（包含解密敏感字段）
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    config = result.scalar_one_or_none()
    user_config = {}
    if config:
        llm_config = json.loads(config.llm_config) if config.llm_config else {}
        other_config = json.loads(config.other_config) if config.other_config else {}
        # 解密敏感字段
        llm_config = decrypt_config(llm_config, SENSITIVE_LLM_FIELDS)
        other_config = decrypt_config(other_config, SENSITIVE_OTHER_FIELDS)
        user_config = {
            "llmConfig": llm_config,
            "otherConfig": other_config,
        }

    # 将扫描配置注入到 user_config 中，以便 scan_repo_task 使用
    if scan_request:
        user_config["scan_config"] = {
            "file_paths": scan_request.file_paths or [],
            "exclude_patterns": scan_request.exclude_patterns or [],
            "diff_base": (scan_request.diff_base.strip() or None)
            if scan_request.diff_base
            else None,
            "rule_set_id": scan_request.rule_set_id,
            "prompt_template_id": scan_request.prompt_template_id,
        }
    # Trigger Background Task
    background_tasks.add_task(scan_repo_task, task.id, AsyncSessionLocal, user_config)

    return {"task_id": task.id, "status": "started"}


# ============ ZIP文件管理端点 ============


class ZipFileMetaResponse(BaseModel):
    has_file: bool
    original_filename: str | None = None
    file_size: int | None = None
    uploaded_at: str | None = None


@router.get("/{id}/zip", response_model=ZipFileMetaResponse)
async def get_project_zip_info(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    获取项目ZIP文件信息
    """
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    # 获取元数据
    meta = await get_project_zip_meta(id, owner_id=project.owner_id)
    if meta:
        return {
            "has_file": True,
            "original_filename": meta.get("original_filename"),
            "file_size": meta.get("file_size"),
            "uploaded_at": meta.get("uploaded_at"),
        }

    return {"has_file": False}


def _open_temp_zip_writer(path: str) -> BinaryIO:
    return open(path, "wb")


def _cleanup_temp_zip(path: str) -> None:
    if os.path.exists(path):
        os.remove(path)


@router.post("/{id}/zip")
async def upload_project_zip(
    id: str,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
    request: _OptionalRequest = None,
) -> Any:
    """
    上传或更新项目ZIP文件
    """
    if not is_valid_project_id(id):
        raise HTTPException(status_code=400, detail="无效的项目 ID")
    project, _ = await require_project_permission(
        db,
        id,
        current_user,
        ProjectPermission.MANAGE_SOURCE,
        for_update=True,
        detail="无权操作此项目",
    )

    # 检查项目类型
    if project.source_type != "zip":
        raise HTTPException(status_code=400, detail="仅ZIP类型项目可以上传ZIP文件")

    # 验证文件类型
    filename = file.filename or ""
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="请上传ZIP格式文件")

    if request is not None:
        raw_content_length = request.headers.get("content-length")
        if raw_content_length:
            try:
                if int(raw_content_length) > MAX_ARCHIVE_BYTES:
                    raise HTTPException(status_code=400, detail="文件大小不能超过500MB")
            except ValueError:
                pass

    # 保存到临时文件（流式分块限制大小，超限立即中断并删除）
    temp_file_id = str(uuid.uuid4())
    temp_file_path = f"/tmp/{temp_file_id}.zip"
    upload_chunk_bytes = 1024 * 1024

    try:
        total_bytes = 0
        buffer = await asyncio.to_thread(_open_temp_zip_writer, temp_file_path)
        try:
            while True:
                chunk = await file.read(upload_chunk_bytes)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_ARCHIVE_BYTES:
                    raise HTTPException(status_code=400, detail="文件大小不能超过500MB")
                await asyncio.to_thread(buffer.write, chunk)
        finally:
            await asyncio.to_thread(buffer.close)

        # 检查文件大小
        file_size = await asyncio.to_thread(os.path.getsize, temp_file_path)
        if file_size > MAX_ARCHIVE_BYTES:
            raise HTTPException(status_code=400, detail="文件大小不能超过500MB")

        # 保存到持久化存储
        meta = await save_project_zip(id, temp_file_path, filename, owner_id=project.owner_id)
        _invalidate_cached_code_stats(id)

        return {
            "message": "ZIP文件上传成功",
            "original_filename": meta["original_filename"],
            "file_size": meta["file_size"],
            "uploaded_at": meta["uploaded_at"],
        }
    finally:
        # 清理临时文件
        await asyncio.to_thread(_cleanup_temp_zip, temp_file_path)


@router.delete("/{id}/zip")
async def delete_project_zip_file(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    删除项目ZIP文件
    """
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.MANAGE_SOURCE, detail="无权操作此项目"
    )

    deleted = await delete_project_zip(id)
    _invalidate_cached_code_stats(id)

    if deleted:
        return {"message": "ZIP文件已删除"}
    else:
        return {"message": "没有找到ZIP文件"}


# ============ 分支管理端点 ============


@router.get("/{id}/branches")
async def get_project_branches(
    id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """
    获取项目仓库的分支列表
    """
    project, _ = await require_project_permission(
        db, id, current_user, ProjectPermission.VIEW, detail="无权查看此项目"
    )

    # 检查是否为仓库类型项目
    if project.source_type != "repository":
        raise HTTPException(status_code=400, detail="仅仓库类型项目支持获取分支")

    if not project.repository_url:
        raise HTTPException(status_code=400, detail="项目未配置仓库地址")
    await _require_git_url(project.repository_url, project.repository_type)

    # 获取用户配置的 Token
    config_result = await db.execute(
        select(UserConfig).where(UserConfig.user_id == current_user.id)
    )
    config = config_result.scalar_one_or_none()

    other_config = {}
    if config and config.other_config:
        other_config = decrypt_config(json.loads(config.other_config), SENSITIVE_OTHER_FIELDS)

    repo_type = project.repository_type or "other"
    token = repository_token(repo_type, other_config, is_superuser=is_system_admin(current_user))
    scanner_token: Any = token

    # 详细日志
    print(f"[Branch] 项目: {project.name}, 类型: {repo_type}")

    try:
        if repo_type == "github":
            if not token:
                print("[Branch] 警告: GitHub Token 未配置，可能会遇到 API 限制")
            branches = await get_github_branches(project.repository_url, scanner_token)
        elif repo_type == "gitlab":
            if not token:
                print("[Branch] 警告: GitLab Token 未配置，可能无法访问私有仓库")
            branches = await get_gitlab_branches(project.repository_url, scanner_token)
        elif repo_type == "gitea":
            if not token:
                print("[Branch] 警告: Gitea Token 未配置，可能无法访问私有仓库")
            branches = await get_gitea_branches(project.repository_url, scanner_token)
        elif repo_type == "bitbucket":
            branches = await get_bitbucket_branches(project.repository_url, token)
        elif repo_type == "gitblit":
            if GitSSHOperations.is_ssh_url(project.repository_url):
                key = decrypt_sensitive_data(other_config.get("sshPrivateKey", ""))
                branches = await get_gitblit_branches(project.repository_url, ssh_private_key=key)
            else:
                branches = await get_gitblit_branches(project.repository_url, scanner_token)
        else:
            # 对于其他类型，返回默认分支
            print(f"[Branch] 仓库类型 '{repo_type}' 不支持获取分支，返回默认分支")
            branches = [project.default_branch or "main"]

        print(f"[Branch] 成功获取 {len(branches)} 个分支")

        # 将默认分支放在第一位
        default_branch = project.default_branch or "main"
        if default_branch in branches:
            branches.remove(default_branch)
            branches.insert(0, default_branch)

        return {"branches": branches, "default_branch": default_branch}

    except Exception as e:
        error_msg = redact_secrets(str(e))
        print(f"[Branch] 获取分支列表失败: {error_msg}")
        # 返回默认分支作为后备
        return {
            "branches": [project.default_branch or "main"],
            "default_branch": project.default_branch or "main",
            "error": "获取分支列表失败，已回退到默认分支",
        }


@router.get("/{project_id}/triage-memory")
async def get_project_triage_memory(
    project_id: str,
    verdict: Literal["confirmed", "false_positive"] | None = Query(default=None),
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """List persisted human triage memory entries and stats for a project."""
    project, _ = await require_project_permission(
        db, project_id, current_user, ProjectPermission.VIEW, detail="无权查看项目研判记忆"
    )
    mem = ProjectSecurityMemory()
    try:
        items = await asyncio.to_thread(
            mem.list_triage_memory, project.id, verdict=verdict, limit=limit
        )
        total = await asyncio.to_thread(mem.count_triage_memory, project.id, verdict=verdict)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=redact_secrets(str(exc))) from None
    stats = await asyncio.to_thread(mem.get_project_memory_stats, project.id)
    return {
        "project_id": project.id,
        "items": items,
        "total": total,
        "has_more": total > len(items),
        "stats": stats,
    }


@router.delete("/{project_id}/triage-memory/{entry_id}")
async def delete_project_triage_memory_entry(
    project_id: str,
    entry_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Delete a single persisted triage memory entry for a project."""
    project, _ = await require_project_permission(
        db,
        project_id,
        current_user,
        ProjectPermission.EDIT_PROJECT,
        detail="无权删除项目研判记忆",
    )
    mem = ProjectSecurityMemory()
    try:
        deleted = await asyncio.to_thread(mem.delete_triage_memory_entry, project.id, entry_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=redact_secrets(str(exc))) from None
    if not deleted:
        raise HTTPException(status_code=404, detail="研判记忆条目不存在")

    numeric_entry_id = int(entry_id)
    await record_audit_event(
        db,
        action="project.triage_memory.delete",
        resource_type="triage_memory",
        resource_id=str(numeric_entry_id),
        actor=current_user,
        status="success",
        summary=f"删除项目研判记忆条目: {project.name} #{numeric_entry_id}",
        details={"project_id": project.id, "entry_id": numeric_entry_id},
        commit=False,
    )
    await db.commit()
    return {
        "deleted": True,
        "project_id": project.id,
        "entry_id": numeric_entry_id,
    }
