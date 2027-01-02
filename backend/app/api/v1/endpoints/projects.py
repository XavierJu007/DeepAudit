"""Project REST API facade preserving routes, schemas, and monkeypatch compatibility."""

import asyncio as asyncio
import json as json
import os as os
import uuid as uuid
import zipfile as zipfile
from datetime import UTC as UTC
from datetime import datetime as datetime
from pathlib import Path as Path
from typing import (
    TYPE_CHECKING as TYPE_CHECKING,
)
from typing import (
    Annotated as Annotated,
)
from typing import (
    Any as Any,
)
from typing import (
    BinaryIO as BinaryIO,
)
from typing import (
    Literal as Literal,
)

from fastapi import (
    APIRouter as APIRouter,
)
from fastapi import (
    BackgroundTasks as BackgroundTasks,
)
from fastapi import (
    Depends as Depends,
)
from fastapi import (
    File as File,
)
from fastapi import (
    HTTPException as HTTPException,
)
from fastapi import (
    Query as Query,
)
from fastapi import (
    Request as Request,
)
from fastapi import (
    Response as Response,
)
from fastapi import (
    UploadFile as UploadFile,
)
from fastapi.responses import JSONResponse as JSONResponse
from pydantic import BaseModel as BaseModel
from pydantic import ConfigDict as ConfigDict
from sqlalchemy import func as func
from sqlalchemy import or_ as or_
from sqlalchemy import union_all as union_all
from sqlalchemy.ext.asyncio import AsyncSession as AsyncSession
from sqlalchemy.future import select as select
from sqlalchemy.orm import selectinload as selectinload

from app.api import deps as deps
from app.core.config import settings as settings
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS as SENSITIVE_LLM_FIELDS,
)
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS as SENSITIVE_OTHER_FIELDS,
)
from app.core.encryption import (
    decrypt_config as decrypt_config,
)
from app.core.encryption import (
    decrypt_sensitive_data as decrypt_sensitive_data,
)
from app.core.permissions import (
    ProjectPermission as ProjectPermission,
)
from app.core.permissions import (
    accessible_projects_filter as accessible_projects_filter,
)
from app.core.permissions import (
    compute_project_capabilities as compute_project_capabilities,
)
from app.core.permissions import (
    is_system_admin as is_system_admin,
)
from app.core.permissions import (
    require_project_permission as require_project_permission,
)
from app.core.permissions import (
    resolve_project_role as resolve_project_role,
)
from app.db.session import AsyncSessionLocal as AsyncSessionLocal
from app.db.session import get_db as get_db
from app.models.agent_task import (
    AgentFinding as AgentFinding,
)
from app.models.agent_task import (
    AgentTask as AgentTask,
)
from app.models.agent_task import (
    AgentTaskStatus as AgentTaskStatus,
)
from app.models.audit import AuditIssue as AuditIssue
from app.models.audit import AuditTask as AuditTask
from app.models.project import Project as Project
from app.models.project import ProjectMember as ProjectMember
from app.models.user import User as User
from app.models.user_config import UserConfig as UserConfig
from app.services.archive import MAX_ARCHIVE_BYTES as MAX_ARCHIVE_BYTES
from app.services.audit_engine.project_security_memory import (
    ProjectSecurityMemory as ProjectSecurityMemory,
)
from app.services.audit_engine.route_matrix import (
    empty_route_matrix as empty_route_matrix,
)
from app.services.audit_engine.route_matrix import (
    extract_route_matrix as extract_route_matrix,
)
from app.services.audit_engine.route_matrix import (
    extract_route_matrix_from_zip as extract_route_matrix_from_zip,
)
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace as cleanup_workspace,
)
from app.services.audit_engine.workspace_loader import (
    load_project_workspace as load_project_workspace,
)
from app.services.audit_log_service import record_audit_event as record_audit_event
from app.services.code_stats import (
    _invalidate_cached_code_stats as _invalidate_cached_code_stats,
)
from app.services.code_stats import (
    compute_code_stats_from_zip as compute_code_stats_from_zip,
)
from app.services.code_stats import (
    get_cached_project_code_stats as get_cached_project_code_stats,
)
from app.services.git_ssh_service import GitSSHOperations as GitSSHOperations
from app.services.llm.allowlist_store import (
    load_runtime_allowed_endpoints as load_runtime_allowed_endpoints,
)
from app.services.sbom_service import (
    build_empty_cyclonedx_sbom as build_empty_cyclonedx_sbom,
)
from app.services.sbom_service import (
    generate_cyclonedx_sbom as generate_cyclonedx_sbom,
)
from app.services.sbom_service import (
    safe_sbom_filename as safe_sbom_filename,
)
from app.services.scanner import (
    get_bitbucket_branches as get_bitbucket_branches,
)
from app.services.scanner import (
    get_bitbucket_files as get_bitbucket_files,
)
from app.services.scanner import (
    get_gitblit_branches as get_gitblit_branches,
)
from app.services.scanner import (
    get_gitblit_files as get_gitblit_files,
)
from app.services.scanner import (
    get_gitea_branches as get_gitea_branches,
)
from app.services.scanner import (
    get_gitea_files as get_gitea_files,
)
from app.services.scanner import (
    get_github_branches as get_github_branches,
)
from app.services.scanner import (
    get_github_files as get_github_files,
)
from app.services.scanner import (
    get_gitlab_branches as get_gitlab_branches,
)
from app.services.scanner import (
    get_gitlab_files as get_gitlab_files,
)
from app.services.scanner import (
    is_text_file as is_text_file,
)
from app.services.scanner import (
    scan_repo_task as scan_repo_task,
)
from app.services.scanner import (
    should_exclude as should_exclude,
)
from app.services.zip_storage import (
    delete_project_zip as delete_project_zip,
)
from app.services.zip_storage import (
    get_project_zip_meta as get_project_zip_meta,
)
from app.services.zip_storage import (
    is_valid_project_id as is_valid_project_id,
)
from app.services.zip_storage import (
    open_project_zip as open_project_zip,
)
from app.services.zip_storage import (
    save_project_zip as save_project_zip,
)
from app.utils.async_utils import prepare_in_thread as prepare_in_thread
from app.utils.git_transport import validate_git_url as validate_git_url
from app.utils.redaction import redact_secrets as redact_secrets
from app.utils.repo_utils import repository_token as repository_token

from .projects_pkg.artifacts import _extract_task_code_stats as _extract_task_code_stats
from .projects_pkg.artifacts import _sbom_json_response as _sbom_json_response
from .projects_pkg.artifacts import get_project_code_stats as get_project_code_stats
from .projects_pkg.artifacts import get_project_route_matrix as get_project_route_matrix
from .projects_pkg.artifacts import get_project_sbom as get_project_sbom
from .projects_pkg.crud import create_project as create_project
from .projects_pkg.crud import delete_project as delete_project
from .projects_pkg.crud import get_stats as get_stats
from .projects_pkg.crud import permanently_delete_project as permanently_delete_project
from .projects_pkg.crud import read_deleted_projects as read_deleted_projects
from .projects_pkg.crud import read_project as read_project
from .projects_pkg.crud import read_projects as read_projects
from .projects_pkg.crud import restore_project as restore_project
from .projects_pkg.crud import update_project as update_project
from .projects_pkg.repo_inspection import get_project_branches as get_project_branches
from .projects_pkg.repo_inspection import get_project_files as get_project_files
from .projects_pkg.schemas import OwnerSchema as OwnerSchema
from .projects_pkg.schemas import ProjectCreate as ProjectCreate
from .projects_pkg.schemas import ProjectResponse as ProjectResponse
from .projects_pkg.schemas import ProjectUpdate as ProjectUpdate
from .projects_pkg.schemas import ScanRequest as ScanRequest
from .projects_pkg.schemas import StatsResponse as StatsResponse
from .projects_pkg.schemas import ZipFileMetaResponse as ZipFileMetaResponse
from .projects_pkg.schemas import _OptionalRequest as _OptionalRequest
from .projects_pkg.schemas import _OptionalResponse as _OptionalResponse
from .projects_pkg.schemas import _require_git_url as _require_git_url
from .projects_pkg.schemas import _serialize_project as _serialize_project
from .projects_pkg.triage_memory import (
    delete_project_triage_memory_entry as delete_project_triage_memory_entry,
)
from .projects_pkg.triage_memory import get_project_triage_memory as get_project_triage_memory
from .projects_pkg.zip_and_scan import _cleanup_temp_zip as _cleanup_temp_zip
from .projects_pkg.zip_and_scan import _open_temp_zip_writer as _open_temp_zip_writer
from .projects_pkg.zip_and_scan import delete_project_zip_file as delete_project_zip_file
from .projects_pkg.zip_and_scan import get_project_zip_info as get_project_zip_info
from .projects_pkg.zip_and_scan import scan_project as scan_project
from .projects_pkg.zip_and_scan import upload_project_zip as upload_project_zip

# Register routes in exact pre-split order (do not reorder).
router = APIRouter()
router.add_api_route("/", create_project, methods=["POST"], response_model=ProjectResponse)
router.add_api_route("/", read_projects, methods=["GET"], response_model=list[ProjectResponse])
router.add_api_route(
    "/deleted", read_deleted_projects, methods=["GET"], response_model=list[ProjectResponse]
)
router.add_api_route("/stats", get_stats, methods=["GET"], response_model=StatsResponse)
router.add_api_route("/{id}", read_project, methods=["GET"], response_model=ProjectResponse)
router.add_api_route("/{id}", update_project, methods=["PUT"], response_model=ProjectResponse)
router.add_api_route("/{id}", delete_project, methods=["DELETE"])
router.add_api_route("/{id}/restore", restore_project, methods=["POST"])
router.add_api_route("/{id}/permanent", permanently_delete_project, methods=["DELETE"])
router.add_api_route("/{id}/files", get_project_files, methods=["GET"])
router.add_api_route("/{id}/route-matrix", get_project_route_matrix, methods=["GET"])
router.add_api_route("/{id}/code-stats", get_project_code_stats, methods=["GET"])
router.add_api_route("/{id}/sbom", get_project_sbom, methods=["GET"])
router.add_api_route("/{id}/scan", scan_project, methods=["POST"])
router.add_api_route(
    "/{id}/zip", get_project_zip_info, methods=["GET"], response_model=ZipFileMetaResponse
)
router.add_api_route("/{id}/zip", upload_project_zip, methods=["POST"])
router.add_api_route("/{id}/zip", delete_project_zip_file, methods=["DELETE"])
router.add_api_route("/{id}/branches", get_project_branches, methods=["GET"])
router.add_api_route("/{project_id}/triage-memory", get_project_triage_memory, methods=["GET"])
router.add_api_route(
    "/{project_id}/triage-memory/{entry_id}",
    delete_project_triage_memory_entry,
    methods=["DELETE"],
)

__all__ = [
    "APIRouter",
    "AgentFinding",
    "AgentTask",
    "AgentTaskStatus",
    "Annotated",
    "Any",
    "AsyncSession",
    "AsyncSessionLocal",
    "AuditIssue",
    "AuditTask",
    "BackgroundTasks",
    "BaseModel",
    "BinaryIO",
    "ConfigDict",
    "Depends",
    "File",
    "GitSSHOperations",
    "HTTPException",
    "JSONResponse",
    "Literal",
    "MAX_ARCHIVE_BYTES",
    "OwnerSchema",
    "Path",
    "Project",
    "ProjectCreate",
    "ProjectMember",
    "ProjectPermission",
    "ProjectResponse",
    "ProjectSecurityMemory",
    "ProjectUpdate",
    "Query",
    "Request",
    "Response",
    "SENSITIVE_LLM_FIELDS",
    "SENSITIVE_OTHER_FIELDS",
    "ScanRequest",
    "StatsResponse",
    "TYPE_CHECKING",
    "UTC",
    "UploadFile",
    "User",
    "UserConfig",
    "ZipFileMetaResponse",
    "_OptionalRequest",
    "_OptionalResponse",
    "_cleanup_temp_zip",
    "_extract_task_code_stats",
    "_invalidate_cached_code_stats",
    "_open_temp_zip_writer",
    "_require_git_url",
    "_sbom_json_response",
    "_serialize_project",
    "accessible_projects_filter",
    "asyncio",
    "build_empty_cyclonedx_sbom",
    "cleanup_workspace",
    "compute_code_stats_from_zip",
    "compute_project_capabilities",
    "create_project",
    "datetime",
    "decrypt_config",
    "decrypt_sensitive_data",
    "delete_project",
    "delete_project_triage_memory_entry",
    "delete_project_zip",
    "delete_project_zip_file",
    "deps",
    "empty_route_matrix",
    "extract_route_matrix",
    "extract_route_matrix_from_zip",
    "func",
    "generate_cyclonedx_sbom",
    "get_bitbucket_branches",
    "get_bitbucket_files",
    "get_cached_project_code_stats",
    "get_db",
    "get_gitblit_branches",
    "get_gitblit_files",
    "get_gitea_branches",
    "get_gitea_files",
    "get_github_branches",
    "get_github_files",
    "get_gitlab_branches",
    "get_gitlab_files",
    "get_project_branches",
    "get_project_code_stats",
    "get_project_files",
    "get_project_route_matrix",
    "get_project_sbom",
    "get_project_triage_memory",
    "get_project_zip_info",
    "get_stats",
    "is_system_admin",
    "is_text_file",
    "is_valid_project_id",
    "json",
    "load_project_workspace",
    "load_runtime_allowed_endpoints",
    "open_project_zip",
    "or_",
    "os",
    "permanently_delete_project",
    "prepare_in_thread",
    "read_deleted_projects",
    "read_project",
    "read_projects",
    "record_audit_event",
    "redact_secrets",
    "repository_token",
    "require_project_permission",
    "resolve_project_role",
    "restore_project",
    "router",
    "safe_sbom_filename",
    "save_project_zip",
    "scan_project",
    "scan_repo_task",
    "select",
    "selectinload",
    "settings",
    "should_exclude",
    "union_all",
    "update_project",
    "upload_project_zip",
    "uuid",
    "validate_git_url",
    "zipfile",
]
