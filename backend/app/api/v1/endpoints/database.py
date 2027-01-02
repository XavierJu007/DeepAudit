"""
数据库管理API端点
提供数据导出、导入、清空等功能
"""

import json as json
import logging as logging
from collections.abc import Sequence as Sequence
from datetime import UTC as UTC
from datetime import datetime as datetime
from typing import Any as Any
from uuid import NAMESPACE_URL as NAMESPACE_URL
from uuid import uuid4 as uuid4
from uuid import uuid5 as uuid5

from cryptography.fernet import InvalidToken as InvalidToken
from fastapi import APIRouter as APIRouter
from fastapi import Depends as Depends
from fastapi import File as File
from fastapi import HTTPException as HTTPException
from fastapi import Request as Request
from fastapi import UploadFile as UploadFile
from pydantic import BaseModel as BaseModel
from pydantic import ConfigDict as ConfigDict
from pydantic import Field as Field
from pydantic import ValidationError as ValidationError
from sqlalchemy import DateTime as DateTime
from sqlalchemy import insert as insert
from sqlalchemy.ext.asyncio import AsyncSession as AsyncSession
from sqlalchemy.future import select as select
from sqlalchemy.orm import selectinload as selectinload

from app.api import deps as deps
from app.api.v1.endpoints.config import LLMConfigSchema as LLMConfigSchema
from app.api.v1.endpoints.config import OtherConfigSchema as OtherConfigSchema
from app.core.encryption import SENSITIVE_LLM_FIELDS as SENSITIVE_LLM_FIELDS
from app.core.encryption import SENSITIVE_OTHER_FIELDS as SENSITIVE_OTHER_FIELDS
from app.core.encryption import encrypt_config as encrypt_config
from app.core.encryption import protect_embedding_key as protect_embedding_key
from app.core.encryption import protect_ssh_key as protect_ssh_key
from app.core.encryption import reencrypt_value as reencrypt_value
from app.core.encryption import without_embedding_key as without_embedding_key
from app.core.encryption import without_ssh_key as without_ssh_key
from app.db.session import get_db as get_db
from app.models.agent_task import AgentFinding as AgentFinding
from app.models.agent_task import AgentTask as AgentTask
from app.models.agent_task import AuditSastSignal as AuditSastSignal
from app.models.agent_task import AuditSlice as AuditSlice
from app.models.analysis import InstantAnalysis as InstantAnalysis
from app.models.audit import AuditIssue as AuditIssue
from app.models.audit import AuditTask as AuditTask
from app.models.project import Project as Project
from app.models.project import ProjectMember as ProjectMember
from app.models.user import User as User
from app.models.user_config import UserConfig as UserConfig
from app.services.llm.allowlist_store import (
    load_runtime_allowed_endpoints as load_runtime_allowed_endpoints,
)
from app.services.retention_service import execute_retention as execute_retention
from app.services.retention_service import preview_retention as preview_retention
from app.services.zip_storage import is_valid_project_id as is_valid_project_id
from app.services.zip_storage import (
    stage_project_zip_deletions as stage_project_zip_deletions,
)
from app.services.zip_storage import (
    zip_id_aliases_existing_files as zip_id_aliases_existing_files,
)
from app.utils.git_transport import parse_git_target as parse_git_target

from .database_pkg.agent_backup import _export_agent_row as _export_agent_row
from .database_pkg.agent_backup import _import_agent_records as _import_agent_records
from .database_pkg.agent_backup import _owned_import_project as _owned_import_project
from .database_pkg.agent_backup import _remapped_backup_id as _remapped_backup_id
from .database_pkg.agent_backup import _resolve_import_task_id as _resolve_import_task_id
from .database_pkg.agent_backup import _resolve_scoped_target_id as _resolve_scoped_target_id
from .database_pkg.agent_backup import _restore_agent_row as _restore_agent_row
from .database_pkg.agent_backup import _restore_timestamp as _restore_timestamp
from .database_pkg.agent_backup import _validate_agent_id as _validate_agent_id
from .database_pkg.export_routes import export_database as export_database
from .database_pkg.import_routes import import_database as import_database
from .database_pkg.import_validation import (
    _ROLE_MODEL_API_KEY_FIELDS as _ROLE_MODEL_API_KEY_FIELDS,
)
from .database_pkg.import_validation import (
    _ROLE_MODEL_FIELD_ALIASES as _ROLE_MODEL_FIELD_ALIASES,
)
from .database_pkg.import_validation import (
    _canonicalize_role_models_for_import as _canonicalize_role_models_for_import,
)
from .database_pkg.import_validation import (
    _protect_role_models_for_import as _protect_role_models_for_import,
)
from .database_pkg.import_validation import (
    _validate_import_programming_languages as _validate_import_programming_languages,
)
from .database_pkg.import_validation import (
    _validate_import_repository_url as _validate_import_repository_url,
)
from .database_pkg.import_validation import (
    _validate_imported_user_config as _validate_imported_user_config,
)
from .database_pkg.maintenance_routes import check_database_health as check_database_health
from .database_pkg.maintenance_routes import clear_database as clear_database
from .database_pkg.maintenance_routes import execute_data_retention as execute_data_retention
from .database_pkg.maintenance_routes import get_database_stats as get_database_stats
from .database_pkg.maintenance_routes import preview_data_retention as preview_data_retention
from .database_pkg.schemas import _IMPORT_CHUNK_BYTES as _IMPORT_CHUNK_BYTES
from .database_pkg.schemas import MAX_IMPORT_BYTES as MAX_IMPORT_BYTES
from .database_pkg.schemas import DatabaseExportResponse as DatabaseExportResponse
from .database_pkg.schemas import DatabaseHealthResponse as DatabaseHealthResponse
from .database_pkg.schemas import DatabaseStatsResponse as DatabaseStatsResponse
from .database_pkg.schemas import RetentionPolicyRequest as RetentionPolicyRequest
from .database_pkg.schemas import _AgentRow as _AgentRow
from .database_pkg.schemas import logger as logger

router = APIRouter()
router.add_api_route(
    "/export",
    export_database,
    methods=["GET"],
    response_model=DatabaseExportResponse,
)
router.add_api_route("/import", import_database, methods=["POST"])
router.add_api_route("/clear", clear_database, methods=["DELETE"])
router.add_api_route(
    "/stats",
    get_database_stats,
    methods=["GET"],
    response_model=DatabaseStatsResponse,
)
router.add_api_route(
    "/health",
    check_database_health,
    methods=["GET"],
    response_model=DatabaseHealthResponse,
)
router.add_api_route("/retention/preview", preview_data_retention, methods=["POST"])
router.add_api_route("/retention/execute", execute_data_retention, methods=["POST"])

__all__ = [
    "APIRouter",
    "AgentFinding",
    "AgentTask",
    "Any",
    "AsyncSession",
    "AuditIssue",
    "AuditSastSignal",
    "AuditSlice",
    "AuditTask",
    "BaseModel",
    "ConfigDict",
    "DatabaseExportResponse",
    "DatabaseHealthResponse",
    "DatabaseStatsResponse",
    "DateTime",
    "Depends",
    "Field",
    "File",
    "HTTPException",
    "InstantAnalysis",
    "InvalidToken",
    "LLMConfigSchema",
    "MAX_IMPORT_BYTES",
    "NAMESPACE_URL",
    "OtherConfigSchema",
    "Project",
    "ProjectMember",
    "Request",
    "RetentionPolicyRequest",
    "SENSITIVE_LLM_FIELDS",
    "SENSITIVE_OTHER_FIELDS",
    "Sequence",
    "UTC",
    "UploadFile",
    "User",
    "UserConfig",
    "ValidationError",
    "_AgentRow",
    "_IMPORT_CHUNK_BYTES",
    "_ROLE_MODEL_API_KEY_FIELDS",
    "_ROLE_MODEL_FIELD_ALIASES",
    "_canonicalize_role_models_for_import",
    "_export_agent_row",
    "_import_agent_records",
    "_owned_import_project",
    "_protect_role_models_for_import",
    "_remapped_backup_id",
    "_resolve_import_task_id",
    "_resolve_scoped_target_id",
    "_restore_agent_row",
    "_restore_timestamp",
    "_validate_agent_id",
    "_validate_import_programming_languages",
    "_validate_import_repository_url",
    "_validate_imported_user_config",
    "check_database_health",
    "clear_database",
    "datetime",
    "deps",
    "encrypt_config",
    "execute_data_retention",
    "execute_retention",
    "export_database",
    "get_database_stats",
    "get_db",
    "import_database",
    "insert",
    "is_valid_project_id",
    "json",
    "load_runtime_allowed_endpoints",
    "logger",
    "logging",
    "parse_git_target",
    "preview_data_retention",
    "preview_retention",
    "protect_embedding_key",
    "protect_ssh_key",
    "reencrypt_value",
    "router",
    "select",
    "selectinload",
    "stage_project_zip_deletions",
    "uuid4",
    "uuid5",
    "without_embedding_key",
    "without_ssh_key",
    "zip_id_aliases_existing_files",
]
