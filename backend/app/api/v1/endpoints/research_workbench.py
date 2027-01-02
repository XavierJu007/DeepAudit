"""Interactive researcher workbench REST endpoints (Wave 11B)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import socket
import tempfile
import uuid
import zipfile
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import docker.errors
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
)
from app.core.permissions import (
    ProjectPermission,
    accessible_projects_filter,
    get_project_effective_role,
    has_project_permission,
    is_system_admin,
)
from app.db.session import get_db
from app.models.agent_task import AgentFinding, AgentTask, CriticVerdict
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import ArchiveError, extract_zip
from app.services.audit_engine.blind_reproducer import is_private_staging_env_allowed
from app.services.audit_engine.copilot_service import (
    MAX_SOURCE_PREVIEW_LINES,
    CopilotUnavailableError,
    ask_copilot,
    build_copilot_llm_service,
    detect_source_language,
    get_copilot_history,
    normalize_repo_rel_path,
    read_source_file_lines,
)
from app.services.audit_engine.poc_replay_service import (
    DEFAULT_HTTP_TIMEOUT_SECONDS,
    DEFAULT_SANDBOX_TIMEOUT_SECONDS,
    build_regression_pack,
    redact_http_headers,
    replay_http_target,
    replay_in_sandbox,
    validate_http_replay_request,
)
from app.services.audit_engine.poc_template_synthesizer import classify_poc_format
from app.services.audit_engine.variant_sweeper import (
    VariantMatch,
    derive_variant_pattern,
    sweep_workspace_variants,
)
from app.services.audit_engine.workspace_loader import (
    _WORKSPACE_ROOT,
    cleanup_workspace,
    load_project_workspace,
)
from app.services.audit_log_service import record_audit_event
from app.services.zip_storage import open_project_zip
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

from .research_workbench_pkg.replay_and_regression import (
    generate_finding_regression_pack,
    replay_finding_poc,
)
from .research_workbench_pkg.replay_and_regression import (
    router as _replay_and_regression_router,
)
from .research_workbench_pkg.schemas import (
    CopilotAskRequest,
    CopilotAskResponse,
    CopilotCitedLocation,
    CopilotHistoryResponse,
    CopilotPromotedFinding,
    CopilotToolCallSummary,
    FindingReplayRequest,
    RegressionPackRequest,
    RegressionPackResponse,
    SourceFileFindingRefResponse,
    SourceFileLineResponse,
    SourceFileResponse,
    VariantSweepMatchResponse,
    VariantSweepRequest,
    VariantSweepResponse,
)
from .research_workbench_pkg.source_and_copilot import (
    copilot_ask,
    copilot_history,
    get_task_source_file,
)
from .research_workbench_pkg.source_and_copilot import (
    router as _source_and_copilot_router,
)
from .research_workbench_pkg.ssrf import (
    _CGNAT_NETWORK,
    _CLOUD_METADATA_HOSTS,
    _EMBEDDED_IPV4_PREFIXES,
    _LOCAL_REPLAY_SUFFIXES,
    _UNICODE_DOTS,
    _embedded_ipv4_addresses,
    _is_cloud_metadata_ip,
    _is_non_public_replay_ip,
    _normalize_replay_ip,
    _PinnedReplayTransport,
    _ReplaySSRFBlockedError,
    _validate_and_resolve_replay_url_sync,
)
from .research_workbench_pkg.variant_sweep import (
    MAX_SIBLING_PROJECTS,
    finding_variant_sweep,
)
from .research_workbench_pkg.variant_sweep import (
    router as _variant_sweep_router,
)
from .research_workbench_pkg.workspace import (
    _client_ip,
    _extract_archive_file,
    _find_existing_task_workspace,
    _get_authorized_task,
    _get_task_finding,
    _unwrap_single_root,
    open_project_workspace,
)

# Optional test hook for injecting httpx.MockTransport without monkeypatching httpx globally.
_http_replay_transport: httpx.AsyncBaseTransport | None = None

# Register routes in exact pre-split order.
router = APIRouter()
router.include_router(_source_and_copilot_router)
router.include_router(_variant_sweep_router)
router.include_router(_replay_and_regression_router)

__all__ = [
    "APIRouter",
    "AgentFinding",
    "AgentTask",
    "Any",
    "ArchiveError",
    "AsyncIterator",
    "AsyncSession",
    "BaseModel",
    "CopilotAskRequest",
    "CopilotAskResponse",
    "CopilotCitedLocation",
    "CopilotHistoryResponse",
    "CopilotPromotedFinding",
    "CopilotToolCallSummary",
    "CopilotUnavailableError",
    "CriticVerdict",
    "DEFAULT_HTTP_TIMEOUT_SECONDS",
    "DEFAULT_SANDBOX_TIMEOUT_SECONDS",
    "Depends",
    "Field",
    "FindingReplayRequest",
    "HTTPException",
    "Literal",
    "MAX_SIBLING_PROJECTS",
    "MAX_SOURCE_PREVIEW_LINES",
    "Path",
    "Project",
    "ProjectPermission",
    "Query",
    "RegressionPackRequest",
    "RegressionPackResponse",
    "Request",
    "SENSITIVE_OTHER_FIELDS",
    "Sequence",
    "SourceFileFindingRefResponse",
    "SourceFileLineResponse",
    "SourceFileResponse",
    "User",
    "UserConfig",
    "VariantMatch",
    "VariantSweepMatchResponse",
    "VariantSweepRequest",
    "VariantSweepResponse",
    "_CGNAT_NETWORK",
    "_CLOUD_METADATA_HOSTS",
    "_EMBEDDED_IPV4_PREFIXES",
    "_LOCAL_REPLAY_SUFFIXES",
    "_PinnedReplayTransport",
    "_ReplaySSRFBlockedError",
    "_UNICODE_DOTS",
    "_WORKSPACE_ROOT",
    "_client_ip",
    "_embedded_ipv4_addresses",
    "_extract_archive_file",
    "_find_existing_task_workspace",
    "_get_authorized_task",
    "_get_task_finding",
    "_http_replay_transport",
    "_is_cloud_metadata_ip",
    "_is_non_public_replay_ip",
    "_normalize_replay_ip",
    "_unwrap_single_root",
    "_validate_and_resolve_replay_url_sync",
    "accessible_projects_filter",
    "ask_copilot",
    "asynccontextmanager",
    "asyncio",
    "build_copilot_llm_service",
    "build_regression_pack",
    "classify_poc_format",
    "cleanup_workspace",
    "copilot_ask",
    "copilot_history",
    "decrypt_config",
    "decrypt_sensitive_data",
    "deps",
    "derive_variant_pattern",
    "detect_source_language",
    "docker",
    "extract_zip",
    "finding_variant_sweep",
    "generate_finding_regression_pack",
    "get_copilot_history",
    "get_db",
    "get_project_effective_role",
    "get_task_source_file",
    "has_project_permission",
    "httpx",
    "ipaddress",
    "is_private_staging_env_allowed",
    "is_system_admin",
    "json",
    "load_project_workspace",
    "normalize_repo_rel_path",
    "open_project_workspace",
    "open_project_zip",
    "os",
    "read_source_file_lines",
    "record_audit_event",
    "redact_http_headers",
    "redact_secrets",
    "replay_finding_poc",
    "replay_http_target",
    "replay_in_sandbox",
    "repository_token",
    "router",
    "select",
    "socket",
    "sweep_workspace_variants",
    "tempfile",
    "urlsplit",
    "uuid",
    "validate_git_url",
    "validate_http_replay_request",
    "zipfile",
]
