"""Shared constants, logger, type aliases, and Pydantic schemas for database endpoints."""

import logging
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.models.agent_task import AgentFinding, AgentTask, AuditSastSignal, AuditSlice

logger = logging.getLogger("app.api.v1.endpoints.database")

MAX_IMPORT_BYTES = 50 * 1024 * 1024  # 50 MiB upload cap for JSON backup imports
_IMPORT_CHUNK_BYTES = 64 * 1024

_AgentRow = AgentTask | AuditSlice | AuditSastSignal | AgentFinding


class DatabaseExportResponse(BaseModel):
    """数据库导出响应"""

    export_date: str
    user_id: str
    data: dict[str, Any]

    model_config = ConfigDict(from_attributes=True)


class DatabaseStatsResponse(BaseModel):
    """数据库统计信息响应"""

    total_projects: int
    active_projects: int
    total_tasks: int
    completed_tasks: int
    pending_tasks: int
    running_tasks: int
    failed_tasks: int
    total_issues: int
    open_issues: int
    resolved_issues: int
    critical_issues: int
    high_issues: int
    medium_issues: int
    low_issues: int
    total_analyses: int
    total_members: int
    has_config: bool


class DatabaseHealthResponse(BaseModel):
    """数据库健康检查响应"""

    status: str  # healthy, warning, error
    database_connected: bool
    total_records: int
    last_backup_date: str | None
    issues: list[str]
    warnings: list[str]


class RetentionPolicyRequest(BaseModel):
    """数据保留策略请求参数"""

    task_days: int | None = Field(default=90, ge=7, le=3650)
    recycle_bin_days: int | None = Field(default=30, ge=1, le=3650)
    audit_log_days: int | None = Field(default=180, ge=7, le=3650)


__all__ = [
    "MAX_IMPORT_BYTES",
    "DatabaseExportResponse",
    "DatabaseHealthResponse",
    "DatabaseStatsResponse",
    "RetentionPolicyRequest",
    "_AgentRow",
    "_IMPORT_CHUNK_BYTES",
    "logger",
]
