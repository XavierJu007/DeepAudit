from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.user import User


def source_position(value: object, maximum: int = 2**31 - 1) -> int | None:
    """Normalize optional one-based coordinates before binding PostgreSQL integers."""
    if isinstance(value, str):
        value = value.strip()
        if len(value) > 10 or not value.isascii() or not value.isdecimal():
            return None
        value = int(value)
    return value if isinstance(value, int) and type(value) is int and 1 <= value <= maximum else None


class AuditTask(Base):
    __tablename__ = "audit_tasks"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[str] = mapped_column(String, ForeignKey("projects.id"), nullable=False)
    created_by: Mapped[str] = mapped_column(String, ForeignKey("users.id"), nullable=False)

    task_type: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="pending", index=True, nullable=True)
    branch_name: Mapped[str | None] = mapped_column(String, nullable=True)

    exclude_patterns: Mapped[str] = mapped_column(Text, default="[]", nullable=True)
    scan_config: Mapped[str] = mapped_column(Text, default="{}", nullable=True)

    # Stats
    total_files: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    scanned_files: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    total_lines: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    issues_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    quality_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=True)
    tokens_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    tokens_prompt: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    tokens_completion: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    tokens_cached: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    estimated_cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    diff_base: Mapped[str | None] = mapped_column(String(255), nullable=True)
    provenance: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )

    # Relationships
    project: Mapped[Project] = relationship("Project", back_populates="tasks")
    creator: Mapped[User] = relationship("User", foreign_keys=[created_by])
    issues: Mapped[list[AuditIssue]] = relationship(
        "AuditIssue", back_populates="task", cascade="all, delete-orphan"
    )


class AuditIssue(Base):
    __tablename__ = "audit_issues"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(String, ForeignKey("audit_tasks.id"), nullable=False)

    file_path: Mapped[str] = mapped_column(String, nullable=False)
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    column_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    issue_type: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, nullable=False)  # critical, high, medium, low

    # 问题信息
    title: Mapped[str | None] = mapped_column(String, nullable=True)  # 问题标题
    message: Mapped[str | None] = mapped_column(Text, nullable=True)  # 兼容旧字段，同title
    description: Mapped[str | None] = mapped_column(Text, nullable=True)  # 详细描述
    suggestion: Mapped[str | None] = mapped_column(Text, nullable=True)  # 修复建议
    code_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)  # 问题代码片段
    code_context: Mapped[str | None] = mapped_column(Text, nullable=True)
    fix_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    counter_evidence: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    grounding_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    ai_explanation: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )  # AI解释（JSON格式的xai字段）

    status: Mapped[str] = mapped_column(
        String, default="open", nullable=True
    )  # open, confirmed, suspicious, false_positive, resolved
    resolved_by: Mapped[str | None] = mapped_column(String, ForeignKey("users.id"), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )

    # Relationships
    task: Mapped[AuditTask] = relationship("AuditTask", back_populates="issues")
    resolver: Mapped[User | None] = relationship("User", foreign_keys=[resolved_by])
