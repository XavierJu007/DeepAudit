"""ORM models for ShadowLens v31.0 incremental repository indexes and audit regression diffs."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.db.base import Base


class RepoIndexSnapshot(Base):
    """Persisted metadata pointing at a content-hashed incremental CodeIndex SQLite cache."""

    __tablename__ = "repo_index_snapshots"
    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "repo_fingerprint",
            name="uq_repo_index_snapshots_project_fingerprint",
        ),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[str] = mapped_column(
        String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    repo_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    tree_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    index_db_path: Mapped[str] = mapped_column(Text, nullable=False)
    file_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    symbol_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    call_edge_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    language_counts_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="{}", server_default="{}"
    )
    last_indexed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    def __repr__(self) -> str:
        return f"<RepoIndexSnapshot {self.project_id}:{self.repo_fingerprint[:12]}>"


class AuditRegressionSnapshot(Base):
    """Persisted finding diff summary between two audit tasks for the same project."""

    __tablename__ = "audit_regression_snapshots"
    __table_args__ = (
        Index("ix_audit_regression_snapshots_project_created", "project_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[str] = mapped_column(
        String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    base_task_id: Mapped[str] = mapped_column(String, nullable=False)
    target_task_id: Mapped[str] = mapped_column(String, nullable=False)
    new_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    fixed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    persisted_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    reopened_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    verified_patch_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    summary_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="{}", server_default="{}"
    )
    diff_payload_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="{}", server_default="{}"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    def __repr__(self) -> str:
        return f"<AuditRegressionSnapshot {self.project_id} {self.base_task_id}->{self.target_task_id}>"
