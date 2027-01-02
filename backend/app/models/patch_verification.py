"""Models for project test profiles and sandboxed patch verification runs."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.db.base import Base


class ProjectTestProfile(Base):
    """Allowlisted containerized test profile configured for a project."""

    __tablename__ = "project_test_profiles"
    __table_args__ = (
        UniqueConstraint("project_id", "name", name="uq_project_test_profiles_project_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    preset: Mapped[str | None] = mapped_column(String(64), nullable=True)
    docker_image: Mapped[str] = mapped_column(String(255), nullable=False)
    command_argv: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    working_subdir: Mapped[str] = mapped_column(
        String(255), nullable=False, default=".", server_default="."
    )
    timeout_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=180, server_default="180"
    )
    network_disabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    created_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, onupdate=func.now()
    )

    def __repr__(self) -> str:
        return f"<ProjectTestProfile {self.project_id}:{self.name}>"


class PatchVerificationRun(Base):
    """Recorded execution of a candidate patch inside a project test profile."""

    __tablename__ = "patch_verification_runs"
    __table_args__ = (
        Index("ix_patch_verification_runs_project_created", "project_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    finding_kind: Mapped[str | None] = mapped_column(String(32), nullable=True)
    finding_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    task_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    profile_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("project_test_profiles.id", ondelete="SET NULL"),
        nullable=True,
    )
    profile_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    actor_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    source_tree_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    patch_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verification_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="tests_only", server_default="tests_only"
    )
    poc_before_outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)
    poc_after_outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)
    poc_before_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    poc_after_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[str] = mapped_column(String(48), nullable=False)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    summary: Mapped[str] = mapped_column(String(512), nullable=False, default="", server_default="")
    stdout_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    stderr_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    def __repr__(self) -> str:
        return f"<PatchVerificationRun {self.project_id} outcome={self.outcome}>"
