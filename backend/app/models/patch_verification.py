"""Models for project test profiles and sandboxed patch verification runs."""

import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    true,
)
from sqlalchemy.sql import func

from app.db.base import Base


class ProjectTestProfile(Base):
    """Allowlisted containerized test profile configured for a project."""

    __tablename__ = "project_test_profiles"
    __table_args__ = (
        UniqueConstraint("project_id", "name", name="uq_project_test_profiles_project_name"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(128), nullable=False)
    preset = Column(String(64), nullable=True)
    docker_image = Column(String(255), nullable=False)
    command_argv = Column(JSON, nullable=False)
    working_subdir = Column(String(255), nullable=False, default=".", server_default=".")
    timeout_seconds = Column(Integer, nullable=False, default=180, server_default="180")
    network_disabled = Column(Boolean, nullable=False, default=True, server_default=true())
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())
    created_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=True, onupdate=func.now())

    def __repr__(self) -> str:
        return f"<ProjectTestProfile {self.project_id}:{self.name}>"


class PatchVerificationRun(Base):
    """Recorded execution of a candidate patch inside a project test profile."""

    __tablename__ = "patch_verification_runs"
    __table_args__ = (
        Index("ix_patch_verification_runs_project_created", "project_id", "created_at"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    finding_kind = Column(String(32), nullable=True)
    finding_id = Column(String(36), nullable=True)
    task_id = Column(String(36), nullable=True)
    profile_id = Column(
        String(36),
        ForeignKey("project_test_profiles.id", ondelete="SET NULL"),
        nullable=True,
    )
    profile_name = Column(String(128), nullable=True)
    actor_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    source_tree_hash = Column(String(64), nullable=True)
    patch_sha256 = Column(String(64), nullable=True)
    verification_mode = Column(
        String(24), nullable=False, default="tests_only", server_default="tests_only"
    )
    poc_before_outcome = Column(String(32), nullable=True)
    poc_after_outcome = Column(String(32), nullable=True)
    poc_before_excerpt = Column(Text, nullable=True)
    poc_after_excerpt = Column(Text, nullable=True)
    outcome = Column(String(48), nullable=False)
    exit_code = Column(Integer, nullable=True)
    duration_ms = Column(Integer, nullable=False, default=0, server_default="0")
    summary = Column(String(512), nullable=False, default="", server_default="")
    stdout_excerpt = Column(Text, nullable=True)
    stderr_excerpt = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    def __repr__(self) -> str:
        return f"<PatchVerificationRun {self.project_id} outcome={self.outcome}>"
