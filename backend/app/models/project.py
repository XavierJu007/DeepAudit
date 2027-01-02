from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.agent_task import AgentTask
    from app.models.audit import AuditTask
    from app.models.user import User


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String, index=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 项目来源类型: 'repository' (远程仓库) 或 'zip' (ZIP上传)
    source_type: Mapped[str] = mapped_column(String(20), default="repository", nullable=False)

    # 仓库相关字段 (仅 source_type='repository' 时使用)
    repository_url: Mapped[str | None] = mapped_column(String, nullable=True)
    repository_type: Mapped[str] = mapped_column(
        String, default="other", nullable=True
    )  # github, gitlab, gitea, other
    default_branch: Mapped[str] = mapped_column(String, default="main", nullable=True)

    programming_languages: Mapped[str] = mapped_column(
        Text, default="[]", nullable=True
    )  # Stored as JSON string

    owner_id: Mapped[str] = mapped_column(String, ForeignKey("users.id"), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean(), default=True, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), onupdate=func.now(), nullable=True
    )

    # Relationships
    owner: Mapped[User] = relationship("User", backref="projects")
    members: Mapped[list[ProjectMember]] = relationship(
        "ProjectMember", back_populates="project", cascade="all, delete-orphan"
    )
    tasks: Mapped[list[AuditTask]] = relationship(
        "AuditTask", back_populates="project", cascade="all, delete-orphan"
    )
    agent_tasks: Mapped[list[AgentTask]] = relationship(
        "AgentTask", back_populates="project", cascade="all, delete-orphan"
    )


class ProjectMember(Base):
    __tablename__ = "project_members"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[str] = mapped_column(String, ForeignKey("projects.id"), nullable=False)
    user_id: Mapped[str] = mapped_column(String, ForeignKey("users.id"), nullable=False)
    role: Mapped[str] = mapped_column(String, default="member", nullable=True)
    permissions: Mapped[str] = mapped_column(Text, default="{}", nullable=True)

    joined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )

    # Relationships
    project: Mapped[Project] = relationship("Project", back_populates="members")
    user: Mapped[User] = relationship("User", backref="project_memberships")



