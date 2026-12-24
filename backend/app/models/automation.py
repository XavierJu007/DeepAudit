"""Models for CI/CD webhooks and scheduled audit automation."""

import uuid

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    false,
    true,
)
from sqlalchemy.sql import func

from app.db.base import Base


class ProjectWebhook(Base):
    """GitHub/GitLab webhook configuration triggering incremental audits on a project."""

    __tablename__ = "project_webhooks"
    __table_args__ = (Index("ix_project_webhooks_lookup", "project_id", "provider", "enabled"),)

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    provider = Column(String(24), nullable=False)
    name = Column(String(128), nullable=False)
    encrypted_secret = Column(Text, nullable=False)
    encrypted_pr_token = Column(Text, nullable=True)
    auto_comment_pr = Column(Boolean, nullable=False, default=False, server_default=false())
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())
    audit_profile = Column(
        String(24), nullable=False, default="standard", server_default="standard"
    )
    target_branch = Column(String(128), nullable=True)
    last_triggered_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String(32), nullable=True)
    last_task_id = Column(String(36), nullable=True)
    created_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=True, onupdate=func.now())

    def __repr__(self) -> str:
        return f"<ProjectWebhook {self.project_id}:{self.provider}:{self.name}>"


class ProjectSchedule(Base):
    """Recurring cron schedule triggering automated audits on a project."""

    __tablename__ = "project_schedules"
    __table_args__ = (Index("ix_project_schedules_due", "enabled", "next_run_at"),)

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(128), nullable=False)
    cron_expr = Column(String(64), nullable=False)
    branch = Column(String(128), nullable=True)
    audit_profile = Column(
        String(24), nullable=False, default="standard", server_default="standard"
    )
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String(32), nullable=True)
    last_task_id = Column(String(36), nullable=True)
    created_by = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=True, onupdate=func.now())

    def __repr__(self) -> str:
        return f"<ProjectSchedule {self.project_id}:{self.name} ({self.cron_expr})>"
