"""Persistent operator steering and control events for running agent audit tasks."""

import uuid

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Index, String
from sqlalchemy.sql import func

from app.db.base import Base


class TaskControlEvent(Base):
    """Queued or applied steering/control command targeting an AgentTask."""

    __tablename__ = "task_control_events"
    __table_args__ = (
        Index("ix_task_control_events_task_status", "task_id", "status", "created_at"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id = Column(String(36), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False)
    project_id = Column(String(36), nullable=False)
    actor_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(32), nullable=False)
    payload = Column(JSON, nullable=True)
    status = Column(String(24), nullable=False, default="pending", server_default="pending")
    applied_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    def __repr__(self) -> str:
        return f"<TaskControlEvent {self.action} task={self.task_id} ({self.status})>"
