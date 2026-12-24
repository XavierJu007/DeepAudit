"""Immutable review history for agent findings and audit issues."""

import uuid

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, String, Text, false
from sqlalchemy.sql import func

from app.db.base import Base


class FindingReview(Base):
    """Recorded status transition or note on an agent finding or audit issue."""

    __tablename__ = "finding_reviews"
    __table_args__ = (
        Index("ix_finding_reviews_target", "finding_kind", "finding_id", "created_at"),
        Index("ix_finding_reviews_task_id", "task_id"),
        Index(
            "ix_finding_reviews_fp_lookup",
            "project_id",
            "finding_fingerprint",
            "memory_enabled",
            "created_at",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    finding_kind = Column(String(32), nullable=False)  # "agent_finding" | "audit_issue"
    finding_id = Column(String(36), nullable=False)
    task_id = Column(String(36), nullable=False)
    project_id = Column(String(36), nullable=False)
    reviewer_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=False)
    note = Column(Text, nullable=True)
    finding_fingerprint = Column(String(64), nullable=True)
    reviewed_tree_hash = Column(String(64), nullable=True)
    memory_enabled = Column(Boolean, nullable=False, default=False, server_default=false())
    memory_expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    def __repr__(self) -> str:
        return (
            f"<FindingReview {self.finding_kind}:{self.finding_id} "
            f"{self.from_status}->{self.to_status}>"
        )
