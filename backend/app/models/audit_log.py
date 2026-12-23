"""Security and governance audit log model."""

import uuid

from sqlalchemy import JSON, Column, DateTime, Index, String
from sqlalchemy.sql import func

from app.db.base import Base


class SecurityAuditLog(Base):
    """Immutable record of security-relevant actions."""

    __tablename__ = "security_audit_logs"
    __table_args__ = (Index("ix_security_audit_logs_action_created", "action", "created_at"),)

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    actor_id = Column(String(36), nullable=True, index=True)
    actor_email = Column(String(255), nullable=True)
    action = Column(String(64), nullable=False, index=True)
    resource_type = Column(String(64), nullable=False, index=True)
    resource_id = Column(String(128), nullable=True)
    status = Column(String(24), nullable=False, default="success", server_default="success")
    ip_address = Column(String(64), nullable=True)
    summary = Column(String(512), nullable=False)
    details = Column(JSON, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )

    def __repr__(self) -> str:
        return (
            f"<SecurityAuditLog {self.action} {self.resource_type}:{self.resource_id} "
            f"({self.status})>"
        )
