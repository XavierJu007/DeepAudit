from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.user import User


class InstantAnalysis(Base):
    __tablename__ = "instant_analyses"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str | None] = mapped_column(
        String, ForeignKey("users.id"), nullable=True
    )  # Can be anonymous? Logic says usually logged in, but localDB allowed check.

    language: Mapped[str] = mapped_column(String, nullable=False)
    code_content: Mapped[str] = mapped_column(Text, default="", nullable=True)
    analysis_result: Mapped[str] = mapped_column(Text, default="{}", nullable=True)
    issues_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    quality_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=True)
    analysis_time: Mapped[float] = mapped_column(Float, default=0.0, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )

    # Relationships
    user: Mapped[User | None] = relationship("User", backref="instant_analyses")






