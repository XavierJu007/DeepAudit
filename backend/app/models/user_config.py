"""
用户配置模型 - 存储用户的LLM和其他配置
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.user import User


class UserConfig(Base):
    """用户配置表"""

    __tablename__ = "user_configs"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String, ForeignKey("users.id"), nullable=False, unique=True
    )

    # LLM配置（JSON格式存储）
    llm_config: Mapped[str] = mapped_column(Text, default="{}", nullable=True)

    # 其他配置（JSON格式存储）
    other_config: Mapped[str] = mapped_column(Text, default="{}", nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), onupdate=func.now(), nullable=True
    )

    # Relationships
    user: Mapped[User] = relationship("User", backref="config")






