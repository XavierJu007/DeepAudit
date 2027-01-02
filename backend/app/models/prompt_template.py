"""
提示词模板模型 - 存储自定义审计提示词
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.user import User


class PromptTemplate(Base):
    """提示词模板表"""

    __tablename__ = "prompt_templates"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(100), nullable=False)  # 模板名称
    description: Mapped[str | None] = mapped_column(Text, nullable=True)  # 模板描述

    # 模板类型: system(系统提示词), user(用户提示词), analysis(分析提示词)
    template_type: Mapped[str] = mapped_column(String(50), default="system", nullable=True)

    # 提示词内容（支持中英文）
    content_zh: Mapped[str | None] = mapped_column(Text, nullable=True)  # 中文提示词
    content_en: Mapped[str | None] = mapped_column(Text, nullable=True)  # 英文提示词

    # 模板变量说明（JSON格式）
    variables: Mapped[str] = mapped_column(
        Text, default="{}", nullable=True
    )  # {"language": "编程语言", "code": "代码内容"}

    # 状态标记
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=True)  # 是否默认模板
    is_system: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=True
    )  # 是否系统内置（不可删除）
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=True)  # 是否启用

    # 排序权重
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=True)

    # 创建者（系统模板为空）
    created_by: Mapped[str | None] = mapped_column(String, ForeignKey("users.id"), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), onupdate=func.now(), nullable=True
    )

    # Relationships
    creator: Mapped[User | None] = relationship("User", foreign_keys=[created_by])
