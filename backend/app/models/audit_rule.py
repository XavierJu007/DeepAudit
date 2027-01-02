"""
审计规则模型 - 存储自定义审计规范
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


class AuditRuleSet(Base):
    """审计规则集表"""

    __tablename__ = "audit_rule_sets"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(100), nullable=False)  # 规则集名称
    description: Mapped[str | None] = mapped_column(Text, nullable=True)  # 规则集描述

    # 适用语言: all, python, javascript, java, go, etc.
    language: Mapped[str] = mapped_column(String(50), default="all", nullable=True)

    # 规则集类型: security(安全), quality(质量), performance(性能), custom(自定义)
    rule_type: Mapped[str] = mapped_column(String(50), default="custom", nullable=True)

    # 严重程度权重配置（JSON格式）
    # {"critical": 10, "high": 5, "medium": 2, "low": 1}
    severity_weights: Mapped[str] = mapped_column(
        Text, default='{"critical": 10, "high": 5, "medium": 2, "low": 1}', nullable=True
    )

    # 状态标记
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=True)  # 是否默认规则集
    is_system: Mapped[bool] = mapped_column(Boolean, default=False, nullable=True)  # 是否系统内置
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=True)  # 是否启用

    # 排序权重
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=True)

    # 创建者
    created_by: Mapped[str | None] = mapped_column(String, ForeignKey("users.id"), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), onupdate=func.now(), nullable=True
    )

    # Relationships
    creator: Mapped[User | None] = relationship("User", foreign_keys=[created_by])
    rules: Mapped[list[AuditRule]] = relationship(
        "AuditRule", back_populates="rule_set", cascade="all, delete-orphan"
    )


class AuditRule(Base):
    """审计规则表"""

    __tablename__ = "audit_rules"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    rule_set_id: Mapped[str] = mapped_column(
        String, ForeignKey("audit_rule_sets.id"), nullable=False
    )

    # 规则标识（唯一标识符，如 SEC001, PERF002）
    rule_code: Mapped[str] = mapped_column(String(50), nullable=False)

    # 规则名称
    name: Mapped[str] = mapped_column(String(200), nullable=False)

    # 规则描述
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 规则类别: security, bug, performance, style, maintainability
    category: Mapped[str] = mapped_column(String(50), nullable=False)

    # 默认严重程度: critical, high, medium, low
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=True)

    # 自定义检测提示词（可选，用于增强LLM检测）
    custom_prompt: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 修复建议模板
    fix_suggestion: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 参考链接（如CWE、OWASP链接）
    reference_url: Mapped[str | None] = mapped_column(String(500), nullable=True)

    # 是否启用
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=True)

    # 排序权重
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), onupdate=func.now(), nullable=True
    )

    # Relationships
    rule_set: Mapped[AuditRuleSet] = relationship("AuditRuleSet", back_populates="rules")
