"""
Agent 审计任务模型
支持 AI Agent 自主漏洞挖掘和验证
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.project import Project


class AgentTaskStatus:
    """Agent 任务状态"""

    PENDING = "pending"  # 等待执行
    INITIALIZING = "initializing"  # 初始化中
    RUNNING = "running"  # 运行中
    PLANNING = "planning"  # 规划阶段
    INDEXING = "indexing"  # 索引阶段
    ANALYZING = "analyzing"  # 分析阶段
    VERIFYING = "verifying"  # 验证阶段
    REPORTING = "reporting"  # 报告生成
    COMPLETED = "completed"  # 已完成
    PARTIAL = "partial"  # 部分完成（中途中断）
    FAILED = "failed"  # 失败
    CANCELLED = "cancelled"  # 已取消
    PAUSED = "paused"  # 已暂停


class AgentTaskPhase:
    """Agent 执行阶段"""

    PLANNING = "planning"
    INDEXING = "indexing"
    RECONNAISSANCE = "reconnaissance"
    ANALYSIS = "analysis"
    BASELINE = "baseline"
    ARCHITECT = "architect"
    HUNTING = "hunting"
    CRITIC = "critic"
    VERIFICATION = "verification"
    REPORTING = "reporting"


class EngineMode:
    STANDARD = "standard"
    DEEP_JOERN = "deep_joern"
    DEEP_CODEQL = "deep_codeql"


class AuditProfile:
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    ENSEMBLE = "ensemble"


class VerificationTier:
    TIER_A_LIVE_VERIFIED = "tier_a_live_verified"
    TIER_A_POC = "tier_a_poc"
    TIER_B_SCRIPT = "tier_b_script"
    TIER_C_STATIC = "tier_c_static"
    LEGACY_VERIFIED = "legacy_verified"
    UNREPRODUCIBLE = "unreproducible"
    UNVERIFIED = "unverified"


class CriticVerdict:
    ACCEPTED = "accepted"
    DOWNGRADED = "downgraded"
    REJECTED_FP = "rejected_fp"


class AgentTask(Base):
    """Agent 审计任务"""

    __tablename__ = "agent_tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )

    # 任务基本信息
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    task_type: Mapped[str] = mapped_column(String(50), default="agent_audit", nullable=True)

    # 任务配置
    audit_scope: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )  # 审计范围配置
    target_vulnerabilities: Mapped[list[str] | None] = mapped_column(
        JSON, nullable=True
    )  # 目标漏洞类型
    verification_level: Mapped[str] = mapped_column(
        String(50), default="sandbox", nullable=True
    )  # analysis_only, sandbox, generate_poc

    # 分支信息（仓库项目）
    branch_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    diff_base: Mapped[str | None] = mapped_column(String(255), nullable=True)
    provenance: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # 排除模式
    exclude_patterns: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)

    # 文件范围
    target_files: Mapped[list[str] | None] = mapped_column(
        JSON, nullable=True
    )  # 指定扫描的文件列表

    # LLM 配置
    llm_config: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)  # LLM 配置

    # Agent 配置
    agent_config: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )  # Agent 特定配置
    max_iterations: Mapped[int] = mapped_column(
        Integer, default=50, nullable=True
    )  # 最大迭代次数
    token_budget: Mapped[int | None] = mapped_column(
        Integer, default=None, nullable=True
    )  # Token 预算（空或0表示不限）
    max_cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    timeout_seconds: Mapped[int | None] = mapped_column(
        Integer, default=None, nullable=True
    )  # 超时时间（秒，空或0表示不限）

    engine_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="v2", server_default="v1", index=True
    )
    engine_mode: Mapped[str] = mapped_column(
        String(32), nullable=False, default=EngineMode.STANDARD, server_default="standard"
    )
    audit_profile: Mapped[str] = mapped_column(
        String(32), nullable=False, default=AuditProfile.STANDARD, server_default="standard"
    )
    max_concurrency: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2, server_default="2"
    )
    repo_stats: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    attack_surface_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # 状态
    status: Mapped[str] = mapped_column(
        String(20), default=AgentTaskStatus.PENDING, nullable=True
    )
    current_phase: Mapped[str | None] = mapped_column(String(50), nullable=True)
    current_step: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )  # 当前执行步骤描述
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 进度统计
    total_files: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    indexed_files: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    analyzed_files: Mapped[int] = mapped_column(
        Integer, default=0, nullable=True
    )  # 实际扫描过的文件数
    files_with_findings: Mapped[int] = mapped_column(
        Integer, default=0, nullable=True
    )  # 有漏洞发现的文件数
    total_chunks: Mapped[int] = mapped_column(Integer, default=0, nullable=True)  # 代码块总数
    slices_total: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=True
    )
    slices_completed: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=True
    )
    signals_total: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=True
    )
    signals_triaged: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=True
    )

    # Agent 统计
    total_iterations: Mapped[int] = mapped_column(
        Integer, default=0, nullable=True
    )  # Agent 迭代次数
    tool_calls_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)  # 工具调用次数
    tokens_used: Mapped[int] = mapped_column(Integer, default=0, nullable=True)  # 已使用 Token 数
    tokens_prompt: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=True
    )
    tokens_completion: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=True
    )
    tokens_cached: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=True
    )
    estimated_cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True)

    # 发现统计
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)  # 发现总数
    verified_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)  # 已验证数
    false_positive_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)  # 误报数
    findings_rejected_fp: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=True
    )

    # 严重程度统计
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)

    # 质量评分
    quality_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=True)
    security_score: Mapped[float | None] = mapped_column(Float, default=0.0, nullable=True)

    # 审计计划
    audit_plan: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )  # Agent 生成的审计计划

    # 时间戳
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), onupdate=func.now(), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # 创建者
    created_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False)

    # 关联关系
    project: Mapped[Project] = relationship("Project", back_populates="agent_tasks")
    events: Mapped[list[AgentEvent]] = relationship(
        "AgentEvent",
        back_populates="task",
        cascade="all, delete-orphan",
        order_by="AgentEvent.created_at",
    )
    findings: Mapped[list[AgentFinding]] = relationship(
        "AgentFinding", back_populates="task", cascade="all, delete-orphan"
    )
    slices: Mapped[list[AuditSlice]] = relationship(
        "AuditSlice", back_populates="task", cascade="all, delete-orphan"
    )
    sast_signals: Mapped[list[AuditSastSignal]] = relationship(
        "AuditSastSignal", back_populates="task", cascade="all, delete-orphan"
    )
    blackboard_notes: Mapped[list[AuditBlackboardNote]] = relationship(
        "AuditBlackboardNote", back_populates="task", cascade="all, delete-orphan"
    )
    tree_nodes: Mapped[list[AgentTreeNode]] = relationship(
        "AgentTreeNode", back_populates="task", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<AgentTask {self.id} - {self.status}>"

    @property
    def progress_percentage(self) -> float:
        """计算进度百分比"""
        if self.status == AgentTaskStatus.COMPLETED:
            return 100.0
        if self.status == AgentTaskStatus.PARTIAL:
            total = self.slices_total or 0
            if total > 0:
                completed = max(0, self.slices_completed or 0)
                return round(min(99.0, max(0.0, (completed / total) * 100.0)), 1)
        if self.status in [AgentTaskStatus.FAILED, AgentTaskStatus.CANCELLED]:
            return 0.0

        phase_ranges = {
            AgentTaskPhase.PLANNING: (0, 5),
            AgentTaskPhase.INDEXING: (5, 20),
            AgentTaskPhase.RECONNAISSANCE: (20, 30),
            AgentTaskPhase.ANALYSIS: (30, 80),
            AgentTaskPhase.BASELINE: (0, 10),
            AgentTaskPhase.ARCHITECT: (10, 20),
            AgentTaskPhase.HUNTING: (20, 70),
            AgentTaskPhase.CRITIC: (70, 80),
            AgentTaskPhase.VERIFICATION: (80, 95),
            AgentTaskPhase.REPORTING: (95, 100),
        }
        phase = self.current_phase
        if phase is None or phase not in phase_ranges:
            # Stage-less v1 tasks historically reported 99% until completion.
            return 0.0 if self.engine_version == "v2" else 99.0

        fraction = 0.5
        if phase == AgentTaskPhase.HUNTING:
            total = self.slices_total or 0
            completed = max(0, self.slices_completed or 0)
            fraction = min(completed, total) / total if total > 0 else 0.0
        elif phase == AgentTaskPhase.INDEXING and (self.total_files or 0) > 0:
            fraction = (self.indexed_files or 0) / self.total_files
        elif phase == AgentTaskPhase.ANALYSIS and (self.total_files or 0) > 0:
            fraction = (self.analyzed_files or 0) / self.total_files

        start, end = phase_ranges[phase]
        return min(99.0, start + (end - start) * fraction)


class AgentEventType:
    """Agent 事件类型"""

    # 系统事件
    TASK_START = "task_start"
    TASK_COMPLETE = "task_complete"
    TASK_ERROR = "task_error"
    TASK_CANCEL = "task_cancel"

    # 阶段事件
    PHASE_START = "phase_start"
    PHASE_COMPLETE = "phase_complete"

    # Agent 思考
    THINKING = "thinking"
    PLANNING = "planning"
    DECISION = "decision"

    # 工具调用
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    TOOL_ERROR = "tool_error"

    # RAG 相关
    RAG_QUERY = "rag_query"
    RAG_RESULT = "rag_result"

    # 发现相关
    FINDING_NEW = "finding_new"
    FINDING_UPDATE = "finding_update"
    FINDING_VERIFIED = "finding_verified"
    FINDING_FALSE_POSITIVE = "finding_false_positive"

    # 沙箱相关
    SANDBOX_START = "sandbox_start"
    SANDBOX_EXEC = "sandbox_exec"
    SANDBOX_RESULT = "sandbox_result"
    SANDBOX_ERROR = "sandbox_error"

    # 进度
    PROGRESS = "progress"

    # 日志
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    DEBUG = "debug"


class AgentEvent(Base):
    """Agent 执行事件（用于实时日志和回放）"""

    __tablename__ = "agent_events"
    __table_args__ = (Index("ix_agent_events_task_id_sequence", "task_id", "sequence"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # 事件信息
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    phase: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # 事件内容
    message: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 工具调用相关
    tool_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    tool_input: Mapped[Any] = mapped_column(JSON, nullable=True)
    tool_output: Mapped[Any] = mapped_column(JSON, nullable=True)
    tool_duration_ms: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )  # 工具执行时长（毫秒）

    # 关联的发现
    finding_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

    # Token 消耗
    tokens_used: Mapped[int] = mapped_column(Integer, default=0, nullable=True)

    # 元数据
    event_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    payload: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # 序号（用于排序）
    sequence: Mapped[int] = mapped_column(Integer, default=0, index=True, nullable=True)

    # 时间戳
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True, nullable=True
    )

    # 关联关系
    task: Mapped[AgentTask] = relationship("AgentTask", back_populates="events")

    def __repr__(self) -> str:
        return f"<AgentEvent {self.event_type} - {self.message[:50] if self.message else ''}>"

    def to_sse_dict(self) -> dict[str, Any]:
        """转换为 SSE 事件格式"""
        return {
            "id": self.id,
            "type": self.event_type,
            "phase": self.phase,
            "message": self.message,
            "tool_name": self.tool_name,
            "tool_input": self.tool_input,
            "tool_output": self.tool_output,
            "tool_duration_ms": self.tool_duration_ms,
            "finding_id": self.finding_id,
            "tokens_used": self.tokens_used,
            "metadata": self.event_metadata,
            "agent_id": self.agent_id,
            "payload": self.payload,
            "sequence": self.sequence,
            "timestamp": self.created_at.isoformat() if self.created_at else None,
        }


class VulnerabilitySeverity:
    """漏洞严重程度"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnerabilityType:
    """漏洞类型"""

    SQL_INJECTION = "sql_injection"
    NOSQL_INJECTION = "nosql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    CODE_INJECTION = "code_injection"
    PATH_TRAVERSAL = "path_traversal"
    FILE_INCLUSION = "file_inclusion"
    SSRF = "ssrf"
    XXE = "xxe"
    DESERIALIZATION = "deserialization"
    AUTH_BYPASS = "auth_bypass"
    IDOR = "idor"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    RACE_CONDITION = "race_condition"
    BUSINESS_LOGIC = "business_logic"
    MEMORY_CORRUPTION = "memory_corruption"
    OTHER = "other"


class FindingStatus:
    """发现状态"""

    NEW = "new"  # 新发现
    ANALYZING = "analyzing"  # 分析中
    CONFIRMED = "confirmed"  # 已确认
    VERIFIED = "verified"  # 已验证
    FALSE_POSITIVE = "false_positive"  # 误报
    NEEDS_REVIEW = "needs_review"  # 需要人工审核
    ACCEPTED_RISK = "accepted_risk"  # 接受风险
    FIXED = "fixed"  # 已修复
    WONT_FIX = "wont_fix"  # 不修复
    CLOSED = "closed"  # 已关闭
    DUPLICATE = "duplicate"  # 重复


class AgentFinding(Base):
    """Agent 发现的漏洞"""

    __tablename__ = "agent_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # 漏洞基本信息
    vulnerability_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 位置信息
    file_path: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    column_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    column_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    function_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    class_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # 代码片段
    code_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    code_context: Mapped[str | None] = mapped_column(Text, nullable=True)  # 更多上下文

    # 数据流信息
    source: Mapped[str | None] = mapped_column(Text, nullable=True)  # 污点源
    sink: Mapped[str | None] = mapped_column(Text, nullable=True)  # 危险函数
    dataflow_path: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)  # 数据流路径

    # 验证信息
    status: Mapped[str] = mapped_column(
        String(30), default=FindingStatus.NEW, index=True, nullable=True
    )
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=True)
    verification_method: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_result: Mapped[Any] = mapped_column(JSON, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    original_severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    evidence_chain: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    hard_gate_passed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    critic_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    critic_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    critic_reasoning: Mapped[str | None] = mapped_column(Text, nullable=True)
    counter_evidence: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    attack_preconditions: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_tier: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=VerificationTier.UNVERIFIED,
        server_default="unverified",
        index=True,
    )
    poc_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    slice_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("audit_slices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    signal_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("audit_sast_signals.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # PoC
    has_poc: Mapped[bool] = mapped_column(Boolean, default=False, nullable=True)
    poc_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    poc_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    poc_steps: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)  # 复现步骤

    # 修复建议
    suggestion: Mapped[str | None] = mapped_column(Text, nullable=True)
    fix_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    fix_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[list[Any] | None] = mapped_column(
        JSON, nullable=True
    )  # 参考链接 CWE, OWASP 等

    # AI 解释
    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)  # AI 置信度 0-1

    # XAI (可解释AI)
    xai_what: Mapped[str | None] = mapped_column(Text, nullable=True)
    xai_why: Mapped[str | None] = mapped_column(Text, nullable=True)
    xai_how: Mapped[str | None] = mapped_column(Text, nullable=True)
    xai_impact: Mapped[str | None] = mapped_column(Text, nullable=True)

    # 关联规则
    matched_rule_code: Mapped[str | None] = mapped_column(String(100), nullable=True)
    matched_pattern: Mapped[str | None] = mapped_column(Text, nullable=True)

    # CVSS 评分（可选）
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # 元数据
    finding_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    tags: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)

    # 去重标识
    fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )  # 用于去重的指纹

    # 时间戳
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), onupdate=func.now(), nullable=True
    )

    # 关联关系
    task: Mapped[AgentTask] = relationship("AgentTask", back_populates="findings")
    slice: Mapped[AuditSlice | None] = relationship("AuditSlice")
    signal: Mapped[AuditSastSignal | None] = relationship("AuditSastSignal")

    def __repr__(self) -> str:
        return f"<AgentFinding {self.vulnerability_type} - {self.severity} - {self.file_path}>"

    def generate_fingerprint(self) -> str:
        """生成去重指纹"""
        import hashlib

        components = [
            self.vulnerability_type or "",
            self.file_path or "",
            str(self.line_start or 0),
            self.function_name or "",
            (self.code_snippet or "")[:200],
        ]
        content = "|".join(components)
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "task_id": self.task_id,
            "vulnerability_type": self.vulnerability_type,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "code_snippet": self.code_snippet,
            "status": self.status,
            "is_verified": self.is_verified,
            "has_poc": self.has_poc,
            "poc_code": self.poc_code,
            "suggestion": self.suggestion,
            "fix_code": self.fix_code,
            "ai_explanation": self.ai_explanation,
            "ai_confidence": self.ai_confidence,
            "cwe_id": self.cwe_id,
            "original_severity": self.original_severity,
            "evidence_chain": self.evidence_chain,
            "hard_gate_passed": self.hard_gate_passed,
            "critic_verdict": self.critic_verdict,
            "critic_confidence": self.critic_confidence,
            "critic_reasoning": self.critic_reasoning,
            "counter_evidence": self.counter_evidence,
            "attack_preconditions": self.attack_preconditions,
            "verification_tier": self.verification_tier,
            "poc_output": self.poc_output,
            "slice_id": self.slice_id,
            "signal_id": self.signal_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class AgentCheckpoint(Base):
    """
    Agent 检查点

    用于持久化 Agent 状态，支持：
    - 任务恢复
    - 状态回滚
    - 执行历史追踪
    """

    __tablename__ = "agent_checkpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Agent 信息
    agent_id: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(255), nullable=False)
    agent_type: Mapped[str] = mapped_column(String(50), nullable=False)
    parent_agent_id: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # 状态数据（JSON 序列化的 AgentState）
    state_data: Mapped[str] = mapped_column(Text, nullable=False)

    # 执行状态
    iteration: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False)

    # 统计信息
    total_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    tool_calls: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)

    # 检查点类型
    checkpoint_type: Mapped[str] = mapped_column(
        String(30), default="auto", nullable=True
    )  # auto, manual, error, final
    checkpoint_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # 元数据
    checkpoint_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # 时间戳
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True, nullable=True
    )

    def __repr__(self) -> str:
        return f"<AgentCheckpoint {self.agent_id} - iter {self.iteration}>"

    def to_dict(self) -> dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "agent_type": self.agent_type,
            "parent_agent_id": self.parent_agent_id,
            "iteration": self.iteration,
            "status": self.status,
            "total_tokens": self.total_tokens,
            "tool_calls": self.tool_calls,
            "findings_count": self.findings_count,
            "checkpoint_type": self.checkpoint_type,
            "checkpoint_name": self.checkpoint_name,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class AgentTreeNode(Base):
    """
    Agent 树节点

    记录动态 Agent 树的结构，用于：
    - 可视化 Agent 树
    - 追踪 Agent 间关系
    - 分析执行流程
    """

    __tablename__ = "agent_tree_nodes"
    __table_args__ = (
        UniqueConstraint("task_id", "agent_id", name="uq_agent_tree_nodes_task_agent"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )

    # Agent 信息
    agent_id: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(255), nullable=False)
    agent_type: Mapped[str] = mapped_column(String(50), nullable=False)
    role: Mapped[str | None] = mapped_column(String(50), nullable=True)
    slice_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("audit_slices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    checkpoint_state: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # 树结构
    parent_agent_id: Mapped[str | None] = mapped_column(String(50), nullable=True, index=True)
    depth: Mapped[int] = mapped_column(Integer, default=0, nullable=True)  # 树深度

    # 任务信息
    task_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    knowledge_modules: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)

    # 执行状态
    status: Mapped[str] = mapped_column(String(30), default="created", nullable=True)

    # 执行结果
    result_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=True)

    # 统计
    iterations: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    tool_calls: Mapped[int] = mapped_column(Integer, default=0, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # 时间戳
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    task: Mapped[AgentTask] = relationship("AgentTask", back_populates="tree_nodes")
    slice: Mapped[AuditSlice | None] = relationship("AuditSlice")

    def __repr__(self) -> str:
        return f"<AgentTreeNode {self.agent_name} ({self.agent_id})>"

    def to_dict(self) -> dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "agent_type": self.agent_type,
            "parent_agent_id": self.parent_agent_id,
            "depth": self.depth,
            "task_description": self.task_description,
            "knowledge_modules": self.knowledge_modules,
            "status": self.status,
            "result_summary": self.result_summary,
            "findings_count": self.findings_count,
            "iterations": self.iterations,
            "tokens_used": self.tokens_used,
            "tool_calls": self.tool_calls,
            "duration_ms": self.duration_ms,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "role": self.role,
            "slice_id": self.slice_id,
            "checkpoint_state": self.checkpoint_state,
        }


class AuditSlice(Base):
    __tablename__ = "audit_slices"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    slice_key: Mapped[str] = mapped_column(String(255), nullable=False)
    slice_type: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    priority: Mapped[str] = mapped_column(
        String(2), nullable=False, default="P1", server_default="P1"
    )
    target_files: Mapped[list[Any]] = mapped_column(
        JSON, nullable=False, default=list, server_default="[]"
    )
    entry_points: Mapped[list[Any]] = mapped_column(
        JSON, nullable=False, default=list, server_default="[]"
    )
    signal_ids: Mapped[list[Any]] = mapped_column(
        JSON, nullable=False, default=list, server_default="[]"
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pending", server_default="pending"
    )
    assigned_agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    findings_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    task: Mapped[AgentTask] = relationship("AgentTask", back_populates="slices")


class AuditSastSignal(Base):
    __tablename__ = "audit_sast_signals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tool_name: Mapped[str] = mapped_column(String(100), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    cluster_key: Mapped[str | None] = mapped_column(String(500), nullable=True)
    triage_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pending", server_default="pending"
    )
    linked_finding_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    raw_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )

    task: Mapped[AgentTask] = relationship("AgentTask", back_populates="sast_signals")


class AuditBlackboardNote(Base):
    __tablename__ = "audit_blackboard_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agent_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    note_type: Mapped[str] = mapped_column(String(50), nullable=False)
    note_key: Mapped[str] = mapped_column(String(500), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    author_agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=True
    )

    task: Mapped[AgentTask] = relationship("AgentTask", back_populates="blackboard_notes")
