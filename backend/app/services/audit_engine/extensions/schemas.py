"""Pydantic v2 wire schemas and operator settings for ShadowLens Engine Protocol v1."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.config import settings as app_settings
from app.utils.redaction import redact_log_value, redact_secrets

from ..blackboard.models import AuditSlice, CandidateFinding, SastSignal
from ..pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditStatus,
    AuditUsage,
    Phase,
)

PROTOCOL_VERSION = "v1"

RemoteRunStatus = Literal["queued", "running", "completed", "cancelled", "failed"]
EgressPolicy = Literal["allow", "mask_metadata", "strict_block"]


class RemoteEngineSettings(BaseSettings):
    """Operator-controlled remote/sidecar audit engine settings.

    The engine endpoint is read strictly from deployment environment variables and is
    never accepted from end-user API requests or task parameters (SSRF boundary).
    """

    model_config = SettingsConfigDict(
        extra="ignore",
        populate_by_name=True,
    )

    engine_url: str = Field(
        default="",
        validation_alias="SHADOWLENS_REMOTE_ENGINE_URL",
        description="Base HTTP(S) URL of an external ShadowLens Protocol v1 audit engine.",
    )
    engine_token: str = Field(
        default="",
        repr=False,
        validation_alias="SHADOWLENS_REMOTE_ENGINE_TOKEN",
        description="Bearer token sent in Authorization headers to the remote engine.",
    )
    timeout_seconds: float = Field(
        default=3600.0,
        gt=0,
        allow_inf_nan=False,
        validation_alias="SHADOWLENS_REMOTE_ENGINE_TIMEOUT_SECONDS",
        description="Default maximum wall-clock duration for a remote audit run.",
    )
    verify_hardgate: bool = Field(
        default=True,
        validation_alias="SHADOWLENS_REMOTE_VERIFY_HARDGATE",
        description="Re-validate remote findings locally against project_root via HardGateValidator.",
    )
    egress_policy: EgressPolicy | None = Field(
        default=None,
        validation_alias="SHADOWLENS_SIDECAR_EGRESS_POLICY",
        description="Outbound data policy for remote sidecar engines.",
    )

    @field_validator("engine_url", mode="before")
    @classmethod
    def _validate_engine_url(cls, value: Any) -> str:
        if value is None:
            return ""
        raw = str(value).strip()
        if not raw:
            return ""
        if any(ch.isspace() for ch in raw):
            raise ValueError("SHADOWLENS_REMOTE_ENGINE_URL must not contain whitespace")
        parsed = urlparse(raw)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("SHADOWLENS_REMOTE_ENGINE_URL must use http:// or https://")
        if not parsed.netloc:
            raise ValueError("SHADOWLENS_REMOTE_ENGINE_URL must include a host")
        if parsed.query or parsed.fragment:
            raise ValueError("SHADOWLENS_REMOTE_ENGINE_URL must not include query or fragment")
        return raw.rstrip("/")

    @field_validator("engine_token", mode="before")
    @classmethod
    def _strip_token(cls, value: Any) -> str:
        if value is None:
            return ""
        return str(value).strip()

    @property
    def enabled(self) -> bool:
        return bool(self.engine_url)


def resolve_egress_policy(settings: RemoteEngineSettings) -> EgressPolicy:
    """Resolve effective sidecar egress policy from settings or global app config."""
    policy = settings.egress_policy or getattr(
        app_settings, "SHADOWLENS_SIDECAR_EGRESS_POLICY", "mask_metadata"
    )
    if policy not in {"allow", "mask_metadata", "strict_block"}:
        return "mask_metadata"
    return policy


class RemoteHealthResponse(BaseModel):
    """Response payload for GET /v1/health."""

    model_config = ConfigDict(extra="ignore")

    status: Literal["ok", "degraded", "error"] = "ok"
    protocol_version: str = PROTOCOL_VERSION
    engine_name: str = ""
    engine_version: str = ""
    capabilities: list[str] = Field(default_factory=list)


class RemoteAuditSubmitRequest(BaseModel):
    """Generic JSON request payload for POST /v1/audits.

    Strictly forbids unexpected fields so no caller can inject an alternate engine URL
    or private credentials into the wire request.
    """

    model_config = ConfigDict(extra="forbid")

    protocol_version: str = PROTOCOL_VERSION
    task_id: str = Field(min_length=1)
    run_id: str | None = None
    workspace_path: str = Field(min_length=1)
    audit_profile: Literal["quick", "standard", "deep", "ensemble"] = "deep"
    engine_mode: Literal["standard", "deep_joern", "deep_codeql"] = "standard"
    exclude_patterns: list[str] = Field(default_factory=list)
    target_files: list[str] | None = None
    target_vulnerabilities: list[str] | None = None
    use_sandbox: bool = True
    enable_verifier: bool = True
    verification_level: Literal["static", "sandbox"] = "sandbox"
    max_concurrency: int = Field(default=2, ge=1, le=16)
    token_budget: int | None = Field(default=None, ge=0)
    timeout_seconds: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    tool_timeout_seconds: float = Field(default=60.0, gt=0, allow_inf_nan=False)
    agent_timeout_seconds: float | None = Field(default=1800.0, gt=0, allow_inf_nan=False)
    auto_retry_backoff_seconds: float = Field(default=3.0, ge=0.0, le=60.0)
    metadata: dict[str, Any] = Field(default_factory=dict)
    egress_policy: EgressPolicy | None = None
    privacy_metadata: dict[str, Any] | None = None

    @classmethod
    def from_pipeline_config(
        cls,
        config: AuditPipelineConfig,
        *,
        egress_policy: EgressPolicy | None = None,
        privacy_metadata: dict[str, Any] | None = None,
    ) -> RemoteAuditSubmitRequest:
        exclude_patterns = list(config.exclude_patterns)
        metadata: dict[str, Any] = {
            "automatic_resume": config.automatic_resume,
            "auto_retry_backoff_seconds": config.auto_retry_backoff_seconds,
            "audit_domain": config.audit_domain or "security",
        }
        if config.output_language is not None:
            metadata["output_language"] = config.output_language
        if config.prompt_template_id is not None:
            metadata["prompt_template_id"] = config.prompt_template_id
        if config.prompt_template_name is not None:
            metadata["prompt_template_name"] = config.prompt_template_name
        clean_privacy = dict(privacy_metadata) if privacy_metadata is not None else None
        if egress_policy == "mask_metadata":
            exclude_patterns = [redact_secrets(item) for item in exclude_patterns]
            metadata = redact_log_value(metadata)
            if clean_privacy is not None:
                clean_privacy = redact_log_value(clean_privacy)
        return cls(
            task_id=config.task_id,
            run_id=config.run_id,
            workspace_path=str(config.project_root),
            audit_profile=config.audit_profile,
            engine_mode=config.engine_mode,
            exclude_patterns=exclude_patterns,
            target_files=list(config.target_files) if config.target_files is not None else None,
            target_vulnerabilities=(
                list(config.target_vulnerabilities)
                if config.target_vulnerabilities is not None
                else None
            ),
            use_sandbox=config.use_sandbox,
            enable_verifier=config.enable_verifier,
            verification_level=config.verification_level,
            max_concurrency=config.max_concurrency,
            token_budget=config.token_budget,
            timeout_seconds=config.timeout_seconds,
            tool_timeout_seconds=config.tool_timeout_seconds,
            agent_timeout_seconds=config.agent_timeout_seconds,
            metadata=metadata,
            egress_policy=egress_policy,
            privacy_metadata=clean_privacy,
        )


class RemoteAuditSubmitResponse(BaseModel):
    """Response payload for POST /v1/audits."""

    model_config = ConfigDict(extra="ignore")

    run_id: str = Field(min_length=1)
    status: RemoteRunStatus = "running"
    events_url: str | None = None
    result_url: str | None = None


class RemoteAuditCancelResponse(BaseModel):
    """Response payload for POST /v1/audits/{run_id}/cancel."""

    model_config = ConfigDict(extra="ignore")

    run_id: str
    status: str = "cancelling"
    cancelled: bool = True


class RemoteSSEEvent(BaseModel):
    """Normalized wire frame delivered over GET /v1/audits/{run_id}/events."""

    model_config = ConfigDict(extra="ignore")

    event_type: str = "progress"
    phase: str = "hunting"
    agent_id: str = "remote-engine"
    agent_role: str = "orchestrator"
    message: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)
    sequence: int = Field(default=0, ge=0)
    timestamp: datetime | None = None


def _default_usage() -> AuditUsage:
    return AuditUsage(cost_usd=None)


class RemoteAuditResultPayload(BaseModel):
    """Response payload for GET /v1/audits/{run_id}/result."""

    model_config = ConfigDict(extra="ignore")

    run_id: str | None = None
    task_id: str | None = None
    phase: Phase = "reporting"
    status: AuditStatus = "completed"
    repo_stats: dict[str, Any] = Field(default_factory=dict)
    blackboard_notes: dict[str, Any] = Field(default_factory=dict)
    slices: list[AuditSlice] = Field(default_factory=list)
    signals: list[SastSignal] = Field(default_factory=list)
    findings: list[CandidateFinding] = Field(default_factory=list)
    agent_nodes: list[AgentTreeNodeRecord] = Field(default_factory=list)
    coverage: AuditCoverage | None = None
    usage: AuditUsage = Field(default_factory=_default_usage)
    security_score: float | None = Field(default=None, ge=0, le=100)
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None

    def to_pipeline_result(self, *, task_id: str) -> AuditPipelineResult:
        """Convert wire JSON into a strictly validated AuditPipelineResult bound to task_id."""
        coverage = self.coverage
        if coverage is None:
            coverage = AuditCoverage(
                slices_total=len(self.slices),
                slices_completed=sum(1 for item in self.slices if item.status == "completed"),
                slices_skipped_budget=sum(
                    1 for item in self.slices if item.status == "skipped_budget"
                ),
                signals_total=len(self.signals),
                signals_triaged=sum(1 for item in self.signals if item.triage_status != "pending"),
                findings_confirmed=sum(
                    1 for item in self.findings if item.critic_verdict != "rejected_fp"
                ),
                findings_rejected_fp=sum(
                    1 for item in self.findings if item.critic_verdict == "rejected_fp"
                ),
            )
        return AuditPipelineResult(
            task_id=task_id,
            phase=self.phase,
            status=self.status,
            repo_stats=dict(self.repo_stats),
            blackboard_notes=dict(self.blackboard_notes),
            slices=list(self.slices),
            signals=list(self.signals),
            findings=list(self.findings),
            agent_nodes=list(self.agent_nodes),
            coverage=coverage,
            usage=self.usage,
            security_score=self.security_score,
            warnings=list(self.warnings),
            error=self.error,
        )
