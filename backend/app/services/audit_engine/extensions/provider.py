"""AuditEngineProvider abstraction with Builtin and Remote/Sidecar implementations."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

import httpx

if TYPE_CHECKING:
    from app.services.llm import LLMService

from app.utils.redaction import redact_secrets

from ..pipeline import (
    AuditCoverage,
    AuditPipelineConfig,
    AuditPipelineResult,
    AuditStatus,
    AuditUsage,
    CheckpointSaver,
    StateSync,
    run_standalone_audit,
)
from ..runtime.events import TaskEventBus
from .remote_client import (
    RemoteEngineClient,
    RemoteEngineError,
    RemoteTaskCompleteEvent,
    ensure_egress_allowed,
)
from .schemas import RemoteAuditSubmitRequest, RemoteEngineSettings

logger = logging.getLogger(__name__)

AuditRunner = Callable[..., Awaitable[AuditPipelineResult]]


@runtime_checkable
class AuditEngineProvider(Protocol):
    """Protocol implemented by both built-in and remote arm's-length audit engines."""

    async def run(
        self,
        config: AuditPipelineConfig,
        llm_service: LLMService,
        *,
        event_bus: TaskEventBus | None = None,
        cancel_event: asyncio.Event | None = None,
        on_state_sync: StateSync | None = None,
        on_checkpoint: CheckpointSaver | None = None,
    ) -> AuditPipelineResult: ...


class BuiltinAuditEngineProvider:
    """Default local engine delegating directly to ShadowLens's run_standalone_audit."""

    def __init__(self, *, runner: AuditRunner | None = None):
        self._runner = runner or run_standalone_audit

    async def run(
        self,
        config: AuditPipelineConfig,
        llm_service: LLMService,
        *,
        event_bus: TaskEventBus | None = None,
        cancel_event: asyncio.Event | None = None,
        on_state_sync: StateSync | None = None,
        on_checkpoint: CheckpointSaver | None = None,
    ) -> AuditPipelineResult:
        return await self._runner(
            config,
            llm_service,
            event_bus=event_bus,
            cancel_event=cancel_event,
            on_state_sync=on_state_sync,
            on_checkpoint=on_checkpoint,
        )


def _build_remote_checkpoint_record(
    result: AuditPipelineResult, *, run_id: str | None = None
) -> dict[str, Any]:
    checkpoint_type = {
        "failed": "error",
        "partial": "error",
        "timed_out": "error",
        "budget_exhausted": "budget_exhausted",
        "cancelled": "cancelled",
    }.get(result.status, "final")
    return {
        "agent_id": "orchestrator",
        "agent_name": "Remote audit engine",
        "agent_type": "orchestrator",
        "parent_agent_id": None,
        "iteration": sum(node.iterations for node in result.agent_nodes),
        "status": result.status,
        "total_tokens": result.usage.total_tokens,
        "tool_calls": sum(node.tool_calls for node in result.agent_nodes),
        "findings_count": len(result.findings),
        "checkpoint_type": checkpoint_type,
        "checkpoint_name": result.status,
        "state_data": {
            "version": 2,
            "provider": "remote",
            "remote_run_id": run_id,
            "phase": result.phase,
            "status": result.status,
            "repo_stats": result.repo_stats,
            "blackboard": {
                "task_id": result.task_id,
                "slices": {s.slice_id: s.model_dump() for s in result.slices},
                "signals": {s.signal_id: s.model_dump() for s in result.signals},
                "findings": {f.finding_id: f.model_dump() for f in result.findings},
                **result.blackboard_notes,
            },
            "warnings": list(result.warnings),
            "nodes": {n.agent_id: n.orchestrator_checkpoint() for n in result.agent_nodes},
        },
    }


def _empty_result(
    config: AuditPipelineConfig, *, status: AuditStatus, error: str | None = None
) -> AuditPipelineResult:
    return AuditPipelineResult(
        task_id=config.task_id,
        phase="reporting",
        status=status,
        repo_stats={},
        blackboard_notes={},
        slices=[],
        signals=[],
        findings=[],
        agent_nodes=[],
        coverage=AuditCoverage(),
        usage=AuditUsage(cost_usd=None),
        security_score=None,
        warnings=[],
        error=error,
    )


class RemoteAuditEngineProvider:
    """Arm's-length provider delegating execution to a Protocol v1 HTTP/SSE engine."""

    def __init__(
        self,
        settings: RemoteEngineSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        client: RemoteEngineClient | None = None,
    ):
        self.settings = settings
        self._transport = transport
        self._injected_client = client

    async def _finalize(
        self,
        config: AuditPipelineConfig,
        result: AuditPipelineResult,
        *,
        remote_run_id: str | None,
        event_bus: TaskEventBus | None,
        on_state_sync: StateSync | None,
        on_checkpoint: CheckpointSaver | None,
    ) -> AuditPipelineResult:
        if on_state_sync is not None:
            await on_state_sync(result)
        if on_checkpoint is not None:
            await on_checkpoint(_build_remote_checkpoint_record(result, run_id=remote_run_id))
        if event_bus is not None and (result.status != "failed" or not config.raise_on_error):
            await event_bus.publish(
                RemoteTaskCompleteEvent(
                    task_id=config.task_id,
                    agent_id="orchestrator",
                    agent_role="orchestrator",
                    phase=result.phase,
                    message=redact_secrets(result.error, self.settings.engine_token)
                    if result.error
                    else "",
                    payload={
                        "status": result.status,
                        "coverage": result.coverage.model_dump(),
                        "usage": result.usage.model_dump(),
                        "security_score": result.security_score,
                    },
                )
            )
        return result

    async def run(
        self,
        config: AuditPipelineConfig,
        llm_service: LLMService,
        *,
        event_bus: TaskEventBus | None = None,
        cancel_event: asyncio.Event | None = None,
        on_state_sync: StateSync | None = None,
        on_checkpoint: CheckpointSaver | None = None,
    ) -> AuditPipelineResult:
        del (
            llm_service
        )  # Remote sidecar manages its own model credentials across the process boundary.

        if cancel_event is not None and cancel_event.is_set():
            return await self._finalize(
                config,
                _empty_result(config, status="cancelled"),
                remote_run_id=None,
                event_bus=event_bus,
                on_state_sync=on_state_sync,
                on_checkpoint=on_checkpoint,
            )

        policy = ensure_egress_allowed(self.settings)

        client = self._injected_client or RemoteEngineClient(
            self.settings, transport=self._transport
        )
        owns_client = self._injected_client is None
        remote_run_id: str | None = None

        try:
            if owns_client:
                await client.__aenter__()

            privacy_metadata = {
                "egress_policy": policy,
                "policy_version": "v1",
                "metadata_redacted": policy == "mask_metadata",
            }
            request = RemoteAuditSubmitRequest.from_pipeline_config(
                config,
                egress_policy=policy,
                privacy_metadata=privacy_metadata,
            )
            submitted = await client.submit_audit(request)
            remote_run_id = submitted.run_id

            timeout = (
                config.timeout_seconds
                if config.timeout_seconds is not None
                else self.settings.timeout_seconds
            )
            try:
                cancelled = await client.stream_events(
                    remote_run_id,
                    task_id=config.task_id,
                    event_bus=event_bus,
                    cancel_event=cancel_event,
                    timeout_seconds=timeout,
                )
            except TimeoutError as exc:
                result = _empty_result(
                    config,
                    status="timed_out",
                    error=redact_secrets(str(exc), self.settings.engine_token),
                )
                return await self._finalize(
                    config,
                    result,
                    remote_run_id=remote_run_id,
                    event_bus=event_bus,
                    on_state_sync=on_state_sync,
                    on_checkpoint=on_checkpoint,
                )

            if cancelled:
                try:
                    fetched = await asyncio.wait_for(
                        client.get_result(
                            remote_run_id,
                            task_id=config.task_id,
                            project_root=config.project_root,
                        ),
                        timeout=10.0,
                    )
                    result = fetched.model_copy(update={"status": "cancelled"})
                except Exception:
                    logger.debug(
                        "Remote run %s did not return partial result after cancellation",
                        remote_run_id,
                        exc_info=True,
                    )
                    result = _empty_result(config, status="cancelled")
                return await self._finalize(
                    config,
                    result,
                    remote_run_id=remote_run_id,
                    event_bus=event_bus,
                    on_state_sync=on_state_sync,
                    on_checkpoint=on_checkpoint,
                )

            result = await client.get_result(
                remote_run_id,
                task_id=config.task_id,
                project_root=config.project_root,
            )
            await self._finalize(
                config,
                result,
                remote_run_id=remote_run_id,
                event_bus=event_bus,
                on_state_sync=on_state_sync,
                on_checkpoint=on_checkpoint,
            )
            if result.status == "failed" and config.raise_on_error:
                raise RemoteEngineError(
                    redact_secrets(
                        result.error or "Remote audit engine reported failure",
                        self.settings.engine_token,
                    )
                )
            return result
        finally:
            if owns_client:
                await client.aclose()


def get_audit_engine_provider(
    settings: RemoteEngineSettings | None = None,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    builtin_runner: AuditRunner | None = None,
) -> AuditEngineProvider:
    """Return RemoteAuditEngineProvider when SHADOWLENS_REMOTE_ENGINE_URL is set, else built-in."""
    cfg = settings if settings is not None else RemoteEngineSettings()
    if cfg.enabled:
        return RemoteAuditEngineProvider(cfg, transport=transport)
    return BuiltinAuditEngineProvider(runner=builtin_runner)
