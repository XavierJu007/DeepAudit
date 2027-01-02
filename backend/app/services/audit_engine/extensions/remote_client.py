"""Async HTTP + SSE client implementing ShadowLens Engine Protocol v1."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, TypeGuard, get_args
from urllib.parse import quote, urlparse

import httpx
from pydantic import ValidationError

from app.utils.redaction import redact_log_value, redact_secrets

from ..blackboard.hard_gate import HardGateValidator
from ..pipeline import AuditPipelineResult
from ..runtime.events import EventType, RuntimeEvent, TaskEventBus
from .schemas import (
    EgressPolicy,
    RemoteAuditCancelResponse,
    RemoteAuditResultPayload,
    RemoteAuditSubmitRequest,
    RemoteAuditSubmitResponse,
    RemoteEngineSettings,
    RemoteHealthResponse,
    RemoteSSEEvent,
    resolve_egress_policy,
)

logger = logging.getLogger(__name__)

_VALID_RUNTIME_EVENT_TYPES: frozenset[str] = frozenset(get_args(EventType))


def _is_runtime_event_type(value: str) -> TypeGuard[EventType]:
    return value in _VALID_RUNTIME_EVENT_TYPES


_TERMINAL_SSE_EVENTS: frozenset[str] = frozenset(
    {"task_complete", "task_cancel", "task_error", "task_end", "completed", "done"}
)
_IGNORED_SSE_EVENTS: frozenset[str] = frozenset({"heartbeat", "keepalive", "ping"})
_KNOWN_PHASES: frozenset[str] = frozenset(
    {"baseline", "architect", "hunting", "critic", "verification", "reporting"}
)
_CANCEL_REQUEST_TIMEOUT_SECONDS = 10.0


class RemoteEngineError(RuntimeError):
    """Base exception for remote audit engine failures."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class RemoteEngineAuthError(RemoteEngineError):
    """Raised when the remote engine rejects authentication or authorization (401/403)."""


class RemoteEngineProtocolError(RemoteEngineError):
    """Raised when the remote engine returns an unexpected status or invalid Protocol v1 payload."""


class RemoteTaskCompleteEvent(RuntimeEvent):
    """Terminal task completion event matching AuditOrchestrator's TaskCompleteEvent contract."""

    event_type: Literal["task_complete"] = "task_complete"


def _is_loopback_url(url: str) -> bool:
    hostname = (urlparse(url).hostname or "").strip().lower().rstrip(".")
    return hostname in {"localhost", "127.0.0.1", "::1"}


def ensure_egress_allowed(settings: RemoteEngineSettings) -> EgressPolicy:
    """Enforce SHADOWLENS_SIDECAR_EGRESS_POLICY before transmitting any outbound payload."""
    policy = resolve_egress_policy(settings)
    if policy == "strict_block" and not _is_loopback_url(settings.engine_url):
        raise RemoteEngineError(
            "Sidecar egress blocked by SHADOWLENS_SIDECAR_EGRESS_POLICY=strict_block"
        )
    return policy


def _validate_run_id(run_id: str) -> str:
    cleaned = run_id.strip()
    if (
        not cleaned
        or len(cleaned) > 256
        or cleaned in {".", ".."}
        or "/" in cleaned
        or "\\" in cleaned
        or any(ord(ch) < 32 for ch in cleaned)
    ):
        raise RemoteEngineProtocolError(f"Invalid remote run_id: {run_id!r}")
    return quote(cleaned, safe="")


def _map_sse_event_to_runtime(event: RemoteSSEEvent, *, task_id: str) -> RuntimeEvent | None:
    """Map a generic Protocol v1 SSE event into a ShadowLens RuntimeEvent."""
    raw_type = (event.event_type or "progress").strip()
    if raw_type in _IGNORED_SSE_EVENTS or raw_type in _TERMINAL_SSE_EVENTS:
        return None

    payload = redact_log_value(dict(event.payload))
    message = redact_secrets(event.message)
    phase = event.phase or "hunting"

    if raw_type == "phase_start":
        event_type: EventType = "progress"
        if not message and phase in _KNOWN_PHASES:
            message = phase
    elif raw_type == "finding_new":
        event_type = "artifact_submitted"
        payload.setdefault("artifact_type", "candidate_finding")
        if message and "title" not in payload:
            payload["title"] = message
    elif _is_runtime_event_type(raw_type):
        event_type = raw_type
    else:
        event_type = "progress"
        payload.setdefault("remote_event_type", raw_type)

    return RuntimeEvent(
        task_id=task_id,
        agent_id=event.agent_id or "remote-engine",
        agent_role=event.agent_role or "orchestrator",
        phase=phase,
        event_type=event_type,
        message=message,
        payload=payload,
        sequence=event.sequence,
        timestamp=event.timestamp or datetime.now(UTC),
    )


def _parse_sse_frame(event_name: str | None, data_lines: list[str]) -> RemoteSSEEvent | None:
    raw_data = "\n".join(data_lines).strip()
    if not raw_data:
        return None
    try:
        parsed = json.loads(raw_data)
    except json.JSONDecodeError as exc:
        raise RemoteEngineProtocolError(f"Malformed JSON in SSE frame: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RemoteEngineProtocolError("SSE frame JSON payload must be an object")
    if event_name and "event_type" not in parsed:
        parsed = {**parsed, "event_type": event_name}
    try:
        return RemoteSSEEvent.model_validate(parsed)
    except ValidationError as exc:
        raise RemoteEngineProtocolError(f"Invalid SSE event payload: {exc}") from exc


async def verify_findings_with_hardgate(
    result: AuditPipelineResult, project_root: Path
) -> AuditPipelineResult:
    """Independently verify remote findings against local project_root using HardGateValidator."""
    if not result.findings:
        return result

    validator = HardGateValidator(project_root)
    warnings = list(result.warnings)
    verified_findings = []
    for finding in result.findings:
        candidate = finding.model_copy(deep=True)
        passed, errors, repairs = await asyncio.to_thread(validator.validate_aligned, candidate)
        if passed:
            for step in candidate.evidence_chain:
                if step.step in repairs:
                    step.line_start, step.line_end, step.code_snippet = repairs[step.step]
        else:
            warnings.append(
                f"Remote finding {candidate.finding_id} failed local HardGate verification "
                f"({len(errors)} error(s))"
            )
        verified_findings.append(candidate)

    return result.model_copy(update={"findings": verified_findings, "warnings": warnings})


class RemoteEngineClient:
    """Arm's-length async HTTP/SSE client for ShadowLens Engine Protocol v1."""

    def __init__(
        self,
        settings: RemoteEngineSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        if not settings.enabled:
            raise ValueError("SHADOWLENS_REMOTE_ENGINE_URL must be configured")
        self.settings = settings
        self._transport = transport
        self._shared_client: httpx.AsyncClient | None = None

    def _headers(self, *, accept: str = "application/json") -> dict[str, str]:
        headers = {
            "Accept": accept,
            "X-ShadowLens-Egress-Policy": resolve_egress_policy(self.settings),
        }
        if self.settings.engine_token:
            headers["Authorization"] = f"Bearer {self.settings.engine_token}"
        return headers

    def _build_http_client(self, *, read_timeout: float | None = 30.0) -> httpx.AsyncClient:
        timeout = httpx.Timeout(
            connect=15.0,
            read=read_timeout,
            write=30.0,
            pool=15.0,
        )
        return httpx.AsyncClient(
            base_url=self.settings.engine_url,
            headers=self._headers(),
            timeout=timeout,
            transport=self._transport,
            follow_redirects=False,
        )

    async def __aenter__(self) -> RemoteEngineClient:
        if self._shared_client is None:
            self._shared_client = self._build_http_client()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._shared_client is not None:
            await self._shared_client.aclose()
            self._shared_client = None

    @asynccontextmanager
    async def _http_client(
        self, *, read_timeout: float | None = 30.0
    ) -> AsyncIterator[httpx.AsyncClient]:
        if self._shared_client is not None and read_timeout is not None:
            yield self._shared_client
            return
        async with self._build_http_client(read_timeout=read_timeout) as client:
            yield client

    def _raise_for_status(self, response: httpx.Response, *, action: str) -> None:
        code = response.status_code
        if 200 <= code < 300:
            return
        detail = redact_secrets(response.text[:300].strip(), self.settings.engine_token)
        if code in {401, 403}:
            label = "401 Unauthorized" if code == 401 else "403 Forbidden"
            raise RemoteEngineAuthError(
                f"Remote audit engine rejected authentication during {action} ({label}): {detail}",
                status_code=code,
            )
        raise RemoteEngineProtocolError(
            f"Remote audit engine {action} failed with HTTP {code}: {detail}",
            status_code=code,
        )

    def _decode_json(self, response: httpx.Response, *, action: str) -> Any:
        try:
            return response.json()
        except ValueError as exc:
            raise RemoteEngineProtocolError(
                f"Remote audit engine returned invalid JSON for {action}: {exc}",
                status_code=response.status_code,
            ) from exc

    async def health(self) -> RemoteHealthResponse:
        """GET /v1/health with Bearer auth."""
        ensure_egress_allowed(self.settings)
        async with self._http_client() as client:
            response = await client.get("/v1/health", headers=self._headers())
        self._raise_for_status(response, action="health check")
        data = self._decode_json(response, action="health check")
        try:
            return RemoteHealthResponse.model_validate(data)
        except ValidationError as exc:
            raise RemoteEngineProtocolError(f"Invalid health response: {exc}") from exc

    async def submit_audit(self, request: RemoteAuditSubmitRequest) -> RemoteAuditSubmitResponse:
        """POST /v1/audits with generic JSON request (URL always from operator settings)."""
        policy = ensure_egress_allowed(self.settings)
        payload = request.model_dump(mode="json")
        if payload.get("egress_policy") is None:
            payload["egress_policy"] = policy
        if policy == "mask_metadata":
            payload["exclude_patterns"] = [
                redact_secrets(item, self.settings.engine_token)
                for item in payload.get("exclude_patterns") or []
            ]
            payload["metadata"] = redact_log_value(payload.get("metadata") or {})
            if payload.get("privacy_metadata") is not None:
                payload["privacy_metadata"] = redact_log_value(payload["privacy_metadata"])
            else:
                payload["privacy_metadata"] = {
                    "egress_policy": policy,
                    "policy_version": "v1",
                    "metadata_redacted": True,
                }
        async with self._http_client() as client:
            response = await client.post(
                "/v1/audits",
                headers=self._headers(),
                json=payload,
            )
        self._raise_for_status(response, action="audit submission")
        data = self._decode_json(response, action="audit submission")
        try:
            return RemoteAuditSubmitResponse.model_validate(data)
        except ValidationError as exc:
            raise RemoteEngineProtocolError(f"Invalid submit response: {exc}") from exc

    async def cancel_audit(self, run_id: str) -> RemoteAuditCancelResponse:
        """POST /v1/audits/{run_id}/cancel."""
        ensure_egress_allowed(self.settings)
        encoded_id = _validate_run_id(run_id)
        async with self._http_client(read_timeout=_CANCEL_REQUEST_TIMEOUT_SECONDS) as client:
            response = await client.post(
                f"/v1/audits/{encoded_id}/cancel",
                headers=self._headers(),
            )
        if response.status_code in {404, 409}:
            return RemoteAuditCancelResponse(
                run_id=run_id, status="already_finished", cancelled=False
            )
        self._raise_for_status(response, action="audit cancellation")
        if response.status_code == 204 or not response.content:
            return RemoteAuditCancelResponse(run_id=run_id, status="cancelling", cancelled=True)
        data = self._decode_json(response, action="audit cancellation")
        try:
            return RemoteAuditCancelResponse.model_validate(data)
        except ValidationError as exc:
            raise RemoteEngineProtocolError(f"Invalid cancel response: {exc}") from exc

    async def _best_effort_cancel(self, run_id: str) -> None:
        try:
            await asyncio.wait_for(
                self.cancel_audit(run_id), timeout=_CANCEL_REQUEST_TIMEOUT_SECONDS
            )
        except Exception:
            logger.warning("Best-effort cancel failed for remote run %s", run_id, exc_info=True)

    async def stream_events(
        self,
        run_id: str,
        *,
        task_id: str,
        event_bus: TaskEventBus | None = None,
        cancel_event: asyncio.Event | None = None,
        timeout_seconds: float | None = None,
    ) -> bool:
        """Stream SSE events from GET /v1/audits/{run_id}/events into TaskEventBus.

        Returns True if cancellation was requested while streaming, False otherwise.
        Monitors cancel_event concurrently and fires POST /v1/audits/{run_id}/cancel immediately.
        """
        ensure_egress_allowed(self.settings)
        encoded_id = _validate_run_id(run_id)
        if cancel_event is not None and cancel_event.is_set():
            await self._best_effort_cancel(run_id)
            return True

        effective_timeout = (
            timeout_seconds if timeout_seconds is not None else self.settings.timeout_seconds
        )

        async def _consume_sse() -> None:
            async with self._build_http_client(read_timeout=None) as stream_client:
                async with stream_client.stream(
                    "GET",
                    f"/v1/audits/{encoded_id}/events",
                    headers=self._headers(accept="text/event-stream"),
                ) as response:
                    if response.status_code < 200 or response.status_code >= 300:
                        await response.aread()
                        self._raise_for_status(response, action="event stream")

                    event_name: str | None = None
                    data_lines: list[str] = []

                    async def _dispatch() -> bool:
                        nonlocal event_name, data_lines
                        frame = _parse_sse_frame(event_name, data_lines)
                        event_name = None
                        data_lines = []
                        if frame is None:
                            return False
                        raw_type = (frame.event_type or "").strip()
                        if raw_type in _TERMINAL_SSE_EVENTS:
                            return True
                        runtime_event = _map_sse_event_to_runtime(frame, task_id=task_id)
                        if runtime_event is not None and event_bus is not None:
                            await event_bus.publish(runtime_event)
                        return False

                    async for raw_line in response.aiter_lines():
                        line = raw_line.rstrip("\r")
                        if line == "":
                            if data_lines:
                                if await _dispatch():
                                    return
                            else:
                                event_name = None
                            continue
                        if line.startswith(":"):
                            continue
                        field, sep, value = line.partition(":")
                        if sep and value.startswith(" "):
                            value = value[1:]
                        if field == "event":
                            event_name = value.strip() or None
                        elif field == "data":
                            data_lines.append(value)

                    if data_lines:
                        await _dispatch()

        stream_task = asyncio.create_task(_consume_sse())
        cancel_task = asyncio.create_task(cancel_event.wait()) if cancel_event is not None else None
        tasks = [stream_task] + ([cancel_task] if cancel_task is not None else [])
        try:
            done, pending = await asyncio.wait(
                tasks,
                timeout=effective_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                stream_task.cancel()
                if cancel_task is not None:
                    cancel_task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                await self._best_effort_cancel(run_id)
                raise TimeoutError(
                    f"Remote audit run {run_id} exceeded timeout ({effective_timeout}s)"
                )

            if cancel_task is not None and cancel_task in done:
                try:
                    await self._best_effort_cancel(run_id)
                finally:
                    stream_task.cancel()
                    await asyncio.gather(stream_task, return_exceptions=True)
                return True

            if cancel_task is not None:
                cancel_task.cancel()
                await asyncio.gather(cancel_task, return_exceptions=True)
            stream_task.result()
            return False
        except asyncio.CancelledError:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await asyncio.shield(self._best_effort_cancel(run_id))
            raise

    async def get_result(
        self,
        run_id: str,
        *,
        task_id: str,
        project_root: Path | None = None,
        verify_hardgate: bool | None = None,
    ) -> AuditPipelineResult:
        """GET /v1/audits/{run_id}/result and validate strictly into AuditPipelineResult."""
        ensure_egress_allowed(self.settings)
        encoded_id = _validate_run_id(run_id)
        async with self._http_client() as client:
            response = await client.get(
                f"/v1/audits/{encoded_id}/result",
                headers=self._headers(),
            )
        self._raise_for_status(response, action="result fetch")
        data = self._decode_json(response, action="result fetch")
        try:
            payload = RemoteAuditResultPayload.model_validate(data)
            result = payload.to_pipeline_result(task_id=task_id)
        except ValidationError as exc:
            raise RemoteEngineProtocolError(
                f"Remote audit result failed schema validation: {exc}"
            ) from exc

        result = result.model_copy(
            update={
                "error": redact_secrets(result.error, self.settings.engine_token)
                if result.error
                else result.error,
                "warnings": [
                    redact_secrets(w, self.settings.engine_token) for w in result.warnings
                ],
            }
        )

        should_verify = (
            self.settings.verify_hardgate if verify_hardgate is None else verify_hardgate
        )
        if should_verify and project_root is not None:
            result = await verify_findings_with_hardgate(result, project_root)
        return result
