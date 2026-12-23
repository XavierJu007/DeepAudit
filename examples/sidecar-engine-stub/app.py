"""Minimal standalone ShadowLens Engine Protocol v1 reference sidecar.

Zero dependency on ShadowLens or DeepAudit code. Intended purely as a public
reference implementation and contract test harness for Protocol v1.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

PROTOCOL_VERSION = "v1"
ENGINE_NAME = "shadowlens-sidecar-stub"
ENGINE_VERSION = "0.1.0"
DEFAULT_AUTH_TOKEN = "dev-sidecar-token"

_DEMO_EVAL_RE = re.compile(r"\beval\s*\(")
_SCAN_SUFFIXES = {".py", ".js", ".ts", ".jsx", ".tsx"}


class AuditSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    protocol_version: str = PROTOCOL_VERSION
    task_id: str = Field(min_length=1)
    run_id: str | None = None
    workspace_path: str = Field(min_length=1)
    audit_profile: Literal["quick", "standard", "deep"] = "deep"
    engine_mode: Literal["standard", "deep_joern", "deep_codeql"] = "standard"
    exclude_patterns: list[str] = Field(default_factory=list)
    target_files: list[str] | None = None
    target_vulnerabilities: list[str] | None = None
    max_concurrency: int = 6
    token_budget: int | None = None
    timeout_seconds: float | None = None


@dataclass
class RunState:
    run_id: str
    request: AuditSubmitRequest
    status: str = "running"
    cancelled: bool = False
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    result: dict[str, Any] | None = None


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _format_sse(event_name: str, data: dict[str, Any]) -> str:
    payload = json.dumps(data, ensure_ascii=False)
    return f"event: {event_name}\ndata: {payload}\n\n"


def _scan_demo_findings(
    workspace_path: str, target_files: list[str] | None
) -> tuple[list[dict[str, Any]], int]:
    """Run a trivial public regex demo scan on workspace files to demonstrate Protocol v1."""
    root = Path(workspace_path)
    if not root.is_dir():
        return [], 0

    candidates: list[Path] = []
    if target_files:
        for rel in target_files:
            path = (root / rel).resolve()
            if path.is_file() and path.is_relative_to(root.resolve()):
                candidates.append(path)
    else:
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix.lower() in _SCAN_SUFFIXES:
                candidates.append(path)
                if len(candidates) >= 100:
                    break

    findings: list[dict[str, Any]] = []
    for path in candidates:
        rel_path = path.relative_to(root).as_posix()
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, start=1):
            if _DEMO_EVAL_RE.search(line):
                finding_id = f"stub-{len(findings) + 1:03d}"
                findings.append(
                    {
                        "finding_id": finding_id,
                        "slice_id": "stub-slice-1",
                        "author_agent_id": "sidecar-stub",
                        "title": f"Demo dynamic evaluation call in {rel_path}",
                        "vulnerability_type": "code_injection",
                        "cwe_id": "CWE-95",
                        "severity": "high",
                        "original_severity": "high",
                        "file_path": rel_path,
                        "line_start": idx,
                        "line_end": idx,
                        "summary": "Public sidecar stub matched a demo eval() call.",
                        "evidence_chain": [
                            {
                                "step": 1,
                                "role": "sink",
                                "file_path": rel_path,
                                "line_start": idx,
                                "line_end": idx,
                                "code_snippet": line,
                                "explanation": "Dynamic evaluation sink detected by reference stub.",
                            }
                        ],
                        "hard_gate_passed": True,
                        "critic_verdict": "accepted",
                        "critic_confidence": 0.85,
                        "verification_tier": "tier_c_static",
                        "verification_status": "unverified",
                    }
                )
    return findings, len(candidates)


def _build_result_payload(
    run: RunState,
    findings: list[dict[str, Any]],
    total_files: int,
    *,
    final_status: str,
) -> dict[str, Any]:
    return {
        "run_id": run.run_id,
        "task_id": run.request.task_id,
        "phase": "reporting",
        "status": final_status,
        "repo_stats": {"total_files": total_files, "engine": ENGINE_NAME},
        "blackboard_notes": {},
        "slices": [
            {
                "slice_id": "stub-slice-1",
                "slice_type": "entrypoint_module",
                "title": "Reference sidecar workspace pass",
                "priority": "P1",
                "target_files": sorted({f["file_path"] for f in findings if f.get("file_path")}),
                "entry_points": [],
                "signal_ids": [],
                "status": "completed" if final_status == "completed" else "failed",
                "assigned_agent_id": "sidecar-stub",
                "findings_count": len(findings),
                "duration_ms": 10,
            }
        ],
        "signals": [],
        "findings": findings,
        "agent_nodes": [
            {
                "agent_id": "orchestrator",
                "role": "orchestrator",
                "name": "Reference Sidecar Engine",
                "depth": 0,
                "status": final_status,
                "iterations": 1,
                "tool_calls": 1,
                "tokens_used": 0,
                "findings_count": len(findings),
                "duration_ms": 10,
                "result_summary": f"Sidecar stub finished with {len(findings)} finding(s).",
            }
        ],
        "coverage": {
            "slices_total": 1,
            "slices_completed": 1 if final_status == "completed" else 0,
            "slices_skipped_budget": 0,
            "signals_total": 0,
            "signals_triaged": 0,
            "findings_confirmed": len(findings),
            "findings_rejected_fp": 0,
        },
        "usage": {
            "prompt_tokens": 0,
            "cached_tokens": 0,
            "completion_tokens": 0,
            "reasoning_tokens": 0,
            "total_tokens": 0,
            "cost_usd": 0.0,
        },
        "security_score": max(0.0, 100.0 - len(findings) * 15.0)
        if final_status == "completed"
        else None,
        "warnings": [],
        "error": None,
    }


def create_app(
    *,
    auth_token: str | None = None,
    step_delay_seconds: float = 0.0,
    extra_findings: list[dict[str, Any]] | None = None,
) -> FastAPI:
    """Create a standalone FastAPI app implementing ShadowLens Engine Protocol v1."""
    expected_token = (
        auth_token
        if auth_token is not None
        else os.getenv("SIDECAR_AUTH_TOKEN", DEFAULT_AUTH_TOKEN)
    ).strip()

    runs: dict[str, RunState] = {}
    app = FastAPI(title="ShadowLens Sidecar Engine Stub", version=ENGINE_VERSION)
    app.state.runs = runs

    def require_bearer_auth(authorization: str | None = Header(default=None)) -> None:
        if not expected_token:
            return
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer token",
            )
        provided = authorization[len("Bearer ") :].strip()
        if not hmac.compare_digest(provided, expected_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Bearer token",
            )

    @app.get("/v1/health", dependencies=[Depends(require_bearer_auth)])
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "protocol_version": PROTOCOL_VERSION,
            "engine_name": ENGINE_NAME,
            "engine_version": ENGINE_VERSION,
            "capabilities": ["sse", "cancel", "demo_scan"],
        }

    @app.post(
        "/v1/audits",
        status_code=status.HTTP_202_ACCEPTED,
        dependencies=[Depends(require_bearer_auth)],
    )
    async def submit_audit(req: AuditSubmitRequest) -> dict[str, Any]:
        run_id = f"stub-run-{uuid4().hex[:12]}"
        runs[run_id] = RunState(run_id=run_id, request=req)
        return {
            "run_id": run_id,
            "status": "running",
            "events_url": f"/v1/audits/{run_id}/events",
            "result_url": f"/v1/audits/{run_id}/result",
        }

    async def _sleep_or_cancel(run: RunState) -> bool:
        if run.cancelled or run.cancel_event.is_set():
            return True
        if step_delay_seconds <= 0:
            return False
        try:
            await asyncio.wait_for(run.cancel_event.wait(), timeout=step_delay_seconds)
            return True
        except TimeoutError:
            return run.cancelled or run.cancel_event.is_set()

    @app.get("/v1/audits/{run_id}/events", dependencies=[Depends(require_bearer_auth)])
    async def stream_events(run_id: str) -> StreamingResponse:
        run = runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")

        async def event_generator():
            seq = 0

            def frame(
                event_type: str,
                phase: str,
                message: str,
                payload: dict[str, Any] | None = None,
            ) -> str:
                nonlocal seq
                seq += 1
                return _format_sse(
                    event_type,
                    {
                        "event_type": event_type,
                        "phase": phase,
                        "agent_id": "sidecar-stub",
                        "agent_role": "orchestrator",
                        "message": message,
                        "payload": payload or {},
                        "sequence": seq,
                        "timestamp": _utc_now(),
                    },
                )

            yield ": sidecar stream opened\n\n"
            yield frame("phase_start", "baseline", "baseline")
            if await _sleep_or_cancel(run):
                run.status = "cancelled"
                run.result = _build_result_payload(run, [], 0, final_status="cancelled")
                yield frame("task_cancel", "reporting", "Audit cancelled", {"status": "cancelled"})
                return

            yield frame("phase_start", "hunting", "hunting")
            yield frame(
                "progress",
                "hunting",
                f"Scanning workspace {run.request.workspace_path}",
                {"audit_profile": run.request.audit_profile},
            )
            if await _sleep_or_cancel(run):
                run.status = "cancelled"
                run.result = _build_result_payload(run, [], 0, final_status="cancelled")
                yield frame("task_cancel", "reporting", "Audit cancelled", {"status": "cancelled"})
                return

            findings, total_files = _scan_demo_findings(
                run.request.workspace_path, run.request.target_files
            )
            if extra_findings:
                findings.extend(json.loads(json.dumps(extra_findings)))

            for finding in findings:
                yield frame(
                    "finding_new",
                    "hunting",
                    finding["title"],
                    {
                        "artifact_type": "candidate_finding",
                        "finding_id": finding["finding_id"],
                        "title": finding["title"],
                        "severity": finding["severity"],
                    },
                )

            if await _sleep_or_cancel(run):
                run.status = "cancelled"
                run.result = _build_result_payload(
                    run, findings, total_files, final_status="cancelled"
                )
                yield frame("task_cancel", "reporting", "Audit cancelled", {"status": "cancelled"})
                return

            yield frame("phase_start", "reporting", "reporting")
            run.status = "completed"
            run.result = _build_result_payload(run, findings, total_files, final_status="completed")
            yield frame(
                "task_complete",
                "reporting",
                "Sidecar audit completed",
                {"status": "completed", "findings_count": len(findings)},
            )

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/v1/audits/{run_id}/cancel", dependencies=[Depends(require_bearer_auth)])
    async def cancel_audit(run_id: str) -> dict[str, Any]:
        run = runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
        run.cancelled = True
        run.status = "cancelled"
        run.cancel_event.set()
        if run.result is not None:
            run.result = {**run.result, "status": "cancelled"}
        else:
            run.result = _build_result_payload(run, [], 0, final_status="cancelled")
        return {"run_id": run_id, "status": "cancelled", "cancelled": True}

    @app.get("/v1/audits/{run_id}/result", dependencies=[Depends(require_bearer_auth)])
    async def get_result(run_id: str) -> dict[str, Any]:
        run = runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
        if run.result is None:
            findings, total_files = _scan_demo_findings(
                run.request.workspace_path, run.request.target_files
            )
            if extra_findings:
                findings.extend(json.loads(json.dumps(extra_findings)))
            final_status = "cancelled" if run.cancelled else "completed"
            run.status = final_status
            run.result = _build_result_payload(
                run, findings, total_files, final_status=final_status
            )
        return run.result

    return app


app = create_app()
