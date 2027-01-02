"""Sandbox/HTTP PoC replay and grounded regression-pack workbench endpoints."""

from __future__ import annotations

import asyncio
from typing import Any

import docker.errors
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.permissions import ProjectPermission, is_system_admin
from app.db.session import get_db
from app.models.user import User
from app.services.audit_engine.blind_reproducer import is_private_staging_env_allowed
from app.services.audit_engine.poc_replay_service import (
    DEFAULT_HTTP_TIMEOUT_SECONDS,
    DEFAULT_SANDBOX_TIMEOUT_SECONDS,
    build_regression_pack,
    redact_http_headers,
    replay_http_target,
    replay_in_sandbox,
    validate_http_replay_request,
)
from app.services.audit_engine.poc_template_synthesizer import classify_poc_format
from app.services.audit_log_service import record_audit_event
from app.utils.redaction import redact_secrets

from . import _rw_attr
from .schemas import FindingReplayRequest, RegressionPackRequest, RegressionPackResponse
from .ssrf import (
    _PinnedReplayTransport,
    _ReplaySSRFBlockedError,
    _validate_and_resolve_replay_url_sync,
)
from .workspace import _client_ip, _get_authorized_task, _get_task_finding, open_project_workspace

router = APIRouter()
_DEFAULT_HTTP_REPLAY_TRANSPORT: httpx.AsyncBaseTransport | None = None


@router.post("/{task_id}/findings/{finding_id}/replay")
async def replay_finding_poc(
    task_id: str,
    finding_id: str,
    payload: FindingReplayRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Replay a finding's PoC in an isolated `--network none` sandbox or against an authorized HTTP target."""
    task, project = await _rw_attr("_get_authorized_task", _get_authorized_task)(
        db,
        task_id,
        current_user,
        permissions=(ProjectPermission.SCAN, ProjectPermission.TRIAGE),
        detail="无权执行漏洞重放验证",
    )
    finding = await _rw_attr("_get_task_finding", _get_task_finding)(db, task_id, finding_id)
    ip_address = _rw_attr("_client_ip", _client_ip)(request)
    redact_fn = _rw_attr("redact_secrets", redact_secrets)
    record_audit_fn = _rw_attr("record_audit_event", record_audit_event)

    if payload.mode == "sandbox":
        script = (payload.script_content or "").strip()
        if not script:
            candidate_poc = (finding.poc_code or "").strip()
            if (
                candidate_poc
                and _rw_attr("classify_poc_format", classify_poc_format)(candidate_poc) == "script"
            ):
                script = candidate_poc
            else:
                raise HTTPException(
                    status_code=400,
                    detail="请提供可执行的 script_content（静态 curl/HTTP 模板不能直接作为沙箱脚本运行）",
                )

        async with _rw_attr("open_project_workspace", open_project_workspace)(
            db, project, current_user, task=task
        ) as workspace_root:
            try:
                sandbox_result: dict[str, Any] = await _rw_attr(
                    "replay_in_sandbox", replay_in_sandbox
                )(
                    workspace_root,
                    task_id=task.id,
                    finding_id=finding.id,
                    script_content=script,
                    script_language=payload.script_language,
                    timeout_seconds=_rw_attr(
                        "DEFAULT_SANDBOX_TIMEOUT_SECONDS", DEFAULT_SANDBOX_TIMEOUT_SECONDS
                    ),
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from None
            except (docker.errors.DockerException, OSError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"Docker 沙箱不可用: {redact_fn(str(exc))[:200]}",
                ) from None

        await record_audit_fn(
            db,
            action="finding.replay_sandbox",
            resource_type="agent_finding",
            resource_id=finding.id,
            actor=current_user,
            status="success" if sandbox_result["ok"] else "failure",
            ip_address=ip_address,
            summary=f"Sandbox replay for finding {finding.id[:8]} exited with {sandbox_result['exit_code']}",
            details={
                "task_id": task.id,
                "project_id": project.id,
                "finding_id": finding.id,
                "script_language": payload.script_language,
                "exit_code": sandbox_result["exit_code"],
                "elapsed_ms": sandbox_result["elapsed_ms"],
                "network_mode": (sandbox_result.get("sandbox_provenance") or {}).get(
                    "network_mode"
                ),
            },
            commit=True,
        )
        return sandbox_result

    try:
        cleaned_method, cleaned_url, cleaned_headers = _rw_attr(
            "validate_http_replay_request", validate_http_replay_request
        )(payload.method, payload.url, payload.headers)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    allow_private_target = (
        _rw_attr("is_system_admin", is_system_admin)(current_user)
        or _rw_attr("is_private_staging_env_allowed", is_private_staging_env_allowed)()
    )
    http_replay_transport = _rw_attr("_http_replay_transport", _DEFAULT_HTTP_REPLAY_TRANSPORT)
    try:
        await _rw_attr("asyncio", asyncio).to_thread(
            _rw_attr(
                "_validate_and_resolve_replay_url_sync", _validate_and_resolve_replay_url_sync
            ),
            cleaned_url,
            allow_private=allow_private_target,
            resolve_dns=http_replay_transport is None,
        )
    except _ReplaySSRFBlockedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    redact_headers_fn = _rw_attr("redact_http_headers", redact_http_headers)
    redacted_headers = redact_headers_fn(cleaned_headers)
    safe_url = redact_fn(cleaned_url)
    await record_audit_fn(
        db,
        action="finding.replay_http_target",
        resource_type="agent_finding",
        resource_id=finding.id,
        actor=current_user,
        status="success",
        ip_address=ip_address,
        summary=f"Authorized HTTP target replay {cleaned_method} {safe_url}",
        details={
            "task_id": task.id,
            "project_id": project.id,
            "finding_id": finding.id,
            "method": cleaned_method,
            "url": safe_url,
            "headers": redacted_headers,
            "follow_redirects": bool(payload.follow_redirects),
            "has_body": payload.body is not None,
            "body_bytes": len(payload.body.encode("utf-8")) if payload.body is not None else 0,
            "has_baseline_body": payload.baseline_body is not None,
        },
        commit=True,
    )

    transport = _rw_attr("_PinnedReplayTransport", _PinnedReplayTransport)(
        allow_private=allow_private_target,
        inner=http_replay_transport,
    )
    try:
        http_result: dict[str, Any] = await _rw_attr("replay_http_target", replay_http_target)(
            method=cleaned_method,
            url=cleaned_url,
            headers=cleaned_headers,
            body=payload.body,
            baseline_body=payload.baseline_body,
            follow_redirects=payload.follow_redirects,
            timeout_seconds=_rw_attr("DEFAULT_HTTP_TIMEOUT_SECONDS", DEFAULT_HTTP_TIMEOUT_SECONDS),
            transport=transport,
        )
    except _ReplaySSRFBlockedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"HTTP 目标请求失败: {redact_fn(str(exc))[:200]}",
        ) from None
    finally:
        await transport.aclose()

    http_result["headers"] = redact_headers_fn(http_result.get("headers") or {})
    if isinstance(http_result.get("body"), str):
        http_result["body"] = redact_fn(http_result["body"])
    if isinstance(http_result.get("diff"), str):
        http_result["diff"] = redact_fn(http_result["diff"])
    return http_result


@router.post(
    "/{task_id}/findings/{finding_id}/regression-pack", response_model=RegressionPackResponse
)
async def generate_finding_regression_pack(
    task_id: str,
    finding_id: str,
    payload: RegressionPackRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Any:
    """Generate a grounded regression test, unified fix_diff, PR markdown, and optional Dual-Proof."""
    task, project = await _rw_attr("_get_authorized_task", _get_authorized_task)(
        db,
        task_id,
        current_user,
        permissions=(ProjectPermission.SCAN, ProjectPermission.TRIAGE),
        detail="无权生成漏洞回归补丁包",
    )
    finding = await _rw_attr("_get_task_finding", _get_task_finding)(db, task_id, finding_id)
    build_pack_fn = _rw_attr("build_regression_pack", build_regression_pack)

    try:
        async with _rw_attr("open_project_workspace", open_project_workspace)(
            db, project, current_user, task=task
        ) as workspace_root:
            return await build_pack_fn(
                finding,
                workspace_root,
                verify_in_sandbox=payload.verify_in_sandbox,
            )
    except HTTPException:
        if payload.verify_in_sandbox:
            raise
        return await build_pack_fn(
            finding,
            None,
            verify_in_sandbox=False,
        )


__all__ = [
    "generate_finding_regression_pack",
    "replay_finding_poc",
    "router",
]
