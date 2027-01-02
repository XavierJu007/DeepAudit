"""Multi-turn grounded Audit Copilot orchestration and thread persistence."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_task import AgentFinding, AgentTask, AuditBlackboardNote
from app.services.llm import LLMError, LLMService
from app.services.llm.types import FatalLLMError, sanitized_llm_detail
from app.utils.redaction import redact_secrets

from ..sandbox.manager import SandboxProtocol
from ..sandbox.models import SandboxSpec
from . import _copilot_attr
from .constants import (
    _COPILOT_SYSTEM_PROMPT,
    _MAX_TOOL_OUTPUT_CHARS,
    MAX_COPILOT_HISTORY_MESSAGES,
    MAX_COPILOT_TURNS,
    CopilotUnavailableError,
)
from .context_and_tools import (
    _build_context_digest,
    _copilot_tools_schema,
    _serialize_tool_output,
)
from .llm_routing import get_copilot_history
from .source_files import _extract_cited_locations_from_text, read_source_file_lines
from .tool_executor import CopilotToolExecutor


async def ask_copilot(
    db: AsyncSession,
    *,
    task: AgentTask,
    workspace_root: Path,
    llm_service: LLMService,
    question: str,
    finding_id: str | None = None,
    file_path: str | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
    allow_sandbox: bool = True,
    promote_findings: bool = True,
    thread_id: str | None = None,
    sandbox_factory: Callable[[SandboxSpec, Path], SandboxProtocol] | None = None,
) -> dict[str, Any]:
    """Run one grounded multi-tool Copilot turn and persist redacted thread history."""
    read_lines_fn = _copilot_attr("read_source_file_lines", read_source_file_lines)
    history_fn = _copilot_attr("get_copilot_history", get_copilot_history)
    digest_fn = _copilot_attr("_build_context_digest", _build_context_digest)
    tools_schema_fn = _copilot_attr("_copilot_tools_schema", _copilot_tools_schema)
    serialize_out_fn = _copilot_attr("_serialize_tool_output", _serialize_tool_output)
    extract_cited_fn = _copilot_attr(
        "_extract_cited_locations_from_text", _extract_cited_locations_from_text
    )
    redact_fn = _copilot_attr("redact_secrets", redact_secrets)
    sanitized_detail_fn = _copilot_attr("sanitized_llm_detail", sanitized_llm_detail)
    max_turns = _copilot_attr("MAX_COPILOT_TURNS", MAX_COPILOT_TURNS)
    max_history = _copilot_attr("MAX_COPILOT_HISTORY_MESSAGES", MAX_COPILOT_HISTORY_MESSAGES)
    max_tool_chars = _copilot_attr("_MAX_TOOL_OUTPUT_CHARS", _MAX_TOOL_OUTPUT_CHARS)

    focused_finding: AgentFinding | None = None
    if finding_id:
        focused_finding = (
            await db.execute(
                select(AgentFinding).where(
                    AgentFinding.id == finding_id,
                    AgentFinding.task_id == task.id,
                )
            )
        ).scalar_one_or_none()

    focused_rel_path: str | None = None
    focused_excerpt: str | None = None
    cited_locations: list[dict[str, Any]] = []
    if file_path:
        focused_rel_path, src_lines = await asyncio.to_thread(
            read_lines_fn, workspace_root, file_path
        )
        win_start = max(1, (line_start or 1) - 10)
        win_end = min(len(src_lines), (line_end or (line_start or 1) + 40) + 10)
        focused_excerpt = "\n".join(
            f"{ln}: {src_lines[ln - 1]}" for ln in range(win_start, win_end + 1)
        )
        cited_locations.append(
            {
                "file_path": focused_rel_path,
                "line_start": line_start or win_start,
                "line_end": line_end or line_start or win_end,
            }
        )

    findings = list(
        (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id)))
        .scalars()
        .all()
    )
    notes = list(
        (
            await db.execute(
                select(AuditBlackboardNote).where(AuditBlackboardNote.task_id == task.id)
            )
        )
        .scalars()
        .all()
    )

    history_payload = history_fn(task)
    existing_messages: list[dict[str, Any]] = history_payload["messages"]
    active_thread_id = thread_id or history_payload["thread_id"] or f"copilot-{uuid4().hex[:12]}"

    digest = digest_fn(
        task=task,
        findings=findings,
        notes=notes,
        focused_finding=focused_finding,
        focused_excerpt=focused_excerpt,
        focused_file_path=focused_rel_path,
    )

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": _COPILOT_SYSTEM_PROMPT},
        {"role": "system", "content": f"Grounded Audit Context:\n{digest}"},
    ]
    for msg in existing_messages[-10:]:
        if msg.get("role") in {"user", "assistant"} and msg.get("content"):
            messages.append({"role": msg["role"], "content": str(msg["content"])[:2000]})
    messages.append({"role": "user", "content": question})

    tools = tools_schema_fn(allow_sandbox=allow_sandbox, promote_findings=promote_findings)
    tool_calls_summary: list[dict[str, str]] = []
    executor = CopilotToolExecutor(
        db=db,
        task=task,
        workspace_root=workspace_root,
        finding_id=finding_id,
        allow_sandbox=allow_sandbox,
        promote_findings=promote_findings,
        sandbox_factory=sandbox_factory,
        cited_locations=cited_locations,
    )

    answer_text = ""
    tools_supported = True
    for _turn in range(max_turns):
        try:
            response = await llm_service.chat_completion(
                messages=messages,
                tools=tools if tools_supported else None,
                tool_choice="auto" if tools_supported else None,
            )
        except FatalLLMError as exc:
            raise CopilotUnavailableError(
                sanitized_detail_fn(str(exc)) or "Copilot LLM credentials or quota error",
                status_code=502,
            ) from exc
        except LLMError as exc:
            if tools_supported and "Native tool calling is unavailable" in str(exc):
                tools_supported = False
                continue
            raise CopilotUnavailableError(
                sanitized_detail_fn(str(exc)) or "Copilot LLM request failed",
                status_code=503,
            ) from exc
        except Exception as exc:
            raise CopilotUnavailableError(
                sanitized_detail_fn(str(exc)) or "Copilot LLM unavailable",
                status_code=503,
            ) from exc

        content = str(response.get("content") or "").strip()
        pending_calls = response.get("tool_calls") or []
        if not pending_calls:
            answer_text = content
            break

        messages.append(
            {
                "role": "assistant",
                "content": content,
                "tool_calls": pending_calls,
            }
        )
        for call in pending_calls:
            call_id = str(call.get("id") or f"call-{uuid4().hex[:8]}")
            fn = call.get("function") if isinstance(call, dict) else {}
            tool_name = str((fn or {}).get("name") or "")
            raw_args = (fn or {}).get("arguments")
            tool_out, summary = await executor.execute(tool_name, raw_args)
            tool_calls_summary.append({"name": tool_name, "summary": redact_fn(summary)[:240]})
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "name": tool_name,
                    "content": serialize_out_fn(tool_out, max_tool_chars),
                }
            )
    else:
        # Finalize if tool turns hit the cap without a plain assistant reply.
        try:
            final_resp = await llm_service.chat_completion(messages=messages)
            answer_text = str(final_resp.get("content") or "").strip()
        except Exception as exc:
            raise CopilotUnavailableError(
                sanitized_detail_fn(str(exc)) or "Copilot LLM failed to finalize answer",
                status_code=503,
            ) from exc

    if not answer_text:
        raise CopilotUnavailableError("Copilot LLM returned an empty response", status_code=502)

    redacted_question = redact_fn(question)
    redacted_answer = redact_fn(answer_text)
    final_cited = extract_cited_fn(redacted_answer, workspace_root, executor.cited_locations)
    now_iso = datetime.now(UTC).isoformat()

    user_entry = {
        "id": f"msg-{uuid4().hex[:12]}",
        "thread_id": active_thread_id,
        "role": "user",
        "content": redacted_question,
        "finding_id": finding_id,
        "file_path": focused_rel_path,
        "line_start": line_start,
        "line_end": line_end,
        "created_at": now_iso,
    }
    assistant_entry = {
        "id": f"msg-{uuid4().hex[:12]}",
        "thread_id": active_thread_id,
        "role": "assistant",
        "content": redacted_answer,
        "finding_id": finding_id,
        "file_path": focused_rel_path,
        "line_start": line_start,
        "line_end": line_end,
        "tool_calls": tool_calls_summary,
        "cited_locations": final_cited,
        "promoted_findings": executor.promoted_findings,
        "created_at": now_iso,
    }

    updated_history = [*existing_messages, user_entry, assistant_entry][-max_history:]
    plan = dict(task.audit_plan or {})
    plan["copilot_threads"] = updated_history
    plan["copilot_active_thread_id"] = active_thread_id
    task.audit_plan = plan
    await db.commit()

    return {
        "thread_id": active_thread_id,
        "answer": redacted_answer,
        "tool_calls": tool_calls_summary,
        "cited_locations": final_cited,
        "promoted_findings": executor.promoted_findings,
        "created_at": now_iso,
    }


__all__ = ["ask_copilot"]
