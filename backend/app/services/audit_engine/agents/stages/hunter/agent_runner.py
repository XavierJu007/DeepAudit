"""Agent runner wrapper with checkpointing, depoisoned recovery, retries, and KV telemetry."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Iterable
from typing import Any

from ....blackboard import AuditBlackboard, AuditSlice
from ....blackboard.artifacts import MAX_INLINE_CHARS, MAX_INLINE_LINES
from ....blackboard.store import blackboard_delta
from ....evidence_prefetch import ToolResultMemo
from ....extensions.pack_loader import redact_checkpoint_history
from ....pipeline import AgentTreeNodeRecord, _compact_agent_checkpoint
from ....runtime import AgentConfig, AgentRunner, ContextManager, ModelRole
from ....runtime.gateway import is_context_poisoning_error, is_recoverable_error
from ....runtime.loop import AgentRunResult, blackboard_arguments
from ....tools import AuditToolContext
from ...assignments import _AssignedSubmission, assignment_tools
from ...budget import AuditGateway
from ...prompts import is_chinese_output
from .. import (
    _MAX_POISONING_IN_NODE_RETRIES,
    _MAX_POISONING_TOTAL_RETRIES,
    _VERIFIER_OUTPUT_LIMIT_GUARD,
    _VERIFIER_OUTPUT_LIMIT_GUARD_ZH,
    _is_recoverable_ephemeral_sandbox_checkpoint,
    _is_recoverable_poisoning_checkpoint,
)
from . import _resolve_stage_attr
from .contracts import _HunterHostMixin


class AgentRunnerMixin(_HunterHostMixin):
    """Per-agent execution wrapper managing checkpoints, auto-retries, and KV telemetry."""

    async def _agent(
        self,
        role: ModelRole,
        name: str,
        system_prompt: str,
        task: dict[str, Any],
        *,
        parent: str = "orchestrator",
        slice_: AuditSlice | None = None,
        finding_ids: Iterable[str] = (),
        iterations: int = 50,
        max_extension_iterations: int = 0,
        resume_checkpoint: dict[str, Any] | None = None,
        is_external_prompt: bool = False,
        gateway_override: AuditGateway | None = None,
        board_override: AuditBlackboard | None = None,
        temperature_override: float | None = None,
        tool_memo_override: ToolResultMemo | None = None,
        agent_id_prefix: str | None = None,
        track_slice_checkpoint: bool = True,
    ) -> None:
        active_gateway = gateway_override if gateway_override is not None else self.gateway
        active_board = board_override if board_override is not None else self.board
        active_memo = tool_memo_override if tool_memo_override is not None else self.tool_memo
        active_temp = (
            temperature_override
            if temperature_override is not None
            else self.config.audit_temperature
        )
        is_isolated_board = board_override is not None
        initial_fatal = self.gateway.fatal_error
        if initial_fatal is not None:
            raise initial_fatal
        active_fatal = active_gateway.fatal_error
        if active_fatal is not None:
            self.gateway.fatal_error = active_fatal
            raise active_fatal
        if self.budget_limited or self.cancel.is_set():
            return
        finding_id_list = list(finding_ids)
        if resume_checkpoint:
            agent_id = str(resume_checkpoint["agent_id"])
        else:
            prefix = agent_id_prefix or role.value
            serial = len(self.nodes)
            while f"{prefix}-{serial}" in self.nodes:
                serial += 1
            agent_id = f"{prefix}-{serial}"
        previous = self.nodes.get(agent_id)
        if previous and previous.parent_agent_id in self.nodes:
            parent = previous.parent_agent_id
        ephemeral_check = _resolve_stage_attr(
            "_is_recoverable_ephemeral_sandbox_checkpoint",
            _is_recoverable_ephemeral_sandbox_checkpoint,
        )
        poisoning_check = _resolve_stage_attr(
            "_is_recoverable_poisoning_checkpoint",
            _is_recoverable_poisoning_checkpoint,
        )
        ephemeral_sandbox_resume = bool(ephemeral_check(resume_checkpoint))
        poisoning_auto_resume = (
            self.config.max_auto_retries >= 1 and bool(poisoning_check(resume_checkpoint))
        )
        if resume_checkpoint and self.config.automatic_resume:
            prior_status = resume_checkpoint.get("status")
            if prior_status == "budget_exhausted":
                self.budget_limited = True
                return
            if (
                not ephemeral_sandbox_resume
                and not poisoning_auto_resume
                and prior_status in {"failed", "max_iterations"}
                and (
                    resume_checkpoint.get("auto_retry_count")
                    or not resume_checkpoint["state"].get("retryable", True)
                )
            ):
                self.partial = True
                prior_state = resume_checkpoint.get("state") or {}
                prior_error = str(prior_state.get("error") or "").strip()
                prior_iters = int(prior_state.get("iterations") or 0)
                if prior_status == "max_iterations" and not prior_error:
                    prior_error = (
                        f"达到最大迭代轮数上限（{prior_iters} 轮），未在限定轮数内提交终态结果"
                        if is_chinese_output(self.config.output_language)
                        else f"Reached max iterations ({prior_iters}) without submitting terminal result"
                    )
                if (
                    previous is not None
                    and not (previous.result_summary or "").strip()
                    and prior_error
                ):
                    previous.result_summary = prior_error
                warn_msg = f"{name}: {prior_error or prior_status}"
                if warn_msg not in self.warnings:
                    await self._warn(warn_msg)
                if slice_:
                    slice_.status = "failed"
                    await self.board.add_slice(slice_)
                return
        node = AgentTreeNodeRecord(
            agent_id=agent_id,
            role=role.value,
            name=name,
            parent_agent_id=parent,
            depth=self.nodes[parent].depth + 1,
            slice_id=slice_.slice_id if slice_ else None,
        )
        if previous:
            # A resumed ID represents the latest attempt for supersession ordering.
            del self.nodes[agent_id]
        self.nodes[agent_id] = node
        ctx = AuditToolContext(
            tool_timeout_seconds=self.config.tool_timeout_seconds,
            task_id=self.config.task_id,
            agent_id=agent_id,
            role=role.value,
            project_root=self.root,
            intelligence=self.intelligence,
            blackboard=active_board,
            hard_gate=self.hard_gate,
            sandbox=self.sandbox,
            custom_rule_runner=self.custom_rules,
            taint_backend=self.taint_backend,
            taint_backend_ready=self.taint_ready,
            event_bus=self.bus,
            in_scope_files=self.in_scope_files,
            call_supergraph=self.call_supergraph,
            tool_memo=active_memo,
        )
        context = ContextManager(
            system_prompt,
            json.dumps(task, ensure_ascii=False),
            max_context_tokens=48_000,
            recent_turns=3 if role == ModelRole.HUNTER else 4,
            max_inline_chars=MAX_INLINE_CHARS,
            max_inline_lines=MAX_INLINE_LINES,
        )
        tools = assignment_tools(
            ctx, slice_, list(finding_id_list), self.config.verification_level == "sandbox", context
        )
        attempt = 0
        if resume_checkpoint and self.config.automatic_resume:
            if poisoning_auto_resume:
                attempt = int(resume_checkpoint.get("auto_retry_count") or 0)
            elif not ephemeral_sandbox_resume:
                attempt = int(resume_checkpoint.get("auto_retry_count", 0))
                if resume_checkpoint.get("status") in {"failed", "max_iterations"}:
                    attempt = 1
        last_point: tuple[Any, ...] | None = None
        write_action: Any = None

        async def save(ckpt: dict[str, Any], *, final: bool = False) -> None:
            nonlocal last_point, write_action
            # The runner can finish with text alone. Validate the required submission
            # before replacing the last resumable conversation with a completion marker.
            status = ckpt.get("status", "running")
            if status == "completed" and not final:
                return
            async with self.checkpoint_lock:
                ckpt = redact_checkpoint_history(ckpt, is_external_prompt)
                state = ckpt["state"]
                point = (
                    state["iterations"],
                    state["tool_calls"],
                    state["in_flight_write"],
                    status,
                    attempt,
                    len(state["pending"]),
                    state["error"],
                )
                if point == last_point:
                    return
                wrote = last_point is not None and last_point[2] and not state["in_flight_write"]
                if state["in_flight_write"] and state["pending"]:
                    write_action = blackboard_arguments(state["pending"][0]).get("action")
                ckpt.update(
                    status=status,
                    slice_id=node.slice_id,
                    finding_ids=list(finding_id_list),
                    auto_retry_count=attempt,
                )
                if status == "completed":
                    ckpt = _compact_agent_checkpoint(ckpt)
                elif shared := self.board.artifacts.referenced_outputs(ckpt["context"]):
                    ckpt["shared_artifacts"] = shared
                node.iterations, node.tool_calls = state["iterations"], state["tool_calls"]
                node.status, node.duration_ms = status, state["duration_ms"]
                node.tokens_used = self.budget.usage_for(agent_id).total_tokens
                node.findings_count = len(
                    {a["finding_id"] for a in state["submitted_artifacts"] if "finding_id" in a}
                )
                node.checkpoint_state = ckpt
                if status == "completed":
                    self.agent_checkpoints.pop(agent_id, None)
                    if slice_ and track_slice_checkpoint:
                        self.slice_checkpoints.pop(slice_.slice_id, None)
                    for fid in finding_id_list:
                        self.finding_checkpoints.pop((role.value, fid), None)
                else:
                    self.agent_checkpoints[agent_id] = ckpt
                    if slice_ and track_slice_checkpoint:
                        self.slice_checkpoints[slice_.slice_id] = ckpt
                    for fid in finding_id_list:
                        self.finding_checkpoints[role.value, fid] = ckpt
                if self.on_checkpoint and not is_isolated_board:
                    if last_point is None and status == "running":
                        kind = "start"
                    elif status in {"failed", "max_iterations"}:
                        kind = "error"
                    elif status != "running":
                        kind = status
                    elif state["in_flight_write"]:
                        kind = "write_intent"
                    elif wrote:
                        kind = "write_result"
                    else:
                        kind = (
                            "turn"
                            if not last_point or node.iterations != last_point[0]
                            else "tool_result"
                        )
                    metadata: dict[str, Any] = {"slice_id": node.slice_id, "depth": node.depth}
                    if status == "completed":
                        metadata.update(
                            duration_ms=node.duration_ms, result_summary=node.result_summary
                        )
                    board: dict[str, Any] | None = None
                    if wrote:
                        if role == ModelRole.ARCHITECT:
                            for art in state.get("submitted_artifacts") or ():
                                if art.get("artifact_type") == "architecture_plan":
                                    self._apply_architecture_plan_artifacts(art)
                        board = await self.board.to_snapshot()
                        if self._last_checkpoint_board is not None:
                            metadata["blackboard_delta"] = blackboard_delta(
                                self._last_checkpoint_board, board
                            )
                        else:
                            metadata["blackboard"] = board
                        await self._sync(board)
                    await self.on_checkpoint(
                        {
                            "agent_id": agent_id,
                            "agent_name": name,
                            "agent_type": role.value,
                            "parent_agent_id": parent,
                            "iteration": node.iterations,
                            "status": status,
                            "total_tokens": node.tokens_used,
                            "tool_calls": node.tool_calls,
                            "task_usage": self.budget.usage.model_dump(),
                            "findings_count": node.findings_count,
                            "checkpoint_type": kind,
                            "checkpoint_name": f"{role.value}:{node.iterations}",
                            "state_data": ckpt,
                            "metadata": metadata,
                        }
                    )
                    if wrote and board is not None:
                        self._last_checkpoint_board = {**board, "slices": board["slices"].copy()}
                last_point = point

        runner_cls: type[AgentRunner] = _resolve_stage_attr("AgentRunner", AgentRunner)
        runner: AgentRunner = runner_cls(
            AgentConfig(
                agent_id=agent_id,
                task_id=self.config.task_id,
                role=role,
                name=name,
                system_prompt=system_prompt,
                max_iterations=iterations,
                max_extension_iterations=max_extension_iterations,
                max_tool_concurrency=6,
                timeout_seconds=self.config.agent_timeout_seconds,
                stall_limit=3,
                require_terminal_tool=True,
                temperature=active_temp,
                max_tokens=None,
                tool_memo=active_memo,
            ),
            active_gateway,
            self.bus,
            tools,
            context=context,
            cancel_event=self.cancel,
            phase=self.phase,
            on_checkpoint=save,
        )

        async def execute(
            checkpoint: dict[str, Any] | None, *, manual_resume: bool = False
        ) -> AgentRunResult:
            if not checkpoint:
                return await runner.run()
            saved = checkpoint["state"]
            if (
                checkpoint.get("shared_artifacts")
                and self.board.artifacts.checkpoint_outputs is not None
            ):
                self.board.artifacts.checkpoint_outputs.update(checkpoint["shared_artifacts"])
            wrap_up = (
                checkpoint.get("status") == "max_iterations" or saved["iterations"] >= iterations
            )
            runner.config.max_iterations = (
                max(iterations, saved["iterations"] + 4) if wrap_up else iterations
            )
            runner.config.timeout_seconds = (
                self.config.agent_timeout_seconds + saved.get("duration_ms", 0) / 1000
                if self.config.agent_timeout_seconds is not None
                else None
            )
            if "stalled" in str(saved.get("error") or "").lower():
                base_temp = active_temp if active_temp is not None else 0.1
                runner.config.temperature = round(min(0.6, base_temp + 0.15), 2)
            # Keep the saved evidence and tool-call history, using this worker's
            # role instructions and the test inventory of the restored workspace.
            history = checkpoint["context"]["messages"]
            initial = history[1]
            if role == ModelRole.VERIFIER:
                assignment = json.loads(initial["content"])
                assignment.update(
                    candidate_test_files=task["candidate_test_files"],
                    sandbox_available=task["sandbox_available"],
                    sandbox_tests_available=task["sandbox_tests_available"],
                )
                if "auth_bootstrap" in task:
                    assignment["auth_bootstrap"] = task["auth_bootstrap"]
                for key in ("SHARED_TARGET_URL", "shared_live_app", "verifier_output_limit_guard"):
                    if key in task:
                        assignment[key] = task[key]
                initial = {**initial, "content": json.dumps(assignment, ensure_ascii=False)}
            checkpoint = {
                **checkpoint,
                "context": {
                    **checkpoint["context"],
                    "messages": [
                        {**history[0], "content": system_prompt},
                        initial,
                        *history[2:],
                    ],
                },
            }
            legacy_tools: tuple[Any, ...] = ()
            if role == ModelRole.HUNTER and any(
                c["function"]["name"] == "submit_artifact" for c in saved.get("pending", ())
            ):
                legacy_tools = (_AssignedSubmission(ctx, slice_, [], None),)
            return await runner.resume_from_checkpoint(
                checkpoint,
                allow_cap_increase=True,
                wrap_up=wrap_up,
                skip_interrupted_write=manual_resume,
                pending_tools=legacy_tools,
            )

        async def execute_fresh_depoisoned(
            prior_error: str, *, retry_step: int = 1
        ) -> AgentRunResult:
            nonlocal runner
            del prior_error
            fresh_context = ContextManager(
                system_prompt,
                json.dumps(task, ensure_ascii=False),
                max_context_tokens=48_000,
                recent_turns=3 if role == ModelRole.HUNTER else 4,
                max_inline_chars=MAX_INLINE_CHARS,
                max_inline_lines=MAX_INLINE_LINES,
            )
            recovery_notice = (
                "[系统恢复提示] 上一次尝试因模型推理循环或推理耗尽空回复被中止，"
                "已清空历史对话并重置上下文。请聚焦最核心的证据行，保持简短直白的推理"
                "（严禁重复列举），尽快调用终态工具提交结论。"
                if is_chinese_output(self.config.output_language)
                else "[RECOVERY NOTICE] The previous attempt aborted due to repetitive reasoning "
                "or an empty reasoning-exhausted reply; conversation context has been reset. "
                "Inspect only essential evidence lines, keep reasoning brief without repetition, "
                "and submit your terminal artifact promptly."
            )
            if role == ModelRole.VERIFIER:
                recovery_notice = (
                    f"{recovery_notice} {_VERIFIER_OUTPUT_LIMIT_GUARD_ZH}"
                    if is_chinese_output(self.config.output_language)
                    else f"{recovery_notice} {_VERIFIER_OUTPUT_LIMIT_GUARD}"
                )
            fresh_context.messages.append({"role": "user", "content": recovery_notice})
            fresh_tools = assignment_tools(
                ctx,
                slice_,
                list(finding_id_list),
                self.config.verification_level == "sandbox",
                fresh_context,
            )
            base_temp = active_temp if active_temp is not None else 0.1
            retry_temp = round(min(0.7, base_temp + 0.15 * max(1, retry_step)), 2)
            runner = runner_cls(
                AgentConfig(
                    agent_id=agent_id,
                    task_id=self.config.task_id,
                    role=role,
                    name=name,
                    system_prompt=system_prompt,
                    max_iterations=iterations,
                    max_extension_iterations=max_extension_iterations,
                    max_tool_concurrency=6,
                    timeout_seconds=self.config.agent_timeout_seconds,
                    stall_limit=3,
                    require_terminal_tool=True,
                    temperature=retry_temp,
                    reasoning_effort="low",
                    max_tokens=None,
                    tool_memo=active_memo,
                ),
                active_gateway,
                self.bus,
                fresh_tools,
                context=fresh_context,
                cancel_event=self.cancel,
                phase=self.phase,
                on_checkpoint=save,
            )
            return await runner.run()

        _kv_before = self.budget.usage_for(agent_id)
        _kv_tier_map = getattr(self, "_slice_tier_by_id", None)
        _kv_tier = (
            _kv_tier_map.get(slice_.slice_id, "deep")
            if slice_ is not None and isinstance(_kv_tier_map, dict)
            else "deep"
        )
        try:
            if slice_:
                slice_.status, slice_.assigned_agent_id = "running", agent_id
                await active_board.add_slice(slice_)
                if not is_isolated_board:
                    await self._event("slice_update", name, **slice_.model_dump())
            resume_state = (resume_checkpoint or {}).get("state") or {}
            resume_error = str(resume_state.get("error") or "")
            if (
                resume_checkpoint
                and resume_checkpoint.get("status") == "failed"
                and is_context_poisoning_error(resume_error)
                and not resume_state.get("in_flight_write")
                and not resume_state.get("submitted_artifacts")
            ):
                if self.config.automatic_resume and poisoning_auto_resume:
                    attempt = min(_MAX_POISONING_TOTAL_RETRIES, attempt + 1)
                    retry_step = max(1, attempt)
                else:
                    retry_step = 1
                await self._warn(
                    f"{name}: 检测到上次检查点因推理循环/空回复中断，已丢弃脏上下文并微调温度干净重跑"
                    if is_chinese_output(self.config.output_language)
                    else f"{name}: Previous checkpoint failed with reasoning loop/empty reply; resetting context with bumped temperature"
                )
                result = await execute_fresh_depoisoned(resume_error, retry_step=retry_step)
            else:
                result = await execute(
                    resume_checkpoint, manual_resume=not self.config.automatic_resume
                )
            checkpoint = result.checkpoint
            await save(checkpoint)
            state = checkpoint["state"]
            if (
                self.config.automatic_resume
                and resume_checkpoint
                and resume_checkpoint.get("status") in {"failed", "max_iterations"}
                and not poisoning_auto_resume
            ):
                attempt = 0
            while (
                result.status in {"failed", "max_iterations"}
                and self.config.max_auto_retries >= 1
                and not self.cancel.is_set()
                and self.gateway.fatal_error is None
                and active_gateway.fatal_error is None
                and not self.budget_limited
                and not state["in_flight_write"]
                and state.get("retryable", True)
                and is_recoverable_error(result.error or "")
            ):
                depoison_retry = (
                    result.status == "failed"
                    and is_context_poisoning_error(result.error)
                    and not state.get("submitted_artifacts")
                )
                retry_limit = _MAX_POISONING_IN_NODE_RETRIES if depoison_retry else 1
                if attempt >= retry_limit:
                    break
                attempt += 1
                await save({**checkpoint, "auto_retry_count": attempt})
                await self._warn(
                    (
                        f"{name}: 检测到模型推理循环/空回复 ({result.error})，正在清空脏上下文并切换低推理模式+微调温度重试 ({attempt}/{retry_limit})"
                        if is_chinese_output(self.config.output_language)
                        else f"{name}: Repetitive reasoning/empty reply ({result.error}); resetting context with low reasoning effort and bumped temperature ({attempt}/{retry_limit})"
                    )
                    if depoison_retry
                    else f"{name}: 执行中断 ({result.error or result.status})，正在从检查点自动断点重试 ({attempt}/{retry_limit})"
                )
                if (
                    self.config.auto_retry_backoff_seconds > 0
                    and "PYTEST_CURRENT_TEST" not in os.environ
                ):
                    try:
                        await asyncio.wait_for(
                            self.cancel.wait(), timeout=self.config.auto_retry_backoff_seconds
                        )
                    except TimeoutError:
                        pass
                if self.cancel.is_set():
                    node.status, node.result_summary = "cancelled", "Interrupted"
                    raise asyncio.CancelledError
                result = (
                    await execute_fresh_depoisoned(result.error or "", retry_step=attempt)
                    if depoison_retry
                    else await execute(checkpoint)
                )
                checkpoint = result.checkpoint
                await save(checkpoint)
                state = checkpoint["state"]
            node.status = result.status
            node.result_summary = result.error or result.final_text
            if node.status == "max_iterations" and not (node.result_summary or "").strip():
                node.result_summary = (
                    f"达到最大迭代轮数上限（{node.iterations}/{runner.config.max_iterations} 轮），未在限定轮数内提交终态结果"
                    if is_chinese_output(self.config.output_language)
                    else f"Reached max iterations ({node.iterations}/{runner.config.max_iterations}) without submitting terminal result"
                )
            if active_gateway.fatal_error is not None:
                self.gateway.fatal_error = self.gateway.fatal_error or active_gateway.fatal_error
            if result.status == "failed" and self.gateway.fatal_error is not None:
                raise self.gateway.fatal_error
            artifacts = result.submitted_artifacts
            required = {
                "architect": "architecture_plan",
                "hunter": "slice_complete",
                "critic": "critic_review",
                "verifier": "verification_record",
            }[role.value]
            submitted = [a for a in artifacts if a["artifact_type"] == required]
            if node.status == "completed" and len(submitted) < (len(finding_id_list) or 1):
                node.status, node.result_summary = (
                    "failed",
                    f"Missing required {required} submission",
                )
            if submitted and node.status == "completed":
                node.result_summary = submitted[-1].get("summary", node.result_summary)
                if role == ModelRole.ARCHITECT:
                    self._apply_architecture_plan_artifacts(submitted[-1])
            if node.status == "budget_exhausted":
                self.budget_limited = True
            elif node.status not in {"completed", "cancelled"}:
                self.partial = True
                await self._warn(f"{name}: {node.result_summary or node.status}")
        except asyncio.CancelledError:
            node.status, node.result_summary = "cancelled", "Interrupted"
            raise
        except Exception as exc:
            node.status, node.result_summary = "failed", str(exc)
            raise
        finally:
            _kv_tracker = getattr(self, "_kv_cache_tracker", None)
            if _kv_tracker is not None:
                _kv_after = self.budget.usage_for(agent_id)
                _kv_prompt_delta = max(0, _kv_after.prompt_tokens - _kv_before.prompt_tokens)
                _kv_cached_delta = max(0, _kv_after.cached_tokens - _kv_before.cached_tokens)
                if _kv_prompt_delta > 0 or _kv_cached_delta > 0:
                    _kv_tracker.record_call(
                        prompt_tokens=_kv_prompt_delta,
                        cached_tokens=_kv_cached_delta,
                        role=role.value,
                        tier=_kv_tier,
                    )
                    self.repo_stats["kv_cache_telemetry"] = _kv_tracker.to_dict()
            checkpoint = runner.checkpoint
            checkpoint["status"] = node.status
            await save(checkpoint, final=True)
            state = checkpoint["state"]
            artifacts = state["submitted_artifacts"]
            if slice_:
                completed = next(
                    (a for a in artifacts if a["artifact_type"] == "slice_complete"), None
                )
                if completed is None:
                    # Cancellation can land after the board write but before AgentRunner journals
                    # the tool result. Preserve committed work and its real finding count.
                    snapshot = await active_board.to_snapshot()
                    stored = snapshot["slices"][slice_.slice_id]
                    if stored["status"] == "completed":
                        completed = stored
                    slice_.findings_count = sum(
                        1 for f in snapshot["findings"].values() if f["slice_id"] == slice_.slice_id
                    )
                if completed is not None:
                    slice_.status, slice_.findings_count = "completed", completed["findings_count"]
                elif node.status == "budget_exhausted":
                    slice_.status = "skipped_budget"
                elif node.status == "cancelled":
                    slice_.status = "pending"
                else:
                    slice_.status = "failed"
                slice_.duration_ms = node.duration_ms
                await active_board.add_slice(slice_)
                if not is_isolated_board:
                    await self._event("slice_update", name, **slice_.model_dump())


__all__ = ["AgentRunnerMixin"]
