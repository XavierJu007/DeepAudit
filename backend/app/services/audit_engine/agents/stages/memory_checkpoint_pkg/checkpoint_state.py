"""Blackboard snapshots, orchestrator checkpoint persistence/restore, and slice checkpoints."""

from __future__ import annotations

from copy import deepcopy
from time import monotonic
from typing import Any, cast

from ....blackboard import AuditBlackboard, AuditSlice
from ....pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineResult,
    AuditStatus,
    AuditUsage,
    _compact_agent_checkpoint,
)
from . import _resolve_mc_attr
from .contracts import _MemoryCheckpointHostMixin


class CheckpointStateMixin(_MemoryCheckpointHostMixin):
    """Snapshot, state sync, orchestrator checkpoint save/restore, and slice state persistence."""

    async def _snapshot(self, board: dict[str, Any] | None = None) -> AuditPipelineResult:
        board = board.copy() if board is not None else await self.board.to_snapshot()
        slices = list(board.pop("slices").values())
        self._mark_superseded(slices)
        monotonic_fn = _resolve_mc_attr("monotonic", monotonic)
        if self._run_started is not None:
            self.root_node.duration_ms = self._prior_duration_ms + round(
                (monotonic_fn() - self._run_started) * 1000
            )
        signals = list(board.pop("signals").values())
        findings = list(board.pop("findings").values())
        self._refresh_stage_telemetry({"slices": slices, "signals": signals, "findings": findings})
        self.repo_stats["slices_skipped_scope"] = sum(
            s["status"] == "skipped_scope" for s in slices
        )
        coverage_cls = _resolve_mc_attr("AuditCoverage", AuditCoverage)
        coverage = coverage_cls(
            slices_total=len(slices),
            slices_completed=sum(s["status"] == "completed" for s in slices),
            slices_skipped_budget=sum(s["status"] == "skipped_budget" for s in slices),
            signals_total=len(signals),
            signals_triaged=sum(s["triage_status"] != "pending" for s in signals),
            findings_confirmed=sum(
                f.get("verification_status") in {"confirmed", "live_confirmed"}
                and f.get("verification_tier") != "unreproducible"
                for f in findings
            ),
            findings_rejected_fp=sum(f["critic_verdict"] == "rejected_fp" for f in findings),
            degraded=self.degraded,
            degraded_reason=self.degraded_reason,
            engine_selection=deepcopy(self.engine_selection),
        )
        accepted = [f for f in findings if f["critic_verdict"] in {"accepted", "downgraded"}]
        deductions = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
        score = None
        if self.status == "completed" and coverage.slices_completed:
            score = max(0, 100 - sum(deductions.get(f["severity"].lower(), 3) for f in accepted))
        self.root_node.findings_count = len(accepted)
        self.root_node.checkpoint_state = {"phase": self.phase, "status": self.status}
        if self.status != "running":
            self.root_node.result_summary = self.error or (
                f"{coverage.slices_completed}/{coverage.slices_total} slices completed, "
                f"{len(accepted)} findings accepted, {coverage.findings_rejected_fp} rejected."
            )
        usage = self.budget.usage.model_dump()
        if not self.budget.cost_known and not self.budget.has_observed_cost:
            usage["cost_usd"] = None
        if self.steering_directives:
            board["steering_directives"] = list(self.steering_directives)
        if self.engine_overrides:
            board["engine_overrides"] = dict(self.engine_overrides)
        compact_fn = _resolve_mc_attr("_compact_agent_checkpoint", _compact_agent_checkpoint)
        usage_cls = _resolve_mc_attr("AuditUsage", AuditUsage)
        result_cls = _resolve_mc_attr("AuditPipelineResult", AuditPipelineResult)
        return cast(
            AuditPipelineResult,
            result_cls(
                task_id=self.config.task_id,
                phase=self.phase,
                status=cast(AuditStatus, self.status),
                repo_stats=deepcopy(self.repo_stats),
                blackboard_notes=board,
                slices=slices,
                signals=signals,
                findings=findings,
                coverage=coverage,
                security_score=score,
                usage=usage_cls.model_validate(usage),
                agent_nodes=[
                    node.model_copy(update={"checkpoint_state": compact_fn(node.checkpoint_state)})
                    if node.status == "completed" and node is not self.root_node
                    else node.model_copy(deep=True)
                    for node in self.nodes.values()
                ],
                warnings=self.warnings,
                error=self.error,
            ),
        )

    async def _sync(self, snapshot: dict[str, Any] | None = None) -> Any:
        if self.on_state_sync or self.on_checkpoint:
            result = await self._snapshot(snapshot)
            if self.on_state_sync:
                await self.on_state_sync(result)
            return result
        return None

    async def _save_orchestrator_checkpoint(self, kind: str, name: str) -> Any:
        async with self.checkpoint_lock:
            board = await self.board.to_snapshot() if self.on_checkpoint else None
            result: AuditPipelineResult | None = await self._sync(board)
            if self.on_checkpoint is None or board is None or result is None:
                return result
            state: dict[str, Any] = {
                "version": 2,
                "phase": self.phase,
                "status": self.status,
                "repo_stats": deepcopy(self.repo_stats),
                "blackboard": board,
                "p0_signals": sorted(self.p0_signals),
                "warnings": list(self.warnings),
                "budget": self.budget.snapshot(),
                "nodes": {n.agent_id: n.orchestrator_checkpoint() for n in result.agent_nodes},
                "slice_checkpoints": {
                    key: ckpt
                    for key, ckpt in self.slice_checkpoints.items()
                    if board["slices"].get(key, {}).get("status") != "completed"
                    and (self.status != "running" or ckpt.get("status") != "running")
                },
                "architect_completed": self.architect_completed,
                "baseline_completed": self.baseline_completed,
                **(
                    {"ensemble_state": deepcopy(self._ensemble_state)}
                    if self._ensemble_state
                    else {}
                ),
            }
            await self.on_checkpoint(
                {
                    "agent_id": "orchestrator",
                    "agent_name": self.root_node.name,
                    "agent_type": "orchestrator",
                    "parent_agent_id": None,
                    "iteration": sum(n.iterations for n in self.nodes.values()),
                    "status": self.status,
                    "total_tokens": self.budget.usage.total_tokens,
                    "tool_calls": sum(n.tool_calls for n in self.nodes.values()),
                    "findings_count": len(board["findings"]),
                    "checkpoint_type": kind,
                    "checkpoint_name": name,
                    "state_data": state,
                }
            )
            self._last_checkpoint_board = {**board, "slices": board["slices"].copy()}
            self._checkpoint_warning_count = len(state["warnings"])
            return result

    async def _restore(self, state: dict[str, Any]) -> None:
        if state["blackboard"]["task_id"] != self.config.task_id:
            raise ValueError("Checkpoint belongs to another task")
        board_cls = _resolve_mc_attr("AuditBlackboard", AuditBlackboard)
        node_cls = _resolve_mc_attr("AgentTreeNodeRecord", AgentTreeNodeRecord)
        compact_fn = _resolve_mc_attr("_compact_agent_checkpoint", _compact_agent_checkpoint)
        self.board = await board_cls.from_snapshot(state["blackboard"], self.task_dir)
        self._last_checkpoint_board = deepcopy(state["blackboard"])
        self.repo_stats = deepcopy(state.get("repo_stats", {}))
        saved_recon = self.repo_stats.get("recon_model")
        if isinstance(saved_recon, dict):
            self.recon_model = saved_recon
            self._sync_phase0_ux_stats()
        saved_hj = self.repo_stats.get("hybrid_joern")
        if isinstance(saved_hj, dict):
            raw_by_slice = saved_hj.get("flows_by_slice")
            if isinstance(raw_by_slice, dict):
                self._hybrid_joern_flows_by_slice = {
                    str(k): list(v) for k, v in raw_by_slice.items() if isinstance(v, list)
                }
            raw_flows = saved_hj.get("cpg_taint_flows")
            if isinstance(raw_flows, list):
                self._hybrid_joern_flows = [item for item in raw_flows if isinstance(item, dict)]
        saved_arbs = self.repo_stats.get("arbitrations")
        if isinstance(saved_arbs, list):
            self._arbitrations = list(saved_arbs)
            self._dual_critic_arbitrations = sum(
                1
                for item in saved_arbs
                if isinstance(item, dict) and item.get("dual_critic_dispute")
            )
        saved_dual = self.repo_stats.get("dual_critic_decisions")
        if isinstance(saved_dual, list):
            self._dual_critic_decisions = list(saved_dual)
            self._dual_critic_arbitrations = max(
                self._dual_critic_arbitrations,
                sum(
                    1
                    for item in saved_dual
                    if isinstance(item, dict) and item.get("escalated_to_arbiter")
                ),
            )
        saved_tel = self.repo_stats.get("stage_telemetry")
        if isinstance(saved_tel, dict) and isinstance(saved_tel.get("last_progress_at"), str):
            self._last_progress_at = saved_tel["last_progress_at"]
        self.p0_signals = set(state.get("p0_signals", []))
        self.warnings = list(state.get("warnings", []))
        self.nodes.update(
            {aid: node_cls.model_validate(n) for aid, n in state.get("nodes", {}).items()}
        )
        self.root_node = self.nodes["orchestrator"]
        self.root_node.status, self.root_node.result_summary = "running", ""
        self.baseline_completed = bool(state.get("baseline_completed"))
        self.architect_completed = bool(state.get("architect_completed"))
        raw_ens_state = state.get("ensemble_state")
        self._ensemble_state = deepcopy(raw_ens_state) if isinstance(raw_ens_state, dict) else {}
        if state.get("budget"):
            self.budget.restore(state["budget"], allow_cap_increase=True)
        self.slice_checkpoints = {
            key: ckpt
            for key, ckpt in state.get("slice_checkpoints", {}).items()
            if ckpt.get("state") and ckpt.get("status") != "completed"
        }
        for aid, node in self.nodes.items():
            ckpt = node.checkpoint_state
            if node.slice_id and not ckpt.get("state"):
                saved = self.slice_checkpoints.get(node.slice_id)
                if saved and saved.get("agent_id") == aid:
                    ckpt = node.checkpoint_state = saved
            if node is self.root_node:
                continue
            if ckpt.get("budget"):
                self.budget.restore(ckpt["budget"], allow_cap_increase=True)
            if node.status in {"completed", "superseded"}:
                node.checkpoint_state = compact_fn(ckpt, node.status)
                continue
            if ckpt.get("version") == 1 and ckpt.get("state"):
                self.agent_checkpoints[aid] = ckpt
                for fid in ckpt.get("finding_ids", []):
                    self.finding_checkpoints[node.role, fid] = ckpt
        self.budget.account_interrupted_calls()

    async def _save_slice_state(self, slice_: AuditSlice) -> None:
        if self.on_checkpoint is None:
            return
        monotonic_fn = _resolve_mc_attr("monotonic", monotonic)
        async with self.checkpoint_lock:
            value = slice_.model_dump()
            elapsed = self._prior_duration_ms + (
                round((monotonic_fn() - self._run_started) * 1000)
                if self._run_started is not None
                else 0
            )
            await self.on_checkpoint(
                {
                    "agent_id": "orchestrator",
                    "agent_name": self.root_node.name,
                    "agent_type": "orchestrator",
                    "status": self.status,
                    "checkpoint_type": "slice_state",
                    "checkpoint_name": f"slice:{slice_.slice_id}",
                    "state_data": {"version": 2, "phase": self.phase, "slice_id": slice_.slice_id},
                    "metadata": {
                        "active_duration_ms": elapsed,
                        "blackboard_delta": {"slices": {slice_.slice_id: value}},
                    },
                }
            )
            if self._last_checkpoint_board is not None:
                self._last_checkpoint_board["slices"][slice_.slice_id] = value


__all__ = ["CheckpointStateMixin"]
