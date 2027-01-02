"""Blackboard snapshots, checkpoint persistence/restore, and cross-run security memory."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import statistics
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import Any, cast

from ...blackboard import (
    AuditBlackboard,
    AuditSlice,
    CandidateFinding,
    DefensePrimitive,
    FunctionSummary,
)
from ...call_chain_engine import CompositionalSummaryRecord
from ...grounding import _resolve_safe_path
from ...pipeline import (
    AgentTreeNodeRecord,
    AuditCoverage,
    AuditPipelineResult,
    AuditStatus,
    AuditUsage,
    _compact_agent_checkpoint,
)
from ...project_security_memory import ProjectSecurityMemory
from . import (
    _add_reused_finding,
    _append_reasoning_notes,
    _items_from_collection,
    _orch_attr,
    _sanitize_ux_string,
    _sanitize_ux_value,
)
from .contracts import _StageHostMixin

logger = logging.getLogger(__name__)


def _compute_file_hashes(root: Path, rel_paths: Iterable[str]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for raw in rel_paths:
        norm = str(raw or "").replace("\\", "/").strip()
        while norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm in hashes:
            continue
        resolved, safe_rel, err = _resolve_safe_path(root, norm)
        if err or resolved is None or not resolved.is_file():
            continue
        try:
            digest = hashlib.sha256()
            with resolved.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    digest.update(chunk)
            hashes[safe_rel or norm] = digest.hexdigest()
        except OSError:
            continue
    return hashes


_SLICE_MEMORY_REVIEW_FIELDS = frozenset(
    {
        "critic_verdict",
        "critic_confidence",
        "critic_reasoning",
        "counter_evidence",
        "verification_tier",
        "verification_status",
        "poc_script",
        "poc_output",
        "reproduction_steps",
        "expected_observation",
        "verification_artifact",
        "blind_repro",
        "fingerprint",
    }
)


def _strip_review_fields_for_slice_memory(finding: dict[str, Any]) -> dict[str, Any]:
    cleaned = {k: deepcopy(v) for k, v in finding.items() if k not in _SLICE_MEMORY_REVIEW_FIELDS}
    cleaned["hard_gate_passed"] = bool(finding.get("hard_gate_passed", True))
    return cleaned


class MemoryCheckpointMixin(_StageHostMixin):
    """Snapshot/sync/checkpoint management, stage telemetry, and project/slice security memory."""

    async def _snapshot(self, board: dict[str, Any] | None = None) -> AuditPipelineResult:
        board = board.copy() if board is not None else await self.board.to_snapshot()
        slices = list(board.pop("slices").values())
        self._mark_superseded(slices)
        if self._run_started is not None:
            self.root_node.duration_ms = self._prior_duration_ms + round(
                (_orch_attr("monotonic", monotonic)() - self._run_started) * 1000
            )
        signals = list(board.pop("signals").values())
        findings = list(board.pop("findings").values())
        self._refresh_stage_telemetry({"slices": slices, "signals": signals, "findings": findings})
        self.repo_stats["slices_skipped_scope"] = sum(
            s["status"] == "skipped_scope" for s in slices
        )
        coverage = AuditCoverage(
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
        return AuditPipelineResult(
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
            usage=AuditUsage.model_validate(usage),
            agent_nodes=[
                node.model_copy(
                    update={"checkpoint_state": _compact_agent_checkpoint(node.checkpoint_state)}
                )
                if node.status == "completed" and node is not self.root_node
                else node.model_copy(deep=True)
                for node in self.nodes.values()
            ],
            warnings=self.warnings,
            error=self.error,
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
        self.board = await AuditBlackboard.from_snapshot(state["blackboard"], self.task_dir)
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
            {
                aid: AgentTreeNodeRecord.model_validate(n)
                for aid, n in state.get("nodes", {}).items()
            }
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
                node.checkpoint_state = _compact_agent_checkpoint(ckpt, node.status)
                continue
            if ckpt.get("version") == 1 and ckpt.get("state"):
                self.agent_checkpoints[aid] = ckpt
                for fid in ckpt.get("finding_ids", []):
                    self.finding_checkpoints[node.role, fid] = ckpt
        self.budget.account_interrupted_calls()

    async def _save_slice_state(self, slice_: AuditSlice) -> None:
        if self.on_checkpoint is None:
            return
        async with self.checkpoint_lock:
            value = slice_.model_dump()
            elapsed = self._prior_duration_ms + (
                round((_orch_attr("monotonic", monotonic)() - self._run_started) * 1000)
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

    async def _hydrate_project_security_memory(self) -> None:
        if not getattr(self.config, "enable_project_security_memory", True):
            return
        project_id = getattr(self.config, "project_id", None)
        if not project_id:
            return
        self.repo_stats["memory_cache_hits"] = 0
        self.repo_stats["memory_reused_files"] = 0
        self.repo_stats["slices_skipped_memory"] = 0
        try:
            self._triage_memory_digest = await asyncio.to_thread(
                _orch_attr(
                    "ProjectSecurityMemory", ProjectSecurityMemory
                )().format_triage_memory_digest,
                str(project_id),
            )
        except Exception as exc:
            self._triage_memory_digest = ""
            await self._warn(f"Project triage memory digest unavailable: {exc}")
        if getattr(self.config, "force_full_reaudit", False):
            return
        scope_files: Iterable[str] = (
            self.in_scope_files
            if self.in_scope_files is not None
            else (self.index.file_paths() if getattr(self, "index", None) is not None else ())
        )
        try:
            file_hashes = await asyncio.to_thread(
                _orch_attr("_compute_file_hashes", _compute_file_hashes), self.root, scope_files
            )
            self._scope_file_hashes = file_hashes
            if not file_hashes:
                return
            cached = await asyncio.to_thread(
                _orch_attr(
                    "ProjectSecurityMemory", ProjectSecurityMemory
                )().lookup_reusable_summaries,
                str(project_id),
                file_hashes,
            )
        except Exception as exc:
            await self._warn(f"Project security memory lookup unavailable: {exc}")
            return
        if not cached:
            return
        hits = 0
        reused_files: set[str] = set()
        for symbol_key, row in cached.items():
            if not isinstance(row, dict):
                continue
            summary_data = row.get("function_summary")
            if not isinstance(summary_data, dict):
                continue
            file_path = str(row.get("file_path") or summary_data.get("file_path") or "").strip()
            if not file_path:
                continue
            signature = str(
                row.get("signature") or summary_data.get("signature") or symbol_key
            ).strip()
            sanitizers = list(summary_data.get("sanitizers") or summary_data.get("sanitizes") or ())
            sinks_reached = list(summary_data.get("sinks_reached") or ())
            auth_checks = list(summary_data.get("auth_checks") or ())
            rec = CompositionalSummaryRecord(
                symbol_key=str(symbol_key),
                file_path=file_path,
                line_start=max(1, int(summary_data.get("line_start") or 1)),
                line_end=max(1, int(summary_data.get("line_end") or 1)),
                signature=signature or str(symbol_key),
                content_sha256=str(
                    summary_data.get("content_sha256") or row.get("file_sha256") or ""
                ),
                callee_summary_sha256=str(summary_data.get("callee_summary_sha256") or ""),
                tainted_params_to_sink=list(summary_data.get("tainted_params_to_sink") or ()),
                tainted_params_to_return=list(summary_data.get("tainted_params_to_return") or ()),
                sanitizers=[str(x) for x in sanitizers if str(x).strip()],
                auth_checks=[str(x) for x in auth_checks if str(x).strip()],
                sinks_reached=[str(x) for x in sinks_reached if str(x).strip()],
                tier=str(summary_data.get("tier") or "memory"),
                is_ambiguous_bridge=False,
            )
            self.compositional_summaries[str(symbol_key)] = rec
            taint_prop = str(summary_data.get("taint_propagation") or "").strip()
            if taint_prop:
                bb_summary = FunctionSummary(
                    symbol_key=str(symbol_key),
                    file_path=file_path,
                    signature=signature or str(symbol_key),
                    taint_propagation=taint_prop[:300],
                    sanitizes=list(rec.sanitizers)[:10],
                    sinks_reached=list(rec.sinks_reached)[:10],
                    auth_checks=list(rec.auth_checks)[:10],
                    author_agent_id="project-security-memory",
                )
            else:
                bb_summary = rec.to_blackboard_summary(author_agent_id="project-security-memory")
            await self.board.put_function_summary(bb_summary)
            raw_defenses = row.get("defenses")
            if isinstance(raw_defenses, list):
                for raw_def in raw_defenses:
                    if not isinstance(raw_def, dict):
                        continue
                    try:
                        await self.board.add_defense_primitive(
                            DefensePrimitive.model_validate(raw_def)
                        )
                    except Exception as exc:
                        logger.debug(
                            "Skipping invalid cached defense primitive for %s: %s",
                            symbol_key,
                            exc,
                        )
                        continue
            hits += 1
            reused_files.add(file_path)
        self.repo_stats["memory_cache_hits"] = hits
        self.repo_stats["memory_reused_files"] = len(reused_files)

    async def _persist_project_security_memory(self) -> None:
        if (
            not getattr(self.config, "enable_project_security_memory", True)
            or not getattr(self.config, "project_id", None)
            or not hasattr(self, "board")
            or self.status not in {"completed", "partial"}
        ):
            return
        project_id = str(self.config.project_id)
        try:
            snapshot = await self.board.to_snapshot()
        except Exception as exc:
            await self._warn(f"Project security memory snapshot unavailable: {exc}")
            return

        incomplete_files: set[str] = set()
        for sl in (snapshot.get("slices") or {}).values():
            if isinstance(sl, dict) and sl.get("status") in {"failed", "running", "pending"}:
                for rel in sl.get("target_files") or ():
                    incomplete_files.add(str(rel).replace("\\", "/").lstrip("./"))

        defenses_by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for defense in (snapshot.get("defense_primitives") or {}).values():
            if isinstance(defense, dict):
                fp = str(defense.get("file_path") or "").replace("\\", "/").lstrip("./")
                if fp:
                    defenses_by_file[fp].append(defense)

        bb_summaries: dict[str, dict[str, Any]] = snapshot.get("function_summaries") or {}
        comp_summaries: dict[str, Any] = getattr(self, "compositional_summaries", None) or {}
        all_keys = sorted(set(bb_summaries) | set(comp_summaries))
        if not all_keys:
            return

        candidate_files: set[str] = set()
        for key in all_keys:
            comp = comp_summaries.get(key)
            bb = bb_summaries.get(key)
            raw_fp = (
                getattr(comp, "file_path", None)
                if comp is not None
                else (bb.get("file_path") if isinstance(bb, dict) else None)
            )
            norm_fp = str(raw_fp or "").replace("\\", "/").lstrip("./")
            if norm_fp and norm_fp not in incomplete_files:
                candidate_files.add(norm_fp)
        if not candidate_files:
            return

        file_hashes = dict(getattr(self, "_scope_file_hashes", None) or {})
        missing_files = [fp for fp in sorted(candidate_files) if fp not in file_hashes]
        if missing_files:
            try:
                file_hashes.update(
                    await asyncio.to_thread(
                        _orch_attr("_compute_file_hashes", _compute_file_hashes),
                        self.root,
                        missing_files,
                    )
                )
            except Exception as exc:
                await self._warn(f"Project security memory hashing unavailable: {exc}")
                return

        entries: list[dict[str, Any]] = []
        for key in all_keys:
            comp = comp_summaries.get(key)
            bb = bb_summaries.get(key) if isinstance(bb_summaries.get(key), dict) else None
            if comp is not None and hasattr(comp, "to_dict"):
                summary_payload = dict(comp.to_dict())
                if bb and bb.get("taint_propagation"):
                    summary_payload["taint_propagation"] = bb["taint_propagation"]
                file_path = (
                    str(summary_payload.get("file_path") or "").replace("\\", "/").lstrip("./")
                )
                signature = str(summary_payload.get("signature") or key)
            elif bb is not None:
                summary_payload = dict(bb)
                file_path = (
                    str(summary_payload.get("file_path") or "").replace("\\", "/").lstrip("./")
                )
                signature = str(summary_payload.get("signature") or key)
            else:
                continue
            if not file_path or file_path in incomplete_files:
                continue
            file_sha256 = file_hashes.get(file_path)
            if not file_sha256:
                continue
            entries.append(
                {
                    "file_sha256": file_sha256,
                    "symbol_key": key,
                    "file_path": file_path,
                    "signature": signature,
                    "function_summary": summary_payload,
                    "defenses": defenses_by_file.get(file_path, []),
                }
            )
        if not entries:
            return
        try:
            written = await asyncio.to_thread(
                _orch_attr(
                    "ProjectSecurityMemory", ProjectSecurityMemory
                )().record_verified_summaries,
                project_id,
                entries,
                core_version="v11",
            )
            self.repo_stats["memory_persisted_entries"] = written
        except Exception as exc:
            await self._warn(f"Project security memory persistence unavailable: {exc}")

    async def _ensure_slice_memory_context(self) -> tuple[Any | None, str | None]:
        if not getattr(self.config, "enable_project_security_memory", True):
            return None, None
        if not getattr(self.config, "project_id", None):
            return None, None
        try:
            from ... import slice_memory
        except Exception as exc:
            await self._warn(f"Slice memory unavailable: {exc}")
            return None, None
        if not self._scope_file_hashes and getattr(self, "index", None) is not None:
            scope_files: Iterable[str] = (
                self.in_scope_files if self.in_scope_files is not None else self.index.file_paths()
            )
            try:
                self._scope_file_hashes = await asyncio.to_thread(
                    _orch_attr("_compute_file_hashes", _compute_file_hashes), self.root, scope_files
                )
            except Exception as exc:
                await self._warn(f"Slice memory file hashing unavailable: {exc}")
                return None, None
        if self._auth_config_fp is None:
            try:
                self._auth_config_fp = await asyncio.to_thread(
                    slice_memory.compute_auth_route_config_fingerprint,
                    self.root,
                    self.recon_model,
                    self._scope_file_hashes,
                    rule_version="v12",
                    audit_profile=self.config.audit_profile,
                    audit_domain=getattr(self, "audit_domain", "security"),
                )
            except Exception as exc:
                await self._warn(f"Slice memory fingerprint unavailable: {exc}")
                return None, None
        return slice_memory, self._auth_config_fp

    async def _compute_slice_memory_fingerprint(
        self, slice_: AuditSlice
    ) -> tuple[Any | None, str | None]:
        if not slice_.target_files:
            return None, None
        slice_memory, auth_config_fp = await self._ensure_slice_memory_context()
        if slice_memory is None or not auth_config_fp:
            return None, None
        norm_targets: list[str] = []
        for raw_rel in slice_.target_files:
            norm = str(raw_rel or "").replace("\\", "/").strip()
            while norm.startswith("./"):
                norm = norm[2:]
            if norm:
                norm_targets.append(norm)
        if not norm_targets:
            return None, None
        missing = [rel for rel in norm_targets if rel not in self._scope_file_hashes]
        if missing:
            try:
                self._scope_file_hashes.update(
                    await asyncio.to_thread(
                        _orch_attr("_compute_file_hashes", _compute_file_hashes), self.root, missing
                    )
                )
            except Exception as exc:
                await self._warn(f"Slice memory target hashing unavailable: {exc}")
                return None, None
        if any(rel not in self._scope_file_hashes for rel in norm_targets):
            return None, None
        try:
            slice_fp = await asyncio.to_thread(
                slice_memory.compute_slice_fingerprint,
                norm_targets,
                self._scope_file_hashes,
                self.compositional_summaries,
                auth_config_fp,
                rule_version="v12",
                audit_domain=getattr(self, "audit_domain", "security"),
            )
        except Exception as exc:
            await self._warn(f"Slice memory fingerprint computation failed: {exc}")
            return None, None
        return slice_memory, slice_fp

    async def _try_reuse_slice_from_memory(self, slice_: AuditSlice) -> bool:
        if self.config.audit_profile == "ensemble":
            return False
        project_id = getattr(self.config, "project_id", None)
        if (
            not getattr(self.config, "enable_project_security_memory", True)
            or not project_id
            or getattr(self.config, "force_full_reaudit", False)
            or slice_.slice_id in self.slice_checkpoints
            or not slice_.target_files
        ):
            return False
        slice_memory, slice_fp = await self._compute_slice_memory_fingerprint(slice_)
        if slice_memory is None or not slice_fp:
            return False
        try:
            cached = await asyncio.to_thread(
                _orch_attr("ProjectSecurityMemory", ProjectSecurityMemory)().lookup_reusable_slice,
                str(project_id),
                slice_.slice_id,
                slice_fp,
            )
        except Exception as exc:
            await self._warn(f"Slice memory lookup unavailable: {exc}")
            return False
        if not isinstance(cached, dict):
            return False
        raw_findings = cached.get("findings") or []
        if not isinstance(raw_findings, list):
            return False
        valid_findings = slice_memory.validate_cached_slice_findings(raw_findings)
        if raw_findings and len(valid_findings) != len(raw_findings):
            await self._warn(
                f"Slice memory entry for {slice_.slice_id} failed finding validation; re-auditing."
            )
            return False
        restored: list[CandidateFinding] = []
        for raw in valid_findings:
            cleaned = _orch_attr(
                "_strip_review_fields_for_slice_memory", _strip_review_fields_for_slice_memory
            )(raw)
            cleaned["slice_id"] = slice_.slice_id
            cleaned.setdefault("author_agent_id", "project-security-memory")
            try:
                restored.append(CandidateFinding.model_validate(cleaned))
            except Exception as exc:
                await self._warn(
                    f"Slice memory finding for {slice_.slice_id} could not be validated ({exc}); re-auditing."
                )
                return False
        restored_count = 0
        for cand in restored:
            if await _add_reused_finding(self.board, cand, slice_.slice_id) is not None:
                restored_count += 1
        reuse_summary = (
            str(cached.get("summary") or "").strip()
            or f"Reused verified slice findings from project security memory ({restored_count} findings)."
        )
        slice_.status = "completed"
        slice_.assigned_agent_id = "project-security-memory"
        slice_.findings_count = restored_count
        slice_.duration_ms = 0
        await self.board.add_slice(slice_)
        await self._event(
            "slice_update",
            slice_.title,
            **slice_.model_dump(),
            memory_reused=True,
            summary=reuse_summary,
        )
        self.repo_stats["slices_skipped_memory"] = (
            int(self.repo_stats.get("slices_skipped_memory") or 0) + 1
        )
        if self.coverage_ledger is not None:
            for rel_path in slice_.target_files:
                self.coverage_ledger.mark_analyzed(rel_path)
        return True

    async def _record_slice_to_memory(self, slice_: AuditSlice) -> None:
        if self.config.audit_profile == "ensemble":
            return
        project_id = getattr(self.config, "project_id", None)
        if (
            slice_.status != "completed"
            or self.cancel.is_set()
            or self.budget_limited
            or not getattr(self.config, "enable_project_security_memory", True)
            or not project_id
            or not slice_.target_files
        ):
            return
        agent_node = self.nodes.get(slice_.assigned_agent_id) if slice_.assigned_agent_id else None
        if agent_node is not None and agent_node.status != "completed":
            return
        slice_memory, slice_fp = await self._compute_slice_memory_fingerprint(slice_)
        if slice_memory is None or not slice_fp:
            return
        try:
            snapshot = await self.board.to_snapshot()
            slice_findings = [
                _orch_attr(
                    "_strip_review_fields_for_slice_memory", _strip_review_fields_for_slice_memory
                )(raw)
                for raw in (snapshot.get("findings") or {}).values()
                if isinstance(raw, dict)
                and raw.get("slice_id") == slice_.slice_id
                and bool(raw.get("hard_gate_passed"))
            ]
            validated_findings = slice_memory.validate_cached_slice_findings(slice_findings)
            if len(validated_findings) != len(slice_findings):
                await self._warn(
                    f"Skipping slice memory write for {slice_.slice_id}: "
                    f"validation dropped {len(slice_findings) - len(validated_findings)} of "
                    f"{len(slice_findings)} findings"
                )
                return
            summary = (agent_node.result_summary if agent_node is not None else "") or ""
            await asyncio.to_thread(
                _orch_attr("ProjectSecurityMemory", ProjectSecurityMemory)().record_verified_slice,
                str(project_id),
                slice_.slice_id,
                slice_fp,
                target_files=list(slice_.target_files),
                findings=validated_findings,
                summary=summary,
                core_version="v12",
            )
        except Exception as exc:
            await self._warn(f"Slice memory persistence unavailable: {exc}")

    async def _annotate_triage_memory_matches(
        self,
        findings: Sequence[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        project_id = getattr(self.config, "project_id", None)
        if (
            not project_id
            or not findings
            or not getattr(self.config, "enable_project_security_memory", True)
        ):
            return list(findings)

        def _match_all() -> dict[str, dict[str, Any]]:
            mem = _orch_attr("ProjectSecurityMemory", ProjectSecurityMemory)()
            matches: dict[str, dict[str, Any]] = {}
            for item in findings:
                fid = str(item.get("finding_id") or "")
                if not fid:
                    continue
                hit = mem.match_triage_memory(str(project_id), item)
                if isinstance(hit, dict) and hit.get("verdict") == "false_positive":
                    matches[fid] = hit
            return matches

        try:
            matches = await asyncio.to_thread(_match_all)
        except Exception:
            return list(findings)
        if not matches:
            return list(findings)

        updated_list: list[dict[str, Any]] = []
        board_updates: dict[str, tuple[list[dict[str, Any]], str | None]] = {}
        for item in findings:
            fid = str(item.get("finding_id") or "")
            hit = matches.get(fid)
            if hit is None:
                updated_list.append(item)
                continue
            match_kind = str(hit.get("match_kind") or "memory")
            reason = str(hit.get("triage_reason") or "").strip()
            note_text = str(hit.get("note") or "").strip()
            msg = f"Prior human-confirmed false_positive ({match_kind})"
            if reason:
                msg += f": {reason}"
            if note_text:
                msg += f" ({note_text})"
            copied = dict(item)
            counter = list(copied.get("counter_evidence") or ())
            if not any(
                isinstance(e, Mapping)
                and e.get("source") == "project_triage_memory"
                and e.get("evidence") == msg
                for e in counter
            ):
                counter.append({"source": "project_triage_memory", "evidence": msg})
            copied["counter_evidence"] = counter
            copied["critic_reasoning"] = _orch_attr(
                "_append_reasoning_notes", _append_reasoning_notes
            )(copied.get("critic_reasoning"), [f"[project_triage_memory] {msg}"])
            board_updates[fid] = (counter, copied["critic_reasoning"])
            updated_list.append(copied)

        if board_updates and hasattr(self, "board"):
            async with self.board._lock:
                for fid, (counter, reasoning) in board_updates.items():
                    cand = self.board._state.findings.get(fid)
                    if cand is not None:
                        cand.counter_evidence = counter
                        cand.critic_reasoning = reasoning
        return updated_list

    def _refresh_stage_telemetry(self, snapshot: dict[str, Any] | None = None) -> None:
        if snapshot is not None:
            slices = _items_from_collection(snapshot.get("slices"))
            signals = _items_from_collection(snapshot.get("signals"))
            findings = _items_from_collection(snapshot.get("findings"))
        elif hasattr(self, "board") and hasattr(self.board, "_state"):
            state = self.board._state
            slices = _items_from_collection(state.slices)
            signals = _items_from_collection(state.signals)
            findings = _items_from_collection(state.findings)
        else:
            slices, signals, findings = [], [], []

        root = getattr(self, "root", None)
        if signals:
            scan_breakdown = self.repo_stats.get("scan_breakdown")
            if not isinstance(scan_breakdown, dict):
                scan_breakdown = {
                    "files_scanned": int(self.repo_stats.get("indexed_files") or 0),
                    "entrypoints_total": 0,
                    "entrypoint_dir_count": 0,
                    "entrypoint_dirs": [],
                    "dangerous_ops_total": 0,
                    "dangerous_op_categories": 0,
                    "dangerous_ops": [],
                    "signal_rules": [],
                }
                self.repo_stats["scan_breakdown"] = scan_breakdown
            known_labels: dict[str, str] = {}
            for src_rules in (
                (self.recon_model or {}).get("scan_breakdown", {}).get("signal_rules")
                if isinstance(self.recon_model, dict)
                else (),
                scan_breakdown.get("signal_rules") or (),
            ):
                if isinstance(src_rules, list):
                    for row in src_rules:
                        if isinstance(row, dict) and row.get("rule_id") and row.get("label"):
                            known_labels.setdefault(str(row["rule_id"]), str(row["label"]))

            rule_files: dict[str, set[str]] = defaultdict(set)
            rule_hits: dict[str, int] = defaultdict(int)
            rule_triaged: dict[str, int] = defaultdict(int)
            rule_labels: dict[str, str] = {}
            for sig in signals:
                rid = str(sig.get("rule_id") or sig.get("cwe_id") or "signal")
                rule_hits[rid] += 1
                fp = str(sig.get("file_path") or "").strip()
                if fp:
                    rule_files[rid].add(fp)
                if str(sig.get("triage_status") or "pending") != "pending":
                    rule_triaged[rid] += 1
                if rid not in rule_labels:
                    if rid in known_labels:
                        rule_labels[rid] = known_labels[rid]
                    else:
                        first_line = str(sig.get("message") or "").splitlines()[0:1]
                        raw_label = first_line[0].strip() if first_line else rid
                        rule_labels[rid] = _sanitize_ux_string(raw_label or rid, root)[:120]

            scan_breakdown["signal_rules"] = [
                {
                    "rule_id": rid,
                    "label": rule_labels.get(rid) or rid,
                    "files_count": len(rule_files[rid]),
                    "hits": hits,
                    "triaged": rule_triaged[rid],
                }
                for rid, hits in sorted(rule_hits.items(), key=lambda kv: (-kv[1], kv[0]))[:50]
            ]

        completed_durations = [
            int(s.get("duration_ms") or 0)
            for s in slices
            if s.get("status") == "completed" and int(s.get("duration_ms") or 0) > 0
        ]
        remaining_count = sum(1 for s in slices if s.get("status") in {"pending", "running"})
        concurrency = max(1, int(getattr(self.config, "max_concurrency", 1) or 1))
        if self.status != "running" or remaining_count == 0 or not completed_durations:
            eta_seconds: int | None = None
        else:
            median_ms = statistics.median(completed_durations[-20:])
            eta_seconds = int(round((median_ms / 1000.0) * remaining_count / concurrency))

        arbitrations = self._arbitrations or self.repo_stats.get("arbitrations") or ()
        nodes = getattr(self, "nodes", {}) or {}
        progress_sig = (
            self.phase,
            self.status,
            sum(1 for s in slices if s.get("status") == "completed"),
            sum(1 for s in slices if s.get("status") == "running"),
            sum(1 for sig in signals if str(sig.get("triage_status") or "pending") != "pending"),
            len(findings),
            sum(1 for f in findings if f.get("critic_verdict") is not None),
            sum(1 for f in findings if f.get("verification_status") is not None),
            sum(getattr(n, "iterations", 0) for n in nodes.values()),
            sum(getattr(n, "tool_calls", 0) for n in nodes.values()),
            len(arbitrations),
        )
        if progress_sig != getattr(self, "_last_progress_signature", None):
            self._last_progress_signature = progress_sig
            self._last_progress_at = datetime.now(UTC).isoformat()

        critic_candidates = [f for f in findings if f.get("author_agent_id") != "artifact-auditor"]
        critic_funnel = {
            "candidates": len(critic_candidates),
            "hard_gate_passed": sum(
                1 for f in critic_candidates if bool(f.get("hard_gate_passed"))
            ),
            "accepted": sum(1 for f in critic_candidates if f.get("critic_verdict") == "accepted"),
            "downgraded": sum(
                1 for f in critic_candidates if f.get("critic_verdict") == "downgraded"
            ),
            "rejected_fp": sum(
                1 for f in critic_candidates if f.get("critic_verdict") == "rejected_fp"
            ),
            "arbitrated": len(arbitrations),
        }

        tier_a_live_verified = 0
        tier_a_poc = 0
        tier_b_script = 0
        tier_c_static = 0
        unreproducible = 0
        unverified = 0
        for finding in findings:
            if finding.get("critic_verdict") == "rejected_fp":
                continue
            tier = str(finding.get("verification_tier") or "unverified")
            if tier == "tier_a_live_verified":
                tier_a_live_verified += 1
            elif tier == "tier_a_poc":
                tier_a_poc += 1
            elif tier == "tier_b_script":
                tier_b_script += 1
            elif tier == "tier_c_static":
                tier_c_static += 1
            elif tier == "unreproducible":
                unreproducible += 1
            else:
                unverified += 1

        dual_proof_summary = self.repo_stats.get("dual_proof_summary")
        dual_proof_verified = (
            int(dual_proof_summary.get("verified_fix") or 0)
            if isinstance(dual_proof_summary, dict)
            else 0
        )

        verification_breakdown: dict[str, int] = {
            "tier_a_poc": tier_a_poc,
            "tier_b_script": tier_b_script,
            "tier_c_static": tier_c_static,
            "unverified": unverified,
            "dual_proof_verified": dual_proof_verified,
        }
        raw_live_cfg = getattr(getattr(self, "config", None), "live_verification", None)
        live_mode_active = (
            isinstance(raw_live_cfg, dict)
            and str(raw_live_cfg.get("mode") or "disabled") != "disabled"
        )
        if (
            tier_a_live_verified > 0
            or unreproducible > 0
            or live_mode_active
            or "blind_live_reproduction" in self.repo_stats
        ):
            verification_breakdown["tier_a_live_verified"] = tier_a_live_verified
            verification_breakdown["unreproducible"] = unreproducible

        slices_completed = sum(s.get("status") == "completed" for s in slices)
        gate_summary = self._refresh_live_confirmation_gate(
            findings, slices_completed=slices_completed
        )
        tracker = getattr(self, "_kv_cache_tracker", None)
        if tracker is not None and callable(getattr(tracker, "to_dict", None)):
            self.repo_stats["kv_cache_telemetry"] = tracker.to_dict()
        stage_tel: dict[str, Any] = {
            "eta_seconds": eta_seconds,
            "last_progress_at": self._last_progress_at,
            "critic_funnel": critic_funnel,
            "verification_breakdown": verification_breakdown,
            "live_confirmation_gate": gate_summary,
        }
        phase_timings = self.repo_stats.get("phase_timings_ms")
        if isinstance(phase_timings, Mapping):
            stage_tel["phase_timings_ms"] = dict(phase_timings)
        kv_tel = self.repo_stats.get("kv_cache_telemetry")
        if isinstance(kv_tel, Mapping):
            stage_tel["kv_cache_telemetry"] = dict(kv_tel)
        self.repo_stats["stage_telemetry"] = stage_tel

    def _sync_phase0_ux_stats(self) -> None:
        if not isinstance(self.recon_model, dict):
            return
        scan_breakdown = self.recon_model.get("scan_breakdown")
        if isinstance(scan_breakdown, dict) and not isinstance(
            self.repo_stats.get("scan_breakdown"), dict
        ):
            self.repo_stats["scan_breakdown"] = deepcopy(scan_breakdown)
        baseline_map = self.recon_model.get("baseline_project_map")
        if isinstance(baseline_map, dict) and not isinstance(
            self.repo_stats.get("project_map"), dict
        ):
            self.repo_stats["project_map"] = deepcopy(baseline_map)
        summary = self.recon_model.get("summary")
        if isinstance(summary, dict) and "poisoning_alerts_count" in summary:
            raw_count = summary.get("poisoning_alerts_count")
            if isinstance(raw_count, int) and not isinstance(raw_count, bool):
                self.repo_stats["poisoning_alerts_count"] = raw_count

    def _apply_architecture_plan_artifacts(self, plan_artifact: dict[str, Any]) -> None:
        root = getattr(self, "root", None)
        raw_recon = plan_artifact.get("entrypoint_reconciliation")
        if isinstance(raw_recon, dict):
            added_items = [
                _sanitize_ux_string(str(item), root).strip()
                for item in (raw_recon.get("added_items") or ())
                if str(item).strip()
            ]
            removed_items = [
                _sanitize_ux_string(str(item), root).strip()
                for item in (raw_recon.get("removed_items") or ())
                if str(item).strip()
            ]
            self.repo_stats["entrypoint_reconciliation"] = {
                "scanned_count": int(raw_recon.get("scanned_count") or 0),
                "added_from_code": int(raw_recon.get("added_from_code") or 0),
                "removed_non_entrypoints": int(raw_recon.get("removed_non_entrypoints") or 0),
                "final_audit_count": int(raw_recon.get("final_audit_count") or 0),
                "added_items": added_items,
                "removed_items": removed_items,
            }

        raw_flows = plan_artifact.get("high_risk_flows")
        if isinstance(raw_flows, list):
            flows = [
                _sanitize_ux_string(str(flow), root).strip()
                for flow in raw_flows
                if str(flow).strip()
            ]
            if flows:
                self.repo_stats["high_risk_flows"] = flows

        raw_map = plan_artifact.get("project_map")
        if isinstance(raw_map, dict):
            recon_base_map = (
                self.recon_model.get("baseline_project_map")
                if isinstance(self.recon_model, dict)
                else None
            )
            repo_proj_map = self.repo_stats.get("project_map")
            baseline: dict[str, Any] = (
                deepcopy(recon_base_map)
                if isinstance(recon_base_map, dict)
                else deepcopy(repo_proj_map)
                if isinstance(repo_proj_map, dict)
                else {}
            )
            raw_arch_cj = raw_map.get("crown_jewels")
            arch_cj: dict[str, Any] = raw_arch_cj if isinstance(raw_arch_cj, dict) else {}
            raw_base_cj = baseline.get("crown_jewels")
            base_cj: dict[str, Any] = raw_base_cj if isinstance(raw_base_cj, dict) else {}
            merged_controls = (
                raw_map.get("security_controls")
                if isinstance(raw_map.get("security_controls"), list)
                and raw_map.get("security_controls")
                else baseline.get("security_controls")
                if isinstance(baseline.get("security_controls"), list)
                and baseline.get("security_controls")
                else [
                    {
                        "name": str(d.get("name") or d.get("category") or "control"),
                        "category": str(d.get("category") or "other"),
                        "scope": str(d.get("scope") or ""),
                        "file_path": str(d.get("file_path") or ""),
                        "line": int(d["line_start"]) if d.get("line_start") else None,
                        "status": "verified",
                    }
                    for d in (plan_artifact.get("defense_primitives") or ())
                    if isinstance(d, dict)
                ]
            )
            merged = {
                "source": str(raw_map.get("source") or "architect"),
                "system_overview": (
                    str(raw_map.get("system_overview") or "").strip()
                    or str(baseline.get("system_overview") or "")
                ),
                "modules": (
                    raw_map["modules"]
                    if isinstance(raw_map.get("modules"), list) and raw_map["modules"]
                    else baseline.get("modules") or []
                ),
                "roles_and_identities": (
                    raw_map["roles_and_identities"]
                    if isinstance(raw_map.get("roles_and_identities"), list)
                    and raw_map["roles_and_identities"]
                    else baseline.get("roles_and_identities") or []
                ),
                "trust_boundaries": (
                    raw_map["trust_boundaries"]
                    if isinstance(raw_map.get("trust_boundaries"), list)
                    and raw_map["trust_boundaries"]
                    else baseline.get("trust_boundaries") or []
                ),
                "crown_jewels": {
                    "data_and_storage": (
                        arch_cj["data_and_storage"]
                        if isinstance(arch_cj.get("data_and_storage"), list)
                        and arch_cj["data_and_storage"]
                        else base_cj.get("data_and_storage") or []
                    ),
                    "credentials_and_secrets": (
                        arch_cj["credentials_and_secrets"]
                        if isinstance(arch_cj.get("credentials_and_secrets"), list)
                        and arch_cj["credentials_and_secrets"]
                        else base_cj.get("credentials_and_secrets") or []
                    ),
                },
                "security_controls": merged_controls,
            }
            self.repo_stats["project_map"] = _sanitize_ux_value(merged, root)
