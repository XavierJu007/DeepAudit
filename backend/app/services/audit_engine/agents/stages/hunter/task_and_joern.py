"""Hunter pool primitives, task assembly, prompt resolution, hybrid Joern, and adaptive routing."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Iterable
from itertools import chain, islice
from typing import Any

from ....audit_domain import normalize_audit_domain
from ....blackboard import AuditBlackboard, AuditSlice
from ....evidence_prefetch import build_slice_prefetch_packet
from ....extensions.pack_loader import ResolvedPrompt
from ....intelligence.backends import ProjectTaintSpec
from ....intelligence.hybrid_joern import run_hybrid_joern_enrichment
from ....pipeline import select_adaptive_role_llm
from ....recon_model import format_recon_prompt_context
from ....runtime import ModelRole
from ....sandbox import PersistentSandbox
from ...budget import AuditGateway
from .. import (
    _DEFAULT_PERSISTENT_SANDBOX,
    _extract_recon_routes,
    _sanitize_ux_value,
)
from . import _resolve_stage_attr
from .contracts import (
    _DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT,
    _STANDARD_EXTERNAL_HUNTER_ROLES,
    _HunterHostMixin,
)


class HunterTaskAndJoernMixin(_HunterHostMixin):
    """Worker pool, assignment packets, hunter task builder, hybrid Joern, and tier routing."""

    async def _pool(
        self, items: Iterable[Any], work: Callable[..., Awaitable[None]]
    ) -> None:
        queue = iter(items)

        async def bounded(first: Any) -> None:
            async with self.slots:
                for item in chain((first,), queue):
                    if (
                        self.cancel.is_set()
                        or self.budget_limited
                        or self.gateway.fatal_error is not None
                    ):
                        return
                    await work(item)

        try:
            async with asyncio.TaskGroup() as group:
                for item in islice(queue, self.config.max_concurrency):
                    group.create_task(bounded(item))
        except ExceptionGroup:
            # TaskGroup has cancelled and joined the siblings. Report the first provider failure.
            if self.gateway.fatal_error is not None:
                raise self.gateway.fatal_error from None
            raise

    async def _packet(self, items: Any, *, max_inline_chars: int = 0) -> Any:
        """Keep large assignments accessible through the existing paginated artifact tool."""
        if max_inline_chars > 0:
            compact = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
            if len(compact) <= max_inline_chars:
                return items
        saved = await self.board.artifacts.store_output(
            json.dumps(items, ensure_ascii=False, indent=2)
        )
        if saved.artifact_id:
            return {
                "artifact_id": saved.artifact_id,
                "total_lines": saved.total_lines,
                "preview": saved.preview,
            }
        return items

    async def _build_hunter_task(
        self,
        snapshot: dict[str, Any],
        slice_: AuditSlice,
        *,
        board_override: AuditBlackboard | None = None,
        perspective_hint: str | None = None,
    ) -> tuple[dict[str, Any], int, int]:
        is_quick = self.config.audit_profile == "quick"
        target_board = board_override if board_override is not None else self.board
        digest = await target_board.render_prompt_digest(relevant_files=slice_.target_files)
        signals = [snapshot["signals"][s] for s in slice_.signal_ids if s in snapshot["signals"]]
        task: dict[str, Any] = {
            "blackboard_digest": digest,
            "slice": slice_.model_dump(
                include={"slice_id", "slice_type", "title", "priority", "target_files"}
            ),
            "entry_points": await self._packet(slice_.entry_points),
            "signals": await self._packet(signals),
        }
        if len(slice_.target_files) >= 5 or any(
            str(ep).startswith("Focus (") for ep in slice_.entry_points
        ):
            task["coalesced_coverage_instruction"] = (
                "This coalesced slice covers multiple files and Architect focus hypotheses. "
                "Systematically inspect EVERY file in slice.target_files and evaluate EVERY "
                "'Focus (...)' item in entry_points (including medium-severity "
                "redirect/parser-differential/validation bypasses and frontend/API helpers) "
                "before calling slice_complete."
            )
        if perspective_hint:
            task["ensemble_perspective"] = perspective_hint
        if self.shared_context_prefix:
            task["shared_context_prefix"] = self.shared_context_prefix
        if self.recon_model:
            recon_context = format_recon_prompt_context(
                self.recon_model,
                target_files=slice_.target_files,
                max_chars=2000,
            )
            if recon_context:
                task["recon_context"] = recon_context
        extract_routes = _resolve_stage_attr("_extract_recon_routes", _extract_recon_routes)
        prefetch_builder = _resolve_stage_attr(
            "build_slice_prefetch_packet", build_slice_prefetch_packet
        )
        prefetch = prefetch_builder(
            slice_,
            self.call_supergraph,
            self.call_chains,
            self.compositional_summaries,
            signals=signals,
            recon_model=self.recon_model,
            framework_truth=getattr(self, "framework_truth", None),
            route_matrix=extract_routes(self.recon_model),
            repo_root=getattr(self, "root", None),
        )
        matched_cpg_flows = self._match_hybrid_joern_flows_for_slice(slice_)
        if matched_cpg_flows:
            prefetch = (
                dict(prefetch)
                if prefetch
                else {
                    "call_chain_packets": [],
                    "compositional_summaries": {},
                    "signal_hints": [],
                }
            )
            prefetch["cpg_taint_flows"] = matched_cpg_flows
        if prefetch:
            task["prefetch_packet"] = prefetch
        if self.config.target_vulnerabilities:
            task["target_vulnerabilities"] = self.config.target_vulnerabilities
        if self.config.output_language:
            task["output_language"] = self.config.output_language
        if template_meta := self._prompt_template_meta():
            task["prompt_template"] = template_meta
        if self.steering_directives:
            task["steering_directives"] = list(self.steering_directives)
        slice_targets = set(slice_.target_files)
        n_files = len(slice_.target_files)
        n_signals = len(slice_.signal_ids)
        n_chains = sum(1 for c in self.call_chains if slice_targets.intersection(c.files))
        has_multihop = any(
            c.hop_count >= 3 and slice_targets.intersection(c.files) for c in self.call_chains
        )
        adaptive_bump = min(4, max(0, n_files - 3) // 2 + n_chains // 2)
        if self.config.max_hunter_iterations is not None:
            iterations = self.config.max_hunter_iterations
            ext_iterations = 0
        elif is_quick:
            iterations = 4
            ext_iterations = 0
        elif self.config.audit_profile == "standard":
            base = (
                14
                if (slice_.slice_type == "call_chain" or (has_multihop and n_signals >= 3))
                else 10
            )
            iterations = min(18, base + adaptive_bump)
            ext_iterations = 6 if (slice_.slice_type == "call_chain" or has_multihop) else 0
        else:
            base = (
                18
                if (slice_.slice_type == "call_chain" or (has_multihop and n_signals >= 3))
                else 15
            )
            iterations = min(22, base + adaptive_bump)
            ext_iterations = 6 if (slice_.slice_type == "call_chain" or has_multihop) else 0
        return task, iterations, ext_iterations

    def _resolve_hunter_prompt(self, slice_type: str, base_prompt: str) -> ResolvedPrompt:
        resolved = self.external_pack.resolve_prompt(f"hunter.{slice_type}", base_prompt)
        standard_roles = _resolve_stage_attr(
            "_STANDARD_EXTERNAL_HUNTER_ROLES", _STANDARD_EXTERNAL_HUNTER_ROLES
        )
        if not resolved.is_external and slice_type not in standard_roles:
            # Inherit a configured standard hunter override when a Wave 14A/14B role key is
            # omitted from the pack so prompt application and checkpoint redaction stay consistent.
            for fallback_type in standard_roles:
                fallback = self.external_pack.resolve_prompt(f"hunter.{fallback_type}", base_prompt)
                if fallback.is_external:
                    return fallback
        return resolved

    async def _maybe_run_hybrid_joern(
        self, custom_taint_spec: ProjectTaintSpec | None = None
    ) -> None:
        if (
            self.audit_domain in {"quality", "performance"}
            or self.config.audit_profile == "quick"
            or not self.config.use_sandbox
            or not self.config.enable_hybrid_joern
            or self.config.engine_mode != "standard"
            or self.cancel.is_set()
            or self.budget_limited
            or self._taint_engine_skipped()
        ):
            return
        top_n = int(getattr(self.config, "hybrid_joern_top_n", 3))
        if top_n <= 0:
            self.repo_stats["hybrid_joern"] = {
                "enabled": False,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": "disabled_by_config",
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
            return
        active_joern = _resolve_stage_attr(
            "run_hybrid_joern_enrichment", run_hybrid_joern_enrichment
        )
        default_joern = _resolve_stage_attr(
            "_DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT", _DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT
        )
        using_default_runner = active_joern is default_joern
        active_sandbox_cls = _resolve_stage_attr("PersistentSandbox", PersistentSandbox)
        mocked_sandbox = active_sandbox_cls is not _DEFAULT_PERSISTENT_SANDBOX or (
            self.sandbox is not None
            and not self._owns_sandbox
            and not isinstance(self.sandbox, _DEFAULT_PERSISTENT_SANDBOX)
        )
        if using_default_runner and mocked_sandbox:
            self.repo_stats["hybrid_joern"] = {
                "enabled": True,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": "mocked_sandbox",
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
            return
        try:
            kwargs: dict[str, Any] = {
                "task_id": self.config.task_id,
                "max_slices": top_n,
                "exclude_patterns": tuple(self.config.exclude_patterns),
            }
            if using_default_runner and custom_taint_spec is not None:
                kwargs["taint_spec"] = custom_taint_spec
            summary = await active_joern(
                self.root,
                self.slices,
                **kwargs,
            )
        except Exception as exc:
            await self._warn(f"Hybrid Joern enrichment skipped: {exc}")
            summary = {
                "enabled": True,
                "triggered": False,
                "image": None,
                "slices_analyzed": 0,
                "flows_found": 0,
                "duration_ms": 0,
                "fallback_reason": str(exc)[:200] or type(exc).__name__,
                "flows_by_slice": {},
                "cpg_taint_flows": [],
            }
        if isinstance(summary, dict):
            sanitized = _sanitize_ux_value(summary, self.root)
            self.repo_stats["hybrid_joern"] = sanitized
            raw_by_slice = sanitized.get("flows_by_slice")
            if isinstance(raw_by_slice, dict):
                self._hybrid_joern_flows_by_slice = {
                    str(k): list(v) for k, v in raw_by_slice.items() if isinstance(v, list)
                }
            raw_flows = sanitized.get("cpg_taint_flows")
            if isinstance(raw_flows, list):
                self._hybrid_joern_flows = [item for item in raw_flows if isinstance(item, dict)]

    def _match_hybrid_joern_flows_for_slice(self, slice_: AuditSlice) -> list[dict[str, Any]]:
        matched: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _add(item: Any) -> None:
            if not isinstance(item, dict):
                return
            key = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
            if key not in seen:
                seen.add(key)
                matched.append(item)

        by_slice = getattr(self, "_hybrid_joern_flows_by_slice", None) or {}
        all_flows = getattr(self, "_hybrid_joern_flows", None) or []
        if not by_slice and not all_flows:
            repo_stats = getattr(self, "repo_stats", None)
            hj_stats = repo_stats.get("hybrid_joern") if isinstance(repo_stats, dict) else None
            if isinstance(hj_stats, dict):
                raw_by_slice = hj_stats.get("flows_by_slice")
                if isinstance(raw_by_slice, dict):
                    by_slice = raw_by_slice
                raw_flows = hj_stats.get("cpg_taint_flows")
                if isinstance(raw_flows, list):
                    all_flows = raw_flows

        for item in by_slice.get(slice_.slice_id) or ():
            _add(item)

        target_files = {
            norm for raw in (slice_.target_files or ()) if (norm := self._norm_rel_path(raw))
        }
        if target_files and all_flows:
            for flow in all_flows:
                if not isinstance(flow, dict):
                    continue
                flow_files = {
                    norm
                    for fp in (
                        flow.get("source_file"),
                        flow.get("sink_file"),
                        *(flow.get("files") or ()),
                    )
                    if isinstance(fp, str) and (norm := self._norm_rel_path(fp))
                }
                if target_files.intersection(flow_files):
                    _add(flow)
        return matched[:10]

    def _is_small_security_repo(self) -> bool:
        cur_domain = normalize_audit_domain(
            getattr(self, "audit_domain", None)
            or getattr(getattr(self, "config", None), "audit_domain", None)
        )
        if cur_domain != "security":
            return False
        repo_stats = getattr(self, "repo_stats", None) or {}
        for key in ("indexed_files", "total_files"):
            raw = repo_stats.get(key)
            if raw is not None:
                try:
                    return int(raw) <= 12
                except (TypeError, ValueError):
                    pass
        slices = getattr(self, "slices", None) or ()
        return 0 < len(slices) <= 2

    def _gateway_for_adaptive_role(
        self,
        role: ModelRole,
        *,
        slice_priority: str = "P1",
        slice_type: str = "",
        hop_count: int = 0,
        severity: str = "",
        critic_disagreement: bool = False,
    ) -> AuditGateway:
        base_gateway = self.gateway
        overrides = getattr(base_gateway, "_overrides", getattr(self, "_role_overrides", {}))
        default_llm = getattr(self, "_default_llm", base_gateway.service)
        select_llm = _resolve_stage_attr("select_adaptive_role_llm", select_adaptive_role_llm)
        selected = select_llm(
            role,
            overrides,
            default_llm,
            tier_llms=getattr(self, "_tier_llms", None),
            slice_priority=slice_priority,
            slice_type=slice_type,
            hop_count=hop_count,
            severity=severity,
            critic_disagreement=critic_disagreement,
        )
        if selected is base_gateway.for_role(role):
            return base_gateway
        return AuditGateway(
            selected,
            self.budget,
            role_overrides={role: selected},
            cancel_event=self.cancel,
        )


__all__ = ["HunterTaskAndJoernMixin"]
