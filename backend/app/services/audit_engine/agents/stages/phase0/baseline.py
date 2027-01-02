"""Phase 0 baseline orchestration: indexing, sandbox/SAST setup, DAG execution, and recon."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Mapping
from contextlib import AsyncExitStack
from dataclasses import asdict
from pathlib import Path
from typing import Any

from docker.errors import DockerException

from app.services.code_stats import compute_code_stats
from app.services.llm.prompt_cache import build_stable_shared_prefix
from app.utils.async_utils import prepare_in_thread

from ....blackboard import HardGateValidator
from ....business_logic_analyzer import analyze_business_logic_anomalies
from ....call_chain_engine import CallSupergraph
from ....coverage_ledger import build_coverage_ledger
from ....framework_truth import extract_framework_truth
from ....fullstack_analyzer import analyze_fullstack_gaps
from ....impact_cone import compute_impact_cone
from ....intelligence import CodeIndex, CodeIntelligenceService, LSPBridge
from ....phase0_scheduler import run_phase0_dag
from ....reachable_sca import analyze_gadget_reachability
from ....recon_model import build_recon_model
from ....repo_snapshot import IncrementalSnapshotCache, build_repo_snapshot
from ....route_matrix import extract_route_matrix
from ....sandbox import PersistentSandbox, SandboxImageRouter, SandboxSpec
from ....sast import CustomRuleRunner
from ....sast.local_fallback import is_host_sast_fallback_enabled, run_host_static_fallback
from ....second_order_bridge import build_second_order_bridges
from ....workspace_loader import resolve_git_diff_scope
from .. import _HIGH_SEVERITIES
from . import _resolve_phase0_attr
from .contracts import _Phase0HostMixin
from .indexing_and_sast import _build_index, _open_incremental_index


class Phase0BaselineMixin(_Phase0HostMixin):
    """Phase 0 ``_baseline`` orchestration split into cohesive lifecycle helpers."""

    async def _baseline(self, stack: AsyncExitStack, scratch: Path) -> None:
        languages, is_non_security = await self._phase0_build_code_index(stack, scratch)
        await self._phase0_setup_sandbox_and_sast(stack, languages, is_non_security)
        raw_route_matrix, phase0 = await self._phase0_run_dag_and_recon(
            stack, languages, is_non_security
        )
        await self._phase0_finalize_baseline(raw_route_matrix, phase0, is_non_security)

    async def _phase0_build_code_index(
        self, stack: AsyncExitStack, scratch: Path
    ) -> tuple[list[str], bool]:
        self._resources = stack
        database = scratch / "index.sqlite"
        code_index_cls = _resolve_phase0_attr("CodeIndex", CodeIndex)
        build_fn = _resolve_phase0_attr("_build_index", _build_index)
        open_inc_fn = _resolve_phase0_attr("_open_incremental_index", _open_incremental_index)
        prep_fn = _resolve_phase0_attr("prepare_in_thread", prepare_in_thread)
        active_db = database
        repo = None
        inc_env = os.getenv("SHADOWLENS_INCREMENTAL_INDEX")
        use_incremental = inc_env != "0" and (
            "PYTEST_CURRENT_TEST" not in os.environ
            or inc_env == "1"
            or bool(os.getenv("SHADOWLENS_INDEX_CACHE_DIR", "").strip())
        )
        if (
            build_fn is _build_index
            and use_incremental
            and callable(getattr(code_index_cls, "open_incremental", None))
        ):
            try:
                repo, active_db, index_cache = await prep_fn(
                    open_inc_fn,
                    self.root,
                    exclude_patterns=self.config.exclude_patterns,
                    target_files=self._effective_target_files,
                )
                if index_cache is not None:
                    self.repo_stats["index_cache"] = index_cache
            except (asyncio.CancelledError, InterruptedError):
                raise
            except Exception as exc:
                await self._warn(
                    f"Incremental CodeIndex cache unavailable; falling back to full build. {exc}"
                )
                repo = None
                active_db = database
        if repo is None:
            repo = await prep_fn(
                build_fn,
                self.root,
                database,
                exclude_patterns=self.config.exclude_patterns,
                target_files=self._effective_target_files,
            )
            active_db = database
        self.repo_stats.update(asdict(repo))
        self.index = stack.enter_context(code_index_cls(self.root, active_db))
        if self._effective_target_files is not None or self.config.exclude_patterns:
            self.in_scope_files = self.index.file_paths()
        languages = sorted(repo.languages, key=lambda lang: (-repo.languages[lang], lang))
        self._sandbox_languages = list(languages)
        is_non_security = self.audit_domain in {"quality", "performance"}
        return languages, is_non_security

    async def _phase0_setup_sandbox_and_sast(
        self,
        stack: AsyncExitStack,
        languages: list[str],
        is_non_security: bool,
    ) -> None:
        if is_non_security:
            self.repo_stats["baseline_sast"] = {
                "tools_executed": [],
                "skipped_reason": f"Skipped security SAST for {self.audit_domain} domain",
            }
            return

        if self.sandbox is not None:
            # Caller/test injected an external sandbox; do not overwrite or close it.
            self._owns_sandbox = False
            self._baseline_had_sandbox = True
        elif self.config.use_sandbox:
            try:
                router_cls = _resolve_phase0_attr("SandboxImageRouter", SandboxImageRouter)
                selection = await asyncio.to_thread(
                    router_cls().route, languages, self.config.engine_mode
                )
                requested = selection.requested_profile or selection.profile
                actual = selection.actual_profile or selection.profile
                self.engine_selection = {
                    "requested_profile": requested.value,
                    "actual_profile": actual.value,
                    "selected_image": selection.image,
                    "build_command": selection.build_command,
                    "degraded": bool(selection.degraded),
                    "degraded_reason": selection.degraded_reason,
                }
                self.degraded = bool(selection.degraded)
                self.degraded_reason = selection.degraded_reason
                if selection.degraded:
                    notice = (
                        selection.fallback_notice
                        or selection.degraded_reason
                        or f"Sandbox degraded from {requested.value} to {actual.value}."
                    )
                    await self._warn(notice)
                    if self.config.require_engine:
                        raise RuntimeError(
                            f"Required engine profile '{requested.value}' is unavailable "
                            f"({selection.degraded_reason or notice})"
                        )
                elif selection.fallback_notice:
                    await self._warn(selection.fallback_notice)
                sandbox_cls = _resolve_phase0_attr("PersistentSandbox", PersistentSandbox)
                sandbox_spec_cls = _resolve_phase0_attr("SandboxSpec", SandboxSpec)
                sandbox = sandbox_cls(
                    sandbox_spec_cls(
                        task_id=self.config.task_id,
                        profile=selection.profile,
                        image=selection.image,
                        labels={"deepaudit.run_id": self.config.run_id}
                        if self.config.run_id
                        else {},
                        exclude_patterns=self.config.exclude_patterns,
                    )
                )
                stack.push_async_callback(sandbox.close)
                await sandbox.start(self.root)
                self.sandbox = sandbox
                self._owned_sandbox = sandbox
                self._owns_sandbox = True
                self._baseline_had_sandbox = True
            except (DockerException, OSError, RuntimeError) as exc:
                if self.config.require_engine and self.degraded:
                    raise
                await self._warn(f"Sandbox unavailable. Continuing with the source index. {exc}")
        try:
            if self.sandbox is not None:
                custom_rule_cls = _resolve_phase0_attr("CustomRuleRunner", CustomRuleRunner)
                self.custom_rules = custom_rule_cls(self.sandbox)
            if self.baseline_completed:
                # Deep analysis databases are sandbox-local, even when baseline signals are durable.
                if self.sandbox is not None and not self._taint_engine_skipped():
                    await self._prepare_taint(languages)
            elif self.sandbox is None:
                fallback_enabled_fn = _resolve_phase0_attr(
                    "is_host_sast_fallback_enabled", is_host_sast_fallback_enabled
                )
                if (
                    not self._is_engine_skipped("baseline", "sast", "baseline_sast")
                    and fallback_enabled_fn()
                ):
                    fallback_fn = _resolve_phase0_attr(
                        "run_host_static_fallback", run_host_static_fallback
                    )
                    fallback = await fallback_fn(
                        self.root,
                        languages=languages,
                        exclude_patterns=self.config.exclude_patterns,
                        external_rules=self.external_pack.external_rules(),
                    )
                    self.repo_stats["baseline_scan_source"] = fallback.source
                    self.repo_stats["baseline_sast"] = {
                        "source": fallback.source,
                        "tools_executed": fallback.tools_executed,
                        "tools_skipped": fallback.tools_skipped,
                        "errors": fallback.errors,
                        "duration_ms": fallback.duration_ms,
                    }
                    for signal in fallback.signals:
                        if self.in_scope_files is None or signal.file_path in self.in_scope_files:
                            await self.board.add_signal(signal)
                    await self._warn(
                        "Docker sandbox unavailable; ran opt-in read-only host static SAST fallback "
                        "(dynamic sandbox verification remains disabled)."
                    )
                    for warning in fallback.errors:
                        await self._warn(warning)
                else:
                    self.repo_stats["baseline_sast"] = {
                        "tools_executed": [],
                        "skipped_reason": "No task sandbox",
                    }
            elif self._is_engine_skipped("baseline", "sast", "baseline_sast"):
                self.repo_stats["baseline_sast"] = {
                    "tools_executed": [],
                    "skipped_reason": "Skipped by steering control",
                }
            else:
                await self._baseline_scans(languages)
        finally:
            if self._owns_sandbox and not self.taint_ready:
                await self._release_owned_sandbox()

    async def _phase0_run_dag_and_recon(
        self,
        stack: AsyncExitStack,
        languages: list[str],
        is_non_security: bool,
    ) -> tuple[Any, Any]:
        lsp_cls = _resolve_phase0_attr("LSPBridge", LSPBridge)
        lsp = lsp_cls(self.sandbox, primary_languages=languages if self.sandbox else [])
        stack.push_async_callback(lsp.close)
        intel_cls = _resolve_phase0_attr("CodeIntelligenceService", CodeIntelligenceService)
        self.intelligence = intel_cls(
            self.index, self.sandbox, lsp=lsp, exclude_patterns=self.config.exclude_patterns
        )
        cov_fn = _resolve_phase0_attr("build_coverage_ledger", build_coverage_ledger)
        self.coverage_ledger = await asyncio.to_thread(
            cov_fn,
            self.root,
            self.index.file_paths(),
            explicit_targets=self._effective_target_files,
        )
        self.repo_stats["coverage_ledger"] = self.coverage_ledger.to_dict()
        supergraph_cls = _resolve_phase0_attr("CallSupergraph", CallSupergraph)
        self.call_supergraph = await self.index.read_in_thread(supergraph_cls.from_code_index)

        sast_signals: list[Any] = []
        if not is_non_security and hasattr(self, "board"):
            board_snap = await self.board.to_snapshot()
            sast_signals = list((board_snap.get("signals") or {}).values())

        # Resolve facade/orchestrator overrides so monkeypatches take effect inside run_phase0_dag.
        route_fn = _resolve_phase0_attr("extract_route_matrix", extract_route_matrix)
        stats_fn: Any = _resolve_phase0_attr("compute_code_stats", compute_code_stats)
        code_stats_missing = False
        if stats_fn is compute_code_stats:
            try:
                from app.services.code_stats import compute_code_stats as _live_code_stats
            except ModuleNotFoundError as exc:
                if exc.name not in {"app.services.code_stats", "app.services", "app"}:
                    raise
                code_stats_missing = True
            else:
                stats_fn = _live_code_stats
        truth_fn = _resolve_phase0_attr("extract_framework_truth", extract_framework_truth)
        so_fn = _resolve_phase0_attr("build_second_order_bridges", build_second_order_bridges)
        bl_fn = _resolve_phase0_attr(
            "analyze_business_logic_anomalies", analyze_business_logic_anomalies
        )
        gadget_fn = _resolve_phase0_attr("analyze_gadget_reachability", analyze_gadget_reachability)
        fs_fn = _resolve_phase0_attr("analyze_fullstack_gaps", analyze_fullstack_gaps)
        snapshot_fn = _resolve_phase0_attr("build_repo_snapshot", build_repo_snapshot)

        has_analyzer_override = (
            route_fn is not extract_route_matrix
            or code_stats_missing
            or stats_fn is not compute_code_stats
            or truth_fn is not extract_framework_truth
            or so_fn is not build_second_order_bridges
            or bl_fn is not analyze_business_logic_anomalies
            or gadget_fn is not analyze_gadget_reachability
            or fs_fn is not analyze_fullstack_gaps
            or snapshot_fn is not build_repo_snapshot
        )
        effective_stats_fn = (lambda _r: None) if code_stats_missing else stats_fn
        dag_analyzers: dict[str, Any] | None = None
        if is_non_security:
            dag_analyzers = {
                "snapshot": snapshot_fn,
                "route_matrix": route_fn,
                "code_stats": effective_stats_fn,
                "framework_truth": lambda _r: None,
                "second_order_report": lambda _r, **_kw: None,
                "business_logic_anomalies": lambda _r, *_a, **_kw: [],
                "gadget_report": lambda _r, **_kw: {},
                "fullstack_report": lambda _r, **_kw: {},
            }
        elif has_analyzer_override:
            dag_analyzers = {
                "snapshot": snapshot_fn,
                "route_matrix": route_fn,
                "code_stats": effective_stats_fn,
                "framework_truth": truth_fn,
                "second_order_report": so_fn,
                "business_logic_anomalies": bl_fn,
                "gadget_report": gadget_fn,
                "fullstack_report": fs_fn,
            }

        snapshot_cache: Any = None
        if dag_analyzers is None and self.in_scope_files is None:
            inc_cache_cls = _resolve_phase0_attr(
                "IncrementalSnapshotCache", IncrementalSnapshotCache
            )
            env_cache_path = os.getenv("SHADOWLENS_PHASE0_CACHE_PATH", "").strip()
            if env_cache_path:
                snapshot_cache = inc_cache_cls(db_path=env_cache_path)
            elif "PYTEST_CURRENT_TEST" not in os.environ:
                snapshot_cache = inc_cache_cls()

        dag_fn = _resolve_phase0_attr("run_phase0_dag", run_phase0_dag)
        phase0 = await dag_fn(
            self.root,
            scope_files=self.in_scope_files,
            call_supergraph=self.call_supergraph,
            sast_signals=sast_signals,
            recon_model=self.recon_model if isinstance(self.recon_model, Mapping) else None,
            snapshot_cache=snapshot_cache,
            analyzers=dag_analyzers,
        )
        timings = dict(phase0.phase_timings_ms)
        timings["wave_wall_ms"] = phase0.wall_ms
        self.repo_stats["phase_timings_ms"] = timings
        self.repo_stats["phase0_cache_hits"] = list(phase0.cache_hits)
        if phase0.code_stats is not None:
            self.repo_stats["code_stats"] = phase0.code_stats
        for err_name, err_msg in sorted(phase0.errors.items()):
            await self._warn(f"Phase 0 analyzer '{err_name}' failed: {err_msg}")

        raw_route_matrix = phase0.route_matrix if phase0.route_matrix is not None else {"routes": []}
        self._raw_route_matrix = raw_route_matrix
        if (
            self.config.use_offline_vuln_db or self.audit_domain != "security"
        ) and self.recon_model is None:
            recon_fn = _resolve_phase0_attr("build_recon_model", build_recon_model)

            def _run_recon(index: CodeIndex) -> Any:
                return recon_fn(
                    self.root,
                    exclude_patterns=self.config.exclude_patterns,
                    target_files=self._effective_target_files,
                    code_index=index,
                    call_supergraph=self.call_supergraph,
                    route_matrix=raw_route_matrix,
                    audit_domain=self.audit_domain,
                )

            self.recon_model = await self.index.read_in_thread(_run_recon)
            self.repo_stats["recon_model"] = self.recon_model
            for hk in ("quality_hotspots", "performance_hotspots"):
                if isinstance(self.recon_model, Mapping) and self.recon_model.get(hk):
                    self.repo_stats[hk] = self.recon_model[hk]
        self._sync_phase0_ux_stats()
        return raw_route_matrix, phase0

    async def _phase0_finalize_baseline(
        self,
        raw_route_matrix: Any,
        phase0: Any,
        is_non_security: bool,
    ) -> None:
        hard_gate_cls = _resolve_phase0_attr("HardGateValidator", HardGateValidator)
        high_sevs = _resolve_phase0_attr("_HIGH_SEVERITIES", _HIGH_SEVERITIES)
        if is_non_security:
            self.framework_truth = None
            self.hard_gate = hard_gate_cls(
                self.root,
                framework_truth=None,
                audit_domain=self.audit_domain,
            )
            await self._hydrate_project_security_memory()
        else:
            self.framework_truth = phase0.framework_truth
            if self.framework_truth is not None:
                self.repo_stats["framework_truth"] = self.framework_truth.to_public_dict()
                emit_truth_default: Any = None
                try:
                    from ....framework_truth import (
                        emit_truth_sast_signals as _emit_truth_sast_signals,
                    )

                    emit_truth_default = _emit_truth_sast_signals
                except ImportError:
                    emit_truth_default = None
                emit_truth_fn = _resolve_phase0_attr(
                    "emit_truth_sast_signals", emit_truth_default
                )
                if callable(emit_truth_fn):
                    for sig in emit_truth_fn(self.framework_truth):
                        if self.in_scope_files is not None and sig.file_path not in self.in_scope_files:
                            continue
                        await self.board.add_signal(sig)
                        if str(sig.severity or "").strip().lower() in high_sevs:
                            self.p0_signals.add(sig.signal_id)
            self.hard_gate = hard_gate_cls(
                self.root,
                framework_truth=self.framework_truth,
                audit_domain=self.audit_domain,
            )
            await self._run_wave14b_analyzers(raw_route_matrix, phase0_result=phase0)
            await self._run_artifact_audit()
            await self._hydrate_project_security_memory()
            await self._refresh_call_chains_and_summaries(
                allow_llm_summaries=not self.baseline_completed
            )
        if self.config.diff_base and self.call_supergraph is not None:
            diff_scope = self._diff_scope
            if diff_scope is None and (self.root / ".git").exists():
                diff_resolver = _resolve_phase0_attr(
                    "resolve_git_diff_scope", resolve_git_diff_scope
                )
                diff_scope = await asyncio.to_thread(
                    diff_resolver, self.root, self.config.diff_base
                )
                self._diff_scope = diff_scope
            if diff_scope is not None and diff_scope.changed_files:
                total_indexed = self.repo_stats.get("indexed_files") or len(self.index.file_paths())
                cone_chains = [
                    *self.call_chains,
                    *(getattr(self, "_interproc_taint_chains", ()) or ()),
                ]
                impact_cone_fn = _resolve_phase0_attr("compute_impact_cone", compute_impact_cone)
                impact_cone = await asyncio.to_thread(
                    impact_cone_fn,
                    diff_scope,
                    self.call_supergraph,
                    total_indexed_files=total_indexed,
                    chains=cone_chains,
                )
                self.repo_stats["impact_cone"] = impact_cone.to_dict()
                if self.in_scope_files is not None and self.config.target_files is None:
                    self.in_scope_files.update(impact_cone.impacted_files)
        shared_prefix_fn = _resolve_phase0_attr(
            "build_stable_shared_prefix", build_stable_shared_prefix
        )
        self.shared_context_prefix = shared_prefix_fn(
            repo_overview={
                "languages": self.repo_stats.get("languages", {}),
                "frameworks": self.repo_stats.get("frameworks", []),
                "indexed_files": self.repo_stats.get("indexed_files", 0),
            },
            recon_summary=(self.recon_model or {}).get("summary"),
            defenses=[
                {
                    "name": d.get("name"),
                    "category": d.get("category"),
                    "file_path": d.get("file_path"),
                    "scope": d.get("scope"),
                }
                for d in (self.recon_model or {}).get("defenses") or ()
            ][:20],
            vuln_cards=[
                {
                    "id": c.get("id"),
                    "cwe_id": c.get("cwe_id"),
                    "title": c.get("title"),
                }
                for c in (self.recon_model or {}).get("matched_knowledge_cards") or ()
            ][:12],
        )
        self.baseline_completed = True
        await self._save_orchestrator_checkpoint("phase", "baseline_complete")


__all__ = ["Phase0BaselineMixin"]
