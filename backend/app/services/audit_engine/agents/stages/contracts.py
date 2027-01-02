"""Typing-only host contract shared by AuditOrchestrator stage mixins."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from contextlib import AsyncExitStack

    from app.services.llm import LLMService

    from ...blackboard import AuditBlackboard, AuditSlice, HardGateValidator
    from ...call_chain_engine import CallSupergraph, TracedCallChain
    from ...evidence_prefetch import ToolResultMemo
    from ...extensions.pack_loader import ExternalPack
    from ...framework_truth import FrameworkTruthTable
    from ...intelligence import CodeIndex, CodeIntelligenceService
    from ...intelligence.backends import ProjectTaintSpec
    from ...pipeline import (
        AgentTreeNodeRecord,
        AuditPipelineConfig,
        CheckpointSaver,
        Phase,
        StateSync,
        SteeringCheck,
    )
    from ...runtime import ModelRole, TaskEventBus
    from ...verifier_live_session import SharedVerifierAppSession
    from ...workspace_loader import DiffScope
    from ..budget import AuditGateway, AuditTokenBudget
    from ..slicer import RiskWeightedSlicer


class _StageHostMixin:
    """Typing-only host contract satisfied by ``AuditOrchestrator`` and test stubs."""

    if TYPE_CHECKING:
        config: AuditPipelineConfig
        root: Path
        task_dir: Path
        external_pack: ExternalPack
        bus: TaskEventBus
        cancel: asyncio.Event
        on_state_sync: StateSync | None
        on_checkpoint: CheckpointSaver | None
        on_steering_check: SteeringCheck | None
        steering_directives: list[str]
        engine_overrides: dict[str, str]
        _paused: bool
        _pause_poll_interval: float
        checkpoint_lock: asyncio.Lock
        _last_checkpoint_board: dict[str, Any] | None
        _checkpoint_warning_count: int
        agent_checkpoints: dict[str, dict[str, Any]]
        slice_checkpoints: dict[str, dict[str, Any]]
        finding_checkpoints: dict[tuple[str, str], dict[str, Any]]
        baseline_completed: bool
        architect_completed: bool
        _secondary_critic_llm: Any
        budget: AuditTokenBudget
        _role_overrides: dict[ModelRole, LLMService]
        _default_llm: LLMService
        _tier_llms: dict[str, Any]
        gateway: AuditGateway
        slots: asyncio.Semaphore
        audit_domain: str
        slicer: RiskWeightedSlicer
        framework_truth: FrameworkTruthTable | None
        hard_gate: HardGateValidator
        _second_order_seeds: list[dict[str, Any]]
        _business_logic_seeds: list[dict[str, Any]]
        _fullstack_seeds: list[dict[str, Any]]
        _server_only_storage_facts: list[dict[str, Any]]
        _triage_memory_digest: str
        _raw_route_matrix: dict[str, Any] | list[dict[str, Any]] | None
        _live_cfg_last: Any
        _live_sessions: Any
        _repro_llm: Any
        root_node: AgentTreeNodeRecord
        nodes: dict[str, AgentTreeNodeRecord]
        phase: Phase
        status: str
        error: str | None
        warnings: list[str]
        repo_stats: dict[str, Any]
        _effective_target_files: list[str] | None
        in_scope_files: set[str] | None
        recon_model: dict[str, Any] | None
        sandbox: Any
        _owns_sandbox: bool
        _owned_sandbox: Any
        _sandbox_languages: list[str]
        _baseline_had_sandbox: bool
        _sandbox_lock: asyncio.Lock
        _shared_live_app: SharedVerifierAppSession | None
        _shared_live_app_attempted: bool
        _shared_live_app_lock: asyncio.Lock
        _resources: AsyncExitStack | None
        custom_rules: Any
        taint_backend: Any
        taint_ready: bool
        engine_selection: dict[str, Any] | None
        degraded: bool
        degraded_reason: str | None
        p0_signals: set[str]
        budget_limited: bool
        partial: bool
        started: bool
        _run_started: float | None
        _prior_duration_ms: int
        coverage_ledger: Any
        call_supergraph: CallSupergraph | None
        _diff_scope: DiffScope | None
        call_chains: list[TracedCallChain]
        compositional_summaries: dict[str, Any]
        _hybrid_joern_flows_by_slice: dict[str, list[dict[str, Any]]]
        _hybrid_joern_flows: list[dict[str, Any]]
        tool_memo: ToolResultMemo
        shared_context_prefix: str
        _arbitrations: list[dict[str, Any]]
        _dual_critic_decisions: list[dict[str, Any]]
        _dual_critic_arbitrations: int
        _scope_file_hashes: dict[str, str]
        _auth_config_fp: str | None
        _streaming_critic_locks: dict[str, asyncio.Lock]
        _streaming_active: bool
        _used_streaming: bool
        _ensemble_state: dict[str, Any]
        _last_progress_signature: tuple[Any, ...] | None
        _last_progress_at: str
        _kv_cache_tracker: Any
        _slice_tier_by_id: dict[str, str]
        board: AuditBlackboard
        slices: list[AuditSlice]
        index: CodeIndex
        intelligence: CodeIntelligenceService
        _interproc_taint_chains: list[dict[str, Any]]
        _interproc_sanitized_paths: list[dict[str, Any]]
        _interproc_seeds: list[dict[str, Any]]

        # Orchestrator facade methods
        async def _warn(self, text: str) -> None: ...

        async def _event(self, kind: str, message: str, **payload: Any) -> None: ...

        def _localize_prompt(self, prompt: str, *, include_template: bool = True) -> str: ...

        def _prompt_template_meta(self) -> dict[str, str | None] | None: ...

        def _norm_rel_path(self, value: str | None) -> str: ...

        def _mark_superseded(self, slices: list[dict[str, Any]]) -> None: ...

        def _is_engine_skipped(self, *names: str) -> bool: ...

        def _taint_engine_skipped(self) -> bool: ...

        # MemoryCheckpointMixin cross-stage methods
        async def _sync(self, snapshot: dict[str, Any] | None = None) -> Any: ...

        async def _save_orchestrator_checkpoint(self, kind: str, name: str) -> Any: ...

        async def _hydrate_project_security_memory(self) -> None: ...

        def _sync_phase0_ux_stats(self) -> None: ...

        async def _annotate_triage_memory_matches(
            self, findings: Sequence[dict[str, Any]]
        ) -> list[dict[str, Any]]: ...

        # HunterStageMixin cross-stage methods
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
        ) -> None: ...

        async def _pool(
            self, items: Iterable[Any], work: Callable[..., Awaitable[None]]
        ) -> None: ...

        async def _packet(self, items: Any, *, max_inline_chars: int = 0) -> Any: ...

        async def _maybe_run_hybrid_joern(
            self, custom_taint_spec: ProjectTaintSpec | None = None
        ) -> None: ...

        def _is_small_security_repo(self) -> bool: ...

        def _gateway_for_adaptive_role(
            self,
            role: ModelRole,
            *,
            slice_priority: str = "P1",
            slice_type: str = "",
            hop_count: int = 0,
            severity: str = "",
            critic_disagreement: bool = False,
        ) -> AuditGateway: ...

        # LiveVerifyStageMixin cross-stage methods
        async def _ensure_verification_sandbox(self) -> Any: ...

        async def _release_owned_sandbox(self) -> None: ...

        async def _stop_shared_live_app(self) -> None: ...

        def _refresh_live_confirmation_gate(
            self,
            findings: Sequence[Mapping[str, Any]],
            *,
            slices_completed: int | None = None,
        ) -> dict[str, Any]: ...

        async def _detect_auth_bootstrap(
            self, finding: dict[str, Any]
        ) -> dict[str, Any] | None: ...

        async def _promote_shared_live_http_finding(
            self,
            finding_id: str,
            shared_app: SharedVerifierAppSession,
        ) -> dict[str, Any] | None: ...

        def _verifier_iteration_budget(self, finding: Mapping[str, Any]) -> tuple[int, int]: ...

        def _critic_iteration_budget(self, finding_ids: Sequence[str]) -> int: ...


__all__ = ["_StageHostMixin"]
