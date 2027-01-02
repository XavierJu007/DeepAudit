"""Shared constants, pure helpers, and typing host contract for the hunter stage."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable, Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ....intelligence.hybrid_joern import run_hybrid_joern_enrichment
from ....runtime import ModelRole

if TYPE_CHECKING:
    from app.services.llm import LLMService

    from ....blackboard import (
        AuditBlackboard,
        AuditSlice,
        CandidateFinding,
        HardGateValidator,
    )
    from ....call_chain_engine import CallSupergraph, TracedCallChain
    from ....evidence_prefetch import ToolResultMemo
    from ....extensions.pack_loader import ExternalPack, ResolvedPrompt
    from ....framework_truth import FrameworkTruthTable
    from ....intelligence import CodeIndex, CodeIntelligenceService
    from ....pipeline import (
        AgentTreeNodeRecord,
        AuditPipelineConfig,
        CheckpointSaver,
        Phase,
        StateSync,
    )
    from ....runtime import TaskEventBus
    from ....workspace_loader import DiffScope
    from ...budget import AuditGateway, AuditTokenBudget
    from ...slicer import RiskWeightedSlicer

_FULL_SLICE_INTERVAL = 16

_DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT = run_hybrid_joern_enrichment

_STANDARD_EXTERNAL_HUNTER_ROLES = (
    "entrypoint_module",
    "sast_cluster",
    "sink_family",
    "variant_expansion",
)

_MAX_SEMANTIC_CACHE_FILE_BYTES = 512 * 1024


def _resolve_slice_semantic_cache_path() -> tuple[Path | None, bool]:
    """Return ``(db_path_or_none, enabled)`` honoring env flag and pytest isolation."""
    if os.getenv("SHADOWLENS_SLICE_SEMANTIC_CACHE", "1") == "0":
        return None, False
    explicit_path = os.getenv("SHADOWLENS_SLICE_CACHE_PATH", "").strip()
    if explicit_path:
        return Path(explicit_path), True
    explicit_dir = os.getenv("SHADOWLENS_SLICE_CACHE_DIR", "").strip()
    if explicit_dir:
        return Path(explicit_dir) / "slice_semantic_cache.sqlite3", True
    if "PYTEST_CURRENT_TEST" in os.environ:
        return None, False
    return None, True


def _extract_model_id(gateway: Any) -> str:
    if gateway is None or not callable(getattr(gateway, "for_role", None)):
        return ""
    try:
        llm = gateway.for_role(ModelRole.HUNTER)
    except Exception:
        return ""
    cfg = getattr(llm, "config", None) or getattr(llm, "_config", None)
    return str(getattr(cfg, "model", "") or getattr(cfg, "llm_model", "") or "").strip()


class _HunterHostMixin:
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
        steering_directives: list[str]
        checkpoint_lock: asyncio.Lock
        _last_checkpoint_board: dict[str, Any] | None
        _checkpoint_warning_count: int
        agent_checkpoints: dict[str, dict[str, Any]]
        slice_checkpoints: dict[str, dict[str, Any]]
        finding_checkpoints: dict[tuple[str, str], dict[str, Any]]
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
        nodes: dict[str, AgentTreeNodeRecord]
        phase: Phase
        status: str
        warnings: list[str]
        repo_stats: dict[str, Any]
        in_scope_files: set[str] | None
        recon_model: dict[str, Any] | None
        sandbox: Any
        _owns_sandbox: bool
        custom_rules: Any
        taint_backend: Any
        taint_ready: bool
        budget_limited: bool
        partial: bool
        coverage_ledger: Any
        call_supergraph: CallSupergraph | None
        _diff_scope: DiffScope | None
        call_chains: list[TracedCallChain]
        compositional_summaries: dict[str, Any]
        _hybrid_joern_flows_by_slice: dict[str, list[dict[str, Any]]]
        _hybrid_joern_flows: list[dict[str, Any]]
        tool_memo: ToolResultMemo
        shared_context_prefix: str
        _streaming_critic_locks: dict[str, asyncio.Lock]
        _streaming_active: bool
        _ensemble_state: dict[str, Any]
        _kv_cache_tracker: Any
        _slice_tier_by_id: dict[str, str]
        board: AuditBlackboard
        slices: list[AuditSlice]
        index: CodeIndex
        intelligence: CodeIntelligenceService
        _slice_semantic_cache: Any
        _baseline_findings_by_slice: Mapping[str, Any] | None

        async def _warn(self, text: str) -> None: ...

        async def _event(self, kind: str, message: str, **payload: Any) -> None: ...

        async def _sync(self, snapshot: dict[str, Any] | None = None) -> None: ...

        def _localize_prompt(self, prompt: str, *, include_template: bool = True) -> str: ...

        def _prompt_template_meta(self) -> dict[str, str | None] | None: ...

        def _norm_rel_path(self, value: str | None) -> str: ...

        def _taint_engine_skipped(self) -> bool: ...

        def _apply_architecture_plan_artifacts(self, artifact: dict[str, Any]) -> None: ...

        async def _save_orchestrator_checkpoint(self, kind: str, name: str) -> None: ...

        async def _save_slice_state(self, slice_: AuditSlice) -> None: ...

        async def _try_reuse_slice_from_memory(self, slice_: AuditSlice) -> bool: ...

        async def _record_slice_to_memory(self, slice_: AuditSlice) -> None: ...

        async def _review_critic_batch(
            self,
            findings: list[dict[str, Any]],
            *,
            candidate_tests: dict[str, list[str]] | None = None,
        ) -> list[dict[str, Any]]: ...

        async def _review_one(
            self,
            finding: dict[str, Any],
            *,
            verify: bool,
            candidate_tests: dict[str, list[str]] | None = None,
        ) -> dict[str, Any] | None: ...

        async def _apply_low_info_static_fast_path(
            self, finding_id: str
        ) -> CandidateFinding | None: ...

        async def _ensure_verification_sandbox(self) -> None: ...

        async def _release_owned_sandbox(self) -> None: ...

        async def _stop_shared_live_app(self) -> None: ...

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

        async def _build_hunter_task(
            self,
            snapshot: dict[str, Any],
            slice_: AuditSlice,
            *,
            board_override: AuditBlackboard | None = None,
            perspective_hint: str | None = None,
        ) -> tuple[dict[str, Any], int, int]: ...

        def _resolve_hunter_prompt(self, slice_type: str, base_prompt: str) -> ResolvedPrompt: ...

        def _match_hybrid_joern_flows_for_slice(
            self, slice_: AuditSlice
        ) -> list[dict[str, Any]]: ...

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

        async def _init_slice_semantic_cache(self) -> tuple[Any | None, bool, bool]: ...

        def _record_slice_semantic_cache_stats(
            self,
            cache: Any | None,
            *,
            enabled: bool,
        ) -> dict[str, Any]: ...

        def _build_slice_semantic_key(
            self,
            slice_: AuditSlice,
            snapshot: Mapping[str, Any],
            *,
            model_id: str,
            prompt_digest: str,
        ) -> str | None: ...

        async def _try_reuse_slice_from_semantic_cache(
            self,
            cache: Any,
            cache_key: str,
            slice_: AuditSlice,
        ) -> bool: ...

        async def _store_slice_to_semantic_cache(
            self,
            cache: Any,
            cache_key: str,
            slice_: AuditSlice,
        ) -> None: ...


__all__ = [
    "_DEFAULT_RUN_HYBRID_JOERN_ENRICHMENT",
    "_FULL_SLICE_INTERVAL",
    "_MAX_SEMANTIC_CACHE_FILE_BYTES",
    "_STANDARD_EXTERNAL_HUNTER_ROLES",
    "_HunterHostMixin",
    "_extract_model_id",
    "_resolve_slice_semantic_cache_path",
]
