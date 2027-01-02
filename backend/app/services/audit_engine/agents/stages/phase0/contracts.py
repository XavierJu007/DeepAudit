"""Typing-only host contract shared by decomposed Phase 0 stage mixins."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from ..contracts import _StageHostMixin

if TYPE_CHECKING:
    from ....intelligence.backends import TaintBackendResult
    from ....phase0_scheduler import Phase0BatchResult


class _Phase0HostMixin(_StageHostMixin):
    """Typing-only host contract satisfied by ``Phase0ReconMixin`` and ``AuditOrchestrator``."""

    if TYPE_CHECKING:

        async def _run_wave14b_analyzers(
            self,
            raw_route_matrix: dict[str, Any] | None = None,
            *,
            phase0_result: Phase0BatchResult | None = None,
        ) -> None: ...

        async def _run_artifact_audit(self) -> None: ...

        async def _run_interproc_taint_analysis(self) -> None: ...

        async def _seed_offline_signals(self, builtin_sinks: Sequence[dict[str, Any]]) -> int: ...

        async def _refresh_call_chains_and_summaries(
            self, *, allow_llm_summaries: bool = True
        ) -> None: ...

        async def _summarize_ambiguous_symbol(
            self, idx: int, rec: Any
        ) -> dict[str, Any] | None: ...

        async def _baseline_scans(self, languages: list[str]) -> None: ...

        async def _prepare_taint(self, languages: list[str]) -> None: ...

        async def _ingest_taint(
            self, result: TaintBackendResult, *, custom: bool = False
        ) -> None: ...

        async def _plan_slices(self, snapshot: dict[str, Any]) -> None: ...

        async def _restore_resume_slices(self, snapshot: dict[str, Any]) -> None: ...


__all__ = ["_Phase0HostMixin"]
