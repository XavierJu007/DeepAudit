"""Typing-only host contract shared by decomposed memory/checkpoint stage mixins."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..contracts import _StageHostMixin


class _MemoryCheckpointHostMixin(_StageHostMixin):
    """Typing-only host contract satisfied by ``MemoryCheckpointMixin`` and ``AuditOrchestrator``."""

    if TYPE_CHECKING:

        def _refresh_stage_telemetry(self, snapshot: dict[str, Any] | None = None) -> None: ...

        def _sync_phase0_ux_stats(self) -> None: ...


__all__ = ["_MemoryCheckpointHostMixin"]
