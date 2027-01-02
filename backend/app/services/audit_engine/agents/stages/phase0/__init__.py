"""Decomposed Phase 0 reconnaissance and slice-planning stage package."""

from __future__ import annotations

import sys
from typing import Any

from .. import _orch_attr

_FACADE_MODULE = "app.services.audit_engine.agents.stages.phase0_recon"


def _p0_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``phase0_recon`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


def _resolve_phase0_attr(name: str, default: Any) -> Any:
    """Resolve *name* honoring monkeypatches on either ``phase0_recon`` or ``orchestrator``."""
    facade_val = _p0_attr(name, default)
    if facade_val is not default:
        return facade_val
    return _orch_attr(name, default)


__all__ = ["_p0_attr", "_resolve_phase0_attr"]
