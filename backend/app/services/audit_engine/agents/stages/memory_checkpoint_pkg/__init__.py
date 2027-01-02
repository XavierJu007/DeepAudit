"""Decomposed memory & checkpoint stage package."""

from __future__ import annotations

import sys
from typing import Any

from .. import _orch_attr

_FACADE_MODULE = "app.services.audit_engine.agents.stages.memory_checkpoint"


def _mc_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``memory_checkpoint`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


def _resolve_mc_attr(name: str, default: Any) -> Any:
    """Resolve *name* honoring monkeypatches on either ``memory_checkpoint`` or ``orchestrator``."""
    facade_val = _mc_attr(name, default)
    if facade_val is not default:
        return facade_val
    return _orch_attr(name, default)


__all__ = ["_mc_attr", "_resolve_mc_attr"]
