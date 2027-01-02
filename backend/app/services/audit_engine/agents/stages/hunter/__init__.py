"""Decomposed hunter stage package for ShadowLens v33.0."""

from __future__ import annotations

import sys
from typing import Any

from .. import _orch_attr

_FACADE_MODULE = "app.services.audit_engine.agents.stages.hunter_stage"


def _hs_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``hunter_stage`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


def _resolve_stage_attr(name: str, default: Any) -> Any:
    """Resolve *name* honoring monkeypatches on either ``hunter_stage`` or ``orchestrator``."""
    facade_val = _hs_attr(name, default)
    if facade_val is not default:
        return facade_val
    return _orch_attr(name, default)


__all__ = ["_hs_attr", "_resolve_stage_attr"]
