"""Decomposed grounded interactive Audit Copilot service package."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULES = (
    "app.services.audit_engine.copilot_service",
    "backend.app.services.audit_engine.copilot_service",
)


def _copilot_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate."""
    for mod_name in _FACADE_MODULES:
        facade = sys.modules.get(mod_name)
        if facade is not None and hasattr(facade, name):
            val = getattr(facade, name)
            if val is not default:
                return val
    return default


__all__ = ["_copilot_attr"]
