"""Decomposed offline compiled artifact and container layer auditor package."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULES = (
    "app.services.audit_engine.artifact_auditor",
    "backend.app.services.audit_engine.artifact_auditor",
)


def _aa_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate."""
    for mod_name in _FACADE_MODULES:
        facade = sys.modules.get(mod_name)
        if facade is not None and hasattr(facade, name):
            val = getattr(facade, name)
            if val is not default:
                return val
    return default


__all__ = ["_aa_attr"]
