"""Decomposed deterministic cross-finding Attack-Chain Composer package."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.attack_chain_composer"


def _ac_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_FACADE_MODULE", "_ac_attr"]
