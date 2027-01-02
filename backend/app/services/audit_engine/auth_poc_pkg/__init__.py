"""Decomposed Tier A++ authentication bootstrap detection and PoC synthesis package."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.auth_poc_harness"


def _auth_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so test monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_auth_attr"]
