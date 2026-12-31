"""Decomposed audit_engine persistence package for ShadowLens v32."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.persistence"


def _ps_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``persistence`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_ps_attr"]
