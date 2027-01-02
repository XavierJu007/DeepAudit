"""Decomposed interactive researcher workbench endpoint modules."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.api.v1.endpoints.research_workbench"


def _rw_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate without cycles."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_rw_attr"]
