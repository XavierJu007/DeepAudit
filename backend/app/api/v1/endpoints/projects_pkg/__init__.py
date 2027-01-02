"""Decomposed cohesive project endpoint handlers and schemas for ShadowLens."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.api.v1.endpoints.projects"


def _pj_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate without cycles."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_pj_attr"]
