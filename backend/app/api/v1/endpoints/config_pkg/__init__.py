"""Decomposed user configuration FastAPI endpoint package."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.api.v1.endpoints.config"


def _cfg_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_cfg_attr"]
