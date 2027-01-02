"""Decomposed deterministic whitebox engine package for Nornelle live integration."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.nornelle_whitebox"


def _wb_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate without import cycles."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_wb_attr"]
