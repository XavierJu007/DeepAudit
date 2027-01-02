"""Decomposed offline-first Reachable SCA service subpackage."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.reachable_sca"


def _rss_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate without cycles."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_FACADE_MODULE", "_rss_attr"]
