"""Decomposed SSRF-safe outbound alert channels and automation metadata subpackage."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.outbound_notify"


def _on_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate without cycles."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_FACADE_MODULE", "_on_attr"]
