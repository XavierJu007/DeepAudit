"""Decomposed Nornelle full-duplex stream hub and ASGI transport package."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.nornelle_stream_hub"


def _nsh_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the facade module so monkeypatches propagate without cycles."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_nsh_attr"]
