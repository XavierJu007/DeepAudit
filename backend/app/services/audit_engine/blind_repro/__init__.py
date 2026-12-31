"""Zero-source blind live reproduction package for ShadowLens."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.blind_reproducer"


def _br_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``blind_reproducer`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_br_attr"]
