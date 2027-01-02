"""Decomposed live HTTP app detection, shared session, and PoC evidence package."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.verifier_live_session"


def _vls_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``verifier_live_session`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_vls_attr"]
