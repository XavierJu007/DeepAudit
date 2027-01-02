"""Decomposed live-verification stage package for ShadowLens v33.0."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.agents.stages.live_verify_stage"


def _lv_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``live_verify_stage`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_lv_attr"]
