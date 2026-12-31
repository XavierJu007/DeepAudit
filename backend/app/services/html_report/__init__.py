"""Offline interactive HTML report package for ShadowLens v32."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.html_report_generator"


def _hr_attr(name: str, default: Any) -> Any:
    """Resolve *name* via the ``html_report_generator`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


__all__ = ["_hr_attr"]
