"""Decomposed seed extraction, DB seeding, and HTTP auth bootstrap package."""

from __future__ import annotations

import sys
from typing import Any

_FACADE_MODULE = "app.services.audit_engine.live_authz.seed_extraction"
_PROBER_FACADE = "app.services.audit_engine.live_authz_prober"


def _se_attr(name: str, default: Any) -> Any:
    """Resolve *name* via facade modules so monkeypatches propagate."""
    for mod_name in (_FACADE_MODULE, _PROBER_FACADE):
        facade = sys.modules.get(mod_name)
        if facade is not None and hasattr(facade, name):
            val = getattr(facade, name)
            if val is not default:
                return val
    return default


__all__ = ["_se_attr"]
