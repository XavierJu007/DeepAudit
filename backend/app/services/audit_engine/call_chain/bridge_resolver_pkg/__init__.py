"""Decomposed polymorphic, DI, middleware, event, and framework bridge resolution."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

_CALL_CHAIN_FACADE = "app.services.audit_engine.call_chain_engine"
_BRIDGE_FACADE = "app.services.audit_engine.call_chain.bridge_resolver"
_T = TypeVar("_T")


def _br_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* via facade modules so monkeypatches propagate."""
    for mod_name in (_CALL_CHAIN_FACADE, _BRIDGE_FACADE):
        facade = sys.modules.get(mod_name)
        if facade is not None and hasattr(facade, name):
            val = getattr(facade, name)
            if val is not default:
                return cast(_T, val)
    return default


__all__ = ["_br_attr"]
