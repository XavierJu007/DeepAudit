"""Decomposed cross-service RPC, MQ, and container/K8s bridge package."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

_FACADE_MODULE = (
    f"{__package__.rsplit('.', 1)[0]}.cross_service_bridges"
    if __package__ and "." in __package__
    else "app.services.audit_engine.call_chain_bridges.cross_service_bridges"
)
_T = TypeVar("_T")


def _csb_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return cast(_T, getattr(facade, name))
    return default


__all__ = ["_csb_attr"]
