"""Decomposed audit_engine persistence package for ShadowLens v32."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

_FACADE_MODULE = "app.services.audit_engine.persistence"

_T = TypeVar("_T")


def _ps_attr(name: str, default: _T) -> _T:  # noqa: UP047
    """Resolve *name* via the ``persistence`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        # Facade attributes mirror (or monkeypatch) the same-named default.
        return cast(_T, getattr(facade, name))
    return default


__all__ = ["_ps_attr"]
