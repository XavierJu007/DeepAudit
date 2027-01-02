"""Decomposed concrete sandbox and structural sanitizer bypass prover package."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

_FACADE_MODULE = "app.services.audit_engine.sanitizer_bypass_prover"

_T = TypeVar("_T")


def _sbp_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return cast(_T, getattr(facade, name))
    return default


__all__ = ["_sbp_attr"]
