"""Decomposed intra-procedural multi-language Tree-sitter taint analysis package."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

_FACADE_MODULE = "app.services.audit_engine.taint_flow_multilang"
_T = TypeVar("_T")


def _tm_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11 (PEP 695 requires 3.12+)
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return cast(_T, getattr(facade, name))
    return default


__all__ = ["_tm_attr"]
