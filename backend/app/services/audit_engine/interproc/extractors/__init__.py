"""Decomposed AST extractor and intra-procedural flow walker package."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

_INTERPROC_FACADE = "app.services.audit_engine.interproc_taint"
_EXTRACTOR_FACADE = "app.services.audit_engine.interproc.ast_extractors"
_T = TypeVar("_T")


def _ex_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* via facade modules so monkeypatches propagate."""
    for mod_name in (_INTERPROC_FACADE, _EXTRACTOR_FACADE):
        facade = sys.modules.get(mod_name)
        if facade is not None and hasattr(facade, name):
            val = getattr(facade, name)
            if val is not default:
                return cast(_T, val)
    return default


__all__ = ["_ex_attr"]
