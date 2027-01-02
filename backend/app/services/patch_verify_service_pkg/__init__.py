"""Decomposed patch verification service subpackage for ShadowLens v33."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

_FACADE_MODULE = "app.services.patch_verification_service"

_T = TypeVar("_T")


def _pvs_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* via the facade module so monkeypatches propagate without cycles."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return cast(_T, getattr(facade, name))
    return default


__all__ = ["_pvs_attr"]
