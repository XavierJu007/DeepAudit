"""Cohesive subpackage for HTML report constants, i18n, mappings, extractors, and CSS/JS assets."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

from .. import _hr_attr

_FACADE_MODULE = "app.services.html_report.styles_and_scripts"

_T = TypeVar("_T")


def _ss_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* via the ``styles_and_scripts`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return cast(_T, getattr(facade, name))
    return default


def _resolve_asset_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* honoring monkeypatches on ``styles_and_scripts`` or ``html_report_generator``."""
    facade_val = _ss_attr(name, default)
    if facade_val is not default:
        return facade_val
    return cast(_T, _hr_attr(name, default))


__all__ = ["_resolve_asset_attr", "_ss_attr"]
