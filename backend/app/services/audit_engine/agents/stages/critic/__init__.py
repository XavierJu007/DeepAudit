"""Decomposed critic stage package for ShadowLens v33.0."""

from __future__ import annotations

import sys
from typing import TypeVar, cast

from .. import _orch_attr

_FACADE_MODULE = "app.services.audit_engine.agents.stages.critic_stage"

_T = TypeVar("_T")


def _cs_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* via the ``critic_stage`` facade so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        return cast(_T, getattr(facade, name))
    return default


def _resolve_critic_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11
    """Resolve *name* honoring monkeypatches on either ``critic_stage`` or ``orchestrator``."""
    facade_val = _cs_attr(name, default)
    if facade_val is not default:
        return facade_val
    return cast(_T, _orch_attr(name, default))


__all__ = ["_cs_attr", "_resolve_critic_attr"]
