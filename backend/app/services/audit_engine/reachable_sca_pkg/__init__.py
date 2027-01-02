"""Cohesive subpackage implementing deterministic Reachable SCA classification."""

from __future__ import annotations

from .constants_and_models import (
    _MAX_MANIFEST_BYTES as _MAX_MANIFEST_BYTES,
)
from .constants_and_models import (
    _MAX_SOURCE_FILES as _MAX_SOURCE_FILES,
)
from .constants_and_models import (
    _SKIP_DIRS as _SKIP_DIRS,
)
from .constants_and_models import (
    _is_test_path as _is_test_path,
)
from .constants_and_models import (
    _normalize_pkg as _normalize_pkg,
)
from .cve_classifier import classify_cve_reachability as classify_cve_reachability
from .gadget_analyzer import analyze_gadget_reachability as analyze_gadget_reachability

__all__ = [
    "_MAX_MANIFEST_BYTES",
    "_MAX_SOURCE_FILES",
    "_SKIP_DIRS",
    "_is_test_path",
    "_normalize_pkg",
    "analyze_gadget_reachability",
    "classify_cve_reachability",
]
