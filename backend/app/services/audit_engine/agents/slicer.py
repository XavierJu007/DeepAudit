"""Deterministic work allocation over the complete Layer A index and scanner inventory.

Thin backward-compatible facade over ``agents/slicer_pkg/``.
"""

from __future__ import annotations

import re as re
from collections import defaultdict as defaultdict
from collections import deque as deque
from collections.abc import Callable as Callable
from collections.abc import Collection as Collection
from collections.abc import Iterable as Iterable
from collections.abc import Iterator as Iterator
from collections.abc import Mapping as Mapping
from pathlib import PurePosixPath as PurePosixPath
from posixpath import commonpath as commonpath
from sys import maxsize as maxsize
from typing import Any as Any
from typing import Literal as Literal
from uuid import NAMESPACE_URL as NAMESPACE_URL
from uuid import uuid5 as uuid5

from ..audit_domain import domain_includes as domain_includes
from ..audit_domain import normalize_audit_domain as normalize_audit_domain
from ..blackboard import AuditSlice as AuditSlice
from ..blackboard import SastSignal as SastSignal
from ..intelligence import CodeIndex as CodeIndex
from ..intelligence._detection import TEST_PATH as TEST_PATH
from ..intelligence.languages import LANGUAGE_BY_SUFFIX as LANGUAGE_BY_SUFFIX
from ..intelligence.search import workspace_path as workspace_path
from ..scale_scheduler import compute_dynamic_slice_caps as compute_dynamic_slice_caps
from .slicer_pkg import _sl_attr as _sl_attr
from .slicer_pkg.coalescing import _coalesce as _coalesce
from .slicer_pkg.coalescing import _merge as _merge
from .slicer_pkg.constants import (
    _ALLOWED_SLICE_TYPES as _ALLOWED_SLICE_TYPES,
)
from .slicer_pkg.constants import (
    _CAMEL_SPLIT_RE as _CAMEL_SPLIT_RE,
)
from .slicer_pkg.constants import (
    _FAMILIES as _FAMILIES,
)
from .slicer_pkg.constants import (
    _FULLSTACK_KIND_TO_SLICE_TYPE as _FULLSTACK_KIND_TO_SLICE_TYPE,
)
from .slicer_pkg.constants import (
    _HOTSPOT_P0_THRESHOLD as _HOTSPOT_P0_THRESHOLD,
)
from .slicer_pkg.constants import (
    _MAX_HOTSPOT_P0_PER_DOMAIN as _MAX_HOTSPOT_P0_PER_DOMAIN,
)
from .slicer_pkg.constants import (
    _TEMPLATE_SUFFIXES as _TEMPLATE_SUFFIXES,
)
from .slicer_pkg.constants import (
    _UTILITY_DEMO_DIRS as _UTILITY_DEMO_DIRS,
)
from .slicer_pkg.constants import FILES_PER_SLICE as FILES_PER_SLICE
from .slicer_pkg.constants import MAX_BUSINESS_LOGIC_SLICES as MAX_BUSINESS_LOGIC_SLICES
from .slicer_pkg.constants import MAX_CALL_CHAIN_SLICES as MAX_CALL_CHAIN_SLICES
from .slicer_pkg.constants import MAX_FULLSTACK_SLICES as MAX_FULLSTACK_SLICES
from .slicer_pkg.constants import MAX_SECOND_ORDER_SLICES as MAX_SECOND_ORDER_SLICES
from .slicer_pkg.constants import MAX_SIGNALS_PER_SLICE as MAX_SIGNALS_PER_SLICE
from .slicer_pkg.constants import (
    MAX_UTILITY_DEMO_SLICES_STANDARD as MAX_UTILITY_DEMO_SLICES_STANDARD,
)
from .slicer_pkg.constants import MAX_VARIANT_SLICES as MAX_VARIANT_SLICES
from .slicer_pkg.constants import QUICK_FILES_PER_SLICE as QUICK_FILES_PER_SLICE
from .slicer_pkg.constants import SlicePriority as SlicePriority
from .slicer_pkg.constants import SliceType as SliceType
from .slicer_pkg.helpers import _boost_rank as _boost_rank
from .slicer_pkg.helpers import _chain_title_suffix as _chain_title_suffix
from .slicer_pkg.helpers import _chunks as _chunks
from .slicer_pkg.helpers import _disambiguate_slice_titles as _disambiguate_slice_titles
from .slicer_pkg.helpers import _domain_slice_label as _domain_slice_label
from .slicer_pkg.helpers import _is_utility_or_demo_path as _is_utility_or_demo_path
from .slicer_pkg.helpers import _key as _key
from .slicer_pkg.helpers import _module as _module
from .slicer_pkg.helpers import _small as _small
from .slicer_pkg.helpers import _split_by_stack as _split_by_stack
from .slicer_pkg.planner import RiskWeightedSlicer as RiskWeightedSlicer
from .slicer_pkg.priorities import _add_hotspot_priorities as _add_hotspot_priorities
from .slicer_pkg.priorities import _recon_priorities as _recon_priorities

__all__ = [
    "Any",
    "AuditSlice",
    "Callable",
    "CodeIndex",
    "Collection",
    "FILES_PER_SLICE",
    "Iterable",
    "Iterator",
    "LANGUAGE_BY_SUFFIX",
    "Literal",
    "MAX_BUSINESS_LOGIC_SLICES",
    "MAX_CALL_CHAIN_SLICES",
    "MAX_FULLSTACK_SLICES",
    "MAX_SECOND_ORDER_SLICES",
    "MAX_SIGNALS_PER_SLICE",
    "MAX_UTILITY_DEMO_SLICES_STANDARD",
    "MAX_VARIANT_SLICES",
    "Mapping",
    "NAMESPACE_URL",
    "PurePosixPath",
    "QUICK_FILES_PER_SLICE",
    "RiskWeightedSlicer",
    "SastSignal",
    "SlicePriority",
    "SliceType",
    "TEST_PATH",
    "_ALLOWED_SLICE_TYPES",
    "_CAMEL_SPLIT_RE",
    "_FAMILIES",
    "_FULLSTACK_KIND_TO_SLICE_TYPE",
    "_HOTSPOT_P0_THRESHOLD",
    "_MAX_HOTSPOT_P0_PER_DOMAIN",
    "_TEMPLATE_SUFFIXES",
    "_UTILITY_DEMO_DIRS",
    "_add_hotspot_priorities",
    "_boost_rank",
    "_chain_title_suffix",
    "_chunks",
    "_coalesce",
    "_disambiguate_slice_titles",
    "_domain_slice_label",
    "_is_utility_or_demo_path",
    "_key",
    "_merge",
    "_module",
    "_recon_priorities",
    "_sl_attr",
    "_small",
    "_split_by_stack",
    "commonpath",
    "compute_dynamic_slice_caps",
    "defaultdict",
    "deque",
    "domain_includes",
    "maxsize",
    "normalize_audit_domain",
    "re",
    "uuid5",
    "workspace_path",
]
