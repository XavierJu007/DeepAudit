"""Shared constants, slice types, and pattern tables for deterministic slicing."""

from __future__ import annotations

import re
from typing import Literal

FILES_PER_SLICE = 10
QUICK_FILES_PER_SLICE = 6
MAX_SIGNALS_PER_SLICE = 30
MAX_VARIANT_SLICES = 8
MAX_CALL_CHAIN_SLICES = 20
MAX_SECOND_ORDER_SLICES = 20
MAX_BUSINESS_LOGIC_SLICES = 20
MAX_FULLSTACK_SLICES = 20
MAX_UTILITY_DEMO_SLICES_STANDARD = 2

SliceType = Literal[
    "sast_cluster",
    "entrypoint_module",
    "sink_family",
    "variant_expansion",
    "call_chain",
    "second_order",
    "business_logic",
]
SlicePriority = Literal["P0", "P1", "P2"]

_ALLOWED_SLICE_TYPES: dict[str, SliceType] = {
    "sast_cluster": "sast_cluster",
    "entrypoint_module": "entrypoint_module",
    "sink_family": "sink_family",
    "variant_expansion": "variant_expansion",
    "call_chain": "call_chain",
    "second_order": "second_order",
    "business_logic": "business_logic",
}
_FULLSTACK_KIND_TO_SLICE_TYPE: dict[str, SliceType] = {
    "frontend_only_authz_gap": "business_logic",
    "stored_dom_xss_candidate": "second_order",
}
_UTILITY_DEMO_DIRS = frozenset(
    {"demo", "demos", "example", "examples", "sample", "samples", "util", "utils"}
)
_TEMPLATE_SUFFIXES = frozenset({".jinja", ".jinja2", ".j2"})
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[^a-zA-Z0-9]+")
_FAMILIES = {
    "sql": "sql",
    "exec": "exec",
    "deser": "deser",
    "file": "file",
    "upload": "file",
    "ssrf": "ssrf",
    "network": "ssrf",
    "auth": "auth",
    "memory": "memory",
    "parser": "parser",
}

_HOTSPOT_P0_THRESHOLD = 60.0
_MAX_HOTSPOT_P0_PER_DOMAIN = 10
