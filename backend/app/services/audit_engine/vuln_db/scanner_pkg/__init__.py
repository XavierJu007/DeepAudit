"""Decomposed deterministic offline code pattern and dependency CVE scanner package."""

from __future__ import annotations

from .code_scanner import scan_code_with_offline_db as scan_code_with_offline_db
from .common import _scan_attr as _scan_attr
from .dependency_scanner import scan_dependencies_offline as scan_dependencies_offline
from .versions import compare_versions as compare_versions
from .versions import is_version_affected as is_version_affected

__all__ = [
    "_scan_attr",
    "compare_versions",
    "is_version_affected",
    "scan_code_with_offline_db",
    "scan_dependencies_offline",
]
