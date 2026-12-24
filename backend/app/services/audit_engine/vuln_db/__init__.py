"""Offline vulnerability knowledge base (code patterns, CVE/OSV advisories, scanners)."""

from .scanner import (
    compare_versions,
    is_version_affected,
    scan_code_with_offline_db,
    scan_dependencies_offline,
)
from .schemas import (
    AffectedRange,
    CodePatternRecord,
    CveAdvisoryRecord,
    VulnBundleManifest,
)
from .store import (
    DEFAULT_BUILTIN_DIR,
    OfflineVulnDbStore,
    default_vuln_db_dir,
)

__all__ = [
    "DEFAULT_BUILTIN_DIR",
    "AffectedRange",
    "CodePatternRecord",
    "CveAdvisoryRecord",
    "OfflineVulnDbStore",
    "VulnBundleManifest",
    "compare_versions",
    "default_vuln_db_dir",
    "is_version_affected",
    "scan_code_with_offline_db",
    "scan_dependencies_offline",
]
