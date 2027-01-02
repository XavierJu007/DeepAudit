"""Constants, locks, and default paths for the offline vulnerability DB store."""

from __future__ import annotations

import logging
import os
import re
import threading
from pathlib import Path

from ..schemas import SeverityLevel

logger = logging.getLogger("app.services.audit_engine.vuln_db.store")

DEFAULT_BUILTIN_DIR = Path(__file__).resolve().parents[4] / "data" / "vuln_db"
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_ZIP_ENTRIES = 10_000
MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 128 * 1024 * 1024
MAX_ZIP_RATIO = 200
_MIN_RATIO_CHECK_BYTES = 4096

_BUNDLE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_SEVERITY_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_ECOSYSTEM_CANONICAL: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "golang": "Go",
    "maven": "Maven",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "rust": "crates.io",
    "packagist": "Packagist",
    "rubygems": "RubyGems",
    "ruby": "RubyGems",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "dotnet": "NuGet",
}
_VALID_SEVERITIES = frozenset(_SEVERITY_RANK)
_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "moderate": "medium",
    "important": "high",
}
_BUNDLE_LOCK = threading.RLock()


def default_vuln_db_dir() -> Path:
    """Return user-imported offline vulnerability bundle directory without hardcoded usernames."""
    configured = os.environ.get("SHADOWLENS_VULN_DB_DIR", "").strip()
    if configured:
        return Path(configured)
    return Path.home() / ".cache" / "shadowlens" / "vuln-db"
