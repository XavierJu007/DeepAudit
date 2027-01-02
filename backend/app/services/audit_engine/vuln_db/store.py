"""Offline vulnerability DB store: built-in YAML/JSON, OSV bundles, and optional pack overlay.

Thin backward-compatible facade over ``app.services.audit_engine.vuln_db.store_pkg``.
"""

from __future__ import annotations

import hashlib as hashlib
import io as io
import json as json
import logging as logging
import os as os
import re as re
import shutil as shutil
import stat as stat
import tempfile as tempfile
import threading as threading
import uuid as uuid
import zipfile as zipfile
from datetime import UTC as UTC
from datetime import datetime as datetime
from pathlib import Path as Path
from typing import Any as Any

import yaml as yaml
from pydantic import ValidationError as ValidationError

from app.services.audit_engine.extensions.pack_loader import (
    ExternalPack as ExternalPack,
)
from app.services.audit_engine.extensions.pack_loader import (
    load_external_pack as load_external_pack,
)

from .schemas import (
    AffectedRange as AffectedRange,
)
from .schemas import (
    CodePatternRecord as CodePatternRecord,
)
from .schemas import (
    CveAdvisoryRecord as CveAdvisoryRecord,
)
from .schemas import (
    RecordSource as RecordSource,
)
from .schemas import (
    SeverityLevel as SeverityLevel,
)
from .store_pkg import _store_attr as _store_attr
from .store_pkg.bundle_io import (
    _parse_bundle_payload as _parse_bundle_payload,
)
from .store_pkg.bundle_io import (
    _safe_bundle_filename as _safe_bundle_filename,
)
from .store_pkg.bundle_io import (
    _validate_zip_member_name as _validate_zip_member_name,
)
from .store_pkg.constants import (
    _BUNDLE_ID_RE as _BUNDLE_ID_RE,
)
from .store_pkg.constants import (
    _BUNDLE_LOCK as _BUNDLE_LOCK,
)
from .store_pkg.constants import (
    _ECOSYSTEM_CANONICAL as _ECOSYSTEM_CANONICAL,
)
from .store_pkg.constants import (
    _MIN_RATIO_CHECK_BYTES as _MIN_RATIO_CHECK_BYTES,
)
from .store_pkg.constants import (
    _SEVERITY_MAP as _SEVERITY_MAP,
)
from .store_pkg.constants import (
    _SEVERITY_RANK as _SEVERITY_RANK,
)
from .store_pkg.constants import (
    _VALID_SEVERITIES as _VALID_SEVERITIES,
)
from .store_pkg.constants import (
    DEFAULT_BUILTIN_DIR as DEFAULT_BUILTIN_DIR,
)
from .store_pkg.constants import (
    MAX_BUNDLE_BYTES as MAX_BUNDLE_BYTES,
)
from .store_pkg.constants import (
    MAX_ZIP_ENTRIES as MAX_ZIP_ENTRIES,
)
from .store_pkg.constants import (
    MAX_ZIP_ENTRY_BYTES as MAX_ZIP_ENTRY_BYTES,
)
from .store_pkg.constants import (
    MAX_ZIP_RATIO as MAX_ZIP_RATIO,
)
from .store_pkg.constants import (
    MAX_ZIP_TOTAL_BYTES as MAX_ZIP_TOTAL_BYTES,
)
from .store_pkg.constants import (
    default_vuln_db_dir as default_vuln_db_dir,
)
from .store_pkg.constants import (
    logger as logger,
)
from .store_pkg.knowledge_cards import _V26_KNOWLEDGE_CARDS as _V26_KNOWLEDGE_CARDS
from .store_pkg.normalizer import (
    _canonical_ecosystem as _canonical_ecosystem,
)
from .store_pkg.normalizer import (
    _extract_cvss as _extract_cvss,
)
from .store_pkg.normalizer import (
    _extract_cwe_ids as _extract_cwe_ids,
)
from .store_pkg.normalizer import (
    _extract_raw_advisories_from_json as _extract_raw_advisories_from_json,
)
from .store_pkg.normalizer import (
    _load_pattern_list as _load_pattern_list,
)
from .store_pkg.normalizer import (
    _normalize_severity as _normalize_severity,
)
from .store_pkg.normalizer import (
    _parse_osv_ranges as _parse_osv_ranges,
)
from .store_pkg.normalizer import (
    normalize_advisory_entry as normalize_advisory_entry,
)
from .store_pkg.offline_store import OfflineVulnDbStore as OfflineVulnDbStore

__all__ = [
    "DEFAULT_BUILTIN_DIR",
    "MAX_BUNDLE_BYTES",
    "MAX_ZIP_ENTRIES",
    "MAX_ZIP_ENTRY_BYTES",
    "MAX_ZIP_RATIO",
    "MAX_ZIP_TOTAL_BYTES",
    "OfflineVulnDbStore",
    "default_vuln_db_dir",
    "normalize_advisory_entry",
]
