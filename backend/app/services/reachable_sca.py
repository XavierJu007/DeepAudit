"""Offline-first reachable Software Composition Analysis (SCA).

Implementation lives in ``reachable_sca_service_pkg/``; this module is a thin
backward-compatible facade re-exporting public APIs, internal helpers, and
monkeypatchable collaborator bindings.
"""

from __future__ import annotations

import ast
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

# isort: split
from app.services.audit_engine.reachable_sca import (
    _SKIP_DIRS,
    _is_test_path,
    _normalize_pkg,
)
from app.services.audit_engine.vuln_db.scanner import is_version_affected
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore
from app.utils.redaction import redact_secrets

from .reachable_sca_service_pkg import _rss_attr
from .reachable_sca_service_pkg.analyzer import (
    _evaluate_reachability,
    _module_matches_import_name,
    _query_online_osv,
    analyze_reachable_sca,
)
from .reachable_sca_service_pkg.constants_and_models import (
    _GO_EXTS,
    _GO_IMPORT_BLOCK_START_RE,
    _GO_IMPORT_ENTRY_RE,
    _GO_IMPORT_SINGLE_RE,
    _JAVA_EXTS,
    _JAVA_IMPORT_RE,
    _JS_EXTS,
    _JS_IMPORT_FROM_RE,
    _JS_REQUIRE_ASSIGN_RE,
    _JS_REQUIRE_BARE_RE,
    _JS_SIDE_EFFECT_IMPORT_RE,
    _MAX_SNIPPET_CHARS,
    _MAX_SOURCE_BYTES,
    _OSV_ECOSYSTEM_MAP,
    _OSV_QUERYBATCH_URL,
    _OSV_TIMEOUT_SECONDS,
    _PY_EXTS,
    _REACHABILITY_RANK,
    _SEVERITY_RANK,
    _SOURCE_EXTS,
    ReachabilityRule,
    _FileImportRecord,
    _infer_import_names,
    _trim_snippet,
    logger,
    parse_affected_spec,
)
from .reachable_sca_service_pkg.curated_rules import CURATED_CVE_RULES
from .reachable_sca_service_pkg.source_scanner import (
    _default_go_alias,
    _extract_go_facts,
    _extract_java_facts,
    _extract_js_facts,
    _extract_python_facts,
    _resolve_python_call_root,
    _scan_source_imports,
)

__all__ = [
    "Any",
    "CURATED_CVE_RULES",
    "OfflineVulnDbStore",
    "Path",
    "ReachabilityRule",
    "_FileImportRecord",
    "_GO_EXTS",
    "_GO_IMPORT_BLOCK_START_RE",
    "_GO_IMPORT_ENTRY_RE",
    "_GO_IMPORT_SINGLE_RE",
    "_JAVA_EXTS",
    "_JAVA_IMPORT_RE",
    "_JS_EXTS",
    "_JS_IMPORT_FROM_RE",
    "_JS_REQUIRE_ASSIGN_RE",
    "_JS_REQUIRE_BARE_RE",
    "_JS_SIDE_EFFECT_IMPORT_RE",
    "_MAX_SNIPPET_CHARS",
    "_MAX_SOURCE_BYTES",
    "_OSV_ECOSYSTEM_MAP",
    "_OSV_QUERYBATCH_URL",
    "_OSV_TIMEOUT_SECONDS",
    "_PY_EXTS",
    "_REACHABILITY_RANK",
    "_SEVERITY_RANK",
    "_SKIP_DIRS",
    "_SOURCE_EXTS",
    "_default_go_alias",
    "_evaluate_reachability",
    "_extract_go_facts",
    "_extract_java_facts",
    "_extract_js_facts",
    "_extract_python_facts",
    "_infer_import_names",
    "_is_test_path",
    "_module_matches_import_name",
    "_normalize_pkg",
    "_query_online_osv",
    "_resolve_python_call_root",
    "_rss_attr",
    "_scan_source_imports",
    "_trim_snippet",
    "analyze_reachable_sca",
    "ast",
    "dataclass",
    "httpx",
    "is_version_affected",
    "logger",
    "logging",
    "os",
    "parse_affected_spec",
    "re",
    "redact_secrets",
]
