"""Deterministic zero-Docker offline code pattern and dependency CVE scanners.

Thin backward-compatible facade over ``app.services.audit_engine.vuln_db.scanner_pkg``.
"""

from __future__ import annotations

import fnmatch as fnmatch
import json as json
import os as os
import re as re
import tomllib as tomllib
from collections.abc import Collection as Collection
from pathlib import Path as Path
from typing import Any as Any

import yaml as yaml

from .ast_rules import scan_file_with_ast_rules as scan_file_with_ast_rules
from .iac_secrets import redact_secret_text as redact_secret_text
from .scanner_pkg.code_scanner import (
    _COMPILED_PATTERNS_CACHE as _COMPILED_PATTERNS_CACHE,
)
from .scanner_pkg.code_scanner import (
    _FILE_URI_DENYLIST_META as _FILE_URI_DENYLIST_META,
)
from .scanner_pkg.code_scanner import (
    _FILE_URI_DENYLIST_RE as _FILE_URI_DENYLIST_RE,
)
from .scanner_pkg.code_scanner import (
    _FUNC_DEF_PREFIX_RE as _FUNC_DEF_PREFIX_RE,
)
from .scanner_pkg.code_scanner import (
    _HEADLESS_BROWSER_LANGS as _HEADLESS_BROWSER_LANGS,
)
from .scanner_pkg.code_scanner import (
    _HEADLESS_GUARD_LOOKBACK_LINES as _HEADLESS_GUARD_LOOKBACK_LINES,
)
from .scanner_pkg.code_scanner import (
    _HEADLESS_NAV_META as _HEADLESS_NAV_META,
)
from .scanner_pkg.code_scanner import (
    _HEADLESS_NAV_RE as _HEADLESS_NAV_RE,
)
from .scanner_pkg.code_scanner import (
    _HTML_OPEN_TAG_RE as _HTML_OPEN_TAG_RE,
)
from .scanner_pkg.code_scanner import (
    _MAX_COMPILED_CACHE_ENTRIES as _MAX_COMPILED_CACHE_ENTRIES,
)
from .scanner_pkg.code_scanner import (
    _SCHEME_ALLOWLIST_RE as _SCHEME_ALLOWLIST_RE,
)
from .scanner_pkg.code_scanner import (
    _STATIC_HTTP_ARG_RE as _STATIC_HTTP_ARG_RE,
)
from .scanner_pkg.code_scanner import (
    _TEMPLATE_LINE_PATTERNS as _TEMPLATE_LINE_PATTERNS,
)
from .scanner_pkg.code_scanner import (
    _TEMPLATE_UNQUOTED_ATTR_META as _TEMPLATE_UNQUOTED_ATTR_META,
)
from .scanner_pkg.code_scanner import (
    _UNQUOTED_JINJA_ATTR_RE as _UNQUOTED_JINJA_ATTR_RE,
)
from .scanner_pkg.code_scanner import (
    _get_compiled_patterns_by_lang as _get_compiled_patterns_by_lang,
)
from .scanner_pkg.code_scanner import (
    scan_code_with_offline_db as scan_code_with_offline_db,
)
from .scanner_pkg.common import (
    _MAX_CODE_FILE_BYTES as _MAX_CODE_FILE_BYTES,
)
from .scanner_pkg.common import (
    _MAX_MANIFEST_BYTES as _MAX_MANIFEST_BYTES,
)
from .scanner_pkg.common import (
    _MAX_SNIPPET_CHARS as _MAX_SNIPPET_CHARS,
)
from .scanner_pkg.common import (
    _SKIP_DIRS as _SKIP_DIRS,
)
from .scanner_pkg.common import (
    _scan_attr as _scan_attr,
)
from .scanner_pkg.dependency_scanner import (
    scan_dependencies_offline as scan_dependencies_offline,
)
from .scanner_pkg.manifest_parsers import (
    _GO_MOD_REQ_RE as _GO_MOD_REQ_RE,
)
from .scanner_pkg.manifest_parsers import (
    _MANIFEST_PARSERS as _MANIFEST_PARSERS,
)
from .scanner_pkg.manifest_parsers import (
    _MAVEN_PROP_RE as _MAVEN_PROP_RE,
)
from .scanner_pkg.manifest_parsers import (
    _PNPM_KEY_RE as _PNPM_KEY_RE,
)
from .scanner_pkg.manifest_parsers import (
    _REQ_PIN_RE as _REQ_PIN_RE,
)
from .scanner_pkg.manifest_parsers import (
    _YARN_HEADER_RE as _YARN_HEADER_RE,
)
from .scanner_pkg.manifest_parsers import (
    _YARN_VERSION_RE as _YARN_VERSION_RE,
)
from .scanner_pkg.manifest_parsers import (
    SafeET as SafeET,
)
from .scanner_pkg.manifest_parsers import (
    _parse_cargo_lock as _parse_cargo_lock,
)
from .scanner_pkg.manifest_parsers import (
    _parse_composer_lock as _parse_composer_lock,
)
from .scanner_pkg.manifest_parsers import (
    _parse_go_mod as _parse_go_mod,
)
from .scanner_pkg.manifest_parsers import (
    _parse_package_lock_json as _parse_package_lock_json,
)
from .scanner_pkg.manifest_parsers import (
    _parse_pnpm_lock_yaml as _parse_pnpm_lock_yaml,
)
from .scanner_pkg.manifest_parsers import (
    _parse_pom_xml as _parse_pom_xml,
)
from .scanner_pkg.manifest_parsers import (
    _parse_pyproject_toml as _parse_pyproject_toml,
)
from .scanner_pkg.manifest_parsers import (
    _parse_requirements_txt as _parse_requirements_txt,
)
from .scanner_pkg.manifest_parsers import (
    _parse_yarn_lock as _parse_yarn_lock,
)
from .scanner_pkg.manifest_parsers import (
    _strip_xml_ns as _strip_xml_ns,
)
from .scanner_pkg.source_discovery import (
    _EXT_TO_LANG as _EXT_TO_LANG,
)
from .scanner_pkg.source_discovery import (
    _TEMPLATE_COMMENT_RE as _TEMPLATE_COMMENT_RE,
)
from .scanner_pkg.source_discovery import (
    _TEMPLATE_LANGS as _TEMPLATE_LANGS,
)
from .scanner_pkg.source_discovery import (
    _TEST_DIR_PARTS as _TEST_DIR_PARTS,
)
from .scanner_pkg.source_discovery import (
    _TEST_FILE_RE as _TEST_FILE_RE,
)
from .scanner_pkg.source_discovery import (
    _blank_template_comments as _blank_template_comments,
)
from .scanner_pkg.source_discovery import (
    _is_excluded as _is_excluded,
)
from .scanner_pkg.source_discovery import (
    _is_single_line_comment as _is_single_line_comment,
)
from .scanner_pkg.source_discovery import (
    _is_test_path as _is_test_path,
)
from .scanner_pkg.source_discovery import (
    _iter_source_files as _iter_source_files,
)
from .scanner_pkg.versions import (
    _EXTRA_PRE_RE as _EXTRA_PRE_RE,
)
from .scanner_pkg.versions import (
    _GO_PRERELEASE_PSEUDO_RE as _GO_PRERELEASE_PSEUDO_RE,
)
from .scanner_pkg.versions import (
    _PRE_RANK as _PRE_RANK,
)
from .scanner_pkg.versions import (
    _VERSION_TOKEN_RE as _VERSION_TOKEN_RE,
)
from .scanner_pkg.versions import (
    _normalize_pkg as _normalize_pkg,
)
from .scanner_pkg.versions import (
    _normalize_pypi as _normalize_pypi,
)
from .scanner_pkg.versions import (
    _parse_extra_segments as _parse_extra_segments,
)
from .scanner_pkg.versions import (
    _parse_version as _parse_version,
)
from .scanner_pkg.versions import (
    compare_versions as compare_versions,
)
from .scanner_pkg.versions import (
    is_version_affected as is_version_affected,
)
from .semantic_rules import scan_semantic_rules as scan_semantic_rules
from .store import OfflineVulnDbStore as OfflineVulnDbStore
