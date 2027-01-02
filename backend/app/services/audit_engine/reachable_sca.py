"""Deterministic Reachable SCA classifier for dependency CVEs.

Maps dependency CVE package coordinates across PyPI, npm, Maven, Go, Packagist,
and crates.io to source import prefixes, scans CodeIndex imports/call-edges (with
fast non-test regex fallback under ``root``), and leverages CallSupergraph
entrypoint connectivity to classify each CVE as:
- ``"reachable"``: imported AND referenced/called in non-test source code.
- ``"imported_only"``: imported in non-test source code, no direct symbol/call usage matched.
- ``"unreachable"``: declared in manifest/lockfile only, zero non-test source imports found.

Implementation lives in ``reachable_sca_pkg/``; this module is a thin
backward-compatible facade re-exporting the public API and internal helpers.
"""

from __future__ import annotations

from .reachable_sca_pkg.constants_and_models import (
    _ECOSYSTEM_LANGS as _ECOSYSTEM_LANGS,
)
from .reachable_sca_pkg.constants_and_models import (
    _EXT_TO_LANG as _EXT_TO_LANG,
)
from .reachable_sca_pkg.constants_and_models import (
    _EXTRA_TEST_DIR_PARTS as _EXTRA_TEST_DIR_PARTS,
)
from .reachable_sca_pkg.constants_and_models import (
    _EXTRA_TEST_FILE_RE as _EXTRA_TEST_FILE_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _GO_BLOCK_ENTRY_RE as _GO_BLOCK_ENTRY_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _GO_BLOCK_START_RE as _GO_BLOCK_START_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _GO_SINGLE_IMPORT_RE as _GO_SINGLE_IMPORT_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _JAVA_IMPORT_RE as _JAVA_IMPORT_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _JS_BARE_IMPORT_RE as _JS_BARE_IMPORT_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _JS_DYN_IMPORT_RE as _JS_DYN_IMPORT_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _JS_IMPORT_FROM_RE as _JS_IMPORT_FROM_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _JS_REQUIRE_RE as _JS_REQUIRE_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _MAVEN_IMPORT_ALIASES as _MAVEN_IMPORT_ALIASES,
)
from .reachable_sca_pkg.constants_and_models import (
    _MAX_EVIDENCE_REFS as _MAX_EVIDENCE_REFS,
)
from .reachable_sca_pkg.constants_and_models import (
    _MAX_MANIFEST_BYTES as _MAX_MANIFEST_BYTES,
)
from .reachable_sca_pkg.constants_and_models import (
    _MAX_MANIFEST_FILES as _MAX_MANIFEST_FILES,
)
from .reachable_sca_pkg.constants_and_models import (
    _MAX_SOURCE_BYTES as _MAX_SOURCE_BYTES,
)
from .reachable_sca_pkg.constants_and_models import (
    _MAX_SOURCE_FILES as _MAX_SOURCE_FILES,
)
from .reachable_sca_pkg.constants_and_models import (
    _PACKAGIST_IMPORT_ALIASES as _PACKAGIST_IMPORT_ALIASES,
)
from .reachable_sca_pkg.constants_and_models import (
    _PHP_USE_RE as _PHP_USE_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _PY_FROM_RE as _PY_FROM_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _PY_IMPORT_RE as _PY_IMPORT_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _PYPI_IMPORT_ALIASES as _PYPI_IMPORT_ALIASES,
)
from .reachable_sca_pkg.constants_and_models import (
    _RUST_EXTERN_RE as _RUST_EXTERN_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _RUST_USE_RE as _RUST_USE_RE,
)
from .reachable_sca_pkg.constants_and_models import (
    _SKIP_DIRS as _SKIP_DIRS,
)
from .reachable_sca_pkg.constants_and_models import (
    _TEST_DIR_PARTS as _TEST_DIR_PARTS,
)
from .reachable_sca_pkg.constants_and_models import (
    _WILDCARD_SYMBOL_HINTS as _WILDCARD_SYMBOL_HINTS,
)
from .reachable_sca_pkg.constants_and_models import (
    _CallSite as _CallSite,
)
from .reachable_sca_pkg.constants_and_models import (
    _ImportHit as _ImportHit,
)
from .reachable_sca_pkg.constants_and_models import (
    _is_comment_line as _is_comment_line,
)
from .reachable_sca_pkg.constants_and_models import (
    _is_import_line as _is_import_line,
)
from .reachable_sca_pkg.constants_and_models import (
    _is_test_path as _is_test_path,
)
from .reachable_sca_pkg.constants_and_models import (
    _normalize_pkg as _normalize_pkg,
)
from .reachable_sca_pkg.constants_and_models import (
    _read_lines_safe as _read_lines_safe,
)
from .reachable_sca_pkg.constants_and_models import (
    _read_text_safe as _read_text_safe,
)
from .reachable_sca_pkg.constants_and_models import (
    _safe_rel as _safe_rel,
)
from .reachable_sca_pkg.constants_and_models import (
    _sanitize_text as _sanitize_text,
)
from .reachable_sca_pkg.cve_classifier import (
    _compute_entrypoint_reachable as _compute_entrypoint_reachable,
)
from .reachable_sca_pkg.cve_classifier import (
    _find_call_edge_usages as _find_call_edge_usages,
)
from .reachable_sca_pkg.cve_classifier import (
    _find_usage_lines_in_file as _find_usage_lines_in_file,
)
from .reachable_sca_pkg.cve_classifier import (
    classify_cve_reachability as classify_cve_reachability,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _aliases_for_prefixes as _aliases_for_prefixes,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _build_evidence_lists as _build_evidence_lists,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _compute_entrypoint_reachable_ranges as _compute_entrypoint_reachable_ranges,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _dep_matches_rule as _dep_matches_rule,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _extract_signal_fields as _extract_signal_fields,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _file_has_import_prefix as _file_has_import_prefix,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _is_sink_entrypoint_reachable as _is_sink_entrypoint_reachable,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _match_sast_signals_for_gadgets as _match_sast_signals_for_gadgets,
)
from .reachable_sca_pkg.gadget_analyzer import (
    _scan_source_for_gadget_sinks as _scan_source_for_gadget_sinks,
)
from .reachable_sca_pkg.gadget_analyzer import (
    analyze_gadget_reachability as analyze_gadget_reachability,
)
from .reachable_sca_pkg.gadget_rules import (
    _CLASSIFICATION_ORDER as _CLASSIFICATION_ORDER,
)
from .reachable_sca_pkg.gadget_rules import (
    _GADGET_RULES as _GADGET_RULES,
)
from .reachable_sca_pkg.gadget_rules import (
    _JAVA_DESER_SINKS as _JAVA_DESER_SINKS,
)
from .reachable_sca_pkg.gadget_rules import (
    _JAVA_SAFE_YAML_RE as _JAVA_SAFE_YAML_RE,
)
from .reachable_sca_pkg.gadget_rules import (
    _JAVA_SIMPLE_EVAL_CTX_RE as _JAVA_SIMPLE_EVAL_CTX_RE,
)
from .reachable_sca_pkg.gadget_rules import (
    _JAVA_STD_EVAL_CTX_RE as _JAVA_STD_EVAL_CTX_RE,
)
from .reachable_sca_pkg.gadget_rules import (
    _JAVA_UNSAFE_YAML_CTOR_RE as _JAVA_UNSAFE_YAML_CTOR_RE,
)
from .reachable_sca_pkg.gadget_rules import (
    _PY_SAFE_LOADER_RE as _PY_SAFE_LOADER_RE,
)
from .reachable_sca_pkg.gadget_rules import (
    _GadgetRule as _GadgetRule,
)
from .reachable_sca_pkg.gadget_rules import (
    _SinkHit as _SinkHit,
)
from .reachable_sca_pkg.import_scanner import (
    _extract_imports_regex as _extract_imports_regex,
)
from .reachable_sca_pkg.import_scanner import (
    _go_default_ident as _go_default_ident,
)
from .reachable_sca_pkg.import_scanner import (
    _import_matches_prefix as _import_matches_prefix,
)
from .reachable_sca_pkg.import_scanner import (
    _infer_ecosystem as _infer_ecosystem,
)
from .reachable_sca_pkg.import_scanner import (
    _load_imports_and_calls_from_code_index as _load_imports_and_calls_from_code_index,
)
from .reachable_sca_pkg.import_scanner import (
    _local_identifiers_for_import as _local_identifiers_for_import,
)
from .reachable_sca_pkg.import_scanner import (
    _package_import_prefixes as _package_import_prefixes,
)
from .reachable_sca_pkg.import_scanner import (
    _scan_imports_from_disk as _scan_imports_from_disk,
)
from .reachable_sca_pkg.manifest_parsers import (
    _GO_MOD_REQ_RE as _GO_MOD_REQ_RE,
)
from .reachable_sca_pkg.manifest_parsers import (
    _GO_SUM_LINE_RE as _GO_SUM_LINE_RE,
)
from .reachable_sca_pkg.manifest_parsers import (
    _GRADLE_LOCK_RE as _GRADLE_LOCK_RE,
)
from .reachable_sca_pkg.manifest_parsers import (
    _MAVEN_PROP_RE as _MAVEN_PROP_RE,
)
from .reachable_sca_pkg.manifest_parsers import (
    _REQ_SPEC_RE as _REQ_SPEC_RE,
)
from .reachable_sca_pkg.manifest_parsers import (
    _YARN_VERSION_RE as _YARN_VERSION_RE,
)
from .reachable_sca_pkg.manifest_parsers import (
    _DependencyRecord as _DependencyRecord,
)
from .reachable_sca_pkg.manifest_parsers import (
    _is_supported_manifest as _is_supported_manifest,
)
from .reachable_sca_pkg.manifest_parsers import (
    _normalize_pypi_name as _normalize_pypi_name,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_go_mod as _parse_go_mod,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_go_sum as _parse_go_sum,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_gradle_lockfile as _parse_gradle_lockfile,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_package_json as _parse_package_json,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_package_lock_json as _parse_package_lock_json,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_pnpm_lock_yaml as _parse_pnpm_lock_yaml,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_pnpm_pkg_key as _parse_pnpm_pkg_key,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_pom_xml_raw as _parse_pom_xml_raw,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_requirements_txt as _parse_requirements_txt,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_toml_lock as _parse_toml_lock,
)
from .reachable_sca_pkg.manifest_parsers import (
    _parse_yarn_lock as _parse_yarn_lock,
)
from .reachable_sca_pkg.manifest_parsers import (
    _resolve_maven_prop as _resolve_maven_prop,
)
from .reachable_sca_pkg.manifest_parsers import (
    _scan_dependency_manifests as _scan_dependency_manifests,
)
from .reachable_sca_pkg.manifest_parsers import (
    _strip_xml_tag as _strip_xml_tag,
)

__all__ = [
    "analyze_gadget_reachability",
    "classify_cve_reachability",
    "_MAX_SOURCE_FILES",
    "_MAX_SOURCE_BYTES",
    "_MAX_MANIFEST_FILES",
    "_MAX_MANIFEST_BYTES",
    "_MAX_EVIDENCE_REFS",
    "_EXTRA_TEST_DIR_PARTS",
    "_TEST_DIR_PARTS",
    "_SKIP_DIRS",
    "_EXTRA_TEST_FILE_RE",
    "_EXT_TO_LANG",
    "_ECOSYSTEM_LANGS",
    "_PYPI_IMPORT_ALIASES",
    "_MAVEN_IMPORT_ALIASES",
    "_PACKAGIST_IMPORT_ALIASES",
    "_WILDCARD_SYMBOL_HINTS",
    "_PY_IMPORT_RE",
    "_PY_FROM_RE",
    "_JS_IMPORT_FROM_RE",
    "_JS_BARE_IMPORT_RE",
    "_JS_REQUIRE_RE",
    "_JS_DYN_IMPORT_RE",
    "_JAVA_IMPORT_RE",
    "_GO_SINGLE_IMPORT_RE",
    "_GO_BLOCK_START_RE",
    "_GO_BLOCK_ENTRY_RE",
    "_PHP_USE_RE",
    "_RUST_USE_RE",
    "_RUST_EXTERN_RE",
    "_ImportHit",
    "_CallSite",
    "_safe_rel",
    "_sanitize_text",
    "_is_test_path",
    "_normalize_pkg",
    "_is_comment_line",
    "_is_import_line",
    "_read_lines_safe",
    "_read_text_safe",
    "_infer_ecosystem",
    "_package_import_prefixes",
    "_import_matches_prefix",
    "_go_default_ident",
    "_local_identifiers_for_import",
    "_extract_imports_regex",
    "_load_imports_and_calls_from_code_index",
    "_scan_imports_from_disk",
    "_compute_entrypoint_reachable",
    "_find_usage_lines_in_file",
    "_find_call_edge_usages",
    "_MAVEN_PROP_RE",
    "_REQ_SPEC_RE",
    "_GO_MOD_REQ_RE",
    "_GO_SUM_LINE_RE",
    "_GRADLE_LOCK_RE",
    "_YARN_VERSION_RE",
    "_PY_SAFE_LOADER_RE",
    "_JAVA_SAFE_YAML_RE",
    "_JAVA_UNSAFE_YAML_CTOR_RE",
    "_JAVA_SIMPLE_EVAL_CTX_RE",
    "_JAVA_STD_EVAL_CTX_RE",
    "_CLASSIFICATION_ORDER",
    "_DependencyRecord",
    "_GadgetRule",
    "_SinkHit",
    "_JAVA_DESER_SINKS",
    "_GADGET_RULES",
    "_normalize_pypi_name",
    "_strip_xml_tag",
    "_parse_pom_xml_raw",
    "_resolve_maven_prop",
    "_parse_gradle_lockfile",
    "_parse_go_mod",
    "_parse_go_sum",
    "_parse_package_json",
    "_parse_package_lock_json",
    "_parse_pnpm_pkg_key",
    "_parse_pnpm_lock_yaml",
    "_parse_yarn_lock",
    "_parse_requirements_txt",
    "_parse_toml_lock",
    "_is_supported_manifest",
    "_scan_dependency_manifests",
    "_dep_matches_rule",
    "_compute_entrypoint_reachable_ranges",
    "_is_sink_entrypoint_reachable",
    "_file_has_import_prefix",
    "_aliases_for_prefixes",
    "_scan_source_for_gadget_sinks",
    "_extract_signal_fields",
    "_match_sast_signals_for_gadgets",
    "_build_evidence_lists",
]
