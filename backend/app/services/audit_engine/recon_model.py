"""Deterministic Phase 0 repository reconnaissance modeling.

Aggregates route authorization anomalies, offline vulnerability database code
and dependency matches, detected security defenses, and bounded
entrypoint-to-sink candidate paths without LLM calls.

Thin backward-compatible facade re-exporting symbols from
:mod:`app.services.audit_engine.recon_pkg`.
"""

from __future__ import annotations

from .audit_domain import (
    domain_includes as domain_includes,
)
from .audit_domain import (
    normalize_audit_domain as normalize_audit_domain,
)
from .business_logic_analyzer import (
    analyze_business_logic_anomalies as analyze_business_logic_anomalies,
)
from .grounding import (
    RepoSymbolIndex as RepoSymbolIndex,
)
from .grounding import (
    _is_test_or_dead_path as _is_test_or_dead_path,
)
from .grounding import (
    _line_is_entrypoint as _line_is_entrypoint,
)
from .intelligence._detection import TEST_PATH as TEST_PATH
from .intelligence.indexer import (
    excluded_path as excluded_path,
)
from .intelligence.indexer import (
    normalized_exclude_patterns as normalized_exclude_patterns,
)
from .intelligence.languages import LANGUAGE_BY_SUFFIX as LANGUAGE_BY_SUFFIX
from .prompt_defense import scan_code_poisoning as scan_code_poisoning
from .reachable_sca import classify_cve_reachability as classify_cve_reachability
from .recon_pkg import (
    _ADMIN_HINT_RE as _ADMIN_HINT_RE,
)
from .recon_pkg import (
    _CRED_FILE_RE as _CRED_FILE_RE,
)
from .recon_pkg import (
    _DATA_FILE_RE as _DATA_FILE_RE,
)
from .recon_pkg import (
    _FILE_HIT_RE as _FILE_HIT_RE,
)
from .recon_pkg import (
    _IAC_SECRET_SKIP_DIRS as _IAC_SECRET_SKIP_DIRS,
)
from .recon_pkg import (
    _IAC_STORAGE_RE as _IAC_STORAGE_RE,
)
from .recon_pkg import (
    _MAX_DANGEROUS_OPS as _MAX_DANGEROUS_OPS,
)
from .recon_pkg import (
    _MAX_ENTRYPOINT_DIRS as _MAX_ENTRYPOINT_DIRS,
)
from .recon_pkg import (
    _MAX_HOPS as _MAX_HOPS,
)
from .recon_pkg import (
    _MAX_POISONING_FILE_BYTES as _MAX_POISONING_FILE_BYTES,
)
from .recon_pkg import (
    _MAX_SIGNAL_RULES as _MAX_SIGNAL_RULES,
)
from .recon_pkg import (
    _PROTECTED_GUARD_STATUSES as _PROTECTED_GUARD_STATUSES,
)
from .recon_pkg import (
    _RBAC_HINT_RE as _RBAC_HINT_RE,
)
from .recon_pkg import (
    _REACHABILITY_ORDER as _REACHABILITY_ORDER,
)
from .recon_pkg import (
    _SEVERITY_ORDER as _SEVERITY_ORDER,
)
from .recon_pkg import (
    _SQL_HIT_RE as _SQL_HIT_RE,
)
from .recon_pkg import (
    MAX_BUSINESS_LOGIC_ANOMALIES as MAX_BUSINESS_LOGIC_ANOMALIES,
)
from .recon_pkg import (
    MAX_CANDIDATE_PATHS as MAX_CANDIDATE_PATHS,
)
from .recon_pkg import (
    MAX_DEFENSES as MAX_DEFENSES,
)
from .recon_pkg import (
    MAX_DEPENDENCY_CVES as MAX_DEPENDENCY_CVES,
)
from .recon_pkg import (
    MAX_ENTRYPOINTS as MAX_ENTRYPOINTS,
)
from .recon_pkg import (
    MAX_IAC_FINDINGS as MAX_IAC_FINDINGS,
)
from .recon_pkg import (
    MAX_KNOWLEDGE_CARDS as MAX_KNOWLEDGE_CARDS,
)
from .recon_pkg import (
    MAX_OFFLINE_HITS as MAX_OFFLINE_HITS,
)
from .recon_pkg import (
    MAX_POISONING_ALERTS as MAX_POISONING_ALERTS,
)
from .recon_pkg import (
    MAX_ROUTE_ANOMALIES as MAX_ROUTE_ANOMALIES,
)
from .recon_pkg import (
    MAX_SECRET_FINDINGS as MAX_SECRET_FINDINGS,
)
from .recon_pkg import (
    _build_baseline_project_map as _build_baseline_project_map,
)
from .recon_pkg import (
    _build_scan_breakdown as _build_scan_breakdown,
)
from .recon_pkg import (
    _clean_text as _clean_text,
)
from .recon_pkg import (
    _collect_iac_and_secret_paths as _collect_iac_and_secret_paths,
)
from .recon_pkg import (
    _filter_hotspot_payload as _filter_hotspot_payload,
)
from .recon_pkg import (
    _in_scope as _in_scope,
)
from .recon_pkg import (
    _prioritize_for_targets as _prioritize_for_targets,
)
from .recon_pkg import (
    _rm_attr as _rm_attr,
)
from .recon_pkg import (
    _run_performance_analyzer as _run_performance_analyzer,
)
from .recon_pkg import (
    _run_quality_analyzer as _run_quality_analyzer,
)
from .recon_pkg import (
    _safe_rel as _safe_rel,
)
from .recon_pkg import (
    _safe_secret_preview as _safe_secret_preview,
)
from .recon_pkg import (
    _sanitize_card as _sanitize_card,
)
from .recon_pkg import (
    _sanitize_cve as _sanitize_cve,
)
from .recon_pkg import (
    _sanitize_iac_finding as _sanitize_iac_finding,
)
from .recon_pkg import (
    _sanitize_offline_hit as _sanitize_offline_hit,
)
from .recon_pkg import (
    _sanitize_poisoning_alert as _sanitize_poisoning_alert,
)
from .recon_pkg import (
    _sanitize_secret_finding as _sanitize_secret_finding,
)
from .recon_pkg import (
    _sanitize_text as _sanitize_text,
)
from .recon_pkg import (
    _scan_repo_poisoning as _scan_repo_poisoning,
)
from .recon_pkg import (
    _severity_rank as _severity_rank,
)
from .recon_pkg import (
    _trace_candidate_paths as _trace_candidate_paths,
)
from .recon_pkg import (
    build_recon_model as build_recon_model,
)
from .recon_pkg import (
    format_recon_prompt_context as format_recon_prompt_context,
)
from .route_matrix import extract_route_matrix as extract_route_matrix
from .vuln_db.iac_secrets import redact_secret_text as redact_secret_text

__all__ = ["build_recon_model", "format_recon_prompt_context"]
