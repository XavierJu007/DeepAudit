"""Deterministic post-audit cross-finding Attack-Chain Composer.

Correlates non-FP CandidateFindings into 2-to-3-hop multi-step risk chains using
strict capability-primitive transition rules and deterministic shared-asset
extraction. Zero LLM calls, zero fabricated edges, and zero mutation of
individual finding severities.

Implementation lives in ``attack_chain_pkg/``; this module is a thin
backward-compatible facade re-exporting the public API and internal helpers.
"""

from __future__ import annotations

from .agents.prompts import is_chinese_output as is_chinese_output
from .attack_chain_pkg import _ac_attr as _ac_attr
from .attack_chain_pkg.assets import (
    _CAMEL_BOUNDARY_RE as _CAMEL_BOUNDARY_RE,
)
from .attack_chain_pkg.assets import (
    _CAMEL_HELPER_RE as _CAMEL_HELPER_RE,
)
from .attack_chain_pkg.assets import (
    _CONFIG_HELPER_RE as _CONFIG_HELPER_RE,
)
from .attack_chain_pkg.assets import (
    _CONFIG_HELPER_TOKENS as _CONFIG_HELPER_TOKENS,
)
from .attack_chain_pkg.assets import (
    _DYNAMIC_SEG_RE as _DYNAMIC_SEG_RE,
)
from .attack_chain_pkg.assets import (
    _ENTITY_CLASS_RE as _ENTITY_CLASS_RE,
)
from .attack_chain_pkg.assets import (
    _GENERIC_DIR_PARTS as _GENERIC_DIR_PARTS,
)
from .attack_chain_pkg.assets import (
    _GENERIC_ROUTE_ROOTS as _GENERIC_ROUTE_ROOTS,
)
from .attack_chain_pkg.assets import (
    _INLINE_ROUTE_RE as _INLINE_ROUTE_RE,
)
from .attack_chain_pkg.assets import (
    _KNOWN_TABLE_TOKEN_RE as _KNOWN_TABLE_TOKEN_RE,
)
from .attack_chain_pkg.assets import (
    _NON_TABLE_SUFFIXES as _NON_TABLE_SUFFIXES,
)
from .attack_chain_pkg.assets import (
    _SQL_STOPWORDS as _SQL_STOPWORDS,
)
from .attack_chain_pkg.assets import (
    _SQL_TABLE_RE as _SQL_TABLE_RE,
)
from .attack_chain_pkg.assets import (
    _STORAGE_PATH_RE as _STORAGE_PATH_RE,
)
from .attack_chain_pkg.assets import (
    _VERSION_SEG_RE as _VERSION_SEG_RE,
)
from .attack_chain_pkg.assets import (
    _extract_config_helpers as _extract_config_helpers,
)
from .attack_chain_pkg.assets import (
    _extract_db_tables as _extract_db_tables,
)
from .attack_chain_pkg.assets import (
    _extract_module_roots as _extract_module_roots,
)
from .attack_chain_pkg.assets import (
    _extract_route_prefixes as _extract_route_prefixes,
)
from .attack_chain_pkg.assets import (
    _normalize_route_prefix as _normalize_route_prefix,
)
from .attack_chain_pkg.assets import (
    extract_shared_assets as extract_shared_assets,
)
from .attack_chain_pkg.composer import (
    compose_attack_chains as compose_attack_chains,
)
from .attack_chain_pkg.models import (
    _CONFIDENCE_RANK as _CONFIDENCE_RANK,
)
from .attack_chain_pkg.models import (
    _CWE_RE as _CWE_RE,
)
from .attack_chain_pkg.models import (
    _DYNAMIC_TIERS as _DYNAMIC_TIERS,
)
from .attack_chain_pkg.models import (
    _RANK_TO_SEVERITY as _RANK_TO_SEVERITY,
)
from .attack_chain_pkg.models import (
    _SEVERITY_RANK as _SEVERITY_RANK,
)
from .attack_chain_pkg.models import (
    _TRANSITIONS as _TRANSITIONS,
)
from .attack_chain_pkg.models import (
    _as_dict as _as_dict,
)
from .attack_chain_pkg.models import (
    _deduplicate_findings as _deduplicate_findings,
)
from .attack_chain_pkg.models import (
    _evidence_refs as _evidence_refs,
)
from .attack_chain_pkg.models import (
    _evidence_steps as _evidence_steps,
)
from .attack_chain_pkg.models import (
    _is_same_location as _is_same_location,
)
from .attack_chain_pkg.models import (
    _is_truth_contradicted as _is_truth_contradicted,
)
from .attack_chain_pkg.models import (
    _norm_path as _norm_path,
)
from .attack_chain_pkg.models import (
    _norm_severity as _norm_severity,
)
from .attack_chain_pkg.models import (
    _normalize_cwe as _normalize_cwe,
)
from .attack_chain_pkg.models import (
    _PreparedFinding as _PreparedFinding,
)
from .attack_chain_pkg.models import (
    is_chain_live_confirmed as is_chain_live_confirmed,
)
from .attack_chain_pkg.narrative import (
    _PRIMITIVE_LABEL_EN as _PRIMITIVE_LABEL_EN,
)
from .attack_chain_pkg.narrative import (
    _PRIMITIVE_LABEL_ZH as _PRIMITIVE_LABEL_ZH,
)
from .attack_chain_pkg.narrative import (
    _build_chain_text as _build_chain_text,
)
from .attack_chain_pkg.narrative import (
    _compute_composite_severity as _compute_composite_severity,
)
from .attack_chain_pkg.primitives import (
    _CWE_PRIMITIVE_MAP as _CWE_PRIMITIVE_MAP,
)
from .attack_chain_pkg.primitives import (
    _FILE_READ_HINT_RE as _FILE_READ_HINT_RE,
)
from .attack_chain_pkg.primitives import (
    _FILE_WRITE_HINT_RE as _FILE_WRITE_HINT_RE,
)
from .attack_chain_pkg.primitives import (
    _KEYWORD_PRIMITIVE_RULES as _KEYWORD_PRIMITIVE_RULES,
)
from .attack_chain_pkg.primitives import (
    _PATH_TRAVERSAL_CWES as _PATH_TRAVERSAL_CWES,
)
from .attack_chain_pkg.primitives import (
    _RECON_CVE_PACKAGE_PRIMITIVES as _RECON_CVE_PACKAGE_PRIMITIVES,
)
from .attack_chain_pkg.primitives import (
    _classify_cve_primitive as _classify_cve_primitive,
)
from .attack_chain_pkg.primitives import (
    classify_capability_primitive as classify_capability_primitive,
)
from .attack_chain_pkg.recon_nodes import (
    _RECON_ANOMALY_KINDS as _RECON_ANOMALY_KINDS,
)
from .attack_chain_pkg.recon_nodes import (
    _build_effective_route_matrix as _build_effective_route_matrix,
)
from .attack_chain_pkg.recon_nodes import (
    _parse_evidence_ref as _parse_evidence_ref,
)
from .attack_chain_pkg.recon_nodes import (
    _prepare_recon_nodes as _prepare_recon_nodes,
)

__all__ = [
    "classify_capability_primitive",
    "compose_attack_chains",
    "extract_shared_assets",
    "is_chain_live_confirmed",
]
