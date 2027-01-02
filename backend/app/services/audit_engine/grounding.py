"""Shared source grounding, cross-file context, balanced FP gate, and remediation helpers.

Used by both Agent Audit and File-by-File Scan.
"""

from __future__ import annotations

from .grounding_pkg.anchoring import (
    GroundingResult,
    anchor_finding_in_memory,
    anchor_finding_to_disk,
)
from .grounding_pkg.anchoring import _build_code_context as _build_code_context
from .grounding_pkg.anchoring import _build_hard_gate_source as _build_hard_gate_source
from .grounding_pkg.anchoring import _find_snippet_ws as _find_snippet_ws
from .grounding_pkg.anchoring import _find_symbol_line as _find_symbol_line
from .grounding_pkg.common import _CONTROL_KEYWORDS as _CONTROL_KEYWORDS
from .grounding_pkg.common import _EXCLUDED_DIRS as _EXCLUDED_DIRS
from .grounding_pkg.common import _GENERIC_SYMBOLS as _GENERIC_SYMBOLS
from .grounding_pkg.common import _IDENT_RE as _IDENT_RE
from .grounding_pkg.common import _MAX_FILE_BYTES as _MAX_FILE_BYTES
from .grounding_pkg.common import _SUPPORTED_SUFFIXES as _SUPPORTED_SUFFIXES
from .grounding_pkg.common import _TEST_FILE_RE as _TEST_FILE_RE
from .grounding_pkg.common import _TEST_OR_DEAD_DIRS as _TEST_OR_DEAD_DIRS
from .grounding_pkg.common import _bare_symbol as _bare_symbol
from .grounding_pkg.common import _is_comment_line as _is_comment_line
from .grounding_pkg.common import _is_test_or_dead_path as _is_test_or_dead_path
from .grounding_pkg.common import _norm_ws as _norm_ws
from .grounding_pkg.common import _normalize_rel_path as _normalize_rel_path
from .grounding_pkg.common import _resolve_safe_path as _resolve_safe_path
from .grounding_pkg.common import _split_lines as _split_lines
from .grounding_pkg.context_extract import _C_DEF_RE as _C_DEF_RE
from .grounding_pkg.context_extract import _C_IMPORT_RE as _C_IMPORT_RE
from .grounding_pkg.context_extract import _DEFENSE_MODULE_PATH_RE as _DEFENSE_MODULE_PATH_RE
from .grounding_pkg.context_extract import _DEFENSE_PATTERNS as _DEFENSE_PATTERNS
from .grounding_pkg.context_extract import _ENTRYPOINT_LINE_RE as _ENTRYPOINT_LINE_RE
from .grounding_pkg.context_extract import _ENTRYPOINT_PATH_RE as _ENTRYPOINT_PATH_RE
from .grounding_pkg.context_extract import _GO_DEF_RE as _GO_DEF_RE
from .grounding_pkg.context_extract import _GO_IMPORT_RE as _GO_IMPORT_RE
from .grounding_pkg.context_extract import _JAVA_IMPORT_RE as _JAVA_IMPORT_RE
from .grounding_pkg.context_extract import _JS_DEF_RE as _JS_DEF_RE
from .grounding_pkg.context_extract import _JS_IMPORT_RE as _JS_IMPORT_RE
from .grounding_pkg.context_extract import _JS_METHOD_RE as _JS_METHOD_RE
from .grounding_pkg.context_extract import _JVM_CS_DEF_RE as _JVM_CS_DEF_RE
from .grounding_pkg.context_extract import _NEXT_ROUTE_FILE_RE as _NEXT_ROUTE_FILE_RE
from .grounding_pkg.context_extract import _PHP_DEF_RE as _PHP_DEF_RE
from .grounding_pkg.context_extract import _PHP_IMPORT_RE as _PHP_IMPORT_RE
from .grounding_pkg.context_extract import _PY_DEF_RE as _PY_DEF_RE
from .grounding_pkg.context_extract import _PY_IMPORT_RE as _PY_IMPORT_RE
from .grounding_pkg.context_extract import _RB_DEF_RE as _RB_DEF_RE
from .grounding_pkg.context_extract import _RB_IMPORT_RE as _RB_IMPORT_RE
from .grounding_pkg.context_extract import (
    CallerRef,
    CrossFileContext,
    DefenseRef,
)
from .grounding_pkg.context_extract import _extract_defenses as _extract_defenses
from .grounding_pkg.context_extract import _extract_imports as _extract_imports
from .grounding_pkg.context_extract import _extract_symbols as _extract_symbols
from .grounding_pkg.context_extract import _IndexedFile as _IndexedFile
from .grounding_pkg.context_extract import _line_is_entrypoint as _line_is_entrypoint
from .grounding_pkg.fp_gate import _CWE_NUM_RE as _CWE_NUM_RE
from .grounding_pkg.fp_gate import _HYGIENE_CONFIG_CWES as _HYGIENE_CONFIG_CWES
from .grounding_pkg.fp_gate import _STATUS_BY_VERDICT as _STATUS_BY_VERDICT
from .grounding_pkg.fp_gate import (
    FPDecision,
    evaluate_balanced_fp_gate,
    is_hygiene_config_cwe,
)
from .grounding_pkg.fp_gate import _normalize_cwe_id as _normalize_cwe_id
from .grounding_pkg.remediation import _COMMENT_PREFIX_BY_SUFFIX as _COMMENT_PREFIX_BY_SUFFIX
from .grounding_pkg.remediation import _HUNK_HEADER_RE as _HUNK_HEADER_RE
from .grounding_pkg.remediation import _REMEDIATION_HINTS as _REMEDIATION_HINTS
from .grounding_pkg.remediation import _REMEDIATION_HINTS_ZH as _REMEDIATION_HINTS_ZH
from .grounding_pkg.remediation import _comment_line as _comment_line
from .grounding_pkg.remediation import _pick_remediation_template as _pick_remediation_template
from .grounding_pkg.remediation import _shift_hunk_headers as _shift_hunk_headers
from .grounding_pkg.remediation import ensure_remediation_and_diff
from .grounding_pkg.symbol_index import (
    RepoSymbolIndex,
    build_cross_file_context,
    build_cross_file_context_in_memory,
    expand_diff_with_callers,
)

__all__ = [
    "CallerRef",
    "CrossFileContext",
    "DefenseRef",
    "FPDecision",
    "GroundingResult",
    "RepoSymbolIndex",
    "anchor_finding_in_memory",
    "anchor_finding_to_disk",
    "build_cross_file_context",
    "build_cross_file_context_in_memory",
    "ensure_remediation_and_diff",
    "evaluate_balanced_fp_gate",
    "expand_diff_with_callers",
    "is_hygiene_config_cwe",
]
