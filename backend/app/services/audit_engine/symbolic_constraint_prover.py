"""Z3 SMT + pure-Python fallback path-constraint and sanitizer-bypass prover.

Encodes source-level guards (length bounds, prefix/suffix/substring/membership,
single-pass vs recursive string replacement, anchored vs unanchored regexes,
and integer bounds/arithmetic) into a compact IR and solves for exploit
witnesses or unsatisfiable cores without ever executing untrusted source code.

Thin backward-compatible facade over ``app.services.audit_engine.symbolic_prover``.
"""

from __future__ import annotations

import ast as ast
import re as re
import time as time
from collections.abc import Callable as Callable
from dataclasses import dataclass as dataclass
from dataclasses import field as field
from typing import Any as Any
from typing import Literal as Literal

from app.utils.redaction import redact_secrets as redact_secrets

from .symbolic_prover import _sp_attr as _sp_attr
from .symbolic_prover.fallback_backend import (
    _apply_transforms_py as _apply_transforms_py,
)
from .symbolic_prover.fallback_backend import (
    _check_string_pred_py as _check_string_pred_py,
)
from .symbolic_prover.fallback_backend import _cmp_int as _cmp_int
from .symbolic_prover.fallback_backend import _eval_int_expr_py as _eval_int_expr_py
from .symbolic_prover.fallback_backend import (
    _generate_fallback_string_candidates as _generate_fallback_string_candidates,
)
from .symbolic_prover.fallback_backend import (
    _prove_fallback_string_unsat as _prove_fallback_string_unsat,
)
from .symbolic_prover.fallback_backend import (
    _solve_numeric_with_fallback as _solve_numeric_with_fallback,
)
from .symbolic_prover.fallback_backend import (
    _solve_string_with_fallback as _solve_string_with_fallback,
)
from .symbolic_prover.fallback_backend import (
    _string_triggers_sink_py as _string_triggers_sink_py,
)
from .symbolic_prover.fallback_backend import (
    _verify_numeric_witness_py as _verify_numeric_witness_py,
)
from .symbolic_prover.models import _BIN_OP_MAP as _BIN_OP_MAP
from .symbolic_prover.models import _COMPARE_OP_MAP as _COMPARE_OP_MAP
from .symbolic_prover.models import _HOST_PATH_RE as _HOST_PATH_RE
from .symbolic_prover.models import _INT32_MAX as _INT32_MAX
from .symbolic_prover.models import _INT32_MIN as _INT32_MIN
from .symbolic_prover.models import _MAX_FIELD_CHARS as _MAX_FIELD_CHARS
from .symbolic_prover.models import _MAX_PATTERN_LEN as _MAX_PATTERN_LEN
from .symbolic_prover.models import _MAX_QUANTIFIER as _MAX_QUANTIFIER
from .symbolic_prover.models import _MAX_RE_DEPTH as _MAX_RE_DEPTH
from .symbolic_prover.models import _MAX_RE_NODES as _MAX_RE_NODES
from .symbolic_prover.models import _NEGATE_CMP as _NEGATE_CMP
from .symbolic_prover.models import _NUMERIC_SINKS as _NUMERIC_SINKS
from .symbolic_prover.models import _PYTHON_LANGS as _PYTHON_LANGS
from .symbolic_prover.models import _SINK_KIND_ALIASES as _SINK_KIND_ALIASES
from .symbolic_prover.models import _SINK_REQUIRED_TRIGGERS as _SINK_REQUIRED_TRIGGERS
from .symbolic_prover.models import _STRING_CANDIDATES as _STRING_CANDIDATES
from .symbolic_prover.models import _Z3_UNICODE_ESC_RE as _Z3_UNICODE_ESC_RE
from .symbolic_prover.models import ConstraintPredicate as ConstraintPredicate
from .symbolic_prover.models import PathConstraintSet as PathConstraintSet
from .symbolic_prover.models import ProofStatus as ProofStatus
from .symbolic_prover.models import SolverKind as SolverKind
from .symbolic_prover.models import SymbolicProofResult as SymbolicProofResult
from .symbolic_prover.models import _canonical_sink_kind as _canonical_sink_kind
from .symbolic_prover.models import _collect_expr_vars as _collect_expr_vars
from .symbolic_prover.models import _is_numeric_mode as _is_numeric_mode
from .symbolic_prover.models import _json_safe as _json_safe
from .symbolic_prover.models import (
    _numeric_target_and_inputs as _numeric_target_and_inputs,
)
from .symbolic_prover.models import _redact_str as _redact_str
from .symbolic_prover.models import _redact_witness as _redact_witness
from .symbolic_prover.models import _unescape_z3_string as _unescape_z3_string
from .symbolic_prover.models import _UnsupportedConstraint as _UnsupportedConstraint
from .symbolic_prover.multilang_extractor import _GO_REGEX_MATCH_RE as _GO_REGEX_MATCH_RE
from .symbolic_prover.multilang_extractor import (
    _JAVA_PATTERN_MATCHES_RE as _JAVA_PATTERN_MATCHES_RE,
)
from .symbolic_prover.multilang_extractor import _JS_REGEX_TEST_RE as _JS_REGEX_TEST_RE
from .symbolic_prover.multilang_extractor import (
    _MULTILANG_ENDS_RE as _MULTILANG_ENDS_RE,
)
from .symbolic_prover.multilang_extractor import (
    _MULTILANG_INCLUDES_RE as _MULTILANG_INCLUDES_RE,
)
from .symbolic_prover.multilang_extractor import (
    _MULTILANG_INT_ASSIGN_RE as _MULTILANG_INT_ASSIGN_RE,
)
from .symbolic_prover.multilang_extractor import (
    _MULTILANG_INT_CMP_RE as _MULTILANG_INT_CMP_RE,
)
from .symbolic_prover.multilang_extractor import _MULTILANG_LEN_RE as _MULTILANG_LEN_RE
from .symbolic_prover.multilang_extractor import (
    _MULTILANG_REPLACE_RE as _MULTILANG_REPLACE_RE,
)
from .symbolic_prover.multilang_extractor import (
    _MULTILANG_STARTS_RE as _MULTILANG_STARTS_RE,
)
from .symbolic_prover.multilang_extractor import _PHP_PREG_MATCH_RE as _PHP_PREG_MATCH_RE
from .symbolic_prover.multilang_extractor import (
    _extract_multilang_constraints as _extract_multilang_constraints,
)
from .symbolic_prover.python_ast_helpers import _ast_const_int as _ast_const_int
from .symbolic_prover.python_ast_helpers import _ast_const_str as _ast_const_str
from .symbolic_prover.python_ast_helpers import _ast_int_expr as _ast_int_expr
from .symbolic_prover.python_ast_helpers import _extract_re_flags as _extract_re_flags
from .symbolic_prover.python_ast_helpers import _guess_var_from_ast as _guess_var_from_ast
from .symbolic_prover.python_ast_helpers import _is_accept_body as _is_accept_body
from .symbolic_prover.python_ast_helpers import _is_reject_body as _is_reject_body
from .symbolic_prover.python_extractor import (
    _extract_python_constraints as _extract_python_constraints,
)
from .symbolic_prover.regex_engine import (
    _branch_is_strictly_anchored as _branch_is_strictly_anchored,
)
from .symbolic_prover.regex_engine import _eval_branch_regex as _eval_branch_regex
from .symbolic_prover.regex_engine import _eval_parsed_regex as _eval_parsed_regex
from .symbolic_prover.regex_engine import (
    _matches_node_positions as _matches_node_positions,
)
from .symbolic_prover.regex_engine import _node_allows_char as _node_allows_char
from .symbolic_prover.regex_engine import (
    _parse_regex_predicate as _parse_regex_predicate,
)
from .symbolic_prover.regex_engine import _ParsedRegex as _ParsedRegex
from .symbolic_prover.regex_engine import (
    _regex_is_strictly_anchored as _regex_is_strictly_anchored,
)
from .symbolic_prover.regex_engine import _RegexParser as _RegexParser
from .symbolic_prover.regex_engine import (
    _split_top_level_alt_spans as _split_top_level_alt_spans,
)
from .symbolic_prover.runner import extract_path_constraints as extract_path_constraints
from .symbolic_prover.runner import (
    prove_code_path_constraints as prove_code_path_constraints,
)
from .symbolic_prover.runner import solve_path_constraints as solve_path_constraints
from .symbolic_prover.z3_backend import (
    _compile_anchored_branch_z3 as _compile_anchored_branch_z3,
)
from .symbolic_prover.z3_backend import (
    _compile_regex_node_z3 as _compile_regex_node_z3,
)
from .symbolic_prover.z3_backend import (
    _compile_regex_pred_z3 as _compile_regex_pred_z3,
)
from .symbolic_prover.z3_backend import _solve_numeric_with_z3 as _solve_numeric_with_z3
from .symbolic_prover.z3_backend import _solve_string_with_z3 as _solve_string_with_z3
from .symbolic_prover.z3_backend import _z3_char_set as _z3_char_set
from .symbolic_prover.z3_backend import _z3_int_cmp as _z3_int_cmp
from .symbolic_prover.z3_backend import _z3_int_expr as _z3_int_expr
from .symbolic_prover.z3_backend import _z3_replace_all as _z3_replace_all
from .symbolic_prover.z3_backend import (
    _z3_string_exploit_expr as _z3_string_exploit_expr,
)
from .symbolic_prover.z3_backend import _z3_string_pred as _z3_string_pred

__all__ = [
    "ConstraintPredicate",
    "PathConstraintSet",
    "ProofStatus",
    "SolverKind",
    "SymbolicProofResult",
    "extract_path_constraints",
    "prove_code_path_constraints",
    "solve_path_constraints",
    "redact_secrets",
    "_sp_attr",
    "_BIN_OP_MAP",
    "_COMPARE_OP_MAP",
    "_GO_REGEX_MATCH_RE",
    "_HOST_PATH_RE",
    "_INT32_MAX",
    "_INT32_MIN",
    "_JAVA_PATTERN_MATCHES_RE",
    "_JS_REGEX_TEST_RE",
    "_MAX_FIELD_CHARS",
    "_MAX_PATTERN_LEN",
    "_MAX_QUANTIFIER",
    "_MAX_RE_DEPTH",
    "_MAX_RE_NODES",
    "_MULTILANG_ENDS_RE",
    "_MULTILANG_INCLUDES_RE",
    "_MULTILANG_INT_ASSIGN_RE",
    "_MULTILANG_INT_CMP_RE",
    "_MULTILANG_LEN_RE",
    "_MULTILANG_REPLACE_RE",
    "_MULTILANG_STARTS_RE",
    "_NEGATE_CMP",
    "_NUMERIC_SINKS",
    "_PHP_PREG_MATCH_RE",
    "_PYTHON_LANGS",
    "_SINK_KIND_ALIASES",
    "_SINK_REQUIRED_TRIGGERS",
    "_STRING_CANDIDATES",
    "_Z3_UNICODE_ESC_RE",
    "_ParsedRegex",
    "_RegexParser",
    "_UnsupportedConstraint",
    "_apply_transforms_py",
    "_ast_const_int",
    "_ast_const_str",
    "_ast_int_expr",
    "_branch_is_strictly_anchored",
    "_canonical_sink_kind",
    "_check_string_pred_py",
    "_cmp_int",
    "_collect_expr_vars",
    "_compile_anchored_branch_z3",
    "_compile_regex_node_z3",
    "_compile_regex_pred_z3",
    "_eval_branch_regex",
    "_eval_int_expr_py",
    "_eval_parsed_regex",
    "_extract_multilang_constraints",
    "_extract_python_constraints",
    "_extract_re_flags",
    "_generate_fallback_string_candidates",
    "_guess_var_from_ast",
    "_is_accept_body",
    "_is_numeric_mode",
    "_is_reject_body",
    "_json_safe",
    "_matches_node_positions",
    "_node_allows_char",
    "_numeric_target_and_inputs",
    "_parse_regex_predicate",
    "_prove_fallback_string_unsat",
    "_redact_str",
    "_redact_witness",
    "_regex_is_strictly_anchored",
    "_solve_numeric_with_fallback",
    "_solve_numeric_with_z3",
    "_solve_string_with_fallback",
    "_solve_string_with_z3",
    "_split_top_level_alt_spans",
    "_string_triggers_sink_py",
    "_unescape_z3_string",
    "_verify_numeric_witness_py",
    "_z3_char_set",
    "_z3_int_cmp",
    "_z3_int_expr",
    "_z3_replace_all",
    "_z3_string_exploit_expr",
    "_z3_string_pred",
]
