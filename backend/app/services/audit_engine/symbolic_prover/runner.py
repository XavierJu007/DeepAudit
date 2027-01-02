"""Public extraction and solving entrypoints for the symbolic constraint prover."""

from __future__ import annotations

import time
from collections.abc import Callable

from . import _sp_attr
from .fallback_backend import _solve_numeric_with_fallback, _solve_string_with_fallback
from .models import (
    _PYTHON_LANGS,
    PathConstraintSet,
    SymbolicProofResult,
    _canonical_sink_kind,
    _is_numeric_mode,
    _UnsupportedConstraint,
)
from .multilang_extractor import _extract_multilang_constraints
from .python_extractor import _extract_python_constraints
from .z3_backend import _solve_numeric_with_z3, _solve_string_with_z3


def extract_path_constraints(
    code: str,
    *,
    language: str = "python",
    var_name: str | None = None,
) -> PathConstraintSet:
    """Extract path constraints and transforms from source code without executing it."""
    snippet = code or ""
    lang_norm = (language or "python").strip().lower()
    extract_py: Callable[..., PathConstraintSet] = _sp_attr(
        "_extract_python_constraints", _extract_python_constraints
    )
    extract_ml: Callable[..., PathConstraintSet] = _sp_attr(
        "_extract_multilang_constraints", _extract_multilang_constraints
    )
    if lang_norm in _PYTHON_LANGS:
        try:
            return extract_py(snippet, var_name=var_name)
        except SyntaxError:
            cs = extract_ml(snippet, language=language, var_name=var_name)
            cs.notes.append("Python AST parse failed; fell back to structural guard extraction")
            return cs
    return extract_ml(snippet, language=language, var_name=var_name)


def solve_path_constraints(
    constraints: PathConstraintSet,
    sink_kind: str,
    *,
    timeout_ms: int = 1500,
    force_fallback: bool = False,
) -> SymbolicProofResult:
    """Solve extracted path constraints for a bypass witness or unsat core."""
    t0 = time.monotonic()
    canonical_sink: Callable[[str], str] = _sp_attr("_canonical_sink_kind", _canonical_sink_kind)
    norm_sink = canonical_sink(sink_kind)
    total_preds = len(constraints.predicates) + len(constraints.transforms)

    if total_preds == 0:
        return SymbolicProofResult(
            status="unknown",
            solver="python_fallback" if force_fallback else "z3",
            witness_input=None,
            unsat_core=[],
            sink_kind=norm_sink,
            predicates_count=0,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            notes=list(constraints.notes),
            reason="No extractable path constraints or sanitizer transforms.",
        )

    if constraints.has_unsupported and not constraints.predicates and not constraints.transforms:
        return SymbolicProofResult(
            status="unknown",
            solver="python_fallback" if force_fallback else "z3",
            witness_input=None,
            unsat_core=[],
            sink_kind=norm_sink,
            predicates_count=0,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            notes=list(constraints.notes),
            reason="Only unsupported guard constructs were found.",
        )

    is_numeric: Callable[[PathConstraintSet, str], bool] = _sp_attr(
        "_is_numeric_mode", _is_numeric_mode
    )
    numeric_mode = is_numeric(constraints, norm_sink)
    notes = list(constraints.notes)

    if not force_fallback:
        try:
            import z3  # type: ignore[import-untyped]
        except ImportError:
            notes.append("z3 unavailable; invoked python_fallback")
        else:
            try:
                if numeric_mode:
                    solve_num_z3: Callable[..., SymbolicProofResult] = _sp_attr(
                        "_solve_numeric_with_z3", _solve_numeric_with_z3
                    )
                    return solve_num_z3(z3, constraints, norm_sink, timeout_ms, t0)
                solve_str_z3: Callable[..., SymbolicProofResult] = _sp_attr(
                    "_solve_string_with_z3", _solve_string_with_z3
                )
                return solve_str_z3(z3, constraints, norm_sink, timeout_ms, t0)
            except (_UnsupportedConstraint, z3.Z3Exception, ValueError, TypeError) as exc:
                notes.append(f"z3 fallback ({type(exc).__name__}): {exc}")

    if numeric_mode:
        solve_num_fb: Callable[..., SymbolicProofResult] = _sp_attr(
            "_solve_numeric_with_fallback", _solve_numeric_with_fallback
        )
        return solve_num_fb(constraints, norm_sink, timeout_ms, t0, notes)
    solve_str_fb: Callable[..., SymbolicProofResult] = _sp_attr(
        "_solve_string_with_fallback", _solve_string_with_fallback
    )
    return solve_str_fb(constraints, norm_sink, timeout_ms, t0, notes)


def prove_code_path_constraints(
    code: str,
    sink_kind: str,
    *,
    language: str = "python",
    var_name: str | None = None,
    timeout_ms: int = 1500,
    force_fallback: bool = False,
) -> SymbolicProofResult:
    """Convenience helper extracting path constraints from code and solving them."""
    extract_fn: Callable[..., PathConstraintSet] = _sp_attr(
        "extract_path_constraints", extract_path_constraints
    )
    solve_fn: Callable[..., SymbolicProofResult] = _sp_attr(
        "solve_path_constraints", solve_path_constraints
    )
    constraints = extract_fn(code, language=language, var_name=var_name)
    return solve_fn(
        constraints,
        sink_kind,
        timeout_ms=timeout_ms,
        force_fallback=force_fallback,
    )
