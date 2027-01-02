"""Top-level orchestration combining static, structural, concrete, and symbolic proof."""

from __future__ import annotations

import re
from typing import Any

from ..sanitizer_semantics import assess_sanitizer
from ..symbolic_constraint_prover import prove_code_path_constraints
from . import _sbp_attr
from .ast_validator import _prepare_python_target
from .concrete_sandbox import _run_concrete_probes
from .models import (
    _MAX_FIELD_CHARS,
    _MAX_REASONING_CHARS,
    _MAX_SURVIVING_PAYLOADS,
    SanitizerProof,
    Verdict,
    _is_python_candidate,
    _normalize_sink_kind,
    _redact_and_cap,
)
from .structural import _safe_static_dict, _structural_findings


def prove_sanitizer_strength(
    snippet: str,
    *,
    sink_kind: str,
    lang: str | None = None,
    function_name: str = "",
    file_path: str = "",
    line: int = 0,
    allow_concrete_exec: bool = True,
) -> SanitizerProof:
    """Prove whether a sanitizer or guard snippet blocks adversarial bypass probes."""
    norm_sink = _sbp_attr("_normalize_sink_kind", _normalize_sink_kind)(sink_kind)
    raw_snippet = snippet or ""
    static_input = (
        raw_snippet
        if len(raw_snippet) <= 4096
        else re.sub(r"\w{128,}", lambda m: m.group(0)[:64], raw_snippet)
    )
    static_result = _sbp_attr("assess_sanitizer", assess_sanitizer)(
        static_input, sink_kind=sink_kind, lang=lang
    )
    base_static = static_result.to_dict()
    structural = _sbp_attr("_structural_findings", _structural_findings)(
        raw_snippet, norm_sink, lang
    )

    static_weak = static_result.classification == "weak_bypassable" or bool(structural)
    static_strong = static_result.classification == "strong" and not structural

    execution_mode = "static_only"
    concrete_outcome = "not_run"
    rejection_reason: str | None = None
    surviving: list[dict[str, str]] = []
    tested_count = 0
    concrete_errors = 0

    is_python_fn = _sbp_attr("_is_python_candidate", _is_python_candidate)
    if allow_concrete_exec and is_python_fn(raw_snippet, lang):
        code, entry_name, reject = _sbp_attr("_prepare_python_target", _prepare_python_target)(
            raw_snippet, function_name
        )
        if code is None or entry_name is None:
            execution_mode = "ast_rejected"
            rejection_reason = reject or "snippet rejected by AST allowlist"
        else:
            if not function_name and entry_name != "sanitizer_entry":
                function_name = entry_name
            run = _sbp_attr("_run_concrete_probes", _run_concrete_probes)(
                code, entry_name, norm_sink, raw_snippet
            )
            status = run["status"]
            if status == "ok":
                execution_mode = "concrete_sandbox"
                tested_count = int(run["tested_count"])
                concrete_errors = int(run["error_count"])
                surviving = list(run["surviving"])
                if surviving:
                    concrete_outcome = "bypassed"
                elif tested_count > 0 and concrete_errors == tested_count:
                    concrete_outcome = "errors"
                else:
                    concrete_outcome = "no_surviving_payloads"
            elif status == "timeout":
                execution_mode = "timeout"
                concrete_outcome = "timed_out"
                rejection_reason = str(run.get("reason", "concrete probe timed out"))
            else:
                execution_mode = "sandbox_error"
                concrete_outcome = "errors"
                rejection_reason = str(run.get("reason", "concrete probe failed"))

    if concrete_outcome == "bypassed":
        verdict: Verdict = "bypassable"
        confidence = 0.95 if static_weak else 0.92
        techniques = ", ".join(item["technique"] for item in surviving[:4])
        reasoning = (
            f"Concrete sandbox testing bypassed the {norm_sink} sanitizer on "
            f"{len(surviving)}/{tested_count} probe(s) (techniques: {techniques})."
        )
    elif (
        concrete_outcome == "no_surviving_payloads"
        and tested_count > 0
        and concrete_errors < tested_count
    ):
        if static_weak:
            verdict = "inconclusive"
            confidence = 0.55
            reasoning = (
                f"Static analysis flagged potential {norm_sink} weakness, but no concrete probe "
                f"survived across {tested_count} sandboxed input(s)."
            )
        else:
            verdict = "sound"
            confidence = 0.93 if static_strong else 0.85
            note = (
                " Runtime DNS/redirect behavior is outside pure sandbox scope."
                if norm_sink == "ssrf"
                else ""
            )
            reasoning = (
                f"No adversarial probe survived across {tested_count} sandboxed {norm_sink} "
                f"input(s) (static classification: {static_result.classification}).{note}"
            )
    elif static_weak:
        verdict = "bypassable"
        confidence = (
            0.85 if (static_result.classification == "weak_bypassable" and structural) else 0.82
        )
        reasons = [
            r for r in [static_result.bypass_reason, *(f["reason"] for f in structural)] if r
        ]
        joined = " ".join(reasons[:2])
        prefix = f"Concrete exec skipped ({rejection_reason}). " if rejection_reason else ""
        reasoning = (
            f"{prefix}Static/structural analysis indicates bypassable {norm_sink} guard: {joined}"
        )
    elif static_strong and execution_mode in {"static_only", "ast_rejected"}:
        verdict = "sound"
        confidence = 0.76 if execution_mode == "static_only" else 0.74
        prefix = f"Concrete exec skipped ({rejection_reason}); " if rejection_reason else ""
        reasoning = (
            f"{prefix}Static analysis classified the {norm_sink} guard as strong "
            f"({static_result.matched_pattern}) with no structural bypass indicators."
        )
    else:
        verdict = "inconclusive"
        confidence = 0.30 if execution_mode in {"timeout", "sandbox_error"} else 0.35
        if rejection_reason:
            reasoning = (
                f"Unable to conclusively prove {norm_sink} sanitizer strength: "
                f"{rejection_reason} (static classification: {static_result.classification})."
            )
        else:
            reasoning = (
                f"Static analysis was inconclusive for {norm_sink} "
                f"(classification: {static_result.classification}) and concrete proof did not run."
            )

    safe_static = _sbp_attr("_safe_static_dict", _safe_static_dict)(
        base_static,
        norm_sink=norm_sink,
        execution_mode=execution_mode,
        structural=structural,
        concrete_outcome=concrete_outcome,
        rejection_reason=rejection_reason,
    )

    redact_fn = _sbp_attr("_redact_and_cap", _redact_and_cap)
    max_field = _sbp_attr("_MAX_FIELD_CHARS", _MAX_FIELD_CHARS)
    max_reasoning = _sbp_attr("_MAX_REASONING_CHARS", _MAX_REASONING_CHARS)
    max_surviving = _sbp_attr("_MAX_SURVIVING_PAYLOADS", _MAX_SURVIVING_PAYLOADS)

    symbolic_proof: dict[str, Any] | None = None
    if raw_snippet.strip():
        try:
            sym_lang = (lang or "").strip() or (
                "python" if is_python_fn(raw_snippet, lang) else "generic"
            )
            sym_res = _sbp_attr("prove_code_path_constraints", prove_code_path_constraints)(
                raw_snippet,
                norm_sink,
                language=sym_lang,
                timeout_ms=500,
            )
            raw_sym = sym_res.to_dict()
            witness = raw_sym.get("witness_input")
            if isinstance(witness, str):
                raw_sym["witness_input"] = redact_fn(witness, max_field)
            raw_sym["unsat_core"] = [
                redact_fn(str(item), 120) for item in raw_sym.get("unsat_core", [])
            ]
            raw_sym["notes"] = [
                redact_fn(str(item), max_field) for item in raw_sym.get("notes", [])
            ]
            raw_sym["reason"] = redact_fn(str(raw_sym.get("reason", "")), max_reasoning)
            symbolic_proof = raw_sym
        except Exception:
            symbolic_proof = None

    proof_cls = _sbp_attr("SanitizerProof", SanitizerProof)
    return proof_cls(
        verdict=verdict,
        sink_kind=norm_sink,
        function_name=function_name,
        file_path=file_path,
        line=line,
        static_assessment=safe_static,
        surviving_payloads=surviving[:max_surviving],
        tested_payloads_count=tested_count,
        confidence=confidence,
        reasoning=redact_fn(reasoning, max_reasoning),
        symbolic_proof=symbolic_proof,
    )
