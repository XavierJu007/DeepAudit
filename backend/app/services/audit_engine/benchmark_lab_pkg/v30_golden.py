"""ShadowLens v30.0 6-language golden benchmark materialization and scoring."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from typing import Any

from . import _bl_attr
from .storage import _V30_GOLDEN_VERSION, _ratio, _sanitize_dict
from .v30_fixtures_core import _V30_GOLDEN_FIXTURES_CORE
from .v30_fixtures_web_systems import _V30_GOLDEN_FIXTURES_WEB_SYSTEMS

_V30_GOLDEN_FIXTURES: dict[str, dict[str, Any]] = {
    **_V30_GOLDEN_FIXTURES_CORE,
    **_V30_GOLDEN_FIXTURES_WEB_SYSTEMS,
}


def materialize_v30_golden_fixture(fixture_id: str, dest_dir: Path | str) -> Path:
    """Safely materialize one deterministic v30 golden benchmark fixture into ``dest_dir``."""
    fixtures = _bl_attr("_V30_GOLDEN_FIXTURES", _V30_GOLDEN_FIXTURES)
    spec = fixtures.get(fixture_id)
    if spec is None:
        known = ", ".join(sorted(fixtures))
        raise ValueError(f"Unknown v30 golden fixture '{fixture_id}' (expected one of: {known})")

    root = Path(dest_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    for rel_path, content in spec["files"].items():
        rel = Path(rel_path)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"Unsafe fixture path rejected: {rel_path}")
        target = (root / rel).resolve()
        if not target.is_relative_to(root):
            raise ValueError(f"Fixture path escapes destination directory: {rel_path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(content), encoding="utf-8")
    return root


def _match_v30_interproc_tp(
    tp: dict[str, Any], chains: list[dict[str, Any]]
) -> dict[str, Any] | None:
    sink_kind = str(tp["sink_kind"])
    entry_sym = str(tp["entry_symbol"])
    sink_sym = str(tp["sink_symbol"])
    min_hops = int(tp.get("min_hops") or 1)
    for chain in chains:
        if chain.get("sanitized"):
            continue
        if str(chain.get("sink_kind") or "") != sink_kind:
            continue
        hops = chain.get("hops") or []
        if len(hops) < min_hops:
            continue
        hop_names = [str(h.get("name") or "") for h in hops]
        if hop_names and hop_names[0] == entry_sym and hop_names[-1] == sink_sym:
            return chain
    return None


def _check_v30_negative_control(
    nc: dict[str, Any],
    chains: list[dict[str, Any]],
    framework_truth: Any,
) -> str | None:
    kind = str(nc["kind"])
    if kind == "interproc_no_chain":
        entry_sym = str(nc.get("entry_symbol") or "")
        sink_sym = str(nc.get("sink_symbol") or "")
        sink_kind = str(nc.get("sink_kind") or "")
        for chain in chains:
            if chain.get("sanitized"):
                continue
            if sink_kind and str(chain.get("sink_kind") or "") != sink_kind:
                continue
            hop_names = [str(h.get("name") or "") for h in (chain.get("hops") or ())]
            entry_hit = bool(entry_sym) and entry_sym in hop_names
            sink_hit = bool(sink_sym) and bool(hop_names) and hop_names[-1] == sink_sym
            if (
                (entry_sym and sink_sym and entry_hit and sink_hit)
                or (entry_sym and not sink_sym and entry_hit)
                or (sink_sym and not entry_sym and sink_hit)
            ):
                return f"Unexpected unsanitized chain reached {sink_sym or entry_sym} ({sink_kind})"
        return None

    if kind == "mybatis_parameterized":
        file_path = str(nc.get("file_path") or "")
        snippet_sub = str(nc.get("snippet_contains") or "")
        sites = [
            s
            for s in getattr(framework_truth, "sql_binding_sites", ())
            if s.file_path == file_path and snippet_sub in s.snippet
        ]
        if any(s.kind == "interpolated" for s in sites):
            return f"Parameterized MyBatis site {snippet_sub} misclassified as interpolated"
        if not any(s.kind == "parameterized" for s in sites):
            return f"Parameterized MyBatis site {snippet_sub} not extracted by framework_truth"
        return None

    return f"Unknown negative control kind: {kind}"


def run_v30_golden_benchmark() -> dict[str, Any]:
    """Run the v30.0 6-language golden benchmark against real Wave 1+2 engines."""
    from ..call_chain_engine import CallSupergraph
    from ..intelligence import CodeIndex
    from ..interproc_taint import build_interprocedural_taint_report
    from ..phase0_scheduler import run_phase0_dag
    from ..sanitizer_bypass_prover import prove_sanitizer_strength

    fixtures = _bl_attr("_V30_GOLDEN_FIXTURES", _V30_GOLDEN_FIXTURES)
    materialize = _bl_attr("materialize_v30_golden_fixture", materialize_v30_golden_fixture)
    match_tp = _bl_attr("_match_v30_interproc_tp", _match_v30_interproc_tp)
    check_nc = _bl_attr("_check_v30_negative_control", _check_v30_negative_control)

    fixture_results: list[dict[str, Any]] = []
    total_tp = 0
    total_fn = 0
    total_fp = 0
    total_nc = 0
    total_interproc_tp = 0
    matched_interproc_tp = 0
    total_san_cases = 0
    matched_san_cases = 0
    total_wall_ms = 0.0
    total_serial_sum_ms = 0.0

    for fixture_id, spec in fixtures.items():
        with tempfile.TemporaryDirectory(prefix=f"sl_v30_{fixture_id}_") as tmp:
            root = materialize(fixture_id, tmp)
            phase0 = asyncio.run(run_phase0_dag(root))
            idx = CodeIndex(root, db_path=root / ".code_index.db")
            try:
                idx.build()
                graph = CallSupergraph.from_code_index(idx)
            finally:
                idx.close()
            taint_report = build_interprocedural_taint_report(root, graph)

        chains = list(taint_report.get("chains") or ())
        sanitized_paths = list(taint_report.get("sanitized_paths") or ())

        tp_hits = 0
        tp_misses: list[str] = []
        for tp in spec["interproc_true_positives"]:
            total_interproc_tp += 1
            if match_tp(tp, chains) is not None:
                tp_hits += 1
                total_tp += 1
                matched_interproc_tp += 1
            else:
                total_fn += 1
                tp_misses.append(str(tp["id"]))

        nc_passed = 0
        nc_failures: list[dict[str, str]] = []
        for nc in spec["negative_controls"]:
            total_nc += 1
            reason = check_nc(nc, chains, phase0.framework_truth)
            if reason is None:
                nc_passed += 1
            else:
                total_fp += 1
                nc_failures.append({"id": str(nc["id"]), "reason": reason})

        san_hits = 0
        san_misses: list[dict[str, str]] = []
        for sc in spec["sanitizer_cases"]:
            total_san_cases += 1
            proof = prove_sanitizer_strength(
                str(sc["snippet"]),
                sink_kind=str(sc["sink_kind"]),
                lang=str(sc["lang"]),
            )
            if proof.verdict == sc["expected_verdict"]:
                san_hits += 1
                matched_san_cases += 1
            else:
                san_misses.append(
                    {
                        "id": str(sc["id"]),
                        "expected": str(sc["expected_verdict"]),
                        "actual": str(proof.verdict),
                        "mode": str(proof.static_assessment.get("execution_mode") or ""),
                    }
                )

        wall_ms = round(float(phase0.wall_ms or 0.0), 3)
        serial_sum_ms = round(sum(float(v) for v in (phase0.phase_timings_ms or {}).values()), 3)
        total_wall_ms += wall_ms
        total_serial_sum_ms += serial_sum_ms

        fixture_results.append(
            {
                "id": fixture_id,
                "language": spec["language"],
                "framework": spec["framework"],
                "true_positives": tp_hits,
                "expected_true_positives": len(spec["interproc_true_positives"]),
                "missed_true_positives": tp_misses,
                "negative_controls_passed": nc_passed,
                "negative_controls_total": len(spec["negative_controls"]),
                "negative_control_failures": nc_failures,
                "sanitizer_passed": san_hits,
                "sanitizer_total": len(spec["sanitizer_cases"]),
                "sanitizer_failures": san_misses,
                "unsanitized_chains_found": len(chains),
                "sanitized_paths_found": len(sanitized_paths),
                "phase0_wall_ms": wall_ms,
                "phase0_serial_sum_ms": serial_sum_ms,
                "phase0_errors": dict(phase0.errors),
                "parallel_vs_serial_speedup": (
                    round(serial_sum_ms / wall_ms, 4) if wall_ms > 0 else 0.0
                ),
            }
        )

    phase0_wall_ms = round(total_wall_ms, 3)
    phase0_serial_sum_ms = round(total_serial_sum_ms, 3)
    speedup = round(phase0_serial_sum_ms / phase0_wall_ms, 4) if phase0_wall_ms > 0 else 0.0

    return _sanitize_dict(
        {
            "version": _V30_GOLDEN_VERSION,
            "fixtures": fixture_results,
            "metrics": {
                "recall": _ratio(total_tp, total_tp + total_fn),
                "precision": _ratio(total_tp, total_tp + total_fp),
                "false_positive_rate": _ratio(total_fp, total_nc),
                "interproc_chain_recall": _ratio(matched_interproc_tp, total_interproc_tp),
                "sanitizer_bypass_accuracy": _ratio(matched_san_cases, total_san_cases),
                "phase0_wall_ms": phase0_wall_ms,
                "phase0_serial_sum_ms": phase0_serial_sum_ms,
                "parallel_vs_serial_speedup": speedup,
                "true_positives": total_tp,
                "false_positives": total_fp,
                "false_negatives": total_fn,
                "negative_controls_passed": total_nc - total_fp,
                "negative_controls_total": total_nc,
            },
        }
    )


__all__ = [
    "_V30_GOLDEN_FIXTURES",
    "_check_v30_negative_control",
    "_match_v30_interproc_tp",
    "materialize_v30_golden_fixture",
    "run_v30_golden_benchmark",
]
