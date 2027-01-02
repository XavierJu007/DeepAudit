"""Wave 14D deterministic 4-stack CVE corpus benchmark evaluator and runner."""

from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..telemetry_analytics import sanitize_telemetry_text
from . import _bl_attr
from .storage import (
    _FULLSTACK_DETECTOR_KINDS,
    _PROTECTED_ROUTE_STATUSES,
    _STRONG_GUARD_STATUSES,
    _V14_CORPUS_DIR,
    MAX_BENCHMARK_HISTORY,
    _load_runs_sync,
    _ratio,
    _ratio_f1,
    _sanitize_dict,
    _save_runs_atomic_sync,
    get_benchmark_store_path,
)


def _match_v14_tp(tp: dict[str, Any], ctx: dict[str, Any]) -> bool:
    kind = str(tp.get("detector_kind") or "")
    raw_match = tp.get("match")
    match: dict[str, Any] = raw_match if isinstance(raw_match, dict) else {}
    if kind == "truth_sql_interpolated":
        target_fp = str(match.get("file_path") or tp.get("file_path") or "")
        snippet_sub = str(match.get("snippet_contains") or "")
        return any(
            site.kind == "interpolated"
            and site.file_path == target_fp
            and snippet_sub in site.snippet
            for site in ctx["truth"].sql_binding_sites
        )
    if kind == "second_order_chain":
        target_name = str(match.get("target_name") or "")
        sink_kind = str(match.get("sink_kind") or "")
        return any(
            chain.target_name == target_name and chain.read_sink.sink_kind == sink_kind
            for chain in ctx["second_order"].second_order_chains
        )
    if kind == "business_logic_anomaly":
        a_kind = str(match.get("kind") or "")
        a_path = str(match.get("path") or "")
        return any(
            item.get("kind") == a_kind and item.get("path") == a_path
            for item in ctx["business_logic"]
        )
    if kind == "gadget_reachable":
        gadget_id = str(match.get("gadget_id") or "")
        return any(
            item.get("gadget_id") == gadget_id
            and item.get("classification") == "gadget_chain_reachable"
            for item in ctx["gadgets"].get("gadgets", ())
        )
    if kind == "frontend_only_authz_gap":
        backend_path = str(match.get("backend_path") or "")
        fe_file = str(tp.get("file_path") or "")
        return any(
            item.get("backend_path") == backend_path and item.get("frontend_file") == fe_file
            for item in ctx["fullstack"].get("frontend_only_authz_gaps", ())
        )
    if kind == "stored_dom_xss_candidate":
        fe_file = str(tp.get("file_path") or "")
        sink_type = str(match.get("sink_type") or "")
        backend_path = str(match.get("backend_path") or "")
        return any(
            item.get("frontend_file") == fe_file
            and item.get("sink_type") == sink_type
            and item.get("backend_path") == backend_path
            for item in ctx["fullstack"].get("stored_dom_xss_candidates", ())
        )
    if kind == "client_sink":
        fe_file = str(tp.get("file_path") or "")
        sink_kind = str(match.get("kind") or "")
        return any(
            item.get("file_path") == fe_file and item.get("kind") == sink_kind
            for item in ctx["fullstack"].get("client_sinks", ())
        )
    return False


def _check_v14_negative_control_fp(nc: dict[str, Any], ctx: dict[str, Any]) -> str | None:
    kind = str(nc.get("kind") or "")
    file_path = str(nc.get("file_path") or "")
    raw_match = nc.get("match")
    match: dict[str, Any] = raw_match if isinstance(raw_match, dict) else {}
    truth = ctx["truth"]
    routes = ctx["routes"]
    second_order = ctx["second_order"]
    business_logic = ctx["business_logic"]
    gadgets = ctx["gadgets"].get("gadgets", ())
    fullstack = ctx["fullstack"]
    graph = ctx["graph"]

    if kind == "dead_code_zero_callers":
        symbol_name = str(match.get("symbol") or "")
        matched_sids = [
            sid
            for sid, sym in graph.symbols.items()
            if sym.file_path == file_path and sym.name == symbol_name
        ]
        if not matched_sids:
            return f"Symbol {symbol_name} missing from CallSupergraph"
        caller_count = sum(len(graph.in_edges.get(sid, ())) for sid in matched_sids)
        return f"Expected 0 callers, got {caller_count}" if caller_count > 0 else None

    if kind == "feature_flag_disabled":
        flag_key = str(match.get("flag_key") or "")
        expected_enabled = bool(match.get("expected_enabled", False))
        flag = truth.feature_flags.get(flag_key)
        if not isinstance(flag, dict) or bool(flag.get("enabled")) is not expected_enabled:
            return f"Feature flag {flag_key} not recorded as enabled={expected_enabled}"
        return None

    if kind == "catch_all_auth_protected":
        protected_path = str(match.get("protected_path") or "")
        has_catch_all = any(
            r.auth_required and r.pattern.strip() in ("/**", "/*", "*") for r in truth.filter_rules
        )
        if not has_catch_all:
            return "Missing catch-all auth_required filter rule"
        if protected_path in truth.anonymous_paths:
            return f"{protected_path} erroneously listed in anonymous_paths"
        return None

    if kind == "server_only_storage":
        target_name = str(match.get("target_name") or "")
        if any(c.target_name == target_name for c in second_order.second_order_chains):
            return f"{target_name} erroneously emitted as 2nd-order chain"
        if not any(f.target_name == target_name for f in second_order.server_only_storage_facts):
            return f"{target_name} missing from server_only_storage_facts"
        return None

    if kind == "parameterized_sql":
        snippet_sub = str(match.get("snippet_contains") or "")
        sites = [
            s
            for s in truth.sql_binding_sites
            if s.file_path == file_path and snippet_sub in s.snippet
        ]
        if any(s.kind == "interpolated" for s in sites):
            return f"Parameterized site containing {snippet_sub} misclassified as interpolated"
        if not any(s.kind == "parameterized" for s in sites):
            return f"Parameterized site containing {snippet_sub} not detected"
        return None

    if kind == "safe_gadget_loader":
        gadget_id = str(match.get("gadget_id") or "")
        prefix = f"{file_path}:"
        for item in gadgets:
            if item.get("gadget_id") == gadget_id and any(
                str(ev).startswith(prefix) for ev in (item.get("sink_evidence") or ())
            ):
                return f"Safe loader {file_path} flagged in {gadget_id} sink_evidence"
        return None

    if kind == "guarded_route_no_idor":
        route_path = str(match.get("path") or "")
        matched_routes = [r for r in routes if r.get("path") == route_path]
        if not matched_routes:
            return f"Guarded route {route_path} not extracted"
        if not any(r.get("guard_status") in _PROTECTED_ROUTE_STATUSES for r in matched_routes):
            return f"Guarded route {route_path} lost auth guard status"
        if any(
            a.get("path") == route_path
            and a.get("kind") in {"horizontal_idor_candidate", "sibling_missing_authz"}
            for a in business_logic
        ):
            return f"Guarded route {route_path} falsely flagged for IDOR/missing authz"
        return None

    if kind == "parameterized_sql_no_chain":
        target_name = str(match.get("target_name") or "")
        if any(c.target_name == target_name for c in second_order.second_order_chains):
            return f"Parameterized table {target_name} erroneously emitted as 2nd-order chain"
        return None

    if kind == "guarded_route_no_authz_gap":
        route_path = str(match.get("backend_path") or match.get("path") or "")
        matched_routes = [r for r in routes if r.get("path") == route_path]
        if not matched_routes:
            return f"Guarded route {route_path} not extracted"
        if not any(r.get("guard_status") in _STRONG_GUARD_STATUSES for r in matched_routes):
            return f"Guarded route {route_path} missing explicit/router_inherited guard"
        if any(
            g.get("backend_path") == route_path
            for g in fullstack.get("frontend_only_authz_gaps", ())
        ):
            return f"Guarded route {route_path} falsely flagged as frontend_only_authz_gap"
        if any(
            a.get("path") == route_path
            and a.get("kind") in {"sibling_missing_authz", "workflow_guard_missing"}
            for a in business_logic
        ):
            return f"Guarded route {route_path} falsely flagged for missing authz"
        return None

    if kind == "sanitized_dom_sink":
        if any(
            item.get("frontend_file") == file_path
            for item in fullstack.get("stored_dom_xss_candidates", ())
        ):
            return f"Sanitized sink in {file_path} falsely flagged as stored_dom_xss_candidate"
        return None

    return f"Unknown negative control kind: {kind}"


def _evaluate_v14_corpus_metrics() -> dict[str, Any]:
    from ..business_logic_analyzer import analyze_business_logic_anomalies
    from ..call_chain_engine import CallSupergraph
    from ..framework_truth import check_finding_against_truth, extract_framework_truth
    from ..fullstack_analyzer import analyze_fullstack_gaps
    from ..intelligence import CodeIndex
    from ..reachable_sca import analyze_gadget_reachability
    from ..route_matrix import extract_route_matrix
    from ..second_order_bridge import build_second_order_bridges

    corpus_dir = _bl_attr("_V14_CORPUS_DIR", _V14_CORPUS_DIR)
    match_tp = _bl_attr("_match_v14_tp", _match_v14_tp)
    check_nc_fp = _bl_attr("_check_v14_negative_control_fp", _check_v14_negative_control_fp)

    t0 = time.perf_counter()
    gt_path = corpus_dir / "ground_truth.json"
    if not gt_path.is_file():
        raise FileNotFoundError("v14 CVE corpus ground_truth.json is unavailable")
    ground_truth = json.loads(gt_path.read_text(encoding="utf-8"))
    stacks = [str(s) for s in ground_truth.get("stacks", ())]
    true_positives = [tp for tp in ground_truth.get("true_positives", ()) if isinstance(tp, dict)]
    negative_controls = [
        nc for nc in ground_truth.get("negative_controls", ()) if isinstance(nc, dict)
    ]
    truth_probes = [p for p in ground_truth.get("truth_probes", ()) if isinstance(p, dict)]

    stack_contexts: dict[str, dict[str, Any]] = {}
    for stack in stacks:
        stack_root = corpus_dir / stack
        truth = extract_framework_truth(stack_root)
        rm = extract_route_matrix(stack_root)
        routes = list(rm.get("routes") or ())
        idx = CodeIndex(stack_root)
        try:
            idx.build()
            graph = CallSupergraph.from_code_index(idx)
        finally:
            idx.close()
        second_order = build_second_order_bridges(
            stack_root, route_matrix=rm, call_supergraph=graph
        )
        business_logic = analyze_business_logic_anomalies(stack_root, routes)
        gadgets = analyze_gadget_reachability(stack_root, call_supergraph=graph)
        fullstack = analyze_fullstack_gaps(stack_root, route_matrix=rm)
        stack_contexts[stack] = {
            "truth": truth,
            "route_matrix": rm,
            "routes": routes,
            "graph": graph,
            "second_order": second_order,
            "business_logic": business_logic,
            "gadgets": gadgets,
            "fullstack": fullstack,
        }

    matched_tps: list[dict[str, Any]] = []
    missed_tps: list[dict[str, Any]] = []
    false_positives: list[dict[str, Any]] = []
    per_stack: dict[str, dict[str, Any]] = {
        stack: {
            "tp": 0,
            "fn": 0,
            "tn": 0,
            "fp": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
        }
        for stack in stacks
    }

    for tp in true_positives:
        stack = str(tp.get("stack") or "")
        ctx = stack_contexts.get(stack)
        record = {
            "id": str(tp.get("id") or ""),
            "stack": stack,
            "category": str(tp.get("category") or ""),
            "severity": str(tp.get("severity") or ""),
            "detector_kind": str(tp.get("detector_kind") or ""),
            "file_path": str(tp.get("file_path") or ""),
        }
        if ctx is not None and match_tp(tp, ctx):
            matched_tps.append(record)
            per_stack[stack]["tp"] += 1
        else:
            missed_tps.append(record)
            if stack in per_stack:
                per_stack[stack]["fn"] += 1

    for nc in negative_controls:
        stack = str(nc.get("stack") or "")
        ctx = stack_contexts.get(stack)
        reason = "Stack context missing" if ctx is None else check_nc_fp(nc, ctx)
        if reason is None:
            per_stack[stack]["tn"] += 1
        else:
            false_positives.append(
                {
                    "id": str(nc.get("id") or ""),
                    "stack": stack,
                    "kind": str(nc.get("kind") or ""),
                    "file_path": str(nc.get("file_path") or ""),
                    "reason": sanitize_telemetry_text(reason, max_len=240),
                }
            )
            if stack in per_stack:
                per_stack[stack]["fp"] += 1

    truth_caught = 0
    for probe in truth_probes:
        stack = str(probe.get("stack") or "")
        expected_code = str(probe.get("expected_conflict_code") or "")
        finding = probe.get("finding")
        ctx = stack_contexts.get(stack)
        if ctx is None or not isinstance(finding, dict):
            continue
        conflicts = check_finding_against_truth(finding, ctx["truth"])
        if any(conflict.code == expected_code for conflict in conflicts):
            truth_caught += 1

    for bucket in per_stack.values():
        s_prec = _ratio(bucket["tp"], bucket["tp"] + bucket["fp"])
        s_rec = _ratio(bucket["tp"], bucket["tp"] + bucket["fn"])
        bucket["precision"] = s_prec
        bucket["recall"] = s_rec
        bucket["f1"] = _ratio_f1(s_prec, s_rec)

    matched_ids = {item["id"] for item in matched_tps}
    tp_count = len(matched_tps)
    fn_count = len(missed_tps)
    fp_count = len(false_positives)
    tn_count = len(negative_controls) - fp_count

    precision = _ratio(tp_count, tp_count + fp_count)
    recall = _ratio(tp_count, tp_count + fn_count)
    f1 = _ratio_f1(precision, recall)

    high_crit_tps = [
        tp for tp in true_positives if str(tp.get("severity") or "").lower() in {"high", "critical"}
    ]
    so_tps = [tp for tp in true_positives if tp.get("detector_kind") == "second_order_chain"]
    bl_tps = [tp for tp in true_positives if tp.get("detector_kind") == "business_logic_anomaly"]
    gad_tps = [tp for tp in true_positives if tp.get("detector_kind") == "gadget_reachable"]
    fs_tps = [tp for tp in true_positives if tp.get("detector_kind") in _FULLSTACK_DETECTOR_KINDS]

    duration_ms = int(round((time.perf_counter() - t0) * 1000))
    return _sanitize_dict(
        {
            "total_true_positives": len(true_positives),
            "total_negative_controls": len(negative_controls),
            "total_truth_probes": len(truth_probes),
            "tp": tp_count,
            "fn": fn_count,
            "tn": tn_count,
            "fp": fp_count,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "high_crit_recall": _ratio(
                sum(1 for tp in high_crit_tps if tp.get("id") in matched_ids), len(high_crit_tps)
            ),
            "negative_control_fp_rate": _ratio(fp_count, len(negative_controls)),
            "truth_conflict_catch_rate": _ratio(truth_caught, len(truth_probes)),
            "second_order_recall": _ratio(
                sum(1 for tp in so_tps if tp.get("id") in matched_ids), len(so_tps)
            ),
            "business_logic_recall": _ratio(
                sum(1 for tp in bl_tps if tp.get("id") in matched_ids), len(bl_tps)
            ),
            "gadget_recall": _ratio(
                sum(1 for tp in gad_tps if tp.get("id") in matched_ids), len(gad_tps)
            ),
            "fullstack_gap_recall": _ratio(
                sum(1 for tp in fs_tps if tp.get("id") in matched_ids), len(fs_tps)
            ),
            "per_stack": per_stack,
            "matched_tps": matched_tps,
            "missed_tps": missed_tps,
            "false_positives": false_positives,
            "duration_ms": duration_ms,
        }
    )


def _v14_corpus_passed(metrics: dict[str, Any]) -> bool:
    return (
        float(metrics["precision"]) >= 0.90
        and float(metrics["recall"]) >= 0.90
        and float(metrics["negative_control_fp_rate"]) == 0.0
        and float(metrics["truth_conflict_catch_rate"]) >= 0.90
    )


def run_v14_cve_corpus_benchmark(*, store_path: Path | None = None) -> dict[str, Any]:
    """Run the Wave 14 deterministic 4-stack CVE corpus benchmark and persist the run."""
    get_store = _bl_attr("get_benchmark_store_path", get_benchmark_store_path)
    eval_v14 = _bl_attr("_evaluate_v14_corpus_metrics", _evaluate_v14_corpus_metrics)
    v14_passed = _bl_attr("_v14_corpus_passed", _v14_corpus_passed)
    load_runs = _bl_attr("_load_runs_sync", _load_runs_sync)
    save_runs = _bl_attr("_save_runs_atomic_sync", _save_runs_atomic_sync)
    max_history = _bl_attr("MAX_BENCHMARK_HISTORY", MAX_BENCHMARK_HISTORY)

    target = store_path or get_store()
    metrics = eval_v14()
    passed = v14_passed(metrics)
    total_checks = (
        int(metrics["total_true_positives"])
        + int(metrics["total_negative_controls"])
        + int(metrics["total_truth_probes"])
    )
    truth_caught = int(
        round(float(metrics["truth_conflict_catch_rate"]) * int(metrics["total_truth_probes"]))
    )
    passed_checks = int(metrics["tp"]) + int(metrics["tn"]) + truth_caught

    run_record: dict[str, Any] = _sanitize_dict(
        {
            **metrics,
            "run_id": str(uuid.uuid4()),
            "created_at": datetime.now(UTC).isoformat(),
            "suite": "v14_cve_corpus",
            "status": "passed" if passed else "failed",
            "v14_corpus": metrics,
            "summary": {
                "passed_checks": passed_checks,
                "total_checks": total_checks,
                "smoke_passed": truth_caught,
                "smoke_total": int(metrics["total_truth_probes"]),
                "all_passed": passed,
            },
        }
    )

    existing = load_runs(target)
    updated = [run_record, *existing][:max_history]
    save_runs(target, updated)
    return run_record


__all__ = [
    "_check_v14_negative_control_fp",
    "_evaluate_v14_corpus_metrics",
    "_match_v14_tp",
    "_v14_corpus_passed",
    "run_v14_cve_corpus_benchmark",
]
