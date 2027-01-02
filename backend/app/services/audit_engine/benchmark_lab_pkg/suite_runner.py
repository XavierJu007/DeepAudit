"""Mode A offline & combined benchmark suite orchestration under the shared lock."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import _bl_attr
from .offline_checks import (
    _compute_v26_delta_vs_prior,
    _execute_v10_call_chain_benchmark,
    _execute_v26_adversarial_benchmark,
    _smoke_bizlogic_idor,
    _smoke_cross_service_bridges,
    _smoke_prompt_poisoning_defense,
    _smoke_reachable_sca,
)
from .storage import (
    MAX_BENCHMARK_HISTORY,
    BenchmarkAlreadyRunningError,
    BenchmarkSuite,
    _load_runs_sync,
    _offline_benchmark_lock,
    _sanitize_dict,
    _save_runs_atomic_sync,
    get_benchmark_store_path,
)
from .v14_corpus import (
    _evaluate_v14_corpus_metrics,
    _v14_corpus_passed,
    run_v14_cve_corpus_benchmark,
)
from .v31_frontier import run_v31_frontier_benchmark


def _run_offline_suite_sync(store_path: Path) -> dict[str, Any]:
    exec_v10 = _bl_attr("_execute_v10_call_chain_benchmark", _execute_v10_call_chain_benchmark)
    smoke_biz = _bl_attr("_smoke_bizlogic_idor", _smoke_bizlogic_idor)
    smoke_sca = _bl_attr("_smoke_reachable_sca", _smoke_reachable_sca)
    smoke_xsvc = _bl_attr("_smoke_cross_service_bridges", _smoke_cross_service_bridges)
    smoke_prompt = _bl_attr("_smoke_prompt_poisoning_defense", _smoke_prompt_poisoning_defense)
    exec_v26 = _bl_attr("_execute_v26_adversarial_benchmark", _execute_v26_adversarial_benchmark)
    run_v31 = _bl_attr("run_v31_frontier_benchmark", run_v31_frontier_benchmark)
    load_runs = _bl_attr("_load_runs_sync", _load_runs_sync)
    save_runs = _bl_attr("_save_runs_atomic_sync", _save_runs_atomic_sync)
    compute_delta = _bl_attr("_compute_v26_delta_vs_prior", _compute_v26_delta_vs_prior)
    max_history = _bl_attr("MAX_BENCHMARK_HISTORY", MAX_BENCHMARK_HISTORY)

    t0 = time.perf_counter()
    call_chain = exec_v10()
    smoke_checks = [
        smoke_biz(),
        smoke_sca(),
        smoke_xsvc(),
        smoke_prompt(),
    ]
    v26_adversarial = exec_v26()
    v31_frontier = run_v31()
    total_duration_ms = int(round((time.perf_counter() - t0) * 1000))

    existing = load_runs(store_path)
    v26_adversarial["delta_vs_prior"] = compute_delta(v26_adversarial, existing)

    cc_passed_cases = int(call_chain["tp"]) + int(call_chain["tn"])
    cc_total_cases = int(call_chain["total_cases"])
    cc_threshold_ok = (
        call_chain["recall"] >= 0.90
        and call_chain["precision"] >= 0.90
        and call_chain["guard_precision"] >= 0.90
    )
    smoke_passed = sum(1 for item in smoke_checks if item["passed"])
    smoke_total = len(smoke_checks)
    v26_overall = v26_adversarial.get("overall") or {}
    v26_passed_checks = int(v26_overall.get("tp") or 0) + int(v26_overall.get("tn") or 0)
    v26_total_checks = int(v26_overall.get("total_tps") or 0) + int(
        v26_overall.get("decoy_count") or 0
    )
    v26_ok = bool(v26_adversarial.get("passed"))
    v31_ok = bool(v31_frontier.get("passed"))
    v31_passed = int((v31_frontier.get("metrics") or {}).get("checks_passed") or 0)
    v31_total = int((v31_frontier.get("metrics") or {}).get("checks_total") or 0)
    all_passed = cc_threshold_ok and smoke_passed == smoke_total and v26_ok and v31_ok

    run_record: dict[str, Any] = _sanitize_dict(
        {
            "run_id": str(uuid.uuid4()),
            "created_at": datetime.now(UTC).isoformat(),
            "suite": "offline",
            "status": "passed" if all_passed else "failed",
            "duration_ms": total_duration_ms,
            "call_chain": call_chain,
            "smoke_checks": smoke_checks,
            "v26_adversarial": v26_adversarial,
            "v31_frontier": v31_frontier,
            "summary": {
                "passed_checks": cc_passed_cases + smoke_passed + v26_passed_checks + v31_passed,
                "total_checks": cc_total_cases + smoke_total + v26_total_checks + v31_total,
                "smoke_passed": smoke_passed,
                "smoke_total": smoke_total,
                "v31_frontier": v31_frontier,
                "all_passed": all_passed,
            },
        }
    )

    updated = [run_record, *existing][:max_history]
    save_runs(store_path, updated)
    return run_record


def _run_combined_suite_sync(store_path: Path) -> dict[str, Any]:
    exec_v10 = _bl_attr("_execute_v10_call_chain_benchmark", _execute_v10_call_chain_benchmark)
    smoke_biz = _bl_attr("_smoke_bizlogic_idor", _smoke_bizlogic_idor)
    smoke_sca = _bl_attr("_smoke_reachable_sca", _smoke_reachable_sca)
    smoke_xsvc = _bl_attr("_smoke_cross_service_bridges", _smoke_cross_service_bridges)
    smoke_prompt = _bl_attr("_smoke_prompt_poisoning_defense", _smoke_prompt_poisoning_defense)
    eval_v14 = _bl_attr("_evaluate_v14_corpus_metrics", _evaluate_v14_corpus_metrics)
    v14_passed = _bl_attr("_v14_corpus_passed", _v14_corpus_passed)
    exec_v26 = _bl_attr("_execute_v26_adversarial_benchmark", _execute_v26_adversarial_benchmark)
    run_v31 = _bl_attr("run_v31_frontier_benchmark", run_v31_frontier_benchmark)
    load_runs = _bl_attr("_load_runs_sync", _load_runs_sync)
    save_runs = _bl_attr("_save_runs_atomic_sync", _save_runs_atomic_sync)
    compute_delta = _bl_attr("_compute_v26_delta_vs_prior", _compute_v26_delta_vs_prior)
    max_history = _bl_attr("MAX_BENCHMARK_HISTORY", MAX_BENCHMARK_HISTORY)

    t0 = time.perf_counter()
    call_chain = exec_v10()
    smoke_checks = [
        smoke_biz(),
        smoke_sca(),
        smoke_xsvc(),
        smoke_prompt(),
    ]
    v14_metrics = eval_v14()
    v26_adversarial = exec_v26()
    v31_frontier = run_v31()
    total_duration_ms = int(round((time.perf_counter() - t0) * 1000))

    existing = load_runs(store_path)
    v26_adversarial["delta_vs_prior"] = compute_delta(v26_adversarial, existing)

    cc_passed_cases = int(call_chain["tp"]) + int(call_chain["tn"])
    cc_total_cases = int(call_chain["total_cases"])
    cc_threshold_ok = (
        call_chain["recall"] >= 0.90
        and call_chain["precision"] >= 0.90
        and call_chain["guard_precision"] >= 0.90
    )
    smoke_passed = sum(1 for item in smoke_checks if item["passed"])
    smoke_total = len(smoke_checks)
    v14_ok = v14_passed(v14_metrics)
    v14_truth_caught = int(
        round(
            float(v14_metrics["truth_conflict_catch_rate"]) * int(v14_metrics["total_truth_probes"])
        )
    )
    v26_overall = v26_adversarial.get("overall") or {}
    v26_passed_checks = int(v26_overall.get("tp") or 0) + int(v26_overall.get("tn") or 0)
    v26_total_checks = int(v26_overall.get("total_tps") or 0) + int(
        v26_overall.get("decoy_count") or 0
    )
    v26_ok = bool(v26_adversarial.get("passed"))
    v31_ok = bool(v31_frontier.get("passed"))
    v31_passed = int((v31_frontier.get("metrics") or {}).get("checks_passed") or 0)
    v31_total = int((v31_frontier.get("metrics") or {}).get("checks_total") or 0)
    all_passed = cc_threshold_ok and smoke_passed == smoke_total and v14_ok and v26_ok and v31_ok

    run_record: dict[str, Any] = _sanitize_dict(
        {
            "run_id": str(uuid.uuid4()),
            "created_at": datetime.now(UTC).isoformat(),
            "suite": "all",
            "status": "passed" if all_passed else "failed",
            "duration_ms": total_duration_ms,
            "call_chain": call_chain,
            "smoke_checks": smoke_checks,
            "v14_corpus": v14_metrics,
            "v26_adversarial": v26_adversarial,
            "v31_frontier": v31_frontier,
            "summary": {
                "passed_checks": (
                    cc_passed_cases
                    + smoke_passed
                    + int(v14_metrics["tp"])
                    + int(v14_metrics["tn"])
                    + v14_truth_caught
                    + v26_passed_checks
                    + v31_passed
                ),
                "total_checks": (
                    cc_total_cases
                    + smoke_total
                    + int(v14_metrics["total_true_positives"])
                    + int(v14_metrics["total_negative_controls"])
                    + int(v14_metrics["total_truth_probes"])
                    + v26_total_checks
                    + v31_total
                ),
                "smoke_passed": smoke_passed,
                "smoke_total": smoke_total,
                "v31_frontier": v31_frontier,
                "all_passed": all_passed,
            },
        }
    )

    updated = [run_record, *existing][:max_history]
    save_runs(store_path, updated)
    return run_record


async def run_offline_benchmark_suite(*, store_path: Path | None = None) -> dict[str, Any]:
    """Run deterministic offline benchmark suite under single-flight lock (409 if busy)."""
    lock: asyncio.Lock = _bl_attr("_offline_benchmark_lock", _offline_benchmark_lock)
    if lock.locked():
        raise BenchmarkAlreadyRunningError("Offline benchmark suite is already running.")
    get_store = _bl_attr("get_benchmark_store_path", get_benchmark_store_path)
    run_offline = _bl_attr("_run_offline_suite_sync", _run_offline_suite_sync)
    target: Path = store_path or get_store()
    async with lock:
        result: dict[str, Any] = await asyncio.to_thread(run_offline, target)
        return result


async def run_benchmark_suite_locked(
    *,
    suite: BenchmarkSuite = "offline",
    store_path: Path | None = None,
) -> dict[str, Any]:
    """Run the requested benchmark suite under the shared single-flight lock."""
    lock: asyncio.Lock = _bl_attr("_offline_benchmark_lock", _offline_benchmark_lock)
    if lock.locked():
        raise BenchmarkAlreadyRunningError("Offline benchmark suite is already running.")
    get_store = _bl_attr("get_benchmark_store_path", get_benchmark_store_path)
    target: Path = store_path or get_store()
    async with lock:
        if suite == "offline":
            run_offline = _bl_attr("_run_offline_suite_sync", _run_offline_suite_sync)
            offline_res: dict[str, Any] = await asyncio.to_thread(run_offline, target)
            return offline_res
        if suite == "v14_cve_corpus":
            run_v14 = _bl_attr("run_v14_cve_corpus_benchmark", run_v14_cve_corpus_benchmark)
            v14_res: dict[str, Any] = await asyncio.to_thread(run_v14, store_path=target)
            return v14_res
        run_combined = _bl_attr("_run_combined_suite_sync", _run_combined_suite_sync)
        combined_res: dict[str, Any] = await asyncio.to_thread(run_combined, target)
        return combined_res


__all__ = [
    "_run_combined_suite_sync",
    "_run_offline_suite_sync",
    "run_benchmark_suite_locked",
    "run_offline_benchmark_suite",
]
