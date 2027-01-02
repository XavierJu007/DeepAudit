"""Dual-Mode Benchmark Lab service (Wave 12C).

Mode A — Offline Deterministic Benchmark Suite:
  Runs the 25-case multi-language call-chain benchmark plus deterministic smoke
  assertions for Wave 11C Business Logic / IDOR, Wave 11C Reachable SCA,
  Wave 12B Cross-Service Bridges & IaC manifests, and Wave 12B Anti-Prompt-Poisoning
  under a single-flight ``asyncio.Lock``. Persists sanitized JSON history
  (capped at 30 runs, atomic write) to ``backend/data/benchmark_lab_runs.json``
  with zero Alembic migrations and zero host-path/secret leakage.

Mode B — Model / Prompt A/B Historical Comparison:
  Aggregates RBAC-filtered ``AgentTask`` rows grouped by
  ``(model, prompt_template_name, audit_profile, engine_mode)``.
"""

from __future__ import annotations

from .benchmark_lab_pkg import _bl_attr as _bl_attr
from .benchmark_lab_pkg.model_comparison import (
    _extract_prompt_template_name as _extract_prompt_template_name,
)
from .benchmark_lab_pkg.model_comparison import _extract_task_model as _extract_task_model
from .benchmark_lab_pkg.model_comparison import _task_duration_ms as _task_duration_ms
from .benchmark_lab_pkg.model_comparison import (
    build_model_prompt_comparison as build_model_prompt_comparison,
)
from .benchmark_lab_pkg.offline_checks import (
    _compute_v26_delta_vs_prior as _compute_v26_delta_vs_prior,
)
from .benchmark_lab_pkg.offline_checks import (
    _execute_v10_call_chain_benchmark as _execute_v10_call_chain_benchmark,
)
from .benchmark_lab_pkg.offline_checks import (
    _execute_v26_adversarial_benchmark as _execute_v26_adversarial_benchmark,
)
from .benchmark_lab_pkg.offline_checks import (
    _run_v10_multilang_benchmark_in_process as _run_v10_multilang_benchmark_in_process,
)
from .benchmark_lab_pkg.offline_checks import (
    _run_v10_multilang_benchmark_subprocess as _run_v10_multilang_benchmark_subprocess,
)
from .benchmark_lab_pkg.offline_checks import _smoke_bizlogic_idor as _smoke_bizlogic_idor
from .benchmark_lab_pkg.offline_checks import (
    _smoke_cross_service_bridges as _smoke_cross_service_bridges,
)
from .benchmark_lab_pkg.offline_checks import (
    _smoke_prompt_poisoning_defense as _smoke_prompt_poisoning_defense,
)
from .benchmark_lab_pkg.offline_checks import _smoke_reachable_sca as _smoke_reachable_sca
from .benchmark_lab_pkg.storage import _BACKEND_DIR as _BACKEND_DIR
from .benchmark_lab_pkg.storage import _BENCHMARK_SCRIPT as _BENCHMARK_SCRIPT
from .benchmark_lab_pkg.storage import _DYNAMIC_VERIFIED_TIERS as _DYNAMIC_VERIFIED_TIERS
from .benchmark_lab_pkg.storage import _FULLSTACK_DETECTOR_KINDS as _FULLSTACK_DETECTOR_KINDS
from .benchmark_lab_pkg.storage import _PROTECTED_ROUTE_STATUSES as _PROTECTED_ROUTE_STATUSES
from .benchmark_lab_pkg.storage import _SENSITIVE_KEY_TOKENS as _SENSITIVE_KEY_TOKENS
from .benchmark_lab_pkg.storage import _STRONG_GUARD_STATUSES as _STRONG_GUARD_STATUSES
from .benchmark_lab_pkg.storage import _V14_CORPUS_DIR as _V14_CORPUS_DIR
from .benchmark_lab_pkg.storage import _V26_BENCHMARK_SCRIPT as _V26_BENCHMARK_SCRIPT
from .benchmark_lab_pkg.storage import _V30_GOLDEN_VERSION as _V30_GOLDEN_VERSION
from .benchmark_lab_pkg.storage import DEFAULT_COMPARE_LIMIT as DEFAULT_COMPARE_LIMIT
from .benchmark_lab_pkg.storage import MAX_BENCHMARK_HISTORY as MAX_BENCHMARK_HISTORY
from .benchmark_lab_pkg.storage import MAX_COMPARE_LIMIT as MAX_COMPARE_LIMIT
from .benchmark_lab_pkg.storage import (
    BenchmarkAlreadyRunningError as BenchmarkAlreadyRunningError,
)
from .benchmark_lab_pkg.storage import BenchmarkSuite as BenchmarkSuite
from .benchmark_lab_pkg.storage import _load_runs_sync as _load_runs_sync
from .benchmark_lab_pkg.storage import _offline_benchmark_lock as _offline_benchmark_lock
from .benchmark_lab_pkg.storage import _ratio as _ratio
from .benchmark_lab_pkg.storage import _ratio_f1 as _ratio_f1
from .benchmark_lab_pkg.storage import _sanitize_dict as _sanitize_dict
from .benchmark_lab_pkg.storage import _sanitize_nested as _sanitize_nested
from .benchmark_lab_pkg.storage import _save_runs_atomic_sync as _save_runs_atomic_sync
from .benchmark_lab_pkg.storage import get_benchmark_store_path as get_benchmark_store_path
from .benchmark_lab_pkg.storage import (
    is_offline_benchmark_running as is_offline_benchmark_running,
)
from .benchmark_lab_pkg.storage import (
    list_offline_benchmark_runs as list_offline_benchmark_runs,
)
from .benchmark_lab_pkg.suite_runner import _run_combined_suite_sync as _run_combined_suite_sync
from .benchmark_lab_pkg.suite_runner import _run_offline_suite_sync as _run_offline_suite_sync
from .benchmark_lab_pkg.suite_runner import (
    run_benchmark_suite_locked as run_benchmark_suite_locked,
)
from .benchmark_lab_pkg.suite_runner import (
    run_offline_benchmark_suite as run_offline_benchmark_suite,
)
from .benchmark_lab_pkg.v14_corpus import (
    _check_v14_negative_control_fp as _check_v14_negative_control_fp,
)
from .benchmark_lab_pkg.v14_corpus import (
    _evaluate_v14_corpus_metrics as _evaluate_v14_corpus_metrics,
)
from .benchmark_lab_pkg.v14_corpus import _match_v14_tp as _match_v14_tp
from .benchmark_lab_pkg.v14_corpus import _v14_corpus_passed as _v14_corpus_passed
from .benchmark_lab_pkg.v14_corpus import (
    run_v14_cve_corpus_benchmark as run_v14_cve_corpus_benchmark,
)
from .benchmark_lab_pkg.v30_golden import _V30_GOLDEN_FIXTURES as _V30_GOLDEN_FIXTURES
from .benchmark_lab_pkg.v30_golden import (
    _check_v30_negative_control as _check_v30_negative_control,
)
from .benchmark_lab_pkg.v30_golden import _match_v30_interproc_tp as _match_v30_interproc_tp
from .benchmark_lab_pkg.v30_golden import (
    materialize_v30_golden_fixture as materialize_v30_golden_fixture,
)
from .benchmark_lab_pkg.v30_golden import (
    run_v30_golden_benchmark as run_v30_golden_benchmark,
)
from .benchmark_lab_pkg.v31_frontier import (
    _build_taint_report_for_files as _build_taint_report_for_files,
)
from .benchmark_lab_pkg.v31_frontier import _write_benchmark_files as _write_benchmark_files
from .benchmark_lab_pkg.v31_frontier import (
    run_v31_frontier_benchmark as run_v31_frontier_benchmark,
)

__all__ = [
    "BenchmarkAlreadyRunningError",
    "BenchmarkSuite",
    "DEFAULT_COMPARE_LIMIT",
    "MAX_BENCHMARK_HISTORY",
    "MAX_COMPARE_LIMIT",
    "_BACKEND_DIR",
    "_BENCHMARK_SCRIPT",
    "_DYNAMIC_VERIFIED_TIERS",
    "_FULLSTACK_DETECTOR_KINDS",
    "_PROTECTED_ROUTE_STATUSES",
    "_SENSITIVE_KEY_TOKENS",
    "_STRONG_GUARD_STATUSES",
    "_V14_CORPUS_DIR",
    "_V26_BENCHMARK_SCRIPT",
    "_V30_GOLDEN_FIXTURES",
    "_V30_GOLDEN_VERSION",
    "_bl_attr",
    "_build_taint_report_for_files",
    "_check_v14_negative_control_fp",
    "_check_v30_negative_control",
    "_compute_v26_delta_vs_prior",
    "_evaluate_v14_corpus_metrics",
    "_execute_v10_call_chain_benchmark",
    "_execute_v26_adversarial_benchmark",
    "_extract_prompt_template_name",
    "_extract_task_model",
    "_load_runs_sync",
    "_match_v14_tp",
    "_match_v30_interproc_tp",
    "_offline_benchmark_lock",
    "_ratio",
    "_ratio_f1",
    "_run_combined_suite_sync",
    "_run_offline_suite_sync",
    "_run_v10_multilang_benchmark_in_process",
    "_run_v10_multilang_benchmark_subprocess",
    "_sanitize_dict",
    "_sanitize_nested",
    "_save_runs_atomic_sync",
    "_smoke_bizlogic_idor",
    "_smoke_cross_service_bridges",
    "_smoke_prompt_poisoning_defense",
    "_smoke_reachable_sca",
    "_task_duration_ms",
    "_v14_corpus_passed",
    "_write_benchmark_files",
    "build_model_prompt_comparison",
    "get_benchmark_store_path",
    "is_offline_benchmark_running",
    "list_offline_benchmark_runs",
    "materialize_v30_golden_fixture",
    "run_benchmark_suite_locked",
    "run_offline_benchmark_suite",
    "run_v14_cve_corpus_benchmark",
    "run_v30_golden_benchmark",
    "run_v31_frontier_benchmark",
]
