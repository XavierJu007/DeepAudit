"""Shared constants, single-flight lock, sanitization, and atomic run-history persistence."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from app.models.agent_task import VerificationTier

from ..telemetry_analytics import sanitize_telemetry_text
from . import _bl_attr

MAX_BENCHMARK_HISTORY = 30
DEFAULT_COMPARE_LIMIT = 200
MAX_COMPARE_LIMIT = 1000

_BACKEND_DIR = Path(__file__).resolve().parents[4]
_BENCHMARK_SCRIPT = (
    _BACKEND_DIR / "tests" / "benchmarks" / "test_v10_enterprise_multilang_benchmark.py"
)
_V26_BENCHMARK_SCRIPT = _BACKEND_DIR / "tests" / "benchmarks" / "corpus_v26_adversarial.py"
_V14_CORPUS_DIR = _BACKEND_DIR / "tests" / "fixtures" / "v14_cve_corpus"
_V30_GOLDEN_VERSION = "v30.0"

_PROTECTED_ROUTE_STATUSES = frozenset({"explicit_authz", "authenticated_only", "router_inherited"})
_STRONG_GUARD_STATUSES = frozenset({"explicit_authz", "router_inherited"})
_FULLSTACK_DETECTOR_KINDS = frozenset(
    {"frontend_only_authz_gap", "stored_dom_xss_candidate", "client_sink"}
)
BenchmarkSuite = Literal["offline", "v14_cve_corpus", "all"]
_DYNAMIC_VERIFIED_TIERS = frozenset(
    {
        VerificationTier.TIER_A_POC,
        VerificationTier.TIER_B_SCRIPT,
    }
)
_SENSITIVE_KEY_TOKENS = (
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "private_key",
)

_offline_benchmark_lock = asyncio.Lock()


class BenchmarkAlreadyRunningError(RuntimeError):
    """Raised when an offline benchmark run is requested while one is already in flight."""


def is_offline_benchmark_running() -> bool:
    lock: asyncio.Lock = _bl_attr("_offline_benchmark_lock", _offline_benchmark_lock)
    return lock.locked()


def get_benchmark_store_path() -> Path:
    configured = os.getenv("SHADOWLENS_BENCHMARK_LAB_STORE", "").strip()
    if configured:
        return Path(configured)
    backend_dir: Path = _bl_attr("_BACKEND_DIR", _BACKEND_DIR)
    return backend_dir / "data" / "benchmark_lab_runs.json"


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator > 0 else 0.0


def _ratio_f1(precision: float, recall: float) -> float:
    return (
        round((2 * precision * recall) / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )


def _sanitize_dict(value: Mapping[Any, Any], *, max_str_len: int = 400) -> dict[str, Any]:
    """Sanitize a mapping recursively, redacting credential-like dict keys."""
    cleaned: dict[str, Any] = {}
    for k, v in value.items():
        key_str = sanitize_telemetry_text(k, max_len=120)
        lower_key = key_str.lower()
        if any(tok in lower_key for tok in _SENSITIVE_KEY_TOKENS):
            cleaned[key_str] = "[REDACTED]"
        else:
            cleaned[key_str] = _sanitize_nested(v, max_str_len=max_str_len)
    return cleaned


def _sanitize_nested(value: Any, *, max_str_len: int = 400) -> Any:
    """Recursively sanitize strings and redact any credential-like dict keys."""
    if isinstance(value, str):
        return sanitize_telemetry_text(value, max_len=max_str_len)
    if isinstance(value, dict):
        return _sanitize_dict(value, max_str_len=max_str_len)
    if isinstance(value, list):
        return [_sanitize_nested(item, max_str_len=max_str_len) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_nested(item, max_str_len=max_str_len) for item in value]
    return value


def _load_runs_sync(store_path: Path) -> list[dict[str, Any]]:
    if not store_path.is_file():
        return []
    try:
        raw = json.loads(store_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(raw, dict):
        items = raw.get("runs")
    elif isinstance(raw, list):
        items = raw
    else:
        return []
    if not isinstance(items, list):
        return []
    max_history = _bl_attr("MAX_BENCHMARK_HISTORY", MAX_BENCHMARK_HISTORY)
    sanitized = [_sanitize_dict(item) for item in items if isinstance(item, dict)]
    return sanitized[:max_history]


def _save_runs_atomic_sync(store_path: Path, runs: list[dict[str, Any]]) -> None:
    store_path.parent.mkdir(parents=True, exist_ok=True)
    max_history = _bl_attr("MAX_BENCHMARK_HISTORY", MAX_BENCHMARK_HISTORY)
    capped = [_sanitize_dict(r) for r in runs[:max_history] if isinstance(r, dict)]
    payload = json.dumps({"runs": capped}, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=store_path.parent,
            prefix=".benchmark_lab_",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, store_path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def list_offline_benchmark_runs(
    *,
    store_path: Path | None = None,
    suite: BenchmarkSuite | None = None,
) -> dict[str, Any]:
    """Return persisted sanitized benchmark run history (newest first)."""
    get_store = _bl_attr("get_benchmark_store_path", get_benchmark_store_path)
    load_runs = _bl_attr("_load_runs_sync", _load_runs_sync)
    is_running = _bl_attr("is_offline_benchmark_running", is_offline_benchmark_running)
    max_history = _bl_attr("MAX_BENCHMARK_HISTORY", MAX_BENCHMARK_HISTORY)

    target = store_path or get_store()
    runs = load_runs(target)
    if suite in ("offline", "v14_cve_corpus"):
        runs = [r for r in runs if str(r.get("suite") or "offline") == suite]
    return {
        "runs": runs,
        "running": is_running(),
        "max_history": max_history,
    }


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
    "_V30_GOLDEN_VERSION",
    "_load_runs_sync",
    "_offline_benchmark_lock",
    "_ratio",
    "_ratio_f1",
    "_sanitize_dict",
    "_sanitize_nested",
    "_save_runs_atomic_sync",
    "get_benchmark_store_path",
    "is_offline_benchmark_running",
    "list_offline_benchmark_runs",
]
