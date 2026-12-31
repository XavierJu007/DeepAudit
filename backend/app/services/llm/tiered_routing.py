"""Risk-based tiered hunter model routing and thread-safe KV-cache savings telemetry."""

from __future__ import annotations

import threading
from collections.abc import Iterable, Mapping
from typing import Any, Literal

_LOW_RISK_PRIORITIES: frozenset[str] = frozenset({"P2", "P3", "LOW", "INFO"})
_DEFAULT_FUNNEL_LARGE_REPO_THRESHOLD = 100
_HIGH_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})
_DEEP_ONLY_SLICE_TYPES: frozenset[str] = frozenset(
    {"call_chain", "second_order", "business_logic", "fullstack"}
)
_ESCALATED_STATUSES: frozenset[str] = frozenset({"escalated", "disputed"})
_RISK_LIST_FIELDS: tuple[str, ...] = (
    "authz_anomalies",
    "business_logic_anomalies",
    "call_chain_seeds",
    "second_order_seeds",
    "business_logic_seeds",
    "fullstack_seeds",
    "seeds",
)
_RISK_BOOL_FIELDS: tuple[str, ...] = (
    "has_high_signals",
    "has_critical_signals",
    "has_authz_anomaly",
    "has_authz_anomalies",
    "has_seeds",
    "escalated",
    "disputed",
    "escalated_to_arbiter",
    "is_disputed",
)
_RISK_COUNT_FIELDS: tuple[str, ...] = (
    "high_signal_count",
    "critical_signal_count",
    "authz_anomaly_count",
    "seed_count",
)


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _has_high_or_critical_signal(signals: Any) -> bool:
    if not signals or isinstance(signals, (str, bytes)):
        return False
    if not isinstance(signals, Iterable):
        return False
    for sig in signals:
        sev = _get_field(sig, "severity", "")
        if str(sev or "").strip().lower() in _HIGH_SEVERITIES:
            return True
    return False


def _is_low_risk_slice(slice_obj: Any) -> bool:
    """Return True only when a slice has no risk, escalation, or high-severity indicators."""
    if slice_obj is None:
        return False

    if bool(_get_field(slice_obj, "screen_flagged", False)):
        return False

    priority = str(_get_field(slice_obj, "priority", "") or "").strip().upper()
    if priority not in _LOW_RISK_PRIORITIES:
        return False

    slice_type = str(_get_field(slice_obj, "slice_type", "") or "").strip().lower()
    if slice_type in _DEEP_ONLY_SLICE_TYPES:
        return False

    status = str(_get_field(slice_obj, "status", "") or "").strip().lower()
    if status in _ESCALATED_STATUSES:
        return False

    if any(bool(_get_field(slice_obj, name, False)) for name in _RISK_BOOL_FIELDS):
        return False

    if any(int(_get_field(slice_obj, name, 0) or 0) > 0 for name in _RISK_COUNT_FIELDS):
        return False

    if any(bool(_get_field(slice_obj, name, None)) for name in _RISK_LIST_FIELDS):
        return False

    max_sev_raw = _get_field(slice_obj, "max_signal_severity", None)
    max_sev = str(max_sev_raw or "").strip().lower()
    if max_sev in _HIGH_SEVERITIES:
        return False

    raw_signals = _get_field(slice_obj, "signals", None)
    if raw_signals is None:
        raw_signals = _get_field(slice_obj, "sast_signals", None)
    if raw_signals is not None:
        if _has_high_or_critical_signal(raw_signals):
            return False
    else:
        signal_ids = _get_field(slice_obj, "signal_ids", None)
        # If signal IDs are attached without severity metadata, fail safe to deep tier.
        if signal_ids and not max_sev:
            return False

    return True


def select_hunter_tier(
    slice_obj: Any,
    *,
    role_models: Mapping[str, Any] | None = None,
    default_gateway: Any = None,
    fast_gateway: Any = None,
) -> tuple[str, Any]:
    """Select ``("fast", fast_gateway)`` only for genuinely low-risk slices; else escalate to deep."""
    if fast_gateway is None or slice_obj is None:
        return ("deep", default_gateway)
    if isinstance(role_models, Mapping) and "hunter_fast" in role_models and not role_models.get("hunter_fast"):
        return ("deep", default_gateway)
    return ("fast", fast_gateway) if _is_low_risk_slice(slice_obj) else ("deep", default_gateway)


def select_funnel_stage(
    slice_obj: Any,
    *,
    total_indexed_files: int = 0,
    large_repo_threshold: int = _DEFAULT_FUNNEL_LARGE_REPO_THRESHOLD,
    has_fast_model: bool = False,
) -> Literal["screen_fast", "deep_audit"]:
    """Route low-risk slices in large repos through fast screening before optional deep escalation."""
    if not has_fast_model or slice_obj is None:
        return "deep_audit"
    if int(total_indexed_files or 0) < max(1, int(large_repo_threshold)):
        return "deep_audit"
    return "screen_fast" if _is_low_risk_slice(slice_obj) else "deep_audit"


class KVCacheSavingsTracker:
    """Thread-safe accumulator for prompt KV-cache hit ratios and tiered slice routing counts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._prompt_tokens = 0
        self._cached_tokens = 0
        self._calls_count = 0
        self._tiered_fast_slices = 0
        self._tiered_deep_slices = 0
        self._by_role: dict[str, dict[str, int]] = {}

    def record_call(
        self,
        *,
        prompt_tokens: int = 0,
        cached_tokens: int = 0,
        role: str = "hunter",
        tier: str = "deep",
    ) -> None:
        """Record token usage and tier for one LLM call."""
        p_tokens = max(0, int(prompt_tokens or 0))
        c_tokens = max(0, int(cached_tokens or 0))
        norm_role = str(role or "hunter").strip().lower() or "hunter"
        norm_tier = "fast" if str(tier or "deep").strip().lower() == "fast" else "deep"

        with self._lock:
            self._prompt_tokens += p_tokens
            self._cached_tokens += c_tokens
            self._calls_count += 1
            bucket = self._by_role.get(norm_role)
            if bucket is None:
                bucket = {
                    "prompt_tokens": 0,
                    "cached_tokens": 0,
                    "calls_count": 0,
                    "fast_calls": 0,
                    "deep_calls": 0,
                }
                self._by_role[norm_role] = bucket
            bucket["prompt_tokens"] += p_tokens
            bucket["cached_tokens"] += c_tokens
            bucket["calls_count"] += 1
            bucket[f"{norm_tier}_calls"] += 1

    def record_slice_tier(self, tier: str) -> None:
        """Record the selected tier for one dispatched audit slice."""
        norm_tier = str(tier or "deep").strip().lower()
        with self._lock:
            if norm_tier == "fast":
                self._tiered_fast_slices += 1
            else:
                self._tiered_deep_slices += 1

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of KV-cache and tier-routing metrics."""
        with self._lock:
            ratio = (
                round(min(1.0, self._cached_tokens / self._prompt_tokens), 6)
                if self._prompt_tokens > 0
                else 0.0
            )
            return {
                "prompt_tokens": self._prompt_tokens,
                "cached_tokens": self._cached_tokens,
                "cache_hit_ratio": ratio,
                "estimated_saved_tokens": self._cached_tokens,
                "calls_count": self._calls_count,
                "tiered_fast_slices": self._tiered_fast_slices,
                "tiered_deep_slices": self._tiered_deep_slices,
                "by_role": {role: dict(stats) for role, stats in sorted(self._by_role.items())},
            }


__all__ = ["KVCacheSavingsTracker", "select_funnel_stage", "select_hunter_tier"]
