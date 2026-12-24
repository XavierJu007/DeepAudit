"""Read-only tool result memoization and Turn-1 multi-hop evidence prefetching."""

from __future__ import annotations

import json
import threading
from collections import OrderedDict
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from .call_chain_engine import CallSupergraph, CompositionalSummaryRecord, TracedCallChain

if TYPE_CHECKING:
    from .runtime.tool_protocol import ToolExecutionResult

READ_ONLY_MEMO_TOOLS = frozenset(
    {"read_code", "symbol_nav", "code_search", "repo_map", "trace_call_chain"}
)


def _canonical_key(tool_name: str, raw_args: dict[str, Any] | str) -> str:
    if isinstance(raw_args, str):
        try:
            parsed: Any = json.loads(raw_args)
        except ValueError:
            parsed = raw_args
    else:
        parsed = raw_args
    encoded = json.dumps(parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return f"{tool_name}:{encoded}"


class ToolResultMemo:
    """Thread-safe memoizer for successful read-only audit tool calls."""

    def __init__(self, *, max_entries: int = 512):
        self._max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, ToolExecutionResult] = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(self, tool_name: str, raw_args: dict[str, Any] | str) -> ToolExecutionResult | None:
        if tool_name not in READ_ONLY_MEMO_TOOLS:
            return None
        key = _canonical_key(tool_name, raw_args)
        with self._lock:
            cached = self._entries.get(key)
            if cached is None:
                self._misses += 1
                return None
            self._entries.move_to_end(key)
            self._hits += 1
            return cached.model_copy(deep=True)

    def set(
        self, tool_name: str, raw_args: dict[str, Any] | str, result: ToolExecutionResult
    ) -> None:
        if tool_name not in READ_ONLY_MEMO_TOOLS or result.is_error or result.outcome_unknown:
            return
        key = _canonical_key(tool_name, raw_args)
        with self._lock:
            self._entries[key] = result.model_copy(deep=True)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "hits": self._hits,
                "misses": self._misses,
                "entries": len(self._entries),
            }


_STRIP_SUMMARY_KEYS = frozenset(
    {"content_sha256", "callee_summary_sha256", "schema_version", "tier"}
)


def _compact_summary_dict(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        k: v
        for k, v in raw.items()
        if k not in _STRIP_SUMMARY_KEYS and not (isinstance(v, list) and not v)
    }


def build_slice_prefetch_packet(
    slice_: Any,
    call_supergraph: CallSupergraph | None,
    chains: Iterable[TracedCallChain] = (),
    summaries: Mapping[str, CompositionalSummaryRecord] | None = None,
    signals: Sequence[dict[str, Any]] = (),
    recon_model: dict[str, Any] | None = None,
    *,
    max_chains: int = 3,
    max_chars: int = 7000,
    max_summary_chars: int = 2500,
    max_summaries: int = 12,
) -> dict[str, Any]:
    """Assemble a compact Turn-1 packet of call-chain slices, summaries, and signal hints."""
    target_files = set(getattr(slice_, "target_files", ()) or ())
    if not target_files:
        return {}
    sum_map = summaries or {}

    matched_chains: list[tuple[tuple[int, int, int], TracedCallChain]] = []
    for chain in chains:
        overlap = sum(1 for f in chain.files if f in target_files)
        if overlap == 0:
            continue
        direct_anchor = (
            1 if (chain.entrypoint_file in target_files or chain.sink_file in target_files) else 0
        )
        matched_chains.append(((direct_anchor, overlap, chain.hop_count), chain))
    matched_chains.sort(key=lambda item: item[0], reverse=True)

    chain_packets: list[dict[str, Any]] = []
    used_chars = 0
    if call_supergraph is not None and matched_chains:
        per_chain_budget = max(2000, max_chars // max(1, min(len(matched_chains), max_chains)))
        for _, chain in matched_chains[:max_chains]:
            remaining = max_chars - used_chars
            if remaining <= 400:
                break
            pkt = call_supergraph.build_call_chain_packet(
                chain,
                sum_map,
                max_total_chars=min(per_chain_budget, remaining),
            )
            pkt_size = len(json.dumps(pkt, ensure_ascii=False))
            chain_packets.append(pkt)
            used_chars += pkt_size

    hop_files = {
        hop.get("file_path")
        for _, ch in matched_chains[:max_chains]
        for hop in ch.hops
        if hop.get("file_path")
    }
    ordered_keys = [
        *[key for key, rec in sum_map.items() if rec.file_path in hop_files],
        *[
            key
            for key, rec in sum_map.items()
            if rec.file_path in target_files and rec.file_path not in hop_files
        ],
    ]
    relevant_summaries: dict[str, dict[str, Any]] = {}
    summary_chars = 0
    for key in ordered_keys:
        if len(relevant_summaries) >= max_summaries:
            break
        compact = _compact_summary_dict(sum_map[key].to_dict())
        entry_size = len(json.dumps({key: compact}, ensure_ascii=False))
        if relevant_summaries and summary_chars + entry_size > max_summary_chars:
            break
        relevant_summaries[key] = compact
        summary_chars += entry_size

    signal_hints = [
        {
            "signal_id": sig.get("signal_id"),
            "tool_name": sig.get("tool_name"),
            "rule_id": sig.get("rule_id"),
            "cwe_id": sig.get("cwe_id"),
            "severity": sig.get("severity"),
            "file_path": sig.get("file_path"),
            "line_start": sig.get("line_start"),
            "message": str(sig.get("message") or "")[:160],
        }
        for sig in signals[:12]
    ]

    if recon_model and not signal_hints:
        for hit in recon_model.get("offline_hits") or ():
            if hit.get("file_path") in target_files:
                signal_hints.append(
                    {
                        "tool_name": "offline_vuln_db",
                        "rule_id": hit.get("pattern_id"),
                        "cwe_id": hit.get("cwe_id"),
                        "severity": hit.get("severity"),
                        "file_path": hit.get("file_path"),
                        "line_start": hit.get("line"),
                        "message": str(hit.get("title") or "")[:160],
                    }
                )
            if len(signal_hints) >= 12:
                break

    if not chain_packets and not relevant_summaries and not signal_hints:
        return {}
    return {
        "call_chain_packets": chain_packets,
        "compositional_summaries": relevant_summaries,
        "signal_hints": signal_hints,
    }


__all__ = [
    "READ_ONLY_MEMO_TOOLS",
    "ToolResultMemo",
    "build_slice_prefetch_packet",
]
