"""Two-tier parallel Phase-0 DAG scheduler over deterministic repository analyzers."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services.code_stats import compute_code_stats

from .business_logic_analyzer import analyze_business_logic_anomalies
from .framework_truth import extract_framework_truth
from .fullstack_analyzer import analyze_fullstack_gaps
from .reachable_sca import analyze_gadget_reachability
from .repo_snapshot import IncrementalSnapshotCache, RepoTextSnapshot, build_repo_snapshot
from .route_matrix import extract_route_matrix
from .second_order_bridge import (
    SecondOrderChain,
    SecondOrderReport,
    ServerOnlyStorageFact,
    StorageReadSink,
    StorageWriteSite,
    build_second_order_bridges,
)


def _norm_rel(value: Any) -> str:
    text = str(value or "").replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _sanitize_error(root_path: Path, exc: Exception) -> str:
    message = f"{type(exc).__name__}: {str(exc)[:300]}"
    root_text = str(root_path)
    if root_text:
        message = message.replace(root_text, "<repo>")
    return message


def _scope_route_matrix(
    route_matrix: Any,
    norm_scope: set[str] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_routes = route_matrix.get("routes") if isinstance(route_matrix, Mapping) else route_matrix
    scoped_routes = [
        dict(r)
        for r in (raw_routes or ())
        if isinstance(r, Mapping)
        and (norm_scope is None or _norm_rel(r.get("file_path")) in norm_scope)
    ]
    scoped_matrix: dict[str, Any] = (
        {**route_matrix, "routes": scoped_routes}
        if isinstance(route_matrix, Mapping)
        else {"routes": scoped_routes}
    )
    return scoped_routes, scoped_matrix


def _deserialize_second_order_report(payload: Any) -> SecondOrderReport | None:
    if not isinstance(payload, Mapping):
        return None
    try:
        writes = [
            StorageWriteSite(
                storage_kind=str(w["storage_kind"]),
                target_name=str(w["target_name"]),
                columns=[str(c) for c in (w.get("columns") or ())],
                file_path=str(w["file_path"]),
                line_start=int(w["line_start"]),
                symbol=str(w["symbol"]),
                external_writable=bool(w["external_writable"]),
                writer_routes=[str(r) for r in (w.get("writer_routes") or ())],
                snippet=str(w.get("snippet") or ""),
            )
            for w in (payload.get("writes") or ())
        ]
        read_sinks = [
            StorageReadSink(
                storage_kind=str(r["storage_kind"]),
                target_name=str(r["target_name"]),
                columns=[str(c) for c in (r.get("columns") or ())],
                sink_kind=str(r["sink_kind"]),
                cwe_id=str(r["cwe_id"]),
                file_path=str(r["file_path"]),
                line_start=int(r["line_start"]),
                symbol=str(r["symbol"]),
                snippet=str(r.get("snippet") or ""),
            )
            for r in (payload.get("read_sinks") or ())
        ]
        chains = [
            SecondOrderChain(
                chain_id=str(c["chain_id"]),
                storage_kind=str(c["storage_kind"]),
                target_name=str(c["target_name"]),
                write_site=StorageWriteSite(
                    storage_kind=str(c["write_site"]["storage_kind"]),
                    target_name=str(c["write_site"]["target_name"]),
                    columns=[str(col) for col in (c["write_site"].get("columns") or ())],
                    file_path=str(c["write_site"]["file_path"]),
                    line_start=int(c["write_site"]["line_start"]),
                    symbol=str(c["write_site"]["symbol"]),
                    external_writable=bool(c["write_site"]["external_writable"]),
                    writer_routes=[str(r) for r in (c["write_site"].get("writer_routes") or ())],
                    snippet=str(c["write_site"].get("snippet") or ""),
                ),
                read_sink=StorageReadSink(
                    storage_kind=str(c["read_sink"]["storage_kind"]),
                    target_name=str(c["read_sink"]["target_name"]),
                    columns=[str(col) for col in (c["read_sink"].get("columns") or ())],
                    sink_kind=str(c["read_sink"]["sink_kind"]),
                    cwe_id=str(c["read_sink"]["cwe_id"]),
                    file_path=str(c["read_sink"]["file_path"]),
                    line_start=int(c["read_sink"]["line_start"]),
                    symbol=str(c["read_sink"]["symbol"]),
                    snippet=str(c["read_sink"].get("snippet") or ""),
                ),
                confidence=str(c["confidence"]),
                title=str(c["title"]),
                summary=str(c["summary"]),
            )
            for c in (payload.get("second_order_chains") or ())
        ]
        facts = [
            ServerOnlyStorageFact(
                storage_kind=str(f["storage_kind"]),
                target_name=str(f["target_name"]),
                columns=[str(col) for col in (f.get("columns") or ())],
                writer_files=[str(wf) for wf in (f.get("writer_files") or ())],
                reason=str(f["reason"]),
            )
            for f in (payload.get("server_only_storage_facts") or ())
        ]
        notes = [str(n) for n in (payload.get("notes") or ())]
        return SecondOrderReport(
            writes=writes,
            read_sinks=read_sinks,
            second_order_chains=chains,
            server_only_storage_facts=facts,
            notes=notes,
        )
    except (KeyError, TypeError, ValueError):
        return None


@dataclass
class Phase0BatchResult:
    """Aggregated outputs, timings, cache hits, and isolated errors for Phase-0 analysis."""

    route_matrix: Any = None
    code_stats: Any = None
    framework_truth: Any = None
    snapshot: RepoTextSnapshot | None = None
    second_order_report: Any = None
    business_logic_anomalies: list[dict[str, Any]] = field(default_factory=list)
    gadget_report: dict[str, Any] = field(default_factory=dict)
    fullstack_report: dict[str, Any] = field(default_factory=dict)
    phase_timings_ms: dict[str, float] = field(default_factory=dict)
    snapshot_file_count: int = 0
    cache_hits: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    wall_ms: float = 0.0


async def run_phase0_dag(
    root: Path,
    *,
    scope_files: Collection[str] | None = None,
    call_supergraph: Any = None,
    sast_signals: Iterable[Any] = (),
    recon_model: Mapping[str, Any] | None = None,
    snapshot_cache: IncrementalSnapshotCache | None = None,
    analyzers: Mapping[str, Callable[..., Any]] | None = None,
    existing_route_matrix: Any = None,
    existing_code_stats: Any = None,
    existing_framework_truth: Any = None,
) -> Phase0BatchResult:
    """Execute Tier-1 and Tier-2 deterministic Phase-0 analyzers concurrently in two DAG waves."""
    wall_t0 = time.perf_counter()
    root_path = Path(root)
    signals_tuple = tuple(sast_signals or ())
    norm_scope: set[str] | None = (
        {_norm_rel(item) for item in scope_files if _norm_rel(item)}
        if scope_files is not None
        else None
    )

    result = Phase0BatchResult(
        route_matrix=existing_route_matrix,
        code_stats=existing_code_stats,
        framework_truth=existing_framework_truth,
    )
    overrides = analyzers or {}
    # Cache only default, unscoped runs so custom analyzer stubs or scoped subsets never collide.
    use_cache = snapshot_cache is not None and analyzers is None and scope_files is None

    async def _run_timed(
        name: str, fn: Callable[..., Any], *args: Any, **kwargs: Any
    ) -> tuple[str, bool, Any]:
        t0 = time.perf_counter()
        try:
            value = await asyncio.to_thread(fn, *args, **kwargs)
            return name, True, value
        except Exception as exc:
            result.errors[name] = _sanitize_error(root_path, exc)
            return name, False, None
        finally:
            result.phase_timings_ms[name] = round((time.perf_counter() - t0) * 1000.0, 3)

    snapshot_fn = overrides.get("snapshot", build_repo_snapshot)
    route_matrix_fn = overrides.get("route_matrix", extract_route_matrix)
    code_stats_fn = overrides.get("code_stats", compute_code_stats)
    framework_truth_fn = overrides.get("framework_truth", extract_framework_truth)
    second_order_fn = overrides.get("second_order_report", build_second_order_bridges)
    business_logic_fn = overrides.get("business_logic_anomalies", analyze_business_logic_anomalies)
    gadget_fn = overrides.get("gadget_report", analyze_gadget_reachability)
    fullstack_fn = overrides.get("fullstack_report", analyze_fullstack_gaps)

    # Tier 1: compute tree_hash first only when consulting persistent snapshot_cache so hits
    # actually skip Tier-1 analyzers; otherwise run snapshot + all Tier-1 analyzers concurrently.
    tree_hash = ""
    tier1_tasks: list[asyncio.Future[tuple[str, bool, Any]] | Any] = []

    if use_cache:
        _, snap_ok, snap_val = await _run_timed("snapshot", snapshot_fn, root_path, scope_files=None)
        if snap_ok and snap_val is not None:
            result.snapshot = snap_val
            tree_hash = str(getattr(snap_val, "tree_hash", "") or "")
            result.snapshot_file_count = int(getattr(snap_val, "file_count", 0) or 0)
    else:
        tier1_tasks.append(_run_timed("snapshot", snapshot_fn, root_path, scope_files=scope_files))

    tier1_to_cache: set[str] = set()
    if existing_route_matrix is None:
        cached = (
            snapshot_cache.get(tree_hash, "route_matrix")
            if use_cache and tree_hash and snapshot_cache is not None
            else None
        )
        if cached is not None:
            result.route_matrix = cached
            result.cache_hits.append("route_matrix")
            result.phase_timings_ms["route_matrix"] = 0.0
        else:
            tier1_tasks.append(_run_timed("route_matrix", route_matrix_fn, root_path))
            if use_cache and tree_hash:
                tier1_to_cache.add("route_matrix")

    if existing_code_stats is None:
        cached = (
            snapshot_cache.get(tree_hash, "code_stats")
            if use_cache and tree_hash and snapshot_cache is not None
            else None
        )
        if cached is not None:
            result.code_stats = cached
            result.cache_hits.append("code_stats")
            result.phase_timings_ms["code_stats"] = 0.0
        else:
            tier1_tasks.append(_run_timed("code_stats", code_stats_fn, root_path))
            if use_cache and tree_hash:
                tier1_to_cache.add("code_stats")

    # Never persist framework_truth in SQLite: ConfigFact._salt is private and required by matches_value().
    if existing_framework_truth is None:
        tier1_tasks.append(_run_timed("framework_truth", framework_truth_fn, root_path))

    if tier1_tasks:
        for name, ok, value in await asyncio.gather(*tier1_tasks):
            if not ok:
                continue
            if name == "snapshot":
                result.snapshot = value
                tree_hash = str(getattr(value, "tree_hash", "") or "")
                result.snapshot_file_count = int(getattr(value, "file_count", 0) or 0)
            elif name == "route_matrix":
                result.route_matrix = value
                if name in tier1_to_cache and snapshot_cache is not None and tree_hash:
                    snapshot_cache.put(tree_hash, name, value)
            elif name == "code_stats":
                result.code_stats = value
                if name in tier1_to_cache and snapshot_cache is not None and tree_hash:
                    snapshot_cache.put(tree_hash, name, value)
            elif name == "framework_truth":
                result.framework_truth = value

    # Tier 2: consume Tier-1 route_matrix and execute all 4 secondary analyzers in parallel.
    scoped_routes, scoped_matrix = _scope_route_matrix(result.route_matrix, norm_scope)
    tier2_tasks: list[Any] = []
    tier2_to_cache: set[str] = set()

    so_cacheable = use_cache and tree_hash and call_supergraph is None and existing_route_matrix is None
    if so_cacheable and snapshot_cache is not None:
        cached = snapshot_cache.get(tree_hash, "second_order_report")
        restored = _deserialize_second_order_report(cached) if cached is not None else None
        if restored is not None:
            result.second_order_report = restored
            result.cache_hits.append("second_order_report")
            result.phase_timings_ms["second_order_report"] = 0.0
        else:
            tier2_tasks.append(
                _run_timed(
                    "second_order_report",
                    second_order_fn,
                    root_path,
                    route_matrix=scoped_matrix,
                    call_supergraph=call_supergraph,
                )
            )
            tier2_to_cache.add("second_order_report")
    else:
        tier2_tasks.append(
            _run_timed(
                "second_order_report",
                second_order_fn,
                root_path,
                route_matrix=scoped_matrix,
                call_supergraph=call_supergraph,
            )
        )

    if isinstance(recon_model, Mapping) and "business_logic_anomalies" in recon_model:
        result.business_logic_anomalies = list(recon_model.get("business_logic_anomalies") or ())
        result.phase_timings_ms["business_logic_anomalies"] = 0.0
    else:
        bl_cacheable = use_cache and tree_hash and existing_route_matrix is None
        cached = (
            snapshot_cache.get(tree_hash, "business_logic_anomalies")
            if bl_cacheable and snapshot_cache is not None
            else None
        )
        if cached is not None and isinstance(cached, list):
            result.business_logic_anomalies = cached
            result.cache_hits.append("business_logic_anomalies")
            result.phase_timings_ms["business_logic_anomalies"] = 0.0
        else:
            tier2_tasks.append(
                _run_timed(
                    "business_logic_anomalies",
                    business_logic_fn,
                    root_path,
                    scoped_routes,
                )
            )
            if bl_cacheable:
                tier2_to_cache.add("business_logic_anomalies")

    gadget_cacheable = use_cache and tree_hash and call_supergraph is None and not signals_tuple
    if gadget_cacheable and snapshot_cache is not None:
        cached = snapshot_cache.get(tree_hash, "gadget_report")
        if cached is not None and isinstance(cached, dict):
            result.gadget_report = cached
            result.cache_hits.append("gadget_report")
            result.phase_timings_ms["gadget_report"] = 0.0
        else:
            tier2_tasks.append(
                _run_timed(
                    "gadget_report",
                    gadget_fn,
                    root_path,
                    call_supergraph=call_supergraph,
                    sast_signals=signals_tuple,
                )
            )
            tier2_to_cache.add("gadget_report")
    else:
        tier2_tasks.append(
            _run_timed(
                "gadget_report",
                gadget_fn,
                root_path,
                call_supergraph=call_supergraph,
                sast_signals=signals_tuple,
            )
        )

    fs_cacheable = use_cache and tree_hash and existing_route_matrix is None
    if fs_cacheable and snapshot_cache is not None:
        cached = snapshot_cache.get(tree_hash, "fullstack_report")
        if cached is not None and isinstance(cached, dict):
            result.fullstack_report = cached
            result.cache_hits.append("fullstack_report")
            result.phase_timings_ms["fullstack_report"] = 0.0
        else:
            tier2_tasks.append(
                _run_timed(
                    "fullstack_report",
                    fullstack_fn,
                    root_path,
                    route_matrix=scoped_matrix,
                )
            )
            tier2_to_cache.add("fullstack_report")
    else:
        tier2_tasks.append(
            _run_timed(
                "fullstack_report",
                fullstack_fn,
                root_path,
                route_matrix=scoped_matrix,
            )
        )

    if tier2_tasks:
        for name, ok, value in await asyncio.gather(*tier2_tasks):
            if not ok:
                continue
            if name == "second_order_report":
                result.second_order_report = value
                if name in tier2_to_cache and snapshot_cache is not None and tree_hash:
                    payload = value.to_dict() if hasattr(value, "to_dict") else value
                    snapshot_cache.put(tree_hash, name, payload)
            elif name == "business_logic_anomalies":
                anomalies = list(value or ())
                if norm_scope is not None:
                    anomalies = [
                        a
                        for a in anomalies
                        if isinstance(a, Mapping) and _norm_rel(a.get("file_path")) in norm_scope
                    ]
                result.business_logic_anomalies = anomalies
                if name in tier2_to_cache and snapshot_cache is not None and tree_hash:
                    snapshot_cache.put(tree_hash, name, anomalies)
            elif name == "gadget_report":
                result.gadget_report = value if isinstance(value, dict) else {}
                if name in tier2_to_cache and snapshot_cache is not None and tree_hash:
                    snapshot_cache.put(tree_hash, name, result.gadget_report)
            elif name == "fullstack_report":
                result.fullstack_report = value if isinstance(value, dict) else {}
                if name in tier2_to_cache and snapshot_cache is not None and tree_hash:
                    snapshot_cache.put(tree_hash, name, result.fullstack_report)

    result.wall_ms = round((time.perf_counter() - wall_t0) * 1000.0, 3)
    return result


__all__ = ["Phase0BatchResult", "run_phase0_dag"]
