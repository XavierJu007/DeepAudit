"""Signal, entrypoint, hotspot, and recon priority indexing for ``RiskWeightedSlicer``."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from sys import maxsize
from typing import TYPE_CHECKING, Any

from ...audit_domain import domain_includes, normalize_audit_domain
from ...blackboard import AuditSlice, SastSignal
from ...intelligence._detection import TEST_PATH
from ...intelligence.languages import LANGUAGE_BY_SUFFIX
from ...intelligence.search import workspace_path
from ...scale_scheduler import compute_dynamic_slice_caps
from . import _sl_attr
from .constants import (
    _HOTSPOT_P0_THRESHOLD,
    _MAX_HOTSPOT_P0_PER_DOMAIN,
    _TEMPLATE_SUFFIXES,
    MAX_BUSINESS_LOGIC_SLICES,
    MAX_CALL_CHAIN_SLICES,
    MAX_FULLSTACK_SLICES,
    MAX_SECOND_ORDER_SLICES,
    SlicePriority,
)
from .helpers import _is_utility_or_demo_path, _module

if TYPE_CHECKING:
    from ...intelligence import CodeIndex
    from ...intelligence.models import FileRecord, RepoMapSummary


def _add_hotspot_priorities(
    section: object,
    p0_files: set[str],
    p1_files: set[str],
    norm: Callable[[Any], str | None],
) -> None:
    """Classify quality or performance hotspot scores into P0 and P1 file sets."""
    if not isinstance(section, dict):
        return
    raw_hotspots = section.get("hotspots")
    if not isinstance(raw_hotspots, dict):
        return
    ranked: list[tuple[float, str]] = []
    for raw_path, raw_score in raw_hotspots.items():
        try:
            score = float(raw_score)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(score) or score <= 0:
            continue
        if path := norm(raw_path):
            ranked.append((score, path))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    threshold = float(_sl_attr("_HOTSPOT_P0_THRESHOLD", _HOTSPOT_P0_THRESHOLD))
    max_p0 = int(_sl_attr("_MAX_HOTSPOT_P0_PER_DOMAIN", _MAX_HOTSPOT_P0_PER_DOMAIN))
    p0_added = 0
    for score, path in ranked:
        if score >= threshold and p0_added < max_p0:
            p0_files.add(path)
            p0_added += 1
        else:
            p1_files.add(path)


def _recon_priorities(
    recon_model: dict[str, Any] | None,
    valid_files: set[str],
    *,
    audit_domain: str = "security",
) -> tuple[set[str], set[str], dict[str, list[str]]]:
    """Extract P0/P1 file sets and entrypoint hints from a Phase 0 recon model."""
    p0_files: set[str] = set()
    p1_files: set[str] = set()
    ep_hints: dict[str, list[str]] = defaultdict(list)
    if not recon_model:
        return p0_files, p1_files, ep_hints

    ws_path = _sl_attr("workspace_path", workspace_path)
    domain_inc = _sl_attr("domain_includes", domain_includes)
    add_hotspots = _sl_attr("_add_hotspot_priorities", _add_hotspot_priorities)

    def _norm(raw: Any) -> str | None:
        if not raw:
            return None
        try:
            rel: str = ws_path(str(raw))
        except ValueError:
            return None
        return rel if rel in valid_files else None

    for item in recon_model.get("route_anomalies") or ():
        if isinstance(item, dict) and (path := _norm(item.get("file_path"))):
            p0_files.add(path)
    for item in recon_model.get("candidate_paths") or ():
        if not isinstance(item, dict):
            continue
        for key in ("file_path", "sink_file"):
            if path := _norm(item.get(key)):
                p0_files.add(path)
    for item in recon_model.get("offline_hits") or ():
        if not isinstance(item, dict):
            continue
        path = _norm(item.get("file_path"))
        if not path:
            continue
        sev = str(item.get("severity") or "").strip().lower()
        if sev in {"critical", "high"}:
            p0_files.add(path)
        elif sev == "medium":
            p1_files.add(path)
    for item in recon_model.get("entrypoints") or ():
        if isinstance(item, dict) and (path := _norm(item.get("file_path"))):
            raw_line = item.get("line")
            try:
                line = int(raw_line or 1)
            except (TypeError, ValueError):
                line = 1
            symbol = str(item.get("symbol") or "").strip()
            ep_hints[path].append(f"{path}:{line} {symbol}".strip())
            p1_files.add(path)
    if domain_inc(audit_domain, "quality"):
        add_hotspots(recon_model.get("quality_hotspots"), p0_files, p1_files, _norm)
    if domain_inc(audit_domain, "performance"):
        add_hotspots(recon_model.get("performance_hotspots"), p0_files, p1_files, _norm)
    p1_files.difference_update(p0_files)
    return p0_files, p1_files, ep_hints


@dataclass(slots=True)
class _PlanningContext:
    """Precomputed index, signal, entrypoint, and priority state for one ``plan`` call."""

    index: CodeIndex
    repo: RepoMapSummary
    indexed: set[str]
    required: set[str]
    coverage_ledger: Any
    max_call_chain_slices: int
    max_second_order_slices: int
    max_business_logic_slices: int
    max_fullstack_slices: int
    truth_files: set[str]
    risk: dict[str, FileRecord]
    interpolated_mappers: set[str]
    by_file: defaultdict[str, set[str]]
    signal_groups: defaultdict[tuple[str, str], defaultdict[str, list[str]]]
    priority: dict[str, SlicePriority]
    severity: defaultdict[str, int]
    entries: defaultdict[str, list[str]]
    entry_groups: defaultdict[str, set[str]]
    non_test_sources: set[str]
    template_signal_files: set[str]
    effective_domain: str
    recon_p0: set[str]
    recon_p1: set[str]
    p0_boost_files: set[str]
    p1_boost_files: set[str]
    known_signals: dict[str, str]
    root_resolved: Path

    def is_skippable(self, path: str) -> bool:
        """Return whether *path* is deferred by the coverage ledger."""
        return (
            self.coverage_ledger is not None
            and path not in self.required
            and bool(self.coverage_ledger.is_skippable(path))
        )

    def is_pure_utility(self, item: AuditSlice) -> bool:
        """Return whether *item* represents unexposed low-risk utility/demo code."""
        util_fn = _sl_attr("_is_utility_or_demo_path", _is_utility_or_demo_path)
        return (
            item.slice_type not in {"call_chain", "second_order", "business_logic"}
            and item.priority != "P0"
            and not any(p in self.truth_files for p in item.target_files)
            and not item.entry_points
            and not any(self.entries[p] for p in item.target_files)
            and max((self.severity[p] for p in item.target_files), default=0) < 3
            and max(
                (self.risk[p].risk_score for p in item.target_files if p in self.risk), default=0
            )
            < 0.48
            and all(util_fn(p) for p in item.target_files)
        )

    def surface_tier(self, item: AuditSlice) -> int:
        """Rank slice exposure tier (0 = truth anomaly, 4 = pure utility)."""
        if any(p in self.truth_files for p in item.target_files):
            return 0
        if item.slice_type in {"call_chain", "second_order", "business_logic"}:
            return 1
        if item.entry_points or any(self.entries[p] for p in item.target_files):
            return 2
        if self.is_pure_utility(item):
            return 4
        return 3

    def order_key(self, item: AuditSlice) -> tuple[str, int, int, float]:
        """Return deterministic sort key prioritizing rank, exposure, severity, and risk."""
        return (
            item.priority,
            self.surface_tier(item),
            -max(self.severity[p] for p in item.target_files),
            -max((self.risk[p].risk_score for p in item.target_files if p in self.risk), default=0),
        )


def _compute_dynamic_caps(total_repo_files: int, audit_profile: str) -> tuple[int, int, int, int]:
    if total_repo_files > 1000:
        caps_fn = _sl_attr("compute_dynamic_slice_caps", compute_dynamic_slice_caps)
        dynamic_caps: dict[str, int] = caps_fn(total_repo_files, depth=audit_profile)
        return (
            dynamic_caps["call_chain"],
            dynamic_caps["second_order"],
            dynamic_caps["business_logic"],
            dynamic_caps["fullstack"],
        )
    return (
        int(_sl_attr("MAX_CALL_CHAIN_SLICES", MAX_CALL_CHAIN_SLICES)),
        int(_sl_attr("MAX_SECOND_ORDER_SLICES", MAX_SECOND_ORDER_SLICES)),
        int(_sl_attr("MAX_BUSINESS_LOGIC_SLICES", MAX_BUSINESS_LOGIC_SLICES)),
        int(_sl_attr("MAX_FULLSTACK_SLICES", MAX_FULLSTACK_SLICES)),
    )


def _collect_valid_recon_files(
    index: CodeIndex,
    indexed: set[str],
    required: set[str],
    by_file: defaultdict[str, set[str]],
    recon_model: dict[str, Any] | None,
    is_skippable: Callable[[str], bool],
) -> tuple[set[str], set[str], set[str]]:
    test_re = _sl_attr("TEST_PATH", TEST_PATH)
    lang_map = _sl_attr("LANGUAGE_BY_SUFFIX", LANGUAGE_BY_SUFFIX)
    tpl_suffixes = _sl_attr("_TEMPLATE_SUFFIXES", _TEMPLATE_SUFFIXES)
    ws_path = _sl_attr("workspace_path", workspace_path)

    non_test_sources = (
        {
            path
            for path in indexed
            if not test_re.search(path)
            and not is_skippable(path)
            and PurePosixPath(path).suffix.lower() in lang_map
        }
        if recon_model is not None
        else set()
    )
    template_signal_files = {
        path
        for path in by_file
        if PurePosixPath(path).suffix.lower() in tpl_suffixes
        and not is_skippable(path)
        and (path in required or not test_re.search(path))
    }
    valid_recon_files = non_test_sources | template_signal_files | required
    if recon_model is not None:
        root_resolved = index.repo_root.resolve()
        for item in recon_model.get("offline_hits") or ():
            if not isinstance(item, dict):
                continue
            raw_path = item.get("file_path")
            if not raw_path:
                continue
            try:
                norm: str = ws_path(str(raw_path))
            except ValueError:
                continue
            if (
                norm in valid_recon_files
                or PurePosixPath(norm).suffix.lower() not in tpl_suffixes
                or is_skippable(norm)
                or (norm not in required and test_re.search(norm))
            ):
                continue
            try:
                resolved = (index.repo_root / norm).resolve(strict=True)
            except OSError:
                continue
            if resolved.is_relative_to(root_resolved) and resolved.is_file():
                valid_recon_files.add(norm)
    return non_test_sources, template_signal_files, valid_recon_files


def _build_planning_context(
    index: CodeIndex,
    signals: Iterable[SastSignal],
    *,
    has_proposed: bool,
    audit_profile: str,
    default_domain: str,
    p0_signals: Collection[str],
    target_files: Collection[str] | None,
    recon_model: dict[str, Any] | None,
    call_chains: Iterable[object] | None,
    coverage_ledger: Any,
    truth_anomalies: Collection[str],
    has_wave14b_seeds: bool,
    audit_domain: str | None,
) -> _PlanningContext:
    """Aggregate repo map, SAST signals, entrypoints, truth anomalies, and recon hints."""
    ws_path = _sl_attr("workspace_path", workspace_path)
    test_re = _sl_attr("TEST_PATH", TEST_PATH)
    mod_fn = _sl_attr("_module", _module)
    tpl_suffixes = _sl_attr("_TEMPLATE_SUFFIXES", _TEMPLATE_SUFFIXES)
    norm_domain_fn = _sl_attr("normalize_audit_domain", normalize_audit_domain)
    recon_fn = _sl_attr("_recon_priorities", _recon_priorities)

    repo = index.get_repo_map(max_depth=0, top_risk_limit=maxsize)
    indexed = (
        index.file_paths()
        if has_proposed
        or target_files
        or recon_model is not None
        or call_chains is not None
        or coverage_ledger is not None
        or bool(truth_anomalies)
        or has_wave14b_seeds
        else set()
    )
    total_repo_files = len(indexed) if indexed else repo.total_files
    max_cc, max_so, max_bl, max_fs = _compute_dynamic_caps(total_repo_files, audit_profile)
    required = indexed.intersection(target_files or ())

    def _is_skippable(path: str) -> bool:
        return (
            coverage_ledger is not None
            and path not in required
            and bool(coverage_ledger.is_skippable(path))
        )

    truth_files: set[str] = set()
    for raw in truth_anomalies:
        try:
            norm: str = ws_path(str(raw))
        except ValueError:
            continue
        if (
            norm in indexed
            and not _is_skippable(norm)
            and (norm in required or not test_re.search(norm))
        ):
            truth_files.add(norm)

    risk = {
        f.file_path: f
        for f in repo.high_risk_files
        if not f.is_test and not _is_skippable(f.file_path)
    }
    interpolated_mappers = {
        path for path, record in risk.items() if "mybatis_sql_interpolation" in record.risk_tags
    }
    by_file: defaultdict[str, set[str]] = defaultdict(set)
    signal_groups: defaultdict[tuple[str, str], defaultdict[str, list[str]]] = defaultdict(
        lambda: defaultdict(list)
    )
    priority: dict[str, SlicePriority] = {}
    severity: defaultdict[str, int] = defaultdict(int)
    truth_signal_p0_files: set[str] = set()
    truth_signal_p1_files: set[str] = set()
    for signal in signals:
        path = signal.file_path
        if _is_skippable(path):
            continue
        by_file[path].add(signal.signal_id)
        signal_groups[mod_fn(path), signal.cwe_id or signal.rule_id][path].append(signal.signal_id)
        sev_lower = signal.severity.lower()
        severity[path] = max(
            severity[path],
            {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(sev_lower, 0),
        )
        is_template_signal = PurePosixPath(path).suffix.lower() in tpl_suffixes
        is_truth_cors = (
            signal.rule_id.startswith("truth-") and (signal.cwe_id or "").upper() == "CWE-942"
        )
        if signal.signal_id in p0_signals or sev_lower in {"critical", "high"}:
            priority[signal.signal_id] = "P0"
            if is_truth_cors:
                truth_signal_p0_files.add(path)
        elif (
            sev_lower == "medium"
            or path in interpolated_mappers
            or is_template_signal
            or is_truth_cors
        ):
            priority[signal.signal_id] = "P1"
            if is_truth_cors:
                truth_signal_p1_files.add(path)
        else:
            priority[signal.signal_id] = "P2"

    entries: defaultdict[str, list[str]] = defaultdict(list)
    entry_groups: defaultdict[str, set[str]] = defaultdict(set)
    for symbol in index.list_entrypoints(limit=repo.total_symbols):
        if not test_re.search(symbol.file_path) and not _is_skippable(symbol.file_path):
            entries[symbol.file_path].append(
                f"{symbol.file_path}:{symbol.line_start} {symbol.qualified_name}"
            )
            entry_groups[mod_fn(symbol.file_path)].add(symbol.file_path)

    non_test_sources, template_signal_files, valid_recon_files = _collect_valid_recon_files(
        index, indexed, required, by_file, recon_model, _is_skippable
    )
    effective_domain: str = (
        norm_domain_fn(audit_domain, default_domain) if audit_domain is not None else default_domain
    )
    recon_p0, recon_p1, recon_hints = recon_fn(
        recon_model,
        valid_recon_files if recon_model is not None else indexed,
        audit_domain=effective_domain,
    )
    p0_boost_files = recon_p0 | truth_files | truth_signal_p0_files
    p1_boost_files = recon_p1 | truth_signal_p1_files
    for path, hints in recon_hints.items():
        existing_hints = set(entries[path])
        for hint in hints:
            if hint not in existing_hints:
                entries[path].append(hint)
                existing_hints.add(hint)

    known_signals = {s: path for path, ids in by_file.items() for s in ids}
    return _PlanningContext(
        index=index,
        repo=repo,
        indexed=indexed,
        required=required,
        coverage_ledger=coverage_ledger,
        max_call_chain_slices=max_cc,
        max_second_order_slices=max_so,
        max_business_logic_slices=max_bl,
        max_fullstack_slices=max_fs,
        truth_files=truth_files,
        risk=risk,
        interpolated_mappers=interpolated_mappers,
        by_file=by_file,
        signal_groups=signal_groups,
        priority=priority,
        severity=severity,
        entries=entries,
        entry_groups=entry_groups,
        non_test_sources=non_test_sources,
        template_signal_files=template_signal_files,
        effective_domain=effective_domain,
        recon_p0=recon_p0,
        recon_p1=recon_p1,
        p0_boost_files=p0_boost_files,
        p1_boost_files=p1_boost_files,
        known_signals=known_signals,
        root_resolved=index.repo_root.resolve(),
    )
