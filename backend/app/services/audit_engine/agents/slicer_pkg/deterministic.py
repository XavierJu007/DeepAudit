"""Quick-profile packing, deterministic candidate generation, and finalization."""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

from ...blackboard import AuditSlice
from ...intelligence._detection import TEST_PATH
from . import _sl_attr
from .coalescing import _coalesce, _coalesce_micro_repo
from .constants import (
    _FAMILIES,
    _TEMPLATE_SUFFIXES,
    MAX_UTILITY_DEMO_SLICES_STANDARD,
    QUICK_FILES_PER_SLICE,
    SlicePriority,
    SliceType,
)
from .helpers import (
    _append_candidate,
    _boost_rank,
    _chunks,
    _disambiguate_slice_titles,
    _key,
    _module,
)

if TYPE_CHECKING:
    from .priorities import _PlanningContext


def _is_standard_p2_skip(
    item: AuditSlice,
    *,
    audit_profile: str,
    recon_model: dict[str, Any] | None,
) -> bool:
    tpl_suffixes = _sl_attr("_TEMPLATE_SUFFIXES", _TEMPLATE_SUFFIXES)
    return (
        audit_profile == "standard"
        and recon_model is not None
        and item.priority == "P2"
        and not (
            item.signal_ids
            and any(PurePosixPath(p).suffix.lower() in tpl_suffixes for p in item.target_files)
        )
    )


def _plan_quick_profile(
    ctx: _PlanningContext,
    candidates: list[AuditSlice],
    proposal_count: int,
    *,
    domain_label: str | None,
    micro_label: str | None,
    is_security_small_repo: bool,
    has_proposed: bool,
    cap: int | None,
) -> list[AuditSlice]:
    """Pack in-scope non-test source files into compact <=6-file slices for quick audits."""
    chunks_fn = _sl_attr("_chunks", _chunks)
    key_fn = _sl_attr("_key", _key)
    mod_fn = _sl_attr("_module", _module)
    disambiguate_fn = _sl_attr("_disambiguate_slice_titles", _disambiguate_slice_titles)
    audit_slice_cls = _sl_attr("AuditSlice", AuditSlice)
    quick_max_files = int(_sl_attr("QUICK_FILES_PER_SLICE", QUICK_FILES_PER_SLICE))

    owners: dict[str, AuditSlice] = {}
    quick_slices: list[AuditSlice] = []
    for item in candidates:
        new = [p for p in item.target_files if p not in owners]
        if not new:
            continue
        item.target_files = sorted(new)
        item.signal_ids = sorted({s for p in new for s in ctx.by_file[p]})
        if item.signal_ids:
            item.priority = min(item.priority, *(ctx.priority[s] for s in item.signal_ids))
        item.entry_points = sorted({*item.entry_points, *(e for p in new for e in ctx.entries[p])})
        owners.update(dict.fromkeys(new, item))
        quick_slices.append(item)

    by_rank: dict[SlicePriority, list[str]] = defaultdict(list)
    for path in sorted(
        (ctx.non_test_sources | ctx.template_signal_files | ctx.required).difference(owners)
    ):
        sig_ranks = [ctx.priority[s] for s in ctx.by_file[path]]
        rank: SlicePriority
        if path in ctx.p0_boost_files or "P0" in sig_ranks:
            rank = "P0"
        elif path in ctx.p1_boost_files or path in ctx.entries or "P1" in sig_ranks:
            rank = "P1"
        else:
            rank = "P2"
        by_rank[rank].append(path)

    quick_ranks: tuple[SlicePriority, ...] = ("P0", "P1", "P2")
    for rank in quick_ranks:
        ordered_files = sorted(
            by_rank[rank],
            key=lambda p: (
                -ctx.severity[p],
                -(ctx.risk[p].risk_score if p in ctx.risk else 0),
                mod_fn(p),
                p,
            ),
        )
        chunks: list[list[str]] = list(
            chunks_fn(ordered_files, ctx.by_file, max_files=quick_max_files)
        )
        for chunk in chunks:
            sigs = sorted({s for p in chunk for s in ctx.by_file[p]})
            kind: SliceType = "sast_cluster" if sigs else "entrypoint_module"
            dirs = sorted({mod_fn(p) for p in chunk})
            label = dirs[0] if len(dirs) == 1 else f"{dirs[0]} (+{len(dirs) - 1})"
            sid: str = key_fn("quick", rank, kind, *chunk)
            sl: AuditSlice = audit_slice_cls(
                slice_id=sid,
                slice_type=kind,
                title=f"{domain_label}: {label}" if domain_label else f"Quick review: {label}",
                priority=rank,
                target_files=sorted(chunk),
                signal_ids=sigs,
                entry_points=sorted({e for p in chunk for e in ctx.entries[p]}),
            )
            quick_slices.append(sl)

    quick_proposal_ids = {item.slice_id for item in candidates[:proposal_count]}
    # Respect the quick profile's <=6-file slice cap when coalescing tiny repos.
    quick_file_count = len({p for s in quick_slices for p in s.target_files})
    if quick_file_count <= quick_max_files and (
        (micro_label and not has_proposed) or (is_security_small_repo and len(quick_slices) > 2)
    ):
        quick_slices = _coalesce_micro_repo(
            quick_slices,
            ctx,
            micro_label=micro_label,
            is_security_small_repo=is_security_small_repo,
            focus_slice_ids=quick_proposal_ids,
        )
    used_ids: set[str] = set()
    for item in quick_slices:
        while item.slice_id in used_ids:
            next_id: str = key_fn(item.slice_id, *item.target_files)
            item.slice_id = next_id
        used_ids.add(item.slice_id)
    quick_slices.sort(key=lambda item: (*ctx.order_key(item), item.slice_id))
    disambiguate_fn(quick_slices)
    if cap is not None:
        for item in quick_slices[cap:]:
            item.status = "skipped_budget"
    return quick_slices


def _append_deterministic_candidates(
    ctx: _PlanningContext,
    candidates: list[AuditSlice],
    *,
    audit_profile: str,
    recon_model: dict[str, Any] | None,
    domain_label: str | None,
) -> None:
    """Emit SAST, entrypoint, MyBatis, sink, recon, truth, and uncovered source candidates."""
    chunks_fn = _sl_attr("_chunks", _chunks)
    mod_fn = _sl_attr("_module", _module)
    test_re = _sl_attr("TEST_PATH", TEST_PATH)
    families: dict[str, str] = _sl_attr("_FAMILIES", _FAMILIES)

    def _add(
        kind: SliceType,
        title: str,
        files: list[str],
        rank: SlicePriority,
    ) -> None:
        _append_candidate(
            candidates,
            kind,
            title,
            files,
            rank,
            ctx.p0_boost_files,
            ctx.p1_boost_files,
        )

    for (directory, family), members in sorted(ctx.signal_groups.items()):
        ranks = {p: min(ctx.priority[s] for s in ids) for p, ids in members.items()}
        for chunk in chunks_fn(
            sorted(members, key=lambda p: (ranks[p], -ctx.severity[p], p)), ctx.by_file
        ):
            _add(
                "sast_cluster",
                f"{domain_label}: {directory}" if domain_label else f"{family} in {directory}",
                chunk,
                min(ranks[p] for p in chunk),
            )
    for directory, entry_paths in sorted(ctx.entry_groups.items()):
        for chunk in chunks_fn(sorted(entry_paths), ctx.by_file):
            high = any(p in ctx.risk and ctx.risk[p].risk_score >= 0.48 for p in chunk)
            _add(
                "entrypoint_module",
                f"{domain_label}: {directory}" if domain_label else f"Entrypoints in {directory}",
                chunk,
                "P0" if high else "P1",
            )
    if "MyBatis" in ctx.repo.frameworks and "java" in ctx.repo.languages:
        for mapper, interface in ctx.index.mybatis_mapper_interfaces():
            if test_re.search(mapper) or test_re.search(interface):
                continue
            rank: SlicePriority = "P1" if mapper in ctx.interpolated_mappers else "P2"
            for chunk in chunks_fn([mapper, interface], ctx.by_file):
                _add("sink_family", f"MyBatis mapper {mapper}", chunk, rank)

    sinks: defaultdict[tuple[str, str], list[str]] = defaultdict(list)
    for path, record in ctx.risk.items():
        sink_family = next((families[tag] for tag in families if tag in record.risk_tags), None)
        if sink_family and path not in ctx.entries and path not in ctx.by_file:
            sinks[mod_fn(path), sink_family].append(path)
    for (directory, sink_family_name), paths in sorted(sinks.items()):
        for chunk in chunks_fn(
            sorted(paths, key=lambda p: (-ctx.risk[p].risk_score, p)), ctx.by_file
        ):
            high = any(ctx.risk[p].risk_score >= 0.24 for p in chunk)
            _add(
                "sink_family",
                f"{domain_label}: {directory}"
                if domain_label
                else f"{sink_family_name} in {directory}",
                chunk,
                "P1" if high else "P2",
            )

    if recon_model is not None:
        planned = {p for item in candidates for p in item.target_files}
        recon_tiers: tuple[tuple[SlicePriority, set[str], str], ...] = (
            ("P0", ctx.recon_p0, "Recon P0"),
            ("P1", ctx.recon_p1, "Recon P1"),
        )
        for recon_rank, recon_set, label in recon_tiers:
            grouped: defaultdict[str, list[str]] = defaultdict(list)
            for path in sorted(recon_set - planned):
                grouped[mod_fn(path)].append(path)
            for directory, paths in sorted(grouped.items()):
                for chunk in chunks_fn(paths, ctx.by_file):
                    _add(
                        "entrypoint_module",
                        f"{domain_label or label}: {directory}",
                        chunk,
                        recon_rank,
                    )
                    planned.update(chunk)

    if ctx.truth_files:
        planned = {p for item in candidates for p in item.target_files}
        grouped = defaultdict(list)
        for path in sorted(ctx.truth_files - planned):
            grouped[mod_fn(path)].append(path)
        for directory, paths in sorted(grouped.items()):
            for chunk in chunks_fn(paths, ctx.by_file):
                _add("entrypoint_module", f"Truth anomaly: {directory}", chunk, "P0")

    # Explicit file selections also cover files without a known sink or entrypoint.
    if ctx.required:
        remaining: defaultdict[str, list[str]] = defaultdict(list)
        for path in sorted(
            ctx.required.difference(p for item in candidates for p in item.target_files)
        ):
            remaining[mod_fn(path)].append(path)
        for directory, paths in remaining.items():
            for chunk in chunks_fn(paths, ctx.by_file):
                _add(
                    "entrypoint_module",
                    f"{domain_label or 'Module review'}: {directory}",
                    chunk,
                    "P2",
                )

    # In deep/ensemble mode with recon enabled, append P2 slices for every remaining non-test source file.
    if audit_profile in {"deep", "ensemble"} and recon_model is not None:
        uncovered = ctx.non_test_sources.difference(
            p for item in candidates for p in item.target_files
        )
        remaining = defaultdict(list)
        for path in sorted(uncovered):
            remaining[mod_fn(path)].append(path)
        for directory, paths in sorted(remaining.items()):
            for chunk in chunks_fn(paths, ctx.by_file):
                _add(
                    "entrypoint_module",
                    f"{domain_label or 'Module review'}: {directory}",
                    chunk,
                    "P2",
                )


def _assign_and_coalesce_slices(
    ctx: _PlanningContext,
    candidates: list[AuditSlice],
    proposal_count: int,
    call_chain_slices: list[AuditSlice],
    wave14b_slices: list[AuditSlice],
    *,
    audit_profile: str,
    recon_model: dict[str, Any] | None,
    micro_label: str | None,
    is_security_small_repo: bool,
    cap: int | None,
) -> list[AuditSlice]:
    """Deduplicate file ownership, coalesce siblings/micro-repos, and apply scope/budget caps."""
    coalesce_fn = _sl_attr("_coalesce", _coalesce)
    boost_fn = _sl_attr("_boost_rank", _boost_rank)
    key_fn = _sl_attr("_key", _key)
    disambiguate_fn = _sl_attr("_disambiguate_slice_titles", _disambiguate_slice_titles)
    max_util_std = int(
        _sl_attr("MAX_UTILITY_DEMO_SLICES_STANDARD", MAX_UTILITY_DEMO_SLICES_STANDARD)
    )

    # Reserve architect assignments first, then multi-hop call_chain and Wave 14B slices
    # (kept intact and never coalesced), then deterministic slices for remaining unowned files.
    owners: dict[str, AuditSlice] = {}
    architect: list[AuditSlice] = []
    deterministic: list[AuditSlice] = []
    chain_owned_files = {p for item in call_chain_slices for p in item.target_files}
    special_owned_files = chain_owned_files | {
        p for item in wave14b_slices for p in item.target_files
    }

    candidates[proposal_count:] = sorted(candidates[proposal_count:], key=ctx.order_key)
    for i, item in enumerate(candidates):
        is_proposal = i < proposal_count
        for path in item.target_files:
            if path in owners:
                owners[path].priority = min(owners[path].priority, item.priority)
        new = [p for p in item.target_files if p not in owners and p not in special_owned_files]
        if not new:
            if item.entry_points and item.target_files and item.target_files[0] in owners:
                owner = owners[item.target_files[0]]
                owner.entry_points = sorted(set(owner.entry_points).union(item.entry_points))
            continue
        item.target_files = sorted(new)
        new_priority: SlicePriority = boost_fn(
            item.priority, new, ctx.p0_boost_files, ctx.p1_boost_files
        )
        item.priority = new_priority
        item.signal_ids = sorted({s for p in new for s in ctx.by_file[p]})
        item.entry_points = sorted({*item.entry_points, *(e for p in new for e in ctx.entries[p])})
        owners.update(dict.fromkeys(new, item))
        (architect if is_proposal else deterministic).append(item)

    utility_det = [item for item in deterministic if ctx.is_pure_utility(item)]
    surface_det = [item for item in deterministic if not ctx.is_pure_utility(item)]
    coalesced_surface: list[AuditSlice] = coalesce_fn(
        coalesce_fn(surface_det, audit_domain=ctx.effective_domain),
        mixed=True,
        audit_domain=ctx.effective_domain,
    )
    coalesced_utility: list[AuditSlice] = coalesce_fn(
        coalesce_fn(utility_det, audit_domain=ctx.effective_domain),
        mixed=True,
        audit_domain=ctx.effective_domain,
    )
    result = call_chain_slices + wave14b_slices + architect + coalesced_surface + coalesced_utility
    focus_ids = {item.slice_id for item in (*architect, *call_chain_slices, *wave14b_slices)}
    skipped_p2 = [
        item
        for item in result
        if _is_standard_p2_skip(item, audit_profile=audit_profile, recon_model=recon_model)
    ]
    active_items = [
        item
        for item in result
        if not _is_standard_p2_skip(item, audit_profile=audit_profile, recon_model=recon_model)
    ]
    if (micro_label and not architect) or (
        is_security_small_repo and recon_model is not None and len(active_items) > 2
    ):
        active_items = _coalesce_micro_repo(
            active_items,
            ctx,
            micro_label=micro_label,
            is_security_small_repo=is_security_small_repo,
            focus_slice_ids=focus_ids,
        )
    result = active_items + skipped_p2
    used_ids: set[str] = set()
    for item in result:
        while item.slice_id in used_ids:
            next_id: str = key_fn(item.slice_id, *item.target_files)
            item.slice_id = next_id
        used_ids.add(item.slice_id)
    result.sort(key=lambda item: (*ctx.order_key(item), item.slice_id))
    disambiguate_fn(result)
    if audit_profile == "standard":
        has_attack_surface = any(
            item.priority in {"P0", "P1"} and not ctx.is_pure_utility(item) for item in result
        )
        utility_kept = 0
        for item in result:
            if _is_standard_p2_skip(item, audit_profile=audit_profile, recon_model=recon_model):
                item.status = "skipped_scope"
            elif has_attack_surface and ctx.is_pure_utility(item):
                if utility_kept >= max_util_std:
                    item.status = "skipped_scope"
                else:
                    utility_kept += 1
    if cap is not None:
        for item in result[cap:]:
            if item.status != "skipped_scope":
                item.status = "skipped_budget"
    return result
