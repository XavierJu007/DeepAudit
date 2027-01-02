"""Architect proposal preservation, call-chain synthesis, and Wave 14B seed builders."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from ...blackboard import AuditSlice
from ...intelligence._detection import TEST_PATH
from ...intelligence.search import workspace_path
from . import _sl_attr
from .constants import (
    _ALLOWED_SLICE_TYPES,
    _FULLSTACK_KIND_TO_SLICE_TYPE,
    SlicePriority,
    SliceType,
)
from .helpers import _append_candidate, _boost_rank, _chain_title_suffix, _key

if TYPE_CHECKING:
    from .priorities import _PlanningContext


def _build_proposal_candidates(
    ctx: _PlanningContext,
    proposed: Iterable[AuditSlice],
) -> tuple[list[AuditSlice], int, list[set[str]]]:
    """Preserve concrete architect assignments while validating file paths locally."""
    ws_path = _sl_attr("workspace_path", workspace_path)
    test_re = _sl_attr("TEST_PATH", TEST_PATH)
    candidates: list[AuditSlice] = []
    proposals = sorted(proposed, key=lambda s: (s.priority, s.slice_id))
    for item in proposals:
        files = {ctx.known_signals[s] for s in item.signal_ids if s in ctx.known_signals}
        for raw in item.target_files:
            try:
                path: str = ws_path(raw)
            except ValueError:
                continue
            source = ctx.index.repo_root / path
            if (
                (path in ctx.indexed or path in ctx.template_signal_files)
                and not ctx.is_skippable(path)
                and (path in ctx.required or not test_re.search(path))
                and source.is_file()
                and source.resolve() == source
            ):
                files.add(path)
        _append_candidate(
            candidates,
            item.slice_type,
            item.title,
            sorted(files),
            item.priority,
            ctx.p0_boost_files,
            ctx.p1_boost_files,
            slice_id=item.slice_id,
            hints=item.entry_points,
        )
    proposal_count = len(candidates)
    proposal_file_sets = [set(item.target_files) for item in candidates[:proposal_count]]
    return candidates, proposal_count, proposal_file_sets


def _chain_field(chain: object, name: str, default: Any = None) -> Any:
    return chain.get(name, default) if isinstance(chain, dict) else getattr(chain, name, default)


def _build_call_chain_slices(
    ctx: _PlanningContext,
    call_chains: Iterable[object] | None,
    proposal_file_sets: list[set[str]],
    audit_profile: str,
) -> list[AuditSlice]:
    """Synthesize P0 ``call_chain`` slices for uncontained multi-hop chains."""
    if not call_chains or audit_profile == "quick":
        return []
    ws_path = _sl_attr("workspace_path", workspace_path)
    test_re = _sl_attr("TEST_PATH", TEST_PATH)
    key_fn = _sl_attr("_key", _key)
    suffix_fn = _sl_attr("_chain_title_suffix", _chain_title_suffix)
    audit_slice_cls = _sl_attr("AuditSlice", AuditSlice)

    chain_candidates: list[tuple[list[str], int, str, str, str, str, list[str]]] = []
    for chain in call_chains:
        if chain is None:
            continue
        try:
            hop_count = int(_chain_field(chain, "hop_count", 0) or 0)
        except (TypeError, ValueError):
            continue
        if hop_count < 3:
            continue
        raw_files = _chain_field(chain, "files", ()) or ()
        valid_files: list[str] = []
        for raw in raw_files:
            try:
                norm: str = ws_path(str(raw))
            except ValueError:
                continue
            if (
                norm in ctx.indexed
                and not ctx.is_skippable(norm)
                and (norm in ctx.required or not test_re.search(norm))
                and norm not in valid_files
            ):
                valid_files.append(norm)
        if len(valid_files) < 2:
            continue
        file_set = set(valid_files)
        if any(file_set.issubset(pfs) for pfs in proposal_file_sets):
            continue
        sorted_files = sorted(file_set)
        default_chain_id: str = key_fn("chain", *sorted_files)
        chain_id = str(_chain_field(chain, "chain_id", "") or default_chain_id)
        label = str(
            _chain_field(chain, "cwe_id", None)
            or _chain_field(chain, "pattern_id", None)
            or _chain_field(chain, "sink_file", "flow")
        )
        ep_label = str(_chain_field(chain, "entrypoint_label", "") or "").strip()
        ep_file = str(_chain_field(chain, "entrypoint_file", "") or "").strip()
        chain_entries = sorted(
            {
                *(e for p in sorted_files for e in ctx.entries[p]),
                *([f"{ep_file} {ep_label}".strip()] if ep_label else []),
            }
        )
        chain_candidates.append(
            (valid_files, hop_count, chain_id, label, ep_file, ep_label, chain_entries)
        )

    # Process supersets first so strict subsets are pruned while preserving entry_points.
    chain_candidates.sort(key=lambda item: (-len(item[0]), -item[1], tuple(sorted(item[0]))))
    call_chain_slices: list[AuditSlice] = []
    kept_chain_sets: list[tuple[set[str], AuditSlice]] = []
    for (
        valid_files,
        hop_count,
        chain_id,
        label,
        ep_file,
        _ep_label,
        chain_entries,
    ) in chain_candidates:
        file_set = set(valid_files)
        superset = next(
            (sl for kept_set, sl in kept_chain_sets if file_set.issubset(kept_set)),
            None,
        )
        if superset is not None:
            if chain_entries:
                superset.entry_points = sorted(set(superset.entry_points).union(chain_entries))
            continue
        if len(call_chain_slices) >= ctx.max_call_chain_slices:
            break
        sorted_files = sorted(file_set)
        chain_sigs = sorted({s for p in sorted_files for s in ctx.by_file[p]})
        suffix: str = suffix_fn(valid_files, ep_file)
        sid: str = key_fn("call_chain", chain_id, *sorted_files)
        sl: AuditSlice = audit_slice_cls(
            slice_id=sid,
            slice_type="call_chain",
            title=f"Call chain ({hop_count}h): {label}{suffix}",
            priority="P0",
            target_files=sorted_files,
            signal_ids=chain_sigs,
            entry_points=chain_entries,
        )
        kept_chain_sets.append((file_set, sl))
        call_chain_slices.append(sl)
    return call_chain_slices


def _build_seed_slices(
    ctx: _PlanningContext,
    raw_seeds: Iterable[Any],
    *,
    source_tag: str,
    forced_slice_type: SliceType | None,
    limit: int,
) -> list[AuditSlice]:
    ws_path = _sl_attr("workspace_path", workspace_path)
    test_re = _sl_attr("TEST_PATH", TEST_PATH)
    key_fn = _sl_attr("_key", _key)
    boost_fn = _sl_attr("_boost_rank", _boost_rank)
    audit_slice_cls = _sl_attr("AuditSlice", AuditSlice)
    kind_map: dict[str, SliceType] = _sl_attr(
        "_FULLSTACK_KIND_TO_SLICE_TYPE", _FULLSTACK_KIND_TO_SLICE_TYPE
    )
    allowed_types: dict[str, SliceType] = _sl_attr("_ALLOWED_SLICE_TYPES", _ALLOWED_SLICE_TYPES)

    merged_by_key: dict[tuple[SliceType, tuple[str, ...]], AuditSlice] = {}
    for seed in raw_seeds:
        if not isinstance(seed, dict):
            continue
        valid_files: list[str] = []
        for raw in seed.get("target_files") or ():
            try:
                norm: str = ws_path(str(raw))
            except ValueError:
                continue
            if (
                norm in ctx.indexed
                and not ctx.is_skippable(norm)
                and (norm in ctx.required or not test_re.search(norm))
                and norm not in valid_files
            ):
                valid_files.append(norm)
        if not valid_files:
            continue
        sorted_files = sorted(valid_files)
        slice_type: SliceType
        if forced_slice_type is not None:
            slice_type = forced_slice_type
        else:
            kind = str(seed.get("kind") or "").strip()
            candidate_type = str(seed.get("slice_type") or "").strip()
            slice_type = kind_map.get(kind, allowed_types.get(candidate_type, "sink_family"))
        raw_prio_str = str(seed.get("priority") or "").strip().upper()
        raw_prio: SlicePriority
        if raw_prio_str == "P0":
            raw_prio = "P0"
        elif raw_prio_str == "P1":
            raw_prio = "P1"
        else:
            conf = str(seed.get("confidence") or "").strip().lower()
            raw_prio = "P0" if conf == "high" else "P1"
        rank: SlicePriority = boost_fn(
            raw_prio, sorted_files, ctx.p0_boost_files, ctx.p1_boost_files
        )
        raw_title = (
            str(seed.get("title") or "").strip()
            or f"{slice_type.replace('_', ' ').title()}: {sorted_files[0]}"
        )
        seed_entries = sorted(
            {
                *(str(e).strip() for e in (seed.get("entry_points") or ()) if e),
                *(e for p in sorted_files for e in ctx.entries[p]),
            }
        )
        seed_sigs = sorted({s for p in sorted_files for s in ctx.by_file[p]})
        dedupe_key = (slice_type, tuple(sorted_files))
        existing_sl = merged_by_key.get(dedupe_key)
        if existing_sl is not None:
            existing_sl.priority = min(existing_sl.priority, rank)
            existing_sl.entry_points = sorted(set(existing_sl.entry_points).union(seed_entries))
            existing_sl.signal_ids = sorted(set(existing_sl.signal_ids).union(seed_sigs))
            continue
        default_sid: str = key_fn(source_tag, slice_type, raw_title, *sorted_files)
        sid = str(seed.get("slice_id") or "").strip() or default_sid
        sl: AuditSlice = audit_slice_cls(
            slice_id=sid,
            slice_type=slice_type,
            title=raw_title[:240],
            priority=rank,
            target_files=sorted_files,
            signal_ids=seed_sigs,
            entry_points=seed_entries,
        )
        merged_by_key[dedupe_key] = sl

    ordered = sorted(
        merged_by_key.values(),
        key=lambda s: (s.priority, s.target_files, s.title, s.slice_id),
    )
    return ordered[:limit]


def _build_wave14b_slices(
    ctx: _PlanningContext,
    second_order_seed_list: list[dict[str, Any]],
    business_logic_seed_list: list[dict[str, Any]],
    fullstack_seed_list: list[dict[str, Any]],
    audit_profile: str,
) -> list[AuditSlice]:
    """Synthesize dedicated P0/P1 Wave 14B slices kept intact from coalescing."""
    if not (second_order_seed_list or business_logic_seed_list or fullstack_seed_list):
        return []
    if audit_profile == "quick":
        return []
    wave14b_slices: list[AuditSlice] = []
    seen_wave_keys: set[tuple[str, tuple[str, ...]]] = set()
    for sl in (
        *_build_seed_slices(
            ctx,
            second_order_seed_list,
            source_tag="second_order",
            forced_slice_type="second_order",
            limit=ctx.max_second_order_slices,
        ),
        *_build_seed_slices(
            ctx,
            business_logic_seed_list,
            source_tag="business_logic",
            forced_slice_type="business_logic",
            limit=ctx.max_business_logic_slices,
        ),
        *_build_seed_slices(
            ctx,
            fullstack_seed_list,
            source_tag="fullstack",
            forced_slice_type=None,
            limit=ctx.max_fullstack_slices,
        ),
    ):
        key = (sl.slice_type, tuple(sl.target_files))
        if key in seen_wave_keys:
            continue
        seen_wave_keys.add(key)
        wave14b_slices.append(sl)
    return wave14b_slices
