"""Sibling-directory and micro-repository slice coalescing helpers."""

from __future__ import annotations

from collections import defaultdict, deque
from pathlib import PurePosixPath
from posixpath import commonpath
from typing import TYPE_CHECKING

from ...blackboard import AuditSlice
from . import _sl_attr
from .constants import FILES_PER_SLICE, MAX_SIGNALS_PER_SLICE, SlicePriority, SliceType
from .helpers import (
    _domain_slice_label,
    _file_line_count,
    _key,
    _module,
    _small,
    _split_by_stack,
)

if TYPE_CHECKING:
    from .priorities import _PlanningContext


def _merge(
    left: AuditSlice,
    right: AuditSlice,
    directory: PurePosixPath,
    *,
    audit_domain: str = "security",
) -> AuditSlice:
    """Merge two compatible sibling slices into a single directory-scoped slice."""
    key_fn = _sl_attr("_key", _key)
    label_fn = _sl_attr("_domain_slice_label", _domain_slice_label)
    audit_slice_cls = _sl_attr("AuditSlice", AuditSlice)

    files = sorted(left.target_files + right.target_files)
    kind: SliceType = (
        left.slice_type if left.slice_type == right.slice_type else "entrypoint_module"
    )
    domain_lbl: str | None = label_fn(audit_domain)
    label = (
        domain_lbl
        or {
            "sast_cluster": "SAST review",
            "sink_family": "Related sinks",
            "entrypoint_module": "Module review",
        }[kind]
    )
    sid: str = key_fn("coalesced", kind, left.priority, *files)
    merged: AuditSlice = audit_slice_cls(
        slice_id=sid,
        slice_type=kind,
        title=f"{label}: {directory}",
        priority=left.priority,
        target_files=files,
        signal_ids=sorted(set(left.signal_ids).union(right.signal_ids)),
        entry_points=sorted(set(left.entry_points).union(right.entry_points)),
    )
    return merged


def _coalesce(
    slices: list[AuditSlice],
    *,
    mixed: bool = False,
    audit_domain: str = "security",
) -> list[AuditSlice]:
    """Pack siblings first. Only partially filled groups travel up to the next ancestor."""
    mod_fn = _sl_attr("_module", _module)
    small_fn = _sl_attr("_small", _small)
    merge_fn = _sl_attr("_merge", _merge)
    files_per_slice = int(_sl_attr("FILES_PER_SLICE", FILES_PER_SLICE))
    max_signals = int(_sl_attr("MAX_SIGNALS_PER_SLICE", MAX_SIGNALS_PER_SLICE))

    by_directory: defaultdict[PurePosixPath, list[AuditSlice]] = defaultdict(list)
    directories: set[PurePosixPath] = set()
    result: list[AuditSlice] = []
    max_small_files = 3 if mixed else 5
    for item in slices:
        if mixed and item.priority == "P0":
            result.append(item)
            continue
        directory = PurePosixPath(commonpath([mod_fn(p) for p in item.target_files]))
        by_directory[directory].append(item)
        directories.add(directory)
        directories.update(p for p in directory.parents if p.parts)

    for directory in sorted(directories, key=lambda p: (-len(p.parts), p)):
        groups: defaultdict[
            tuple[SlicePriority, SliceType | None],
            dict[tuple[int, int, bool], deque[tuple[int, AuditSlice]]],
        ] = defaultdict(dict)
        siblings = sorted(
            by_directory.pop(directory),
            key=lambda s: (small_fn(s, max_small_files), -len(s.target_files), s.target_files),
        )
        for order, item in enumerate(siblings):
            buckets = groups[item.priority, None if mixed else item.slice_type]
            if small_fn(item, max_small_files):
                # Only inspect occupied capacities. The oldest compatible head gives
                # exactly the previous first-fit order, even after a merge is requeued.
                fits = (
                    key
                    for key in buckets
                    if key[0] >= len(item.target_files)
                    and key[1] >= len(item.signal_ids)
                    and (not key[2] or item.slice_type == "sast_cluster")
                )
                key = min(fits, key=lambda k: buckets[k][0][0], default=None)
                if key is not None:
                    _, other = buckets[key].popleft()
                    if not buckets[key]:
                        del buckets[key]
                    merged_item: AuditSlice = merge_fn(
                        other, item, directory, audit_domain=audit_domain
                    )
                    item = merged_item
            if len(item.target_files) >= files_per_slice or len(item.signal_ids) > max_signals:
                result.append(item)
            else:
                key = (
                    files_per_slice - len(item.target_files),
                    max_signals - len(item.signal_ids),
                    mixed and item.slice_type == "sast_cluster" and not small_fn(item, 5),
                )
                buckets.setdefault(key, deque()).append((order, item))
        # Root-level files have their own group. Never join separate top-level modules.
        destination = by_directory[directory.parent] if len(directory.parts) > 1 else result
        for buckets in groups.values():
            destination.extend(
                item for _, item in sorted(pair for bucket in buckets.values() for pair in bucket)
            )
    return result


def _micro_repo_chunk_groups(
    ordered_files: list[str],
    file_priority: dict[str, SlicePriority],
    *,
    is_security_small_repo: bool,
    scope_files: set[str],
    total_lines: int,
) -> list[tuple[SlicePriority, list[str]]]:
    """Partition micro-repo files into 1 or 2 priority/stack-balanced chunks."""
    split_fn = _sl_attr("_split_by_stack", _split_by_stack)
    by_priority: dict[SlicePriority, list[str]] = defaultdict(list)
    for path in ordered_files:
        by_priority[file_priority[path]].append(path)

    chunk_groups: list[tuple[SlicePriority, list[str]]] = []
    if is_security_small_repo and len(scope_files) <= 8 and total_lines <= 800:
        chunk_groups.append((min(by_priority), sorted(ordered_files)))
    elif not is_security_small_repo and len(ordered_files) <= 4 and total_lines <= 1000:
        chunk_groups.append((min(by_priority), sorted(ordered_files)))
    elif len(by_priority) == 1:
        only_prio, only_files = next(iter(by_priority.items()))
        if is_security_small_repo:
            groups: list[list[str]] = split_fn(sorted(only_files))
            for group in groups:
                chunk_groups.append((only_prio, group))
        elif len(only_files) <= 4:
            chunk_groups.append((only_prio, sorted(only_files)))
        else:
            mid = (len(only_files) + 1) // 2
            chunk_groups.append((only_prio, sorted(only_files[:mid])))
            chunk_groups.append((only_prio, sorted(only_files[mid:])))
    elif len(by_priority) == 2:
        for prio in sorted(by_priority):
            chunk_groups.append((prio, sorted(by_priority[prio])))
    else:
        sorted_prios = sorted(by_priority)
        chunk_groups.append((sorted_prios[0], sorted(by_priority[sorted_prios[0]])))
        rest_files = [p for prio in sorted_prios[1:] for p in by_priority[prio]]
        chunk_groups.append((sorted_prios[1], sorted(rest_files)))
    return chunk_groups


def _coalesce_micro_repo(
    items: list[AuditSlice],
    ctx: _PlanningContext,
    *,
    micro_label: str | None,
    is_security_small_repo: bool,
    focus_slice_ids: set[str] | frozenset[str] = frozenset(),
) -> list[AuditSlice]:
    """Consolidate small repositories into 1-2 holistic review slices preserving focus hints."""
    if not micro_label or not items:
        return items
    key_fn = _sl_attr("_key", _key)
    mod_fn = _sl_attr("_module", _module)
    audit_slice_cls = _sl_attr("AuditSlice", AuditSlice)

    file_priority: dict[str, SlicePriority] = {}
    ordered_files: list[str] = []
    for item in sorted(items, key=lambda s: (*ctx.order_key(s), s.slice_id)):
        for path in sorted(item.target_files):
            if path not in file_priority:
                file_priority[path] = item.priority
                ordered_files.append(path)
            else:
                file_priority[path] = min(file_priority[path], item.priority)
    if not ordered_files:
        return items

    scope_files = set(ordered_files) | (
        ctx.required or (ctx.non_test_sources | ctx.template_signal_files)
    )
    if is_security_small_repo:
        if len(scope_files) > 12:
            return items
        total_lines = sum(
            _file_line_count(ctx.index.repo_root, ctx.root_resolved, ctx.risk, p)
            for p in scope_files
        )
        if total_lines > 1500:
            return items
    else:
        if len(ordered_files) > 6:
            return items
        total_lines = sum(ctx.risk[p].line_count for p in ordered_files if p in ctx.risk)

    chunk_groups = _micro_repo_chunk_groups(
        ordered_files,
        file_priority,
        is_security_small_repo=is_security_small_repo,
        scope_files=scope_files,
        total_lines=total_lines,
    )
    item_signals_by_file: dict[str, set[str]] = defaultdict(set)
    item_entries_by_file: dict[str, set[str]] = defaultdict(set)
    for item in items:
        focus_hint = (
            f"Focus ({item.slice_type}): {item.title}"
            if item.slice_id in focus_slice_ids and item.title
            else None
        )
        for path in item.target_files:
            item_entries_by_file[path].update(item.entry_points)
            if focus_hint:
                item_entries_by_file[path].add(focus_hint)
            for sig_id in item.signal_ids:
                owner_path = ctx.known_signals.get(sig_id)
                if owner_path is None or owner_path not in file_priority or owner_path == path:
                    item_signals_by_file[path].add(sig_id)

    coalesced: list[AuditSlice] = []
    for prio, chunk in chunk_groups:
        chunk_set = set(chunk)
        # Preserve call_chain specialization when coalescing absorbs a multi-hop chain.
        has_call_chain = any(
            item.slice_type == "call_chain" and chunk_set.intersection(item.target_files)
            for item in items
        )
        dirs = sorted({mod_fn(p) for p in chunk})
        dir_label = dirs[0] if len(dirs) == 1 else f"{dirs[0]} (+{len(dirs) - 1})"
        sid: str = key_fn("micro", ctx.effective_domain, prio, *chunk)
        sl: AuditSlice = audit_slice_cls(
            slice_id=sid,
            slice_type="call_chain" if has_call_chain else "entrypoint_module",
            title=f"{micro_label}: {dir_label}",
            priority=prio,
            target_files=chunk,
            signal_ids=sorted(
                {s for p in chunk for s in ctx.by_file[p]}
                | {s for p in chunk for s in item_signals_by_file[p]}
            ),
            entry_points=sorted(
                {e for p in chunk for e in ctx.entries[p]}
                | {e for p in chunk for e in item_entries_by_file[p]}
            ),
        )
        coalesced.append(sl)
    return coalesced
