"""Low-level chunking, naming, path-classification, and priority utilities."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING
from uuid import NAMESPACE_URL, uuid5

from ...blackboard import AuditSlice
from ...intelligence.languages import LANGUAGE_BY_SUFFIX
from . import _sl_attr
from .constants import (
    _CAMEL_SPLIT_RE,
    _UTILITY_DEMO_DIRS,
    FILES_PER_SLICE,
    MAX_SIGNALS_PER_SLICE,
    SlicePriority,
    SliceType,
)

if TYPE_CHECKING:
    from ...intelligence.models import FileRecord


def _chunks(
    files: Iterable[str],
    signals_by_file: Mapping[str, Collection[str]],
    *,
    max_files: int = FILES_PER_SLICE,
) -> Iterator[list[str]]:
    """Yield bounded file batches respecting both file and signal caps."""
    max_signals = int(_sl_attr("MAX_SIGNALS_PER_SLICE", MAX_SIGNALS_PER_SLICE))
    chunk: list[str] = []
    signal_count = 0
    for path in files:
        count = len(signals_by_file.get(path, ()))
        if chunk and (len(chunk) == max_files or signal_count + count > max_signals):
            yield chunk
            chunk, signal_count = [], 0
        chunk.append(path)
        signal_count += count
    if chunk:
        yield chunk


def _key(*parts: str) -> str:
    """Derive a deterministic UUIDv5 slice identifier from *parts*."""
    return str(uuid5(NAMESPACE_URL, "\0".join(("deepaudit/slice", *parts))))


def _module(path: str) -> str:
    """Return the POSIX parent directory string for *path*."""
    return str(PurePosixPath(path).parent)


def _disambiguate_slice_titles(slices: list[AuditSlice]) -> None:
    """Append positional and lead-file suffixes to slices sharing identical titles."""
    counts: dict[str, int] = defaultdict(int)
    for item in slices:
        counts[item.title] += 1
    seen: dict[str, int] = defaultdict(int)
    for item in slices:
        total = counts[item.title]
        if total <= 1:
            continue
        seen[item.title] += 1
        idx = seen[item.title]
        stems = [PurePosixPath(p).stem for p in item.target_files[:2]]
        lead = ", ".join(stems)
        if len(item.target_files) > 2:
            lead = f"{lead}…"
        item.title = f"{item.title} [{idx}/{total}: {lead}]"


def _chain_title_suffix(files: list[str], ep_file: str) -> str:
    """Format a compact ``(start -> end)`` suffix for call-chain slice titles."""
    start_raw = ep_file or (files[0] if files else "")
    end_raw = files[-1] if files else ""
    start_stem = PurePosixPath(start_raw).stem if start_raw else ""
    end_stem = PurePosixPath(end_raw).stem if end_raw else ""
    if start_stem and end_stem and start_stem != end_stem:
        return f" ({start_stem} -> {end_stem})"
    if start_stem or end_stem:
        return f" ({start_stem or end_stem})"
    return ""


def _small(item: AuditSlice, max_files: int) -> bool:
    """Return whether *item* is eligible for sibling directory coalescing."""
    return len(item.target_files) <= max_files and len(item.signal_ids) < 12


def _split_by_stack(files: list[str]) -> list[list[str]]:
    """Partition *files* into two balanced groups by language stack or midpoint."""
    if len(files) <= 1:
        return [sorted(files)] if files else []
    lang_map: Mapping[str, str] = _sl_attr("LANGUAGE_BY_SUFFIX", LANGUAGE_BY_SUFFIX)
    by_stack: dict[str, list[str]] = defaultdict(list)
    for path in files:
        stack = lang_map.get(PurePosixPath(path).suffix.lower(), "other")
        by_stack[stack].append(path)
    if len(by_stack) <= 1:
        mid = (len(files) + 1) // 2
        return [sorted(files[:mid]), sorted(files[mid:])]
    left: list[str] = []
    right: list[str] = []
    for _, stack_files in sorted(by_stack.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if len(left) <= len(right):
            left.extend(stack_files)
        else:
            right.extend(stack_files)
    return [sorted(left), sorted(right)]


def _domain_slice_label(audit_domain: str) -> str | None:
    """Return domain-specific slice title prefix for non-security domains."""
    if audit_domain == "quality":
        return "Code quality review"
    if audit_domain == "performance":
        return "Performance review"
    return None


def _is_utility_or_demo_path(path: str) -> bool:
    """Identify utility, helper, demo, or example paths by directory or stem tokens."""
    util_dirs: Collection[str] = _sl_attr("_UTILITY_DEMO_DIRS", _UTILITY_DEMO_DIRS)
    camel_re = _sl_attr("_CAMEL_SPLIT_RE", _CAMEL_SPLIT_RE)
    posix = PurePosixPath(path)
    if any(part.lower() in util_dirs for part in posix.parts[:-1]):
        return True
    tokens = {tok.lower() for tok in camel_re.split(posix.stem) if tok}
    return bool(tokens & set(util_dirs))


def _boost_rank(
    rank: SlicePriority, files: Iterable[str], p0_files: set[str], p1_files: set[str]
) -> SlicePriority:
    """Promote *rank* when any file in *files* hits recon or truth boost sets."""
    for path in files:
        if path in p0_files:
            return "P0"
    if rank == "P2" and any(path in p1_files for path in files):
        return "P1"
    return rank


def _file_line_count(
    repo_root: Path,
    root_resolved: Path,
    risk: Mapping[str, FileRecord],
    path: str,
) -> int:
    """Count lines for *path* from cached index metadata or validated workspace file."""
    if path in risk:
        return int(risk[path].line_count)
    try:
        resolved = (repo_root / path).resolve(strict=True)
        if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
            return 0
        return len(resolved.read_bytes().splitlines())
    except OSError:
        return 0


def _append_candidate(
    candidates: list[AuditSlice],
    kind: SliceType,
    title: str,
    files: list[str],
    rank: SlicePriority,
    p0_boost_files: set[str],
    p1_boost_files: set[str],
    *,
    slice_id: str | None = None,
    hints: Iterable[str] = (),
) -> None:
    """Append a non-empty ``AuditSlice`` candidate with boosted priority."""
    if not files:
        return
    key_fn = _sl_attr("_key", _key)
    boost_fn = _sl_attr("_boost_rank", _boost_rank)
    audit_slice_cls = _sl_attr("AuditSlice", AuditSlice)
    sid: str = slice_id or key_fn(kind, title, *files)
    priority: SlicePriority = boost_fn(rank, files, p0_boost_files, p1_boost_files)
    sl: AuditSlice = audit_slice_cls(
        slice_id=sid,
        slice_type=kind,
        title=title,
        priority=priority,
        target_files=files,
        entry_points=sorted(set(hints)),
    )
    candidates.append(sl)
