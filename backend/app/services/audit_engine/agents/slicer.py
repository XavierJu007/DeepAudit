"""Deterministic work allocation over the complete Layer A index and scanner inventory."""

from collections import defaultdict, deque
from collections.abc import Collection, Iterable
from pathlib import PurePosixPath
from posixpath import commonpath
from sys import maxsize
from uuid import NAMESPACE_URL, uuid5

from ..blackboard import AuditSlice, SastSignal
from ..intelligence import CodeIndex
from ..intelligence._detection import TEST_PATH
from ..intelligence.languages import LANGUAGE_BY_SUFFIX
from ..intelligence.search import workspace_path

FILES_PER_SLICE = 10
QUICK_FILES_PER_SLICE = 6
MAX_SIGNALS_PER_SLICE = 30
MAX_VARIANT_SLICES = 8
MAX_CALL_CHAIN_SLICES = 20
_FAMILIES = {
    "sql": "sql",
    "exec": "exec",
    "deser": "deser",
    "file": "file",
    "upload": "file",
    "ssrf": "ssrf",
    "network": "ssrf",
    "auth": "auth",
    "memory": "memory",
    "parser": "parser",
}


def _chunks(files, signals_by_file, *, max_files: int = FILES_PER_SLICE):
    chunk = []
    signal_count = 0
    for path in files:
        count = len(signals_by_file.get(path, ()))
        if chunk and (len(chunk) == max_files or signal_count + count > MAX_SIGNALS_PER_SLICE):
            yield chunk
            chunk, signal_count = [], 0
        chunk.append(path)
        signal_count += count
    if chunk:
        yield chunk


def _key(*parts: str) -> str:
    return str(uuid5(NAMESPACE_URL, "\0".join(("deepaudit/slice", *parts))))


def _module(path: str) -> str:
    return str(PurePosixPath(path).parent)


def _disambiguate_slice_titles(slices: list[AuditSlice]) -> None:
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
    return len(item.target_files) <= max_files and len(item.signal_ids) < 12


def _merge(left: AuditSlice, right: AuditSlice, directory: PurePosixPath) -> AuditSlice:
    files = sorted(left.target_files + right.target_files)
    kind = left.slice_type if left.slice_type == right.slice_type else "entrypoint_module"
    label = {
        "sast_cluster": "SAST review",
        "sink_family": "Related sinks",
        "entrypoint_module": "Module review",
    }[kind]
    return AuditSlice(
        slice_id=_key("coalesced", kind, left.priority, *files),
        slice_type=kind,
        title=f"{label}: {directory}",
        priority=left.priority,
        target_files=files,
        signal_ids=sorted(set(left.signal_ids).union(right.signal_ids)),
        entry_points=sorted(set(left.entry_points).union(right.entry_points)),
    )


def _coalesce(slices: list[AuditSlice], *, mixed: bool = False) -> list[AuditSlice]:
    """Pack siblings first. Only partially filled groups travel up to the next ancestor."""
    by_directory = defaultdict(list)
    directories = set()
    result = []
    max_small_files = 3 if mixed else 5
    for item in slices:
        if mixed and item.priority == "P0":
            result.append(item)
            continue
        directory = PurePosixPath(commonpath([_module(p) for p in item.target_files]))
        by_directory[directory].append(item)
        directories.add(directory)
        directories.update(p for p in directory.parents if p.parts)

    for directory in sorted(directories, key=lambda p: (-len(p.parts), p)):
        groups = defaultdict(dict)
        siblings = sorted(
            by_directory.pop(directory),
            key=lambda s: (_small(s, max_small_files), -len(s.target_files), s.target_files),
        )
        for order, item in enumerate(siblings):
            buckets = groups[item.priority, None if mixed else item.slice_type]
            if _small(item, max_small_files):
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
                    item = _merge(other, item, directory)
            if (
                len(item.target_files) >= FILES_PER_SLICE
                or len(item.signal_ids) > MAX_SIGNALS_PER_SLICE
            ):
                result.append(item)
            else:
                key = (
                    FILES_PER_SLICE - len(item.target_files),
                    MAX_SIGNALS_PER_SLICE - len(item.signal_ids),
                    mixed and item.slice_type == "sast_cluster" and not _small(item, 5),
                )
                buckets.setdefault(key, deque()).append((order, item))
        # Root-level files have their own group. Never join separate top-level modules.
        destination = by_directory[directory.parent] if len(directory.parts) > 1 else result
        for buckets in groups.values():
            destination.extend(
                item for _, item in sorted(pair for bucket in buckets.values() for pair in bucket)
            )
    return result


def _recon_priorities(
    recon_model: dict | None,
    valid_files: set[str],
) -> tuple[set[str], set[str], dict[str, list[str]]]:
    """Extract P0/P1 file sets and entrypoint hints from a Phase 0 recon model."""
    p0_files: set[str] = set()
    p1_files: set[str] = set()
    ep_hints: dict[str, list[str]] = defaultdict(list)
    if not recon_model:
        return p0_files, p1_files, ep_hints

    def _norm(raw) -> str | None:
        if not raw:
            return None
        try:
            rel = workspace_path(str(raw))
        except ValueError:
            return None
        return rel if rel in valid_files else None

    for item in recon_model.get("route_anomalies") or ():
        if path := _norm(item.get("file_path")):
            p0_files.add(path)
    for item in recon_model.get("candidate_paths") or ():
        for key in ("file_path", "sink_file"):
            if path := _norm(item.get(key)):
                p0_files.add(path)
    for item in recon_model.get("offline_hits") or ():
        path = _norm(item.get("file_path"))
        if not path:
            continue
        sev = str(item.get("severity") or "").strip().lower()
        if sev in {"critical", "high"}:
            p0_files.add(path)
        elif sev == "medium":
            p1_files.add(path)
    for item in recon_model.get("entrypoints") or ():
        if path := _norm(item.get("file_path")):
            p1_files.add(path)
            line = int(item.get("line") or 1)
            symbol = str(item.get("symbol") or "").strip()
            ep_hints[path].append(f"{path}:{line} {symbol}".strip())
    p1_files.difference_update(p0_files)
    return p0_files, p1_files, ep_hints


def _boost_rank(rank: str, files: Iterable[str], p0_files: set[str], p1_files: set[str]) -> str:
    for path in files:
        if path in p0_files:
            return "P0"
    if rank == "P2" and any(path in p1_files for path in files):
        return "P1"
    return rank


class RiskWeightedSlicer:
    def __init__(self, audit_profile: str = "deep", *, max_slices: int | None = None):
        if max_slices is not None and max_slices < 0:
            raise ValueError("max_slices must be non-negative")
        self.audit_profile = (
            audit_profile if audit_profile in {"quick", "standard", "deep"} else "deep"
        )
        self.cap = max_slices

    def plan(
        self,
        index: CodeIndex,
        signals: Iterable[SastSignal],
        proposed: Iterable[AuditSlice] = (),
        *,
        p0_signals: Collection[str] = (),
        target_files: Collection[str] | None = None,
        recon_model: dict | None = None,
        call_chains: Iterable[object] | None = None,
        coverage_ledger: object | None = None,
    ) -> list[AuditSlice]:
        repo = index.get_repo_map(max_depth=0, top_risk_limit=maxsize)
        indexed = (
            index.file_paths()
            if proposed
            or target_files
            or recon_model is not None
            or call_chains is not None
            or coverage_ledger is not None
            else set()
        )
        required = indexed.intersection(target_files or ())

        def _is_skippable(path: str) -> bool:
            return (
                coverage_ledger is not None
                and path not in required
                and bool(coverage_ledger.is_skippable(path))
            )

        risk = {
            f.file_path: f
            for f in repo.high_risk_files
            if not f.is_test and not _is_skippable(f.file_path)
        }
        interpolated_mappers = {
            path for path, record in risk.items() if "mybatis_sql_interpolation" in record.risk_tags
        }
        by_file = defaultdict(set)
        signal_groups = defaultdict(lambda: defaultdict(list))
        priority = {}
        severity = defaultdict(int)
        for signal in signals:
            path = signal.file_path
            if _is_skippable(path):
                continue
            by_file[path].add(signal.signal_id)
            signal_groups[_module(path), signal.cwe_id or signal.rule_id][path].append(
                signal.signal_id
            )
            severity[path] = max(
                severity[path],
                {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(signal.severity.lower(), 0),
            )
            if signal.signal_id in p0_signals or signal.severity.lower() in {"critical", "high"}:
                priority[signal.signal_id] = "P0"
            else:
                priority[signal.signal_id] = (
                    "P1"
                    if signal.severity.lower() == "medium" or path in interpolated_mappers
                    else "P2"
                )

        entries = defaultdict(list)
        entry_groups = defaultdict(set)
        for symbol in index.list_entrypoints(limit=repo.total_symbols):
            if not TEST_PATH.search(symbol.file_path) and not _is_skippable(symbol.file_path):
                entries[symbol.file_path].append(
                    f"{symbol.file_path}:{symbol.line_start} {symbol.qualified_name}"
                )
                entry_groups[_module(symbol.file_path)].add(symbol.file_path)

        non_test_sources = (
            {
                path
                for path in indexed
                if not TEST_PATH.search(path)
                and not _is_skippable(path)
                and PurePosixPath(path).suffix.lower() in LANGUAGE_BY_SUFFIX
            }
            if recon_model is not None
            else set()
        )
        recon_p0, recon_p1, recon_hints = _recon_priorities(
            recon_model, non_test_sources | required if recon_model is not None else indexed
        )
        for path, hints in recon_hints.items():
            existing_hints = set(entries[path])
            for hint in hints:
                if hint not in existing_hints:
                    entries[path].append(hint)
                    existing_hints.add(hint)

        candidates = []

        def add(kind, title, files, rank, *, slice_id=None, hints=()):
            if files:
                candidates.append(
                    AuditSlice(
                        slice_id=slice_id or _key(kind, title, *files),
                        slice_type=kind,
                        title=title,
                        priority=_boost_rank(rank, files, recon_p0, recon_p1),
                        target_files=files,
                        entry_points=sorted(set(hints)),
                    )
                )

        # Preserve concrete architect assignments and rederive all scheduling state locally.
        known_signals = {s: path for path, ids in by_file.items() for s in ids}
        proposals = sorted(proposed, key=lambda s: (s.priority, s.slice_id))
        for item in proposals:
            files = {known_signals[s] for s in item.signal_ids if s in known_signals}
            for raw in item.target_files:
                try:
                    path = workspace_path(raw)
                except ValueError:
                    continue
                source = index.repo_root / path
                if (
                    path in indexed
                    and not _is_skippable(path)
                    and (path in required or not TEST_PATH.search(path))
                    and source.is_file()
                    and source.resolve() == source
                ):
                    files.add(path)
            add(
                item.slice_type,
                item.title,
                sorted(files),
                item.priority,
                slice_id=item.slice_id,
                hints=item.entry_points,
            )
        proposal_count = len(candidates)
        proposal_file_sets = [set(item.target_files) for item in candidates[:proposal_count]]

        def _chain_field(chain: object, name: str, default=None):
            return (
                chain.get(name, default)
                if isinstance(chain, dict)
                else getattr(chain, name, default)
            )

        # Synthesize P0 call_chain slices for multi-hop chains (>=3 hops, >=2 distinct files)
        # not already fully contained in one Architect proposal or a larger call_chain slice.
        call_chain_slices: list[AuditSlice] = []
        if call_chains and self.audit_profile != "quick":
            chain_candidates: list[tuple[list[str], int, str, str, str, str, list[str]]] = []
            for chain in call_chains:
                hop_count = int(_chain_field(chain, "hop_count", 0) or 0)
                if hop_count < 3:
                    continue
                raw_files = _chain_field(chain, "files", ()) or ()
                valid_files: list[str] = []
                for raw in raw_files:
                    try:
                        norm = workspace_path(str(raw))
                    except ValueError:
                        continue
                    if (
                        norm in indexed
                        and not _is_skippable(norm)
                        and (norm in required or not TEST_PATH.search(norm))
                        and norm not in valid_files
                    ):
                        valid_files.append(norm)
                if len(valid_files) < 2:
                    continue
                file_set = set(valid_files)
                if any(file_set.issubset(pfs) for pfs in proposal_file_sets):
                    continue
                sorted_files = sorted(file_set)
                chain_id = str(_chain_field(chain, "chain_id", "") or _key("chain", *sorted_files))
                label = str(
                    _chain_field(chain, "cwe_id", None)
                    or _chain_field(chain, "pattern_id", None)
                    or _chain_field(chain, "sink_file", "flow")
                )
                ep_label = str(_chain_field(chain, "entrypoint_label", "") or "").strip()
                ep_file = str(_chain_field(chain, "entrypoint_file", "") or "").strip()
                chain_entries = sorted(
                    {
                        *(e for p in sorted_files for e in entries[p]),
                        *([f"{ep_file} {ep_label}".strip()] if ep_label else []),
                    }
                )
                chain_candidates.append(
                    (valid_files, hop_count, chain_id, label, ep_file, ep_label, chain_entries)
                )

            # Process supersets first so strict subsets are pruned while preserving entry_points.
            chain_candidates.sort(
                key=lambda item: (-len(item[0]), -item[1], tuple(sorted(item[0])))
            )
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
                        superset.entry_points = sorted(
                            set(superset.entry_points).union(chain_entries)
                        )
                    continue
                if len(call_chain_slices) >= MAX_CALL_CHAIN_SLICES:
                    break
                sorted_files = sorted(file_set)
                chain_sigs = sorted({s for p in sorted_files for s in by_file[p]})
                suffix = _chain_title_suffix(valid_files, ep_file)
                sl = AuditSlice(
                    slice_id=_key("call_chain", chain_id, *sorted_files),
                    slice_type="call_chain",
                    title=f"Call chain ({hop_count}h): {label}{suffix}",
                    priority="P0",
                    target_files=sorted_files,
                    signal_ids=chain_sigs,
                    entry_points=chain_entries,
                )
                kept_chain_sets.append((file_set, sl))
                call_chain_slices.append(sl)

        def order(item):
            return (
                item.priority,
                -max(severity[p] for p in item.target_files),
                -max((risk[p].risk_score for p in item.target_files if p in risk), default=0),
            )

        # Quick profile packs all in-scope non-test source files into compact <=6-file slices,
        # prioritizing P0/P1 recon files first for fast single-pass line-by-line review.
        if self.audit_profile == "quick" and recon_model is not None:
            owners: dict[str, AuditSlice] = {}
            quick_slices: list[AuditSlice] = []
            for item in candidates:
                new = [p for p in item.target_files if p not in owners]
                if not new:
                    continue
                item.target_files = sorted(new)
                item.signal_ids = sorted({s for p in new for s in by_file[p]})
                item.entry_points = sorted(
                    {*item.entry_points, *(e for p in new for e in entries[p])}
                )
                owners.update(dict.fromkeys(new, item))
                quick_slices.append(item)

            by_rank: dict[str, list[str]] = defaultdict(list)
            for path in sorted((non_test_sources | required).difference(owners)):
                sig_ranks = [priority[s] for s in by_file[path]]
                if path in recon_p0 or "P0" in sig_ranks:
                    rank = "P0"
                elif path in recon_p1 or path in entries or "P1" in sig_ranks:
                    rank = "P1"
                else:
                    rank = "P2"
                by_rank[rank].append(path)

            for rank in ("P0", "P1", "P2"):
                ordered_files = sorted(
                    by_rank[rank],
                    key=lambda p: (
                        -severity[p],
                        -(risk[p].risk_score if p in risk else 0),
                        _module(p),
                        p,
                    ),
                )
                for chunk in _chunks(ordered_files, by_file, max_files=QUICK_FILES_PER_SLICE):
                    sigs = sorted({s for p in chunk for s in by_file[p]})
                    kind = "sast_cluster" if sigs else "entrypoint_module"
                    dirs = sorted({_module(p) for p in chunk})
                    label = dirs[0] if len(dirs) == 1 else f"{dirs[0]} (+{len(dirs) - 1})"
                    quick_slices.append(
                        AuditSlice(
                            slice_id=_key("quick", rank, kind, *chunk),
                            slice_type=kind,
                            title=f"Quick review: {label}",
                            priority=rank,
                            target_files=sorted(chunk),
                            signal_ids=sigs,
                            entry_points=sorted({e for p in chunk for e in entries[p]}),
                        )
                    )

            used_ids = set()
            for item in quick_slices:
                while item.slice_id in used_ids:
                    item.slice_id = _key(item.slice_id, *item.target_files)
                used_ids.add(item.slice_id)
            quick_slices.sort(key=lambda item: (*order(item), item.slice_id))
            _disambiguate_slice_titles(quick_slices)
            if self.cap is not None:
                for item in quick_slices[self.cap :]:
                    item.status = "skipped_budget"
            return quick_slices

        for (directory, family), members in sorted(signal_groups.items()):
            ranks = {p: min(priority[s] for s in ids) for p, ids in members.items()}
            for chunk in _chunks(
                sorted(members, key=lambda p: (ranks[p], -severity[p], p)), by_file
            ):
                add("sast_cluster", f"{family} in {directory}", chunk, min(ranks[p] for p in chunk))
        for directory, paths in sorted(entry_groups.items()):
            for chunk in _chunks(sorted(paths), by_file):
                high = any(p in risk and risk[p].risk_score >= 0.48 for p in chunk)
                add(
                    "entrypoint_module",
                    f"Entrypoints in {directory}",
                    chunk,
                    "P0" if high else "P1",
                )
        if "MyBatis" in repo.frameworks and "java" in repo.languages:
            for mapper, interface in index.mybatis_mapper_interfaces():
                if TEST_PATH.search(mapper) or TEST_PATH.search(interface):
                    continue
                rank = "P1" if mapper in interpolated_mappers else "P2"
                for chunk in _chunks([mapper, interface], by_file):
                    add("sink_family", f"MyBatis mapper {mapper}", chunk, rank)

        sinks = defaultdict(list)
        for path, record in risk.items():
            family = next((_FAMILIES[tag] for tag in _FAMILIES if tag in record.risk_tags), None)
            if family and path not in entries and path not in by_file:
                sinks[_module(path), family].append(path)
        for (directory, family), paths in sorted(sinks.items()):
            for chunk in _chunks(sorted(paths, key=lambda p: (-risk[p].risk_score, p)), by_file):
                high = any(risk[p].risk_score >= 0.24 for p in chunk)
                add("sink_family", f"{family} in {directory}", chunk, "P1" if high else "P2")

        if recon_model is not None:
            planned = {p for item in candidates for p in item.target_files}
            for rank, recon_set, label in (
                ("P0", recon_p0, "Recon P0"),
                ("P1", recon_p1, "Recon P1"),
            ):
                grouped = defaultdict(list)
                for path in sorted(recon_set - planned):
                    grouped[_module(path)].append(path)
                for directory, paths in sorted(grouped.items()):
                    for chunk in _chunks(paths, by_file):
                        add("entrypoint_module", f"{label}: {directory}", chunk, rank)
                        planned.update(chunk)

        # Explicit file selections also cover files without a known sink or entrypoint.
        if required:
            remaining = defaultdict(list)
            for path in sorted(
                required.difference(p for item in candidates for p in item.target_files)
            ):
                remaining[_module(path)].append(path)
            for directory, paths in remaining.items():
                for chunk in _chunks(paths, by_file):
                    add("entrypoint_module", f"Module review: {directory}", chunk, "P2")

        # In deep mode with recon enabled, append P2 slices for every remaining non-test source file.
        if self.audit_profile == "deep" and recon_model is not None:
            uncovered = non_test_sources.difference(
                p for item in candidates for p in item.target_files
            )
            remaining = defaultdict(list)
            for path in sorted(uncovered):
                remaining[_module(path)].append(path)
            for directory, paths in sorted(remaining.items()):
                for chunk in _chunks(paths, by_file):
                    add("entrypoint_module", f"Module review: {directory}", chunk, "P2")

        # Reserve architect assignments first, then multi-hop call_chain slices (kept intact
        # and never coalesced), then deterministic slices for remaining unowned files.
        owners = {}
        architect, deterministic = [], []
        chain_owned_files = {p for item in call_chain_slices for p in item.target_files}

        candidates[proposal_count:] = sorted(candidates[proposal_count:], key=order)
        for i, item in enumerate(candidates):
            is_proposal = i < proposal_count
            if is_proposal and chain_owned_files:
                # Preserve non-chain files in partial proposals without splitting cross-dir chains.
                for path in item.target_files:
                    if path in owners:
                        owners[path].priority = min(owners[path].priority, item.priority)
                new = [
                    p for p in item.target_files if p not in owners and p not in chain_owned_files
                ]
            else:
                for path in item.target_files:
                    if path in owners:
                        owners[path].priority = min(owners[path].priority, item.priority)
                new = [
                    p for p in item.target_files if p not in owners and p not in chain_owned_files
                ]
            if not new:
                if item.entry_points and item.target_files and item.target_files[0] in owners:
                    owner = owners[item.target_files[0]]
                    owner.entry_points = sorted(set(owner.entry_points).union(item.entry_points))
                continue
            item.target_files = sorted(new)
            item.priority = _boost_rank(item.priority, new, recon_p0, recon_p1)
            item.signal_ids = sorted({s for p in new for s in by_file[p]})
            item.entry_points = sorted({*item.entry_points, *(e for p in new for e in entries[p])})
            owners.update(dict.fromkeys(new, item))
            (architect if is_proposal else deterministic).append(item)

        result = call_chain_slices + architect + _coalesce(_coalesce(deterministic), mixed=True)
        used_ids = set()
        for item in result:
            while item.slice_id in used_ids:
                item.slice_id = _key(item.slice_id, *item.target_files)
            used_ids.add(item.slice_id)
        result.sort(key=lambda item: (*order(item), item.slice_id))
        _disambiguate_slice_titles(result)
        if self.audit_profile == "standard" and recon_model is not None:
            for item in result:
                if item.priority == "P2":
                    item.status = "skipped_scope"
        if self.cap is not None:
            for item in result[self.cap :]:
                if item.status != "skipped_scope":
                    item.status = "skipped_budget"
        return result

    def variants(
        self,
        snapshot: dict,
        initial: list[AuditSlice],
    ) -> list[tuple[str, AuditSlice]]:
        """Attribute new matches to their discovering hunter and account for both budgets."""
        covered = {path for item in initial for path in item.target_files}
        author_files: dict[str, set[str]] = defaultdict(set)
        for item in initial:
            if item.assigned_agent_id:
                author_files[item.assigned_agent_id].update(item.target_files)
        existing = {
            key: AuditSlice.model_validate(value)
            for key, value in snapshot.get("slices", {}).items()
            if value["slice_type"] == "variant_expansion"
        }
        reserved_files = {path for item in existing.values() for path in item.target_files}
        skipped_statuses = {"skipped_budget", "skipped_scope"}
        active_variants = sum(s.status not in skipped_statuses for s in existing.values())
        available = MAX_VARIANT_SLICES - active_variants
        if self.cap is not None:
            active_count = active_variants + sum(
                item.status not in skipped_statuses
                for item in initial
                if item.slice_id not in existing
            )
            available = min(available, max(0, self.cap - active_count))
        matches = defaultdict(set)
        signals_by_file = defaultdict(set)
        for note in snapshot["custom_rules"]:
            author = note["author_agent_id"]
            payload = note["payload"]
            excluded = author_files[author] if author in author_files else covered
            for key in payload["signal_ids"]:
                signal = snapshot["signals"][key]
                if signal.get("triage_status", "pending") != "pending":
                    continue
                path = signal["file_path"]
                if path not in excluded and not TEST_PATH.search(path):
                    matches[author, payload["rule_name"]].add(path)
                    signals_by_file[path].add(key)
        assigned_variants: set[str] = set()
        result = []
        for (author, rule), files in sorted(matches.items()):
            for chunk in _chunks(sorted(files - assigned_variants), signals_by_file):
                assigned_variants.update(chunk)
                prior = existing.get(_key("variant", author, rule, *chunk))
                if prior is not None:
                    result.append((author, prior))
                    continue
                # Partial triage can change the chunk boundaries on resume.
                chunk = [path for path in chunk if path not in reserved_files]
                if not chunk:
                    continue
                result.append(
                    (
                        author,
                        AuditSlice(
                            slice_id=_key("variant", author, rule, *chunk),
                            slice_type="variant_expansion",
                            title=f"Variants of {rule}",
                            priority="P1",
                            target_files=chunk,
                            signal_ids=sorted(s for p in chunk for s in signals_by_file[p]),
                            status="pending" if available > 0 else "skipped_budget",
                        ),
                    )
                )
                available -= 1
        return result
