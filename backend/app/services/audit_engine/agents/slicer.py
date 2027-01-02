"""Deterministic work allocation over the complete Layer A index and scanner inventory."""

import re
from collections import defaultdict, deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from pathlib import PurePosixPath
from posixpath import commonpath
from sys import maxsize
from typing import Any, Literal
from uuid import NAMESPACE_URL, uuid5

from ..audit_domain import domain_includes, normalize_audit_domain
from ..blackboard import AuditSlice, SastSignal
from ..intelligence import CodeIndex
from ..intelligence._detection import TEST_PATH
from ..intelligence.languages import LANGUAGE_BY_SUFFIX
from ..intelligence.search import workspace_path
from ..scale_scheduler import compute_dynamic_slice_caps

FILES_PER_SLICE = 10
QUICK_FILES_PER_SLICE = 6
MAX_SIGNALS_PER_SLICE = 30
MAX_VARIANT_SLICES = 8
MAX_CALL_CHAIN_SLICES = 20
MAX_SECOND_ORDER_SLICES = 20
MAX_BUSINESS_LOGIC_SLICES = 20
MAX_FULLSTACK_SLICES = 20
MAX_UTILITY_DEMO_SLICES_STANDARD = 2
SliceType = Literal[
    "sast_cluster",
    "entrypoint_module",
    "sink_family",
    "variant_expansion",
    "call_chain",
    "second_order",
    "business_logic",
]
SlicePriority = Literal["P0", "P1", "P2"]

_ALLOWED_SLICE_TYPES: dict[str, SliceType] = {
    "sast_cluster": "sast_cluster",
    "entrypoint_module": "entrypoint_module",
    "sink_family": "sink_family",
    "variant_expansion": "variant_expansion",
    "call_chain": "call_chain",
    "second_order": "second_order",
    "business_logic": "business_logic",
}
_FULLSTACK_KIND_TO_SLICE_TYPE: dict[str, SliceType] = {
    "frontend_only_authz_gap": "business_logic",
    "stored_dom_xss_candidate": "second_order",
}
_UTILITY_DEMO_DIRS = frozenset(
    {"demo", "demos", "example", "examples", "sample", "samples", "util", "utils"}
)
_TEMPLATE_SUFFIXES = frozenset({".jinja", ".jinja2", ".j2"})
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[^a-zA-Z0-9]+")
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


def _chunks(
    files: Iterable[str],
    signals_by_file: Mapping[str, Collection[str]],
    *,
    max_files: int = FILES_PER_SLICE,
) -> Iterator[list[str]]:
    chunk: list[str] = []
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


def _split_by_stack(files: list[str]) -> list[list[str]]:
    if len(files) <= 1:
        return [sorted(files)] if files else []
    by_stack: dict[str, list[str]] = defaultdict(list)
    for path in files:
        stack = LANGUAGE_BY_SUFFIX.get(PurePosixPath(path).suffix.lower(), "other")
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
    if audit_domain == "quality":
        return "Code quality review"
    if audit_domain == "performance":
        return "Performance review"
    return None


def _merge(
    left: AuditSlice,
    right: AuditSlice,
    directory: PurePosixPath,
    *,
    audit_domain: str = "security",
) -> AuditSlice:
    files = sorted(left.target_files + right.target_files)
    kind = left.slice_type if left.slice_type == right.slice_type else "entrypoint_module"
    label = (
        _domain_slice_label(audit_domain)
        or {
            "sast_cluster": "SAST review",
            "sink_family": "Related sinks",
            "entrypoint_module": "Module review",
        }[kind]
    )
    return AuditSlice(
        slice_id=_key("coalesced", kind, left.priority, *files),
        slice_type=kind,
        title=f"{label}: {directory}",
        priority=left.priority,
        target_files=files,
        signal_ids=sorted(set(left.signal_ids).union(right.signal_ids)),
        entry_points=sorted(set(left.entry_points).union(right.entry_points)),
    )


def _coalesce(
    slices: list[AuditSlice],
    *,
    mixed: bool = False,
    audit_domain: str = "security",
) -> list[AuditSlice]:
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
        groups: defaultdict[
            tuple[SlicePriority, SliceType | None],
            dict[tuple[int, int, bool], deque[tuple[int, AuditSlice]]],
        ] = defaultdict(dict)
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
                    item = _merge(other, item, directory, audit_domain=audit_domain)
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


_HOTSPOT_P0_THRESHOLD = 60.0
_MAX_HOTSPOT_P0_PER_DOMAIN = 10


def _add_hotspot_priorities(
    section: object,
    p0_files: set[str],
    p1_files: set[str],
    norm: Callable[[Any], str | None],
) -> None:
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
        if score <= 0:
            continue
        if path := norm(raw_path):
            ranked.append((score, path))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    p0_added = 0
    for score, path in ranked:
        if score >= _HOTSPOT_P0_THRESHOLD and p0_added < _MAX_HOTSPOT_P0_PER_DOMAIN:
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

    def _norm(raw: Any) -> str | None:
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
    if domain_includes(audit_domain, "quality"):
        _add_hotspot_priorities(recon_model.get("quality_hotspots"), p0_files, p1_files, _norm)
    if domain_includes(audit_domain, "performance"):
        _add_hotspot_priorities(recon_model.get("performance_hotspots"), p0_files, p1_files, _norm)
    p1_files.difference_update(p0_files)
    return p0_files, p1_files, ep_hints


def _is_utility_or_demo_path(path: str) -> bool:
    posix = PurePosixPath(path)
    if any(part.lower() in _UTILITY_DEMO_DIRS for part in posix.parts[:-1]):
        return True
    tokens = {tok.lower() for tok in _CAMEL_SPLIT_RE.split(posix.stem) if tok}
    return bool(tokens & _UTILITY_DEMO_DIRS)


def _boost_rank(
    rank: SlicePriority, files: Iterable[str], p0_files: set[str], p1_files: set[str]
) -> SlicePriority:
    for path in files:
        if path in p0_files:
            return "P0"
    if rank == "P2" and any(path in p1_files for path in files):
        return "P1"
    return rank


class RiskWeightedSlicer:
    def __init__(
        self,
        audit_profile: str = "deep",
        *,
        max_slices: int | None = None,
        audit_domain: str = "security",
    ):
        if max_slices is not None and max_slices < 0:
            raise ValueError("max_slices must be non-negative")
        self.audit_profile = (
            audit_profile if audit_profile in {"quick", "standard", "deep", "ensemble"} else "deep"
        )
        self.cap = max_slices
        self.audit_domain = normalize_audit_domain(audit_domain, "security")

    def plan(
        self,
        index: CodeIndex,
        signals: Iterable[SastSignal],
        proposed: Iterable[AuditSlice] = (),
        *,
        p0_signals: Collection[str] = (),
        target_files: Collection[str] | None = None,
        recon_model: dict[str, Any] | None = None,
        call_chains: Iterable[object] | None = None,
        coverage_ledger: Any = None,
        truth_anomalies: Collection[str] = (),
        second_order_seeds: Iterable[dict[str, Any]] = (),
        business_logic_seeds: Iterable[dict[str, Any]] = (),
        fullstack_seeds: Iterable[dict[str, Any]] = (),
        audit_domain: str | None = None,
    ) -> list[AuditSlice]:
        second_order_seed_list = list(second_order_seeds or ())
        business_logic_seed_list = list(business_logic_seeds or ())
        fullstack_seed_list = list(fullstack_seeds or ())
        repo = index.get_repo_map(max_depth=0, top_risk_limit=maxsize)
        indexed = (
            index.file_paths()
            if proposed
            or target_files
            or recon_model is not None
            or call_chains is not None
            or coverage_ledger is not None
            or bool(truth_anomalies)
            or bool(second_order_seed_list)
            or bool(business_logic_seed_list)
            or bool(fullstack_seed_list)
            else set()
        )
        total_repo_files = len(indexed) if indexed else repo.total_files
        if total_repo_files > 1000:
            dynamic_caps = compute_dynamic_slice_caps(total_repo_files, depth=self.audit_profile)
            max_call_chain_slices = dynamic_caps["call_chain"]
            max_second_order_slices = dynamic_caps["second_order"]
            max_business_logic_slices = dynamic_caps["business_logic"]
            max_fullstack_slices = dynamic_caps["fullstack"]
        else:
            max_call_chain_slices = MAX_CALL_CHAIN_SLICES
            max_second_order_slices = MAX_SECOND_ORDER_SLICES
            max_business_logic_slices = MAX_BUSINESS_LOGIC_SLICES
            max_fullstack_slices = MAX_FULLSTACK_SLICES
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
                norm = workspace_path(str(raw))
            except ValueError:
                continue
            if (
                norm in indexed
                and not _is_skippable(norm)
                and (norm in required or not TEST_PATH.search(norm))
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
            signal_groups[_module(path), signal.cwe_id or signal.rule_id][path].append(
                signal.signal_id
            )
            sev_lower = signal.severity.lower()
            severity[path] = max(
                severity[path],
                {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(sev_lower, 0),
            )
            is_template_signal = PurePosixPath(path).suffix.lower() in _TEMPLATE_SUFFIXES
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
        template_signal_files = {
            path
            for path in by_file
            if PurePosixPath(path).suffix.lower() in _TEMPLATE_SUFFIXES
            and not _is_skippable(path)
            and (path in required or not TEST_PATH.search(path))
        }
        valid_recon_files = non_test_sources | template_signal_files | required
        if recon_model is not None:
            root_resolved = index.repo_root.resolve()
            for item in recon_model.get("offline_hits") or ():
                raw_path = item.get("file_path")
                if not raw_path:
                    continue
                try:
                    norm = workspace_path(str(raw_path))
                except ValueError:
                    continue
                if (
                    norm in valid_recon_files
                    or PurePosixPath(norm).suffix.lower() not in _TEMPLATE_SUFFIXES
                    or _is_skippable(norm)
                    or (norm not in required and TEST_PATH.search(norm))
                ):
                    continue
                try:
                    resolved = (index.repo_root / norm).resolve(strict=True)
                except OSError:
                    continue
                if resolved.is_relative_to(root_resolved) and resolved.is_file():
                    valid_recon_files.add(norm)
        effective_domain = (
            normalize_audit_domain(audit_domain, self.audit_domain)
            if audit_domain is not None
            else self.audit_domain
        )
        recon_p0, recon_p1, recon_hints = _recon_priorities(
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

        candidates = []

        def add(
            kind: SliceType,
            title: str,
            files: list[str],
            rank: SlicePriority,
            *,
            slice_id: str | None = None,
            hints: Iterable[str] = (),
        ) -> None:
            if files:
                candidates.append(
                    AuditSlice(
                        slice_id=slice_id or _key(kind, title, *files),
                        slice_type=kind,
                        title=title,
                        priority=_boost_rank(rank, files, p0_boost_files, p1_boost_files),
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
                    (path in indexed or path in template_signal_files)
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

        def _chain_field(chain: object, name: str, default: Any = None) -> Any:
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
                if len(call_chain_slices) >= max_call_chain_slices:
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

        # Synthesize dedicated P0/P1 Wave 14B slices (kept intact and never coalesced).
        wave14b_slices: list[AuditSlice] = []
        if (
            second_order_seed_list or business_logic_seed_list or fullstack_seed_list
        ) and self.audit_profile != "quick":

            def _build_seed_slices(
                raw_seeds: Iterable[Any],
                *,
                source_tag: str,
                forced_slice_type: SliceType | None,
                limit: int,
            ) -> list[AuditSlice]:
                merged_by_key: dict[tuple[SliceType, tuple[str, ...]], AuditSlice] = {}
                for seed in raw_seeds:
                    if not isinstance(seed, dict):
                        continue
                    valid_files: list[str] = []
                    for raw in seed.get("target_files") or ():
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
                    if not valid_files:
                        continue
                    sorted_files = sorted(valid_files)
                    slice_type: SliceType
                    if forced_slice_type is not None:
                        slice_type = forced_slice_type
                    else:
                        kind = str(seed.get("kind") or "").strip()
                        candidate_type = str(seed.get("slice_type") or "").strip()
                        slice_type = _FULLSTACK_KIND_TO_SLICE_TYPE.get(
                            kind,
                            _ALLOWED_SLICE_TYPES.get(candidate_type, "sink_family"),
                        )
                    raw_prio_str = str(seed.get("priority") or "").strip().upper()
                    raw_prio: SlicePriority
                    if raw_prio_str == "P0":
                        raw_prio = "P0"
                    elif raw_prio_str == "P1":
                        raw_prio = "P1"
                    else:
                        conf = str(seed.get("confidence") or "").strip().lower()
                        raw_prio = "P0" if conf == "high" else "P1"
                    rank = _boost_rank(raw_prio, sorted_files, p0_boost_files, p1_boost_files)
                    raw_title = str(seed.get("title") or "").strip() or (
                        f"{slice_type.replace('_', ' ').title()}: {sorted_files[0]}"
                    )
                    seed_entries = sorted(
                        {
                            *(str(e).strip() for e in (seed.get("entry_points") or ()) if e),
                            *(e for p in sorted_files for e in entries[p]),
                        }
                    )
                    seed_sigs = sorted({s for p in sorted_files for s in by_file[p]})
                    dedupe_key = (slice_type, tuple(sorted_files))
                    existing_sl = merged_by_key.get(dedupe_key)
                    if existing_sl is not None:
                        existing_sl.priority = min(existing_sl.priority, rank)
                        existing_sl.entry_points = sorted(
                            set(existing_sl.entry_points).union(seed_entries)
                        )
                        existing_sl.signal_ids = sorted(
                            set(existing_sl.signal_ids).union(seed_sigs)
                        )
                        continue
                    sid = str(seed.get("slice_id") or "").strip() or _key(
                        source_tag, slice_type, raw_title, *sorted_files
                    )
                    merged_by_key[dedupe_key] = AuditSlice(
                        slice_id=sid,
                        slice_type=slice_type,
                        title=raw_title[:240],
                        priority=rank,
                        target_files=sorted_files,
                        signal_ids=seed_sigs,
                        entry_points=seed_entries,
                    )
                ordered = sorted(
                    merged_by_key.values(),
                    key=lambda s: (s.priority, s.target_files, s.title, s.slice_id),
                )
                return ordered[:limit]

            seen_wave_keys: set[tuple[str, tuple[str, ...]]] = set()
            for sl in (
                *_build_seed_slices(
                    second_order_seed_list,
                    source_tag="second_order",
                    forced_slice_type="second_order",
                    limit=max_second_order_slices,
                ),
                *_build_seed_slices(
                    business_logic_seed_list,
                    source_tag="business_logic",
                    forced_slice_type="business_logic",
                    limit=max_business_logic_slices,
                ),
                *_build_seed_slices(
                    fullstack_seed_list,
                    source_tag="fullstack",
                    forced_slice_type=None,
                    limit=max_fullstack_slices,
                ),
            ):
                key = (sl.slice_type, tuple(sl.target_files))
                if key in seen_wave_keys:
                    continue
                seen_wave_keys.add(key)
                wave14b_slices.append(sl)

        def _is_pure_utility(item: AuditSlice) -> bool:
            return (
                item.slice_type not in {"call_chain", "second_order", "business_logic"}
                and item.priority != "P0"
                and not any(p in truth_files for p in item.target_files)
                and not item.entry_points
                and not any(entries[p] for p in item.target_files)
                and max((severity[p] for p in item.target_files), default=0) < 3
                and max((risk[p].risk_score for p in item.target_files if p in risk), default=0)
                < 0.48
                and all(_is_utility_or_demo_path(p) for p in item.target_files)
            )

        def _surface_tier(item: AuditSlice) -> int:
            if any(p in truth_files for p in item.target_files):
                return 0
            if item.slice_type in {"call_chain", "second_order", "business_logic"}:
                return 1
            if item.entry_points or any(entries[p] for p in item.target_files):
                return 2
            if _is_pure_utility(item):
                return 4
            return 3

        def order(item: AuditSlice) -> tuple[str, int, int, float]:
            return (
                item.priority,
                _surface_tier(item),
                -max(severity[p] for p in item.target_files),
                -max((risk[p].risk_score for p in item.target_files if p in risk), default=0),
            )

        domain_label = _domain_slice_label(effective_domain)
        is_security_small_repo = effective_domain == "security" and domain_label is None
        micro_label = domain_label or (
            "Security review" if is_security_small_repo and recon_model is not None else None
        )
        root_resolved_for_loc = index.repo_root.resolve()

        def _is_standard_p2_skip(item: AuditSlice) -> bool:
            return (
                self.audit_profile == "standard"
                and recon_model is not None
                and item.priority == "P2"
                and not (
                    item.signal_ids
                    and any(
                        PurePosixPath(p).suffix.lower() in _TEMPLATE_SUFFIXES
                        for p in item.target_files
                    )
                )
            )

        def _file_line_count(path: str) -> int:
            if path in risk:
                return int(risk[path].line_count)
            try:
                resolved = (index.repo_root / path).resolve(strict=True)
                if not resolved.is_relative_to(root_resolved_for_loc) or not resolved.is_file():
                    return 0
                return len(resolved.read_bytes().splitlines())
            except OSError:
                return 0

        def _coalesce_micro_repo(
            items: list[AuditSlice],
            *,
            focus_slice_ids: set[str] | frozenset[str] = frozenset(),
        ) -> list[AuditSlice]:
            if not micro_label or not items:
                return items
            file_priority: dict[str, SlicePriority] = {}
            ordered_files: list[str] = []
            for item in sorted(items, key=lambda s: (*order(s), s.slice_id)):
                for path in sorted(item.target_files):
                    if path not in file_priority:
                        file_priority[path] = item.priority
                        ordered_files.append(path)
                    else:
                        file_priority[path] = min(file_priority[path], item.priority)
            if not ordered_files:
                return items
            if is_security_small_repo:
                scope_files = set(ordered_files) | (
                    required or (non_test_sources | template_signal_files)
                )
                if len(scope_files) > 12:
                    return items
                total_lines = sum(_file_line_count(p) for p in scope_files)
                if total_lines > 1500:
                    return items
            else:
                if len(ordered_files) > 6:
                    return items
                total_lines = sum(risk[p].line_count for p in ordered_files if p in risk)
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
                    for group in _split_by_stack(sorted(only_files)):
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
                        owner_path = known_signals.get(sig_id)
                        if (
                            owner_path is None
                            or owner_path not in file_priority
                            or owner_path == path
                        ):
                            item_signals_by_file[path].add(sig_id)
            coalesced: list[AuditSlice] = []
            for prio, chunk in chunk_groups:
                chunk_set = set(chunk)
                # Preserve call_chain specialization when coalescing absorbs a multi-hop chain.
                has_call_chain = any(
                    item.slice_type == "call_chain" and chunk_set.intersection(item.target_files)
                    for item in items
                )
                dirs = sorted({_module(p) for p in chunk})
                dir_label = dirs[0] if len(dirs) == 1 else f"{dirs[0]} (+{len(dirs) - 1})"
                coalesced.append(
                    AuditSlice(
                        slice_id=_key("micro", effective_domain, prio, *chunk),
                        slice_type="call_chain" if has_call_chain else "entrypoint_module",
                        title=f"{micro_label}: {dir_label}",
                        priority=prio,
                        target_files=chunk,
                        signal_ids=sorted(
                            {s for p in chunk for s in by_file[p]}
                            | {s for p in chunk for s in item_signals_by_file[p]}
                        ),
                        entry_points=sorted(
                            {e for p in chunk for e in entries[p]}
                            | {e for p in chunk for e in item_entries_by_file[p]}
                        ),
                    )
                )
            return coalesced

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
                if item.signal_ids:
                    item.priority = min(item.priority, *(priority[s] for s in item.signal_ids))
                item.entry_points = sorted(
                    {*item.entry_points, *(e for p in new for e in entries[p])}
                )
                owners.update(dict.fromkeys(new, item))
                quick_slices.append(item)

            by_rank: dict[SlicePriority, list[str]] = defaultdict(list)
            for path in sorted(
                (non_test_sources | template_signal_files | required).difference(owners)
            ):
                sig_ranks = [priority[s] for s in by_file[path]]
                rank: SlicePriority
                if path in p0_boost_files or "P0" in sig_ranks:
                    rank = "P0"
                elif path in p1_boost_files or path in entries or "P1" in sig_ranks:
                    rank = "P1"
                else:
                    rank = "P2"
                by_rank[rank].append(path)

            quick_ranks: tuple[SlicePriority, ...] = ("P0", "P1", "P2")
            for rank in quick_ranks:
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
                    kind: SliceType = "sast_cluster" if sigs else "entrypoint_module"
                    dirs = sorted({_module(p) for p in chunk})
                    label = dirs[0] if len(dirs) == 1 else f"{dirs[0]} (+{len(dirs) - 1})"
                    quick_slices.append(
                        AuditSlice(
                            slice_id=_key("quick", rank, kind, *chunk),
                            slice_type=kind,
                            title=(
                                f"{domain_label}: {label}"
                                if domain_label
                                else f"Quick review: {label}"
                            ),
                            priority=rank,
                            target_files=sorted(chunk),
                            signal_ids=sigs,
                            entry_points=sorted({e for p in chunk for e in entries[p]}),
                        )
                    )

            quick_proposal_ids = {item.slice_id for item in candidates[:proposal_count]}
            # Respect the quick profile's <=6-file slice cap when coalescing tiny repos.
            quick_file_count = len({p for s in quick_slices for p in s.target_files})
            if quick_file_count <= QUICK_FILES_PER_SLICE and (
                (micro_label and not proposed)
                or (is_security_small_repo and recon_model is not None and len(quick_slices) > 2)
            ):
                quick_slices = _coalesce_micro_repo(
                    quick_slices, focus_slice_ids=quick_proposal_ids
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
                add(
                    "sast_cluster",
                    f"{domain_label}: {directory}" if domain_label else f"{family} in {directory}",
                    chunk,
                    min(ranks[p] for p in chunk),
                )
        for directory, entry_paths in sorted(entry_groups.items()):
            for chunk in _chunks(sorted(entry_paths), by_file):
                high = any(p in risk and risk[p].risk_score >= 0.48 for p in chunk)
                add(
                    "entrypoint_module",
                    f"{domain_label}: {directory}"
                    if domain_label
                    else f"Entrypoints in {directory}",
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

        sinks: defaultdict[tuple[str, str], list[str]] = defaultdict(list)
        for path, record in risk.items():
            sink_family = next(
                (_FAMILIES[tag] for tag in _FAMILIES if tag in record.risk_tags), None
            )
            if sink_family and path not in entries and path not in by_file:
                sinks[_module(path), sink_family].append(path)
        for (directory, sink_family_name), paths in sorted(sinks.items()):
            for chunk in _chunks(sorted(paths, key=lambda p: (-risk[p].risk_score, p)), by_file):
                high = any(risk[p].risk_score >= 0.24 for p in chunk)
                add(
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
                ("P0", recon_p0, "Recon P0"),
                ("P1", recon_p1, "Recon P1"),
            )
            for recon_rank, recon_set, label in recon_tiers:
                grouped: defaultdict[str, list[str]] = defaultdict(list)
                for path in sorted(recon_set - planned):
                    grouped[_module(path)].append(path)
                for directory, paths in sorted(grouped.items()):
                    for chunk in _chunks(paths, by_file):
                        add(
                            "entrypoint_module",
                            f"{domain_label or label}: {directory}",
                            chunk,
                            recon_rank,
                        )
                        planned.update(chunk)

        if truth_files:
            planned = {p for item in candidates for p in item.target_files}
            grouped = defaultdict(list)
            for path in sorted(truth_files - planned):
                grouped[_module(path)].append(path)
            for directory, paths in sorted(grouped.items()):
                for chunk in _chunks(paths, by_file):
                    add("entrypoint_module", f"Truth anomaly: {directory}", chunk, "P0")

        # Explicit file selections also cover files without a known sink or entrypoint.
        if required:
            remaining = defaultdict(list)
            for path in sorted(
                required.difference(p for item in candidates for p in item.target_files)
            ):
                remaining[_module(path)].append(path)
            for directory, paths in remaining.items():
                for chunk in _chunks(paths, by_file):
                    add(
                        "entrypoint_module",
                        f"{domain_label or 'Module review'}: {directory}",
                        chunk,
                        "P2",
                    )

        # In deep/ensemble mode with recon enabled, append P2 slices for every remaining non-test source file.
        if self.audit_profile in {"deep", "ensemble"} and recon_model is not None:
            uncovered = non_test_sources.difference(
                p for item in candidates for p in item.target_files
            )
            remaining = defaultdict(list)
            for path in sorted(uncovered):
                remaining[_module(path)].append(path)
            for directory, paths in sorted(remaining.items()):
                for chunk in _chunks(paths, by_file):
                    add(
                        "entrypoint_module",
                        f"{domain_label or 'Module review'}: {directory}",
                        chunk,
                        "P2",
                    )

        # Reserve architect assignments first, then multi-hop call_chain and Wave 14B slices
        # (kept intact and never coalesced), then deterministic slices for remaining unowned files.
        owners = {}
        architect: list[AuditSlice] = []
        deterministic: list[AuditSlice] = []
        chain_owned_files = {p for item in call_chain_slices for p in item.target_files}
        special_owned_files = chain_owned_files | {
            p for item in wave14b_slices for p in item.target_files
        }

        candidates[proposal_count:] = sorted(candidates[proposal_count:], key=order)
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
            item.priority = _boost_rank(item.priority, new, p0_boost_files, p1_boost_files)
            item.signal_ids = sorted({s for p in new for s in by_file[p]})
            item.entry_points = sorted({*item.entry_points, *(e for p in new for e in entries[p])})
            owners.update(dict.fromkeys(new, item))
            (architect if is_proposal else deterministic).append(item)

        utility_det = [item for item in deterministic if _is_pure_utility(item)]
        surface_det = [item for item in deterministic if not _is_pure_utility(item)]
        result = (
            call_chain_slices
            + wave14b_slices
            + architect
            + _coalesce(
                _coalesce(surface_det, audit_domain=effective_domain),
                mixed=True,
                audit_domain=effective_domain,
            )
            + _coalesce(
                _coalesce(utility_det, audit_domain=effective_domain),
                mixed=True,
                audit_domain=effective_domain,
            )
        )
        focus_ids = {item.slice_id for item in (*architect, *call_chain_slices, *wave14b_slices)}
        skipped_p2 = [item for item in result if _is_standard_p2_skip(item)]
        active_items = [item for item in result if not _is_standard_p2_skip(item)]
        if (micro_label and not architect) or (
            is_security_small_repo and recon_model is not None and len(active_items) > 2
        ):
            active_items = _coalesce_micro_repo(active_items, focus_slice_ids=focus_ids)
        result = active_items + skipped_p2
        used_ids = set()
        for item in result:
            while item.slice_id in used_ids:
                item.slice_id = _key(item.slice_id, *item.target_files)
            used_ids.add(item.slice_id)
        result.sort(key=lambda item: (*order(item), item.slice_id))
        _disambiguate_slice_titles(result)
        if self.audit_profile == "standard":
            has_attack_surface = any(
                item.priority in {"P0", "P1"} and not _is_pure_utility(item) for item in result
            )
            utility_kept = 0
            for item in result:
                if _is_standard_p2_skip(item):
                    item.status = "skipped_scope"
                elif has_attack_surface and _is_pure_utility(item):
                    if utility_kept >= MAX_UTILITY_DEMO_SLICES_STANDARD:
                        item.status = "skipped_scope"
                    else:
                        utility_kept += 1
        if self.cap is not None:
            for item in result[self.cap :]:
                if item.status != "skipped_scope":
                    item.status = "skipped_budget"
        return result

    def variants(
        self,
        snapshot: dict[str, Any],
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
        snapshot_files = {
            sig.get("file_path")
            for sig in (snapshot.get("signals") or {}).values()
            if isinstance(sig, dict) and sig.get("file_path")
        }
        variant_total_files = len(covered | snapshot_files)
        max_variant_slices = (
            compute_dynamic_slice_caps(variant_total_files, depth=self.audit_profile)["variant"]
            if variant_total_files > 1000
            else MAX_VARIANT_SLICES
        )
        available = max_variant_slices - active_variants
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
