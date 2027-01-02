"""Cross-module circular import and dependency cycle detection."""

from __future__ import annotations

import os
from collections import defaultdict, deque
from pathlib import Path, PurePosixPath

from .constants import _MAX_CYCLE_FINDINGS, _TS_IMPORT_EXTS, _TS_INDEX_FILES
from .models import _AnalysisState, _make_finding, _qa_attr, _SourceFile


def _read_go_module_prefix(root: Path) -> str | None:
    for candidate in (root / "go.mod", root / "backend" / "go.mod"):
        if candidate.is_file() and not candidate.is_symlink():
            try:
                with candidate.open("rb") as fh:
                    raw = fh.read(4096)
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("module "):
                    return stripped.split(None, 1)[1].strip().strip('"')
    return None


def _build_dependency_graph(
    sources: list[_SourceFile], root: Path
) -> tuple[dict[str, set[str]], dict[tuple[str, str], int]]:
    read_go_mod = _qa_attr("_read_go_module_prefix", _read_go_module_prefix)
    ts_import_exts = _qa_attr("_TS_IMPORT_EXTS", _TS_IMPORT_EXTS)
    ts_index_files = _qa_attr("_TS_INDEX_FILES", _TS_INDEX_FILES)

    file_set = {s.rel_path for s in sources}
    # Python module suffix index: dotted name -> rel_path
    py_index: dict[str, str] = {}
    py_by_suffix: dict[str, list[str]] = defaultdict(list)
    for s in sources:
        if s.language != "python":
            continue
        p = PurePosixPath(s.rel_path)
        parts = list(p.with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            continue
        full_mod = ".".join(parts)
        py_index[full_mod] = s.rel_path
        for i in range(len(parts)):
            suffix = ".".join(parts[i:])
            py_by_suffix[suffix].append(s.rel_path)

    # Go package dir -> representative file path (sorted first).
    go_pkg_files: dict[str, list[str]] = defaultdict(list)
    for s in sources:
        if s.language == "go":
            pkg_dir = PurePosixPath(s.rel_path).parent.as_posix()
            go_pkg_files[pkg_dir].append(s.rel_path)
    go_pkg_rep = {d: sorted(fs)[0] for d, fs in go_pkg_files.items()}
    go_mod_prefix = read_go_mod(root) if go_pkg_rep else None

    adj: dict[str, set[str]] = defaultdict(set)
    edge_line: dict[tuple[str, str], int] = {}

    def _add_edge(src_file: str, dst_file: str, line: int) -> None:
        if src_file == dst_file:
            return
        adj[src_file].add(dst_file)
        edge_line.setdefault((src_file, dst_file), line)

    for s in sources:
        cur_dir = PurePosixPath(s.rel_path).parent
        for spec, line, kind in s.imports:
            if kind == "py_abs":
                target = py_index.get(spec)
                if target is None:
                    matches = py_by_suffix.get(spec, [])
                    target = matches[0] if len(matches) == 1 else None
                if target is not None:
                    _add_edge(s.rel_path, target, line)
            elif kind.startswith("py_rel:"):
                level = int(kind.split(":", 1)[1])
                base_parts = list(cur_dir.parts) if cur_dir.as_posix() != "." else []
                up = level - 1
                if up > 0:
                    base_parts = base_parts[: max(0, len(base_parts) - up)]
                rel_parts = [*base_parts, *spec.split(".")]
                cand = ".".join(p for p in rel_parts if p)
                target = py_index.get(cand)
                if target is not None:
                    _add_edge(s.rel_path, target, line)
            elif kind == "js_rel":
                raw_target = PurePosixPath(os.path.normpath((cur_dir / spec).as_posix())).as_posix()
                resolved: str | None = None
                cands = [raw_target + ext for ext in ts_import_exts] + [
                    raw_target + idx for idx in ts_index_files
                ]
                if raw_target.endswith((".js", ".jsx", ".mjs", ".cjs")):
                    stem = raw_target.rsplit(".", 1)[0]
                    cands.extend([stem + ".ts", stem + ".tsx"])
                for cand in cands:
                    if cand in file_set:
                        resolved = cand
                        break
                if resolved is not None:
                    _add_edge(s.rel_path, resolved, line)
            elif kind == "go_pkg":
                src_pkg_dir = cur_dir.as_posix()
                src_rep = go_pkg_rep.get(src_pkg_dir, s.rel_path)
                dst_dir: str | None = None
                if go_mod_prefix and spec.startswith(go_mod_prefix + "/"):
                    cand_dir = spec[len(go_mod_prefix) + 1 :]
                    if cand_dir in go_pkg_rep:
                        dst_dir = cand_dir
                elif spec in go_pkg_rep:
                    dst_dir = spec
                else:
                    parts = spec.split("/")
                    for i in range(len(parts)):
                        suffix = "/".join(parts[i:])
                        if suffix in go_pkg_rep:
                            dst_dir = suffix
                            break
                if dst_dir is not None and dst_dir != src_pkg_dir:
                    _add_edge(src_rep, go_pkg_rep[dst_dir], line)

    return adj, edge_line


def _find_sccs(adj: dict[str, set[str]]) -> list[list[str]]:
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def _strongconnect(node: str) -> None:
        nonlocal index_counter
        indices[node] = index_counter
        lowlink[node] = index_counter
        index_counter += 1
        stack.append(node)
        on_stack.add(node)
        for nxt in sorted(adj.get(node, ())):
            if nxt not in indices:
                _strongconnect(nxt)
                lowlink[node] = min(lowlink[node], lowlink[nxt])
            elif nxt in on_stack:
                lowlink[node] = min(lowlink[node], indices[nxt])
        if lowlink[node] == indices[node]:
            comp: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                comp.append(member)
                if member == node:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for node in sorted(adj):
        if node not in indices:
            _strongconnect(node)
    return sccs


def _shortest_cycle_in_scc(scc: list[str], adj: dict[str, set[str]]) -> list[str] | None:
    scc_set = set(scc)
    start = scc[0]
    queue: deque[list[str]] = deque()
    seen: set[str] = set()
    for nxt in sorted(adj.get(start, ())):
        if nxt in scc_set:
            if nxt == start:
                return [start, start]
            queue.append([start, nxt])
            seen.add(nxt)
    while queue:
        path = queue.popleft()
        cur = path[-1]
        for nxt in sorted(adj.get(cur, ())):
            if nxt not in scc_set:
                continue
            if nxt == start:
                return [*path, start]
            if nxt not in seen:
                seen.add(nxt)
                queue.append([*path, nxt])
    return None


def _detect_circular_dependencies(
    sources: list[_SourceFile], root: Path, state: _AnalysisState
) -> int:
    build_graph = _qa_attr("_build_dependency_graph", _build_dependency_graph)
    find_sccs = _qa_attr("_find_sccs", _find_sccs)
    shortest_cycle = _qa_attr("_shortest_cycle_in_scc", _shortest_cycle_in_scc)
    max_cycle_findings = _qa_attr("_MAX_CYCLE_FINDINGS", _MAX_CYCLE_FINDINGS)
    make_finding = _qa_attr("_make_finding", _make_finding)

    adj, edge_line = build_graph(sources, root)
    sccs = find_sccs(adj)
    count = 0
    for scc in sccs:
        if count >= max_cycle_findings:
            break
        cycle = shortest_cycle(scc, adj)
        if not cycle or len(cycle) < 3:
            continue
        count += 1
        cycle_len = len(cycle) - 1
        src_file = cycle[0]
        dst_file = cycle[1]
        lineno = edge_line.get((src_file, dst_file), 1)
        sev = "high" if cycle_len >= 3 else "medium"
        chain_str = " -> ".join(cycle)
        state.findings.append(
            make_finding(
                rule_id="qual-circular-dependency",
                vulnerability_type="circular_dependency",
                category="architecture",
                severity=sev,
                title=f"Circular dependency ({cycle_len} modules): {src_file}",
                title_zh=f"检测到循环依赖（{cycle_len} 个模块）：{src_file}",
                file_path=src_file,
                line_start=lineno,
                line_end=lineno,
                symbol_name=None,
                summary=f"Module dependency cycle detected: {chain_str}.",
                domain_metrics={
                    "cycle_path": cycle,
                    "cycle_length": cycle_len,
                    "scc_size": len(scc),
                },
                remediation=(
                    "Break the cycle by extracting shared types/helpers into a lower-level module, "
                    "inverting dependencies via interfaces, or deferring runtime-only imports."
                ),
            )
        )
    return count
