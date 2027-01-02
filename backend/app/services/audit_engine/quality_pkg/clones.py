"""Structural duplicate code clone detection."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict

from .constants import (
    _CLONE_WINDOW,
    _IMPORT_LINE_RE,
    _MAX_CLONE_CLUSTERS,
    _NUM_LIT_RE,
    _STRING_LIT_RE,
    _TRIVIAL_LINE_RE,
    _WS_RE,
)
from .models import _AnalysisState, _make_finding, _qa_attr, _SourceFile


def _normalize_file_lines(src: _SourceFile) -> list[tuple[int, str]]:
    trivial_re = _qa_attr("_TRIVIAL_LINE_RE", _TRIVIAL_LINE_RE)
    import_re = _qa_attr("_IMPORT_LINE_RE", _IMPORT_LINE_RE)
    string_re = _qa_attr("_STRING_LIT_RE", _STRING_LIT_RE)
    num_re = _qa_attr("_NUM_LIT_RE", _NUM_LIT_RE)
    ws_re = _qa_attr("_WS_RE", _WS_RE)

    out: list[tuple[int, str]] = []
    in_block = False
    in_py_doc: str | None = None
    for idx, raw_line in enumerate(src.lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if src.language == "python":
            if in_py_doc is not None:
                if in_py_doc in stripped:
                    in_py_doc = None
                continue
            if stripped.startswith(('"""', "'''")):
                quote = stripped[:3]
                if stripped.count(quote) == 1:
                    in_py_doc = quote
                continue
            line = raw_line.split("#", 1)[0].strip()
        else:
            if in_block:
                if "*/" in stripped:
                    in_block = False
                continue
            if stripped.startswith("/*"):
                if "*/" not in stripped[2:]:
                    in_block = True
                continue
            line = re.sub(r"//.*$", "", raw_line).strip()
        if not line or trivial_re.match(line) or import_re.match(line):
            continue
        norm = string_re.sub("STR", line)
        norm = num_re.sub("NUM", norm)
        norm = ws_re.sub(" ", norm).strip()
        if norm and not trivial_re.match(norm):
            out.append((idx, norm))
    return out


def _detect_code_clones(sources: list[_SourceFile], state: _AnalysisState) -> int:
    normalize_fn = _qa_attr("_normalize_file_lines", _normalize_file_lines)
    clone_window = _qa_attr("_CLONE_WINDOW", _CLONE_WINDOW)
    max_clone_clusters = _qa_attr("_MAX_CLONE_CLUSTERS", _MAX_CLONE_CLUSTERS)
    make_finding = _qa_attr("_make_finding", _make_finding)

    norm_by_file: dict[str, list[tuple[int, str]]] = {}
    buckets: dict[str, list[tuple[str, int]]] = defaultdict(list)

    for src in sources:
        norm_lines = normalize_fn(src)
        if len(norm_lines) < clone_window:
            continue
        norm_by_file[src.rel_path] = norm_lines
        tokens = [t for _, t in norm_lines]
        for idx in range(len(tokens) - clone_window + 1):
            window = tokens[idx : idx + clone_window]
            if len(set(window)) < 6 or sum(len(w) for w in window) < 120:
                continue
            digest = hashlib.blake2b("\n".join(window).encode("utf-8"), digest_size=12).hexdigest()
            buckets[digest].append((src.rel_path, idx))

    # Build maximal non-overlapping clone span groups.
    covered: set[tuple[str, int, str, int]] = set()
    parent: dict[tuple[str, int, int], tuple[str, int, int]] = {}

    def _find(x: tuple[str, int, int]) -> tuple[str, int, int]:
        while parent.get(x, x) != x:
            parent[x] = parent.get(parent[x], parent[x])
            x = parent[x]
        return x

    def _union(a: tuple[str, int, int], b: tuple[str, int, int]) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    for _digest, occs in sorted(buckets.items()):
        if len(occs) < 2:
            continue
        # Deduplicate overlapping occurrences in the same file within this bucket.
        filtered: list[tuple[str, int]] = []
        last_by_file: dict[str, int] = {}
        for fpath, idx in sorted(occs):
            if fpath in last_by_file and idx - last_by_file[fpath] < clone_window:
                continue
            last_by_file[fpath] = idx
            filtered.append((fpath, idx))
        if len(filtered) < 2:
            continue
        # Extend matching runs pairwise against the anchor occurrence.
        fa, ia = filtered[0]
        la = norm_by_file[fa]
        for fb, ib in filtered[1:]:
            if (fa, ia, fb, ib) in covered:
                continue
            lb = norm_by_file[fb]
            length = clone_window
            while (
                ia + length < len(la)
                and ib + length < len(lb)
                and la[ia + length][1] == lb[ib + length][1]
                and not (fa == fb and ia + length >= ib)
            ):
                length += 1
            for offset in range(1, length - clone_window + 1):
                covered.add((fa, ia + offset, fb, ib + offset))
            span_a = (fa, ia, ia + length - 1)
            span_b = (fb, ib, ib + length - 1)
            parent.setdefault(span_a, span_a)
            parent.setdefault(span_b, span_b)
            _union(span_a, span_b)

    clusters_map: dict[tuple[str, int, int], list[tuple[str, int, int]]] = defaultdict(list)
    for span in parent:
        clusters_map[_find(span)].append(span)

    # Sort clusters by impact (lines * occurrences) descending, keeping non-subsumed clusters.
    clusters = sorted(
        clusters_map.values(),
        key=lambda spans: (-(spans[0][2] - spans[0][1] + 1) * len(spans), sorted(spans)[0]),
    )
    emitted_spans: list[tuple[str, int, int]] = []
    cluster_count = 0

    for spans in clusters:
        if cluster_count >= max_clone_clusters:
            break
        # Deduplicate overlapping spans within the same file, keeping the longest span.
        deduped: list[tuple[str, int, int]] = []
        for span in sorted(set(spans), key=lambda sp: (sp[0], -(sp[2] - sp[1]), sp[1])):
            sf, ss, se = span
            if any(df == sf and not (se < ds or ss > de) for df, ds, de in deduped):
                continue
            deduped.append(span)
        uniq = sorted(deduped)
        if len(uniq) < 2:
            continue
        # Skip clusters whose primary span is heavily contained inside a larger emitted span.
        p_file, p_s, p_e = uniq[0]
        if any(ef == p_file and es <= p_s and p_e <= ee for ef, es, ee in emitted_spans):
            continue
        emitted_spans.extend(uniq)
        cluster_count += 1
        cid = f"clone-{cluster_count}"
        clone_lines = p_e - p_s + 1
        locations: list[tuple[str, int, int]] = []
        for fpath, s_idx, e_idx in uniq:
            norm_lines = norm_by_file[fpath]
            locations.append((fpath, norm_lines[s_idx][0], norm_lines[e_idx][0]))
        primary_file, primary_start, primary_end = locations[0]
        peer_locations = [f"{fp}:{ls}-{le}" for fp, ls, le in locations[1:]]
        sev = "high" if clone_lines >= 30 or len(locations) >= 4 else "medium"
        state.findings.append(
            make_finding(
                rule_id="qual-duplicate-code",
                vulnerability_type="duplicate_code",
                category="duplication",
                severity=sev,
                title=f"Duplicate code block ({clone_lines} lines across {len(locations)} locations)",
                title_zh=f"重复代码块（{clone_lines} 行，共 {len(locations)} 处）",
                file_path=primary_file,
                line_start=primary_start,
                line_end=primary_end,
                symbol_name=cid,
                summary=(
                    f"Structural clone `{cid}` repeats {clone_lines} normalized non-trivial lines "
                    f"at {len(locations)} locations (peers: {', '.join(peer_locations[:5])})."
                ),
                domain_metrics={
                    "clone_cluster_id": cid,
                    "clone_lines": clone_lines,
                    "occurrence_count": len(locations),
                    "peer_locations": peer_locations,
                },
                remediation=(
                    "Extract the duplicated logic into a shared helper function or module and "
                    "parameterize the minor literal differences."
                ),
            )
        )
    return cluster_count
