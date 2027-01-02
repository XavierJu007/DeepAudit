"""Dependency CVE reachability classification using CallSupergraph and direct usage scanning."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from .constants_and_models import (
    _ECOSYSTEM_LANGS,
    _MAX_EVIDENCE_REFS,
    _WILDCARD_SYMBOL_HINTS,
    _CallSite,
    _ImportHit,
    _is_comment_line,
    _is_import_line,
    _read_lines_safe,
    _safe_rel,
    _sanitize_text,
)
from .import_scanner import (
    _import_matches_prefix,
    _infer_ecosystem,
    _load_imports_and_calls_from_code_index,
    _local_identifiers_for_import,
    _package_import_prefixes,
    _scan_imports_from_disk,
)


def _compute_entrypoint_reachable(
    call_supergraph: Any,
    root: Path,
) -> tuple[set[str], set[str]]:
    """Compute (entrypoint_reachable_symbol_ids, entrypoint_reachable_files) via BFS."""
    if call_supergraph is None:
        return set(), set()
    symbols = getattr(call_supergraph, "symbols", None)
    out_edges = getattr(call_supergraph, "out_edges", None)
    entrypoints = getattr(call_supergraph, "entrypoints", None)
    if not isinstance(symbols, dict) or not isinstance(out_edges, dict) or not entrypoints:
        return set(), set()

    visited: set[str] = set()
    queue: deque[str] = deque()
    for ep_id in entrypoints:
        if ep_id in symbols and ep_id not in visited:
            visited.add(ep_id)
            queue.append(ep_id)

    while queue:
        sid = queue.popleft()
        for edge in out_edges.get(sid, ()):
            dst = getattr(edge, "dst_id", None)
            if dst and dst in symbols and dst not in visited:
                visited.add(dst)
                queue.append(dst)

    files: set[str] = set()
    for sid in visited:
        fp = _safe_rel(getattr(symbols[sid], "file_path", None), root)
        if fp:
            files.add(fp)
    return visited, files


def _find_usage_lines_in_file(
    lines: list[str] | None,
    language: str,
    identifiers: list[str],
    import_lines: set[int],
) -> list[int]:
    if not lines or not identifiers:
        return []
    escaped = "|".join(
        re.escape(ident) for ident in sorted(set(identifiers), key=len, reverse=True)
    )
    usage_re = re.compile(
        rf"(?<![A-Za-z0-9_$.])(?:{escaped})(?![A-Za-z0-9_$])\s*(?:\(|\.|::|->|\[)"
        rf"|\bnew\s+(?:{escaped})(?![A-Za-z0-9_$])"
    )
    matched: list[int] = []
    for idx, line in enumerate(lines, 1):
        if idx in import_lines:
            continue
        if _is_comment_line(language, line) or _is_import_line(language, line):
            continue
        if usage_re.search(line):
            matched.append(idx)
            if len(matched) >= 4:
                break
    return matched


def _find_call_edge_usages(
    calls: list[_CallSite],
    identifiers: list[str],
    reachable_sids: set[str],
) -> list[tuple[int, bool]]:
    if not calls or not identifiers:
        return []
    ident_set = set(identifiers)
    matched: list[tuple[int, bool]] = []
    seen_lines: set[int] = set()
    for call in calls:
        qual_head = (
            re.split(r"[.:\->\\]+", call.callee_qualifier)[0] if call.callee_qualifier else ""
        )
        if (
            (not call.callee_qualifier and call.callee_name in ident_set)
            or qual_head in ident_set
            or call.callee_qualifier in ident_set
        ):
            if call.line not in seen_lines:
                seen_lines.add(call.line)
                is_ep = bool(call.caller_symbol_id and call.caller_symbol_id in reachable_sids)
                matched.append((call.line, is_ep))
    return matched


def classify_cve_reachability(
    root: Path,
    dependency_cves: list[dict[str, Any]],
    code_index: Any = None,
    call_supergraph: Any = None,
) -> list[dict[str, Any]]:
    """Classify dependency CVEs as ``reachable``, ``imported_only``, or ``unreachable``."""
    if not dependency_cves:
        return []

    root_path = Path(root)
    root_resolved = root_path.resolve(strict=False)
    file_cache: dict[str, list[str] | None] = {}

    needed_langs: set[str] = set()
    cve_ecos: list[str] = []
    for cve in dependency_cves:
        eco = _infer_ecosystem(cve)
        cve_ecos.append(eco)
        needed_langs.update(_ECOSYSTEM_LANGS.get(eco, ()))

    indexed = (
        _load_imports_and_calls_from_code_index(code_index, root_path)
        if code_index is not None
        else None
    )
    if indexed is not None:
        all_imports, calls_by_file = indexed
    else:
        all_imports = _scan_imports_from_disk(root_path, root_resolved, needed_langs, file_cache)
        calls_by_file = {}

    reachable_sids, reachable_files = _compute_entrypoint_reachable(call_supergraph, root_path)

    classified: list[dict[str, Any]] = []
    for cve, eco in zip(dependency_cves, cve_ecos, strict=True):
        out = dict(cve)
        if isinstance(out.get("cwe_ids"), list):
            out["cwe_ids"] = list(out["cwe_ids"])

        package = str(cve.get("package") or "").strip()
        manifest = _safe_rel(cve.get("manifest_path"), root_path) or str(
            cve.get("manifest_path") or "dependency manifest"
        )
        prefixes = _package_import_prefixes(eco, package)
        allowed_langs = _ECOSYSTEM_LANGS.get(eco, frozenset())

        matching_imports = [
            hit
            for hit in all_imports
            if (not allowed_langs or hit.language in allowed_langs)
            and _import_matches_prefix(eco, hit.imported_module, prefixes)
        ]

        if not matching_imports:
            out["reachability"] = "unreachable"
            out["reachability_evidence"] = []
            out["reachability_reason"] = _sanitize_text(
                f"Package '{package}' is declared in {manifest}, with zero imports found in non-test source files.",
                root_path,
            )
            classified.append(out)
            continue

        # Group matched imports by file to locate direct symbol/call usages.
        by_file: dict[str, list[_ImportHit]] = defaultdict(list)
        for hit in matching_imports:
            by_file[hit.file_path].append(hit)

        ep_usage_refs: list[str] = []
        non_ep_usage_refs: list[str] = []
        import_refs: list[str] = []

        wildcard_hints = list(_WILDCARD_SYMBOL_HINTS.get(package.lower(), ()))

        for rel_path in sorted(by_file):
            file_hits = by_file[rel_path]
            file_lang = file_hits[0].language
            import_lines = {h.line for h in file_hits}
            for h in file_hits:
                ref = f"{rel_path}:{h.line}"
                if ref not in import_refs:
                    import_refs.append(ref)

            idents: list[str] = []
            has_wildcard = False
            for h in file_hits:
                bound, is_wild = _local_identifiers_for_import(h, eco)
                idents.extend(bound)
                if is_wild:
                    has_wildcard = True
            if has_wildcard:
                idents.extend(wildcard_hints)
            idents = list(dict.fromkeys(idents))

            file_ep_connected = rel_path in reachable_files
            found_usages: list[tuple[int, bool]] = []

            # 1. Check indexed call edges first.
            edge_hits = _find_call_edge_usages(
                calls_by_file.get(rel_path, []), idents, reachable_sids
            )
            for ln, is_ep in edge_hits:
                found_usages.append((ln, is_ep or file_ep_connected))

            # 2. Check non-import source lines for direct symbol/call usage.
            lines = _read_lines_safe(root_path, root_resolved, rel_path, file_cache)
            src_lines = _find_usage_lines_in_file(lines, file_lang, idents, import_lines)
            existing_lines = {ln for ln, _ in found_usages}
            for ln in src_lines:
                if ln not in existing_lines:
                    found_usages.append((ln, file_ep_connected))

            for ln, is_ep in sorted(found_usages):
                ref = f"{rel_path}:{ln}"
                if is_ep:
                    if ref not in ep_usage_refs:
                        ep_usage_refs.append(ref)
                elif ref not in non_ep_usage_refs:
                    non_ep_usage_refs.append(ref)

        all_usage_refs = [*ep_usage_refs, *non_ep_usage_refs]
        if all_usage_refs:
            out["reachability"] = "reachable"
            out["reachability_evidence"] = all_usage_refs[:_MAX_EVIDENCE_REFS]
            sample = ", ".join(all_usage_refs[:3])
            if ep_usage_refs:
                out["reachability_reason"] = _sanitize_text(
                    f"Package '{package}' is imported and called from entrypoint-reachable source code ({sample}).",
                    root_path,
                )
            else:
                out["reachability_reason"] = _sanitize_text(
                    f"Package '{package}' is imported and referenced/called in non-test source code ({sample}).",
                    root_path,
                )
        else:
            out["reachability"] = "imported_only"
            out["reachability_evidence"] = import_refs[:_MAX_EVIDENCE_REFS]
            sample = ", ".join(import_refs[:3])
            out["reachability_reason"] = _sanitize_text(
                f"Package '{package}' is imported in non-test source ({sample}), but no direct symbol/call usage was matched.",
                root_path,
            )

        classified.append(out)

    return classified
