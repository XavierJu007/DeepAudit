"""Gadget-chain reachability analyzer cross-referencing manifests, sinks, call graph, and SAST."""

from __future__ import annotations

import os
import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

from app.services.audit_engine.scale_scheduler import prioritize_repo_files

from .constants_and_models import (
    _EXT_TO_LANG,
    _MAX_EVIDENCE_REFS,
    _MAX_SOURCE_FILES,
    _SKIP_DIRS,
    _ImportHit,
    _is_comment_line,
    _is_import_line,
    _is_test_path,
    _read_lines_safe,
    _safe_rel,
    _sanitize_text,
)
from .cve_classifier import _compute_entrypoint_reachable
from .gadget_rules import (
    _CLASSIFICATION_ORDER,
    _GADGET_RULES,
    _JAVA_SAFE_YAML_RE,
    _JAVA_SIMPLE_EVAL_CTX_RE,
    _JAVA_STD_EVAL_CTX_RE,
    _JAVA_UNSAFE_YAML_CTOR_RE,
    _PY_SAFE_LOADER_RE,
    _GadgetRule,
    _SinkHit,
)
from .import_scanner import (
    _extract_imports_regex,
    _import_matches_prefix,
    _local_identifiers_for_import,
)
from .manifest_parsers import _DependencyRecord, _scan_dependency_manifests


def _dep_matches_rule(dep: _DependencyRecord, rule: _GadgetRule) -> bool:
    if dep.ecosystem != rule.ecosystem:
        return False
    name_l = dep.name.lower()
    for pat in rule.dep_matches:
        pat_l = pat.lower()
        if pat_l.startswith(":"):
            if name_l.endswith(pat_l):
                return True
        elif name_l == pat_l:
            return True
    return False


def _compute_entrypoint_reachable_ranges(
    call_supergraph: Any,
    root: Path,
) -> tuple[set[str], dict[str, list[tuple[int, int]]]]:
    reachable_sids, reachable_files = _compute_entrypoint_reachable(call_supergraph, root)
    ranges: dict[str, list[tuple[int, int]]] = defaultdict(list)
    symbols = getattr(call_supergraph, "symbols", None) if call_supergraph is not None else None
    if isinstance(symbols, dict):
        for sid in reachable_sids:
            sym = symbols.get(sid)
            if sym is None:
                continue
            fp = _safe_rel(getattr(sym, "file_path", None), root)
            lo = getattr(sym, "line_start", None)
            hi = getattr(sym, "line_end", None)
            if fp and isinstance(lo, int) and isinstance(hi, int) and lo > 0 and hi >= lo:
                ranges[fp].append((lo, hi))
    return reachable_files, ranges


def _is_sink_entrypoint_reachable(
    rel_path: str,
    line: int,
    reachable_files: set[str],
    reachable_ranges: dict[str, list[tuple[int, int]]],
) -> bool:
    file_ranges = reachable_ranges.get(rel_path)
    if file_ranges:
        return any(lo <= line <= hi for lo, hi in file_ranges)
    return rel_path in reachable_files


def _file_has_import_prefix(
    imports: list[_ImportHit],
    ecosystem: str,
    prefixes: tuple[str, ...],
) -> bool:
    if not prefixes:
        return True
    return any(_import_matches_prefix(ecosystem, h.imported_module, prefixes) for h in imports)


def _aliases_for_prefixes(
    imports: list[_ImportHit],
    ecosystem: str,
    prefixes: tuple[str, ...],
) -> tuple[list[str], set[str]]:
    """Return (qualifier_aliases, destructured_call_names) bound from matching imports."""
    aliases: list[str] = []
    destructured: set[str] = set()
    for h in imports:
        if not _import_matches_prefix(ecosystem, h.imported_module, prefixes):
            continue
        bound, _ = _local_identifiers_for_import(h, ecosystem)
        if ecosystem == "npm" and h.imported_name and h.imported_name not in {"*", "default"}:
            destructured.update(bound)
        elif ecosystem == "pypi" and h.imported_name and h.imported_name not in {"*"}:
            destructured.update(bound)
        else:
            aliases.extend(bound)
    return list(dict.fromkeys(aliases)), destructured


def _scan_source_for_gadget_sinks(
    root: Path,
    root_resolved: Path,
    file_cache: dict[str, list[str] | None],
) -> dict[str, list[_SinkHit]]:
    if not root_resolved.is_dir():
        return {}
    all_langs: set[str] = set()
    for rule in _GADGET_RULES:
        all_langs.update(rule.languages)

    candidates: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for fname in sorted(filenames):
            lang = _EXT_TO_LANG.get(PurePosixPath(fname).suffix.lower())
            if not lang or lang not in all_langs:
                continue
            fpath = current / fname
            try:
                rel = fpath.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            if _is_test_path(rel):
                continue
            candidates.append((rel, lang))

    hits_by_rule: dict[str, list[_SinkHit]] = defaultdict(list)
    for rel, lang in prioritize_repo_files(candidates, max_files=_MAX_SOURCE_FILES):
        lines = _read_lines_safe(root, root_resolved, rel, file_cache)
        if lines is None:
            continue
        imports = _extract_imports_regex(rel, lang, lines)
        file_blob = "\n".join(
            ln for ln in lines if ln.strip() and not _is_comment_line(lang, ln)
        )
        java_safe_yaml = (
            lang in {"java", "kotlin"}
            and bool(_JAVA_SAFE_YAML_RE.search(file_blob))
            and not _JAVA_UNSAFE_YAML_CTOR_RE.search(file_blob)
        )
        java_safe_spel = (
            lang in {"java", "kotlin"}
            and bool(_JAVA_SIMPLE_EVAL_CTX_RE.search(file_blob))
            and not _JAVA_STD_EVAL_CTX_RE.search(file_blob)
        )

        # Precompute alias regexes for alias-sensitive ecosystems.
        py_yaml_aliases, _ = _aliases_for_prefixes(imports, "pypi", ("yaml",))
        py_pickle_aliases, py_pickle_names = _aliases_for_prefixes(
            imports, "pypi", ("pickle", "cPickle", "_pickle")
        )
        py_jp_aliases, py_jp_names = _aliases_for_prefixes(imports, "pypi", ("jsonpickle",))
        npm_lodash_aliases, npm_lodash_names = _aliases_for_prefixes(
            imports, "npm", ("lodash",)
        )
        npm_ser_aliases, npm_ser_names = _aliases_for_prefixes(
            imports, "npm", ("node-serialize",)
        )
        go_tmpl_aliases, _ = _aliases_for_prefixes(imports, "go", ("text/template",))
        go_yaml2_aliases, _ = _aliases_for_prefixes(imports, "go", ("gopkg.in/yaml.v2",))
        go_yaml3_aliases, _ = _aliases_for_prefixes(imports, "go", ("gopkg.in/yaml.v3",))
        go_exec_aliases, _ = _aliases_for_prefixes(imports, "go", ("os/exec",))

        for idx, line in enumerate(lines, 1):
            if not line.strip() or _is_comment_line(lang, line) or _is_import_line(lang, line):
                continue
            if line.count("(") > line.count(")"):
                call_window = " ".join(lines[idx - 1 : min(len(lines), idx + 3)])
            else:
                call_window = line

            for rule in _GADGET_RULES:
                if lang not in rule.languages:
                    continue
                matched = False
                via_gadget_only = False

                if rule.gadget_id == "pypi:pyyaml":
                    if _PY_SAFE_LOADER_RE.search(call_window):
                        continue
                    if py_yaml_aliases:
                        alt = "|".join(re.escape(a) for a in py_yaml_aliases)
                        if re.search(
                            rf"\b(?:{alt})\.(?:load|load_all|unsafe_load|full_load)\s*\(", line
                        ):
                            matched = True
                    elif any(p.search(line) for p in rule.sink_patterns):
                        matched = True
                elif rule.gadget_id == "pypi:pickle":
                    if py_pickle_aliases:
                        alt = "|".join(re.escape(a) for a in py_pickle_aliases)
                        if re.search(rf"\b(?:{alt})\.(?:loads?|Unpickler)\s*\(", line):
                            matched = True
                    if not matched and py_pickle_names & {"load", "loads", "Unpickler"}:
                        names_alt = "|".join(
                            re.escape(n)
                            for n in (py_pickle_names & {"load", "loads", "Unpickler"})
                        )
                        if re.search(rf"(?<![A-Za-z0-9_.])(?:{names_alt})\s*\(", line):
                            matched = True
                    if not matched and any(p.search(line) for p in rule.sink_patterns):
                        matched = True
                elif rule.gadget_id == "pypi:jsonpickle":
                    if py_jp_aliases:
                        alt = "|".join(re.escape(a) for a in py_jp_aliases)
                        if re.search(rf"\b(?:{alt})\.(?:decode|loads)\s*\(", line):
                            matched = True
                    if not matched and py_jp_names & {"decode", "loads"}:
                        names_alt = "|".join(
                            re.escape(n) for n in (py_jp_names & {"decode", "loads"})
                        )
                        if re.search(rf"(?<![A-Za-z0-9_.])(?:{names_alt})\s*\(", line):
                            matched = True
                    if not matched and any(p.search(line) for p in rule.sink_patterns):
                        matched = True
                elif rule.gadget_id == "npm:lodash":
                    if npm_lodash_aliases:
                        alt = "|".join(re.escape(a) for a in npm_lodash_aliases)
                        if re.search(
                            rf"(?<![A-Za-z0-9_$.])(?:{alt})\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep|template)\s*\(",
                            line,
                        ):
                            matched = True
                    polluting_names = npm_lodash_names & {
                        "merge",
                        "mergeWith",
                        "defaultsDeep",
                        "set",
                        "setWith",
                        "zipObjectDeep",
                        "template",
                    }
                    if not matched and polluting_names:
                        alt = "|".join(re.escape(n) for n in polluting_names)
                        if re.search(rf"(?<![A-Za-z0-9_$.])(?:{alt})\s*\(", line):
                            matched = True
                    if not matched and any(p.search(line) for p in rule.sink_patterns):
                        matched = True
                elif rule.gadget_id == "npm:node-serialize":
                    if npm_ser_aliases:
                        alt = "|".join(re.escape(a) for a in npm_ser_aliases)
                        if re.search(rf"(?<![A-Za-z0-9_$.])(?:{alt})\.unserialize\s*\(", line):
                            matched = True
                    if not matched and "unserialize" in npm_ser_names:
                        if re.search(r"(?<![A-Za-z0-9_$.])unserialize\s*\(", line):
                            matched = True
                    if not matched and any(p.search(line) for p in rule.sink_patterns):
                        matched = True
                elif rule.gadget_id == "go:text/template":
                    if go_tmpl_aliases:
                        alt = "|".join(re.escape(a) for a in go_tmpl_aliases)
                        if re.search(
                            rf"\b(?:{alt})\.(?:New|ParseFiles|ParseGlob|Must)\s*\(", line
                        ):
                            matched = True
                            via_gadget_only = True
                elif rule.gadget_id == "go:gopkg.in/yaml.v2":
                    if go_yaml2_aliases:
                        alt = "|".join(re.escape(a) for a in go_yaml2_aliases)
                        if re.search(rf"\b(?:{alt})\.(?:Unmarshal|NewDecoder)\s*\(", line):
                            matched = True
                elif rule.gadget_id == "go:gopkg.in/yaml.v3":
                    if go_yaml3_aliases:
                        alt = "|".join(re.escape(a) for a in go_yaml3_aliases)
                        if re.search(rf"\b(?:{alt})\.(?:Unmarshal|NewDecoder)\s*\(", line):
                            matched = True
                elif rule.gadget_id == "go:os/exec":
                    if go_exec_aliases:
                        alt = "|".join(re.escape(a) for a in go_exec_aliases)
                        if re.search(rf"\b(?:{alt})\.(?:Command|CommandContext)\s*\(", line):
                            matched = True
                            via_gadget_only = True
                else:
                    if rule.gadget_id == "maven:org.yaml:snakeyaml" and (
                        java_safe_yaml or _JAVA_SAFE_YAML_RE.search(call_window)
                    ):
                        continue
                    if (
                        rule.gadget_id == "maven:org.springframework:spring-expression"
                        and java_safe_spel
                        and ".parseExpression(" in line
                    ):
                        continue
                    if any(p.search(line) for p in rule.sink_patterns):
                        matched = True
                    elif rule.gadget_only_patterns and _file_has_import_prefix(
                        imports, rule.ecosystem, rule.gadget_import_prefixes
                    ):
                        if any(p.search(line) for p in rule.gadget_only_patterns):
                            matched = True
                            via_gadget_only = rule.gadget_id != "pypi:jinja2"

                if matched:
                    hits_by_rule[rule.gadget_id].append(
                        _SinkHit(file_path=rel, line=idx, via_gadget_only=via_gadget_only)
                    )
    return hits_by_rule


def _extract_signal_fields(sig: Any, root: Path) -> tuple[str, int, str, str] | None:
    if isinstance(sig, dict):
        raw_fp = sig.get("file_path")
        raw_line = sig.get("line_start") or sig.get("line") or 1
        sig_id = str(sig.get("signal_id") or "")
        rule_id = str(sig.get("rule_id") or "")
        message = str(sig.get("message") or "")
        snippet = str(sig.get("snippet") or "")
    else:
        raw_fp = getattr(sig, "file_path", None)
        raw_line = getattr(sig, "line_start", None) or getattr(sig, "line", None) or 1
        sig_id = str(getattr(sig, "signal_id", None) or "")
        rule_id = str(getattr(sig, "rule_id", None) or "")
        message = str(getattr(sig, "message", None) or "")
        snippet = str(getattr(sig, "snippet", None) or "")
    rel = _safe_rel(raw_fp, root)
    if not rel or _is_test_path(rel):
        return None
    try:
        line = max(1, int(raw_line))
    except (TypeError, ValueError):
        line = 1
    combined = f"{rule_id}\n{message}\n{snippet}"
    return rel, line, sig_id, combined


def _match_sast_signals_for_gadgets(
    sast_signals: Iterable[Any],
    root: Path,
) -> dict[str, list[_SinkHit]]:
    hits_by_rule: dict[str, list[_SinkHit]] = defaultdict(list)
    for sig in sast_signals or ():
        parsed = _extract_signal_fields(sig, root)
        if parsed is None:
            continue
        rel, line, sig_id, text = parsed
        text_l = text.lower()
        lang = _EXT_TO_LANG.get(PurePosixPath(rel).suffix.lower())
        for rule in _GADGET_RULES:
            if lang and lang not in rule.languages:
                continue
            kw_hit = any(kw in text_l for kw in rule.signal_keywords)
            pat_hit = any(p.search(text) for p in rule.sink_patterns)
            if kw_hit or pat_hit:
                hits_by_rule[rule.gadget_id].append(
                    _SinkHit(
                        file_path=rel,
                        line=line,
                        signal_id=sig_id or None,
                        via_gadget_only=False,
                    )
                )
    return hits_by_rule


def _build_evidence_lists(
    hits: list[_SinkHit],
    reachable_files: set[str],
    reachable_ranges: dict[str, list[tuple[int, int]]],
) -> tuple[list[str], list[str], bool]:
    ep_refs: list[str] = []
    other_refs: list[str] = []
    sig_ids: list[str] = []
    for h in sorted(hits, key=lambda x: (x.file_path, x.line, x.signal_id or "")):
        ref = f"{h.file_path}:{h.line}"
        is_ep = _is_sink_entrypoint_reachable(
            h.file_path, h.line, reachable_files, reachable_ranges
        )
        if is_ep:
            if ref not in ep_refs:
                ep_refs.append(ref)
        elif ref not in other_refs:
            other_refs.append(ref)
        if h.signal_id and h.signal_id not in sig_ids:
            sig_ids.append(h.signal_id)
    refs = [*ep_refs, *other_refs][:_MAX_EVIDENCE_REFS]
    return refs, sig_ids[:_MAX_EVIDENCE_REFS], bool(ep_refs)


def analyze_gadget_reachability(
    repo_root: Path,
    call_supergraph: Any = None,
    sast_signals: Iterable[Any] = (),
) -> dict[str, Any]:
    """Cross-reference manifests/lockfiles against gadget sinks, CallSupergraph, and SAST signals."""
    root_path = Path(repo_root)
    root_resolved = root_path.resolve(strict=False)
    file_cache: dict[str, list[str] | None] = {}

    deps = _scan_dependency_manifests(root_path, root_resolved)
    sink_hits = _scan_source_for_gadget_sinks(root_path, root_resolved, file_cache)
    signal_hits = _match_sast_signals_for_gadgets(sast_signals, root_path)
    reachable_files, reachable_ranges = _compute_entrypoint_reachable_ranges(
        call_supergraph, root_path
    )

    # Merge disk sink hits and SAST signal hits per gadget rule.
    all_hits: dict[str, list[_SinkHit]] = defaultdict(list)
    for gid, hits in sink_hits.items():
        all_hits[gid].extend(hits)
    for gid, hits in signal_hits.items():
        all_hits[gid].extend(hits)

    matched_sink_keys: set[tuple[str, str, int]] = set()
    gadgets: list[dict[str, Any]] = []
    ecosystems: set[str] = {d.ecosystem for d in deps}

    # Pass 1: evaluate present manifest/lockfile gadgets and active stdlib gadgets.
    for rule in _GADGET_RULES:
        matching_deps = [d for d in deps if _dep_matches_rule(d, rule)]
        rule_hits = all_hits.get(rule.gadget_id, [])

        if rule.is_stdlib:
            if not rule_hits:
                continue
            refs, sig_ids, is_ep = _build_evidence_lists(
                rule_hits, reachable_files, reachable_ranges
            )
            ecosystems.add(rule.ecosystem)
            for h in rule_hits:
                matched_sink_keys.add((rule.sink_family, h.file_path, h.line))
            scope_note = "entrypoint-reachable" if is_ep else "present in non-test source"
            gadgets.append(
                {
                    "gadget_id": rule.gadget_id,
                    "ecosystem": rule.ecosystem,
                    "package": rule.canonical_package,
                    "version": "stdlib",
                    "classification": "gadget_chain_reachable",
                    "cwe_id": rule.cwe_id,
                    "sink_family": rule.sink_family,
                    "is_stdlib": True,
                    "is_transitive": False,
                    "manifest_paths": [],
                    "sink_evidence": refs,
                    "signal_ids": sig_ids,
                    "entrypoint_reachable": is_ep,
                    "reason": _sanitize_text(
                        f"Stdlib gadget '{rule.canonical_package}' sink is {scope_note} ({', '.join(refs[:3])}).",
                        root_path,
                    ),
                }
            )
            continue

        if not matching_deps:
            continue

        manifests = sorted({d.manifest_path for d in matching_deps})
        versions = sorted({d.version for d in matching_deps if d.version})
        version_str = versions[0] if versions else ""
        is_transitive = all(d.is_transitive for d in matching_deps)
        ecosystems.add(rule.ecosystem)

        if rule_hits:
            refs, sig_ids, is_ep = _build_evidence_lists(
                rule_hits, reachable_files, reachable_ranges
            )
            for h in rule_hits:
                matched_sink_keys.add((rule.sink_family, h.file_path, h.line))
            scope_note = "entrypoint-reachable" if is_ep else "present in non-test source"
            gadgets.append(
                {
                    "gadget_id": rule.gadget_id,
                    "ecosystem": rule.ecosystem,
                    "package": rule.canonical_package,
                    "version": version_str,
                    "classification": "gadget_chain_reachable",
                    "cwe_id": rule.cwe_id,
                    "sink_family": rule.sink_family,
                    "is_stdlib": False,
                    "is_transitive": is_transitive,
                    "manifest_paths": manifests,
                    "sink_evidence": refs,
                    "signal_ids": sig_ids,
                    "entrypoint_reachable": is_ep,
                    "reason": _sanitize_text(
                        f"Gadget dependency '{rule.canonical_package}' is declared in {', '.join(manifests[:2])} and matching sink is {scope_note} ({', '.join(refs[:3])}).",
                        root_path,
                    ),
                }
            )
        else:
            dep_kind = "transitive" if is_transitive else "declared"
            gadgets.append(
                {
                    "gadget_id": rule.gadget_id,
                    "ecosystem": rule.ecosystem,
                    "package": rule.canonical_package,
                    "version": version_str,
                    "classification": "unused_transitive_dep",
                    "cwe_id": rule.cwe_id,
                    "sink_family": rule.sink_family,
                    "is_stdlib": False,
                    "is_transitive": is_transitive,
                    "manifest_paths": manifests,
                    "sink_evidence": [],
                    "signal_ids": [],
                    "entrypoint_reachable": False,
                    "reason": _sanitize_text(
                        f"Gadget dependency '{rule.canonical_package}' is {dep_kind} in {', '.join(manifests[:2])} with zero matching sink usage in non-test source.",
                        root_path,
                    ),
                }
            )

    # Pass 2: group remaining unmatched dangerous sinks by (ecosystem, sink_family).
    unmatched_by_family: dict[tuple[str, str], tuple[_GadgetRule, list[_SinkHit]]] = {}
    for rule in _GADGET_RULES:
        if rule.is_stdlib:
            continue
        remaining = [
            h
            for h in all_hits.get(rule.gadget_id, [])
            if not h.via_gadget_only
            and (rule.sink_family, h.file_path, h.line) not in matched_sink_keys
        ]
        if not remaining:
            continue
        fam_key = (rule.ecosystem, rule.sink_family)
        if fam_key not in unmatched_by_family:
            unmatched_by_family[fam_key] = (rule, [])
        unmatched_by_family[fam_key][1].extend(remaining)

    for (eco, sink_family), (rule, hits) in sorted(unmatched_by_family.items()):
        # Also handle go:gopkg.in/yaml.v2/v3 when imported in source without go.mod/go.sum entry.
        refs, sig_ids, is_ep = _build_evidence_lists(hits, reachable_files, reachable_ranges)
        ecosystems.add(eco)
        gadgets.append(
            {
                "gadget_id": f"{eco}:sink:{sink_family}",
                "ecosystem": eco,
                "package": "",
                "version": "",
                "classification": "sink_without_known_gadget",
                "cwe_id": rule.cwe_id,
                "sink_family": sink_family,
                "is_stdlib": False,
                "is_transitive": False,
                "manifest_paths": [],
                "sink_evidence": refs,
                "signal_ids": sig_ids,
                "entrypoint_reachable": is_ep,
                "reason": _sanitize_text(
                    f"Dangerous sink family '{sink_family}' is present ({', '.join(refs[:3])}), with no matching gadget dependency detected in scanned manifests/lockfiles.",
                    root_path,
                ),
            }
        )

    gadgets.sort(
        key=lambda g: (
            _CLASSIFICATION_ORDER.get(g["classification"], 9),
            g["ecosystem"],
            g["package"],
            g["sink_family"],
            g["gadget_id"],
        )
    )

    summary = {
        "gadget_chain_reachable": sum(
            1 for g in gadgets if g["classification"] == "gadget_chain_reachable"
        ),
        "sink_without_known_gadget": sum(
            1 for g in gadgets if g["classification"] == "sink_without_known_gadget"
        ),
        "unused_transitive_dep": sum(
            1 for g in gadgets if g["classification"] == "unused_transitive_dep"
        ),
        "ecosystems": sorted(ecosystems),
    }

    return {
        "dependencies_scanned": [
            {
                "ecosystem": d.ecosystem,
                "name": d.name,
                "version": d.version,
                "manifest_path": d.manifest_path,
                "is_transitive": d.is_transitive,
            }
            for d in deps
        ],
        "gadgets": gadgets,
        "summary": summary,
    }
