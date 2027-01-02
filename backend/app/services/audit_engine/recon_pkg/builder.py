"""Phase 0 reconnaissance model orchestration and domain hotspot runners."""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Collection
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from ..audit_domain import domain_includes, normalize_audit_domain
from ..business_logic_analyzer import analyze_business_logic_anomalies
from ..grounding import RepoSymbolIndex, _line_is_entrypoint
from ..intelligence._detection import TEST_PATH
from ..intelligence.indexer import normalized_exclude_patterns
from ..intelligence.languages import LANGUAGE_BY_SUFFIX
from ..reachable_sca import classify_cve_reachability
from ..route_matrix import extract_route_matrix
from ..vuln_db.iac_secrets import redact_secret_text
from .common import (
    _FACADE_MODULE,
    _PROTECTED_GUARD_STATUSES,
    _REACHABILITY_ORDER,
    MAX_BUSINESS_LOGIC_ANOMALIES,
    MAX_CANDIDATE_PATHS,
    MAX_DEFENSES,
    MAX_DEPENDENCY_CVES,
    MAX_ENTRYPOINTS,
    MAX_IAC_FINDINGS,
    MAX_KNOWLEDGE_CARDS,
    MAX_OFFLINE_HITS,
    MAX_POISONING_ALERTS,
    MAX_ROUTE_ANOMALIES,
    MAX_SECRET_FINDINGS,
    _rm_attr,
)
from .path_tracer import _trace_candidate_paths
from .project_map import _build_baseline_project_map, _build_scan_breakdown
from .sanitizers import (
    _collect_iac_and_secret_paths,
    _in_scope,
    _safe_rel,
    _sanitize_card,
    _sanitize_cve,
    _sanitize_iac_finding,
    _sanitize_offline_hit,
    _sanitize_secret_finding,
    _sanitize_text,
    _scan_repo_poisoning,
    _severity_rank,
)


def _filter_hotspot_payload(
    payload: dict[str, Any],
    root: Path,
    target_set: set[str] | None,
    exclude_tuple: tuple[str, ...],
) -> dict[str, Any]:
    if not payload or (target_set is None and not exclude_tuple):
        return payload
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    in_scope_fn = _rm_attr("_in_scope", _in_scope)
    out = dict(payload)
    raw_hotspots = payload.get("hotspots")
    if isinstance(raw_hotspots, dict):
        filtered_hotspots: dict[str, float] = {}
        for raw_path, score in raw_hotspots.items():
            rel = safe_rel_fn(raw_path, root)
            if rel and in_scope_fn(rel, target_set, exclude_tuple):
                filtered_hotspots[rel] = score
        out["hotspots"] = dict(
            sorted(filtered_hotspots.items(), key=lambda kv: (-float(kv[1]), kv[0]))
        )
    raw_findings = payload.get("findings")
    if isinstance(raw_findings, list):
        out["findings"] = [
            item
            for item in raw_findings
            if isinstance(item, dict)
            and (rel := safe_rel_fn(item.get("file_path"), root))
            and in_scope_fn(rel, target_set, exclude_tuple)
        ]
    return out


def _run_quality_analyzer(root: Path, *, max_files: int) -> dict[str, Any]:
    try:
        from ..quality_analyzer import analyze_code_quality
    except ModuleNotFoundError as exc:
        parent_pkg = __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
        expected = f"{parent_pkg}.quality_analyzer" if parent_pkg else "quality_analyzer"
        if exc.name not in {expected, "quality_analyzer"}:
            raise
        return {}
    result = analyze_code_quality(root, max_files=max_files)
    return result if isinstance(result, dict) else {}


def _run_performance_analyzer(root: Path, *, max_files: int) -> dict[str, Any]:
    try:
        from ..performance_analyzer import analyze_performance_hotspots
    except ModuleNotFoundError as exc:
        parent_pkg = __package__.rsplit(".", 1)[0] if __package__ and "." in __package__ else ""
        expected = f"{parent_pkg}.performance_analyzer" if parent_pkg else "performance_analyzer"
        if exc.name not in {expected, "performance_analyzer"}:
            raise
        return {}
    result = analyze_performance_hotspots(root, max_files=max_files)
    return result if isinstance(result, dict) else {}


def build_recon_model(
    project_root: Path,
    *,
    exclude_patterns: Collection[str] | None = None,
    target_files: Collection[str] | None = None,
    code_index: Any | None = None,
    call_supergraph: Any | None = None,
    route_matrix: dict[str, Any] | None = None,
    store: Any | None = None,
    max_files: int = 500,
    audit_domain: str = "security",
) -> dict[str, Any]:
    """Build a bounded, host-path-free Phase 0 reconnaissance model."""
    from ..vuln_db import (
        OfflineVulnDbStore,
        scan_code_with_offline_db,
        scan_dependencies_offline,
    )

    norm_exclude_fn = _rm_attr("normalized_exclude_patterns", normalized_exclude_patterns)
    safe_rel_fn = _rm_attr("_safe_rel", _safe_rel)
    in_scope_fn = _rm_attr("_in_scope", _in_scope)
    sanitize_text_fn = _rm_attr("_sanitize_text", _sanitize_text)
    redact_fn = _rm_attr("redact_secret_text", redact_secret_text)
    repo_index_cls = _rm_attr("RepoSymbolIndex", RepoSymbolIndex)
    extract_routes_fn = _rm_attr("extract_route_matrix", extract_route_matrix)
    lang_by_suffix = _rm_attr("LANGUAGE_BY_SUFFIX", LANGUAGE_BY_SUFFIX)
    test_path_re = _rm_attr("TEST_PATH", TEST_PATH)
    bizlogic_fn = _rm_attr("analyze_business_logic_anomalies", analyze_business_logic_anomalies)
    max_bizlogic = _rm_attr("MAX_BUSINESS_LOGIC_ANOMALIES", MAX_BUSINESS_LOGIC_ANOMALIES)
    protected_guard_statuses = _rm_attr("_PROTECTED_GUARD_STATUSES", _PROTECTED_GUARD_STATUSES)
    sanitize_hit_fn = _rm_attr("_sanitize_offline_hit", _sanitize_offline_hit)
    sev_rank_fn = _rm_attr("_severity_rank", _severity_rank)
    sanitize_cve_fn = _rm_attr("_sanitize_cve", _sanitize_cve)
    classify_cve_fn = _rm_attr("classify_cve_reachability", classify_cve_reachability)
    reachability_order = _rm_attr("_REACHABILITY_ORDER", _REACHABILITY_ORDER)
    max_knowledge_cards = _rm_attr("MAX_KNOWLEDGE_CARDS", MAX_KNOWLEDGE_CARDS)
    sanitize_card_fn = _rm_attr("_sanitize_card", _sanitize_card)
    collect_iac_paths_fn = _rm_attr("_collect_iac_and_secret_paths", _collect_iac_and_secret_paths)
    max_iac_findings = _rm_attr("MAX_IAC_FINDINGS", MAX_IAC_FINDINGS)
    sanitize_iac_fn = _rm_attr("_sanitize_iac_finding", _sanitize_iac_finding)
    sanitize_secret_fn = _rm_attr("_sanitize_secret_finding", _sanitize_secret_finding)
    line_is_ep_fn = _rm_attr("_line_is_entrypoint", _line_is_entrypoint)
    trace_paths_fn = _rm_attr("_trace_candidate_paths", _trace_candidate_paths)
    scan_poison_fn = _rm_attr("_scan_repo_poisoning", _scan_repo_poisoning)
    breakdown_fn = _rm_attr("_build_scan_breakdown", _build_scan_breakdown)
    project_map_fn = _rm_attr("_build_baseline_project_map", _build_baseline_project_map)
    norm_domain_fn = _rm_attr("normalize_audit_domain", normalize_audit_domain)
    domain_includes_fn = _rm_attr("domain_includes", domain_includes)
    filter_hotspot_fn = _rm_attr("_filter_hotspot_payload", _filter_hotspot_payload)
    run_quality_fn = _rm_attr("_run_quality_analyzer", _run_quality_analyzer)
    run_perf_fn = _rm_attr("_run_performance_analyzer", _run_performance_analyzer)

    max_entrypoints = _rm_attr("MAX_ENTRYPOINTS", MAX_ENTRYPOINTS)
    max_route_anomalies = _rm_attr("MAX_ROUTE_ANOMALIES", MAX_ROUTE_ANOMALIES)
    max_offline_hits = _rm_attr("MAX_OFFLINE_HITS", MAX_OFFLINE_HITS)
    max_dependency_cves = _rm_attr("MAX_DEPENDENCY_CVES", MAX_DEPENDENCY_CVES)
    max_defenses = _rm_attr("MAX_DEFENSES", MAX_DEFENSES)
    max_candidate_paths = _rm_attr("MAX_CANDIDATE_PATHS", MAX_CANDIDATE_PATHS)
    max_secret_findings = _rm_attr("MAX_SECRET_FINDINGS", MAX_SECRET_FINDINGS)
    max_poisoning_alerts = _rm_attr("MAX_POISONING_ALERTS", MAX_POISONING_ALERTS)

    root = Path(project_root).resolve(strict=False)
    exclude_list = list(exclude_patterns or ())
    exclude_tuple = norm_exclude_fn(exclude_list)
    target_set: set[str] | None = None
    if target_files is not None:
        target_set = {norm for raw in target_files if (norm := safe_rel_fn(raw, root))}

    # 1. Symbol/defense index across the workspace (lightweight, pure Python).
    repo_index = repo_index_cls(root)
    repo_index.build()

    # 2. Route x Authz matrix.
    if route_matrix is None:
        route_matrix = extract_routes_fn(root, max_files=max_files)
    in_scope_routes = [
        r
        for r in route_matrix.get("routes", ())
        if in_scope_fn(safe_rel_fn(r.get("file_path"), root), target_set, exclude_tuple)
    ]

    # 3. Languages, frameworks, and indexed file count.
    lang_counts: dict[str, int] = defaultdict(int)
    frameworks_set: set[str] = set(route_matrix.get("frameworks", ()))
    files_indexed = 0
    if code_index is not None:
        repo_map = code_index.get_repo_map(max_depth=0, top_risk_limit=0)
        files_indexed = int(repo_map.indexed_files)
        for lang, count in repo_map.languages.items():
            lang_counts[str(lang)] += int(count)
        frameworks_set.update(str(fw) for fw in repo_map.frameworks)
    else:
        for rel in repo_index.files:
            if not in_scope_fn(rel, target_set, exclude_tuple):
                continue
            files_indexed += 1
            lang = lang_by_suffix.get(PurePosixPath(rel).suffix.lower())
            if lang:
                lang_counts[lang] += 1

    languages = sorted(lang_counts, key=lambda lang: (-lang_counts[lang], lang))
    frameworks = sorted(frameworks_set)

    # 4. Entrypoints (CodeIndex + Route Matrix).
    ep_seen: set[tuple[str, int, str]] = set()
    all_entrypoints: list[dict[str, Any]] = []

    def add_entrypoint(raw_path: str | None, line: int, symbol: str, kind: str) -> None:
        rel = safe_rel_fn(raw_path, root)
        if not rel or test_path_re.search(rel) or not in_scope_fn(rel, target_set, exclude_tuple):
            return
        clean_sym = sanitize_text_fn(symbol, root)[:120]
        key = (rel, int(line), clean_sym)
        if key in ep_seen:
            return
        ep_seen.add(key)
        all_entrypoints.append(
            {"file_path": rel, "line": int(line), "symbol": clean_sym, "kind": kind}
        )

    if code_index is not None:
        for sym in code_index.list_entrypoints(limit=200):
            add_entrypoint(sym.file_path, sym.line_start, sym.qualified_name, sym.kind)
    for route in in_scope_routes:
        handler = f"{route.get('method', 'ANY')} {route.get('path', '/')}"
        add_entrypoint(route.get("file_path"), int(route.get("line") or 1), handler, "route")
    all_entrypoints.sort(key=lambda e: (e["file_path"], e["line"], e["symbol"]))

    # 5. Route authorization anomalies.
    all_anomalies = [
        {
            "method": str(r.get("method") or ""),
            "path": sanitize_text_fn(r.get("path"), root)[:160],
            "file_path": safe_rel_fn(r.get("file_path"), root),
            "line": int(r.get("line") or 1),
            "guard_status": str(r.get("guard_status") or "missing_guard"),
            "anomaly_reason": sanitize_text_fn(r.get("anomaly_reason"), root)[:240],
        }
        for r in in_scope_routes
        if r.get("anomaly")
    ]

    # 5b. Business Logic / IDOR / Sibling Missing-Authz differential anomalies.
    business_logic_anomalies = [
        item
        for item in bizlogic_fn(
            root,
            in_scope_routes,
            code_index=code_index,
            max_anomalies=max_bizlogic,
        )
        if in_scope_fn(item.get("file_path", ""), target_set, exclude_tuple)
    ]

    # 6. Defenses & guards (RepoSymbolIndex + route matrix explicit/auth guards).
    def_seen: set[tuple[str, int, str]] = set()
    all_defenses: list[dict[str, Any]] = []

    def add_defense(category: str, name: str, raw_path: str | None, line: int, scope: str) -> None:
        rel = safe_rel_fn(raw_path, root)
        if not rel or test_path_re.search(rel) or not in_scope_fn(rel, target_set, exclude_tuple):
            return
        key = (rel, int(line), category)
        if key in def_seen:
            return
        def_seen.add(key)
        all_defenses.append(
            {
                "category": category,
                "name": name,
                "file_path": rel,
                "line": int(line),
                "scope": sanitize_text_fn(redact_fn(scope), root)[:160],
            }
        )

    for ref in repo_index.defenses:
        add_defense(ref.kind, ref.kind, ref.file_path, ref.line, ref.snippet)
    for route in in_scope_routes:
        if route.get("guard_status") in protected_guard_statuses:
            guards = ", ".join(str(g) for g in (route.get("guards") or ())[:3])
            add_defense(
                str(route["guard_status"]),
                guards or str(route["guard_status"]),
                route.get("file_path"),
                int(route.get("line") or 1),
                f"{route.get('method', '')} {route.get('path', '')}".strip(),
            )

    # 7. Offline vuln DB scans (code patterns + dependency CVEs + knowledge cards).
    vuln_store = store if store is not None else OfflineVulnDbStore()
    raw_hits = scan_code_with_offline_db(
        root,
        exclude_patterns=exclude_list or None,
        target_files=sorted(target_set) if target_set is not None else None,
        store=vuln_store,
        max_files=max_files,
    )
    all_hits = [
        sanitized
        for item in raw_hits
        if (sanitized := sanitize_hit_fn(item, root))["file_path"]
        and in_scope_fn(sanitized["file_path"], target_set, exclude_tuple)
    ]
    all_hits.sort(
        key=lambda h: (-sev_rank_fn(h["severity"]), h["file_path"], h["line"], h["pattern_id"])
    )

    raw_cves = scan_dependencies_offline(root, store=vuln_store)
    all_cves = [sanitize_cve_fn(item, root) for item in raw_cves]

    active_supergraph = call_supergraph
    if active_supergraph is None and code_index is not None and (all_hits or all_cves):
        from ..call_chain_engine import CallSupergraph

        active_supergraph = CallSupergraph.from_code_index(code_index)

    all_cves = classify_cve_fn(
        root,
        all_cves,
        code_index=code_index,
        call_supergraph=active_supergraph,
    )
    all_cves.sort(
        key=lambda c: (
            -reachability_order.get(str(c.get("reachability") or ""), 0),
            -sev_rank_fn(c["severity"]),
            -(float(c.get("cvss") or 0)),
            c["id"],
        )
    )
    reachable_cves_count = sum(1 for c in all_cves if c.get("reachability") == "reachable")
    imported_only_cves_count = sum(1 for c in all_cves if c.get("reachability") == "imported_only")
    unreachable_cves_count = sum(1 for c in all_cves if c.get("reachability") == "unreachable")

    cwes = list(
        dict.fromkeys(
            cwe
            for cwe in (
                *(h.get("cwe_id") for h in all_hits),
                *(cid for c in all_cves for cid in c.get("cwe_ids", ())),
            )
            if cwe
        )
    )
    matched_cards = [
        sanitized
        for card in vuln_store.match_knowledge_cards(
            languages=tuple(languages),
            frameworks=tuple(frameworks),
            cwes=tuple(cwes),
            limit=max_knowledge_cards,
        )
        if (sanitized := sanitize_card_fn(card, root))
    ]

    # 8. IaC misconfiguration and redacted secret scan (kept separate from board.signals).
    from ..vuln_db.iac_secrets import scan_iac_and_secrets

    iac_secret_paths = collect_iac_paths_fn(root, target_set, exclude_tuple, max_files)
    raw_iac, raw_secrets = scan_iac_and_secrets(
        root, iac_secret_paths, max_findings=max_iac_findings
    )
    iac_findings = [
        sanitized
        for item in raw_iac
        if (sanitized := sanitize_iac_fn(item, root))["file_path"]
        and in_scope_fn(sanitized["file_path"], target_set, exclude_tuple)
    ]
    secret_findings = [
        sanitized
        for item in raw_secrets
        if (sanitized := sanitize_secret_fn(item, root))["file_path"]
        and in_scope_fn(sanitized["file_path"], target_set, exclude_tuple)
    ]

    # 9. Correlate entrypoints to offline hits (bounded candidate paths).
    entrypoint_by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ep in all_entrypoints:
        entrypoint_by_file[ep["file_path"]].append(ep)
    if not entrypoint_by_file:
        for rel, indexed in repo_index.files.items():
            if (
                not indexed.is_test
                and indexed.has_entrypoint_marker
                and in_scope_fn(rel, target_set, exclude_tuple)
            ):
                for line_no in sorted(indexed.symbol_lines):
                    if line_is_ep_fn(indexed, line_no):
                        entrypoint_by_file[rel].append(
                            {
                                "file_path": rel,
                                "line": line_no,
                                "symbol": f"{rel}:{line_no}",
                                "kind": "entrypoint",
                            }
                        )
                        break

    all_paths = trace_paths_fn(
        all_hits, entrypoint_by_file, repo_index, code_index, call_supergraph=active_supergraph
    )

    if code_index is not None and hasattr(code_index, "file_paths"):
        in_scope_file_list = [
            rel
            for raw in code_index.file_paths()
            if (rel := safe_rel_fn(raw, root)) and in_scope_fn(rel, target_set, exclude_tuple)
        ]
    else:
        in_scope_file_list = [
            rel for rel in sorted(repo_index.files) if in_scope_fn(rel, target_set, exclude_tuple)
        ]

    poisoning_alerts = scan_poison_fn(
        root,
        [*in_scope_file_list, *iac_secret_paths],
        target_set,
        exclude_tuple,
        max_files,
    )

    scan_breakdown = breakdown_fn(
        files_indexed=files_indexed,
        all_entrypoints=all_entrypoints,
        all_hits=all_hits,
        iac_findings=iac_findings,
        secret_findings=secret_findings,
        all_paths=all_paths,
        root=root,
    )
    baseline_project_map = project_map_fn(
        in_scope_files=in_scope_file_list,
        languages=languages,
        frameworks=frameworks,
        files_indexed=files_indexed,
        in_scope_routes=in_scope_routes,
        all_entrypoints=all_entrypoints,
        all_anomalies=all_anomalies,
        all_defenses=all_defenses,
        all_hits=all_hits,
        iac_findings=iac_findings,
        secret_findings=secret_findings,
        root=root,
    )

    result: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "languages": languages,
        "frameworks": frameworks,
        "summary": {
            "files_indexed": files_indexed,
            "entrypoints_count": len(all_entrypoints),
            "routes_count": len(in_scope_routes),
            "authz_anomalies_count": len(all_anomalies),
            "business_logic_anomalies_count": len(business_logic_anomalies),
            "offline_hits_count": len(all_hits),
            "cve_hits_count": len(all_cves),
            "reachable_cves_count": reachable_cves_count,
            "imported_only_cves_count": imported_only_cves_count,
            "unreachable_cves_count": unreachable_cves_count,
            "defenses_count": len(all_defenses),
            "candidate_paths_count": len(all_paths),
            "iac_findings_count": len(iac_findings),
            "secret_findings_count": len(secret_findings),
            "poisoning_alerts_count": len(poisoning_alerts),
        },
        "entrypoints": all_entrypoints[:max_entrypoints],
        "route_anomalies": all_anomalies[:max_route_anomalies],
        "business_logic_anomalies": business_logic_anomalies[:max_bizlogic],
        "offline_hits": all_hits[:max_offline_hits],
        "dependency_cves": all_cves[:max_dependency_cves],
        "defenses": all_defenses[:max_defenses],
        "candidate_paths": all_paths[:max_candidate_paths],
        "matched_knowledge_cards": matched_cards[:max_knowledge_cards],
        "iac_findings": iac_findings[:max_iac_findings],
        "secret_findings": secret_findings[:max_secret_findings],
        "poisoning_alerts": poisoning_alerts[:max_poisoning_alerts],
        "scan_breakdown": scan_breakdown,
        "baseline_project_map": baseline_project_map,
    }

    domain = norm_domain_fn(audit_domain, "security")
    if domain_includes_fn(domain, "security"):
        try:
            from app.services.reachable_sca import analyze_reachable_sca

            sca_result = analyze_reachable_sca(root, online_osv=False)
            sca_findings = sca_result.get("findings") if isinstance(sca_result, dict) else []
            priority_findings = [
                {
                    "cve_id": item.get("cve_id"),
                    "ecosystem": item.get("ecosystem"),
                    "package": item.get("package"),
                    "installed_version": item.get("installed_version"),
                    "fixed_version": item.get("fixed_version"),
                    "severity": item.get("severity"),
                    "reachability": item.get("reachability"),
                    "manifest_path": safe_rel_fn(item.get("manifest_path"), root),
                    "import_sites": list(item.get("import_sites") or ())[:3],
                    "call_sites": list(item.get("call_sites") or ())[:3],
                }
                for item in (sca_findings or ())
                if isinstance(item, dict)
                and item.get("reachability") in {"reachable_confirmed", "imported_only"}
            ][:15]
            result["reachable_sca"] = {
                "summary": dict(sca_result.get("summary") or {})
                if isinstance(sca_result, dict)
                else {},
                "top_reachable_cves": priority_findings,
            }
        except Exception:
            logging.getLogger(_FACADE_MODULE).warning(
                "Non-fatal reachable SCA scan failed during recon_model build",
                exc_info=True,
            )
    if domain_includes_fn(domain, "quality"):
        result["quality_hotspots"] = filter_hotspot_fn(
            run_quality_fn(root, max_files=max_files),
            root,
            target_set,
            exclude_tuple,
        )
    if domain_includes_fn(domain, "performance"):
        result["performance_hotspots"] = filter_hotspot_fn(
            run_perf_fn(root, max_files=max_files),
            root,
            target_set,
            exclude_tuple,
        )
    return result
