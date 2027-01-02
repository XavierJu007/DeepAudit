"""Reachability evaluation, optional online OSV querybatch, and main SCA orchestrator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx

# isort: split
from app.services.audit_engine.reachable_sca import _normalize_pkg
from app.services.audit_engine.vuln_db.scanner import is_version_affected
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore

from . import _rss_attr
from .constants_and_models import (
    _OSV_ECOSYSTEM_MAP,
    _OSV_QUERYBATCH_URL,
    _OSV_TIMEOUT_SECONDS,
    _REACHABILITY_RANK,
    _SEVERITY_RANK,
    ReachabilityRule,
    _FileImportRecord,
    _infer_import_names,
    logger,
    parse_affected_spec,
)
from .curated_rules import CURATED_CVE_RULES
from .source_scanner import _scan_source_imports


def _module_matches_import_name(imported: str, target: str, lang: str) -> bool:
    if lang == "python":
        return imported == target or imported.startswith(f"{target}.")
    if lang == "javascript":
        return imported == target or imported.startswith(f"{target}/")
    if lang == "java":
        return imported == target or imported.startswith(f"{target}.")
    if lang == "go":
        return imported == target or imported.startswith(f"{target}/")
    return imported == target


def _evaluate_reachability(
    ecosystem: str,
    import_names: tuple[str, ...],
    vulnerable_symbols: tuple[str, ...],
    file_records: list[_FileImportRecord],
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    match_fn = _rss_attr("_module_matches_import_name", _module_matches_import_name)
    eco = ecosystem.strip().lower()
    expected_lang = {
        "pypi": "python",
        "npm": "javascript",
        "maven": "java",
        "go": "go",
        "golang": "go",
    }.get(eco)

    import_sites: list[dict[str, Any]] = []
    call_sites: list[dict[str, Any]] = []
    seen_imports: set[tuple[str, int]] = set()
    seen_calls: set[tuple[str, int, str]] = set()
    vuln_sym_set = set(vulnerable_symbols)

    for rec in file_records:
        if expected_lang and rec.lang != expected_lang:
            continue
        matched_mods = [
            mod
            for mod, _, _ in rec.imports
            if any(match_fn(mod, name, rec.lang) for name in import_names)
        ]
        if not matched_mods:
            continue
        for mod, line, snippet in rec.imports:
            if any(match_fn(mod, name, rec.lang) for name in import_names):
                key = (rec.file_path, line)
                if key not in seen_imports:
                    seen_imports.add(key)
                    import_sites.append(
                        {"file_path": rec.file_path, "line": line, "snippet": snippet}
                    )
        if not vuln_sym_set:
            continue
        for mod in matched_mods:
            for sym, line, snippet in rec.invoked_symbols.get(mod, ()):
                if sym in vuln_sym_set:
                    ckey = (rec.file_path, line, sym)
                    if ckey not in seen_calls:
                        seen_calls.add(ckey)
                        call_sites.append(
                            {
                                "file_path": rec.file_path,
                                "line": line,
                                "symbol": sym,
                                "snippet": snippet,
                            }
                        )

    if call_sites:
        return "reachable_confirmed", import_sites, call_sites
    if import_sites:
        return "imported_only", import_sites, []
    return "unreachable_dependency", [], []


def _query_online_osv(
    deps: list[tuple[str, str, str, str]],
    *,
    transport: httpx.BaseTransport | None = None,
) -> list[dict[str, Any]]:
    eco_map = _rss_attr("_OSV_ECOSYSTEM_MAP", _OSV_ECOSYSTEM_MAP)
    httpx_mod = _rss_attr("httpx", httpx)
    timeout_seconds = _rss_attr("_OSV_TIMEOUT_SECONDS", _OSV_TIMEOUT_SECONDS)
    osv_url = _rss_attr("_OSV_QUERYBATCH_URL", _OSV_QUERYBATCH_URL)
    active_logger = _rss_attr("logger", logger)

    unique_queries: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for eco, pkg, version, _ in deps:
        osv_eco = eco_map.get(eco.strip().lower())
        if not osv_eco:
            continue
        key = (osv_eco, pkg, version)
        if key not in seen:
            seen.add(key)
            unique_queries.append(key)
    if not unique_queries:
        return []

    payload = {
        "queries": [
            {"version": version, "package": {"name": pkg, "ecosystem": osv_eco}}
            for osv_eco, pkg, version in unique_queries
        ]
    }
    try:
        with httpx_mod.Client(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout_seconds,
            transport=transport,
        ) as client:
            resp = client.post(osv_url, json=payload)
            resp.raise_for_status()
            body = resp.json()
    except (httpx.HTTPError, ValueError, OSError) as exc:
        active_logger.warning(
            "Online OSV querybatch failed; falling back to offline results: %s", exc
        )
        return []

    results = body.get("results") if isinstance(body, dict) else None
    if not isinstance(results, list):
        return []

    hits: list[dict[str, Any]] = []
    for (osv_eco, pkg, version), entry in zip(unique_queries, results, strict=False):
        if not isinstance(entry, dict):
            continue
        vulns = entry.get("vulns")
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict) or not vuln.get("id"):
                continue
            hits.append(
                {
                    "cve_id": str(vuln["id"]),
                    "ecosystem": osv_eco,
                    "package": pkg,
                    "installed_version": version,
                    "fixed_version": "",
                    "severity": str(vuln.get("severity") or "medium").lower()
                    if isinstance(vuln.get("severity"), str)
                    else "medium",
                    "summary": str(vuln.get("summary") or f"OSV advisory {vuln['id']}")[:500],
                    "source": "osv_online",
                }
            )
    return hits


def analyze_reachable_sca(
    project_root: Path,
    *,
    online_osv: bool = False,
    store: OfflineVulnDbStore | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Run offline-first dependency vulnerability matching and source reachability analysis."""
    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        return {
            "summary": {
                "total_dependencies": 0,
                "total_vulnerabilities": 0,
                "reachable_confirmed": 0,
                "imported_only": 0,
                "unreachable_dependency": 0,
                "noise_reduction_pct": 0.0,
                "source_files_scanned": 0,
            },
            "findings": [],
        }

    # Lazy import avoids circular dependency with sbom_service.py.
    from app.services.sbom_service import _collect_dependencies

    scan_imports_fn = _rss_attr("_scan_source_imports", _scan_source_imports)
    norm_pkg_fn = _rss_attr("_normalize_pkg", _normalize_pkg)
    store_cls = _rss_attr("OfflineVulnDbStore", OfflineVulnDbStore)
    curated_rules = _rss_attr("CURATED_CVE_RULES", CURATED_CVE_RULES)
    eval_reachability_fn = _rss_attr("_evaluate_reachability", _evaluate_reachability)
    sev_rank = _rss_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    is_affected_fn = _rss_attr("is_version_affected", is_version_affected)
    parse_spec_fn = _rss_attr("parse_affected_spec", parse_affected_spec)
    infer_names_fn = _rss_attr("_infer_import_names", _infer_import_names)
    query_osv_fn = _rss_attr("_query_online_osv", _query_online_osv)
    reach_rank = _rss_attr("_REACHABILITY_RANK", _REACHABILITY_RANK)

    deps = _collect_dependencies(root)
    unique_dep_keys = {(eco.lower(), str(norm_pkg_fn(eco, pkg)), ver) for eco, pkg, ver, _ in deps}
    scan_result: tuple[list[_FileImportRecord], int] = scan_imports_fn(root)
    file_records, source_files_scanned = scan_result

    active_store = store if store is not None else store_cls()

    curated_by_pkg: dict[tuple[str, str], list[ReachabilityRule]] = {}
    curated_by_id: dict[tuple[str, str, str], ReachabilityRule] = {}
    for rule in curated_rules:
        pkg_key = (rule.ecosystem.lower(), str(norm_pkg_fn(rule.ecosystem, rule.package)))
        curated_by_pkg.setdefault(pkg_key, []).append(rule)
        curated_by_id[(rule.cve_id.upper(), pkg_key[0], pkg_key[1])] = rule

    store_by_pkg: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for cve in active_store.all_cves():
        eco = str(cve.get("ecosystem") or "")
        pkg = str(cve.get("package") or "")
        store_by_pkg.setdefault((eco.lower(), str(norm_pkg_fn(eco, pkg))), []).append(cve)

    manifest_map: dict[tuple[str, str, str], str] = {}
    findings_by_key: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    def add_finding(
        *,
        cve_id: str,
        ecosystem: str,
        package: str,
        installed_version: str,
        fixed_version: str,
        severity: str,
        summary: str,
        manifest_path: str,
        source: str,
        import_names: tuple[str, ...],
        vulnerable_symbols: tuple[str, ...],
    ) -> None:
        dedup_key = (
            cve_id.upper(),
            ecosystem.lower(),
            str(norm_pkg_fn(ecosystem, package)),
            installed_version,
        )
        if dedup_key in findings_by_key:
            return
        eval_result: tuple[str, list[dict[str, Any]], list[dict[str, Any]]] = eval_reachability_fn(
            ecosystem, import_names, vulnerable_symbols, file_records
        )
        reachability, import_sites, call_sites = eval_result
        norm_sev = severity.strip().lower() if severity else "medium"
        if norm_sev not in sev_rank:
            norm_sev = "medium"
        findings_by_key[dedup_key] = {
            "cve_id": cve_id,
            "ecosystem": ecosystem,
            "package": package,
            "installed_version": installed_version,
            "fixed_version": fixed_version,
            "severity": norm_sev,
            "summary": summary,
            "manifest_path": manifest_path,
            "source": source,
            "reachability": reachability,
            "import_sites": import_sites,
            "call_sites": call_sites,
            "vulnerable_symbols": list(vulnerable_symbols),
        }

    for eco, pkg, version, manifest_rel in deps:
        pkg_key = (eco.lower(), str(norm_pkg_fn(eco, pkg)))
        manifest_map.setdefault((pkg_key[0], pkg_key[1], version), manifest_rel)

        # 1. Curated high-impact CVE rules with explicit vulnerable symbols
        for rule in curated_by_pkg.get(pkg_key, ()):
            if is_affected_fn(version, parse_spec_fn(rule.affected_spec)):
                add_finding(
                    cve_id=rule.cve_id,
                    ecosystem=eco,
                    package=pkg,
                    installed_version=version,
                    fixed_version=rule.fixed_version,
                    severity=rule.severity,
                    summary=rule.summary,
                    manifest_path=manifest_rel,
                    source="curated",
                    import_names=rule.import_names,
                    vulnerable_symbols=rule.vulnerable_symbols,
                )

        # 2. OfflineVulnDbStore advisories (inherit symbols when matching curated CVE)
        for cve in store_by_pkg.get(pkg_key, ()):
            if not is_affected_fn(version, cve.get("affected_ranges", [])):
                continue
            vid = str(cve["id"])
            curated = curated_by_id.get((vid.upper(), pkg_key[0], pkg_key[1]))
            import_names: tuple[str, ...] = (
                curated.import_names if curated is not None else infer_names_fn(eco, pkg)
            )
            symbols = curated.vulnerable_symbols if curated is not None else ()
            add_finding(
                cve_id=vid,
                ecosystem=eco,
                package=pkg,
                installed_version=version,
                fixed_version=str(cve.get("fixed_version") or ""),
                severity=str(cve.get("severity") or "medium"),
                summary=str(cve.get("summary") or ""),
                manifest_path=manifest_rel,
                source="curated" if curated is not None else "offline_db",
                import_names=import_names,
                vulnerable_symbols=symbols,
            )

    # 3. Optional online OSV querybatch (disabled by default)
    if online_osv and deps:
        for hit in query_osv_fn(deps, transport=transport):
            eco = hit["ecosystem"]
            pkg = hit["package"]
            ver = hit["installed_version"]
            pkg_key = (eco.lower(), str(norm_pkg_fn(eco, pkg)))
            curated = curated_by_id.get((hit["cve_id"].upper(), pkg_key[0], pkg_key[1]))
            hit_import_names: tuple[str, ...] = (
                curated.import_names if curated is not None else infer_names_fn(eco, pkg)
            )
            add_finding(
                cve_id=hit["cve_id"],
                ecosystem=eco,
                package=pkg,
                installed_version=ver,
                fixed_version=hit["fixed_version"],
                severity=hit["severity"],
                summary=hit["summary"],
                manifest_path=manifest_map.get((pkg_key[0], pkg_key[1], ver), ""),
                source="osv_online",
                import_names=hit_import_names,
                vulnerable_symbols=curated.vulnerable_symbols if curated is not None else (),
            )

    findings = sorted(
        findings_by_key.values(),
        key=lambda f: (
            reach_rank.get(f["reachability"], 9),
            sev_rank.get(f["severity"], 9),
            f["cve_id"],
            f["package"],
        ),
    )

    total_vulns = len(findings)
    reachable_confirmed = sum(1 for f in findings if f["reachability"] == "reachable_confirmed")
    imported_only = sum(1 for f in findings if f["reachability"] == "imported_only")
    unreachable = sum(1 for f in findings if f["reachability"] == "unreachable_dependency")
    noise_reduction_pct = round((unreachable / total_vulns) * 100.0, 1) if total_vulns else 0.0

    return {
        "summary": {
            "total_dependencies": len(unique_dep_keys),
            "total_vulnerabilities": total_vulns,
            "reachable_confirmed": reachable_confirmed,
            "imported_only": imported_only,
            "unreachable_dependency": unreachable,
            "noise_reduction_pct": noise_reduction_pct,
            "source_files_scanned": source_files_scanned,
        },
        "findings": findings,
    }
