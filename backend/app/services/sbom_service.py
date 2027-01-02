"""Deterministic CycloneDX 1.5 JSON SBOM + VEX generator."""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.services.audit_engine.reachable_sca import _is_test_path
from app.services.audit_engine.vuln_db.scanner import (
    _MANIFEST_PARSERS,
    _MAX_MANIFEST_BYTES,
    _SKIP_DIRS,
    _normalize_pkg,
    _normalize_pypi,
    is_version_affected,
)
from app.services.audit_engine.vuln_db.store import OfflineVulnDbStore

_SBOM_NAMESPACE = uuid.UUID("a3f7f0e2-5d41-4c9a-9f6b-1e8d7b2c4a10")
_SAFE_NAME_RE = re.compile(r"[^a-z0-9_-]+")
_CWE_NUM_RE = re.compile(r"(\d+)")
_MAX_SOURCE_SCAN_BYTES = 1_048_576
_REACHABLE_SCA_EXT_TO_ECOSYSTEMS: dict[str, tuple[str, ...]] = {
    ".py": ("pypi",),
    ".js": ("npm",),
    ".jsx": ("npm",),
    ".mjs": ("npm",),
    ".cjs": ("npm",),
    ".ts": ("npm",),
    ".tsx": ("npm",),
    ".mts": ("npm",),
    ".cts": ("npm",),
    ".java": ("maven",),
    ".go": ("go", "golang"),
}
_REACHABLE_SCA_SUPPORTED_ECOSYSTEMS: frozenset[str] = frozenset(
    {"pypi", "npm", "maven", "go", "golang"}
)
_UNSUPPORTED_JVM_EXTS: frozenset[str] = frozenset({".kt", ".kts", ".scala", ".groovy"})
_ECOSYSTEM_TO_PURL: dict[str, str] = {
    "pypi": "pypi",
    "npm": "npm",
    "go": "golang",
    "golang": "golang",
    "maven": "maven",
    "crates.io": "cargo",
    "cargo": "cargo",
    "packagist": "composer",
    "rubygems": "gem",
    "nuget": "nuget",
}


def safe_sbom_filename(project_name: str | None) -> str:
    """Return a filesystem- and header-safe lowercase slug for SBOM downloads."""
    cleaned = _SAFE_NAME_RE.sub("-", (project_name or "").strip().lower()).strip("-_")
    return (cleaned or "project")[:64]


def _build_purl_and_parts(
    ecosystem: str, package: str, version: str
) -> tuple[str, str | None, str]:
    """Return (purl, group, name) following the Package URL specification."""
    eco_key = ecosystem.strip().lower()
    purl_type = _ECOSYSTEM_TO_PURL.get(eco_key, "generic")
    ver_q = quote(version.strip(), safe="+-._")
    pkg = package.strip()

    if purl_type == "pypi":
        norm = _normalize_pypi(pkg)
        return f"pkg:pypi/{quote(norm, safe='-_.')}@{ver_q}", None, norm

    if purl_type == "npm":
        if pkg.startswith("@") and "/" in pkg:
            scope, name = pkg.split("/", 1)
            return (
                f"pkg:npm/%40{quote(scope[1:], safe='-_.')}/{quote(name, safe='-_.')}@{ver_q}",
                scope,
                name,
            )
        return f"pkg:npm/{quote(pkg, safe='-_.')}@{ver_q}", None, pkg

    if purl_type == "maven":
        if ":" in pkg:
            group_id, artifact_id = pkg.split(":", 1)
            return (
                f"pkg:maven/{quote(group_id, safe='-_.')}/{quote(artifact_id, safe='-_.')}@{ver_q}",
                group_id,
                artifact_id,
            )
        return f"pkg:maven/{quote(pkg, safe='-_.')}@{ver_q}", None, pkg

    if purl_type == "golang":
        return f"pkg:golang/{quote(pkg, safe='/-_.')}@{ver_q}", None, pkg

    if purl_type == "cargo":
        return f"pkg:cargo/{quote(pkg, safe='-_.')}@{ver_q}", None, pkg

    if purl_type == "composer":
        lowered = pkg.lower()
        if "/" in lowered:
            vendor, name = lowered.split("/", 1)
            return (
                f"pkg:composer/{quote(vendor, safe='-_.')}/{quote(name, safe='-_.')}@{ver_q}",
                vendor,
                name,
            )
        return f"pkg:composer/{quote(lowered, safe='-_.')}@{ver_q}", None, lowered

    return f"pkg:{purl_type}/{quote(pkg, safe='/-_.')}@{ver_q}", None, pkg


def _parse_cwe_numbers(cwe_ids: list[str] | tuple[str, ...]) -> list[int]:
    numbers: set[int] = set()
    for raw in cwe_ids:
        match = _CWE_NUM_RE.search(str(raw))
        if match:
            numbers.add(int(match.group(1)))
    return sorted(numbers)


def build_empty_cyclonedx_sbom(project_name: str) -> dict[str, Any]:
    """Return a deterministic empty CycloneDX 1.5 SBOM document."""
    slug = safe_sbom_filename(project_name)
    display_name = (project_name or slug).strip() or slug
    serial_seed = hashlib.sha256(f"cyclonedx-1.5:{display_name}:empty".encode()).hexdigest()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(_SBOM_NAMESPACE, serial_seed)}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{"type": "application", "name": "ShadowLens", "version": "1.0"}]
            },
            "component": {
                "type": "application",
                "bom-ref": f"project:{slug}",
                "name": display_name,
            },
        },
        "components": [],
        "vulnerabilities": [],
    }


def _collect_dependencies(root: Path) -> list[tuple[str, str, str, str]]:
    """Collect (ecosystem, package, version, manifest_rel_posix) using vuln_db parsers."""
    collected: list[tuple[str, str, str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for filename in sorted(filenames):
            parser = _MANIFEST_PARSERS.get(filename)
            if parser is None:
                continue
            fpath = current / filename
            rel_posix = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                try:
                    target = fpath.resolve(strict=True)
                except OSError:
                    continue
                if not target.is_relative_to(root) or not target.is_file():
                    continue
            elif fpath.is_file():
                target = fpath
            else:
                continue
            try:
                if target.stat().st_size > _MAX_MANIFEST_BYTES:
                    continue
                content = target.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for eco, pkg, version in parser(content):
                collected.append((eco, pkg, version, rel_posix))
    return collected


def _detect_scanned_ecosystems(root: Path) -> set[str]:
    """Return ecosystems with at least one scannable production source file under *root*."""
    scanned: set[str] = set()
    has_unsupported_jvm = False
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel_posix = fpath.relative_to(root).as_posix()
            if _is_test_path(rel_posix):
                continue
            ext = fpath.suffix.lower()
            if ext in _UNSUPPORTED_JVM_EXTS:
                has_unsupported_jvm = True
                continue
            ecos = _REACHABLE_SCA_EXT_TO_ECOSYSTEMS.get(ext)
            if not ecos:
                continue
            try:
                if fpath.stat().st_size > _MAX_SOURCE_SCAN_BYTES:
                    continue
            except OSError:
                continue
            scanned.update(ecos)
    if has_unsupported_jvm:
        scanned.discard("maven")
    return scanned


def generate_cyclonedx_sbom(
    project_root: Path,
    project_name: str,
    *,
    store: OfflineVulnDbStore | None = None,
    include_reachability: bool = True,
) -> dict[str, Any]:
    """Generate a deterministic CycloneDX 1.5 JSON SBOM with embedded VEX vulnerabilities."""
    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        return build_empty_cyclonedx_sbom(project_name)

    active_store = store if store is not None else OfflineVulnDbStore()
    reachability_by_id: dict[str, tuple[str, int, int]] = {}
    source_files_scanned = 0
    scanned_ecosystems: set[str] = set()
    if include_reachability:
        from app.services.reachable_sca import analyze_reachable_sca

        sca_result = analyze_reachable_sca(root, online_osv=False, store=active_store)
        source_files_scanned = int(sca_result["summary"].get("source_files_scanned") or 0)
        if source_files_scanned > 0:
            scanned_ecosystems = _detect_scanned_ecosystems(root)
        rank = {"reachable_confirmed": 0, "imported_only": 1, "unreachable_dependency": 2}
        for hit in sca_result.get("findings", ()):
            vid_key = str(hit["cve_id"]).upper()
            status = str(hit["reachability"])
            calls = len(hit.get("call_sites") or ())
            imports = len(hit.get("import_sites") or ())
            prev = reachability_by_id.get(vid_key)
            if prev is None or rank.get(status, 9) < rank.get(prev[0], 9):
                reachability_by_id[vid_key] = (status, calls, imports)
            elif rank.get(status, 9) == rank.get(prev[0], 9):
                reachability_by_id[vid_key] = (prev[0], max(prev[1], calls), max(prev[2], imports))
    cve_index: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for cve in active_store.all_cves():
        eco = str(cve.get("ecosystem") or "")
        pkg = str(cve.get("package") or "")
        cve_index.setdefault((eco.lower(), _normalize_pkg(eco, pkg)), []).append(cve)

    comp_map: dict[str, dict[str, Any]] = {}
    comp_manifests: dict[str, set[str]] = {}
    vuln_map: dict[str, dict[str, Any]] = {}
    vuln_affects: dict[str, dict[str, str]] = {}
    vuln_manifests: dict[str, set[str]] = {}
    vuln_ecosystems: dict[str, set[str]] = {}

    for eco, pkg, version, manifest_rel in _collect_dependencies(root):
        purl, group, comp_name = _build_purl_and_parts(eco, pkg, version)
        if purl not in comp_map:
            component: dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "name": comp_name,
                "version": version,
                "purl": purl,
            }
            if group:
                component["group"] = group
            comp_map[purl] = component
            comp_manifests[purl] = set()
        comp_manifests[purl].add(manifest_rel)

        for cve in cve_index.get((eco.lower(), _normalize_pkg(eco, pkg)), ()):
            if not is_version_affected(version, cve.get("affected_ranges", [])):
                continue
            vid = str(cve["id"])
            if vid not in vuln_map:
                rating: dict[str, Any] = {"severity": str(cve.get("severity") or "medium")}
                if cve.get("cvss") is not None:
                    rating["score"] = cve["cvss"]
                entry: dict[str, Any] = {
                    "id": vid,
                    "source": {"name": "ShadowLens Offline VulnDB"},
                    "ratings": [rating],
                }
                cwes = _parse_cwe_numbers(cve.get("cwe_ids") or ())
                if cwes:
                    entry["cwes"] = cwes
                summary = str(cve.get("summary") or "").strip()
                if summary:
                    entry["description"] = summary
                fixed_version = str(cve.get("fixed_version") or "").strip()
                remediation = str(cve.get("remediation") or "").strip()
                if remediation:
                    entry["recommendation"] = remediation
                elif fixed_version:
                    entry["recommendation"] = f"Upgrade {pkg} to {fixed_version} or later."
                aliases = sorted(
                    {str(a).strip() for a in (cve.get("aliases") or ()) if str(a).strip()}
                )
                if aliases:
                    entry["properties"] = [
                        {"name": "shadowlens:aliases", "value": ",".join(aliases)}
                    ]
                vuln_map[vid] = entry
                vuln_affects[vid] = {}
                vuln_manifests[vid] = set()
                vuln_ecosystems[vid] = set()
                vuln_map[vid]["_fixed_version"] = fixed_version
            vuln_affects[vid][purl] = version
            vuln_manifests[vid].add(manifest_rel)
            vuln_ecosystems[vid].add(eco.strip().lower())

    components: list[dict[str, Any]] = []
    for purl in sorted(comp_map):
        comp = comp_map[purl]
        eco_val = purl.split(":", 2)[1].split("/", 1)[0]
        comp["properties"] = [
            {"name": "shadowlens:purl_type", "value": eco_val},
            {
                "name": "shadowlens:manifest_paths",
                "value": ",".join(sorted(comp_manifests[purl])),
            },
        ]
        components.append(comp)

    vulnerabilities: list[dict[str, Any]] = []
    for vid in sorted(vuln_map):
        entry = vuln_map[vid]
        fixed_version = entry.pop("_fixed_version", "")
        affects = [
            {"ref": ref, "versions": [{"version": ver, "status": "affected"}]}
            for ref, ver in sorted(vuln_affects[vid].items())
        ]
        entry["affects"] = affects
        manifests_text = ", ".join(sorted(vuln_manifests[vid]))
        detail = f"Matched pinned version in manifest ({manifests_text})."
        if fixed_version:
            detail += f" Fixed in {fixed_version}."
        analysis: dict[str, Any] = {"state": "in_triage", "detail": detail}
        if include_reachability:
            reach_hit = reachability_by_id.get(vid.upper())
            affected_ecos = vuln_ecosystems.get(vid) or set()
            ecos_supported = bool(affected_ecos) and affected_ecos.issubset(
                _REACHABLE_SCA_SUPPORTED_ECOSYSTEMS
            )
            ecos_scanned = ecos_supported and affected_ecos.issubset(scanned_ecosystems)
            props = list(entry.get("properties") or ())
            if reach_hit is not None and reach_hit[0] == "reachable_confirmed":
                reach_status, call_count, _import_count = reach_hit
                props.append({"name": "shadowlens:reachability", "value": reach_status})
                props.append({"name": "shadowlens:call_sites_count", "value": str(call_count)})
                analysis["state"] = "exploitable"
                analysis["detail"] = (
                    f"{detail} Reachability confirmed ({call_count} call site(s))."
                )
            elif reach_hit is not None and reach_hit[0] == "imported_only":
                reach_status, call_count, import_count = reach_hit
                props.append({"name": "shadowlens:reachability", "value": reach_status})
                props.append({"name": "shadowlens:call_sites_count", "value": str(call_count)})
                analysis["state"] = "in_triage"
                analysis["detail"] = (
                    f"{detail} Package imported ({import_count} site(s)), no vulnerable symbol call matched."
                )
            elif (
                reach_hit is not None
                and reach_hit[0] == "unreachable_dependency"
                and source_files_scanned > 0
                and ecos_scanned
            ):
                reach_status, call_count, _import_count = reach_hit
                props.append({"name": "shadowlens:reachability", "value": reach_status})
                props.append({"name": "shadowlens:call_sites_count", "value": str(call_count)})
                analysis["state"] = "not_affected"
                analysis["justification"] = "code_not_reachable"
                analysis["detail"] = f"{detail} Dependency not imported in production source."
            elif not ecos_supported:
                props.append(
                    {"name": "shadowlens:reachability", "value": "reachability_unsupported"}
                )
                props.append({"name": "shadowlens:call_sites_count", "value": "0"})
                eco_list = ", ".join(sorted(affected_ecos)) or "unknown"
                analysis["detail"] = (
                    f"{detail} Reachability analysis is not supported for ecosystem(s): {eco_list}."
                )
            else:
                props.append({"name": "shadowlens:reachability", "value": "unknown"})
                props.append({"name": "shadowlens:call_sites_count", "value": "0"})
                if source_files_scanned == 0 or not ecos_scanned:
                    analysis["detail"] = (
                        f"{detail} No source files available for reachability check."
                    )
                else:
                    analysis["detail"] = (
                        f"{detail} Reachability analysis did not evaluate this advisory."
                    )
            entry["properties"] = props
        entry["analysis"] = analysis
        vulnerabilities.append(entry)

    slug = safe_sbom_filename(project_name)
    display_name = (project_name or slug).strip() or slug
    digest_input = "|".join(
        [
            "cyclonedx-1.5",
            display_name,
            *(f"{c['purl']}" for c in components),
            *(f"v:{v['id']}:{','.join(a['ref'] for a in v['affects'])}" for v in vulnerabilities),
        ]
    )
    serial_seed = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(_SBOM_NAMESPACE, serial_seed)}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{"type": "application", "name": "ShadowLens", "version": "1.0"}]
            },
            "component": {
                "type": "application",
                "bom-ref": f"project:{slug}",
                "name": display_name,
            },
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }
