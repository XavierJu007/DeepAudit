"""Offline dependency CVE/OSV manifest scanner."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..store import OfflineVulnDbStore
from .common import _MAX_MANIFEST_BYTES, _SKIP_DIRS, _scan_attr, resolve_safe_file
from .manifest_parsers import _MANIFEST_PARSERS
from .versions import _normalize_pkg, is_version_affected


def scan_dependencies_offline(
    project_root: Path,
    *,
    store: OfflineVulnDbStore | None = None,
) -> list[dict[str, Any]]:
    """Parse supported dependency manifests/lockfiles and match offline CVEs/OSV advisories."""
    root = Path(project_root).resolve(strict=True)
    if not root.is_dir():
        return []
    store_cls: type[OfflineVulnDbStore] = _scan_attr("OfflineVulnDbStore", OfflineVulnDbStore)
    active_store = store if store is not None else store_cls()

    normalize_pkg_fn: Callable[[str, str], str] = _scan_attr("_normalize_pkg", _normalize_pkg)
    affected_fn: Callable[[str, list[Any]], bool] = _scan_attr(
        "is_version_affected", is_version_affected
    )
    manifest_parsers: dict[str, Callable[[str], list[tuple[str, str, str]]]] = _scan_attr(
        "_MANIFEST_PARSERS", _MANIFEST_PARSERS
    )
    skip_dirs: frozenset[str] = _scan_attr("_SKIP_DIRS", _SKIP_DIRS)
    max_manifest_bytes: int = _scan_attr("_MAX_MANIFEST_BYTES", _MAX_MANIFEST_BYTES)

    cve_index: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for cve in active_store.all_cves():
        eco = cve.get("ecosystem", "")
        pkg = cve.get("package", "")
        key = (eco.lower(), normalize_pkg_fn(eco, pkg))
        cve_index.setdefault(key, []).append(cve)

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in skip_dirs and not (current / d).is_symlink()
        ]
        for filename in sorted(filenames):
            parser = manifest_parsers.get(filename)
            if parser is None:
                continue
            fpath = current / filename
            rel_posix = fpath.relative_to(root).as_posix()
            target = resolve_safe_file(fpath, root)
            if target is None:
                continue
            try:
                if target.stat().st_size > max_manifest_bytes:
                    continue
                content = target.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for eco, pkg, version in parser(content):
                matches = cve_index.get((eco.lower(), normalize_pkg_fn(eco, pkg)))
                if not matches:
                    continue
                for cve in matches:
                    if not affected_fn(version, cve.get("affected_ranges", [])):
                        continue
                    dedup = (cve["id"], eco, pkg, rel_posix, version)
                    if dedup in seen:
                        continue
                    seen.add(dedup)
                    findings.append(
                        {
                            "id": cve["id"],
                            "ecosystem": eco,
                            "package": pkg,
                            "installed_version": version,
                            "fixed_version": cve.get("fixed_version", ""),
                            "severity": cve["severity"],
                            "cvss": cve.get("cvss"),
                            "cwe_ids": list(cve.get("cwe_ids", [])),
                            "manifest_path": rel_posix,
                            "summary": cve.get("summary", ""),
                            "remediation": cve.get("remediation", ""),
                        }
                    )

    return findings
