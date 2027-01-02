"""Top-level compiled artifact and container layer discovery and orchestration."""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import _aa_attr
from .common import _classify_artifact, _dedupe_findings, _read_regular_bytes
from .constants import (
    _JVM_ARCHIVE_EXTS,
    _SEVERITIES,
    _SKIP_DIRS,
    MAX_ARCHIVE_BYTES,
    MAX_ENTRY_BYTES,
)
from .dockerfile_scanner import _scan_dockerfile
from .jvm_scanner import _scan_jvm_archive, _scan_jvm_class_bytes
from .python_scanner import _scan_pyc_bytes, _scan_wheel_archive
from .wasm_scanner import _scan_wasm_bytes


def audit_compiled_artifacts(repo_root: Path, *, max_artifacts: int = 100) -> dict[str, Any]:
    """Audit compiled artifacts and container layers under ``repo_root``.

    Returns summary statistics, scanned relative artifact paths, and deduplicated findings.
    """
    skip_dirs: frozenset[str] = _aa_attr("_SKIP_DIRS", _SKIP_DIRS)
    jvm_archive_exts: frozenset[str] = _aa_attr("_JVM_ARCHIVE_EXTS", _JVM_ARCHIVE_EXTS)
    max_archive_bytes: int = _aa_attr("MAX_ARCHIVE_BYTES", MAX_ARCHIVE_BYTES)
    max_entry_bytes: int = _aa_attr("MAX_ENTRY_BYTES", MAX_ENTRY_BYTES)
    severities: tuple[str, ...] = _aa_attr("_SEVERITIES", _SEVERITIES)

    classify_artifact: Callable[[Path], str | None] = _aa_attr(
        "_classify_artifact", _classify_artifact
    )
    read_regular_bytes: Callable[[Path, int], bytes | None] = _aa_attr(
        "_read_regular_bytes", _read_regular_bytes
    )
    scan_jvm_archive: Callable[[Path, str], tuple[list[dict[str, Any]], int]] = _aa_attr(
        "_scan_jvm_archive", _scan_jvm_archive
    )
    scan_jvm_class_bytes: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_scan_jvm_class_bytes", _scan_jvm_class_bytes
    )
    scan_wheel_archive: Callable[[Path, str], tuple[list[dict[str, Any]], int]] = _aa_attr(
        "_scan_wheel_archive", _scan_wheel_archive
    )
    scan_pyc_bytes: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_scan_pyc_bytes", _scan_pyc_bytes
    )
    scan_wasm_bytes: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_scan_wasm_bytes", _scan_wasm_bytes
    )
    scan_dockerfile: Callable[..., list[dict[str, Any]]] = _aa_attr(
        "_scan_dockerfile", _scan_dockerfile
    )
    dedupe_findings: Callable[[list[dict[str, Any]]], list[dict[str, Any]]] = _aa_attr(
        "_dedupe_findings", _dedupe_findings
    )

    by_kind: dict[str, int] = {"jvm": 0, "python": 0, "wasm": 0, "dockerfile": 0}
    scanned: list[str] = []
    findings: list[dict[str, Any]] = []
    skipped_safety = 0

    root = Path(repo_root)
    if max_artifacts <= 0 or not root.exists() or not root.is_dir():
        return {
            "summary": {
                "artifacts_scanned": 0,
                "by_kind": by_kind,
                "findings_count": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "skipped_safety": 0,
            },
            "artifacts_scanned": [],
            "findings": [],
        }

    try:
        resolved_root = root.resolve(strict=True)
    except (OSError, ValueError):
        return {
            "summary": {
                "artifacts_scanned": 0,
                "by_kind": by_kind,
                "findings_count": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "skipped_safety": 0,
            },
            "artifacts_scanned": [],
            "findings": [],
        }
    candidates: list[tuple[str, Path, str, int]] = []

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            kind = classify_artifact(fpath)
            if kind is None:
                continue
            try:
                st = os.lstat(fpath)
            except OSError:
                skipped_safety += 1
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                skipped_safety += 1
                continue
            try:
                resolved_file = fpath.resolve(strict=True)
                rel_path = resolved_file.relative_to(resolved_root).as_posix()
            except (OSError, ValueError):
                skipped_safety += 1
                continue
            candidates.append((rel_path, resolved_file, kind, st.st_size))

    candidates.sort(key=lambda item: item[0])

    for rel_path, fpath, kind, file_size in candidates:
        if len(scanned) >= max_artifacts:
            break
        suffix = fpath.suffix.lower()
        size_limit = (
            max_archive_bytes
            if (suffix in jvm_archive_exts or suffix in {".whl", ".wasm"})
            else max_entry_bytes
        )
        if file_size > size_limit:
            skipped_safety += 1
            continue

        artifact_findings: list[dict[str, Any]] = []
        if kind == "jvm" and suffix in jvm_archive_exts:
            artifact_findings, extra_skipped = scan_jvm_archive(fpath, rel_path)
            skipped_safety += extra_skipped
        elif kind == "jvm" and suffix == ".class":
            try:
                raw = read_regular_bytes(fpath, size_limit)
            except OSError:
                skipped_safety += 1
                continue
            if raw is None:
                skipped_safety += 1
                continue
            artifact_findings = scan_jvm_class_bytes(
                raw, artifact_path=rel_path, entry_label=rel_path
            )
        elif kind == "python" and suffix == ".whl":
            artifact_findings, extra_skipped = scan_wheel_archive(fpath, rel_path)
            skipped_safety += extra_skipped
        elif kind == "python" and suffix == ".pyc":
            try:
                raw = read_regular_bytes(fpath, size_limit)
            except OSError:
                skipped_safety += 1
                continue
            if raw is None:
                skipped_safety += 1
                continue
            artifact_findings = scan_pyc_bytes(raw, artifact_path=rel_path, entry_label=rel_path)
        elif kind == "wasm":
            try:
                raw = read_regular_bytes(fpath, size_limit)
            except OSError:
                skipped_safety += 1
                continue
            if raw is None:
                skipped_safety += 1
                continue
            artifact_findings = scan_wasm_bytes(raw, artifact_path=rel_path)
        elif kind == "dockerfile":
            try:
                raw = read_regular_bytes(fpath, size_limit)
            except OSError:
                skipped_safety += 1
                continue
            if raw is None:
                skipped_safety += 1
                continue
            artifact_findings = scan_dockerfile(raw, artifact_path=rel_path)

        scanned.append(rel_path)
        by_kind[kind] += 1
        findings.extend(artifact_findings)

    deduped = dedupe_findings(findings)
    counts = dict.fromkeys(severities, 0)
    for item in deduped:
        sev = item.get("severity", "low")
        if sev in counts:
            counts[sev] += 1

    return {
        "summary": {
            "artifacts_scanned": len(scanned),
            "by_kind": by_kind,
            "findings_count": len(deduped),
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "skipped_safety": skipped_safety,
        },
        "artifacts_scanned": scanned,
        "findings": deduped,
    }
