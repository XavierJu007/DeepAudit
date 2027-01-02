"""Incremental diff auditing, slice reuse partitioning, and regression snapshot persistence."""

from __future__ import annotations

import json
import logging
import posixpath
import re
import shutil
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.finding_diff import compute_finding_fingerprint, get_field, normalize_severity

logger = logging.getLogger(__name__)

_CLOSED_STATES: frozenset[str] = frozenset(
    {"false_positive", "rejected_fp", "fixed", "resolved", "closed"}
)
_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:/")


def _norm_rel_path(raw: Any) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    if "\x00" in text or not text:
        return ""
    if text.startswith("/workspace/"):
        text = text[len("/workspace/") :]
    if text.startswith("/") or _WINDOWS_DRIVE_RE.match(text):
        return ""
    norm = posixpath.normpath(text)
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm in {".", ".."} or norm.startswith("../") or "/../" in f"/{norm}/":
        return ""
    return norm


def compute_changed_files_from_trees(
    base_hashes: Mapping[str, str],
    target_hashes: Mapping[str, str],
) -> list[str]:
    """Return sorted relative paths added, modified, or removed between two hash maps."""
    norm_base = {rel: str(val) for key, val in base_hashes.items() if (rel := _norm_rel_path(key))}
    norm_target = {
        rel: str(val) for key, val in target_hashes.items() if (rel := _norm_rel_path(key))
    }
    changed = {
        path
        for path in set(norm_base) | set(norm_target)
        if norm_base.get(path) != norm_target.get(path)
    }
    return sorted(changed)


def compute_changed_files_from_git(
    repo_root: str | Path,
    base_ref: str,
    target_ref: str = "HEAD",
    *,
    timeout_s: float = 15.0,
) -> list[str]:
    """Return sorted relative changed paths between two git revisions."""
    base = str(base_ref or "").strip()
    target = str(target_ref or "HEAD").strip()
    if not base or base.startswith("-") or target.startswith("-"):
        raise ValueError("Git refs must be non-empty and must not start with '-'")
    root = Path(repo_root)
    if not (root / ".git").exists():
        return []
    git_bin = shutil.which("git")
    if git_bin is None:
        logger.debug("Git executable not found in PATH for diff %s..%s", base, target)
        return []
    try:
        proc = subprocess.run(
            [git_bin, "-C", str(root), "diff", "--name-only", f"{base}..{target}", "--"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Git diff failed for %s (%s..%s): %s", root, base, target, exc)
        return []
    if proc.returncode != 0:
        logger.debug(
            "Git diff exited %s for %s..%s: %s",
            proc.returncode,
            base,
            target,
            (proc.stderr or "").strip()[:200],
        )
        return []
    return sorted({rel for line in proc.stdout.splitlines() if (rel := _norm_rel_path(line))})


def _slice_id(slice_obj: Any) -> str:
    return str(get_field(slice_obj, "slice_id", "") or "").strip()


def _slice_target_files(slice_obj: Any) -> list[str]:
    raw_files = get_field(slice_obj, "target_files", ()) or ()
    return [rel for raw in raw_files if (rel := _norm_rel_path(raw))]


def partition_incremental_slices(
    slices: Sequence[Any],
    impacted_files: Iterable[str],
    baseline_findings_by_slice: Mapping[str, Sequence[object]] | None = None,
) -> tuple[list[Any], list[Any], list[dict[str, Any]]]:
    """Split slices into impacted (must re-audit) vs reusable (untouched) with inherited findings."""
    impacted_set = {rel for raw in impacted_files if (rel := _norm_rel_path(raw))}
    impacted_slices: list[Any] = []
    reusable_slices: list[Any] = []
    inherited_findings: list[dict[str, Any]] = []

    for slice_obj in slices:
        sid = _slice_id(slice_obj)
        targets = _slice_target_files(slice_obj)
        # Slices without target files or without a recorded baseline entry fail safe to re-audit.
        if not targets or any(path in impacted_set for path in targets):
            impacted_slices.append(slice_obj)
            continue
        if baseline_findings_by_slice is not None and sid not in baseline_findings_by_slice:
            impacted_slices.append(slice_obj)
            continue

        reusable_slices.append(slice_obj)
        if baseline_findings_by_slice is not None:
            for item in baseline_findings_by_slice.get(sid) or ():
                if not isinstance(item, Mapping):
                    continue
                cloned = dict(item)
                if sid and not cloned.get("slice_id"):
                    cloned["slice_id"] = sid
                cloned["inherited_from_slice_id"] = sid
                inherited_findings.append(cloned)

    return impacted_slices, reusable_slices, inherited_findings


def _is_closed_finding(item: Any) -> bool:
    for field in ("critic_verdict", "status", "verification_status"):
        if str(get_field(item, field, "") or "").strip().lower() in _CLOSED_STATES:
            return True
    return False


def _has_verified_patch(item: Any) -> bool:
    explicit = get_field(item, "has_verified_patch", None)
    if explicit is not None:
        return bool(explicit)
    if str(get_field(item, "patch_status", "") or "").strip().lower() == "patch_verified":
        return True
    for container_name in ("finding_metadata", "verification_artifact"):
        container = get_field(item, container_name, None)
        if not isinstance(container, Mapping):
            continue
        if str(container.get("patch_status") or "").strip().lower() == "patch_verified":
            return True
        nested = container.get("patch_verification")
        if (
            isinstance(nested, Mapping)
            and str(nested.get("patch_status") or "").strip().lower() == "patch_verified"
        ):
            return True
    return False


def _inherited_from_task_id(item: Any) -> str | None:
    direct = get_field(item, "inherited_from_task_id", None)
    if direct:
        return str(direct)
    for container_name in ("finding_metadata", "verification_artifact"):
        container = get_field(item, container_name, None)
        if isinstance(container, Mapping) and container.get("inherited_from_task_id"):
            return str(container["inherited_from_task_id"])
    return None


def _serialize_regression_item(item: Any) -> dict[str, Any]:
    raw_fp = str(get_field(item, "fingerprint", "") or "").strip()
    fingerprint = raw_fp or compute_finding_fingerprint(item)
    raw_id = get_field(item, "id", None) or get_field(item, "finding_id", None)
    raw_line = get_field(item, "line_start", None)
    try:
        line_start = int(raw_line) if raw_line is not None else None
    except (TypeError, ValueError):
        line_start = None
    return {
        "fingerprint": fingerprint,
        "id": str(raw_id) if raw_id is not None else None,
        "title": str(
            get_field(item, "title", "") or get_field(item, "vulnerability_type", "") or ""
        ),
        "vulnerability_type": (
            str(get_field(item, "vulnerability_type", "") or get_field(item, "category", ""))
            or None
        ),
        "severity": normalize_severity(get_field(item, "severity", None)),
        "cwe_id": str(get_field(item, "cwe_id", "")).strip() or None
        if get_field(item, "cwe_id", None)
        else None,
        "file_path": _norm_rel_path(get_field(item, "file_path", "")),
        "line_start": line_start,
        "verification_tier": str(get_field(item, "verification_tier", "") or "unverified"),
        "status": str(get_field(item, "status", "")) if get_field(item, "status", None) else None,
        "has_verified_patch": _has_verified_patch(item),
        "inherited_from_task_id": _inherited_from_task_id(item),
    }


def _index_by_fingerprint(
    findings: Sequence[Any],
) -> dict[str, tuple[dict[str, Any], bool]]:
    indexed: dict[str, tuple[dict[str, Any], bool]] = {}
    for raw in findings:
        entry = _serialize_regression_item(raw)
        closed = _is_closed_finding(raw)
        fp = entry["fingerprint"]
        prev = indexed.get(fp)
        if prev is None:
            indexed[fp] = (entry, closed)
            continue
        prev_entry, prev_closed = prev
        if (prev_closed and not closed) or (
            prev_closed == closed
            and _SEVERITY_RANK.get(entry["severity"], 0)
            > _SEVERITY_RANK.get(prev_entry["severity"], 0)
        ):
            indexed[fp] = (entry, closed)
    return indexed


def compare_task_findings_regression(
    base_findings: Sequence[Any],
    target_findings: Sequence[Any],
    *,
    project_id: str = "",
    base_task_id: str = "",
    target_task_id: str = "",
    impact_cone: Mapping[str, Any] | None = None,
    prior_fixed_fingerprints: Iterable[str] | None = None,
    reused_slices: int = 0,
    impacted_slices: int = 0,
) -> dict[str, Any]:
    """Compare baseline and target findings and classify new/fixed/persisted/reopened."""
    base_map = _index_by_fingerprint(base_findings)
    target_map = _index_by_fingerprint(target_findings)
    prior_fixed = {str(fp).strip() for fp in (prior_fixed_fingerprints or ()) if str(fp).strip()}

    cone_files: set[str] | None = None
    if isinstance(impact_cone, Mapping):
        cone_files = {
            rel
            for field in ("impacted_files", "changed_files")
            for raw in (impact_cone.get(field) or ())
            if (rel := _norm_rel_path(raw))
        }

    new_items: list[dict[str, Any]] = []
    fixed_items: list[dict[str, Any]] = []
    persisted_items: list[dict[str, Any]] = []
    reopened_items: list[dict[str, Any]] = []

    for fp, (cur, cur_closed) in target_map.items():
        base_pair = base_map.get(fp)
        if base_pair is None:
            if cur_closed:
                continue
            if fp in prior_fixed:
                reopened_items.append(cur)
            else:
                new_items.append(cur)
            continue
        _base, base_closed = base_pair
        if not base_closed and cur_closed:
            fixed_items.append(cur)
        elif base_closed and not cur_closed:
            reopened_items.append(cur)
        elif not base_closed and not cur_closed:
            persisted_items.append(cur)

    for fp, (base, base_closed) in base_map.items():
        if fp not in target_map and not base_closed:
            fixed_items.append(base)

    def _sort_key(item: dict[str, Any]) -> tuple[int, int, str, int, str]:
        in_cone = 0 if (cone_files is None or item["file_path"] in cone_files) else 1
        return (
            in_cone,
            -_SEVERITY_RANK.get(item["severity"], 0),
            item["file_path"],
            item["line_start"] or 0,
            item["fingerprint"],
        )

    new_items.sort(key=_sort_key)
    fixed_items.sort(key=_sort_key)
    persisted_items.sort(key=_sort_key)
    reopened_items.sort(key=_sort_key)

    by_severity: dict[str, int] = dict.fromkeys(_SEVERITIES, 0)
    by_cwe: dict[str, int] = {}
    verified_patch_fps: set[str] = set()
    for item in (*new_items, *persisted_items, *reopened_items):
        sev = item["severity"] if item["severity"] in by_severity else "info"
        by_severity[sev] += 1
        if item["cwe_id"]:
            cwe = item["cwe_id"].upper()
            by_cwe[cwe] = by_cwe.get(cwe, 0) + 1
        if item["has_verified_patch"]:
            verified_patch_fps.add(item["fingerprint"])
    for item in fixed_items:
        if item["has_verified_patch"]:
            verified_patch_fps.add(item["fingerprint"])

    return {
        "project_id": str(project_id),
        "base_task_id": str(base_task_id),
        "target_task_id": str(target_task_id),
        "snapshot_id": None,
        "summary": {
            "new_count": len(new_items),
            "fixed_count": len(fixed_items),
            "persisted_count": len(persisted_items),
            "reopened_count": len(reopened_items),
            "verified_patch_count": len(verified_patch_fps),
            "reused_slices": max(0, int(reused_slices or 0)),
            "impacted_slices": max(0, int(impacted_slices or 0)),
            "by_severity": by_severity,
            "by_cwe": dict(sorted(by_cwe.items())),
        },
        "new": new_items,
        "fixed": fixed_items,
        "persisted": persisted_items,
        "reopened": reopened_items,
    }


async def persist_regression_snapshot(
    db: Any,
    *,
    project_id: str,
    base_task_id: str,
    target_task_id: str,
    diff_result: Mapping[str, Any],
) -> Any:
    """Persist an AuditRegressionSnapshot row via AsyncSession and return the created ORM row."""
    from app.models.v31_intelligence import AuditRegressionSnapshot

    summary = dict(diff_result.get("summary") or {})
    payload = {
        "new": list(diff_result.get("new") or ()),
        "fixed": list(diff_result.get("fixed") or ()),
        "persisted": list(diff_result.get("persisted") or ()),
        "reopened": list(diff_result.get("reopened") or ()),
    }
    snapshot = AuditRegressionSnapshot(
        project_id=str(project_id),
        base_task_id=str(base_task_id),
        target_task_id=str(target_task_id),
        new_count=int(summary.get("new_count") or 0),
        fixed_count=int(summary.get("fixed_count") or 0),
        persisted_count=int(summary.get("persisted_count") or 0),
        reopened_count=int(summary.get("reopened_count") or 0),
        verified_patch_count=int(summary.get("verified_patch_count") or 0),
        summary_json=json.dumps(summary, ensure_ascii=False, sort_keys=True),
        diff_payload_json=json.dumps(payload, ensure_ascii=False),
        created_at=datetime.now(UTC),
    )
    db.add(snapshot)
    await db.commit()
    await db.refresh(snapshot)
    return snapshot


__all__ = [
    "compare_task_findings_regression",
    "compute_changed_files_from_git",
    "compute_changed_files_from_trees",
    "partition_incremental_slices",
    "persist_regression_snapshot",
]
