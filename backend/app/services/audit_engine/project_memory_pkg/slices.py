"""Verified slice audit memory lookup and persistence."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from typing import Any

from .common import _normalize_rel_path, _serialize_json_field
from .schema import MemoryStoreProto


def lookup_reusable_slice(
    store: MemoryStoreProto,
    project_id: str,
    slice_key: str,
    slice_fingerprint: str,
) -> dict[str, Any] | None:
    """Return verified cached slice findings if (project_id, slice_key, slice_fingerprint) matches."""
    pid = str(project_id or "").strip()
    skey = str(slice_key or "").strip()
    fp = str(slice_fingerprint or "").strip()
    if not pid or not skey or not fp:
        return None

    with store._lock:
        if not store._db_path.is_file():
            return None
        try:
            with closing(store._connect_ro()) as conn:
                row = conn.execute(
                    """
                    SELECT
                        target_files_json,
                        findings_json,
                        summary,
                        core_version,
                        verified_at
                    FROM slice_audit_memory
                    WHERE project_id = ?
                      AND slice_key = ?
                      AND slice_fingerprint = ?
                    LIMIT 1
                    """,
                    (pid, skey, fp),
                ).fetchone()
        except sqlite3.OperationalError:
            return None

    if not row:
        return None
    target_files_json, findings_json, summary, row_core_version, verified_at = row
    try:
        parsed_targets = json.loads(target_files_json)
        parsed_findings = json.loads(findings_json)
    except (TypeError, ValueError):
        return None
    if not isinstance(parsed_targets, list) or not isinstance(parsed_findings, list):
        return None
    return {
        "project_id": pid,
        "slice_key": skey,
        "slice_fingerprint": fp,
        "target_files": [
            _normalize_rel_path(item)
            for item in parsed_targets
            if isinstance(item, str) and _normalize_rel_path(item)
        ],
        "findings": [item for item in parsed_findings if isinstance(item, dict)],
        "summary": str(summary or ""),
        "core_version": str(row_core_version or "v12"),
        "verified_at": float(verified_at or 0.0),
    }


def record_verified_slice(
    store: MemoryStoreProto,
    project_id: str,
    slice_key: str,
    slice_fingerprint: str,
    *,
    target_files: list[str],
    findings: list[dict[str, Any]],
    summary: str = "",
    core_version: str = "v12",
) -> None:
    """Persist verified slice findings keyed by (project_id, slice_key, slice_fingerprint)."""
    pid = str(project_id or "").strip()
    skey = str(slice_key or "").strip()
    fp = str(slice_fingerprint or "").strip()
    if not pid or not skey or not fp:
        return
    normalized_targets = [
        norm for item in (target_files or ()) if (norm := _normalize_rel_path(item))
    ]
    target_files_json = _serialize_json_field(normalized_targets, default=[])
    clean_findings = [item for item in (findings or ()) if isinstance(item, dict)]
    findings_json = _serialize_json_field(clean_findings, default=[])
    clean_summary = str(summary or "")
    version = str(core_version or "v12").strip() or "v12"
    now = time.time()

    with store._lock:
        with closing(store._connect_rw()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO slice_audit_memory (
                        project_id,
                        slice_key,
                        slice_fingerprint,
                        target_files_json,
                        findings_json,
                        summary,
                        core_version,
                        verified_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(project_id, slice_key, slice_fingerprint)
                    DO UPDATE SET
                        target_files_json = excluded.target_files_json,
                        findings_json = excluded.findings_json,
                        summary = excluded.summary,
                        core_version = excluded.core_version,
                        verified_at = excluded.verified_at
                    """,
                    (
                        pid,
                        skey,
                        fp,
                        target_files_json,
                        findings_json,
                        clean_summary,
                        version,
                        now,
                    ),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
