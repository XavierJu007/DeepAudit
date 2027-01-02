"""Verified per-project function summary lookup and persistence."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from collections.abc import Sequence
from contextlib import closing
from typing import Any

from .common import (
    _QUERY_BATCH_SIZE,
    DEFAULT_CORE_VERSION,
    _extract_defenses_json,
    _extract_summary_json,
    _normalize_rel_path,
)
from .schema import MemoryStoreProto


def lookup_reusable_summaries(
    store: MemoryStoreProto,
    project_id: str,
    file_hashes: dict[str, str],
) -> dict[str, dict[str, Any]]:
    """Return verified summaries matching project_id and current file_sha256 for each file_path."""
    pid = str(project_id or "").strip()
    if not pid or not file_hashes:
        return {}
    norm_hashes: dict[str, str] = {}
    for path, sha in file_hashes.items():
        norm_path = _normalize_rel_path(path)
        clean_sha = str(sha or "").strip()
        if norm_path and clean_sha:
            norm_hashes[norm_path] = clean_sha
    if not norm_hashes:
        return {}

    unique_shas = sorted(set(norm_hashes.values()))
    valid_shas = set(unique_shas)
    results: dict[str, dict[str, Any]] = {}

    with store._lock:
        if not store._db_path.is_file():
            return {}
        try:
            with closing(store._connect_ro()) as conn:
                for idx in range(0, len(unique_shas), _QUERY_BATCH_SIZE):
                    batch = unique_shas[idx : idx + _QUERY_BATCH_SIZE]
                    placeholders = ",".join("?" for _ in batch)
                    rows = conn.execute(
                        f"""
                        SELECT
                            file_sha256,
                            symbol_key,
                            file_path,
                            signature,
                            function_summary_json,
                            defenses_json,
                            core_version,
                            verified_at
                        FROM project_security_memory
                        WHERE project_id = ?
                          AND file_sha256 IN ({placeholders})
                        ORDER BY verified_at ASC
                        """,
                        (pid, *batch),
                    ).fetchall()
                    for (
                        row_sha,
                        symbol_key,
                        file_path,
                        signature,
                        summary_json,
                        defenses_json,
                        row_core_version,
                        verified_at,
                    ) in rows:
                        norm_row_path = _normalize_rel_path(file_path)
                        if norm_row_path:
                            if norm_hashes.get(norm_row_path) != row_sha:
                                continue
                        elif row_sha not in valid_shas:
                            continue
                        try:
                            parsed_summary = json.loads(summary_json)
                        except (TypeError, ValueError):
                            continue
                        if not isinstance(parsed_summary, dict):
                            continue
                        try:
                            parsed_defenses = json.loads(defenses_json) if defenses_json else []
                        except (TypeError, ValueError):
                            parsed_defenses = []
                        if not isinstance(parsed_defenses, (list, dict)):
                            parsed_defenses = []
                        results[str(symbol_key)] = {
                            "project_id": pid,
                            "file_sha256": str(row_sha),
                            "symbol_key": str(symbol_key),
                            "file_path": norm_row_path,
                            "signature": str(signature or ""),
                            "function_summary": parsed_summary,
                            "defenses": parsed_defenses,
                            "function_summary_json": str(summary_json),
                            "defenses_json": str(defenses_json or "[]"),
                            "core_version": str(row_core_version or DEFAULT_CORE_VERSION),
                            "verified_at": float(verified_at or 0.0),
                        }
        except sqlite3.OperationalError:
            return {}
    return results


def record_verified_summaries(
    store: MemoryStoreProto,
    project_id: str,
    entries: Sequence[object],
    *,
    core_version: str = DEFAULT_CORE_VERSION,
) -> int:
    """Upsert verified function summaries and defenses for a project."""
    pid = str(project_id or "").strip()
    if not pid or not entries:
        return 0
    now = time.time()
    rows_to_write: list[tuple[str, str, str, str, str, str, str, str, float]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        file_sha256 = str(entry.get("file_sha256") or entry.get("content_sha256") or "").strip()
        symbol_key = str(entry.get("symbol_key") or "").strip()
        if not file_sha256 or not symbol_key:
            continue
        file_path = _normalize_rel_path(entry.get("file_path"))
        signature = str(entry.get("signature") or "").strip()
        summary_json = _extract_summary_json(entry)
        defenses_json = _extract_defenses_json(entry)
        version = str(entry.get("core_version") or core_version or DEFAULT_CORE_VERSION).strip()
        raw_ts = entry.get("verified_at")
        try:
            verified_at = float(raw_ts) if raw_ts is not None else now
            if not math.isfinite(verified_at):
                verified_at = now
        except (TypeError, ValueError):
            verified_at = now
        rows_to_write.append(
            (
                pid,
                file_sha256,
                symbol_key,
                file_path,
                signature,
                summary_json,
                defenses_json,
                version,
                verified_at,
            )
        )
    if not rows_to_write:
        return 0

    with store._lock:
        with closing(store._connect_rw()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.executemany(
                    """
                    INSERT INTO project_security_memory (
                        project_id,
                        file_sha256,
                        symbol_key,
                        file_path,
                        signature,
                        function_summary_json,
                        defenses_json,
                        core_version,
                        verified_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(project_id, file_sha256, symbol_key)
                    DO UPDATE SET
                        file_path = excluded.file_path,
                        signature = excluded.signature,
                        function_summary_json = excluded.function_summary_json,
                        defenses_json = excluded.defenses_json,
                        core_version = excluded.core_version,
                        verified_at = excluded.verified_at
                    """,
                    rows_to_write,
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
    return len(rows_to_write)
