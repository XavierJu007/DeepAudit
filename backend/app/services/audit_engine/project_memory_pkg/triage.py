"""Human triage feedback persistence, matching, listing, deletion, and digest formatting."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Mapping
from contextlib import closing
from typing import Any

from ..impact_cone import _norm_symbol
from .common import (
    _MAX_SQLITE_INT,
    _TRIAGE_SELECT_COLS,
    _clean_triage_text,
    _extract_code_signature,
    _extract_triage_identity,
    _normalize_triage_verdict,
    _triage_row_to_dict,
    _validate_safe_entry_id,
    _validate_safe_project_id,
)
from .schema import MemoryStoreProto


def record_triage_feedback(
    store: MemoryStoreProto,
    project_id: str,
    finding: Mapping[str, Any],
    verdict: str,
    triage_reason: str = "",
    note: str = "",
) -> dict[str, Any]:
    """Persist or update a human triage verdict ('confirmed' | 'false_positive')."""
    pid = str(project_id or "").strip()
    if not pid:
        raise ValueError("project_id is required")
    if not isinstance(finding, Mapping):
        raise TypeError("finding must be a mapping")
    norm_verdict = _normalize_triage_verdict(verdict)
    fingerprint, cwe_key, file_path, raw_symbol, norm_symbol = _extract_triage_identity(finding)
    clean_reason = _clean_triage_text(triage_reason)
    clean_note = _clean_triage_text(note)
    code_sig = _extract_code_signature(finding)
    now = time.time()

    with store._lock:
        with closing(store._connect_rw()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing_row: tuple[Any, ...] | None = None
                if fingerprint:
                    existing_row = conn.execute(
                        f"""
                        SELECT {_TRIAGE_SELECT_COLS}
                        FROM triage_memories
                        WHERE project_id = ? AND fingerprint = ?
                        ORDER BY updated_at DESC, id DESC
                        LIMIT 1
                        """,
                        (pid, fingerprint),
                    ).fetchone()
                elif cwe_key and file_path:
                    candidates = conn.execute(
                        f"""
                        SELECT {_TRIAGE_SELECT_COLS}
                        FROM triage_memories
                        WHERE project_id = ?
                          AND fingerprint = ''
                          AND cwe_id = ?
                          AND file_path = ?
                        ORDER BY updated_at DESC, id DESC
                        """,
                        (pid, cwe_key, file_path),
                    ).fetchall()
                    for cand in candidates:
                        if _norm_symbol(cand[5]) == norm_symbol:
                            existing_row = cand
                            break

                if existing_row is not None:
                    row_id = int(existing_row[0])
                    created_at = float(existing_row[10] or now)
                    next_cwe = cwe_key or str(existing_row[3] or "")
                    next_file = file_path or str(existing_row[4] or "")
                    next_symbol = raw_symbol or str(existing_row[5] or "")
                    next_sig = code_sig or str(existing_row[9] or "")
                    conn.execute(
                        """
                        UPDATE triage_memories
                        SET cwe_id = ?,
                            file_path = ?,
                            symbol_name = ?,
                            verdict = ?,
                            triage_reason = ?,
                            note = ?,
                            code_signature = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            next_cwe,
                            next_file,
                            next_symbol,
                            norm_verdict,
                            clean_reason,
                            clean_note,
                            next_sig,
                            now,
                            row_id,
                        ),
                    )
                    saved_row = (
                        row_id,
                        pid,
                        fingerprint,
                        next_cwe,
                        next_file,
                        next_symbol,
                        norm_verdict,
                        clean_reason,
                        clean_note,
                        next_sig,
                        created_at,
                        now,
                    )
                else:
                    cursor = conn.execute(
                        """
                        INSERT INTO triage_memories (
                            project_id,
                            fingerprint,
                            cwe_id,
                            file_path,
                            symbol_name,
                            verdict,
                            triage_reason,
                            note,
                            code_signature,
                            created_at,
                            updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            pid,
                            fingerprint,
                            cwe_key,
                            file_path,
                            raw_symbol,
                            norm_verdict,
                            clean_reason,
                            clean_note,
                            code_sig,
                            now,
                            now,
                        ),
                    )
                    saved_row = (
                        int(cursor.lastrowid or 0),
                        pid,
                        fingerprint,
                        cwe_key,
                        file_path,
                        raw_symbol,
                        norm_verdict,
                        clean_reason,
                        clean_note,
                        code_sig,
                        now,
                        now,
                    )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
    return _triage_row_to_dict(saved_row)


def list_project_triage_memories(
    store: MemoryStoreProto,
    project_id: str,
    *,
    verdict: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """List stored human triage memories for a project without creating the DB file."""
    pid = str(project_id or "").strip()
    if not pid or limit <= 0:
        return []
    norm_verdict = _normalize_triage_verdict(verdict) if verdict is not None else None
    cap = min(int(limit), _MAX_SQLITE_INT)

    with store._lock:
        if not store._db_path.is_file():
            return []
        try:
            with closing(store._connect_ro()) as conn:
                if norm_verdict is not None:
                    rows = conn.execute(
                        f"""
                        SELECT {_TRIAGE_SELECT_COLS}
                        FROM triage_memories
                        WHERE project_id = ? AND verdict = ?
                        ORDER BY updated_at DESC, id DESC
                        LIMIT ?
                        """,
                        (pid, norm_verdict, cap),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        f"""
                        SELECT {_TRIAGE_SELECT_COLS}
                        FROM triage_memories
                        WHERE project_id = ?
                        ORDER BY updated_at DESC, id DESC
                        LIMIT ?
                        """,
                        (pid, cap),
                    ).fetchall()
        except sqlite3.OperationalError:
            return []
    return [_triage_row_to_dict(row) for row in rows]


def list_triage_memory(
    store: MemoryStoreProto,
    project_id: str,
    *,
    verdict: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Validate project_id and return stored triage memory entries for the project."""
    pid = _validate_safe_project_id(project_id)
    return list_project_triage_memories(store, pid, verdict=verdict, limit=limit)


def count_triage_memory(
    store: MemoryStoreProto,
    project_id: str,
    *,
    verdict: str | None = None,
) -> int:
    """Validate project_id and return the true SQL COUNT(*) of triage memories."""
    pid = _validate_safe_project_id(project_id)
    norm_verdict = _normalize_triage_verdict(verdict) if verdict is not None else None
    with store._lock:
        if not store._db_path.is_file():
            return 0
        try:
            with closing(store._connect_ro()) as conn:
                if norm_verdict is not None:
                    row = conn.execute(
                        """
                        SELECT COUNT(*)
                        FROM triage_memories
                        WHERE project_id = ? AND verdict = ?
                        """,
                        (pid, norm_verdict),
                    ).fetchone()
                else:
                    row = conn.execute(
                        """
                        SELECT COUNT(*)
                        FROM triage_memories
                        WHERE project_id = ?
                        """,
                        (pid,),
                    ).fetchone()
        except sqlite3.OperationalError:
            return 0
    return int(row[0] or 0) if row else 0


def delete_triage_memory_entry(
    store: MemoryStoreProto,
    project_id: str,
    entry_id: int | str,
) -> bool:
    """Validate IDs and atomically delete one triage memory entry belonging to project_id."""
    pid = _validate_safe_project_id(project_id)
    eid = _validate_safe_entry_id(entry_id)
    with store._lock:
        if not store._db_path.is_file():
            return False
        with closing(store._connect_rw()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "DELETE FROM triage_memories WHERE project_id = ? AND id = ?",
                    (pid, eid),
                )
                deleted = int(cursor.rowcount or 0) == 1
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
    return deleted


def match_triage_memory(
    store: MemoryStoreProto,
    project_id: str,
    finding: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Match a finding by exact fingerprint first, then (canonical_cwe_or_type, file, symbol)."""
    pid = str(project_id or "").strip()
    if not pid or not isinstance(finding, Mapping):
        return None
    fingerprint, cwe_key, file_path, _raw_symbol, norm_symbol = _extract_triage_identity(finding)
    if not fingerprint and not (cwe_key and file_path):
        return None

    with store._lock:
        if not store._db_path.is_file():
            return None
        try:
            with closing(store._connect_ro()) as conn:
                if fingerprint:
                    row = conn.execute(
                        f"""
                        SELECT {_TRIAGE_SELECT_COLS}
                        FROM triage_memories
                        WHERE project_id = ? AND fingerprint = ?
                        ORDER BY updated_at DESC, id DESC
                        LIMIT 1
                        """,
                        (pid, fingerprint),
                    ).fetchone()
                    if row is not None:
                        matched = _triage_row_to_dict(row)
                        matched["match_kind"] = "fingerprint"
                        return matched
                if cwe_key and file_path:
                    rows = conn.execute(
                        f"""
                        SELECT {_TRIAGE_SELECT_COLS}
                        FROM triage_memories
                        WHERE project_id = ? AND cwe_id = ? AND file_path = ?
                        ORDER BY updated_at DESC, id DESC
                        """,
                        (pid, cwe_key, file_path),
                    ).fetchall()
                    for row in rows:
                        if _norm_symbol(row[5]) == norm_symbol:
                            matched = _triage_row_to_dict(row)
                            matched["match_kind"] = "tuple"
                            return matched
        except sqlite3.OperationalError:
            return None
    return None


def format_triage_memory_digest(
    store: MemoryStoreProto,
    project_id: str,
    *,
    max_items: int = 30,
) -> str:
    """Format a compact project triage digest for Phase 0 Blackboard/Critic recall."""
    if max_items <= 0:
        return ""
    items = list_project_triage_memories(store, project_id, limit=max_items)
    if not items:
        return ""
    lines = [f"### Historical Triage Memory ({len(items)} items)"]
    for item in items:
        verdict_tag = str(item["verdict"]).upper()
        cwe_label = item["cwe_id"] or "unspecified"
        loc = item["file_path"] or "<unknown>"
        sym = f" (`{item['symbol_name']}`)" if item["symbol_name"] else ""
        details: list[str] = []
        if item["triage_reason"]:
            details.append(f"reason: {item['triage_reason'][:80]}")
        if item["note"]:
            details.append(f"note: {item['note'][:80]}")
        elif item["fingerprint"]:
            details.append(f"fp: `{item['fingerprint'][:16]}`")
        suffix = f" — {' | '.join(details)}" if details else ""
        lines.append(f"- [{verdict_tag}] {cwe_label} `{loc}`{sym}{suffix}")
    return "\n".join(lines)
