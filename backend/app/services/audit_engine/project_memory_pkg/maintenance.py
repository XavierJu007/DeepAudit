"""Project security memory statistics reporting and purge operations."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from typing import Any

from .schema import MemoryStoreProto


def get_project_memory_stats(
    store: MemoryStoreProto,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Return memory statistics without creating the SQLite file on read."""
    pid = str(project_id).strip() if project_id is not None else None
    if not store._db_path.is_file():
        return {
            "status": "READY",
            "project_id": pid,
            "entries": 0,
            "slice_entries": 0,
            "triage_entries": 0,
            "projects": 0,
            "files": 0,
            "size_bytes": 0,
            "latest_verified_at": None,
            "db_path": store._db_path.name,
        }

    with store._lock:
        entries = 0
        slice_entries = 0
        triage_entries = 0
        files = 0
        project_ids: set[str] = set()
        latest_verified_at: float | None = None
        try:
            with closing(store._connect_ro()) as conn:
                if pid is not None:
                    row = conn.execute(
                        """
                        SELECT
                            COUNT(*),
                            COUNT(DISTINCT file_path),
                            MAX(verified_at)
                        FROM project_security_memory
                        WHERE project_id = ?
                        """,
                        (pid,),
                    ).fetchone()
                    if row and int(row[0] or 0) > 0:
                        entries = int(row[0] or 0)
                        files = int(row[1] or 0)
                        project_ids.add(pid)
                        if row[2] is not None:
                            latest_verified_at = float(row[2])
                else:
                    row = conn.execute(
                        """
                        SELECT
                            COUNT(*),
                            COUNT(DISTINCT file_path),
                            MAX(verified_at)
                        FROM project_security_memory
                        """
                    ).fetchone()
                    if row:
                        entries = int(row[0] or 0)
                        files = int(row[1] or 0)
                        if row[2] is not None:
                            latest_verified_at = float(row[2])
                    for (proj_row,) in conn.execute(
                        "SELECT DISTINCT project_id FROM project_security_memory"
                    ).fetchall():
                        if proj_row:
                            project_ids.add(str(proj_row))

                try:
                    if pid is not None:
                        srow = conn.execute(
                            """
                            SELECT COUNT(*), MAX(verified_at)
                            FROM slice_audit_memory
                            WHERE project_id = ?
                            """,
                            (pid,),
                        ).fetchone()
                        if srow and int(srow[0] or 0) > 0:
                            slice_entries = int(srow[0] or 0)
                            project_ids.add(pid)
                            if srow[1] is not None:
                                ts = float(srow[1])
                                latest_verified_at = (
                                    ts
                                    if latest_verified_at is None
                                    else max(latest_verified_at, ts)
                                )
                    else:
                        srow = conn.execute(
                            "SELECT COUNT(*), MAX(verified_at) FROM slice_audit_memory"
                        ).fetchone()
                        if srow:
                            slice_entries = int(srow[0] or 0)
                            if srow[1] is not None:
                                ts = float(srow[1])
                                latest_verified_at = (
                                    ts
                                    if latest_verified_at is None
                                    else max(latest_verified_at, ts)
                                )
                        for (proj_row,) in conn.execute(
                            "SELECT DISTINCT project_id FROM slice_audit_memory"
                        ).fetchall():
                            if proj_row:
                                project_ids.add(str(proj_row))
                except sqlite3.OperationalError:
                    slice_entries = 0

                try:
                    if pid is not None:
                        trow = conn.execute(
                            """
                            SELECT COUNT(*), MAX(updated_at)
                            FROM triage_memories
                            WHERE project_id = ?
                            """,
                            (pid,),
                        ).fetchone()
                        if trow and int(trow[0] or 0) > 0:
                            triage_entries = int(trow[0] or 0)
                            project_ids.add(pid)
                            if trow[1] is not None:
                                ts = float(trow[1])
                                latest_verified_at = (
                                    ts
                                    if latest_verified_at is None
                                    else max(latest_verified_at, ts)
                                )
                    else:
                        trow = conn.execute(
                            "SELECT COUNT(*), MAX(updated_at) FROM triage_memories"
                        ).fetchone()
                        if trow:
                            triage_entries = int(trow[0] or 0)
                            if trow[1] is not None:
                                ts = float(trow[1])
                                latest_verified_at = (
                                    ts
                                    if latest_verified_at is None
                                    else max(latest_verified_at, ts)
                                )
                        for (proj_row,) in conn.execute(
                            "SELECT DISTINCT project_id FROM triage_memories"
                        ).fetchall():
                            if proj_row:
                                project_ids.add(str(proj_row))
                except sqlite3.OperationalError:
                    triage_entries = 0
        except sqlite3.OperationalError:
            entries = 0
            slice_entries = 0
            triage_entries = 0
            project_ids = set()
            files = 0
            latest_verified_at = None

        return {
            "status": "READY",
            "project_id": pid,
            "entries": entries,
            "slice_entries": slice_entries,
            "triage_entries": triage_entries,
            "projects": len(project_ids),
            "files": files,
            "size_bytes": store._db_size_bytes(),
            "latest_verified_at": latest_verified_at,
            "db_path": store._db_path.name,
        }


def purge_project_memory(
    store: MemoryStoreProto,
    project_id: str | None = None,
) -> int:
    """Delete matching project, slice, and triage memory entries and return deleted count."""
    pid = str(project_id).strip() if project_id is not None else None
    with store._lock:
        if not store._db_path.is_file():
            return 0
        with closing(store._connect_rw()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if pid is None:
                    cursor = conn.execute("DELETE FROM project_security_memory")
                    slice_cursor = conn.execute("DELETE FROM slice_audit_memory")
                    triage_cursor = conn.execute("DELETE FROM triage_memories")
                else:
                    cursor = conn.execute(
                        "DELETE FROM project_security_memory WHERE project_id = ?",
                        (pid,),
                    )
                    slice_cursor = conn.execute(
                        "DELETE FROM slice_audit_memory WHERE project_id = ?",
                        (pid,),
                    )
                    triage_cursor = conn.execute(
                        "DELETE FROM triage_memories WHERE project_id = ?",
                        (pid,),
                    )
                deleted = (
                    max(0, int(cursor.rowcount or 0))
                    + max(0, int(slice_cursor.rowcount or 0))
                    + max(0, int(triage_cursor.rowcount or 0))
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            if deleted > 0:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("VACUUM")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return deleted
