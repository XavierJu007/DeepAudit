"""SQLite connection management, schema initialization, and store protocol."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol
from urllib.parse import quote

from .common import _BUSY_TIMEOUT_MS, _REQUIRED_TABLES, _SQLITE_TIMEOUT_SECONDS


class MemoryStoreProto(Protocol):
    """Minimal structural interface satisfied by ProjectSecurityMemory."""

    _db_path: Path
    _lock: threading.Lock

    @property
    def db_path(self) -> Path: ...

    def _connect_rw(self) -> sqlite3.Connection: ...

    def _connect_ro(self) -> sqlite3.Connection: ...

    def _db_size_bytes(self) -> int: ...


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create tables and indexes for summaries, slices, and triage memories."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS project_security_memory (
            project_id TEXT NOT NULL,
            file_sha256 TEXT NOT NULL,
            symbol_key TEXT NOT NULL,
            file_path TEXT NOT NULL,
            signature TEXT NOT NULL DEFAULT '',
            function_summary_json TEXT NOT NULL,
            defenses_json TEXT NOT NULL DEFAULT '[]',
            core_version TEXT NOT NULL DEFAULT 'v11',
            verified_at REAL NOT NULL,
            PRIMARY KEY (project_id, file_sha256, symbol_key)
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_psm_project_sha
            ON project_security_memory(project_id, file_sha256)
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_psm_project_path
            ON project_security_memory(project_id, file_path)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS slice_audit_memory (
            project_id TEXT NOT NULL,
            slice_key TEXT NOT NULL,
            slice_fingerprint TEXT NOT NULL,
            target_files_json TEXT NOT NULL,
            findings_json TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            core_version TEXT NOT NULL DEFAULT 'v12',
            verified_at REAL NOT NULL,
            PRIMARY KEY (project_id, slice_key, slice_fingerprint)
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_sam_project_slice
            ON slice_audit_memory(project_id, slice_key)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS triage_memories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL DEFAULT '',
            cwe_id TEXT NOT NULL DEFAULT '',
            file_path TEXT NOT NULL DEFAULT '',
            symbol_name TEXT NOT NULL DEFAULT '',
            verdict TEXT NOT NULL CHECK (verdict IN ('confirmed', 'false_positive')),
            triage_reason TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            code_signature TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_tm_project_fp
            ON triage_memories(project_id, fingerprint)
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_tm_project_tuple
            ON triage_memories(project_id, cwe_id, file_path)
        """
    )


def connect_rw(
    db_path: Path,
    ensure_schema_fn: Callable[[sqlite3.Connection], None] = ensure_schema,
) -> sqlite3.Connection:
    """Open a WAL read-write connection and ensure required tables exist."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(db_path),
        timeout=_SQLITE_TIMEOUT_SECONDS,
        isolation_level=None,
    )
    try:
        conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA synchronous=NORMAL")
        mode_row = conn.execute("PRAGMA journal_mode").fetchone()
        needs_wal = not mode_row or str(mode_row[0]).lower() != "wal"
        existing_tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        needs_schema = not _REQUIRED_TABLES.issubset(existing_tables)
        if needs_wal or needs_schema:
            for attempt in range(1, 6):
                try:
                    if needs_wal:
                        conn.execute("PRAGMA journal_mode=WAL")
                        needs_wal = False
                    if needs_schema:
                        ensure_schema_fn(conn)
                        needs_schema = False
                    break
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if attempt == 5 or ("locked" not in msg and "busy" not in msg):
                        raise
                    time.sleep(0.02 * attempt)
    except Exception:
        conn.close()
        raise
    return conn


def connect_ro(db_path: Path) -> sqlite3.Connection:
    """Open a read-only SQLite connection without creating the DB file."""
    uri = f"file:{quote(str(db_path.resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=_SQLITE_TIMEOUT_SECONDS)
    conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
    return conn


def db_size_bytes(db_path: Path) -> int:
    """Return total byte size across main SQLite file and WAL/SHM sidecars."""
    total = 0
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        try:
            if candidate.is_file():
                total += candidate.stat().st_size
        except OSError:
            continue
    return total
