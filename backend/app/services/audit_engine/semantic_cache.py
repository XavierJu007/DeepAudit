"""SQLite-backed semantic summary cache keyed by symbol, content, and callee hashes."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import quote

DEFAULT_SCHEMA_VERSION = "v1"
_SQLITE_TIMEOUT_SECONDS = 5.0
_BUSY_TIMEOUT_MS = 5000


def _default_db_path() -> Path:
    configured = os.getenv("SHADOWLENS_SEMANTIC_CACHE_DIR", "").strip()
    base = Path(configured) if configured else (Path(__file__).resolve().parents[4] / "data")
    return base / "semantic_cache.sqlite"


class SemanticCache:
    """Thread-safe WAL SQLite store for reusable function semantic summaries."""

    DEFAULT_SCHEMA_VERSION = DEFAULT_SCHEMA_VERSION

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._db_path = Path(db_path) if db_path is not None else _default_db_path()
        self._lock = threading.Lock()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect_rw(self) -> sqlite3.Connection:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=_SQLITE_TIMEOUT_SECONDS,
            isolation_level=None,
        )
        conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        self._ensure_schema(conn)
        return conn

    def _connect_ro(self) -> sqlite3.Connection:
        uri = f"file:{quote(str(self._db_path.resolve()))}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=_SQLITE_TIMEOUT_SECONDS)
        conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
        return conn

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS function_summaries (
                symbol_key TEXT NOT NULL,
                content_sha256 TEXT NOT NULL,
                callee_summary_sha256 TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                project_key TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                tier TEXT NOT NULL,
                created_at REAL NOT NULL,
                last_accessed_at REAL NOT NULL,
                PRIMARY KEY (symbol_key, content_sha256, callee_summary_sha256, schema_version)
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_function_summaries_project
                ON function_summaries(project_key)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_function_summaries_accessed
                ON function_summaries(last_accessed_at)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cache_meta (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL
            )
            """
        )

    @staticmethod
    def _increment_meta(conn: sqlite3.Connection, key: str) -> None:
        conn.execute(
            """
            INSERT INTO cache_meta(key, value) VALUES (?, 1)
            ON CONFLICT(key) DO UPDATE SET value = value + 1
            """,
            (key,),
        )

    def _db_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(f"{self._db_path}{suffix}")
            try:
                if candidate.is_file():
                    total += candidate.stat().st_size
            except OSError:
                continue
        return total

    def get_summary(
        self,
        symbol_key: str,
        content_sha256: str,
        callee_summary_sha256: str = "",
        *,
        schema_version: str = DEFAULT_SCHEMA_VERSION,
    ) -> dict[str, Any] | None:
        """Fetch a cached summary and update access timestamp and hit/miss counters."""
        with self._lock:
            if not self._db_path.is_file():
                return None
            with closing(self._connect_rw()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    row = conn.execute(
                        """
                        SELECT summary_json FROM function_summaries
                        WHERE symbol_key = ?
                          AND content_sha256 = ?
                          AND callee_summary_sha256 = ?
                          AND schema_version = ?
                        """,
                        (symbol_key, content_sha256, callee_summary_sha256, schema_version),
                    ).fetchone()
                    if row is None:
                        self._increment_meta(conn, "misses")
                        conn.execute("COMMIT")
                        return None
                    try:
                        parsed = json.loads(row[0])
                    except (TypeError, ValueError):
                        self._increment_meta(conn, "misses")
                        conn.execute("COMMIT")
                        return None
                    if not isinstance(parsed, dict):
                        self._increment_meta(conn, "misses")
                        conn.execute("COMMIT")
                        return None
                    now = time.time()
                    conn.execute(
                        """
                        UPDATE function_summaries
                        SET last_accessed_at = ?
                        WHERE symbol_key = ?
                          AND content_sha256 = ?
                          AND callee_summary_sha256 = ?
                          AND schema_version = ?
                        """,
                        (now, symbol_key, content_sha256, callee_summary_sha256, schema_version),
                    )
                    self._increment_meta(conn, "hits")
                    conn.execute("COMMIT")
                    return parsed
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

    def put_summary(
        self,
        symbol_key: str,
        content_sha256: str,
        summary: dict[str, Any],
        callee_summary_sha256: str = "",
        *,
        project_key: str = "",
        tier: str = "ast",
        schema_version: str = DEFAULT_SCHEMA_VERSION,
    ) -> None:
        """Persist a semantic summary keyed by symbol, content, callee hash, and schema version."""
        payload = json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        now = time.time()
        with self._lock:
            with closing(self._connect_rw()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        """
                        INSERT INTO function_summaries (
                            symbol_key,
                            content_sha256,
                            callee_summary_sha256,
                            schema_version,
                            project_key,
                            summary_json,
                            tier,
                            created_at,
                            last_accessed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(symbol_key, content_sha256, callee_summary_sha256, schema_version)
                        DO UPDATE SET
                            project_key = excluded.project_key,
                            summary_json = excluded.summary_json,
                            tier = excluded.tier,
                            created_at = excluded.created_at,
                            last_accessed_at = excluded.last_accessed_at
                        """,
                        (
                            symbol_key,
                            content_sha256,
                            callee_summary_sha256,
                            schema_version,
                            project_key,
                            payload,
                            tier,
                            now,
                            now,
                        ),
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

    def get_stats(self) -> dict[str, Any]:
        """Return cache statistics without creating a database file on read."""
        if not self._db_path.is_file():
            return {
                "status": "READY",
                "entries": 0,
                "size_bytes": 0,
                "hits": 0,
                "misses": 0,
                "hit_rate": 0.0,
                "db_path": str(self._db_path),
            }

        with self._lock:
            entries = 0
            hits = 0
            misses = 0
            try:
                with closing(self._connect_ro()) as conn:
                    row = conn.execute("SELECT COUNT(*) FROM function_summaries").fetchone()
                    entries = int(row[0]) if row else 0
                    meta_rows = conn.execute(
                        "SELECT key, value FROM cache_meta WHERE key IN ('hits', 'misses')"
                    ).fetchall()
                    meta = {str(k): int(v) for k, v in meta_rows}
                    hits = meta.get("hits", 0)
                    misses = meta.get("misses", 0)
            except sqlite3.OperationalError:
                entries = 0
                hits = 0
                misses = 0

            total = hits + misses
            hit_rate = (hits / total) if total > 0 else 0.0
            return {
                "status": "READY",
                "entries": entries,
                "size_bytes": self._db_size_bytes(),
                "hits": hits,
                "misses": misses,
                "hit_rate": hit_rate,
                "db_path": str(self._db_path),
            }

    def purge(
        self,
        *,
        max_age_days: float | None = None,
        project_key: str | None = None,
    ) -> dict[str, int]:
        """Delete matching cache entries (or all entries) and reclaim disk space."""
        if max_age_days is not None and max_age_days < 0:
            raise ValueError("max_age_days must be non-negative")
        with self._lock:
            if not self._db_path.is_file():
                return {"deleted_entries": 0, "freed_bytes": 0}
            before_bytes = self._db_size_bytes()
            clauses: list[str] = []
            params: list[Any] = []
            if max_age_days is not None:
                cutoff = time.time() - float(max_age_days) * 86400.0
                clauses.append("last_accessed_at < ?")
                params.append(cutoff)
            if project_key is not None:
                clauses.append("project_key = ?")
                params.append(project_key)

            full_purge = not clauses
            with closing(self._connect_rw()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    if full_purge:
                        cursor = conn.execute("DELETE FROM function_summaries")
                        conn.execute("DELETE FROM cache_meta")
                    else:
                        where_sql = " AND ".join(clauses)
                        cursor = conn.execute(
                            f"DELETE FROM function_summaries WHERE {where_sql}",
                            params,
                        )
                    deleted_entries = max(0, int(cursor.rowcount or 0))
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                if deleted_entries > 0:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    conn.execute("VACUUM")
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

            after_bytes = self._db_size_bytes()
            return {
                "deleted_entries": deleted_entries,
                "freed_bytes": max(0, before_bytes - after_bytes),
            }
