"""SQLite-backed cross-audit project security memory keyed by (project_id, file_sha256, symbol_key)."""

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

DEFAULT_CORE_VERSION = "v11"
_SQLITE_TIMEOUT_SECONDS = 5.0
_BUSY_TIMEOUT_MS = 5000
_QUERY_BATCH_SIZE = 400


def _default_db_path() -> Path:
    configured = (
        os.getenv("SHADOWLENS_PROJECT_MEMORY_DIR", "").strip()
        or os.getenv("SHADOWLENS_SEMANTIC_CACHE_DIR", "").strip()
    )
    base = Path(configured) if configured else (Path(__file__).resolve().parents[4] / "data")
    return base / "project_security_memory.sqlite"


def _normalize_rel_path(path: str | None) -> str:
    cleaned = str(path or "").replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _serialize_json_field(raw: Any, *, default: Any) -> str:
    if isinstance(raw, str):
        text = raw.strip()
        if text:
            try:
                parsed = json.loads(text)
            except (TypeError, ValueError):
                parsed = default
            return json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return json.dumps(default, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    value = default if raw is None else raw
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _extract_summary_json(entry: dict[str, Any]) -> str:
    if "function_summary" in entry and entry["function_summary"] is not None:
        return _serialize_json_field(entry["function_summary"], default={})
    if "function_summary_json" in entry and entry["function_summary_json"] is not None:
        return _serialize_json_field(entry["function_summary_json"], default={})
    excluded = {
        "project_id",
        "file_sha256",
        "defenses",
        "defenses_json",
        "core_version",
        "verified_at",
    }
    inferred = {k: v for k, v in entry.items() if k not in excluded}
    return _serialize_json_field(inferred, default={})


def _extract_defenses_json(entry: dict[str, Any]) -> str:
    if "defenses" in entry and entry["defenses"] is not None:
        return _serialize_json_field(entry["defenses"], default=[])
    if "defenses_json" in entry and entry["defenses_json"] is not None:
        return _serialize_json_field(entry["defenses_json"], default=[])
    return "[]"


class ProjectSecurityMemory:
    """Thread-safe WAL SQLite store for verified per-project function security summaries."""

    DEFAULT_CORE_VERSION = DEFAULT_CORE_VERSION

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

    def lookup_reusable_summaries(
        self, project_id: str, file_hashes: dict[str, str]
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

        with self._lock:
            if not self._db_path.is_file():
                return {}
            try:
                with closing(self._connect_ro()) as conn:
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
        self,
        project_id: str,
        entries: list[dict[str, Any]],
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

        with self._lock:
            with closing(self._connect_rw()) as conn:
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

    def lookup_reusable_slice(
        self,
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

        with self._lock:
            if not self._db_path.is_file():
                return None
            try:
                with closing(self._connect_ro()) as conn:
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
        self,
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

        with self._lock:
            with closing(self._connect_rw()) as conn:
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

    def get_project_memory_stats(self, project_id: str | None = None) -> dict[str, Any]:
        """Return memory statistics without creating the SQLite file on read."""
        pid = str(project_id).strip() if project_id is not None else None
        if not self._db_path.is_file():
            return {
                "status": "READY",
                "project_id": pid,
                "entries": 0,
                "slice_entries": 0,
                "projects": 0,
                "files": 0,
                "size_bytes": 0,
                "latest_verified_at": None,
                "db_path": str(self._db_path),
            }

        with self._lock:
            entries = 0
            slice_entries = 0
            files = 0
            project_ids: set[str] = set()
            latest_verified_at: float | None = None
            try:
                with closing(self._connect_ro()) as conn:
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
            except sqlite3.OperationalError:
                entries = 0
                slice_entries = 0
                project_ids = set()
                files = 0
                latest_verified_at = None

            return {
                "status": "READY",
                "project_id": pid,
                "entries": entries,
                "slice_entries": slice_entries,
                "projects": len(project_ids),
                "files": files,
                "size_bytes": self._db_size_bytes(),
                "latest_verified_at": latest_verified_at,
                "db_path": str(self._db_path),
            }

    def get_stats(self, project_id: str | None = None) -> dict[str, Any]:
        """Alias for get_project_memory_stats including function and slice memory counts."""
        return self.get_project_memory_stats(project_id)

    def purge_project_memory(self, project_id: str | None = None) -> int:
        """Delete matching project memory & slice memory entries and return deleted count."""
        pid = str(project_id).strip() if project_id is not None else None
        with self._lock:
            if not self._db_path.is_file():
                return 0
            with closing(self._connect_rw()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    if pid is None:
                        cursor = conn.execute("DELETE FROM project_security_memory")
                        slice_cursor = conn.execute("DELETE FROM slice_audit_memory")
                    else:
                        cursor = conn.execute(
                            "DELETE FROM project_security_memory WHERE project_id = ?",
                            (pid,),
                        )
                        slice_cursor = conn.execute(
                            "DELETE FROM slice_audit_memory WHERE project_id = ?",
                            (pid,),
                        )
                    deleted = max(0, int(cursor.rowcount or 0)) + max(
                        0, int(slice_cursor.rowcount or 0)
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

    def purge_project(self, project_id: str | None = None) -> int:
        """Alias for purge_project_memory removing both summary and slice memory rows."""
        return self.purge_project_memory(project_id)


__all__ = [
    "DEFAULT_CORE_VERSION",
    "ProjectSecurityMemory",
    "_default_db_path",
]
