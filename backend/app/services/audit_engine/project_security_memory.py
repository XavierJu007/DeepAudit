"""SQLite-backed cross-audit project security memory keyed by (project_id, file_sha256, symbol_key)."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from collections.abc import Mapping, Sequence
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.utils.redaction import redact_secrets

from .impact_cone import _canonical_cwe_or_type, _clean_rel_path, _norm_symbol
from .vuln_db.iac_secrets import redact_secret_text

DEFAULT_CORE_VERSION = "v11"
_SQLITE_TIMEOUT_SECONDS = 15.0
_BUSY_TIMEOUT_MS = 15000
_REQUIRED_TABLES: frozenset[str] = frozenset(
    {"project_security_memory", "slice_audit_memory", "triage_memories"}
)
_QUERY_BATCH_SIZE = 400
_VALID_TRIAGE_VERDICTS: frozenset[str] = frozenset({"confirmed", "false_positive"})
_WS_RE = re.compile(r"\s+")
_EXTRA_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    ((?<![a-z0-9_])(?:[a-z0-9]+[-_])+(?:pass(?:word|wd)?|secret|token|api[-_]?key|private[-_]?key|access[-_]?key)
      \b\s*(?::=|[=:]))\s*
    (?:"(?:\\.|[^"\\])*" | '(?:\\.|[^'\\])*' | `(?:\\.|[^`\\])*` | [^\s,;&}"'\]]+)
    """
)
_MAX_SIGNATURE_CHARS = 240
_MAX_TRIAGE_TEXT_CHARS = 1000
_TRIAGE_SELECT_COLS = """
    id,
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
"""
_ENTRY_ID_RE = re.compile(r"^[0-9]+$")


def _validate_safe_project_id(project_id: str) -> str:
    if not isinstance(project_id, str):
        raise ValueError("Invalid project_id")
    pid = project_id.strip()
    if (
        not pid
        or pid != project_id
        or pid in {".", ".."}
        or ".." in pid
        or any(ch in "/\\:" or ord(ch) < 32 or ord(ch) == 127 for ch in pid)
    ):
        raise ValueError("Invalid project_id")
    return pid


def _validate_safe_entry_id(entry_id: int | str) -> int:
    if isinstance(entry_id, bool):
        raise ValueError("Invalid entry_id")
    if isinstance(entry_id, int):
        if entry_id <= 0:
            raise ValueError("Invalid entry_id")
        return entry_id
    if not isinstance(entry_id, str) or not _ENTRY_ID_RE.fullmatch(entry_id):
        raise ValueError("Invalid entry_id")
    parsed = int(entry_id)
    if parsed <= 0:
        raise ValueError("Invalid entry_id")
    return parsed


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


def _normalize_triage_verdict(verdict: str) -> str:
    norm = str(verdict or "").strip().lower()
    if norm not in _VALID_TRIAGE_VERDICTS:
        raise ValueError(
            f"Invalid triage verdict {verdict!r}; expected 'confirmed' or 'false_positive'"
        )
    return norm


def _clean_triage_text(value: Any, *, max_len: int = _MAX_TRIAGE_TEXT_CHARS) -> str:
    text = str(value or "").replace("\x00", "").strip()
    if not text:
        return ""
    cleaned = redact_secrets(redact_secret_text(text))
    return _EXTRA_SECRET_ASSIGN_RE.sub(r"\1[REDACTED]", cleaned)[:max_len]


def _extract_code_signature(finding: Mapping[str, Any]) -> str:
    raw = finding.get("code_signature") or finding.get("code_snippet")
    if not (isinstance(raw, str) and raw.strip()):
        chain = finding.get("evidence_chain")
        if isinstance(chain, list):
            for step in reversed(chain):
                if isinstance(step, Mapping):
                    snippet = step.get("code_snippet")
                    if isinstance(snippet, str) and snippet.strip():
                        raw = snippet
                        break
    if not (isinstance(raw, str) and raw.strip()):
        raw = finding.get("code_context")
    if not isinstance(raw, str) or not raw.strip():
        return ""
    collapsed = _WS_RE.sub(" ", raw.replace("\x00", "")).strip()
    return _clean_triage_text(collapsed, max_len=_MAX_SIGNATURE_CHARS)


def _extract_triage_identity(finding: Mapping[str, Any]) -> tuple[str, str, str, str, str]:
    fingerprint = str(finding.get("fingerprint") or "").replace("\x00", "").strip()
    cwe_key = _canonical_cwe_or_type(finding)
    raw_path = finding.get("file_path")
    file_path = _clean_rel_path(str(raw_path or "")) if raw_path is not None else ""
    raw_symbol = (
        str(finding.get("symbol_name") or finding.get("symbol") or "").replace("\x00", "").strip()
    )
    norm_symbol = _norm_symbol(raw_symbol)
    return fingerprint, cwe_key, file_path, raw_symbol, norm_symbol


def _triage_row_to_dict(row: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "id": int(row[0]),
        "project_id": str(row[1]),
        "fingerprint": str(row[2] or ""),
        "cwe_id": str(row[3] or ""),
        "file_path": str(row[4] or ""),
        "symbol_name": str(row[5] or ""),
        "verdict": str(row[6]),
        "triage_reason": str(row[7] or ""),
        "note": str(row[8] or ""),
        "code_signature": str(row[9] or ""),
        "created_at": float(row[10] or 0.0),
        "updated_at": float(row[11] or 0.0),
    }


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
        try:
            conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA synchronous=NORMAL")
            mode_row = conn.execute("PRAGMA journal_mode").fetchone()
            needs_wal = not mode_row or str(mode_row[0]).lower() != "wal"
            existing_tables = {
                str(r[0])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            needs_schema = not _REQUIRED_TABLES.issubset(existing_tables)
            if needs_wal or needs_schema:
                for attempt in range(1, 6):
                    try:
                        if needs_wal:
                            conn.execute("PRAGMA journal_mode=WAL")
                            needs_wal = False
                        if needs_schema:
                            self._ensure_schema(conn)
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

    def record_triage_feedback(
        self,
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

        with self._lock:
            with closing(self._connect_rw()) as conn:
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
        self,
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
        cap = int(limit)

        with self._lock:
            if not self._db_path.is_file():
                return []
            try:
                with closing(self._connect_ro()) as conn:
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
        self,
        project_id: str,
        *,
        verdict: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Validate project_id and return stored triage memory entries for the project."""
        pid = _validate_safe_project_id(project_id)
        return self.list_project_triage_memories(pid, verdict=verdict, limit=limit)

    def count_triage_memory(
        self,
        project_id: str,
        *,
        verdict: str | None = None,
    ) -> int:
        """Validate project_id and return the true SQL COUNT(*) of triage memories."""
        pid = _validate_safe_project_id(project_id)
        norm_verdict = _normalize_triage_verdict(verdict) if verdict is not None else None
        with self._lock:
            if not self._db_path.is_file():
                return 0
            try:
                with closing(self._connect_ro()) as conn:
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
        self,
        project_id: str,
        entry_id: int | str,
    ) -> bool:
        """Validate IDs and atomically delete one triage memory entry belonging to project_id."""
        pid = _validate_safe_project_id(project_id)
        eid = _validate_safe_entry_id(entry_id)
        with self._lock:
            if not self._db_path.is_file():
                return False
            with closing(self._connect_rw()) as conn:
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
        self,
        project_id: str,
        finding: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        """Match a finding by exact fingerprint first, then (canonical_cwe_or_type, file, symbol)."""
        pid = str(project_id or "").strip()
        if not pid or not isinstance(finding, Mapping):
            return None
        fingerprint, cwe_key, file_path, _raw_symbol, norm_symbol = _extract_triage_identity(
            finding
        )
        if not fingerprint and not (cwe_key and file_path):
            return None

        with self._lock:
            if not self._db_path.is_file():
                return None
            try:
                with closing(self._connect_ro()) as conn:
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

    def format_triage_memory_digest(self, project_id: str, *, max_items: int = 30) -> str:
        """Format a compact project triage digest for Phase 0 Blackboard/Critic recall."""
        if max_items <= 0:
            return ""
        items = self.list_project_triage_memories(project_id, limit=max_items)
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

    def get_project_memory_stats(self, project_id: str | None = None) -> dict[str, Any]:
        """Return memory statistics without creating the SQLite file on read."""
        pid = str(project_id).strip() if project_id is not None else None
        if not self._db_path.is_file():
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
                "db_path": self._db_path.name,
            }

        with self._lock:
            entries = 0
            slice_entries = 0
            triage_entries = 0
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
                "size_bytes": self._db_size_bytes(),
                "latest_verified_at": latest_verified_at,
                "db_path": self._db_path.name,
            }

    def get_stats(self, project_id: str | None = None) -> dict[str, Any]:
        """Alias for get_project_memory_stats including function, slice, and triage counts."""
        return self.get_project_memory_stats(project_id)

    def purge_project_memory(self, project_id: str | None = None) -> int:
        """Delete matching project, slice, and triage memory entries and return deleted count."""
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

    def purge_project(self, project_id: str | None = None) -> int:
        """Alias for purge_project_memory removing both summary and slice memory rows."""
        return self.purge_project_memory(project_id)


def list_triage_memory(
    project_id: str,
    *,
    verdict: str | None = None,
    limit: int = 200,
    memory: ProjectSecurityMemory | None = None,
) -> list[dict[str, Any]]:
    """List persisted triage memory entries for a validated project_id."""
    store = memory if memory is not None else ProjectSecurityMemory()
    return store.list_triage_memory(project_id, verdict=verdict, limit=limit)


def count_triage_memory(
    project_id: str,
    *,
    verdict: str | None = None,
    memory: ProjectSecurityMemory | None = None,
) -> int:
    """Return total persisted triage memory count for a validated project_id."""
    store = memory if memory is not None else ProjectSecurityMemory()
    return store.count_triage_memory(project_id, verdict=verdict)


def delete_triage_memory_entry(
    project_id: str,
    entry_id: int | str,
    *,
    memory: ProjectSecurityMemory | None = None,
) -> bool:
    """Atomically delete one persisted triage memory entry for a validated project_id and entry_id."""
    store = memory if memory is not None else ProjectSecurityMemory()
    return store.delete_triage_memory_entry(project_id, entry_id)


__all__ = [
    "DEFAULT_CORE_VERSION",
    "ProjectSecurityMemory",
    "_default_db_path",
    "count_triage_memory",
    "delete_triage_memory_entry",
    "list_triage_memory",
]
