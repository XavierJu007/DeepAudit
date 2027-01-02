"""SQLite-backed cross-audit project security memory keyed by (project_id, file_sha256, symbol_key)."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .project_memory_pkg import maintenance as _maintenance
from .project_memory_pkg import schema as _schema
from .project_memory_pkg import slices as _slices
from .project_memory_pkg import summaries as _summaries
from .project_memory_pkg import triage as _triage
from .project_memory_pkg.common import _BUSY_TIMEOUT_MS as _BUSY_TIMEOUT_MS
from .project_memory_pkg.common import _ENTRY_ID_RE as _ENTRY_ID_RE
from .project_memory_pkg.common import _EXTRA_SECRET_ASSIGN_RE as _EXTRA_SECRET_ASSIGN_RE
from .project_memory_pkg.common import _MAX_SIGNATURE_CHARS as _MAX_SIGNATURE_CHARS
from .project_memory_pkg.common import _MAX_TRIAGE_TEXT_CHARS as _MAX_TRIAGE_TEXT_CHARS
from .project_memory_pkg.common import _QUERY_BATCH_SIZE as _QUERY_BATCH_SIZE
from .project_memory_pkg.common import _REQUIRED_TABLES as _REQUIRED_TABLES
from .project_memory_pkg.common import _SQLITE_TIMEOUT_SECONDS as _SQLITE_TIMEOUT_SECONDS
from .project_memory_pkg.common import _TRIAGE_SELECT_COLS as _TRIAGE_SELECT_COLS
from .project_memory_pkg.common import _VALID_TRIAGE_VERDICTS as _VALID_TRIAGE_VERDICTS
from .project_memory_pkg.common import _WS_RE as _WS_RE
from .project_memory_pkg.common import DEFAULT_CORE_VERSION as DEFAULT_CORE_VERSION
from .project_memory_pkg.common import _clean_triage_text as _clean_triage_text
from .project_memory_pkg.common import _default_db_path as _default_db_path
from .project_memory_pkg.common import _extract_code_signature as _extract_code_signature
from .project_memory_pkg.common import _extract_defenses_json as _extract_defenses_json
from .project_memory_pkg.common import _extract_summary_json as _extract_summary_json
from .project_memory_pkg.common import _extract_triage_identity as _extract_triage_identity
from .project_memory_pkg.common import _normalize_rel_path as _normalize_rel_path
from .project_memory_pkg.common import _normalize_triage_verdict as _normalize_triage_verdict
from .project_memory_pkg.common import _serialize_json_field as _serialize_json_field
from .project_memory_pkg.common import _triage_row_to_dict as _triage_row_to_dict
from .project_memory_pkg.common import _validate_safe_entry_id as _validate_safe_entry_id
from .project_memory_pkg.common import _validate_safe_project_id as _validate_safe_project_id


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
        return _schema.connect_rw(self._db_path, self._ensure_schema)

    def _connect_ro(self) -> sqlite3.Connection:
        return _schema.connect_ro(self._db_path)

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        _schema.ensure_schema(conn)

    def _db_size_bytes(self) -> int:
        return _schema.db_size_bytes(self._db_path)

    def lookup_reusable_summaries(
        self, project_id: str, file_hashes: dict[str, str]
    ) -> dict[str, dict[str, Any]]:
        """Return verified summaries matching project_id and current file_sha256 for each file_path."""
        return _summaries.lookup_reusable_summaries(self, project_id, file_hashes)

    def record_verified_summaries(
        self,
        project_id: str,
        entries: Sequence[object],
        *,
        core_version: str = DEFAULT_CORE_VERSION,
    ) -> int:
        """Upsert verified function summaries and defenses for a project."""
        return _summaries.record_verified_summaries(
            self, project_id, entries, core_version=core_version
        )

    def lookup_reusable_slice(
        self,
        project_id: str,
        slice_key: str,
        slice_fingerprint: str,
    ) -> dict[str, Any] | None:
        """Return verified cached slice findings if (project_id, slice_key, slice_fingerprint) matches."""
        return _slices.lookup_reusable_slice(self, project_id, slice_key, slice_fingerprint)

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
        _slices.record_verified_slice(
            self,
            project_id,
            slice_key,
            slice_fingerprint,
            target_files=target_files,
            findings=findings,
            summary=summary,
            core_version=core_version,
        )

    def record_triage_feedback(
        self,
        project_id: str,
        finding: Mapping[str, Any],
        verdict: str,
        triage_reason: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        """Persist or update a human triage verdict ('confirmed' | 'false_positive')."""
        return _triage.record_triage_feedback(
            self, project_id, finding, verdict, triage_reason, note
        )

    def list_project_triage_memories(
        self,
        project_id: str,
        *,
        verdict: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """List stored human triage memories for a project without creating the DB file."""
        return _triage.list_project_triage_memories(self, project_id, verdict=verdict, limit=limit)

    def list_triage_memory(
        self,
        project_id: str,
        *,
        verdict: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Validate project_id and return stored triage memory entries for the project."""
        return _triage.list_triage_memory(self, project_id, verdict=verdict, limit=limit)

    def count_triage_memory(
        self,
        project_id: str,
        *,
        verdict: str | None = None,
    ) -> int:
        """Validate project_id and return the true SQL COUNT(*) of triage memories."""
        return _triage.count_triage_memory(self, project_id, verdict=verdict)

    def delete_triage_memory_entry(
        self,
        project_id: str,
        entry_id: int | str,
    ) -> bool:
        """Validate IDs and atomically delete one triage memory entry belonging to project_id."""
        return _triage.delete_triage_memory_entry(self, project_id, entry_id)

    def match_triage_memory(
        self,
        project_id: str,
        finding: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        """Match a finding by exact fingerprint first, then (canonical_cwe_or_type, file, symbol)."""
        return _triage.match_triage_memory(self, project_id, finding)

    def format_triage_memory_digest(self, project_id: str, *, max_items: int = 30) -> str:
        """Format a compact project triage digest for Phase 0 Blackboard/Critic recall."""
        return _triage.format_triage_memory_digest(self, project_id, max_items=max_items)

    def get_project_memory_stats(self, project_id: str | None = None) -> dict[str, Any]:
        """Return memory statistics without creating the SQLite file on read."""
        return _maintenance.get_project_memory_stats(self, project_id)

    def get_stats(self, project_id: str | None = None) -> dict[str, Any]:
        """Alias for get_project_memory_stats including function, slice, and triage counts."""
        return self.get_project_memory_stats(project_id)

    def purge_project_memory(self, project_id: str | None = None) -> int:
        """Delete matching project, slice, and triage memory entries and return deleted count."""
        return _maintenance.purge_project_memory(self, project_id)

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
