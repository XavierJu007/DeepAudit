"""Deterministic repository text snapshot and bounded SQLite Phase-0 artifact cache."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Collection
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

logger = logging.getLogger(__name__)

SNAPSHOT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
    }
)

DEFAULT_PHASE0_CACHE_PATH: Path = Path.home() / ".cache" / "shadowlens" / "phase0_cache.sqlite3"
DEFAULT_CACHE_MAX_ENTRIES: int = 256
DEFAULT_CACHE_TTL_SECONDS: float = 7 * 24 * 3600.0


def _normalize_rel_path(value: str) -> str:
    text = str(value or "").replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _safe_root_name(root_path: Path, root_resolved: Path) -> str:
    candidate = (root_resolved.name or root_path.name or "repo").replace("\\", "/").strip("/")
    if not candidate or candidate in {".", ".."} or "/" in candidate:
        return "repo"
    return candidate


def _has_skipped_dir(parts: tuple[str, ...]) -> bool:
    return any(part.lower() in SNAPSHOT_SKIP_DIRS for part in parts[:-1])


@dataclass(frozen=True)
class RepoTextSnapshot:
    """Immutable deterministic snapshot of in-scope repository text files."""

    root_name: str
    file_texts: dict[str, str]
    file_hashes: dict[str, str]
    tree_hash: str
    total_bytes: int
    file_count: int
    skipped_files: int


def build_repo_snapshot(
    root: Path,
    scope_files: Collection[str] | None = None,
    *,
    max_file_bytes: int = 512 * 1024,
    max_total_bytes: int = 64 * 1024 * 1024,
) -> RepoTextSnapshot:
    """Build a symlink-proof deterministic text snapshot and SHA-256 tree hash."""
    root_path = Path(root)
    if not root_path.is_dir():
        raise ValueError("Snapshot root is not a directory")
    root_resolved = root_path.resolve(strict=True)
    root_name = _safe_root_name(root_path, root_resolved)

    norm_scope: set[str] | None = None
    if scope_files is not None:
        norm_scope = {_normalize_rel_path(item) for item in scope_files if _normalize_rel_path(item)}

    file_texts: dict[str, str] = {}
    file_hashes: dict[str, str] = {}
    total_bytes = 0
    skipped_files = 0

    for current_dir, dirnames, filenames in os.walk(root_path, followlinks=False):
        cur_path = Path(current_dir)
        safe_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname.lower() in SNAPSHOT_SKIP_DIRS:
                continue
            dir_path = cur_path / dirname
            if dir_path.is_symlink():
                continue
            safe_dirs.append(dirname)
        dirnames[:] = safe_dirs

        for filename in sorted(filenames):
            file_path = cur_path / filename
            try:
                rel = file_path.relative_to(root_path)
            except ValueError:
                skipped_files += 1
                continue
            posix_rel = PurePosixPath(*rel.parts).as_posix()

            if _has_skipped_dir(rel.parts):
                continue
            if norm_scope is not None and posix_rel not in norm_scope:
                continue
            if file_path.is_symlink():
                skipped_files += 1
                continue

            try:
                st = file_path.lstat()
                if not stat.S_ISREG(st.st_mode):
                    skipped_files += 1
                    continue
                resolved = file_path.resolve(strict=True)
                if not resolved.is_relative_to(root_resolved):
                    skipped_files += 1
                    continue
                if st.st_size > max_file_bytes:
                    skipped_files += 1
                    continue
                if total_bytes + st.st_size > max_total_bytes:
                    skipped_files += 1
                    continue
                raw = resolved.read_bytes()
            except OSError:
                skipped_files += 1
                continue

            if len(raw) > max_file_bytes or total_bytes + len(raw) > max_total_bytes:
                skipped_files += 1
                continue
            if b"\x00" in raw:
                skipped_files += 1
                continue

            file_hashes[posix_rel] = hashlib.sha256(raw).hexdigest()
            file_texts[posix_rel] = raw.decode("utf-8", errors="replace")
            total_bytes += len(raw)

    tree_hasher = hashlib.sha256()
    for posix_rel, digest in sorted(file_hashes.items()):
        tree_hasher.update(f"{posix_rel}\0{digest}\n".encode("utf-8"))

    return RepoTextSnapshot(
        root_name=root_name,
        file_texts=file_texts,
        file_hashes=file_hashes,
        tree_hash=tree_hasher.hexdigest(),
        total_bytes=total_bytes,
        file_count=len(file_texts),
        skipped_files=skipped_files,
    )


class IncrementalSnapshotCache:
    """Bounded SQLite-backed cache mapping ``(tree_hash, analyzer_name)`` to JSON payloads."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        max_entries: int = DEFAULT_CACHE_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
    ) -> None:
        if max_entries < 0:
            raise ValueError("max_entries must be >= 0")
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds must be >= 0")

        self._db_path = Path(db_path) if db_path is not None else DEFAULT_PHASE0_CACHE_PATH
        self._max_entries = int(max_entries)
        self._ttl_seconds = float(ttl_seconds)
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0
        self._writes = 0
        self._errors = 0
        self._degraded = False
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshot_cache (
                tree_hash TEXT NOT NULL,
                analyzer_name TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                accessed_at REAL NOT NULL,
                PRIMARY KEY (tree_hash, analyzer_name)
            )
            """
        )
        self._initialized = True
        return conn

    def _mark_degraded(self, op: str, exc: Exception) -> None:
        self._errors += 1
        self._degraded = True
        logger.debug("IncrementalSnapshotCache %s degraded (%s)", op, type(exc).__name__)

    def get(self, tree_hash: str, analyzer: str) -> Any | None:
        """Fetch a cached JSON-serializable payload, returning ``None`` on miss or expiry."""
        if not tree_hash or not analyzer or self._max_entries == 0:
            with self._lock:
                self._misses += 1
            return None

        now = time.time()
        with self._lock:
            if self._degraded:
                self._misses += 1
                return None
            try:
                with closing(self._connect()) as conn:
                    with conn:
                        row = conn.execute(
                            """
                            SELECT payload_json, created_at
                            FROM snapshot_cache
                            WHERE tree_hash = ? AND analyzer_name = ?
                            """,
                            (tree_hash, analyzer),
                        ).fetchone()
                        if row is None:
                            self._misses += 1
                            return None
                        payload_json, created_at = row
                        if (now - float(created_at)) > self._ttl_seconds:
                            conn.execute(
                                """
                                DELETE FROM snapshot_cache
                                WHERE tree_hash = ? AND analyzer_name = ?
                                """,
                                (tree_hash, analyzer),
                            )
                            self._misses += 1
                            return None
                        conn.execute(
                            """
                            UPDATE snapshot_cache
                            SET accessed_at = ?
                            WHERE tree_hash = ? AND analyzer_name = ?
                            """,
                            (now, tree_hash, analyzer),
                        )
            except (OSError, sqlite3.Error) as exc:
                self._mark_degraded("get", exc)
                self._misses += 1
                return None

            try:
                payload = json.loads(payload_json)
            except (TypeError, json.JSONDecodeError):
                self._misses += 1
                return None

            self._hits += 1
            return payload

    def put(self, tree_hash: str, analyzer: str, payload: Any) -> bool:
        """Store a JSON-serializable payload, enforcing TTL and bounded LRU entry cap."""
        if not tree_hash or not analyzer or self._max_entries == 0:
            return False

        try:
            payload_json = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
        except (TypeError, ValueError) as exc:
            with self._lock:
                self._errors += 1
            logger.debug("IncrementalSnapshotCache put skipped non-JSON payload (%s)", type(exc).__name__)
            return False

        now = time.time()
        expiry_cutoff = now - self._ttl_seconds
        with self._lock:
            if self._degraded:
                return False
            try:
                with closing(self._connect()) as conn:
                    with conn:
                        conn.execute(
                            """
                            INSERT INTO snapshot_cache (
                                tree_hash, analyzer_name, payload_json, created_at, accessed_at
                            ) VALUES (?, ?, ?, ?, ?)
                            ON CONFLICT(tree_hash, analyzer_name) DO UPDATE SET
                                payload_json = excluded.payload_json,
                                created_at = excluded.created_at,
                                accessed_at = excluded.accessed_at
                            """,
                            (tree_hash, analyzer, payload_json, now, now),
                        )
                        conn.execute(
                            "DELETE FROM snapshot_cache WHERE created_at < ?",
                            (expiry_cutoff,),
                        )
                        count = int(
                            conn.execute("SELECT COUNT(*) FROM snapshot_cache").fetchone()[0]
                        )
                        if count > self._max_entries:
                            excess = count - self._max_entries
                            conn.execute(
                                """
                                DELETE FROM snapshot_cache
                                WHERE (tree_hash, analyzer_name) IN (
                                    SELECT tree_hash, analyzer_name
                                    FROM snapshot_cache
                                    ORDER BY accessed_at ASC, created_at ASC, tree_hash ASC, analyzer_name ASC
                                    LIMIT ?
                                )
                                """,
                                (excess,),
                            )
            except (OSError, sqlite3.Error) as exc:
                self._mark_degraded("put", exc)
                return False

            self._writes += 1
            return True

    def stats(self) -> dict[str, Any]:
        """Return cache telemetry without exposing host filesystem paths."""
        with self._lock:
            entries = 0
            if not self._degraded and (self._initialized or self._db_path.exists()):
                try:
                    with closing(self._connect()) as conn:
                        entries = int(
                            conn.execute("SELECT COUNT(*) FROM snapshot_cache").fetchone()[0]
                        )
                except (OSError, sqlite3.Error) as exc:
                    self._mark_degraded("stats", exc)
            return {
                "entries": entries,
                "hits": self._hits,
                "misses": self._misses,
                "writes": self._writes,
                "errors": self._errors,
                "degraded": self._degraded,
                "max_entries": self._max_entries,
                "ttl_seconds": self._ttl_seconds,
            }

    def clear(self) -> None:
        """Delete all cached entries without failing on read-only filesystems."""
        with self._lock:
            if self._degraded:
                return
            if not self._initialized and not self._db_path.exists():
                return
            try:
                with closing(self._connect()) as conn:
                    with conn:
                        conn.execute("DELETE FROM snapshot_cache")
            except (OSError, sqlite3.Error) as exc:
                self._mark_degraded("clear", exc)


__all__ = [
    "DEFAULT_CACHE_MAX_ENTRIES",
    "DEFAULT_CACHE_TTL_SECONDS",
    "DEFAULT_PHASE0_CACHE_PATH",
    "IncrementalSnapshotCache",
    "RepoTextSnapshot",
    "SNAPSHOT_SKIP_DIRS",
    "build_repo_snapshot",
]
