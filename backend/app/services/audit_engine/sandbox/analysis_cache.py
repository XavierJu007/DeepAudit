"""Deterministic on-disk cache for heavy static-analysis artifacts (CodeQL DBs, Joern CPGs)."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4


class _FcntlModule(Protocol):
    LOCK_EX: int
    LOCK_UN: int

    def flock(self, fd: int, operation: int, /) -> None: ...


fcntl: _FcntlModule | None
try:
    import fcntl as _fcntl

    fcntl = _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None

logger = logging.getLogger(__name__)

_DEFAULT_EXCLUDES: frozenset[str] = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}
)
_KEY_RE = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_NAME = "manifest.json"
_HASH_CHUNK_BYTES = 65536
_ORPHAN_STAGING_MAX_AGE_SECONDS = 3600
_LOCKS_GUARD = threading.Lock()


class _KeyLock:
    __slots__ = ("lock", "__weakref__")

    def __init__(self) -> None:
        self.lock = threading.Lock()


_KEY_LOCKS: weakref.WeakValueDictionary[tuple[Path, str], _KeyLock] = weakref.WeakValueDictionary()


def _cleanup_path(path: Path | None) -> None:
    if path is None:
        return
    try:
        if path.is_symlink() or path.is_file():
            path.unlink(missing_ok=True)
        elif path.exists():
            shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def _default_cache_root() -> Path:
    configured = os.environ.get("SHADOWLENS_ANALYSIS_CACHE_DIR", "").strip()
    if configured:
        return Path(configured)
    return Path.home() / ".cache" / "shadowlens" / "analysis"


def _is_excluded(rel_posix: str, name: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(name, pattern):
            return True
    return False


def _hash_and_maybe_read(path: Path, *, capture: bool = False) -> tuple[int, str, bytes | None]:
    hasher = hashlib.sha256()
    total = 0
    chunks: list[bytes] | None = [] if capture else None
    with path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_BYTES):
            total += len(chunk)
            hasher.update(chunk)
            if chunks is not None:
                chunks.append(chunk)
    return total, hasher.hexdigest(), (b"".join(chunks) if chunks is not None else None)


def _sha256_file(path: Path) -> tuple[int, str]:
    total, digest, _ = _hash_and_maybe_read(path, capture=False)
    return total, digest


def _safe_filename(filename: str) -> str:
    candidate = Path(filename).name
    if (
        not candidate
        or candidate in {".", "..", _MANIFEST_NAME}
        or "/" in candidate
        or "\\" in candidate
        or "\x00" in candidate
    ):
        return "artifact.bin"
    return candidate


def _dir_size_bytes(directory: Path) -> int:
    total = 0
    for root, _, files in os.walk(directory, followlinks=False):
        root_path = Path(root)
        for fname in files:
            fpath = root_path / fname
            try:
                if not fpath.is_symlink():
                    total += fpath.stat().st_size
            except OSError:
                continue
    return total


def compute_source_tree_hash(
    project_root: Path,
    *,
    exclude_patterns: list[str] | None = None,
) -> str:
    """Compute a deterministic SHA-256 over sorted relative paths, sizes, and file hashes."""
    root_resolved = Path(project_root).resolve(strict=True)
    normalized_patterns = tuple(
        pat.strip().rstrip("/") for pat in (exclude_patterns or ()) if pat and pat.strip()
    )
    records: list[tuple[str, int, str]] = []

    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in _DEFAULT_EXCLUDES:
                continue
            child = current / dirname
            if child.is_symlink():
                continue
            rel_dir = child.relative_to(root_resolved).as_posix()
            if _is_excluded(rel_dir, dirname, normalized_patterns):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            fpath = current / filename
            rel_posix = fpath.relative_to(root_resolved).as_posix()
            if _is_excluded(rel_posix, filename, normalized_patterns):
                continue
            if fpath.is_symlink():
                try:
                    target = fpath.resolve(strict=True)
                except OSError:
                    continue
                if not target.is_relative_to(root_resolved) or not target.is_file():
                    continue
                hash_target = target
            elif fpath.is_file():
                hash_target = fpath
            else:
                continue
            try:
                size, digest = _sha256_file(hash_target)
            except OSError:
                continue
            records.append((rel_posix, size, digest))

    tree_hasher = hashlib.sha256()
    for rel_posix, size, digest in sorted(records):
        tree_hasher.update(f"{rel_posix}\0{size}\0{digest}\n".encode())
    return tree_hasher.hexdigest()


@dataclass(frozen=True)
class CacheEntry:
    """Metadata for a persisted analysis artifact (no host filesystem paths)."""

    key: str
    engine: str
    engine_version: str
    source_tree_hash: str
    query_pack_hash: str
    project_id: str
    filename: str
    content_sha256: str
    size_bytes: int
    created_at: float
    status: str = "READY"

    def to_manifest(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "engine": self.engine,
            "engine_version": self.engine_version,
            "source_tree_hash": self.source_tree_hash,
            "query_pack_hash": self.query_pack_hash,
            "project_id": self.project_id,
            "filename": self.filename,
            "content_sha256": self.content_sha256,
            "size_bytes": self.size_bytes,
            "created_at": self.created_at,
            "status": self.status,
        }


@dataclass(frozen=True)
class CacheHit:
    entry: CacheEntry
    artifact_path: Path
    _manager: AnalysisCacheManager | None = field(default=None, repr=False, compare=False)
    _payload: bytes | None = field(default=None, repr=False, compare=False)

    def read_bytes(self) -> bytes:
        if self._payload is not None:
            return self._payload
        if self._manager is not None:
            with self._manager._acquire_write_lock(self.entry.key):
                data = self.artifact_path.read_bytes()
        else:
            data = self.artifact_path.read_bytes()
        if (
            len(data) != self.entry.size_bytes
            or hashlib.sha256(data).hexdigest() != self.entry.content_sha256
        ):
            raise ValueError("Cached artifact integrity check failed")
        return data


class AnalysisCacheManager:
    """Content-addressed, TTL-managed, atomic on-disk cache for static-analysis artifacts."""

    def __init__(self, cache_root: Path | None = None, ttl_days: int = 30) -> None:
        if ttl_days < 0:
            raise ValueError("ttl_days must be non-negative")
        env_configured = bool(os.environ.get("SHADOWLENS_ANALYSIS_CACHE_DIR", "").strip())
        self._explicit_root = cache_root is not None
        self._root_configured = self._explicit_root or env_configured
        base = Path(cache_root) if cache_root is not None else _default_cache_root()
        self._root = base.expanduser().resolve()
        self.ttl_days = ttl_days

    @staticmethod
    def _build_key(
        engine: str,
        engine_version: str,
        source_tree_hash: str,
        query_pack_hash: str,
        project_id: str,
    ) -> str:
        payload = json.dumps(
            [engine, engine_version, source_tree_hash, query_pack_hash, project_id],
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _entry_dir(self, key: str) -> Path:
        if not _KEY_RE.match(key):
            raise ValueError("Invalid analysis cache key")
        candidate = (self._root / key).resolve()
        if candidate == self._root or not candidate.is_relative_to(self._root):
            raise ValueError("Analysis cache entry escapes cache root")
        return candidate

    def _iter_entry_dirs(self) -> list[Path]:
        if not self._root.is_dir():
            return []
        try:
            children = list(self._root.iterdir())
        except OSError:
            return []
        keys: set[str] = set()
        for child in children:
            if child.is_symlink():
                continue
            name = child.name
            if _KEY_RE.match(name):
                keys.add(name)
            elif name.startswith((".tmp-", ".old-")) and len(name) > 5 + 64 and name[5 + 64] == "-":
                candidate_key = name[5 : 5 + 64]
                if _KEY_RE.match(candidate_key):
                    keys.add(candidate_key)
        entries: list[Path] = []
        for key in sorted(keys):
            candidate = self._root / key
            if not candidate.is_symlink():
                entries.append(candidate)
        return entries

    def _validate_entry_dir(
        self,
        entry_dir: Path,
        *,
        ttl_days: int | None = None,
        capture_payload: bool = False,
    ) -> tuple[CacheEntry | None, Path | None, str | None, bool, bytes | None]:
        """Return (entry, artifact_path, engine_hint, is_expired, payload)."""
        manifest_path = entry_dir / _MANIFEST_NAME
        if not manifest_path.is_file() or manifest_path.is_symlink():
            return None, None, None, False, None
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            return None, None, None, False, None
        if not isinstance(raw, dict):
            return None, None, None, False, None

        engine_hint = raw.get("engine") if isinstance(raw.get("engine"), str) else None
        if raw.get("status") != "READY":
            return None, None, engine_hint, False, None

        required_strs = (
            "key",
            "engine",
            "engine_version",
            "source_tree_hash",
            "query_pack_hash",
            "project_id",
            "filename",
            "content_sha256",
        )
        if not all(isinstance(raw.get(field), str) for field in required_strs):
            return None, None, engine_hint, False, None
        created_at = raw.get("created_at")
        size_bytes = raw.get("size_bytes")
        if (
            isinstance(created_at, bool)
            or not isinstance(created_at, (int, float))
            or isinstance(size_bytes, bool)
            or not isinstance(size_bytes, int)
            or size_bytes < 0
        ):
            return None, None, engine_hint, False, None

        filename = raw["filename"]
        if filename != _safe_filename(filename):
            return None, None, engine_hint, False, None

        effective_ttl = self.ttl_days if ttl_days is None else ttl_days
        if time.time() - float(created_at) > effective_ttl * 86400:
            return None, None, engine_hint, True, None

        artifact_path = entry_dir / filename
        if artifact_path.is_symlink() or not artifact_path.is_file():
            return None, None, engine_hint, False, None
        resolved_artifact = artifact_path.resolve()
        if not resolved_artifact.is_relative_to(entry_dir):
            return None, None, engine_hint, False, None

        try:
            actual_size, actual_sha, payload = _hash_and_maybe_read(
                resolved_artifact, capture=capture_payload
            )
        except OSError:
            return None, None, engine_hint, False, None
        if actual_size != size_bytes or actual_sha != raw["content_sha256"]:
            return None, None, engine_hint, False, None

        entry = CacheEntry(
            key=raw["key"],
            engine=raw["engine"],
            engine_version=raw["engine_version"],
            source_tree_hash=raw["source_tree_hash"],
            query_pack_hash=raw["query_pack_hash"],
            project_id=raw["project_id"],
            filename=filename,
            content_sha256=actual_sha,
            size_bytes=actual_size,
            created_at=float(created_at),
            status="READY",
        )
        return entry, resolved_artifact, entry.engine, False, payload

    def _load_and_validate_entry(
        self,
        entry_dir: Path,
        *,
        ttl_days: int | None = None,
    ) -> tuple[CacheEntry | None, Path | None, str | None, bool]:
        """Return (entry, artifact_path, engine_hint, is_expired)."""
        entry, artifact_path, engine_hint, is_expired, _ = self._validate_entry_dir(
            entry_dir, ttl_days=ttl_days, capture_payload=False
        )
        return entry, artifact_path, engine_hint, is_expired

    @contextmanager
    def _acquire_write_lock(self, key: str) -> Iterator[None]:
        if not _KEY_RE.match(key):
            raise ValueError("Invalid analysis cache key")
        lock_key = (self._root, key)
        with _LOCKS_GUARD:
            holder = _KEY_LOCKS.get(lock_key)
            if holder is None:
                holder = _KeyLock()
                _KEY_LOCKS[lock_key] = holder
        with holder.lock:
            if fcntl is None:
                yield
                return
            lock_dir = self._root / ".locks"
            lock_dir.mkdir(parents=True, exist_ok=True)
            lock_path = lock_dir / f"{key}.lock"
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _is_valid_entry_for(
        self,
        entry: CacheEntry | None,
        artifact_path: Path | None,
        *,
        key: str,
        engine: str,
        engine_version: str,
        source_tree_hash: str,
        query_pack_hash: str,
        project_id: str,
    ) -> bool:
        return bool(
            entry is not None
            and artifact_path is not None
            and entry.key == key
            and entry.engine == engine
            and entry.engine_version == engine_version
            and entry.source_tree_hash == source_tree_hash
            and entry.query_pack_hash == query_pack_hash
            and entry.project_id == project_id
        )

    def lookup(
        self,
        engine: str,
        engine_version: str,
        source_tree_hash: str,
        query_pack_hash: str = "",
        project_id: str = "",
    ) -> CacheHit | None:
        key = self._build_key(engine, engine_version, source_tree_hash, query_pack_hash, project_id)
        entry_dir = self._entry_dir(key)
        lock_path = self._root / ".locks" / f"{key}.lock"
        if (
            fcntl is not None
            and not entry_dir.is_dir()
            and not entry_dir.is_symlink()
            and not lock_path.exists()
        ):
            return None
        with self._acquire_write_lock(key):
            if not entry_dir.is_dir() or entry_dir.is_symlink():
                return None
            entry, artifact_path, _, _, payload = self._validate_entry_dir(
                entry_dir, capture_payload=True
            )
            if self._is_valid_entry_for(
                entry,
                artifact_path,
                key=key,
                engine=engine,
                engine_version=engine_version,
                source_tree_hash=source_tree_hash,
                query_pack_hash=query_pack_hash,
                project_id=project_id,
            ):
                assert entry is not None and artifact_path is not None and payload is not None
                return CacheHit(
                    entry=entry, artifact_path=artifact_path, _manager=self, _payload=payload
                )
            logger.warning("Removing corrupt or expired analysis cache entry %s", key[:12])
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None

    def _write_entry(
        self,
        *,
        engine: str,
        engine_version: str,
        source_tree_hash: str,
        query_pack_hash: str,
        project_id: str,
        filename: str,
        source_path: Path | None = None,
        payload: bytes | None = None,
    ) -> CacheEntry:
        self._root.mkdir(parents=True, exist_ok=True)
        key = self._build_key(engine, engine_version, source_tree_hash, query_pack_hash, project_id)
        final_dir = self._entry_dir(key)
        safe_name = _safe_filename(filename)

        with self._acquire_write_lock(key):
            staging_dir = Path(tempfile.mkdtemp(prefix=f".tmp-{key}-", dir=self._root))
            backup_dir: Path | None = None
            try:
                staged_artifact = staging_dir / safe_name
                if source_path is not None:
                    shutil.copyfile(source_path, staged_artifact)
                else:
                    staged_artifact.write_bytes(payload if payload is not None else b"")
                size_bytes, content_sha256 = _sha256_file(staged_artifact)
                entry = CacheEntry(
                    key=key,
                    engine=engine,
                    engine_version=engine_version,
                    source_tree_hash=source_tree_hash,
                    query_pack_hash=query_pack_hash,
                    project_id=project_id,
                    filename=safe_name,
                    content_sha256=content_sha256,
                    size_bytes=size_bytes,
                    created_at=time.time(),
                    status="READY",
                )
                (staging_dir / _MANIFEST_NAME).write_text(
                    json.dumps(entry.to_manifest(), separators=(",", ":")),
                    encoding="utf-8",
                )
                # On POSIX, os.replace cannot overwrite a non-empty directory; move existing aside first.
                # Refresh mtime before renaming to .old-* so stale-orphan cleanup never deletes live backups.
                if final_dir.exists() or final_dir.is_symlink():
                    try:
                        os.utime(final_dir, None, follow_symlinks=False)
                    except OSError:
                        pass
                    backup_dir = self._root / f".old-{key}-{uuid4().hex}"
                    try:
                        os.replace(final_dir, backup_dir)
                    except FileNotFoundError:
                        backup_dir = None
                try:
                    os.replace(staging_dir, final_dir)
                except OSError:
                    if backup_dir is not None and (backup_dir.exists() or backup_dir.is_symlink()):
                        try:
                            os.replace(backup_dir, final_dir)
                            backup_dir = None
                        except OSError:
                            pass
                    raise
                return entry
            finally:
                _cleanup_path(staging_dir)
                _cleanup_path(backup_dir)

    def store(
        self,
        engine: str,
        engine_version: str,
        source_tree_hash: str,
        artifact_path: Path,
        query_pack_hash: str = "",
        project_id: str = "",
    ) -> CacheEntry:
        source = Path(artifact_path)
        if not source.is_file():
            raise ValueError("Cache artifact path must be a regular file")
        return self._write_entry(
            engine=engine,
            engine_version=engine_version,
            source_tree_hash=source_tree_hash,
            query_pack_hash=query_pack_hash,
            project_id=project_id,
            filename=source.name,
            source_path=source,
        )

    def store_bytes(
        self,
        engine: str,
        engine_version: str,
        source_tree_hash: str,
        payload: bytes,
        filename: str = "artifact.bin",
        query_pack_hash: str = "",
        project_id: str = "",
    ) -> CacheEntry:
        return self._write_entry(
            engine=engine,
            engine_version=engine_version,
            source_tree_hash=source_tree_hash,
            query_pack_hash=query_pack_hash,
            project_id=project_id,
            filename=filename,
            payload=payload,
        )

    def _purge_stale_staging_dirs(self, orphan_cutoff: float) -> int:
        freed_bytes = 0
        if not self._root.is_dir():
            return 0
        try:
            children = list(self._root.iterdir())
        except OSError:
            return 0
        for child in children:
            if not child.name.startswith((".tmp-", ".old-")):
                continue
            try:
                st = child.lstat()
            except OSError:
                continue
            if st.st_mtime < orphan_cutoff:
                if not child.is_symlink() and child.is_dir():
                    freed_bytes += _dir_size_bytes(child)
                _cleanup_path(child)
        return freed_bytes

    def purge_project_cache(self, project_id: str) -> dict[str, int]:
        deleted_entries = 0
        freed_bytes = 0
        if not project_id:
            return {"deleted_entries": 0, "freed_bytes": 0}
        for entry_dir in self._iter_entry_dirs():
            with self._acquire_write_lock(entry_dir.name):
                if not entry_dir.is_dir() or entry_dir.is_symlink():
                    continue
                manifest_path = entry_dir / _MANIFEST_NAME
                if not manifest_path.is_file() or manifest_path.is_symlink():
                    continue
                try:
                    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, ValueError):
                    continue
                if isinstance(raw, dict) and raw.get("project_id") == project_id:
                    freed_bytes += _dir_size_bytes(entry_dir)
                    shutil.rmtree(entry_dir, ignore_errors=True)
                    deleted_entries += 1
        return {"deleted_entries": deleted_entries, "freed_bytes": freed_bytes}

    def purge_all_cache(self) -> dict[str, int]:
        deleted_entries = 0
        freed_bytes = 0
        for entry_dir in self._iter_entry_dirs():
            with self._acquire_write_lock(entry_dir.name):
                if not entry_dir.is_dir() or entry_dir.is_symlink():
                    continue
                freed_bytes += _dir_size_bytes(entry_dir)
                shutil.rmtree(entry_dir, ignore_errors=True)
                deleted_entries += 1
        # Keep .locks intact for flock inode stability; only reap stale orphaned staging dirs.
        freed_bytes += self._purge_stale_staging_dirs(time.time() - _ORPHAN_STAGING_MAX_AGE_SECONDS)
        return {"deleted_entries": deleted_entries, "freed_bytes": freed_bytes}

    def purge_expired(self, ttl_days: int | None = None) -> dict[str, int]:
        effective_ttl = self.ttl_days if ttl_days is None else ttl_days
        if effective_ttl < 0:
            raise ValueError("ttl_days must be non-negative")
        cutoff = time.time() - effective_ttl * 86400
        deleted_entries = 0
        freed_bytes = 0
        for entry_dir in self._iter_entry_dirs():
            with self._acquire_write_lock(entry_dir.name):
                if not entry_dir.is_dir() or entry_dir.is_symlink():
                    continue
                manifest_path = entry_dir / _MANIFEST_NAME
                created_at: float | None = None
                if manifest_path.is_file() and not manifest_path.is_symlink():
                    try:
                        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
                        val = raw.get("created_at") if isinstance(raw, dict) else None
                        if isinstance(val, (int, float)) and not isinstance(val, bool):
                            created_at = float(val)
                    except (OSError, UnicodeDecodeError, ValueError):
                        pass
                if created_at is None:
                    try:
                        created_at = entry_dir.lstat().st_mtime
                    except OSError:
                        continue
                if created_at < cutoff:
                    freed_bytes += _dir_size_bytes(entry_dir)
                    shutil.rmtree(entry_dir, ignore_errors=True)
                    deleted_entries += 1
        orphan_cutoff = min(cutoff, time.time() - _ORPHAN_STAGING_MAX_AGE_SECONDS)
        freed_bytes += self._purge_stale_staging_dirs(orphan_cutoff)
        return {"deleted_entries": deleted_entries, "freed_bytes": freed_bytes}

    def cache_stats(self) -> dict[str, Any]:
        total_entries = 0
        ready_entries = 0
        corrupt_entries = 0
        total_bytes = 0
        by_engine: dict[str, dict[str, int]] = {}

        for entry_dir in self._iter_entry_dirs():
            with self._acquire_write_lock(entry_dir.name):
                if not entry_dir.is_dir() or entry_dir.is_symlink():
                    continue
                size = _dir_size_bytes(entry_dir)
                entry, _, engine_hint, _, _ = self._validate_entry_dir(
                    entry_dir, capture_payload=False
                )
            total_entries += 1
            total_bytes += size
            if entry is not None:
                ready_entries += 1
            else:
                corrupt_entries += 1
            engine_key = engine_hint or "unknown"
            bucket = by_engine.setdefault(engine_key, {"entries": 0, "bytes": 0})
            bucket["entries"] += 1
            bucket["bytes"] += size

        return {
            "root_configured": self._root_configured,
            "total_entries": total_entries,
            "ready_entries": ready_entries,
            "corrupt_entries": corrupt_entries,
            "total_bytes": total_bytes,
            "ttl_days": self.ttl_days,
            "by_engine": by_engine,
        }
