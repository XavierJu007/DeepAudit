"""File-backed, transactional Tree-sitter index for local repository navigation."""

from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import sqlite3
import stat
import tempfile
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import asdict, astuple, dataclass, fields
from functools import wraps
from hashlib import sha256
from pathlib import Path
from typing import Any, Concatenate, Literal, ParamSpec, TypeVar, cast

from app.utils.async_utils import prepare_in_thread

from ._detection import is_entrypoint
from ._resolution import Resolver, family
from .languages import LANGUAGE_BY_SUFFIX, ExtractedFile, SourceExtractor
from .models import CallEdge, CallHierarchyNode, FileRecord, RepoMapSummary, SymbolRecord

EXCLUDE_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    "coverage",
    ".pytest_cache",
}
MAX_FILE_BYTES = 1024 * 1024
MAX_CACHE_REPOS = 32
MAX_CACHE_BYTES = 512 * 1024 * 1024
PRINTABLE_ASCII = bytes(range(32, 127)) + b"\t\n\r\f"
_DB_SIDECARS = ("", "-wal", "-shm", "-journal")


@dataclass(slots=True)
class IncrementalIndexStats:
    total_files: int
    reused_files: int
    reparsed_files: int
    removed_files: int
    elapsed_ms: float
    cache_hit_ratio: float
    db_path: str


def _evict_index_cache(
    cache_dir: Path,
    keep_path: Path,
    *,
    max_repos: int = MAX_CACHE_REPOS,
    max_bytes: int = MAX_CACHE_BYTES,
) -> None:
    """Evict least-recently-used cached index databases beyond repo or byte limits."""
    resolved_dir = cache_dir.resolve()
    resolved_keep = keep_path.resolve()
    entries: list[tuple[int, int, Path]] = []
    total_bytes = 0
    try:
        children = list(os.scandir(resolved_dir))
    except OSError:
        return
    for entry in children:
        if not entry.name.endswith(".sqlite"):
            continue
        candidate = Path(entry.path)
        if candidate.is_symlink():
            continue
        try:
            st = candidate.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        size = 0
        for suffix in _DB_SIDECARS:
            part = Path(str(candidate) + suffix)
            if part.is_symlink():
                continue
            try:
                pst = part.lstat()
                if stat.S_ISREG(pst.st_mode):
                    size += pst.st_size
            except OSError:
                continue
        total_bytes += size
        if candidate.resolve() == resolved_keep:
            continue
        entries.append((st.st_mtime_ns, size, candidate))

    entries.sort(key=lambda item: item[0])
    total_repos = len(entries) + (1 if resolved_keep.exists() else 0)
    for _mtime_ns, size, candidate in entries:
        if total_repos <= max_repos and total_bytes <= max_bytes:
            break
        for suffix in _DB_SIDECARS:
            part = Path(str(candidate) + suffix)
            if part.is_symlink() or part.resolve().parent != resolved_dir:
                continue
            try:
                part.unlink()
            except OSError:
                pass
        total_repos -= 1
        total_bytes = max(0, total_bytes - size)


def normalized_exclude_patterns(patterns: Iterable[str]) -> tuple[str, ...]:
    return tuple(
        dict.fromkeys(
            variant.rstrip("/")
            for pattern in patterns
            for variant in (pattern, pattern.removeprefix("**/"))
        )
    )


def excluded_path(path: str, patterns: tuple[str, ...]) -> bool:
    name = posixpath.basename(path)
    return (
        name in EXCLUDE_DIRS
        or name.lower().endswith(".min.js")
        or any(
            fnmatch.fnmatchcase(path, p)
            or fnmatch.fnmatchcase(name, p)
            or fnmatch.fnmatchcase(path + "/", p)
            for p in patterns
        )
    )


SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    file_path TEXT PRIMARY KEY, language TEXT, line_count INTEGER, byte_size INTEGER, sha256 TEXT,
    is_test INTEGER, risk_score REAL, risk_tags TEXT, directory TEXT, reversed_path TEXT,
    stem_path TEXT, package TEXT, frameworks TEXT
);
CREATE INDEX IF NOT EXISTS file_suffix ON files(reversed_path);
CREATE INDEX IF NOT EXISTS file_directory ON files(directory, language, file_path);
CREATE INDEX IF NOT EXISTS file_package ON files(package, language, file_path);
CREATE INDEX IF NOT EXISTS file_stem ON files(stem_path);
CREATE INDEX IF NOT EXISTS file_risk ON files(risk_score DESC, file_path);
CREATE TABLE IF NOT EXISTS symbols (
    symbol_id TEXT PRIMARY KEY, file_path TEXT NOT NULL, name TEXT NOT NULL, qualified_name TEXT NOT NULL,
    kind TEXT NOT NULL, parent_name TEXT, signature TEXT, docstring TEXT, line_start INTEGER, line_end INTEGER,
    decorators TEXT, family TEXT, is_declaration INTEGER, is_default INTEGER, is_entrypoint INTEGER
);
CREATE INDEX IF NOT EXISTS symbol_file ON symbols(file_path, name, is_declaration);
CREATE INDEX IF NOT EXISTS symbol_name ON symbols(name, family, is_declaration, parent_name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS symbol_qualified ON symbols(qualified_name);
CREATE INDEX IF NOT EXISTS symbol_kind ON symbols(kind);
CREATE INDEX IF NOT EXISTS symbol_entrypoint ON symbols(is_entrypoint, file_path, line_start);
CREATE TABLE IF NOT EXISTS imports (
    file_path TEXT, imported_module TEXT, imported_name TEXT, alias TEXT, resolved_file_path TEXT,
    line INTEGER, resolved_group TEXT
);
CREATE INDEX IF NOT EXISTS import_file ON imports(file_path);
CREATE INDEX IF NOT EXISTS import_module ON imports(imported_module);
CREATE INDEX IF NOT EXISTS import_name ON imports(imported_name);
CREATE INDEX IF NOT EXISTS import_target ON imports(resolved_file_path);
CREATE TABLE IF NOT EXISTS call_edges (
    caller_symbol_id TEXT NOT NULL, caller_file TEXT NOT NULL, caller_name TEXT, callee_name TEXT NOT NULL,
    callee_qualifier TEXT, resolved_callee_id TEXT, resolved_callee_file TEXT, line INTEGER, confidence REAL
);
CREATE INDEX IF NOT EXISTS edge_caller ON call_edges(caller_symbol_id);
CREATE INDEX IF NOT EXISTS edge_name ON call_edges(callee_name);
CREATE INDEX IF NOT EXISTS edge_target ON call_edges(resolved_callee_id);
CREATE INDEX IF NOT EXISTS edge_file ON call_edges(caller_file);
CREATE INDEX IF NOT EXISTS edge_target_file ON call_edges(resolved_callee_file);
CREATE VIRTUAL TABLE IF NOT EXISTS symbol_fts USING fts5(
    symbol_id UNINDEXED, file_path, name, qualified_name, signature, decorators, docstring,
    tokenize='porter unicode61'
);
CREATE TABLE IF NOT EXISTS file_hashes (
    rel_path TEXT PRIMARY KEY, size INTEGER, mtime_ns INTEGER, sha256 TEXT
);
"""

SYMBOL_FIELDS = tuple(f.name for f in fields(SymbolRecord))
FILE_FIELDS = tuple(f.name for f in fields(FileRecord))
CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _symbol(row: sqlite3.Row) -> SymbolRecord:
    values = {key: row[key] for key in SYMBOL_FIELDS}
    values["decorators"] = json.loads(values["decorators"])
    return SymbolRecord(**values)


def _file(row: sqlite3.Row) -> FileRecord:
    values = {key: row[key] for key in FILE_FIELDS}
    values.update(is_test=bool(row["is_test"]), risk_tags=json.loads(row["risk_tags"]))
    return FileRecord(**values)


def _index_words(value: str) -> str:
    split = CAMEL_BOUNDARY.sub(" ", value)
    return value if split == value else f"{value} {split}"


_P = ParamSpec("_P")
_R = TypeVar("_R")


class _ReadSnapshot:
    def __call__(
        self, query: Callable[Concatenate[CodeIndex, _P], _R]
    ) -> Callable[Concatenate[CodeIndex, _P], _R]:
        """Keep multi-statement navigation on one WAL revision during a concurrent rebuild."""

        @wraps(query)
        def read(index: CodeIndex, /, *args: _P.args, **kwargs: _P.kwargs) -> _R:
            if index._db.in_transaction:
                return query(index, *args, **kwargs)
            with index._db:
                index._db.execute("BEGIN")
                return query(index, *args, **kwargs)

        return read


_read_snapshot = _ReadSnapshot()


class CodeIndex:
    """Open a task-scoped database, or a fresh temporary WAL database when db_path is omitted.

    build() atomically replaces its contents with the selected repository snapshot. A named
    database can be reopened for queries by passing the same repo_root and db_path.
    """

    def __init__(
        self, repo_root: str | Path, db_path: str | Path | None = None, *, read_only: bool = False
    ):
        self.repo_root = Path(repo_root).resolve(strict=True)
        if not self.repo_root.is_dir():
            raise NotADirectoryError(self.repo_root)
        self._temp: tempfile.TemporaryDirectory[str] | None
        if db_path is None:
            self._temp = tempfile.TemporaryDirectory(prefix="deepaudit-index-")
            self.db_path = Path(self._temp.name, ".audit_index.sqlite")
        else:
            self._temp = None
            self.db_path = Path(db_path).resolve()
        self._db = sqlite3.connect(
            self.db_path.as_uri() + "?mode=ro" if read_only else self.db_path,
            uri=read_only,
            timeout=30,
        )
        self._db.row_factory = sqlite3.Row
        self.incremental_stats: IncrementalIndexStats | None = None
        if not read_only:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA temp_store=FILE")
            self._db.executescript(SCHEMA)

    @classmethod
    def open_incremental(
        cls,
        repo_root: str | Path,
        *,
        cache_dir: str | Path | None = None,
        exclude_patterns: Iterable[str] = (),
        target_files: Iterable[str | Path] | None = None,
        cancel_check: Callable[[], int | None] | None = None,
    ) -> CodeIndex:
        """Open a persistent content-hashed index and incrementally refresh changed files."""
        t0 = time.perf_counter()
        root = Path(repo_root).resolve(strict=True)
        if not root.is_dir():
            raise NotADirectoryError(root)

        if cache_dir is not None:
            raw_cache_dir = Path(cache_dir)
        elif env_dir := os.environ.get("SHADOWLENS_INDEX_CACHE_DIR"):
            raw_cache_dir = Path(env_dir)
        else:
            raw_cache_dir = Path(tempfile.gettempdir()) / "shadowlens_index_cache"
        raw_cache_dir.mkdir(parents=True, exist_ok=True)
        resolved_cache_dir = raw_cache_dir.resolve()

        patterns = normalized_exclude_patterns(exclude_patterns)
        normalized_targets: list[str] | None = None
        if target_files is not None:
            normalized_targets = sorted({str(t).replace("\\", "/") for t in target_files})

        key_payload = json.dumps(
            {
                "repo_root": str(root),
                "exclude_patterns": list(patterns),
                "target_files": normalized_targets,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        cache_key = sha256(key_payload.encode("utf-8")).hexdigest()[:32]
        db_path = resolved_cache_dir / f"{cache_key}.sqlite"
        if db_path.is_symlink() or db_path.resolve().parent != resolved_cache_dir:
            raise ValueError(f"Refusing symlink or escaped index cache path: {db_path}")

        instance = cls(root, db_path)
        try:
            if cancel_check is not None:
                instance._db.set_progress_handler(cancel_check, 1000)
            stats = instance._refresh_incremental(
                patterns=patterns,
                target_files=normalized_targets,
                cancel_check=cancel_check,
                start_time=t0,
            )
            instance.incremental_stats = stats
        except BaseException:
            instance.close()
            raise

        try:
            os.utime(db_path, None)
        except OSError:
            pass
        _evict_index_cache(resolved_cache_dir, db_path)
        return instance

    def _refresh_incremental(
        self,
        *,
        patterns: tuple[str, ...],
        target_files: list[str] | None,
        cancel_check: Callable[[], object] | None,
        start_time: float,
    ) -> IncrementalIndexStats:
        own_files = {str(self.db_path) + s for s in _DB_SIDECARS}
        reused_files = 0
        to_reparse: list[tuple[str, bytes, int, int, str]] = []
        hash_meta_updates: list[tuple[int, int, str]] = []
        seen_paths: set[str] = set()
        invalid_existing: set[str] = set()

        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            cached_hashes = {
                row[0]: (int(row[1]), int(row[2]), str(row[3]))
                for row in self._db.execute(
                    "SELECT rel_path, size, mtime_ns, sha256 FROM file_hashes"
                )
            }
            existing_files = {row[0] for row in self._db.execute("SELECT file_path FROM files")}
            is_cold = not existing_files

            for path in self._paths(patterns, target_files):
                if cancel_check is not None and cancel_check():
                    raise InterruptedError("Incremental index refresh cancelled")
                if path in seen_paths:
                    continue
                absolute = self.repo_root / path
                if str(absolute) in own_files:
                    continue
                try:
                    st = os.lstat(absolute)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_size > MAX_FILE_BYTES:
                    if path in existing_files or path in cached_hashes:
                        invalid_existing.add(path)
                    continue
                seen_paths.add(path)

                cached = cached_hashes.get(path)
                if (
                    cached is not None
                    and path in existing_files
                    and cached[0] == st.st_size
                    and cached[1] == st.st_mtime_ns
                ):
                    reused_files += 1
                    continue

                data = self._content(absolute)
                if data is None:
                    seen_paths.discard(path)
                    if path in existing_files or path in cached_hashes:
                        invalid_existing.add(path)
                    continue

                digest = sha256(data).hexdigest()
                if cached is not None and path in existing_files and cached[2] == digest:
                    hash_meta_updates.append((st.st_size, st.st_mtime_ns, path))
                    reused_files += 1
                    continue

                to_reparse.append((path, data, st.st_size, st.st_mtime_ns, digest))

            removed_paths = ((set(cached_hashes) | existing_files) - seen_paths) | invalid_existing
            reparsed_paths = {item[0] for item in to_reparse}
            delete_paths = removed_paths | reparsed_paths

            if hash_meta_updates:
                self._db.executemany(
                    "UPDATE file_hashes SET size=?, mtime_ns=? WHERE rel_path=?",
                    hash_meta_updates,
                )

            if delete_paths:
                dependent_files: set[str] = set()
                if not is_cold:
                    for del_path in delete_paths:
                        for row in self._db.execute(
                            "SELECT DISTINCT file_path FROM imports WHERE resolved_file_path=?",
                            (del_path,),
                        ):
                            if row[0] not in delete_paths:
                                dependent_files.add(row[0])
                        for row in self._db.execute(
                            "SELECT DISTINCT caller_file FROM call_edges WHERE resolved_callee_file=?",
                            (del_path,),
                        ):
                            if row[0] not in delete_paths:
                                dependent_files.add(row[0])
                        self._db.execute(
                            "UPDATE imports SET resolved_file_path=NULL, resolved_group=NULL WHERE resolved_file_path=?",
                            (del_path,),
                        )
                        self._db.execute(
                            "UPDATE call_edges SET resolved_callee_id=NULL, resolved_callee_file=NULL, confidence=0.0 WHERE resolved_callee_file=?",
                            (del_path,),
                        )
                del_ordered = sorted(delete_paths)
                for i in range(0, len(del_ordered), 400):
                    chunk = del_ordered[i : i + 400]
                    placeholders = ",".join("?" for _ in chunk)
                    self._db.execute(
                        f"DELETE FROM symbol_fts WHERE file_path IN ({placeholders})",
                        chunk,
                    )
                del_rows = [(p,) for p in del_ordered]
                for sql in (
                    "DELETE FROM call_edges WHERE caller_file=?",
                    "DELETE FROM imports WHERE file_path=?",
                    "DELETE FROM symbols WHERE file_path=?",
                    "DELETE FROM files WHERE file_path=?",
                    "DELETE FROM file_hashes WHERE rel_path=?",
                ):
                    self._db.executemany(sql, del_rows)
            else:
                dependent_files = set()

            if to_reparse:
                extractor = SourceExtractor()
                for path, data, size, mtime_ns, digest in to_reparse:
                    if cancel_check is not None and cancel_check():
                        raise InterruptedError("Incremental index refresh cancelled")
                    language = LANGUAGE_BY_SUFFIX.get(posixpath.splitext(path)[1].lower())
                    if language:
                        self._store(extractor.extract(path, data, language))
                    else:
                        self._db.execute(
                            "INSERT INTO files(file_path, byte_size) VALUES (?,?)",
                            (path, len(data)),
                        )
                    self._db.execute(
                        "INSERT INTO file_hashes(rel_path, size, mtime_ns, sha256) VALUES (?,?,?,?)",
                        (path, size, mtime_ns, digest),
                    )

            if is_cold and to_reparse:
                self._resolve_imports_and_calls()
            elif reparsed_paths or dependent_files:
                self._resolve_imports_and_calls(reparsed_paths | dependent_files)

        reparsed_files = len(to_reparse)
        total_files = reused_files + reparsed_files
        hit_ratio = round(reused_files / total_files, 4) if total_files > 0 else 0.0
        elapsed_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
        return IncrementalIndexStats(
            total_files=total_files,
            reused_files=reused_files,
            reparsed_files=reparsed_files,
            removed_files=len(removed_paths),
            elapsed_ms=elapsed_ms,
            cache_hit_ratio=hit_ratio,
            db_path=str(self.db_path),
        )

    async def read_in_thread(
        self,
        query: Callable[Concatenate[CodeIndex, _P], _R],
        *args: _P.args,
        **kwargs: _P.kwargs,
    ) -> _R:
        """Give each off-loop query its own read transaction and join it before teardown."""

        def read(*, cancel_check: Callable[[], int | None]) -> _R:
            with CodeIndex(self.repo_root, self.db_path, read_only=True) as reader:
                reader._db.set_progress_handler(cancel_check, 1000)
                reader._db.execute("BEGIN")
                return query(reader, *args, **kwargs)

        return cast(_R, await prepare_in_thread(read))

    def close(self) -> None:
        self._db.close()
        if self._temp:
            self._temp.cleanup()

    def __enter__(self) -> CodeIndex:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _paths(
        self, patterns: tuple[str, ...], targets: Iterable[str | Path] | None
    ) -> Iterator[str]:
        def walk(directory: str) -> Iterator[str]:
            try:
                entries = os.scandir(self.repo_root / directory)
            except (FileNotFoundError, PermissionError, NotADirectoryError):
                return
            with entries:
                for entry in entries:
                    path = posixpath.join(directory, entry.name)
                    if excluded_path(path, patterns):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        yield from walk(path)
                    elif entry.is_file(follow_symlinks=False):
                        yield path

        if targets is None:
            yield from walk("")
            return
        for target in targets:
            path = self.repo_root / target
            if not path.is_relative_to(self.repo_root) or ".." in path.parts:
                continue
            rel = path.relative_to(self.repo_root)
            if any(excluded_path(p.as_posix(), patterns) for p in (rel, *rel.parents)):
                continue
            if path.is_file() and path.resolve() == path:
                yield rel.as_posix()

    def _content(self, path: Path) -> bytes | None:
        # Bound the read even if a file grows after stat(). Symlinks are never source files.
        try:
            if not path.is_relative_to(self.repo_root) or path.resolve() != path:
                return None
            mode = path.stat()
            if not stat.S_ISREG(mode.st_mode) or mode.st_size > MAX_FILE_BYTES:
                return None
            with path.open("rb") as stream:
                data = stream.read(MAX_FILE_BYTES + 1)
        except (FileNotFoundError, PermissionError, IsADirectoryError, NotADirectoryError):
            return None
        if len(data) > MAX_FILE_BYTES or re.search(rb"[\x00-\x08\x0e-\x1f\x7f]", data):
            return None
        if not data.isascii():
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                # Allow legacy-encoded source with occasional non-ASCII text.
                if len(data.translate(None, PRINTABLE_ASCII)) > len(data) // 3:
                    return None
        return data

    def build(
        self,
        *,
        exclude_patterns: Iterable[str] = (),
        target_files: Iterable[str | Path] | None = None,
    ) -> RepoMapSummary:
        """Stream source files and resolve their edges in one rollback-safe transaction."""
        extractor = SourceExtractor()
        patterns = normalized_exclude_patterns(exclude_patterns)
        own_files = {str(self.db_path) + s for s in ("", "-wal", "-shm", "-journal")}
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            for table in ("file_hashes", "symbol_fts", "call_edges", "imports", "symbols", "files"):
                self._db.execute(f"DELETE FROM {table}")
            for path in self._paths(patterns, target_files):
                absolute = self.repo_root / path
                if str(absolute) in own_files:
                    continue
                if (
                    target_files is not None
                    and self._db.execute(
                        "SELECT 1 FROM files WHERE file_path=?", (path,)
                    ).fetchone()
                ):
                    continue
                data = self._content(absolute)
                if data is None:
                    continue
                language = LANGUAGE_BY_SUFFIX.get(absolute.suffix.lower())
                if language:
                    self._store(extractor.extract(path, data, language))
                else:
                    # Count in-scope text files without claiming parser coverage for them.
                    self._db.execute(
                        "INSERT INTO files(file_path, byte_size) VALUES (?,?)", (path, len(data))
                    )
            self._resolve_imports_and_calls()
            return self.get_repo_map()

    def _store(self, parsed: ExtractedFile) -> None:
        f = parsed.record
        self._db.execute(
            "INSERT INTO files VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                f.file_path,
                f.language,
                f.line_count,
                f.byte_size,
                f.sha256,
                f.is_test,
                f.risk_score,
                json.dumps(f.risk_tags),
                posixpath.dirname(f.file_path),
                f.file_path[::-1],
                posixpath.splitext(f.file_path)[0],
                parsed.package,
                json.dumps(parsed.frameworks),
            ),
        )
        group = family(f.language)
        self._db.executemany(
            "INSERT INTO symbols VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                (
                    s.symbol_id,
                    s.file_path,
                    s.name,
                    s.qualified_name,
                    s.kind,
                    s.parent_name,
                    s.signature,
                    s.docstring,
                    s.line_start,
                    s.line_end,
                    json.dumps(s.decorators),
                    group,
                    s.symbol_id in parsed.declarations,
                    s.symbol_id in parsed.default_exports,
                    is_entrypoint(s, s.symbol_id in parsed.default_exports),
                )
                for s in parsed.symbols
            ),
        )
        self._db.executemany(
            "INSERT INTO symbol_fts VALUES (?,?,?,?,?,?,?)",
            (
                (
                    s.symbol_id,
                    s.file_path,
                    _index_words(s.name),
                    _index_words(s.qualified_name),
                    s.signature,
                    " ".join(s.decorators),
                    s.docstring,
                )
                for s in parsed.symbols
            ),
        )
        self._db.executemany(
            "INSERT INTO imports(file_path,imported_module,imported_name,alias,resolved_file_path,line) VALUES (?,?,?,?,?,?)",
            (astuple(i) for i in parsed.imports),
        )
        self._db.executemany(
            "INSERT INTO call_edges VALUES (?,?,?,?,?,?,?,?,?)", (astuple(e) for e in parsed.calls)
        )

    def _resolve_imports_and_calls(self, only_files: set[str] | None = None) -> None:
        resolver = Resolver(self._db)
        if only_files is not None:
            if not only_files:
                return
            ordered = sorted(only_files)
            chunks = [ordered[i : i + 400] for i in range(0, len(ordered), 400)]
            for chunk in chunks:
                placeholders = ",".join("?" for _ in chunk)
                for item in self._db.execute(
                    f"SELECT i.rowid, i.*, f.language FROM imports i JOIN files f USING(file_path) "
                    f"WHERE i.file_path IN ({placeholders}) ORDER BY i.rowid",
                    chunk,
                ):
                    path, group = resolver.import_path(item)
                    if path:
                        self._db.execute(
                            "UPDATE imports SET resolved_file_path=?, resolved_group=? WHERE rowid=?",
                            (path, group, item["rowid"]),
                        )
            file_rows: list[sqlite3.Row] = []
            for chunk in chunks:
                placeholders = ",".join("?" for _ in chunk)
                file_rows.extend(
                    self._db.execute(
                        f"SELECT file_path, language FROM files WHERE language IS NOT NULL AND file_path IN ({placeholders})",
                        chunk,
                    ).fetchall()
                )
        else:
            for item in self._db.execute(
                "SELECT i.rowid, i.*, f.language FROM imports i JOIN files f USING(file_path) ORDER BY i.rowid"
            ):
                path, group = resolver.import_path(item)
                if path:
                    self._db.execute(
                        "UPDATE imports SET resolved_file_path=?, resolved_group=? WHERE rowid=?",
                        (path, group, item["rowid"]),
                    )
            file_rows = self._db.execute(
                "SELECT file_path, language FROM files WHERE language IS NOT NULL"
            ).fetchall()

        for file in file_rows:
            path, lang = file
            group = family(lang)
            imports = resolver.imports_for(path)
            # Cache repeated calls only within this file. Neither pass materializes the project graph.
            resolved = {}
            for edge in self._db.execute(
                """SELECT e.rowid, e.callee_name, e.callee_qualifier, s.parent_name
                   FROM call_edges e JOIN symbols s ON s.symbol_id=e.caller_symbol_id WHERE e.caller_file=?""",
                (path,),
            ):
                key = (edge[1], edge[2], edge[3])
                if key not in resolved:
                    resolved[key] = resolver.resolve_call(
                        path, group, key[0], key[1], imports, key[2]
                    )
                target, target_file, confidence = resolved[key]
                if target:
                    self._db.execute(
                        "UPDATE call_edges SET resolved_callee_id=?, resolved_callee_file=?, confidence=? WHERE rowid=?",
                        (target, target_file, confidence, edge[0]),
                    )

    @_read_snapshot
    def get_repo_map(
        self, directory: str = ".", max_depth: int = 3, top_risk_limit: int = 25
    ) -> RepoMapSummary:
        """Counts cover the entire subtree. Directory rollups are relative to the requested depth."""
        directory = posixpath.normpath(directory)
        if directory.startswith("/") or directory == ".." or directory.startswith("../"):
            raise ValueError("directory must be inside the repository")
        prefix = "" if directory == "." else directory + "/"
        where = "file_path>=? AND file_path<?" if prefix else "1"
        params = (prefix, directory + "0") if prefix else ()
        db = self._db
        total, indexed = db.execute(
            f"SELECT count(*),count(language) FROM files WHERE {where}", params
        ).fetchone()
        langs = dict(
            db.execute(
                f"SELECT language,count(*) FROM files WHERE {where} AND language IS NOT NULL GROUP BY language",
                params,
            ).fetchall()
        )
        detected = {
            r[0]
            for r in db.execute(
                f"SELECT DISTINCT j.value FROM files, json_each(frameworks) j WHERE {where}", params
            )
        }
        if detected & {"Laravel", "Symfony"}:
            detected.discard("vanilla PHP")
        symbol_count = db.execute(f"SELECT count(*) FROM symbols WHERE {where}", params).fetchone()[
            0
        ]
        edge_count = db.execute(
            f"SELECT count(*) FROM call_edges WHERE {where.replace('file_path', 'caller_file')}",
            params,
        ).fetchone()[0]
        high_risk = [
            _file(r)
            for r in db.execute(
                f"SELECT * FROM files WHERE {where} AND risk_score>0 ORDER BY risk_score DESC, file_path LIMIT ?",
                (*params, max(0, top_risk_limit)),
            )
        ]
        directories = db.execute(
            f"""
            WITH RECURSIVE tree(path, rest, depth) AS (
                SELECT ?, substr(file_path, ?), 0 FROM files WHERE {where} AND language IS NOT NULL
                UNION ALL
                SELECT path || substr(rest, 1, instr(rest,'/')), substr(rest, instr(rest,'/')+1), depth+1
                FROM tree WHERE depth < ? AND instr(rest,'/') > 0
            )
            SELECT rtrim(path,'/') AS directory, count(*) AS file_count FROM tree
            WHERE depth>0 GROUP BY path ORDER BY file_count DESC, directory LIMIT 25
        """,
            (prefix, len(prefix) + 1, *params, max_depth),
        )
        return RepoMapSummary(
            total,
            indexed,
            symbol_count,
            edge_count,
            langs,
            sorted(detected),
            [dict(r) for r in directories],
            high_risk,
        )

    def file_paths(self) -> set[str]:
        """Paths admitted by the last index build, including unparsed text files."""
        return {row[0] for row in self._db.execute("SELECT file_path FROM files")}

    def mybatis_mapper_interfaces(self) -> Iterator[tuple[str, str]]:
        """Pair indexed mapper namespaces with fully qualified Java interface names."""
        for row in self._db.execute(
            """SELECT DISTINCT m.file_path, s.file_path FROM files m
               JOIN symbols s ON s.qualified_name=m.package AND s.kind='interface'
               JOIN files j ON j.file_path=s.file_path AND j.language='java'
               WHERE m.language='xml' AND m.package<>'' ORDER BY m.file_path, s.file_path"""
        ):
            yield tuple(row)

    def get_file_outline(self, file_path: str) -> list[SymbolRecord]:
        return [
            _symbol(r)
            for r in self._db.execute(
                "SELECT * FROM symbols WHERE file_path=? ORDER BY line_start, line_end DESC, symbol_id",
                (posixpath.normpath(file_path),),
            )
        ]

    def _definition(self, name: str, path: str | None) -> sqlite3.Row | None:
        condition, params = (
            (" AND file_path=?", (posixpath.normpath(path),)) if path is not None else ("", ())
        )
        row: sqlite3.Row | None = self._db.execute(
            f"""SELECT * FROM symbols WHERE (symbol_id=? OR qualified_name=? OR name=?){condition}
                ORDER BY is_declaration, file_path, line_start LIMIT 1""",
            (name, name, name, *params),
        ).fetchone()
        return row

    @_read_snapshot
    def read_symbol(
        self, symbol_name_or_id: str, file_path: str | None = None
    ) -> tuple[SymbolRecord, str] | None:
        row = self._definition(symbol_name_or_id, file_path)
        if row is None:
            return None
        symbol = _symbol(row)
        data = self._content(self.repo_root / symbol.file_path)
        digest = self._db.execute(
            "SELECT sha256 FROM files WHERE file_path=?", (symbol.file_path,)
        ).fetchone()[0]
        if data is None or sha256(data).hexdigest() != digest:
            return None
        lines = data.decode("utf-8", "replace").split("\n")
        numbered = "\n".join(
            f"{i}: {lines[i - 1].rstrip(chr(13))}"
            for i in range(symbol.line_start, symbol.line_end + 1)
        )
        return symbol, numbered

    @_read_snapshot
    def goto_definition(
        self, symbol_name: str, from_file: str | None = None, qualifier: str | None = None
    ) -> list[SymbolRecord]:
        path = posixpath.normpath(from_file) if from_file else ""
        file = self._db.execute("SELECT language FROM files WHERE file_path=?", (path,)).fetchone()
        preferred, canonical = None, symbol_name
        if file and file[0]:
            resolver = Resolver(self._db)
            imports = resolver.imports_for(path)
            preferred, _, _ = resolver.resolve_call(
                path, family(file[0]), symbol_name, qualifier, imports
            )
            if not qualifier:
                for item in imports:
                    if item["alias"] == symbol_name and item["imported_name"] not in {
                        None,
                        "*",
                        "default",
                    }:
                        canonical = item["imported_name"]
                        break
        owner = re.split(r"[.:>\\]+", qualifier or "")[-1]
        return [
            _symbol(r)
            for r in self._db.execute(
                """
            SELECT * FROM symbols WHERE name=? OR qualified_name=? OR symbol_id=?
            ORDER BY symbol_id IS ? DESC, is_declaration, file_path=? DESC,
              file_path IN (SELECT resolved_file_path FROM imports WHERE file_path=?) DESC,
              parent_name=? COLLATE NOCASE DESC, file_path, line_start
        """,
                (canonical, symbol_name, preferred or symbol_name, preferred, path, path, owner),
            )
        ]

    def find_references(
        self, symbol_name: str, file_path: str | None = None, limit: int = 50
    ) -> list[CallEdge]:
        """Find call sites. file_path, when supplied, identifies the target definition's file."""
        target = "SELECT symbol_id FROM symbols WHERE (name=? OR qualified_name=? OR symbol_id=?)"
        params: tuple[str, ...] = (symbol_name,) * 3
        if file_path is not None:
            target += " AND file_path=?"
            condition, params = (
                f"resolved_callee_id IN ({target})",
                (*params, posixpath.normpath(file_path)),
            )
        else:
            condition, params = (
                f"callee_name=? OR resolved_callee_id IN ({target})",
                (symbol_name, *params),
            )
        return [
            CallEdge(**dict(r))
            for r in self._db.execute(
                f"SELECT * FROM call_edges WHERE {condition} ORDER BY confidence DESC, caller_file, line LIMIT ?",
                (*params, max(0, limit)),
            )
        ]

    @_read_snapshot
    def get_call_hierarchy(
        self,
        symbol_name: str,
        file_path: str | None = None,
        direction: Literal["incoming", "outgoing", "both"] = "both",
        depth: int = 3,
        max_nodes: int = 80,
    ) -> dict[str, Any]:
        """Breadth-first trees of resolved definitions. Each direction visits a symbol once."""
        if direction not in {"incoming", "outgoing", "both"}:
            raise ValueError("direction must be incoming, outgoing or both")
        row = self._definition(symbol_name, file_path)
        if row is None or max_nodes < 1:
            return {}
        root = asdict(
            CallHierarchyNode(row["symbol_id"], row["name"], row["file_path"], row["line_start"])
        )
        directions = ("incoming", "outgoing") if direction == "both" else (direction,)
        seen = {d: {root["symbol_id"]} for d in directions}
        queue = deque((root, d, 0) for d in directions)
        count = 1
        while queue and count < max_nodes:
            node, side, level = queue.popleft()
            if level >= depth:
                continue
            current, other = (
                ("resolved_callee_id", "caller_symbol_id")
                if side == "incoming"
                else ("caller_symbol_id", "resolved_callee_id")
            )
            rows = self._db.execute(
                f"""
                SELECT s.symbol_id, s.name, s.file_path, s.line_start FROM call_edges e
                JOIN symbols s ON s.symbol_id=e.{other} WHERE e.{current}=?
            """,
                (node["symbol_id"],),
            )
            for row in rows:
                neighbor = row["symbol_id"]
                if neighbor in seen[side]:
                    continue
                seen[side].add(neighbor)
                branch = asdict(CallHierarchyNode(**dict(row)))
                node[side].append(branch)
                queue.append((branch, side, level + 1))
                count += 1
                if count >= max_nodes:
                    break
        return root

    def fts_search(
        self, query: str, language: str | None = None, limit: int = 20
    ) -> list[SymbolRecord]:
        """BM25 over literal prefix terms. User input never becomes FTS5 query syntax."""
        terms = dict.fromkeys(re.findall(r"[^\W_]+", query[:4096], re.UNICODE))
        expression = " OR ".join(f'"{term[:128]}"*' for term in list(terms)[:32])
        if not expression:
            return []
        filtered = "AND f.language=?" if language else ""
        params = (expression, language) if language else (expression,)
        return [
            _symbol(r)
            for r in self._db.execute(
                f"""
            SELECT s.* FROM symbol_fts JOIN symbols s ON s.symbol_id=symbol_fts.symbol_id
            JOIN files f ON f.file_path=s.file_path WHERE symbol_fts MATCH ? {filtered}
            ORDER BY bm25(symbol_fts, 0, 1, 8, 4, 1, 3, 2), s.file_path, s.line_start LIMIT ?
        """,
                (*params, max(0, limit)),
            )
        ]

    def list_entrypoints(self, limit: int = 100) -> list[SymbolRecord]:
        return [
            _symbol(r)
            for r in self._db.execute(
                "SELECT * FROM symbols WHERE is_entrypoint=1 ORDER BY file_path, line_start LIMIT ?",
                (max(0, limit),),
            )
        ]
