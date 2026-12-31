"""AST/token-normalized semantic slice cache with bounded SQLite WAL storage."""

from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import re
import sqlite3
import stat
import threading
import time
import tokenize
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

CACHE_KEY_VERSION = "sl-slice-sem-v1"
DEFAULT_MAX_ENTRIES = 4096
DEFAULT_MAX_BYTES = 256 * 1024 * 1024
DEFAULT_SLICE_SEMANTIC_CACHE_PATH: Path = (
    Path.home() / ".cache" / "shadowlens" / "slice_semantic_cache.sqlite3"
)

_DB_SIDECARS = ("", "-wal", "-shm", "-journal")
_PYTHON_EXTS = frozenset({".py", ".pyi", ".pyw"})
_C_STYLE_EXTS = frozenset(
    {
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".java",
        ".kt",
        ".kts",
        ".go",
        ".php",
        ".phtml",
        ".rs",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".cxx",
        ".hh",
        ".hpp",
        ".hxx",
        ".cs",
        ".scala",
        ".swift",
        ".dart",
        ".sol",
        ".groovy",
        ".proto",
    }
)
_JS_EXTS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
_PHP_EXTS = frozenset({".php", ".phtml"})
_MULTI_CHAR_OPS = (
    "===",
    "!==",
    ">>>",
    "...",
    "<<=",
    ">>=",
    "<=>",
    "->",
    "=>",
    "::",
    "..",
    "==",
    "!=",
    "<=",
    ">=",
    "&&",
    "||",
    "++",
    "--",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "&=",
    "|=",
    "^=",
    "<<",
    ">>",
    "??",
    "?.",
    ":=",
    "**",
)
_DELIMITERS = frozenset("()[]{},;")
_MULTI_OP_PATTERN = "|".join(re.escape(op) for op in _MULTI_CHAR_OPS)
_C_STYLE_TOKEN_RE = re.compile(
    r"(?P<ws>\s+)"
    r"|(?P<line_comment>//[^\n]*)"
    r"|(?P<block_comment>/\*[\s\S]*?(?:\*/|\Z))"
    r'|(?P<dquote>"(?:\\[\s\S]|[^"\\])*(?:"|\Z))'
    r"|(?P<squote>'(?:\\[\s\S]|[^'\\])*(?:'|\Z))"
    r"|(?P<bquote>`(?:\\[\s\S]|[^`\\])*(?:`|\Z))"
    r"|(?P<word>[\w$]+)"
    r"|(?P<delim>[()\[\]{},;])"
    rf"|(?P<op>{_MULTI_OP_PATTERN}|[^\s\w$()\[\]{{}},;\"'`])"
)
_GO_TOKEN_RE = re.compile(
    r"(?P<ws>\s+)"
    r"|(?P<line_comment>//[^\n]*)"
    r"|(?P<block_comment>/\*[\s\S]*?(?:\*/|\Z))"
    r'|(?P<dquote>"(?:\\[\s\S]|[^"\\])*(?:"|\Z))'
    r"|(?P<squote>'(?:\\[\s\S]|[^'\\])*(?:'|\Z))"
    r"|(?P<bquote>`[^`]*(?:`|\Z))"
    r"|(?P<word>[\w$]+)"
    r"|(?P<delim>[()\[\]{},;])"
    rf"|(?P<op>{_MULTI_OP_PATTERN}|[^\s\w$()\[\]{{}},;\"'`])"
)
_HASH_COMMENT_TOKEN_RE = re.compile(
    r"(?P<ws>\s+)"
    r"|(?P<line_comment>//[^\n]*|#(?![\[])[^\n]*)"
    r"|(?P<block_comment>/\*[\s\S]*?(?:\*/|\Z))"
    r'|(?P<dquote>"(?:\\[\s\S]|[^"\\])*(?:"|\Z))'
    r"|(?P<squote>'(?:\\[\s\S]|[^'\\])*(?:'|\Z))"
    r"|(?P<bquote>`(?:\\[\s\S]|[^`\\])*(?:`|\Z))"
    r"|(?P<word>[\w$]+)"
    r"|(?P<delim>[()\[\]{},;])"
    rf"|(?P<op>{_MULTI_OP_PATTERN}|[^\s\w$()\[\]{{}},;\"'`#])"
    r"|(?P<hash>#)"
)


def _normalize_rel_path(value: str) -> str:
    text = str(value or "").replace("\\", "/").strip()
    if not text:
        return ""
    norm = posixpath.normpath(text)
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _hash_token(hasher: hashlib._Hash, kind: str, value: str) -> None:
    raw = value.encode("utf-8", errors="surrogatepass")
    hasher.update(f"{kind}:{len(raw)}:".encode("ascii"))
    hasher.update(raw)
    hasher.update(b"\n")


def _update_python_tokens(hasher: hashlib._Hash, source: str) -> bool:
    """Hash Python semantic tokens, ignoring comments, blank lines, and indent widths."""
    reader = io.StringIO(source).readline
    try:
        for tok in tokenize.generate_tokens(reader):
            ttype = tok.type
            if ttype in (
                tokenize.ENCODING,
                tokenize.ENDMARKER,
                tokenize.COMMENT,
                tokenize.NL,
            ):
                continue
            if ttype in (tokenize.INDENT, tokenize.DEDENT, tokenize.NEWLINE):
                _hash_token(hasher, str(ttype), "")
            else:
                _hash_token(hasher, str(ttype), tok.string)
    except (tokenize.TokenError, IndentationError):
        return False
    return True


def _consume_quoted(
    text: str,
    start: int,
    quote: str,
    *,
    allow_escapes: bool = True,
) -> int:
    """Consume a quoted literal starting at ``start`` and return the end index (exclusive)."""
    n = len(text)
    i = start + 1
    while i < n:
        ch = text[i]
        if allow_escapes and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == quote:
            return i + 1
        i += 1
    return n


def _try_consume_rust_raw_string(text: str, start: int) -> int | None:
    n = len(text)
    j = start
    if text[j] == "b":
        j += 1
    if j >= n or text[j] != "r":
        return None
    j += 1
    hashes = 0
    while j < n and text[j] == "#":
        hashes += 1
        j += 1
    if j >= n or text[j] != '"':
        return None
    closing = '"' + ("#" * hashes)
    end = text.find(closing, j + 1)
    return n if end == -1 else end + len(closing)


def _try_consume_rust_char(text: str, start: int) -> int | None:
    """Distinguish Rust char literals ('a', '\\n') from lifetime annotations ('a, 'static)."""
    n = len(text)
    if start + 2 >= n or text[start] != "'":
        return None
    i = start + 1
    if text[i] == "\\":
        i += 1
        if i >= n:
            return None
        if text[i] == "x" and i + 3 < n and text[i + 3] == "'":
            return i + 4
        if text[i] == "u" and i + 1 < n and text[i + 1] == "{":
            close_brace = text.find("}", i + 2)
            if close_brace != -1 and close_brace + 1 < n and text[close_brace + 1] == "'":
                return close_brace + 2
            return None
        if i + 1 < n and text[i + 1] == "'":
            return i + 2
        return None
    if text[i] != "'" and text[i] != "\n" and text[i + 1] == "'":
        return i + 2
    return None


def _try_consume_js_regex(text: str, start: int) -> int | None:
    """Consume a single-line JavaScript/TypeScript regex literal starting at ``start``."""
    n = len(text)
    i = start + 1
    if i >= n or text[i] in ("/", "*", "\n"):
        return None
    in_class = False
    while i < n:
        ch = text[i]
        if ch == "\n":
            return None
        if ch == "\\" and i + 1 < n and text[i + 1] != "\n":
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            i += 1
            while i < n and text[i].isalpha():
                i += 1
            return i
        i += 1
    return None


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


_JS_REGEX_KEYWORDS = frozenset(
    {"return", "case", "throw", "typeof", "void", "delete", "in", "of", "new", "yield", "await"}
)


def _update_c_style_tokens(
    hasher: hashlib._Hash,
    text: str,
    *,
    hash_comments: bool = False,
    go_raw_strings: bool = False,
    rust_syntax: bool = False,
    js_regex: bool = False,
) -> None:
    """Lex C-style source code, stripping comments/whitespace while preserving literals."""
    if not rust_syntax and not js_regex:
        pattern = (
            _HASH_COMMENT_TOKEN_RE
            if hash_comments
            else (_GO_TOKEN_RE if go_raw_strings else _C_STYLE_TOKEN_RE)
        )
        for m in pattern.finditer(text):
            kind = m.lastgroup
            if kind in ("ws", "line_comment", "block_comment"):
                continue
            val = m.group()
            if kind in ("dquote", "squote", "bquote"):
                _hash_token(hasher, "S", val)
            elif kind == "word":
                _hash_token(hasher, "W", val)
            elif kind == "delim":
                _hash_token(hasher, "D", val)
            else:
                _hash_token(hasher, "O", val)
        return

    n = len(text)
    i = 0
    prev_allows_regex = True

    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue

        # Comments
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                nl = text.find("\n", i + 2)
                i = n if nl == -1 else nl + 1
                continue
            if nxt == "*":
                end = text.find("*/", i + 2)
                i = n if end == -1 else end + 2
                continue
            if js_regex and prev_allows_regex:
                regex_end = _try_consume_js_regex(text, i)
                if regex_end is not None:
                    _hash_token(hasher, "R", text[i:regex_end])
                    i = regex_end
                    prev_allows_regex = False
                    continue

        if hash_comments and ch == "#":
            # Preserve PHP 8 attributes like #[Route(...)] while stripping # comments.
            if i + 1 < n and text[i + 1] == "[":
                _hash_token(hasher, "O", "#")
                i += 1
                prev_allows_regex = True
                continue
            nl = text.find("\n", i + 1)
            i = n if nl == -1 else nl + 1
            continue

        # Rust raw strings (r"...", r#"..."#, br"...", br#"..."#)
        if rust_syntax and ch in ("r", "b"):
            raw_end = _try_consume_rust_raw_string(text, i)
            if raw_end is not None:
                _hash_token(hasher, "S", text[i:raw_end])
                i = raw_end
                prev_allows_regex = False
                continue

        # Quoted strings & template literals
        if ch == '"':
            end = _consume_quoted(text, i, '"', allow_escapes=True)
            _hash_token(hasher, "S", text[i:end])
            i = end
            prev_allows_regex = False
            continue
        if ch == "'":
            if rust_syntax:
                char_end = _try_consume_rust_char(text, i)
                if char_end is not None:
                    _hash_token(hasher, "S", text[i:char_end])
                    i = char_end
                    prev_allows_regex = False
                    continue
                # Lifetime token (e.g. 'a) — emit apostrophe as operator.
                _hash_token(hasher, "O", "'")
                i += 1
                prev_allows_regex = False
                continue
            end = _consume_quoted(text, i, "'", allow_escapes=True)
            _hash_token(hasher, "S", text[i:end])
            i = end
            prev_allows_regex = False
            continue
        if ch == "`":
            end = _consume_quoted(text, i, "`", allow_escapes=not go_raw_strings)
            _hash_token(hasher, "S", text[i:end])
            i = end
            prev_allows_regex = False
            continue

        # Identifiers / keywords / numbers
        if _is_word_char(ch):
            start = i
            i += 1
            while i < n and _is_word_char(text[i]):
                i += 1
            word = text[start:i]
            _hash_token(hasher, "W", word)
            prev_allows_regex = js_regex and (word in _JS_REGEX_KEYWORDS)
            continue

        # Delimiters (always single-char tokens so formatting around them cannot change tokens)
        if ch in _DELIMITERS:
            _hash_token(hasher, "D", ch)
            i += 1
            prev_allows_regex = ch in ("(", "[", "{", ",", ";")
            continue

        # Match longest known multi-char operator, otherwise emit single punctuation char
        # so adjacent tokens like Rust `:&'a` and `: &'a` normalize identically.
        matched_op = ""
        for cand in _MULTI_CHAR_OPS:
            if text.startswith(cand, i):
                matched_op = cand
                break
        if matched_op:
            _hash_token(hasher, "O", matched_op)
            i += len(matched_op)
        else:
            _hash_token(hasher, "O", ch)
            i += 1
        prev_allows_regex = True


def normalize_source_digest(path: str, text: str) -> str:
    """Return a SHA-256 digest of a file's comment/whitespace-normalized semantic tokens."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    ext = posixpath.splitext(path)[1].lower()
    hasher = hashlib.sha256()

    if ext in _PYTHON_EXTS:
        hasher.update(b"lang:py\n")
        if _update_python_tokens(hasher, normalized):
            return hasher.hexdigest()
        # Incomplete or syntactically broken Python snippet fallback.
        hasher = hashlib.sha256()
        hasher.update(b"lang:py-fallback\n")
        _update_c_style_tokens(hasher, normalized, hash_comments=True)
        return hasher.hexdigest()

    if ext in _C_STYLE_EXTS:
        hasher.update(b"lang:cstyle\n")
        _update_c_style_tokens(
            hasher,
            normalized,
            hash_comments=ext in _PHP_EXTS,
            go_raw_strings=(ext == ".go"),
            rust_syntax=(ext == ".rs"),
            js_regex=ext in _JS_EXTS,
        )
        return hasher.hexdigest()

    if ext == ".rb":
        hasher.update(b"lang:rb\n")
        _update_c_style_tokens(hasher, normalized, hash_comments=True)
        return hasher.hexdigest()

    # Unknown/config formats (YAML, JSON, XML, etc.): keep indentation and content exact.
    hasher.update(b"lang:raw\n")
    raw = normalized.encode("utf-8", errors="surrogatepass")
    hasher.update(raw)
    return hasher.hexdigest()


def compute_slice_semantic_key(
    target_files: Iterable[str],
    file_texts: Mapping[str, str],
    *,
    callee_signatures: str = "",
    ruleset_digest: str = "",
    model_id: str = "",
    prompt_digest: str = "",
    project_scope: str = "",
) -> str:
    """Compute a deterministic SHA-256 cache key over normalized slice files and context."""
    # Support callers whose file_texts keys might use Windows separators or leading "./".
    lookup: dict[str, str] = {}
    for raw_path, content in file_texts.items():
        norm = _normalize_rel_path(raw_path)
        if norm and norm not in lookup:
            lookup[norm] = content

    sorted_targets = sorted(
        {_normalize_rel_path(p) for p in target_files if _normalize_rel_path(p)}
    )

    hasher = hashlib.sha256()
    for field_name, field_value in (
        ("version", CACHE_KEY_VERSION),
        ("project_scope", str(project_scope or "")),
        ("model_id", str(model_id or "")),
        ("prompt_digest", str(prompt_digest or "")),
        ("ruleset_digest", str(ruleset_digest or "")),
        ("callee_signatures", str(callee_signatures or "")),
    ):
        _hash_token(hasher, field_name, field_value)

    for rel_path in sorted_targets:
        file_content: str | None = file_texts.get(rel_path)
        if file_content is None:
            file_content = lookup.get(rel_path)
        if file_content is None:
            _hash_token(hasher, "missing", rel_path)
        else:
            _hash_token(hasher, "file", rel_path)
            _hash_token(hasher, "digest", normalize_source_digest(rel_path, file_content))

    return hasher.hexdigest()


class SliceSemanticCache:
    """Thread-safe, bounded SQLite WAL semantic cache with LRU eviction and symlink guards."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        if max_entries < 0:
            raise ValueError("max_entries must be >= 0")
        if max_bytes < 0:
            raise ValueError("max_bytes must be >= 0")

        self._db_path = Path(db_path) if db_path is not None else DEFAULT_SLICE_SEMANTIC_CACHE_PATH
        self._max_entries = int(max_entries)
        self._max_bytes = int(max_bytes)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._hits = 0
        self._misses = 0
        self._writes = 0
        self._evictions = 0
        self._last_ts = 0

        self._check_symlink_safety()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _check_symlink_safety(self) -> None:
        parent = self._db_path.parent
        if parent.exists():
            resolved_parent = parent.resolve(strict=True)
        else:
            resolved_parent = parent.resolve(strict=False)
        for suffix in _DB_SIDECARS:
            candidate = Path(f"{self._db_path}{suffix}")
            try:
                st = os.lstat(candidate)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink semantic cache path: {candidate.name}")
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular semantic cache path: {candidate.name}")
            if candidate.resolve(strict=False).parent != resolved_parent:
                raise ValueError(f"Refusing escaped semantic cache path: {candidate.name}")

    def _next_timestamp_ns(self) -> int:
        now = time.time_ns()
        if now <= self._last_ts:
            now = self._last_ts + 1
        self._last_ts = now
        return now

    def _ensure_conn(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        self._check_symlink_safety()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._check_symlink_safety()
        # Pre-create/validate db_path atomically without following symlinks.
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self._db_path), flags, 0o600)
        except OSError as exc:
            raise ValueError(f"Refusing unsafe semantic cache path: {self._db_path.name}") from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(f"Refusing non-regular semantic cache path: {self._db_path.name}")
        finally:
            os.close(fd)
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS slice_cache (
                semantic_key TEXT PRIMARY KEY,
                findings_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                payload_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                last_accessed_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_slice_cache_lru
                ON slice_cache(last_accessed_at ASC, created_at ASC, semantic_key ASC)
            """
        )
        self._conn = conn
        return conn

    def _db_size_bytes(self) -> int:
        total = 0
        for suffix in _DB_SIDECARS:
            candidate = Path(f"{self._db_path}{suffix}")
            try:
                st = os.lstat(candidate)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
        return total

    def get(self, key: str) -> list[dict[str, Any]] | None:
        """Fetch cached slice findings by semantic key, updating LRU recency."""
        if not key or self._max_entries == 0 or self._max_bytes == 0:
            with self._lock:
                self._misses += 1
            return None

        with self._lock:
            if self._conn is None and not self._db_path.exists():
                self._misses += 1
                return None
            conn = self._ensure_conn()
            row = conn.execute(
                "SELECT findings_json FROM slice_cache WHERE semantic_key = ?",
                (key,),
            ).fetchone()
            if row is None:
                self._misses += 1
                return None
            try:
                parsed = json.loads(row[0])
            except (TypeError, json.JSONDecodeError):
                self._misses += 1
                return None
            if not isinstance(parsed, list):
                self._misses += 1
                return None
            now_ns = self._next_timestamp_ns()
            conn.execute(
                "UPDATE slice_cache SET last_accessed_at = ? WHERE semantic_key = ?",
                (now_ns, key),
            )
            self._hits += 1
            return parsed

    def put(
        self,
        key: str,
        findings: list[dict[str, Any]],
        *,
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Store slice findings and evict least-recently-used entries over entry/byte caps."""
        if not key or self._max_entries == 0 or self._max_bytes == 0:
            return False

        findings_json = json.dumps(
            findings, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        metadata_json = json.dumps(
            metadata or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        payload_bytes = (
            len(key.encode("utf-8"))
            + len(findings_json.encode("utf-8"))
            + len(metadata_json.encode("utf-8"))
        )

        with self._lock:
            conn = self._ensure_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if payload_bytes > self._max_bytes:
                    conn.execute("DELETE FROM slice_cache WHERE semantic_key = ?", (key,))
                    conn.execute("COMMIT")
                    return False

                now_ns = self._next_timestamp_ns()
                conn.execute(
                    """
                    INSERT INTO slice_cache (
                        semantic_key,
                        findings_json,
                        metadata_json,
                        payload_bytes,
                        created_at,
                        last_accessed_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(semantic_key) DO UPDATE SET
                        findings_json = excluded.findings_json,
                        metadata_json = excluded.metadata_json,
                        payload_bytes = excluded.payload_bytes,
                        created_at = excluded.created_at,
                        last_accessed_at = excluded.last_accessed_at
                    """,
                    (key, findings_json, metadata_json, payload_bytes, now_ns, now_ns),
                )

                count, total_bytes = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM slice_cache"
                ).fetchone()
                count = int(count)
                total_bytes = int(total_bytes)

                evicted_keys: list[str] = []
                if count > self._max_entries or total_bytes > self._max_bytes:
                    rows = conn.execute(
                        """
                        SELECT semantic_key, payload_bytes
                        FROM slice_cache
                        ORDER BY last_accessed_at ASC, created_at ASC, semantic_key ASC
                        """
                    ).fetchall()
                    for cand_key, cand_bytes in rows:
                        if count <= self._max_entries and total_bytes <= self._max_bytes:
                            break
                        evicted_keys.append(str(cand_key))
                        count -= 1
                        total_bytes -= int(cand_bytes)
                    if evicted_keys:
                        conn.executemany(
                            "DELETE FROM slice_cache WHERE semantic_key = ?",
                            [(k,) for k in evicted_keys],
                        )
                        self._evictions += len(evicted_keys)

                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

            self._writes += 1
            return True

    def stats(self) -> dict[str, Any]:
        """Return cache telemetry without exposing host filesystem paths."""
        with self._lock:
            entries = 0
            payload_bytes = 0
            if self._conn is not None or self._db_path.exists():
                conn = self._ensure_conn()
                row = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM slice_cache"
                ).fetchone()
                entries = int(row[0])
                payload_bytes = int(row[1])
            total_lookups = self._hits + self._misses
            hit_ratio = round(self._hits / total_lookups, 4) if total_lookups > 0 else 0.0
            return {
                "entries": entries,
                "payload_bytes": payload_bytes,
                "db_size_bytes": self._db_size_bytes(),
                "hits": self._hits,
                "misses": self._misses,
                "writes": self._writes,
                "evictions": self._evictions,
                "hit_ratio": hit_ratio,
                "max_entries": self._max_entries,
                "max_bytes": self._max_bytes,
            }

    def close(self) -> None:
        """Close the underlying SQLite connection if open."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> SliceSemanticCache:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


__all__ = [
    "CACHE_KEY_VERSION",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_SLICE_SEMANTIC_CACHE_PATH",
    "SliceSemanticCache",
    "compute_slice_semantic_key",
    "normalize_source_digest",
]
