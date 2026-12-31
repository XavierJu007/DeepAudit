"""Memory-cached deterministic whitebox engine for Nornelle live integration.

Provides:
- Thread-safe LRU+TTL index cache (`WhiteboxIndexCache`) per `(project_id, fingerprint)`
- Reverse-slice lookup compatible with Nornelle `ReverseSliceRequest` / `ReverseSliceResult`
- Unified diff parser & bidirectional diff-cone compatible with `v700_diff_cone.go`
- Call-graph export compatible with Nornelle `DiffCallGraph`
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import posixpath
import re
import tempfile
import threading
import time
import uuid
import zipfile
from collections import OrderedDict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.encryption import SENSITIVE_OTHER_FIELDS, decrypt_config, decrypt_sensitive_data
from app.core.permissions import is_system_admin
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import extract_zip
from app.services.audit_engine.call_chain_engine import (
    _AUTH_GUARD_RE,
    _SAFE_SINK_LINE_RE,
    CallSupergraph,
    _extract_guards_from_lines,
)
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix import extract_route_matrix
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    validate_branch_name,
    workspace_fingerprint,
)
from app.services.zip_storage import open_project_zip
from app.utils.git_transport import validate_git_url
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import repository_token

_MAX_UNIFIED_DIFF_BYTES = 16 * 1024 * 1024
_MAX_SLICE_NODES = 64
_MAX_SNIPPET_CHARS = 1600
_MAX_GUARDS = 32
_MAX_SINKS_PER_SNAPSHOT = 4000
_MAX_CACHED_FILES = 2000
_MAX_CACHED_FILE_BYTES = 1024 * 1024
_MAX_TOTAL_CACHED_BYTES = 32 * 1024 * 1024
_HASH_CHUNK_BYTES = 1024 * 1024

_UNIFIED_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_TMP_DEEPAUDIT_RE = re.compile(r"/tmp/deepaudit/[^/\s\"']+/")
_WINDOWS_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")
_PARAM_SEG_CURLY_RE = re.compile(r"^\{[^/]+\}$")
_PARAM_SEG_ANGLE_RE = re.compile(r"^<[^>]+>$")
_PARAM_SEG_BRACKET_RE = re.compile(r"^\[[^\]]+\]$")
_IGNORE_PATH_TOKENS = frozenset({"api", "v1", "v2", "v3", "rest", "app", "src", "www"})
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)
_COMMENT_PREFIXES = ("#", "//", "/*", "*")

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SINK_KIND_MAP: dict[str, str] = {
    "cmd_exec": "cmd_exec",
    "code_eval": "code_eval",
    "ssti": "template_eval",
    "deser": "deserialization",
    "sql_exec": "sql_exec",
    "ssrf": "ssrf",
    "path_io": "path_traversal",
    "archive_extract": "path_traversal",
    "xxe": "xxe",
    "jndi": "code_eval",
}
_FILE_WRITE_RE = re.compile(
    r"""(?:\bopen\s*\([^)]*,\s*['"][^'"]*[wax+][^'"]*['"]"""
    r"""|\.(?:write_text|write_bytes|writelines)\s*\("""
    r"""|\b(?:fs\.|fsp\.)?(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)\s*\("""
    r"""|\bos\.(?:WriteFile|Create|OpenFile)\s*\("""
    r"""|\bFiles\.(?:write|writeString|newOutputStream|newBufferedWriter|copy|move)\s*\("""
    r"""|\bnew\s+(?:FileOutputStream|FileWriter)\s*\("""
    r"""|\bFile\.WriteAll(?:Text|TextAsync|Bytes|Lines)\s*\("""
    r"""|\bfile_put_contents\s*\(|\bmove_uploaded_file\s*\("""
    r"""|\bshutil\.(?:copy|copy2|copyfile|move)\s*\("""
    r"""|\bFileUtils\.(?:writeBytes|writeByteArrayToFile|writeStringToFile|copyFile)\s*\("""
    r"""|\.transferTo\s*\()"""
)
_EXTRA_SINK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "file_write",
        "high",
        _FILE_WRITE_RE,
    ),
    (
        "xxe",
        "high",
        re.compile(
            r"\b(?:xml\.etree\.ElementTree|ET|etree)\.(?:parse|fromstring|XMLParser)\s*\("
            r"|\bminidom\.(?:parse|parseString)\s*\("
            r"|\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\("
            r"|\b(?:simplexml_load_string|simplexml_load_file|libxmljs\.parseXml)\s*\("
            r"|\bDOMDocument\b.*->loadXML\s*\("
        ),
    ),
    (
        "ldap_exec",
        "high",
        re.compile(
            r"\b(?:ldap_search|search_s|search_ext_s|search_ext|search_st)\s*\("
            r"|\b(?:ldap|ldap3|conn|ldap_conn|DirContext|InitialDirContext|ldapTemplate)\."
            r"search(?:_s|_ext_s|_ext)?\s*\("
        ),
    ),
    (
        "auth_bypass",
        "critical",
        re.compile(
            r"""(?:verify_signature['"]?\s*[:=]\s*False"""
            r"""|\bjwt\.decode\s*\([^)]*verify\s*=\s*False"""
            r"""|\balgorithms\s*=\s*\[\s*['"]none['"]"""
            r"""|\bInsecureSkipVerify\s*:\s*true"""
            r"""|\brejectUnauthorized\s*:\s*false"""
            r"""|\b(?:skip_auth|bypass_auth|disable_auth|allow_anonymous)\s*[:=]\s*(?:True|true)"""
            r"""|\bNoopPasswordEncoder\b"""
            r"""|\bverify\s*=\s*False\b)"""
        ),
    ),
    (
        "template_eval",
        "critical",
        re.compile(
            r"\b(?:Template\s*\([^)]*\)\.render|render_template_string|"
            r"ejs\.render|pug\.render|handlebars\.compile|nunjucks\.renderString)\s*\("
        ),
    ),
    (
        "deserialization",
        "critical",
        re.compile(
            r"\b(?:pickle\.loads?|marshal\.loads?|yaml\.(?:load|unsafe_load)|"
            r"jsonpickle\.decode|ObjectInputStream|readObject|unserialize|XMLDecoder)\s*\("
        ),
    ),
)
_GUARD_FN_RE = re.compile(
    r"(?:auth|guard|perm|role|acl|rbac|policy|tenant|owner|session|jwt|token|verify|check_)",
    re.I,
)
_WAF_HEADER_KEYS = frozenset(
    {
        "x-waf-block",
        "x-waf-action",
        "x-waf-rule",
        "cf-mitigated",
        "x-amzn-waf-action",
        "x-sucuri-block",
        "x-mod-security",
        "x-akamai-waf",
    }
)


class ReverseSliceRequestModel(BaseModel):
    request_id: str = ""
    project_id: str = ""
    method: str = "GET"
    path: str = "/"
    status_code: int = 0
    block_reason: str = ""
    waf_matched: bool = False
    param_names: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    max_depth: int = Field(default=6, ge=1, le=16)
    branch: str | None = None


class DiffConeRequestModel(BaseModel):
    project_id: str = ""
    unified_diff: str = ""
    branch: str | None = None
    max_reverse_hops: int = Field(default=8, ge=0, le=32)
    max_forward_hops: int = Field(default=8, ge=0, le=32)
    max_nodes: int = Field(default=2048, ge=1, le=16384)


@dataclass
class WhiteboxSnapshot:
    project_id: str
    workspace_fingerprint: str
    routes: list[dict[str, Any]]
    supergraph: CallSupergraph
    file_lines: dict[str, list[str]]
    sinks: dict[str, list[dict[str, Any]]]
    route_bindings: list[dict[str, Any]] = field(default_factory=list)
    interproc_chains: list[dict[str, Any]] = field(default_factory=list)
    _workspace_roots: tuple[str, ...] = field(default_factory=tuple, repr=False)


class WhiteboxIndexCache:
    """Thread-safe bounded LRU+TTL cache keyed by `(project_id, workspace_fingerprint)`."""

    def __init__(self, max_entries: int = 16, ttl_seconds: float = 900.0) -> None:
        self.max_entries = max(1, int(max_entries))
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self._lock = threading.RLock()
        self._entries: OrderedDict[tuple[str, str], tuple[float, WhiteboxSnapshot]] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def _purge_expired_locked(self, now: float) -> None:
        if self.ttl_seconds <= 0:
            return
        expired_keys = [
            key
            for key, (ts, _) in self._entries.items()
            if (now - ts) >= self.ttl_seconds
        ]
        for key in expired_keys:
            del self._entries[key]
            self._evictions += 1

    def get(self, project_id: str, fingerprint: str) -> WhiteboxSnapshot | None:
        key = (project_id, fingerprint)
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            item = self._entries.get(key)
            if item is None:
                self._misses += 1
                return None
            self._entries.move_to_end(key)
            self._hits += 1
            return item[1]

    def put(self, project_id: str, fingerprint: str, snapshot: WhiteboxSnapshot) -> None:
        key = (project_id, fingerprint)
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            if key in self._entries:
                del self._entries[key]
            self._entries[key] = (now, snapshot)
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
                self._evictions += 1

    def clear(self, project_id: str | None = None) -> int:
        with self._lock:
            if project_id is None:
                removed = len(self._entries)
                self._entries.clear()
                return removed
            to_delete = [key for key in self._entries if key[0] == project_id]
            for key in to_delete:
                del self._entries[key]
            return len(to_delete)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            self._purge_expired_locked(time.monotonic())
            total = self._hits + self._misses
            return {
                "entries": len(self._entries),
                "max_entries": self.max_entries,
                "ttl_seconds": self.ttl_seconds,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": round(self._hits / total, 4) if total > 0 else 0.0,
                "evictions": self._evictions,
            }


_whitebox_cache = WhiteboxIndexCache(max_entries=16, ttl_seconds=900.0)


def get_whitebox_cache_stats() -> dict[str, Any]:
    return _whitebox_cache.stats()


def clear_whitebox_cache(project_id: str | None = None) -> int:
    return _whitebox_cache.clear(project_id)


# ---------------------------------------------------------------------------
# Path and secret sanitization helpers
# ---------------------------------------------------------------------------


def _root_variants(roots: tuple[str, ...] | list[Path]) -> list[str]:
    variants: set[str] = set()
    for root in roots:
        raw = str(root).replace("\\", "/").rstrip("/")
        if len(raw) > 1:
            variants.add(raw)
        if isinstance(root, Path):
            res = str(root.resolve(strict=False)).replace("\\", "/").rstrip("/")
            if len(res) > 1:
                variants.add(res)
    return sorted(variants, key=len, reverse=True)


def _strip_host_paths(text: str, roots: tuple[str, ...] = ()) -> str:
    cleaned = text
    for variant in _root_variants(roots):
        if variant in cleaned:
            cleaned = cleaned.replace(variant + "/", "").replace(variant + "\\", "")
            cleaned = cleaned.replace(variant, "[WORKSPACE]")
    if "/workspace/" in cleaned:
        cleaned = cleaned.replace("/workspace/", "")
    if "/tmp/deepaudit/" in cleaned:
        cleaned = _TMP_DEEPAUDIT_RE.sub("", cleaned)
    return cleaned


def _to_repo_rel_posix(raw: str | None, roots: tuple[str, ...] = ()) -> str:
    if not raw:
        return ""
    text = _strip_host_paths(str(raw).replace("\\", "/").strip(), roots)
    if text.startswith("[WORKSPACE]/"):
        text = text.removeprefix("[WORKSPACE]/")
    elif text == "[WORKSPACE]":
        return ""
    if "\x00" in text or text.startswith("/") or _WINDOWS_ABS_RE.match(text):
        return ""
    text = posixpath.normpath(text).lstrip("./")
    if not text or text in {".", ".."} or text.startswith("../"):
        return ""
    if ".." in PurePosixPath(text).parts:
        return ""
    return text


def _scrub_text(
    text: str,
    *,
    roots: tuple[str, ...] = (),
    max_chars: int = _MAX_SNIPPET_CHARS,
) -> str:
    if not text:
        return ""
    cleaned = redact_secrets(_strip_host_paths(text, roots))
    if max_chars > 0 and len(cleaned) > max_chars:
        return cleaned[:max_chars]
    return cleaned


def _snippet_from_lines(
    file_lines: dict[str, list[str]],
    rel_path: str,
    line_start: int,
    line_end: int,
    *,
    roots: tuple[str, ...] = (),
    max_lines: int = 36,
    max_chars: int = _MAX_SNIPPET_CHARS,
) -> str:
    lines = file_lines.get(rel_path)
    if not lines:
        return ""
    lo = max(1, int(line_start or 1))
    hi = min(len(lines), max(lo, int(line_end or lo)))
    if hi - lo + 1 > max_lines:
        hi = lo + max_lines - 1
    raw = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(lo, hi + 1))
    return _scrub_text(raw, roots=roots, max_chars=max_chars)


# ---------------------------------------------------------------------------
# Snapshot construction
# ---------------------------------------------------------------------------


def _empty_snapshot(project_id: str, fingerprint: str = "empty") -> WhiteboxSnapshot:
    return WhiteboxSnapshot(
        project_id=project_id,
        workspace_fingerprint=fingerprint,
        routes=[],
        supergraph=CallSupergraph(Path(".")),
        file_lines={},
        sinks={},
        route_bindings=[],
        _workspace_roots=(),
    )


def _load_bounded_file_lines(
    workspace_dir: Path,
    rel_paths: list[str],
    roots: tuple[str, ...],
) -> dict[str, list[str]]:
    resolved_root = workspace_dir.resolve(strict=False)
    cache: dict[str, list[str]] = {}
    total_bytes = 0
    for raw_rel in rel_paths:
        if len(cache) >= _MAX_CACHED_FILES or total_bytes >= _MAX_TOTAL_CACHED_BYTES:
            break
        rel = _to_repo_rel_posix(raw_rel, roots)
        if not rel or rel in cache:
            continue
        target = resolved_root / rel
        try:
            if target.is_symlink():
                continue
            resolved = target.resolve(strict=False)
            if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
                continue
            size = resolved.stat().st_size
            if size > _MAX_CACHED_FILE_BYTES:
                continue
            data = resolved.read_bytes()
        except OSError:
            continue
        if len(data) > _MAX_CACHED_FILE_BYTES or b"\x00" in data:
            continue
        total_bytes += len(data)
        cache[rel] = data.decode("utf-8", errors="replace").splitlines()
    return cache


def _extract_sinks(
    supergraph: CallSupergraph,
    file_lines: dict[str, list[str]],
    roots: tuple[str, ...],
) -> dict[str, list[dict[str, Any]]]:
    by_symbol: dict[str, list[dict[str, Any]]] = {}
    seen: set[tuple[str, str, str, int]] = set()
    total = 0

    def _record(symbol_id: str, sink_kind: str, file_path: str, line: int, severity: str) -> None:
        nonlocal total
        if total >= _MAX_SINKS_PER_SNAPSHOT:
            return
        rel = _to_repo_rel_posix(file_path, roots)
        if not rel or not symbol_id:
            return
        key = (symbol_id, sink_kind, rel, line)
        if key in seen:
            return
        seen.add(key)
        by_symbol.setdefault(symbol_id, []).append(
            {
                "symbol_id": symbol_id,
                "sink_kind": sink_kind,
                "file_path": rel,
                "line": int(line or 1),
                "severity": severity,
            }
        )
        total += 1

    # 1. Reuse CallSupergraph's multi-language builtin sink detector.
    for hit in supergraph.discover_builtin_sinks(max_sinks=_MAX_SINKS_PER_SNAPSHOT):
        rel = _to_repo_rel_posix(hit.get("file_path"), roots)
        lineno = int(hit.get("line") or 1)
        pattern_id = str(hit.get("pattern_id") or "")
        family = pattern_id.removeprefix("ast-")
        sink_kind = _SINK_KIND_MAP.get(family)
        if not sink_kind or not rel:
            continue
        if family == "path_io":
            lines = file_lines.get(rel)
            if lines and 1 <= lineno <= len(lines) and _FILE_WRITE_RE.search(lines[lineno - 1]):
                sink_kind = "file_write"
        enc = supergraph._enclosing_symbol(rel, lineno)
        if enc is None:
            continue
        _record(enc.symbol_id, sink_kind, rel, lineno, str(hit.get("severity") or "high"))

    # 2. Supplement with additional deterministic sink kinds (file_write, xxe, ldap_exec, auth_bypass, etc.).
    for sym in supergraph.symbols.values():
        if total >= _MAX_SINKS_PER_SNAPSHOT:
            break
        if sym.kind not in {"function", "method", "route"}:
            continue
        rel = _to_repo_rel_posix(sym.file_path, roots)
        lines = file_lines.get(rel)
        if not lines:
            continue
        start = max(1, sym.line_start)
        end = min(len(lines), max(start, sym.line_end))
        for lineno in range(start, end + 1):
            text = lines[lineno - 1]
            stripped = text.strip()
            if not stripped or stripped.startswith(_COMMENT_PREFIXES):
                continue
            for sink_kind, severity, pattern in _EXTRA_SINK_PATTERNS:
                if not pattern.search(text):
                    continue
                if sink_kind == "deserialization" and _SAFE_SINK_LINE_RE.search(text):
                    continue
                _record(sym.symbol_id, sink_kind, rel, lineno, severity)
                if total >= _MAX_SINKS_PER_SNAPSHOT:
                    break

    for items in by_symbol.values():
        items.sort(
            key=lambda s: (
                -_SEVERITY_RANK.get(str(s["severity"]), 0),
                str(s["file_path"]),
                int(s["line"]),
                str(s["sink_kind"]),
            )
        )
    return by_symbol


def _resolve_route_symbol_id(
    route: dict[str, Any],
    supergraph: CallSupergraph,
    roots: tuple[str, ...],
) -> str:
    rel = _to_repo_rel_posix(route.get("file_path"), roots)
    line = int(route.get("line") or 0)
    handler = str(route.get("handler") or "").strip()
    handler_tail = handler.rsplit(".", 1)[-1] if handler else ""
    candidates = [
        supergraph.symbols[sid]
        for sid in supergraph.by_file.get(rel, ())
        if supergraph.symbols[sid].kind in {"function", "method", "route"}
    ]
    if not candidates:
        return ""

    if handler and not handler.startswith("<"):
        named = [
            sym
            for sym in candidates
            if sym.name == handler
            or sym.name == handler_tail
            or sym.qualified_name == handler
            or sym.qualified_name.endswith(f".{handler}")
        ]
        if named:
            named.sort(key=lambda s: (abs(s.line_start - line) if line > 0 else 0, s.line_start))
            return named[0].symbol_id

    if line > 0:
        enclosing = [sym for sym in candidates if sym.line_start <= line <= sym.line_end]
        if enclosing:
            enclosing.sort(key=lambda s: (s.line_end - s.line_start, s.line_start))
            return enclosing[0].symbol_id
        nearby = [sym for sym in candidates if 0 <= sym.line_start - line <= 8]
        if nearby:
            nearby.sort(key=lambda s: (s.line_start - line, s.line_start))
            return nearby[0].symbol_id
    return ""


def build_snapshot_from_directory(
    project_id: str,
    workspace_dir: Path,
    *,
    fingerprint: str | None = None,
) -> WhiteboxSnapshot:
    root = Path(workspace_dir).resolve(strict=True)
    roots = tuple(_root_variants([Path(workspace_dir), root]))
    fp = fingerprint or workspace_fingerprint(root)

    matrix = extract_route_matrix(root)
    routes: list[dict[str, Any]] = []
    for raw_route in matrix.get("routes") or []:
        rel = _to_repo_rel_posix(raw_route.get("file_path"), roots)
        route = dict(raw_route)
        route["file_path"] = rel
        routes.append(route)

    with CodeIndex(root) as code_index:
        code_index.build()
        supergraph = CallSupergraph.from_code_index(code_index)

    # Normalize supergraph file paths in place so downstream exports never hold host prefixes.
    ordered_files = sorted(
        {
            *(sym.file_path for sym in supergraph.symbols.values()),
            *(r["file_path"] for r in routes if r.get("file_path")),
        }
    )
    file_lines = _load_bounded_file_lines(root, ordered_files, roots)
    sinks = _extract_sinks(supergraph, file_lines, roots)

    route_bindings: list[dict[str, Any]] = []
    for route in routes:
        sid = _resolve_route_symbol_id(route, supergraph, roots)
        guards = _dedupe_scrubbed(
            [str(g) for g in (route.get("guards") or [])], roots=roots, limit=_MAX_GUARDS
        )
        route_bindings.append(
            {
                "method": str(route.get("method") or "ANY").upper(),
                "path": _normalize_http_path(str(route.get("path") or "/")),
                "symbol_id": sid,
                "guards": guards,
            }
        )
    route_bindings.sort(key=lambda r: (r["method"], r["path"], r["symbol_id"]))

    interproc_chains = _collect_interproc_taint_hints(root, supergraph, roots)

    return WhiteboxSnapshot(
        project_id=project_id,
        workspace_fingerprint=fp,
        routes=routes,
        supergraph=supergraph,
        file_lines=file_lines,
        sinks=sinks,
        route_bindings=route_bindings,
        interproc_chains=interproc_chains,
        _workspace_roots=roots,
    )


def _normalize_interproc_chain_hint(
    raw_chain: Mapping[str, Any],
    roots: tuple[str, ...],
) -> dict[str, Any]:
    hops = raw_chain.get("hops") if isinstance(raw_chain.get("hops"), Sequence) else ()
    hop_symbols: list[str] = []
    files: list[str] = []
    for raw_f in (
        *(raw_chain.get("files") if isinstance(raw_chain.get("files"), Sequence) else ()),
        raw_chain.get("source_file"),
        raw_chain.get("entrypoint_file"),
        raw_chain.get("sink_file"),
        *(h.get("file_path") for h in hops if isinstance(h, Mapping)),
    ):
        rel = _to_repo_rel_posix(str(raw_f) if raw_f else "", roots)
        if rel and rel not in files:
            files.append(rel)
    for raw_s in (
        raw_chain.get("entrypoint_id"),
        raw_chain.get("source_symbol"),
        raw_chain.get("entrypoint_label"),
        *(h.get("symbol_id") or h.get("symbol") for h in hops if isinstance(h, Mapping)),
    ):
        if raw_s:
            sym = _scrub_text(str(raw_s).strip(), roots=roots, max_chars=256)
            if sym and sym not in hop_symbols:
                hop_symbols.append(sym)
    sink_file = _to_repo_rel_posix(
        str(raw_chain.get("sink_file") or (files[-1] if files else "")),
        roots,
    )
    sink_line = int(raw_chain.get("sink_line") or 0)
    sink_kind = _scrub_text(
        str(raw_chain.get("sink_kind") or raw_chain.get("cwe_id") or raw_chain.get("pattern_id") or "taint"),
        roots=roots,
        max_chars=64,
    )
    severity = _scrub_text(str(raw_chain.get("severity") or "high").lower(), roots=roots, max_chars=32)
    hint: dict[str, Any] = {
        "source_file": _to_repo_rel_posix(
            str(raw_chain.get("source_file") or raw_chain.get("entrypoint_file") or (files[0] if files else "")),
            roots,
        ),
        "sink_file": sink_file,
        "sink_line": sink_line,
        "sink_kind": sink_kind,
        "severity": severity,
        "files": files[:16],
        "symbols": hop_symbols[:16],
    }
    access_path = raw_chain.get("access_path")
    if isinstance(access_path, str) and access_path.strip():
        hint["access_path"] = _scrub_text(access_path.strip(), roots=roots, max_chars=256)
    dispatch_hops = _sanitize_dispatch_hops(raw_chain.get("dispatch_hops"), roots)
    if dispatch_hops:
        hint["dispatch_hops"] = dispatch_hops
    step_locations = _sanitize_step_locations(raw_chain.get("step_locations"), roots)
    if step_locations:
        hint["step_locations"] = step_locations
    return hint


def _scrub_value(value: Any, roots: tuple[str, ...] = (), *, max_chars: int = _MAX_SNIPPET_CHARS) -> Any:
    if isinstance(value, str):
        return _scrub_text(value, roots=roots, max_chars=max_chars)
    if isinstance(value, Mapping):
        return {
            _scrub_text(str(k), roots=roots, max_chars=128): _scrub_value(
                v, roots=roots, max_chars=max_chars
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [_scrub_value(v, roots=roots, max_chars=max_chars) for v in value[:64]]
    return value


def _extract_v31_field(source: Any, key: str) -> Any:
    if isinstance(source, Mapping):
        val = source.get(key)
        if val is not None:
            return val
        for container_key in ("verification_artifact", "finding_metadata"):
            container = source.get(container_key)
            if isinstance(container, Mapping) and container.get(key) is not None:
                return container.get(key)
        return None
    val = getattr(source, key, None)
    if val is not None:
        return val
    for container_key in ("verification_artifact", "finding_metadata"):
        container = getattr(source, container_key, None)
        if isinstance(container, Mapping) and container.get(key) is not None:
            return container.get(key)
    return None


def _sanitize_step_locations(raw_steps: Any, roots: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    if not isinstance(raw_steps, Sequence) or isinstance(raw_steps, (str, bytes)):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw_steps[:_MAX_SLICE_NODES]:
        if not isinstance(entry, Mapping):
            continue
        rel = _to_repo_rel_posix(str(entry.get("file") or entry.get("file_path") or ""), roots)
        raw_line = entry.get("line") or entry.get("line_start")
        line = int(raw_line) if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line >= 1 else None
        step: dict[str, Any] = {
            "file": rel,
            "line": line,
            "symbol": _scrub_text(str(entry.get("symbol") or ""), roots=roots, max_chars=256),
            "role": _scrub_text(str(entry.get("role") or ""), roots=roots, max_chars=64),
            "access_path": (
                _scrub_text(str(entry.get("access_path")), roots=roots, max_chars=256)
                if entry.get("access_path")
                else None
            ),
            "dispatch_kind": (
                _scrub_text(str(entry.get("dispatch_kind")), roots=roots, max_chars=64)
                if entry.get("dispatch_kind")
                else None
            ),
            "snippet": _scrub_text(str(entry.get("snippet") or ""), roots=roots, max_chars=512),
        }
        if step["file"] or step["symbol"] or step["role"]:
            out.append(step)
    return out


def _sanitize_dispatch_hops(raw_hops: Any, roots: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    if not isinstance(raw_hops, Sequence) or isinstance(raw_hops, (str, bytes)):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw_hops[:32]:
        if isinstance(entry, Mapping):
            out.append(_scrub_value(entry, roots=roots, max_chars=256))
    return out


def enrich_verifypack_payload(
    finding: Any,
    base_payload: Mapping[str, Any] | None = None,
    *,
    roots: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Additively attach redacted v31 proof fields without altering v29 keys or statuses."""
    payload: dict[str, Any] = dict(base_payload) if isinstance(base_payload, Mapping) else {}

    for proof_key in (
        "oast_proof",
        "symbolic_proof",
        "native_crash_proof",
        "redos_proof",
        "fuzz_proof",
        "topology_proof",
        "artifact_audit",
    ):
        if proof_key in payload and payload[proof_key] is not None:
            continue
        raw_proof = _extract_v31_field(finding, proof_key)
        if isinstance(raw_proof, Mapping):
            payload[proof_key] = _scrub_value(raw_proof, roots=roots)

    if "step_locations" not in payload or not payload["step_locations"]:
        steps = _sanitize_step_locations(_extract_v31_field(finding, "step_locations"), roots)
        if steps:
            payload["step_locations"] = steps

    if "access_path" not in payload or not payload["access_path"]:
        raw_ap = _extract_v31_field(finding, "access_path")
        if isinstance(raw_ap, str) and raw_ap.strip():
            payload["access_path"] = _scrub_text(raw_ap.strip(), roots=roots, max_chars=256)

    if "dispatch_hops" not in payload or not payload["dispatch_hops"]:
        hops = _sanitize_dispatch_hops(_extract_v31_field(finding, "dispatch_hops"), roots)
        if hops:
            payload["dispatch_hops"] = hops

    return payload


def _collect_interproc_taint_hints(
    root: Path,
    supergraph: CallSupergraph,
    roots: tuple[str, ...],
) -> list[dict[str, Any]]:
    try:
        from app.services.audit_engine.interproc_taint import (
            build_interprocedural_taint_report,
        )
    except ImportError:
        return []
    try:
        report = build_interprocedural_taint_report(root, supergraph)
    except Exception:
        return []
    if not isinstance(report, Mapping):
        return []
    hints: list[dict[str, Any]] = []
    for raw_chain in (report.get("chains") or ())[:80]:
        if not isinstance(raw_chain, Mapping):
            continue
        if raw_chain.get("sanitized") is True or raw_chain.get("is_sanitized") is True:
            continue
        hint = _normalize_interproc_chain_hint(raw_chain, roots)
        if hint["sink_file"] or hint["symbols"]:
            hints.append(hint)
    return hints


_PRESERVED_SOURCE_ROOTS = frozenset(
    {
        "app",
        "src",
        "lib",
        "pkg",
        "cmd",
        "internal",
        "backend",
        "frontend",
        "server",
        "client",
        "api",
        "core",
        "services",
        "web",
        "packages",
        "modules",
    }
)


def _unwrap_single_root(base_dir: str) -> Path:
    base = Path(base_dir)
    items = os.listdir(base)
    real_items = [item for item in items if item not in {"__MACOSX", ".DS_Store"}]
    if ".git" not in items and len(real_items) == 1:
        single_item = base / real_items[0]
        if (
            not single_item.is_symlink()
            and single_item.is_dir()
            and single_item.name.lower() not in _PRESERVED_SOURCE_ROOTS
        ):
            return single_item
    return base


def _hash_stream_sha256(stream: Any) -> str:
    stream.seek(0)
    digest = hashlib.sha256()
    while chunk := stream.read(_HASH_CHUNK_BYTES):
        digest.update(chunk)
    stream.seek(0)
    return digest.hexdigest()


def _build_zip_snapshot_sync(
    project_id: str,
    archive: Any,
    fingerprint: str,
) -> WhiteboxSnapshot:
    with tempfile.TemporaryDirectory(prefix="shadowlens-whitebox-") as tmp_dir:
        archive.seek(0)
        with zipfile.ZipFile(archive, "r") as zf:
            extract_zip(zf, tmp_dir)
        workspace_dir = _unwrap_single_root(tmp_dir)
        return build_snapshot_from_directory(project_id, workspace_dir, fingerprint=fingerprint)


async def _load_user_repo_credentials(
    db: AsyncSession,
    project: Project,
    current_user: User,
) -> tuple[dict[str, str | None], str | None]:
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    config = result.scalar_one_or_none()
    other_config: dict[str, Any] = {}
    ssh_private_key: str | None = None
    if config and config.other_config:
        other_config = decrypt_config(json.loads(config.other_config), SENSITIVE_OTHER_FIELDS)
        if other_config.get("sshPrivateKey"):
            ssh_private_key = decrypt_sensitive_data(other_config["sshPrivateKey"])

    repo_type = project.repository_type or "other"
    is_super = is_system_admin(current_user)
    tokens: dict[str, str | None] = {
        "github_token": repository_token("github", other_config, is_superuser=is_super)
        if repo_type == "github"
        else None,
        "gitlab_token": repository_token("gitlab", other_config, is_superuser=is_super)
        if repo_type == "gitlab"
        else None,
        "gitea_token": repository_token("gitea", other_config, is_superuser=is_super)
        if repo_type == "gitea"
        else None,
        "bitbucket_token": repository_token("bitbucket", other_config, is_superuser=is_super)
        if repo_type == "bitbucket"
        else None,
        "gitblit_token": repository_token("gitblit", other_config, is_superuser=is_super)
        if repo_type == "gitblit"
        else None,
    }
    return tokens, ssh_private_key


async def _get_or_build_project_snapshot(
    db: AsyncSession,
    project: Project,
    current_user: User,
    *,
    branch: str | None = None,
) -> tuple[WhiteboxSnapshot, bool]:
    if project.source_type == "zip":
        try:
            async with open_project_zip(project.id, project.owner_id) as archive:
                zip_fp = f"zip:{await asyncio.to_thread(_hash_stream_sha256, archive)}"
                cached = _whitebox_cache.get(project.id, zip_fp)
                if cached is not None:
                    return cached, True
                snapshot = await asyncio.to_thread(
                    _build_zip_snapshot_sync, project.id, archive, zip_fp
                )
        except FileNotFoundError:
            return _empty_snapshot(project.id, "missing_zip"), False
        _whitebox_cache.put(project.id, zip_fp, snapshot)
        return snapshot, False

    if project.source_type == "repository":
        if not project.repository_url:
            return _empty_snapshot(project.id, "missing_repo_url"), False
        if branch is not None and not validate_branch_name(branch):
            raise ValueError("Invalid branch name")
        if not await asyncio.to_thread(
            validate_git_url, project.repository_url, project.repository_type
        ):
            raise ValueError("Invalid or unauthorized repository URL")

        effective_branch = branch or project.default_branch or ""
        repo_key_raw = f"{project.repository_url}\0{effective_branch}"
        repo_fp = f"repo:{hashlib.sha256(repo_key_raw.encode('utf-8')).hexdigest()}"
        cached = _whitebox_cache.get(project.id, repo_fp)
        if cached is not None:
            return cached, True

        tokens, ssh_private_key = await _load_user_repo_credentials(db, project, current_user)
        workspace_id = f"whitebox-{uuid.uuid4().hex}"
        try:
            loaded = await load_project_workspace(
                project,
                workspace_id,
                branch_name=branch,
                ssh_private_key=ssh_private_key,
                with_fingerprint=True,
                workspace_id=workspace_id,
                **tokens,
            )
            workspace_path, resolved_fp = loaded
            snapshot = await asyncio.to_thread(
                build_snapshot_from_directory,
                project.id,
                Path(workspace_path),
                fingerprint=resolved_fp,
            )
        finally:
            await asyncio.to_thread(cleanup_workspace, workspace_id)

        _whitebox_cache.put(project.id, repo_fp, snapshot)
        return snapshot, False

    return _empty_snapshot(project.id, f"unsupported:{project.source_type}"), False


# ---------------------------------------------------------------------------
# Unified diff parser (1:1 port of Nornelle v700_diff_cone.go)
# ---------------------------------------------------------------------------


def _unquote_diff_path(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
        s = bytes(s, "utf-8").decode("unicode_escape", errors="replace")
    return s.strip()


def _normalize_diff_path(raw: str) -> str:
    s = _unquote_diff_path(raw)
    if not s or s == "/dev/null":
        return ""
    s = s.replace("\\", "/")
    if s.startswith(("a/", "b/")):
        s = s[2:]
    s = s.removeprefix("./").lstrip("/")
    if "\x00" in s or _WINDOWS_ABS_RE.match(s):
        return ""
    cleaned = posixpath.normpath(s)
    if cleaned in {".", "..", "/"} or cleaned.startswith("../"):
        return ""
    if ".." in PurePosixPath(cleaned).parts:
        return ""
    return cleaned


def _parse_diff_git_header(line: str) -> tuple[str, str]:
    rest = line.removeprefix("diff --git ").strip()
    fields = rest.split()
    if len(fields) < 2:
        return "", ""
    return _normalize_diff_path(fields[0]), _normalize_diff_path(fields[-1])


def _parse_unified_header_path(rest: str) -> str:
    s = rest.strip()
    tab = s.find("\t")
    if tab >= 0:
        s = s[:tab]
    return _unquote_diff_path(s)


def _parse_unified_hunk_header(line: str) -> dict[str, Any] | None:
    match = _UNIFIED_HUNK_HEADER_RE.match(line)
    if not match:
        return None
    old_start = int(match.group(1))
    old_count = int(match.group(2)) if match.group(2) is not None else 1
    new_start = int(match.group(3))
    new_count = int(match.group(4)) if match.group(4) is not None else 1
    return {
        "old_start": old_start,
        "old_count": old_count,
        "new_start": new_start,
        "new_count": new_count,
        "added_lines": [],
        "removed_lines": [],
        "anchor_lines": [],
    }


def parse_unified_diff(unified_diff: str) -> list[dict[str, Any]]:
    if len(unified_diff) > _MAX_UNIFIED_DIFF_BYTES:
        raise ValueError(f"unified diff exceeds {_MAX_UNIFIED_DIFF_BYTES} bytes")
    if len(unified_diff) > _MAX_UNIFIED_DIFF_BYTES // 4:
        byte_len = len(unified_diff.encode("utf-8"))
        if byte_len > _MAX_UNIFIED_DIFF_BYTES:
            raise ValueError(f"unified diff exceeds {_MAX_UNIFIED_DIFF_BYTES} bytes")
    if not unified_diff.strip():
        return []

    raw_lines = unified_diff.split("\n")
    files: list[dict[str, Any]] = []
    cur_file: dict[str, Any] | None = None
    cur_hunk: dict[str, Any] | None = None
    old_line = 0
    new_line = 0
    old_rem = 0
    new_rem = 0
    in_hunk = False

    def flush_file() -> None:
        nonlocal cur_file, cur_hunk, in_hunk
        if cur_file is None:
            return
        if cur_hunk is not None:
            cur_file["hunks"].append(cur_hunk)
            cur_hunk = None
        if not cur_file["path"]:
            cur_file["path"] = cur_file["new_path"] or cur_file["old_path"]
        if cur_file["path"]:
            files.append(cur_file)
        cur_file = None
        in_hunk = False

    def ensure_file() -> dict[str, Any]:
        nonlocal cur_file
        if cur_file is None:
            cur_file = {
                "old_path": "",
                "new_path": "",
                "path": "",
                "deleted": False,
                "added": False,
                "hunks": [],
            }
        return cur_file

    for i, raw_line in enumerate(raw_lines):
        line = raw_line.rstrip("\r")

        if line.startswith("diff --git "):
            flush_file()
            f = ensure_file()
            old_p, new_p = _parse_diff_git_header(line)
            f["old_path"] = old_p
            f["new_path"] = new_p
            f["path"] = new_p or old_p
            continue

        if line.startswith("--- ") and not in_hunk:
            p = _parse_unified_header_path(line[4:])
            if cur_file is not None and cur_file["hunks"]:
                flush_file()
            f = ensure_file()
            if p == "/dev/null":
                f["added"] = True
                f["old_path"] = ""
            else:
                f["old_path"] = _normalize_diff_path(p)
                if not f["path"]:
                    f["path"] = f["old_path"]
            continue

        if line.startswith("+++ ") and not in_hunk:
            p = _parse_unified_header_path(line[4:])
            f = ensure_file()
            if p == "/dev/null":
                f["deleted"] = True
                f["new_path"] = ""
                if f["old_path"]:
                    f["path"] = f["old_path"]
            else:
                f["new_path"] = _normalize_diff_path(p)
                f["path"] = f["new_path"]
            continue

        if not in_hunk:
            if line.startswith("rename from "):
                f = ensure_file()
                f["old_path"] = _normalize_diff_path(line[len("rename from ") :])
                continue
            if line.startswith("rename to "):
                f = ensure_file()
                f["new_path"] = _normalize_diff_path(line[len("rename to ") :])
                f["path"] = f["new_path"]
                continue

        if line.startswith("@@ "):
            hunk = _parse_unified_hunk_header(line)
            if hunk is None:
                continue
            f = ensure_file()
            if cur_hunk is not None:
                f["hunks"].append(cur_hunk)
            cur_hunk = hunk
            old_line = hunk["old_start"]
            new_line = hunk["new_start"]
            old_rem = hunk["old_count"]
            new_rem = hunk["new_count"]
            in_hunk = True
            continue

        if not in_hunk or cur_hunk is None:
            continue

        # Handle next file header immediately after a hunk without misclassifying deleted "-- " lines.
        if line.startswith("--- "):
            hunk_finished = old_rem <= 0 and new_rem <= 0
            header_followed_by_plus = (
                old_rem == cur_hunk["old_count"]
                and new_rem == cur_hunk["new_count"]
                and i + 1 < len(raw_lines)
                and raw_lines[i + 1].rstrip("\r").startswith("+++ ")
            )
            if hunk_finished or header_followed_by_plus:
                flush_file()
                f = ensure_file()
                p = _parse_unified_header_path(line[4:])
                if p == "/dev/null":
                    f["added"] = True
                else:
                    f["old_path"] = _normalize_diff_path(p)
                    f["path"] = f["old_path"]
                continue

        if not line:
            old_line += 1
            new_line += 1
            if old_rem > 0:
                old_rem -= 1
            if new_rem > 0:
                new_rem -= 1
            continue

        prefix = line[0]
        if prefix == "+":
            if new_line > 0:
                cur_hunk["added_lines"].append(new_line)
            new_line += 1
            if new_rem > 0:
                new_rem -= 1
        elif prefix == "-":
            if old_line > 0:
                cur_hunk["removed_lines"].append(old_line)
            if new_line > 0:
                cur_hunk["anchor_lines"].append(new_line)
            old_line += 1
            if old_rem > 0:
                old_rem -= 1
        elif prefix == " ":
            old_line += 1
            new_line += 1
            if old_rem > 0:
                old_rem -= 1
            if new_rem > 0:
                new_rem -= 1
        elif prefix == "\\":
            continue
        else:
            in_hunk = False

    flush_file()
    return files


# ---------------------------------------------------------------------------
# Route matching & reverse slice
# ---------------------------------------------------------------------------


def _dedupe_scrubbed(
    items: list[str],
    *,
    roots: tuple[str, ...] = (),
    limit: int = _MAX_GUARDS,
    max_chars: int = 256,
) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        clean = _scrub_text(str(raw).strip(), roots=roots, max_chars=max_chars)
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
            if len(out) >= limit:
                break
    return out


def _normalize_http_path(raw: str) -> str:
    text = (raw or "/").strip()
    for sep in ("?", "#"):
        idx = text.find(sep)
        if idx >= 0:
            text = text[:idx]
    text = text.replace("\\", "/")
    if not text.startswith("/"):
        text = "/" + text
    text = re.sub(r"/{2,}", "/", text)
    if len(text) > 1:
        text = text.rstrip("/")
    return text or "/"


def _path_variants(live_path: str) -> list[tuple[str, int]]:
    variants: list[tuple[str, int]] = [(live_path, 1)]
    if live_path.startswith("/api/v1/"):
        variants.append((live_path.removeprefix("/api/v1"), 0))
    elif live_path.startswith("/api/"):
        variants.append((live_path.removeprefix("/api"), 0))
    elif live_path != "/":
        variants.append((f"/api{live_path}", 0))
        variants.append((f"/api/v1{live_path}", 0))
    return variants


def _is_param_segment(seg: str) -> bool:
    return bool(
        (seg.startswith(":") and len(seg) > 1)
        or _PARAM_SEG_CURLY_RE.match(seg)
        or _PARAM_SEG_ANGLE_RE.match(seg)
        or _PARAM_SEG_BRACKET_RE.match(seg)
    )


def _match_segments(pattern_segs: list[str], target_segs: list[str]) -> tuple[int, int, int] | None:
    if not pattern_segs and not target_segs:
        return (0, 0, 0)
    pi = 0
    ti = 0
    literals = 0
    params = 0
    wildcards = 0
    while pi < len(pattern_segs) and ti < len(target_segs):
        ps = pattern_segs[pi]
        ts = target_segs[ti]
        if ps == "*" or ps == "**":
            wildcards += 1
            if pi == len(pattern_segs) - 1:
                return (literals, -params, -wildcards)
            pi += 1
            continue
        if _is_param_segment(ps):
            params += 1
            pi += 1
            ti += 1
            continue
        if ps == ts or ps.lower() == ts.lower():
            literals += 1
            pi += 1
            ti += 1
            continue
        return None
    while pi < len(pattern_segs) and pattern_segs[pi] in {"*", "**"}:
        wildcards += 1
        pi += 1
    if pi != len(pattern_segs) or ti != len(target_segs):
        return None
    return (literals, -params, -wildcards)


def _match_route(
    routes: list[dict[str, Any]],
    method: str,
    live_path: str,
) -> tuple[dict[str, Any] | None, float]:
    norm_method = (method or "GET").strip().upper()
    target_variants = _path_variants(live_path)
    best_score: tuple[int, int, int, int, int, int] | None = None
    best_route: dict[str, Any] | None = None
    best_conf = 0.0

    for route in routes:
        r_method = str(route.get("method") or "ANY").strip().upper()
        if r_method == norm_method:
            method_rank = 2
        elif r_method in {"ANY", "*"}:
            method_rank = 1
        else:
            method_rank = 0

        r_path = _normalize_http_path(str(route.get("path") or "/"))
        pat_segs = [s for s in r_path.split("/") if s]
        for cand_path, exact_prefix in target_variants:
            tgt_segs = [s for s in cand_path.split("/") if s]
            matched = _match_segments(pat_segs, tgt_segs)
            if matched is None:
                continue
            literals, neg_params, neg_wildcards = matched
            score = (
                method_rank,
                exact_prefix,
                literals,
                neg_params,
                neg_wildcards,
                -abs(len(pat_segs) - len(tgt_segs)),
            )
            if best_score is None or score > best_score:
                best_score = score
                best_route = route
                if method_rank == 2 and exact_prefix == 1 and neg_params == 0 and neg_wildcards == 0:
                    best_conf = 0.95
                elif method_rank == 2 and exact_prefix == 1:
                    best_conf = 0.90
                elif method_rank == 2:
                    best_conf = 0.85
                elif method_rank == 1:
                    best_conf = 0.80
                else:
                    best_conf = 0.45

    return best_route, best_conf


def _param_hits_in_symbol(
    file_lines: dict[str, list[str]],
    rel_path: str,
    line_start: int,
    line_end: int,
    param_names: list[str],
) -> list[str]:
    if not param_names:
        return []
    lines = file_lines.get(rel_path)
    if not lines:
        return []
    lo = max(0, line_start - 1)
    hi = min(len(lines), max(lo + 1, line_end))
    body = "\n".join(lines[lo:hi])
    hits: list[str] = []
    for name in param_names:
        clean = name.strip()
        if not clean or len(clean) > 64:
            continue
        if re.search(rf"\b{re.escape(clean)}\b", body):
            hits.append(clean)
    return hits


def _fallback_match_symbol(
    snapshot: WhiteboxSnapshot,
    live_path: str,
    param_names: list[str],
) -> tuple[str, float]:
    tokens = [
        seg.lower()
        for seg in live_path.split("/")
        if len(seg) >= 3
        and not seg.isdigit()
        and not _UUID_RE.match(seg)
        and seg.lower() not in _IGNORE_PATH_TOKENS
    ]
    if not tokens and not param_names:
        return "", 0.0

    best_sid = ""
    best_score = 0
    for sid, sym in snapshot.supergraph.symbols.items():
        if sym.kind not in {"function", "method", "route"}:
            continue
        rel = _to_repo_rel_posix(sym.file_path, snapshot._workspace_roots)
        hay_file = rel.lower()
        hay_name = sym.name.lower()
        hay_qual = sym.qualified_name.lower()
        score = 0
        for tok in tokens:
            if tok == hay_name:
                score += 6
            elif tok in hay_name:
                score += 4
            elif tok in hay_qual:
                score += 3
            elif tok in hay_file:
                score += 2
        if param_names and score > 0:
            hits = _param_hits_in_symbol(
                snapshot.file_lines, rel, sym.line_start, sym.line_end, param_names
            )
            score += min(len(hits) * 2, 6)
        if sym.is_entrypoint and score > 0:
            score += 2
        if score > best_score:
            best_score = score
            best_sid = sid

    if not best_sid or best_score < 2:
        return "", 0.0
    conf = min(0.60, 0.35 + best_score * 0.03)
    return best_sid, round(conf, 2)


def _format_sink_label(sink: dict[str, Any], roots: tuple[str, ...]) -> str:
    fp = _to_repo_rel_posix(sink.get("file_path"), roots)
    line = int(sink.get("line") or 0)
    kind = str(sink.get("sink_kind") or "sink")
    sev = str(sink.get("severity") or "")
    label = f"{kind}:{fp}:{line}" if fp and line > 0 else kind
    if sev:
        label = f"{label} ({sev})"
    return _scrub_text(label, roots=roots, max_chars=256)


def _make_slice_node(
    snapshot: WhiteboxSnapshot,
    sid: str,
    role: str,
    *,
    line_start: int | None = None,
    line_end: int | None = None,
) -> dict[str, Any]:
    sym = snapshot.supergraph.symbols[sid]
    roots = snapshot._workspace_roots
    rel = _to_repo_rel_posix(sym.file_path, roots)
    start = int(line_start if line_start is not None else sym.line_start or 1)
    end = int(line_end if line_end is not None else max(start, sym.line_end or start))
    return {
        "file_path": rel,
        "line_start": start,
        "line_end": end,
        "symbol": _scrub_text(sym.qualified_name or sym.name, roots=roots, max_chars=256),
        "role": role,
        "snippet": _snippet_from_lines(snapshot.file_lines, rel, start, end, roots=roots),
    }


def compute_reverse_slice_from_snapshot(
    snapshot: WhiteboxSnapshot,
    request: ReverseSliceRequestModel | dict[str, Any],
    *,
    source: str = "shadowlens_stream",
) -> dict[str, Any]:
    req = (
        request
        if isinstance(request, ReverseSliceRequestModel)
        else ReverseSliceRequestModel.model_validate(request)
    )
    roots = snapshot._workspace_roots
    graph = snapshot.supergraph
    method = (req.method or "GET").strip().upper()
    live_path = _normalize_http_path(req.path)
    project_id = req.project_id or snapshot.project_id

    matched_route, confidence = _match_route(snapshot.routes, method, live_path)
    handler_sid = ""
    handler_name = ""
    route_label = f"{method} {live_path}"
    guards_raw: list[str] = []

    if matched_route is not None:
        r_method = str(matched_route.get("method") or method).upper()
        r_path = _normalize_http_path(str(matched_route.get("path") or live_path))
        route_label = f"{r_method} {r_path}"
        handler_name = str(matched_route.get("handler") or "")
        handler_sid = _resolve_route_symbol_id(matched_route, graph, roots)
        route_guards = [str(g) for g in (matched_route.get("guards") or [])]
        guards_raw.extend(route_guards)
        guard_status = str(matched_route.get("guard_status") or "")
        if not route_guards and guard_status in {"missing_guard", "public_declared", "unknown"}:
            guards_raw.append(f"status:{guard_status}")
        if not handler_sid:
            confidence = min(confidence, 0.70)
    else:
        handler_sid, confidence = _fallback_match_symbol(snapshot, live_path, req.param_names)

    if handler_sid and handler_sid in graph.symbols:
        h_sym = graph.symbols[handler_sid]
        handler_name = h_sym.qualified_name or h_sym.name or handler_name

    # Collect middleware, upstream callers/guards, and downstream callees/sinks.
    mw_sids: list[str] = []
    caller_sids: list[str] = []
    callee_dists: dict[str, int] = {}
    matched_params: set[str] = set()
    guard_nodes: list[dict[str, Any]] = []
    caller_nodes: list[dict[str, Any]] = []
    callee_candidates: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
    sink_candidates: list[tuple[tuple[int, int, int, str], dict[str, Any], dict[str, Any]]] = []
    seen_sids: set[str] = set()

    if handler_sid and handler_sid in graph.symbols:
        seen_sids.add(handler_sid)
        h_sym = graph.symbols[handler_sid]
        h_rel = _to_repo_rel_posix(h_sym.file_path, roots)
        h_lines = snapshot.file_lines.get(h_rel, [])
        if h_lines:
            for g in _extract_guards_from_lines(
                h_rel, h_sym.qualified_name, h_lines, h_sym.line_start, h_sym.line_end
            )[:8]:
                guards_raw.append(f"{g['kind']}:{g['detail']}")
        for bg in graph._bridge_guards.get(handler_sid, ())[:8]:
            guards_raw.append(f"{bg.get('kind', 'guard')}:{bg.get('detail') or bg.get('symbol', '')}")
        matched_params.update(
            _param_hits_in_symbol(
                snapshot.file_lines, h_rel, h_sym.line_start, h_sym.line_end, req.param_names
            )
        )

        # Direct route middleware symbols
        for mw_id in graph._route_middleware.get(handler_sid, ()):
            if mw_id not in graph.symbols or mw_id in seen_sids:
                continue
            seen_sids.add(mw_id)
            mw_sids.append(mw_id)
            mw_sym = graph.symbols[mw_id]
            guards_raw.append(mw_sym.qualified_name or mw_sym.name)
            for bg in graph._bridge_guards.get(mw_id, ())[:4]:
                guards_raw.append(f"{bg.get('kind', 'guard')}:{bg.get('detail', '')}")
            guard_nodes.append(_make_slice_node(snapshot, mw_id, "middleware"))

        # Upstream BFS along in_edges (callers / enclosing guards)
        up_seen = {handler_sid}
        up_queue: deque[tuple[str, int]] = deque([(handler_sid, 0)])
        while up_queue and len(caller_sids) < _MAX_SLICE_NODES:
            cur, depth = up_queue.popleft()
            if depth >= req.max_depth:
                continue
            for edge in graph.in_edges.get(cur, ()):
                src = edge.src_id
                if src in up_seen or src not in graph.symbols:
                    continue
                up_seen.add(src)
                caller_sids.append(src)
                up_queue.append((src, depth + 1))
                src_sym = graph.symbols[src]
                src_rel = _to_repo_rel_posix(src_sym.file_path, roots)
                src_lines = snapshot.file_lines.get(src_rel, [])
                has_guard = bool(
                    _GUARD_FN_RE.search(src_sym.name)
                    or graph._bridge_guards.get(src)
                    or (
                        src_lines
                        and any(
                            _AUTH_GUARD_RE.search(src_lines[ln - 1])
                            for ln in range(
                                max(1, src_sym.line_start),
                                min(len(src_lines), src_sym.line_end) + 1,
                            )
                        )
                    )
                )
                if has_guard:
                    guards_raw.append(src_sym.qualified_name or src_sym.name)
                    for bg in graph._bridge_guards.get(src, ())[:4]:
                        guards_raw.append(f"{bg.get('kind', 'guard')}:{bg.get('detail', '')}")
                if src not in seen_sids:
                    seen_sids.add(src)
                    role = "guard" if has_guard else "caller"
                    node = _make_slice_node(snapshot, src, role)
                    (guard_nodes if role == "guard" else caller_nodes).append(node)

        # Downstream BFS along out_edges (handler at hop 0 -> callees -> sinks)
        callee_dists[handler_sid] = 0
        dn_queue: deque[tuple[str, int]] = deque([(handler_sid, 0)])
        max_visit = 512
        while dn_queue and len(callee_dists) < max_visit:
            cur, depth = dn_queue.popleft()
            if depth >= req.max_depth:
                continue
            for edge in graph.out_edges.get(cur, ()):
                dst = edge.dst_id
                if dst in callee_dists or dst not in graph.symbols:
                    continue
                callee_dists[dst] = depth + 1
                dn_queue.append((dst, depth + 1))

        for sid, hop in sorted(callee_dists.items(), key=lambda kv: (kv[1], kv[0])):
            sym = graph.symbols[sid]
            rel = _to_repo_rel_posix(sym.file_path, roots)
            param_hits = _param_hits_in_symbol(
                snapshot.file_lines, rel, sym.line_start, sym.line_end, req.param_names
            )
            matched_params.update(param_hits)
            sym_sinks = snapshot.sinks.get(sid, ())
            for sink in sym_sinks:
                sev_rank = _SEVERITY_RANK.get(str(sink.get("severity")), 0)
                rank = (0 if param_hits else 1, hop, -sev_rank, str(sink.get("sink_kind") or ""))
                sink_line = int(sink.get("line") or sym.line_start or 1)
                sink_node = _make_slice_node(
                    snapshot,
                    sid,
                    "sink",
                    line_start=max(sym.line_start, sink_line - 3),
                    line_end=min(max(sym.line_end, sink_line), sink_line + 3),
                )
                sink_candidates.append((rank, sink, sink_node))
            if sid != handler_sid and not sym_sinks and sid not in seen_sids:
                seen_sids.add(sid)
                callee_candidates.append(
                    ((0 if param_hits else 1, hop, sid), _make_slice_node(snapshot, sid, "callee"))
                )

    sink_candidates.sort(key=lambda item: item[0])
    callee_candidates.sort(key=lambda item: item[0])

    sinks_out: list[str] = []
    sink_nodes: list[dict[str, Any]] = []
    seen_sink_labels: set[str] = set()
    for _, sink, node in sink_candidates:
        label = _format_sink_label(sink, roots)
        if label and label not in seen_sink_labels:
            seen_sink_labels.add(label)
            sinks_out.append(label)
            if sink["symbol_id"] != handler_sid or len(sink_nodes) == 0:
                sink_nodes.append(node)
        if len(sinks_out) >= _MAX_GUARDS:
            break

    interproc_hints: list[str] = []
    if snapshot.interproc_chains:
        reachable_sids = set(callee_dists)
        if handler_sid:
            reachable_sids.add(handler_sid)
        reachable_names = {
            graph.symbols[sid].name
            for sid in reachable_sids
            if sid in graph.symbols and graph.symbols[sid].name
        } | {
            graph.symbols[sid].qualified_name
            for sid in reachable_sids
            if sid in graph.symbols and graph.symbols[sid].qualified_name
        }
        reachable_files = {
            _to_repo_rel_posix(graph.symbols[sid].file_path, roots)
            for sid in reachable_sids
            if sid in graph.symbols
        }
        if not reachable_files and matched_route is not None:
            m_fp = _to_repo_rel_posix(matched_route.get("file_path"), roots)
            if m_fp:
                reachable_files.add(m_fp)
        for hint in snapshot.interproc_chains:
            if len(sinks_out) >= _MAX_GUARDS:
                break
            hint_syms = set(hint.get("symbols") or ())
            src_file = str(hint.get("source_file") or "")
            hint_files = set(hint.get("files") or ())
            sym_matched = bool(hint_syms & (reachable_sids | reachable_names))
            if sym_matched:
                matched = True
            elif not hint_syms or not (hint_syms & set(graph.symbols)):
                matched = bool(
                    (src_file and src_file in reachable_files)
                    or (not src_file and hint_files & reachable_files)
                )
            else:
                matched = False
            if not matched:
                continue
            sink_file = _to_repo_rel_posix(hint.get("sink_file"), roots)
            sink_line = int(hint.get("sink_line") or 0)
            sink_kind = str(hint.get("sink_kind") or "taint")
            sev = str(hint.get("severity") or "")
            label = f"interproc:{sink_kind}:{sink_file}:{sink_line}" if sink_file and sink_line > 0 else f"interproc:{sink_kind}"
            if sev:
                label = f"{label} ({sev})"
            label = _scrub_text(label, roots=roots, max_chars=256)
            if label and label not in seen_sink_labels:
                seen_sink_labels.add(label)
                sinks_out.append(label)
                interproc_hints.append(label)

    nodes: list[dict[str, Any]] = []
    if handler_sid and handler_sid in graph.symbols:
        nodes.append(_make_slice_node(snapshot, handler_sid, "handler"))
    for bucket in (
        guard_nodes,
        sink_nodes,
        [n for _, n in callee_candidates],
        caller_nodes,
    ):
        for node in bucket:
            if len(nodes) >= _MAX_SLICE_NODES:
                break
            nodes.append(node)
        if len(nodes) >= _MAX_SLICE_NODES:
            break

    guards_out = _dedupe_scrubbed(guards_raw, roots=roots, limit=_MAX_GUARDS)

    waf_header_hit = any(k.lower() in _WAF_HEADER_KEYS for k in req.headers)
    reasons: list[str] = []
    if req.waf_matched or waf_header_hit:
        reasons.append("WAF blocked")
    if req.status_code == 403:
        reasons.append("HTTP 403 forbidden")
    elif req.status_code == 500:
        reasons.append("HTTP 500 server error")
    elif req.status_code > 0:
        reasons.append(f"HTTP {req.status_code}")
    if req.block_reason:
        reasons.append(_scrub_text(req.block_reason, roots=roots, max_chars=120))

    reason_text = f" [{', '.join(reasons)}]" if reasons else ""
    if handler_sid and handler_sid in graph.symbols:
        h_sym = graph.symbols[handler_sid]
        h_rel = _to_repo_rel_posix(h_sym.file_path, roots)
        parts = [f"Route {route_label}{reason_text} mapped to {h_sym.qualified_name} ({h_rel}:{h_sym.line_start})."]
    elif matched_route is not None:
        m_rel = _to_repo_rel_posix(matched_route.get("file_path"), roots)
        m_line = int(matched_route.get("line") or 0)
        parts = [f"Route {route_label}{reason_text} matched {handler_name or 'handler'} ({m_rel}:{m_line})."]
    else:
        parts = [f"No matching route or symbol found for {route_label}{reason_text}."]

    if guards_out:
        parts.append(f"Guards ({len(guards_out)}): {', '.join(guards_out[:4])}.")
    if sinks_out:
        parts.append(f"Reachable sinks ({len(sinks_out)}): {', '.join(sinks_out[:4])}.")
    if interproc_hints:
        parts.append(f"Interproc taint hints ({len(interproc_hints)}): {', '.join(interproc_hints[:3])}.")
    if matched_params:
        parts.append(f"Matched params: {', '.join(sorted(matched_params)[:8])}.")

    summary = _scrub_text(" ".join(parts), roots=roots, max_chars=_MAX_SNIPPET_CHARS)
    top_snippet = nodes[0]["snippet"] if nodes else ""
    if not top_snippet and len(nodes) > 1:
        top_snippet = nodes[1]["snippet"]

    return {
        "request_id": _scrub_text(req.request_id, roots=roots, max_chars=128),
        "project_id": _scrub_text(project_id, roots=roots, max_chars=128),
        "source": _scrub_text(source, roots=roots, max_chars=64),
        "route": _scrub_text(route_label, roots=roots, max_chars=512),
        "handler": _scrub_text(handler_name, roots=roots, max_chars=256),
        "guards": guards_out,
        "sinks": sinks_out,
        "nodes": nodes[:_MAX_SLICE_NODES],
        "summary": summary,
        "snippet": top_snippet[:_MAX_SNIPPET_CHARS],
        "confidence": float(confidence),
    }


# ---------------------------------------------------------------------------
# Diff-cone and call-graph export
# ---------------------------------------------------------------------------


def _range_overlaps_hunk(start: int, end: int, hunk: dict[str, Any]) -> bool:
    added = hunk.get("added_lines") or ()
    removed = hunk.get("removed_lines") or ()
    anchors = hunk.get("anchor_lines") or ()
    if added or removed or anchors:
        return any(start <= ln <= end for ln in added) or any(
            start <= ln <= end for ln in removed
        ) or any(start <= ln <= end for ln in anchors)
    new_count = int(hunk.get("new_count") or 0)
    new_start = int(hunk.get("new_start") or 0)
    if new_count > 0 and new_start > 0:
        if start <= new_start + new_count - 1 and end >= new_start:
            return True
    old_count = int(hunk.get("old_count") or 0)
    old_start = int(hunk.get("old_start") or 0)
    if old_count > 0 and old_start > 0:
        if start <= old_start + old_count - 1 and end >= old_start:
            return True
    return False


def _symbol_overlaps_hunks(line_start: int, line_end: int, hunks: list[dict[str, Any]]) -> bool:
    if not hunks:
        return line_start <= 0
    if line_start <= 0:
        return True
    end = max(line_start, line_end)
    return any(_range_overlaps_hunk(line_start, end, hunk) for hunk in hunks)


def _line_overlaps_hunks(line: int, hunks: list[dict[str, Any]]) -> bool:
    if line <= 0 or not hunks:
        return False
    return any(_range_overlaps_hunk(line, line, hunk) for hunk in hunks)


def _bounded_bfs(
    seeds: list[str],
    adj: dict[str, list[str]],
    max_hops: int,
    max_nodes: int,
) -> tuple[dict[str, int], bool]:
    dist: dict[str, int] = {}
    queue: deque[str] = deque()
    truncated = False
    for sid in seeds:
        if len(dist) >= max_nodes:
            truncated = True
            break
        if sid not in dist:
            dist[sid] = 0
            queue.append(sid)

    while queue:
        cur = queue.popleft()
        cur_depth = dist[cur]
        neighbors = adj.get(cur)
        if not neighbors:
            continue
        if cur_depth >= max_hops:
            if any(nb not in dist for nb in neighbors):
                truncated = True
            continue
        for nb in neighbors:
            if nb in dist:
                continue
            if len(dist) >= max_nodes:
                truncated = True
                break
            dist[nb] = cur_depth + 1
            queue.append(nb)
    return dist, truncated


def compute_diff_cone_from_snapshot(
    snapshot: WhiteboxSnapshot,
    request: DiffConeRequestModel | dict[str, Any],
) -> dict[str, Any]:
    req = (
        request
        if isinstance(request, DiffConeRequestModel)
        else DiffConeRequestModel.model_validate(request)
    )
    max_rev = int(req.max_reverse_hops)
    max_fwd = int(req.max_forward_hops)
    max_nodes = int(req.max_nodes)
    roots = snapshot._workspace_roots
    graph = snapshot.supergraph

    file_hunks = parse_unified_diff(req.unified_diff)
    if not file_hunks:
        return {
            "changed_files": [],
            "hunks": [],
            "impacted_files": [],
            "direct_symbols": [],
            "impacted_symbols": [],
            "impacted_routes": [],
            "impacted_sinks": [],
            "truncated": False,
            "max_reverse_hops": max_rev,
            "max_forward_hops": max_fwd,
        }

    changed_files_set: set[str] = set()
    hunks_by_file: dict[str, list[dict[str, Any]]] = {}
    for fh in file_hunks:
        path = fh["path"]
        old_path = fh["old_path"]
        if path:
            changed_files_set.add(path)
            hunks_by_file.setdefault(path, []).extend(fh["hunks"])
        if old_path and old_path != path:
            changed_files_set.add(old_path)
            hunks_by_file.setdefault(old_path, []).extend(fh["hunks"])

    sym_by_id: dict[str, dict[str, Any]] = {}
    syms_by_file: dict[str, list[dict[str, Any]]] = {}
    for sid, sym in graph.symbols.items():
        rel = _to_repo_rel_posix(sym.file_path, roots)
        start = int(sym.line_start or 0)
        end = max(start, int(sym.line_end or start))
        entry = {
            "id": sid,
            "name": _scrub_text(sym.name, roots=roots, max_chars=256),
            "file_path": rel,
            "start_line": start,
            "end_line": end,
            "kind": sym.kind,
        }
        sym_by_id[sid] = entry
        if rel:
            syms_by_file.setdefault(rel, []).append(entry)

    fwd_adj: dict[str, list[str]] = {}
    rev_adj: dict[str, list[str]] = {}
    edge_seen: set[tuple[str, str]] = set()
    for src_id, edges in graph.out_edges.items():
        for edge in edges:
            key = (src_id, edge.dst_id)
            if key in edge_seen:
                continue
            edge_seen.add(key)
            fwd_adj.setdefault(src_id, []).append(edge.dst_id)
            rev_adj.setdefault(edge.dst_id, []).append(src_id)
    for adj in (fwd_adj, rev_adj):
        for lst in adj.values():
            lst.sort()

    seed_set: set[str] = set()
    for fp, hunks in hunks_by_file.items():
        for sym in syms_by_file.get(fp, ()):
            if _symbol_overlaps_hunks(sym["start_line"], sym["end_line"], hunks):
                seed_set.add(sym["id"])

    all_sinks: list[dict[str, Any]] = [
        sink for items in snapshot.sinks.values() for sink in items
    ]
    direct_line_sinks: set[int] = set()
    for idx, sink in enumerate(all_sinks):
        fp = _to_repo_rel_posix(sink.get("file_path"), roots)
        if fp in hunks_by_file and _line_overlaps_hunks(int(sink.get("line") or 0), hunks_by_file[fp]):
            direct_line_sinks.add(idx)
            sid = str(sink.get("symbol_id") or "").strip()
            if sid:
                seed_set.add(sid)

    seeds = sorted(seed_set)
    rev_dist, rev_trunc = _bounded_bfs(seeds, rev_adj, max_rev, max_nodes)
    fwd_dist, fwd_trunc = _bounded_bfs(seeds, fwd_adj, max_fwd, max_nodes)
    truncated = rev_trunc or fwd_trunc

    impacted_files_set = set(changed_files_set)
    all_impacted_ids = set(rev_dist) | set(fwd_dist)
    impacted_symbols: list[dict[str, Any]] = []
    for sid in all_impacted_ids:
        in_rev = sid in rev_dist
        in_fwd = sid in fwd_dist
        r_hop = rev_dist.get(sid, 0)
        f_hop = fwd_dist.get(sid, 0)
        if (in_rev and r_hop == 0) or (in_fwd and f_hop == 0):
            relation = "direct"
            hops = 0
        elif in_rev and in_fwd:
            relation = "both"
            hops = min(r_hop, f_hop)
        elif in_rev:
            relation = "upstream_caller"
            hops = r_hop
        else:
            relation = "downstream_callee"
            hops = f_hop

        sym = sym_by_id.get(sid)
        if sym is not None:
            if sym["file_path"]:
                impacted_files_set.add(sym["file_path"])
            impacted_symbols.append({**sym, "relation": relation, "hops": hops})
        else:
            impacted_symbols.append(
                {
                    "id": sid,
                    "name": "",
                    "file_path": "",
                    "start_line": 0,
                    "end_line": 0,
                    "kind": "",
                    "relation": relation,
                    "hops": hops,
                }
            )
    impacted_symbols.sort(key=lambda s: (s["hops"], s["id"]))

    route_dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rt in snapshot.route_bindings:
        sid = str(rt.get("symbol_id") or "").strip()
        best_hop: int | None = None
        if sid in rev_dist:
            best_hop = rev_dist[sid]
        if sid:
            for mw_id in graph._route_middleware.get(sid, ()):
                if mw_id in rev_dist and (best_hop is None or rev_dist[mw_id] < best_hop):
                    best_hop = rev_dist[mw_id]
        for g in rt.get("guards") or ():
            g_str = str(g).strip()
            if g_str in rev_dist and (best_hop is None or rev_dist[g_str] < best_hop):
                best_hop = rev_dist[g_str]
            else:
                g_tail = g_str.rsplit(".", 1)[-1].split("(", 1)[0]
                for cand_id in graph.by_name.get(g_tail, ()):
                    if cand_id in rev_dist and (best_hop is None or rev_dist[cand_id] < best_hop):
                        best_hop = rev_dist[cand_id]
        if best_hop is None:
            continue
        method = str(rt.get("method") or "ANY").upper()
        path = _scrub_text(str(rt.get("path") or "/"), roots=roots, max_chars=512)
        key = (method, path, sid)
        cand = {
            "method": method,
            "path": path,
            "symbol_id": sid,
            "guards": list(rt.get("guards") or []),
            "hops": best_hop,
        }
        prev = route_dedup.get(key)
        if prev is None or cand["hops"] < prev["hops"]:
            route_dedup[key] = cand

    impacted_routes = sorted(
        route_dedup.values(),
        key=lambda r: (r["hops"], r["method"], r["path"], r["symbol_id"]),
    )

    sink_dedup: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    for idx, sink in enumerate(all_sinks):
        sid = str(sink.get("symbol_id") or "").strip()
        if idx in direct_line_sinks:
            hop = 0
        elif sid in fwd_dist:
            hop = fwd_dist[sid]
        else:
            continue
        fp = _to_repo_rel_posix(sink.get("file_path"), roots)
        if not fp and sid in sym_by_id:
            fp = sym_by_id[sid]["file_path"]
        if fp:
            impacted_files_set.add(fp)
        line = int(sink.get("line") or 0)
        sink_kind = str(sink.get("sink_kind") or "")
        key = (sid, sink_kind, fp, line)
        cand = {
            "symbol_id": sid,
            "sink_kind": sink_kind,
            "file_path": fp,
            "line": line,
            "severity": str(sink.get("severity") or ""),
            "hops": hop,
        }
        prev = sink_dedup.get(key)
        if prev is None or cand["hops"] < prev["hops"]:
            sink_dedup[key] = cand

    impacted_sinks = sorted(
        sink_dedup.values(),
        key=lambda s: (s["hops"], s["sink_kind"], s["symbol_id"], s["file_path"], s["line"]),
    )

    return {
        "changed_files": sorted(changed_files_set),
        "hunks": file_hunks,
        "impacted_files": sorted(impacted_files_set),
        "direct_symbols": seeds,
        "impacted_symbols": impacted_symbols,
        "impacted_routes": impacted_routes,
        "impacted_sinks": impacted_sinks,
        "truncated": truncated,
        "max_reverse_hops": max_rev,
        "max_forward_hops": max_fwd,
    }


def export_call_graph_from_snapshot(
    snapshot: WhiteboxSnapshot,
    *,
    max_symbols: int = 4000,
    max_edges: int = 12000,
) -> dict[str, Any]:
    roots = snapshot._workspace_roots
    graph = snapshot.supergraph
    sym_cap = max(0, int(max_symbols))
    edge_cap = max(0, int(max_edges))

    all_symbols: list[dict[str, Any]] = []
    for sid, sym in graph.symbols.items():
        rel = _to_repo_rel_posix(sym.file_path, roots)
        start = int(sym.line_start or 0)
        end = max(start, int(sym.line_end or start))
        all_symbols.append(
            {
                "id": sid,
                "name": _scrub_text(sym.name, roots=roots, max_chars=256),
                "file_path": rel,
                "start_line": start,
                "end_line": end,
                "kind": sym.kind,
            }
        )
    all_symbols.sort(key=lambda s: (s["file_path"], s["start_line"], s["id"]))
    exported_symbols = all_symbols[:sym_cap]
    exported_ids = {s["id"] for s in exported_symbols}

    edge_seen: set[tuple[str, str, str]] = set()
    exported_edges: list[dict[str, Any]] = []
    for src_id in sorted(graph.out_edges):
        if src_id not in exported_ids:
            continue
        for edge in graph.out_edges[src_id]:
            if edge.dst_id not in exported_ids:
                continue
            key = (src_id, edge.dst_id, edge.edge_kind)
            if key in edge_seen:
                continue
            edge_seen.add(key)
            exported_edges.append(
                {
                    "caller": src_id,
                    "callee": edge.dst_id,
                    "kind": edge.edge_kind,
                }
            )
    exported_edges.sort(key=lambda e: (e["caller"], e["callee"], e["kind"]))
    exported_edges = exported_edges[:edge_cap]

    routes = [
        {
            "method": rt["method"],
            "path": _scrub_text(rt["path"], roots=roots, max_chars=512),
            "symbol_id": rt["symbol_id"],
            "guards": list(rt["guards"]),
        }
        for rt in snapshot.route_bindings
    ]

    sinks: list[dict[str, Any]] = []
    for sid in sorted(snapshot.sinks):
        if sid not in exported_ids:
            continue
        for sk in snapshot.sinks[sid]:
            sinks.append(
                {
                    "symbol_id": sid,
                    "sink_kind": sk["sink_kind"],
                    "file_path": _to_repo_rel_posix(sk["file_path"], roots),
                    "line": int(sk["line"] or 0),
                    "severity": sk["severity"],
                }
            )
    sinks.sort(key=lambda s: (s["file_path"], s["line"], s["sink_kind"], s["symbol_id"]))

    return {
        "symbols": exported_symbols,
        "edges": exported_edges,
        "routes": routes,
        "sinks": sinks,
    }


# ---------------------------------------------------------------------------
# Async public API (no circular imports with nornelle_stream_hub)
# ---------------------------------------------------------------------------


async def compute_project_reverse_slice_with_meta(
    db: AsyncSession,
    project: Project,
    current_user: User,
    request: ReverseSliceRequestModel | dict[str, Any],
    *,
    source: str = "shadowlens_stream",
) -> tuple[dict[str, Any], bool]:
    req = (
        request
        if isinstance(request, ReverseSliceRequestModel)
        else ReverseSliceRequestModel.model_validate(request)
    )
    snapshot, cache_hit = await _get_or_build_project_snapshot(
        db, project, current_user, branch=req.branch
    )
    result = await asyncio.to_thread(
        compute_reverse_slice_from_snapshot, snapshot, req, source=source
    )
    return result, cache_hit


async def compute_project_reverse_slice(
    db: AsyncSession,
    project: Project,
    current_user: User,
    request: ReverseSliceRequestModel | dict[str, Any],
    *,
    source: str = "shadowlens_stream",
) -> dict[str, Any]:
    result, _ = await compute_project_reverse_slice_with_meta(
        db, project, current_user, request, source=source
    )
    return result


async def compute_project_diff_cone_with_meta(
    db: AsyncSession,
    project: Project,
    current_user: User,
    request: DiffConeRequestModel | dict[str, Any],
) -> tuple[dict[str, Any], bool]:
    req = (
        request
        if isinstance(request, DiffConeRequestModel)
        else DiffConeRequestModel.model_validate(request)
    )
    snapshot, cache_hit = await _get_or_build_project_snapshot(
        db, project, current_user, branch=req.branch
    )
    result = await asyncio.to_thread(compute_diff_cone_from_snapshot, snapshot, req)
    return result, cache_hit


async def compute_project_diff_cone(
    db: AsyncSession,
    project: Project,
    current_user: User,
    request: DiffConeRequestModel | dict[str, Any],
) -> dict[str, Any]:
    result, _ = await compute_project_diff_cone_with_meta(db, project, current_user, request)
    return result


async def export_project_call_graph(
    db: AsyncSession,
    project: Project,
    current_user: User,
    *,
    branch: str | None = None,
    max_symbols: int = 4000,
    max_edges: int = 12000,
) -> dict[str, Any]:
    snapshot, _ = await _get_or_build_project_snapshot(db, project, current_user, branch=branch)
    return await asyncio.to_thread(
        export_call_graph_from_snapshot,
        snapshot,
        max_symbols=max_symbols,
        max_edges=max_edges,
    )
