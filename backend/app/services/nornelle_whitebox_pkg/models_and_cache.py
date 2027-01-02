"""Shared constants, Pydantic request models, snapshot dataclass, and LRU+TTL cache."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from app.services.audit_engine.call_chain_engine import CallSupergraph

from . import _wb_attr

_MAX_UNIFIED_DIFF_BYTES = 16 * 1024 * 1024
_MAX_SLICE_NODES = 64
_MAX_SNIPPET_CHARS = 1600
_MAX_GUARDS = 32
_MAX_SINKS_PER_SNAPSHOT = 4000
_MAX_CACHED_FILES = 2000
_MAX_CACHED_FILE_BYTES = 1024 * 1024
_MAX_TOTAL_CACHED_BYTES = 32 * 1024 * 1024
_HASH_CHUNK_BYTES = 1024 * 1024

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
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
            key for key, (ts, _) in self._entries.items() if (now - ts) >= self.ttl_seconds
        ]
        for key in expired_keys:
            del self._entries[key]
            self._evictions += 1

    def get(self, project_id: str, fingerprint: str) -> WhiteboxSnapshot | None:
        key = (project_id, fingerprint)
        now = _wb_attr("time", time).monotonic()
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
        now = _wb_attr("time", time).monotonic()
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
            self._purge_expired_locked(_wb_attr("time", time).monotonic())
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
    cache: WhiteboxIndexCache = _wb_attr("_whitebox_cache", _whitebox_cache)
    return cache.stats()


def clear_whitebox_cache(project_id: str | None = None) -> int:
    cache: WhiteboxIndexCache = _wb_attr("_whitebox_cache", _whitebox_cache)
    return cache.clear(project_id)
