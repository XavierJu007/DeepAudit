"""Wave 19b Shard 7 branch coverage tests for infrastructure and core services.

Targets:
1. app.services.audit_engine.slice_semantic_cache
2. app.services.nornelle_stream_hub
3. app.services.outbound_notify
4. app.services.llm.model_discovery
5. app.main
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import hmac
import json
import os
import socket
import sqlite3
import stat
import struct
import sys
import types
import zlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app import main as app_main
from app.api import deps
from app.core.config import settings
from app.core.encryption import encrypt_sensitive_data
from app.core.security import create_access_token
from app.db.base import Base
from app.models.agent_task import AgentTask
from app.models.audit import AuditTask
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services import nornelle_stream_hub as hub_mod
from app.services import outbound_notify
from app.services.audit_engine import slice_semantic_cache as cache_mod
from app.services.audit_engine.slice_semantic_cache import (
    SliceSemanticCache,
    compute_slice_semantic_key,
    normalize_source_digest,
)
from app.services.llm import model_discovery
from app.services.llm.types import (
    DEFAULT_BASE_URLS,
    LLMConfig,
    LLMProvider,
    set_runtime_allowed_endpoints,
)
from app.services.nornelle_stream_hub import (
    DEFAULT_MAX_FRAME_BYTES,
    MAX_ALLOWED_FRAME_BYTES,
    NornelleStreamASGIApp,
    NornelleStreamHub,
    StreamFrameTooLargeError,
    StreamUnsupportedCompressionError,
    encode_grpc_frame,
    nornelle_stream_hub,
    publish_nornelle_event_sync_or_async,
    redact_safe_text,
    try_decode_grpc_frame,
)
from app.services.scanner import task_control

# ---------------------------------------------------------------------------
# Shared test helpers (typed for strict mypy, zero network/sleep)
# ---------------------------------------------------------------------------


def _public_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
    del host
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


async def _create_sqlite_sessions() -> tuple[Any, async_sessionmaker[AsyncSession]]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return engine, sessions


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    """Deterministic async stream yielding chunks without real network I/O."""

    def __init__(self, payload: bytes, chunk_size: int = 512) -> None:
        self._payload = payload
        self._chunk_size = chunk_size
        self.bytes_yielded = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if not self._payload:
            yield b""
            return
        for idx in range(0, len(self._payload), self._chunk_size):
            if idx > 0:
                yield b""
            chunk = self._payload[idx : idx + self._chunk_size]
            self.bytes_yielded += len(chunk)
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


# ===========================================================================
# 1. slice_semantic_cache.py
# ===========================================================================


def test_slice_semantic_cache_tokenizers_cover_multilang_and_fallbacks() -> None:
    # Python valid vs broken fallback + path normalization + missing file handling.
    py_a = "def calc(x):\n    # comment one\n    return x + 1\n"
    py_b = "def calc(x):\n\n  return x+1  # comment two\n"
    assert normalize_source_digest("app/calc.py", py_a) == normalize_source_digest(
        "app/calc.py", py_b
    )

    py_broken_a = 'def broken(:\n    # c1\n    x = "unclosed\n'
    py_broken_b = 'def broken(:\n    # c2\n    x = "unclosed\n'
    assert normalize_source_digest("app/bad.py", py_broken_a) == normalize_source_digest(
        "app/bad.py", py_broken_b
    )
    assert normalize_source_digest("app/bad.py", py_broken_a) != normalize_source_digest(
        "app/bad.py", 'def broken(:\n    y = "unclosed\n'
    )

    # Go raw strings (backslash is literal inside backticks) & multi-char ops.
    go_a = "// lead\npackage main\nfunc f() string { s := `raw\\`; /* c */ return s }\n"
    go_b = "package main\nfunc f()string{s:=`raw\\`;return s}\n"
    assert normalize_source_digest("main.go", go_a) == normalize_source_digest("main.go", go_b)
    assert normalize_source_digest("main.go", go_a) != normalize_source_digest(
        "main.go", "package main\nfunc f() string { s := `raw2\\`; return s }\n"
    )
    # Unterminated quote reaches EOF without crashing.
    assert len(normalize_source_digest("unterm.go", 'package main\nvar x = "unclosed')) == 64

    # PHP hash comments vs #[Attribute] preservation.
    php_a = "<?php\n# comment\n#[Route('/items')]\nfunction run() { return 'a\\'b'; }\n"
    php_b = "<?php\n#[Route('/items')]\nfunction run(){return 'a\\'b';}// eol\n"
    assert normalize_source_digest("index.php", php_a) == normalize_source_digest(
        "index.php", php_b
    )
    assert normalize_source_digest("index.php", php_a) != normalize_source_digest(
        "index.php", "<?php\nfunction run() { return 'a\\'b'; }\n"
    )

    # JS/TS regex literal vs division, character classes, escapes, template literals, comments.
    js_a = (
        "// top\n"
        "function check(x, y) {\n"
        "  const r = returnRegex();\n"
        "  if (x === 1) { return /foo[a/b]\\/c/gim; }\n"
        "  const div = x / y / 2;\n"
        '  const s1 = "a\\"b";\n'
        "  const s2 = 'c\\'d';\n"
        "  const t = `hi ${x}`;\n"
        "  /* block */ return [r, div, s1, s2, t];\n"
        "}\n"
    )
    js_b = (
        "function check(x,y){\n"
        "const r=returnRegex();\n"
        "if(x===1){return /foo[a/b]\\/c/gim;}\n"
        "const div=x/y/2;\n"
        "const s1=\"a\\\"b\";const s2='c\\'d';const t=`hi ${x}`;\n"
        "return [r,div,s1,s2,t];}\n"
    )
    assert normalize_source_digest("app.ts", js_a) == normalize_source_digest("app.ts", js_b)
    # Non-regex slash edge cases: newline inside /.../, EOF after /, division after identifier.
    js_edge = "const a = b / c;\nconst bad = /unterminated\nconst eof = /abc"
    assert len(normalize_source_digest("edge.js", js_edge)) == 64

    # Rust: raw strings, byte non-raw string, char literals, escapes, lifetimes, ops.
    rs_a = (
        "// doc\n"
        "pub fn parse<'a>(s: &'a str, b: &'static [u8]) -> char {\n"
        '    let raw = r#"hello "world""#;\n'
        '    let braw = br"bytes";\n'
        '    let bstr = b"normal";\n'
        "    let r = 42;\n"
        "    let c1 = 'a';\n"
        "    let c2 = '\\n';\n"
        "    let c3 = '\\x41';\n"
        "    let c4 = '\\u{1F600}';\n"
        "    let _ = (raw, braw, bstr, r, c1, c2, c3, c4);\n"
        "    'z'\n"
        "}\n"
    )
    rs_b = (
        "pub fn parse<'a>(s:&'a str,b:&'static [u8])->char{"
        'let raw=r#"hello "world""#;let braw=br"bytes";let bstr=b"normal";let r=42;'
        "let c1='a';let c2='\\n';let c3='\\x41';let c4='\\u{1F600}';"
        "let _=(raw,braw,bstr,r,c1,c2,c3,c4);'z'/* end */}"
    )
    assert normalize_source_digest("lib.rs", rs_a) == normalize_source_digest("lib.rs", rs_b)
    # Rust edge tokens: malformed \u{, short \x, trailing backslash, short char.
    rs_edge = "let a = '\\u{123; let b = '\\x4; let c = 'x; let d = '\\"
    assert len(normalize_source_digest("edge.rs", rs_edge)) == 64

    # Ruby and raw config formats.
    assert normalize_source_digest("run.rb", "# c1\ndef hi\n  puts 'ok'\nend\n") == (
        normalize_source_digest("run.rb", "def hi\nputs 'ok' # c2\nend\n")
    )
    assert normalize_source_digest("cfg.yaml", "a: 1\n") != normalize_source_digest(
        "cfg.yaml", "a:  1\n"
    )

    # compute_slice_semantic_key handles empty paths, missing files, backslashes, and scopes.
    k1 = compute_slice_semantic_key(
        ["", "src\\a.py", "missing.py"],
        {"./src/a.py": py_a, "ignored.py": "x = 1"},
        callee_signatures="sig()",
        ruleset_digest="rs",
        model_id="m1",
        prompt_digest="pd",
        project_scope="p1",
    )
    k2 = compute_slice_semantic_key(
        ["src/a.py", "missing.py"],
        {"src/a.py": py_b},
        callee_signatures="sig()",
        ruleset_digest="rs",
        model_id="m1",
        prompt_digest="pd",
        project_scope="p1",
    )
    assert k1 == k2
    assert cache_mod._normalize_rel_path("./") == "."


def test_slice_semantic_cache_storage_eviction_corrupt_and_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="max_entries"):
        SliceSemanticCache(db_path=tmp_path / "bad1.sqlite3", max_entries=-1)
    with pytest.raises(ValueError, match="max_bytes"):
        SliceSemanticCache(db_path=tmp_path / "bad2.sqlite3", max_bytes=-1)

    # Zero caps short-circuit get/put cleanly.
    zero_cache = SliceSemanticCache(db_path=tmp_path / "zero.sqlite3", max_entries=0, max_bytes=100)
    assert zero_cache.db_path == tmp_path / "zero.sqlite3"
    assert zero_cache.get("k") is None
    assert zero_cache.put("k", [{"id": 1}]) is False
    assert zero_cache.get("") is None
    assert zero_cache.put("", [{"id": 1}]) is False
    assert zero_cache.stats()["entries"] == 0
    assert zero_cache.stats()["hit_ratio"] == 0.0
    zero_cache.close()

    # Non-existent DB get increments misses without creating file.
    missing_db = tmp_path / "nested" / "not_created.sqlite3"
    c_missing = SliceSemanticCache(db_path=missing_db, max_entries=10, max_bytes=4096)
    assert c_missing.get("absent") is None
    assert not missing_db.exists()
    assert c_missing.stats()["misses"] == 1
    c_missing.close()

    # Put, upsert, reopen, LRU eviction by entry count & byte cap, oversized delete.
    db_file = tmp_path / "cache.sqlite3"
    with SliceSemanticCache(db_path=db_file, max_entries=2, max_bytes=450) as cache:
        assert cache.put("k1", [{"id": 1}], metadata={"s": "1"}) is True
        assert cache.put("k1", [{"id": 1, "v": 2}], metadata={"s": "2"}) is True
        assert cache.get("k1") == [{"id": 1, "v": 2}]
        assert cache.put("k2", [{"id": 2}]) is True
        assert cache.get("k1") == [{"id": 1, "v": 2}]
        assert cache.put("k3", [{"id": 3}]) is True
        assert cache.get("k2") is None

        # Oversized update deletes pre-existing key and returns False.
        assert cache.put("k1", [{"blob": "x" * 500}]) is False
        assert cache.get("k1") is None

        st = cache.stats()
        assert st["entries"] == 1
        assert st["evictions"] == 1
        assert st["writes"] == 4
        assert st["db_size_bytes"] > 0

    # Corrupt findings_json (invalid JSON and non-list JSON) cleanly treated as misses.
    raw_conn = sqlite3.connect(str(db_file))
    try:
        raw_conn.execute(
            "INSERT INTO slice_cache VALUES (?, ?, ?, ?, ?, ?)",
            ("bad_json", "{not-json", "{}", 10, 1, 1),
        )
        raw_conn.execute(
            "INSERT INTO slice_cache VALUES (?, ?, ?, ?, ?, ?)",
            ("dict_json", '{"not": "a list"}', "{}", 10, 1, 1),
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    with SliceSemanticCache(db_path=db_file, max_entries=10, max_bytes=4096) as cache:
        assert cache.get("bad_json") is None
        assert cache.get("dict_json") is None
        assert cache.get("k3") == [{"id": 3}]

        # Trigger SQLite write error during put() to verify ROLLBACK handling.
        conn = cache._ensure_conn()
        conn.execute(
            """
            CREATE TRIGGER abort_put BEFORE INSERT ON slice_cache
            WHEN NEW.semantic_key = 'boom'
            BEGIN
                SELECT RAISE(ABORT, 'forced insert failure');
            END;
            """
        )
        with pytest.raises(sqlite3.DatabaseError, match="forced insert failure"):
            cache.put("boom", [{"id": 99}])
        assert cache.get("k3") == [{"id": 3}]

    # Symlink on sidecar (-wal) and non-regular db_path (directory) are refused.
    sidecar_db = tmp_path / "sidecar.sqlite3"
    outside = tmp_path / "outside.wal"
    outside.write_bytes(b"")
    Path(f"{sidecar_db}-wal").symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        SliceSemanticCache(db_path=sidecar_db)

    dir_db = tmp_path / "dir_as_db.sqlite3"
    dir_db.mkdir()
    with pytest.raises(ValueError, match="non-regular"):
        SliceSemanticCache(db_path=dir_db)

    # os.open failure & non-regular fstat guard in _ensure_conn.
    open_fail_cache = SliceSemanticCache(db_path=tmp_path / "open_fail.sqlite3")
    with monkeypatch.context() as mp:
        mp.setattr(os, "open", MagicMock(side_effect=OSError("ELOOP")))
        with pytest.raises(ValueError, match="unsafe semantic cache path"):
            open_fail_cache.put("k", [{"id": 1}])

    fstat_cache = SliceSemanticCache(db_path=tmp_path / "fstat_fail.sqlite3")
    with monkeypatch.context() as mp:
        mp.setattr(
            os,
            "fstat",
            lambda _fd: SimpleNamespace(st_mode=stat.S_IFIFO, st_size=0),
        )
        with pytest.raises(ValueError, match="non-regular semantic cache path"):
            fstat_cache.put("k", [{"id": 1}])


# ===========================================================================
# 2. nornelle_stream_hub.py
# ===========================================================================


def test_nornelle_stream_hub_helpers_framing_and_scoping() -> None:
    # redact_safe_text scrubs URLs, host paths, whitespace, and truncates to max_len.
    redacted = redact_safe_text(
        "err https://evil.example/a?t=1 /Users/alice/repo/a.py " + ("x" * 100),
        max_len=40,
    )
    assert len(redacted) == 40
    assert "evil.example" not in redacted
    assert "/Users/alice" not in redacted

    # gRPC frame encoding & decoding edge cases.
    assert try_decode_grpc_frame(bytearray(b"\x00\x00\x00")) is None
    assert try_decode_grpc_frame(bytearray(b"\x00\x00\x00\x00\x05abc")) is None
    assert try_decode_grpc_frame(bytearray(b"\x00\x00\x00\x00\x00")) == b""
    with pytest.raises(StreamUnsupportedCompressionError):
        try_decode_grpc_frame(bytearray(b"\x01\x00\x00\x00\x01a"))
    with pytest.raises(StreamFrameTooLargeError):
        try_decode_grpc_frame(bytearray(struct.pack(">BI", 0, 1024)), max_bytes=128)
    with pytest.raises(StreamFrameTooLargeError):
        encode_grpc_frame(b"x" * 200, max_bytes=128)

    # _encode_envelope oversized fallback includes id and project_id for both transports.
    oversized_msg = {
        "id": "req-9",
        "project_id": "proj-9",
        "kind": "reverse_slice_response",
        "payload": {"blob": "z" * 500},
    }
    nd_wire, nd_fallback = hub_mod._encode_envelope(oversized_msg, "ndjson", 200)
    assert nd_fallback is True
    nd_decoded = json.loads(nd_wire.decode("utf-8"))
    assert nd_decoded["kind"] == "error"
    assert nd_decoded["id"] == "req-9"
    assert nd_decoded["project_id"] == "proj-9"

    grpc_wire, grpc_fallback = hub_mod._encode_envelope(oversized_msg, "grpc", 200)
    assert grpc_fallback is True
    grpc_raw = try_decode_grpc_frame(bytearray(grpc_wire), max_bytes=200)
    assert grpc_raw is not None
    assert json.loads(grpc_raw.decode("utf-8"))["project_id"] == "proj-9"

    assert hub_mod._normalize_max_frame_bytes(0) == DEFAULT_MAX_FRAME_BYTES
    assert (
        hub_mod._normalize_max_frame_bytes(MAX_ALLOWED_FRAME_BYTES + 1) == DEFAULT_MAX_FRAME_BYTES
    )

    with pytest.raises(ValueError, match="Unsupported stream transport"):
        NornelleStreamASGIApp(transport="websocket")


async def test_nornelle_stream_hub_publish_rbac_queue_full_and_sync_helper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub = NornelleStreamHub()
    engine, sessions = await _create_sqlite_sessions()
    monkeypatch.setattr(hub_mod, "AsyncSessionLocal", sessions)
    try:
        async with sessions() as db:
            owner = User(id="u-own", email="own@test.dev", hashed_password="x", role="member")
            outsider = User(id="u-out", email="out@test.dev", hashed_password="x", role="member")
            proj = Project(id="p-1", name="P1", source_type="zip", owner_id=owner.id)
            db.add_all([owner, outsider, proj])
            await db.commit()

        # Empty project_id / event_type returns 0; non-verifypack records recent event.
        assert await hub.publish_project_event("", "scan_done", {"status": "ok"}) == 0
        assert len(hub.snapshot_status()["recent_events"]) == 1

        # No active sessions returns 0.
        assert await hub.publish_project_event("p-1", "scan_done", {"status": "ok"}) == 0

        s_own = hub.register_session(
            user_id="u-own", is_superuser=False, transport="ndjson", max_frame_bytes=200
        )
        s_out = hub.register_session(user_id="u-out", is_superuser=False, transport="grpc")
        s_full = hub.register_session(user_id="u-own", is_superuser=False, transport="grpc")
        s_gone = hub.register_session(user_id="u-own", is_superuser=False, transport="ndjson")

        # Missing project caches denial (0 delivered).
        assert await hub.publish_project_event("p-missing", "scan_done", {"status": "ok"}) == 0

        # Fill s_full queue so QueueFull branch is exercised; unregister s_gone mid-flight.
        for _ in range(hub_mod._SESSION_QUEUE_MAXSIZE):
            s_full.queue.put_nowait(b"x")
        hub.unregister_session(s_gone.session_id)

        delivered = await hub.publish_project_event(
            "p-1", "scan_done", {"status": "completed", "task_id": "t-1"}
        )
        assert delivered == 1
        assert s_own.queue.qsize() == 1
        assert s_out.queue.qsize() == 0

        # Cached positive permission branch + oversized event (fell_back=True skipped).
        oversized_delivered = await hub.publish_project_event(
            "p-1", "scan_done", {"blob": "y" * 500}
        )
        assert oversized_delivered == 0

        hub.record_frame_in(s_own, heartbeat=True)
        hub.record_verifypack_writeback(
            project_id="p-1",
            task_id="t-1",
            finding_id="f-1",
            status="confirmed",
            promoted_tier="tier_a_poc",
        )
        hub.record_verifypack_writeback(
            project_id="p-1",
            task_id="t-1",
            finding_id="f-2",
            status="confirmed",
            promoted_tier=None,
        )
        hub.record_reverse_slice(project_id="p-1", latency_ms=12.5, cache_hit=True)
        hub.record_diff_cone(project_id="p-1", latency_ms=5.0, cache_hit=False)
        snap = hub.snapshot_status(
            viewer_user_id="u-own", allowed_project_ids={"p-1"}, is_admin=False
        )
        assert snap["reverse_slice_cache_hits"] == 1
        assert snap["reverse_slice_avg_ms"] == 12.5
        assert snap["diff_cone_count"] == 1
    finally:
        await engine.dispose()

    # Global publish_nornelle_event_sync_or_async: no sessions -> noop; active + failing task -> callback logs.
    nornelle_stream_hub.reset_for_tests()
    publish_nornelle_event_sync_or_async("p-1", "ev", {})
    nornelle_stream_hub.register_session(user_id="u1", is_superuser=False, transport="ndjson")
    monkeypatch.setattr(
        nornelle_stream_hub,
        "publish_project_event",
        AsyncMock(side_effect=RuntimeError("boom-publish")),
    )
    publish_nornelle_event_sync_or_async("p-1", "ev", {"a": 1})
    await asyncio.gather(*list(hub_mod._bg_publish_tasks), return_exceptions=True)

    # No running loop branch (mock get_running_loop raising RuntimeError).
    monkeypatch.setattr(asyncio, "get_running_loop", MagicMock(side_effect=RuntimeError("no loop")))
    publish_nornelle_event_sync_or_async("p-1", "ev", {})
    nornelle_stream_hub.reset_for_tests()


async def test_nornelle_stream_asgi_errors_grpc_trailers_and_whitebox_rpcs(
    monkeypatch: pytest.MonkeyPatch,
    mock_settings: Any,
) -> None:
    nornelle_stream_hub.reset_for_tests()
    engine, sessions = await _create_sqlite_sessions()
    monkeypatch.setattr(hub_mod, "AsyncSessionLocal", sessions)
    monkeypatch.setattr(deps, "settings", mock_settings)

    # Install lightweight nornelle_whitebox stub for RPC testing.
    from pydantic import BaseModel, Field

    class ReverseSliceRequestModel(BaseModel):
        project_id: str
        method: str = "GET"
        path: str = "/"
        max_depth: int = Field(default=6, ge=1, le=16)

    class DiffConeRequestModel(BaseModel):
        project_id: str
        changed_files: list[str] = Field(default_factory=list)

    async def compute_rs(
        db: Any, project: Any, user: Any, req: ReverseSliceRequestModel, *, source: str = ""
    ) -> tuple[dict[str, Any], bool]:
        del db, user
        if req.path == "/raise":
            raise RuntimeError("whitebox internal crash")
        if req.path == "/wait":
            await asyncio.Future()
        return {"project_id": project.id, "path": req.path, "source": source}, False

    async def compute_dc(
        db: Any, project: Any, user: Any, req: DiffConeRequestModel
    ) -> tuple[dict[str, Any], bool]:
        del db, user
        return {"project_id": project.id, "changed": req.changed_files}, True

    stub_mod: Any = types.ModuleType("app.services.nornelle_whitebox")
    stub_mod.ReverseSliceRequestModel = ReverseSliceRequestModel
    stub_mod.DiffConeRequestModel = DiffConeRequestModel
    stub_mod.compute_project_reverse_slice_with_meta = compute_rs
    stub_mod.compute_project_diff_cone_with_meta = compute_dc
    monkeypatch.setitem(sys.modules, "app.services.nornelle_whitebox", stub_mod)

    try:
        async with sessions() as db:
            owner = User(id="u-s-own", email="so@test.dev", hashed_password="x", role="member")
            outsider = User(id="u-s-out", email="sout@test.dev", hashed_password="x", role="member")
            inactive = User(
                id="u-s-inact",
                email="si@test.dev",
                hashed_password="x",
                role="member",
                is_active=False,
            )
            proj = Project(id="proj-s", name="PS", source_type="zip", owner_id=owner.id)
            db.add_all(
                [
                    owner,
                    outsider,
                    inactive,
                    proj,
                    ProjectMember(project_id=proj.id, user_id=owner.id, role="owner"),
                ]
            )
            await db.commit()

        async def _call_asgi(
            app: NornelleStreamASGIApp,
            scope: dict[str, Any],
            events: list[dict[str, Any]],
        ) -> list[dict[str, Any]]:
            sent: list[dict[str, Any]] = []
            idx = 0

            async def receive() -> dict[str, Any]:
                nonlocal idx
                if idx < len(events):
                    ev = events[idx]
                    idx += 1
                    return ev
                return {"type": "http.disconnect"}

            async def send(ev: dict[str, Any]) -> None:
                sent.append(ev)

            await app(scope, receive, send)
            return sent

        nd_app = NornelleStreamASGIApp(transport="ndjson", max_frame_bytes=512)
        grpc_app = NornelleStreamASGIApp(transport="grpc", max_frame_bytes=512)

        # 1. Non-HTTP scope -> returns immediately.
        assert await _call_asgi(nd_app, {"type": "lifespan"}, []) == []

        # 2. Non-POST -> 405 for both ndjson and grpc.
        s_405 = await _call_asgi(grpc_app, {"type": "http", "method": "GET", "headers": []}, [])
        assert s_405[0]["status"] == 405
        assert (b"grpc-status", b"12") in s_405[0]["headers"]

        # 3. Missing/non-Bearer auth -> 401; HTTPException(403) from get_current_user -> 403.
        s_401 = await _call_asgi(
            nd_app,
            {"type": "http", "method": "POST", "headers": [(b"authorization", b"Basic abc")]},
            [],
        )
        assert s_401[0]["status"] == 401

        with monkeypatch.context() as mp:
            mp.setattr(
                hub_mod,
                "get_current_user",
                AsyncMock(side_effect=HTTPException(status_code=403, detail="banned")),
            )
            s_403 = await _call_asgi(
                grpc_app,
                {"type": "http", "method": "POST", "headers": [(b"authorization", b"Bearer tok")]},
                [],
            )
            assert s_403[0]["status"] == 403
            assert (b"grpc-status", b"7") in s_403[0]["headers"]

            mp.setattr(
                hub_mod,
                "get_current_user",
                AsyncMock(side_effect=HTTPException(status_code=401, detail="expired")),
            )
            s_401b = await _call_asgi(
                nd_app,
                {"type": "http", "method": "POST", "headers": [(b"authorization", b"Bearer tok")]},
                [],
            )
            assert s_401b[0]["status"] == 401

        owner_tok = create_access_token("u-s-own")
        outsider_tok = create_access_token("u-s-out")

        # 4. Unsupported content-type -> 415.
        s_415 = await _call_asgi(
            grpc_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [
                    (b"authorization", f"Bearer {owner_tok}".encode("ascii")),
                    (b"content-type", b"text/plain"),
                ],
            },
            [],
        )
        assert s_415[0]["status"] == 415

        # 5. NDJSON malformed frames, non-object JSON, missing kind, unsupported kind,
        # trailing frame without newline, non-http.request event, whitebox RPC error paths.
        frames_ndjson = (
            b"{invalid json\n"
            b"[1, 2, 3]\n"
            b'{"id": "m1", "project_id": "proj-s"}\n'
            b'{"id": "m2", "project_id": "proj-s", "kind": "unknown_op"}\n'
            b'{"id": "m3", "project_id": "proj-s", "kind": "reverse_slice_request", "payload": "bad"}\n'
            b'{"id": "m4", "project_id": "proj-s", "kind": "reverse_slice_request", "payload": {"project_id": "other"}}\n'
            b'{"id": "m5", "kind": "reverse_slice_request", "payload": {}}\n'
            b'{"id": "m6", "project_id": "proj-s", "kind": "reverse_slice_request", "payload": {"max_depth": 99}}\n'
            b'{"id": "m7", "project_id": "proj-s", "kind": "reverse_slice_request", "payload": {"path": "/raise"}}\n'
            b'{"id": "m7b", "project_id": "proj-s", "kind": "reverse_slice_request", "payload": {"path": "/ok"}}\n'
            b'{"id": "m8", "project_id": "proj-s", "kind": "diff_cone_request", "payload": {"changed_files": ["a.py"]}}'
        )
        events_nd: list[dict[str, Any]] = [
            {"type": "http.ignored"},
            {"type": "http.request", "body": frames_ndjson[:40], "more_body": True},
            {"type": "http.request", "body": frames_ndjson[40:], "more_body": False},
        ]
        sent_nd = await _call_asgi(
            nd_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"authorization", f"Bearer {owner_tok}".encode("ascii"))],
            },
            events_nd,
        )
        out_msgs = [
            json.loads(line.decode("utf-8"))
            for ev in sent_nd
            if ev["type"] == "http.response.body" and ev.get("body")
            for line in ev["body"].splitlines()
            if line.strip()
        ]
        errors = {
            m.get("id", m.get("error")): m.get("error")
            for m in out_msgs
            if m.get("kind") == "error"
        }
        assert "invalid JSON frame" in errors
        assert "stream message must be a JSON object" in errors
        assert errors["m1"] == "message kind is required"
        assert "unsupported message kind: unknown_op" in errors["m2"]
        assert errors["m3"] == "payload must be a JSON object"
        assert errors["m4"] == "project_id mismatch"
        assert errors["m5"] == "project_id is required"
        assert "max_depth" in errors["m6"]
        assert "whitebox internal crash" in errors["m7"]
        assert any(
            m.get("id") == "m7b" and m.get("kind") == "reverse_slice_response" for m in out_msgs
        )
        assert any(m.get("id") == "m8" and m.get("kind") == "diff_cone_response" for m in out_msgs)

        # 6. Outsider whitebox RPC returns 403 error envelope; inactive user returns auth error.
        sent_out = await _call_asgi(
            nd_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"authorization", f"Bearer {outsider_tok}".encode("ascii"))],
            },
            [
                {
                    "type": "http.request",
                    "body": b'{"id":"o1","project_id":"proj-s","kind":"reverse_slice_request","payload":{}}\n',
                    "more_body": False,
                }
            ],
        )
        out_errors = [
            json.loads(line)
            for ev in sent_out
            if ev["type"] == "http.response.body" and ev.get("body")
            for line in ev["body"].splitlines()
            if line.strip()
        ]
        assert any(m.get("id") == "o1" and m.get("kind") == "error" for m in out_errors)

        # Inactive user passes initial get_current_user stub, hits user.is_active check in _handle_whitebox_rpc.
        with monkeypatch.context() as mp:
            mp.setattr(
                hub_mod,
                "get_current_user",
                AsyncMock(
                    return_value=SimpleNamespace(id="u-s-inact", role="member", is_superuser=False)
                ),
            )
            sent_inact = await _call_asgi(
                nd_app,
                {
                    "type": "http",
                    "method": "POST",
                    "headers": [(b"authorization", b"Bearer stub-tok")],
                },
                [
                    {
                        "type": "http.request",
                        "body": b'{"id":"ia1","project_id":"proj-s","kind":"reverse_slice_request","payload":{}}\n',
                        "more_body": False,
                    }
                ],
            )
            inact_msgs = [
                json.loads(line)
                for ev in sent_inact
                if ev["type"] == "http.response.body" and ev.get("body")
                for line in ev["body"].splitlines()
                if line.strip()
            ]
            assert any(
                m.get("id") == "ia1" and m.get("error") == "无法验证凭据" for m in inact_msgs
            )

        # 7. NDJSON consecutive blank lines & oversized trailing line error.
        sent_blanks = await _call_asgi(
            nd_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"authorization", f"Bearer {owner_tok}".encode("ascii"))],
            },
            [{"type": "http.request", "body": b"\n" * 66, "more_body": False}],
        )
        assert any(
            b"too many consecutive empty lines" in (ev.get("body") or b"")
            for ev in sent_blanks
            if ev["type"] == "http.response.body"
        )

        sent_big_tail = await _call_asgi(
            nd_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"authorization", f"Bearer {owner_tok}".encode("ascii"))],
            },
            [{"type": "http.request", "body": b"{" + (b"a" * 600), "more_body": False}],
        )
        assert any(
            b"exceeds 512 bytes" in (ev.get("body") or b"")
            for ev in sent_big_tail
            if ev["type"] == "http.response.body"
        )

        # 8. gRPC split chunks, zero-length frame, trailers, and truncated EOF trailer.
        hb_frame = encode_grpc_frame(b'{"kind":"heartbeat"}')
        split_events = [
            {
                "type": "http.request",
                "body": b"\x00\x00\x00\x00\x00" + hb_frame[:3],
                "more_body": True,
            },
            {"type": "http.request", "body": hb_frame[3:] + b"\x00\x00", "more_body": False},
        ]
        sent_grpc = await _call_asgi(
            grpc_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [
                    (b"authorization", f"Bearer {owner_tok}".encode("ascii")),
                    (b"content-type", b"application/grpc+json"),
                ],
                "extensions": {"http.response.trailers": {}},
            },
            split_events,
        )
        trailers = [ev for ev in sent_grpc if ev["type"] == "http.response.trailers"]
        assert trailers and (b"grpc-status", b"3") in trailers[0]["headers"]

        # Clean gRPC EOF emits grpc-status 0 trailer.
        sent_grpc_ok = await _call_asgi(
            grpc_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [
                    (b"authorization", f"Bearer {owner_tok}".encode("ascii")),
                    (b"content-type", b"application/grpc"),
                ],
                "extensions": {"http.response.trailers": {}},
            },
            [{"type": "http.request", "body": hb_frame, "more_body": False}],
        )
        ok_trailers = [ev for ev in sent_grpc_ok if ev["type"] == "http.response.trailers"]
        assert ok_trailers and (b"grpc-status", b"0") in ok_trailers[0]["headers"]

        # Compressed gRPC frame and http.disconnect path.
        sent_grpc_comp = await _call_asgi(
            grpc_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [
                    (b"authorization", f"Bearer {owner_tok}".encode("ascii")),
                    (b"content-type", b"application/grpc+json"),
                ],
                "extensions": {"http.response.trailers": {}},
            },
            [{"type": "http.request", "body": b"\x01\x00\x00\x00\x02{}", "more_body": True}],
        )
        comp_trailers = [ev for ev in sent_grpc_comp if ev["type"] == "http.response.trailers"]
        assert comp_trailers and (b"grpc-status", b"3") in comp_trailers[0]["headers"]

        sent_disc = await _call_asgi(
            nd_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"authorization", f"Bearer {owner_tok}".encode("ascii"))],
            },
            [{"type": "http.disconnect"}],
        )
        assert sent_disc[0]["status"] == 200

        # 9. Concurrent whitebox RPC cap enforcement & writer failure deadlock guard (no sleeps).
        bounded_app = NornelleStreamASGIApp(
            transport="ndjson", max_frame_bytes=512, max_concurrent_rpcs=1
        )
        rpc_started = asyncio.Event()
        rpc_release = asyncio.Event()

        async def _gated_rs(
            db: Any, project: Any, user: Any, req: ReverseSliceRequestModel, *, source: str = ""
        ) -> tuple[dict[str, Any], bool]:
            del db, user
            rpc_started.set()
            await rpc_release.wait()
            return {"project_id": project.id, "path": req.path, "source": source}, False

        stub_mod.compute_project_reverse_slice_with_meta = _gated_rs
        sent_cap: list[dict[str, Any]] = []
        cap_stage = 0

        async def _cap_recv() -> dict[str, Any]:
            nonlocal cap_stage
            cap_stage += 1
            if cap_stage == 1:
                return {
                    "type": "http.request",
                    "body": b'{"id":"c1","project_id":"proj-s","kind":"reverse_slice_request","payload":{"path":"/1"}}\n',
                    "more_body": True,
                }
            if cap_stage == 2:
                await rpc_started.wait()
                return {
                    "type": "http.request",
                    "body": b'{"id":"c2","project_id":"proj-s","kind":"reverse_slice_request","payload":{"path":"/2"}}\n',
                    "more_body": False,
                }
            return {"type": "http.disconnect"}

        async def _cap_send(ev: dict[str, Any]) -> None:
            sent_cap.append(ev)
            if ev["type"] == "http.response.body" and b"too many concurrent" in (
                ev.get("body") or b""
            ):
                rpc_release.set()

        await bounded_app(
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"authorization", f"Bearer {owner_tok}".encode("ascii"))],
            },
            _cap_recv,
            _cap_send,
        )
        assert any(
            b"too many concurrent whitebox requests" in (ev.get("body") or b"")
            for ev in sent_cap
            if ev["type"] == "http.response.body"
        )

        # Writer failure breaks _put_queue and receive loop cleanly without hanging.
        write_count = 0
        writer_failed_recv_started = asyncio.Event()

        async def _fail_send(ev: dict[str, Any]) -> None:
            nonlocal write_count
            if ev["type"] == "http.response.body":
                write_count += 1
                if write_count >= 2:
                    raise OSError("client disconnected")

        burst_body = b'{"kind":"heartbeat"}\n' * 300
        burst_sent = False

        async def _burst_recv() -> dict[str, Any]:
            nonlocal burst_sent
            if not burst_sent:
                burst_sent = True
                return {"type": "http.request", "body": burst_body, "more_body": True}
            writer_failed_recv_started.set()
            await asyncio.Future()
            return {"type": "http.disconnect"}

        await nd_app(
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"authorization", f"Bearer {owner_tok}".encode("ascii"))],
            },
            _burst_recv,
            _fail_send,
        )

        # Split NDJSON chunk exceeding limit without newline & oversized gRPC header frame.
        sent_split_big = await _call_asgi(
            nd_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"authorization", f"Bearer {owner_tok}".encode("ascii"))],
            },
            [
                {"type": "http.request", "body": b"a" * 300, "more_body": True},
                {"type": "http.request", "body": b"b" * 300, "more_body": False},
            ],
        )
        assert any(
            b"exceeds 512 bytes" in (ev.get("body") or b"")
            for ev in sent_split_big
            if ev["type"] == "http.response.body"
        )

        sent_grpc_big = await _call_asgi(
            grpc_app,
            {
                "type": "http",
                "method": "POST",
                "headers": [
                    (b"authorization", f"Bearer {owner_tok}".encode("ascii")),
                    (b"content-type", b"application/grpc+json"),
                ],
                "extensions": {"http.response.trailers": {}},
            },
            [{"type": "http.request", "body": struct.pack(">BI", 0, 2048), "more_body": True}],
        )
        big_trailers = [ev for ev in sent_grpc_big if ev["type"] == "http.response.trailers"]
        assert big_trailers and (b"grpc-status", b"3") in big_trailers[0]["headers"]
    finally:
        nornelle_stream_hub.reset_for_tests()
        await engine.dispose()


# ===========================================================================
# 3. outbound_notify.py
# ===========================================================================


def test_outbound_notify_validation_sidecars_and_matching(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ch_dir = tmp_path / "channels"
    meta_dir = tmp_path / "meta"
    monkeypatch.setenv("SHADOWLENS_ALERT_CHANNELS_DIR", str(ch_dir))
    monkeypatch.setenv("SHADOWLENS_AUTOMATION_META_DIR", str(meta_dir))

    # ID & URL validation edge cases.
    with pytest.raises(ValueError, match="Invalid project_id"):
        outbound_notify.list_alert_channels(cast(Any, 123))
    with pytest.raises(ValueError, match="Invalid project_id"):
        outbound_notify.list_alert_channels("../escape")

    bad_urls = [
        cast(Any, 42),
        "https://hooks.example.com/a\tb",
        "   ",
        "http://hooks.example.com/hook",
        "https://user:pw@hooks.example.com/hook",
        "https:///missing-host",
        "https://hooks.example.com:0/hook",
        "https://[::1%eth0]/hook",
        "https://bad\u3002example.com/hook",
        "https://./hook",
        "https://" + ("a" * 70) + ".com/hook",
        "https://2130706433/hook",
        "https://[fe80::1]/hook",
        "https://100.64.1.1/hook",
    ]
    for bad_url in bad_urls:
        with pytest.raises(ValueError):
            outbound_notify.validate_outbound_webhook_url(bad_url, resolver=_public_resolver)

    assert (
        outbound_notify.validate_outbound_webhook_url(
            "https://hooks.example.com/no-dns", resolve_dns=False
        )
        == "https://hooks.example.com/no-dns"
    )
    with pytest.raises(ValueError, match="Invalid resolved IP"):
        outbound_notify.validate_outbound_webhook_url(
            "https://bad-ip.example/hook",
            resolver=lambda _h, _p: ["not-an-ip"],
        )
    with pytest.raises(ValueError, match="no addresses"):
        outbound_notify.validate_outbound_webhook_url(
            "https://weird-record.example/hook",
            resolver=lambda _h, _p: [("unexpected",)],
        )

    # Masking & secret preview edge cases.
    assert outbound_notify.mask_webhook_url("") == ""
    assert outbound_notify.mask_webhook_url("https://[::1") == "***"
    assert (
        outbound_notify.mask_webhook_url(
            "https://discord.com/api/webhooks/12345/secret_discord_token"
        )
        == "https://discord.com/api/webhooks/12345/***"
    )
    assert outbound_notify.mask_channel_secret(None) is None
    assert outbound_notify.mask_channel_secret("gAAAAA_invalid_fernet_blob") == "••••"
    short_enc = encrypt_sensitive_data("short")
    assert outbound_notify.mask_channel_secret(short_enc) == "••••"
    long_enc = encrypt_sensitive_data("very_long_webhook_secret_1234")
    assert outbound_notify.mask_channel_secret(long_enc) == "••••1234"

    # Corrupt JSON sidecar & atomic write error cleanup.
    ch_dir.mkdir(parents=True, exist_ok=True)
    (ch_dir / "p-corrupt.json").write_text("{bad json", encoding="utf-8")
    assert outbound_notify.list_alert_channels("p-corrupt") == []
    (ch_dir / "p-corrupt.json").write_text('{"channels": "not-a-list"}', encoding="utf-8")
    assert outbound_notify.list_alert_channels("p-corrupt") == []

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", MagicMock(side_effect=OSError("disk full")))
        with pytest.raises(OSError, match="disk full"):
            outbound_notify._atomic_write_json(tmp_path / "fail.json", {"ok": True})
    assert not list(tmp_path.glob(".fail.*.tmp"))

    # Channel CRUD & validation branches.
    with pytest.raises(ValueError, match="Unsupported alert provider"):
        outbound_notify.create_alert_channel(
            "p1", name="Bad", provider="irc", url="https://93.184.216.34/h"
        )
    with pytest.raises(ValueError, match="Invalid alert channel name"):
        outbound_notify.create_alert_channel(
            "p1", name="  \n ", provider="slack", url="https://93.184.216.34/h"
        )
    with pytest.raises(ValueError, match="Unsupported alert event"):
        outbound_notify.create_alert_channel(
            "p1", name="Ok", provider="slack", url="https://93.184.216.34/h", events=["bad"]
        )
    with pytest.raises(ValueError, match="At least one alert event"):
        outbound_notify.create_alert_channel(
            "p1", name="Ok", provider="slack", url="https://93.184.216.34/h", events=[]
        )
    with pytest.raises(ValueError, match="Unsupported alert domain"):
        outbound_notify.create_alert_channel(
            "p1", name="Ok", provider="slack", url="https://93.184.216.34/h", domains=["nope"]
        )
    with pytest.raises(ValueError, match="At least one alert domain"):
        outbound_notify.create_alert_channel(
            "p1", name="Ok", provider="slack", url="https://93.184.216.34/h", domains=[]
        )
    with pytest.raises(ValueError, match="Unsupported alert severity"):
        outbound_notify.create_alert_channel(
            "p1", name="Ok", provider="slack", url="https://93.184.216.34/h", min_severity="urgent"
        )

    ch = outbound_notify.create_alert_channel(
        "p1",
        name="Ops",
        provider="generic",
        url="https://hooks.example.com/services/T1/B2/longsecret123",
        secret="s3cr3t",
        events=["audit_completed"],
        domains=["security"],
        min_severity="high",
        resolver=_public_resolver,
    )
    assert outbound_notify.get_alert_channel("p1", ch["id"]) is not None
    assert outbound_notify.get_alert_channel("p1", "missing") is None

    with pytest.raises(ValueError, match="Invalid alert channel name"):
        outbound_notify.update_alert_channel("p1", ch["id"], updates={"name": ""})
    with pytest.raises(ValueError, match="Unsupported alert provider"):
        outbound_notify.update_alert_channel("p1", ch["id"], updates={"provider": "teams"})

    updated = outbound_notify.update_alert_channel(
        "p1",
        ch["id"],
        updates={
            "name": "Ops2",
            "provider": "wecom",
            "secret": "new_secret_value_1234",
            "enabled": False,
            "events": ["audit_failed"],
            "domains": ["all"],
            "min_severity": "low",
            "only_if_new_findings": True,
        },
        resolver=_public_resolver,
    )
    assert updated is not None
    assert updated["provider"] == "wecom"
    assert updated["enabled"] is False

    # update_alert_channel: url update on missing id returns None; valid url + clear_secret + empty secret.
    assert (
        outbound_notify.update_alert_channel(
            "p1",
            "nonexistent",
            updates={"url": "https://hooks.example.com/new"},
            resolver=_public_resolver,
        )
        is None
    )
    updated2 = outbound_notify.update_alert_channel(
        "p1",
        ch["id"],
        updates={"url": "https://hooks.example.com/new-hook", "secret": ""},
        clear_secret=True,
        resolver=_public_resolver,
    )
    assert updated2 is not None and updated2["encrypted_secret"] is None
    updated3 = outbound_notify.update_alert_channel("p1", ch["id"], updates={"secret": "   "})
    assert updated3 is not None and updated3["encrypted_secret"] is None

    assert outbound_notify.delete_alert_channel("p1", "missing") is False
    assert outbound_notify.delete_alert_channel("p1", ch["id"]) is True
    assert not (ch_dir / "p1.json").exists()

    # Automation metadata sidecar edge cases.
    with pytest.raises(ValueError, match="Unsupported automation metadata kind"):
        outbound_notify.get_automation_domain("p1", cast(Any, "invalid"), "w1")
    outbound_notify.delete_automation_domain("p1", "webhooks", "absent")
    outbound_notify.set_automation_domain("p1", "webhooks", "w1", "quality")
    assert outbound_notify.get_automation_domain("p1", "webhooks", "w1") == "quality"
    assert outbound_notify.get_automation_domain("p1", "webhooks", "w2") == "security"
    (meta_dir / "p1.json").write_text('{"webhooks": "bad", "schedules": {"s1": "bad"}}')
    assert outbound_notify.get_automation_domain("p1", "webhooks", "w1") == "security"
    assert outbound_notify.get_automation_domain("p1", "schedules", "s1") == "security"
    outbound_notify.set_automation_domain("p1", "schedules", "s1", "performance")
    outbound_notify.delete_automation_domain("p1", "schedules", "absent")
    outbound_notify.delete_automation_domain("p1", "schedules", "s1")
    assert not (meta_dir / "p1.json").exists()

    # Severity inference & channel matching edge cases.
    assert outbound_notify._highest_severity({"highest_severity": "medium"}) == "medium"
    assert (
        outbound_notify._highest_severity({"severity_counts": {"critical": "bad", "high": 2}})
        == "high"
    )
    assert outbound_notify._highest_severity({"low_count": "bad", "info_count": 3}) == "info"
    assert (
        outbound_notify._highest_severity(
            {"findings": [{"severity": "low"}, {"severity": "critical"}]}
        )
        == "critical"
    )
    assert outbound_notify._highest_severity({}) is None

    disabled = {"enabled": False, "events": ["audit_completed"]}
    assert (
        outbound_notify._channel_matches(disabled, {"critical_count": 1}, "audit_completed")
        is False
    )
    ev_mismatch = {"enabled": True, "events": ["audit_failed"]}
    assert (
        outbound_notify._channel_matches(ev_mismatch, {"critical_count": 1}, "audit_completed")
        is False
    )
    dom_mismatch = {"enabled": True, "events": ["audit_completed"], "domains": ["quality"]}
    assert (
        outbound_notify._channel_matches(
            dom_mismatch, {"audit_domain": "security", "critical_count": 1}, "audit_completed"
        )
        is False
    )
    new_bad = {
        "enabled": True,
        "events": ["audit_completed"],
        "domains": ["all"],
        "only_if_new_findings": True,
    }
    assert (
        outbound_notify._channel_matches(new_bad, {"new_count": "bad"}, "audit_completed") is False
    )
    assert (
        outbound_notify._channel_matches(
            {"enabled": True, "events": ["audit_completed"], "min_severity": "high"},
            {},
            "audit_completed",
        )
        is False
    )
    assert (
        outbound_notify._channel_matches(
            {"enabled": True, "events": ["audit_failed"], "domains": ["all"]},
            {},
            "audit_failed",
        )
        is True
    )


async def test_outbound_notify_pinned_transport_providers_and_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_ALERT_CHANNELS_DIR", str(tmp_path / "ch"))

    # Exercise build_pinned_public_transport._PinnedPublicNetworkBackend.connect_tcp directly.
    import httpcore._backends.anyio as anyio_backend_mod

    connect_calls: list[tuple[str, int]] = []

    async def fake_connect_tcp(
        self: Any,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> str:
        del self, timeout, local_address, socket_options
        connect_calls.append((host, port))
        return "mock-stream"

    monkeypatch.setattr(anyio_backend_mod.AnyIOBackend, "connect_tcp", fake_connect_tcp)
    transport = outbound_notify.build_pinned_public_transport(resolver=_public_resolver)
    backend: Any = cast(Any, transport)._pool._network_backend
    assert await backend.connect_tcp("hooks.example.com", 443) == "mock-stream"
    assert await backend.connect_tcp("93.184.216.34", 443) == "mock-stream"
    assert connect_calls == [("93.184.216.34", 443), ("93.184.216.34", 443)]
    with pytest.raises(ValueError, match="port"):
        await backend.connect_tcp("hooks.example.com", 0)
    await transport.aclose()

    # Exercise all 5 provider payload formats, HMAC signatures, HTTP error redaction, and dispatch.
    recorded: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        recorded.append((str(req.url), dict(req.headers), body))
        if "fail-hook" in str(req.url):
            return httpx.Response(502, text=f"upstream failed for {req.url}")
        return httpx.Response(200, json={"ok": True})

    mock_transport = httpx.MockTransport(handler)
    summary: dict[str, Any] = {
        "task_id": "t-notify",
        "task_name": "Main Scan",
        "status": "completed",
        "audit_domain": "security",
        "findings_count": 2,
        "critical_count": 0,
        "high_count": 1,
        "medium_count": 1,
        "low_count": 0,
        "new_findings_count": 1,
        "error_message": "partial warning",
        "secret_key_field": "my_extra_secret_val",
        "items": ["secret_item_token"],
    }

    for prov, url, secret in (
        (
            "feishu",
            "https://open.feishu.cn/open-apis/bot/v2/hook/fs_secret_tok",
            "feishu_sec_123456",
        ),
        (
            "dingtalk",
            "https://oapi.dingtalk.com/robot/send?access_token=dt_tok_123",
            "dt_sec_123456",
        ),
        ("slack", "https://hooks.slack.com/services/T1/B2/sl_secret_123456", None),
        ("wecom", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wc_secret_123", None),
        ("generic", "https://hooks.example.com/fail-hook?token=gen_tok_999", "gen_sec_123456"),
    ):
        outbound_notify.create_alert_channel(
            "proj-all",
            name=f"ch-{prov}",
            provider=prov,
            url=url,
            secret=secret,
            events=["audit_completed", "audit_failed"],
            min_severity="low",
            resolver=_public_resolver,
        )

    dispatch_res = await outbound_notify.dispatch_task_alerts(
        "proj-all",
        summary,
        event="audit_completed",
        transport=mock_transport,
        resolver=_public_resolver,
    )
    assert dispatch_res["matched"] == 5
    assert dispatch_res["sent"] == 4
    assert dispatch_res["failed"] == 1
    failed_item = next(r for r in dispatch_res["results"] if not r["sent"])
    assert failed_item["status_code"] == 502
    assert "gen_tok_999" not in (failed_item["error"] or "")

    # Verify HMAC signatures on DingTalk and Generic requests.
    dt_req = next(r for r in recorded if "dingtalk" in r[0])
    qs = parse_qs(urlsplit(dt_req[0]).query)
    expected_dt_sign = base64.b64encode(
        hmac.new(
            b"dt_sec_123456",
            f"{qs['timestamp'][0]}\ndt_sec_123456".encode(),
            hashlib.sha256,
        ).digest()
    ).decode("utf-8")
    assert qs["sign"][0] == expected_dt_sign

    # Invalid project_id in dispatch_task_alerts fails gracefully without raising.
    bad_proj = await outbound_notify.dispatch_task_alerts("../invalid", summary)
    assert bad_proj["matched"] == 0
    assert "error" in bad_proj

    # Direct send_alert_channel exception path (e.g. SSRF rejection during delivery).
    bad_send = await outbound_notify.send_alert_channel(
        {"id": "c-ssrf", "provider": "generic", "url": "https://127.0.0.1/secret?tok=abc123"},
        summary,
        project_id="proj-all",
    )
    assert bad_send["sent"] is False
    assert bad_send["status_code"] is None
    assert "abc123" not in (bad_send["error"] or "")

    # Unmatched channels return matched=0.
    unmatched = await outbound_notify.dispatch_task_alerts(
        "proj-all", {"critical_count": 0}, event="pr_review_posted"
    )
    assert unmatched["matched"] == 0

    # Exception inside asyncio.gather is caught per-channel.
    monkeypatch.setattr(
        outbound_notify,
        "send_alert_channel",
        AsyncMock(side_effect=RuntimeError("boom-channel")),
    )
    err_res = await outbound_notify.dispatch_task_alerts("proj-all", summary)
    assert err_res["failed"] == 5
    assert all(r["error"] == "boom-channel" for r in err_res["results"])


# ===========================================================================
# 4. model_discovery.py
# ===========================================================================


def test_model_discovery_metadata_probes_and_error_formatting() -> None:
    assert model_discovery._positive_int(True) is None
    assert model_discovery._positive_int(0) is None
    assert model_discovery._positive_int(8192) == 8192

    assert model_discovery._string_list("not-a-list") is None
    assert model_discovery._string_list([1, " ", "low", "low", "high"]) == ["low", "high"]
    long_list = [f"lvl-{i}" for i in range(25)]
    assert len(model_discovery._string_list(long_list) or []) == 16

    meta_full = model_discovery._extract_model_metadata(
        {
            "top_provider": {"context_length": 128000, "max_completion_tokens": 16384},
            "reasoning_levels": ["low", "medium", "high"],
        }
    )
    assert meta_full == {
        "context_window": 128000,
        "max_output_tokens": 16384,
        "reasoning_levels": ["low", "medium", "high"],
        "reasoning": True,
    }
    assert model_discovery._extract_model_metadata({"supports_reasoning": False}) == {
        "reasoning": False
    }
    assert model_discovery._extract_model_metadata({"reasoning": {"supported": True}}) == {
        "reasoning": True
    }
    assert model_discovery._extract_model_metadata(
        {"supported_parameters": [123, "reasoning"]}
    ) == {"reasoning": True}

    # Payload extraction across formats + gemini filtering + 500 cap.
    assert model_discovery._extract_models("bad-payload") == []
    assert model_discovery._extract_models({"other": 1}) == []
    assert model_discovery._extract_models(["gpt-4o", "", "bad model name!!!"]) == ["gpt-4o"]
    big_list = [f"model-{i}" for i in range(520)]
    assert len(model_discovery._extract_models(big_list)) == 500

    gemini_payload = {
        "models": [
            {"name": "models/embedding-001", "supportedGenerationMethods": ["embedContent"]},
            {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
        ]
    }
    assert model_discovery._extract_models(gemini_payload, gemini_filter=True) == ["gemini-2.5-pro"]
    assert model_discovery._extract_models(gemini_payload, gemini_filter=False) == [
        "embedding-001",
        "gemini-2.5-pro",
    ]

    # Friendly HTTP & exception messages.
    assert "API Key 无效" in model_discovery._friendly_http_error(401, "", LLMProvider.OPENAI)
    assert "无权访问" in model_discovery._friendly_http_error(403, "", LLMProvider.OPENAI)
    assert "Azure" in model_discovery._friendly_http_error(404, "", LLMProvider.AZURE)
    assert "Base URL" in model_discovery._friendly_http_error(404, "", LLMProvider.OPENAI)
    assert "频率超限" in model_discovery._friendly_http_error(429, "", LLMProvider.OPENAI)
    assert "HTTP 500" in model_discovery._friendly_http_error(500, "err", LLMProvider.OPENAI)

    assert "超时" in model_discovery._friendly_exception(
        httpx.ReadTimeout("timed out"), ("sk-secret",)
    )
    assert "未获部署者授权" in model_discovery._friendly_exception(ValueError(""), ())
    assert "重定向" in model_discovery._friendly_exception(
        RuntimeError("Too many redirect hops"), ()
    )
    assert "无法连接到 API 服务" in model_discovery._friendly_exception(
        httpx.ConnectError("connection refused"), ()
    )
    assert "无法连接到 API 服务" == model_discovery._friendly_exception(httpx.ConnectError(""), ())
    assert "custom failure" == model_discovery._friendly_exception(
        RuntimeError("custom failure"), ()
    )

    # Probe builders across providers.
    gem_probes = model_discovery._build_probes(
        LLMProvider.GEMINI, "https://relay.example.com", "k", {"X-Custom": "1"}
    )
    assert len(gem_probes) == 3
    claude_probes = model_discovery._build_probes(
        LLMProvider.CLAUDE, "https://relay.example.com", "k", {}
    )
    assert len(claude_probes) == 4
    ollama_probes = model_discovery._build_probes(
        LLMProvider.OLLAMA, "http://localhost:11434/v1", "", {}
    )
    assert [u for u, _, _ in ollama_probes] == [
        "http://localhost:11434/v1/models",
        "http://localhost:11434/api/tags",
    ]
    azure_probes = model_discovery._build_probes(
        LLMProvider.AZURE, "https://my.openai.azure.com/openai", "k", {}
    )
    assert len(azure_probes) == 1
    oai_probes = model_discovery._build_probes(
        LLMProvider.OPENAI, "https://relay.example.com", "k", {}
    )
    assert [u for u, _, _ in oai_probes] == [
        "https://relay.example.com/models",
        "https://relay.example.com/v1/models",
    ]


async def test_model_discovery_streaming_limits_decompression_and_fetch_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Pre-buffered _content response byte cap.
    buffered_ok = httpx.Response(200, content=b'{"data": ["m1"]}')
    data_ok, err_ok = await model_discovery._read_limited_bytes(
        buffered_ok, 100, allow_truncate=False
    )
    assert err_ok is None and b"m1" in data_ok

    buffered_big = httpx.Response(200, content=b"A" * 50)
    trunc_b, trunc_err = await model_discovery._read_limited_bytes(
        buffered_big, 10, allow_truncate=True
    )
    assert trunc_err is None and trunc_b == b"A" * 10
    _, big_err = await model_discovery._read_limited_bytes(buffered_big, 10, allow_truncate=False)
    assert big_err is not None

    # Identity stream truncation & over-limit rejection.
    id_stream = httpx.Response(200, stream=_ChunkedAsyncStream(b"X" * 30, chunk_size=7))
    id_trunc, id_err = await model_discovery._read_limited_bytes(id_stream, 10, allow_truncate=True)
    assert id_err is None and id_trunc == b"X" * 10

    id_stream_big = httpx.Response(200, stream=_ChunkedAsyncStream(b"X" * 30, chunk_size=7))
    _, id_big_err = await model_discovery._read_limited_bytes(
        id_stream_big, 10, allow_truncate=False
    )
    assert id_big_err is not None

    # Unsupported content-encoding.
    br_resp = httpx.Response(
        200, headers={"content-encoding": "br"}, stream=_ChunkedAsyncStream(b"abc")
    )
    assert await model_discovery._read_limited_bytes(br_resp, 100, allow_truncate=False) == (
        b"",
        "上游返回了不支持的响应压缩格式",
    )
    br_trunc = httpx.Response(
        200, headers={"content-encoding": "br"}, stream=_ChunkedAsyncStream(b"abc")
    )
    assert await model_discovery._read_limited_bytes(br_trunc, 100, allow_truncate=True) == (
        b"",
        None,
    )

    # Raw deflate fallback (-zlib.MAX_WBITS), corrupt deflate, and decompressed output cap.
    raw_compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw_deflate = raw_compressor.compress(b'{"data": ["raw-deflate-m"]}') + raw_compressor.flush()
    deflate_resp = httpx.Response(
        200,
        headers={"content-encoding": "deflate"},
        stream=_ChunkedAsyncStream(raw_deflate, chunk_size=8),
    )
    parsed_def, def_err = await model_discovery._read_limited_json(deflate_resp)
    assert def_err is None and parsed_def == {"data": ["raw-deflate-m"]}

    corrupt_gz = httpx.Response(
        200,
        headers={"content-encoding": "gzip"},
        stream=_ChunkedAsyncStream(b"not-gzip-bytes", chunk_size=4),
    )
    assert await model_discovery._read_limited_bytes(corrupt_gz, 100, allow_truncate=False) == (
        b"",
        "上游压缩响应解析失败",
    )

    # Content-Length header rejection & non-numeric Content-Length tolerance & empty/invalid JSON.
    cl_big = httpx.Response(200, headers={"content-length": str(99999999)}, content=b"{}")
    assert (await model_discovery._read_limited_json(cl_big))[1] is not None
    cl_bad_empty = httpx.Response(200, headers={"content-length": "NaN"}, content=b"")
    assert (await model_discovery._read_limited_json(cl_bad_empty))[1] == "上游返回空响应"
    bad_json = httpx.Response(200, content=b"{broken")
    assert (await model_discovery._read_limited_json(bad_json))[1] == "上游返回内容不是有效 JSON"

    # fetch_provider_models validation & fallback branches.
    no_base = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.AZURE, "k", "m", base_url="")
    )
    assert not no_base.success and "Base URL" in no_base.message

    bad_cfg = LLMConfig(LLMProvider.OPENAI, "k", "m")
    bad_cfg.base_url = "http://127.0.0.1:8080/v1"
    bad_ssrf = await model_discovery.fetch_provider_models(bad_cfg)
    assert not bad_ssrf.success

    no_key = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.OPENAI, "", "gpt-4o")
    )
    assert not no_key.success and "API Key" in no_key.message

    baidu_cat = await model_discovery.fetch_provider_models(
        LLMConfig(
            LLMProvider.BAIDU, "ak:sk", "ernie", base_url=DEFAULT_BASE_URLS[LLMProvider.BAIDU]
        )
    )
    assert baidu_cat.success and baidu_cat.source == "catalog" and baidu_cat.models

    # Multi-probe fallback: probe 1 returns 404, probe 2 returns empty list -> error message.
    set_runtime_allowed_endpoints(("https://relay.example.com",))

    def empty_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/models":
            return httpx.Response(404, json={"err": "missing"})
        return httpx.Response(200, json={"data": []})

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda _b, _t: httpx.AsyncClient(
            transport=httpx.MockTransport(empty_handler), follow_redirects=False
        ),
    )
    res_empty = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.OPENAI_COMPATIBLE, "sk-k", "m", base_url="https://relay.example.com")
    )
    assert not res_empty.success and "未返回可用模型列表" in res_empty.message

    # Non-JSON on probe 1 falls through to probe 2 success.
    def parse_err_then_ok(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/models":
            return httpx.Response(200, content=b"<html>oops</html>")
        return httpx.Response(200, json={"data": [{"id": "gpt-4.1"}]})

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda _b, _t: httpx.AsyncClient(
            transport=httpx.MockTransport(parse_err_then_ok), follow_redirects=False
        ),
    )
    res_ok2 = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.OPENAI_COMPATIBLE, "sk-k", "m", base_url="https://relay.example.com")
    )
    assert res_ok2.success and res_ok2.models == ["gpt-4.1"]
    set_runtime_allowed_endpoints(())

    # Gemini fallback when generateContent filter yields empty list -> retry without filter.
    def gemini_no_gen_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "models": [
                    {"name": "models/gemini-exp", "supportedGenerationMethods": ["embedContent"]}
                ]
            },
        )

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda _b, _t: httpx.AsyncClient(
            transport=httpx.MockTransport(gemini_no_gen_handler), follow_redirects=False
        ),
    )
    res_gem = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.GEMINI, "gem-k", "gemini-2.5-flash")
    )
    assert res_gem.success and res_gem.models == ["gemini-exp"]

    # Transport exception caught & sanitized.
    def boom_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("dial tcp failed with sk-secret-999")

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda _b, _t: httpx.AsyncClient(
            transport=httpx.MockTransport(boom_handler), follow_redirects=False
        ),
    )
    res_exc = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.OPENAI, "sk-secret-999", "gpt-4o")
    )
    assert not res_exc.success and "sk-secret-999" not in res_exc.message

    # Gzip decompressed stream exceeding max_bytes on 200, truncation, raw cap, and bad deflate.
    gz_over = gzip.compress(b'{"data": ["' + (b"A" * 6000) + b'"]}')
    monkeypatch.setattr(model_discovery, "MAX_RESPONSE_BYTES", 2048)
    gz_resp = httpx.Response(
        200,
        headers={"content-encoding": "x-gzip"},
        stream=_ChunkedAsyncStream(gz_over, chunk_size=512),
    )
    _, gz_err = await model_discovery._read_limited_json(gz_resp)
    assert gz_err == "模型列表响应体积超过 2 MB 限制"

    # allow_truncate=True on gzipped stream caps cleanly at max_bytes; bad deflate returns parse error.
    gz_trunc_resp = httpx.Response(
        200,
        headers={"content-encoding": "gzip"},
        stream=_ChunkedAsyncStream(gz_over, chunk_size=512),
    )
    gz_trunc_bytes, gz_trunc_err = await model_discovery._read_limited_bytes(
        gz_trunc_resp, 100, allow_truncate=True
    )
    assert gz_trunc_err is None and len(gz_trunc_bytes) == 100

    bad_deflate_resp = httpx.Response(
        200,
        headers={"content-encoding": "deflate"},
        stream=_ChunkedAsyncStream(b"not-valid-deflate", chunk_size=8),
    )
    assert await model_discovery._read_limited_bytes(
        bad_deflate_resp, 100, allow_truncate=False
    ) == (b"", "上游压缩响应解析失败")

    # Single-probe 401 immediate error, non-JSON on final probe, and empty list fallback to probe 2.
    def single_401_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "bad key"})

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda _b, _t: httpx.AsyncClient(
            transport=httpx.MockTransport(single_401_handler), follow_redirects=False
        ),
    )
    res_401 = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.AZURE, "k", "m", base_url="https://my.openai.azure.com/openai")
    )
    assert not res_401.success and "API Key 无效" in res_401.message

    set_runtime_allowed_endpoints(("https://relay.example.com",))

    def empty_then_ok_or_bad_json(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/models":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(200, json={"data": [{"id": "m-probe2"}]})

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda _b, _t: httpx.AsyncClient(
            transport=httpx.MockTransport(empty_then_ok_or_bad_json), follow_redirects=False
        ),
    )
    res_probe2 = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.OPENAI_COMPATIBLE, "k", "m", base_url="https://relay.example.com")
    )
    assert res_probe2.success and res_probe2.models == ["m-probe2"]

    def bad_json_all(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not-json")

    monkeypatch.setattr(
        model_discovery,
        "model_http_client",
        lambda _b, _t: httpx.AsyncClient(
            transport=httpx.MockTransport(bad_json_all), follow_redirects=False
        ),
    )
    res_bad_json = await model_discovery.fetch_provider_models(
        LLMConfig(LLMProvider.AZURE, "k", "m", base_url="https://my.openai.azure.com/openai")
    )
    assert not res_bad_json.success and "有效 JSON" in res_bad_json.message
    set_runtime_allowed_endpoints(())


# ===========================================================================
# 5. app/main.py
# ===========================================================================


async def test_app_main_services_probes_routes_and_loops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # /health and / endpoints via ASGI without lifespan.
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_main.app), base_url="http://test"
    ) as client:
        r_health = await client.get("/health")
        assert r_health.status_code == 200 and r_health.json() == {"status": "ok"}
        r_root = await client.get("/")
        assert r_root.status_code == 200 and r_root.json()["docs"] == "/docs"

    # _scan_config invalid JSON & non-dict.
    assert (
        app_main._scan_config(
            AuditTask(project_id="p", created_by="u", task_type="s", scan_config="{bad")
        )
        == {}
    )
    assert (
        app_main._scan_config(
            AuditTask(project_id="p", created_by="u", task_type="s", scan_config="[]")
        )
        == {}
    )

    # check_agent_services: healthy Docker+Redis, ImportError, and connection failures.
    import app.services.audit_engine.sandbox.client as sb_client_mod

    fake_docker = MagicMock()
    monkeypatch.setattr(sb_client_mod, "create_docker_client", lambda: fake_docker)
    fake_redis_client = MagicMock()
    fake_redis_mod: Any = types.ModuleType("redis")
    fake_redis_mod.Redis = SimpleNamespace(from_url=MagicMock(return_value=fake_redis_client))
    monkeypatch.setitem(sys.modules, "redis", fake_redis_mod)

    issues_ok = await app_main.check_agent_services()
    assert issues_ok == []
    fake_docker.ping.assert_called_once()
    fake_docker.close.assert_called_once()
    fake_redis_client.ping.assert_called_once()
    fake_redis_client.close.assert_called_once()

    # Docker unavailable + Redis ImportError.
    monkeypatch.setattr(
        sb_client_mod,
        "create_docker_client",
        MagicMock(side_effect=RuntimeError("daemon down")),
    )
    monkeypatch.setitem(sys.modules, "redis", cast(Any, None))
    issues_err = await app_main.check_agent_services()
    assert len(issues_err) == 1 and "Docker 服务不可用" in issues_err[0]

    # Docker ImportError + Redis connection error.
    monkeypatch.setattr(
        sb_client_mod,
        "create_docker_client",
        MagicMock(side_effect=ImportError("no docker")),
    )
    bad_redis_mod: Any = types.ModuleType("redis")
    bad_redis_mod.Redis = SimpleNamespace(
        from_url=MagicMock(side_effect=ConnectionError("redis down"))
    )
    monkeypatch.setitem(sys.modules, "redis", bad_redis_mod)
    issues_imp = await app_main.check_agent_services()
    assert len(issues_imp) == 1 and "Docker Python 库未安装" in issues_imp[0]

    # _log_startup_services with issues and without issues.
    monkeypatch.setattr(app_main, "check_agent_services", AsyncMock(return_value=["issue-1"]))
    await app_main._log_startup_services()
    monkeypatch.setattr(app_main, "check_agent_services", AsyncMock(return_value=[]))
    await app_main._log_startup_services()

    # _run_sandbox_gc_sweep: active_task_ids=None queries DB + logs warnings/info + handles error.
    engine, sessions = await _create_sqlite_sessions()
    try:
        async with sessions() as db:
            u = User(id="u-gc", email="gc@test.dev", hashed_password="x")
            p = Project(id="p-gc", name="PGC", source_type="zip", owner_id=u.id)
            t = AgentTask(id="t-live", project_id=p.id, created_by=u.id, status="running")
            db.add_all([u, p, t])
            await db.commit()

        seen_active: list[set[str]] = []

        async def fake_cleanup(
            *,
            max_age_seconds: float,
            active_task_ids: Any,
            remove_stopped: bool,
        ) -> dict[str, Any]:
            del max_age_seconds, remove_stopped
            seen_active.append(set(active_task_ids))
            return {
                "containers_removed": 1,
                "volumes_removed": 2,
                "temp_dirs_removed": 3,
                "errors": ["minor-warn"],
            }

        monkeypatch.setattr(app_main, "cleanup_managed_sandboxes", fake_cleanup)
        sweep_res = await app_main._run_sandbox_gc_sweep(session_factory=sessions)
        assert seen_active == [{"t-live"}]
        assert sweep_res["containers_removed"] == 1

        monkeypatch.setattr(
            app_main,
            "cleanup_managed_sandboxes",
            AsyncMock(side_effect=RuntimeError("docker unreachable")),
        )
        err_sweep = await app_main._run_sandbox_gc_sweep(active_task_ids={"t-1"})
        assert err_sweep["containers_removed"] == 0 and err_sweep["errors"] == [
            "docker unreachable"
        ]
    finally:
        await engine.dispose()

    # _sandbox_reaper_loop and _scheduler_loop: deterministic 2-tick sleep mock -> CancelledError.
    sleep_calls = 0

    async def fake_sleep(_secs: float) -> None:
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls >= 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(
        app_main, "_run_sandbox_gc_sweep", AsyncMock(side_effect=RuntimeError("sweep err"))
    )
    with pytest.raises(asyncio.CancelledError):
        await app_main._sandbox_reaper_loop(interval_seconds=1.0)
    assert sleep_calls == 2

    sched_calls = 0

    async def fake_sched_sleep(_secs: float) -> None:
        nonlocal sched_calls
        sched_calls += 1
        if sched_calls >= 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "sleep", fake_sched_sleep)
    tick_calls = 0

    async def fake_tick(_sf: Any) -> None:
        nonlocal tick_calls
        tick_calls += 1
        if tick_calls == 1:
            raise RuntimeError("tick fail")

    monkeypatch.setattr(app_main, "tick_due_schedules", fake_tick)
    with pytest.raises(asyncio.CancelledError):
        await app_main._scheduler_loop(interval_seconds=1.0)
    assert tick_calls == 2


async def test_app_main_recovery_legacy_hook_autoresume_and_lifespan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, sessions = await _create_sqlite_sessions()
    try:
        old_ts = datetime.now(UTC) - timedelta(minutes=20)
        recent_ts = datetime.now(UTC) - timedelta(seconds=10)
        async with sessions() as db:
            u = User(id="u-rec", email="rec@test.dev", hashed_password="x")
            p = Project(id="p-rec", name="PRec", source_type="zip", owner_id=u.id)
            db.add_all([u, p])

            # Legacy AuditTask transitioning to running while task_control is active triggers before_update hook.
            legacy_active = AuditTask(
                id="aud-active",
                project_id=p.id,
                created_by=u.id,
                task_type="repository",
                status="pending",
            )
            legacy_orphan = AuditTask(
                id="aud-orphan",
                project_id=p.id,
                created_by=u.id,
                task_type="repository",
                status="running",
                started_at=old_ts,
                scan_config=json.dumps({"worker_instance": 1001, "worker_pid": 999999}),
            )
            legacy_alive = AuditTask(
                id="aud-alive",
                project_id=p.id,
                created_by=u.id,
                task_type="repository",
                status="running",
                started_at=old_ts,
                scan_config=json.dumps({"worker_instance": 1002, "worker_pid": 888888}),
            )
            legacy_recent = AuditTask(
                id="aud-recent",
                project_id=p.id,
                created_by=u.id,
                task_type="repository",
                status="running",
                started_at=recent_ts,
                scan_config="{}",
            )
            v2_ok = AgentTask(
                id="v2-ok",
                project_id=p.id,
                created_by=u.id,
                engine_version="v2",
                status="running",
                audit_plan={"worker_instance": 1001, "worker_pid": 999999, "auto_resume": True},
            )
            v2_non = AgentTask(
                id="v2-non",
                project_id=p.id,
                created_by=u.id,
                engine_version="v2",
                status="failed",
                audit_plan={"auto_resume": False},
            )
            v2_capped = AgentTask(
                id="v2-cap",
                project_id=p.id,
                created_by=u.id,
                engine_version="v2",
                status="failed",
                audit_plan={"auto_resume": True, "startup_auto_resume_count": 99},
            )
            v2_v1 = AgentTask(
                id="v2-wrong-ver",
                project_id=p.id,
                created_by=u.id,
                engine_version="v1",
                status="failed",
            )
            db.add_all(
                [
                    legacy_active,
                    legacy_orphan,
                    legacy_alive,
                    legacy_recent,
                    v2_ok,
                    v2_non,
                    v2_capped,
                    v2_v1,
                ]
            )
            await db.commit()

            # Trigger _record_legacy_worker on aud-active and keep active during first recovery check.
            task_control.start_task("aud-active")
            try:
                legacy_active.status = "running"
                await db.commit()
                await db.refresh(legacy_active)
                assert "worker_instance" in json.loads(legacy_active.scan_config)

                # PID probe: 999999 -> ProcessLookupError (dead); 888888 -> PermissionError (alive).
                def fake_kill(pid: int, sig: int) -> None:
                    del sig
                    if pid == 999999:
                        raise ProcessLookupError
                    if pid == 888888:
                        raise PermissionError

                monkeypatch.setattr(os, "kill", fake_kill)

                resumed_ids = await app_main.recover_interrupted_v2_tasks(db, first_worker=True)
                assert resumed_ids == ["v2-ok"]
                aud_orphan_row = await db.get(AuditTask, "aud-orphan")
                aud_alive_row = await db.get(AuditTask, "aud-alive")
                aud_recent_row = await db.get(AuditTask, "aud-recent")
                aud_active_row = await db.get(AuditTask, "aud-active")
                assert aud_orphan_row is not None and aud_orphan_row.status == "failed"
                assert aud_alive_row is not None and aud_alive_row.status == "running"
                assert aud_recent_row is not None and aud_recent_row.status == "running"
                assert aud_active_row is not None and aud_active_row.status == "running"
            finally:
                task_control.cleanup_task("aud-active")

            # After task_control cleanup, same-PID row without live task_control is recovered cleanly.
            resumed_after = await app_main.recover_interrupted_v2_tasks(db, first_worker=True)
            assert resumed_after == []
            aud_active_after = await db.get(AuditTask, "aud-active")
            assert aud_active_after is not None and aud_active_after.status == "failed"

        # PostgreSQL dialect advisory lock owner_alive branch via mock AsyncSession.
        pg_task_alive = AgentTask(
            id="pg-alive",
            project_id="p-rec",
            created_by="u-rec",
            engine_version="v2",
            status="running",
            audit_plan={"worker_instance": 77},
        )
        pg_task_dead = AgentTask(
            id="pg-dead",
            project_id="p-rec",
            created_by="u-rec",
            engine_version="v2",
            status="running",
            audit_plan={"worker_instance": 88, "auto_resume": True},
        )
        pg_executed: list[Any] = []

        class _FakePgDb:
            def __init__(self) -> None:
                self._scalars_calls = 0
                self._scalar_calls = 0

            def get_bind(self) -> Any:
                return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

            async def scalars(self, _stmt: Any) -> list[Any]:
                self._scalars_calls += 1
                if self._scalars_calls == 1:
                    return [pg_task_alive, pg_task_dead]
                return []

            async def scalar(self, _stmt: Any) -> bool:
                # False -> advisory lock held by live peer; True -> lock acquired (owner dead).
                self._scalar_calls += 1
                return self._scalar_calls > 1

            async def execute(self, stmt: Any) -> Any:
                pg_executed.append(stmt)
                return SimpleNamespace(rowcount=1)

            def expunge(self, _obj: Any) -> None:
                return None

            async def commit(self) -> None:
                return None

        pg_res = await app_main.recover_interrupted_v2_tasks(
            cast(AsyncSession, _FakePgDb()), first_worker=False
        )
        assert pg_res == ["pg-dead"]
        assert len(pg_executed) == 1

        # _auto_resume_recovered_tasks: skips missing/non-v2/non-failed/auto_resume=False/capped,
        # handles rowcount != 1 race, child cancellation, pre-claim DB reset & reset failure,
        # and outer cancellation propagating while cancelling running child.
        race_gate = asyncio.Event()

        async def _racing_runner(tid: str, _sf: Any, *, resume: bool = True) -> None:
            del tid, resume
            race_gate.set()
            await asyncio.Future()

        resumed_filtered = await app_main._auto_resume_recovered_tasks(
            ["missing-id", "v2-wrong-ver", "v2-non", "v2-cap", "v2-ok"],
            session_factory=sessions,
            runner=AsyncMock(return_value=None),
        )
        assert resumed_filtered == ["v2-ok"]

        # Pre-claim failure where session_factory fails during reset.
        reset_fail_calls = 0

        @asynccontextmanager
        async def _flaky_sessions() -> AsyncIterator[AsyncSession]:
            nonlocal reset_fail_calls
            reset_fail_calls += 1
            if reset_fail_calls == 2:
                raise RuntimeError("db reset unavailable")
            async with sessions() as db:
                yield db

        async with sessions() as db:
            row_ok = await db.get(AgentTask, "v2-ok")
            assert row_ok is not None
            row_ok.status = "failed"
            row_ok.audit_plan = {"auto_resume": True, "startup_auto_resume_count": 0}
            await db.commit()

        res_reset_err = await app_main._auto_resume_recovered_tasks(
            ["v2-ok"],
            session_factory=_flaky_sessions,
            runner=AsyncMock(side_effect=RuntimeError("runner boom")),
        )
        assert res_reset_err == ["v2-ok"]

        # Outer task cancellation cancels running child task cleanly.
        async with sessions() as db:
            row_ok2 = await db.get(AgentTask, "v2-ok")
            assert row_ok2 is not None
            row_ok2.status = "failed"
            row_ok2.audit_plan = {"auto_resume": True, "startup_auto_resume_count": 0}
            await db.commit()

        outer_task = asyncio.create_task(
            app_main._auto_resume_recovered_tasks(
                ["v2-ok"], session_factory=sessions, runner=_racing_runner
            )
        )
        await race_gate.wait()
        outer_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await outer_task

        # rowcount != 1 branch via minimal mock session.
        @asynccontextmanager
        async def _rowcount_zero_session() -> AsyncIterator[AsyncSession]:
            fake_task = AgentTask(
                id="t-race",
                project_id="p-rec",
                created_by="u-rec",
                engine_version="v2",
                status="failed",
                audit_plan={"auto_resume": True},
            )
            fake_db = SimpleNamespace(
                get=AsyncMock(return_value=fake_task),
                execute=AsyncMock(return_value=SimpleNamespace(rowcount=0)),
                commit=AsyncMock(),
            )
            yield cast(AsyncSession, fake_db)

        assert (
            await app_main._auto_resume_recovered_tasks(
                ["t-race"],
                session_factory=_rowcount_zero_session,
                runner=AsyncMock(return_value=None),
            )
            == []
        )

        # lifespan: launches scheduler, reaper, and auto-resume tasks, then cancels them on shutdown.
        @asynccontextmanager
        async def _tracked_session() -> AsyncIterator[AsyncSession]:
            async with sessions() as db:
                yield db

        @asynccontextmanager
        async def _presence(_db: Any) -> AsyncIterator[bool]:
            yield True

        scheduler_started = asyncio.Event()
        reaper_started = asyncio.Event()
        resume_started = asyncio.Event()

        async def _stub_scheduler() -> None:
            scheduler_started.set()
            await asyncio.Future()

        async def _stub_reaper(**_kw: Any) -> None:
            reaper_started.set()
            await asyncio.Future()

        async def _stub_resume(_ids: list[str]) -> list[str]:
            resume_started.set()
            await asyncio.Future()
            return []

        monkeypatch.setattr(app_main, "AsyncSessionLocal", _tracked_session)
        monkeypatch.setattr(app_main, "worker_presence", _presence)
        monkeypatch.setattr(app_main, "init_db", AsyncMock())
        monkeypatch.setattr(
            app_main, "recover_interrupted_v2_tasks", AsyncMock(return_value=["t-boot"])
        )
        monkeypatch.setattr(app_main, "_run_sandbox_gc_sweep", AsyncMock(return_value={}))
        monkeypatch.setattr(app_main, "_sandbox_reaper_loop", _stub_reaper)
        monkeypatch.setattr(app_main, "_scheduler_loop", _stub_scheduler)
        monkeypatch.setattr(app_main, "_auto_resume_recovered_tasks", _stub_resume)
        monkeypatch.setattr(app_main, "_log_startup_services", AsyncMock())
        monkeypatch.setattr(settings, "AGENT_AUTO_RESUME_ON_STARTUP", True)
        monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
        monkeypatch.delenv("SHADOWLENS_DISABLE_SANDBOX_REAPER", raising=False)
        monkeypatch.delenv("SHADOWLENS_DISABLE_SCHEDULER", raising=False)
        monkeypatch.delenv("SHADOWLENS_DISABLE_AUTO_RESUME", raising=False)

        async with app_main.lifespan(app_main.app):
            await asyncio.gather(
                scheduler_started.wait(),
                reaper_started.wait(),
                resume_started.wait(),
            )
    finally:
        await engine.dispose()
