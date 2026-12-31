"""Tests for Nornelle full-duplex stream hub, raw ASGI framing handlers, and REST bridge."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
import types
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from starlette.routing import Route

from app.api import deps
from app.api.v1.endpoints import nornelle_bridge
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.services import nornelle_stream_hub as hub_mod
from app.services.nornelle_stream_hub import (
    DEFAULT_MAX_FRAME_BYTES,
    MAX_ALLOWED_FRAME_BYTES,
    NornelleStreamASGIApp,
    StreamFrameTooLargeError,
    StreamUnsupportedCompressionError,
    encode_grpc_frame,
    nornelle_stream_hub,
    publish_nornelle_event_sync_or_async,
    try_decode_grpc_frame,
)


def _install_whitebox_stub(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Install an in-memory stub for ``app.services.nornelle_whitebox`` (tests only)."""
    state: dict[str, Any] = {
        "reverse_calls": [],
        "diff_calls": [],
        "call_graph_calls": [],
        "cleared": [],
        "cache_entries": 3,
        "delay_seconds": 0.0,
    }

    class ReverseSliceRequestModel(BaseModel):
        project_id: str
        method: str = "GET"
        path: str = "/"
        status_code: int = 403
        block_reason: str = ""
        max_depth: int = Field(default=6, ge=1, le=16)

    class DiffConeRequestModel(BaseModel):
        project_id: str
        base_ref: str = "HEAD~1"
        head_ref: str = "HEAD"
        changed_files: list[str] = Field(default_factory=list)

    async def compute_project_reverse_slice_with_meta(
        db: Any,
        project: Any,
        current_user: Any,
        request: ReverseSliceRequestModel,
        *,
        source: str = "shadowlens_stream",
    ) -> tuple[dict[str, Any], bool]:
        del db, current_user
        if state["delay_seconds"] > 0:
            await asyncio.sleep(state["delay_seconds"])
        state["reverse_calls"].append(
            {"project_id": project.id, "path": request.path, "source": source}
        )
        return (
            {
                "project_id": project.id,
                "source": source,
                "route": f"{request.method} {request.path}",
                "handler": "handlers.check_access",
                "guards": ["require_auth"],
                "sinks": [],
                "nodes": [],
            },
            False,
        )

    async def compute_project_diff_cone_with_meta(
        db: Any,
        project: Any,
        current_user: Any,
        request: DiffConeRequestModel,
    ) -> tuple[dict[str, Any], bool]:
        del db, current_user
        state["diff_calls"].append(
            {"project_id": project.id, "changed_files": list(request.changed_files)}
        )
        return (
            {
                "project_id": project.id,
                "impacted_routes": ["/api/v1/admin"],
                "changed_files": list(request.changed_files),
            },
            True,
        )

    async def export_project_call_graph(
        db: Any,
        project: Any,
        current_user: Any,
        *,
        branch: str | None = None,
        max_symbols: int = 4000,
        max_edges: int = 12000,
    ) -> dict[str, Any]:
        del db, current_user
        state["call_graph_calls"].append(
            {
                "project_id": project.id,
                "branch": branch,
                "max_symbols": max_symbols,
                "max_edges": max_edges,
            }
        )
        return {
            "project_id": project.id,
            "branch": branch,
            "symbols": [{"id": "s1", "name": "handle_login"}],
            "edges": [],
        }

    def get_whitebox_cache_stats() -> dict[str, Any]:
        return {
            "entries": state["cache_entries"],
            "max_entries": 256,
            "ttl_seconds": 300,
            "hits": 7,
            "misses": 3,
            "hit_rate": 0.7,
            "evictions": 0,
        }

    def clear_whitebox_cache(project_id: str | None = None) -> int:
        state["cleared"].append(project_id)
        removed = state["cache_entries"]
        state["cache_entries"] = 0
        return removed

    stub = types.ModuleType("app.services.nornelle_whitebox")
    stub.ReverseSliceRequestModel = ReverseSliceRequestModel
    stub.DiffConeRequestModel = DiffConeRequestModel
    stub.compute_project_reverse_slice_with_meta = compute_project_reverse_slice_with_meta
    stub.compute_project_diff_cone_with_meta = compute_project_diff_cone_with_meta
    stub.export_project_call_graph = export_project_call_graph
    stub.get_whitebox_cache_stats = get_whitebox_cache_stats
    stub.clear_whitebox_cache = clear_whitebox_cache
    monkeypatch.setitem(sys.modules, "app.services.nornelle_whitebox", stub)
    return state


@pytest.fixture
async def stream_env(mock_settings, monkeypatch):
    """Isolated SQLite database with multi-tenant users/projects bound to stream hub & deps."""
    nornelle_stream_hub.reset_for_tests()
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _fk(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(hub_mod, "AsyncSessionLocal", sessions)
    monkeypatch.setattr(deps, "settings", mock_settings)

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with sessions() as db:
            users = [
                User(
                    id="owner",
                    email="owner@example.org",
                    hashed_password="x",
                    role="member",
                    is_superuser=False,
                    is_active=True,
                ),
                User(
                    id="member",
                    email="member@example.org",
                    hashed_password="x",
                    role="member",
                    is_superuser=False,
                    is_active=True,
                ),
                User(
                    id="viewer",
                    email="viewer@example.org",
                    hashed_password="x",
                    role="member",
                    is_superuser=False,
                    is_active=True,
                ),
                User(
                    id="outsider",
                    email="outsider@example.org",
                    hashed_password="x",
                    role="member",
                    is_superuser=False,
                    is_active=True,
                ),
                User(
                    id="system_admin",
                    email="admin@example.org",
                    hashed_password="x",
                    role="admin",
                    is_superuser=True,
                    is_active=True,
                ),
                User(
                    id="inactive",
                    email="inactive@example.org",
                    hashed_password="x",
                    role="member",
                    is_superuser=False,
                    is_active=False,
                ),
            ]
            db.add_all(users)
            db.add(Project(id="proj-a", name="Project A", owner_id="owner", source_type="zip"))
            db.add(Project(id="proj-b", name="Project B", owner_id="outsider", source_type="zip"))
            await db.flush()
            db.add(ProjectMember(project_id="proj-a", user_id="member", role="member"))
            db.add(ProjectMember(project_id="proj-a", user_id="viewer", role="viewer"))
            await db.commit()

        whitebox = _install_whitebox_stub(monkeypatch)
        yield {"sessions": sessions, "whitebox": whitebox}
    finally:
        nornelle_stream_hub.reset_for_tests()
        await engine.dispose()


async def _run_asgi_stream(
    app: NornelleStreamASGIApp,
    *,
    method: str = "POST",
    headers: list[tuple[bytes, bytes]] | None = None,
    incoming_events: list[dict[str, Any]] | None = None,
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Invoke ``app`` directly and record events plus whether response preceded first receive."""
    sent: list[dict[str, Any]] = []
    receive_calls = 0
    response_before_first_receive = False
    queue = list(incoming_events or [{"type": "http.request", "body": b"", "more_body": False}])

    async def receive() -> dict[str, Any]:
        nonlocal receive_calls
        receive_calls += 1
        if queue:
            return queue.pop(0)
        return {"type": "http.disconnect"}

    async def send(event: dict[str, Any]) -> None:
        nonlocal response_before_first_receive
        if event.get("type") == "http.response.body" and event.get("body") and receive_calls == 0:
            response_before_first_receive = True
        sent.append(event)

    scope: dict[str, Any] = {
        "type": "http",
        "method": method,
        "path": "/stream",
        "headers": headers or [],
    }
    if extensions is not None:
        scope["extensions"] = extensions

    await app(scope, receive, send)
    return {
        "sent": sent,
        "response_before_first_receive": response_before_first_receive,
    }


def _collect_ndjson_messages(sent: list[dict[str, Any]]) -> list[dict[str, Any]]:
    raw = b"".join(e.get("body", b"") for e in sent if e.get("type") == "http.response.body")
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def _collect_grpc_messages(sent: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buf = bytearray(
        b"".join(e.get("body", b"") for e in sent if e.get("type") == "http.response.body")
    )
    out: list[dict[str, Any]] = []
    while True:
        frame = try_decode_grpc_frame(buf)
        if frame is None:
            break
        out.append(json.loads(frame.decode("utf-8")))
    assert not buf, f"leftover trailing bytes: {bytes(buf)!r}"
    return out


# ---------------- gRPC framing codec ----------------


def test_grpc_frame_roundtrip_and_partial_buffers():
    p1 = b'{"kind":"heartbeat"}'
    p2 = b""
    framed = encode_grpc_frame(p1) + encode_grpc_frame(p2)
    buf = bytearray()

    assert try_decode_grpc_frame(buf) is None
    buf.extend(framed[:3])
    assert try_decode_grpc_frame(buf) is None
    buf.extend(framed[3:10])
    assert try_decode_grpc_frame(buf) is None
    buf.extend(framed[10:])
    assert try_decode_grpc_frame(buf) == p1
    assert try_decode_grpc_frame(buf) == p2
    assert try_decode_grpc_frame(buf) is None
    assert not buf


def test_grpc_frame_rejects_compression_and_oversized_before_alloc():
    with pytest.raises(StreamUnsupportedCompressionError):
        try_decode_grpc_frame(bytearray(struct.pack(">BI", 1, 10) + b"0123456789"))

    with pytest.raises(StreamUnsupportedCompressionError):
        try_decode_grpc_frame(bytearray(struct.pack(">BI", 0xFF, 0)))

    # Declare 4 GiB payload with only a 5-byte header: must fail immediately without allocating.
    huge_header = bytearray(struct.pack(">BI", 0, 0xFFFFFFFF))
    with pytest.raises(StreamFrameTooLargeError):
        try_decode_grpc_frame(huge_header, max_bytes=1024)

    with pytest.raises(StreamFrameTooLargeError):
        encode_grpc_frame(b"x" * 65, max_bytes=64)

    # max_bytes <= 0 or > MAX_ALLOWED_FRAME_BYTES clamps to DEFAULT_MAX_FRAME_BYTES.
    payload = b"a" * 32
    assert try_decode_grpc_frame(bytearray(encode_grpc_frame(payload, max_bytes=0)), max_bytes=0) == payload
    assert (
        try_decode_grpc_frame(
            bytearray(encode_grpc_frame(payload, max_bytes=MAX_ALLOWED_FRAME_BYTES + 10)),
            max_bytes=DEFAULT_MAX_FRAME_BYTES,
        )
        == payload
    )


# ---------------- Hub RBAC & telemetry ----------------


@pytest.mark.asyncio
async def test_hub_rbac_isolation_and_sync_scheduler(stream_env):
    del stream_env
    s_owner = nornelle_stream_hub.register_session(
        user_id="owner", is_superuser=False, transport="ndjson"
    )
    s_viewer = nornelle_stream_hub.register_session(
        user_id="viewer", is_superuser=False, transport="ndjson"
    )
    s_admin = nornelle_stream_hub.register_session(
        user_id="system_admin", is_superuser=True, transport="grpc"
    )
    s_outsider = nornelle_stream_hub.register_session(
        user_id="outsider", is_superuser=False, transport="ndjson"
    )
    s_inactive = nornelle_stream_hub.register_session(
        user_id="inactive", is_superuser=False, transport="ndjson"
    )

    delivered = await nornelle_stream_hub.publish_project_event(
        "proj-a", "finding_created", {"finding_id": "f1", "status": "open"}
    )
    assert delivered == 3
    assert s_owner.queue.qsize() == 1
    assert s_viewer.queue.qsize() == 1
    assert s_admin.queue.qsize() == 1
    assert s_outsider.queue.empty()
    assert s_inactive.queue.empty()

    # Unknown project never delivers to anyone.
    assert await nornelle_stream_hub.publish_project_event("missing-proj", "ping", {}) == 0

    # Sync-or-async helper delivers on active loop.
    publish_nornelle_event_sync_or_async("proj-a", "scan_done", {"status": "completed"})
    await asyncio.sleep(0.05)
    assert s_owner.queue.qsize() == 2
    assert s_outsider.queue.empty()


@pytest.mark.asyncio
async def test_hub_telemetry_snapshot_and_redaction(stream_env):
    del stream_env
    secret_tok = "sk-supersecret1234567890"
    for idx in range(30):
        nornelle_stream_hub.record_verifypack_writeback(
            project_id="proj-a",
            task_id=f"t-{idx}",
            finding_id=f"f-{idx}",
            status=f"verified https://internal.example/hook token={secret_tok} /Users/alice/secret.py",
            promoted_tier="confirmed",
            external_source="nornelle",
        )
    nornelle_stream_hub.record_reverse_slice(project_id="proj-a", latency_ms=10.0, cache_hit=False)
    nornelle_stream_hub.record_reverse_slice(project_id="proj-a", latency_ms=30.0, cache_hit=True)
    nornelle_stream_hub.record_diff_cone(project_id="proj-a", latency_ms=5.0, cache_hit=True)

    snap = nornelle_stream_hub.snapshot_status()
    assert set(snap.keys()) == {
        "active_connections",
        "sessions",
        "frames_in",
        "frames_out",
        "heartbeats_in",
        "heartbeats_out",
        "reverse_slice_count",
        "reverse_slice_avg_ms",
        "reverse_slice_cache_hits",
        "diff_cone_count",
        "verifypack_writebacks",
        "recent_events",
    }
    assert snap["verifypack_writebacks"] == 30
    assert snap["reverse_slice_count"] == 2
    assert snap["reverse_slice_avg_ms"] == 20.0
    assert snap["reverse_slice_cache_hits"] == 1
    assert snap["diff_cone_count"] == 1
    assert len(snap["recent_events"]) == 25

    serialized = json.dumps(snap["recent_events"])
    assert secret_tok not in serialized
    assert "internal.example" not in serialized
    assert "/Users/alice" not in serialized
    for evt in snap["recent_events"]:
        assert set(evt.keys()) == {"event_type", "project_id", "timestamp", "summary"}


# ---------------- ASGI handler validation & framing ----------------


@pytest.mark.asyncio
async def test_asgi_auth_method_and_media_type_errors(stream_env):
    del stream_env
    ndjson_app = NornelleStreamASGIApp("ndjson")
    grpc_app = NornelleStreamASGIApp("grpc")
    valid_token = create_access_token("owner")

    # 405 on GET
    res_405 = await _run_asgi_stream(grpc_app, method="GET")
    start = res_405["sent"][0]
    assert start["status"] == 405
    assert (b"grpc-status", b"12") in start["headers"]

    # 401 missing token
    res_401 = await _run_asgi_stream(grpc_app)
    start = res_401["sent"][0]
    assert start["status"] == 401
    assert (b"grpc-status", b"16") in start["headers"]
    assert json.loads(res_401["sent"][1]["body"]) == {"detail": "无法验证凭据"}

    # 401 bad token_version & unknown user
    for bad_tok in (
        "not-a-jwt",
        create_access_token("owner", token_version=99),
        create_access_token("ghost-user"),
    ):
        res = await _run_asgi_stream(
            ndjson_app,
            headers=[(b"authorization", f"Bearer {bad_tok}".encode())],
        )
        assert res["sent"][0]["status"] == 401
        assert json.loads(res["sent"][1]["body"]) == {"detail": "无法验证凭据"}

    # 403 inactive user
    res_inactive = await _run_asgi_stream(
        ndjson_app,
        headers=[(b"authorization", f"Bearer {create_access_token('inactive')}".encode())],
    )
    assert res_inactive["sent"][0]["status"] == 403

    # 415 unsupported media type
    res_415_ndjson = await _run_asgi_stream(
        ndjson_app,
        headers=[
            (b"authorization", f"Bearer {valid_token}".encode()),
            (b"content-type", b"text/plain"),
        ],
    )
    assert res_415_ndjson["sent"][0]["status"] == 415

    res_415_grpc_missing = await _run_asgi_stream(
        grpc_app,
        headers=[(b"authorization", f"Bearer {valid_token}".encode())],
    )
    assert res_415_grpc_missing["sent"][0]["status"] == 415
    assert (b"grpc-status", b"3") in res_415_grpc_missing["sent"][0]["headers"]

    res_415_grpc_json = await _run_asgi_stream(
        grpc_app,
        headers=[
            (b"authorization", f"Bearer {valid_token}".encode()),
            (b"content-type", b"application/json"),
        ],
    )
    assert res_415_grpc_json["sent"][0]["status"] == 415


@pytest.mark.asyncio
async def test_asgi_ndjson_ready_rpc_rbac_and_errors(stream_env):
    whitebox = stream_env["whitebox"]
    app = NornelleStreamASGIApp("ndjson")
    token = create_access_token("member")

    lines = [
        {"kind": "heartbeat"},
        {
            "id": "rs-1",
            "kind": "reverse_slice_request",
            "project_id": "proj-a",
            "payload": {"method": "POST", "path": "/api/v1/items", "status_code": 403},
        },
        {
            "id": "dc-1",
            "kind": "diff_cone_request",
            "project_id": "proj-a",
            "payload": {"changed_files": ["app/auth.py"]},
        },
        {
            "id": "rs-deny",
            "kind": "reverse_slice_request",
            "project_id": "proj-b",
            "payload": {"method": "GET", "path": "/secret", "status_code": 403},
        },
        {
            "id": "rs-mismatch",
            "kind": "reverse_slice_request",
            "project_id": "proj-a",
            "payload": {"project_id": "proj-b", "path": "/x"},
        },
        {"id": "u-1", "kind": "unknown_kind"},
        {"kind": "heartbeat"},
    ]
    body = b"".join((json.dumps(item) + "\n").encode("utf-8") for item in lines)
    result = await _run_asgi_stream(
        app,
        headers=[
            (b"authorization", f"Bearer {token}".encode()),
            (b"content-type", b"application/x-ndjson"),
        ],
        incoming_events=[{"type": "http.request", "body": body, "more_body": False}],
    )

    assert result["response_before_first_receive"] is True
    start = result["sent"][0]
    assert start["status"] == 200
    assert (b"x-shadowlens-protocol", b"mcp-ndjson-v1") in start["headers"]
    assert result["sent"][-1] == {"type": "http.response.body", "body": b"", "more_body": False}

    msgs = _collect_ndjson_messages(result["sent"])
    assert msgs[0]["kind"] == "event"
    assert msgs[0]["payload"]["event_type"] == "stream_ready"
    assert msgs[0]["payload"]["protocol"] == "mcp-ndjson-v1"
    assert msgs[0]["payload"]["capabilities"] == [
        "heartbeat",
        "reverse_slice",
        "diff_cone",
        "events",
    ]

    by_id = {m["id"]: m for m in msgs if m.get("id")}
    assert by_id["rs-1"]["kind"] == "reverse_slice_response"
    assert by_id["rs-1"]["payload"]["source"] == "shadowlens_stream"
    assert by_id["dc-1"]["kind"] == "diff_cone_response"
    assert by_id["dc-1"]["payload"]["changed_files"] == ["app/auth.py"]
    assert by_id["rs-deny"]["kind"] == "error"
    assert by_id["rs-mismatch"]["kind"] == "error"
    assert "mismatch" in by_id["rs-mismatch"]["error"]
    assert by_id["u-1"]["kind"] == "error"
    assert len([m for m in msgs if m["kind"] == "heartbeat"]) == 2
    assert whitebox["reverse_calls"][0]["source"] == "shadowlens_stream"
    assert nornelle_stream_hub.snapshot_status()["active_connections"] == 0


@pytest.mark.asyncio
async def test_asgi_oversized_and_grpc_compressed_frames_with_trailers(stream_env):
    del stream_env
    token = create_access_token("owner")

    # Oversized NDJSON single line across chunks
    ndjson_app = NornelleStreamASGIApp("ndjson", max_frame_bytes=128)
    res_big = await _run_asgi_stream(
        ndjson_app,
        headers=[
            (b"authorization", f"Bearer {token}".encode()),
            (b"content-type", b"application/x-ndjson"),
        ],
        incoming_events=[
            {"type": "http.request", "body": b'{"kind":"' + b"a" * 80, "more_body": True},
            {"type": "http.request", "body": b"b" * 80 + b'"}\n', "more_body": False},
        ],
    )
    msgs = _collect_ndjson_messages(res_big["sent"])
    assert msgs[-1]["kind"] == "error"
    assert "exceeds" in msgs[-1]["error"]

    # gRPC clean roundtrip with http.response.trailers
    grpc_app = NornelleStreamASGIApp("grpc", max_frame_bytes=2048)
    hb = encode_grpc_frame(json.dumps({"kind": "heartbeat"}).encode("utf-8"))
    res_grpc_ok = await _run_asgi_stream(
        grpc_app,
        headers=[
            (b"authorization", f"Bearer {token}".encode()),
            (b"content-type", b"application/grpc+json"),
        ],
        incoming_events=[{"type": "http.request", "body": hb, "more_body": False}],
        extensions={"http.response.trailers": {}},
    )
    assert res_grpc_ok["sent"][0]["trailers"] is True
    assert res_grpc_ok["sent"][-1] == {
        "type": "http.response.trailers",
        "headers": [(b"grpc-status", b"0")],
        "more_trailers": False,
    }
    grpc_msgs = _collect_grpc_messages(res_grpc_ok["sent"])
    assert grpc_msgs[0]["payload"]["protocol"] == "grpc+json"
    assert grpc_msgs[1]["kind"] == "heartbeat"

    # gRPC compressed flag rejected cleanly with grpc-status=3 trailer
    bad_flag = struct.pack(">BI", 1, 2) + b"{}"
    res_grpc_comp = await _run_asgi_stream(
        grpc_app,
        headers=[
            (b"authorization", f"Bearer {token}".encode()),
            (b"content-type", b"application/grpc+json"),
        ],
        incoming_events=[{"type": "http.request", "body": bad_flag, "more_body": False}],
        extensions={"http.response.trailers": {}},
    )
    comp_msgs = _collect_grpc_messages(res_grpc_comp["sent"])
    assert comp_msgs[-1]["kind"] == "error"
    assert "compressed" in comp_msgs[-1]["error"]
    trailer_event = res_grpc_comp["sent"][-1]
    assert trailer_event["type"] == "http.response.trailers"
    assert (b"grpc-status", b"3") in trailer_event["headers"]


@pytest.mark.asyncio
async def test_asgi_half_close_awaits_in_flight_rpc(stream_env):
    stream_env["whitebox"]["delay_seconds"] = 0.08
    app = NornelleStreamASGIApp("ndjson")
    token = create_access_token("owner")
    req_bytes = (
        json.dumps(
            {
                "id": "slow-1",
                "kind": "reverse_slice_request",
                "project_id": "proj-a",
                "payload": {"method": "GET", "path": "/slow", "status_code": 500},
            }
        )
        + "\n"
    ).encode("utf-8")
    res = await _run_asgi_stream(
        app,
        headers=[
            (b"authorization", f"Bearer {token}".encode()),
            (b"content-type", b"application/x-ndjson"),
        ],
        incoming_events=[{"type": "http.request", "body": req_bytes, "more_body": False}],
    )
    msgs = _collect_ndjson_messages(res["sent"])
    assert any(m.get("id") == "slow-1" and m["kind"] == "reverse_slice_response" for m in msgs)


# ---------------- Real ephemeral uvicorn HTTP/1.1 TCP full-duplex test ----------------


class _ChunkedHTTPStreamClient:
    """Minimal raw HTTP/1.1 chunked full-duplex client over asyncio TCP streams."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer
        self.status_line = ""
        self.headers: dict[str, str] = {}
        self._chunk_buf = bytearray()
        self.eof = False

    @classmethod
    async def open(
        cls, host: str, port: int, path: str, headers: dict[str, str]
    ) -> _ChunkedHTTPStreamClient:
        reader, writer = await asyncio.open_connection(host, port)
        lines = [
            f"POST {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Transfer-Encoding: chunked",
            "Connection: close",
        ]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        await writer.drain()

        client = cls(reader, writer)
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        head_lines = raw_head.decode("latin-1").split("\r\n")
        client.status_line = head_lines[0]
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                client.headers[k.strip().lower()] = v.strip()
        return client

    async def send_chunk(self, data: bytes) -> None:
        self.writer.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
        await self.writer.drain()

    async def close_send(self) -> None:
        self.writer.write(b"0\r\n\r\n")
        await self.writer.drain()

    async def read_next_chunk(self) -> bytes:
        if self.eof:
            return b""
        size_line = await asyncio.wait_for(self.reader.readline(), timeout=5.0)
        if not size_line:
            self.eof = True
            return b""
        size = int(size_line.strip().split(b";", 1)[0], 16)
        if size == 0:
            await asyncio.wait_for(self.reader.readline(), timeout=5.0)
            self.eof = True
            return b""
        data = await asyncio.wait_for(self.reader.readexactly(size), timeout=5.0)
        await asyncio.wait_for(self.reader.readexactly(2), timeout=5.0)
        return data

    async def read_ndjson_message(self) -> dict[str, Any] | None:
        while b"\n" not in self._chunk_buf:
            chunk = await self.read_next_chunk()
            if not chunk:
                return None
            self._chunk_buf.extend(chunk)
        nl = self._chunk_buf.find(b"\n")
        line = bytes(self._chunk_buf[:nl]).strip()
        del self._chunk_buf[: nl + 1]
        return json.loads(line.decode("utf-8"))

    async def read_grpc_message(self) -> dict[str, Any] | None:
        while True:
            frame = try_decode_grpc_frame(self._chunk_buf)
            if frame is not None:
                return json.loads(frame.decode("utf-8"))
            chunk = await self.read_next_chunk()
            if not chunk:
                return None
            self._chunk_buf.extend(chunk)

    async def aclose(self) -> None:
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except OSError:
            pass


@asynccontextmanager
async def _ephemeral_uvicorn_server():
    app = FastAPI()
    app.routes.extend(
        [
            Route(
                "/api/v1/stream",
                endpoint=NornelleStreamASGIApp("ndjson"),
                methods=["POST"],
            ),
            Route(
                "/shadowlens.v1.StreamService/LiveStream",
                endpoint=NornelleStreamASGIApp("grpc"),
                methods=["POST"],
            ),
        ]
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.setblocking(False)
    port = sock.getsockname()[1]

    config = uvicorn.Config(app, log_level="error", http="h11", lifespan="off")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    while not server.started:
        await asyncio.sleep(0.01)
    try:
        yield port
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, timeout=5.0)
        sock.close()


@pytest.mark.asyncio
async def test_real_uvicorn_tcp_full_duplex_ndjson_and_grpc(stream_env):
    del stream_env
    owner_tok = create_access_token("owner")
    outsider_tok = create_access_token("outsider")

    async with _ephemeral_uvicorn_server() as port:
        owner_cli = await _ChunkedHTTPStreamClient.open(
            "127.0.0.1",
            port,
            "/api/v1/stream",
            {
                "Authorization": f"Bearer {owner_tok}",
                "Content-Type": "application/x-ndjson",
            },
        )
        outsider_cli = await _ChunkedHTTPStreamClient.open(
            "127.0.0.1",
            port,
            "/api/v1/stream",
            {
                "Authorization": f"Bearer {outsider_tok}",
                "Content-Type": "application/x-ndjson",
            },
        )
        try:
            # stream_ready MUST arrive over TCP BEFORE client sends any body chunk.
            assert "200" in owner_cli.status_line
            assert owner_cli.headers["content-type"] == "application/x-ndjson"
            assert owner_cli.headers["x-shadowlens-protocol"] == "mcp-ndjson-v1"
            ready_owner = await owner_cli.read_ndjson_message()
            ready_outsider = await outsider_cli.read_ndjson_message()
            assert ready_owner is not None and ready_owner["payload"]["event_type"] == "stream_ready"
            assert ready_outsider is not None and ready_outsider["payload"]["event_type"] == "stream_ready"

            # Heartbeat roundtrip
            await owner_cli.send_chunk(b'{"kind":"heartbeat"}\n')
            hb = await owner_cli.read_ndjson_message()
            assert hb is not None and hb["kind"] == "heartbeat"

            # Reverse-slice & diff-cone RPC correlation
            await owner_cli.send_chunk(
                (
                    json.dumps(
                        {
                            "id": "tcp-rs-1",
                            "kind": "reverse_slice_request",
                            "project_id": "proj-a",
                            "payload": {"method": "GET", "path": "/api/v1/secret", "status_code": 403},
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            rs = await owner_cli.read_ndjson_message()
            assert rs is not None and rs["id"] == "tcp-rs-1"
            assert rs["kind"] == "reverse_slice_response"
            assert rs["payload"]["source"] == "shadowlens_stream"

            await owner_cli.send_chunk(
                (
                    json.dumps(
                        {
                            "id": "tcp-dc-1",
                            "kind": "diff_cone_request",
                            "project_id": "proj-a",
                            "payload": {"changed_files": ["app/main.py"]},
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            dc = await owner_cli.read_ndjson_message()
            assert dc is not None and dc["id"] == "tcp-dc-1"
            assert dc["kind"] == "diff_cone_response"

            # RBAC push isolation across live TCP sockets
            delivered = await nornelle_stream_hub.publish_project_event(
                "proj-a", "verifypack_writeback", {"finding_id": "f-tcp", "status": "verified"}
            )
            assert delivered == 1
            pushed = await owner_cli.read_ndjson_message()
            assert pushed is not None and pushed["kind"] == "event"
            assert pushed["payload"]["event_type"] == "verifypack_writeback"
            assert pushed["payload"]["finding_id"] == "f-tcp"

            # CloseSend half-close -> clean server EOF
            await owner_cli.close_send()
            await outsider_cli.close_send()
            assert await owner_cli.read_ndjson_message() is None
            assert await outsider_cli.read_ndjson_message() is None
        finally:
            await owner_cli.aclose()
            await outsider_cli.aclose()

        # Real TCP gRPC length-prefixed framing roundtrip
        grpc_cli = await _ChunkedHTTPStreamClient.open(
            "127.0.0.1",
            port,
            "/shadowlens.v1.StreamService/LiveStream",
            {
                "Authorization": f"Bearer {owner_tok}",
                "Content-Type": "application/grpc+json",
            },
        )
        try:
            assert "200" in grpc_cli.status_line
            assert grpc_cli.headers["content-type"] == "application/grpc+json"
            g_ready = await grpc_cli.read_grpc_message()
            assert g_ready is not None and g_ready["payload"]["protocol"] == "grpc+json"

            await grpc_cli.send_chunk(
                encode_grpc_frame(json.dumps({"kind": "heartbeat"}).encode("utf-8"))
            )
            g_hb = await grpc_cli.read_grpc_message()
            assert g_hb is not None and g_hb["kind"] == "heartbeat"

            await grpc_cli.close_send()
            assert await grpc_cli.read_grpc_message() is None
        finally:
            await grpc_cli.aclose()

    await asyncio.sleep(0.05)
    assert nornelle_stream_hub.snapshot_status()["active_connections"] == 0


# ---------------- REST bridge endpoints ----------------


@pytest.mark.asyncio
async def test_nornelle_bridge_rest_endpoints(stream_env):
    sessions = stream_env["sessions"]
    whitebox = stream_env["whitebox"]

    async def override_db():
        async with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(nornelle_bridge.router, prefix="/api/v1")
    app.dependency_overrides[get_db] = override_db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        viewer_h = {"Authorization": f"Bearer {create_access_token('viewer')}"}
        member_h = {"Authorization": f"Bearer {create_access_token('member')}"}
        outsider_h = {"Authorization": f"Bearer {create_access_token('outsider')}"}
        admin_h = {"Authorization": f"Bearer {create_access_token('system_admin')}"}

        # Reverse slice
        r_ok = await client.post(
            "/api/v1/projects/proj-a/reverse-slice",
            headers=viewer_h,
            json={"method": "POST", "path": "/api/v1/pay", "status_code": 403},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["source"] == "shadowlens_rest"
        assert whitebox["reverse_calls"][-1]["source"] == "shadowlens_rest"

        assert (
            await client.post(
                "/api/v1/projects/proj-a/reverse-slice",
                headers=outsider_h,
                json={"method": "GET", "path": "/"},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/projects/proj-a/reverse-slice",
                headers=viewer_h,
                json={"project_id": "proj-b", "method": "GET", "path": "/"},
            )
        ).status_code == 400
        assert (
            await client.post(
                "/api/v1/projects/proj-a/reverse-slice",
                headers=viewer_h,
                json={"max_depth": 99},
            )
        ).status_code == 422

        # Diff cone
        dc_ok = await client.post(
            "/api/v1/projects/proj-a/diff-cone",
            headers=viewer_h,
            json={"changed_files": ["app/api.py"]},
        )
        assert dc_ok.status_code == 200
        assert dc_ok.json()["changed_files"] == ["app/api.py"]
        assert (
            await client.post(
                "/api/v1/projects/proj-a/diff-cone",
                headers=outsider_h,
                json={"changed_files": ["app/api.py"]},
            )
        ).status_code == 403

        # Call graph
        cg_ok = await client.get(
            "/api/v1/projects/proj-a/call-graph?branch=main&max_symbols=100&max_edges=200",
            headers=viewer_h,
        )
        assert cg_ok.status_code == 200
        assert whitebox["call_graph_calls"][-1] == {
            "project_id": "proj-a",
            "branch": "main",
            "max_symbols": 100,
            "max_edges": 200,
        }
        assert (
            await client.get("/api/v1/projects/proj-a/call-graph", headers=outsider_h)
        ).status_code == 403
        assert (
            await client.get(
                "/api/v1/projects/proj-a/call-graph?max_symbols=99999", headers=viewer_h
            )
        ).status_code == 422

        # Status
        assert (await client.get("/api/v1/integrations/nornelle/status")).status_code == 401
        st = await client.get("/api/v1/integrations/nornelle/status", headers=viewer_h)
        assert st.status_code == 200
        body = st.json()
        assert set(body.keys()) == {
            "protocol_version",
            "endpoints",
            "capabilities",
            "stream",
            "cache",
        }
        assert body["protocol_version"] == "v7.0"
        assert set(body["endpoints"].keys()) == {
            "stream_ndjson",
            "stream_grpc",
            "mcp_http",
            "reverse_slice",
            "diff_cone",
            "call_graph",
        }
        assert body["stream"]["reverse_slice_count"] == 1
        assert body["stream"]["diff_cone_count"] == 1

        # Cache clear RBAC
        assert (
            await client.post("/api/v1/integrations/nornelle/cache/clear", headers=member_h)
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/integrations/nornelle/cache/clear",
                headers=member_h,
                json={"project_id": "   "},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/integrations/nornelle/cache/clear",
                headers=viewer_h,
                json={"project_id": "proj-a"},
            )
        ).status_code == 403
        clear_proj = await client.post(
            "/api/v1/integrations/nornelle/cache/clear",
            headers=member_h,
            json={"project_id": "proj-a"},
        )
        assert clear_proj.status_code == 200
        assert clear_proj.json()["cleared"] == 3
        assert whitebox["cleared"][-1] == "proj-a"

        whitebox["cache_entries"] = 5
        clear_all = await client.post(
            "/api/v1/integrations/nornelle/cache/clear", headers=admin_h
        )
        assert clear_all.status_code == 200
        assert clear_all.json()["cleared"] == 5
        assert whitebox["cleared"][-1] is None

        # Self-check
        sc = await client.post("/api/v1/integrations/nornelle/self-check", headers=viewer_h)
        assert sc.status_code == 200
        sc_body = sc.json()
        assert sc_body["ok"] is True
        assert {c["name"] for c in sc_body["checks"]} == {
            "stream_handlers",
            "mcp_tools",
            "route_matrix",
            "call_chain_engine",
            "whitebox_cache",
        }
        assert all(c["status"] == "pass" for c in sc_body["checks"])
