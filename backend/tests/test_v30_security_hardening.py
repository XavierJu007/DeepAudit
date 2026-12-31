"""Tests for v30.0 CORS allowlist, pure ASGI security headers, and archive root preservation."""

from __future__ import annotations

import asyncio
import io
import json
import socket
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import uvicorn
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from starlette.middleware.base import BaseHTTPMiddleware

from app.api import deps
from app.core.config import Settings
from app.core.security import create_access_token
from app.core.security_headers import SecurityHeadersMiddleware
from app.db.base import Base
from app.main import app as main_app
from app.mcp import tools as mcp_tools
from app.models.project import Project
from app.models.user import User
from app.services import nornelle_stream_hub as hub_mod
from app.services import nornelle_whitebox as wb
from app.services.nornelle_stream_hub import (
    encode_grpc_frame,
    nornelle_stream_hub,
    try_decode_grpc_frame,
)

EXPECTED_SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}


def test_cors_origins_list_strips_dedupes_and_drops_wildcard(monkeypatch: pytest.MonkeyPatch):
    default_settings = Settings(SECRET_KEY="x" * 32)
    assert default_settings.cors_origins_list() == [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    custom = Settings(
        SECRET_KEY="x" * 32,
        CORS_ALLOW_ORIGINS=(
            " * , http://127.0.0.1:5173 , , https://app.example.org , "
            "http://127.0.0.1:5173 , * , https://admin.example.org "
        ),
    )
    assert custom.cors_origins_list() == [
        "http://127.0.0.1:5173",
        "https://app.example.org",
        "https://admin.example.org",
    ]

    monkeypatch.setenv(
        "CORS_ALLOW_ORIGINS",
        "*, https://env.example.org, https://env.example.org, http://localhost:4173",
    )
    from_env = Settings(SECRET_KEY="x" * 32)
    assert from_env.cors_origins_list() == [
        "https://env.example.org",
        "http://localhost:4173",
    ]

    wildcard_only = Settings(SECRET_KEY="x" * 32, CORS_ALLOW_ORIGINS="*, , *")
    assert wildcard_only.cors_origins_list() == []


@pytest.mark.asyncio
async def test_security_headers_middleware_pure_asgi_and_no_override():
    assert not issubclass(SecurityHeadersMiddleware, BaseHTTPMiddleware)

    captured: list[dict] = []

    async def inner_app(scope, receive, send):
        if scope["type"] == "lifespan":
            await send({"type": "lifespan.startup.complete"})
            return
        if scope["path"] == "/preset":
            headers = [
                (b"X-Frame-Options", b"SAMEORIGIN"),
                (b"x-content-type-options", b"custom-nosniff"),
            ]
        else:
            headers = []
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    wrapped = SecurityHeadersMiddleware(inner_app)

    async def noop_receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def capture_send(message):
        captured.append(message)

    # Non-HTTP scope passes through untouched.
    await wrapped({"type": "lifespan"}, noop_receive, capture_send)
    assert captured == [{"type": "lifespan.startup.complete"}]

    # Default HTTP response receives all 4 baseline headers.
    captured.clear()
    await wrapped({"type": "http", "path": "/plain"}, noop_receive, capture_send)
    start = next(m for m in captured if m["type"] == "http.response.start")
    headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in start["headers"]}
    for key, val in EXPECTED_SECURITY_HEADERS.items():
        assert headers[key] == val

    # Pre-existing headers (regardless of case) are preserved and not duplicated.
    captured.clear()
    await wrapped({"type": "http", "path": "/preset"}, noop_receive, capture_send)
    start = next(m for m in captured if m["type"] == "http.response.start")
    lower_names = [k.decode("latin-1").lower() for k, _ in start["headers"]]
    assert lower_names.count("x-frame-options") == 1
    assert lower_names.count("x-content-type-options") == 1
    preset_headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in start["headers"]}
    assert preset_headers["x-frame-options"] == "SAMEORIGIN"
    assert preset_headers["x-content-type-options"] == "custom-nosniff"
    assert preset_headers["referrer-policy"] == EXPECTED_SECURITY_HEADERS["referrer-policy"]
    assert preset_headers["permissions-policy"] == EXPECTED_SECURITY_HEADERS["permissions-policy"]


@pytest.mark.asyncio
async def test_cors_allowlist_and_security_headers_on_main_app():
    allowed_origin = "http://127.0.0.1:5173"
    evil_origin = "https://evil.example"

    transport = httpx.ASGITransport(app=main_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Allowed origin GET
        res_ok = await client.get("/health", headers={"Origin": allowed_origin})
        assert res_ok.status_code == 200
        assert res_ok.headers.get("access-control-allow-origin") == allowed_origin
        assert res_ok.headers.get("access-control-allow-credentials") == "true"
        for key, val in EXPECTED_SECURITY_HEADERS.items():
            assert res_ok.headers.get(key) == val

        # Allowed origin OPTIONS preflight
        preflight_ok = await client.options(
            "/health",
            headers={
                "Origin": allowed_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization,Content-Type",
            },
        )
        assert preflight_ok.status_code == 200
        assert preflight_ok.headers.get("access-control-allow-origin") == allowed_origin
        assert preflight_ok.headers.get("access-control-allow-credentials") == "true"
        for key, val in EXPECTED_SECURITY_HEADERS.items():
            assert preflight_ok.headers.get(key) == val

        # Evil origin GET (Starlette omits Access-Control-Allow-Origin for disallowed origins)
        res_evil = await client.get("/health", headers={"Origin": evil_origin})
        assert res_evil.status_code == 200
        assert res_evil.headers.get("access-control-allow-origin") is None
        for key, val in EXPECTED_SECURITY_HEADERS.items():
            assert res_evil.headers.get(key) == val

        # Evil origin OPTIONS preflight
        preflight_evil = await client.options(
            "/health",
            headers={
                "Origin": evil_origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert preflight_evil.status_code == 400
        assert preflight_evil.headers.get("access-control-allow-origin") is None
        for key, val in EXPECTED_SECURITY_HEADERS.items():
            assert preflight_evil.headers.get(key) == val


class _ChunkedStreamClient:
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
    ) -> _ChunkedStreamClient:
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

    async def read_ndjson_message(self) -> dict | None:
        while b"\n" not in self._chunk_buf:
            chunk = await self.read_next_chunk()
            if not chunk:
                return None
            self._chunk_buf.extend(chunk)
        nl = self._chunk_buf.find(b"\n")
        line = bytes(self._chunk_buf[:nl]).strip()
        del self._chunk_buf[: nl + 1]
        return json.loads(line.decode("utf-8"))

    async def read_grpc_message(self) -> dict | None:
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
async def _ephemeral_main_app_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    sock.setblocking(False)
    port = sock.getsockname()[1]

    config = uvicorn.Config(main_app, log_level="error", http="h11", lifespan="off")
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
async def test_main_app_full_duplex_stream_with_security_headers(
    mock_settings, monkeypatch: pytest.MonkeyPatch
):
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
            db.add(
                User(
                    id="owner",
                    email="owner@example.org",
                    hashed_password="x",
                    role="member",
                    is_superuser=False,
                    is_active=True,
                )
            )
            db.add(Project(id="proj-a", name="Project A", owner_id="owner", source_type="zip"))
            await db.commit()

        token = create_access_token("owner")
        async with _ephemeral_main_app_server() as port:
            ndjson_cli = await _ChunkedStreamClient.open(
                "127.0.0.1",
                port,
                "/api/v1/stream",
                {
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/x-ndjson",
                },
            )
            grpc_cli = await _ChunkedStreamClient.open(
                "127.0.0.1",
                port,
                "/shadowlens.v1.StreamService/LiveStream",
                {
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/grpc",
                },
            )
            try:
                assert "200" in ndjson_cli.status_line
                assert "200" in grpc_cli.status_line
                for key, val in EXPECTED_SECURITY_HEADERS.items():
                    assert ndjson_cli.headers.get(key) == val
                    assert grpc_cli.headers.get(key) == val

                # stream_ready MUST arrive over TCP BEFORE the client sends any request body.
                ndjson_ready = await ndjson_cli.read_ndjson_message()
                grpc_ready = await grpc_cli.read_grpc_message()
                assert ndjson_ready is not None
                assert ndjson_ready["payload"]["event_type"] == "stream_ready"
                assert grpc_ready is not None
                assert grpc_ready["payload"]["event_type"] == "stream_ready"

                await ndjson_cli.send_chunk(b'{"kind":"heartbeat"}\n')
                hb = await ndjson_cli.read_ndjson_message()
                assert hb is not None and hb["kind"] == "heartbeat"

                await grpc_cli.send_chunk(encode_grpc_frame(b'{"kind":"heartbeat"}'))
                grpc_hb = await grpc_cli.read_grpc_message()
                assert grpc_hb is not None and grpc_hb["kind"] == "heartbeat"

                await ndjson_cli.close_send()
                await grpc_cli.close_send()
            finally:
                await ndjson_cli.aclose()
                await grpc_cli.aclose()
    finally:
        nornelle_stream_hub.reset_for_tests()
        await engine.dispose()


@pytest.mark.parametrize("root_name", sorted(wb._PRESERVED_SOURCE_ROOTS))
def test_unwrap_single_root_preserves_source_roots(tmp_path: Path, root_name: str):
    base = tmp_path / f"case-{root_name}"
    (base / root_name / "nested").mkdir(parents=True)
    (base / root_name / "nested" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (base / "__MACOSX").mkdir()
    (base / ".DS_Store").write_bytes(b"")

    assert wb._unwrap_single_root(str(base)) == base
    assert mcp_tools._unwrap_single_root(base) == base


def test_unwrap_single_root_case_insensitive_and_github_archive(tmp_path: Path):
    upper_src = tmp_path / "upper"
    (upper_src / "SRC").mkdir(parents=True)
    (upper_src / "SRC" / "main.py").write_text("pass\n", encoding="utf-8")
    assert wb._unwrap_single_root(str(upper_src)) == upper_src
    assert mcp_tools._unwrap_single_root(upper_src) == upper_src

    gh_wrap = tmp_path / "gh"
    (gh_wrap / "myrepo-main" / "app").mkdir(parents=True)
    (gh_wrap / "myrepo-main" / "app" / "main.py").write_text("pass\n", encoding="utf-8")
    (gh_wrap / "__MACOSX").mkdir()
    assert wb._unwrap_single_root(str(gh_wrap)) == gh_wrap / "myrepo-main"
    assert mcp_tools._unwrap_single_root(gh_wrap) == gh_wrap / "myrepo-main"


def test_mcp_extract_archive_file_preserves_app_and_unwraps_repo(tmp_path: Path):
    app_zip = io.BytesIO()
    with zipfile.ZipFile(app_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app/services/orders.py", "def list_orders():\n    return []\n")
    app_zip.seek(0)
    app_dest = tmp_path / "extract-app"
    app_dest.mkdir()
    app_root = mcp_tools._extract_archive_file(app_zip, str(app_dest))
    assert app_root == app_dest
    assert (app_root / "app" / "services" / "orders.py").is_file()

    repo_zip = io.BytesIO()
    with zipfile.ZipFile(repo_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("myrepo-main/app/services/orders.py", "def list_orders():\n    return []\n")
    repo_zip.seek(0)
    repo_dest = tmp_path / "extract-repo"
    repo_dest.mkdir()
    repo_root = mcp_tools._extract_archive_file(repo_zip, str(repo_dest))
    assert repo_root == repo_dest / "myrepo-main"
    assert (repo_root / "app" / "services" / "orders.py").is_file()


@pytest.mark.asyncio
async def test_whitebox_diff_cone_matches_app_only_zip():
    wb.clear_whitebox_cache()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "app/services/orders.py",
            (
                "def query_orders(cursor, oid):\n"
                '    return cursor.execute(f"SELECT * FROM orders WHERE id={oid}")\n\n'
                "def get_orders(cursor, oid):\n"
                "    return query_orders(cursor, oid)\n"
            ),
        )
    zip_bytes = buf.getvalue()

    @asynccontextmanager
    async def fake_open_zip(_pid: str, _owner_id: str):
        yield io.BytesIO(zip_bytes)

    project = SimpleNamespace(
        id="app-only-proj",
        owner_id="u-1",
        source_type="zip",
        repository_url=None,
        repository_type=None,
        default_branch=None,
    )
    user = SimpleNamespace(id="u-1", role="user", is_superuser=False)
    db = AsyncMock()
    res = MagicMock()
    res.scalar_one_or_none.return_value = None
    db.execute.return_value = res

    diff = """diff --git a/app/services/orders.py b/app/services/orders.py
--- a/app/services/orders.py
+++ b/app/services/orders.py
@@ -1,2 +1,3 @@
 def query_orders(cursor, oid):
+    # touched
     return cursor.execute(f"SELECT * FROM orders WHERE id={oid}")
"""
    try:
        with patch.object(wb, "open_project_zip", fake_open_zip):
            cone = await wb.compute_project_diff_cone(db, project, user, {"unified_diff": diff})
        assert cone["changed_files"] == ["app/services/orders.py"]
        assert any("query_orders" in sym for sym in cone["direct_symbols"])
    finally:
        wb.clear_whitebox_cache("app-only-proj")
