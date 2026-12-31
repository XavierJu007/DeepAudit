"""Wave 2 security & audit regression tests (H2, H3, H5, L8, M6-M11, L6, L7, L9, L10)."""

from __future__ import annotations

import io
import json
import os
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks, projects
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import AgentCheckpoint, AgentFinding, AgentTask, AgentTaskStatus
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services import code_stats, zip_storage
from app.services.audit_engine.blind_reproducer import ExternalStagingHttpTransport
from app.services.audit_engine.live_authz_prober import (
    MultiRoleSessionJar,
    probe_live_authz_matrix,
)
from app.services.audit_engine.patch_auto_verifier import (
    PATCH_APPLY_ERROR,
    PATCH_VERIFIED,
    _resolve_unified_fix_diff,
    verify_single_finding_patch,
)
from app.services.code_stats import (
    compute_code_stats,
    compute_code_stats_from_zip,
    get_cached_project_code_stats,
)
from app.utils.redaction import redact_log_value, redact_secrets


class _RecordingHandler(BaseHTTPRequestHandler):
    seen_hosts: list[str] = []

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        self.__class__.seen_hosts.append(self.headers.get("Host", ""))
        body = b'{"ok":true,"echo":"pinned"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.asyncio
async def test_h2_external_staging_pins_resolved_ip_and_preserves_host_and_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _RecordingHandler.seen_hosts = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        resolve_calls = 0

        def _single_resolve_per_req(host: str, req_port: int, **_kw):
            nonlocal resolve_calls
            assert host == "pin.staging.test"
            resolve_calls += 1
            return [(2, 1, 6, "", ("127.0.0.1", req_port))]

        # Ensure httpx never performs a second OS DNS lookup for pin.staging.test.
        def _forbid_socket_dns(*_args, **_kwargs):
            raise AssertionError("httpx must connect to the pinned IP, not re-resolve DNS")

        monkeypatch.setattr(
            "app.services.audit_engine.blind_reproducer.socket.getaddrinfo", _forbid_socket_dns
        )

        async with ExternalStagingHttpTransport(
            f"http://pin.staging.test:{port}",
            allow_private_staging=True,
            resolver=_single_resolve_per_req,
        ) as tr:
            # 1 init validation + 1 per-request resolution (never 2 inside probe_http).
            assert resolve_calls == 1
            resp = await tr.probe_http("GET", "/hello")
            assert resolve_calls == 2
            assert resp["status_code"] == 200
            assert _RecordingHandler.seen_hosts == [f"pin.staging.test:{port}"]

        # Rebinding from public IP to metadata IP on request is blocked before connect.
        seq = [
            [(2, 1, 6, "", ("93.184.216.34", 80))],
            [(2, 1, 6, "", ("169.254.169.254", 80))],
        ]

        def _rebind_resolver(_host: str, _port: int, **_kw):
            return seq.pop(0)

        async with ExternalStagingHttpTransport(
            "http://rebind.staging.test",
            allow_private_staging=False,
            resolver=_rebind_resolver,
        ) as tr_rebind:
            blocked = await tr_rebind.probe_http("GET", "/")
            assert blocked["status_code"] == 0
            assert "metadata" in (blocked["error"] or "").lower()

        # Verify HTTPS pins IP URL, keeps Host header, and passes sni_hostname extension.
        captured: dict[str, object] = {}

        def _fake_stream(self, method: str, url: str, **kwargs):
            captured["method"] = method
            captured["url"] = url
            captured["headers"] = dict(kwargs.get("headers") or {})
            captured["extensions"] = dict(kwargs.get("extensions") or {})

            class _FakeResp:
                status_code = 200
                headers = httpx.Headers({"content-type": "application/json"})

                async def aiter_bytes(self):
                    yield b'{"tls":"ok"}'

            class _CM:
                async def __aenter__(self):
                    return _FakeResp()

                async def __aexit__(self, *_exc):
                    return None

            return _CM()

        monkeypatch.setattr(httpx.AsyncClient, "stream", _fake_stream)
        async with ExternalStagingHttpTransport(
            "https://tls.staging.test",
            allow_private_staging=False,
            resolver=lambda _h, p, **_kw: [(2, 1, 6, "", ("93.184.216.34", p))],
        ) as tr_tls:
            res_tls = await tr_tls.probe_http("GET", "/health")
            assert res_tls["status_code"] == 200
            assert captured["url"] == "https://93.184.216.34/health"
            assert captured["headers"]["Host"] == "tls.staging.test"
            assert captured["extensions"] == {"sni_hostname": "tls.staging.test"}
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.asyncio
async def test_h3_m7_m9_agent_tasks_private_staging_gate_redaction_and_checkpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", raising=False)
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    admin = User(
        id="u-admin", email="admin@x.test", hashed_password="x", role="admin", is_active=True
    )
    member = User(
        id="u-mem", email="mem@x.test", hashed_password="x", role="member", is_active=True
    )
    project = Project(id="p-sec", name="SecProj", source_type="zip", owner_id=member.id)
    chain_entry = {
        "chain_id": "c-1",
        "steps": [{"finding_id": "f-1", "method": "GET", "path": "/a"}],
    }
    task = AgentTask(
        id="t-sec",
        project_id=project.id,
        created_by=member.id,
        status=AgentTaskStatus.COMPLETED,
        agent_config={
            "live_verification": {
                "mode": "external_staging",
                "staging_url": "http://127.0.0.1:9999",
                "allow_private_staging": True,
            }
        },
        attack_surface_summary={"composed_attack_chains": [chain_entry]},
    )
    finding = AgentFinding(
        id="f-1",
        task_id=task.id,
        vulnerability_type="sqli",
        severity="high",
        title="Test SQLi",
    )
    ckpt = AgentCheckpoint(
        id="ck-1",
        task_id=task.id,
        agent_id="hunter-1",
        agent_name="Hunter",
        agent_type="hunter",
        status="saved",
        state_data=json.dumps(
            {
                "header": "Cookie: sid=SECRET_ONE; csrftoken=SECRET_TWO",
                "api_key": "sk-secret-value-123456",
                "note": "ok",
            }
        ),
        checkpoint_metadata={"authorization": "Bearer eyJ.secret.token", "count": 3},
    )
    async with session_factory() as db:
        db.add_all([admin, member, project, task, finding, ckpt])
        await db.commit()

    current = {"user": member}
    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")

    async def _db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[deps.get_current_user] = lambda: current["user"]
    monkeypatch.setattr(agent_tasks, "async_session_factory", session_factory)

    async def _noop_exec(_tid: str) -> None:
        return None

    monkeypatch.setattr(agent_tasks, "_execute_agent_task", _noop_exec)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        # H3: Non-admin blocked from allow_private_staging=True across all 3 endpoints.
        r_create = await client.post(
            "/api/v1/agent-tasks/",
            json={
                "project_id": project.id,
                "live_verification": {
                    "mode": "external_staging",
                    "staging_url": "http://127.0.0.1:8080",
                    "allow_private_staging": True,
                },
            },
        )
        assert r_create.status_code == 403

        r_blind = await client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/blind-reproduce",
            json={
                "mode": "external_staging",
                "staging_url": "http://127.0.0.1:8080",
                "allow_private_staging": True,
            },
        )
        assert r_blind.status_code == 403

        # Inherited stored allow_private_staging=True is also gated for non-admin.
        r_blind_inherited = await client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/blind-reproduce",
            json={},
        )
        assert r_blind_inherited.status_code == 403

        r_chain = await client.post(
            f"/api/v1/agent-tasks/{task.id}/chains/c-1/verify-live",
            json={
                "mode": "external_staging",
                "staging_url": "http://127.0.0.1:8080",
                "allow_private_staging": True,
            },
        )
        assert r_chain.status_code == 403

        # Admin is allowed to create task with allow_private_staging=True.
        current["user"] = admin
        r_admin_create = await client.post(
            "/api/v1/agent-tasks/",
            json={
                "project_id": project.id,
                "live_verification": {
                    "mode": "external_staging",
                    "staging_url": "http://127.0.0.1:8080",
                    "allow_private_staging": True,
                },
            },
        )
        assert r_admin_create.status_code == 200

        # Env var SHADOWLENS_ALLOW_PRIVATE_STAGING=1 enables non-admin callers.
        current["user"] = member
        monkeypatch.setenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", "1")
        r_env_create = await client.post(
            "/api/v1/agent-tasks/",
            json={
                "project_id": project.id,
                "live_verification": {
                    "mode": "external_staging",
                    "staging_url": "http://127.0.0.1:8080",
                    "allow_private_staging": True,
                },
            },
        )
        assert r_env_create.status_code == 200
        monkeypatch.delenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", raising=False)

        # M7: localize_agent_findings hides raw exception secrets.
        def _boom_llm(**_kw):
            raise RuntimeError("upstream failed Authorization: Bearer TOP_SECRET_JWT_XYZ")

        monkeypatch.setattr(agent_tasks, "LLMService", _boom_llm)
        r_loc = await client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/localize",
            json={"locale": "zh-CN"},
        )
        assert r_loc.status_code == 400
        assert "TOP_SECRET_JWT_XYZ" not in r_loc.text
        assert "Bearer" not in r_loc.text

        # M9: get_agent_checkpoint redacts state_data and metadata on API egress only.
        r_ck = await client.get(f"/api/v1/agent-tasks/{task.id}/checkpoints/{ckpt.id}")
        assert r_ck.status_code == 200
        ck_body = r_ck.text
        assert "SECRET_ONE" not in ck_body
        assert "SECRET_TWO" not in ck_body
        assert "sk-secret-value-123456" not in ck_body
        assert "eyJ.secret.token" not in ck_body
        assert r_ck.json()["state_data"]["note"] == "ok"
        assert r_ck.json()["metadata"]["count"] == 3

        # DB row remains untouched for resume.
        async with session_factory() as db:
            raw_ck = await db.get(AgentCheckpoint, ckpt.id)
            assert raw_ck is not None
            assert "SECRET_ONE" in raw_ck.state_data

    await engine.dispose()


@pytest.mark.asyncio
async def test_h5_l8_m6_projects_upload_limits_none_filename_and_error_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(projects, "MAX_ARCHIVE_BYTES", 64)
    monkeypatch.setattr("app.core.config.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips"))

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(
            Base.metadata.create_all,
            tables=[
                User.__table__,
                UserConfig.__table__,
                Project.__table__,
                ProjectMember.__table__,
            ],
        )
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    owner = User(id="p-owner", email="o@x.test", hashed_password="x", is_active=True)
    zip_proj = Project(id="zp-1", name="ZipP", source_type="zip", owner_id=owner.id)
    repo_proj = Project(
        id="rp-1",
        name="RepoP",
        source_type="repository",
        repository_type="github",
        repository_url="https://github.com/org/repo",
        owner_id=owner.id,
    )
    async with session_factory() as db:
        db.add_all([owner, zip_proj, repo_proj])
        await db.commit()

    app = FastAPI()
    app.include_router(projects.router, prefix="/api/v1/projects")

    async def _db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[deps.get_current_user] = lambda: owner

    async def _fail_with_secret(*_a, **_kw):
        raise RuntimeError("git failed with Authorization: Bearer SUPER_REPO_TOKEN_999")

    monkeypatch.setattr(projects, "get_github_files", _fail_with_secret)
    monkeypatch.setattr(projects, "get_github_branches", _fail_with_secret)
    monkeypatch.setattr(projects, "validate_git_url", lambda *_a, **_kw: True)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # M6: get_project_files & get_project_branches do not leak raw exception/token strings.
            rf = await client.get(f"/api/v1/projects/{repo_proj.id}/files")
            assert rf.status_code == 500
            assert "SUPER_REPO_TOKEN_999" not in rf.text

            rb = await client.get(f"/api/v1/projects/{repo_proj.id}/branches")
            assert rb.status_code == 200
            assert "SUPER_REPO_TOKEN_999" not in rb.text
            assert rb.json()["branches"] == ["main"]

            # H5: Early Content-Length rejection before touching disk.
            r_cl = await client.post(
                f"/api/v1/projects/{zip_proj.id}/zip",
                headers={"content-length": "999999"},
                files={"file": ("small.zip", b"PK", "application/zip")},
            )
            assert r_cl.status_code == 400

        # H5: Streaming chunk overflow aborts & leaves no temp zip file behind.
        class _ChunkedUpload:
            def __init__(self, filename: str | None, chunks: list[bytes]) -> None:
                self.filename = filename
                self._chunks = list(chunks)
                self.read_calls = 0

            async def read(self, _size: int = -1) -> bytes:
                self.read_calls += 1
                return self._chunks.pop(0) if self._chunks else b""

        created_temps: list[str] = []
        real_uuid4 = uuid4

        def _track_uuid():
            u = real_uuid4()
            created_temps.append(f"/tmp/{u}.zip")
            return u

        monkeypatch.setattr(projects.uuid, "uuid4", _track_uuid)
        oversized = _ChunkedUpload("big.zip", [b"a" * 40, b"b" * 40, b"c" * 40])
        async with session_factory() as db:
            with pytest.raises(Exception) as exc_info:
                await projects.upload_project_zip(zip_proj.id, oversized, db, owner, None)
            assert getattr(exc_info.value, "status_code", None) == 400
        assert oversized.read_calls == 2  # stopped before reading 3rd chunk
        assert all(not os.path.exists(p) for p in created_temps)

        # H5: Early Content-Length check directly on endpoint rejects before calling file.read().
        class _FakeRequest:
            headers = {"content-length": "999999"}

        never_read = _ChunkedUpload("big.zip", [b"PK"])
        async with session_factory() as db:
            with pytest.raises(Exception) as exc_cl:
                await projects.upload_project_zip(
                    zip_proj.id, never_read, db, owner, _FakeRequest()
                )
            assert getattr(exc_cl.value, "status_code", None) == 400
        assert never_read.read_calls == 0

        # L8: filename=None returns HTTP 400 instead of AttributeError.
        async with session_factory() as db:
            with pytest.raises(Exception) as exc_none:
                await projects.upload_project_zip(
                    zip_proj.id, _ChunkedUpload(None, [b"PK"]), db, owner, None
                )
            assert getattr(exc_none.value, "status_code", None) == 400

        # Sanity check: valid small zip still uploads via streaming path.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.py", "x=1\n")
        monkeypatch.setattr(projects, "MAX_ARCHIVE_BYTES", 1024 * 1024)
        saved_meta = SimpleNamespace(called=False)
        monkeypatch.setattr(zip_storage, "save_project_zip", projects.save_project_zip)
        async with session_factory() as db:
            res = await projects.upload_project_zip(
                zip_proj.id, _ChunkedUpload("ok.zip", [buf.getvalue()]), db, owner, None
            )
            assert res["original_filename"] == "ok.zip"
            saved_meta.called = True
        assert saved_meta.called
    finally:
        await engine.dispose()


def test_m8_redaction_multi_cookie_and_non_str_dict_keys() -> None:
    redacted_cookie = redact_secrets("Cookie: sid=SUPER_SECRET_1; csrftoken=SUPER_SECRET_2")
    assert "SUPER_SECRET_1" not in redacted_cookie
    assert "SUPER_SECRET_2" not in redacted_cookie
    assert "[REDACTED]" in redacted_cookie

    redacted_set = redact_secrets(
        "Set-Cookie: session=SEC_A; other=SEC_B; Path=/; HttpOnly; SameSite=Lax"
    )
    assert "SEC_A" not in redacted_set
    assert "SEC_B" not in redacted_set
    assert "Path=/" in redacted_set
    assert "HttpOnly" in redacted_set
    assert "SameSite=Lax" in redacted_set

    # Quoted cookie containing semicolon must not leak trailing value.
    redacted_quoted = redact_secrets('Cookie: a="foo;bar"; b=SECRET_TAIL')
    assert "bar" not in redacted_quoted
    assert "SECRET_TAIL" not in redacted_quoted

    # Non-string dict keys must not raise TypeError.
    result = redact_log_value({1: "Cookie: x=1; y=2", "authorization": "Bearer tok_123456"})
    assert 1 in result
    assert "1" not in result[1]
    assert "2" not in result[1]
    assert result["authorization"] == "[REDACTED]"


def test_m10_l6_l7_code_stats_truncation_stream_cache_and_case_sensitivity(tmp_path: Path) -> None:
    with code_stats._CACHE_LOCK:
        code_stats._CACHE.clear()
        code_stats._LATEST_KEY_BY_PROJECT.clear()

    # M10: directory stats expose truncated & skipped_files.
    (tmp_path / "a.py").write_text("x=1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("x=2\n", encoding="utf-8")
    (tmp_path / "big.py").write_text("z\n" * 100, encoding="utf-8")
    d_stats = compute_code_stats(tmp_path, max_files=1, max_file_bytes=20)
    assert d_stats["total_files"] == 1
    assert d_stats["truncated"] is True
    assert d_stats["skipped_files"] == 2

    # L7: exact POSIX path dedup keeps src/Foo.py and src/foo.py distinct.
    case_buf = io.BytesIO()
    with zipfile.ZipFile(case_buf, "w") as zf:
        zf.writestr("src/Foo.py", "a = 1\n")
        zf.writestr("src/foo.py", "b = 2\nc = 3\n")
    case_stats = compute_code_stats_from_zip(io.BytesIO(case_buf.getvalue()))
    assert case_stats["total_files"] == 2
    assert case_stats["total_lines"] == 3
    assert case_stats["truncated"] is False
    assert case_stats["skipped_files"] == 0

    # M10 on ZIP: max_files & max_file_bytes report truncated + skipped_files.
    trunc_zip = io.BytesIO()
    with zipfile.ZipFile(trunc_zip, "w") as zf:
        zf.writestr("1.py", "a=1\n")
        zf.writestr("2.py", "b=2\n")
        zf.writestr("3.py", "c" * 200)
    z_stats = compute_code_stats_from_zip(
        io.BytesIO(trunc_zip.getvalue()), max_files=1, max_file_bytes=50
    )
    assert z_stats["total_files"] == 1
    assert z_stats["truncated"] is True
    assert z_stats["skipped_files"] == 2

    # L6: equal-size BytesIO streams sharing cache_key never collide.
    z1 = io.BytesIO()
    with zipfile.ZipFile(z1, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("a.py", "1\n2\n3\n")
    z2 = io.BytesIO()
    with zipfile.ZipFile(z2, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("a.py", "12345\n")
    assert len(z1.getvalue()) == len(z2.getvalue())

    s1 = compute_code_stats_from_zip(io.BytesIO(z1.getvalue()), cache_key="same-key")
    s2 = compute_code_stats_from_zip(io.BytesIO(z2.getvalue()), cache_key="same-key")
    assert s1["total_lines"] == 3
    assert s2["total_lines"] == 1
    assert get_cached_project_code_stats("same-key") is None


def test_m11_patch_auto_verifier_falls_back_from_non_diff_fix_diff(tmp_path: Path) -> None:
    (tmp_path / "svc.py").write_text("def allow():\n    return True\n", encoding="utf-8")
    valid_diff = "--- a/svc.py\n+++ b/svc.py\n@@ -1,2 +1,2 @@\n def allow():\n-    return True\n+    return False\n"

    # Non-diff prose in fix_diff falls back to valid unified diff in fix_code.
    finding = {
        "finding_id": "f-fallback",
        "verification_tier": "tier_a_live_verified",
        "file_path": "svc.py",
        "fix_diff": "Return False instead of True",
        "fix_code": valid_diff,
    }
    assert _resolve_unified_fix_diff(finding) == valid_diff
    outcome = verify_single_finding_patch(
        finding,
        tmp_path,
        poc_runner=lambda ws, phase="after": "return True" in (ws / "svc.py").read_text(),
        sandbox_runner=lambda *_a, **_kw: (0, "ok", ""),
    )
    assert outcome.patch_status == PATCH_VERIFIED

    # Malformed/traversal fix_diff without valid fix_code still returns raw_diff -> PATCH_APPLY_ERROR.
    bad_finding = {
        "finding_id": "f-bad",
        "fix_diff": "not a unified diff",
        "fix_code": "return False",
    }
    assert _resolve_unified_fix_diff(bad_finding) == "not a unified diff"
    bad_outcome = verify_single_finding_patch(bad_finding, tmp_path)
    assert bad_outcome.patch_status == PATCH_APPLY_ERROR


def test_l9_l10_live_authz_prober_max_routes_zero_and_inconclusive() -> None:
    calls: list[tuple[str, str]] = []

    def _transport(method: str, path: str, *, headers=None, **_kw):
        calls.append((method, path))
        auth = (headers or {}).get("Authorization", "")
        if not auth:
            return {"status_code": 401, "headers": {}, "body_preview": "unauthorized"}
        if path.startswith("/api/admin"):
            return {"status_code": 200, "headers": {}, "body_preview": '{"secret":"admin"}'}
        # Dynamic route returns 200 with differing non-ID nonce payloads for both user_a and user_b.
        if auth.endswith("tok-a"):
            return {"status_code": 200, "headers": {}, "body_preview": '{"ts":1,"nonce":"aaa"}'}
        return {"status_code": 200, "headers": {}, "body_preview": '{"ts":2,"nonce":"bbb"}'}

    routes = [
        {"method": "GET", "path": "/api/admin/panel", "guard_status": "explicit_authz"},
        {"method": "GET", "path": "/api/items/{id}", "guard_status": "authenticated_only"},
        {"method": "GET", "path": "/api/extra", "guard_status": "authenticated_only"},
    ]

    # L9: max_routes=0 probes 0 routes and reports routes_truncated=3.
    jar_admin_only = MultiRoleSessionJar()
    jar_admin_only.set_session("admin", headers={"Authorization": "Bearer tok-admin"}, user_id="1")
    res_zero = probe_live_authz_matrix(routes, _transport, jar_admin_only, max_routes=0)
    assert res_zero["routes_probed"] == 0
    assert res_zero["summary"]["routes_truncated"] == 3
    assert calls == []

    # L10a: privileged route with no low_priv_roles -> inconclusive (never false confirmed_guarded).
    res_priv = probe_live_authz_matrix(routes[:1], _transport, jar_admin_only, max_routes=5)
    assert res_priv["summary"]["confirmed_guarded"] == 0
    assert res_priv["inconclusive_routes"][0]["verdict"] == "inconclusive"

    # L10b: dynamic route where user_a & user_b both get 200 without ownership proof -> inconclusive.
    jar_users = MultiRoleSessionJar()
    jar_users.set_session("user_a", headers={"Authorization": "Bearer tok-a"}, user_id="101")
    jar_users.set_session("user_b", headers={"Authorization": "Bearer tok-b"}, user_id="202")
    res_dyn = probe_live_authz_matrix(routes[1:2], _transport, jar_users, max_routes=5)
    assert res_dyn["summary"]["confirmed_guarded"] == 0
    assert res_dyn["inconclusive_routes"][0]["verdict"] == "inconclusive"
