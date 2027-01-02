"""ShadowLens v33.0 Wave 2 regression tests for core, permissions, schemas, and API v1 endpoints."""

from __future__ import annotations

import asyncio
import json
import socket
import zipfile
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app import main as app_main
from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import (
    agent_tasks,
    auth,
    research_workbench,
    system_health,
)
from app.api.v1.endpoints import database as database_ep
from app.api.v1.endpoints import projects as projects_ep
from app.api.v1.endpoints import ssh_keys as ssh_keys_ep
from app.core import encryption, security
from app.core.config import Settings, settings
from app.core.permissions import (
    ProjectPermission,
    user_has_project_permission_by_id,
)
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AuditSastSignal,
    CriticVerdict,
)
from app.models.analysis import InstantAnalysis
from app.models.audit_rule import AuditRuleSet
from app.models.project import Project, ProjectMember
from app.models.prompt_template import PromptTemplate
from app.models.system_setting import SystemSetting
from app.models.user import User
from app.models.user_config import UserConfig
from app.models.v31_intelligence import AuditRegressionSnapshot
from app.schemas.audit_rule import (
    AuditRuleBase,
    AuditRuleCreate,
    AuditRuleSetImport,
    AuditRuleUpdate,
)
from app.services import runtime_doctor, zip_storage
from app.services.llm.allowlist_store import MODEL_ENDPOINT_ALLOWLIST_KEY
from app.services.llm.types import set_runtime_allowed_endpoints
from app.services.nornelle_stream_hub import nornelle_stream_hub


async def _make_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return engine, session_factory


def _auth_header(user_id: str, token_version: int = 0) -> dict[str, str]:
    token = security.create_access_token(user_id, token_version=token_version)
    return {"Authorization": f"Bearer {token}"}


def _build_app(session_factory, *, active_user_holder: dict[str, User] | None = None) -> FastAPI:
    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    if active_user_holder is not None:
        app.dependency_overrides[deps.get_current_user] = lambda: active_user_holder["user"]
    return app


# ---------------------------------------------------------------------------
# P0-2: /replay (mode="http_target") SSRF Gate, Redirect Hop Check & Redaction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "target_url",
    [
        "http://127.0.0.1:8080/internal",
        "http://[::1]:8080/internal",
        "http://localhost:11434/api/tags",
        "http://10.0.0.5/admin",
        "http://172.16.0.10/secret",
        "http://192.168.1.50/router",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://100.64.0.1/cgnat",
        "http://100.100.100.200/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
    ],
)
async def test_p0_2_replay_http_target_blocks_non_public_ssrf_for_non_admin(
    target_url: str, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.delenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", raising=False)
    monkeypatch.setattr(research_workbench, "_http_replay_transport", None)
    engine, sessions = await _make_db()
    try:
        owner = User(id="u-member", email="m@test.dev", hashed_password="x", role="member")
        proj = Project(id="p-ssrf", name="SSRF", source_type="zip", owner_id=owner.id)
        task = AgentTask(id="t-ssrf", project_id=proj.id, created_by=owner.id, status="completed")
        finding = AgentFinding(
            id="f-ssrf",
            task_id=task.id,
            vulnerability_type="ssrf",
            severity="high",
            title="SSRF finding",
            file_path="app.py",
        )
        async with sessions() as db:
            db.add_all([owner, proj, task, finding])
            await db.commit()

        app = _build_app(sessions, active_user_holder={"user": owner})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
                json={"mode": "http_target", "method": "GET", "url": target_url},
            )
        assert resp.status_code == 403, (target_url, resp.status_code, resp.text)
    finally:
        await engine.dispose()


async def test_p0_2_replay_blocks_dns_to_private_redirect_and_metadata_even_for_admin(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", raising=False)
    engine, sessions = await _make_db()
    try:
        member = User(id="u-mem", email="mem@test.dev", hashed_password="x", role="member")
        admin = User(id="u-adm", email="adm@test.dev", hashed_password="x", role="admin")
        proj = Project(id="p-r", name="R", source_type="zip", owner_id=member.id)
        task = AgentTask(id="t-r", project_id=proj.id, created_by=member.id, status="completed")
        finding = AgentFinding(
            id="f-r",
            task_id=task.id,
            vulnerability_type="ssrf",
            severity="high",
            title="SSRF",
            file_path="a.py",
        )
        async with sessions() as db:
            db.add_all([member, admin, proj, task, finding])
            await db.commit()

        holder = {"user": member}
        app = _build_app(sessions, active_user_holder=holder)

        # 1. Public domain resolving via DNS to private 10.0.0.2 is blocked for member.
        monkeypatch.setattr(research_workbench, "_http_replay_transport", None)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", port))],
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            dns_resp = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
                json={"mode": "http_target", "method": "GET", "url": "https://rebind.example.com/x"},
            )
            assert dns_resp.status_code == 403

            # 2. Redirect from public IP -> 127.0.0.1 is blocked when follow_redirects=True!
            def _redir_handler(req: httpx.Request) -> httpx.Response:
                if req.url.host == "93.184.216.34":
                    return httpx.Response(
                        302, headers={"Location": "http://127.0.0.1:8080/secret"}
                    )
                return httpx.Response(200, text="MUST_NOT_REACH")

            monkeypatch.setattr(
                research_workbench, "_http_replay_transport", httpx.MockTransport(_redir_handler)
            )
            redir_resp = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
                json={
                    "mode": "http_target",
                    "method": "GET",
                    "url": "http://93.184.216.34/start",
                    "follow_redirects": True,
                },
            )
            assert redir_resp.status_code == 403

            # 3. Cloud metadata is ALWAYS blocked even for system admin with private staging env!
            holder["user"] = admin
            monkeypatch.setenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", "1")
            for meta_url in (
                "http://169.254.169.254/latest/meta-data/",
                "http://100.100.100.200/latest/meta-data/",
                "http://metadata.google.internal/computeMetadata/v1/",
            ):
                meta_resp = await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
                    json={"mode": "http_target", "method": "GET", "url": meta_url},
                )
                assert meta_resp.status_code == 403, meta_url

            # 4. Response headers (Set-Cookie) and body secrets are redacted on allowed replay.
            def _secret_handler(_req: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": "session=super-secret-cookie", "X-Safe": "ok"},
                    text="leaked key sk-1234567890abcdef1234567890abcdef",
                )

            monkeypatch.setattr(
                research_workbench, "_http_replay_transport", httpx.MockTransport(_secret_handler)
            )
            ok_resp = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
                json={"mode": "http_target", "method": "GET", "url": "http://127.0.0.1:8080/ok"},
            )
            assert ok_resp.status_code == 200
            body = ok_resp.json()
            lower_headers = {k.lower(): v for k, v in body["headers"].items()}
            assert lower_headers["set-cookie"] == "[REDACTED]"
            assert lower_headers["x-safe"] == "ok"
            assert "super-secret-cookie" not in json.dumps(body)
            assert "sk-1234567890abcdef1234567890abcdef" not in body["body"]
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-core-1 P1-1, P1-2, P2-3, P2-4, P2-5: main.py & core/config.py
# ---------------------------------------------------------------------------


async def test_lifespan_closes_startup_session_before_yield(monkeypatch: pytest.MonkeyPatch):
    engine, sessions = await _make_db()
    opened: list[AsyncSession] = []
    closed: list[bool] = []

    @asynccontextmanager
    async def tracked_session():
        async with sessions() as db:
            opened.append(db)
            try:
                yield db
            finally:
                closed.append(True)

    @asynccontextmanager
    async def fake_presence(_db):
        yield True

    monkeypatch.setattr(app_main, "AsyncSessionLocal", tracked_session)
    monkeypatch.setattr(app_main, "worker_presence", fake_presence)
    monkeypatch.setattr(app_main, "init_db", AsyncMock())
    monkeypatch.setattr(app_main, "recover_interrupted_v2_tasks", AsyncMock(return_value=[]))
    monkeypatch.setattr(app_main, "_run_sandbox_gc_sweep", AsyncMock(return_value={}))
    monkeypatch.setattr(app_main, "_sandbox_reaper_loop", AsyncMock())
    monkeypatch.setattr(app_main, "_log_startup_services", AsyncMock())
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("SHADOWLENS_DISABLE_SCHEDULER", "1")
    monkeypatch.delenv("SHADOWLENS_DISABLE_SANDBOX_REAPER", raising=False)

    try:
        async with app_main.lifespan(app_main.app):
            assert len(opened) == 1
            assert len(closed) == 1  # Startup AsyncSession MUST be closed BEFORE yield!
            assert opened[0].in_transaction() is False
    finally:
        await engine.dispose()


async def test_auto_resume_isolates_child_cancellation_and_resets_preclaim_failure():
    engine, sessions = await _make_db()
    try:
        user = User(id="u-r", email="r@test.dev", hashed_password="x")
        proj = Project(id="p-r", name="R", source_type="zip", owner_id=user.id)
        t1 = AgentTask(
            id="t1",
            project_id=proj.id,
            created_by=user.id,
            engine_version="v2",
            status="failed",
            audit_plan={"auto_resume": True},
        )
        t2 = AgentTask(
            id="t2",
            project_id=proj.id,
            created_by=user.id,
            engine_version="v2",
            status="failed",
            audit_plan={"auto_resume": True},
        )
        t3 = AgentTask(
            id="t3",
            project_id=proj.id,
            created_by=user.id,
            engine_version="v2",
            status="failed",
            audit_plan={"auto_resume": True},
        )
        async with sessions() as db:
            db.add_all([user, proj, t1, t2, t3])
            await db.commit()

        executed: list[str] = []

        async def fake_runner(tid: str, _sf, *, resume: bool = True):
            executed.append(tid)
            if tid == "t1":
                # Simulate user cancelling t1's own asyncio task
                asyncio.current_task().cancel()
                await asyncio.sleep(0)
            if tid == "t2":
                # Simulate pre-claim failure while run_id is still None
                raise RuntimeError("transient db error before claim")
            return None

        resumed = await app_main._auto_resume_recovered_tasks(
            ["t1", "t2", "t3"], session_factory=sessions, runner=fake_runner
        )
        assert executed == ["t1", "t2", "t3"]
        assert resumed == ["t1", "t2", "t3"]

        async with sessions() as db:
            row_t2 = await db.get(AgentTask, "t2")
            assert row_t2 is not None
            assert row_t2.status == "failed"
    finally:
        await engine.dispose()


def test_settings_assemble_db_connection_handles_empty_and_special_chars():
    s = Settings(
        SECRET_KEY="a" * 32,
        DATABASE_URL="",
        POSTGRES_USER="u:ser",
        POSTGRES_PASSWORD="p@ss/w#rd:1%?",
        POSTGRES_SERVER="db.internal:5433",
        POSTGRES_DB="shadowlens",
        _env_file=None,
    )
    assert s.DATABASE_URL.startswith("postgresql+asyncpg://")
    assert "p%40ss%2Fw%23rd%3A1%25%3F" in s.DATABASE_URL
    assert "@db.internal:5433/shadowlens" in s.DATABASE_URL


def test_cors_exposes_sbom_headers():
    cors = next(m for m in app_main.app.user_middleware if m.cls.__name__ == "CORSMiddleware")
    exposed = cors.kwargs["expose_headers"]
    assert "X-SBOM-Components" in exposed
    assert "X-SBOM-Vulnerabilities" in exposed


# ---------------------------------------------------------------------------
# w1-core-1 P1-3: Soft-Deleted Project RBAC Isolation
# ---------------------------------------------------------------------------


async def test_soft_deleted_project_blocks_non_owner_members_and_workers():
    engine, sessions = await _make_db()
    try:
        owner = User(id="u-own", email="own@test.dev", hashed_password="x", role="member")
        proj_admin = User(id="u-padm", email="padm@test.dev", hashed_password="x", role="member")
        sys_admin = User(id="u-sadm", email="sadm@test.dev", hashed_password="x", role="admin")
        deleted_proj = Project(
            id="p-del",
            name="Deleted",
            source_type="zip",
            owner_id=owner.id,
            is_active=False,
        )
        membership = ProjectMember(
            id="pm-1", project_id=deleted_proj.id, user_id=proj_admin.id, role="admin"
        )
        async with sessions() as db:
            db.add_all([owner, proj_admin, sys_admin, deleted_proj, membership])
            await db.commit()

            allowed, _ = await user_has_project_permission_by_id(
                db, deleted_proj, proj_admin.id, ProjectPermission.VIEW
            )
            assert allowed is False

        holder = {"user": proj_admin}
        app = _build_app(sessions, active_user_holder=holder)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            assert (await client.get("/api/v1/projects/p-del")).status_code == 403
            assert (
                await client.put("/api/v1/projects/p-del", json={"name": "Hijacked"})
            ).status_code == 403
            assert (await client.post("/api/v1/projects/p-del/restore")).status_code == 403

            # Owner can still restore their soft-deleted project
            holder["user"] = owner
            assert (await client.post("/api/v1/projects/p-del/restore")).status_code == 200
            assert (await client.get("/api/v1/projects/p-del")).status_code == 200
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-core-1 P1-4: Key Rotation for embedding_config.api_key & sshPrivateKey
# ---------------------------------------------------------------------------


def test_protect_embedding_and_ssh_key_rotate_across_key_retirement(mock_settings):
    k1 = Fernet.generate_key().decode()
    k2 = Fernet.generate_key().decode()
    mock_settings.ENCRYPTION_KEYS = k1

    initial_other = {
        "embedding_config": {"provider": "openai", "api_key": "emb-secret-v1"},
        "sshPrivateKey": "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
    }
    p1 = encryption.protect_ssh_key(encryption.protect_embedding_key(initial_other))
    assert "emb-secret-v1" not in json.dumps(p1)
    assert "BEGIN RSA PRIVATE KEY" not in json.dumps(p1)

    # Idempotent under same primary key
    p1_again = encryption.protect_ssh_key(encryption.protect_embedding_key(p1))
    assert p1_again == p1

    # Rotate to k2 while k1 is still secondary
    mock_settings.ENCRYPTION_KEYS = f"{k2},{k1}"
    rotated = encryption.protect_ssh_key(encryption.protect_embedding_key(p1))
    assert rotated["embedding_config"]["api_key"] != p1["embedding_config"]["api_key"]
    assert rotated["sshPrivateKey"] != p1["sshPrivateKey"]

    # Retire k1 completely -> rotated credentials MUST remain decryptable!
    mock_settings.ENCRYPTION_KEYS = k2
    assert (
        encryption.decrypt_sensitive_data(rotated["embedding_config"]["api_key"]) == "emb-secret-v1"
    )
    assert "BEGIN RSA PRIVATE KEY" in encryption.decrypt_sensitive_data(rotated["sshPrivateKey"])

    # Non-string api_key does not crash
    assert encryption.protect_embedding_key({"embedding_config": {"api_key": 12345}}) == {
        "embedding_config": {"api_key": 12345}
    }
    # Output stripping removes both embedding api_key and sshPrivateKey
    stripped = encryption.without_ssh_key(encryption.without_embedding_key(rotated))
    assert "sshPrivateKey" not in stripped
    assert "api_key" not in stripped["embedding_config"]


# ---------------------------------------------------------------------------
# w1-core-1 P1-5: AuditRule.reference_url XSS Scheme Validation & Bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "javascript:alert(1)",
        "JAVASCRIPT:fetch('https://evil.test')",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "https://example.com/has space",
    ],
)
def test_audit_rule_reference_url_rejects_dangerous_schemes(bad_url: str):
    with pytest.raises(ValidationError):
        AuditRuleBase(rule_code="R1", name="Rule", category="security", reference_url=bad_url)
    with pytest.raises(ValidationError):
        AuditRuleCreate(rule_code="R1", name="Rule", category="security", reference_url=bad_url)
    with pytest.raises(ValidationError):
        AuditRuleUpdate(reference_url=bad_url)


def test_audit_rule_update_and_import_enforce_bounds():
    ok = AuditRuleCreate(
        rule_code="R1",
        name="Rule",
        category="security",
        reference_url="https://owasp.org/Top10/",
    )
    assert ok.reference_url == "https://owasp.org/Top10/"
    assert AuditRuleCreate(rule_code="R2", name="Rule", category="security", reference_url="  ").reference_url is None

    with pytest.raises(ValidationError):
        AuditRuleUpdate(reference_url="https://example.com/" + "a" * 500)
    with pytest.raises(ValidationError):
        AuditRuleSetImport(name="x" * 101, rules=[])
    with pytest.raises(ValidationError):
        AuditRuleSetImport(name="TooMany", rules=[ok] * 501)


# ---------------------------------------------------------------------------
# w1-core-2 P1-1: Private PromptTemplate & AuditRuleSet IDOR across scan/projects
# ---------------------------------------------------------------------------


async def test_p1_1_private_prompt_template_and_rule_set_idor_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
    engine, sessions = await _make_db()
    try:
        victim = User(id="u-vic", email="vic@test.dev", hashed_password="x")
        attacker = User(id="u-att", email="att@test.dev", hashed_password="x")
        att_proj = Project(
            id="p-att",
            name="AttackerProj",
            source_type="zip",
            owner_id=attacker.id,
        )
        priv_tpl = PromptTemplate(
            id="tpl-priv",
            name="Victim Secret Prompt",
            content_zh="SECRET PROMPT",
            is_system=False,
            is_active=True,
            created_by=victim.id,
        )
        priv_rs = AuditRuleSet(
            id="rs-priv",
            name="Victim Secret Rules",
            is_system=False,
            is_active=True,
            created_by=victim.id,
        )
        inactive_tpl = PromptTemplate(
            id="tpl-off",
            name="Inactive",
            is_system=True,
            is_active=False,
        )
        async with sessions() as db:
            db.add_all([victim, attacker, att_proj, priv_tpl, priv_rs, inactive_tpl])
            await db.commit()

        # Save a tiny zip for attacker project
        zpath = tmp_path / "src.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("main.py", "print(1)\n")
        await zip_storage.save_project_zip(att_proj.id, str(zpath), "src.zip", owner_id=attacker.id)

        app = _build_app(sessions, active_user_holder={"user": attacker})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1. /scan/instant with victim's private template -> 403
            r_inst = await client.post(
                "/api/v1/scan/instant",
                json={"code": "x=1", "language": "python", "prompt_template_id": priv_tpl.id},
            )
            assert r_inst.status_code == 403
            # Inactive template -> 404
            r_off = await client.post(
                "/api/v1/scan/instant",
                json={"code": "x=1", "language": "python", "prompt_template_id": inactive_tpl.id},
            )
            assert r_off.status_code == 404

            # 2. /scan/scan-stored-zip with victim's private rule_set_id -> 403
            r_stored = await client.post(
                f"/api/v1/scan/scan-stored-zip?project_id={att_proj.id}",
                json={"rule_set_id": priv_rs.id},
            )
            assert r_stored.status_code == 403

            # 3. /projects/{id}/scan with victim's private rule_set_id -> 403
            r_proj = await client.post(
                f"/api/v1/projects/{att_proj.id}/scan",
                json={"rule_set_id": priv_rs.id},
            )
            assert r_proj.status_code == 403

            # 4. /scan/upload-zip with victim's private prompt_template_id -> 403
            r_up = await client.post(
                "/api/v1/scan/upload-zip",
                files={"file": ("code.zip", zpath.read_bytes(), "application/zip")},
                data={
                    "project_id": att_proj.id,
                    "scan_config": json.dumps({"prompt_template_id": priv_tpl.id}),
                },
            )
            assert r_up.status_code == 403

            # 5. /scan/upload-zip with non-dict scan_config ("[]") -> 400 (no orphaned task!)
            r_bad_cfg = await client.post(
                "/api/v1/scan/upload-zip",
                files={"file": ("code.zip", zpath.read_bytes(), "application/zip")},
                data={"project_id": att_proj.id, "scan_config": "[]"},
            )
            assert r_bad_cfg.status_code == 400
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-core-2 P1-2: /integrations/nornelle/status Tenant Scoping
# ---------------------------------------------------------------------------


async def test_p1_2_nornelle_status_scopes_sessions_and_events_by_tenant():
    nornelle_stream_hub.reset_for_tests()
    engine, sessions = await _make_db()
    try:
        alice = User(id="u-alice", email="a@test.dev", hashed_password="x", role="member")
        bob = User(id="u-bob", email="b@test.dev", hashed_password="x", role="member")
        admin = User(id="u-admin", email="adm@test.dev", hashed_password="x", role="admin")
        p_alice = Project(id="p-alice", name="Alice", source_type="zip", owner_id=alice.id)
        p_bob = Project(id="p-bob", name="Bob", source_type="zip", owner_id=bob.id)
        async with sessions() as db:
            db.add_all([alice, bob, admin, p_alice, p_bob])
            await db.commit()

        # Register sessions & events for both tenants
        s_alice = nornelle_stream_hub.register_session(
            user_id=alice.id, is_superuser=False, transport="ndjson"
        )
        s_bob = nornelle_stream_hub.register_session(
            user_id=bob.id, is_superuser=False, transport="ndjson"
        )
        nornelle_stream_hub.record_reverse_slice(project_id=p_alice.id, latency_ms=10.0)
        nornelle_stream_hub.record_reverse_slice(project_id=p_bob.id, latency_ms=12.0)

        holder = {"user": alice}
        app = _build_app(sessions, active_user_holder=holder)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            alice_st = (await client.get("/api/v1/integrations/nornelle/status")).json()["stream"]
            assert [s["user_id"] for s in alice_st["sessions"]] == [alice.id]
            assert alice_st["active_connections"] == 1
            assert all(ev["project_id"] == p_alice.id for ev in alice_st["recent_events"])

            holder["user"] = admin
            admin_st = (await client.get("/api/v1/integrations/nornelle/status")).json()["stream"]
            assert {s["user_id"] for s in admin_st["sessions"]} == {alice.id, bob.id}
            assert admin_st["active_connections"] == 2
            assert {ev["project_id"] for ev in admin_st["recent_events"]} == {p_alice.id, p_bob.id}

        nornelle_stream_hub.unregister_session(s_alice.session_id)
        nornelle_stream_hub.unregister_session(s_bob.session_id)
    finally:
        nornelle_stream_hub.reset_for_tests()
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-core-2 P1-3 + w1-fe-9 P1-1, P2-1 + w1-core-1 P1-4: /database/import & /config/me
# ---------------------------------------------------------------------------


async def test_p1_3_database_import_cap_validation_and_credential_encryption(
    monkeypatch: pytest.MonkeyPatch,
):
    engine, sessions = await _make_db()
    try:
        user = User(id="u-imp", email="imp@test.dev", hashed_password="x")
        async with sessions() as db:
            db.add(user)
            await db.commit()

        app = _build_app(sessions, active_user_holder={"user": user})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1. Size cap -> 413
            monkeypatch.setattr(database_ep, "MAX_IMPORT_BYTES", 64)
            big = json.dumps({"data": {"user": {"id": user.id}, "pad": "A" * 200}}).encode()
            r_big = await client.post(
                "/api/v1/database/import",
                files={"file": ("backup.json", big, "application/json")},
            )
            assert r_big.status_code == 413
            monkeypatch.setattr(database_ep, "MAX_IMPORT_BYTES", 50 * 1024 * 1024)

            # 2. Dangerous repository_url scheme rejected -> 400
            bad_repo = {
                "data": {
                    "version": "2.0",
                    "user": {"id": user.id},
                    "projects": [
                        {
                            "id": "proj-xss",
                            "name": "XSS",
                            "source_type": "repository",
                            "repository_url": "javascript:alert(1)",
                        }
                    ],
                }
            }
            assert (
                await client.post(
                    "/api/v1/database/import",
                    files={"file": ("b.json", json.dumps(bad_repo).encode(), "application/json")},
                )
            ).status_code == 400

            # 3. Non-list programming_languages rejected -> 400
            bad_langs = {
                "data": {
                    "version": "2.0",
                    "user": {"id": user.id},
                    "projects": [
                        {
                            "id": "proj-lang",
                            "name": "BadLang",
                            "source_type": "zip",
                            "programming_languages": "boom",
                        }
                    ],
                }
            }
            assert (
                await client.post(
                    "/api/v1/database/import",
                    files={"file": ("b.json", json.dumps(bad_langs).encode(), "application/json")},
                )
            ).status_code == 400

            # 4. roleModels[*].apiKey & sshPrivateKey encrypted on import & stripped on /config/me + /export
            good_backup = {
                "data": {
                    "version": "2.0",
                    "user": {"id": user.id},
                    "user_config": {
                        "llm_config": {
                            "llmProvider": "openai",
                            "roleModels": {
                                "hunter": {
                                    "provider": "deepseek",
                                    "model": "deepseek-chat",
                                    "apiKey": "sk-imported-role-secret",
                                }
                            },
                        },
                        "other_config": {
                            "sshPrivateKey": "-----BEGIN RSA PRIVATE KEY-----\nXYZ",
                        },
                    },
                }
            }
            r_ok = await client.post(
                "/api/v1/database/import",
                files={"file": ("ok.json", json.dumps(good_backup).encode(), "application/json")},
            )
            assert r_ok.status_code == 200, r_ok.text

            async with sessions() as db:
                row = await db.scalar(select(UserConfig).where(UserConfig.user_id == user.id))
                assert row is not None
                assert "sk-imported-role-secret" not in row.llm_config
                assert "BEGIN RSA PRIVATE KEY" not in row.other_config
                enc_role_key = json.loads(row.llm_config)["roleModels"]["hunter"]["apiKey"]
                assert encryption.encryption_service.is_encrypted(enc_role_key)
                assert encryption.decrypt_sensitive_data(enc_role_key) == "sk-imported-role-secret"

            me_cfg = (await client.get("/api/v1/config/me")).json()
            assert "sshPrivateKey" not in me_cfg["otherConfig"]
            exported = (await client.get("/api/v1/database/export")).json()["data"]
            assert "sshPrivateKey" not in exported["user_config"]["other_config"]
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-core-2 P1-4: _REPO_ROOT off-by-one + distill-rule admin gate
# ---------------------------------------------------------------------------


async def test_p1_4_repo_root_and_distill_rule_admin_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    assert (agent_tasks._REPO_ROOT / ".gitignore").is_file()
    assert agent_tasks._REPO_ROOT.name != "backend"

    engine, sessions = await _make_db()
    try:
        member = User(id="u-m", email="m@test.dev", hashed_password="x", role="member")
        proj = Project(id="p-d", name="D", source_type="zip", owner_id=member.id)
        task = AgentTask(id="t-d", project_id=proj.id, created_by=member.id, status="completed")
        finding = AgentFinding(
            id="f-d",
            task_id=task.id,
            vulnerability_type="sql_injection",
            severity="high",
            title="SQLi",
            file_path="app.py",
        )
        async with sessions() as db:
            db.add_all([member, proj, task, finding])
            await db.commit()

        monkeypatch.setattr(agent_tasks, "_REPO_ROOT", tmp_path)
        app = _build_app(sessions, active_user_holder={"user": member})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/distill-rule",
                json={"verdict": "false_positive", "triage_reason": "safe"},
            )
            assert resp.status_code == 403
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-core-2 P1-5: Content-Disposition sanitization
# ---------------------------------------------------------------------------


async def test_p1_5_instant_pdf_content_disposition_sanitized(monkeypatch: pytest.MonkeyPatch):
    engine, sessions = await _make_db()
    try:
        user = User(id="u-pdf", email="pdf@test.dev", hashed_password="x")
        rec_inj = InstantAnalysis(
            id="ana-12345678",
            user_id=user.id,
            language='py"; filename*=UTF-8\'\'evil.exe; x="',
            code_content="",
            analysis_result="{}",
            issues_count=0,
            quality_score=100.0,
            analysis_time=0.1,
        )
        rec_zh = InstantAnalysis(
            id="ana-87654321",
            user_id=user.id,
            language="中文语言",
            code_content="",
            analysis_result="{}",
            issues_count=0,
            quality_score=100.0,
            analysis_time=0.1,
        )
        async with sessions() as db:
            db.add_all([user, rec_inj, rec_zh])
            await db.commit()

        from app.services.report_generator import ReportGenerator

        monkeypatch.setattr(
            ReportGenerator, "generate_instant_report", staticmethod(lambda *a, **kw: b"%PDF-1.4")
        )
        app = _build_app(sessions, active_user_holder={"user": user})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r1 = await client.get(f"/api/v1/scan/instant/history/{rec_inj.id}/report/pdf")
            assert r1.status_code == 200
            cd1 = r1.headers["content-disposition"]
            assert cd1.startswith('attachment; filename="instant-analysis-')
            assert cd1.endswith('.pdf"')
            assert "filename*=" not in cd1
            assert cd1.count(";") == 1
            assert cd1.count('"') == 2

            r2 = await client.get(f"/api/v1/scan/instant/history/{rec_zh.id}/report/pdf")
            assert r2.status_code == 200
            assert r2.headers["content-disposition"].startswith('attachment; filename="instant-analysis-')
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-core-2 P1-6 & P2-10: runtime-health single-flight cache & sandbox cleanup
# ---------------------------------------------------------------------------


async def test_p1_6_and_p2_10_runtime_health_single_flight_cache_and_cleanup_initializing(
    monkeypatch: pytest.MonkeyPatch,
):
    system_health.clear_runtime_health_cache()
    calls = 0

    def slow_collect() -> dict:
        nonlocal calls
        calls += 1
        return {
            "checked_at": datetime.now(UTC).isoformat(),
            "overall_status": "READY",
            "docker": {"available": True, "managed_containers": 0},
            "managed_containers": 0,
            "managed_volumes": 0,
            "managed_networks": 0,
            "sandbox_profiles": [],
            "sandbox_web_runtimes": {},
            "llm_provider_summary": {},
            "cli_tools": [],
            "extension_pack": {},
            "analysis_cache": {},
            "semantic_cache": {},
            "recommendations": [],
        }

    monkeypatch.setattr(system_health, "collect_runtime_health", slow_collect)
    monkeypatch.setattr(runtime_doctor, "collect_runtime_health", slow_collect)

    captured_cleanup: dict = {}

    async def fake_cleanup(**kwargs):
        captured_cleanup.update(kwargs)
        return {
            "containers_removed": 0,
            "volumes_removed": 0,
            "networks_removed": 0,
            "temp_dirs_removed": 0,
            "errors": [],
        }

    monkeypatch.setattr(system_health, "cleanup_managed_sandboxes", fake_cleanup)

    engine, sessions = await _make_db()
    try:
        admin = User(id="u-sh-adm", email="sh@test.dev", hashed_password="x", role="admin")
        proj = Project(id="p-sh", name="SH", source_type="zip", owner_id=admin.id)
        t_run = AgentTask(id="t-run", project_id=proj.id, created_by=admin.id, status="running")
        t_init = AgentTask(
            id="t-init", project_id=proj.id, created_by=admin.id, status="initializing"
        )
        async with sessions() as db:
            db.add_all([admin, proj, t_run, t_init])
            await db.commit()

        app = _build_app(sessions, active_user_holder={"user": admin})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resps = await asyncio.gather(
                *(client.get("/api/v1/system/runtime-health") for _ in range(8))
            )
            assert all(r.status_code == 200 for r in resps)
            assert calls == 1  # Coalesced into a single probe!

            # max_age_seconds=0 rejected (safe minimum 60s)
            assert (
                await client.post("/api/v1/system/sandboxes/cleanup?max_age_seconds=0")
            ).status_code == 422

            # Both running and initializing tasks protected during cleanup
            r_clean = await client.post("/api/v1/system/sandboxes/cleanup?max_age_seconds=120")
            assert r_clean.status_code == 200
            assert captured_cleanup["active_task_ids"] == {"t-run", "t-init"}
    finally:
        system_health.clear_runtime_health_cache()
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-fe-8 P1-2 + w1-core-2 P1-7: v31_frontier schema pass-through & admin gate
# ---------------------------------------------------------------------------


async def test_v31_frontier_passed_through_and_run_offline_admin_only(
    tmp_path: Path, mock_settings, monkeypatch: pytest.MonkeyPatch
):
    store = tmp_path / "bench.json"
    monkeypatch.setenv("SHADOWLENS_BENCHMARK_LAB_STORE", str(store))
    monkeypatch.setattr(deps, "settings", mock_settings)

    engine, sessions = await _make_db()
    try:
        member = User(id="u-bm", email="bm@test.dev", hashed_password="x", role="member")
        admin = User(id="u-ba", email="ba@test.dev", hashed_password="x", role="admin")
        async with sessions() as db:
            db.add_all([member, admin])
            await db.commit()

        app = _build_app(sessions)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            assert (
                await client.post(
                    "/api/v1/benchmark-lab/run-offline", headers=_auth_header(member.id)
                )
            ).status_code == 403

            r_ok = await client.post(
                "/api/v1/benchmark-lab/run-offline", headers=_auth_header(admin.id)
            )
            assert r_ok.status_code == 200, r_ok.text
            body = r_ok.json()
            assert body["v31_frontier"] is not None
            assert body["v31_frontier"]["version"] == "v31.0"
            assert "field_sensitive_taint" in body["v31_frontier"]["checks"]
            assert body["v31_frontier"]["metrics"]["checks_total"] >= 6

            # Member can still read runs and also sees v31_frontier
            r_list = await client.get(
                "/api/v1/benchmark-lab/runs", headers=_auth_header(member.id)
            )
            assert r_list.status_code == 200
            assert r_list.json()["runs"][0]["v31_frontier"]["version"] == "v31.0"
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-fe-10 P1-3 + w1-core-2 P2-1: /ssh-keys/generate fingerprint & thread offload
# ---------------------------------------------------------------------------


async def test_ssh_keys_generate_returns_fingerprint_and_uses_thread(
    monkeypatch: pytest.MonkeyPatch,
):
    engine, sessions = await _make_db()
    try:
        user = User(id="u-ssh", email="ssh@test.dev", hashed_password="x")
        async with sessions() as db:
            db.add(user)
            await db.commit()

        offloaded = False
        orig_to_thread = asyncio.to_thread

        async def spy_to_thread(func, *args, **kwargs):
            nonlocal offloaded
            if getattr(func, "__name__", "") == "generate_rsa_key":
                offloaded = True
                return "PRIVATE_PEM", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ test@shadowlens"
            return await orig_to_thread(func, *args, **kwargs)

        monkeypatch.setattr(ssh_keys_ep.asyncio, "to_thread", spy_to_thread)
        monkeypatch.setattr(
            ssh_keys_ep.SSHKeyService,
            "get_public_key_fingerprint",
            staticmethod(lambda _pub: "SHA256:mockfingerprint123"),
        )

        app = _build_app(sessions, active_user_holder={"user": user})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post("/api/v1/ssh-keys/generate")
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["fingerprint"] == "SHA256:mockfingerprint123"
            assert offloaded is True
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-fe-9 P1-2: PUT /users/me optional current_password verification
# ---------------------------------------------------------------------------


async def test_users_me_verifies_current_password_when_supplied(
    mock_settings, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(deps, "settings", mock_settings)
    engine, sessions = await _make_db()
    try:
        user = User(
            id="u-pwd",
            email="pwd@test.dev",
            hashed_password=security.get_password_hash("old-password-1"),
            full_name="Pwd User",
        )
        async with sessions() as db:
            db.add(user)
            await db.commit()

        app = _build_app(sessions)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Wrong current_password -> 400
            r_bad = await client.put(
                "/api/v1/users/me",
                json={"current_password": "wrong-password", "password": "new-password-2"},
                headers=_auth_header(user.id, 0),
            )
            assert r_bad.status_code == 400

            # Correct current_password -> 200
            r_ok = await client.put(
                "/api/v1/users/me",
                json={"current_password": "old-password-1", "password": "new-password-2"},
                headers=_auth_header(user.id, 0),
            )
            assert r_ok.status_code == 200

            # Omitting current_password remains backward-compatible -> 200
            r_compat = await client.put(
                "/api/v1/users/me",
                json={"password": "new-password-3"},
                headers=_auth_header(user.id, 1),
            )
            assert r_compat.status_code == 200
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# w1-fe-3 F2 + w1-core-2 P2-4: Pagination tie-breaker & GET compare persist=False
# ---------------------------------------------------------------------------


async def test_pagination_tie_breaker_and_compare_default_no_persist():
    engine, sessions = await _make_db()
    try:
        owner = User(id="u-pg-own", email="po@test.dev", hashed_password="x", role="member")
        viewer = User(id="u-pg-view", email="pv@test.dev", hashed_password="x", role="member")
        proj = Project(id="p-pg", name="PG", source_type="zip", owner_id=owner.id)
        vm = ProjectMember(id="pm-v", project_id=proj.id, user_id=viewer.id, role="viewer")
        same_ts = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        t_base = AgentTask(
            id="t-base", project_id=proj.id, created_by=owner.id, status=AgentTaskStatus.COMPLETED
        )
        t_head = AgentTask(
            id="t-head", project_id=proj.id, created_by=owner.id, status=AgentTaskStatus.COMPLETED
        )
        findings = [
            AgentFinding(
                id=f"find-{i:03d}",
                task_id=t_head.id,
                vulnerability_type="sqli",
                severity="high",
                title=f"Finding {i}",
                file_path=f"f{i}.py",
                created_at=same_ts,
            )
            for i in range(6)
        ]
        signals = [
            AuditSastSignal(
                id=f"sig-{i:03d}",
                task_id=t_head.id,
                tool_name="semgrep",
                rule_id="r1",
                severity="high",
                file_path=f"f{i}.py",
                line_start=1,
                message=f"Signal {i}",
                created_at=same_ts,
            )
            for i in range(6)
        ]
        async with sessions() as db:
            db.add_all([owner, viewer, proj, vm, t_base, t_head, *findings, *signals])
            await db.commit()

        holder = {"user": viewer}
        app = _build_app(sessions, active_user_holder=holder)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Disjoint pages with identical created_at timestamps
            f_p1 = (await client.get(f"/api/v1/agent-tasks/{t_head.id}/findings?skip=0&limit=3")).json()
            f_p2 = (await client.get(f"/api/v1/agent-tasks/{t_head.id}/findings?skip=3&limit=3")).json()
            assert len({x["id"] for x in f_p1 + f_p2}) == 6

            s_p1 = (await client.get(f"/api/v1/agent-tasks/{t_head.id}/signals?skip=0&limit=3")).json()
            s_p2 = (await client.get(f"/api/v1/agent-tasks/{t_head.id}/signals?skip=3&limit=3")).json()
            assert len({x["id"] for x in s_p1 + s_p2}) == 6

            # Viewer can compare read-only (default persist=False -> no snapshot row written)
            cmp_ro = await client.get(f"/api/v1/agent-tasks/{t_head.id}/compare/{t_base.id}")
            assert cmp_ro.status_code == 200
            assert cmp_ro.json().get("snapshot_id") is None

            # Viewer cannot persist=true -> 403
            cmp_deny = await client.get(
                f"/api/v1/agent-tasks/{t_head.id}/compare/{t_base.id}?persist=true"
            )
            assert cmp_deny.status_code == 403

            async with sessions() as db:
                snaps = (await db.scalars(select(AuditRegressionSnapshot))).all()
                assert snaps == []

            # Owner with persist=true writes snapshot
            holder["user"] = owner
            cmp_ok = await client.get(
                f"/api/v1/agent-tasks/{t_head.id}/compare/{t_base.id}?persist=true"
            )
            assert cmp_ok.status_code == 200
            assert cmp_ok.json()["snapshot_id"] is not None
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# P2-3 (rules filtered total), P2-5 (auth register & rate limit), P2-8 (perm delete), P2-9 (allowlist refresh)
# ---------------------------------------------------------------------------


async def test_rules_filtered_total_auth_register_policy_and_allowlist_refresh():
    auth.reset_login_rate_limiter()
    set_runtime_allowed_endpoints(())
    engine, sessions = await _make_db()
    try:
        user = User(id="u-misc", email="misc@test.dev", hashed_password="x", role="member")
        rs_py = AuditRuleSet(
            id="rs-py", name="Py", language="python", rule_type="security", is_active=True, created_by=user.id
        )
        rs_go = AuditRuleSet(
            id="rs-go", name="Go", language="go", rule_type="quality", is_active=False, created_by=user.id
        )
        allow_row = SystemSetting(
            key=MODEL_ENDPOINT_ALLOWLIST_KEY,
            value=json.dumps(["http://10.20.30.40:8080/v1"]),
        )
        async with sessions() as db:
            db.add_all([user, rs_py, rs_go, allow_row])
            await db.commit()

        app = _build_app(sessions, active_user_holder={"user": user})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # P2-3: filtered total matches filtered count (1, not 2)
            r_rules = await client.get("/api/v1/rules?language=python&is_active=true")
            assert r_rules.status_code == 200
            assert r_rules.json()["total"] == 1
            assert len(r_rules.json()["items"]) == 1

            # P2-5: register rejects weak / whitespace / >72-byte passwords
            for bad_pw in ("", "     ", "12345", "a" * 73):
                r_reg = await client.post(
                    "/api/v1/auth/register",
                    json={"email": "new@test.dev", "password": bad_pw, "full_name": "New"},
                )
                assert r_reg.status_code == 422

            # P2-9: PUT /config/me refreshes runtime allowlist from DB before Pydantic validation
            # (in-memory cache is empty, DB has http://10.20.30.40:8080/v1)
            set_runtime_allowed_endpoints(())
            r_cfg = await client.put(
                "/api/v1/config/me",
                json={"llmConfig": {"llmBaseUrl": "http://10.20.30.40:8080/v1"}},
            )
            assert r_cfg.status_code == 200, r_cfg.text
    finally:
        auth.reset_login_rate_limiter()
        set_runtime_allowed_endpoints(())
        await engine.dispose()


async def test_p2_8_permanent_delete_cleans_zip_after_commit_even_when_repo_type(
    monkeypatch: pytest.MonkeyPatch,
):
    proj = SimpleNamespace(
        id="proj-switched",
        name="Switched",
        source_type="repository",
        owner_id="u1",
        is_active=False,
    )
    user = SimpleNamespace(id="u1", role="member", is_superuser=False, email="u1@test.dev")

    # 1. If db.commit() fails, delete_project_zip MUST NOT be called.
    db_fail = AsyncMock()
    db_fail.add = MagicMock()
    db_fail.get.return_value = proj
    db_fail.commit.side_effect = RuntimeError("db commit error")
    del_zip_fail = AsyncMock()
    monkeypatch.setattr(projects_ep, "delete_project_zip", del_zip_fail)
    with pytest.raises(RuntimeError):
        await projects_ep.permanently_delete_project(id="proj-switched", db=db_fail, current_user=user)
    del_zip_fail.assert_not_awaited()

    # 2. On commit success, delete_project_zip IS called even though source_type is "repository".
    db_ok = AsyncMock()
    db_ok.add = MagicMock()
    db_ok.get.return_value = proj
    del_zip_ok = AsyncMock()
    monkeypatch.setattr(projects_ep, "delete_project_zip", del_zip_ok)
    await projects_ep.permanently_delete_project(id="proj-switched", db=db_ok, current_user=user)
    del_zip_ok.assert_awaited_once_with("proj-switched")


async def test_p2_7_explicit_baseline_in_pr_review_excludes_rejected_fp():
    engine, sessions = await _make_db()
    try:
        owner = User(id="u-pr", email="pr@test.dev", hashed_password="x", role="member")
        proj = Project(id="p-pr", name="PR", source_type="zip", owner_id=owner.id)
        t_base = AgentTask(
            id="t-pr-base", project_id=proj.id, created_by=owner.id, status=AgentTaskStatus.COMPLETED
        )
        t_head = AgentTask(
            id="t-pr-head", project_id=proj.id, created_by=owner.id, status=AgentTaskStatus.COMPLETED
        )
        base_fp_rejected = AgentFinding(
            id="f-base-rej",
            task_id=t_base.id,
            vulnerability_type="sql_injection",
            cwe_id="CWE-89",
            severity="high",
            title="SQLi in query",
            file_path="app/db.py",
            line_start=10,
            code_snippet="cursor.execute(sql)",
            critic_verdict=CriticVerdict.REJECTED_FP,
        )
        head_confirmed = AgentFinding(
            id="f-head-acc",
            task_id=t_head.id,
            vulnerability_type="sql_injection",
            cwe_id="CWE-89",
            severity="high",
            title="SQLi in query",
            file_path="app/db.py",
            line_start=10,
            code_snippet="cursor.execute(sql)",
            critic_verdict=CriticVerdict.ACCEPTED,
        )
        async with sessions() as db:
            db.add_all([owner, proj, t_base, t_head, base_fp_rejected, head_confirmed])
            await db.commit()

        app = _build_app(sessions, active_user_holder={"user": owner})
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                f"/api/v1/agent-tasks/{t_head.id}/pr-review",
                json={
                    "provider": "github",
                    "repo": "org/repo",
                    "pr_number": 1,
                    "baseline_task_id": t_base.id,
                    "only_new": True,
                    "dry_run": True,
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["inline_comments_count"] == 1
            assert "SQLi in query" in data["summary_markdown"]
    finally:
        await engine.dispose()
