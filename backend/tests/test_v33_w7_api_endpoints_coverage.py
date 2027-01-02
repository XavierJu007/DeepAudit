"""Wave 7 real HTTP/DB integration tests for core API endpoints.

Covers:
- app/api/v1/endpoints/ssh_keys.py
- app/api/v1/endpoints/governance.py
- app/api/v1/endpoints/members.py
- app/api/v1/endpoints/automation.py
- app/api/v1/endpoints/database.py
- app/api/v1/endpoints/patch_verification.py
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from sqlalchemy import event, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import automation as automation_ep
from app.api.v1.endpoints import database as database_ep
from app.api.v1.endpoints import patch_verification as pv_ep
from app.api.v1.endpoints import ssh_keys as ssh_keys_ep
from app.core import encryption, security
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AuditSastSignal,
    AuditSlice,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.analysis import InstantAnalysis
from app.models.audit import AuditIssue, AuditTask
from app.models.audit_log import SecurityAuditLog
from app.models.automation import ProjectWebhook
from app.models.patch_verification import PatchVerificationRun
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services import zip_storage
from app.services.finding_diff import compute_finding_fingerprint
from app.services.git_ssh_service import SSHKeyService
from app.services.outbound_notify import get_automation_domain
from app.services.patch_verification_service import (
    BUILTIN_TEST_PRESETS,
    OUTCOME_NO_TEST_PROFILE,
    OUTCOME_VERIFIED_FIX,
    POC_AFTER_BLOCKED,
    POC_BEFORE_VULNERABLE,
)
from app.services.suppression_store import get_active_suppression_map, upsert_suppression
from app.services.zip_storage import get_project_zip_path, has_project_zip, save_project_zip

_FIX_DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def is_ok(v):\n"
    "-    return True\n"
    "+    return v == 'safe'\n"
)

_TRAVERSAL_DIFF = "--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -1 +1 @@\n-root\n+pwned\n"

_SYNTHETIC_API_KEY = "sk-" + "SyntheticIntegrationSecretToken987654321"


def _auth_headers(user_id: str, token_version: int = 0) -> dict[str, str]:
    token = security.create_access_token(user_id, token_version=token_version)
    return {"Authorization": f"Bearer {token}"}


def _gh_sig(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _make_zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path, content in files.items():
            zf.writestr(rel_path, content)
    return buf.getvalue()


@pytest.fixture(autouse=True)
def _isolated_sidecars(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mock_settings):
    """Isolate filesystem sidecars and bind deps/settings to mock_settings."""
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
    monkeypatch.setenv("SHADOWLENS_ALERT_CHANNELS_DIR", str(tmp_path / "alert_channels"))
    monkeypatch.setenv("SHADOWLENS_AUTOMATION_META_DIR", str(tmp_path / "automation_meta"))
    monkeypatch.setenv("SHADOWLENS_ANALYSIS_CACHE_DIR", str(tmp_path / "analysis_cache"))
    monkeypatch.setenv("SHADOWLENS_SEMANTIC_CACHE_DIR", str(tmp_path / "semantic_cache"))
    monkeypatch.setenv("SHADOWLENS_INDEX_CACHE_DIR", str(tmp_path / "index_cache"))
    mock_settings.ZIP_STORAGE_PATH = str(tmp_path / "zips")
    mock_settings.SSH_CONFIG_PATH = str(tmp_path / "ssh")
    monkeypatch.setattr(deps, "settings", mock_settings)
    monkeypatch.setattr(zip_storage.settings, "ZIP_STORAGE_PATH", str(tmp_path / "zips"))
    monkeypatch.setattr(automation_ep, "settings", mock_settings)


async def _create_env(*, enable_fk: bool = True):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    if enable_fk:

        @event.listens_for(engine.sync_engine, "connect")
        def _fk_on(conn, _):
            conn.execute("PRAGMA foreign_keys=ON")

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with sessions() as db:
        users = [
            User(
                id="owner",
                email="owner@example.org",
                full_name="Project Owner",
                hashed_password="x",
                role="member",
                is_active=True,
            ),
            User(
                id="proj_admin",
                email="proj_admin@example.org",
                full_name="Project Admin",
                hashed_password="x",
                role="member",
                is_active=True,
            ),
            User(
                id="member",
                email="member@example.org",
                full_name="Project Member",
                hashed_password="x",
                role="member",
                is_active=True,
            ),
            User(
                id="viewer",
                email="viewer@example.org",
                full_name="Project Viewer",
                hashed_password="x",
                role="member",
                is_active=True,
            ),
            User(
                id="outsider",
                email="outsider@example.org",
                full_name=r"QA%_\Team",
                hashed_password="x",
                role="member",
                is_active=True,
            ),
            User(
                id="sys_admin",
                email="sysadmin@example.org",
                full_name="System Admin",
                hashed_password="x",
                role="admin",
                is_superuser=True,
                is_active=True,
            ),
            User(
                id="inactive",
                email="inactive@example.org",
                full_name="Inactive User",
                hashed_password="x",
                role="member",
                is_active=False,
            ),
        ]
        db.add_all(users)
        await db.commit()

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def _override_db():
        async with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    return engine, sessions, app


# ---------------------------------------------------------------------------
# 1. ssh_keys.py
# ---------------------------------------------------------------------------


class TestSSHKeysEndpoints:
    @pytest.mark.asyncio
    async def test_ssh_key_lifecycle_encryption_mismatch_and_known_hosts_rbac(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, public_git_dns
    ):
        engine, sessions, app = await _create_env()
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                # Unauthenticated requests rejected
                assert (await client.get("/api/v1/ssh-keys/")).status_code == 401
                assert (await client.post("/api/v1/ssh-keys/generate")).status_code == 401

                headers = _auth_headers("owner")

                # Initially no key exists
                init_get = await client.get("/api/v1/ssh-keys/", headers=headers)
                assert init_get.status_code == 200
                assert init_get.json() == {
                    "has_key": False,
                    "public_key": None,
                    "fingerprint": None,
                }

                # Delete before generation returns 404
                assert (
                    await client.delete("/api/v1/ssh-keys/", headers=headers)
                ).status_code == 404
                assert (
                    await client.post(
                        "/api/v1/ssh-keys/test",
                        headers=headers,
                        json={"repo_url": "git@github.com:org/repo.git"},
                    )
                ).status_code == 404

                # Real RSA-4096 generation via endpoint for a user with NO UserConfig row yet
                fresh_gen = await client.post(
                    "/api/v1/ssh-keys/generate", headers=_auth_headers("proj_admin")
                )
                assert fresh_gen.status_code == 200
                async with sessions() as db:
                    pa_cfg = await db.scalar(
                        select(UserConfig).where(UserConfig.user_id == "proj_admin")
                    )
                    assert pa_cfg is not None
                    assert (
                        json.loads(pa_cfg.other_config)["sshPublicKey"]
                        == fresh_gen.json()["public_key"]
                    )

                # Seed existing UserConfig entry to ensure generate preserves unrelated keys
                async with sessions() as db:
                    db.add(
                        UserConfig(
                            user_id="owner",
                            llm_config="{}",
                            other_config=json.dumps({"theme": "dark"}),
                        )
                    )
                    await db.commit()

                # Real RSA-4096 generation via endpoint
                gen_resp = await client.post("/api/v1/ssh-keys/generate", headers=headers)
                assert gen_resp.status_code == 200, gen_resp.text
                gen_body = gen_resp.json()
                assert gen_body["public_key"].startswith("ssh-rsa ")
                assert gen_body["fingerprint"].startswith("SHA256:")
                assert "PRIVATE KEY" not in gen_resp.text

                # DB stores Fernet-encrypted private key and preserves theme
                async with sessions() as db:
                    cfg = await db.scalar(select(UserConfig).where(UserConfig.user_id == "owner"))
                    assert cfg is not None
                    stored = json.loads(cfg.other_config)
                    assert stored["theme"] == "dark"
                    assert "BEGIN RSA PRIVATE KEY" not in stored["sshPrivateKey"]
                    assert encryption.encryption_service.is_encrypted(stored["sshPrivateKey"])
                    decrypted_priv = encryption.decrypt_sensitive_data(stored["sshPrivateKey"])
                    assert SSHKeyService.verify_key_pair(decrypted_priv, stored["sshPublicKey"])

                # GET returns public key + fingerprint, never private key
                get_resp = await client.get("/api/v1/ssh-keys/", headers=headers)
                assert get_resp.status_code == 200
                assert get_resp.json()["has_key"] is True
                assert get_resp.json()["public_key"] == gen_body["public_key"]
                assert get_resp.json()["fingerprint"] == gen_body["fingerprint"]
                assert "sshPrivateKey" not in get_resp.text
                assert "PRIVATE KEY" not in get_resp.text

                # GET when other_config lacks sshPublicKey -> has_key=False
                async with sessions() as db:
                    db.add(
                        UserConfig(
                            user_id="member",
                            llm_config="{}",
                            other_config=json.dumps({"theme": "light"}),
                        )
                    )
                    await db.commit()
                mem_get = await client.get("/api/v1/ssh-keys/", headers=_auth_headers("member"))
                assert mem_get.status_code == 200
                assert mem_get.json()["has_key"] is False

                # /test rejects non-SSH or private-IP URLs with 400
                for bad_url in (
                    "https://github.com/org/repo.git",
                    "git@127.0.0.1:org/repo.git",
                    "ssh://git@localhost/org/repo.git",
                    "not a url",
                ):
                    bad_res = await client.post(
                        "/api/v1/ssh-keys/test",
                        headers=headers,
                        json={"repo_url": bad_url},
                    )
                    assert bad_res.status_code == 400, (bad_url, bad_res.text)

                # /test with valid keypair delegates to GitSSHOperations.test_ssh_key with decrypted key
                captured_test_args: list[tuple[str, str]] = []

                def fake_test_ssh_key(repo_url: str, private_key: str):
                    captured_test_args.append((repo_url, private_key))
                    return {"success": True, "message": "SSH ok", "output": "Hi owner!"}

                monkeypatch.setattr(ssh_keys_ep.GitSSHOperations, "test_ssh_key", fake_test_ssh_key)
                ok_test = await client.post(
                    "/api/v1/ssh-keys/test",
                    headers=headers,
                    json={"repo_url": "git@github.com:org/repo.git"},
                )
                assert ok_test.status_code == 200
                assert ok_test.json()["success"] is True
                assert len(captured_test_args) == 1
                assert captured_test_args[0][0] == "git@github.com:org/repo.git"
                assert "BEGIN RSA PRIVATE KEY" in captured_test_args[0][1]

                # /test with mismatched real keypair returns success=False without calling ssh
                _, other_pub = SSHKeyService.generate_rsa_key(2048)
                async with sessions() as db:
                    cfg = await db.scalar(select(UserConfig).where(UserConfig.user_id == "owner"))
                    data = json.loads(cfg.other_config)
                    data["sshPublicKey"] = other_pub
                    cfg.other_config = json.dumps(data)
                    await db.commit()

                mismatch = await client.post(
                    "/api/v1/ssh-keys/test",
                    headers=headers,
                    json={"repo_url": "git@github.com:org/repo.git"},
                )
                assert mismatch.status_code == 200
                assert mismatch.json()["success"] is False
                assert "不匹配" in mismatch.json()["message"]
                assert len(captured_test_args) == 1

                # Missing sshPrivateKey inside existing other_config -> 404
                no_priv = await client.post(
                    "/api/v1/ssh-keys/test",
                    headers=_auth_headers("member"),
                    json={"repo_url": "git@github.com:org/repo.git"},
                )
                assert no_priv.status_code == 404

                # DELETE removes ssh keys while preserving other_config fields
                del_res = await client.delete("/api/v1/ssh-keys/", headers=headers)
                assert del_res.status_code == 200
                async with sessions() as db:
                    cfg = await db.scalar(select(UserConfig).where(UserConfig.user_id == "owner"))
                    rem = json.loads(cfg.other_config)
                    assert "sshPrivateKey" not in rem
                    assert "sshPublicKey" not in rem
                    assert rem["theme"] == "dark"

                # known-hosts: non-admin rejected (403), admin clears real file on disk
                assert (
                    await client.delete("/api/v1/ssh-keys/known-hosts", headers=headers)
                ).status_code == 403

                ssh_dir = tmp_path / "ssh"
                ssh_dir.mkdir(parents=True, exist_ok=True)
                known_hosts = ssh_dir / "known_hosts"
                known_hosts.write_text("github.com ssh-rsa AAAA...\n", encoding="utf-8")

                kh_ok = await client.delete(
                    "/api/v1/ssh-keys/known-hosts", headers=_auth_headers("sys_admin")
                )
                assert kh_ok.status_code == 200
                assert kh_ok.json()["success"] is True
                assert known_hosts.read_text(encoding="utf-8") == ""
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_ssh_key_error_paths_return_500_without_leaking_details(
        self, monkeypatch: pytest.MonkeyPatch, public_git_dns
    ):
        engine, sessions, app = await _create_env()
        try:
            async with sessions() as db:
                db.add(UserConfig(user_id="owner", llm_config="{}", other_config="{bad-json"))
                await db.commit()

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                headers = _auth_headers("owner")
                # Corrupt JSON triggers 500 across get/delete/test/generate
                for method, path, kwargs in (
                    ("GET", "/api/v1/ssh-keys/", {}),
                    ("DELETE", "/api/v1/ssh-keys/", {}),
                    (
                        "POST",
                        "/api/v1/ssh-keys/test",
                        {"json": {"repo_url": "git@github.com:org/repo.git"}},
                    ),
                ):
                    res = await client.request(method, path, headers=headers, **kwargs)
                    assert res.status_code == 500
                    assert "bad-json" not in res.text

                monkeypatch.setattr(
                    ssh_keys_ep.SSHKeyService,
                    "generate_rsa_key",
                    staticmethod(
                        lambda **_kw: (_ for _ in ()).throw(RuntimeError("internal-boom"))
                    ),
                )
                gen_err = await client.post("/api/v1/ssh-keys/generate", headers=headers)
                assert gen_err.status_code == 500
                assert "internal-boom" not in gen_err.text

                monkeypatch.setattr(ssh_keys_ep, "clear_known_hosts", lambda: False)
                kh_false = await client.delete(
                    "/api/v1/ssh-keys/known-hosts", headers=_auth_headers("sys_admin")
                )
                assert kh_false.status_code == 500

                monkeypatch.setattr(
                    ssh_keys_ep,
                    "clear_known_hosts",
                    lambda: (_ for _ in ()).throw(OSError("disk-err")),
                )
                kh_exc = await client.delete(
                    "/api/v1/ssh-keys/known-hosts", headers=_auth_headers("sys_admin")
                )
                assert kh_exc.status_code == 500
                assert "disk-err" not in kh_exc.text
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# 2. governance.py
# ---------------------------------------------------------------------------


class TestGovernanceEndpoints:
    @pytest.mark.asyncio
    async def test_global_overview_suppressions_trend_and_reachable_sca(self, tmp_path: Path):
        engine, sessions, app = await _create_env()
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                # Empty accessible projects returns zeroed overview
                empty_ov = await client.get(
                    "/api/v1/projects/overview/governance", headers=_auth_headers("outsider")
                )
                assert empty_ov.status_code == 200
                assert empty_ov.json()["total_projects"] == 0
                assert empty_ov.json()["active_findings"] == 0
                assert empty_ov.json()["top_priority_findings"] == []

            now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
            naive_earlier = datetime(2026, 5, 31, 12, 0)
            async with sessions() as db:
                p_main = Project(id="p-gov-1", name="Main App", source_type="zip", owner_id="owner")
                p_shared = Project(
                    id="p-gov-2", name="Shared App", source_type="zip", owner_id="proj_admin"
                )
                p_deleted = Project(
                    id="p-gov-del",
                    name="Deleted App",
                    source_type="zip",
                    owner_id="owner",
                    is_active=False,
                )
                p_private = Project(
                    id="p-gov-priv", name="Private App", source_type="zip", owner_id="outsider"
                )
                db.add_all(
                    [
                        p_main,
                        p_shared,
                        p_deleted,
                        p_private,
                        ProjectMember(project_id=p_main.id, user_id="viewer", role="viewer"),
                        ProjectMember(project_id=p_main.id, user_id="member", role="member"),
                        ProjectMember(project_id=p_shared.id, user_id="owner", role="viewer"),
                    ]
                )
                await db.flush()

                # Older completed task + latest completed task (recon_model.reachable_sca) + newer running task
                t_old = AgentTask(
                    id="t-old",
                    project_id=p_main.id,
                    created_by="owner",
                    status=AgentTaskStatus.COMPLETED,
                    created_at=naive_earlier,
                    audit_plan={"audit_domain": "security"},
                    repo_stats={"reachable_sca": {"summary": {"total_dependencies": 99}}},
                )
                t_main = AgentTask(
                    id="t-main",
                    project_id=p_main.id,
                    created_by="owner",
                    status=AgentTaskStatus.PARTIAL,
                    created_at=now,
                    audit_plan={"audit_domain": "all"},
                    repo_stats={
                        "recon_model": {
                            "reachable_sca": {
                                "summary": {
                                    "total_dependencies": 5,
                                    "total_vulnerabilities": 2,
                                    "reachable_confirmed": 1,
                                    "imported_only": 1,
                                    "unreachable_dependency": 0,
                                }
                            }
                        }
                    },
                )
                t_shared = AgentTask(
                    id="t-shared",
                    project_id=p_shared.id,
                    created_by="proj_admin",
                    status=AgentTaskStatus.COMPLETED,
                    created_at=now,
                    repo_stats={
                        "reachable_sca": {
                            "summary": {
                                "total_dependencies": 3,
                                "total_vulnerabilities": 1,
                                "reachable_confirmed": 1,
                                "imported_only": 0,
                                "unreachable_dependency": 0,
                            }
                        }
                    },
                )
                p_nosca = Project(
                    id="p-gov-nosca", name="No SCA App", source_type="zip", owner_id="owner"
                )
                db.add(p_nosca)
                await db.flush()
                t_nosca_1 = AgentTask(
                    id="t-nosca-1",
                    project_id=p_nosca.id,
                    created_by="owner",
                    status=AgentTaskStatus.COMPLETED,
                    created_at=naive_earlier,
                    repo_stats=None,
                )
                t_nosca_2 = AgentTask(
                    id="t-nosca-2",
                    project_id=p_nosca.id,
                    created_by="owner",
                    status=AgentTaskStatus.COMPLETED,
                    created_at=now,
                    repo_stats={"other": 1},
                )
                t_del = AgentTask(
                    id="t-del",
                    project_id=p_deleted.id,
                    created_by="owner",
                    status=AgentTaskStatus.COMPLETED,
                    created_at=now,
                )
                t_priv = AgentTask(
                    id="t-priv",
                    project_id=p_private.id,
                    created_by="outsider",
                    status=AgentTaskStatus.COMPLETED,
                    created_at=now,
                )
                db.add_all([t_old, t_main, t_shared, t_nosca_1, t_nosca_2, t_del, t_priv])
                await db.flush()

                f_crit = AgentFinding(
                    id="f-crit",
                    task_id=t_main.id,
                    vulnerability_type="rce",
                    severity="critical",
                    title=f"RCE with leaked {_SYNTHETIC_API_KEY}",
                    file_path="./src/rce.py",
                    line_start=12,
                    code_snippet="eval(cmd)",
                    verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
                    created_at=naive_earlier,
                )
                f_supp = AgentFinding(
                    id="f-supp",
                    task_id=t_main.id,
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="Suppressed SQLi",
                    file_path="src/db.py",
                    line_start=5,
                    code_snippet="cur.execute(q)",
                    created_at=now,
                )
                f_qual = AgentFinding(
                    id="f-qual",
                    task_id=t_main.id,
                    vulnerability_type="complexity",
                    severity="medium",
                    title="Complex helper",
                    file_path="src/util.py",
                    finding_metadata={"issue_domain": "quality"},
                    created_at=now,
                )
                f_perf = AgentFinding(
                    id="f-perf",
                    task_id=t_shared.id,
                    vulnerability_type="n_plus_one",
                    severity="high",
                    title="Slow N+1 query",
                    file_path="src/list.py",
                    verification_tier=VerificationTier.TIER_C_STATIC,
                    created_at=now,
                )
                f_notime = AgentFinding(
                    id="f-notime",
                    task_id=t_nosca_2.id,
                    vulnerability_type="ssrf",
                    severity="high",
                    title="High no timestamp",
                    file_path="src/net.py",
                    verification_tier=VerificationTier.UNVERIFIED,
                    created_at=None,
                )
                f_fp = AgentFinding(
                    id="f-fp",
                    task_id=t_main.id,
                    vulnerability_type="xss",
                    severity="critical",
                    title="Rejected FP",
                    file_path="src/ui.py",
                    critic_verdict=CriticVerdict.REJECTED_FP,
                )
                f_del = AgentFinding(
                    id="f-del",
                    task_id=t_del.id,
                    vulnerability_type="rce",
                    severity="critical",
                    title="Deleted proj finding",
                    file_path="del.py",
                )
                f_priv = AgentFinding(
                    id="f-priv",
                    task_id=t_priv.id,
                    vulnerability_type="rce",
                    severity="critical",
                    title="Private proj finding",
                    file_path="priv.py",
                )
                db.add_all([f_crit, f_supp, f_qual, f_perf, f_notime, f_fp, f_del, f_priv])
                await db.commit()

            # Build real ZIP archive for reachable-sca
            zip_file = tmp_path / "src.zip"
            zip_file.write_bytes(
                _make_zip_bytes(
                    {
                        "repo/requirements.txt": "PyYAML==5.3\nparamiko==3.3.0\n",
                        "repo/main.py": "import yaml\ndef parse(s):\n    return yaml.load(s)\n",
                    }
                )
            )
            await save_project_zip(p_main.id, str(zip_file), "src.zip", owner_id="owner")

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                owner_h = _auth_headers("owner")
                viewer_h = _auth_headers("viewer")
                member_h = _auth_headers("member")
                outsider_h = _auth_headers("outsider")

                # Viewer denied creating/deleting suppressions, member allowed (TRIAGE)
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_main.id}/suppressions",
                        headers=viewer_h,
                        json={"fingerprint": "fp-x", "status": "wont_fix"},
                    )
                ).status_code == 403

                # Missing both fingerprint and (task_id, finding_id) -> 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_main.id}/suppressions",
                        headers=member_h,
                        json={"status": "false_positive"},
                    )
                ).status_code == 400

                # Cross-project finding lookup -> 404
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_main.id}/suppressions",
                        headers=member_h,
                        json={
                            "task_id": "t-priv",
                            "finding_id": "f-priv",
                            "status": "false_positive",
                        },
                    )
                ).status_code == 404

                # Invalid expires_at string -> 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_main.id}/suppressions",
                        headers=member_h,
                        json={
                            "fingerprint": "fp-bad-date",
                            "status": "wont_fix",
                            "expires_at": "not-a-timestamp",
                        },
                    )
                ).status_code == 400

                # Create active suppression derived from f-supp + expired suppression with datetime
                supp_res = await client.post(
                    f"/api/v1/projects/{p_main.id}/suppressions",
                    headers=member_h,
                    json={
                        "task_id": "t-main",
                        "finding_id": "f-supp",
                        "status": "accepted_risk",
                        "reason": f"Mitigated key={_SYNTHETIC_API_KEY}",
                        "expires_at": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
                    },
                )
                assert supp_res.status_code == 200, supp_res.text
                supp_rule = supp_res.json()
                assert _SYNTHETIC_API_KEY not in supp_rule["reason"]
                assert supp_rule["fingerprint"] == compute_finding_fingerprint(
                    {
                        "file_path": "src/db.py",
                        "vulnerability_type": "sql_injection",
                        "code_snippet": "cur.execute(q)",
                    }
                )

                expired_res = await client.post(
                    f"/api/v1/projects/{p_main.id}/suppressions",
                    headers=member_h,
                    json={
                        "fingerprint": "fp-expired",
                        "status": "wont_fix",
                        "expires_at": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
                    },
                )
                assert expired_res.status_code == 200

                # List suppressions with active_only toggle
                all_supps = await client.get(
                    f"/api/v1/projects/{p_main.id}/suppressions", headers=viewer_h
                )
                active_supps = await client.get(
                    f"/api/v1/projects/{p_main.id}/suppressions?active_only=true",
                    headers=viewer_h,
                )
                assert all_supps.json()["total"] == 2
                assert active_supps.json()["total"] == 1

                # Global governance overview aggregates accessible active projects only
                ov_res = await client.get("/api/v1/projects/overview/governance", headers=owner_h)
                assert ov_res.status_code == 200, ov_res.text
                ov = ov_res.json()
                assert ov["total_projects"] == 3
                assert ov["active_findings"] == 4  # f_crit, f_qual, f_perf, f_notime
                assert ov["suppressed_findings"] == 1  # f_supp
                assert ov["suppression_reduction_pct"] == 20.0
                assert ov["by_domain"] == {"security": 2, "quality": 1, "performance": 1}
                assert ov["by_severity"]["critical"] == 1
                assert ov["by_severity"]["high"] == 2
                assert ov["by_severity"]["medium"] == 1
                assert ov["reachable_sca_summary"] == {
                    "total_dependencies": 8,
                    "total_vulnerabilities": 3,
                    "reachable_confirmed": 2,
                    "imported_only": 1,
                    "unreachable_dependency": 0,
                    "projects_with_sca": 2,
                }
                top = ov["top_priority_findings"]
                assert [item["id"] for item in top] == ["f-crit", "f-perf", "f-notime"]
                assert _SYNTHETIC_API_KEY not in top[0]["title"]
                assert "[REDACTED]" in top[0]["title"]
                assert top[0]["file_path"] == "src/rce.py"

                # Health trend: outsider 403, invalid limit 422, valid returns trend points
                assert (
                    await client.get(
                        f"/api/v1/projects/{p_main.id}/health-trend", headers=outsider_h
                    )
                ).status_code == 403
                assert (
                    await client.get(
                        f"/api/v1/projects/{p_main.id}/health-trend?limit=0", headers=viewer_h
                    )
                ).status_code == 422
                trend = await client.get(
                    f"/api/v1/projects/{p_main.id}/health-trend", headers=viewer_h
                )
                assert trend.status_code == 200
                pts = trend.json()["points"]
                assert [p["task_id"] for p in pts] == ["t-old", "t-main"]
                assert pts[1]["suppressed_count"] == 1
                assert pts[1]["active_count"] == 2  # f_crit + f_qual

                # Reachable SCA on ZIP workspace
                sca = await client.get(
                    f"/api/v1/projects/{p_main.id}/reachable-sca", headers=viewer_h
                )
                assert sca.status_code == 200
                cves = {f["cve_id"]: f["reachability"] for f in sca.json()["findings"]}
                assert cves["CVE-2020-14343"] == "reachable_confirmed"
                assert cves["CVE-2023-48795"] == "unreachable_dependency"

                # Reachable SCA on project with missing ZIP -> 404
                sca_missing = await client.get(
                    f"/api/v1/projects/{p_shared.id}/reachable-sca", headers=owner_h
                )
                assert sca_missing.status_code == 404

                # Delete suppression: viewer 403, unknown id 404, valid 200
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_main.id}/suppressions/{supp_rule['id']}",
                        headers=viewer_h,
                    )
                ).status_code == 403
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_main.id}/suppressions/missing-id",
                        headers=member_h,
                    )
                ).status_code == 404
                del_supp = await client.delete(
                    f"/api/v1/projects/{p_main.id}/suppressions/{supp_rule['id']}",
                    headers=member_h,
                )
                assert del_supp.status_code == 200
                assert del_supp.json() == {"deleted": True, "id": supp_rule["id"]}
                assert get_active_suppression_map(p_main.id) == {}
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# 3. members.py
# ---------------------------------------------------------------------------


class TestMembersEndpoints:
    @pytest.mark.asyncio
    async def test_member_crud_candidates_and_admin_role_guards(self):
        engine, sessions, app = await _create_env()
        try:
            async with sessions() as db:
                proj = Project(id="p-mem", name="Team Proj", source_type="zip", owner_id="owner")
                other = Project(
                    id="p-other", name="Other Proj", source_type="zip", owner_id="owner"
                )
                deleted_proj = Project(
                    id="p-del",
                    name="Deleted Proj",
                    source_type="zip",
                    owner_id="owner",
                    is_active=False,
                )
                db.add_all([proj, other, deleted_proj])
                await db.flush()
                db.add_all(
                    [
                        ProjectMember(
                            id="pm-adm1", project_id=proj.id, user_id="proj_admin", role="admin"
                        ),
                        ProjectMember(
                            id="pm-mem1", project_id=proj.id, user_id="member", role="member"
                        ),
                        ProjectMember(
                            id="pm-view1", project_id=proj.id, user_id="viewer", role="viewer"
                        ),
                        ProjectMember(
                            id="pm-other", project_id=other.id, user_id="viewer", role="viewer"
                        ),
                    ]
                )
                await db.commit()

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                owner_h = _auth_headers("owner")
                padmin_h = _auth_headers("proj_admin")
                member_h = _auth_headers("member")
                viewer_h = _auth_headers("viewer")
                outsider_h = _auth_headers("outsider")
                sys_h = _auth_headers("sys_admin")

                # Soft-deleted project blocks member read for non-owner and owner without allow_inactive
                assert (
                    await client.get(f"/api/v1/projects/{deleted_proj.id}/members", headers=owner_h)
                ).status_code == 403
                assert (
                    await client.get("/api/v1/projects/missing/members", headers=owner_h)
                ).status_code == 404

                # List members RBAC
                assert (
                    await client.get(f"/api/v1/projects/{proj.id}/members", headers=outsider_h)
                ).status_code == 403
                mem_list = await client.get(f"/api/v1/projects/{proj.id}/members", headers=viewer_h)
                assert mem_list.status_code == 200
                assert {m["user_id"] for m in mem_list.json()} == {
                    "proj_admin",
                    "member",
                    "viewer",
                }

                # Candidates: viewer/member denied; whitespace q -> 400; LIKE meta-chars escaped
                assert (
                    await client.get(
                        f"/api/v1/projects/{proj.id}/member-candidates?q=example",
                        headers=member_h,
                    )
                ).status_code == 403
                assert (
                    await client.get(
                        f"/api/v1/projects/{proj.id}/member-candidates?q=%20%20%20",
                        headers=owner_h,
                    )
                ).status_code == 400
                cand = await client.get(
                    f"/api/v1/projects/{proj.id}/member-candidates",
                    params={"q": r"%_\T"},
                    headers=padmin_h,
                )
                assert cand.status_code == 200
                assert [c["id"] for c in cand.json()] == ["outsider"]

                # Project admin CANNOT add an admin (403), CAN add viewer/member
                assert (
                    await client.post(
                        f"/api/v1/projects/{proj.id}/members",
                        headers=padmin_h,
                        json={"user_id": "outsider", "role": "admin"},
                    )
                ).status_code == 403

                # Validation errors on add
                for bad_body, expected in (
                    ({}, 400),
                    ({"user_id": "nonexistent"}, 404),
                    ({"user_id": "inactive"}, 400),
                    ({"user_id": "owner"}, 400),
                    ({"user_id": "viewer"}, 400),
                    ({"email": "INACTIVE@example.org"}, 400),
                ):
                    res = await client.post(
                        f"/api/v1/projects/{proj.id}/members",
                        headers=owner_h,
                        json=bad_body,
                    )
                    assert res.status_code == expected, (bad_body, res.text)

                # Owner adds second admin by case-insensitive email
                added_adm = await client.post(
                    f"/api/v1/projects/{proj.id}/members",
                    headers=owner_h,
                    json={"email": "OUTSIDER@EXAMPLE.ORG", "role": "admin"},
                )
                assert added_adm.status_code == 200
                second_adm_id = added_adm.json()["id"]

                # Project admin role guards on PUT:
                # 1) Cannot edit another admin
                assert (
                    await client.put(
                        f"/api/v1/projects/{proj.id}/members/{second_adm_id}",
                        headers=padmin_h,
                        json={"role": "member"},
                    )
                ).status_code == 403
                # 2) Cannot promote member/viewer to admin
                assert (
                    await client.put(
                        f"/api/v1/projects/{proj.id}/members/pm-mem1",
                        headers=padmin_h,
                        json={"role": "admin"},
                    )
                ).status_code == 403
                # 3) CAN update viewer -> member + permissions JSON
                ok_upd = await client.put(
                    f"/api/v1/projects/{proj.id}/members/pm-view1",
                    headers=padmin_h,
                    json={"role": "member", "permissions": '{"scan": true}'},
                )
                assert ok_upd.status_code == 200
                assert ok_upd.json()["role"] == "member"
                assert ok_upd.json()["permissions"] == '{"scan": true}'

                # Cross-project member lookup -> 404
                assert (
                    await client.put(
                        f"/api/v1/projects/{proj.id}/members/pm-other",
                        headers=owner_h,
                        json={"role": "member"},
                    )
                ).status_code == 404

                # Project admin CANNOT remove another admin (403), CAN remove self
                assert (
                    await client.delete(
                        f"/api/v1/projects/{proj.id}/members/{second_adm_id}",
                        headers=padmin_h,
                    )
                ).status_code == 403
                assert (
                    await client.delete(
                        f"/api/v1/projects/{proj.id}/members/pm-adm1",
                        headers=padmin_h,
                    )
                ).status_code == 200

                # System admin can demote and remove remaining admin
                assert (
                    await client.put(
                        f"/api/v1/projects/{proj.id}/members/{second_adm_id}",
                        headers=sys_h,
                        json={"role": "viewer"},
                    )
                ).status_code == 200
                assert (
                    await client.delete(
                        f"/api/v1/projects/{proj.id}/members/{second_adm_id}",
                        headers=sys_h,
                    )
                ).status_code == 200
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# 4. automation.py
# ---------------------------------------------------------------------------


class TestAutomationEndpoints:
    @pytest.mark.asyncio
    async def test_webhooks_schedules_alert_channels_and_pr_review(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        engine, sessions, app = await _create_env()
        dispatched: list[str] = []

        async def _fake_dispatch(task_id: str) -> None:
            dispatched.append(task_id)

        monkeypatch.setattr(automation_ep, "_dispatch_task_async", _fake_dispatch)

        try:
            async with sessions() as db:
                p_active = Project(
                    id="p-auto",
                    name="Auto Proj",
                    source_type="repository",
                    repository_type="github",
                    repository_url="https://github.com/org/auto",
                    owner_id="owner",
                )
                p_deleted = Project(
                    id="p-auto-del",
                    name="Deleted Auto",
                    source_type="repository",
                    repository_type="github",
                    repository_url="https://github.com/org/del",
                    owner_id="owner",
                    is_active=False,
                )
                db.add_all([p_active, p_deleted])
                await db.flush()
                db.add_all(
                    [
                        ProjectMember(project_id=p_active.id, user_id="member", role="member"),
                        ProjectMember(project_id=p_active.id, user_id="viewer", role="viewer"),
                    ]
                )
                await db.commit()

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                owner_h = _auth_headers("owner")
                member_h = _auth_headers("member")
                viewer_h = _auth_headers("viewer")
                outsider_h = _auth_headers("outsider")

                # --- Webhooks CRUD validation & RBAC ---
                assert (
                    await client.get(f"/api/v1/projects/{p_active.id}/webhooks", headers=outsider_h)
                ).status_code == 403
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/webhooks",
                        headers=member_h,
                        json={"provider": "github", "name": "x", "secret": "12345678"},
                    )
                ).status_code == 403

                # Invalid name (control char / blank) and invalid branch -> 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/webhooks",
                        headers=owner_h,
                        json={"provider": "github", "name": "bad\x07", "secret": "whsec_12345678"},
                    )
                ).status_code == 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/webhooks",
                        headers=owner_h,
                        json={
                            "provider": "github",
                            "name": "Bad Branch",
                            "secret": "whsec_12345678",
                            "target_branch": "--upload-pack",
                        },
                    )
                ).status_code == 400

                wh_secret = "whsec_super_secret_9988"
                wh_secret_2 = "whsec_rotated_secret_7766"
                wh_token = "ghp_superSecretTokenValue9988"
                wh_create = await client.post(
                    f"/api/v1/projects/{p_active.id}/webhooks",
                    headers=owner_h,
                    json={
                        "provider": "github",
                        "name": "Main Hook",
                        "secret": wh_secret,
                        "pr_token": wh_token,
                        "target_branch": "   ",
                        "audit_domain": "quality",
                    },
                )
                assert wh_create.status_code == 201
                wh_id = wh_create.json()["id"]
                assert wh_create.json()["has_pr_token"] is True
                assert wh_create.json()["target_branch"] is None
                assert wh_secret not in wh_create.text
                assert wh_token not in wh_create.text

                # List webhooks redacts secrets
                wh_list = await client.get(
                    f"/api/v1/projects/{p_active.id}/webhooks", headers=viewer_h
                )
                assert wh_list.status_code == 200
                assert len(wh_list.json()) == 1
                assert wh_secret not in wh_list.text

                # PATCH updates fields, rotates secret, clears pr_token via clear_pr_token
                wh_patch = await client.patch(
                    f"/api/v1/projects/{p_active.id}/webhooks/{wh_id}",
                    headers=owner_h,
                    json={
                        "name": "Main Hook V2",
                        "enabled": True,
                        "auto_comment_pr": True,
                        "audit_profile": "deep",
                        "target_branch": "main",
                        "secret": wh_secret_2,
                        "clear_pr_token": True,
                        "audit_domain": "performance",
                    },
                )
                assert wh_patch.status_code == 200
                assert wh_patch.json()["has_pr_token"] is False
                assert wh_patch.json()["audit_domain"] == "performance"
                assert wh_secret_2 not in wh_patch.text

                # Set token and clear via whitespace pr_token, missing webhook -> 404
                wh_set_tok = await client.patch(
                    f"/api/v1/projects/{p_active.id}/webhooks/{wh_id}",
                    headers=owner_h,
                    json={"pr_token": wh_token},
                )
                assert wh_set_tok.json()["has_pr_token"] is True
                wh_clear = await client.patch(
                    f"/api/v1/projects/{p_active.id}/webhooks/{wh_id}",
                    headers=owner_h,
                    json={"pr_token": "   "},
                )
                assert wh_clear.status_code == 200
                assert wh_clear.json()["has_pr_token"] is False
                assert (
                    await client.patch(
                        f"/api/v1/projects/{p_active.id}/webhooks/missing",
                        headers=owner_h,
                        json={"name": "Nope"},
                    )
                ).status_code == 404

                # Create disabled + GitLab webhooks to test receiver paths
                gl_secret = "gl_hook_secret_123456"
                gl_create = await client.post(
                    f"/api/v1/projects/{p_active.id}/webhooks",
                    headers=owner_h,
                    json={"provider": "gitlab", "name": "GL Hook", "secret": gl_secret},
                )
                assert gl_create.status_code == 201
                gl_id = gl_create.json()["id"]

                # --- Public webhook receiver boundary & soft-deleted project rejection ---
                pr_payload = {
                    "action": "opened",
                    "pull_request": {
                        "number": 11,
                        "base": {"ref": "main"},
                        "head": {"ref": "feat/ok", "sha": "not-a-valid-sha"},
                    },
                    "repository": {
                        "full_name": "org/auto",
                        "html_url": "https://github.com/org/auto",
                    },
                }
                pr_bytes = json.dumps(pr_payload).encode("utf-8")

                # Unsupported provider -> 400
                assert (
                    await client.post(f"/api/v1/webhooks/bitbucket/{p_active.id}", content=pr_bytes)
                ).status_code == 400

                # Webhook with undecryptable secret is skipped without crashing
                async with sessions() as db:
                    db.add(
                        ProjectWebhook(
                            id="wh-corrupt",
                            project_id=p_active.id,
                            provider="github",
                            name="Corrupt Hook",
                            encrypted_secret="gAAAAAcorrupt",
                            enabled=True,
                            created_by="owner",
                        )
                    )
                    await db.commit()

                # Missing auth header & invalid signature -> 401
                assert (
                    await client.post(
                        f"/api/v1/webhooks/github/{p_active.id}",
                        content=pr_bytes,
                        headers={"X-GitHub-Event": "pull_request"},
                    )
                ).status_code == 401
                assert (
                    await client.post(
                        f"/api/v1/webhooks/github/{p_active.id}",
                        content=pr_bytes,
                        headers={
                            "X-GitHub-Event": "pull_request",
                            "X-Hub-Signature-256": _gh_sig(wh_secret, pr_bytes),
                        },
                    )
                ).status_code == 401

                # Size cap exceeded -> 413
                monkeypatch.setattr(automation_ep, "_MAX_WEBHOOK_BODY_BYTES", 64)
                assert (
                    await client.post(
                        f"/api/v1/webhooks/github/{p_active.id}",
                        content=pr_bytes,
                        headers={
                            "X-GitHub-Event": "pull_request",
                            "X-Hub-Signature-256": _gh_sig(wh_secret_2, pr_bytes),
                        },
                    )
                ).status_code == 413
                monkeypatch.setattr(automation_ep, "_MAX_WEBHOOK_BODY_BYTES", 5 * 1024 * 1024)

                # Invalid JSON and non-object JSON -> 400
                for raw_bad in (b"{broken", b"[1, 2, 3]"):
                    assert (
                        await client.post(
                            f"/api/v1/webhooks/github/{p_active.id}",
                            content=raw_bad,
                            headers={
                                "X-GitHub-Event": "pull_request",
                                "X-Hub-Signature-256": _gh_sig(wh_secret_2, raw_bad),
                            },
                        )
                    ).status_code == 400

                # Ignored ping event (202), branch mismatch (202), unsafe git ref (400)
                ping_res = await client.post(
                    f"/api/v1/webhooks/github/{p_active.id}",
                    content=b'{"zen":"ok"}',
                    headers={
                        "X-GitHub-Event": "ping",
                        "X-Hub-Signature-256": _gh_sig(wh_secret_2, b'{"zen":"ok"}'),
                    },
                )
                assert ping_res.status_code == 202 and ping_res.json()["status"] == "ignored"

                other_br = json.dumps(
                    {
                        **pr_payload,
                        "pull_request": {
                            "number": 12,
                            "base": {"ref": "develop"},
                            "head": {"ref": "feat/x"},
                        },
                    }
                ).encode("utf-8")
                br_res = await client.post(
                    f"/api/v1/webhooks/github/{p_active.id}",
                    content=other_br,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-Hub-Signature-256": _gh_sig(wh_secret_2, other_br),
                    },
                )
                assert br_res.status_code == 202 and br_res.json()["status"] == "ignored_branch"

                bad_ref = json.dumps(
                    {
                        **pr_payload,
                        "pull_request": {
                            "number": 13,
                            "base": {"ref": "main"},
                            "head": {"ref": "--upload-pack"},
                        },
                    }
                ).encode("utf-8")
                assert (
                    await client.post(
                        f"/api/v1/webhooks/github/{p_active.id}",
                        content=bad_ref,
                        headers={
                            "X-GitHub-Event": "pull_request",
                            "X-Hub-Signature-256": _gh_sig(wh_secret_2, bad_ref),
                        },
                    )
                ).status_code == 400

                # GitLab MR receiver
                gl_body = json.dumps(
                    {
                        "object_attributes": {
                            "action": "open",
                            "iid": 3,
                            "target_branch": "main",
                            "source_branch": "fix/gl",
                            "last_commit": {"id": "b" * 40},
                        },
                        "project": {"path_with_namespace": "org/auto"},
                    }
                ).encode("utf-8")
                assert (
                    await client.post(
                        f"/api/v1/webhooks/gitlab/{p_active.id}",
                        content=gl_body,
                        headers={
                            "X-Gitlab-Event": "Merge Request Hook",
                            "X-Gitlab-Token": gl_secret,
                        },
                    )
                ).status_code == 202

                # Valid webhook delivery creates AgentTask (invalid head_sha normalized to None)
                ok_hook = await client.post(
                    f"/api/v1/webhooks/github/{p_active.id}",
                    content=pr_bytes,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-Hub-Signature-256": _gh_sig(wh_secret_2, pr_bytes),
                    },
                )
                assert ok_hook.status_code == 202
                created_task_id = ok_hook.json()["task_id"]
                assert created_task_id in dispatched
                async with sessions() as db:
                    task_row = await db.get(AgentTask, created_task_id)
                    assert task_row is not None
                    assert task_row.commit_sha is None
                    assert task_row.audit_plan == {"audit_domain": "performance"}

                # Soft-deleted project with valid signed active webhook MUST be rejected with 404!
                del_secret = "whsec_deleted_proj_123456"
                async with sessions() as db:
                    db.add(
                        ProjectWebhook(
                            id="wh-del",
                            project_id=p_deleted.id,
                            provider="github",
                            name="Deleted Proj Hook",
                            encrypted_secret=encryption.encrypt_sensitive_data(del_secret),
                            enabled=True,
                            created_by="owner",
                        )
                    )
                    await db.commit()
                dispatched_before = len(dispatched)
                del_hook_res = await client.post(
                    f"/api/v1/webhooks/github/{p_deleted.id}",
                    content=pr_bytes,
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-Hub-Signature-256": _gh_sig(del_secret, pr_bytes),
                    },
                )
                assert del_hook_res.status_code == 404
                assert len(dispatched) == dispatched_before

                # Delete GitLab webhook & missing webhook -> 404
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_active.id}/webhooks/missing", headers=owner_h
                    )
                ).status_code == 404
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_active.id}/webhooks/{gl_id}", headers=owner_h
                    )
                ).status_code == 200

                # --- Schedules CRUD, validation, run-now & cleanup ---
                assert (
                    await client.get(f"/api/v1/projects/{p_active.id}/schedules", headers=viewer_h)
                ).status_code == 200
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/schedules",
                        headers=owner_h,
                        json={"name": "Bad\nName", "cron_expr": "0 * * * *"},
                    )
                ).status_code == 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/schedules",
                        headers=owner_h,
                        json={"name": "Bad Cron", "cron_expr": "99 * * * *"},
                    )
                ).status_code == 400
                sc_disabled = await client.post(
                    f"/api/v1/projects/{p_active.id}/schedules",
                    headers=owner_h,
                    json={
                        "name": "Paused",
                        "cron_expr": "0 4 * * *",
                        "enabled": False,
                        "audit_domain": "quality",
                    },
                )
                assert sc_disabled.status_code == 201
                sc_id = sc_disabled.json()["id"]
                assert sc_disabled.json()["next_run_at"] is None

                # Invalid cron & missing schedule on PATCH -> 400/404; update name/branch/profile/enabled
                assert (
                    await client.patch(
                        f"/api/v1/projects/{p_active.id}/schedules/missing",
                        headers=owner_h,
                        json={"name": "X"},
                    )
                ).status_code == 404
                assert (
                    await client.patch(
                        f"/api/v1/projects/{p_active.id}/schedules/{sc_id}",
                        headers=owner_h,
                        json={"cron_expr": "99 * * * *"},
                    )
                ).status_code == 400
                sc_enabled = await client.patch(
                    f"/api/v1/projects/{p_active.id}/schedules/{sc_id}",
                    headers=owner_h,
                    json={
                        "name": "Nightly V2",
                        "branch": "main",
                        "audit_profile": "quick",
                        "enabled": True,
                        "audit_domain": "security",
                    },
                )
                assert sc_enabled.status_code == 200
                assert sc_enabled.json()["next_run_at"] is not None
                assert sc_enabled.json()["audit_domain"] == "security"
                sc_re_disabled = await client.patch(
                    f"/api/v1/projects/{p_active.id}/schedules/{sc_id}",
                    headers=owner_h,
                    json={"enabled": False},
                )
                assert sc_re_disabled.json()["next_run_at"] is None

                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/schedules/missing/run-now",
                        headers=member_h,
                    )
                ).status_code == 404
                run_now = await client.post(
                    f"/api/v1/projects/{p_active.id}/schedules/{sc_id}/run-now",
                    headers=member_h,
                )
                assert run_now.status_code == 202
                assert run_now.json()["task_id"] in dispatched

                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_active.id}/schedules/missing", headers=owner_h
                    )
                ).status_code == 404
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_active.id}/schedules/{sc_id}", headers=owner_h
                    )
                ).status_code == 200
                assert get_automation_domain(p_active.id, "schedules", sc_id) == "security"

                # --- Alert Channels CRUD & secret clearing ---
                monkeypatch.setattr(
                    "app.services.outbound_notify.socket.getaddrinfo",
                    lambda host, port, **_kw: [(2, 1, 6, "", ("93.184.216.34", port))],
                )
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/alert-channels",
                        headers=owner_h,
                        json={
                            "name": "SSRF",
                            "provider": "generic",
                            "url": "https://127.0.0.1/hook",
                        },
                    )
                ).status_code == 400
                ch_res = await client.post(
                    f"/api/v1/projects/{p_active.id}/alert-channels",
                    headers=owner_h,
                    json={
                        "name": "Slack",
                        "provider": "slack",
                        "url": "https://hooks.slack.com/services/T000/B000/SECRETTOKEN1234",
                        "secret": "alert_secret_123456",
                    },
                )
                assert ch_res.status_code == 201
                ch_id = ch_res.json()["id"]
                assert "SECRETTOKEN1234" not in ch_res.text
                assert "alert_secret_123456" not in ch_res.text
                assert (
                    await client.get(
                        f"/api/v1/projects/{p_active.id}/alert-channels", headers=viewer_h
                    )
                ).status_code == 200

                assert (
                    await client.patch(
                        f"/api/v1/projects/{p_active.id}/alert-channels/{ch_id}",
                        headers=owner_h,
                        json={"url": "http://10.0.0.1/hook"},
                    )
                ).status_code == 400
                ch_upd = await client.patch(
                    f"/api/v1/projects/{p_active.id}/alert-channels/{ch_id}",
                    headers=owner_h,
                    json={"name": "Slack V2", "clear_secret": True},
                )
                assert ch_upd.status_code == 200
                assert ch_upd.json()["has_secret"] is False

                assert (
                    await client.patch(
                        f"/api/v1/projects/{p_active.id}/alert-channels/missing",
                        headers=owner_h,
                        json={"name": "X"},
                    )
                ).status_code == 404
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_active.id}/alert-channels/missing", headers=owner_h
                    )
                ).status_code == 404
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/alert-channels/missing/test",
                        headers=owner_h,
                    )
                ).status_code == 404

                monkeypatch.setattr(
                    automation_ep,
                    "send_alert_channel",
                    AsyncMock(return_value={"channel_id": ch_id, "sent": True, "status_code": 200}),
                )
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_active.id}/alert-channels/{ch_id}/test",
                        headers=owner_h,
                    )
                ).status_code == 200
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_active.id}/alert-channels/{ch_id}",
                        headers=owner_h,
                    )
                ).status_code == 200

                # --- PR review: explicit baseline_task_id FP filtering + errors + live audit ---
                assert (
                    await client.post(
                        "/api/v1/agent-tasks/missing-task/pr-review",
                        headers=owner_h,
                        json={"provider": "github", "repo": "org/auto", "pr_number": 1},
                    )
                ).status_code == 404

                t_base_id = str(uuid4())
                t_curr_id = str(uuid4())
                async with sessions() as db:
                    db.add_all(
                        [
                            AgentTask(
                                id=t_base_id,
                                project_id=p_active.id,
                                name="Baseline",
                                status=AgentTaskStatus.COMPLETED,
                                created_at=datetime(2026, 5, 1, tzinfo=UTC),
                                created_by="owner",
                            ),
                            AgentTask(
                                id=t_curr_id,
                                project_id=p_active.id,
                                name="Current",
                                status=AgentTaskStatus.COMPLETED,
                                commit_sha="a" * 40,
                                created_at=datetime(2026, 5, 2, tzinfo=UTC),
                                created_by="owner",
                            ),
                        ]
                    )
                    await db.flush()
                    # Baseline: f_known is accepted -> filters matching current finding;
                    # f_fp_rejected & f_fp_status are FP -> MUST NOT suppress matching current findings!
                    db.add_all(
                        [
                            AgentFinding(
                                id="b-known",
                                task_id=t_base_id,
                                vulnerability_type="sql_injection",
                                severity="high",
                                title="Known SQLi",
                                file_path="db.py",
                                code_snippet="execute(q)",
                                status=FindingStatus.CONFIRMED,
                            ),
                            AgentFinding(
                                id="b-rej-verdict",
                                task_id=t_base_id,
                                vulnerability_type="xss",
                                severity="high",
                                title="Prior Rejected FP",
                                file_path="ui.py",
                                code_snippet="render(x)",
                                critic_verdict=CriticVerdict.REJECTED_FP,
                            ),
                            AgentFinding(
                                id="b-rej-status",
                                task_id=t_base_id,
                                vulnerability_type="ssrf",
                                severity="high",
                                title="Prior Status FP",
                                file_path="fetch.py",
                                code_snippet="get(url)",
                                status=FindingStatus.FALSE_POSITIVE,
                            ),
                            AgentFinding(
                                id="c-known",
                                task_id=t_curr_id,
                                vulnerability_type="sql_injection",
                                severity="high",
                                title="Known SQLi",
                                file_path="db.py",
                                code_snippet="execute(q)",
                                status=FindingStatus.NEW,
                            ),
                            AgentFinding(
                                id="c-reappeared-1",
                                task_id=t_curr_id,
                                vulnerability_type="xss",
                                severity="high",
                                title="Prior Rejected FP",
                                file_path="ui.py",
                                code_snippet="render(x)",
                                status=FindingStatus.NEW,
                            ),
                            AgentFinding(
                                id="c-reappeared-2",
                                task_id=t_curr_id,
                                vulnerability_type="ssrf",
                                severity="high",
                                title="Prior Status FP",
                                file_path="fetch.py",
                                code_snippet="get(url)",
                                status=FindingStatus.NEW,
                            ),
                            AgentFinding(
                                id="c-supp",
                                task_id=t_curr_id,
                                vulnerability_type="idor",
                                severity="medium",
                                title="Suppressed IDOR",
                                file_path="api.py",
                                code_snippet="get_user(id)",
                                status=FindingStatus.NEW,
                            ),
                        ]
                    )
                    await db.commit()

                supp_fp = compute_finding_fingerprint(
                    {
                        "file_path": "api.py",
                        "vulnerability_type": "idor",
                        "code_snippet": "get_user(id)",
                    }
                )
                upsert_suppression(
                    p_active.id, fingerprint=supp_fp, status="accepted_risk", reason="intentional"
                )

                # Explicit baseline_task_id dry-run: c-known filtered, c-reappeared-1 & 2 kept!
                dry_res = await client.post(
                    f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                    headers=viewer_h,
                    json={
                        "provider": "github",
                        "repo": "org/auto",
                        "pr_number": 9,
                        "baseline_task_id": t_base_id,
                        "dry_run": True,
                        "only_new": True,
                    },
                )
                assert dry_res.status_code == 200, dry_res.text
                summary_text = dry_res.json()["summary_markdown"]
                assert "Prior Rejected FP" in summary_text
                assert "Prior Status FP" in summary_text
                assert "Known SQLi" not in summary_text
                assert "Suppressed IDOR" not in summary_text

                # Cross-project/missing baseline_task_id -> 404
                assert (
                    await client.post(
                        f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                        headers=viewer_h,
                        json={
                            "provider": "github",
                            "repo": "org/auto",
                            "pr_number": 9,
                            "baseline_task_id": "missing-baseline",
                            "dry_run": True,
                        },
                    )
                ).status_code == 404

                # Auto-baseline fallback (no baseline_task_id) also filters known & keeps FP
                auto_res = await client.post(
                    f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                    headers=viewer_h,
                    json={
                        "provider": "github",
                        "repo": "org/auto",
                        "pr_number": 9,
                        "dry_run": True,
                        "only_new": True,
                    },
                )
                assert auto_res.status_code == 200
                assert "Prior Rejected FP" in auto_res.json()["summary_markdown"]
                assert "Known SQLi" not in auto_res.json()["summary_markdown"]

                # Untrusted api_base rejected when dry_run=False
                assert (
                    await client.post(
                        f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                        headers=owner_h,
                        json={
                            "provider": "github",
                            "repo": "org/auto",
                            "pr_number": 9,
                            "api_base": "https://evil.example.com/api",
                            "dry_run": False,
                        },
                    )
                ).status_code == 400

                # Corrupt UserConfig JSON falls through gracefully to 400 (no token)
                async with sessions() as db:
                    db.add(UserConfig(user_id="owner", llm_config="{}", other_config="{bad"))
                    await db.commit()
                assert (
                    await client.post(
                        f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                        headers=owner_h,
                        json={
                            "provider": "github",
                            "repo": "org/auto",
                            "pr_number": 9,
                            "dry_run": False,
                        },
                    )
                ).status_code == 400

                # Valid UserConfig githubToken fallback when no webhook has pr_token
                async with sessions() as db:
                    uc = await db.scalar(select(UserConfig).where(UserConfig.user_id == "owner"))
                    uc.other_config = json.dumps(
                        encryption.encrypt_config(
                            {"githubToken": "ghp_userCfgFallbackToken123"},
                            encryption.SENSITIVE_OTHER_FIELDS,
                        )
                    )
                    await db.commit()
                captured_pub_tokens: list[str] = []

                async def _capture_pub(plan, **kw):
                    captured_pub_tokens.append(kw["token"])
                    return {
                        "dry_run": False,
                        "posted": True,
                        "provider": kw["provider"],
                        "repo": kw["repo"],
                        "pr_number": kw["pr_number"],
                        "inline_comments_count": 0,
                        "commit_status": None,
                    }

                monkeypatch.setattr(automation_ep, "publish_pr_review", _capture_pub)
                assert (
                    await client.post(
                        f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                        headers=owner_h,
                        json={
                            "provider": "github",
                            "repo": "org/auto",
                            "pr_number": 9,
                            "dry_run": False,
                        },
                    )
                ).status_code == 200
                assert captured_pub_tokens == ["ghp_userCfgFallbackToken123"]

                # Add active webhook with pr_token & test ValueError->400, RuntimeError->502, success+alert error swallow
                await client.patch(
                    f"/api/v1/projects/{p_active.id}/webhooks/{wh_id}",
                    headers=owner_h,
                    json={"pr_token": wh_token},
                )
                monkeypatch.setattr(
                    automation_ep,
                    "publish_pr_review",
                    AsyncMock(side_effect=ValueError("invalid repo")),
                )
                assert (
                    await client.post(
                        f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                        headers=owner_h,
                        json={
                            "provider": "github",
                            "repo": "org/auto",
                            "pr_number": 9,
                            "dry_run": False,
                        },
                    )
                ).status_code == 400

                monkeypatch.setattr(
                    automation_ep,
                    "publish_pr_review",
                    AsyncMock(side_effect=RuntimeError("upstream 502")),
                )
                assert (
                    await client.post(
                        f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                        headers=owner_h,
                        json={
                            "provider": "github",
                            "repo": "org/auto",
                            "pr_number": 9,
                            "dry_run": False,
                        },
                    )
                ).status_code == 502

                monkeypatch.setattr(
                    automation_ep,
                    "publish_pr_review",
                    AsyncMock(
                        return_value={
                            "dry_run": False,
                            "posted": True,
                            "provider": "github",
                            "repo": "org/auto",
                            "pr_number": 9,
                            "inline_comments_count": 0,
                            "commit_status": None,
                        }
                    ),
                )
                monkeypatch.setattr(
                    automation_ep,
                    "dispatch_task_alerts",
                    AsyncMock(side_effect=RuntimeError("alert boom")),
                )
                pub_ok = await client.post(
                    f"/api/v1/agent-tasks/{t_curr_id}/pr-review",
                    headers=owner_h,
                    json={
                        "provider": "github",
                        "repo": "org/auto",
                        "pr_number": 9,
                        "dry_run": False,
                    },
                )
                assert pub_ok.status_code == 200
                async with sessions() as db:
                    logs = (
                        await db.scalars(
                            select(SecurityAuditLog).where(
                                SecurityAuditLog.action == "pr_review.publish"
                            )
                        )
                    ).all()
                    assert len(logs) == 2
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# 5. database.py
# ---------------------------------------------------------------------------


class TestDatabaseEndpoints:
    @pytest.mark.asyncio
    async def test_export_import_validation_encryption_stats_and_retention(self, tmp_path: Path):
        engine, sessions, app = await _create_env()
        try:
            async with sessions() as db:
                p1 = Project(id="p-db-1", name="DB Proj", source_type="zip", owner_id="owner")
                p_other = Project(
                    id="p-db-other", name="Other Proj", source_type="zip", owner_id="outsider"
                )
                db.add_all([p1, p_other])
                await db.flush()
                t_own = AuditTask(
                    id="at-db-1",
                    project_id=p1.id,
                    created_by="owner",
                    task_type="zip",
                    status="completed",
                )
                t_other = AuditTask(
                    id="at-db-other",
                    project_id=p_other.id,
                    created_by="outsider",
                    task_type="zip",
                    status="pending",
                )
                db.add_all([t_own, t_other])
                await db.flush()
                db.add_all(
                    [
                        AuditIssue(
                            id="iss-1",
                            task_id=t_own.id,
                            file_path="a.py",
                            severity="critical",
                            issue_type="rce",
                            status="open",
                        ),
                        AuditIssue(
                            id="iss-2",
                            task_id=t_own.id,
                            file_path="b.py",
                            severity="low",
                            issue_type="style",
                            status="resolved",
                        ),
                        InstantAnalysis(
                            id="ana-1",
                            user_id="owner",
                            language="python",
                            issues_count=1,
                            quality_score=90.0,
                            analysis_time=0.5,
                            analysis_result=json.dumps({"ok": True}),
                        ),
                        ProjectMember(
                            id="pm-db", project_id=p_other.id, user_id="owner", role="viewer"
                        ),
                    ]
                )
                await db.commit()

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                owner_h = _auth_headers("owner")
                sys_h = _auth_headers("sys_admin")

                # Stats reflect owner's scope only
                stats = (await client.get("/api/v1/database/stats", headers=owner_h)).json()
                assert stats["total_projects"] == 1
                assert stats["completed_tasks"] == 1
                assert stats["total_issues"] == 2
                assert stats["open_issues"] == 1
                assert stats["resolved_issues"] == 1
                assert stats["critical_issues"] == 1
                assert stats["low_issues"] == 1
                assert stats["total_analyses"] == 1
                assert stats["total_members"] == 1
                assert stats["has_config"] is False

                # Health check healthy
                health = (await client.get("/api/v1/database/health", headers=owner_h)).json()
                assert health["status"] == "healthy"
                assert health["database_connected"] is True
                assert health["total_records"] == 3

                # Import invalid payloads & access boundaries
                async def _post_import(payload_bytes: bytes):
                    return await client.post(
                        "/api/v1/database/import",
                        headers=owner_h,
                        files={"file": ("backup.json", payload_bytes, "application/json")},
                    )

                assert (await _post_import(b"not-json")).status_code == 400
                assert (await _post_import(b'{"missing_data": 1}')).status_code == 400
                assert (
                    await _post_import(json.dumps({"data": {"user": {"id": "outsider"}}}).encode())
                ).status_code == 403
                assert (
                    await _post_import(
                        json.dumps({"data": {"version": "9.0", "user": {"id": "owner"}}}).encode()
                    )
                ).status_code == 400

                # Bad timestamps, invalid project ID, invalid repo URL, invalid config schema, undecryptable Fernet blob
                bad_payloads = [
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "projects": [{"id": "../escape", "name": "Bad"}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "projects": [
                            {"id": "p-bad-ts", "name": "BadTs", "created_at": "not-a-date"}
                        ],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "projects": [
                            {
                                "id": "p-bad-url",
                                "name": "BadUrl",
                                "source_type": "repository",
                                "repository_url": 12345,
                            }
                        ],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "user_config": {"llm_config": "not-a-dict", "other_config": {}},
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "user_config": {
                            "llm_config": {"roleModels": {"bad_role": {"model": "gpt-4o"}}},
                            "other_config": {},
                        },
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "tasks": [{"id": "../bad-task", "project_id": p1.id}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "tasks": [{"id": "t-foreign", "project_id": p_other.id}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "issues": [{"id": "../bad-issue", "task_id": t_own.id}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "issues": [{"id": "iss-foreign", "task_id": t_other.id}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "agent_tasks": [{"id": "at-bad", "project_id": "nonexistent-proj"}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "audit_slices": [{"id": "sl-bad", "task_id": "nonexistent-task"}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "agent_tasks": [{"id": "../bad-agent-id", "project_id": p1.id}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "projects": [
                            {
                                "id": "p-bad-repo-host",
                                "name": "BadRepoHost",
                                "source_type": "repository",
                                "repository_url": "http://example.com/../../etc/passwd",
                            }
                        ],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "projects": [
                            {
                                "id": "p-bad-langs",
                                "name": "BadLangs",
                                "programming_languages": "not-a-list",
                            }
                        ],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "instant_analyses": [{"id": "../bad-analysis", "language": "python"}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "agent_tasks": [{"id": "ag-foreign", "project_id": p_other.id}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "agent_tasks": [
                            {"id": "dup-task", "project_id": p1.id},
                            {"id": "dup-task", "project_id": p_other.id},
                        ],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "audit_sast_signals": [{"id": "sig-miss", "task_id": "missing-task"}],
                    },
                    {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "agent_findings": [{"id": "f-miss", "task_id": "missing-task"}],
                    },
                ]
                for idx, bad_data in enumerate(bad_payloads):
                    res = await _post_import(json.dumps({"data": bad_data}).encode())
                    expected = 403 if idx in (6, 8, 15, 16) else 400
                    assert res.status_code == expected, (idx, res.status_code, res.text)

                # Agent row collision across parents remaps cleanly; double collision -> 409;
                # cross-task slice/signal/linked_finding_id -> 403; duplicate IDs -> 400
                async with sessions() as db:
                    db.add(AgentTask(id="foreign-ag", project_id=p_other.id, created_by="outsider"))
                    await db.flush()
                    db.add(
                        AuditSlice(
                            id="colliding-sl",
                            task_id="foreign-ag",
                            slice_key="k",
                            slice_type="source",
                            title="Foreign",
                        )
                    )
                    await db.commit()

                # Cross-task reference -> 403
                assert (
                    await _post_import(
                        json.dumps(
                            {
                                "data": {
                                    "version": "2.0",
                                    "user": {"id": "owner"},
                                    "agent_tasks": [{"id": "ag-own-ref", "project_id": p1.id}],
                                    "agent_findings": [
                                        {
                                            "id": "f-cross",
                                            "task_id": "ag-own-ref",
                                            "slice_id": "colliding-sl",
                                            "vulnerability_type": "sqli",
                                            "severity": "low",
                                            "title": "X",
                                        }
                                    ],
                                }
                            }
                        ).encode()
                    )
                ).status_code == 403

                # Auto-generated UUID when id omitted + foreign parent collision remapping + instant_analysis import
                remap_res = await _post_import(
                    json.dumps(
                        {
                            "data": {
                                "version": "2.0",
                                "user": {"id": "owner"},
                                "projects": [
                                    {
                                        "id": p_other.id,
                                        "name": "Remapped Proj",
                                        "source_type": "repository",
                                        "repository_url": "   ",
                                        "programming_languages": None,
                                    }
                                ],
                                "agent_tasks": [{"project_id": p1.id, "name": "AutoID"}],
                                "instant_analyses": [
                                    {
                                        "id": "ana-imp-1",
                                        "language": "go",
                                        "issues_count": 2,
                                        "quality_score": 88.0,
                                        "analysis_time": 0.3,
                                    }
                                ],
                            }
                        }
                    ).encode()
                )
                assert remap_res.status_code == 200, remap_res.text
                assert remap_res.json()["imported"]["projects"] == 1
                assert remap_res.json()["imported"]["analyses"] == 1

                # Remap slice collision and duplicate slice/signal/finding IDs across tasks -> 400
                sl_remap = await _post_import(
                    json.dumps(
                        {
                            "data": {
                                "version": "2.0",
                                "user": {"id": "owner"},
                                "agent_tasks": [{"id": "ag-sl-host", "project_id": p1.id}],
                                "audit_slices": [
                                    {
                                        "id": "colliding-sl",
                                        "task_id": "ag-sl-host",
                                        "slice_key": "k2",
                                        "slice_type": "source",
                                        "title": "Remapped Slice",
                                    }
                                ],
                            }
                        }
                    ).encode()
                )
                assert sl_remap.status_code == 200
                assert sl_remap.json()["imported"]["audit_slices"] == 1

                for dup_section, dup_rows in (
                    (
                        "audit_slices",
                        [
                            {
                                "id": "dup-sl",
                                "task_id": "ag-sl-host",
                                "slice_key": "k",
                                "slice_type": "source",
                                "title": "1",
                            },
                            {
                                "id": "dup-sl",
                                "task_id": "ag-sl-host",
                                "slice_key": "k",
                                "slice_type": "source",
                                "title": "2",
                            },
                        ],
                    ),
                    (
                        "audit_sast_signals",
                        [
                            {
                                "id": "dup-sg",
                                "task_id": "ag-sl-host",
                                "tool_name": "bandit",
                                "rule_id": "B1",
                                "severity": "low",
                                "file_path": "a.py",
                                "message": "1",
                            },
                            {
                                "id": "dup-sg",
                                "task_id": "ag-sl-host",
                                "tool_name": "bandit",
                                "rule_id": "B1",
                                "severity": "low",
                                "file_path": "a.py",
                                "message": "2",
                            },
                        ],
                    ),
                    (
                        "agent_findings",
                        [
                            {
                                "id": "dup-fn",
                                "task_id": "ag-sl-host",
                                "vulnerability_type": "xss",
                                "severity": "low",
                                "title": "1",
                            },
                            {
                                "id": "dup-fn",
                                "task_id": "ag-sl-host",
                                "vulnerability_type": "xss",
                                "severity": "low",
                                "title": "2",
                            },
                        ],
                    ),
                ):
                    # First create second task so id map checks duplicate only when remapped/distinct;
                    # note duplicate id pointing to DIFFERENT tasks in same payload triggers 400
                    dup_payload = {
                        "version": "2.0",
                        "user": {"id": "owner"},
                        "agent_tasks": [{"id": "ag-sl-host-2", "project_id": p1.id}],
                        dup_section: [dup_rows[0], {**dup_rows[1], "task_id": "ag-sl-host-2"}],
                    }
                    assert (
                        await _post_import(json.dumps({"data": dup_payload}).encode())
                    ).status_code == 400

                # Agent row missing required non-nullable column & explicit None on non-nullable column
                for bad_slice in (
                    {
                        "id": "sl-miss",
                        "task_id": "at-agent-new",
                        "slice_type": "source",
                        "title": "S",
                    },
                    {
                        "id": "sl-null",
                        "task_id": "at-agent-new",
                        "slice_key": None,
                        "slice_type": "source",
                        "title": "S",
                    },
                ):
                    res = await _post_import(
                        json.dumps(
                            {
                                "data": {
                                    "version": "2.0",
                                    "user": {"id": "owner"},
                                    "agent_tasks": [{"id": "at-agent-new", "project_id": p1.id}],
                                    "audit_slices": [bad_slice],
                                }
                            }
                        ).encode()
                    )
                    assert res.status_code == 400

                # Undecryptable Fernet blob encrypted by unknown key -> 400 + rollback
                foreign_fernet = Fernet(Fernet.generate_key()).encrypt(b"foreign-secret").decode()
                bad_enc = await _post_import(
                    json.dumps(
                        {
                            "data": {
                                "version": "2.0",
                                "user": {"id": "owner"},
                                "projects": [{"id": "p-should-rollback", "name": "Rollback"}],
                                "user_config": {
                                    "llm_config": {"llmCustomHeaders": foreign_fernet},
                                    "other_config": {},
                                },
                            }
                        }
                    ).encode()
                )
                assert bad_enc.status_code == 400
                async with sessions() as db:
                    assert await db.get(Project, "p-should-rollback") is None

                # Import with forward-linked signal->finding, legacy inactive project, tasks, issues,
                # and user_config encryption + redaction of sshPrivateKey & apiKey
                already_enc_headers = encryption.encrypt_sensitive_data('{"X-Test":"1"}')
                good_import = {
                    "version": "2.0",
                    "user": {"id": "owner"},
                    "projects": [
                        {
                            "id": "p-inactive-legacy",
                            "name": "Inactive",
                            "status": "inactive",
                            "programming_languages": ["python"],
                        }
                    ],
                    "tasks": [
                        {
                            "id": "at-imp-1",
                            "project_id": p1.id,
                            "task_type": "zip",
                            "status": "completed",
                        }
                    ],
                    "issues": [
                        {
                            "id": "iss-imp-1",
                            "task_id": "at-imp-1",
                            "file_path": "x.py",
                            "severity": "high",
                            "issue_type": "sqli",
                        }
                    ],
                    "agent_tasks": [{"id": "ag-imp-1", "project_id": p1.id, "name": "Ag"}],
                    "audit_sast_signals": [
                        {
                            "id": "sig-fwd",
                            "task_id": "ag-imp-1",
                            "tool_name": "bandit",
                            "rule_id": "B101",
                            "severity": "low",
                            "file_path": "x.py",
                            "message": "M",
                            "linked_finding_id": "find-fwd",
                        }
                    ],
                    "agent_findings": [
                        {
                            "id": "find-fwd",
                            "task_id": "ag-imp-1",
                            "vulnerability_type": "sqli",
                            "severity": "high",
                            "title": "SQLi",
                        }
                    ],
                    "user_config": {
                        "llm_config": {
                            "llmProvider": "openai",
                            "llmCustomHeaders": already_enc_headers,
                            "roleModels": {
                                "hunter": {
                                    "provider": "openai",
                                    "model": "gpt-4o",
                                    "apiKey": _SYNTHETIC_API_KEY,
                                }
                            },
                        },
                        "other_config": {
                            "sshPrivateKey": "-----BEGIN RSA PRIVATE KEY-----\nSECRET_KEY_BODY",
                            "embedding_config": {
                                "provider": "openai",
                                "base_url": "https://api.openai.com/v1",
                                "api_key": "emb-" + _SYNTHETIC_API_KEY,
                            },
                        },
                    },
                }
                ok_imp = await _post_import(json.dumps({"data": good_import}).encode())
                assert ok_imp.status_code == 200, ok_imp.text
                imp_counts = ok_imp.json()["imported"]
                assert imp_counts["projects"] == 1
                assert imp_counts["tasks"] == 1
                assert imp_counts["issues"] == 1
                assert imp_counts["config"] == 1

                async with sessions() as db:
                    sig_row = await db.get(AuditSastSignal, "sig-fwd")
                    assert sig_row is not None and sig_row.linked_finding_id == "find-fwd"
                    legacy_proj = await db.get(Project, "p-inactive-legacy")
                    assert legacy_proj is not None and legacy_proj.is_active is False
                    cfg = await db.scalar(select(UserConfig).where(UserConfig.user_id == "owner"))
                    assert _SYNTHETIC_API_KEY not in cfg.llm_config
                    assert "SECRET_KEY_BODY" not in cfg.other_config
                    assert _SYNTHETIC_API_KEY not in cfg.other_config
                    role_key = json.loads(cfg.llm_config)["roleModels"]["hunter"]["apiKey"]
                    assert encryption.decrypt_sensitive_data(role_key) == _SYNTHETIC_API_KEY

                # Export strips sshPrivateKey and embedding_config.api_key
                exp = (await client.get("/api/v1/database/export", headers=owner_h)).json()["data"]
                assert "sshPrivateKey" not in exp["user_config"]["other_config"]
                assert "api_key" not in exp["user_config"]["other_config"]["embedding_config"]

                # Re-importing backup without embedding api_key preserves existing encrypted api_key
                reimp = await _post_import(json.dumps({"data": exp}).encode())
                assert reimp.status_code == 200
                async with sessions() as db:
                    cfg2 = await db.scalar(select(UserConfig).where(UserConfig.user_id == "owner"))
                    emb_key = json.loads(cfg2.other_config)["embedding_config"]["api_key"]
                    assert encryption.decrypt_sensitive_data(emb_key) == "emb-" + _SYNTHETIC_API_KEY

                # Retention preview & execute: member 403, admin 200
                assert (
                    await client.post(
                        "/api/v1/database/retention/preview",
                        headers=owner_h,
                        json={"task_days": 30},
                    )
                ).status_code == 403
                assert (
                    await client.post(
                        "/api/v1/database/retention/execute",
                        headers=owner_h,
                        json={"task_days": 30},
                    )
                ).status_code == 403

                old_ts = datetime.now(UTC) - timedelta(days=120)
                zip_src = tmp_path / "old.zip"
                zip_src.write_bytes(_make_zip_bytes({"a.py": "pass"}))
                async with sessions() as db:
                    old_proj = Project(
                        id="p-ret-del",
                        name="Old Deleted",
                        source_type="zip",
                        owner_id="owner",
                        is_active=False,
                        updated_at=old_ts,
                    )
                    db.add(old_proj)
                    await db.flush()
                    db.add_all(
                        [
                            AuditTask(
                                id="ret-at",
                                project_id=p1.id,
                                created_by="owner",
                                task_type="zip",
                                status="completed",
                                completed_at=old_ts,
                            ),
                            AgentTask(
                                id="ret-agt",
                                project_id=p1.id,
                                created_by="owner",
                                status="failed",
                                completed_at=old_ts,
                            ),
                            SecurityAuditLog(
                                id="ret-log",
                                action="old.event",
                                resource_type="test",
                                summary="old event",
                                created_at=old_ts,
                            ),
                        ]
                    )
                    await db.commit()
                await save_project_zip("p-ret-del", str(zip_src), "old.zip", owner_id="owner")
                assert await has_project_zip("p-ret-del", "owner")

                prev = (
                    await client.post(
                        "/api/v1/database/retention/preview",
                        headers=sys_h,
                        json={"task_days": 30, "recycle_bin_days": 30, "audit_log_days": 30},
                    )
                ).json()
                assert prev["audit_tasks"] == 1
                assert prev["agent_tasks"] == 1
                assert prev["recycle_bin_projects"] == 1
                assert prev["audit_logs"] == 1

                exec_res = (
                    await client.post(
                        "/api/v1/database/retention/execute",
                        headers=sys_h,
                        json={"task_days": 30, "recycle_bin_days": 30, "audit_log_days": 30},
                    )
                ).json()
                assert exec_res["deleted"] == {
                    "audit_tasks": 1,
                    "agent_tasks": 1,
                    "recycle_bin_projects": 1,
                    "audit_logs": 1,
                }
                assert not get_project_zip_path("p-ret-del").exists()

                # Clear deletes owner's records & leaves outsider's intact
                clr = await client.delete("/api/v1/database/clear", headers=owner_h)
                assert clr.status_code == 200
                async with sessions() as db:
                    assert await db.get(Project, p1.id) is None
                    assert await db.get(Project, p_other.id) is not None
                    assert await db.get(AuditTask, t_other.id) is not None
        finally:
            await engine.dispose()

    @pytest.mark.asyncio
    async def test_database_upload_cap_orphan_health_warning_and_db_error_paths(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        # Engine WITHOUT FK enforcement so real orphan rows can be checked by /health
        engine, sessions, app = await _create_env(enable_fk=False)
        try:
            async with sessions() as db:
                db.add_all(
                    [
                        AuditTask(
                            id="orphan-t",
                            project_id="missing-proj",
                            created_by="owner",
                            task_type="zip",
                            status="pending",
                        ),
                        AuditIssue(
                            id="orphan-i",
                            task_id="orphan-t",
                            file_path="a.py",
                            severity="low",
                            issue_type="bug",
                        ),
                        AuditIssue(
                            id="orphan-i2",
                            task_id="missing-task",
                            file_path="b.py",
                            severity="low",
                            issue_type="bug",
                        ),
                    ]
                )
                await db.commit()

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                owner_h = _auth_headers("owner")

                # Multi-chunk upload exceeding MAX_IMPORT_BYTES -> 413
                monkeypatch.setattr(database_ep, "MAX_IMPORT_BYTES", 1024)
                big_payload = b'{"data":{"user":{"id":"owner"},"pad":"' + (b"A" * 70_000) + b'"}}'
                cap_res = await client.post(
                    "/api/v1/database/import",
                    headers=owner_h,
                    files={"file": ("big.json", big_payload, "application/json")},
                )
                assert cap_res.status_code == 413
                monkeypatch.setattr(database_ep, "MAX_IMPORT_BYTES", 50 * 1024 * 1024)

                # Real orphan AuditTask triggers health warning
                health_warn = (await client.get("/api/v1/database/health", headers=owner_h)).json()
                assert health_warn["status"] == "warning"
                assert any("孤立任务" in w for w in health_warn["warnings"])

                # Simulate DB failure on export / stats / clear / health
                failing_db = MagicMock(spec=AsyncSession)
                failing_db.execute = AsyncMock(side_effect=SQLAlchemyError("db unavailable"))
                failing_db.rollback = AsyncMock()
                user_obj = SimpleNamespace(
                    id="owner", email="owner@example.org", role="member", is_active=True
                )
                app.dependency_overrides[get_db] = lambda: failing_db
                app.dependency_overrides[deps.get_current_user] = lambda: user_obj

                assert (await client.get("/api/v1/database/export")).status_code == 500
                assert (await client.get("/api/v1/database/stats")).status_code == 500
                assert (await client.delete("/api/v1/database/clear")).status_code == 500
                failing_db.rollback.assert_awaited_once()

                failing_db.get = AsyncMock(return_value=None)
                failing_db.flush = AsyncMock(side_effect=RuntimeError("unexpected flush failure"))
                imp_err = await client.post(
                    "/api/v1/database/import",
                    files={
                        "file": (
                            "b.json",
                            json.dumps(
                                {
                                    "data": {
                                        "version": "2.0",
                                        "user": {"id": "owner"},
                                        "projects": [{"id": "p-x", "name": "X"}],
                                    }
                                }
                            ).encode(),
                            "application/json",
                        )
                    },
                )
                assert imp_err.status_code == 500
                assert failing_db.rollback.await_count == 2

                err_health = await client.get("/api/v1/database/health")
                assert err_health.status_code == 200
                assert err_health.json()["status"] == "error"
                assert err_health.json()["database_connected"] is False
        finally:
            await engine.dispose()


# ---------------------------------------------------------------------------
# 6. patch_verification.py
# ---------------------------------------------------------------------------


class TestPatchVerificationEndpoints:
    @pytest.mark.asyncio
    async def test_profiles_workspace_loading_dual_proof_and_export_patch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, public_git_dns
    ):
        engine, sessions, app = await _create_env()
        try:
            async with sessions() as db:
                p_zip = Project(id="p-pv-zip", name="PV Zip", source_type="zip", owner_id="owner")
                p_missing_zip = Project(
                    id="p-pv-nozip", name="No Zip", source_type="zip", owner_id="owner"
                )
                p_bad_zip = Project(
                    id="p-pv-badzip", name="Bad Zip", source_type="zip", owner_id="owner"
                )
                p_repo = Project(
                    id="p-pv-repo",
                    name="PV Repo",
                    source_type="repository",
                    repository_type="github",
                    repository_url="https://github.com/org/repo",
                    owner_id="owner",
                )
                p_priv_repo = Project(
                    id="p-pv-privrepo",
                    name="Private Repo",
                    source_type="repository",
                    repository_type="github",
                    repository_url="http://127.0.0.1/internal/repo.git",
                    owner_id="owner",
                )
                p_unconfigured = Project(
                    id="p-pv-empty",
                    name="Empty Repo",
                    source_type="repository",
                    repository_url=None,
                    owner_id="owner",
                )
                db.add_all([p_zip, p_missing_zip, p_bad_zip, p_repo, p_priv_repo, p_unconfigured])
                await db.flush()
                for proj in (p_zip, p_missing_zip, p_bad_zip, p_repo, p_priv_repo, p_unconfigured):
                    db.add_all(
                        [
                            ProjectMember(project_id=proj.id, user_id="member", role="member"),
                            ProjectMember(project_id=proj.id, user_id="viewer", role="viewer"),
                        ]
                    )

                gh_plain = "ghp_decryptedTokenForLoader123456"
                _, ssh_pub = SSHKeyService.generate_rsa_key(2048)
                ssh_priv, _ = SSHKeyService.generate_rsa_key(2048)
                db.add(
                    UserConfig(
                        user_id="owner",
                        llm_config="{}",
                        other_config=json.dumps(
                            {
                                **encryption.encrypt_config(
                                    {"githubToken": gh_plain}, encryption.SENSITIVE_OTHER_FIELDS
                                ),
                                "sshPrivateKey": encryption.encrypt_sensitive_data(ssh_priv),
                                "sshPublicKey": ssh_pub,
                            }
                        ),
                    )
                )

                t_exp = AgentTask(
                    id="task-exp-1234",
                    project_id=p_zip.id,
                    created_by="owner",
                    status=AgentTaskStatus.COMPLETED,
                )
                t_other = AgentTask(
                    id="task-other-99",
                    project_id=p_repo.id,
                    created_by="owner",
                    status=AgentTaskStatus.COMPLETED,
                )
                db.add_all([t_exp, t_other])
                await db.flush()
                db.add_all(
                    [
                        AgentFinding(
                            id="af-verified",
                            task_id=t_exp.id,
                            vulnerability_type="auth",
                            severity="high",
                            title="Verified fix",
                            fix_code=_FIX_DIFF,
                        ),
                        AgentFinding(
                            id="af-bad-diff",
                            task_id=t_exp.id,
                            vulnerability_type="auth",
                            severity="low",
                            title="Bad diff",
                            fix_code=_TRAVERSAL_DIFF,
                        ),
                        PatchVerificationRun(
                            id="pvr-1",
                            project_id=p_zip.id,
                            finding_kind="agent_finding",
                            finding_id="af-verified",
                            task_id=t_exp.id,
                            outcome=OUTCOME_VERIFIED_FIX,
                        ),
                    ]
                )
                await db.commit()

            # Save valid zip (multi-root so _unwrap_single_root keeps base_path) + corrupt zip
            z_ok = tmp_path / "ok.zip"
            z_ok.write_bytes(
                _make_zip_bytes(
                    {
                        "app.py": "def is_ok(v):\n    return True\n",
                        "README.md": "demo\n",
                    }
                )
            )
            await save_project_zip(p_zip.id, str(z_ok), "ok.zip", owner_id="owner")

            z_bad = tmp_path / "bad.zip"
            z_bad.write_bytes(b"not-a-zip-archive")
            await save_project_zip(p_bad_zip.id, str(z_bad), "bad.zip", owner_id="owner")

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                owner_h = _auth_headers("owner")
                member_h = _auth_headers("member")
                viewer_h = _auth_headers("viewer")
                outsider_h = _auth_headers("outsider")

                # Test profiles RBAC & validation
                assert (
                    await client.get(
                        f"/api/v1/projects/{p_zip.id}/test-profiles", headers=outsider_h
                    )
                ).status_code == 403
                listed = await client.get(
                    f"/api/v1/projects/{p_zip.id}/test-profiles", headers=viewer_h
                )
                assert listed.status_code == 200
                assert {p["preset"] for p in listed.json()["presets"]} == set(
                    BUILTIN_TEST_PRESETS.keys()
                )

                for bad_prof in (
                    {"name": "   ", "preset": "python-pytest"},
                    {"name": "bad\x07", "preset": "python-pytest"},
                    {"name": "unk-preset", "preset": "rust-cargo"},
                    {"name": "empty-preset", "preset": "   "},
                    {"name": "no-image"},
                    {"name": "bad-img", "docker_image": "attacker/evil:latest"},
                    {
                        "name": "bad-cmd",
                        "docker_image": "python:3.12-slim-bookworm",
                        "command_argv": ["sh", "-c", "id"],
                    },
                    {"name": "bad-dir", "preset": "python-pytest", "working_subdir": "../etc"},
                ):
                    res = await client.post(
                        f"/api/v1/projects/{p_zip.id}/test-profiles",
                        headers=owner_h,
                        json=bad_prof,
                    )
                    assert res.status_code == 400, (bad_prof, res.text)

                # Explicit empty command_argv without preset creates profile with []
                no_cmd = await client.post(
                    f"/api/v1/projects/{p_zip.id}/test-profiles",
                    headers=owner_h,
                    json={"name": "lint-only", "docker_image": "python:3.12-slim-bookworm"},
                )
                assert no_cmd.status_code == 200
                assert no_cmd.json()["command_argv"] == []
                prof_id = no_cmd.json()["id"]

                # Upsert updates existing profile in-place by (project_id, name)
                upd_prof = await client.post(
                    f"/api/v1/projects/{p_zip.id}/test-profiles",
                    headers=owner_h,
                    json={
                        "name": "lint-only",
                        "docker_image": "python:3.12-slim-bookworm",
                        "timeout_seconds": 45,
                        "enabled": False,
                    },
                )
                assert upd_prof.status_code == 200
                assert upd_prof.json()["id"] == prof_id
                assert upd_prof.json()["timeout_seconds"] == 45
                assert upd_prof.json()["enabled"] is False

                # Missing profile delete -> 404
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_zip.id}/test-profiles/missing", headers=owner_h
                    )
                ).status_code == 404

                # Verify-patch error paths: unknown profile_id 404, unknown preset 400,
                # missing ZIP 404, corrupt ZIP 400, unconfigured source 400, private repo URL 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_zip.id}/verify-patch",
                        headers=member_h,
                        json={"patch": _FIX_DIFF, "profile_id": "missing"},
                    )
                ).status_code == 404
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_zip.id}/verify-patch",
                        headers=member_h,
                        json={"patch": _FIX_DIFF, "preset": "unknown"},
                    )
                ).status_code == 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_missing_zip.id}/verify-patch",
                        headers=member_h,
                        json={"patch": _FIX_DIFF},
                    )
                ).status_code == 404
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_bad_zip.id}/verify-patch",
                        headers=member_h,
                        json={"patch": _FIX_DIFF},
                    )
                ).status_code == 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_unconfigured.id}/verify-patch",
                        headers=member_h,
                        json={"patch": _FIX_DIFF},
                    )
                ).status_code == 400
                assert (
                    await client.post(
                        f"/api/v1/projects/{p_priv_repo.id}/verify-patch",
                        headers=member_h,
                        json={"patch": _FIX_DIFF},
                    )
                ).status_code == 400

                # Invalid poc_language raises ValueError inside runner -> 400
                bad_lang = await client.post(
                    f"/api/v1/projects/{p_zip.id}/verify-dual-proof",
                    headers=member_h,
                    json={"patch": _FIX_DIFF, "poc_script": "puts 1", "poc_language": "ruby"},
                )
                assert bad_lang.status_code == 400

                # Valid verify-patch on ZIP project without profile -> NO_TEST_PROFILE
                ok_vp = await client.post(
                    f"/api/v1/projects/{p_zip.id}/verify-patch",
                    headers=member_h,
                    json={"patch": _FIX_DIFF, "finding_id": "af-verified", "task_id": t_exp.id},
                )
                assert ok_vp.status_code == 200
                assert ok_vp.json()["outcome"] == OUTCOME_NO_TEST_PROFILE

                # Repository project workspace loader: decrypts token + ssh key, cleans up workspace,
                # scrubs RuntimeError /tmp paths & secrets into 502, maps ValueError to 400
                repo_ws = tmp_path / "repo_ws"
                repo_ws.mkdir()
                (repo_ws / "app.py").write_text(
                    "def is_ok(v):\n    return True\n", encoding="utf-8"
                )

                loader_calls: list[dict] = []
                cleaned_ids: list[str] = []

                async def fake_loader(project_arg, workspace_id_arg, **kwargs):
                    loader_calls.append({"project_id": project_arg.id, **kwargs})
                    return (str(repo_ws), "deadbeef")

                monkeypatch.setattr(pv_ep, "load_project_workspace", fake_loader)
                monkeypatch.setattr(pv_ep, "cleanup_workspace", lambda wid: cleaned_ids.append(wid))

                fake_container = MagicMock()
                fake_container.wait.return_value = {"StatusCode": 0}
                fake_container.logs.return_value = b"SHADOWLENS_VULN_CONFIRMED\n"
                fake_after_container = MagicMock()
                fake_after_container.wait.return_value = {"StatusCode": 1}
                fake_after_container.logs.return_value = b"SHADOWLENS_BLOCKED\n"
                fake_docker = MagicMock()
                fake_docker.containers.run.side_effect = [fake_container, fake_after_container]
                monkeypatch.setattr(
                    "app.services.patch_verification_service.create_docker_client",
                    lambda: fake_docker,
                )

                dp_repo = await client.post(
                    f"/api/v1/projects/{p_repo.id}/verify-dual-proof",
                    headers=owner_h,
                    json={
                        "patch": _FIX_DIFF,
                        "poc_script": "print('SHADOWLENS_VULN_CONFIRMED')",
                        "poc_language": "python",
                    },
                )
                assert dp_repo.status_code == 200, dp_repo.text
                assert dp_repo.json()["outcome"] == OUTCOME_VERIFIED_FIX
                assert dp_repo.json()["poc_before_outcome"] == POC_BEFORE_VULNERABLE
                assert dp_repo.json()["poc_after_outcome"] == POC_AFTER_BLOCKED
                assert len(loader_calls) == 1
                assert loader_calls[0]["github_token"] == gh_plain
                assert loader_calls[0]["ssh_private_key"] == ssh_priv
                assert len(cleaned_ids) == 1

                # RuntimeError with /tmp/ path & secret scrubbed -> 502; ValueError -> 400
                monkeypatch.setattr(
                    pv_ep,
                    "load_project_workspace",
                    AsyncMock(
                        side_effect=RuntimeError(f"git clone /tmp/secret/path {_SYNTHETIC_API_KEY}")
                    ),
                )
                err_502 = await client.post(
                    f"/api/v1/projects/{p_repo.id}/verify-patch",
                    headers=owner_h,
                    json={"patch": _FIX_DIFF},
                )
                assert err_502.status_code == 502
                assert "/tmp/" not in err_502.text
                assert _SYNTHETIC_API_KEY not in err_502.text
                assert len(cleaned_ids) == 2

                monkeypatch.setattr(
                    pv_ep,
                    "load_project_workspace",
                    AsyncMock(side_effect=ValueError(f"bad ref {_SYNTHETIC_API_KEY}")),
                )
                err_400 = await client.post(
                    f"/api/v1/projects/{p_repo.id}/verify-patch",
                    headers=owner_h,
                    json={"patch": _FIX_DIFF},
                )
                assert err_400.status_code == 400
                assert _SYNTHETIC_API_KEY not in err_400.text
                assert len(cleaned_ids) == 3

                # Export patch: traversal diff returns 400, finding_id & verified_only succeed, cross-project 404
                assert (
                    await client.get(
                        f"/api/v1/projects/{p_zip.id}/tasks/{t_exp.id}/export-patch",
                        headers=viewer_h,
                    )
                ).status_code == 400
                single_export = await client.get(
                    f"/api/v1/projects/{p_zip.id}/tasks/{t_exp.id}/export-patch?finding_id=af-verified",
                    headers=viewer_h,
                )
                assert single_export.status_code == 200
                assert "# ShadowLens Finding: af-verified" in single_export.text
                ok_export = await client.get(
                    f"/api/v1/projects/{p_zip.id}/tasks/{t_exp.id}/export-patch?verified_only=true",
                    headers=viewer_h,
                )
                assert ok_export.status_code == 200
                assert "# ShadowLens Finding: af-verified" in ok_export.text
                assert "af-bad-diff" not in ok_export.text
                assert (
                    await client.get(
                        f"/api/v1/projects/{p_zip.id}/tasks/{t_other.id}/export-patch",
                        headers=viewer_h,
                    )
                ).status_code == 404

                # Verification runs query + limit validation
                assert (
                    await client.get(
                        f"/api/v1/projects/{p_zip.id}/verification-runs?limit=101",
                        headers=viewer_h,
                    )
                ).status_code == 422
                runs = await client.get(
                    f"/api/v1/projects/{p_zip.id}/verification-runs?finding_id=af-verified",
                    headers=viewer_h,
                )
                assert runs.status_code == 200
                assert len(runs.json()) == 2

                # Clean up profile
                assert (
                    await client.delete(
                        f"/api/v1/projects/{p_zip.id}/test-profiles/{prof_id}", headers=owner_h
                    )
                ).status_code == 200
        finally:
            await engine.dispose()
