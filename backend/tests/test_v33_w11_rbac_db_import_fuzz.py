"""Wave 11 deterministic property/fuzz tests for RBAC, DB import, config, and encryption.

Covers:
1. Full cross-tenant RBAC matrix across system roles, project roles, invalid legacy roles,
   stale ``is_superuser`` flags, inactive users, and active/inactive projects, including
   exact list-vs-detail parity for ``list_agent_tasks``/``get_agent_task`` and
   ``list_tasks``/``get_task`` plus mutation parity via ``require_task_mutation_permission``.
2. Cross-tenant backup import isolation, ID collision remapping (v2.0 vs v1.0), forged
   ownership overwriting, cross-task reference rejection with rollback atomicity, and
   malformed backup shape / JSON / timestamp / upload-cap fuzzing.
3. Alias-key canonicalization (``provider``/``llmProvider``, ``model``/``llmModel``,
   ``baseUrl``/``base_url``/``llmBaseUrl``, ``apiKey``/``api_key``/``llmApiKey``,
   ``reasoningEffort``/``reasoning_effort``/``llmReasoningEffort``), SSRF endpoint rejection,
   custom header & role-model validation across ``/database/import`` and ``/config/me``,
   ``embedding_config`` key-retention invariants, and export -> clear -> import round-trips.
4. Encryption-at-rest round-trips, multi-key rotation, and Fernet tamper rejection with
   atomic rollback on tampered credentials in backup imports.
"""

from __future__ import annotations

import base64
import json
import random
import string
import time
import warnings
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, HTTPException
from sqlalchemy import event, select
from sqlalchemy.exc import SAWarning
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import database as database_ep
from app.core import encryption
from app.core.config import Settings
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    decrypt_config,
    decrypt_sensitive_data,
    encrypt_config,
    encrypt_sensitive_data,
    encryption_service,
    protect_embedding_key,
    protect_ssh_key,
    reencrypt_value,
    without_embedding_key,
    without_ssh_key,
)
from app.core.permissions import (
    PROJECT_MEMBER_ROLES,
    ProjectPermission,
    compute_project_capabilities,
    has_project_permission,
    is_system_admin,
    require_project_permission,
    require_task_mutation_permission,
    resolve_project_role,
    resolve_system_role,
    user_has_project_permission_by_id,
)
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.models import (
    AgentFinding,
    AgentTask,
    AuditIssue,
    AuditSastSignal,
    AuditSlice,
    AuditTask,
    InstantAnalysis,
    Project,
    ProjectMember,
    User,
    UserConfig,
)
from app.services import zip_storage

SEED = 20270102
VALID_PROJECT_ROLES = ("owner", "admin", "member", "viewer", "system_admin")
INVALID_LEGACY_ROLES = ("root", "superadmin", "superuser", "ADMIN", "Owner", "sysadmin", "")
ALL_PERMISSIONS = tuple(ProjectPermission)

ROLE_EXPECTED_PERMISSIONS: dict[str | None, frozenset[ProjectPermission]] = {
    None: frozenset(),
    "viewer": frozenset({ProjectPermission.VIEW}),
    "member": frozenset({ProjectPermission.VIEW, ProjectPermission.SCAN, ProjectPermission.TRIAGE}),
    "admin": frozenset(
        {
            ProjectPermission.VIEW,
            ProjectPermission.SCAN,
            ProjectPermission.TRIAGE,
            ProjectPermission.MANAGE_SOURCE,
            ProjectPermission.MANAGE_TASKS,
            ProjectPermission.EDIT_PROJECT,
            ProjectPermission.MANAGE_MEMBERS,
        }
    ),
    "owner": frozenset(ProjectPermission),
    "system_admin": frozenset(ProjectPermission),
}

SSRF_ENDPOINTS = (
    "http://127.0.0.1:8080/v1",
    "https://127.0.0.1/v1",
    "http://169.254.169.254/latest/meta-data",
    "https://169.254.169.254/latest/meta-data",
    "https://[::1]/v1",
    "https://[::ffff:127.0.0.1]/v1",
    "https://[::ffff:169.254.169.254]/v1",
    "https://10.0.0.1/v1",
    "https://172.16.0.1/v1",
    "https://192.168.1.1/v1",
    "https://100.64.0.1/v1",
    "https://2130706433/v1",
    "https://0x7f000001/v1",
    "https://127.1/v1",
    "https://0177.0.0.1/v1",
    "https://0x7f.0.0.1/v1",
    "https://169.254.43518/v1",
    "https://metadata.google.internal/computeMetadata/v1",
    "https://foo.local/v1",
    "https://foo.localhost/v1",
    "https://foo.internal/v1",
    "https://foo.lan/v1",
    "https://foo.home.arpa/v1",
    "https://user:pass@relay.example.com/v1",
    "https://relay.example.com/v1?x=1",
    "https://relay.example.com/v1#frag",
    r"https://relay.example.com\@evil.com/v1",
    "http://relay.example.com/v1",
    "ftp://relay.example.com/v1",
    "https://relay.example.com\r\n/v1",
    "https://relay.example.com\t/v1",
    "https://relay.example.com:0/v1",
    "javascript:alert(1)",
    "file:///etc/passwd",
)

BAD_REPO_URLS = (
    "javascript:alert(1)",
    "file:///etc/passwd",
    "ext::sh -c id",
    "ftp://example.com/repo.git",
    "-u/evil",
    "https://github.com/org/repo?token=abc",
    "https://github.com/org/repo#frag",
    "https://github.com/org/repo with spaces",
    "https://evil:pass@untrusted.example.org/org/repo",
    "https://github.com/org/../../etc/passwd",
    "https://github.com/org/repo\n;id",
    r"https://github.com/org\repo",
    "git@github.com:-upload-pack=id",
)

ROLE_ALIAS_GROUPS: tuple[tuple[str, tuple[str, ...], list[str]], ...] = (
    ("provider", ("provider", "llmProvider"), ["openai", "deepseek", "moonshot", "qwen"]),
    (
        "model",
        ("model", "llmModel"),
        ["gpt-4o", "deepseek-chat", "kimi-k2.5", "qwen-plus"],
    ),
    (
        "baseUrl",
        ("baseUrl", "base_url", "llmBaseUrl"),
        [
            "https://api.openai.com/v1",
            "https://api.deepseek.com",
            "https://relay.example.com/v1",
        ],
    ),
    (
        "apiKey",
        ("apiKey", "api_key", "llmApiKey"),
        ["sk-fuzz-alpha-111", "sk-fuzz-beta-222", "  sk-fuzz-trimmed-333  "],
    ),
    (
        "reasoningEffort",
        ("reasoningEffort", "reasoning_effort", "llmReasoningEffort"),
        ["", "none", "low", "medium", "high", "xhigh", "max"],
    ),
)

VALID_ROLE_KEYS = ("architect", "hunter", "critic", "critic_secondary", "verifier", "copilot")


def _auth_headers(user_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user_id)}"}


def _upload_json(payload: Any) -> dict[str, tuple[str, bytes, str]]:
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    return {"file": ("backup.json", raw, "application/json")}


def _backup(user_id: str, version: str = "2.0", **sections: Any) -> dict[str, Any]:
    return {"data": {"version": version, "user": {"id": user_id}, **sections}}


def _rand_text(rng: random.Random, min_len: int = 1, max_len: int = 128) -> str:
    alphabet = (
        string.ascii_letters
        + string.digits
        + string.punctuation
        + " \t\n"
        + "中文测试密钥密码🔐🚀éñü"
    )
    return "".join(rng.choices(alphabet, k=rng.randint(min_len, max_len)))


def _mutate_fernet_token(rng: random.Random, token: str) -> str:
    """Produce a tampered token preserving the ``gAAAAA`` prefix so strict paths reject it."""
    assert token.startswith("gAAAAA")
    body = token[6:]
    mode = rng.randrange(4)
    if mode == 0:
        # Flip one base64 character inside the payload / HMAC tag.
        idx = rng.randrange(len(body))
        b64_chars = string.ascii_letters + string.digits + "-_"
        replacement = rng.choice([c for c in b64_chars if c != body[idx]])
        return "gAAAAA" + body[:idx] + replacement + body[idx + 1 :]
    if mode == 1:
        cut = rng.randint(0, max(0, len(body) - 2))
        return "gAAAAA" + body[:cut]
    if mode == 2:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        extra = bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
        return base64.urlsafe_b64encode(raw + extra).decode("ascii")
    # Swap a slice from the middle into the HMAC tail.
    half = len(body) // 2
    return "gAAAAA" + body[half:] + body[:half]


async def _make_isolated_env(tmp_path, monkeypatch, mock_settings):
    monkeypatch.setattr(zip_storage.settings, "ZIP_STORAGE_PATH", str(tmp_path / "zip"))
    monkeypatch.setattr(deps, "settings", mock_settings)
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async def test_db():
        async with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")
    app.dependency_overrides[get_db] = test_db
    return engine, sessions, app


def _set_keyring(monkeypatch, configured_keys: str, secret_key: str) -> Settings:
    encryption._keyring.cache_clear()
    new_settings = Settings(
        SECRET_KEY=secret_key,
        ENCRYPTION_KEYS=configured_keys,
        ALGORITHM="HS256",
        ACCESS_TOKEN_EXPIRE_MINUTES=30,
    )
    monkeypatch.setattr("app.core.config.settings", new_settings)
    monkeypatch.setattr("app.core.encryption.settings", new_settings)
    monkeypatch.setattr("app.core.security.settings", new_settings)
    monkeypatch.setattr(deps, "settings", new_settings)
    encryption.EncryptionService._instance = None
    return new_settings


# ---------------------------------------------------------------------------
# 1. Cross-tenant RBAC matrix & list/detail authz parity
# ---------------------------------------------------------------------------


def test_permission_helpers_full_role_matrix():
    assert resolve_system_role(None, None) == ("member", False)
    assert resolve_system_role(None, None, fallback_role="admin") == ("admin", True)
    assert resolve_system_role(None, True) == ("admin", True)
    assert resolve_system_role(None, False) == ("member", False)
    assert resolve_system_role("admin", True) == ("admin", True)
    assert resolve_system_role("member", False) == ("member", False)
    assert resolve_system_role("admin", None) == ("admin", True)
    assert resolve_system_role("member", None) == ("member", False)

    for bad_role in ("owner", "viewer", "root", "ADMIN", ""):
        with pytest.raises(HTTPException) as exc_info:
            resolve_system_role(bad_role, None)
        assert exc_info.value.status_code == 400

    for role, superuser in (("admin", False), ("member", True)):
        with pytest.raises(HTTPException) as exc_info:
            resolve_system_role(role, superuser)
        assert exc_info.value.status_code == 400

    # Stale is_superuser=True MUST NOT grant system admin status.
    stale_user = User(
        id="stale",
        email="stale@example.org",
        hashed_password="x",
        role="member",
        is_superuser=True,
        is_active=True,
    )
    real_admin = User(
        id="sys",
        email="sys@example.org",
        hashed_password="x",
        role="admin",
        is_superuser=False,
        is_active=True,
    )
    owner = User(
        id="owner",
        email="owner@example.org",
        hashed_password="x",
        role="member",
        is_superuser=False,
        is_active=True,
    )
    assert is_system_admin(stale_user) is False
    assert is_system_admin(real_admin) is True

    proj = Project(id="p1", owner_id="owner", name="P1", source_type="zip", is_active=True)
    assert resolve_project_role(proj, owner, member_role="viewer") == "owner"
    assert resolve_project_role(proj, real_admin, member_role="viewer") == "system_admin"
    assert resolve_project_role(proj, stale_user, member_role="viewer") == "viewer"
    for valid_member_role in PROJECT_MEMBER_ROLES:
        assert resolve_project_role(proj, stale_user, member_role=valid_member_role) == (
            valid_member_role
        )
    for bad_member_role in (*INVALID_LEGACY_ROLES, None):
        assert resolve_project_role(proj, stale_user, member_role=bad_member_role) is None

    for role in (*VALID_PROJECT_ROLES, *INVALID_LEGACY_ROLES, None):
        expected = ROLE_EXPECTED_PERMISSIONS.get(role, frozenset())
        for perm in ALL_PERMISSIONS:
            assert has_project_permission(role, perm) is (perm in expected), (role, perm)
        caps = compute_project_capabilities(role)
        assert caps == {
            "can_view": ProjectPermission.VIEW in expected,
            "can_scan": ProjectPermission.SCAN in expected,
            "can_triage": ProjectPermission.TRIAGE in expected,
            "can_manage_source": ProjectPermission.MANAGE_SOURCE in expected,
            "can_manage_tasks": ProjectPermission.MANAGE_TASKS in expected,
            "can_edit": ProjectPermission.EDIT_PROJECT in expected,
            "can_manage_members": ProjectPermission.MANAGE_MEMBERS in expected,
            "can_delete": ProjectPermission.DELETE_PROJECT in expected,
        }


async def test_cross_tenant_rbac_matrix_and_list_detail_parity(
    tmp_path, monkeypatch, mock_settings
):
    rng = random.Random(SEED)
    engine, sessions, app = await _make_isolated_env(tmp_path, monkeypatch, mock_settings)
    try:
        actors = [
            ("sys_admin", "admin", True, True),
            ("sys_admin_demoted_flag", "admin", False, True),
            ("stale_super", "member", True, True),
            ("owner_a", "member", False, True),
            ("owner_b", "member", False, True),
            ("proj_admin", "member", False, True),
            ("proj_member", "member", False, True),
            ("proj_viewer", "member", False, True),
            ("revoked_creator", "member", False, True),
            ("outsider", "member", False, True),
            ("legacy_role_user", "member", False, True),
            ("disabled_user", "member", False, False),
        ]
        # Build active + inactive projects across two tenants plus randomized extra projects.
        projects_spec: list[tuple[str, str, bool]] = [
            ("a-active", "owner_a", True),
            ("a-inactive", "owner_a", False),
            ("b-active", "owner_b", True),
            ("b-inactive", "owner_b", False),
        ]
        for idx in range(6):
            p_owner = rng.choice(("owner_a", "owner_b", "sys_admin"))
            p_active = bool(idx % 2 == 0)
            projects_spec.append((f"rand-{idx}", p_owner, p_active))

        members_map: dict[tuple[str, str], str] = {}
        tasks_spec: list[tuple[str, str, str]] = []  # (task_id, project_id, creator_id)

        async with sessions() as db:
            for uid, role, is_super, is_active in actors:
                db.add(
                    User(
                        id=uid,
                        email=f"{uid}@example.org",
                        full_name=uid,
                        hashed_password="unused",
                        role=role,
                        is_superuser=is_super,
                        is_active=is_active,
                    )
                )
            await db.flush()

            for pid, p_owner, p_active in projects_spec:
                db.add(
                    Project(
                        id=pid,
                        owner_id=p_owner,
                        name=f"Project {pid}",
                        source_type="zip",
                        is_active=p_active,
                    )
                )
            await db.flush()

            # Deterministic memberships for tenant A & B (both active and inactive).
            for pid in ("a-active", "a-inactive"):
                fixed = {
                    "proj_admin": "admin",
                    "proj_member": "member",
                    "proj_viewer": "viewer",
                    "sys_admin": "viewer",  # system_admin must still override viewer row
                    "owner_a": "viewer",  # owner must still override viewer row
                    "stale_super": "viewer",  # stale is_superuser must stay viewer
                    "legacy_role_user": "root",  # invalid legacy role -> denied
                }
                for uid, mrole in fixed.items():
                    members_map[(pid, uid)] = mrole
                    db.add(ProjectMember(project_id=pid, user_id=uid, role=mrole))
            for pid in ("b-active", "b-inactive"):
                # Give legacy_role_user an invalid "owner" string on tenant B.
                members_map[(pid, "legacy_role_user")] = "owner"
                db.add(ProjectMember(project_id=pid, user_id="legacy_role_user", role="owner"))

            # Random cross-tenant memberships on rand-* projects.
            candidate_members = (
                "owner_a",
                "owner_b",
                "proj_admin",
                "proj_member",
                "proj_viewer",
                "stale_super",
                "legacy_role_user",
            )
            for pid, p_owner, _ in projects_spec:
                if not pid.startswith("rand-"):
                    continue
                for uid in rng.sample(candidate_members, k=rng.randint(1, 4)):
                    if uid == p_owner:
                        continue
                    mrole = (
                        rng.choice(INVALID_LEGACY_ROLES)
                        if uid == "legacy_role_user"
                        else rng.choice(PROJECT_MEMBER_ROLES)
                    )
                    members_map[(pid, uid)] = mrole
                    db.add(ProjectMember(project_id=pid, user_id=uid, role=mrole))

            # Seed both AgentTask and AuditTask rows with varied creators (including revoked & viewer).
            for pid, p_owner, _ in projects_spec:
                creators = (
                    (p_owner, "proj_member", "proj_viewer", "revoked_creator")
                    if pid.startswith("a-")
                    else (p_owner, "revoked_creator")
                )
                for creator in creators:
                    tid = f"{pid}__{creator}"
                    tasks_spec.append((tid, pid, creator))
                    db.add(
                        AgentTask(
                            id=f"ag-{tid}",
                            project_id=pid,
                            created_by=creator,
                            status="pending",
                            engine_version="v2",
                        )
                    )
                    db.add(
                        AuditTask(
                            id=f"au-{tid}",
                            project_id=pid,
                            created_by=creator,
                            status="pending",
                            task_type="zip",
                        )
                    )
            await db.commit()

        # Verify DB-level permission helpers across every (actor × project × permission).
        async with sessions() as db:
            for uid, sys_role, _is_super, is_active in actors:
                user_obj = await db.get(User, uid)
                assert user_obj is not None
                for pid, p_owner, p_active in projects_spec:
                    proj_obj = await db.get(Project, pid)
                    assert proj_obj is not None
                    if p_owner == uid:
                        eff_role: str | None = "owner"
                    elif sys_role == "admin":
                        eff_role = "system_admin"
                    else:
                        m = members_map.get((pid, uid))
                        eff_role = m if m in PROJECT_MEMBER_ROLES else None
                    expected_perms = ROLE_EXPECTED_PERMISSIONS.get(eff_role, frozenset())

                    for perm in ALL_PERMISSIONS:
                        # user_has_project_permission_by_id enforces active user AND active project.
                        allowed, is_adm = await user_has_project_permission_by_id(
                            db, proj_obj, uid, perm
                        )
                        expect_worker = is_active and p_active and (perm in expected_perms)
                        assert allowed is expect_worker, (uid, pid, perm, allowed, expect_worker)
                        assert is_adm is (is_active and p_active and sys_role == "admin"), (
                            uid,
                            pid,
                            perm,
                            is_adm,
                        )

                        # require_project_permission with allow_inactive=False vs True.
                        for allow_inactive in (False, True):
                            expect_http = (p_active or allow_inactive) and (perm in expected_perms)
                            if expect_http:
                                got_proj, got_role = await require_project_permission(
                                    db, pid, user_obj, perm, allow_inactive=allow_inactive
                                )
                                assert got_proj.id == pid
                                assert got_role == eff_role
                            else:
                                with pytest.raises(HTTPException) as exc_info:
                                    await require_project_permission(
                                        db, pid, user_obj, perm, allow_inactive=allow_inactive
                                    )
                                assert exc_info.value.status_code == 403

            # Missing project raises 404.
            owner_a = await db.get(User, "owner_a")
            assert owner_a is not None
            with pytest.raises(HTTPException) as missing_exc:
                await require_project_permission(
                    db, "no-such-project", owner_a, ProjectPermission.VIEW
                )
            assert missing_exc.value.status_code == 404

            # require_task_mutation_permission matrix across all (actor × task).
            for uid, sys_role, _is_super, _is_active in actors:
                if uid == "disabled_user":
                    continue
                user_obj = await db.get(User, uid)
                assert user_obj is not None
                for _tid, pid, creator in tasks_spec:
                    p_owner, p_active = next((o, a) for p, o, a in projects_spec if p == pid)
                    if p_owner == uid:
                        eff_role = "owner"
                    elif sys_role == "admin":
                        eff_role = "system_admin"
                    else:
                        m = members_map.get((pid, uid))
                        eff_role = m if m in PROJECT_MEMBER_ROLES else None
                    expect_mutate = p_active and (
                        has_project_permission(eff_role, ProjectPermission.MANAGE_TASKS)
                        or (
                            creator == uid
                            and has_project_permission(eff_role, ProjectPermission.SCAN)
                        )
                    )
                    if expect_mutate:
                        await require_task_mutation_permission(db, pid, creator, user_obj)
                    else:
                        with pytest.raises(HTTPException) as mut_exc:
                            await require_task_mutation_permission(db, pid, creator, user_obj)
                        assert mut_exc.value.status_code == 403

        # HTTP boundary matrix: exact list-vs-detail parity for every actor.
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Inactive user must be rejected everywhere.
            disabled_headers = _auth_headers("disabled_user")
            assert (
                await client.get("/api/v1/agent-tasks/", headers=disabled_headers)
            ).status_code in (400, 401, 403)
            assert (await client.get("/api/v1/tasks/", headers=disabled_headers)).status_code in (
                400,
                401,
                403,
            )

            for uid, sys_role, _is_super, is_active in actors:
                if not is_active:
                    continue
                headers = _auth_headers(uid)
                ag_list_resp = await client.get(
                    "/api/v1/agent-tasks/", params={"scope": "all", "limit": 100}, headers=headers
                )
                au_list_resp = await client.get(
                    "/api/v1/tasks/", params={"scope": "all"}, headers=headers
                )
                assert ag_list_resp.status_code == 200
                assert au_list_resp.status_code == 200
                ag_listed = {row["id"] for row in ag_list_resp.json()}
                au_listed = {row["id"] for row in au_list_resp.json()}

                ag_mine_resp = await client.get(
                    "/api/v1/agent-tasks/", params={"scope": "mine", "limit": 100}, headers=headers
                )
                au_mine_resp = await client.get(
                    "/api/v1/tasks/", params={"scope": "mine"}, headers=headers
                )
                assert ag_mine_resp.status_code == 200
                assert au_mine_resp.status_code == 200
                ag_mine = {row["id"] for row in ag_mine_resp.json()}
                au_mine = {row["id"] for row in au_mine_resp.json()}

                expected_all_projects = {
                    pid
                    for pid, p_owner, p_active in projects_spec
                    if p_active
                    and (
                        p_owner == uid
                        or sys_role == "admin"
                        or members_map.get((pid, uid)) in PROJECT_MEMBER_ROLES
                    )
                }
                expected_mine_projects = {
                    pid
                    for pid, p_owner, p_active in projects_spec
                    if p_active
                    and (p_owner == uid or members_map.get((pid, uid)) in PROJECT_MEMBER_ROLES)
                }

                assert ag_listed == {
                    f"ag-{tid}" for tid, pid, _ in tasks_spec if pid in expected_all_projects
                }, uid
                assert au_listed == {
                    f"au-{tid}" for tid, pid, _ in tasks_spec if pid in expected_all_projects
                }, uid
                assert ag_mine == {
                    f"ag-{tid}" for tid, pid, _ in tasks_spec if pid in expected_mine_projects
                }, uid
                assert au_mine == {
                    f"au-{tid}" for tid, pid, _ in tasks_spec if pid in expected_mine_projects
                }, uid

                # Strict parity check: every task ID in list opens 200; every other ID returns 403.
                for tid, _pid, _ in tasks_spec:
                    ag_id, au_id = f"ag-{tid}", f"au-{tid}"
                    ag_detail = await client.get(f"/api/v1/agent-tasks/{ag_id}", headers=headers)
                    au_detail = await client.get(f"/api/v1/tasks/{au_id}", headers=headers)
                    assert (ag_detail.status_code == 200) is (ag_id in ag_listed), (
                        uid,
                        ag_id,
                        ag_detail.status_code,
                    )
                    assert (au_detail.status_code == 200) is (au_id in au_listed), (
                        uid,
                        au_id,
                        au_detail.status_code,
                    )
                    if ag_id not in ag_listed:
                        assert ag_detail.status_code == 403
                    if au_id not in au_listed:
                        assert au_detail.status_code == 403

                # Explicit project_id filtering on inactive or inaccessible projects returns [].
                for pid, _p_owner, _p_active in projects_spec:
                    if pid in expected_all_projects:
                        continue
                    r_ag = await client.get(
                        "/api/v1/agent-tasks/", params={"project_id": pid}, headers=headers
                    )
                    r_au = await client.get(
                        "/api/v1/tasks/", params={"project_id": pid}, headers=headers
                    )
                    assert r_ag.status_code == 200 and r_ag.json() == [], (uid, pid)
                    assert r_au.status_code == 200 and r_au.json() == [], (uid, pid)

            # Stale is_superuser=True cannot update endpoint allowlist or run retention.
            stale_headers = _auth_headers("stale_super")
            assert (
                await client.put(
                    "/api/v1/config/endpoint-allowlist",
                    json={"endpoints": ["https://relay.example.com/v1"]},
                    headers=stale_headers,
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/api/v1/database/retention/preview", json={}, headers=stale_headers
                )
            ).status_code == 403
            # Real system_admin with is_superuser=False CAN update endpoint allowlist.
            assert (
                await client.put(
                    "/api/v1/config/endpoint-allowlist",
                    json={"endpoints": ["https://relay.example.com/v1"]},
                    headers=_auth_headers("sys_admin_demoted_flag"),
                )
            ).status_code == 200
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 2. Cross-tenant DB import isolation, collision remapping, & malformed fuzz
# ---------------------------------------------------------------------------


async def test_db_import_cross_tenant_isolation_and_remapping(tmp_path, monkeypatch, mock_settings):
    engine, sessions, app = await _make_isolated_env(tmp_path, monkeypatch, mock_settings)
    try:
        async with sessions() as db:
            for uid, role in (("victim", "member"), ("attacker", "member"), ("admin", "admin")):
                db.add(
                    User(
                        id=uid,
                        email=f"{uid}@example.org",
                        full_name=uid,
                        hashed_password="x",
                        role=role,
                        is_superuser=(role == "admin"),
                        is_active=True,
                    )
                )
            await db.flush()
            db.add(
                Project(
                    id="proj-victim",
                    owner_id="victim",
                    name="Victim Secret",
                    source_type="zip",
                    is_active=True,
                )
            )
            await db.flush()
            # Grant attacker project-admin membership on victim's project; import must still deny!
            db.add(ProjectMember(project_id="proj-victim", user_id="attacker", role="admin"))
            db.add(
                AuditTask(
                    id="task-victim",
                    project_id="proj-victim",
                    created_by="victim",
                    status="completed",
                    task_type="zip",
                )
            )
            db.add(
                AgentTask(
                    id="atask-victim",
                    project_id="proj-victim",
                    created_by="victim",
                    status="completed",
                    engine_version="v2",
                )
            )
            await db.flush()
            db.add(
                AuditSlice(
                    id="slice-victim",
                    task_id="atask-victim",
                    slice_key="s1",
                    slice_type="endpoint",
                    title="Victim slice",
                    priority="P0",
                    status="completed",
                )
            )
            db.add(
                AuditSastSignal(
                    id="sig-victim",
                    task_id="atask-victim",
                    tool_name="semgrep",
                    rule_id="r1",
                    severity="high",
                    file_path="app.py",
                    message="victim signal",
                    triage_status="open",
                )
            )
            db.add(
                AgentFinding(
                    id="find-victim",
                    task_id="atask-victim",
                    vulnerability_type="sqli",
                    severity="critical",
                    title="Victim finding",
                )
            )
            db.add(
                AuditIssue(
                    id="issue-victim",
                    task_id="task-victim",
                    file_path="app.py",
                    severity="high",
                    issue_type="security",
                )
            )
            await db.commit()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1. Even system_admin cannot import another user's backup.
            assert (
                await client.post(
                    "/api/v1/database/import",
                    files=_upload_json(_backup("victim")),
                    headers=_auth_headers("admin"),
                )
            ).status_code == 403

            attacker_h = _auth_headers("attacker")

            # 2. Cross-tenant task/issue/agent record injection into victim resources -> 403.
            denied_payloads = [
                _backup(
                    "attacker",
                    version="1.0",
                    projects=[{"id": "proj-victim", "name": "Hijack", "source_type": "zip"}],
                    tasks=[{"id": "t-inj", "project_id": "proj-victim", "task_type": "zip"}],
                ),
                _backup(
                    "attacker",
                    tasks=[{"id": "t-inj", "project_id": "proj-victim", "task_type": "zip"}],
                ),
                _backup(
                    "attacker",
                    issues=[
                        {
                            "id": "i-inj",
                            "task_id": "task-victim",
                            "file_path": "x.py",
                            "severity": "low",
                            "issue_type": "bug",
                        }
                    ],
                ),
                _backup(
                    "attacker",
                    agent_tasks=[
                        {"id": "at-inj", "project_id": "proj-victim", "status": "pending"}
                    ],
                ),
                _backup(
                    "attacker",
                    projects=[{"id": "proj-att", "name": "Att", "source_type": "zip"}],
                    agent_tasks=[{"id": "at-att", "project_id": "proj-att", "status": "pending"}],
                    agent_findings=[
                        {
                            "id": "f-att",
                            "task_id": "at-att",
                            "vulnerability_type": "xss",
                            "severity": "high",
                            "title": "Cross slice ref",
                            "slice_id": "slice-victim",
                        }
                    ],
                ),
                _backup(
                    "attacker",
                    projects=[{"id": "proj-att2", "name": "Att2", "source_type": "zip"}],
                    agent_tasks=[{"id": "at-att2", "project_id": "proj-att2", "status": "pending"}],
                    agent_findings=[
                        {
                            "id": "f-att2",
                            "task_id": "at-att2",
                            "vulnerability_type": "xss",
                            "severity": "high",
                            "title": "Cross signal ref",
                            "signal_id": "sig-victim",
                        }
                    ],
                ),
                _backup(
                    "attacker",
                    projects=[{"id": "proj-att3", "name": "Att3", "source_type": "zip"}],
                    agent_tasks=[{"id": "at-att3", "project_id": "proj-att3", "status": "pending"}],
                    audit_sast_signals=[
                        {
                            "id": "sig-att3",
                            "task_id": "at-att3",
                            "tool_name": "semgrep",
                            "rule_id": "r1",
                            "severity": "high",
                            "file_path": "a.py",
                            "message": "m",
                            "triage_status": "open",
                            "linked_finding_id": "find-victim",
                        }
                    ],
                ),
            ]
            for payload in denied_payloads:
                resp = await client.post(
                    "/api/v1/database/import",
                    files=_upload_json(payload),
                    headers=attacker_h,
                )
                assert resp.status_code == 403, (payload, resp.status_code, resp.text)

            # Verify rollback atomicity: none of proj-att/proj-att2/proj-att3 persisted.
            async with sessions() as db:
                for rolled_back_id in ("proj-att", "proj-att2", "proj-att3"):
                    assert await db.get(Project, rolled_back_id) is None

            # 3. v2.0 collision remaps IDs & overwrites forged owner_id/created_by/user_id.
            collision_payload = _backup(
                "attacker",
                projects=[
                    {
                        "id": "proj-victim",
                        "owner_id": "victim",
                        "name": "Attacker Clone",
                        "source_type": "zip",
                    }
                ],
                agent_tasks=[
                    {
                        "id": "atask-victim",
                        "project_id": "proj-victim",
                        "created_by": "victim",
                        "status": "pending",
                        "engine_version": "v2",
                    }
                ],
                agent_findings=[
                    {
                        "id": "find-victim",
                        "task_id": "atask-victim",
                        "vulnerability_type": "ssrf",
                        "severity": "medium",
                        "title": "Attacker finding",
                    }
                ],
                instant_analyses=[
                    {
                        "id": "ia-att",
                        "user_id": "victim",
                        "language": "python",
                        "analysis_result": {"ok": True},
                    }
                ],
            )
            ok = await client.post(
                "/api/v1/database/import",
                files=_upload_json(collision_payload),
                headers=attacker_h,
            )
            assert ok.status_code == 200, ok.text
            assert ok.json()["imported"]["projects"] == 1
            assert ok.json()["imported"]["agent_tasks"] == 1
            assert ok.json()["imported"]["agent_findings"] == 1
            assert ok.json()["imported"]["analyses"] == 1

            async with sessions() as db:
                victim_proj = await db.get(Project, "proj-victim")
                assert victim_proj is not None and victim_proj.owner_id == "victim"
                assert victim_proj.name == "Victim Secret"
                victim_finding = await db.get(AgentFinding, "find-victim")
                assert victim_finding is not None and victim_finding.title == "Victim finding"

                att_projects = (
                    await db.scalars(select(Project).where(Project.owner_id == "attacker"))
                ).all()
                assert len(att_projects) == 1 and att_projects[0].id != "proj-victim"
                att_tasks = (
                    await db.scalars(
                        select(AgentTask).where(AgentTask.project_id == att_projects[0].id)
                    )
                ).all()
                assert len(att_tasks) == 1 and att_tasks[0].created_by == "attacker"
                assert att_tasks[0].id != "atask-victim"
                ia = await db.get(InstantAnalysis, "ia-att")
                assert ia is not None and ia.user_id == "attacker"
    finally:
        await engine.dispose()


async def test_db_import_rejects_bad_ids_repo_urls_versions_and_size_cap(
    tmp_path, monkeypatch, mock_settings
):
    rng = random.Random(SEED + 1)
    engine, sessions, app = await _make_isolated_env(tmp_path, monkeypatch, mock_settings)
    try:
        async with sessions() as db:
            db.add(User(id="u1", email="u1@example.org", hashed_password="x", is_active=True))
            await db.commit()
        headers = _auth_headers("u1")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Size cap -> 413
            monkeypatch.setattr(database_ep, "MAX_IMPORT_BYTES", 128)
            oversize = _backup("u1", projects=[{"id": "p1", "name": "x" * 300}])
            r_big = await client.post(
                "/api/v1/database/import", files=_upload_json(oversize), headers=headers
            )
            assert r_big.status_code == 413
            monkeypatch.setattr(database_ep, "MAX_IMPORT_BYTES", 50 * 1024 * 1024)

            # Invalid UTF-8 / JSON / top-level shapes / versions -> 400
            bad_raw_payloads: list[Any] = [
                b"\xff\xfe\x00\x01",
                b"\x80\x81\x82",
                b'{"data":{"version":"2.0","user":{"id":"u1","name":"\xe4\xb8',
                b"{not json",
                b"[]",
                b"123",
                b'"hello"',
                b"null",
                {"data": "not-a-dict"},
                {"data": []},
                {"data": {"version": "9.9", "user": {"id": "u1"}}},
                {"data": {"version": [], "user": {"id": "u1"}}},
                {"data": {"version": "2.0", "user": "u1"}},
                {"data": {"version": "2.0", "user": ["u1"]}},
                {"data": {"version": "2.0", "user": 123}},
                {"data": {"version": "2.0", "user": True}},
            ]
            for _ in range(12):
                corrupt = json.dumps(_backup("u1", projects=[{"id": "p1", "name": "ok"}]))
                cut = rng.randint(1, len(corrupt) - 1)
                bad_raw_payloads.append(corrupt[:cut].encode("utf-8"))

            for raw in bad_raw_payloads:
                resp = await client.post(
                    "/api/v1/database/import", files=_upload_json(raw), headers=headers
                )
                assert resp.status_code == 400, (raw, resp.status_code, resp.text)

            # Missing or null user must return 403 (not 500 AttributeError).
            for missing_user_payload in (
                {"data": {"version": "2.0"}},
                {"data": {"version": "2.0", "user": None}},
            ):
                resp = await client.post(
                    "/api/v1/database/import",
                    files=_upload_json(missing_user_payload),
                    headers=headers,
                )
                assert resp.status_code == 403, (missing_user_payload, resp.status_code, resp.text)

            # Non-list containers and non-dict elements across core sections -> 400.
            for section in ("projects", "tasks", "issues", "instant_analyses"):
                for bad_value in (
                    "oops",
                    {},
                    {"id": "x1"},
                    123,
                    True,
                    None,
                    [None],
                    ["x1"],
                    [123],
                    [[]],
                ):
                    resp = await client.post(
                        "/api/v1/database/import",
                        files=_upload_json(_backup("u1", **{section: bad_value})),
                        headers=headers,
                    )
                    assert resp.status_code == 400, (
                        section,
                        bad_value,
                        resp.status_code,
                        resp.text,
                    )

            # Non-empty string parent FK required on tasks (project_id) and issues (task_id).
            for section, fk_field, row_id in (
                ("tasks", "project_id", "t-bad-fk"),
                ("issues", "task_id", "i-bad-fk"),
            ):
                bad_fk_rows: list[dict[str, Any]] = [{"id": row_id}]
                for bad_fk in (None, "", "   ", 123, [], {}):
                    bad_fk_rows.append({"id": row_id, fk_field: bad_fk})
                for row in bad_fk_rows:
                    rollback_pid = f"p-rb-{section}"
                    payload = _backup(
                        "u1",
                        projects=[{"id": rollback_pid, "name": "RB", "source_type": "zip"}],
                        **{section: [row]},
                    )
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter("always", SAWarning)
                        resp = await client.post(
                            "/api/v1/database/import", files=_upload_json(payload), headers=headers
                        )
                    sa_warnings = [w for w in caught if issubclass(w.category, SAWarning)]
                    assert resp.status_code == 400, (section, row, resp.status_code, resp.text)
                    assert not sa_warnings, (section, row, [str(w.message) for w in sa_warnings])
                    async with sessions() as db:
                        assert await db.get(Project, rollback_pid) is None

            # Invalid IDs across project/task/issue/analysis sections -> 400
            for bad_id in (
                ".",
                "..",
                "../escape",
                "a/b",
                r"a\b",
                "a:b",
                "a\x00b",
                "",
                "   ",
                123,
                ["list"],
            ):
                for section in ("projects", "tasks", "issues", "instant_analyses"):
                    payload = _backup("u1", **{section: [{"id": bad_id, "name": "x"}]})
                    resp = await client.post(
                        "/api/v1/database/import", files=_upload_json(payload), headers=headers
                    )
                    assert resp.status_code == 400, (section, bad_id, resp.status_code, resp.text)

            # Over-length (>36 chars) agent row IDs rejected by _validate_agent_id -> 400
            resp_long_agent = await client.post(
                "/api/v1/database/import",
                files=_upload_json(
                    _backup(
                        "u1",
                        projects=[{"id": "p-long", "name": "Long", "source_type": "zip"}],
                        agent_tasks=[{"id": "a" * 37, "project_id": "p-long", "status": "pending"}],
                    )
                ),
                headers=headers,
            )
            assert resp_long_agent.status_code == 400

            # Bad agent_tasks parent/section shapes -> 400
            for bad_section in (
                {"agent_tasks": "bad"},
                {"agent_tasks": [None]},
                {"agent_tasks": [{"id": "t1"}]},
                {"agent_tasks": [{"id": "t1", "project_id": "../evil"}]},
                {"audit_slices": [{"id": "s1", "task_id": None}]},
                {"audit_sast_signals": "nope"},
                {"agent_findings": [123]},
            ):
                resp = await client.post(
                    "/api/v1/database/import",
                    files=_upload_json(_backup("u1", **bad_section)),
                    headers=headers,
                )
                assert resp.status_code == 400, (bad_section, resp.status_code, resp.text)

            # Dangerous repository URLs & malformed programming_languages / timestamps -> 400
            for bad_url in BAD_REPO_URLS:
                payload = _backup(
                    "u1",
                    projects=[
                        {
                            "id": "p-bad-url",
                            "name": "BadURL",
                            "source_type": "repository",
                            "repository_url": bad_url,
                        }
                    ],
                )
                resp = await client.post(
                    "/api/v1/database/import", files=_upload_json(payload), headers=headers
                )
                assert resp.status_code == 400, (bad_url, resp.status_code, resp.text)

            for bad_langs in ("python", {"a": 1}, [1, 2], ["python", None]):
                payload = _backup(
                    "u1",
                    projects=[
                        {
                            "id": "p-bad-lang",
                            "name": "BadLang",
                            "source_type": "zip",
                            "programming_languages": bad_langs,
                        }
                    ],
                )
                resp = await client.post(
                    "/api/v1/database/import", files=_upload_json(payload), headers=headers
                )
                assert resp.status_code == 400, (bad_langs, resp.status_code, resp.text)

            for bad_ts in ("not-a-date", 12345, ["2027-01-01"]):
                payload = _backup(
                    "u1",
                    projects=[
                        {
                            "id": "p-bad-ts",
                            "name": "BadTS",
                            "source_type": "zip",
                            "created_at": bad_ts,
                        }
                    ],
                )
                resp = await client.post(
                    "/api/v1/database/import", files=_upload_json(payload), headers=headers
                )
                assert resp.status_code == 400, (bad_ts, resp.status_code, resp.text)

            # Non-dict user_config / llm_config / other_config -> 400; null user_config -> 200.
            for bad_uc in (
                "bad",
                "",
                [],
                ["x"],
                123,
                0,
                False,
                True,
                {"llm_config": "bad", "other_config": {}},
                {"llm_config": {}, "other_config": []},
                {"llm_config": {"roleModels": "bad"}, "other_config": {}},
                {"llm_config": {"roleModels": {"hunter": "bad"}}, "other_config": {}},
                {"llm_config": {"roleModels": {"unknown_role": {"apiKey": "sk-x"}}}},
            ):
                resp = await client.post(
                    "/api/v1/database/import",
                    files=_upload_json(_backup("u1", user_config=bad_uc)),
                    headers=headers,
                )
                assert resp.status_code == 400, (bad_uc, resp.status_code, resp.text)

            null_uc = await client.post(
                "/api/v1/database/import",
                files=_upload_json(_backup("u1", user_config=None)),
                headers=headers,
            )
            assert null_uc.status_code == 200, null_uc.text

            # Same agent_task ID repeated in the same project is idempotent; across projects -> 400.
            dup_same_parent = _backup(
                "u1",
                projects=[{"id": "p-dup-at", "name": "DupAT", "source_type": "zip"}],
                agent_tasks=[
                    {"id": "at-dup", "project_id": "p-dup-at", "status": "pending"},
                    {"id": "at-dup", "project_id": "p-dup-at", "status": "pending"},
                ],
            )
            dup_ok = await client.post(
                "/api/v1/database/import", files=_upload_json(dup_same_parent), headers=headers
            )
            assert dup_ok.status_code == 200
            assert dup_ok.json()["imported"]["agent_tasks"] == 1

            dup_cross_parent = _backup(
                "u1",
                projects=[
                    {"id": "p-dup-1", "name": "Dup1", "source_type": "zip"},
                    {"id": "p-dup-2", "name": "Dup2", "source_type": "zip"},
                ],
                agent_tasks=[
                    {"id": "at-clash", "project_id": "p-dup-1", "status": "pending"},
                    {"id": "at-clash", "project_id": "p-dup-2", "status": "pending"},
                ],
            )
            assert (
                await client.post(
                    "/api/v1/database/import", files=_upload_json(dup_cross_parent), headers=headers
                )
            ).status_code == 400
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 3. Alias keys, SSRF endpoints, config validation, & export/clear/import loop
# ---------------------------------------------------------------------------


async def test_fuzz_role_model_aliases_and_ssrf_rejection(tmp_path, monkeypatch, mock_settings):
    rng = random.Random(SEED + 2)
    engine, sessions, app = await _make_isolated_env(tmp_path, monkeypatch, mock_settings)
    try:
        async with sessions() as db:
            db.add(User(id="u-cfg", email="cfg@example.org", hashed_password="x", is_active=True))
            await db.commit()
        headers = _auth_headers("u-cfg")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1. Fuzz 30 valid multi-alias roleModels combinations on /database/import.
            for trial in range(30):
                role_models: dict[str, dict[str, Any]] = {}
                expected: dict[str, dict[str, str]] = {}
                raw_secrets: list[str] = []
                for role in rng.sample(VALID_ROLE_KEYS, k=rng.randint(1, 3)):
                    spec: dict[str, Any] = {}
                    exp_entry: dict[str, str] = {}
                    for canonical, aliases, choices in ROLE_ALIAS_GROUPS:
                        if rng.random() < 0.15:
                            continue
                        chosen_val = rng.choice(choices)
                        if canonical == "apiKey":
                            chosen_val = f"  sk-t{trial}-{role}-{rng.randint(1000, 9999)}  "
                        # Optionally insert blank/None higher-priority aliases that must fall through.
                        chosen_idx = rng.randrange(len(aliases))
                        for idx in range(chosen_idx):
                            if rng.random() < 0.5:
                                spec[aliases[idx]] = rng.choice(["", "   ", None])
                        spec[aliases[chosen_idx]] = chosen_val
                        # Optionally insert lower-priority alias that must lose to chosen_idx.
                        for idx in range(chosen_idx + 1, len(aliases)):
                            if rng.random() < 0.4:
                                spec[aliases[idx]] = (
                                    "http://169.254.169.254/latest/meta-data"
                                    if canonical == "baseUrl"
                                    else choices[0]
                                )
                        exp_val = chosen_val.strip() if isinstance(chosen_val, str) else chosen_val
                        exp_entry[canonical] = exp_val
                        if canonical == "apiKey" and exp_val:
                            raw_secrets.append(exp_val)
                    if spec:
                        role_models[role] = spec
                        expected[role] = exp_entry

                payload = _backup(
                    "u-cfg",
                    user_config={"llm_config": {"roleModels": role_models}, "other_config": {}},
                )
                resp = await client.post(
                    "/api/v1/database/import", files=_upload_json(payload), headers=headers
                )
                assert resp.status_code == 200, (trial, role_models, resp.text)

                async with sessions() as db:
                    row = await db.scalar(select(UserConfig).where(UserConfig.user_id == "u-cfg"))
                    assert row is not None
                    for secret in raw_secrets:
                        assert secret not in row.llm_config
                    assert "169.254.169.254" not in row.llm_config
                    stored_roles = json.loads(row.llm_config)["roleModels"]
                    for role, exp_entry in expected.items():
                        got = stored_roles[role]
                        assert set(got.keys()) == set(exp_entry.keys())
                        for k, v in exp_entry.items():
                            if k == "apiKey":
                                assert encryption_service.is_encrypted(got[k])
                                assert decrypt_sensitive_data(got[k]) == v
                            else:
                                assert got[k] == v

            # 2. SSRF corpus rejected via ALL alias keys on /database/import (400) AND /config/me (422).
            for bad_url in SSRF_ENDPOINTS:
                for alias_key in ("baseUrl", "base_url", "llmBaseUrl"):
                    spec = {"provider": "openai", alias_key: bad_url, "llmApiKey": "sk-no-save"}
                    if alias_key != "baseUrl":
                        # Blank canonical must fall through to the SSRF alias and still be rejected.
                        spec["baseUrl"] = "   "
                    imp_resp = await client.post(
                        "/api/v1/database/import",
                        files=_upload_json(
                            _backup(
                                "u-cfg",
                                user_config={
                                    "llm_config": {"roleModels": {"hunter": spec}},
                                    "other_config": {},
                                },
                            )
                        ),
                        headers=headers,
                    )
                    assert imp_resp.status_code == 400, (alias_key, bad_url, imp_resp.status_code)

                for top_field in ("llmBaseUrl", "ollamaBaseUrl"):
                    imp_top = await client.post(
                        "/api/v1/database/import",
                        files=_upload_json(
                            _backup(
                                "u-cfg",
                                user_config={
                                    "llm_config": {top_field: bad_url},
                                    "other_config": {},
                                },
                            )
                        ),
                        headers=headers,
                    )
                    assert imp_top.status_code == 400, (top_field, bad_url, imp_top.status_code)

                    put_top = await client.put(
                        "/api/v1/config/me",
                        json={"llmConfig": {top_field: bad_url}},
                        headers=headers,
                    )
                    assert put_top.status_code == 422, (top_field, bad_url, put_top.status_code)

                put_role = await client.put(
                    "/api/v1/config/me",
                    json={"llmConfig": {"roleModels": {"hunter": {"baseUrl": bad_url}}}},
                    headers=headers,
                )
                assert put_role.status_code == 422, (bad_url, put_role.status_code)

            # 3. PUT /config/me drops non-canonical roleModels aliases and rejects forbidden headers.
            alias_put = await client.put(
                "/api/v1/config/me",
                json={
                    "llmConfig": {
                        "llmProvider": "openai",
                        "roleModels": {
                            "hunter": {
                                "provider": "openai",
                                "api_key": "sk-must-drop",
                                "base_url": "http://169.254.169.254/latest/meta-data",
                            }
                        },
                    }
                },
                headers=headers,
            )
            assert alias_put.status_code == 200
            assert alias_put.json()["llmConfig"]["roleModels"] == {"hunter": {"provider": "openai"}}
            async with sessions() as db:
                row = await db.scalar(select(UserConfig).where(UserConfig.user_id == "u-cfg"))
                assert row is not None
                assert "sk-must-drop" not in row.llm_config
                assert "169.254.169.254" not in row.llm_config

            for bad_headers in (
                {"Host": "evil.example.com"},
                {"Content-Length": "0"},
                {"Transfer-Encoding": "chunked"},
                {"Connection": "close"},
                {"X-Injected": "ok\r\nEvil: 1"},
                "not-json",
                ["list"],
            ):
                resp = await client.put(
                    "/api/v1/config/me",
                    json={"llmConfig": {"llmCustomHeaders": bad_headers}},
                    headers=headers,
                )
                assert resp.status_code == 422, (bad_headers, resp.status_code)

            # Invalid roleModels keys / reasoningEffort / model names rejected with 422.
            for bad_role_models in (
                {"unknown_role": {"apiKey": "sk-x"}},
                {"hunter": {"reasoningEffort": "ultra"}},
                {"hunter": {"model": "../escape"}},
                {"hunter": {"provider": "not-a-provider"}},
            ):
                resp = await client.put(
                    "/api/v1/config/me",
                    json={"llmConfig": {"roleModels": bad_role_models}},
                    headers=headers,
                )
                assert resp.status_code == 422, (bad_role_models, resp.status_code)

            # Endpoint allowlist canManage reflects system admin role.
            allow_me = (
                await client.get("/api/v1/config/endpoint-allowlist", headers=headers)
            ).json()
            assert allow_me["canManage"] is False

            # 4. embedding_config API key preserved only when provider & base_url match.
            seed_emb = _backup(
                "u-cfg",
                user_config={
                    "llm_config": {},
                    "other_config": {
                        "embedding_config": {
                            "provider": "openai",
                            "base_url": "https://api.openai.com/v1",
                            "api_key": "sk-emb-original",
                        }
                    },
                },
            )
            assert (
                await client.post(
                    "/api/v1/database/import", files=_upload_json(seed_emb), headers=headers
                )
            ).status_code == 200

            same_origin = _backup(
                "u-cfg",
                user_config={
                    "llm_config": {},
                    "other_config": {
                        "embedding_config": {
                            "provider": "openai",
                            "base_url": "https://api.openai.com/v1",
                        }
                    },
                },
            )
            assert (
                await client.post(
                    "/api/v1/database/import", files=_upload_json(same_origin), headers=headers
                )
            ).status_code == 200
            async with sessions() as db:
                row = await db.scalar(select(UserConfig).where(UserConfig.user_id == "u-cfg"))
                assert row is not None
                emb = json.loads(row.other_config)["embedding_config"]
                assert decrypt_sensitive_data(emb["api_key"]) == "sk-emb-original"

            changed_origin = _backup(
                "u-cfg",
                user_config={
                    "llm_config": {},
                    "other_config": {
                        "embedding_config": {
                            "provider": "openai",
                            "base_url": "https://relay.example.com/v1",
                        }
                    },
                },
            )
            assert (
                await client.post(
                    "/api/v1/database/import", files=_upload_json(changed_origin), headers=headers
                )
            ).status_code == 200
            async with sessions() as db:
                row = await db.scalar(select(UserConfig).where(UserConfig.user_id == "u-cfg"))
                assert row is not None
                emb = json.loads(row.other_config)["embedding_config"]
                assert "api_key" not in emb
    finally:
        await engine.dispose()


async def test_export_clear_import_config_roundtrip(tmp_path, monkeypatch, mock_settings):
    engine, sessions, app = await _make_isolated_env(tmp_path, monkeypatch, mock_settings)
    try:
        async with sessions() as db:
            db.add(User(id="u-rt", email="rt@example.org", hashed_password="x", is_active=True))
            await db.commit()
        headers = _auth_headers("u-rt")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Configure sensitive fields + sshPrivateKey + embedding_config via import.
            init_backup = _backup(
                "u-rt",
                projects=[
                    {
                        "id": "p-rt",
                        "name": "RoundTrip",
                        "source_type": "zip",
                        "programming_languages": ["python"],
                    }
                ],
                user_config={
                    "llm_config": {
                        "llmProvider": "openai",
                        "llmApiKey": "sk-rt-main",
                        "llmCustomHeaders": {"X-Custom": "hdr-rt-secret"},
                        "roleModels": {
                            "hunter": {
                                "llmProvider": "deepseek",
                                "llmModel": "deepseek-chat",
                                "llmBaseUrl": "https://api.deepseek.com",
                                "llmApiKey": "sk-rt-hunter",
                                "reasoning_effort": "high",
                            }
                        },
                    },
                    "other_config": {
                        "githubToken": "ghp_rt_token",
                        "sshPrivateKey": "-----BEGIN PRIVATE KEY-----\nRT_SECRET",
                        "embedding_config": {
                            "provider": "openai",
                            "base_url": "https://api.openai.com/v1",
                            "api_key": "sk-rt-emb",
                        },
                    },
                },
            )
            assert (
                await client.post(
                    "/api/v1/database/import", files=_upload_json(init_backup), headers=headers
                )
            ).status_code == 200

            exported = (await client.get("/api/v1/database/export", headers=headers)).json()
            exp_other = exported["data"]["user_config"]["other_config"]
            assert "sshPrivateKey" not in exp_other
            assert "api_key" not in exp_other["embedding_config"]
            exp_raw = json.dumps(exported)
            for plaintext in ("sk-rt-main", "hdr-rt-secret", "sk-rt-hunter", "ghp_rt_token"):
                assert plaintext not in exp_raw

            cleared = await client.delete("/api/v1/database/clear", headers=headers)
            assert cleared.status_code == 200
            assert cleared.json()["deleted"]["projects"] == 1
            assert cleared.json()["deleted"]["config"] == 1

            reimported = await client.post(
                "/api/v1/database/import", files=_upload_json(exported), headers=headers
            )
            assert reimported.status_code == 200, reimported.text
            assert reimported.json()["imported"]["projects"] == 1
            assert reimported.json()["imported"]["config"] == 1

            me = (await client.get("/api/v1/config/me", headers=headers)).json()
            assert me["llmConfig"]["llmApiKey"] == "sk-rt-main"
            assert json.loads(me["llmConfig"]["llmCustomHeaders"]) == {"X-Custom": "hdr-rt-secret"}
            assert me["llmConfig"]["roleModels"]["hunter"]["apiKey"] == "sk-rt-hunter"
            assert me["otherConfig"]["githubToken"] == "ghp_rt_token"
            assert "sshPrivateKey" not in me["otherConfig"]
            assert "api_key" not in me["otherConfig"]["embedding_config"]

            # PUT /config/me encrypts all sensitive fields at rest.
            put_payload = {
                "llmConfig": {
                    f: f"val-{f}" for f in SENSITIVE_LLM_FIELDS if f != "llmCustomHeaders"
                }
                | {"llmCustomHeaders": {"X-Put": "put-hdr"}},
                "otherConfig": {f: f"val-{f}" for f in SENSITIVE_OTHER_FIELDS},
            }
            put_resp = await client.put("/api/v1/config/me", json=put_payload, headers=headers)
            assert put_resp.status_code == 200, put_resp.text
            async with sessions() as db:
                row = await db.scalar(select(UserConfig).where(UserConfig.user_id == "u-rt"))
                assert row is not None
                for field in SENSITIVE_LLM_FIELDS:
                    if field == "llmCustomHeaders":
                        assert "put-hdr" not in row.llm_config
                    else:
                        assert f"val-{field}" not in row.llm_config
                    stored = json.loads(row.llm_config)[field]
                    assert encryption_service.is_encrypted(stored)
                for field in SENSITIVE_OTHER_FIELDS:
                    assert f"val-{field}" not in row.other_config
                    stored = json.loads(row.other_config)[field]
                    assert encryption_service.is_encrypted(stored)
    finally:
        await engine.dispose()


# ---------------------------------------------------------------------------
# 4. Encryption-at-rest round-trip, key rotation, & Fernet tamper rejection
# ---------------------------------------------------------------------------


def test_encryption_roundtrip_rotation_and_tamper_fuzz(monkeypatch):
    rng = random.Random(SEED + 3)
    old_fernet_key = Fernet.generate_key().decode("ascii")
    new_fernet_key = Fernet.generate_key().decode("ascii")
    foreign_fernet = Fernet(Fernet.generate_key())

    # Round-trip fuzz across arbitrary Unicode, whitespace, punctuation, and lengths.
    assert encrypt_sensitive_data("") == ""
    assert decrypt_sensitive_data("") == ""
    assert encryption_service.is_encrypted("") is False
    assert reencrypt_value("") == ""

    for _ in range(40):
        secret = _rand_text(rng, min_len=1, max_len=256)
        ct1 = encrypt_sensitive_data(secret)
        ct2 = encrypt_sensitive_data(secret)
        assert ct1 != ct2  # Randomized IV per encryption
        assert ct1.startswith("gAAAAA")
        assert encryption_service.is_encrypted(ct1) is True
        assert decrypt_sensitive_data(ct1) == secret

        # Tamper rejection across every mutation mode.
        tampered = _mutate_fernet_token(rng, ct1)
        assert encryption_service.is_encrypted(tampered) is False
        assert decrypt_sensitive_data(tampered) != secret
        with pytest.raises(InvalidToken):
            reencrypt_value(tampered)

    # Foreign-key Fernet token must also be rejected.
    foreign_ct = foreign_fernet.encrypt(b"sk-foreign").decode("ascii")
    assert encryption_service.is_encrypted(foreign_ct) is False
    with pytest.raises(InvalidToken):
        reencrypt_value(foreign_ct)

    # Config helpers round-trip and non-mutation guarantees.
    raw_llm = {"llmApiKey": "sk-1", "llmCustomHeaders": {"Authorization": "Bearer sk-2"}}
    enc_llm = encrypt_config(raw_llm, SENSITIVE_LLM_FIELDS)
    assert enc_llm["llmApiKey"] != "sk-1"
    dec_llm = decrypt_config(enc_llm, SENSITIVE_LLM_FIELDS)
    assert dec_llm["llmApiKey"] == "sk-1"
    assert json.loads(dec_llm["llmCustomHeaders"]) == {"Authorization": "Bearer sk-2"}

    raw_other = {
        "sshPrivateKey": "-----BEGIN KEY-----",
        "embedding_config": {"provider": "openai", "api_key": "sk-emb"},
    }
    assert "sshPrivateKey" not in without_ssh_key(raw_other)
    assert "sshPrivateKey" in raw_other
    assert "api_key" not in without_embedding_key(raw_other)["embedding_config"]
    assert "api_key" in raw_other["embedding_config"]

    # Non-Fernet passphrase entry in ENCRYPTION_KEYS still derives a working keyring.
    _set_keyring(monkeypatch, "plain-passphrase-key", "legacy-secret-xyz-0123456789-abcdef")
    pass_ct = encrypt_sensitive_data("sk-passphrase")
    assert decrypt_sensitive_data(pass_ct) == "sk-passphrase"

    # Key rotation preserves Fernet timestamp and moves ciphertext to the primary key.
    _set_keyring(monkeypatch, old_fernet_key, "legacy-secret-xyz-0123456789-abcdef")
    old_ct = encrypt_sensitive_data("sk-rotate-me")
    old_ts = Fernet(old_fernet_key.encode()).extract_timestamp(old_ct.encode())
    old_ssh = protect_ssh_key({"sshPrivateKey": "ssh-rotate"})["sshPrivateKey"]
    old_emb = protect_embedding_key(
        {"embedding_config": {"provider": "openai", "api_key": "emb-rotate"}}
    )["embedding_config"]["api_key"]
    assert abs(old_ts - time.time()) < 10

    _set_keyring(
        monkeypatch, f"{new_fernet_key},{old_fernet_key}", "legacy-secret-xyz-0123456789-abcdef"
    )
    # Still decrypts old tokens before rotation.
    assert decrypt_sensitive_data(old_ct) == "sk-rotate-me"
    rotated_ct = reencrypt_value(old_ct)
    assert Fernet(new_fernet_key.encode()).decrypt(rotated_ct.encode()) == b"sk-rotate-me"
    assert Fernet(new_fernet_key.encode()).extract_timestamp(rotated_ct.encode()) == old_ts

    rotated_ssh = protect_ssh_key({"sshPrivateKey": old_ssh})["sshPrivateKey"]
    assert Fernet(new_fernet_key.encode()).decrypt(rotated_ssh.encode()) == b"ssh-rotate"
    rotated_emb = protect_embedding_key(
        {"embedding_config": {"provider": "openai", "api_key": old_emb}}
    )["embedding_config"]["api_key"]
    assert Fernet(new_fernet_key.encode()).decrypt(rotated_emb.encode()) == b"emb-rotate"

    # Verify a flipped payload byte in raw Fernet binary always fails rotation.
    raw_bytes = bytearray(base64.urlsafe_b64decode(rotated_ct.encode("ascii")))
    raw_bytes[-1] ^= 0x01
    bitflipped = base64.urlsafe_b64encode(bytes(raw_bytes)).decode("ascii")
    assert bitflipped.startswith("gAAAAA")
    with pytest.raises(InvalidToken):
        reencrypt_value(bitflipped)

    # Clear cache so subsequent tests pick up clean mock_settings.
    encryption._keyring.cache_clear()
    encryption.EncryptionService._instance = None


async def test_db_import_rotates_old_key_and_rolls_back_on_tampered_tokens(
    tmp_path, monkeypatch, mock_settings
):
    old_key = Fernet.generate_key().decode("ascii")
    new_key = Fernet.generate_key().decode("ascii")
    active_settings = _set_keyring(monkeypatch, old_key, "legacy-secret-abc-0123456789-abcdef")
    engine, sessions, app = await _make_isolated_env(tmp_path, monkeypatch, active_settings)
    try:
        async with sessions() as db:
            db.add(User(id="u-rot", email="rot@example.org", hashed_password="x", is_active=True))
            await db.commit()
        headers = _auth_headers("u-rot")

        # Mint valid tokens under old_key.
        old_tokens = {
            "llmApiKey": encrypt_sensitive_data("sk-old-main"),
            "llmCustomHeaders": encrypt_sensitive_data(json.dumps({"X-Key": "old-hdr"})),
            "roleApiKey": encrypt_sensitive_data("sk-old-role"),
            "githubToken": encrypt_sensitive_data("ghp_old"),
            "sshPrivateKey": encrypt_sensitive_data("ssh-old"),
            "embKey": encrypt_sensitive_data("emb-old"),
        }
        tampered_token = _mutate_fernet_token(random.Random(SEED + 4), old_tokens["llmApiKey"])

        # Switch keyring so new_key is primary and old_key is secondary.
        active_settings = _set_keyring(
            monkeypatch, f"{new_key},{old_key}", "legacy-secret-abc-0123456789-abcdef"
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Tampered Fernet blob in ANY credential field must return 400 and roll back projects.
            tamper_cases = [
                ("proj-tamper-1", {"llmApiKey": tampered_token}, {}),
                ("proj-tamper-2", {"llmCustomHeaders": tampered_token}, {}),
                (
                    "proj-tamper-3",
                    {"roleModels": {"hunter": {"apiKey": tampered_token}}},
                    {},
                ),
                (
                    "proj-tamper-4",
                    {"roleModels": {"hunter": {"api_key": tampered_token}}},
                    {},
                ),
                (
                    "proj-tamper-5",
                    {"roleModels": {"hunter": {"llmApiKey": tampered_token}}},
                    {},
                ),
                ("proj-tamper-6", {}, {"githubToken": tampered_token}),
                ("proj-tamper-7", {}, {"sshPrivateKey": tampered_token}),
                (
                    "proj-tamper-8",
                    {},
                    {
                        "embedding_config": {
                            "provider": "openai",
                            "base_url": "https://api.openai.com/v1",
                            "api_key": tampered_token,
                        }
                    },
                ),
            ]
            for pid, llm_cfg, other_cfg in tamper_cases:
                payload = _backup(
                    "u-rot",
                    projects=[{"id": pid, "name": pid, "source_type": "zip"}],
                    user_config={"llm_config": llm_cfg, "other_config": other_cfg},
                )
                resp = await client.post(
                    "/api/v1/database/import", files=_upload_json(payload), headers=headers
                )
                assert resp.status_code == 400, (pid, resp.status_code, resp.text)

            async with sessions() as db:
                for pid, _, _ in tamper_cases:
                    assert await db.get(Project, pid) is None

            # Valid tokens encrypted with old_key rotate seamlessly onto new_key on import.
            rotate_payload = _backup(
                "u-rot",
                user_config={
                    "llm_config": {
                        "llmApiKey": old_tokens["llmApiKey"],
                        "llmCustomHeaders": old_tokens["llmCustomHeaders"],
                        "roleModels": {"hunter": {"apiKey": old_tokens["roleApiKey"]}},
                    },
                    "other_config": {
                        "githubToken": old_tokens["githubToken"],
                        "sshPrivateKey": old_tokens["sshPrivateKey"],
                        "embedding_config": {
                            "provider": "openai",
                            "base_url": "https://api.openai.com/v1",
                            "api_key": old_tokens["embKey"],
                        },
                    },
                },
            )
            ok = await client.post(
                "/api/v1/database/import", files=_upload_json(rotate_payload), headers=headers
            )
            assert ok.status_code == 200, ok.text

            primary = Fernet(new_key.encode())
            async with sessions() as db:
                row = await db.scalar(select(UserConfig).where(UserConfig.user_id == "u-rot"))
                assert row is not None
                stored_llm = json.loads(row.llm_config)
                stored_other = json.loads(row.other_config)
                assert primary.decrypt(stored_llm["llmApiKey"].encode()) == b"sk-old-main"
                assert json.loads(primary.decrypt(stored_llm["llmCustomHeaders"].encode())) == {
                    "X-Key": "old-hdr"
                }
                assert (
                    primary.decrypt(stored_llm["roleModels"]["hunter"]["apiKey"].encode())
                    == b"sk-old-role"
                )
                assert primary.decrypt(stored_other["githubToken"].encode()) == b"ghp_old"
                assert primary.decrypt(stored_other["sshPrivateKey"].encode()) == b"ssh-old"
                assert (
                    primary.decrypt(stored_other["embedding_config"]["api_key"].encode())
                    == b"emb-old"
                )
    finally:
        encryption._keyring.cache_clear()
        encryption.EncryptionService._instance = None
        await engine.dispose()
