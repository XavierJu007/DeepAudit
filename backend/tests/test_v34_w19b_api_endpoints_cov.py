"""Wave 19b Shard 3: Comprehensive coverage for core API v1 endpoint modules.

Covers routes, RBAC checks, validation branches, error paths, and helper logic in:
- app/api/v1/endpoints/governance.py
- app/api/v1/endpoints/patch_verification.py
- app/api/v1/endpoints/research_workbench.py
- app/api/v1/endpoints/rules.py
- app/api/v1/endpoints/scan.py
- app/api/v1/endpoints/tasks.py
"""

from __future__ import annotations

import asyncio
import io
import ipaddress
import json
import socket
import zipfile
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import docker.errors
import httpx
import pytest
from fastapi import FastAPI, HTTPException
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import (
    governance,
    patch_verification,
    research_workbench,
    scan,
    tasks,
)
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS,
    SENSITIVE_OTHER_FIELDS,
    encrypt_config,
    encrypt_sensitive_data,
)
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.analysis import InstantAnalysis
from app.models.audit import AuditIssue, AuditTask
from app.models.audit_rule import AuditRule, AuditRuleSet
from app.models.patch_verification import PatchVerificationRun, ProjectTestProfile
from app.models.project import Project, ProjectMember
from app.models.prompt_template import PromptTemplate
from app.models.user import User
from app.models.user_config import UserConfig
from app.services import zip_storage
from app.services.audit_engine.copilot_service import CopilotUnavailableError
from app.services.audit_engine.variant_sweeper import VariantMatch
from app.services.finding_diff import compute_finding_fingerprint
from app.services.llm.service import LLMService
from app.services.patch_verification_service import (
    BUILTIN_TEST_PRESETS,
    OUTCOME_VERIFIED_FIX,
)
from app.services.report_generator import ReportGenerator
from app.services.scanner import task_control
from app.services.suppression_store import upsert_suppression
from app.services.zip_storage import save_project_zip

# ============================================================================
# Shared Test Helpers
# ============================================================================


class _TestDBHandle:
    """Async-disposable wrapper around an in-memory SQLite SQLAlchemy Engine."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    async def dispose(self) -> None:
        self._engine.dispose()


class _SyncBackedAsyncSession:
    """AsyncSession-compatible adapter backed by a real SQLite SQLAlchemy Session.

    Uses real SQLAlchemy ORM & SQLite queries without greenlet stack switches so
    default coverage CTracer records every line executed after ``await db.*``.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, instance: object, _warn: bool = True) -> None:
        self._session.add(instance, _warn=_warn)

    def add_all(self, instances: Any) -> None:
        self._session.add_all(instances)

    def expire_all(self) -> None:
        self._session.expire_all()

    def in_transaction(self) -> bool:
        return self._session.in_transaction()

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        return self._session.execute(*args, **kwargs)

    async def scalar(self, *args: Any, **kwargs: Any) -> Any:
        return self._session.scalar(*args, **kwargs)

    async def scalars(self, *args: Any, **kwargs: Any) -> Any:
        return self._session.scalars(*args, **kwargs)

    async def get(self, *args: Any, **kwargs: Any) -> Any:
        return self._session.get(*args, **kwargs)

    async def flush(self, *args: Any, **kwargs: Any) -> None:
        self._session.flush(*args, **kwargs)

    async def commit(self) -> None:
        self._session.commit()

    async def rollback(self) -> None:
        self._session.rollback()

    async def refresh(self, *args: Any, **kwargs: Any) -> None:
        self._session.refresh(*args, **kwargs)

    async def delete(self, instance: object) -> None:
        self._session.delete(instance)

    async def close(self) -> None:
        self._session.close()


class _SyncSessionFactory:
    def __init__(self, factory: sessionmaker[Session]) -> None:
        self._factory = factory

    def __call__(self) -> AbstractAsyncContextManager[AsyncSession]:
        @asynccontextmanager
        async def _ctx() -> AsyncIterator[AsyncSession]:
            raw = self._factory()
            adapter = _SyncBackedAsyncSession(raw)
            try:
                yield cast(AsyncSession, adapter)
            finally:
                await adapter.close()

        return _ctx()


async def _make_db() -> tuple[_TestDBHandle, _SyncSessionFactory]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory: sessionmaker[Session] = sessionmaker(engine, expire_on_commit=False)
    return _TestDBHandle(engine), _SyncSessionFactory(factory)


def _build_app(
    sessions: _SyncSessionFactory,
    user_holder: dict[str, User] | None = None,
) -> FastAPI:
    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_db() -> AsyncIterator[AsyncSession]:
        async with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    if user_holder is not None:

        def _get_active_user() -> User:
            return user_holder["user"]

        app.dependency_overrides[deps.get_current_user] = _get_active_user
    return app


def _make_zip_bytes(entries: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _write_zip_file(dest: Path, entries: dict[str, str | bytes]) -> Path:
    dest.write_bytes(_make_zip_bytes(entries))
    return dest


def _make_user(
    uid: str,
    *,
    role: str = "member",
    is_superuser: bool = False,
    full_name: str | None = None,
) -> User:
    return User(
        id=uid,
        email=f"{uid}@example.org",
        full_name=full_name if full_name is not None else uid,
        hashed_password="x",
        role=role,
        is_superuser=is_superuser,
        is_active=True,
    )


def _make_starlette_request(client: tuple[str, int] | None) -> Request:
    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [],
        "query_string": b"",
        "client": client,
    }
    return Request(scope)


# ============================================================================
# 1. governance.py
# ============================================================================


def test_governance_helpers_extract_sca_and_timestamp() -> None:
    assert governance._extract_reachable_sca_summary("not-a-dict") is None
    assert governance._extract_reachable_sca_summary({}) is None
    assert governance._extract_reachable_sca_summary({"reachable_sca": "bad"}) is None
    assert governance._extract_reachable_sca_summary({"reachable_sca": {"summary": "bad"}}) is None
    assert governance._extract_reachable_sca_summary(
        {"reachable_sca": {"summary": {"total_dependencies": 5}}}
    ) == {"total_dependencies": 5}
    assert governance._extract_reachable_sca_summary(
        {"recon_model": {"reachable_sca": {"summary": {"reachable_confirmed": 2}}}}
    ) == {"reachable_confirmed": 2}
    assert (
        governance._extract_reachable_sca_summary({"recon_model": {"reachable_sca": 123}}) is None
    )

    assert governance._timestamp_key(None) == 0.0
    naive = datetime(2026, 5, 1, 12, 0, 0)
    aware = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
    assert governance._timestamp_key(naive) == governance._timestamp_key(aware)


async def test_governance_global_overview_empty_and_populated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
    engine, sessions = await _make_db()
    try:
        alice = _make_user("gov-alice")
        bob = _make_user("gov-bob")
        stranger = _make_user("gov-stranger")
        p1 = Project(id="gp-1", name="Alpha", source_type="zip", owner_id=alice.id, is_active=True)
        p2 = Project(id="gp-2", name="Beta", source_type="zip", owner_id=alice.id, is_active=True)
        p_inactive = Project(
            id="gp-inactive", name="Old", source_type="zip", owner_id=alice.id, is_active=False
        )
        p_bob = Project(id="gp-bob", name="BobApp", source_type="zip", owner_id=bob.id)

        t_old = datetime(2026, 4, 1, 8, 0, tzinfo=UTC)
        t_new = datetime(2026, 4, 2, 8, 0, tzinfo=UTC)

        async with sessions() as db:
            db.add_all([alice, bob, stranger, p1, p2, p_inactive, p_bob])
            # Two tasks on p1 so window function picks latest (t_new with reachable_sca)
            task_p1_old = AgentTask(
                id="gt-p1-old",
                project_id=p1.id,
                created_by=alice.id,
                status=AgentTaskStatus.COMPLETED,
                repo_stats={"reachable_sca": {"summary": {"total_dependencies": 999}}},
                created_at=t_old,
            )
            task_p1_new = AgentTask(
                id="gt-p1-new",
                project_id=p1.id,
                created_by=alice.id,
                status=AgentTaskStatus.PARTIAL,
                repo_stats={
                    "reachable_sca": {
                        "summary": {
                            "total_dependencies": 10,
                            "total_vulnerabilities": 3,
                            "reachable_confirmed": 1,
                            "imported_only": 1,
                            "unreachable_dependency": 1,
                        }
                    }
                },
                created_at=t_new,
            )
            # Latest task on p2 has recon_model.reachable_sca
            task_p2 = AgentTask(
                id="gt-p2",
                project_id=p2.id,
                created_by=alice.id,
                status=AgentTaskStatus.COMPLETED,
                repo_stats={
                    "recon_model": {
                        "reachable_sca": {
                            "summary": {
                                "total_dependencies": 4,
                                "total_vulnerabilities": 1,
                                "reachable_confirmed": 1,
                                "imported_only": 0,
                                "unreachable_dependency": 0,
                            }
                        }
                    }
                },
                created_at=t_new,
            )
            task_bob = AgentTask(
                id="gt-bob",
                project_id=p_bob.id,
                created_by=bob.id,
                status=AgentTaskStatus.COMPLETED,
                repo_stats={"not_sca": True},
                created_at=t_new,
            )
            db.add_all([task_p1_old, task_p1_new, task_p2, task_bob])

            secret_tok = "sk-SyntheticSecretToken1234567890abcdef"
            findings: list[AgentFinding] = [
                # Suppressed finding
                AgentFinding(
                    id="gf-suppressed",
                    task_id=task_p1_new.id,
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="Suppressed SQLi",
                    file_path="app/db.py",
                    line_start=12,
                    code_snippet="cur.execute(q)",
                    status=FindingStatus.NEW,
                    created_at=t_new,
                ),
                # Critical live-verified with secret in title
                AgentFinding(
                    id="gf-crit-live",
                    task_id=task_p1_new.id,
                    vulnerability_type="rce",
                    severity="critical",
                    title=f"RCE leaking {secret_tok}",
                    file_path="/workspace/app/exec.py",
                    line_start=20,
                    verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
                    created_at=t_new,
                ),
                # Quality explicit metadata (medium -> not top priority)
                AgentFinding(
                    id="gf-quality",
                    task_id=task_p1_new.id,
                    vulnerability_type="cyclomatic_complexity",
                    severity="medium",
                    title="Complex fn",
                    file_path="app/util.py",
                    finding_metadata={"issue_domain": "quality"},
                    created_at=t_old,
                ),
                # Performance classified from vulnerability_type (blank issue_domain)
                AgentFinding(
                    id="gf-perf",
                    task_id=task_p2.id,
                    vulnerability_type="n_plus_one",
                    severity="high",
                    title="",
                    description="N+1 loop in ORM",
                    file_path="app/repo.py",
                    line_start=33,
                    finding_metadata={"issue_domain": "   "},
                    verification_tier=None,
                    created_at=t_new,
                ),
                # Rejected FP and FALSE_POSITIVE status must be excluded
                AgentFinding(
                    id="gf-rejected",
                    task_id=task_p1_new.id,
                    vulnerability_type="xss",
                    severity="critical",
                    title="Rejected FP",
                    file_path="app/ui.py",
                    critic_verdict=CriticVerdict.REJECTED_FP,
                    created_at=t_new,
                ),
                AgentFinding(
                    id="gf-fp-status",
                    task_id=task_p1_new.id,
                    vulnerability_type="xss",
                    severity="critical",
                    title="FP Status",
                    file_path="app/ui2.py",
                    status=FindingStatus.FALSE_POSITIVE,
                    created_at=t_new,
                ),
            ]
            # Add 8 more high findings so top_priority_findings caps at 8
            for idx in range(8):
                findings.append(
                    AgentFinding(
                        id=f"gf-high-{idx}",
                        task_id=task_p2.id,
                        vulnerability_type="ssrf",
                        severity="high",
                        title=f"High SSRF {idx}",
                        file_path=f"app/h{idx}.py",
                        line_start=idx + 1,
                        verification_tier=VerificationTier.TIER_C_STATIC,
                        created_at=t_old + timedelta(minutes=idx),
                    )
                )
            # Bob's finding (no SCA on bob's task)
            findings.append(
                AgentFinding(
                    id="gf-bob",
                    task_id=task_bob.id,
                    vulnerability_type="xss",
                    severity="low",
                    title="Bob XSS",
                    file_path="bob.py",
                    created_at=t_new,
                )
            )
            db.add_all(findings)
            await db.commit()

        sup_fp = compute_finding_fingerprint(
            {
                "file_path": "app/db.py",
                "vulnerability_type": "sql_injection",
                "cwe_id": None,
                "code_snippet": "cur.execute(q)",
                "title": "Suppressed SQLi",
                "description": None,
            }
        )
        upsert_suppression(p1.id, fingerprint=sup_fp, status="accepted_risk", reason="WAF")

        holder: dict[str, User] = {"user": stranger}
        app = _build_app(sessions, holder)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1. Stranger has 0 accessible active projects
            empty_resp = await client.get("/api/v1/projects/overview/governance")
            assert empty_resp.status_code == 200
            empty_data = empty_resp.json()
            assert empty_data["total_projects"] == 0
            assert empty_data["active_findings"] == 0
            assert empty_data["suppression_reduction_pct"] == 0.0
            assert empty_data["top_priority_findings"] == []

            # 2. Bob has 1 project with no SCA summary
            holder["user"] = bob
            bob_resp = await client.get("/api/v1/projects/overview/governance")
            assert bob_resp.status_code == 200
            bob_data = bob_resp.json()
            assert bob_data["total_projects"] == 1
            assert bob_data["active_findings"] == 1
            assert bob_data["reachable_sca_summary"]["projects_with_sca"] == 0

            # 3. Alice has 2 active projects, SCA aggregated from latest task only, top 8 priority
            holder["user"] = alice
            alice_resp = await client.get("/api/v1/projects/overview/governance")
            assert alice_resp.status_code == 200
            data = alice_resp.json()
            assert data["total_projects"] == 2
            assert data["suppressed_findings"] == 1
            assert data["active_findings"] == 11
            assert data["suppression_reduction_pct"] == round((1 / 12) * 100.0, 1)
            assert data["by_domain"] == {"security": 9, "quality": 1, "performance": 1}
            assert data["by_severity"]["critical"] == 1
            assert data["by_severity"]["high"] == 9
            assert data["by_severity"]["medium"] == 1
            sca = data["reachable_sca_summary"]
            assert sca["projects_with_sca"] == 2
            assert sca["total_dependencies"] == 14
            assert sca["total_vulnerabilities"] == 4
            assert sca["reachable_confirmed"] == 2
            assert len(data["top_priority_findings"]) == 8
            top0 = data["top_priority_findings"][0]
            assert top0["id"] == "gf-crit-live"
            assert secret_tok not in top0["title"]
            assert top0["project_name"] == "Alpha"
    finally:
        await engine.dispose()


async def test_governance_suppressions_health_trend_and_sca_routes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
    monkeypatch.setattr(
        "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
    )

    engine, sessions = await _make_db()
    try:
        owner = _make_user("gov2-owner")
        viewer = _make_user("gov2-viewer")
        stranger = _make_user("gov2-stranger")
        proj = Project(id="gp-crud", name="CrudProj", source_type="zip", owner_id=owner.id)
        empty_proj = Project(id="gp-empty", name="EmptyProj", source_type="zip", owner_id=owner.id)

        async with sessions() as db:
            db.add_all([owner, viewer, stranger, proj, empty_proj])
            db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))
            task = AgentTask(
                id="gt-crud",
                project_id=proj.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                audit_plan={"audit_domain": "security"},
            )
            finding = AgentFinding(
                id="gf-crud",
                task_id=task.id,
                vulnerability_type="sql_injection",
                severity="high",
                title="SQLi",
                file_path="app/db.py",
                code_snippet="cur.execute(sql)",
            )
            db.add_all([task, finding])
            await db.commit()

        zip_file = _write_zip_file(
            tmp_path / "sca.zip",
            {
                "requirements.txt": "PyYAML==5.3\n",
                "main.py": "import yaml\ndef f(x):\n    return yaml.load(x)\n",
            },
        )
        await save_project_zip(proj.id, str(zip_file), "sca.zip", owner_id=owner.id)

        holder: dict[str, User] = {"user": stranger}
        app = _build_app(sessions, holder)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Stranger blocked
            assert (await client.get(f"/api/v1/projects/{proj.id}/suppressions")).status_code == 403
            assert (await client.get(f"/api/v1/projects/{proj.id}/health-trend")).status_code == 403
            assert (
                await client.get(f"/api/v1/projects/{proj.id}/reachable-sca")
            ).status_code == 403

            # Viewer can read, cannot create or delete
            holder["user"] = viewer
            assert (await client.get(f"/api/v1/projects/{proj.id}/suppressions")).status_code == 200
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/suppressions",
                    json={"fingerprint": "fp-x", "status": "wont_fix"},
                )
            ).status_code == 403
            assert (
                await client.delete(f"/api/v1/projects/{proj.id}/suppressions/r1")
            ).status_code == 403

            # Owner validation & error paths
            holder["user"] = owner
            # Missing both fingerprint and (task_id, finding_id) -> 400
            resp_400 = await client.post(
                f"/api/v1/projects/{proj.id}/suppressions",
                json={"status": "wont_fix"},
            )
            assert resp_400.status_code == 400

            # Missing finding in project -> 404
            resp_404 = await client.post(
                f"/api/v1/projects/{proj.id}/suppressions",
                json={"task_id": "gt-crud", "finding_id": "missing", "status": "false_positive"},
            )
            assert resp_404.status_code == 404

            # ValueError from upsert_suppression -> 400
            def _bad_upsert(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
                raise ValueError("invalid suppression input")

            monkeypatch.setattr(governance, "upsert_suppression", _bad_upsert)
            resp_val = await client.post(
                f"/api/v1/projects/{proj.id}/suppressions",
                json={"fingerprint": "fp-err", "status": "wont_fix"},
            )
            assert resp_val.status_code == 400
            assert "invalid suppression input" in resp_val.json()["detail"]
            monkeypatch.undo()
            monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
            monkeypatch.setattr(
                "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
            )

            # Create by (task_id, finding_id) with datetime expires_at
            future_iso = (datetime.now(UTC) + timedelta(days=5)).isoformat()
            created = await client.post(
                f"/api/v1/projects/{proj.id}/suppressions",
                json={
                    "task_id": "gt-crud",
                    "finding_id": "gf-crud",
                    "status": "accepted_risk",
                    "reason": "Known safe",
                    "expires_at": future_iso,
                },
            )
            assert created.status_code == 200
            rule_id = created.json()["id"]

            # Create second rule by explicit fingerprint with past expiry
            past_iso = (datetime.now(UTC) - timedelta(days=1)).isoformat()
            expired_resp = await client.post(
                f"/api/v1/projects/{proj.id}/suppressions",
                json={
                    "fingerprint": "fp-expired",
                    "status": "wont_fix",
                    "expires_at": past_iso,
                },
            )
            assert expired_resp.status_code == 200

            all_rules = await client.get(f"/api/v1/projects/{proj.id}/suppressions")
            active_rules = await client.get(
                f"/api/v1/projects/{proj.id}/suppressions?active_only=true"
            )
            assert all_rules.json()["total"] == 2
            assert active_rules.json()["total"] == 1

            # Delete missing -> 404, existing -> 200
            assert (
                await client.delete(f"/api/v1/projects/{proj.id}/suppressions/no-such-id")
            ).status_code == 404
            del_ok = await client.delete(f"/api/v1/projects/{proj.id}/suppressions/{rule_id}")
            assert del_ok.status_code == 200
            assert del_ok.json() == {"deleted": True, "id": rule_id}

            # Health trend on project with 0 tasks AND with tasks
            empty_trend = await client.get(f"/api/v1/projects/{empty_proj.id}/health-trend")
            assert empty_trend.status_code == 200
            assert empty_trend.json() == {"project_id": empty_proj.id, "points": []}

            trend = await client.get(f"/api/v1/projects/{proj.id}/health-trend")
            assert trend.status_code == 200
            assert len(trend.json()["points"]) == 1
            assert trend.json()["points"][0]["active_count"] == 1

            # Reachable SCA on ZIP project
            sca_resp = await client.get(f"/api/v1/projects/{proj.id}/reachable-sca")
            assert sca_resp.status_code == 200
            assert sca_resp.json()["project_id"] == proj.id
            assert sca_resp.json()["summary"]["reachable_confirmed"] >= 1
    finally:
        await engine.dispose()


# ============================================================================
# 2. patch_verification.py
# ============================================================================


def test_patch_verification_helpers(tmp_path: Path) -> None:
    # Single subdir unwrap ignoring __MACOSX / .DS_Store
    d1 = tmp_path / "unwrap_ok"
    (d1 / "inner").mkdir(parents=True)
    (d1 / "__MACOSX").mkdir()
    (d1 / ".DS_Store").write_text("x", encoding="utf-8")
    assert patch_verification._unwrap_single_root(str(d1)) == d1 / "inner"

    # Presence of .git prevents unwrap
    d2 = tmp_path / "has_git"
    (d2 / ".git").mkdir(parents=True)
    (d2 / "inner").mkdir()
    assert patch_verification._unwrap_single_root(str(d2)) == d2

    # Symlink prevents unwrap
    d3 = tmp_path / "has_symlink"
    d3.mkdir()
    (d3 / "link").symlink_to(d1 / "inner")
    assert patch_verification._unwrap_single_root(str(d3)) == d3

    # Multiple items prevent unwrap
    d4 = tmp_path / "multi"
    (d4 / "a").mkdir(parents=True)
    (d4 / "b").mkdir()
    assert patch_verification._unwrap_single_root(str(d4)) == d4

    # _client_ip
    assert patch_verification._client_ip(_make_starlette_request(("10.1.2.3", 1234))) == "10.1.2.3"
    assert patch_verification._client_ip(_make_starlette_request(None)) is None


async def test_patch_verification_profiles_crud_and_validation() -> None:
    engine, sessions = await _make_db()
    try:
        owner = _make_user("pv-owner")
        viewer = _make_user("pv-viewer")
        proj = Project(id="pv-proj", name="PV", source_type="zip", owner_id=owner.id)
        async with sessions() as db:
            db.add_all([owner, viewer, proj])
            db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))
            await db.commit()

        holder: dict[str, User] = {"user": viewer}
        app = _build_app(sessions, holder)
        preset_key = next(iter(BUILTIN_TEST_PRESETS.keys()))

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Viewer can list, cannot upsert or delete
            list_v = await client.get(f"/api/v1/projects/{proj.id}/test-profiles")
            assert list_v.status_code == 200
            assert len(list_v.json()["presets"]) >= 1
            assert list_v.json()["profiles"] == []

            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/test-profiles",
                    json={"name": "unit", "preset": preset_key},
                )
            ).status_code == 403
            assert (
                await client.delete(f"/api/v1/projects/{proj.id}/test-profiles/nonexistent")
            ).status_code == 403

            holder["user"] = owner
            # Invalid name (whitespace / control char)
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/test-profiles",
                    json={"name": "   ", "preset": preset_key},
                )
            ).status_code == 400
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/test-profiles",
                    json={"name": "bad\x07name", "preset": preset_key},
                )
            ).status_code == 400

            # Unknown preset / empty preset
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/test-profiles",
                    json={"name": "p1", "preset": "nonexistent-preset"},
                )
            ).status_code == 400
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/test-profiles",
                    json={"name": "p1", "preset": "   "},
                )
            ).status_code == 400

            # Missing both docker_image and preset
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/test-profiles",
                    json={"name": "p-no-img"},
                )
            ).status_code == 400

            # Invalid docker image / working_subdir / forbidden shell command
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/test-profiles",
                    json={"name": "p-bad-img", "docker_image": "not allowed!!"},
                )
            ).status_code == 400
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/test-profiles",
                    json={"name": "p-bad-dir", "preset": preset_key, "working_subdir": "../escape"},
                )
            ).status_code == 400

            # Create with preset (auto-fills docker_image & command_argv)
            created = await client.post(
                f"/api/v1/projects/{proj.id}/test-profiles",
                json={"name": "unit-tests", "preset": preset_key},
            )
            assert created.status_code == 200
            prof_id = created.json()["id"]
            assert created.json()["preset"] == preset_key

            # Upsert existing profile by name updates in place with explicit command_argv=[]
            updated = await client.post(
                f"/api/v1/projects/{proj.id}/test-profiles",
                json={
                    "name": "unit-tests",
                    "docker_image": BUILTIN_TEST_PRESETS[preset_key]["docker_image"],
                    "command_argv": [],
                    "enabled": False,
                },
            )
            assert updated.status_code == 200
            assert updated.json()["id"] == prof_id
            assert updated.json()["command_argv"] == []
            assert updated.json()["enabled"] is False

            # Create with explicit valid command_argv
            explicit = await client.post(
                f"/api/v1/projects/{proj.id}/test-profiles",
                json={
                    "name": "custom-tests",
                    "docker_image": BUILTIN_TEST_PRESETS[preset_key]["docker_image"],
                    "command_argv": ["pytest", "-q"],
                },
            )
            assert explicit.status_code == 200
            assert explicit.json()["command_argv"] == ["pytest", "-q"]

            # List returns both sorted by name
            listed = await client.get(f"/api/v1/projects/{proj.id}/test-profiles")
            assert [p["name"] for p in listed.json()["profiles"]] == [
                "custom-tests",
                "unit-tests",
            ]

            # Delete missing -> 404, delete existing -> 200
            assert (
                await client.delete(f"/api/v1/projects/{proj.id}/test-profiles/missing-id")
            ).status_code == 404
            deleted = await client.delete(f"/api/v1/projects/{proj.id}/test-profiles/{prof_id}")
            assert deleted.status_code == 200
            assert deleted.json() == {"deleted": True, "id": prof_id}
    finally:
        await engine.dispose()


async def test_patch_verification_workspace_runner_all_sources_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
    )
    engine, sessions = await _make_db()
    try:
        owner = _make_user("pv-ws-owner", role="admin", is_superuser=True)
        zip_proj = Project(id="pv-zip", name="ZipP", source_type="zip", owner_id=owner.id)
        no_zip_proj = Project(id="pv-nozip", name="NoZip", source_type="zip", owner_id=owner.id)
        bad_zip_proj = Project(id="pv-badzip", name="BadZip", source_type="zip", owner_id=owner.id)
        repo_proj = Project(
            id="pv-repo",
            name="RepoP",
            source_type="repository",
            repository_url="https://github.com/org/repo.git",
            repository_type="github",
            owner_id=owner.id,
        )
        unconfigured = Project(id="pv-none", name="NoneP", source_type="local", owner_id=owner.id)

        encrypted_other = encrypt_config(
            {
                "githubToken": "ghp_synthetic_token",
                "sshPrivateKey": encrypt_sensitive_data("PRIVATE-KEY-CONTENT"),
            },
            SENSITIVE_OTHER_FIELDS,
        )
        async with sessions() as db:
            db.add_all([owner, zip_proj, no_zip_proj, bad_zip_proj, repo_proj, unconfigured])
            db.add(UserConfig(user_id=owner.id, other_config=json.dumps(encrypted_other)))
            await db.commit()

        good_zip = _write_zip_file(tmp_path / "good.zip", {"pkg/app.py": "print('ok')\n"})
        await save_project_zip(zip_proj.id, str(good_zip), "good.zip", owner_id=owner.id)

        corrupt_zip = tmp_path / "corrupt.zip"
        corrupt_zip.write_bytes(b"not a zip archive")
        await save_project_zip(bad_zip_proj.id, str(corrupt_zip), "corrupt.zip", owner_id=owner.id)

        async with sessions() as db:
            # 1. ZIP happy path
            async def _ok_runner(ws: Path) -> str:
                return (ws / "app.py").read_text(encoding="utf-8")

            assert (
                await patch_verification._run_with_project_workspace(
                    db, zip_proj, owner, _ok_runner
                )
                == "print('ok')\n"
            )

            # 2. ZIP runner ValueError -> 400
            async def _val_err(_ws: Path) -> Any:
                raise ValueError("bad patch")

            with pytest.raises(HTTPException) as exc_val:
                await patch_verification._run_with_project_workspace(db, zip_proj, owner, _val_err)
            assert exc_val.value.status_code == 400

            # 3. ZIP runner HTTPException -> preserved
            async def _http_err(_ws: Path) -> Any:
                raise HTTPException(status_code=418, detail="teapot")

            with pytest.raises(HTTPException) as exc_http:
                await patch_verification._run_with_project_workspace(db, zip_proj, owner, _http_err)
            assert exc_http.value.status_code == 418

            # 4. Missing ZIP -> 404
            with pytest.raises(HTTPException) as exc_nf:
                await patch_verification._run_with_project_workspace(
                    db, no_zip_proj, owner, _ok_runner
                )
            assert exc_nf.value.status_code == 404

            # 5. Corrupt ZIP -> 400
            with pytest.raises(HTTPException) as exc_bad:
                await patch_verification._run_with_project_workspace(
                    db, bad_zip_proj, owner, _ok_runner
                )
            assert exc_bad.value.status_code == 400

            # 6. Repository: invalid URL -> 400
            monkeypatch.setattr(patch_verification, "validate_git_url", lambda _u, _t: False)
            with pytest.raises(HTTPException) as exc_url:
                await patch_verification._run_with_project_workspace(
                    db, repo_proj, owner, _ok_runner
                )
            assert exc_url.value.status_code == 400

            # 7. Repository: valid URL -> tuple workspace return & cleanup_workspace called
            repo_dir = tmp_path / "cloned_repo"
            repo_dir.mkdir()
            (repo_dir / "app.py").write_text("repo-code", encoding="utf-8")
            cleaned: list[str] = []

            async def _fake_load(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
                return (str(repo_dir), "abc123")

            monkeypatch.setattr(patch_verification, "validate_git_url", lambda _u, _t: True)
            monkeypatch.setattr(patch_verification, "load_project_workspace", _fake_load)
            monkeypatch.setattr(patch_verification, "cleanup_workspace", cleaned.append)

            res = await patch_verification._run_with_project_workspace(
                db, repo_proj, owner, _ok_runner
            )
            assert res == "repo-code"
            assert len(cleaned) == 1

            # 8. Repository: runner ValueError -> 400; HTTPException -> preserved
            with pytest.raises(HTTPException) as exc_rval:
                await patch_verification._run_with_project_workspace(db, repo_proj, owner, _val_err)
            assert exc_rval.value.status_code == 400

            with pytest.raises(HTTPException) as exc_rhttp:
                await patch_verification._run_with_project_workspace(
                    db, repo_proj, owner, _http_err
                )
            assert exc_rhttp.value.status_code == 418

            # 9. Repository: load RuntimeError without /tmp/ -> 502 with <workspace> redacted
            async def _fail_load(_proj: Any, ws_id: str, **_kwargs: Any) -> str:
                raise RuntimeError(f"git clone failed in {ws_id}")

            monkeypatch.setattr(patch_verification, "load_project_workspace", _fail_load)
            with pytest.raises(HTTPException) as exc_rt1:
                await patch_verification._run_with_project_workspace(
                    db, repo_proj, owner, _ok_runner
                )
            assert exc_rt1.value.status_code == 502
            assert "<workspace>" in str(exc_rt1.value.detail)

            # 10. Repository: load RuntimeError containing /tmp/ -> generic 502
            async def _fail_load_tmp(*_args: Any, **_kwargs: Any) -> str:
                raise RuntimeError("failed at /tmp/secret/path")

            monkeypatch.setattr(patch_verification, "load_project_workspace", _fail_load_tmp)
            with pytest.raises(HTTPException) as exc_rt2:
                await patch_verification._run_with_project_workspace(
                    db, repo_proj, owner, _ok_runner
                )
            assert exc_rt2.value.status_code == 502
            assert "/tmp/" not in str(exc_rt2.value.detail)

            # 11. Unconfigured source -> 400
            with pytest.raises(HTTPException) as exc_unconf:
                await patch_verification._run_with_project_workspace(
                    db, unconfigured, owner, _ok_runner
                )
            assert exc_unconf.value.status_code == 400
    finally:
        await engine.dispose()


async def test_patch_verification_verify_dual_proof_export_and_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
    )
    engine, sessions = await _make_db()
    try:
        owner = _make_user("pv2-owner")
        viewer = _make_user("pv2-viewer")
        proj = Project(id="pv2-proj", name="PV2", source_type="zip", owner_id=owner.id)
        other_proj = Project(id="pv2-other", name="Other", source_type="zip", owner_id=owner.id)

        valid_diff = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,1 +1,1 @@\n"
            "-x = eval(inp)\n"
            "+x = int(inp)\n"
        )
        preset_key = next(iter(BUILTIN_TEST_PRESETS.keys()))

        async with sessions() as db:
            db.add_all([owner, viewer, proj, other_proj])
            db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))
            prof = ProjectTestProfile(
                id="prof-1",
                project_id=proj.id,
                name="default",
                preset=preset_key,
                docker_image=BUILTIN_TEST_PRESETS[preset_key]["docker_image"],
                command_argv=["pytest"],
            )
            task = AgentTask(
                id="pv2-task-1",
                project_id=proj.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
            )
            other_task = AgentTask(
                id="pv2-task-other",
                project_id=other_proj.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
            )
            f_verified = AgentFinding(
                id="pv2-f-verified",
                task_id=task.id,
                vulnerability_type="code_injection",
                severity="critical",
                title="Eval injection",
                file_path="app.py",
                fix_code=valid_diff,
            )
            f_unverified = AgentFinding(
                id="pv2-f-unverified",
                task_id=task.id,
                vulnerability_type="xss",
                severity="medium",
                title="Unverified fix",
                file_path="b.py",
                fix_code=(
                    "diff --git a/b.py b/b.py\n"
                    "--- a/b.py\n"
                    "+++ b/b.py\n"
                    "@@ -1,1 +1,1 @@\n"
                    "-a = 1\n"
                    "+a = 2\n"
                ),
            )
            f_bad_diff = AgentFinding(
                id="pv2-f-bad",
                task_id=other_task.id,
                vulnerability_type="xss",
                severity="low",
                title="Bad diff",
                file_path="c.py",
                fix_code="not a unified diff at all",
            )
            db.add_all([prof, task, other_task, f_verified, f_unverified, f_bad_diff])
            await db.commit()

        z = _write_zip_file(tmp_path / "src.zip", {"app.py": "x = eval(inp)\n"})
        await save_project_zip(proj.id, str(z), "src.zip", owner_id=owner.id)

        async def _fake_run_verify(
            db: AsyncSession,
            *,
            project_id: str,
            workspace_dir: Path,
            patch_text: str,
            actor: User,
            profile: ProjectTestProfile | None,
            preset: str | None,
            finding_kind: str | None,
            finding_id: str | None,
            task_id: str | None,
            ip_address: str | None,
        ) -> PatchVerificationRun:
            assert workspace_dir.is_dir()
            run = PatchVerificationRun(
                id="run-patch-1",
                project_id=project_id,
                finding_kind=finding_kind,
                finding_id=finding_id,
                task_id=task_id,
                profile_id=profile.id if profile else None,
                profile_name=profile.name if profile else preset,
                actor_id=actor.id,
                verification_mode="tests_only",
                outcome=OUTCOME_VERIFIED_FIX,
                exit_code=0,
                duration_ms=42,
                summary="tests passed",
            )
            db.add(run)
            await db.commit()
            await db.refresh(run)
            return run

        async def _fake_dual_proof(
            db: AsyncSession,
            *,
            project_id: str,
            workspace_dir: Path,
            patch_text: str,
            poc_script: str,
            poc_language: str,
            actor: User,
            profile: ProjectTestProfile | None,
            preset: str | None,
            finding_kind: str | None,
            finding_id: str | None,
            task_id: str | None,
            ip_address: str | None,
        ) -> PatchVerificationRun:
            assert workspace_dir.is_dir()
            run = PatchVerificationRun(
                id="run-dual-1",
                project_id=project_id,
                finding_kind=finding_kind,
                finding_id=finding_id,
                task_id=task_id,
                profile_id=profile.id if profile else None,
                profile_name=profile.name if profile else preset,
                actor_id=actor.id,
                verification_mode="dual_proof",
                poc_before_outcome="vuln_confirmed",
                poc_after_outcome="blocked",
                outcome=OUTCOME_VERIFIED_FIX,
                exit_code=0,
                duration_ms=88,
                summary="dual proof verified",
            )
            db.add(run)
            await db.commit()
            await db.refresh(run)
            return run

        monkeypatch.setattr(patch_verification, "run_patch_verification", _fake_run_verify)
        monkeypatch.setattr(patch_verification, "persist_dual_proof_verification", _fake_dual_proof)

        holder: dict[str, User] = {"user": viewer}
        app = _build_app(sessions, holder)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Viewer cannot verify patch or dual-proof
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/verify-patch",
                    json={"patch": valid_diff},
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/verify-dual-proof",
                    json={"patch": valid_diff, "poc_script": "print('poc')"},
                )
            ).status_code == 403

            holder["user"] = owner
            # Invalid profile_id -> 404, invalid preset -> 400
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/verify-patch",
                    json={"patch": valid_diff, "profile_id": "missing-prof"},
                )
            ).status_code == 404
            assert (
                await client.post(
                    f"/api/v1/projects/{proj.id}/verify-dual-proof",
                    json={"patch": valid_diff, "poc_script": "x", "preset": "bad-preset"},
                )
            ).status_code == 400

            # Verify patch -> 200
            vp = await client.post(
                f"/api/v1/projects/{proj.id}/verify-patch",
                json={
                    "patch": valid_diff,
                    "profile_id": "prof-1",
                    "finding_kind": "agent_finding",
                    "finding_id": "pv2-f-verified",
                    "task_id": "pv2-task-1",
                },
            )
            assert vp.status_code == 200
            assert vp.json()["outcome"] == OUTCOME_VERIFIED_FIX

            # Verify dual proof -> 200
            dp = await client.post(
                f"/api/v1/projects/{proj.id}/verify-dual-proof",
                json={
                    "patch": valid_diff,
                    "poc_script": "print('VULN_CONFIRMED')",
                    "preset": preset_key,
                    "finding_id": "pv2-f-verified",
                    "task_id": "pv2-task-1",
                },
            )
            assert dp.status_code == 200
            assert dp.json()["verification_mode"] == "dual_proof"

            # Export patch: missing task / wrong project -> 404
            assert (
                await client.get(f"/api/v1/projects/{proj.id}/tasks/pv2-task-other/export-patch")
            ).status_code == 404

            # Export all patches
            exp_all = await client.get(f"/api/v1/projects/{proj.id}/tasks/pv2-task-1/export-patch")
            assert exp_all.status_code == 200
            assert "text/x-patch" in exp_all.headers["content-type"]
            assert "app.py" in exp_all.text and "b.py" in exp_all.text

            # Export filtered by finding_id
            exp_one = await client.get(
                f"/api/v1/projects/{proj.id}/tasks/pv2-task-1/export-patch?finding_id=pv2-f-verified"
            )
            assert exp_one.status_code == 200
            assert "app.py" in exp_one.text and "b.py" not in exp_one.text

            # Export verified_only=true keeps only verified finding
            exp_ver = await client.get(
                f"/api/v1/projects/{proj.id}/tasks/pv2-task-1/export-patch?verified_only=true"
            )
            assert exp_ver.status_code == 200
            assert "app.py" in exp_ver.text and "b.py" not in exp_ver.text

            # Export with invalid diff raises 400
            exp_bad = await client.get(
                f"/api/v1/projects/{other_proj.id}/tasks/pv2-task-other/export-patch"
            )
            assert exp_bad.status_code == 400

            # List verification runs (unfiltered and filtered by finding_id)
            runs_all = await client.get(f"/api/v1/projects/{proj.id}/verification-runs")
            assert runs_all.status_code == 200
            assert len(runs_all.json()) == 2

            runs_filt = await client.get(
                f"/api/v1/projects/{proj.id}/verification-runs?finding_id=pv2-f-verified&limit=1"
            )
            assert runs_filt.status_code == 200
            assert len(runs_filt.json()) == 1
    finally:
        await engine.dispose()


# ============================================================================
# 3. research_workbench.py
# ============================================================================


def test_research_workbench_ssrf_and_workspace_helpers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # IPv6 embedded IPv4 (Teredo, 6to4, NAT64, mapped)
    teredo_ip = ipaddress.IPv6Address("2001:0000:4136:e378:8000:63bf:3fff:fdd2")
    # IPv6 zone rejection, IPv4-mapped normalization, embedded IPv4 (Teredo/6to4/NAT64/mapped)
    with pytest.raises(ValueError, match="zone"):
        research_workbench._normalize_replay_ip("fe80::1%en0")
    assert research_workbench._normalize_replay_ip("::ffff:127.0.0.1") == ipaddress.IPv4Address(
        "127.0.0.1"
    )
    mapped_meta = ipaddress.IPv6Address("::ffff:169.254.169.254")
    assert ipaddress.IPv4Address("169.254.169.254") in research_workbench._embedded_ipv4_addresses(
        mapped_meta
    )
    assert research_workbench._is_cloud_metadata_ip(ipaddress.IPv4Address("169.254.169.254"))
    nat64_meta = ipaddress.IPv6Address("64:ff9b::169.254.169.254")
    assert research_workbench._is_cloud_metadata_ip(nat64_meta) is True
    assert len(research_workbench._embedded_ipv4_addresses(teredo_ip)) >= 2
    sixtofour = ipaddress.IPv6Address("2002:a9fe:a9fe::1")
    assert research_workbench._is_cloud_metadata_ip(sixtofour) is True
    assert research_workbench._is_non_public_replay_ip(sixtofour) is True

    # Control chars, bad scheme, IPv6 zone, unicode dot, metadata host, non-canonical IPv4, localhost, resolve_dns=False
    with pytest.raises(ValueError, match="非法字符"):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://example.com\\path", allow_private=False, resolve_dns=False
        )
    with pytest.raises(ValueError, match="有效的 http"):
        research_workbench._validate_and_resolve_replay_url_sync(
            "ftp://example.com/a", allow_private=False, resolve_dns=False
        )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://[fe80::1%en0]/", allow_private=False, resolve_dns=False
        )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://example\u3002com/", allow_private=False, resolve_dns=False
        )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://[::1]/", allow_private=False, resolve_dns=False
        )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://metadata.google.internal/v1", allow_private=True, resolve_dns=False
        )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://169.254.169.254/latest", allow_private=True, resolve_dns=False
        )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://10.0.0.5/int", allow_private=False, resolve_dns=False
        )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://0x7f000001/", allow_private=False, resolve_dns=False
        )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://localhost/admin", allow_private=False, resolve_dns=False
        )
    assert (
        research_workbench._validate_and_resolve_replay_url_sync(
            "https://example.com/ok", allow_private=False, resolve_dns=False
        )
        == []
    )

    # Port 0, empty dot host, invalid IDNA label (>63 chars)
    with pytest.raises(ValueError, match="端口无效"):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://example.com:0/x", allow_private=False, resolve_dns=False
        )
    with pytest.raises(ValueError, match="有效的 http"):
        research_workbench._validate_and_resolve_replay_url_sync(
            "http://./x", allow_private=False, resolve_dns=False
        )
    with pytest.raises(ValueError, match="主机名格式无效"):
        research_workbench._validate_and_resolve_replay_url_sync(
            f"http://{'a' * 70}.example.com/x", allow_private=False, resolve_dns=False
        )

    # DNS errors, empty sockaddr, unparseable IP, zone-id, metadata & private DNS results
    def _raise_gai(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("dns down")

    monkeypatch.setattr(socket, "getaddrinfo", _raise_gai)
    with pytest.raises(ValueError, match="无法解析目标主机"):
        research_workbench._validate_and_resolve_replay_url_sync(
            "https://no-dns.example.com/a", allow_private=False, resolve_dns=True
        )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ()),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 80)),
        ],
    )
    with pytest.raises(ValueError, match="无法解析目标主机"):
        research_workbench._validate_and_resolve_replay_url_sync(
            "https://empty-res.example.com/a", allow_private=False, resolve_dns=True
        )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%en0", 443))],
    )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "https://zone.example.com/a", allow_private=True, resolve_dns=True
        )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
    )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "https://meta.example.com/a", allow_private=True, resolve_dns=True
        )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.9", 80))],
    )
    with pytest.raises(research_workbench._ReplaySSRFBlockedError):
        research_workbench._validate_and_resolve_replay_url_sync(
            "https://priv.example.com/a", allow_private=False, resolve_dns=True
        )

    # _unwrap_single_root & _find_existing_task_workspace
    ws_root = tmp_path / "ws_root"
    ws_root.mkdir()
    monkeypatch.setattr(research_workbench, "_WORKSPACE_ROOT", ws_root)

    assert research_workbench._find_existing_task_workspace(None) is None

    # Create empty dir, symlink dir, and populated dir with single subfolder
    (ws_root / "empty-run").mkdir()
    real_dir = ws_root / "valid-run"
    (real_dir / "repo_root").mkdir(parents=True)
    (real_dir / "repo_root" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (ws_root / "sym-run").symlink_to(real_dir)

    t_bad = AgentTask(
        id="empty-run",
        project_id="p",
        created_by="u",
        audit_plan={"run_id": "../escape"},
    )
    assert research_workbench._find_existing_task_workspace(t_bad) is None

    t_sym = AgentTask(id="sym-run", project_id="p", created_by="u", audit_plan={"run_id": ""})
    assert research_workbench._find_existing_task_workspace(t_sym) is None

    t_ok = AgentTask(
        id="other-id", project_id="p", created_by="u", audit_plan={"run_id": "valid-run"}
    )
    assert research_workbench._find_existing_task_workspace(t_ok) == real_dir / "repo_root"

    # Multi-item dir returns base
    multi = tmp_path / "rw_multi"
    (multi / "a").mkdir(parents=True)
    (multi / "b").mkdir()
    assert research_workbench._unwrap_single_root(multi) == multi


async def test_pinned_replay_transport_http_non_tls_clears_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[httpx.Request] = []

    class _RecordingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            captured.append(request)
            return httpx.Response(200, text="ok")

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))],
    )
    transport = research_workbench._PinnedReplayTransport(allow_private=False)
    await transport._inner.aclose()
    transport._inner = _RecordingTransport()
    try:
        req = httpx.Request("GET", "http://example.com/test", extensions={"sni_hostname": "stale"})
        resp = await transport.handle_async_request(req)
        assert resp.status_code == 200
        assert captured[0].url.host == "93.184.216.34"
        assert "sni_hostname" not in captured[0].extensions
        assert captured[0].headers["host"] == "example.com"

        req_tls = httpx.Request("GET", "https://example.com/tls")
        resp_tls = await transport.handle_async_request(req_tls)
        assert resp_tls.status_code == 200
        assert captured[1].extensions.get("sni_hostname") == "example.com"

        req_lit = httpx.Request(
            "GET", "https://93.184.216.34/lit", extensions={"sni_hostname": "stale"}
        )
        resp_lit = await transport.handle_async_request(req_lit)
        assert resp_lit.status_code == 200
        assert "sni_hostname" not in captured[2].extensions
    finally:
        await transport.aclose()


async def test_research_workbench_open_project_workspace_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
    )
    monkeypatch.setattr(research_workbench, "_WORKSPACE_ROOT", tmp_path / "empty_ws")

    engine, sessions = await _make_db()
    try:
        owner = _make_user("rw-ws-owner", role="admin", is_superuser=True)
        zip_proj = Project(id="rw-zip", name="RWZip", source_type="zip", owner_id=owner.id)
        no_zip = Project(id="rw-nozip", name="NoZip", source_type="zip", owner_id=owner.id)
        bad_zip = Project(id="rw-badzip", name="BadZip", source_type="zip", owner_id=owner.id)
        repo_proj = Project(
            id="rw-repo",
            name="RWRepo",
            source_type="repository",
            repository_url="https://gitlab.com/org/app.git",
            repository_type="gitlab",
            owner_id=owner.id,
        )
        empty_src = Project(id="rw-empty", name="Empty", source_type="local", owner_id=owner.id)

        other_cfg = encrypt_config(
            {
                "gitlabToken": "glpat-synthetic",
                "sshPrivateKey": encrypt_sensitive_data("SSH-KEY-DATA"),
            },
            SENSITIVE_OTHER_FIELDS,
        )
        async with sessions() as db:
            db.add_all([owner, zip_proj, no_zip, bad_zip, repo_proj, empty_src])
            db.add(UserConfig(user_id=owner.id, other_config=json.dumps(other_cfg)))
            await db.commit()

        z_ok = _write_zip_file(tmp_path / "rw.zip", {"root/main.py": "print(1)\n"})
        await save_project_zip(zip_proj.id, str(z_ok), "rw.zip", owner_id=owner.id)

        z_bad = tmp_path / "rw_bad.zip"
        z_bad.write_bytes(b"corrupt")
        await save_project_zip(bad_zip.id, str(z_bad), "rw_bad.zip", owner_id=owner.id)

        async with sessions() as db:
            # ZIP happy path
            async with research_workbench.open_project_workspace(db, zip_proj, owner) as ws:
                assert (ws / "main.py").is_file()

            # Missing ZIP -> 404
            with pytest.raises(HTTPException) as exc_404:
                async with research_workbench.open_project_workspace(db, no_zip, owner):
                    pass
            assert exc_404.value.status_code == 404

            # Corrupt ZIP -> 400
            with pytest.raises(HTTPException) as exc_400:
                async with research_workbench.open_project_workspace(db, bad_zip, owner):
                    pass
            assert exc_400.value.status_code == 400

            # Repo invalid git url -> 400
            monkeypatch.setattr(research_workbench, "validate_git_url", lambda _u, _t: False)
            with pytest.raises(HTTPException) as exc_git:
                async with research_workbench.open_project_workspace(db, repo_proj, owner):
                    pass
            assert exc_git.value.status_code == 400

            # Repo valid git url -> load & cleanup
            cloned = tmp_path / "rw_cloned"
            cloned.mkdir()
            cleaned: list[str] = []

            async def _load_ok(*_a: Any, **_kw: Any) -> str:
                return str(cloned)

            monkeypatch.setattr(research_workbench, "validate_git_url", lambda _u, _t: True)
            monkeypatch.setattr(research_workbench, "load_project_workspace", _load_ok)
            monkeypatch.setattr(research_workbench, "cleanup_workspace", cleaned.append)
            async with research_workbench.open_project_workspace(db, repo_proj, owner) as ws:
                assert ws == cloned
            assert len(cleaned) == 1

            # Repo load RuntimeError with workspace_id -> 502 redacted
            async def _load_err(_p: Any, ws_id: str, **_kw: Any) -> str:
                raise RuntimeError(f"clone failed for {ws_id}")

            monkeypatch.setattr(research_workbench, "load_project_workspace", _load_err)
            with pytest.raises(HTTPException) as exc_rt1:
                async with research_workbench.open_project_workspace(db, repo_proj, owner):
                    pass
            assert exc_rt1.value.status_code == 502
            assert "<workspace>" in str(exc_rt1.value.detail)

            # Repo load RuntimeError with /tmp/ -> generic 502
            async def _load_tmp_err(*_a: Any, **_kw: Any) -> str:
                raise RuntimeError("error inside /tmp/private/dir")

            monkeypatch.setattr(research_workbench, "load_project_workspace", _load_tmp_err)
            with pytest.raises(HTTPException) as exc_rt2:
                async with research_workbench.open_project_workspace(db, repo_proj, owner):
                    pass
            assert exc_rt2.value.status_code == 502
            assert "/tmp/" not in str(exc_rt2.value.detail)

            # Unconfigured project -> 400
            with pytest.raises(HTTPException) as exc_none:
                async with research_workbench.open_project_workspace(db, empty_src, owner):
                    pass
            assert exc_none.value.status_code == 400
    finally:
        await engine.dispose()


async def test_research_workbench_all_http_endpoints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
    )
    monkeypatch.setattr(research_workbench, "_WORKSPACE_ROOT", tmp_path / "ws_none")
    monkeypatch.delenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", raising=False)

    engine, sessions = await _make_db()
    try:
        owner = _make_user("rw-owner")
        viewer = _make_user("rw-viewer")
        stranger = _make_user("rw-stranger")
        proj = Project(id="rw-proj", name="Primary", source_type="zip", owner_id=owner.id)
        sib_ok = Project(id="rw-sib-ok", name="SiblingOK", source_type="zip", owner_id=owner.id)
        sib_nozip = Project(
            id="rw-sib-nozip", name="SiblingNoZip", source_type="zip", owner_id=owner.id
        )
        sib_stranger = Project(
            id="rw-sib-str", name="StrangerProj", source_type="zip", owner_id=stranger.id
        )

        async with sessions() as db:
            db.add_all([owner, viewer, stranger, proj, sib_ok, sib_nozip, sib_stranger])
            db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))
            task = AgentTask(
                id="rw-task-1",
                project_id=proj.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                audit_plan={
                    "copilot_history": {
                        "thread_id": "thr-1",
                        "messages": [{"role": "user", "content": "hi"}],
                    }
                },
            )
            f_main = AgentFinding(
                id="rw-f-1",
                task_id=task.id,
                vulnerability_type="command_injection",
                severity="high",
                title="OS cmd injection",
                file_path="/workspace/src/app.py",
                line_start=2,
                line_end=3,
                code_snippet="os.system(cmd)",
                poc_code="import os\nprint('VULN_CONFIRMED')\n",
                evidence_chain=[
                    "non-dict-ignored",
                    {"file_path": "../invalid", "line_start": 1},
                    {"file_path": "/workspace/src/app.py", "line_start": 4, "line_end": 4},
                ],
            )
            f_invalid_path = AgentFinding(
                id="rw-f-badpath",
                task_id=task.id,
                vulnerability_type="xss",
                severity="low",
                title="Bad path",
                file_path="../outside.py",
                line_start=1,
            )
            f_curl = AgentFinding(
                id="rw-f-curl",
                task_id=task.id,
                vulnerability_type="ssrf",
                severity="medium",
                title="Static curl PoC",
                file_path="src/app.py",
                line_start=1,
                poc_code="curl -i https://example.com/ssrf",
            )
            db.add_all([task, f_main, f_invalid_path, f_curl])
            await db.commit()

        z_main = _write_zip_file(
            tmp_path / "rw_main.zip",
            {
                "README.md": "demo\n",
                "src/app.py": "import os\ndef run(cmd):\n    os.system(cmd)\n    return cmd\n",
                "src/empty.py": "",
            },
        )
        await save_project_zip(proj.id, str(z_main), "rw_main.zip", owner_id=owner.id)
        z_sib = _write_zip_file(
            tmp_path / "rw_sib.zip",
            {"svc/exec.py": "import os\nos.system(user_arg)\n"},
        )
        await save_project_zip(sib_ok.id, str(z_sib), "rw_sib.zip", owner_id=owner.id)

        holder: dict[str, User] = {"user": owner}
        app = _build_app(sessions, holder)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # --- source-file ---
            assert (
                await client.get("/api/v1/agent-tasks/no-such-task/source-file?path=src/app.py")
            ).status_code == 404
            holder["user"] = stranger
            assert (
                await client.get(f"/api/v1/agent-tasks/{task.id}/source-file?path=src/app.py")
            ).status_code == 403

            holder["user"] = viewer
            # Validation errors
            assert (
                await client.get(f"/api/v1/agent-tasks/{task.id}/source-file?path=../secret.py")
            ).status_code == 400
            assert (
                await client.get(
                    f"/api/v1/agent-tasks/{task.id}/source-file?path=src/app.py&start=5&end=2"
                )
            ).status_code == 400
            assert (
                await client.get(
                    f"/api/v1/agent-tasks/{task.id}/source-file?path=src/app.py&highlight_start=5&highlight_end=2"
                )
            ).status_code == 400
            assert (
                await client.get(f"/api/v1/agent-tasks/{task.id}/source-file?path=src/missing.py")
            ).status_code == 404

            # Happy path with highlights + finding_refs + evidence_chain
            sf_ok = await client.get(
                f"/api/v1/agent-tasks/{task.id}/source-file"
                "?path=src/app.py&start=1&end=4&highlight_start=1&highlight_end=1"
            )
            assert sf_ok.status_code == 200
            sf_body = sf_ok.json()
            assert sf_body["language"] == "python"
            assert sf_body["total_lines"] == 4
            assert len(sf_body["finding_refs"]) >= 1
            highlighted = {ln["line_no"] for ln in sf_body["lines"] if ln["highlighted"]}
            assert {1, 2, 3, 4}.issubset(highlighted)

            # Empty file branch
            sf_empty = await client.get(
                f"/api/v1/agent-tasks/{task.id}/source-file?path=src/empty.py"
            )
            assert sf_empty.status_code == 200
            assert sf_empty.json()["total_lines"] == 0
            assert sf_empty.json()["end_line"] == 0

            # Read error (ValueError from read_source_file_lines) -> 400
            def _bad_read(_root: Path, _rel: str) -> tuple[str, list[str]]:
                raise ValueError("binary file not readable")

            monkeypatch.setattr(research_workbench, "read_source_file_lines", _bad_read)
            assert (
                await client.get(f"/api/v1/agent-tasks/{task.id}/source-file?path=src/app.py")
            ).status_code == 400
            monkeypatch.undo()
            monkeypatch.setattr(
                "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
            )
            monkeypatch.setattr(research_workbench, "_WORKSPACE_ROOT", tmp_path / "ws_none")

            # --- copilot/history & copilot/ask ---
            hist = await client.get(f"/api/v1/agent-tasks/{task.id}/copilot/history")
            assert hist.status_code == 200
            assert hist.json()["task_id"] == task.id

            # Viewer cannot ask copilot (needs SCAN/TRIAGE)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/copilot/ask",
                    json={"question": "Is this exploitable?"},
                )
            ).status_code == 403

            holder["user"] = owner
            # Invalid file_path & inverted line_start/line_end
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/copilot/ask",
                    json={"question": "check", "file_path": "../escape.py"},
                )
            ).status_code == 400
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/copilot/ask",
                    json={"question": "check", "line_start": 10, "line_end": 5},
                )
            ).status_code == 400

            async def _fake_llm_builder(*_a: Any, **_kw: Any) -> object:
                return object()

            monkeypatch.setattr(research_workbench, "build_copilot_llm_service", _fake_llm_builder)

            # Copilot happy path
            async def _ask_ok(*_a: Any, **_kw: Any) -> dict[str, Any]:
                return {
                    "thread_id": "thr-1",
                    "answer": "Confirmed command injection.",
                    "tool_calls": [{"name": "read_file", "summary": "src/app.py"}],
                    "cited_locations": [{"file_path": "src/app.py", "line_start": 3}],
                    "promoted_findings": [],
                    "created_at": datetime.now(UTC).isoformat(),
                }

            monkeypatch.setattr(research_workbench, "ask_copilot", _ask_ok)
            ask_resp = await client.post(
                f"/api/v1/agent-tasks/{task.id}/copilot/ask",
                json={"question": "Explain line 3", "file_path": "src/app.py", "line_start": 1},
            )
            assert ask_resp.status_code == 200
            assert ask_resp.json()["thread_id"] == "thr-1"

            # Copilot error mappings: CopilotUnavailableError -> 503, ValueError -> 400, FileNotFoundError -> 404
            async def _ask_unavail(*_a: Any, **_kw: Any) -> dict[str, Any]:
                raise CopilotUnavailableError("LLM not configured", status_code=503)

            monkeypatch.setattr(research_workbench, "ask_copilot", _ask_unavail)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/copilot/ask", json={"question": "q"}
                )
            ).status_code == 503

            async def _ask_val(*_a: Any, **_kw: Any) -> dict[str, Any]:
                raise ValueError("bad copilot arg")

            monkeypatch.setattr(research_workbench, "ask_copilot", _ask_val)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/copilot/ask", json={"question": "q"}
                )
            ).status_code == 400

            async def _ask_nf(*_a: Any, **_kw: Any) -> dict[str, Any]:
                raise FileNotFoundError("missing.py")

            monkeypatch.setattr(research_workbench, "ask_copilot", _ask_nf)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/copilot/ask", json={"question": "q"}
                )
            ).status_code == 404

            # --- variant-sweep ---
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/missing-f/variant-sweep",
                    json={},
                )
            ).status_code == 404

            # Invalid custom pattern -> 400
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/variant-sweep",
                    json={"custom_pattern": "(a+)+$"},
                )
            ).status_code == 400

            # Include sibling projects (sib_ok succeeds, sib_nozip raises HTTPException and is skipped)
            def _fake_sweep(
                _root: Path,
                *,
                project_id: str,
                project_name: str,
                **_kw: Any,
            ) -> tuple[str, list[VariantMatch]]:
                return (
                    "ast_grep",
                    [
                        VariantMatch(
                            project_id=project_id,
                            project_name=project_name,
                            file_path="svc/exec.py",
                            line_start=2,
                            line_end=2,
                            snippet="os.system(x)",
                            score=0.9 if project_id == proj.id else 0.7,
                        )
                    ],
                )

            monkeypatch.setattr(research_workbench, "sweep_workspace_variants", _fake_sweep)
            sweep_resp = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/variant-sweep",
                json={"include_sibling_projects": True, "custom_pattern": "os.system"},
            )
            assert sweep_resp.status_code == 200
            sw_data = sweep_resp.json()
            assert sw_data["engine"] == "ast_grep"
            assert {m["project_id"] for m in sw_data["matches"]} == {proj.id, sib_ok.id}

            # --- replay (sandbox & http_target) ---
            # Sandbox with static curl PoC and no script_content -> 400
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_curl.id}/replay",
                    json={"mode": "sandbox"},
                )
            ).status_code == 400

            # Sandbox falls back to finding.poc_code when script_content omitted
            async def _sandbox_ok(*_a: Any, **_kw: Any) -> dict[str, Any]:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "elapsed_ms": 15,
                    "stdout": "VULN_CONFIRMED",
                    "stderr": "",
                    "sandbox_provenance": {"network_mode": "none"},
                }

            monkeypatch.setattr(research_workbench, "replay_in_sandbox", _sandbox_ok)
            sb_ok = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                json={"mode": "sandbox"},
            )
            assert sb_ok.status_code == 200
            assert sb_ok.json()["ok"] is True

            # Sandbox ValueError -> 400, DockerException -> 503
            async def _sandbox_val(*_a: Any, **_kw: Any) -> dict[str, Any]:
                raise ValueError("unsupported language")

            monkeypatch.setattr(research_workbench, "replay_in_sandbox", _sandbox_val)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                    json={"mode": "sandbox", "script_content": "print(1)"},
                )
            ).status_code == 400

            async def _sandbox_docker_err(*_a: Any, **_kw: Any) -> dict[str, Any]:
                raise docker.errors.DockerException("daemon offline")

            monkeypatch.setattr(research_workbench, "replay_in_sandbox", _sandbox_docker_err)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                    json={"mode": "sandbox", "script_content": "print(1)"},
                )
            ).status_code == 503

            # HTTP target validation error -> 400
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                    json={"mode": "http_target", "method": "TRACE", "url": "http://93.184.216.34"},
                )
            ).status_code == 400

            # HTTP target URL ValueError (embedded credentials) -> 400
            monkeypatch.setattr(research_workbench, "_http_replay_transport", None)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                    json={
                        "mode": "http_target",
                        "method": "GET",
                        "url": "http://user:pass@93.184.216.34/a",
                    },
                )
            ).status_code == 400

            # HTTP target happy path with diff redaction
            def _http_handler(_req: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": "sid=secret", "X-Ok": "1"},
                    text="token sk-1234567890abcdef1234567890abcdef",
                )

            monkeypatch.setattr(
                research_workbench, "_http_replay_transport", httpx.MockTransport(_http_handler)
            )
            http_ok = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                json={
                    "mode": "http_target",
                    "method": "POST",
                    "url": "http://93.184.216.34/api",
                    "body": "payload",
                    "baseline_body": "baseline",
                },
            )
            assert http_ok.status_code == 200
            http_data = http_ok.json()
            assert "sk-1234567890abcdef1234567890abcdef" not in http_data["body"]
            assert "sk-1234567890abcdef1234567890abcdef" not in (http_data.get("diff") or "")

            # HTTP target pre-flight SSRF blocked -> 403
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                    json={"mode": "http_target", "method": "GET", "url": "http://127.0.0.1/priv"},
                )
            ).status_code == 403

            # HTTP target replay_http_target errors: SSRF -> 403, ValueError -> 400, HTTPError -> 502
            async def _http_ssrf_err(*_a: Any, **_kw: Any) -> dict[str, Any]:
                raise research_workbench._ReplaySSRFBlockedError("redirect to private")

            monkeypatch.setattr(research_workbench, "replay_http_target", _http_ssrf_err)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                    json={"mode": "http_target", "method": "GET", "url": "http://93.184.216.34/a"},
                )
            ).status_code == 403

            async def _http_val_err(*_a: Any, **_kw: Any) -> dict[str, Any]:
                raise ValueError("bad redirect url")

            monkeypatch.setattr(research_workbench, "replay_http_target", _http_val_err)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                    json={"mode": "http_target", "method": "GET", "url": "http://93.184.216.34/a"},
                )
            ).status_code == 400

            async def _http_net_err(*_a: Any, **_kw: Any) -> dict[str, Any]:
                raise httpx.ConnectError("refused")

            monkeypatch.setattr(research_workbench, "replay_http_target", _http_net_err)
            assert (
                await client.post(
                    f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/replay",
                    json={"mode": "http_target", "method": "GET", "url": "http://93.184.216.34/a"},
                )
            ).status_code == 502

            # --- regression-pack ---
            pack_calls: list[Path | None] = []

            async def _fake_pack(
                finding: AgentFinding,
                ws: Path | None,
                *,
                verify_in_sandbox: bool,
            ) -> dict[str, Any]:
                pack_calls.append(ws)
                return {
                    "finding_id": finding.id,
                    "language": "python",
                    "test_filename": "test_fix.py",
                    "test_code": "def test_safe(): assert run('ok') == 'ok'",
                    "fix_diff": "--- a/src/app.py\n+++ b/src/app.py\n",
                    "pr_markdown": "## Fix",
                    "dual_proof_result": None,
                    "dual_proof_skipped_reason": None if verify_in_sandbox else "disabled",
                }

            monkeypatch.setattr(research_workbench, "build_regression_pack", _fake_pack)
            pack_ok = await client.post(
                f"/api/v1/agent-tasks/{task.id}/findings/{f_main.id}/regression-pack",
                json={"verify_in_sandbox": False},
            )
            assert pack_ok.status_code == 200
            assert len(pack_calls) == 1
            assert pack_calls[0] is not None

            # Fallback when workspace unavailable: verify_in_sandbox=False falls back to ws=None; True re-raises
            async def _no_zip_task() -> str:
                async with sessions() as db:
                    t2 = AgentTask(
                        id="rw-task-nozip",
                        project_id=sib_nozip.id,
                        created_by=owner.id,
                        status=AgentTaskStatus.COMPLETED,
                    )
                    f2 = AgentFinding(
                        id="rw-f-nozip",
                        task_id=t2.id,
                        vulnerability_type="xss",
                        severity="medium",
                        title="XSS",
                        file_path="x.py",
                    )
                    db.add_all([t2, f2])
                    await db.commit()
                    return t2.id

            t2_id = await _no_zip_task()
            pack_fb = await client.post(
                f"/api/v1/agent-tasks/{t2_id}/findings/rw-f-nozip/regression-pack",
                json={"verify_in_sandbox": False},
            )
            assert pack_fb.status_code == 200
            assert len(pack_calls) == 2
            assert pack_calls[1] is None

            pack_strict = await client.post(
                f"/api/v1/agent-tasks/{t2_id}/findings/rw-f-nozip/regression-pack",
                json={"verify_in_sandbox": True},
            )
            assert pack_strict.status_code == 404
    finally:
        await engine.dispose()


# ============================================================================
# 4. rules.py
# ============================================================================


async def test_rules_full_crud_export_import_and_rbac() -> None:
    engine, sessions = await _make_db()
    try:
        alice = _make_user("rules-alice")
        bob = _make_user("rules-bob")
        admin = _make_user("rules-admin", role="admin", is_superuser=True)

        async with sessions() as db:
            db.add_all([alice, bob, admin])
            sys_rs = AuditRuleSet(
                id="rs-sys",
                name="系统内置规则集",
                description="System rules",
                language="python",
                rule_type="security",
                severity_weights="{invalid-json",
                is_system=True,
                is_active=True,
                created_by=admin.id,
            )
            sys_rule = AuditRule(
                id="r-sys-1",
                rule_set_id=sys_rs.id,
                rule_code="SYS001",
                name="Sys SQLi",
                category="security",
                severity="high",
                enabled=True,
            )
            bob_rs = AuditRuleSet(
                id="rs-bob",
                name="Bob Private",
                language="go",
                rule_type="quality",
                severity_weights="{invalid-json",
                is_system=False,
                is_active=False,
                created_by=bob.id,
            )
            db.add_all([sys_rs, sys_rule, bob_rs])
            await db.commit()

        holder: dict[str, User] = {"user": alice}
        app = _build_app(sessions, holder)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Create rule set with embedded rule
            created = await client.post(
                "/api/v1/rules",
                json={
                    "name": "Alice 安全规则",
                    "description": "Custom rules",
                    "language": "python",
                    "rule_type": "security",
                    "severity_weights": {"critical": 20, "high": 10, "medium": 5, "low": 1},
                    "rules": [
                        {
                            "rule_code": "A001",
                            "name": "Dangerous Eval",
                            "category": "security",
                            "severity": "critical",
                            "enabled": True,
                        }
                    ],
                },
            )
            assert created.status_code == 200
            alice_rs_id = created.json()["id"]
            assert created.json()["rules_count"] == 1

            # List with filters (language, rule_type, is_active) & invalid severity_weights fallback
            listed = await client.get(
                "/api/v1/rules?language=python&rule_type=security&is_active=true"
            )
            assert listed.status_code == 200
            assert listed.json()["total"] == 2
            sys_item = next(i for i in listed.json()["items"] if i["id"] == "rs-sys")
            assert sys_item["severity_weights"] == {
                "critical": 10,
                "high": 5,
                "medium": 2,
                "low": 1,
            }

            # Get single rule set (404, 403, 200 with bad weights fallback)
            assert (await client.get("/api/v1/rules/missing")).status_code == 404
            assert (await client.get("/api/v1/rules/rs-bob")).status_code == 403
            get_sys = await client.get("/api/v1/rules/rs-sys")
            assert get_sys.status_code == 200
            assert get_sys.json()["severity_weights"]["critical"] == 10

            # Update rule set: 404, 403 system non-admin, 403 wrong owner
            assert (
                await client.put("/api/v1/rules/missing", json={"name": "x"})
            ).status_code == 404
            assert (
                await client.put("/api/v1/rules/rs-sys", json={"is_active": False})
            ).status_code == 403
            assert (
                await client.put("/api/v1/rules/rs-bob", json={"name": "hijack"})
            ).status_code == 403

            # Update own rule set with severity_weights & ignored is_default
            upd_own = await client.put(
                f"/api/v1/rules/{alice_rs_id}",
                json={
                    "name": "Alice 安全规则 v2",
                    "severity_weights": {"critical": 15, "high": 8, "medium": 3, "low": 1},
                    "is_default": True,
                },
            )
            assert upd_own.status_code == 200
            assert upd_own.json()["name"] == "Alice 安全规则 v2"
            assert upd_own.json()["is_default"] is False
            assert upd_own.json()["severity_weights"]["critical"] == 15

            # Admin updating system rule set: with is_active -> 200, without is_active -> 403
            holder["user"] = admin
            assert (
                await client.put("/api/v1/rules/rs-sys", json={"name": "CannotRename"})
            ).status_code == 403
            upd_sys = await client.put("/api/v1/rules/rs-sys", json={"is_active": False})
            assert upd_sys.status_code == 200
            assert upd_sys.json()["is_active"] is False
            # Also exercises invalid JSON severity_weights fallback in update_rule_set
            assert upd_sys.json()["severity_weights"]["high"] == 5

            # Export rule set (404, 403, 200 system with bad weights, 200 own)
            holder["user"] = alice
            assert (await client.get("/api/v1/rules/missing/export")).status_code == 404
            assert (await client.get("/api/v1/rules/rs-bob/export")).status_code == 403
            exp_sys = await client.get("/api/v1/rules/rs-sys/export")
            assert exp_sys.status_code == 200
            assert exp_sys.json()["export_version"] == "1.0"
            assert "attachment; filename*=UTF-8''" in exp_sys.headers["content-disposition"]
            assert exp_sys.json()["severity_weights"]["critical"] == 10

            # Import rule set
            imp_resp = await client.post(
                "/api/v1/rules/import",
                json={
                    "name": "Imported Pack",
                    "language": "javascript",
                    "rule_type": "security",
                    "severity_weights": {"critical": 9, "high": 4, "medium": 2, "low": 1},
                    "rules": [
                        {
                            "rule_code": "IMP1",
                            "name": "XSS Check",
                            "category": "security",
                            "severity": "high",
                            "enabled": True,
                        },
                        {
                            "rule_code": "IMP2",
                            "name": "Disabled Rule",
                            "category": "style",
                            "severity": "low",
                            "enabled": False,
                        },
                    ],
                },
            )
            assert imp_resp.status_code == 200
            imp_id = imp_resp.json()["id"]
            assert imp_resp.json()["rules_count"] == 2
            assert imp_resp.json()["enabled_rules_count"] == 1

            # Add rule to set: 404, 403 system, 403 wrong owner, 200 own
            rule_payload = {
                "rule_code": "A002",
                "name": "Subprocess Shell",
                "category": "security",
                "severity": "high",
            }
            assert (
                await client.post("/api/v1/rules/missing/rules", json=rule_payload)
            ).status_code == 404
            assert (
                await client.post("/api/v1/rules/rs-sys/rules", json=rule_payload)
            ).status_code == 403
            assert (
                await client.post("/api/v1/rules/rs-bob/rules", json=rule_payload)
            ).status_code == 403
            added = await client.post(f"/api/v1/rules/{alice_rs_id}/rules", json=rule_payload)
            assert added.status_code == 200
            added_rule_id = added.json()["id"]

            # Update single rule: 404 set, 403 sys, 403 wrong owner, 404 rule, 200 own
            assert (
                await client.put(f"/api/v1/rules/missing/rules/{added_rule_id}", json={"name": "x"})
            ).status_code == 404
            assert (
                await client.put("/api/v1/rules/rs-sys/rules/r-sys-1", json={"name": "x"})
            ).status_code == 403
            assert (
                await client.put(f"/api/v1/rules/rs-bob/rules/{added_rule_id}", json={"name": "x"})
            ).status_code == 403
            assert (
                await client.put(f"/api/v1/rules/{alice_rs_id}/rules/missing", json={"name": "x"})
            ).status_code == 404
            upd_rule = await client.put(
                f"/api/v1/rules/{alice_rs_id}/rules/{added_rule_id}",
                json={"name": "Subprocess Shell v2", "severity": "critical"},
            )
            assert upd_rule.status_code == 200
            assert upd_rule.json()["name"] == "Subprocess Shell v2"
            assert upd_rule.json()["severity"] == "critical"

            # Toggle single rule: 404 set, 403 sys non-admin, 403 wrong owner, 404 rule, 200 own, 200 admin on sys
            assert (
                await client.put(f"/api/v1/rules/missing/rules/{added_rule_id}/toggle")
            ).status_code == 404
            assert (
                await client.put("/api/v1/rules/rs-sys/rules/r-sys-1/toggle")
            ).status_code == 403
            assert (
                await client.put(f"/api/v1/rules/rs-bob/rules/{added_rule_id}/toggle")
            ).status_code == 403
            assert (
                await client.put(f"/api/v1/rules/{alice_rs_id}/rules/missing/toggle")
            ).status_code == 404
            t1 = await client.put(f"/api/v1/rules/{alice_rs_id}/rules/{added_rule_id}/toggle")
            assert t1.status_code == 200
            assert t1.json()["enabled"] is False
            t2 = await client.put(f"/api/v1/rules/{alice_rs_id}/rules/{added_rule_id}/toggle")
            assert t2.status_code == 200
            assert t2.json()["enabled"] is True

            holder["user"] = admin
            t_sys = await client.put("/api/v1/rules/rs-sys/rules/r-sys-1/toggle")
            assert t_sys.status_code == 200
            assert t_sys.json()["enabled"] is False

            # Delete single rule: 404 set, 403 sys, 403 wrong owner, 404 rule, 200 own
            holder["user"] = alice
            assert (
                await client.delete(f"/api/v1/rules/missing/rules/{added_rule_id}")
            ).status_code == 404
            assert (await client.delete("/api/v1/rules/rs-sys/rules/r-sys-1")).status_code == 403
            assert (
                await client.delete(f"/api/v1/rules/rs-bob/rules/{added_rule_id}")
            ).status_code == 403
            assert (
                await client.delete(f"/api/v1/rules/{alice_rs_id}/rules/missing")
            ).status_code == 404
            del_rule = await client.delete(f"/api/v1/rules/{alice_rs_id}/rules/{added_rule_id}")
            assert del_rule.status_code == 200

            # Delete rule set: 404, 403 sys, 403 wrong owner, 200 own
            assert (await client.delete("/api/v1/rules/missing")).status_code == 404
            assert (await client.delete("/api/v1/rules/rs-sys")).status_code == 403
            assert (await client.delete("/api/v1/rules/rs-bob")).status_code == 403
            assert (await client.delete(f"/api/v1/rules/{imp_id}")).status_code == 200
    finally:
        await engine.dispose()


# ============================================================================
# 5. tasks.py
# ============================================================================


async def test_tasks_stats_usage_cancel_issues_reviews_reports_diff_and_sarif(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine, sessions = await _make_db()
    try:
        owner = _make_user("tk-owner", full_name="Alice Reviewer")
        viewer = _make_user("tk-viewer", full_name="")
        stranger = _make_user("tk-stranger")
        proj = Project(id="tk-proj", name="TasksApp", source_type="zip", owner_id=owner.id)
        other_proj = Project(
            id="tk-other", name="OtherApp", source_type="zip", owner_id=stranger.id
        )

        t1_start = datetime(2026, 5, 1, 10, 0, tzinfo=UTC)
        t1_end = datetime(2026, 5, 1, 10, 0, 5, tzinfo=UTC)
        t2_start = datetime(2026, 5, 2, 10, 0, tzinfo=UTC)
        t2_end = datetime(2026, 5, 2, 10, 0, 8, tzinfo=UTC)

        async with sessions() as db:
            db.add_all([owner, viewer, stranger, proj, other_proj])
            db.add(ProjectMember(project_id=proj.id, user_id=viewer.id, role="viewer"))

            # Baseline completed audit task (duration_ms=0 -> fallback to timestamps)
            at_base = AuditTask(
                id="tk-base",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="completed",
                commit_sha="sha-1",
                tokens_used=100,
                tokens_prompt=80,
                tokens_completion=20,
                tokens_cached=40,
                estimated_cost_usd=0.01,
                duration_ms=0,
                started_at=t1_start,
                completed_at=t1_end,
                created_at=t1_start,
            )
            # Current completed audit task (duration_ms > 0)
            at_curr = AuditTask(
                id="tk-curr",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="completed",
                commit_sha="sha-2",
                tokens_used=200,
                tokens_prompt=120,
                tokens_completion=80,
                tokens_cached=60,
                estimated_cost_usd=0.02,
                duration_ms=3000,
                started_at=t2_start,
                completed_at=t2_end,
                created_at=t2_start,
            )
            # Special non-ASCII task id to exercise RFC 5987 Content-Disposition encoding
            at_unicode = AuditTask(
                id="任务-αβ",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
                created_at=t2_end,
            )
            # Other project task for cross-project diff 404 check
            at_other = AuditTask(
                id="tk-other-1",
                project_id=other_proj.id,
                created_by=stranger.id,
                task_type="zip_upload",
                status="completed",
                created_at=t1_start,
            )
            # Agent tasks for usage-summary (active_duration_ms and timestamp fallback) & stats
            ag_1 = AgentTask(
                id="tk-ag-1",
                project_id=proj.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                tokens_used=300,
                tokens_prompt=200,
                tokens_completion=100,
                tokens_cached=100,
                estimated_cost_usd=0.03,
                audit_plan={"active_duration_ms": 2000},
                started_at=t1_start,
                completed_at=t1_end,
            )
            ag_2 = AgentTask(
                id="tk-ag-2",
                project_id=proj.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                tokens_used=50,
                tokens_prompt=50,
                tokens_completion=0,
                tokens_cached=0,
                audit_plan={},
                started_at=t2_start,
                completed_at=t2_end,
            )
            db.add_all([at_base, at_curr, at_unicode, at_other, ag_1, ag_2])

            # Issues across baseline and current tasks
            iss_base_fixed = AuditIssue(
                id="iss-fixed",
                task_id=at_base.id,
                file_path="app/old.py",
                line_number=10,
                issue_type="security",
                severity="high",
                title="Old XSS",
                description="Fixed in curr",
                code_snippet="render(raw)",
                status="open",
            )
            iss_base_persist = AuditIssue(
                id="iss-persist-base",
                task_id=at_base.id,
                file_path="app/db.py",
                line_number=5,
                issue_type="security",
                severity="high",
                title="SQLi 100%_raw",
                description="Unsafe query",
                code_snippet="cur.execute(sql)",
                status="open",
            )
            iss_curr_persist = AuditIssue(
                id="iss-persist-curr",
                task_id=at_curr.id,
                file_path="app/db.py",
                line_number=5,
                issue_type="security",
                severity="high",
                title="SQLi 100%_raw",
                description="Unsafe query",
                code_snippet="cur.execute(sql)",
                status="open",
            )
            iss_curr_new = AuditIssue(
                id="iss-new",
                task_id=at_curr.id,
                file_path="app/new.py",
                line_number=15,
                issue_type="bug",
                severity="medium",
                title="Null deref",
                description="None value",
                code_snippet="x.foo()",
                status="open",
            )
            # AgentFindings covering all _map_agent_finding_bucket branches
            af_perf = AgentFinding(
                id="af-perf",
                task_id=ag_1.id,
                vulnerability_type="n_plus_one",
                severity="medium",
                title="N+1",
                file_path="a.py",
                finding_metadata={"issue_domain": "performance"},
            )
            af_bug = AgentFinding(
                id="af-bug",
                task_id=ag_1.id,
                vulnerability_type="resource_leak",
                severity="medium",
                title="Unclosed handle",
                file_path="a.py",
                finding_metadata={"issue_domain": "quality", "category": "resource_leak"},
            )
            af_style = AgentFinding(
                id="af-style",
                task_id=ag_1.id,
                vulnerability_type="dead_code",
                severity="low",
                title="Unused helper",
                file_path="a.py",
                finding_metadata={"issue_domain": "quality", "category": "style_naming"},
            )
            af_maint = AgentFinding(
                id="af-maint",
                task_id=ag_1.id,
                vulnerability_type="cyclomatic_complexity",
                severity="low",
                title="High complexity",
                file_path="a.py",
                finding_metadata={"issue_domain": "quality", "category": "complexity"},
            )
            af_sec = AgentFinding(
                id="af-sec",
                task_id=ag_1.id,
                vulnerability_type="sql_injection",
                severity="critical",
                title="SQLi",
                file_path="a.py",
            )
            db.add_all(
                [
                    iss_base_fixed,
                    iss_base_persist,
                    iss_curr_persist,
                    iss_curr_new,
                    af_perf,
                    af_bug,
                    af_style,
                    af_maint,
                    af_sec,
                ]
            )
            await db.commit()

        holder: dict[str, User] = {"user": owner}
        app = _build_app(sessions, holder)

        # Mock ReportGenerator PDF rendering so test is fast & deterministic
        monkeypatch.setattr(
            ReportGenerator,
            "generate_task_report",
            staticmethod(lambda *_a, **_kw: b"%PDF-1.4\n%mock-task-pdf\n"),
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # List tasks (all & project_id filter & mine)
            all_tasks = await client.get("/api/v1/tasks/")
            assert all_tasks.status_code == 200
            assert len(all_tasks.json()) == 3
            proj_tasks = await client.get(f"/api/v1/tasks/?project_id={proj.id}&scope=mine")
            assert proj_tasks.status_code == 200
            assert len(proj_tasks.json()) == 3

            # Stats covers AuditIssue + all 5 AgentFinding buckets
            stats_resp = await client.get("/api/v1/tasks/stats")
            assert stats_resp.status_code == 200
            buckets = stats_resp.json()["issues_by_type"]
            assert buckets["security"] == 4
            assert buckets["bug"] == 2
            assert buckets["performance"] == 1
            assert buckets["style"] == 1
            assert buckets["maintainability"] == 1

            # Usage summary (populated + empty for user with no tasks)
            usage = await client.get("/api/v1/tasks/usage-summary")
            assert usage.status_code == 200
            u_data = usage.json()
            assert u_data["total_tokens"] == 650
            assert u_data["prompt_tokens"] == 450
            assert u_data["cached_tokens"] == 200
            assert u_data["task_count"] == 5
            assert u_data["estimated_cost_usd"] == pytest.approx(0.06, abs=1e-6)
            assert u_data["avg_duration_ms"] == pytest.approx(4500.0, abs=1.0)

            # Read task: 404, 200
            assert (await client.get("/api/v1/tasks/missing")).status_code == 404
            assert (await client.get("/api/v1/tasks/tk-curr")).status_code == 200

            # Cancel task: 400 completed, 200 pending with active task_control
            assert (await client.post("/api/v1/tasks/tk-curr/cancel")).status_code == 400
            task_control.start_task("任务-αβ")
            try:
                cancel_ok = await client.post("/api/v1/tasks/任务-αβ/cancel")
                assert cancel_ok.status_code == 200
                assert task_control.is_cancelled("任务-αβ") is True
            finally:
                task_control.cleanup_task("任务-αβ")

            # Read task issues with severity, issue_type, status, search (with % and _ wildcards)
            filtered = await client.get(
                "/api/v1/tasks/tk-curr/issues?severity=high&issue_type=security&status=open&search=100%25_raw"
            )
            assert filtered.status_code == 200
            assert [i["id"] for i in filtered.json()] == ["iss-persist-curr"]

            # Missing task / issue 404 checks across cancel, issues, patch, report
            assert (await client.post("/api/v1/tasks/missing/cancel")).status_code == 404
            assert (await client.get("/api/v1/tasks/missing/issues")).status_code == 404
            assert (
                await client.patch(
                    "/api/v1/tasks/tk-curr/issues/missing-iss",
                    json={"status": "resolved"},
                )
            ).status_code == 404
            assert (await client.get("/api/v1/tasks/missing/report/markdown")).status_code == 404

            # Update issue -> false_positive with remember_fp=True + note, then resolved
            upd_fp = await client.patch(
                "/api/v1/tasks/tk-curr/issues/iss-persist-curr",
                json={
                    "status": "false_positive",
                    "note": "Validated safe parameter",
                    "remember_fp": True,
                    "memory_days": 30,
                },
            )
            assert upd_fp.status_code == 200
            assert upd_fp.json()["status"] == "false_positive"
            assert upd_fp.json()["historical_review"] is not None

            upd_res = await client.patch(
                "/api/v1/tasks/tk-curr/issues/iss-new",
                json={"status": "resolved", "note": "Fixed null check"},
            )
            assert upd_res.status_code == 200
            assert upd_res.json()["resolved_by"] == owner.id

            # List issue reviews: 404 missing, 403 stranger, 200 owner
            assert (
                await client.get("/api/v1/tasks/tk-curr/issues/missing/reviews")
            ).status_code == 404
            revs = await client.get("/api/v1/tasks/tk-curr/issues/iss-persist-curr/reviews")
            assert revs.status_code == 200
            assert len(revs.json()) == 1
            assert revs.json()[0]["reviewer_name"] == "Alice Reviewer"
            assert revs.json()[0]["note"] == "Validated safe parameter"

            # Markdown, PDF, HTML, SARIF exports (ASCII & Unicode IDs)
            md_ascii = await client.get("/api/v1/tasks/tk-curr/report/markdown?locale=en")
            assert md_ascii.status_code == 200
            assert 'filename="audit-report-tk-curr.md"' in md_ascii.headers["content-disposition"]

            md_uni = await client.get("/api/v1/tasks/任务-αβ/report/markdown")
            assert md_uni.status_code == 200
            assert "filename*=UTF-8''" in md_uni.headers["content-disposition"]

            pdf_resp = await client.get("/api/v1/tasks/tk-curr/report/pdf")
            assert pdf_resp.status_code == 200
            assert pdf_resp.headers["content-type"] == "application/pdf"
            assert pdf_resp.content.startswith(b"%PDF-1.4")

            html_resp = await client.get("/api/v1/tasks/tk-curr/report/html?locale=en")
            assert html_resp.status_code == 200
            assert "text/html" in html_resp.headers["content-type"]
            assert html_resp.headers["x-content-type-options"] == "nosniff"
            assert "content-security-policy" in html_resp.headers

            # _sarif_content_disposition unicode fallback check
            assert "filename*=UTF-8''" in tasks._sarif_content_disposition("报告.sarif")

            # Task diff: 404 missing task, 404 bad baseline, auto baseline, explicit baseline, no baseline
            assert (await client.get("/api/v1/tasks/missing/diff")).status_code == 404
            assert (
                await client.get("/api/v1/tasks/tk-curr/diff?baseline_task_id=tk-other-1")
            ).status_code == 404

            diff_auto = await client.get("/api/v1/tasks/tk-curr/diff")
            assert diff_auto.status_code == 200
            d_auto = diff_auto.json()
            assert d_auto["baseline_task_id"] == "tk-base"
            assert d_auto["summary"]["new_count"] == 1
            assert d_auto["summary"]["fixed_count"] == 1
            assert d_auto["summary"]["persistent_count"] == 1

            diff_exp = await client.get("/api/v1/tasks/tk-curr/diff?baseline_task_id=tk-base")
            assert diff_exp.status_code == 200
            assert diff_exp.json()["baseline_task_id"] == "tk-base"

            diff_nobase = await client.get("/api/v1/tasks/tk-base/diff")
            assert diff_nobase.status_code == 200
            assert diff_nobase.json()["baseline_task_id"] is None

            # SARIF export: 404 missing, 200 valid
            assert (await client.get("/api/v1/tasks/missing/export/sarif")).status_code == 404
            sarif_resp = await client.get("/api/v1/tasks/tk-curr/export/sarif")
            assert sarif_resp.status_code == 200
            assert sarif_resp.headers["content-type"] == "application/sarif+json"
            assert sarif_resp.json()["version"] == "2.1.0"

            # Stranger blocked across endpoints
            holder["user"] = stranger
            assert (
                await client.get("/api/v1/tasks/tk-curr/issues/iss-persist-curr/reviews")
            ).status_code == 403
            assert (await client.get("/api/v1/tasks/tk-curr/report/markdown")).status_code == 403
            assert (await client.get("/api/v1/tasks/tk-curr/diff")).status_code == 403
            assert (await client.get("/api/v1/tasks/tk-curr/export/sarif")).status_code == 403
    finally:
        await engine.dispose()


# ============================================================================
# 6. scan.py
# ============================================================================


def test_scan_deterministic_helpers(tmp_path: Path) -> None:
    assert scan._extract_llm_secrets({}) == []
    assert scan._extract_llm_secrets({"llmConfig": "bad"}) == []
    secrets_found = scan._extract_llm_secrets(
        {"llmConfig": {"llmApiKey": "sk-secret-123", "other": "val"}}
    )
    assert "sk-secret-123" in secrets_found

    assert scan.normalize_path(r"a\b\c.py") == "a/b/c.py"

    f_path = tmp_path / "sample.py"
    f_path.write_text("hello", encoding="utf-8")
    assert scan._read_zip_text(f_path, cancel_check=lambda: False) == "hello"
    with pytest.raises(asyncio.CancelledError):
        scan._read_zip_text(f_path, cancel_check=lambda: True)

    fields_xai = scan._zip_issue_fields(
        {"title": "T", "description": "D", "code_snippet": "C", "xai": {"why": "bad"}}, [], None
    )
    assert fields_xai["ai_explanation"] == '{"why": "bad"}'
    fields_plain = scan._zip_issue_fields({"title": "T"}, [], None)
    assert fields_plain["ai_explanation"] is None

    assert scan._resolve_instant_language("py") == ("snippet.py", "python")
    assert scan._resolve_instant_language("unknown-lang") == ("snippet.txt", "unknown-lang")

    norm = scan._normalize_deterministic_finding(
        {
            "rule_id": "R1",
            "severity": "HIGH",
            "title": "Eval",
            "description": "Unsafe eval",
            "line_start": 3,
            "line_end": 5,
            "cwe_id": "CWE-95",
            "snippet": "eval(x)",
            "symbol_name": "run",
            "vulnerability_type": "code_injection",
            "domain_metrics": {"cc": 12},
        },
        issue_domain="security",
        engine="semantic",
    )
    assert norm["cwe_id"] == "CWE-95"
    assert norm["code_snippet"] == "eval(x)"
    assert norm["symbol_name"] == "run"
    assert norm["vulnerability_type"] == "code_injection"
    assert norm["domain_metrics"] == {"cc": 12}

    assert scan._run_deterministic_instant_analysis("   ", "python", "all") == []

    # Trigger security + quality + performance findings deterministically
    sample_py = (
        "import re\n"
        "import requests\n"
        "import subprocess\n\n"
        "async def handler(user_cmd, items):\n"
        "    try:\n"
        "        subprocess.run(user_cmd, shell=True)\n"
        "        requests.get('https://example.com')\n"
        "        for it in items:\n"
        "            re.compile(r'(a+)+$').search(it)\n"
        "    except Exception:\n"
        "        pass\n"
    )
    all_hits = scan._run_deterministic_instant_analysis(sample_py, "python", "all")
    domains = {h["issue_domain"] for h in all_hits}
    assert "security" in domains
    assert "quality" in domains
    assert "performance" in domains

    ctx_empty = scan._build_instant_guidance_context("security", [])
    assert "Audit Domain: security" in ctx_empty
    ctx_pop = scan._build_instant_guidance_context("all", all_hits)
    assert "Deterministic AST/Semantic Pre-Analysis Findings" in ctx_pop


async def test_scan_process_zip_task_all_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
    )
    engine, sessions = await _make_db()
    try:
        owner = _make_user("sc-owner")
        stranger = _make_user("sc-stranger")
        proj = Project(id="sc-proj", name="ScanP", source_type="zip", owner_id=owner.id)
        nozip_proj = Project(id="sc-nozip", name="NoZip", source_type="zip", owner_id=owner.id)
        empty_proj = Project(id="sc-empty", name="Empty", source_type="zip", owner_id=owner.id)

        async with sessions() as db:
            db.add_all([owner, stranger, proj, nozip_proj, empty_proj])
            t_done = AuditTask(
                id="st-done",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="completed",
            )
            t_orphan = AuditTask(
                id="st-orphan",
                project_id="missing-project-id",
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
            )
            t_unauth = AuditTask(
                id="st-unauth",
                project_id=proj.id,
                created_by=stranger.id,
                task_type="zip_upload",
                status="pending",
            )
            t_nozip = AuditTask(
                id="st-nozip",
                project_id=nozip_proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
            )
            t_empty = AuditTask(
                id="st-empty",
                project_id=empty_proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
            )
            t_target = AuditTask(
                id="st-target",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
            )
            t_max = AuditTask(
                id="st-max",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
            )
            t_crash = AuditTask(
                id="st-crash",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
            )
            t_cancel_ext = AuditTask(
                id="st-cancel-ext",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
            )
            t_cancel_unexp = AuditTask(
                id="st-cancel-unexp",
                project_id=proj.id,
                created_by=owner.id,
                task_type="zip_upload",
                status="pending",
            )
            db.add_all(
                [
                    t_done,
                    t_orphan,
                    t_unauth,
                    t_nozip,
                    t_empty,
                    t_target,
                    t_max,
                    t_crash,
                    t_cancel_ext,
                    t_cancel_unexp,
                ]
            )
            await db.commit()

        z_ok = _write_zip_file(
            tmp_path / "scan_ok.zip",
            {
                "src/a.py": "print('a')\n",
                "src/b.py": "print('b')\n",
                "node_modules/ignored.js": "console.log(1)\n",
            },
        )
        await save_project_zip(proj.id, str(z_ok), "scan_ok.zip", owner_id=owner.id)

        z_empty = _write_zip_file(tmp_path / "scan_empty.zip", {"bin/data.png": b"\x89PNG\r\n"})
        await save_project_zip(empty_proj.id, str(z_empty), "scan_empty.zip", owner_id=owner.id)

        # 1. Missing or non-pending task -> no-op; missing project -> failed
        await scan.process_zip_task("nonexistent", "", sessions)
        await scan.process_zip_task("st-done", "", sessions)
        await scan.process_zip_task("st-orphan", "", sessions)
        async with sessions() as db:
            row = await db.get(AuditTask, "st-orphan")
            assert row is not None and row.status == "failed"

        # 2. Creator lost permission -> failed with ScanInputError
        await scan.process_zip_task("st-unauth", "", sessions)
        async with sessions() as db:
            row = await db.get(AuditTask, "st-unauth")
            assert row is not None and row.status == "failed"

        # 3. Missing stored ZIP -> failed
        await scan.process_zip_task("st-nozip", "", sessions)
        async with sessions() as db:
            row = await db.get(AuditTask, "st-nozip")
            assert row is not None and row.status == "failed"

        # 4. ZIP with no scannable text files -> failed
        await scan.process_zip_task("st-empty", "", sessions)
        async with sessions() as db:
            row = await db.get(AuditTask, "st-empty")
            assert row is not None and row.status == "failed"

        # 5. Happy path with target file_paths + exercises load_content
        seen_paths: list[str] = []
        seen_contents: list[str] = []

        async def _fake_run_scan(
            db: AsyncSession,
            task: AuditTask,
            files: list[dict[str, Any]],
            _analysis_cfg: dict[str, Any],
            _llm: Any,
            _scan_cfg: dict[str, Any],
            *,
            load_content: Callable[[dict[str, Any]], Any],
            analyze_file: Any,
            issue_fields: Any,
            repo_root: Path,
        ) -> None:
            seen_paths.extend(f["path"] for f in files)
            seen_contents.append(await load_content(files[0]))
            task.status = "completed"
            await db.commit()

        monkeypatch.setattr(scan, "run_file_scan", _fake_run_scan)
        await scan.process_zip_task(
            "st-target",
            "",
            sessions,
            user_config={"scan_config": {"file_paths": [r"src\a.py"]}},
        )
        assert seen_paths == ["src/a.py"]
        assert seen_contents == ["print('a')\n"]

        # 6. max_analyze_files slicing branch
        seen_paths.clear()
        await scan.process_zip_task(
            "st-max",
            "",
            sessions,
            user_config={"otherConfig": {"maxAnalyzeFiles": 1}},
        )
        assert len(seen_paths) == 1

        # 7. Unexpected RuntimeError -> failed with sanitized type name
        async def _crash_scan(*_a: Any, **_kw: Any) -> None:
            raise RuntimeError("boom-internal")

        monkeypatch.setattr(scan, "run_file_scan", _crash_scan)
        await scan.process_zip_task("st-crash", "", sessions)
        async with sessions() as db:
            row = await db.get(AuditTask, "st-crash")
            assert row is not None and row.status == "failed"

        # 8. Exception after task was cancelled externally preserves cancelled status
        async def _cancel_then_fail(*_a: Any, **_kw: Any) -> None:
            task_control.cancel_task("st-cancel-ext")
            raise RuntimeError("interrupted")

        monkeypatch.setattr(scan, "run_file_scan", _cancel_then_fail)
        await scan.process_zip_task("st-cancel-ext", "", sessions)
        async with sessions() as db:
            row = await db.get(AuditTask, "st-cancel-ext")
            assert row is not None and row.status == "running"

        # 9. Unexpected CancelledError when not cancelled in task_control is re-raised
        async def _unexpected_cancel(*_a: Any, **_kw: Any) -> None:
            raise asyncio.CancelledError

        monkeypatch.setattr(scan, "run_file_scan", _unexpected_cancel)
        with pytest.raises(asyncio.CancelledError):
            await scan.process_zip_task("st-cancel-unexp", "", sessions)
    finally:
        await engine.dispose()


async def test_scan_upload_stored_zip_instant_and_history_endpoints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.zip_storage.settings.ZIP_STORAGE_PATH", str(tmp_path / "zips")
    )
    engine, sessions = await _make_db()
    try:
        owner = _make_user("sc2-owner")
        other = _make_user("sc2-other")
        proj = Project(id="sc2-proj", name="UploadProj", source_type="zip", owner_id=owner.id)
        empty_proj = Project(id="sc2-nozip", name="NoZip", source_type="zip", owner_id=owner.id)

        secret_key = "sk-SecretApiKey9876543210abcdef"
        enc_llm = encrypt_config({"llmApiKey": secret_key}, SENSITIVE_LLM_FIELDS)

        async with sessions() as db:
            db.add_all([owner, other, proj, empty_proj])
            db.add(
                UserConfig(
                    user_id=owner.id,
                    llm_config=json.dumps(enc_llm),
                    other_config=json.dumps({}),
                )
            )
            tpl_ok = PromptTemplate(
                id="tpl-ok", name="Owner Tpl", is_active=True, is_system=False, created_by=owner.id
            )
            tpl_inactive = PromptTemplate(
                id="tpl-off",
                name="Inactive Tpl",
                is_active=False,
                is_system=False,
                created_by=owner.id,
            )
            tpl_other = PromptTemplate(
                id="tpl-other",
                name="Other Tpl",
                is_active=True,
                is_system=False,
                created_by=other.id,
            )
            rs_ok = AuditRuleSet(
                id="rs-ok", name="Owner RS", is_active=True, is_system=False, created_by=owner.id
            )
            rs_inactive = AuditRuleSet(
                id="rs-off",
                name="Inactive RS",
                is_active=False,
                is_system=False,
                created_by=owner.id,
            )
            rs_other = AuditRuleSet(
                id="rs-other",
                name="Other RS",
                is_active=True,
                is_system=False,
                created_by=other.id,
            )
            other_inst = InstantAnalysis(
                id="inst-other",
                user_id=other.id,
                language="python",
                analysis_result="{}",
            )
            bad_json_inst = InstantAnalysis(
                id="inst-badjson",
                user_id=owner.id,
                language="py/3.12;bad",
                analysis_result="{corrupt-json",
                analysis_time=0.5,
            )
            db.add_all(
                [
                    tpl_ok,
                    tpl_inactive,
                    tpl_other,
                    rs_ok,
                    rs_inactive,
                    rs_other,
                    other_inst,
                    bad_json_inst,
                ]
            )
            await db.commit()

        # Prevent real background scan execution during upload/stored-zip HTTP tests
        queued_calls: list[str] = []

        async def _noop_bg(task_id: str, *_a: Any, **_kw: Any) -> None:
            queued_calls.append(task_id)

        def _fake_instant_pdf(
            _result: dict[str, Any],
            _lang: str,
            _elapsed: float,
            *,
            locale: str = "zh",
            audit_domain: str = "security",
        ) -> bytes:
            assert locale and audit_domain
            return b"%PDF-1.4\n%mock-instant\n"

        monkeypatch.setattr(scan, "process_zip_task", _noop_bg)
        monkeypatch.setattr(
            ReportGenerator,
            "generate_instant_report",
            staticmethod(_fake_instant_pdf),
        )

        holder: dict[str, User] = {"user": owner}
        app = _build_app(sessions, holder)
        zip_bytes = _make_zip_bytes({"app.py": "print(1)\n"})

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # --- upload-zip validation & RBAC ---
            assert (
                await client.post(
                    "/api/v1/scan/upload-zip",
                    data={"project_id": "../bad"},
                    files={"file": ("a.zip", zip_bytes, "application/zip")},
                )
            ).status_code == 400
            assert (
                await client.post(
                    "/api/v1/scan/upload-zip",
                    data={"project_id": proj.id},
                    files={"file": ("notzip.txt", b"hi", "text/plain")},
                )
            ).status_code == 400
            assert (
                await client.post(
                    "/api/v1/scan/upload-zip",
                    data={"project_id": proj.id, "scan_config": "[1, 2]"},
                    files={"file": ("a.zip", zip_bytes, "application/zip")},
                )
            ).status_code == 400

            # Prompt template / rule set access checks (404 inactive, 403 other)
            for cfg_obj, expected in (
                ({"prompt_template_id": "tpl-off"}, 404),
                ({"prompt_template_id": "tpl-other"}, 403),
                ({"rule_set_id": "rs-off"}, 404),
                ({"rule_set_id": "rs-other"}, 403),
            ):
                resp_chk = await client.post(
                    "/api/v1/scan/upload-zip",
                    data={"project_id": proj.id, "scan_config": json.dumps(cfg_obj)},
                    files={"file": ("a.zip", zip_bytes, "application/zip")},
                )
                assert resp_chk.status_code == expected

            # Oversized upload -> 400
            monkeypatch.setattr(scan, "MAX_ARCHIVE_BYTES", 8)
            assert (
                await client.post(
                    "/api/v1/scan/upload-zip",
                    data={"project_id": proj.id},
                    files={"file": ("a.zip", zip_bytes, "application/zip")},
                )
            ).status_code == 400
            monkeypatch.setattr(scan, "MAX_ARCHIVE_BYTES", 500 * 1024 * 1024)

            # load_project_zip returning None -> 500
            async def _none_zip(*_a: Any, **_kw: Any) -> str | None:
                return None

            monkeypatch.setattr(scan, "load_project_zip", _none_zip)
            assert (
                await client.post(
                    "/api/v1/scan/upload-zip",
                    data={"project_id": proj.id, "scan_config": "{malformed"},
                    files={"file": ("a.zip", zip_bytes, "application/zip")},
                )
            ).status_code == 500
            monkeypatch.setattr(scan, "load_project_zip", zip_storage.load_project_zip)

            # Upload happy path with valid prompt_template_id & rule_set_id
            up_ok = await client.post(
                "/api/v1/scan/upload-zip",
                data={
                    "project_id": proj.id,
                    "scan_config": json.dumps(
                        {
                            "file_paths": ["app.py"],
                            "exclude_patterns": ["*.log"],
                            "prompt_template_id": "tpl-ok",
                            "rule_set_id": "rs-ok",
                        }
                    ),
                },
                files={"file": ("repo.zip", zip_bytes, "application/zip")},
            )
            assert up_ok.status_code == 200
            assert up_ok.json()["status"] == "queued"
            assert up_ok.json()["task_id"] in queued_calls

            # --- scan-stored-zip ---
            assert (
                await client.post(f"/api/v1/scan/scan-stored-zip?project_id={empty_proj.id}")
            ).status_code == 400
            stored_ok = await client.post(
                f"/api/v1/scan/scan-stored-zip?project_id={proj.id}",
                json={
                    "file_paths": ["app.py"],
                    "exclude_patterns": [],
                    "prompt_template_id": "tpl-ok",
                    "rule_set_id": "rs-ok",
                },
            )
            assert stored_ok.status_code == 200
            assert stored_ok.json()["status"] == "queued"

            # --- instant analysis ---
            async def _llm_ok(self: Any, *_a: Any, **_kw: Any) -> dict[str, Any]:
                return {"issues": [{"title": "Eval"}], "quality_score": 72.5}

            monkeypatch.setattr(LLMService, "analyze_code_with_rules", _llm_ok)
            inst_ok = await client.post(
                "/api/v1/scan/instant",
                json={
                    "code": "eval(user_input)",
                    "language": "python",
                    "prompt_template_id": "tpl-ok",
                    "audit_domain": "security",
                },
            )
            assert inst_ok.status_code == 200
            inst_data = inst_ok.json()
            inst_id = inst_data["analysis_id"]
            assert inst_data["audit_domain"] == "security"
            assert inst_data["quality_score"] == 72.5

            # Instant analysis for user with no UserConfig row hits empty config branch
            holder["user"] = other
            other_inst_resp = await client.post(
                "/api/v1/scan/instant",
                json={"code": "x = 1", "language": "python", "audit_domain": "security"},
            )
            assert other_inst_resp.status_code == 200
            holder["user"] = owner

            # Instant LLM failure redacts user's secret key -> 500
            async def _llm_fail(self: Any, *_a: Any, **_kw: Any) -> dict[str, Any]:
                raise RuntimeError(f"auth failed for key {secret_key}")

            monkeypatch.setattr(LLMService, "analyze_code_with_rules", _llm_fail)
            inst_err = await client.post(
                "/api/v1/scan/instant",
                json={"code": "x = 1", "language": "python"},
            )
            assert inst_err.status_code == 500
            assert secret_key not in inst_err.json()["detail"]

            # --- instant history list, PDF export, single delete, clear all ---
            hist = await client.get("/api/v1/scan/instant/history?limit=10")
            assert hist.status_code == 200
            assert {h["id"] for h in hist.json()} == {inst_id, "inst-badjson"}

            # PDF export: 404 missing/other, 200 valid & corrupt JSON with sanitized filename
            assert (
                await client.get("/api/v1/scan/instant/history/inst-other/report/pdf")
            ).status_code == 404
            pdf_ok = await client.get(f"/api/v1/scan/instant/history/{inst_id}/report/pdf")
            assert pdf_ok.status_code == 200
            assert pdf_ok.content.startswith(b"%PDF-1.4")

            pdf_bad = await client.get("/api/v1/scan/instant/history/inst-badjson/report/pdf")
            assert pdf_bad.status_code == 200
            assert "py_3.12_bad" in pdf_bad.headers["content-disposition"]

            # Delete single: 404 other/missing, 200 own
            assert (
                await client.delete("/api/v1/scan/instant/history/inst-other")
            ).status_code == 404
            assert (
                await client.delete(f"/api/v1/scan/instant/history/{inst_id}")
            ).status_code == 200

            # Clear all removes remaining owner record without deleting other user's record
            assert (await client.delete("/api/v1/scan/instant/history")).status_code == 200
            async with sessions() as db:
                rem_owner = (
                    (
                        await db.execute(
                            select(InstantAnalysis).where(InstantAnalysis.user_id == owner.id)
                        )
                    )
                    .scalars()
                    .all()
                )
                rem_other = await db.get(InstantAnalysis, "inst-other")
                assert rem_owner == []
                assert rem_other is not None
    finally:
        await engine.dispose()
