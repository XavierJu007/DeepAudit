"""Tests for ShadowLens v26 3-domain instant analysis and global governance overview APIs."""

from __future__ import annotations

import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import scan as scan_ep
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
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.finding_diff import compute_finding_fingerprint
from app.services.report_generator import ReportGenerator
from app.services.suppression_store import upsert_suppression

_MULTI_DOMAIN_PYTHON_SNIPPET = """
import jwt
import re
import time


def parse_token(token, a, b, c, d, e, f, g):
    claims = jwt.decode(token, options={"verify_signature": False})
    try:
        return claims
    except Exception:
        pass


async def fetch_items(items):
    time.sleep(0.5)
    for item in items:
        pat = re.compile(r"^[a-z]+$")
        if pat.match(item):
            return item
    return None
"""


async def _make_test_app_and_db(tables: list[Any]):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all, tables=tables)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_db
    return engine, factory, app


class TestInstantAnalysisThreeDomain:
    @pytest.mark.asyncio
    async def test_domain_preanalysis_guidance_persistence_cleanup_and_pdf(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        engine, factory, app = await _make_test_app_and_db(
            [User.__table__, UserConfig.__table__, InstantAnalysis.__table__]
        )
        user = User(id="u-inst", email="inst@example.com", hashed_password="x", role="member")
        async with factory() as db:
            db.add(user)
            await db.commit()

        captured_calls: list[dict[str, Any]] = []

        class _FakeLLMService:
            def __init__(self, user_config=None):
                self.user_config = user_config

            async def analyze_code_with_rules(
                self,
                code: str,
                language: str,
                rule_set_id: str | None = None,
                prompt_template_id: str | None = None,
                db_session=None,
                use_default_template: bool = True,
                cross_file_context: str | None = None,
            ) -> dict[str, Any]:
                captured_calls.append(
                    {
                        "language": language,
                        "cross_file_context": cross_file_context,
                    }
                )
                return {
                    "issues": [
                        {
                            "type": "security",
                            "severity": "high",
                            "title": "LLM issue",
                            "description": "Found issue",
                            "suggestion": "Fix it",
                            "line": 7,
                        }
                    ],
                    "quality_score": 68,
                    "summary": {
                        "total_issues": 1,
                        "critical_issues": 0,
                        "high_issues": 1,
                        "medium_issues": 0,
                        "low_issues": 0,
                    },
                }

        monkeypatch.setattr(scan_ep, "LLMService", _FakeLLMService)

        async def _noop_allowlist(_db):
            return []

        monkeypatch.setattr(scan_ep, "load_runtime_allowed_endpoints", _noop_allowlist)

        before_tmp = {
            p.name for p in Path(tempfile.gettempdir()).glob("shadowlens-instant-*")
        }

        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Unauthenticated rejected.
                unauth = await client.post(
                    "/api/v1/scan/instant",
                    json={"code": _MULTI_DOMAIN_PYTHON_SNIPPET, "language": "python"},
                )
                assert unauth.status_code == 401

                app.dependency_overrides[deps.get_current_user] = lambda: user

                # Default domain is "security".
                sec_resp = await client.post(
                    "/api/v1/scan/instant",
                    json={"code": _MULTI_DOMAIN_PYTHON_SNIPPET, "language": "python"},
                )
                assert sec_resp.status_code == 200, sec_resp.text
                sec_data = sec_resp.json()
                assert sec_data["audit_domain"] == "security"
                sec_domains = {f["issue_domain"] for f in sec_data["deterministic_findings"]}
                assert sec_domains == {"security"}
                assert "Audit Domain: security" in captured_calls[-1]["cross_file_context"]
                assert "sem-jwt-verify-disabled" in captured_calls[-1]["cross_file_context"]

                # Quality only.
                qual_resp = await client.post(
                    "/api/v1/scan/instant",
                    json={
                        "code": _MULTI_DOMAIN_PYTHON_SNIPPET,
                        "language": "python",
                        "audit_domain": "quality",
                    },
                )
                assert qual_resp.status_code == 200, qual_resp.text
                qual_data = qual_resp.json()
                assert qual_data["audit_domain"] == "quality"
                qual_domains = {f["issue_domain"] for f in qual_data["deterministic_findings"]}
                assert qual_domains == {"quality"}
                assert "Audit Domain: quality" in captured_calls[-1]["cross_file_context"]

                # Performance only.
                perf_resp = await client.post(
                    "/api/v1/scan/instant",
                    json={
                        "code": _MULTI_DOMAIN_PYTHON_SNIPPET,
                        "language": "python",
                        "audit_domain": "performance",
                    },
                )
                assert perf_resp.status_code == 200, perf_resp.text
                perf_data = perf_resp.json()
                assert perf_data["audit_domain"] == "performance"
                perf_domains = {f["issue_domain"] for f in perf_data["deterministic_findings"]}
                assert perf_domains == {"performance"}
                assert "perf-blocking-in-async" in captured_calls[-1]["cross_file_context"]

                # All 3 domains together.
                all_resp = await client.post(
                    "/api/v1/scan/instant",
                    json={
                        "code": _MULTI_DOMAIN_PYTHON_SNIPPET,
                        "language": "python",
                        "audit_domain": "all",
                    },
                )
                assert all_resp.status_code == 200, all_resp.text
                all_data = all_resp.json()
                assert all_data["audit_domain"] == "all"
                all_domains = {f["issue_domain"] for f in all_data["deterministic_findings"]}
                assert all_domains == {"security", "quality", "performance"}

                # Persisted in existing analysis_result JSON column (zero migration).
                async with factory() as db:
                    row = (
                        await db.execute(
                            select(InstantAnalysis).where(
                                InstantAnalysis.id == all_data["analysis_id"]
                            )
                        )
                    ).scalar_one()
                    stored = json.loads(row.analysis_result)
                    assert stored["audit_domain"] == "all"
                    assert {f["issue_domain"] for f in stored["deterministic_findings"]} == {
                        "security",
                        "quality",
                        "performance",
                    }
                    assert row.issues_count == 1 + len(all_data["deterministic_findings"])
                    assert row.code_content == ""

                # PDF export succeeds on current ReportGenerator signature (stubbing only
                # WeasyPrint C-lib rendering since libgobject is absent on this host).
                rendered_contexts: list[dict[str, Any]] = []

                def _fake_render_pdf(context: dict[str, Any]) -> bytes:
                    rendered_contexts.append(context)
                    return b"%PDF-1.4 stub"

                monkeypatch.setattr(ReportGenerator, "_render_pdf", staticmethod(_fake_render_pdf))
                pdf_resp = await client.get(
                    f"/api/v1/scan/instant/history/{all_data['analysis_id']}/report/pdf"
                )
                assert pdf_resp.status_code == 200, pdf_resp.text
                assert pdf_resp.headers["content-type"] == "application/pdf"
                assert pdf_resp.content.startswith(b"%PDF")
                assert len(rendered_contexts) == 1
                assert rendered_contexts[0]["score"] == 68
                assert len(rendered_contexts[0]["issues"]) == 1 + len(all_data["deterministic_findings"])
                assert "all" in rendered_contexts[0]["subtitle"]

                # PDF export forwards audit_domain when ReportGenerator supports it.
                pdf_kwargs_seen: dict[str, Any] = {}

                def _fake_pdf_with_domain(
                    result, language, time, *, locale="zh", audit_domain="security"
                ):
                    pdf_kwargs_seen.update(
                        {"locale": locale, "audit_domain": audit_domain, "language": language}
                    )
                    return b"%PDF-1.4 mock"

                monkeypatch.setattr(
                    ReportGenerator, "generate_instant_report", _fake_pdf_with_domain
                )
                pdf_resp2 = await client.get(
                    f"/api/v1/scan/instant/history/{all_data['analysis_id']}/report/pdf?locale=en"
                )
                assert pdf_resp2.status_code == 200
                assert pdf_kwargs_seen == {
                    "locale": "en",
                    "audit_domain": "all",
                    "language": "python",
                }
        finally:
            await engine.dispose()

        after_tmp = {
            p.name for p in Path(tempfile.gettempdir()).glob("shadowlens-instant-*")
        }
        assert after_tmp == before_tmp

    @pytest.mark.asyncio
    async def test_llm_failure_preserves_500_error_contract(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        engine, factory, app = await _make_test_app_and_db(
            [User.__table__, UserConfig.__table__, InstantAnalysis.__table__]
        )
        user = User(id="u-err", email="err@example.com", hashed_password="x", role="member")
        async with factory() as db:
            db.add(user)
            await db.commit()

        class _FailingLLMService:
            def __init__(self, user_config=None):
                pass

            async def analyze_code_with_rules(self, *args, **kwargs):
                raise RuntimeError("Invalid API key")

        monkeypatch.setattr(scan_ep, "LLMService", _FailingLLMService)

        async def _noop_allowlist(_db):
            return []

        monkeypatch.setattr(scan_ep, "load_runtime_allowed_endpoints", _noop_allowlist)
        app.dependency_overrides[deps.get_current_user] = lambda: user

        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                resp = await client.post(
                    "/api/v1/scan/instant",
                    json={"code": _MULTI_DOMAIN_PYTHON_SNIPPET, "language": "python"},
                )
                assert resp.status_code == 500
                assert "Invalid API key" in resp.json()["detail"]
        finally:
            await engine.dispose()


class TestGlobalGovernanceOverview:
    @pytest.mark.asyncio
    async def test_overview_route_rbac_suppressions_sca_priority_and_no_n_plus_one(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))
        engine, factory, app = await _make_test_app_and_db(
            [
                User.__table__,
                Project.__table__,
                ProjectMember.__table__,
                AgentTask.__table__,
                AgentFinding.__table__,
            ]
        )

        # Verify route mounted without colliding with /{project_id}/...
        route_paths = {route.path for route in app.routes}
        assert "/api/v1/projects/overview/governance" in route_paths

        owner = User(id="u-owner", email="owner@example.com", hashed_password="x", role="member")
        stranger = User(
            id="u-stranger", email="stranger@example.com", hashed_password="x", role="member"
        )
        admin = User(id="u-admin", email="admin@example.com", hashed_password="x", role="admin")
        lonely = User(id="u-lonely", email="lonely@example.com", hashed_password="x", role="member")

        p1 = Project(id="proj-1", name="Alpha API", source_type="zip", owner_id=owner.id)
        p2 = Project(id="proj-2", name="Beta Web", source_type="zip", owner_id=stranger.id)
        p_deleted = Project(
            id="proj-del",
            name="Deleted App",
            source_type="zip",
            owner_id=owner.id,
            is_active=False,
        )
        p_other = Project(id="proj-other", name="Private Gamma", source_type="zip", owner_id=stranger.id)

        base_ts = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
        secret_tok = "sk-" + "SyntheticSecretLeak1234567890"

        async with factory() as db:
            db.add_all([owner, stranger, admin, lonely, p1, p2, p_deleted, p_other])
            db.add(ProjectMember(project_id=p2.id, user_id=owner.id, role="viewer"))

            # p1: older completed task with SCA, newer completed task with recon_model.reachable_sca,
            # newest failed task (must be ignored for SCA).
            t1_old = AgentTask(
                id="t1-old",
                project_id=p1.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                created_at=base_ts,
                repo_stats={
                    "reachable_sca": {
                        "summary": {
                            "total_dependencies": 99,
                            "total_vulnerabilities": 99,
                            "reachable_confirmed": 99,
                            "imported_only": 0,
                            "unreachable_dependency": 0,
                        }
                    }
                },
            )
            t1_latest = AgentTask(
                id="t1-latest",
                project_id=p1.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                created_at=base_ts + timedelta(hours=1),
                repo_stats={
                    "recon_model": {
                        "reachable_sca": {
                            "summary": {
                                "total_dependencies": 10,
                                "total_vulnerabilities": 4,
                                "reachable_confirmed": 1,
                                "imported_only": 1,
                                "unreachable_dependency": 2,
                            }
                        }
                    }
                },
            )
            t1_failed = AgentTask(
                id="t1-failed",
                project_id=p1.id,
                created_by=owner.id,
                status=AgentTaskStatus.FAILED,
                created_at=base_ts + timedelta(hours=2),
                repo_stats={
                    "reachable_sca": {
                        "summary": {
                            "total_dependencies": 500,
                            "total_vulnerabilities": 500,
                            "reachable_confirmed": 500,
                            "imported_only": 0,
                            "unreachable_dependency": 0,
                        }
                    }
                },
            )
            # p2: partial task with top-level repo_stats.reachable_sca.
            t2_partial = AgentTask(
                id="t2-partial",
                project_id=p2.id,
                created_by=stranger.id,
                status=AgentTaskStatus.PARTIAL,
                created_at=base_ts + timedelta(hours=1),
                repo_stats={
                    "reachable_sca": {
                        "summary": {
                            "total_dependencies": 20,
                            "total_vulnerabilities": 6,
                            "reachable_confirmed": 2,
                            "imported_only": 1,
                            "unreachable_dependency": 3,
                        }
                    }
                },
            )
            t_del = AgentTask(
                id="t-del",
                project_id=p_deleted.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                created_at=base_ts,
            )
            t_other = AgentTask(
                id="t-other",
                project_id=p_other.id,
                created_by=stranger.id,
                status=AgentTaskStatus.COMPLETED,
                created_at=base_ts,
            )
            db.add_all([t1_old, t1_latest, t1_failed, t2_partial, t_del, t_other])

            findings: list[AgentFinding] = [
                # Suppressed across tasks via live fingerprint matching (same snippet, shifted lines).
                AgentFinding(
                    id="f-sup",
                    task_id=t1_latest.id,
                    vulnerability_type="sql_injection",
                    severity="critical",
                    title="Suppressed SQLi",
                    file_path="app/db.py",
                    line_start=42,
                    code_snippet="cursor.execute(sql)",
                    status=FindingStatus.NEW,
                    created_at=base_ts,
                ),
                # Rejected FP must be ignored entirely.
                AgentFinding(
                    id="f-fp",
                    task_id=t1_latest.id,
                    vulnerability_type="xss",
                    severity="critical",
                    title="Rejected FP",
                    file_path="app/ui.py",
                    critic_verdict=CriticVerdict.REJECTED_FP,
                    created_at=base_ts,
                ),
                # Secret redaction in top_priority_findings title.
                AgentFinding(
                    id="f-crit-live",
                    task_id=t1_latest.id,
                    vulnerability_type="command_injection",
                    severity="critical",
                    title=f"RCE token={secret_tok}",
                    file_path="/workspace/app/exec.py",
                    line_start=12,
                    verification_tier=VerificationTier.TIER_A_LIVE_VERIFIED,
                    created_at=base_ts + timedelta(minutes=10),
                ),
                AgentFinding(
                    id="f-qual-high",
                    task_id=t1_latest.id,
                    vulnerability_type="god_class",
                    severity="high",
                    title="God class OrderService",
                    file_path="app/orders.py",
                    line_start=1,
                    verification_tier=VerificationTier.TIER_C_STATIC,
                    finding_metadata={"issue_domain": "quality"},
                    created_at=base_ts + timedelta(minutes=5),
                ),
                AgentFinding(
                    id="f-perf-med",
                    task_id=t2_partial.id,
                    vulnerability_type="n_plus_one_query",
                    severity="medium",
                    title="N+1 query",
                    file_path="web/repo.py",
                    line_start=20,
                    finding_metadata={"issue_domain": "performance"},
                    created_at=base_ts,
                ),
                AgentFinding(
                    id="f-sec-low",
                    task_id=t2_partial.id,
                    vulnerability_type="weak_crypto",
                    severity="low",
                    title="Weak hash",
                    file_path="web/hash.py",
                    line_start=9,
                    created_at=base_ts,
                ),
                AgentFinding(
                    id="f-info",
                    task_id=t2_partial.id,
                    vulnerability_type="other",
                    severity="info",
                    title="Info note",
                    file_path="web/info.py",
                    line_start=1,
                    created_at=base_ts,
                ),
                # Deleted & unauthorized projects must be excluded for owner.
                AgentFinding(
                    id="f-del",
                    task_id=t_del.id,
                    vulnerability_type="ssrf",
                    severity="critical",
                    title="Deleted project finding",
                    file_path="del.py",
                    created_at=base_ts,
                ),
                AgentFinding(
                    id="f-other",
                    task_id=t_other.id,
                    vulnerability_type="ssrf",
                    severity="critical",
                    title="Private project finding",
                    file_path="other.py",
                    created_at=base_ts,
                ),
            ]
            # Add 7 more high findings on p2 to test top-8 cap.
            for idx in range(7):
                findings.append(
                    AgentFinding(
                        id=f"f-extra-{idx}",
                        task_id=t2_partial.id,
                        vulnerability_type="idor",
                        severity="high",
                        title=f"Extra High {idx}",
                        file_path=f"web/api_{idx}.py",
                        line_start=idx + 1,
                        verification_tier=(
                            VerificationTier.TIER_A_POC if idx == 0 else VerificationTier.UNVERIFIED
                        ),
                        created_at=base_ts + timedelta(minutes=idx),
                    )
                )
            db.add_all(findings)
            await db.commit()

        sup_fp = compute_finding_fingerprint(
            {
                "file_path": "app/db.py",
                "vulnerability_type": "sql_injection",
                "code_snippet": "cursor.execute(sql)",
            }
        )
        upsert_suppression(
            p1.id,
            fingerprint=sup_fp,
            status="accepted_risk",
            reason="WAF rule",
            issue_domain="security",
        )

        # Count SQL statements per request to confirm ZERO N+1.
        sql_log: list[str] = []

        @event.listens_for(engine.sync_engine, "before_cursor_execute")
        def _count_sql(_conn, _cursor, statement, _params, _context, _many):
            sql_log.append(statement)

        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                assert (
                    await client.get("/api/v1/projects/overview/governance")
                ).status_code == 401

                # User with no accessible projects gets zeroed payload.
                app.dependency_overrides[deps.get_current_user] = lambda: lonely
                empty_resp = await client.get("/api/v1/projects/overview/governance")
                assert empty_resp.status_code == 200
                assert empty_resp.json() == {
                    "total_projects": 0,
                    "active_findings": 0,
                    "suppressed_findings": 0,
                    "suppression_reduction_pct": 0.0,
                    "by_domain": {"security": 0, "quality": 0, "performance": 0},
                    "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                    "reachable_sca_summary": {
                        "total_dependencies": 0,
                        "total_vulnerabilities": 0,
                        "reachable_confirmed": 0,
                        "imported_only": 0,
                        "unreachable_dependency": 0,
                        "projects_with_sca": 0,
                    },
                    "top_priority_findings": [],
                }

                # Owner sees p1 (owned) + p2 (member), excludes p_deleted and p_other.
                app.dependency_overrides[deps.get_current_user] = lambda: owner
                sql_log.clear()
                resp = await client.get("/api/v1/projects/overview/governance")
                assert resp.status_code == 200, resp.text
                query_count = len([s for s in sql_log if s.lstrip().upper().startswith("SELECT")])
                assert query_count <= 3, f"Expected batched SQL (<=3 queries), got {query_count}"

                data = resp.json()
                assert data["total_projects"] == 2
                # Active: f-crit-live (1) + f-qual-high (1) + f-perf-med (1) + f-sec-low (1) + f-info (1) + 7 extra = 12
                assert data["active_findings"] == 12
                assert data["suppressed_findings"] == 1
                assert data["suppression_reduction_pct"] == round((1 / 13) * 100.0, 1)
                assert data["by_domain"] == {"security": 10, "quality": 1, "performance": 1}
                assert data["by_severity"] == {
                    "critical": 1,
                    "high": 8,
                    "medium": 1,
                    "low": 1,
                    "info": 1,
                }
                assert data["reachable_sca_summary"] == {
                    "total_dependencies": 30,
                    "total_vulnerabilities": 10,
                    "reachable_confirmed": 3,
                    "imported_only": 2,
                    "unreachable_dependency": 5,
                    "projects_with_sca": 2,
                }

                top = data["top_priority_findings"]
                assert len(top) == 8
                assert top[0]["id"] == "f-crit-live"
                assert top[0]["project_name"] == "Alpha API"
                assert top[0]["file_path"] == "app/exec.py"
                assert top[0]["line_start"] == 12
                assert top[0]["verification_tier"] == VerificationTier.TIER_A_LIVE_VERIFIED
                assert secret_tok not in top[0]["title"]
                assert top[1]["id"] == "f-extra-0"
                assert top[1]["verification_tier"] == VerificationTier.TIER_A_POC
                assert set(top[0].keys()) == {
                    "id",
                    "task_id",
                    "project_id",
                    "project_name",
                    "title",
                    "severity",
                    "issue_domain",
                    "file_path",
                    "line_start",
                    "verification_tier",
                }
                assert all(item["severity"] in {"critical", "high"} for item in top)
                assert all(item["id"] not in {"f-sup", "f-fp", "f-del", "f-other"} for item in top)

                # Admin sees p_other too (3 active projects total; p_deleted still excluded).
                app.dependency_overrides[deps.get_current_user] = lambda: admin
                admin_data = (await client.get("/api/v1/projects/overview/governance")).json()
                assert admin_data["total_projects"] == 3
                assert admin_data["active_findings"] == 13

                # Manual false_positive / rejected_fp status (without project suppression or
                # Critic verdict) must also be excluded from governance overview counts & top list.
                async with factory() as db:
                    db.add_all(
                        [
                            AgentFinding(
                                id="f-manual-fp",
                                task_id=t1_latest.id,
                                vulnerability_type="ssrf",
                                severity="critical",
                                status=FindingStatus.FALSE_POSITIVE,
                                critic_verdict=None,
                                title="Manual FP",
                                file_path="app/manual_fp.py",
                                line_start=3,
                                created_at=base_ts,
                            ),
                            AgentFinding(
                                id="f-manual-rfp",
                                task_id=t1_latest.id,
                                vulnerability_type="rce",
                                severity="high",
                                status="rejected_fp",
                                critic_verdict=None,
                                title="Manual rejected FP",
                                file_path="app/manual_rfp.py",
                                line_start=4,
                                created_at=base_ts,
                            ),
                        ]
                    )
                    await db.commit()
                app.dependency_overrides[deps.get_current_user] = lambda: owner
                after_fp = (await client.get("/api/v1/projects/overview/governance")).json()
                assert after_fp["active_findings"] == 12
                assert after_fp["suppressed_findings"] == 1
                assert all(
                    item["id"] not in {"f-manual-fp", "f-manual-rfp"}
                    for item in after_fp["top_priority_findings"]
                )
        finally:
            await engine.dispose()
