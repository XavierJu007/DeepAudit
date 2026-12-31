"""Integration tests for ShadowLens v26 report endpoints (all 7 formats) and C#/Rust scanner routing."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1 import api as v1_api
from app.api.v1.endpoints import agent_tasks as agent_tasks_ep
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    VerificationTier,
)
from app.models.project import Project
from app.models.user import User
from app.services.audit_engine.vuln_db import scan_code_with_offline_db
from app.services.finding_diff import compute_finding_fingerprint
from app.services.html_report_generator import HTML_REPORT_CSP
from app.services.report_generator import ReportGenerator
from app.services.suppression_store import upsert_suppression

_UNIFIED_DIFF = """--- a/app/db.py
+++ b/app/db.py
@@ -10,1 +10,1 @@
-cursor.execute(f"SELECT * FROM users WHERE id={uid}")
+cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))
"""

_SUPP_REASON = "Accepted risk for internal admin endpoint"
_SUPP_EXPIRES = "2027-06-01T00:00:00Z"


async def _seed_report_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    active_fix_code: str = _UNIFIED_DIFF,
    source_type: str = "zip",
):
    monkeypatch.setenv("SHADOWLENS_SUPPRESSION_DIR", str(tmp_path / "suppressions"))

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="owner@example.com",
        hashed_password="x",
        is_active=True,
        is_superuser=False,
    )
    outsider = User(
        id=str(uuid4()),
        email="outsider@example.com",
        hashed_password="x",
        is_active=True,
        is_superuser=False,
    )
    project = Project(
        id=f"proj-{uuid4().hex[:8]}",
        name="ShadowLensV26Repo",
        owner_id=owner.id,
        source_type=source_type,
        repository_type="local",
    )
    task_id = f"task1234-{uuid4().hex[:12]}"
    task = AgentTask(
        id=task_id,
        project_id=project.id,
        created_by=owner.id,
        status=AgentTaskStatus.COMPLETED,
        engine_version="v2",
        engine_mode="standard",
        audit_profile="deep",
        audit_plan={"audit_domain": "all"},
        repo_stats={
            "reachable_sca": {
                "summary": {
                    "total_vulnerabilities": 2,
                    "reachable_confirmed": 1,
                    "imported_only": 0,
                    "unreachable_dependency": 1,
                    "noise_reduction_pct": 50.0,
                },
                "findings": [
                    {
                        "cve_id": "CVE-2023-32681",
                        "package": "requests",
                        "installed_version": "2.30.0",
                        "fixed_version": "2.31.0",
                        "severity": "medium",
                        "reachability": "reachable_confirmed",
                    }
                ],
            }
        },
        branch_name="main",
        commit_sha="deadbeefcafebabe1234567890abcdef12345678",
        security_score=74.0,
        quality_score=80.0,
        analyzed_files=12,
        total_files=15,
        completed_at=datetime(2026, 6, 1, 12, 0, tzinfo=UTC),
    )
    active_finding = AgentFinding(
        id=f"find-active-{uuid4().hex[:8]}",
        task_id=task_id,
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        title="Active SQL Injection in user lookup",
        description="Unsanitized uid interpolated into SQL query.",
        file_path="app/db.py",
        line_start=10,
        line_end=11,
        code_snippet='cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
        suggestion="Use parameterized SQL queries.",
        fix_code=active_fix_code,
        is_verified=True,
        verification_tier=VerificationTier.TIER_A_POC,
        critic_verdict=CriticVerdict.ACCEPTED,
        finding_metadata={"issue_domain": "security"},
    )
    suppressed_finding = AgentFinding(
        id=f"find-supp-{uuid4().hex[:8]}",
        task_id=task_id,
        vulnerability_type="ssrf",
        cwe_id="CWE-918",
        severity="medium",
        title="Suppressed Admin SSRF Probe",
        description="Internal admin health check fetches configured host.",
        file_path="app/admin.py",
        line_start=42,
        code_snippet="requests.get(admin_health_url)",
        suggestion="Restrict URL hosts with an allowlist.",
        fix_code=(
            "--- a/app/admin.py\n"
            "+++ b/app/admin.py\n"
            "@@ -42,1 +42,1 @@\n"
            "-requests.get(admin_health_url)\n"
            "+requests.get(validate_host(admin_health_url))\n"
        ),
        critic_verdict=CriticVerdict.ACCEPTED,
        finding_metadata={"issue_domain": "security"},
    )
    rejected_finding = AgentFinding(
        id=f"find-fp-{uuid4().hex[:8]}",
        task_id=task_id,
        vulnerability_type="xss",
        cwe_id="CWE-79",
        severity="low",
        title="Rejected Critic False Positive XSS",
        description="Output is already strictly escaped.",
        file_path="app/view.py",
        line_start=8,
        code_snippet="return html.escape(name)",
        critic_verdict=CriticVerdict.REJECTED_FP,
        finding_metadata={"issue_domain": "security"},
    )

    async with session_factory() as db:
        db.add_all([owner, outsider, project, task, active_finding, suppressed_finding, rejected_finding])
        await db.commit()

    # Register live suppression using the exact fingerprint fields used by _task_responses/governance.
    supp_fp = compute_finding_fingerprint(
        {
            "file_path": suppressed_finding.file_path,
            "vulnerability_type": suppressed_finding.vulnerability_type,
            "cwe_id": suppressed_finding.cwe_id,
            "code_snippet": suppressed_finding.code_snippet,
            "title": suppressed_finding.title,
            "description": suppressed_finding.description,
        }
    )
    upsert_suppression(
        project.id,
        fingerprint=supp_fp,
        status="accepted_risk",
        reason=_SUPP_REASON,
        expires_at=_SUPP_EXPIRES,
        finding_title=suppressed_finding.title,
        issue_domain="security",
    )

    app = FastAPI()
    app.include_router(v1_api.api_router, prefix="/api/v1")

    async def override_db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = lambda: owner

    return engine, app, owner, outsider, project, task, active_finding, suppressed_finding, rejected_finding


@pytest.mark.asyncio
async def test_report_endpoints_all_7_formats_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    engine, app, owner, outsider, project, task, active_f, supp_f, rejected_f = (
        await _seed_report_env(tmp_path, monkeypatch)
    )
    prefix = task.id[:8]
    ws_dir = tmp_path / "sbom_ws"
    ws_dir.mkdir()
    (ws_dir / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")
    (ws_dir / "app.py").write_text("import requests\nrequests.get('https://example.com')\n", encoding="utf-8")
    (ws_dir / "app").mkdir()
    (ws_dir / "app" / "db.py").write_text(
        "\n".join(f"line_{i} = {i}" for i in range(1, 10))
        + '\ncursor.execute(f"SELECT * FROM users WHERE id={uid}")\n',
        encoding="utf-8",
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 0. Authorization enforcement
            app.dependency_overrides[deps.get_current_user] = lambda: outsider
            denied = await client.get(f"/api/v1/agent-tasks/{task.id}/report?format=bundle")
            assert denied.status_code == 403
            app.dependency_overrides[deps.get_current_user] = lambda: owner

            # 1. JSON
            json_resp = await client.get(f"/api/v1/agent-tasks/{task.id}/report?format=json")
            assert json_resp.status_code == 200
            j = json_resp.json()
            assert j["report_metadata"]["audit_domain"] == "all"
            assert j["report_metadata"]["suppressed_count"] == 1
            assert j["report_metadata"]["active_findings_count"] == 1
            assert j["summary"]["suppressed_count"] == 1
            assert j["summary"]["findings_rejected_fp"] == 1
            assert [item["id"] for item in j["findings"]] == [active_f.id]

            # 2. Markdown
            md_resp = await client.get(
                f"/api/v1/agent-tasks/{task.id}/report?format=markdown&locale=en"
            )
            assert md_resp.status_code == 200
            assert md_resp.headers["content-type"].startswith("text/markdown")
            assert (
                md_resp.headers["content-disposition"]
                == f'attachment; filename="audit-report-{prefix}.md"'
            )
            md_text = md_resp.text
            assert active_f.title in md_text
            assert supp_f.title not in md_text
            assert rejected_f.title not in md_text
            assert "**Suppressed Findings**: `1`" in md_text

            # 3. Interactive HTML v2
            html_resp = await client.get(
                f"/api/v1/agent-tasks/{task.id}/report?format=html&locale=en"
            )
            assert html_resp.status_code == 200
            assert html_resp.headers["content-security-policy"] == HTML_REPORT_CSP
            assert html_resp.headers["x-content-type-options"] == "nosniff"
            assert (
                html_resp.headers["content-disposition"]
                == f'attachment; filename="shadowlens-report-{prefix}.html"'
            )
            html_text = html_resp.text
            assert active_f.title in html_text
            assert rejected_f.title not in html_text
            assert supp_f.title in html_text
            assert "accepted_risk" in html_text
            assert _SUPP_REASON in html_text
            assert _SUPP_EXPIRES in html_text

            # 4. Executive Slides
            slides_resp = await client.get(
                f"/api/v1/agent-tasks/{task.id}/report?format=slides&locale=en"
            )
            assert slides_resp.status_code == 200
            assert slides_resp.headers["content-security-policy"] == HTML_REPORT_CSP
            assert slides_resp.headers["x-content-type-options"] == "nosniff"
            assert (
                slides_resp.headers["content-disposition"]
                == f'attachment; filename="shadowlens-slides-{prefix}.html"'
            )
            slides_text = slides_resp.text
            assert active_f.title in slides_text
            assert rejected_f.title not in slides_text
            assert supp_f.title not in slides_text
            assert "<strong>1</strong> suppressed findings excluded from active counts." in slides_text

            # 5. CSV Remediation Tracker (UTF-8 BOM + appendix rows)
            csv_resp = await client.get(
                f"/api/v1/agent-tasks/{task.id}/report?format=csv&locale=en"
            )
            assert csv_resp.status_code == 200
            assert csv_resp.headers["content-type"].startswith("text/csv")
            assert (
                csv_resp.headers["content-disposition"]
                == f'attachment; filename="shadowlens-tracker-{prefix}.csv"'
            )
            assert csv_resp.content.startswith(b"\xef\xbb\xbf")
            rows = list(csv.DictReader(io.StringIO(csv_resp.content.decode("utf-8-sig"))))
            assert len(rows) == 2
            by_state = {r["State"]: r for r in rows}
            assert by_state["active"]["Title"] == active_f.title
            assert by_state["suppressed"]["Title"] == supp_f.title
            assert by_state["suppressed"]["Status"] == "accepted_risk"
            assert by_state["suppressed"]["Suppression Reason"] == _SUPP_REASON
            assert by_state["suppressed"]["Suppression Expires"] == _SUPP_EXPIRES
            assert all(r["Title"] != rejected_f.title for r in rows)

            # 6. Real PDF v2 via WeasyPrint + appendix metadata check
            captured_pdf_ctx: dict[str, object] = {}
            orig_build_ctx = ReportGenerator._build_agent_publication_context

            def _spy_build_ctx(*args, **kwargs):
                ctx = orig_build_ctx(*args, **kwargs)
                captured_pdf_ctx.update(ctx)
                return ctx

            with patch.object(
                ReportGenerator,
                "_build_agent_publication_context",
                side_effect=_spy_build_ctx,
            ):
                try:
                    pdf_resp = await client.get(
                        f"/api/v1/agent-tasks/{task.id}/report?format=pdf&locale=en"
                    )
                except OSError as exc:
                    pytest.skip(f"WeasyPrint native library unavailable: {exc}")

            assert pdf_resp.status_code == 200
            assert pdf_resp.headers["content-type"] == "application/pdf"
            assert (
                pdf_resp.headers["content-disposition"]
                == f'attachment; filename="shadowlens-report-{prefix}.pdf"'
            )
            assert pdf_resp.content.startswith(b"%PDF-")
            assert len(pdf_resp.content) > 2000
            assert [it["title"] for it in captured_pdf_ctx["issues"]] == [active_f.title]
            assert captured_pdf_ctx["suppressed_items"] == [
                {
                    "title": supp_f.title,
                    "severity": "medium",
                    "domain_label": "Security",
                    "location": "app/admin.py:42",
                    "status": "accepted_risk",
                    "reason": _SUPP_REASON,
                    "expires_at": _SUPP_EXPIRES,
                }
            ]

            # 7. Deliverable ZIP Bundle (real PDF + SARIF + CSV + merged .patch + CycloneDX SBOM)
            with patch.object(
                agent_tasks_ep,
                "_get_project_root",
                new=AsyncMock(return_value=str(ws_dir)),
            ):
                bundle_resp = await client.get(
                    f"/api/v1/agent-tasks/{task.id}/report?format=bundle&locale=en"
                )
            assert bundle_resp.status_code == 200
            assert bundle_resp.headers["content-type"] == "application/zip"
            assert (
                bundle_resp.headers["content-disposition"]
                == f'attachment; filename="shadowlens-deliverables-{prefix}.zip"'
            )
            with zipfile.ZipFile(io.BytesIO(bundle_resp.content), "r") as zf:
                names = set(zf.namelist())
                assert {
                    "01_interactive_report.html",
                    "02_executive_report.pdf",
                    "03_executive_slides.html",
                    "04_audit_report.md",
                    "05_findings.sarif.json",
                    "06_remediation_tracker.csv",
                    "07_fixes.patch",
                    "08_sbom.cdx.json",
                    "README.txt",
                } == names

                assert zf.read("02_executive_report.pdf").startswith(b"%PDF-")
                assert _SUPP_REASON in zf.read("01_interactive_report.html").decode("utf-8")
                assert zf.read("06_remediation_tracker.csv").startswith(b"\xef\xbb\xbf")

                sarif = json.loads(zf.read("05_findings.sarif.json").decode("utf-8"))
                sarif_results = sarif["runs"][0]["results"]
                assert len(sarif_results) == 2
                suppressed_sarif = [r for r in sarif_results if r.get("suppressions")]
                assert len(suppressed_sarif) == 1
                assert suppressed_sarif[0]["suppressions"][0]["justification"] == _SUPP_REASON
                assert all(rejected_f.title not in json.dumps(r) for r in sarif_results)

                patch_text = zf.read("07_fixes.patch").decode("utf-8")
                assert f"# ShadowLens Finding: {active_f.id}" in patch_text
                assert "app/db.py" in patch_text
                assert supp_f.id not in patch_text
                assert "app/admin.py" not in patch_text

                sbom = json.loads(zf.read("08_sbom.cdx.json").decode("utf-8"))
                assert sbom["bomFormat"] == "CycloneDX"
                assert any(c["name"] == "requests" for c in sbom.get("components", []))
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_bundle_gracefully_omits_pdf_on_oserror_sbom_on_missing_ws_and_non_diff_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    engine, app, _owner, _outsider, _project, task, _active_f, _supp_f, _rejected_f = (
        await _seed_report_env(
            tmp_path,
            monkeypatch,
            active_fix_code="Replace string formatting with parameterized query",
            source_type="zip",
        )
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            with (
                patch.object(
                    ReportGenerator,
                    "generate_agent_report",
                    side_effect=OSError("libgobject missing"),
                ),
                patch.object(
                    agent_tasks_ep,
                    "_get_project_root",
                    new=AsyncMock(side_effect=RuntimeError("zip missing")),
                ),
            ):
                resp = await client.get(f"/api/v1/agent-tasks/{task.id}/report?format=bundle")
        assert resp.status_code == 200
        with zipfile.ZipFile(io.BytesIO(resp.content), "r") as zf:
            names = set(zf.namelist())
            assert {
                "01_interactive_report.html",
                "03_executive_slides.html",
                "04_audit_report.md",
                "05_findings.sarif.json",
                "06_remediation_tracker.csv",
                "README.txt",
            } == names
            assert "02_executive_report.pdf" not in names
            assert "07_fixes.patch" not in names
            assert "08_sbom.cdx.json" not in names
    finally:
        await engine.dispose()


def test_scanner_routes_csharp_and_rust_into_semantic_rules(tmp_path: Path):
    cs_file = tmp_path / "UnsafeController.cs"
    cs_file.write_text(
        """using System.Runtime.Serialization.Formatters.Binary;
public class UnsafeController {
    public object Deserialize(System.IO.Stream s) {
        var fmt = new BinaryFormatter();
        return fmt.Deserialize(s);
    }
}
""",
        encoding="utf-8",
    )
    rs_file = tmp_path / "runner.rs"
    rs_file.write_text(
        """pub fn read_ptr(ptr: *const i32) -> i32 {
    unsafe {
        *ptr
    }
}
""",
        encoding="utf-8",
    )

    hits = scan_code_with_offline_db(tmp_path)
    by_file: dict[str, set[str]] = {}
    for hit in hits:
        by_file.setdefault(hit["file_path"], set()).add(hit.get("pattern_id") or hit.get("rule_id"))

    assert "sem-csharp-binary-formatter" in by_file.get("UnsafeController.cs", set())
    assert "sem-rust-unsafe-raw-ptr-deref" in by_file.get("runner.rs", set())
