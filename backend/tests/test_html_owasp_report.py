"""Tests for OWASP/CWE mapping, offline interactive HTML report generation, and API endpoints."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.endpoints import agent_tasks, tasks
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    VerificationTier,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.project import Project
from app.models.user import User
from app.services.html_report_generator import (
    CWE_TOP_25_2024,
    HTML_REPORT_CSP,
    build_compliance_matrix,
    generate_interactive_html_report,
    map_cwe_to_owasp,
)

REQUIRED_CWE_OWASP = {
    "CWE-78": "A03:2021",
    "CWE-79": "A03:2021",
    "CWE-89": "A03:2021",
    "CWE-94": "A03:2021",
    "CWE-22": "A01:2021",
    "CWE-352": "A01:2021",
    "CWE-434": "A04:2021",
    "CWE-502": "A08:2021",
    "CWE-611": "A05:2021",
    "CWE-639": "A01:2021",
    "CWE-798": "A07:2021",
    "CWE-862": "A01:2021",
    "CWE-863": "A01:2021",
    "CWE-918": "A10:2021",
    "CWE-119": "A04:2021",
    "CWE-120": "A04:2021",
    "CWE-125": "A04:2021",
    "CWE-190": "A04:2021",
    "CWE-416": "A04:2021",
    "CWE-476": "A04:2021",
    "CWE-787": "A04:2021",
    "CWE-287": "A07:2021",
    "CWE-306": "A07:2021",
    "CWE-347": "A08:2021",
    "CWE-327": "A02:2021",
    "CWE-328": "A02:2021",
    "CWE-1321": "A03:2021",
    "CWE-915": "A08:2021",
    "CWE-601": "A01:2021",
    "CWE-362": "A04:2021",
    "CWE-942": "A05:2021",
}


def test_owasp_mapping_and_cwe_top25_catalog():
    for cwe, expected_owasp in REQUIRED_CWE_OWASP.items():
        owasp_id, owasp_name = map_cwe_to_owasp(cwe)
        assert owasp_id == expected_owasp, f"{cwe} mapped to {owasp_id}, expected {expected_owasp}"
        assert owasp_name

    # Normalization variants
    assert map_cwe_to_owasp("cwe-089") == ("A03:2021", "Injection")
    assert map_cwe_to_owasp("918") == ("A10:2021", "Server-Side Request Forgery")
    assert map_cwe_to_owasp("CWE-22: Path Traversal") == ("A01:2021", "Broken Access Control")
    assert map_cwe_to_owasp(None) == ("A00:2021", "Uncategorized")
    assert map_cwe_to_owasp("CWE-999999") == ("A00:2021", "Uncategorized")

    # CWE Top 25 (2024) integrity
    assert len(CWE_TOP_25_2024) == 25
    ranks = sorted(rank for rank, _ in CWE_TOP_25_2024.values())
    assert ranks == list(range(1, 26))
    assert CWE_TOP_25_2024["CWE-79"][0] == 1
    assert CWE_TOP_25_2024["CWE-89"][0] == 3
    assert CWE_TOP_25_2024["CWE-918"][0] == 19


def test_build_compliance_matrix_counts():
    findings = [
        {
            "id": "f1",
            "cwe_id": "CWE-89",
            "severity": "critical",
            "verification_status": "VERIFIED_FIX",
        },
        {"id": "f2", "cwe_id": "CWE-79", "severity": "high"},
        {
            "id": "f3",
            "cwe_id": "CWE-89",
            "severity": "HIGH",
            "verification_result": {"outcome": "VERIFIED_FIX"},
        },
        {"id": "f4", "cwe_id": "CWE-918", "severity": "medium"},
        {"id": "f5", "cwe_id": "CWE-327", "severity": "low"},
        {"id": "f6", "issue_type": "path_traversal", "severity": "info"},
    ]
    matrix = build_compliance_matrix(findings)
    assert matrix["owasp_counts"]["A03:2021"] == 3
    assert matrix["owasp_counts"]["A10:2021"] == 1
    assert matrix["owasp_counts"]["A02:2021"] == 1
    assert matrix["owasp_counts"]["A01:2021"] == 1
    assert matrix["severity_counts"] == {
        "critical": 1,
        "high": 2,
        "medium": 1,
        "low": 1,
        "info": 1,
    }
    assert matrix["dual_proof_verified_count"] == 2
    assert [(h["cwe_id"], h["count"]) for h in matrix["cwe_top25_hits"]] == [
        ("CWE-79", 1),
        ("CWE-89", 2),
        ("CWE-22", 1),
        ("CWE-918", 1),
    ]

    # Dual-proof enrichment via repo_stats.dual_proof_summary
    matrix_dp = build_compliance_matrix(
        [{"id": "f-dp", "cwe_id": "CWE-78", "severity": "critical"}],
        repo_stats={
            "dual_proof_summary": {
                "verified_fix": 1,
                "results": [{"finding_id": "f-dp", "outcome": "VERIFIED_FIX"}],
            }
        },
    )
    assert matrix_dp["dual_proof_verified_count"] == 1


def test_html_report_offline_svgs_redaction_and_xss_escaping():
    xss_script = "<script>alert(1)</script>"
    xss_breakout = "</script><img src=x onerror=alert(1)>"
    xss_attr = '"><svg onload=alert(2)>'
    secret_code = 'API_KEY = "sk-live-supersecret123456"\ntoken = "ghp_secretTokenValue123456"'

    findings = [
        {
            "id": "cand-1",
            "title": f"SQLi {xss_script} {xss_breakout}",
            "description": f"Line sep \u2028 para sep \u2029 & {xss_attr}",
            "severity": "critical",
            "cwe_id": "CWE-89",
            "file_path": f"app/{xss_attr}.py",
            "line_start": 21,
            "line_end": 23,
            "code_snippet": secret_code,
            "fix_diff": (
                "--- a/db.py\n"
                "+++ b/db.py\n"
                "@@ -1,2 +1,2 @@\n"
                "- cursor.execute(f'SELECT {x}')\n"
                "+ cursor.execute('SELECT ?', (x,))\n"
                "+ auth = 'Bearer super-secret-bearer-token'\n"
            ),
            "remediation_guide": "Use parameterized queries.",
            "verification_tier": "tier_a_poc",
            "critic_verdict": "accepted",
            "evidence_chain": [
                {
                    "step": 1,
                    "role": "source",
                    "file_path": "routes/users.py",
                    "line_start": 10,
                    "symbol": "list_users",
                    "code_snippet": f"q = request.args['q']  # {xss_script}",
                    "explanation": "Untrusted query parameter.",
                },
                {
                    "step": 2,
                    "role": "propagator",
                    "file_path": "services/user_svc.py",
                    "line_start": 44,
                    "symbol": "fetch_users",
                    "code_snippet": "return repo.find(q)",
                    "explanation": "Forwarded without validation.",
                },
                {
                    "step": 3,
                    "role": "sink",
                    "file_path": "db/repo.py",
                    "line_start": 21,
                    "symbol": "find",
                    "code_snippet": "cursor.execute(sql)",
                    "explanation": "Raw SQL sink.",
                },
            ],
        }
    ]
    repo_stats = {
        "iac_findings_count": 3,
        "secret_findings_count": 2,
        "coverage_ledger": {
            "total_registered": 40,
            "first_party_analyzed": 28,
            "first_party_pending": 2,
            "deferred_by_budget": 3,
            "skipped_generated": 1,
            "skipped_vendor": 2,
            "skipped_test": 3,
            "skipped_asset": 1,
        },
        "dual_proof_summary": {
            "attempted": 1,
            "verified_fix": 1,
            "results": [{"finding_id": "cand-1", "outcome": "VERIFIED_FIX"}],
        },
        "call_chains": [
            {
                "chain_id": "cc-1",
                "entrypoint_label": "GET /api/users",
                "entrypoint_file": "routes/users.py",
                "sink_label": "cursor.execute",
                "sink_file": "db/repo.py",
                "sink_line": 21,
                "hop_count": 4,
                "cwe_id": "CWE-89",
                "severity": "critical",
                "hops": [
                    {
                        "symbol": "list_users",
                        "file_path": "routes/users.py",
                        "line": 10,
                        "edge_kind": "entrypoint",
                    },
                    {
                        "symbol": "UserServiceImpl",
                        "file_path": "svc.py",
                        "line": 22,
                        "edge_kind": "polymorphic_impl",
                    },
                    {
                        "symbol": "UserRepoProvider",
                        "file_path": "di.py",
                        "line": 31,
                        "edge_kind": "di_binding",
                    },
                    {
                        "symbol": "async_exec",
                        "file_path": "db/repo.py",
                        "line": 21,
                        "edge_kind": "async_task",
                    },
                ],
            }
        ],
    }

    doc = generate_interactive_html_report(
        {
            "id": "12345678-aaaa-bbbb-cccc-ddddeeeeffff",
            "project_name": f"Demo {xss_script}",
            "engine_version": "v2",
            "engine_mode": "deep_joern",
            "audit_profile": "deep",
            "status": "completed",
            "security_score": 72.5,
            "analyzed_files": 28,
            "total_files": 40,
        },
        findings,
        repo_stats=repo_stats,
        locale="en-US",
    )

    # Zero external resource references
    assert not re.search(r"<script[^>]+src=", doc, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", doc, re.IGNORECASE)
    assert not re.search(r"<img[^>]+src=", doc, re.IGNORECASE)
    assert "@import" not in doc.lower()
    assert "http://" not in doc.lower()
    assert "https://" not in doc.lower()

    # Safe DOM APIs only in inline script
    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", doc, re.DOTALL | re.IGNORECASE)
    assert len(scripts) == 2
    js_code = scripts[1]
    assert "document.createElement" in js_code
    assert "textContent" in js_code
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in js_code

    # Print stylesheet override present
    assert "@media print" in doc

    # Both call_chains and evidence_chain inline SVG DAGs rendered
    assert doc.count('<svg class="dag-svg"') == 2
    assert "<marker " in doc
    assert "polymorphic impl" in doc
    assert "di binding" in doc
    assert "async task" in doc
    assert "propagator" in doc

    # Coverage ledger, IaC/secret counts, Dual-Proof VERIFIED_FIX, diff styling
    assert "Coverage Ledger" in doc
    assert "IaC Findings" in doc and ">3<" in doc
    assert "Secret Findings" in doc and ">2<" in doc
    assert "VERIFIED_FIX" in doc
    assert "diff-add" in doc and "diff-del" in doc
    assert "Use parameterized queries." in doc

    # Secret redaction
    for secret in (
        "sk-live-supersecret123456",
        "ghp_secretTokenValue123456",
        "super-secret-bearer-token",
    ):
        assert secret not in doc
    assert "[REDACTED]" in doc

    # Strict XSS escaping in JSON block AND HTML body
    json_match = re.search(
        r'<script id="shadowlens-data" type="application/json">(.*?)</script>',
        doc,
        re.DOTALL,
    )
    assert json_match is not None
    raw_json = json_match.group(1)
    assert "<" not in raw_json
    assert ">" not in raw_json
    assert "&" not in raw_json
    assert "</" not in raw_json
    assert "\u2028" not in raw_json
    assert "\u2029" not in raw_json
    assert "\\u003c" in raw_json
    assert "\\u003e" in raw_json
    assert "\\u0026" in raw_json
    assert "\\u2028" in raw_json
    assert "\\u2029" in raw_json

    parsed = json.loads(raw_json)
    assert xss_script in parsed["findings"][0]["title"]
    assert xss_breakout in parsed["findings"][0]["title"]
    assert xss_script in parsed["project_name"]

    # Raw unescaped tags must never appear in HTML outside our own tags
    assert xss_script not in doc
    assert xss_breakout not in doc
    assert "<img src=x onerror=alert(1)>" not in doc
    assert "<svg onload=alert(2)>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc


@pytest.fixture
async def html_api_env():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="owner@example.com",
        hashed_password="x",
        full_name="Owner",
        role="admin",
        is_active=True,
    )
    other = User(
        id=str(uuid4()),
        email="other@example.com",
        hashed_password="x",
        full_name="Other",
        role="member",
        is_active=True,
    )
    project = Project(
        id=str(uuid4()),
        name="HTML Export Demo",
        source_type="zip",
        owner_id=owner.id,
    )
    agent_task_id = "agent123-4567-89ab-cdef-000000000001"
    scan_task_id = "scantask-4567-89ab-cdef-000000000002"
    async with session_factory() as db:
        db.add_all([owner, other, project])
        db.add(
            AgentTask(
                id=agent_task_id,
                project_id=project.id,
                created_by=owner.id,
                status=AgentTaskStatus.COMPLETED,
                engine_version="v2",
                engine_mode="deep_joern",
                audit_profile="deep",
                security_score=65.0,
                analyzed_files=10,
                total_files=12,
                repo_stats={
                    "iac_findings_count": 1,
                    "secret_findings_count": 1,
                    "coverage_ledger": {
                        "total_registered": 12,
                        "first_party_analyzed": 10,
                        "first_party_pending": 0,
                        "deferred_by_budget": 1,
                        "skipped_generated": 1,
                        "skipped_vendor": 0,
                        "skipped_test": 0,
                        "skipped_asset": 0,
                    },
                    "call_chains": [
                        {
                            "chain_id": "c1",
                            "entrypoint_label": "POST /exec",
                            "entrypoint_file": "api.py",
                            "sink_label": "subprocess.run",
                            "sink_file": "runner.py",
                            "sink_line": 14,
                            "hop_count": 2,
                            "cwe_id": "CWE-78",
                            "severity": "critical",
                            "hops": [
                                {
                                    "symbol": "exec_cmd",
                                    "file_path": "api.py",
                                    "line": 7,
                                    "edge_kind": "entrypoint",
                                },
                                {
                                    "symbol": "subprocess.run",
                                    "file_path": "runner.py",
                                    "line": 14,
                                    "edge_kind": "direct",
                                },
                            ],
                        }
                    ],
                },
            )
        )
        db.add_all(
            [
                AgentFinding(
                    id="af-active",
                    task_id=agent_task_id,
                    vulnerability_type="command_injection",
                    cwe_id="CWE-78",
                    severity="critical",
                    title="OS Command Injection",
                    description="User input reaches subprocess.run",
                    file_path="runner.py",
                    line_start=14,
                    code_snippet='token = "ghp_apiSecretShouldRedact"\nsubprocess.run(cmd, shell=True)',
                    fix_code="- subprocess.run(cmd, shell=True)\n+ subprocess.run(args, shell=False)",
                    suggestion="Pass argument list without shell=True.",
                    critic_verdict=CriticVerdict.ACCEPTED,
                    verification_tier=VerificationTier.TIER_A_POC,
                    verification_result={"outcome": "VERIFIED_FIX"},
                    evidence_chain=[
                        {
                            "step": 1,
                            "role": "source",
                            "file_path": "api.py",
                            "line_start": 7,
                            "symbol": "exec_cmd",
                            "code_snippet": "cmd = body['cmd']",
                            "explanation": "HTTP input",
                        },
                        {
                            "step": 2,
                            "role": "sink",
                            "file_path": "runner.py",
                            "line_start": 14,
                            "symbol": "subprocess.run",
                            "code_snippet": "subprocess.run(cmd, shell=True)",
                            "explanation": "Shell exec",
                        },
                    ],
                ),
                AgentFinding(
                    id="af-fp",
                    task_id=agent_task_id,
                    vulnerability_type="xss",
                    cwe_id="CWE-79",
                    severity="high",
                    title="SHOULD_NOT_APPEAR_FP",
                    file_path="safe.py",
                    critic_verdict=CriticVerdict.REJECTED_FP,
                ),
            ]
        )
        db.add(
            AuditTask(
                id=scan_task_id,
                project_id=project.id,
                created_by=owner.id,
                task_type="repository",
                status="completed",
                total_files=5,
                scanned_files=5,
                quality_score=80.0,
                completed_at=datetime.now(UTC),
            )
        )
        db.add(
            AuditIssue(
                task_id=scan_task_id,
                file_path="web/app.py",
                line_number=30,
                issue_type="sql_injection",
                severity="high",
                title="SQL Injection <script>alert(1)</script>",
                description="Interpolated query string",
                code_snippet='API_KEY = "sk-scan-secret-999"\nexecute(f"SELECT {x}")',
                suggestion="Use bound parameters.",
                status="open",
            )
        )
        await db.commit()

    current_user_holder = {"user": owner}
    app = FastAPI()
    app.include_router(agent_tasks.router, prefix="/api/v1/agent-tasks")
    app.include_router(tasks.router, prefix="/api/v1/tasks")

    async def override_db():
        async with session_factory() as db:
            yield db

    async def override_user():
        return current_user_holder["user"]

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[deps.get_current_user] = override_user

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield {
            "client": client,
            "owner": owner,
            "other": other,
            "agent_task_id": agent_task_id,
            "scan_task_id": scan_task_id,
            "set_user": lambda u: current_user_holder.__setitem__("user", u),
        }

    await engine.dispose()


async def test_agent_task_html_report_endpoint_and_rbac(html_api_env):
    client = html_api_env["client"]
    task_id = html_api_env["agent_task_id"]

    resp = await client.get(f"/api/v1/agent-tasks/{task_id}/report", params={"format": "html"})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/html")
    assert (
        resp.headers["content-disposition"]
        == 'attachment; filename="shadowlens-report-agent123.html"'
    )
    assert resp.headers["content-security-policy"] == HTML_REPORT_CSP
    assert resp.headers["x-content-type-options"] == "nosniff"
    body = resp.text
    assert "OS Command Injection" in body
    assert "CWE-78" in body
    assert "A03:2021" in body
    assert "VERIFIED_FIX" in body
    assert "SHOULD_NOT_APPEAR_FP" not in body
    assert "ghp_apiSecretShouldRedact" not in body
    assert "[REDACTED]" in body
    assert body.count('<svg class="dag-svg"') == 2

    # /export alias works too
    alias_resp = await client.get(
        f"/api/v1/agent-tasks/{task_id}/export", params={"format": "html"}
    )
    assert (
        alias_resp.status_code == 200
        and alias_resp.headers["content-security-policy"] == HTML_REPORT_CSP
    )

    # Existing json & markdown formats remain intact
    json_resp = await client.get(f"/api/v1/agent-tasks/{task_id}/report", params={"format": "json"})
    assert json_resp.status_code == 200 and json_resp.json()["summary"]["total_findings"] == 1
    md_resp = await client.get(
        f"/api/v1/agent-tasks/{task_id}/report", params={"format": "markdown"}
    )
    assert md_resp.status_code == 200 and "OS Command Injection" in md_resp.text

    # RBAC isolation & 404
    html_api_env["set_user"](html_api_env["other"])
    assert (
        await client.get(f"/api/v1/agent-tasks/{task_id}/report", params={"format": "html"})
    ).status_code == 403
    html_api_env["set_user"](html_api_env["owner"])
    assert (
        await client.get("/api/v1/agent-tasks/nonexistent/report", params={"format": "html"})
    ).status_code == 404


async def test_scan_task_html_report_endpoint_and_rbac(html_api_env):
    client = html_api_env["client"]
    task_id = html_api_env["scan_task_id"]

    resp = await client.get(f"/api/v1/tasks/{task_id}/report/html")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/html")
    assert (
        resp.headers["content-disposition"]
        == 'attachment; filename="shadowlens-report-scantask.html"'
    )
    assert resp.headers["content-security-policy"] == HTML_REPORT_CSP
    assert resp.headers["x-content-type-options"] == "nosniff"
    body = resp.text
    assert "CWE-89" in body
    assert "A03:2021" in body
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert "sk-scan-secret-999" not in body
    assert "[REDACTED]" in body

    # RBAC isolation & 404
    html_api_env["set_user"](html_api_env["other"])
    denied = await client.get(f"/api/v1/tasks/{task_id}/report/html")
    assert denied.status_code == 403
    assert "content-disposition" not in denied.headers

    html_api_env["set_user"](html_api_env["owner"])
    missing = await client.get("/api/v1/tasks/nonexistent/report/html")
    assert missing.status_code == 404
