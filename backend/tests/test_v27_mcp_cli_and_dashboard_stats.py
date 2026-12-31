"""Tests for v27 Dashboard task stats, MCP v2 tools, and CLI subcommands."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import Response
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

# isort: split
from app.api.v1.api import api_router
from app.api.v1.endpoints.tasks import get_task_stats
from app.cli import shadowlens_cli
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.mcp.protocol import UNTRUSTED_DATA_NOTICE
from app.models import (
    AgentFinding,
    AgentTask,
    AuditIssue,
    AuditTask,
    Project,
    ProjectMember,
    User,
)
from app.models.agent_task import CriticVerdict, FindingStatus
from app.services import zip_storage

NEW_V27_TOOLS = {
    "shadowlens_export_report",
    "shadowlens_instant_scan",
    "shadowlens_governance_overview",
    "shadowlens_get_verified_patches",
}

FORBIDDEN_TOOL_TERMS = (
    "shell",
    "exec",
    "bash",
    "docker",
    "socket",
    "read_file",
    "write_file",
    "env",
    "secret",
    "prompt",
    "rule_yaml",
    "cpg",
)


def _rpc(method: str, params: dict | None = None, req_id: int | str = 1) -> dict:
    body: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return body


@pytest.mark.asyncio
async def test_get_task_stats_combines_legacy_and_agent_findings_with_rbac():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                Base.metadata.create_all,
                tables=[
                    User.__table__,
                    Project.__table__,
                    ProjectMember.__table__,
                    AuditTask.__table__,
                    AuditIssue.__table__,
                    AgentTask.__table__,
                    AgentFinding.__table__,
                ],
            )
        async with async_sessionmaker(engine)() as db:
            owner = User(id="owner", email="owner@example.org", hashed_password="unused")
            viewer = User(id="viewer", email="viewer@example.org", hashed_password="unused")
            outsider = User(id="outsider", email="outsider@example.org", hashed_password="unused")
            db.add_all([owner, viewer, outsider])
            db.add_all(
                [
                    Project(id="p-mine", name="Mine", owner_id="owner"),
                    Project(id="p-other", name="Other", owner_id="outsider"),
                ]
            )
            await db.flush()
            db.add(ProjectMember(project_id="p-mine", user_id="viewer", role="viewer"))
            db.add_all(
                [
                    AuditTask(
                        id="legacy-mine",
                        project_id="p-mine",
                        created_by="owner",
                        task_type="repository",
                    ),
                    AuditTask(
                        id="legacy-other",
                        project_id="p-other",
                        created_by="outsider",
                        task_type="repository",
                    ),
                    AgentTask(
                        id="agent-mine",
                        project_id="p-mine",
                        created_by="owner",
                        engine_version="v2",
                        status="completed",
                    ),
                    AgentTask(
                        id="agent-other",
                        project_id="p-other",
                        created_by="outsider",
                        engine_version="v2",
                        status="completed",
                    ),
                ]
            )
            await db.flush()

            # Legacy audit issues
            db.add_all(
                [
                    AuditIssue(
                        task_id="legacy-mine",
                        file_path="a.py",
                        issue_type="security",
                        severity="high",
                    ),
                    AuditIssue(
                        task_id="legacy-mine",
                        file_path="b.py",
                        issue_type="bug",
                        severity="medium",
                    ),
                    AuditIssue(
                        task_id="legacy-other",
                        file_path="c.py",
                        issue_type="style",
                        severity="low",
                    ),
                ]
            )

            # Agent findings covering every bucket + excluded statuses/verdicts
            db.add_all(
                [
                    AgentFinding(
                        id="af-sec",
                        task_id="agent-mine",
                        vulnerability_type="sql_injection",
                        severity="critical",
                        title="SQLi",
                        status=FindingStatus.NEW,
                    ),
                    AgentFinding(
                        id="af-sec-null",
                        task_id="agent-mine",
                        vulnerability_type="xss",
                        severity="high",
                        title="XSS",
                        status=None,
                        critic_verdict=None,
                    ),
                    AgentFinding(
                        id="af-perf-meta",
                        task_id="agent-mine",
                        vulnerability_type="custom_slow",
                        severity="medium",
                        title="Slow endpoint",
                        finding_metadata={"issue_domain": "performance"},
                        status=FindingStatus.NEW,
                    ),
                    AgentFinding(
                        id="af-perf-type",
                        task_id="agent-mine",
                        vulnerability_type="n_plus_one",
                        severity="medium",
                        title="N+1 query",
                        finding_metadata={"issue_domain": "security"},
                        status=FindingStatus.NEW,
                    ),
                    AgentFinding(
                        id="af-maint",
                        task_id="agent-mine",
                        vulnerability_type="cyclomatic_complexity",
                        severity="low",
                        title="Too complex",
                        finding_metadata={"issue_domain": "quality"},
                        status=FindingStatus.NEW,
                    ),
                    AgentFinding(
                        id="af-bug-leak",
                        task_id="agent-mine",
                        vulnerability_type="resource_leak",
                        severity="medium",
                        title="Unclosed file handle",
                        finding_metadata={"issue_domain": "quality"},
                        status=FindingStatus.NEW,
                    ),
                    AgentFinding(
                        id="af-bug-null",
                        task_id="agent-mine",
                        vulnerability_type="null_dereference",
                        severity="medium",
                        title="Possible null crash",
                        finding_metadata={"issue_domain": "quality"},
                        status=FindingStatus.NEW,
                    ),
                    AgentFinding(
                        id="af-style-dead",
                        task_id="agent-mine",
                        vulnerability_type="dead_code",
                        severity="info",
                        title="Unused helper",
                        finding_metadata={"issue_domain": "quality"},
                        status=FindingStatus.NEW,
                    ),
                    # Excluded rows
                    AgentFinding(
                        id="af-rejected-verdict",
                        task_id="agent-mine",
                        vulnerability_type="sql_injection",
                        severity="high",
                        title="FP verdict",
                        critic_verdict=CriticVerdict.REJECTED_FP,
                        status=FindingStatus.NEW,
                    ),
                    AgentFinding(
                        id="af-fp-status",
                        task_id="agent-mine",
                        vulnerability_type="ssrf",
                        severity="high",
                        title="FP status",
                        status=FindingStatus.FALSE_POSITIVE,
                    ),
                    AgentFinding(
                        id="af-rejected-status",
                        task_id="agent-mine",
                        vulnerability_type="command_injection",
                        severity="high",
                        title="Rejected status",
                        status="rejected_fp",
                    ),
                    # Outsider project finding
                    AgentFinding(
                        id="af-other-perf",
                        task_id="agent-other",
                        vulnerability_type="blocking_in_async",
                        severity="high",
                        title="Blocking I/O",
                        finding_metadata={"issue_domain": "performance"},
                        status=FindingStatus.NEW,
                    ),
                ]
            )
            await db.flush()

            expected_mine = {
                "security": 3,  # 1 legacy + 2 active agent
                "bug": 3,  # 1 legacy + 2 quality bug/leak/null
                "performance": 2,  # 1 meta + 1 classify_finding_domain
                "maintainability": 1,
                "style": 1,
            }
            assert (await get_task_stats(db, owner)).issues_by_type == expected_mine
            assert (await get_task_stats(db, viewer)).issues_by_type == expected_mine
            assert (await get_task_stats(db, outsider)).issues_by_type == {
                "style": 1,
                "performance": 1,
            }
    finally:
        await engine.dispose()


@pytest.fixture
async def v27_mcp_env(tmp_path, monkeypatch, mock_settings):
    monkeypatch.setattr("app.api.deps.settings", mock_settings)
    monkeypatch.setattr(zip_storage.settings, "ZIP_STORAGE_PATH", str(tmp_path / "zip"))
    monkeypatch.setattr(
        "app.services.suppression_store.get_active_suppression_map",
        lambda project_id: {"fp-suppressed": {"status": "accepted_risk"}}
        if project_id == "proj-alpha"
        else {},
    )

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    now = datetime.now(UTC)
    sample_diff_secret = (
        "--- a/app/db.py\n"
        "+++ b/app/db.py\n"
        "@@ -1,2 +1,2 @@\n"
        '-API_KEY = "sk-proj-leaked9999999999999999"\n'
        '+API_KEY = os.environ["API_KEY"]\n'
    )
    applied_diff_fallback = (
        "--- a/app/service.py\n"
        "+++ b/app/service.py\n"
        "@@ -10,1 +10,1 @@\n"
        "-eval(user_input)\n"
        "+ast.literal_eval(user_input)\n"
    )

    async with sessions() as db:
        for uid, role in (("owner", "member"), ("viewer", "member"), ("outsider", "member")):
            db.add(
                User(
                    id=uid,
                    email=f"{uid}@example.org",
                    full_name=uid.title(),
                    hashed_password="unused",
                    role=role,
                    is_superuser=False,
                    is_active=True,
                )
            )
        db.add_all(
            [
                Project(
                    id="proj-alpha",
                    name="Alpha Governance",
                    source_type="zip",
                    owner_id="owner",
                    is_active=True,
                ),
                Project(
                    id="proj-private",
                    name="SecretOutsiderRepo",
                    source_type="zip",
                    owner_id="outsider",
                    is_active=True,
                ),
            ]
        )
        await db.flush()
        db.add(ProjectMember(project_id="proj-alpha", user_id="viewer", role="viewer"))

        db.add_all(
            [
                AgentTask(
                    id="task-alpha",
                    project_id="proj-alpha",
                    name="Alpha v2 Audit",
                    engine_version="v2",
                    audit_profile="standard",
                    audit_plan={"audit_domain": "all"},
                    status="completed",
                    created_by="owner",
                    created_at=now - timedelta(minutes=5),
                    repo_stats={
                        "reachable_sca": {
                            "summary": {
                                "total_dependencies": 12,
                                "total_vulnerabilities": 3,
                                "reachable_confirmed": 1,
                                "imported_only": 1,
                                "unreachable_dependency": 1,
                            }
                        },
                        "patch_verification": {
                            "af-patch-id": {
                                "finding_id": "af-patch-id",
                                "patch_status": "patch_verified",
                                "before_exploit_succeeded": True,
                                "after_exploit_blocked": True,
                                "tests_passed": True,
                                "summary_excerpt": "Verified OK token=ghp_supersecret1234567890",
                            },
                            "CAND-2": {
                                "finding_id": "CAND-2",
                                "patch_status": "patch_tests_failed",
                                "tests_passed": False,
                                "applied_diff": applied_diff_fallback,
                                "summary_excerpt": "Test suite failed",
                            },
                        },
                    },
                ),
                AgentTask(
                    id="task-private",
                    project_id="proj-private",
                    name="Private Audit",
                    engine_version="v2",
                    status="completed",
                    created_by="outsider",
                    created_at=now,
                ),
            ]
        )
        await db.flush()
        db.add_all(
            [
                AgentFinding(
                    id="af-patch-id",
                    task_id="task-alpha",
                    vulnerability_type="hardcoded_secret",
                    severity="critical",
                    title="Leaked key sk-proj-leaked9999999999999999",
                    file_path="app/db.py",
                    line_start=1,
                    line_end=2,
                    fix_code=sample_diff_secret,
                    status=FindingStatus.CONFIRMED,
                    finding_metadata={"issue_domain": "security"},
                ),
                AgentFinding(
                    id="af-patch-cand",
                    task_id="task-alpha",
                    vulnerability_type="code_eval",
                    severity="high",
                    title="Unsafe eval",
                    file_path="app/service.py",
                    line_start=10,
                    line_end=10,
                    fix_code="",
                    status=FindingStatus.NEW,
                    finding_metadata={"candidate_id": "CAND-2", "issue_domain": "security"},
                ),
                AgentFinding(
                    id="af-patch-meta",
                    task_id="task-alpha",
                    vulnerability_type="n_plus_one",
                    severity="medium",
                    title="Loop DB query",
                    file_path="app/queries.py",
                    line_start=20,
                    line_end=22,
                    fix_code="--- a/app/queries.py\n+++ b/app/queries.py\n@@ -20,1 +20,1 @@\n-old\n+new\n",
                    status=FindingStatus.NEW,
                    finding_metadata={
                        "issue_domain": "performance",
                        "patch_verification": {"patch_status": "patch_skipped"},
                    },
                ),
                AgentFinding(
                    id="af-patch-rejected",
                    task_id="task-alpha",
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="Rejected finding",
                    file_path="app/ignored.py",
                    fix_code="--- a/app/ignored.py\n+++ b/app/ignored.py\n@@ -1,1 +1,1 @@\n-a\n+b\n",
                    critic_verdict=CriticVerdict.REJECTED_FP,
                    status=FindingStatus.NEW,
                ),
                AgentFinding(
                    id="af-private",
                    task_id="task-private",
                    vulnerability_type="sql_injection",
                    severity="critical",
                    title="SecretOutsiderFinding",
                    file_path="priv.py",
                    status=FindingStatus.NEW,
                ),
            ]
        )
        await db.commit()

    async def test_db():
        async with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")
    app.dependency_overrides[get_db] = test_db
    tokens = {uid: create_access_token(uid) for uid in ("owner", "viewer", "outsider")}
    try:
        yield app, tokens
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_mcp_v27_tools_registered_and_read_only(v27_mcp_env):
    app, tokens = v27_mcp_env
    hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        res = (await client.post("/api/v1/mcp", json=_rpc("tools/list"), headers=hdr)).json()
        tools = res["result"]["tools"]
        assert len(tools) == 20
        by_name = {item["name"]: item for item in tools}
        assert NEW_V27_TOOLS <= set(by_name)
        for name, spec in by_name.items():
            for forbidden in FORBIDDEN_TOOL_TERMS:
                assert forbidden not in name.lower(), f"Forbidden term {forbidden!r} in {name!r}"
            if name in NEW_V27_TOOLS:
                assert spec["annotations"] == {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "openWorldHint": False,
                }


@pytest.mark.asyncio
async def test_mcp_export_report_text_binary_validation_and_rbac(v27_mcp_env):
    app, tokens = v27_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    outsider_hdr = {"Authorization": f"Bearer {tokens['outsider']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        # Text formats
        for fmt in ("markdown", "json", "html", "slides", "csv"):
            res = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {
                                "task_id": "task-alpha",
                                "format": fmt,
                                "locale": "en-US",
                            },
                        },
                    ),
                    headers=viewer_hdr,
                )
            ).json()["result"]["structuredContent"]
            assert res["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
            assert res["format"] == fmt
            assert res["locale"] == "en-US"
            assert res["is_binary"] is False
            assert res["size_bytes"] > 0
            assert len(res["sha256"]) == 64
            assert res["content"]
            assert "sk-proj-leaked9999999999999999" not in json.dumps(res)

        # Binary bundle: default preview mode (no huge base64 blob)
        with patch(
            "app.services.report_generator.ReportGenerator.generate_agent_report",
            return_value=b"%PDF-1.7 fake pdf bytes",
        ):
            bundle_meta = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {"task_id": "task-alpha", "format": "bundle"},
                        },
                    ),
                    headers=viewer_hdr,
                )
            ).json()["result"]["structuredContent"]
            assert bundle_meta["is_binary"] is True
            assert bundle_meta["truncated"] is True
            assert "content_base64" not in bundle_meta
            assert bundle_meta["base64_preview"]
            assert bundle_meta["size_bytes"] > 0

            # Explicit include_base64=True returns valid zip archive bytes
            bundle_full = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {
                                "task_id": "task-alpha",
                                "format": "bundle",
                                "include_base64": True,
                            },
                        },
                    ),
                    headers=viewer_hdr,
                )
            ).json()["result"]["structuredContent"]
            assert bundle_full["truncated"] is False
            zip_bytes = base64.b64decode(bundle_full["content_base64"])
            assert hashlib.sha256(zip_bytes).hexdigest() == bundle_full["sha256"]
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                assert zf.namelist()

            # PDF binary format metadata
            pdf_meta = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {"task_id": "task-alpha", "format": "pdf"},
                        },
                    ),
                    headers=viewer_hdr,
                )
            ).json()["result"]["structuredContent"]
            assert pdf_meta["is_binary"] is True
            assert pdf_meta["truncated"] is True
            assert base64.b64decode(pdf_meta["base64_preview"]).startswith(b"%PDF-1.7")

        # Validation + RBAC + 404
        for bad_args, expected_code in (
            ({"task_id": "task-alpha", "format": "xml"}, -32602),
            ({"task_id": "task-alpha", "format": "markdown", "locale": "fr-FR"}, -32602),
            ({"task_id": "no-such-task", "format": "markdown"}, -32004),
        ):
            err = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {"name": "shadowlens_export_report", "arguments": bad_args},
                    ),
                    headers=viewer_hdr,
                )
            ).json()
            assert err["error"]["code"] == expected_code

        denied = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_export_report",
                        "arguments": {"task_id": "task-alpha", "format": "json"},
                    },
                ),
                headers=outsider_hdr,
            )
        ).json()
        assert denied["error"]["code"] == -32001


@pytest.mark.asyncio
async def test_mcp_instant_scan_deterministic_no_llm(v27_mcp_env):
    app, tokens = v27_mcp_env
    hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    sample_code = (
        "import pickle\n"
        "def run_all(users, db, payload):\n"
        "    pickle.loads(payload)\n"
        "    out = ''\n"
        "    for u in users:\n"
        "        db.execute(f'SELECT * FROM t WHERE id={u}')\n"
        "        out += str(u)\n"
        "    try:\n"
        "        return out\n"
        "    except Exception:\n"
        "        pass\n"
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        with patch("app.services.llm.factory.LLMFactory.create_adapter") as mock_llm:
            res = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_instant_scan",
                            "arguments": {
                                "code": sample_code,
                                "language": "python",
                                "audit_domain": "all",
                            },
                        },
                    ),
                    headers=hdr,
                )
            ).json()["result"]["structuredContent"]
            mock_llm.assert_not_called()

        assert res["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert res["llm_used"] is False
        assert res["total_findings"] >= 1
        assert "security" in res["findings_by_domain"]
        assert "performance" in res["findings_by_domain"] or "quality" in res["findings_by_domain"]
        for finding in res["findings"]:
            assert "/" not in finding["file_path"]
            assert "\\" not in finding["file_path"]

        bad = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_instant_scan",
                        "arguments": {
                            "code": "x = 1",
                            "language": "python",
                            "audit_domain": "invalid",
                        },
                    },
                ),
                headers=hdr,
            )
        ).json()
        assert bad["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_mcp_governance_overview_rbac_and_redaction(v27_mcp_env):
    app, tokens = v27_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    outsider_hdr = {"Authorization": f"Bearer {tokens['outsider']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        viewer_gov = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {"name": "shadowlens_governance_overview", "arguments": {}},
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert viewer_gov["total_projects"] == 1
        assert viewer_gov["active_findings"] == 3
        assert viewer_gov["suppressed_findings"] == 0
        assert viewer_gov["by_domain"] == {"security": 2, "quality": 0, "performance": 1}
        assert viewer_gov["reachable_sca_summary"]["projects_with_sca"] == 1
        assert viewer_gov["reachable_sca_summary"]["reachable_confirmed"] == 1
        assert "SecretOutsiderRepo" not in json.dumps(viewer_gov)
        assert "sk-proj-leaked9999999999999999" not in json.dumps(viewer_gov)

        outsider_gov = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {"name": "shadowlens_governance_overview", "arguments": {}},
                ),
                headers=outsider_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert outsider_gov["total_projects"] == 1
        assert outsider_gov["active_findings"] == 1
        assert "Alpha Governance" not in json.dumps(outsider_gov)


@pytest.mark.asyncio
async def test_mcp_get_verified_patches_redaction_and_rbac(v27_mcp_env):
    app, tokens = v27_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    outsider_hdr = {"Authorization": f"Bearer {tokens['outsider']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        res = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_get_verified_patches",
                        "arguments": {"task_id": "task-alpha"},
                    },
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert res["total_patches"] == 3
        assert res["verified_count"] == 1
        assert res["patch_verification_summary"] == {
            "patch_verified": 1,
            "patch_tests_failed": 1,
            "patch_skipped": 1,
        }
        by_id = {p["finding_id"]: p for p in res["patches"]}
        assert "af-patch-rejected" not in by_id
        assert by_id["af-patch-id"]["patch_status"] == "patch_verified"
        assert by_id["af-patch-cand"]["patch_status"] == "patch_tests_failed"
        assert "ast.literal_eval" in by_id["af-patch-cand"]["fix_diff"]
        assert by_id["af-patch-meta"]["patch_status"] == "patch_skipped"

        raw = json.dumps(res)
        assert "sk-proj-leaked9999999999999999" not in raw
        assert "ghp_supersecret1234567890" not in raw

        denied = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_get_verified_patches",
                        "arguments": {"task_id": "task-alpha"},
                    },
                ),
                headers=outsider_hdr,
            )
        ).json()
        assert denied["error"]["code"] == -32001


# ============ CLI Tests ============


def test_cli_v27_help(capsys):
    for cmd in ("export", "instant", "governance", "patches"):
        with pytest.raises(SystemExit) as exc:
            shadowlens_cli.main([cmd, "--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert f"shadowlens {cmd}" in out


def test_cli_export_binary_text_and_safe_output(tmp_path, capsys):
    raw_token = "sl_export_secret_token_998877"
    pdf_bytes = b"%PDF-1.7\x00\xff\xfe\xfd\x80binary-content"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/agent-tasks/task-1/export"
        assert request.headers.get("Authorization") == f"Bearer {raw_token}"
        fmt = request.url.params.get("format")
        assert request.url.params.get("locale") == "en-US"
        if fmt == "pdf":
            return httpx.Response(200, content=pdf_bytes, headers={"content-type": "application/pdf"})
        return httpx.Response(
            200,
            content=f"# Report\nToken={raw_token}\n".encode(),
            headers={"content-type": "text/markdown; charset=utf-8"},
        )

    transport = httpx.MockTransport(handler)
    pdf_out = tmp_path / "out.pdf"
    assert (
        shadowlens_cli.main(
            [
                "export",
                "--task-id",
                "task-1",
                "--format",
                "pdf",
                "--locale",
                "en-US",
                "-o",
                str(pdf_out),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 0
    )
    assert pdf_out.read_bytes() == pdf_bytes
    _ = capsys.readouterr()

    # Binary without -o fails cleanly without dumping raw bytes
    assert (
        shadowlens_cli.main(
            [
                "export",
                "--task-id",
                "task-1",
                "--format",
                "pdf",
                "--locale",
                "en-US",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 1
    )
    assert "requires -o/--output" in capsys.readouterr().err

    # Markdown stdout scrubs CLI token
    assert (
        shadowlens_cli.main(
            [
                "export",
                "--task-id",
                "task-1",
                "--format",
                "markdown",
                "--locale",
                "en-US",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 0
    )
    stdout = capsys.readouterr().out
    assert "# Report" in stdout
    assert raw_token not in stdout

    # Symlink output path refused without touching real target
    real_file = tmp_path / "victim.txt"
    real_file.write_text("keep-me", encoding="utf-8")
    link_path = tmp_path / "link.pdf"
    link_path.symlink_to(real_file)
    assert (
        shadowlens_cli.main(
            [
                "export",
                "--task-id",
                "task-1",
                "--format",
                "pdf",
                "--locale",
                "en-US",
                "-o",
                str(link_path),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=transport,
        )
        == 1
    )
    assert real_file.read_text(encoding="utf-8") == "keep-me"
    _ = capsys.readouterr()


def test_cli_instant_local_and_remote(tmp_path, capsys):
    src = tmp_path / "sample.py"
    src.write_text(
        "import pickle\n"
        "def load(payload):\n"
        "    return pickle.loads(payload)\n",
        encoding="utf-8",
    )

    assert (
        shadowlens_cli.main(["instant", "--file", str(src), "--domain", "all", "--local", "--json"])
        == 0
    )
    local_data = json.loads(capsys.readouterr().out)
    assert local_data["language"] == "python"
    assert local_data["llm_used"] is False
    assert local_data["total_findings"] >= 1

    raw_token = "sl_inst_token_111"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/api/v1/scan/instant"
        body = json.loads(request.content.decode("utf-8"))
        assert body["language"] == "python"
        assert body["audit_domain"] == "security"
        return httpx.Response(
            200,
            json={
                "deterministic_findings": [{"severity": "high", "issue_domain": "security", "line_start": 3, "title": "Command Injection"}],
                "issues": [],
            },
        )

    assert (
        shadowlens_cli.main(
            [
                "instant",
                "--file",
                str(src),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(handler),
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "Command Injection" in out
    assert raw_token not in out

    assert shadowlens_cli.main(["instant", "--file", str(tmp_path / "missing.py"), "--local"]) == 1
    _ = capsys.readouterr()


def test_cli_governance_and_patches(tmp_path, capsys):
    raw_token = "sl_gov_secret_222"

    def gov_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/projects/overview/governance"
        assert request.headers.get("Authorization") == f"Bearer {raw_token}"
        return httpx.Response(
            200,
            json={
                "total_projects": 2,
                "active_findings": 5,
                "suppressed_findings": 1,
                "suppression_reduction_pct": 16.7,
                "by_domain": {"security": 3, "quality": 1, "performance": 1},
                "by_severity": {"critical": 1, "high": 2, "medium": 2, "low": 0, "info": 0},
                "reachable_sca_summary": {
                    "projects_with_sca": 1,
                    "reachable_confirmed": 1,
                    "imported_only": 0,
                    "unreachable_dependency": 2,
                },
                "top_priority_findings": [
                    {
                        "severity": "critical",
                        "project_name": "Alpha",
                        "title": "SQLi",
                        "file_path": "app.py",
                        "line_start": 10,
                    }
                ],
            },
        )

    assert (
        shadowlens_cli.main(
            [
                "governance",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(gov_handler),
        )
        == 0
    )
    gov_out = capsys.readouterr().out
    assert "projects=2" in gov_out
    assert "active=5" in gov_out
    assert "SQLi" in gov_out

    assert (
        shadowlens_cli.main(
            [
                "governance",
                "--json",
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(gov_handler),
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["suppression_reduction_pct"] == 16.7

    def patch_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/agent-tasks/task-9":
            return httpx.Response(
                200,
                json={
                    "id": "task-9",
                    "repo_stats": {
                        "patch_verification": {
                            "f1": {"patch_status": "patch_verified"},
                            "CAND-X": {
                                "patch_status": "patch_tests_failed",
                                "applied_diff": "--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-x\n+y\n",
                            },
                        }
                    },
                },
            )
        if request.url.path == "/api/v1/agent-tasks/task-9/findings":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "f1",
                        "title": "Secret leak",
                        "severity": "critical",
                        "file_path": "a.py",
                        "line_start": 1,
                        "status": "confirmed",
                        "fix_code": '--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-k="ghp_supersecret1234567890"\n+k=env\n',
                    },
                    {
                        "id": "f2",
                        "candidate_id": "CAND-X",
                        "title": "Fallback diff",
                        "severity": "high",
                        "file_path": "b.py",
                        "line_start": 1,
                        "status": "new",
                        "fix_code": "",
                    },
                    {
                        "id": "f3",
                        "title": "Rejected",
                        "severity": "high",
                        "file_path": "c.py",
                        "status": "rejected_fp",
                        "fix_code": "--- a/c.py\n+++ b/c.py\n@@ -1 +1 @@\n-1\n+2\n",
                    },
                ],
            )
        return httpx.Response(404, json={"detail": "Not found"})

    patch_out = tmp_path / "fixes.patch"
    assert (
        shadowlens_cli.main(
            [
                "patches",
                "--task-id",
                "task-9",
                "--json",
                "-o",
                str(patch_out),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(patch_handler),
        )
        == 0
    )
    cli_res = json.loads(capsys.readouterr().out)
    assert cli_res["total_patches"] == 2
    assert cli_res["verified_count"] == 1
    assert "ghp_supersecret1234567890" not in patch_out.read_text(encoding="utf-8")
    assert "ghp_supersecret1234567890" not in json.dumps(cli_res)

    diff_out = tmp_path / "fixes.diff"
    assert (
        shadowlens_cli.main(
            [
                "patches",
                "--task-id",
                "task-9",
                "-o",
                str(diff_out),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                raw_token,
            ],
            transport=httpx.MockTransport(patch_handler),
        )
        == 0
    )
    diff_text = diff_out.read_text(encoding="utf-8")
    assert "finding=f1 status=patch_verified" in diff_text
    assert "finding=f2 status=patch_tests_failed" in diff_text
    assert "f3" not in diff_text
    _ = capsys.readouterr()


@pytest.mark.asyncio
async def test_mcp_export_report_truncates_large_text_and_json_payloads(v27_mcp_env):
    app, tokens = v27_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}

    tail_marker = "END_TAIL_MARKER_DO_NOT_INLINE"
    large_md = ("测" * 200_000) + tail_marker
    large_html = "<html><body>" + ("<p>item</p>" * 60_000) + tail_marker + "</body></html>"
    large_json = {"summary": "oversized", "findings": ["x" * 1024 for _ in range(600)], "tail": tail_marker}
    large_json_bytes = json.dumps(large_json, ensure_ascii=False, default=str).encode("utf-8")

    async def fake_generate_report(*, format: str, **_kwargs):
        if format == "markdown":
            return Response(
                content=large_md.encode("utf-8"),
                media_type="text/markdown; charset=utf-8",
                headers={"content-disposition": 'attachment; filename="big.md"'},
            )
        if format == "html":
            return Response(
                content=large_html.encode("utf-8"),
                media_type="text/html; charset=utf-8",
                headers={"content-disposition": 'attachment; filename="big.html"'},
            )
        if format == "json":
            return large_json
        if format == "csv":
            return Response(
                content=f"col\n{'a' * 400}{tail_marker}\n".encode(),
                media_type="text/csv; charset=utf-8",
                headers={"content-disposition": 'attachment; filename="small.csv"'},
            )
        return Response(content=b"%PDF-1.7 tiny", media_type="application/pdf")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        with patch(
            "app.api.v1.endpoints.agent_tasks.generate_audit_report",
            side_effect=fake_generate_report,
        ):
            for fmt, raw_bytes in (
                ("markdown", large_md.encode("utf-8")),
                ("html", large_html.encode("utf-8")),
                ("json", large_json_bytes),
            ):
                resp = await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {"task_id": "task-alpha", "format": fmt},
                        },
                    ),
                    headers=viewer_hdr,
                )
                envelope_text = resp.text
                res = resp.json()["result"]["structuredContent"]
                assert res["truncated"] is True
                assert "content" not in res
                assert res["size_bytes"] == len(raw_bytes)
                assert res["sha256"] == hashlib.sha256(raw_bytes).hexdigest()
                assert (
                    res["download_path"]
                    == f"/api/v1/agent-tasks/task-alpha/export?format={fmt}&locale=zh-CN"
                )
                assert len(res["content_preview"]) <= 2000
                assert "\ufffd" not in res["content_preview"]
                assert tail_marker not in envelope_text
                assert len(envelope_text) < 20_000

            # Explicit include_content=False omits full content even below the cap
            csv_meta = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {
                                "task_id": "task-alpha",
                                "format": "csv",
                                "include_content": False,
                            },
                        },
                    ),
                    headers=viewer_hdr,
                )
            ).json()["result"]["structuredContent"]
            assert csv_meta["truncated"] is True
            assert "content" not in csv_meta
            assert csv_meta["content_preview"].startswith("col\n")

            # Custom max_bytes bounds inline response and preview without leaking tail
            csv_capped = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {
                                "task_id": "task-alpha",
                                "format": "csv",
                                "max_bytes": 100,
                            },
                        },
                    ),
                    headers=viewer_hdr,
                )
            )
            csv_capped_res = csv_capped.json()["result"]["structuredContent"]
            assert csv_capped_res["truncated"] is True
            assert "content" not in csv_capped_res
            assert len(csv_capped_res["content_preview"]) <= 100
            assert tail_marker not in csv_capped.text

            # include_content=False also overrides include_base64=True for binary formats
            pdf_no_content = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {
                                "task_id": "task-alpha",
                                "format": "pdf",
                                "include_base64": True,
                                "include_content": False,
                            },
                        },
                    ),
                    headers=viewer_hdr,
                )
            ).json()["result"]["structuredContent"]
            assert pdf_no_content["truncated"] is True
            assert "content_base64" not in pdf_no_content
            assert pdf_no_content["base64_preview"]

            # max_bytes > 2 MiB is rejected with INVALID_PARAMS
            too_big = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_export_report",
                            "arguments": {
                                "task_id": "task-alpha",
                                "format": "markdown",
                                "max_bytes": 2 * 1024 * 1024 + 1,
                            },
                        },
                    ),
                    headers=viewer_hdr,
                )
            ).json()
            assert too_big["error"]["code"] == -32602


def test_cli_sarif_out_and_summary_md_refuse_symlinks(tmp_path, capsys):
    victim = tmp_path / "victim.txt"
    victim.write_text("do-not-overwrite", encoding="utf-8")

    # 1. audit --sarif-out
    sarif_link = tmp_path / "audit.sarif"
    sarif_link.symlink_to(victim)

    def audit_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/agent-tasks/task-s1":
            return httpx.Response(200, json={"id": "task-s1", "status": "completed"})
        if request.url.path == "/api/v1/agent-tasks/task-s1/export/sarif":
            return httpx.Response(200, json={"version": "2.1.0", "runs": []})
        return httpx.Response(404, json={"detail": "Not found"})

    assert (
        shadowlens_cli.main(
            [
                "audit",
                "--task-id",
                "task-s1",
                "--sarif-out",
                str(sarif_link),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                "tok-123",
            ],
            transport=httpx.MockTransport(audit_handler),
        )
        == 1
    )
    assert "symlink" in capsys.readouterr().err.lower()
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"

    # 2. diff --summary-md
    diff_link = tmp_path / "diff.md"
    diff_link.symlink_to(victim)

    def diff_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/agent-tasks/task-d1/diff"
        return httpx.Response(200, json={"new_findings": [], "summary": {"new_count": 0}})

    assert (
        shadowlens_cli.main(
            [
                "diff",
                "--task-id",
                "task-d1",
                "--summary-md",
                str(diff_link),
                "--base-url",
                "https://shadowlens.example.com",
                "--token",
                "tok-123",
            ],
            transport=httpx.MockTransport(diff_handler),
        )
        == 1
    )
    assert "symlink" in capsys.readouterr().err.lower()
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"

    # 3. sarif --summary-md
    sarif_input = tmp_path / "input.sarif"
    sarif_input.write_text(json.dumps({"version": "2.1.0", "runs": [{"results": []}]}), encoding="utf-8")
    sarif_md_link = tmp_path / "sarif.md"
    sarif_md_link.symlink_to(victim)
    assert (
        shadowlens_cli.main(
            [
                "sarif",
                str(sarif_input),
                "--fail-on",
                "critical,high",
                "--summary-md",
                str(sarif_md_link),
            ]
        )
        == 1
    )
    assert "symlink" in capsys.readouterr().err.lower()
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"
