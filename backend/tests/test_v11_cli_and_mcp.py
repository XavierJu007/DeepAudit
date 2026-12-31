"""Comprehensive tests for Wave 11D MCP tools, developer CLI, and PR Audit Bot workflow."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi import FastAPI
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.cli import shadowlens_cli
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.mcp.protocol import UNTRUSTED_DATA_NOTICE
from app.models import AgentFinding, AgentTask, Project, ProjectMember, User
from app.services import zip_storage

REPO_ROOT = Path(__file__).resolve().parents[2]
CLI_WRAPPER = REPO_ROOT / "scripts" / "shadowlens_cli.py"
PR_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "shadowlens-pr-audit.example.yml"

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

NEW_MCP_TOOLS = {
    "shadowlens_project_map",
    "shadowlens_trace_call_chain",
    "shadowlens_reachable_sca",
    "shadowlens_variant_sweep",
}


def _rpc(method: str, params: dict | None = None, req_id: int | str = 1) -> dict:
    body: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return body


def _build_zip_from_files(root: Path, files: dict[str, str], zip_path: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(root.rglob("*")):
            if file_path.is_file():
                zf.write(file_path, arcname=file_path.relative_to(root).as_posix())


def _assert_clean_payload(raw_text: str, *extra_forbidden: str) -> None:
    for marker in (
        "/Users/",
        "Users/alice",
        "/home/",
        "/var/folders/",
        "/private/var/folders/",
        "C:\\Users\\",
        "sk-proj-leaked99999",
        "ghp_supersecret1234567890",
        "hunter2password",
        "TopSecretOutsiderProject",
        "private_vault",
        *extra_forbidden,
    ):
        if marker:
            assert marker not in raw_text, f"Unexpected leaked marker: {marker!r}"


@pytest.fixture
async def v11_mcp_env(tmp_path, monkeypatch, mock_settings):
    """Isolated FastAPI app + SQLite DB + multi-project ZIP archives for Wave 11D MCP tests."""
    monkeypatch.setattr(deps, "settings", mock_settings)
    monkeypatch.setattr(zip_storage.settings, "ZIP_STORAGE_PATH", str(tmp_path / "zip"))

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    alpha_files = {
        "requirements.txt": "pyyaml==5.3.1\npython-jose==3.3.0\nsqlalchemy==1.2.10\n",
        "app/__init__.py": "",
        "app/repo.py": (
            "def run_sql(cur, query_term):\n"
            "    return cur.execute(f'SELECT * FROM users WHERE name={query_term}')\n\n"
            "def run_audit_sql(cur, audit_term):\n"
            "    return cur.execute(f'SELECT * FROM audit WHERE term={audit_term}')\n"
        ),
        "app/service.py": (
            "from app.repo import run_sql\n\n"
            "def search_records(cur, query_term):\n"
            "    return run_sql(cur, query_term)\n"
        ),
        "app/routes.py": (
            "from fastapi import FastAPI\n"
            "import yaml\n"
            "import jose\n"
            "from app.service import search_records\n\n"
            "app = FastAPI()\n\n"
            "@app.get('/search')\n"
            "def search_endpoint(cur, q: str, cfg: str = ''):\n"
            "    yaml.load(cfg, Loader=yaml.Loader)\n"
            "    return search_records(cur, q)\n"
        ),
    }
    sibling_files = {
        "README.md": "# Sibling Billing\n",
        "billing/queries.py": (
            "def fetch_invoice(cur, inv_id):\n"
            "    return cur.execute(f'SELECT * FROM invoices WHERE id={inv_id}')\n"
        ),
    }
    private_files = {
        "README.md": "# Private\n",
        "secret/queries.py": (
            "def fetch_private(cur, secret_id):\n"
            "    return cur.execute(f'SELECT * FROM private_vault WHERE id={secret_id}')\n"
        ),
    }

    alpha_zip = tmp_path / "alpha.zip"
    sibling_zip = tmp_path / "sibling.zip"
    private_zip = tmp_path / "private.zip"
    _build_zip_from_files(tmp_path / "src_alpha", alpha_files, alpha_zip)
    _build_zip_from_files(tmp_path / "src_sibling", sibling_files, sibling_zip)
    _build_zip_from_files(tmp_path / "src_private", private_files, private_zip)

    now = datetime.now(UTC)
    async with sessions() as db:
        for uid, role in (
            ("owner", "member"),
            ("viewer", "member"),
            ("outsider", "member"),
            ("sysadmin", "admin"),
        ):
            db.add(
                User(
                    id=uid,
                    email=f"{uid}@example.org",
                    full_name=uid.title(),
                    hashed_password="unused",
                    role=role,
                    is_superuser=role == "admin",
                    is_active=True,
                )
            )

        db.add_all(
            [
                Project(
                    id="proj-alpha",
                    name="Alpha Service",
                    source_type="zip",
                    owner_id="owner",
                    is_active=True,
                ),
                Project(
                    id="proj-sibling",
                    name="Sibling Billing",
                    source_type="zip",
                    owner_id="owner",
                    is_active=True,
                ),
                Project(
                    id="proj-private",
                    name="TopSecretOutsiderProject",
                    source_type="zip",
                    owner_id="outsider",
                    is_active=True,
                ),
                Project(
                    id="proj-nozip",
                    name="NoZip Project",
                    source_type="zip",
                    owner_id="owner",
                    is_active=True,
                ),
                Project(
                    id="proj-repo",
                    name="Repo Project",
                    source_type="repository",
                    repository_url="https://github.com/example/repo.git",
                    owner_id="owner",
                    is_active=True,
                ),
            ]
        )
        await db.flush()

        for pid in ("proj-alpha", "proj-sibling", "proj-nozip", "proj-repo"):
            db.add(ProjectMember(project_id=pid, user_id="viewer", role="viewer"))

        db.add_all(
            [
                AgentTask(
                    id="at-v2-old",
                    project_id="proj-alpha",
                    name="Older v2 Run",
                    engine_version="v2",
                    status="completed",
                    created_by="owner",
                    created_at=now - timedelta(hours=2),
                    repo_stats={"project_map": {"source": "baseline", "system_overview": "Old"}},
                ),
                AgentTask(
                    id="at-v2-latest",
                    project_id="proj-alpha",
                    name="Latest v2 Run",
                    engine_version="v2",
                    status="completed",
                    created_by="owner",
                    created_at=now - timedelta(minutes=10),
                    repo_stats={
                        "project_map": {
                            "source": "architect",
                            "system_overview": (
                                "Alpha search API at /Users/alice/repo/app/routes.py "
                                "token=sk-proj-leaked99999"
                            ),
                            "modules": [{"name": "search", "files": ["app/routes.py"]}],
                        },
                        "entrypoint_reconciliation": {
                            "scanned_count": 2,
                            "added_from_code": 1,
                            "removed_non_entrypoints": 0,
                            "final_audit_count": 3,
                            "added_items": ["GET /search (app/routes.py)"],
                            "removed_items": [],
                        },
                        "high_risk_flows": [
                            "GET /search -> search_records -> run_sql (SQLi sink)",
                        ],
                        "recon_model": {
                            "baseline_project_map": {
                                "source": "baseline",
                                "system_overview": "Deterministic Phase 0 map",
                                "modules": [{"name": "app", "files": ["app/repo.py"]}],
                            },
                            "business_logic_anomalies": [
                                {
                                    "kind": "missing_ownership_check",
                                    "file_path": "app/routes.py",
                                    "line": 8,
                                    "detail": "Missing tenant guard on /search",
                                }
                            ],
                            "dependency_cves": [
                                {
                                    "id": "CVE-2020-14343",
                                    "ecosystem": "PyPI",
                                    "package": "pyyaml",
                                    "installed_version": "5.3.1",
                                    "fixed_version": "5.4",
                                    "severity": "critical",
                                    "cvss": 9.8,
                                    "cwe_ids": ["CWE-502"],
                                    "manifest_path": "requirements.txt",
                                    "summary": "Unsafe yaml.load with token=ghp_supersecret1234567890",
                                    "remediation": "Upgrade pyyaml>=5.4",
                                    "reachability": "reachable",
                                    "reachability_evidence": ["app/routes.py:10"],
                                    "reachability_reason": (
                                        "Called from /Users/alice/repo/app/routes.py:10"
                                    ),
                                },
                                {
                                    "id": "CVE-2024-33663",
                                    "ecosystem": "PyPI",
                                    "package": "python-jose",
                                    "installed_version": "3.3.0",
                                    "fixed_version": "3.4.0",
                                    "severity": "high",
                                    "cvss": 7.5,
                                    "cwe_ids": ["CWE-327"],
                                    "manifest_path": "requirements.txt",
                                    "summary": "Algorithm confusion",
                                    "remediation": "Upgrade python-jose>=3.4.0",
                                    "reachability": "imported_only",
                                    "reachability_evidence": ["app/routes.py:3"],
                                    "reachability_reason": "Imported in app/routes.py:3 only.",
                                },
                                {
                                    "id": "CVE-2019-7548",
                                    "ecosystem": "PyPI",
                                    "package": "sqlalchemy",
                                    "installed_version": "1.2.10",
                                    "fixed_version": "1.2.18",
                                    "severity": "medium",
                                    "cvss": 6.1,
                                    "cwe_ids": ["CWE-89"],
                                    "manifest_path": "requirements.txt",
                                    "summary": "Order by injection",
                                    "remediation": "Upgrade sqlalchemy>=1.2.18",
                                    "reachability": "unreachable",
                                    "reachability_evidence": [],
                                    "reachability_reason": "Declared in requirements.txt only.",
                                },
                            ],
                        },
                    },
                ),
                AgentTask(
                    id="at-v2-norecon",
                    project_id="proj-alpha",
                    name="No Recon v2 Run",
                    engine_version="v2",
                    status="completed",
                    created_by="owner",
                    created_at=now - timedelta(hours=3),
                    repo_stats={},
                ),
                AgentTask(
                    id="at-private",
                    project_id="proj-private",
                    name="Private Run",
                    engine_version="v2",
                    status="completed",
                    created_by="outsider",
                    created_at=now,
                    repo_stats={
                        "project_map": {
                            "source": "architect",
                            "system_overview": "TopSecretOutsiderProject private_vault",
                        }
                    },
                ),
            ]
        )
        await db.flush()

        db.add_all(
            [
                AgentFinding(
                    id="af-sqli",
                    task_id="at-v2-latest",
                    vulnerability_type="sql_injection",
                    severity="high",
                    title="SQL injection in run_sql",
                    file_path="app/repo.py",
                    line_start=2,
                    line_end=2,
                    code_snippet="return cur.execute(f'SELECT * FROM users WHERE name={query_term}')",
                    status="new",
                ),
                AgentFinding(
                    id="af-private",
                    task_id="at-private",
                    vulnerability_type="sql_injection",
                    severity="critical",
                    title="Private vault SQLi",
                    file_path="secret/queries.py",
                    line_start=2,
                    line_end=2,
                    code_snippet="return cur.execute(f'SELECT * FROM private_vault WHERE id={secret_id}')",
                    status="new",
                ),
            ]
        )
        await db.commit()

    await zip_storage.save_project_zip("proj-alpha", str(alpha_zip), "alpha.zip", "owner")
    await zip_storage.save_project_zip("proj-sibling", str(sibling_zip), "sibling.zip", "owner")
    await zip_storage.save_project_zip("proj-private", str(private_zip), "private.zip", "outsider")

    async def test_db():
        async with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")
    app.dependency_overrides[get_db] = test_db

    tokens = {uid: create_access_token(uid) for uid in ("owner", "viewer", "outsider", "sysadmin")}
    try:
        yield app, tokens, tmp_path
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_mcp_v11_tool_catalog_annotations_and_forbidden_terms(v11_mcp_env):
    app, tokens, _ = v11_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        res = (
            await client.post("/api/v1/mcp", json=_rpc("tools/list", req_id=1), headers=viewer_hdr)
        ).json()
        tools = res["result"]["tools"]
        assert len(tools) == 18
        by_name = {item["name"]: item for item in tools}
        assert NEW_MCP_TOOLS <= set(by_name)
        for name, spec in by_name.items():
            for forbidden in FORBIDDEN_TOOL_TERMS:
                assert forbidden not in name.lower(), f"Forbidden term {forbidden!r} in {name!r}"
            if name in NEW_MCP_TOOLS:
                assert spec["annotations"] == {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "openWorldHint": False,
                }


@pytest.mark.asyncio
async def test_mcp_shadowlens_project_map_rbac_and_redaction(v11_mcp_env):
    app, tokens, tmp_path = v11_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    outsider_hdr = {"Authorization": f"Bearer {tokens['outsider']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # Resolve latest v2 task by project_id
        by_proj = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {"name": "shadowlens_project_map", "arguments": {"project_id": "proj-alpha"}},
                    req_id=1,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert by_proj["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert by_proj["task_id"] == "at-v2-latest"
        assert by_proj["has_project_map"] is True
        assert by_proj["baseline_project_map"]["source"] == "baseline"
        assert by_proj["project_map"]["source"] == "architect"
        assert by_proj["entrypoint_reconciliation"]["final_audit_count"] == 3
        assert len(by_proj["high_risk_flows"]) == 1
        assert len(by_proj["business_logic_anomalies"]) == 1
        _assert_clean_payload(json.dumps(by_proj), str(tmp_path))

        # Resolve specific older task_id
        by_task = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {"name": "shadowlens_project_map", "arguments": {"task_id": "at-v2-old"}},
                    req_id=2,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert by_task["task_id"] == "at-v2-old"
        assert by_task["project_map"]["system_overview"] == "Old"

        # Project without v2 task returns clean empty map
        empty_map = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {"name": "shadowlens_project_map", "arguments": {"project_id": "proj-nozip"}},
                    req_id=3,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert empty_map["has_project_map"] is False
        assert empty_map["task_id"] is None

        # Outsider denied on project_id and task_id (zero leakage)
        for req_id, args in (
            (4, {"project_id": "proj-alpha"}),
            (5, {"task_id": "at-v2-latest"}),
        ):
            denied = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {"name": "shadowlens_project_map", "arguments": args},
                        req_id=req_id,
                    ),
                    headers=outsider_hdr,
                )
            ).json()
            assert denied["error"]["code"] == -32001
            _assert_clean_payload(json.dumps(denied), "Alpha Service")

        # Cross-project mismatch does not leak target project
        mismatch = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_project_map",
                        "arguments": {"project_id": "proj-alpha", "task_id": "at-private"},
                    },
                    req_id=6,
                ),
                headers=viewer_hdr,
            )
        ).json()
        assert mismatch["error"]["code"] == -32004
        _assert_clean_payload(json.dumps(mismatch), "proj-private")


@pytest.mark.asyncio
async def test_mcp_shadowlens_trace_call_chain_real_supergraph_filters_and_rbac(v11_mcp_env):
    app, tokens, tmp_path = v11_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    outsider_hdr = {"Authorization": f"Bearer {tokens['outsider']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # Full multi-hop trace: search_endpoint -> search_records -> run_sql
        traced = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_trace_call_chain",
                        "arguments": {
                            "project_id": "proj-alpha",
                            "entrypoint": "search_endpoint",
                            "sink": "sql",
                            "max_hops": 6,
                            "max_paths": 10,
                        },
                    },
                    req_id=1,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert traced["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert traced["source_available"] is True
        assert traced["graph_stats"]["symbols"] > 0
        assert traced["returned"] >= 1
        first_chain = traced["paths"][0]
        assert first_chain["hop_count"] >= 3
        hop_files = [hop["file_path"] for hop in first_chain["hops"]]
        assert "app/routes.py" in hop_files
        assert "app/service.py" in hop_files
        assert "app/repo.py" in hop_files
        for path in hop_files:
            assert not path.startswith("/")
            assert "\\" not in path
        _assert_clean_payload(json.dumps(traced), str(tmp_path))

        # Symbol filter also returns bounded symbol_trace
        sym_res = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_trace_call_chain",
                        "arguments": {
                            "project_id": "proj-alpha",
                            "symbol": "search_records",
                            "direction": "both",
                            "max_hops": 4,
                            "max_paths": 5,
                        },
                    },
                    req_id=2,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert sym_res["symbol_trace"]["found"] is True
        assert sym_res["symbol_trace"]["root"]["name"] == "search_records"
        assert sym_res["returned"] >= 1
        _assert_clean_payload(json.dumps(sym_res), str(tmp_path))

        # Path traversal in file_path rejected
        bad_path = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_trace_call_chain",
                        "arguments": {"project_id": "proj-alpha", "file_path": "../etc/passwd"},
                    },
                    req_id=3,
                ),
                headers=viewer_hdr,
            )
        ).json()
        assert bad_path["error"]["code"] == -32602

        # Missing ZIP and repository projects handled cleanly
        for req_id, pid in ((4, "proj-nozip"), (5, "proj-repo")):
            unavail = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {"name": "shadowlens_trace_call_chain", "arguments": {"project_id": pid}},
                        req_id=req_id,
                    ),
                    headers=viewer_hdr,
                )
            ).json()["result"]["structuredContent"]
            assert unavail["source_available"] is False
            assert unavail["paths"] == []
            _assert_clean_payload(json.dumps(unavail), str(tmp_path))

        # Outsider denied
        denied = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_trace_call_chain",
                        "arguments": {"project_id": "proj-alpha"},
                    },
                    req_id=6,
                ),
                headers=outsider_hdr,
            )
        ).json()
        assert denied["error"]["code"] == -32001


@pytest.mark.asyncio
async def test_mcp_shadowlens_reachable_sca_persisted_live_refresh_and_rbac(v11_mcp_env):
    app, tokens, tmp_path = v11_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    outsider_hdr = {"Authorization": f"Bearer {tokens['outsider']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # Persisted recon mode + redaction
        persisted = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_reachable_sca",
                        "arguments": {"project_id": "proj-alpha"},
                    },
                    req_id=1,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert persisted["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert persisted["source"] == "persisted_recon"
        assert persisted["summary"] == {
            "total": 3,
            "reachable": 1,
            "imported_only": 1,
            "unreachable": 1,
        }
        _assert_clean_payload(json.dumps(persisted), str(tmp_path))

        # Reachability filter
        only_reachable = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_reachable_sca",
                        "arguments": {
                            "project_id": "proj-alpha",
                            "reachability": "reachable",
                        },
                    },
                    req_id=2,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert only_reachable["returned"] == 1
        assert only_reachable["cves"][0]["package"] == "pyyaml"
        assert only_reachable["cves"][0]["reachability_evidence"]

        # Live refresh over project ZIP classifies real offline CVEs
        live = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_reachable_sca",
                        "arguments": {"project_id": "proj-alpha", "live_refresh": True},
                    },
                    req_id=3,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert live["source"] == "live_zip_refresh"
        assert live["source_available"] is True
        by_pkg = {item["package"].lower(): item for item in live["cves"]}
        assert by_pkg["pyyaml"]["reachability"] == "reachable"
        assert by_pkg["pyyaml"]["reachability_evidence"]
        assert by_pkg["python-jose"]["reachability"] == "imported_only"
        assert by_pkg["sqlalchemy"]["reachability"] == "unreachable"
        assert live["summary"]["reachable"] >= 1
        assert live["summary"]["imported_only"] >= 1
        assert live["summary"]["unreachable"] >= 1
        _assert_clean_payload(json.dumps(live), str(tmp_path))

        # Task without persisted recon automatically falls back to live ZIP refresh
        fallback = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_reachable_sca",
                        "arguments": {"task_id": "at-v2-norecon"},
                    },
                    req_id=4,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert fallback["source"] == "live_zip_refresh"
        assert fallback["summary"]["total"] >= 3

        # Missing ZIP handled cleanly
        nozip = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_reachable_sca",
                        "arguments": {"project_id": "proj-nozip", "live_refresh": True},
                    },
                    req_id=5,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert nozip["source"] == "unavailable"
        assert nozip["source_available"] is False
        assert nozip["cves"] == []

        # Outsider denied
        denied = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_reachable_sca",
                        "arguments": {"project_id": "proj-alpha"},
                    },
                    req_id=6,
                ),
                headers=outsider_hdr,
            )
        ).json()
        assert denied["error"]["code"] == -32001


@pytest.mark.asyncio
async def test_mcp_shadowlens_variant_sweep_finding_pattern_rbac_and_isolation(v11_mcp_env):
    app, tokens, tmp_path = v11_mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    outsider_hdr = {"Authorization": f"Bearer {tokens['outsider']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # Sweep by finding_id + include_sibling_projects: finds intra-project + authorized sibling,
        # never touches or leaks unauthorized proj-private!
        sweep = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_variant_sweep",
                        "arguments": {
                            "finding_id": "af-sqli",
                            "include_sibling_projects": True,
                            "max_matches": 20,
                        },
                    },
                    req_id=1,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert sweep["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert "proj-alpha" in sweep["projects_scanned"]
        assert "proj-sibling" in sweep["projects_scanned"]
        assert "proj-private" not in sweep["projects_scanned"]
        assert "proj-private" not in sweep["projects_skipped"]
        match_locs = {(m["project_id"], m["file_path"], m["line_start"]) for m in sweep["matches"]}
        assert ("proj-alpha", "app/repo.py", 5) in match_locs
        assert ("proj-alpha", "app/repo.py", 2) not in match_locs  # origin duplicate excluded
        assert ("proj-sibling", "billing/queries.py", 2) in match_locs
        _assert_clean_payload(json.dumps(sweep), str(tmp_path), "proj-private")

        # Sweep by custom validated pattern
        custom = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_variant_sweep",
                        "arguments": {
                            "project_id": "proj-alpha",
                            "pattern": r"yaml\.load\s*\(",
                        },
                    },
                    req_id=2,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert custom["returned"] == 1
        assert custom["matches"][0]["file_path"] == "app/routes.py"
        _assert_clean_payload(json.dumps(custom), str(tmp_path))

        # ReDoS / invalid regex rejected
        for req_id, bad_pat in ((3, r"(a+)+$"), (4, r"[unclosed")):
            err = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc(
                        "tools/call",
                        {
                            "name": "shadowlens_variant_sweep",
                            "arguments": {"project_id": "proj-alpha", "pattern": bad_pat},
                        },
                        req_id=req_id,
                    ),
                    headers=viewer_hdr,
                )
            ).json()
            assert err["error"]["code"] == -32602

        # Explicit unauthorized target_project_ids rejected with PERMISSION_DENIED (-32001)
        unauth_target = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_variant_sweep",
                        "arguments": {
                            "pattern": r"cur\.execute\s*\(",
                            "target_project_ids": ["proj-alpha", "proj-private"],
                        },
                    },
                    req_id=5,
                ),
                headers=viewer_hdr,
            )
        ).json()
        assert unauth_target["error"]["code"] == -32001
        _assert_clean_payload(json.dumps(unauth_target))

        # Outsider denied on finding_id
        denied = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "shadowlens_variant_sweep",
                        "arguments": {"finding_id": "af-sqli"},
                    },
                    req_id=6,
                ),
                headers=outsider_hdr,
            )
        ).json()
        assert denied["error"]["code"] == -32001


# ============ Developer CLI Tests ============


def _write_sample_sarif(path: Path, results: list[dict]) -> Path:
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "ShadowLens"}},
                "results": results,
            }
        ],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_cli_help_and_wrapper_script(capsys):
    for argv in (
        ["--help"],
        ["audit", "--help"],
        ["diff", "--help"],
        ["sarif", "--help"],
        ["doctor", "--help"],
        ["mcp-serve", "--help"],
    ):
        with pytest.raises(SystemExit) as exc_info:
            shadowlens_cli.main(argv)
        assert exc_info.value.code == 0
        out = capsys.readouterr().out
        assert out.strip()

    proc = subprocess.run(
        [sys.executable, str(CLI_WRAPPER), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    for sub in ("audit", "diff", "sarif", "doctor", "mcp-serve"):
        assert sub in proc.stdout


def test_cli_sarif_exit_codes_and_markdown_summary(tmp_path, capsys):
    low_sarif = _write_sample_sarif(
        tmp_path / "low.sarif",
        [
            {
                "ruleId": "SL-LOW-1",
                "level": "note",
                "message": {"text": "Informational check"},
                "properties": {"severity": "low"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "app/util.py"},
                            "region": {"startLine": 12},
                        }
                    }
                ],
            }
        ],
    )
    high_sarif = _write_sample_sarif(
        tmp_path / "high.sarif",
        [
            {
                "ruleId": "SL-SQLI-1",
                "level": "error",
                "message": {"text": "Unsanitized SQL query"},
                "properties": {"severity": "high"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "app/repo.py"},
                            "region": {"startLine": 2},
                        }
                    }
                ],
            }
        ],
    )
    bad_sarif = tmp_path / "bad.sarif"
    bad_sarif.write_text(json.dumps({"version": "1.0.0", "runs": []}), encoding="utf-8")

    # Pass -> exit 0
    summary_md = tmp_path / "summary.md"
    code_pass = shadowlens_cli.main(
        ["sarif", str(low_sarif), "--fail-on", "critical,high", "--summary-md", str(summary_md)]
    )
    assert code_pass == 0
    assert "PASS" in capsys.readouterr().out
    assert "PASS" in summary_md.read_text(encoding="utf-8")

    # Fail -> exit 2 (using --sarif flag + --json)
    code_fail = shadowlens_cli.main(
        ["sarif", "--sarif", str(high_sarif), "--fail-on", "critical,high", "--json"]
    )
    assert code_fail == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["matched"] == 1

    # Invalid / missing SARIF -> exit 1
    assert shadowlens_cli.main(["sarif", str(bad_sarif)]) == 1
    assert shadowlens_cli.main(["sarif", str(tmp_path / "missing.sarif")]) == 1
    assert shadowlens_cli.main(["sarif", str(low_sarif), "--fail-on", "bogus"]) == 1
    _ = capsys.readouterr()

    # Subprocess via executable wrapper confirms exact exit codes 0 / 2 / 1
    for path, expected in ((low_sarif, 0), (high_sarif, 2), (bad_sarif, 1)):
        proc = subprocess.run(
            [sys.executable, str(CLI_WRAPPER), "sarif", str(path), "--fail-on", "critical,high"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == expected, proc.stderr


def test_cli_audit_start_poll_sarif_and_secret_redaction(tmp_path, capsys):
    raw_token = "sl_tok_super_secret_9876543210"
    poll_count = {"n": 0}
    seen_requests: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(
            (request.method, request.url.path, request.headers.get("Authorization", ""))
        )
        if request.method == "POST" and request.url.path == "/api/v1/agent-tasks/":
            body = json.loads(request.content.decode("utf-8"))
            assert body["project_id"] == "proj-alpha"
            return httpx.Response(200, json={"id": "task-123", "status": "running"})
        if request.method == "GET" and request.url.path == "/api/v1/agent-tasks/task-123":
            poll_count["n"] += 1
            if poll_count["n"] == 1:
                return httpx.Response(200, json={"id": "task-123", "status": "analyzing"})
            return httpx.Response(
                200,
                json={
                    "id": "task-123",
                    "status": "completed",
                    "findings_count": 1,
                    "critical_count": 0,
                    "high_count": 1,
                },
            )
        if (
            request.method == "GET"
            and request.url.path == "/api/v1/agent-tasks/task-123/export/sarif"
        ):
            return httpx.Response(
                200,
                json={
                    "version": "2.1.0",
                    "runs": [{"tool": {"driver": {"name": "ShadowLens"}}, "results": []}],
                },
            )
        return httpx.Response(404, json={"detail": "Not found"})

    sarif_out = tmp_path / "exported.sarif"
    code = shadowlens_cli.main(
        [
            "audit",
            "--project-id",
            "proj-alpha",
            "--base-url",
            "https://shadowlens.example.com",
            "--token",
            raw_token,
            "--poll-interval",
            "0.01",
            "--sarif-out",
            str(sarif_out),
            "--json",
        ],
        transport=httpx.MockTransport(handler),
        sleep_fn=lambda _: None,
    )
    assert code == 0
    captured = capsys.readouterr()
    assert raw_token not in captured.out
    assert raw_token not in captured.err
    assert json.loads(captured.out)["status"] == "completed"
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert all(auth == f"Bearer {raw_token}" for _, _, auth in seen_requests)

    # Error responses echoing the token must never print the raw token
    def error_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": f"Invalid bearer token {raw_token}"})

    err_code = shadowlens_cli.main(
        [
            "audit",
            "--project-id",
            "proj-alpha",
            "--base-url",
            "https://shadowlens.example.com",
            "--token",
            raw_token,
        ],
        transport=httpx.MockTransport(error_handler),
    )
    assert err_code == 1
    err_captured = capsys.readouterr()
    assert raw_token not in err_captured.out
    assert raw_token not in err_captured.err


def test_cli_diff_and_regression_gate(tmp_path, capsys):
    raw_token = "sl_diff_secret_token_112233"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/agent-tasks/task-head/diff"
        assert request.url.params.get("baseline_task_id") == "task-base"
        return httpx.Response(
            200,
            json={
                "baseline_task_id": "task-base",
                "current_task_id": "task-head",
                "summary": {"new_count": 1, "fixed_count": 2, "persistent_count": 3},
                "new_findings": [
                    {
                        "severity": "high",
                        "category": "sql_injection",
                        "file_path": "app/repo.py",
                        "line_start": 5,
                        "title": "New SQL injection",
                    }
                ],
            },
        )

    summary_md = tmp_path / "diff.md"
    code_fail = shadowlens_cli.main(
        [
            "diff",
            "--task-id",
            "task-head",
            "--baseline-task-id",
            "task-base",
            "--base-url",
            "https://shadowlens.example.com",
            "--token",
            raw_token,
            "--fail-on",
            "critical,high",
            "--summary-md",
            str(summary_md),
        ],
        transport=httpx.MockTransport(handler),
    )
    assert code_fail == 2
    out_fail = capsys.readouterr()
    assert raw_token not in out_fail.out and raw_token not in out_fail.err
    assert "ShadowLens Diff FAIL" in out_fail.out
    assert "New SQL injection" in summary_md.read_text(encoding="utf-8")

    code_pass = shadowlens_cli.main(
        [
            "diff",
            "--task-id",
            "task-head",
            "--baseline-task-id",
            "task-base",
            "--base-url",
            "https://shadowlens.example.com",
            "--token",
            raw_token,
            "--fail-on",
            "critical",
        ],
        transport=httpx.MockTransport(handler),
    )
    assert code_pass == 0
    assert "ShadowLens Diff PASS" in capsys.readouterr().out


def test_cli_doctor_local_and_remote(monkeypatch, capsys):
    raw_token = "sl_doctor_secret_token_445566"
    fake_health = {
        "overall_status": "DEGRADED",
        "docker": {
            "available": False,
            "status": "NOT_AVAILABLE",
            "error": "Failed on /Users/alice/.docker/run/docker.sock token=sk-proj-leaked99999",
        },
        "recommendations": ["Install Docker Desktop"],
    }
    monkeypatch.setattr(shadowlens_cli, "collect_runtime_health", lambda: fake_health)

    code_local = shadowlens_cli.main(["doctor", "--local", "--json"])
    assert code_local == 0
    local_out = capsys.readouterr().out
    assert json.loads(local_out)["overall_status"] == "DEGRADED"
    _assert_clean_payload(local_out)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/system/runtime-health"
        assert request.headers.get("Authorization") == f"Bearer {raw_token}"
        return httpx.Response(200, json=fake_health)

    code_remote = shadowlens_cli.main(
        [
            "doctor",
            "--base-url",
            "https://shadowlens.example.com",
            "--token",
            raw_token,
        ],
        transport=httpx.MockTransport(handler),
    )
    assert code_remote == 0
    remote_out = capsys.readouterr()
    assert "overall_status=DEGRADED" in remote_out.out
    assert raw_token not in remote_out.out and raw_token not in remote_out.err


def test_cli_mcp_serve_delegates_to_stdio_server(monkeypatch):
    captured: dict = {}

    def fake_run_stdio_server(*, api_url=None, api_token=None, timeout=60.0):
        captured["api_url"] = api_url
        captured["api_token"] = api_token
        captured["timeout"] = timeout
        return 0

    monkeypatch.setattr(shadowlens_cli, "run_stdio_server", fake_run_stdio_server)
    monkeypatch.delenv("SHADOWLENS_TOKEN", raising=False)
    monkeypatch.delenv("SHADOWLENS_API_TOKEN", raising=False)
    monkeypatch.setenv("SHADOWLENS_URL", "https://shadowlens.example.com")
    monkeypatch.setenv("SHADOWLENS_TOKEN", "tok-from-env")

    code = shadowlens_cli.main(["mcp-serve", "--timeout", "45"])
    assert code == 0
    assert captured == {
        "api_url": "https://shadowlens.example.com/api/v1/mcp",
        "api_token": "tok-from-env",
        "timeout": 45.0,
    }


def test_pr_audit_workflow_yaml_structure_and_security():
    assert PR_WORKFLOW_PATH.is_file()
    raw = PR_WORKFLOW_PATH.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    assert isinstance(doc, dict)

    triggers = doc.get("on")
    assert isinstance(triggers, dict)
    assert {"pull_request", "workflow_call", "workflow_dispatch"} <= set(triggers)
    assert "SHADOWLENS_TOKEN" in triggers["workflow_call"]["secrets"]

    perms = doc.get("permissions")
    assert perms == {
        "contents": "read",
        "pull-requests": "write",
        "security-events": "write",
    }

    jobs = doc.get("jobs")
    assert isinstance(jobs, dict) and jobs
    job = next(iter(jobs.values()))
    steps = job.get("steps")
    assert isinstance(steps, list) and len(steps) >= 5

    checkout_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert checkout_steps and checkout_steps[0]["with"]["persist-credentials"] is False

    upload_steps = [
        s for s in steps if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@")
    ]
    assert upload_steps and upload_steps[0]["with"]["sarif_file"] == "shadowlens.sarif"

    comment_steps = [
        s for s in steps if str(s.get("uses", "")).startswith("actions/github-script@")
    ]
    assert comment_steps
    comment_script = comment_steps[0]["with"]["script"]
    assert "<!-- shadowlens-pr-audit-bot -->" in comment_script
    assert "updateComment" in comment_script and "createComment" in comment_script

    assert "scripts/shadowlens_cli.py" in raw
    assert "Reachable SCA" in raw
    assert "Attack Chains" in raw
    assert "Regression Gate" in raw
    assert "echo ${{ secrets.SHADOWLENS_TOKEN }}" not in raw
    assert "echo $SHADOWLENS_TOKEN" not in raw
    assert os.access(CLI_WRAPPER, os.X_OK)
