"""Tests for the Route x Authz Matrix extractor/API and dual-mode ShadowLens MCP server."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.core.security import create_access_token
from app.db.base import Base
from app.db.session import get_db
from app.mcp.protocol import PROTOCOL_VERSION, UNTRUSTED_DATA_NOTICE
from app.models import (
    AgentFinding,
    AgentTask,
    AuditIssue,
    AuditTask,
    FindingReview,
    Project,
    ProjectMember,
    SecurityAuditLog,
    User,
)
from app.services import zip_storage
from app.services.audit_engine.route_matrix import extract_route_matrix

BACKEND_DIR = Path(__file__).resolve().parents[1]

EXPECTED_TOOLS = {
    "list_projects",
    "get_project_findings",
    "get_finding_evidence",
    "get_route_matrix",
    "get_task_diff",
    "get_engine_health",
    "submit_finding_review",
    "shadowlens_project_map",
    "shadowlens_trace_call_chain",
    "shadowlens_reachable_sca",
    "shadowlens_variant_sweep",
    "shadowlens_export_report",
    "shadowlens_instant_scan",
    "shadowlens_governance_overview",
    "shadowlens_get_verified_patches",
    "shadowlens_reverse_slice",
    "shadowlens_diff_cone",
    "shadowlens_get_call_graph",
    "shadowlens_compare_tasks",
    "shadowlens_prove_sanitizer_bypass",
}

EXPECTED_RESOURCES = {
    "shadowlens://engines/status",
    "shadowlens://projects",
    "shadowlens://projects/{project_id}/route-matrix",
    "shadowlens://projects/{project_id}/findings",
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


def _write_multi_lang_sample_repo(root: Path) -> None:
    """Create minimal Python, TS, Go, and Java route files covering all 6 guard_status values."""
    # Python FastAPI: explicit_authz, authenticated_only, public_declared,
    # router_inherited, missing_guard (sibling anomaly), unknown
    (root / "py_fastapi.py").write_text(
        """
from fastapi import APIRouter, Depends, FastAPI
from pydantic import BaseModel

app = FastAPI()
admin_router = APIRouter(prefix="/api/orders", dependencies=[Depends(get_current_user)])


class OrderIn(BaseModel):
    item: str


@app.get("/health")
async def health():
    return {"ok": True}


@app.get("/api/users/{user_id}")
async def get_user(user_id: str, user=Depends(require_project_permission)):
    return {"id": user_id}


@app.get("/api/users")
async def list_users(user=Depends(get_current_user)):
    return []


@app.delete("/api/users/{user_id}")
async def delete_user(user_id: str):
    return {"deleted": user_id}


@admin_router.post("/")
async def create_order(body: OrderIn):
    return body


dynamic_path = "/api/" + "dynamic"


def dynamic_handler():
    return {"ok": True}


app.add_api_route(dynamic_path, dynamic_handler)
""".strip()
        + "\n",
        encoding="utf-8",
    )

    # Python Flask
    (root / "py_flask.py").write_text(
        """
from flask import Flask

app = Flask(__name__)


@app.route("/api/profile", methods=["GET"])
@login_required
def profile():
    return {}


@app.route("/api/profile", methods=["POST"])
def update_profile():
    return {}
""".strip()
        + "\n",
        encoding="utf-8",
    )

    # TypeScript Express
    (root / "express_app.ts").write_text(
        """
import express from "express";

const app = express();
const router = express.Router();
router.use(requireAuth);

router.get("/items", listItems);
app.get("/api/reports", requireRole("admin"), listReports);
app.post("/api/reports", createReport);
app.get("/public/ping", /* public */ (_req, res) => res.send("ok"));
""".strip()
        + "\n",
        encoding="utf-8",
    )

    # Next.js App Router
    next_route = root / "app" / "api" / "widgets" / "route.ts"
    next_route.parent.mkdir(parents=True, exist_ok=True)
    next_route.write_text(
        """
export async function GET(req: Request) {
  const user = await requireAuth(req);
  return Response.json({ user });
}

export async function POST(req: Request) {
  return Response.json({ created: true });
}
""".strip()
        + "\n",
        encoding="utf-8",
    )

    # Go Gin + net/http
    (root / "server.go").write_text(
        """
package main

import (
    "net/http"
    "github.com/gin-gonic/gin"
)

func registerRoutes(r *gin.Engine) {
    api := r.Group("/api/invoices", AuthMiddleware())
    api.GET("/:id", getInvoice)
    r.POST("/api/invoices", createInvoice)
    r.DELETE("/admin/cache", AdminOnly(), purgeCache)
    http.HandleFunc("/api/legacy", legacyHandler)
}
""".strip()
        + "\n",
        encoding="utf-8",
    )

    # Java Spring
    (root / "UserController.java").write_text(
        """
package com.example;

import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;

@RestController
@RequestMapping("/api/accounts")
public class UserController {
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/{id}")
    public String getAccount() {
        return "ok";
    }

    @PostMapping("")
    public String createAccount() {
        return "created";
    }

    @PermitAll
    @GetMapping("/health")
    public String health() {
        return "up";
    }
}
""".strip()
        + "\n",
        encoding="utf-8",
    )


def _build_zip_from_dir(source_dir: Path, zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(source_dir.rglob("*")):
            if file_path.is_file():
                zf.write(file_path, arcname=file_path.relative_to(source_dir).as_posix())


def _fake_engine_health() -> dict:
    return {
        "checked_at": "2026-12-24T00:00:00+00:00",
        "overall_status": "DEGRADED",
        "docker": {
            "available": False,
            "status": "NOT_AVAILABLE",
            "error": "Cannot connect to /Users/alice/.docker/run/docker.sock token=sk-secret123456",
        },
        "sandbox_profiles": [],
        "cli_tools": [],
        "extension_pack": {"loaded": False, "compatible": True},
        "analysis_cache": {"total_entries": 0, "total_bytes": 0},
        "recommendations": ["Check C:\\Users\\alice\\config.yml"],
    }


def _assert_no_host_paths_or_secrets(raw_text: str, extra_forbidden: tuple[str, ...] = ()) -> None:
    for marker in (
        "/Users/",
        "Users/alice",
        "/home/",
        "home/alice",
        "home/bob",
        "C:\\Users\\",
        "sk-secret123456",
        "sk-proj-leaked99999",
        "ghp_supersecret1234567890",
        "hunter2password",
        *extra_forbidden,
    ):
        assert marker not in raw_text, f"Unexpected leaked marker: {marker!r}"


def _rpc(method: str, params: dict | None = None, req_id: int | str | None = 1) -> dict:
    body: dict = {"jsonrpc": "2.0", "method": method}
    if req_id is not None:
        body["id"] = req_id
    if params is not None:
        body["params"] = params
    return body


@pytest.fixture
async def mcp_env(tmp_path, monkeypatch, mock_settings):
    """Isolated FastAPI app + SQLite DB + uploaded ZIP project + seeded findings/tasks."""
    monkeypatch.setattr(deps, "settings", mock_settings)
    monkeypatch.setattr(zip_storage.settings, "ZIP_STORAGE_PATH", str(tmp_path / "zip"))

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    repo_dir = tmp_path / "sample_repo"
    repo_dir.mkdir()
    _write_multi_lang_sample_repo(repo_dir)
    zip_file = tmp_path / "sample_repo.zip"
    _build_zip_from_dir(repo_dir, zip_file)

    async with sessions() as db:
        for uid, role in (
            ("owner", "member"),
            ("member", "member"),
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
        db.add(
            Project(
                id="proj-zip",
                name="Sample ZIP App",
                description="Main test project with token=ghp_supersecret1234567890",
                source_type="zip",
                owner_id="owner",
                is_active=True,
            )
        )
        db.add(
            Project(
                id="proj-private",
                name="Outsider Secret Project",
                source_type="zip",
                owner_id="outsider",
                is_active=True,
            )
        )
        await db.flush()
        db.add(ProjectMember(project_id="proj-zip", user_id="member", role="member"))
        db.add(ProjectMember(project_id="proj-zip", user_id="viewer", role="viewer"))

        db.add(
            AgentTask(
                id="at-base",
                project_id="proj-zip",
                name="Baseline Agent",
                status="completed",
                created_by="owner",
            )
        )
        db.add(
            AgentTask(
                id="at-curr",
                project_id="proj-zip",
                name="Current Agent",
                status="completed",
                created_by="owner",
            )
        )
        db.add(
            AuditTask(
                id="ut-base",
                project_id="proj-zip",
                task_type="repository",
                status="completed",
                created_by="owner",
            )
        )
        db.add(
            AuditTask(
                id="ut-curr",
                project_id="proj-zip",
                task_type="repository",
                status="completed",
                created_by="owner",
            )
        )
        await db.flush()

        # Baseline + Current agent findings (1 persistent, 1 new, 1 rejected_fp excluded)
        db.add(
            AgentFinding(
                id="af-base-persist",
                task_id="at-base",
                vulnerability_type="sql_injection",
                severity="high",
                title="SQL injection in query",
                file_path="app/db.py",
                line_start=10,
                line_end=12,
                code_snippet="cur.execute(f'SELECT * FROM t WHERE id={uid}')",
                status="new",
            )
        )
        db.add(
            AgentFinding(
                id="af-curr-persist",
                task_id="at-curr",
                vulnerability_type="sql_injection",
                severity="high",
                title="SQL injection in query",
                file_path="app/db.py",
                line_start=25,
                line_end=27,
                code_snippet="cur.execute(f'SELECT * FROM t WHERE id={uid}')",
                status="new",
            )
        )
        db.add(
            AgentFinding(
                id="af-curr-new",
                task_id="at-curr",
                vulnerability_type="hardcoded_secret",
                severity="critical",
                title="Leaked API key api_key=sk-proj-leaked99999",
                description="Found in /Users/alice/repo/config.py and C:\\Users\\alice\\cfg.ini",
                file_path="/Users/alice/repo/config.py",
                line_start=42,
                line_end=43,
                code_snippet='api_key = "sk-proj-leaked99999"\npassword="hunter2password"',
                fix_code='api_key = os.environ["API_KEY"]\npassword = os.environ["DB_PASSWORD"]',
                suggestion="Move secrets from /home/alice/secrets.env to a vault.",
                evidence_chain=[
                    {
                        "step": 1,
                        "note": "Authorization: Bearer ghp_supersecret1234567890",
                    }
                ],
                status="new",
            )
        )
        db.add(
            AgentFinding(
                id="af-curr-fp",
                task_id="at-curr",
                vulnerability_type="xss",
                severity="medium",
                title="Rejected FP finding",
                file_path="app/view.py",
                code_snippet="return escape(x)",
                status="false_positive",
                critic_verdict="rejected_fp",
            )
        )

        # Baseline + Current audit issues (1 fixed, 1 new)
        db.add(
            AuditIssue(
                id="ai-base-fixed",
                task_id="ut-base",
                issue_type="weak_crypto",
                severity="medium",
                title="Weak MD5 hash",
                file_path="app/crypto.py",
                line_number=5,
                code_snippet="hashlib.md5(data)",
                status="open",
            )
        )
        db.add(
            AuditIssue(
                id="ai-curr-new",
                task_id="ut-curr",
                issue_type="command_injection",
                severity="high",
                title="Unsafe shell call with password=hunter2password",
                file_path="/home/bob/work/runner.py",
                line_number=88,
                line_end=90,
                code_snippet="os.system(cmd)  # ghp_supersecret1234567890",
                fix_code="subprocess.run(args, check=True)",
                suggestion="Use subprocess without shell=True",
                status="open",
            )
        )
        await db.commit()

    await zip_storage.save_project_zip("proj-zip", str(zip_file), "sample_repo.zip", "owner")

    async def test_db():
        async with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")
    app.dependency_overrides[get_db] = test_db

    tokens = {
        uid: create_access_token(uid)
        for uid in ("owner", "member", "viewer", "outsider", "sysadmin")
    }
    try:
        yield app, sessions, tokens, repo_dir, tmp_path
    finally:
        await engine.dispose()


def test_route_matrix_multi_language_all_statuses_and_anomalies(tmp_path):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    _write_multi_lang_sample_repo(repo_dir)

    matrix = extract_route_matrix(repo_dir)
    raw = json.dumps(matrix)
    assert str(tmp_path) not in raw
    assert "/Users/" not in raw
    assert "/home/" not in raw

    frameworks = set(matrix["frameworks"])
    assert {"fastapi", "flask", "express", "nextjs", "gin", "net/http", "spring"} <= frameworks

    routes = matrix["routes"]
    assert matrix["summary"]["total_routes"] == len(routes)
    guard_statuses = {r["guard_status"] for r in routes}
    assert guard_statuses == {
        "explicit_authz",
        "authenticated_only",
        "public_declared",
        "missing_guard",
        "router_inherited",
        "unknown",
    }

    anomalies = [r for r in routes if r["anomaly"]]
    assert anomalies, "Expected sibling anomaly routes to be flagged"
    assert matrix["summary"]["anomalies"] == len(anomalies)
    for route in anomalies:
        assert route["guard_status"] == "missing_guard"
        assert route["anomaly_reason"]


@pytest.mark.asyncio
async def test_route_matrix_http_endpoint_auth_and_zip(mcp_env):
    app, _, tokens, _, tmp_path = mcp_env
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        unauth = await client.get("/api/v1/projects/proj-zip/route-matrix")
        assert unauth.status_code == 401

        outsider = await client.get(
            "/api/v1/projects/proj-zip/route-matrix",
            headers={"Authorization": f"Bearer {tokens['outsider']}"},
        )
        assert outsider.status_code == 403

        viewer = await client.get(
            "/api/v1/projects/proj-zip/route-matrix",
            headers={"Authorization": f"Bearer {tokens['viewer']}"},
        )
        assert viewer.status_code == 200
        body = viewer.json()
        assert body["project_id"] == "proj-zip"
        assert body["source_type"] == "zip"
        assert body["summary"]["total_routes"] > 0
        assert body["summary"]["anomalies"] > 0
        assert str(tmp_path) not in json.dumps(body)


@pytest.mark.asyncio
async def test_mcp_http_tools_resources_redaction_and_errors(mcp_env, monkeypatch):
    from app.mcp import tools as mcp_tools

    monkeypatch.setattr(mcp_tools, "collect_runtime_health", _fake_engine_health)
    app, _, tokens, _, tmp_path = mcp_env

    owner_hdr = {"Authorization": f"Bearer {tokens['owner']}"}
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    outsider_hdr = {"Authorization": f"Bearer {tokens['outsider']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # Unauthenticated rejected with 401
        assert (await client.post("/api/v1/mcp", json=_rpc("initialize"))).status_code == 401

        # initialize (both without and with trailing slash)
        init_res = await client.post("/api/v1/mcp", json=_rpc("initialize", {}), headers=owner_hdr)
        assert init_res.status_code == 200
        init_json = init_res.json()
        assert init_json["result"]["protocolVersion"] == PROTOCOL_VERSION
        assert init_json["result"]["instructions"] == UNTRUSTED_DATA_NOTICE

        slash_ping = await client.post(
            "/api/v1/mcp/", json=_rpc("ping", req_id=2), headers=owner_hdr
        )
        assert slash_ping.status_code == 200
        assert slash_ping.json()["result"] == {}

        # notifications/initialized returns 202 empty body
        notif = await client.post(
            "/api/v1/mcp",
            json=_rpc("notifications/initialized", req_id=None),
            headers=owner_hdr,
        )
        assert notif.status_code == 202
        assert notif.content == b""

        # tools/list returns exact 20 allowlisted tools
        tools_res = (
            await client.post("/api/v1/mcp", json=_rpc("tools/list", req_id=3), headers=owner_hdr)
        ).json()
        tool_names = [t["name"] for t in tools_res["result"]["tools"]]
        assert len(tool_names) == 20
        assert set(tool_names) == EXPECTED_TOOLS
        for tname in tool_names:
            for forbidden in FORBIDDEN_TOOL_TERMS:
                assert forbidden not in tname.lower()

        # list_projects filters by VIEW access
        proj_res = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc("tools/call", {"name": "list_projects", "arguments": {}}, req_id=4),
                headers=viewer_hdr,
            )
        ).json()["result"]
        assert proj_res["structuredContent"]["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert json.loads(proj_res["content"][0]["text"]) == proj_res["structuredContent"]
        proj_ids = {p["id"] for p in proj_res["structuredContent"]["projects"]}
        assert proj_ids == {"proj-zip"}
        _assert_no_host_paths_or_secrets(json.dumps(proj_res))

        # get_project_findings combines AgentFinding + AuditIssue, redacts & enforces VIEW
        findings_err = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {"name": "get_project_findings", "arguments": {"project_id": "proj-zip"}},
                    req_id=5,
                ),
                headers=outsider_hdr,
            )
        ).json()
        assert findings_err["error"]["code"] == -32001

        findings_res = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "get_project_findings",
                        "arguments": {"project_id": "proj-zip", "limit": 100},
                    },
                    req_id=6,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert findings_res["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        kinds = {item["finding_kind"] for item in findings_res["findings"]}
        assert kinds == {"agent_finding", "audit_issue"}
        _assert_no_host_paths_or_secrets(json.dumps(findings_res), (str(tmp_path),))

        # get_finding_evidence redacts secrets, strips unix & windows host paths, builds diff
        ev_agent = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "get_finding_evidence",
                        "arguments": {
                            "finding_kind": "agent_finding",
                            "finding_id": "af-curr-new",
                        },
                    },
                    req_id=7,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert ev_agent["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert ev_agent["anchored_code_snippet"].startswith("L42: ")
        assert ev_agent["diff"] and "@@" in ev_agent["diff"]
        _assert_no_host_paths_or_secrets(json.dumps(ev_agent))

        ev_issue = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "get_finding_evidence",
                        "arguments": {
                            "finding_kind": "audit_issue",
                            "finding_id": "ai-curr-new",
                        },
                    },
                    req_id=8,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert ev_issue["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert ev_issue["anchored_code_snippet"].startswith("L88: ")
        _assert_no_host_paths_or_secrets(json.dumps(ev_issue))

        # get_route_matrix via MCP
        rm_res = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {"name": "get_route_matrix", "arguments": {"project_id": "proj-zip"}},
                    req_id=9,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert rm_res["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert rm_res["summary"]["total_routes"] > 0
        _assert_no_host_paths_or_secrets(json.dumps(rm_res), (str(tmp_path),))

        # get_task_diff (agent & audit)
        diff_agent = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "get_task_diff",
                        "arguments": {
                            "project_id": "proj-zip",
                            "task_id": "at-curr",
                            "baseline_task_id": "at-base",
                            "kind": "agent",
                        },
                    },
                    req_id=10,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert diff_agent["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert diff_agent["summary"]["persistent_count"] == 1
        assert diff_agent["summary"]["new_count"] == 1  # rejected_fp excluded
        _assert_no_host_paths_or_secrets(json.dumps(diff_agent))

        diff_audit = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "get_task_diff",
                        "arguments": {
                            "project_id": "proj-zip",
                            "task_id": "ut-curr",
                            "baseline_task_id": "ut-base",
                            "kind": "audit",
                        },
                    },
                    req_id=11,
                ),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert diff_audit["summary"]["fixed_count"] == 1
        assert diff_audit["summary"]["new_count"] == 1
        _assert_no_host_paths_or_secrets(json.dumps(diff_audit))

        # get_engine_health redacted
        health_res = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc("tools/call", {"name": "get_engine_health", "arguments": {}}, req_id=12),
                headers=viewer_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert health_res["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert health_res["overall_status"] == "DEGRADED"
        _assert_no_host_paths_or_secrets(json.dumps(health_res))

        # resources/list & resources/read + traversal/unknown rejection
        res_list = (
            await client.post(
                "/api/v1/mcp", json=_rpc("resources/list", req_id=13), headers=owner_hdr
            )
        ).json()["result"]["resources"]
        assert len(res_list) == 4
        assert {item["uri"] for item in res_list} == EXPECTED_RESOURCES

        for uri in (
            "shadowlens://engines/status",
            "shadowlens://projects",
            "shadowlens://projects/proj-zip/route-matrix",
            "shadowlens://projects/proj-zip/findings",
        ):
            r_res = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc("resources/read", {"uri": uri}, req_id=14),
                    headers=viewer_hdr,
                )
            ).json()
            contents = r_res["result"]["contents"]
            assert len(contents) == 1
            assert contents[0]["uri"] == uri
            parsed = json.loads(contents[0]["text"])
            assert parsed["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
            _assert_no_host_paths_or_secrets(contents[0]["text"])

        outsider_res = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "resources/read",
                    {"uri": "shadowlens://projects/proj-zip/findings"},
                    req_id=15,
                ),
                headers=outsider_hdr,
            )
        ).json()
        assert outsider_res["error"]["code"] == -32001

        for bad_uri in (
            "shadowlens://projects/../secret/findings",
            "shadowlens://projects/%2e%2e/findings",
            "shadowlens://projects/proj-zip/findings?raw=1",
            "file:///etc/passwd",
            "shadowlens://does/not/exist",
        ):
            bad_res = (
                await client.post(
                    "/api/v1/mcp",
                    json=_rpc("resources/read", {"uri": bad_uri}, req_id=16),
                    headers=owner_hdr,
                )
            ).json()
            assert "error" in bad_res
            assert bad_res["error"]["code"] in (-32602, -32004)

        # Protocol error checks
        parse_err = (
            await client.post(
                "/api/v1/mcp",
                content=b"{not-json",
                headers={**owner_hdr, "Content-Type": "application/json"},
            )
        ).json()
        assert parse_err["error"]["code"] == -32700

        bad_ver = (
            await client.post(
                "/api/v1/mcp",
                json={"jsonrpc": "1.0", "id": 99, "method": "ping"},
                headers=owner_hdr,
            )
        ).json()
        assert bad_ver["error"]["code"] == -32600

        bad_method = (
            await client.post("/api/v1/mcp", json=_rpc("shell/exec", req_id=100), headers=owner_hdr)
        ).json()
        assert bad_method["error"]["code"] == -32601

        bad_tool = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc("tools/call", {"name": "run_shell", "arguments": {}}, req_id=101),
                headers=owner_hdr,
            )
        ).json()
        assert bad_tool["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_mcp_submit_finding_review_rbac_optimistic_lock_and_audit(mcp_env):
    app, sessions, tokens, _, _ = mcp_env
    viewer_hdr = {"Authorization": f"Bearer {tokens['viewer']}"}
    member_hdr = {"Authorization": f"Bearer {tokens['member']}"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        # Viewer lacks TRIAGE
        denied = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "submit_finding_review",
                        "arguments": {
                            "finding_kind": "agent_finding",
                            "finding_id": "af-curr-new",
                            "to_status": "confirmed",
                            "expected_status": "new",
                        },
                    },
                    req_id=1,
                ),
                headers=viewer_hdr,
            )
        ).json()
        assert denied["error"]["code"] == -32001

        # Invalid status rejected
        invalid = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "submit_finding_review",
                        "arguments": {
                            "finding_kind": "agent_finding",
                            "finding_id": "af-curr-new",
                            "to_status": "not_a_status",
                            "expected_status": "new",
                        },
                    },
                    req_id=2,
                ),
                headers=member_hdr,
            )
        ).json()
        assert invalid["error"]["code"] == -32602

        # Wrong expected_status returns -32009 conflict
        conflict = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "submit_finding_review",
                        "arguments": {
                            "finding_kind": "agent_finding",
                            "finding_id": "af-curr-new",
                            "to_status": "confirmed",
                            "expected_status": "verified",
                        },
                    },
                    req_id=3,
                ),
                headers=member_hdr,
            )
        ).json()
        assert conflict["error"]["code"] == -32009
        assert conflict["error"]["data"]["current_status"] == "new"

        # Valid transition for agent_finding succeeds
        ok_agent = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "submit_finding_review",
                        "arguments": {
                            "finding_kind": "agent_finding",
                            "finding_id": "af-curr-new",
                            "to_status": "confirmed",
                            "expected_status": "new",
                            "note": "Validated manually via MCP",
                        },
                    },
                    req_id=4,
                ),
                headers=member_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert ok_agent["from_status"] == "new"
        assert ok_agent["to_status"] == "confirmed"
        assert ok_agent["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE

        # Valid transition for audit_issue -> resolved
        ok_issue = (
            await client.post(
                "/api/v1/mcp",
                json=_rpc(
                    "tools/call",
                    {
                        "name": "submit_finding_review",
                        "arguments": {
                            "finding_kind": "audit_issue",
                            "finding_id": "ai-curr-new",
                            "to_status": "resolved",
                            "expected_status": "open",
                            "note": "Patched",
                        },
                    },
                    req_id=5,
                ),
                headers=member_hdr,
            )
        ).json()["result"]["structuredContent"]
        assert ok_issue["to_status"] == "resolved"

    # Verify persisted DB state, FindingReview rows, and finding.review audit events
    async with sessions() as db:
        af = await db.get(AgentFinding, "af-curr-new")
        assert af is not None and af.status == "confirmed" and af.is_verified is True

        ai = await db.get(AuditIssue, "ai-curr-new")
        assert ai is not None and ai.status == "resolved" and ai.resolved_by == "member"

        reviews = (await db.execute(select(FindingReview))).scalars().all()
        assert len(reviews) == 2
        assert {(r.finding_kind, r.finding_id, r.to_status) for r in reviews} == {
            ("agent_finding", "af-curr-new", "confirmed"),
            ("audit_issue", "ai-curr-new", "resolved"),
        }

        audits = (
            (
                await db.execute(
                    select(SecurityAuditLog).where(SecurityAuditLog.action == "finding.review")
                )
            )
            .scalars()
            .all()
        )
        assert len(audits) == 2
        assert {(a.resource_type, a.resource_id) for a in audits} == {
            ("agent_finding", "af-curr-new"),
            ("audit_issue", "ai-curr-new"),
        }


@pytest.mark.asyncio
async def test_mcp_stdio_subprocess_roundtrip_and_clean_stdout(mcp_env, monkeypatch):
    from app.mcp import tools as mcp_tools

    monkeypatch.setattr(mcp_tools, "collect_runtime_health", _fake_engine_health)
    app, _, tokens, _, _ = mcp_env
    loop = asyncio.get_running_loop()

    async def _forward_to_asgi(path: str, body: bytes, auth_header: str) -> tuple[int, bytes]:
        headers = {"Content-Type": "application/json"}
        if auth_header:
            headers["Authorization"] = auth_header
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.post(path, content=body, headers=headers)
            return resp.status_code, resp.content

    class BridgeHandler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            auth = self.headers.get("Authorization", "")
            fut = asyncio.run_coroutine_threadsafe(
                _forward_to_asgi(self.path, raw_body, auth), loop
            )
            status_code, resp_body = fut.result(timeout=15)
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            if resp_body:
                self.wfile.write(resp_body)

        def log_message(self, format, *args):  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), BridgeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        requests = [
            json.dumps(_rpc("initialize", {}, req_id=1)),
            json.dumps(_rpc("notifications/initialized", req_id=None)),
            json.dumps(_rpc("tools/list", req_id=2)),
            json.dumps(
                _rpc("tools/call", {"name": "get_engine_health", "arguments": {}}, req_id=3)
            ),
            json.dumps(_rpc("resources/read", {"uri": "shadowlens://engines/status"}, req_id=4)),
            "{broken json",
        ]
        stdin_payload = "\n".join(requests) + "\n"
        env = {
            **os.environ,
            "SHADOWLENS_API_URL": f"http://127.0.0.1:{port}/api/v1/mcp",
            "SHADOWLENS_API_TOKEN": tokens["viewer"],
            "NO_PROXY": "127.0.0.1,localhost",
        }
        proc = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-m", "app.mcp"],
            cwd=str(BACKEND_DIR),
            input=stdin_payload,
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        # 5 responses expected (notifications/initialized emits no line)
        assert len(lines) == 5, proc.stdout
        parsed = [json.loads(line) for line in lines]
        assert all(item.get("jsonrpc") == "2.0" for item in parsed)
        assert parsed[0]["id"] == 1 and parsed[0]["result"]["protocolVersion"] == PROTOCOL_VERSION
        assert parsed[1]["id"] == 2
        assert {t["name"] for t in parsed[1]["result"]["tools"]} == EXPECTED_TOOLS
        assert parsed[2]["id"] == 3
        health = parsed[2]["result"]["structuredContent"]
        assert health["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        _assert_no_host_paths_or_secrets(lines[2])
        assert parsed[3]["id"] == 4
        res_text = parsed[3]["result"]["contents"][0]["text"]
        assert json.loads(res_text)["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        _assert_no_host_paths_or_secrets(res_text)
        assert parsed[4]["error"]["code"] == -32700

        # No-token mode answers initialize/ping locally and returns -32001 for remote methods
        no_tok_env = {**os.environ, "SHADOWLENS_API_TOKEN": ""}
        no_tok_env.pop("SHADOWLENS_API_TOKEN", None)
        no_tok_proc = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-m", "app.mcp"],
            cwd=str(BACKEND_DIR),
            input=(
                json.dumps(_rpc("initialize", {}, req_id=1))
                + "\n"
                + json.dumps(_rpc("ping", req_id=2))
                + "\n"
                + json.dumps(_rpc("tools/list", req_id=3))
                + "\n"
            ),
            capture_output=True,
            text=True,
            env=no_tok_env,
            timeout=20,
            check=False,
        )
        assert no_tok_proc.returncode == 0, no_tok_proc.stderr
        no_tok_lines = [
            json.loads(line) for line in no_tok_proc.stdout.splitlines() if line.strip()
        ]
        assert len(no_tok_lines) == 3
        assert no_tok_lines[0]["result"]["protocolVersion"] == PROTOCOL_VERSION
        assert no_tok_lines[1]["result"] == {}
        assert no_tok_lines[2]["error"]["code"] == -32001
    finally:
        server.shutdown()
        server.server_close()
