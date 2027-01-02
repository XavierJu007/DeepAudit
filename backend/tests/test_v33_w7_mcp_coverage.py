"""ShadowLens v33.0 Wave 7 behavioral & security coverage tests for MCP stdio & tool handlers.

Covers:
- app/mcp/stdio_server.py
- app/mcp/tool_handlers/core_queries.py
- app/mcp/tool_handlers/sca_and_variants.py
- app/mcp/tool_handlers/triage_and_diff.py
"""

from __future__ import annotations

import io
import json
import stat
import sys
import threading
import zipfile
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS,
    encrypt_config,
    encrypt_sensitive_data,
)
from app.core.permissions import ProjectPermission, require_project_permission
from app.mcp import stdio_server
from app.mcp import tools as mcp_tools
from app.mcp.protocol import (
    CONFLICT,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    NOT_FOUND,
    PARSE_ERROR,
    PERMISSION_DENIED,
    PROTOCOL_VERSION,
    SERVER_NAME,
    UNTRUSTED_DATA_NOTICE,
    MCPError,
)
from app.mcp.tool_handlers.core_queries import (
    _exec_get_engine_health,
    _exec_get_finding_evidence,
    _exec_get_project_findings,
    _exec_get_route_matrix,
    _exec_list_projects,
)
from app.mcp.tool_handlers.sca_and_variants import (
    _exec_shadowlens_reachable_sca,
    _exec_shadowlens_variant_sweep,
    _live_reachable_sca_sync,
    _normalize_sca_entry,
)
from app.mcp.tool_handlers.triage_and_diff import (
    _exec_get_task_diff,
    _exec_shadowlens_compare_tasks,
    _exec_shadowlens_get_verified_patches,
    _exec_submit_finding_review,
)
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    CriticVerdict,
    FindingStatus,
    VerificationTier,
)
from app.models.audit import AuditIssue, AuditTask
from app.models.audit_log import SecurityAuditLog
from app.models.finding_review import FindingReview
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services import zip_storage
from app.services.audit_engine import route_matrix as route_matrix_svc
from app.services.audit_engine import variant_sweeper, workspace_loader
from app.services.nornelle_stream_hub import nornelle_stream_hub

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _load_users(db: AsyncSession) -> dict[str, User]:
    rows = (await db.execute(select(User))).scalars().all()
    return {u.id: u for u in rows}


async def _save_zip_files(
    tmp_path: Path,
    project_id: str,
    owner_id: str,
    files: dict[str, str],
) -> None:
    archive_src = tmp_path / f"{project_id}_src.zip"
    with zipfile.ZipFile(archive_src, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path, content in files.items():
            zf.writestr(rel_path, content)
    await zip_storage.save_project_zip(
        project_id,
        str(archive_src),
        f"{project_id}.zip",
        owner_id=owner_id,
    )


def _read_jsonl(stream: io.StringIO) -> list[dict[str, Any]]:
    raw = stream.getvalue()
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# 1. app/mcp/stdio_server.py
# ---------------------------------------------------------------------------


class TestStdioServerFramingAndTransport:
    def test_handle_line_blank_malformed_json_and_content_length_framing(self):
        requests_seen: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests_seen.append(request)
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

        stdout = io.StringIO()
        stderr = io.StringIO()
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            for raw_line in (
                "",
                "   \t\r\n",
                "{not-valid-json\n",
                "Content-Length: 42\r\n",
                "[1, 2, 3]\n",
                "42\n",
                '"just-a-string"\n',
            ):
                stdio_server._handle_line(
                    raw_line,
                    client=client,
                    api_url="http://127.0.0.1:8000/api/v1/mcp",
                    api_token="tok-never-used",
                    stdout=stdout,
                    stderr=stderr,
                )

        assert requests_seen == []
        assert stderr.getvalue() == ""
        responses = _read_jsonl(stdout)
        assert len(responses) == 5
        # Malformed JSON & raw Content-Length header line -> PARSE_ERROR
        assert responses[0]["error"]["code"] == PARSE_ERROR
        assert responses[0]["id"] is None
        assert responses[1]["error"]["code"] == PARSE_ERROR
        assert responses[1]["id"] is None
        # Non-object JSON values -> INVALID_REQUEST
        for resp in responses[2:]:
            assert resp["error"]["code"] == INVALID_REQUEST
            assert resp["id"] is None

    def test_handle_line_invalid_jsonrpc_version_and_method(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with httpx.Client(
            transport=httpx.MockTransport(lambda _req: httpx.Response(500))
        ) as client:
            bad_payloads = [
                {"id": "req-1", "jsonrpc": "1.0", "method": "ping"},
                {"id": "req-2", "method": "ping"},
                {"id": "req-3", "jsonrpc": "2.0", "method": ""},
                {"id": "req-4", "jsonrpc": "2.0", "method": "   "},
                {"id": "req-5", "jsonrpc": "2.0", "method": 999},
                {"id": "req-6", "jsonrpc": "2.0"},
            ]
            for payload in bad_payloads:
                stdio_server._handle_line(
                    json.dumps(payload) + "\n",
                    client=client,
                    api_url="http://127.0.0.1:8000/api/v1/mcp",
                    api_token="tok",
                    stdout=stdout,
                    stderr=stderr,
                )

        responses = _read_jsonl(stdout)
        assert [r["id"] for r in responses] == [f"req-{i}" for i in range(1, 7)]
        assert all(r["error"]["code"] == INVALID_REQUEST for r in responses)
        assert "jsonrpc" in responses[0]["error"]["message"]
        assert "method" in responses[2]["error"]["message"]

    def test_handle_line_unauthenticated_initialize_ping_and_denied_methods(self):
        called = False

        def handler(_req: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200, json={})

        stdout = io.StringIO()
        stderr = io.StringIO()
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            messages = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                # With an id, notifications/initialized is a request, not a notification
                {"jsonrpc": "2.0", "id": 3, "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
            ]
            for msg in messages:
                stdio_server._handle_line(
                    json.dumps(msg) + "\n",
                    client=client,
                    api_url="http://127.0.0.1:8000/api/v1/mcp",
                    api_token="",
                    stdout=stdout,
                    stderr=stderr,
                )

        assert called is False
        responses = _read_jsonl(stdout)
        assert len(responses) == 4
        assert responses[0]["id"] == 1
        assert responses[0]["result"]["protocolVersion"] == PROTOCOL_VERSION
        assert responses[0]["result"]["serverInfo"]["name"] == SERVER_NAME
        assert responses[0]["result"]["instructions"] == UNTRUSTED_DATA_NOTICE
        assert responses[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}
        assert responses[2]["id"] == 3
        assert responses[2]["error"]["code"] == PERMISSION_DENIED
        assert "SHADOWLENS_API_TOKEN" in responses[2]["error"]["message"]
        assert responses[3]["id"] == 4
        assert responses[3]["error"]["code"] == PERMISSION_DENIED

    def test_handle_line_notifications_initialized_forwards_and_redacts_errors(self):
        secret_token = "sl_tok_super_secret_9876543210"
        forwarded_headers: list[dict[str, str]] = []

        def ok_handler(request: httpx.Request) -> httpx.Response:
            forwarded_headers.append(dict(request.headers))
            return httpx.Response(202)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with httpx.Client(transport=httpx.MockTransport(ok_handler)) as client:
            stdio_server._handle_line(
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n",
                client=client,
                api_url="http://127.0.0.1:8000/api/v1/mcp",
                api_token=secret_token,
                stdout=stdout,
                stderr=stderr,
            )

        assert len(forwarded_headers) == 1
        assert forwarded_headers[0]["authorization"] == f"Bearer {secret_token}"
        assert forwarded_headers[0]["accept"] == "application/json"
        assert stdout.getvalue() == ""
        assert stderr.getvalue() == ""

        def fail_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(
                f"connect failed with {secret_token} at /Users/alice/private/key.pem",
                request=request,
            )

        stderr_err = io.StringIO()
        with httpx.Client(transport=httpx.MockTransport(fail_handler)) as client:
            stdio_server._handle_line(
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n",
                client=client,
                api_url="http://127.0.0.1:8000/api/v1/mcp",
                api_token=secret_token,
                stdout=stdout,
                stderr=stderr_err,
            )

        assert stdout.getvalue() == ""
        err_text = stderr_err.getvalue()
        assert "MCP notification forward failed" in err_text
        assert secret_token not in err_text
        assert "/Users/alice" not in err_text
        assert "[HOST_PATH]" in err_text

    def test_handle_line_http_status_mapping_and_upstream_payload_validation(self):
        secret_token = "sk-proj-StdioTestSecretToken1234567890"
        queue: list[httpx.Response] = [
            httpx.Response(202),  # notification -> silent
            httpx.Response(401),  # PERMISSION_DENIED
            httpx.Response(403),  # PERMISSION_DENIED
            httpx.Response(404),  # NOT_FOUND
            httpx.Response(502),  # INTERNAL_ERROR + stderr
            httpx.Response(200, content=b"   \n"),  # empty with id -> INTERNAL_ERROR
            httpx.Response(200, content=b""),  # empty without id -> silent
            httpx.Response(200, content=b"<html>bad gateway</html>"),  # non-JSON
            httpx.Response(200, json=["not-an-object"]),  # invalid JSON-RPC
            httpx.Response(200, json={"jsonrpc": "1.0", "id": 9, "result": {}}),  # bad version
            httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": 10, "result": {"msg": "审计完成"}},
            ),
        ]

        def handler(_req: httpx.Request) -> httpx.Response:
            return queue.pop(0)

        stdout = io.StringIO()
        stderr = io.StringIO()
        requests_to_send = [
            {"jsonrpc": "2.0", "method": "notifications/progress"},  # 202 no id
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},  # 401
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},  # 403
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},  # 404
            {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},  # 502
            {"jsonrpc": "2.0", "id": 5, "method": "tools/list"},  # empty with id
            {"jsonrpc": "2.0", "method": "notifications/other"},  # empty no id
            {"jsonrpc": "2.0", "id": 6, "method": "tools/list"},  # non-JSON
            {"jsonrpc": "2.0", "id": 7, "method": "tools/list"},  # list JSON
            {"jsonrpc": "2.0", "id": 8, "method": "tools/list"},  # wrong jsonrpc
            {"jsonrpc": "2.0", "id": 10, "method": "tools/list"},  # valid utf-8
        ]

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            for req in requests_to_send:
                stdio_server._handle_line(
                    json.dumps(req) + "\n",
                    client=client,
                    api_url="http://127.0.0.1:8000/api/v1/mcp",
                    api_token=secret_token,
                    stdout=stdout,
                    stderr=stderr,
                )

        assert queue == []
        responses = _read_jsonl(stdout)
        by_id = {r["id"]: r for r in responses}
        assert len(responses) == 9
        assert by_id[1]["error"]["code"] == PERMISSION_DENIED
        assert "HTTP 401" in by_id[1]["error"]["message"]
        assert by_id[2]["error"]["code"] == PERMISSION_DENIED
        assert "HTTP 403" in by_id[2]["error"]["message"]
        assert by_id[3]["error"]["code"] == NOT_FOUND
        assert "HTTP 404" in by_id[3]["error"]["message"]
        assert by_id[4]["error"]["code"] == INTERNAL_ERROR
        assert "HTTP 502" in by_id[4]["error"]["message"]
        assert by_id[5]["error"]["code"] == INTERNAL_ERROR
        assert "Empty response" in by_id[5]["error"]["message"]
        assert by_id[6]["error"]["code"] == INTERNAL_ERROR
        assert "Invalid JSON response" in by_id[6]["error"]["message"]
        assert by_id[7]["error"]["code"] == INTERNAL_ERROR
        assert "Invalid JSON-RPC response" in by_id[7]["error"]["message"]
        assert by_id[8]["error"]["code"] == INTERNAL_ERROR
        assert "Invalid JSON-RPC response" in by_id[8]["error"]["message"]
        assert by_id[10]["result"] == {"msg": "审计完成"}
        assert "审计完成" in stdout.getvalue()
        assert "returned status 502" in stderr.getvalue()
        assert "non-JSON response" in stderr.getvalue()

    def test_handle_line_transport_error_redacts_token_and_host_paths(self):
        secret_token = "sk-proj-TransportSecretToken1234567890"

        def fail_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout(
                f"timed out Authorization: Bearer {secret_token} unix:///Users/bob/docker.sock",
                request=request,
            )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with httpx.Client(transport=httpx.MockTransport(fail_handler)) as client:
            stdio_server._handle_line(
                json.dumps({"jsonrpc": "2.0", "id": "t-1", "method": "tools/list"}) + "\n",
                client=client,
                api_url="http://127.0.0.1:8000/api/v1/mcp",
                api_token=secret_token,
                stdout=stdout,
                stderr=stderr,
            )

        responses = _read_jsonl(stdout)
        assert len(responses) == 1
        assert responses[0]["id"] == "t-1"
        assert responses[0]["error"]["code"] == INTERNAL_ERROR
        assert secret_token not in responses[0]["error"]["message"]
        assert "/Users/bob" not in responses[0]["error"]["message"]
        assert "unix://" not in responses[0]["error"]["message"]
        err_text = stderr.getvalue()
        assert "MCP HTTP transport error" in err_text
        assert secret_token not in err_text
        assert "/Users/bob" not in err_text

    def test_run_stdio_server_real_loopback_http_bridge_and_env_resolution(self, monkeypatch):
        expected_token = "bridge-real-token-abc"
        received: list[tuple[str | None, dict[str, Any]]] = []

        class MCPHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                auth = self.headers.get("Authorization")
                received.append((auth, body))

                if auth != f"Bearer {expected_token}":
                    self.send_response(401)
                    self.end_headers()
                    return
                if body.get("method") == "notifications/initialized" and "id" not in body:
                    self.send_response(202)
                    self.end_headers()
                    return
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "result": {"echo_method": body.get("method")},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        server = ThreadingHTTPServer(("127.0.0.1", 0), MCPHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/api/v1/mcp"
            monkeypatch.setenv("SHADOWLENS_API_URL", f"  {url}  ")
            monkeypatch.setenv("SHADOWLENS_API_TOKEN", f" {expected_token} ")

            stdin_data = "\n".join(
                [
                    "",
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                    "{broken",
                ]
            ) + "\n"
            stdout = io.StringIO()
            stderr = io.StringIO()

            exit_code = stdio_server.run_stdio_server(
                stdin=io.StringIO(stdin_data),
                stdout=stdout,
                stderr=stderr,
                timeout=5.0,
            )

            assert exit_code == 0
            assert stderr.getvalue() == ""
            responses = _read_jsonl(stdout)
            assert len(responses) == 3
            assert responses[0] == {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"echo_method": "initialize"},
            }
            assert responses[1] == {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"echo_method": "tools/list"},
            }
            assert responses[2]["error"]["code"] == PARSE_ERROR
            assert len(received) == 3
            assert all(auth == f"Bearer {expected_token}" for auth, _ in received)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_run_stdio_server_uses_sys_stdio_defaults_when_streams_omitted(self, monkeypatch):
        monkeypatch.delenv("SHADOWLENS_API_URL", raising=False)
        monkeypatch.delenv("SHADOWLENS_API_TOKEN", raising=False)
        fake_in = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": "p1", "method": "ping"}) + "\n")
        fake_out = io.StringIO()
        fake_err = io.StringIO()
        monkeypatch.setattr(sys, "stdin", fake_in)
        monkeypatch.setattr(sys, "stdout", fake_out)
        monkeypatch.setattr(sys, "stderr", fake_err)

        rc = stdio_server.run_stdio_server()
        assert rc == 0
        assert _read_jsonl(fake_out) == [{"jsonrpc": "2.0", "id": "p1", "result": {}}]
        assert fake_err.getvalue() == ""


# ---------------------------------------------------------------------------
# 2. app/mcp/tool_handlers/core_queries.py
# ---------------------------------------------------------------------------


class TestCoreQueriesProjectsAndFindings:
    async def test_list_projects_tenant_scoping_roles_pagination_url_redaction_and_like_escaping(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            t0 = datetime(2026, 1, 1, tzinfo=UTC)
            p_special = Project(
                id="proj-special",
                name="alpha_100%\\core",
                description="Special chars project",
                source_type="repository",
                repository_type="github",
                repository_url="https://alice:ghp_SuperSecretToken999@github.com/acme/core.git",
                default_branch="main",
                owner_id="owner",
                is_active=True,
                created_at=t0 + timedelta(minutes=3),
            )
            p_decoy = Project(
                id="proj-decoy",
                name="alphaX100Ycore",
                source_type="zip",
                owner_id="owner",
                is_active=True,
                created_at=t0 + timedelta(minutes=2),
            )
            p_inactive = Project(
                id="proj-inactive",
                name="alpha_100%\\archived",
                source_type="zip",
                owner_id="owner",
                is_active=False,
                created_at=t0 + timedelta(minutes=4),
            )
            p_other = Project(
                id="proj-outsider",
                name="outsider-private",
                source_type="zip",
                owner_id="outsider",
                is_active=True,
                created_at=t0 + timedelta(minutes=1),
            )
            db.add_all([p_special, p_decoy, p_inactive, p_other])
            db.add_all(
                [
                    ProjectMember(
                        project_id="proj-special", user_id="viewer", role="viewer"
                    ),
                    ProjectMember(
                        project_id="proj-special", user_id="member", role="member"
                    ),
                ]
            )
            await db.commit()

            # SQL LIKE wildcard escaping: '%' and '_' and '\' match literally, not proj-decoy
            res_search = await _exec_list_projects({"search": "100%\\"}, db, users["owner"])
            assert res_search["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
            assert res_search["total"] == 1
            assert [p["id"] for p in res_search["projects"]] == ["proj-special"]
            assert res_search["projects"][0]["repository_url"] == "https://github.com/acme/core.git"
            assert "ghp_SuperSecretToken999" not in str(res_search)
            assert res_search["projects"][0]["current_user_role"] == "owner"

            # Pagination: owner sees 2 active owned projects, limit=1 returns newest first
            res_page = await _exec_list_projects({"limit": 1}, db, users["owner"])
            assert res_page["total"] == 2
            assert len(res_page["projects"]) == 1
            assert res_page["projects"][0]["id"] == "proj-special"

            # Viewer sees only shared project with resolved member role="viewer"
            res_viewer = await _exec_list_projects({}, db, users["viewer"])
            assert res_viewer["total"] == 1
            assert res_viewer["projects"][0]["id"] == "proj-special"
            assert res_viewer["projects"][0]["current_user_role"] == "viewer"

            # System admin sees all active projects across tenants (excludes inactive)
            res_admin = await _exec_list_projects({}, db, users["system_admin"])
            assert res_admin["total"] == 3
            assert {p["id"] for p in res_admin["projects"]} == {
                "proj-special",
                "proj-decoy",
                "proj-outsider",
            }
            assert all(p["current_user_role"] == "system_admin" for p in res_admin["projects"])

            # Outsider only sees own project, never owner's
            res_outsider = await _exec_list_projects({}, db, users["outsider"])
            assert [p["id"] for p in res_outsider["projects"]] == ["proj-outsider"]

            # Limit bounds validation
            with pytest.raises(MCPError) as exc_low:
                await _exec_list_projects({"limit": 0}, db, users["owner"])
            assert exc_low.value.code == INVALID_PARAMS
            with pytest.raises(MCPError) as exc_high:
                await _exec_list_projects({"limit": 201}, db, users["owner"])
            assert exc_high.value.code == INVALID_PARAMS

    async def test_get_project_findings_combined_sorting_filters_pagination_clamping_and_rbac(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            t0 = datetime(2026, 2, 1, tzinfo=UTC)
            proj_a = Project(id="pf-proj-a", name="Proj A", source_type="zip", owner_id="owner")
            proj_b = Project(id="pf-proj-b", name="Proj B", source_type="zip", owner_id="outsider")
            db.add_all([proj_a, proj_b])
            db.add(ProjectMember(project_id="pf-proj-a", user_id="viewer", role="viewer"))

            ag_task_a = AgentTask(
                id="pf-ag-a",
                project_id="pf-proj-a",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
            )
            ag_task_b = AgentTask(
                id="pf-ag-b",
                project_id="pf-proj-b",
                created_by="outsider",
                status=AgentTaskStatus.COMPLETED,
            )
            au_task_a = AuditTask(
                id="pf-au-a",
                project_id="pf-proj-a",
                created_by="owner",
                task_type="repository",
                status="completed",
            )
            db.add_all([ag_task_a, ag_task_b, au_task_a])

            db.add_all(
                [
                    AgentFinding(
                        id="af-low",
                        task_id="pf-ag-a",
                        vulnerability_type="info_leak",
                        severity="low",
                        title="Low Agent Issue",
                        file_path="/Users/dev/repo/src/low.py",
                        line_start=10,
                        line_end=12,
                        status="new",
                        created_at=t0 + timedelta(minutes=5),
                    ),
                    AgentFinding(
                        id="af-crit",
                        task_id="pf-ag-a",
                        vulnerability_type="sql_injection",
                        severity="critical",
                        title="SQLi with sk-proj-SecretKeyLeak1234567890",
                        file_path="/Users/dev/repo/src/db.py",
                        line_start=42,
                        line_end=45,
                        status="confirmed",
                        critic_verdict=CriticVerdict.ACCEPTED,
                        finding_metadata={"grounding_status": "grounded"},
                        created_at=t0 + timedelta(minutes=1),
                    ),
                    AgentFinding(
                        id="af-other-tenant",
                        task_id="pf-ag-b",
                        vulnerability_type="rce",
                        severity="critical",
                        title="Outsider Finding",
                        file_path="secret.py",
                        status="new",
                        created_at=t0 + timedelta(minutes=6),
                    ),
                    AuditIssue(
                        id="ai-high",
                        task_id="pf-au-a",
                        file_path="/Users/dev/repo/src/views.py",
                        line_number=21,
                        line_end=25,
                        issue_type="xss",
                        severity="high",
                        title="Reflected XSS",
                        status="confirmed",
                        grounding_status="grounded",
                        created_at=t0 + timedelta(minutes=3),
                    ),
                    AuditIssue(
                        id="ai-med",
                        task_id="pf-au-a",
                        file_path="src/utils.py",
                        line_number=8,
                        issue_type="weak_crypto",
                        severity="medium",
                        title="MD5 Usage",
                        status="open",
                        created_at=t0 + timedelta(minutes=2),
                    ),
                ]
            )
            await db.commit()

            # Outsider denied VIEW on proj_a
            with pytest.raises(MCPError) as exc_denied:
                await _exec_get_project_findings({"project_id": "pf-proj-a"}, db, users["outsider"])
            assert exc_denied.value.code == PERMISSION_DENIED

            # Invalid severity filter rejected
            with pytest.raises(MCPError) as exc_sev:
                await _exec_get_project_findings(
                    {"project_id": "pf-proj-a", "severity": "blocker"}, db, users["viewer"]
                )
            assert exc_sev.value.code == INVALID_PARAMS

            # Combined query through execute_tool_payload verifies severity sort + redaction + tenant isolation
            all_res = await mcp_tools.execute_tool_payload(
                "get_project_findings",
                {"project_id": "pf-proj-a", "limit": 999},  # clamp_max=True clamps to 100
                db,
                users["viewer"],
            )
            assert all_res["total"] == 4
            assert all_res["returned"] == 4
            assert [f["id"] for f in all_res["findings"]] == [
                "af-crit",
                "ai-high",
                "ai-med",
                "af-low",
            ]
            assert [f["finding_kind"] for f in all_res["findings"]] == [
                "agent_finding",
                "audit_issue",
                "audit_issue",
                "agent_finding",
            ]
            assert "af-other-tenant" not in {f["id"] for f in all_res["findings"]}
            assert "sk-proj-SecretKeyLeak1234567890" not in json.dumps(all_res)
            assert "/Users/dev" not in json.dumps(all_res)

            # Pagination returns top-2 by severity while preserving accurate total
            paged = await _exec_get_project_findings(
                {"project_id": "pf-proj-a", "limit": 2}, db, users["owner"]
            )
            assert paged["total"] == 4
            assert paged["returned"] == 2
            assert [f["id"] for f in paged["findings"]] == ["af-crit", "ai-high"]

            # Case-insensitive severity + status filters across both tables
            filtered = await _exec_get_project_findings(
                {"project_id": "pf-proj-a", "severity": "HIGH", "status": "CONFIRMED"},
                db,
                users["owner"],
            )
            assert filtered["total"] == 1
            assert [f["id"] for f in filtered["findings"]] == ["ai-high"]

            status_only = await _exec_get_project_findings(
                {"project_id": "pf-proj-a", "status": "confirmed"}, db, users["owner"]
            )
            assert status_only["total"] == 2
            assert [f["id"] for f in status_only["findings"]] == ["af-crit", "ai-high"]

    async def test_get_finding_evidence_agent_and_audit_validation_rbac_and_redaction(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj = Project(id="ev-proj", name="Evidence Proj", source_type="zip", owner_id="owner")
            ag_task = AgentTask(
                id="ev-ag-task",
                project_id="ev-proj",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
            )
            au_task = AuditTask(
                id="ev-au-task",
                project_id="ev-proj",
                created_by="owner",
                task_type="repository",
                status="completed",
            )
            finding = AgentFinding(
                id="ev-af-1",
                task_id="ev-ag-task",
                vulnerability_type="command_injection",
                severity="critical",
                title="OS Command Injection",
                description="Unsanitized command input",
                file_path="/Users/alice/work/app/runner.py",
                line_start=15,
                line_end=16,
                code_snippet="cmd = request.args['cmd']\nos.system(cmd)",
                fix_code="cmd = request.args['cmd']\nsubprocess.run(['echo', cmd], check=True)",
                fix_description="Use subprocess.run with argument list.",
                suggestion="Fallback suggestion",
                source="request.args['cmd']",
                sink="os.system(cmd)",
                evidence_chain=[{"role": "sink", "file": "app/runner.py", "line": 16}],
                counter_evidence=[],
                finding_metadata={"grounding_status": "grounded"},
                hard_gate_passed=True,
                critic_verdict=CriticVerdict.ACCEPTED,
                critic_confidence=0.95,
                verification_tier=VerificationTier.TIER_B_SCRIPT,
                is_verified=True,
                status="confirmed",
            )
            issue = AuditIssue(
                id="ev-ai-1",
                task_id="ev-au-task",
                file_path="/Users/alice/work/app/login.py",
                line_number=30,
                line_end=31,
                issue_type="hardcoded_secret",
                severity="high",
                title=None,
                message="Hardcoded API key",
                description=None,
                code_snippet="API_KEY = 'sk-proj-HardcodedSecret1234567890'",
                fix_code="API_KEY = os.environ['API_KEY']",
                suggestion="Load from environment variable.",
                grounding_status="grounded",
                confidence=0.9,
                status="open",
            )
            db.add_all([proj, ag_task, au_task, finding, issue])
            await db.commit()

            # Invalid finding_kind -> INVALID_PARAMS
            with pytest.raises(MCPError) as exc_kind:
                await _exec_get_finding_evidence(
                    {"finding_kind": "cve", "finding_id": "ev-af-1"}, db, users["owner"]
                )
            assert exc_kind.value.code == INVALID_PARAMS

            # Missing agent_finding & audit_issue -> NOT_FOUND
            with pytest.raises(MCPError) as exc_nf_af:
                await _exec_get_finding_evidence(
                    {"finding_kind": "agent_finding", "finding_id": "missing"}, db, users["owner"]
                )
            assert exc_nf_af.value.code == NOT_FOUND
            with pytest.raises(MCPError) as exc_nf_ai:
                await _exec_get_finding_evidence(
                    {"finding_kind": "audit_issue", "finding_id": "missing"}, db, users["owner"]
                )
            assert exc_nf_ai.value.code == NOT_FOUND

            # Outsider denied on both kinds
            for kind, fid in (("agent_finding", "ev-af-1"), ("audit_issue", "ev-ai-1")):
                with pytest.raises(MCPError) as exc_perm:
                    await _exec_get_finding_evidence(
                        {"finding_kind": kind, "finding_id": fid}, db, users["outsider"]
                    )
                assert exc_perm.value.code == PERMISSION_DENIED

            # Agent finding full evidence + anchored snippet + unified diff
            af_ev = await mcp_tools.execute_tool_payload(
                "get_finding_evidence",
                {"finding_kind": "agent_finding", "finding_id": "ev-af-1"},
                db,
                users["owner"],
            )
            assert af_ev["finding_kind"] == "agent_finding"
            assert af_ev["grounding_status"] == "grounded"
            assert af_ev["remediation"] == "Use subprocess.run with argument list."
            assert af_ev["anchored_code_snippet"].startswith("L15: cmd = request.args['cmd']")
            assert "L16: os.system(cmd)" in af_ev["anchored_code_snippet"]
            assert "-os.system(cmd)" in af_ev["diff"]
            assert "+subprocess.run(['echo', cmd], check=True)" in af_ev["diff"]
            assert "/Users/alice" not in af_ev["file_path"]
            assert af_ev["is_verified"] is True

            # Audit issue evidence + message fallback + secret redaction
            ai_ev = await mcp_tools.execute_tool_payload(
                "get_finding_evidence",
                {"finding_kind": "audit_issue", "finding_id": "ev-ai-1"},
                db,
                users["owner"],
            )
            assert ai_ev["finding_kind"] == "audit_issue"
            assert ai_ev["title"] == "Hardcoded API key"
            assert ai_ev["description"] == "Hardcoded API key"
            assert ai_ev["line_start"] == 30
            assert ai_ev["anchored_code_snippet"].startswith("L30: ")
            assert ai_ev["diff"] is not None
            assert "sk-proj-HardcodedSecret1234567890" not in json.dumps(ai_ev)
            assert "/Users/alice" not in json.dumps(ai_ev)

    async def test_get_engine_health_real_output_redacts_host_paths_and_notice(self, rbac_sessions):
        payload = await _exec_get_engine_health()
        assert payload["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        async with rbac_sessions() as db:
            users = await _load_users(db)
            wrapped = await mcp_tools.call_tool("get_engine_health", {}, db, users["owner"])
        sanitized = wrapped["structuredContent"]
        serialized = wrapped["content"][0]["text"]
        assert json.loads(serialized) == sanitized
        assert sanitized["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
        assert "unix://" not in serialized
        assert "/Users/" not in serialized


class TestCoreQueriesRouteMatrix:
    async def test_get_route_matrix_zip_success_missing_and_corrupt_archive_and_rbac(
        self, rbac_sessions, tmp_path
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj_ok = Project(id="rm-zip-ok", name="RM Zip OK", source_type="zip", owner_id="owner")
            proj_missing = Project(
                id="rm-zip-miss", name="RM Zip Missing", source_type="zip", owner_id="owner"
            )
            proj_bad = Project(
                id="rm-zip-bad", name="RM Zip Corrupt", source_type="zip", owner_id="owner"
            )
            db.add_all([proj_ok, proj_missing, proj_bad])
            await db.commit()

            # Outsider denied
            with pytest.raises(MCPError) as exc_perm:
                await _exec_get_route_matrix({"project_id": "rm-zip-ok"}, db, users["outsider"])
            assert exc_perm.value.code == PERMISSION_DENIED

            # Save a real FastAPI app ZIP
            await _save_zip_files(
                tmp_path,
                "rm-zip-ok",
                "owner",
                {
                    "api/routes.py": (
                        "from fastapi import Depends, FastAPI\n"
                        "app = FastAPI()\n"
                        "@app.get('/health')\n"
                        "async def health():\n"
                        "    return {'ok': True}\n"
                        "@app.delete('/api/items/{item_id}')\n"
                        "async def delete_item(item_id: str):\n"
                        "    return {'deleted': item_id}\n"
                    )
                },
            )
            res_ok = await _exec_get_route_matrix({"project_id": "rm-zip-ok"}, db, users["owner"])
            assert res_ok["untrusted_data_notice"] == UNTRUSTED_DATA_NOTICE
            assert res_ok["source_type"] == "zip"
            paths = {r["path"] for r in res_ok["routes"]}
            assert "/health" in paths
            assert "/api/items/{item_id}" in paths

            # Missing ZIP archive -> empty route matrix (graceful FileNotFoundError)
            res_miss = await _exec_get_route_matrix(
                {"project_id": "rm-zip-miss"}, db, users["owner"]
            )
            assert res_miss["routes"] == []
            assert res_miss["summary"]["total_routes"] == 0

            # Corrupt non-ZIP bytes stored on disk -> MCPError(-32603)
            bad_file = tmp_path / "corrupt.zip"
            bad_file.write_bytes(b"NOT_A_VALID_ZIP_FILE_CONTENT")
            await zip_storage.save_project_zip(
                "rm-zip-bad", str(bad_file), "corrupt.zip", owner_id="owner"
            )
            with pytest.raises(MCPError) as exc_bad:
                await _exec_get_route_matrix({"project_id": "rm-zip-bad"}, db, users["owner"])
            assert exc_bad.value.code == INTERNAL_ERROR
            assert "Failed to analyze project archive" in exc_bad.value.message

    async def test_get_route_matrix_repository_missing_url_ssrf_and_unknown_source_type(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            p_empty_url = Project(
                id="rm-repo-empty",
                name="Repo Empty URL",
                source_type="repository",
                repository_url=None,
                owner_id="owner",
            )
            p_ssrf = Project(
                id="rm-repo-ssrf",
                name="Repo SSRF",
                source_type="repository",
                repository_type="other",
                repository_url="http://127.0.0.1:8080/internal/secret.git",
                owner_id="owner",
            )
            p_unknown = Project(
                id="rm-unknown-src",
                name="Unknown Source",
                source_type="manual",
                owner_id="owner",
            )
            db.add_all([p_empty_url, p_ssrf, p_unknown])
            await db.commit()

            # Repository without repository_url -> empty matrix
            res_empty = await _exec_get_route_matrix(
                {"project_id": "rm-repo-empty"}, db, users["owner"]
            )
            assert res_empty["routes"] == []

            # Disallowed/loopback repository_url blocked by real validate_git_url
            with pytest.raises(MCPError) as exc_ssrf:
                await _exec_get_route_matrix({"project_id": "rm-repo-ssrf"}, db, users["owner"])
            assert exc_ssrf.value.code == INVALID_PARAMS
            assert "disallowed repository URL" in exc_ssrf.value.message

            # Unknown source_type -> empty matrix
            res_unknown = await _exec_get_route_matrix(
                {"project_id": "rm-unknown-src"}, db, users["owner"]
            )
            assert res_unknown["routes"] == []

    async def test_get_route_matrix_repository_success_decrypts_config_and_cleans_workspace(
        self, rbac_sessions, tmp_path, public_git_dns, monkeypatch
    ):
        staged_dir = tmp_path / "staged-repo"
        staged_dir.mkdir()
        (staged_dir / "server.py").write_text(
            "from fastapi import Depends, FastAPI\n"
            "app = FastAPI()\n"
            "@app.get('/api/v1/orders')\n"
            "async def list_orders(u=Depends(get_current_user)):\n"
            "    return []\n",
            encoding="utf-8",
        )

        captured_load_kwargs: dict[str, Any] = {}
        cleaned_ids: list[str] = []

        async def fake_load_workspace(project: Project, task_id: str, **kwargs: Any):
            captured_load_kwargs["task_id"] = task_id
            captured_load_kwargs.update(kwargs)
            return staged_dir, "main"

        def fake_cleanup(task_id: str) -> None:
            cleaned_ids.append(task_id)

        monkeypatch.setattr(workspace_loader, "load_project_workspace", fake_load_workspace)
        monkeypatch.setattr(workspace_loader, "cleanup_workspace", fake_cleanup)

        ssh_key_plain = "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST_KEY_MATERIAL_XYZ\n-----END OPENSSH PRIVATE KEY-----"
        bb_token_plain = "bb_alice:bb_app_pass_secret_42"
        encrypted_cfg = encrypt_config(
            {
                "bitbucketToken": bb_token_plain,
                "sshPrivateKey": encrypt_sensitive_data(ssh_key_plain),
            },
            SENSITIVE_OTHER_FIELDS,
        )

        async with rbac_sessions() as db:
            users = await _load_users(db)
            db.add(UserConfig(user_id="owner", other_config=json.dumps(encrypted_cfg)))
            proj = Project(
                id="rm-repo-bb",
                name="Bitbucket Repo",
                source_type="repository",
                repository_type="bitbucket",
                repository_url="https://urluser:urlpass@bitbucket.org/acme/service.git",
                default_branch="develop",
                owner_id="owner",
            )
            db.add(proj)
            await db.commit()

            res = await _exec_get_route_matrix({"project_id": "rm-repo-bb"}, db, users["owner"])
            assert res["source_type"] == "repository"
            assert any(r["path"] == "/api/v1/orders" for r in res["routes"])
            assert captured_load_kwargs["branch_name"] == "develop"
            assert captured_load_kwargs["bitbucket_token"] == bb_token_plain
            assert captured_load_kwargs["github_token"] is None
            assert captured_load_kwargs["ssh_private_key"] == ssh_key_plain
            assert cleaned_ids == [captured_load_kwargs["task_id"]]

    async def test_get_route_matrix_repository_failure_redacts_all_secrets_and_tmp_paths(
        self, rbac_sessions, tmp_path, public_git_dns, monkeypatch
    ):
        staged_dir = tmp_path / "ws-leak-dir"
        staged_dir.mkdir()
        cleaned_ids: list[str] = []

        bb_token_plain = "bb_user_leak:bb_pass_leak_999"
        ssh_key_plain = "SSH_PRIVATE_SECRET_MARKER_888"
        encrypted_cfg = encrypt_config(
            {
                "bitbucketToken": bb_token_plain,
                "sshPrivateKey": ssh_key_plain,
            },
            SENSITIVE_OTHER_FIELDS,
        )

        async def load_ok(_project: Project, task_id: str, **_kwargs: Any):
            return staged_dir

        def cleanup_track(task_id: str) -> None:
            cleaned_ids.append(task_id)

        # Case 1: load succeeds (workspace_path is set -> hits line 506), then extract fails
        # with workspace_path, userinfo, split user:pass parts, and ssh key in the error text.
        def exploding_extract(_path: Path) -> dict[str, Any]:
            raise RuntimeError(
                f"parse failed at {staged_dir}/app.py with bb_pass_leak_999 "
                f"url_secret_pwd {ssh_key_plain}"
            )

        monkeypatch.setattr(workspace_loader, "load_project_workspace", load_ok)
        monkeypatch.setattr(workspace_loader, "cleanup_workspace", cleanup_track)
        monkeypatch.setattr(route_matrix_svc, "extract_route_matrix", exploding_extract)

        async with rbac_sessions() as db:
            users = await _load_users(db)
            db.add(UserConfig(user_id="owner", other_config=json.dumps(encrypted_cfg)))
            proj = Project(
                id="rm-repo-err",
                name="Bitbucket Error Repo",
                source_type="repository",
                repository_type="bitbucket",
                repository_url="https://url_usr:url_secret_pwd@bitbucket.org/acme/err.git",
                owner_id="owner",
            )
            db.add(proj)
            await db.commit()

            with pytest.raises(MCPError) as exc1:
                await _exec_get_route_matrix({"project_id": "rm-repo-err"}, db, users["owner"])
            assert exc1.value.code == INTERNAL_ERROR
            msg1 = exc1.value.message
            assert str(staged_dir) not in msg1
            assert "bb_pass_leak_999" not in msg1
            assert "url_secret_pwd" not in msg1
            assert ssh_key_plain not in msg1
            assert len(cleaned_ids) == 1

            # Case 2: error still contains a literal /tmp/ path -> collapses to generic message
            def exploding_tmp(_path: Path) -> dict[str, Any]:
                raise RuntimeError("git index corrupted at /tmp/git-clone-abc/pack")

            monkeypatch.setattr(route_matrix_svc, "extract_route_matrix", exploding_tmp)
            with pytest.raises(MCPError) as exc2:
                await _exec_get_route_matrix({"project_id": "rm-repo-err"}, db, users["owner"])
            assert exc2.value.code == INTERNAL_ERROR
            assert exc2.value.message == "Failed to analyze repository."
            assert len(cleaned_ids) == 2

            # Case 3: load_project_workspace fails before workspace_path is set (and user has no UserConfig)
            gh_proj = Project(
                id="rm-repo-clone-fail",
                name="Clone Fail Repo",
                source_type="repository",
                repository_type="github",
                repository_url="https://ghuser:ghp_CloneSecret987654321@github.com/acme/fail.git",
                owner_id="member",
            )
            db.add(gh_proj)
            await db.commit()

            async def failing_clone(_project: Project, task_id: str, **_kwargs: Any):
                raise RuntimeError(
                    f"clone failed for {task_id} with ghp_CloneSecret987654321"
                )

            monkeypatch.setattr(workspace_loader, "load_project_workspace", failing_clone)
            with pytest.raises(MCPError) as exc3:
                await _exec_get_route_matrix(
                    {"project_id": "rm-repo-clone-fail"}, db, users["member"]
                )
            assert exc3.value.code == INTERNAL_ERROR
            assert "ghp_CloneSecret987654321" not in exc3.value.message
            assert "[WORKSPACE]" in exc3.value.message
            assert len(cleaned_ids) == 3

            # Case 4: UserConfig without sshPrivateKey still loads repository cleanly
            db.add(
                UserConfig(
                    user_id="member",
                    other_config=json.dumps(
                        encrypt_config({"githubToken": "ghp_NoSshKeyToken123456"}, SENSITIVE_OTHER_FIELDS)
                    ),
                )
            )
            await db.commit()
            monkeypatch.setattr(workspace_loader, "load_project_workspace", load_ok)
            monkeypatch.setattr(
                route_matrix_svc, "extract_route_matrix", lambda _p: route_matrix_svc.empty_route_matrix()
            )
            res_no_ssh = await _exec_get_route_matrix(
                {"project_id": "rm-repo-clone-fail"}, db, users["member"]
            )
            assert res_no_ssh["routes"] == []
            assert len(cleaned_ids) == 4


# ---------------------------------------------------------------------------
# 3. app/mcp/tool_handlers/sca_and_variants.py
# ---------------------------------------------------------------------------


class TestScaAndVariants:
    def test_normalize_sca_entry_unknown_reachability_and_root_stripping(self, tmp_path):
        ws_root = tmp_path / "ws-sca"
        entry = _normalize_sca_entry(
            {
                "id": "CVE-2020-14343",
                "ecosystem": "PyPI",
                "package": "pyyaml",
                "installed_version": "5.3.1",
                "fixed_version": "5.4",
                "severity": "CRITICAL",
                "cvss": 9.8,
                "cwe_ids": ["CWE-502"],
                "manifest_path": f"{ws_root}/requirements.txt",
                "summary": f"Found in {ws_root}/requirements.txt",
                "remediation": f"Upgrade inside {ws_root}",
                "reachability": "invalid_value",
                "reachability_evidence": [f"{ws_root}/app/loader.py:12", "   "],
                "reachability_reason": f"Called at {ws_root}/app/loader.py",
            },
            roots=(ws_root,),
        )
        assert entry["reachability"] == "unreachable"
        assert entry["severity"] == "critical"
        assert entry["manifest_path"] == "requirements.txt"
        assert entry["reachability_evidence"] == ["app/loader.py:12"]
        assert str(ws_root) not in entry["summary"]
        assert str(ws_root) not in entry["remediation"]
        assert str(ws_root) not in entry["reachability_reason"]

        # Non-list reachability_evidence safely normalizes to empty list
        entry2 = _normalize_sca_entry({"id": "CVE-1", "reachability_evidence": "not-a-list"})
        assert entry2["reachability_evidence"] == []
        assert entry2["reachability"] == "unreachable"

    def test_live_reachable_sca_sync_empty_and_real_three_tier_classification(self, tmp_path):
        # Empty workspace with no vulnerable dependencies -> []
        empty_ws = tmp_path / "empty-ws"
        empty_ws.mkdir()
        (empty_ws / "app.py").write_text("def hello():\n    return 'ok'\n", encoding="utf-8")
        assert _live_reachable_sca_sync(empty_ws, (empty_ws,)) == []

        # Real workspace exercising reachable (pyyaml), imported_only (requests), unreachable (jinja2)
        real_ws = tmp_path / "real-sca-ws"
        real_ws.mkdir()
        (real_ws / "requirements.txt").write_text(
            "pyyaml==5.3.1\nrequests==2.28.0\njinja2==3.1.2\n",
            encoding="utf-8",
        )
        (real_ws / "service.py").write_text(
            "import yaml\n"
            "import requests\n\n"
            "def parse_config(raw: str):\n"
            "    return yaml.load(raw, Loader=yaml.Loader)\n",
            encoding="utf-8",
        )

        results = _live_reachable_sca_sync(real_ws, (real_ws,))
        assert results
        by_pkg = {item["package"].lower(): item["reachability"] for item in results}
        assert by_pkg["pyyaml"] == "reachable"
        assert by_pkg["requests"] == "imported_only"
        assert by_pkg["jinja2"] == "unreachable"

        # Verify sorting: reachable entries precede imported_only, which precede unreachable
        ranks = [{"reachable": 3, "imported_only": 2, "unreachable": 1}[r["reachability"]] for r in results]
        assert ranks == sorted(ranks, reverse=True)
        # Ensure workspace root is stripped from manifest_path and evidence
        for item in results:
            assert str(real_ws) not in item["manifest_path"]
            for ev in item["reachability_evidence"]:
                assert str(real_ws) not in ev

    async def test_exec_reachable_sca_persisted_filtering_pagination_and_rbac(self, rbac_sessions):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj = Project(id="sca-proj", name="SCA Proj", source_type="zip", owner_id="owner")
            task = AgentTask(
                id="sca-task-1",
                project_id="sca-proj",
                created_by="owner",
                engine_version="v2",
                status=AgentTaskStatus.COMPLETED,
                repo_stats={
                    "recon_model": {
                        "dependency_cves": [
                            {
                                "id": "CVE-2020-14343",
                                "ecosystem": "PyPI",
                                "package": "pyyaml",
                                "installed_version": "5.3.1",
                                "severity": "critical",
                                "reachability": "reachable",
                            },
                            {
                                "id": "CVE-2023-32681",
                                "ecosystem": "PyPI",
                                "package": "requests",
                                "installed_version": "2.28.0",
                                "severity": "medium",
                                "reachability": "imported_only",
                            },
                            {
                                "id": "CVE-2024-22195",
                                "ecosystem": "PyPI",
                                "package": "jinja2",
                                "installed_version": "3.1.2",
                                "severity": "medium",
                                "reachability": "unreachable",
                            },
                            "ignore-non-dict-row",
                        ]
                    }
                },
            )
            db.add_all([proj, task])
            await db.commit()

            # Missing both project_id and task_id -> INVALID_PARAMS
            with pytest.raises(MCPError) as exc_missing:
                await _exec_shadowlens_reachable_sca({}, db, users["owner"])
            assert exc_missing.value.code == INVALID_PARAMS

            # Invalid reachability filter -> INVALID_PARAMS
            with pytest.raises(MCPError) as exc_reach:
                await _exec_shadowlens_reachable_sca(
                    {"project_id": "sca-proj", "reachability": "maybe"}, db, users["owner"]
                )
            assert exc_reach.value.code == INVALID_PARAMS

            # Outsider denied
            with pytest.raises(MCPError) as exc_perm:
                await _exec_shadowlens_reachable_sca(
                    {"task_id": "sca-task-1"}, db, users["outsider"]
                )
            assert exc_perm.value.code == PERMISSION_DENIED

            # Persisted recon read via task_id with filter & limit=1; summary reflects all 3 CVEs
            res = await _exec_shadowlens_reachable_sca(
                {"task_id": "sca-task-1", "reachability": "REACHABLE", "limit": 1},
                db,
                users["owner"],
            )
            assert res["source"] == "persisted_recon"
            assert res["source_available"] is True
            assert res["reason"] is None
            assert res["summary"] == {
                "total": 3,
                "reachable": 1,
                "imported_only": 1,
                "unreachable": 1,
            }
            assert res["returned"] == 1
            assert [c["id"] for c in res["cves"]] == ["CVE-2020-14343"]

            # Limit clamping (limit=500 clamped to 100) without filter returns all 3
            res_all = await _exec_shadowlens_reachable_sca(
                {"project_id": "sca-proj", "limit": 500}, db, users["owner"]
            )
            assert res_all["returned"] == 3

    async def test_exec_reachable_sca_live_zip_refresh_unavailable_and_error_sanitization(
        self, rbac_sessions, tmp_path, monkeypatch
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj_zip = Project(
                id="sca-live-zip", name="SCA Live Zip", source_type="zip", owner_id="owner"
            )
            proj_no_zip = Project(
                id="sca-missing-zip", name="SCA No Zip", source_type="zip", owner_id="owner"
            )
            proj_repo = Project(
                id="sca-repo",
                name="SCA Repo",
                source_type="repository",
                repository_url="https://github.com/acme/app.git",
                owner_id="owner",
            )
            db.add_all([proj_zip, proj_no_zip, proj_repo])
            await db.commit()

            # Save a real vulnerable Python ZIP
            await _save_zip_files(
                tmp_path,
                "sca-live-zip",
                "owner",
                {
                    "requirements.txt": "pyyaml==5.3.1\njinja2==3.1.2\n",
                    "app/main.py": "import yaml\ndef load_it(s):\n    return yaml.load(s)\n",
                },
            )

            # Live ZIP refresh (no persisted task -> triggers live_zip_refresh automatically)
            res_live = await _exec_shadowlens_reachable_sca(
                {"project_id": "sca-live-zip", "live_refresh": True}, db, users["owner"]
            )
            assert res_live["source"] == "live_zip_refresh"
            assert res_live["source_available"] is True
            assert res_live["summary"]["reachable"] >= 1
            assert res_live["summary"]["unreachable"] >= 1

            # Missing ZIP archive on zip project -> unavailable with ZIP-specific reason
            res_miss = await _exec_shadowlens_reachable_sca(
                {"project_id": "sca-missing-zip", "live_refresh": True}, db, users["owner"]
            )
            assert res_miss["source"] == "unavailable"
            assert res_miss["source_available"] is False
            assert "ZIP archive is not available" in (res_miss["reason"] or "")

            # Non-ZIP repository project -> unavailable with source_type reason
            res_repo = await _exec_shadowlens_reachable_sca(
                {"project_id": "sca-repo", "live_refresh": True}, db, users["owner"]
            )
            assert res_repo["source"] == "unavailable"
            assert res_repo["source_available"] is False
            assert "source_type='repository'" in (res_repo["reason"] or "")

            # Runtime exception during live SCA strips workspace roots and secrets
            def boom_sca(ws_dir: Path, _roots: tuple[Path, ...]) -> list[dict[str, Any]]:
                raise RuntimeError(
                    f"indexer crash at {ws_dir}/requirements.txt token=sk-proj-ScaCrashSecret1234567890"
                )

            monkeypatch.setattr(mcp_tools, "_live_reachable_sca_sync", boom_sca)
            with pytest.raises(MCPError) as exc_boom:
                await _exec_shadowlens_reachable_sca(
                    {"project_id": "sca-live-zip", "live_refresh": True}, db, users["owner"]
                )
            assert exc_boom.value.code == INTERNAL_ERROR
            assert "Failed to run Reachable SCA" in exc_boom.value.message
            assert "shadowlens-mcp-src-" not in exc_boom.value.message
            assert "sk-proj-ScaCrashSecret1234567890" not in exc_boom.value.message

    async def test_variant_sweep_validation_and_cross_project_finding_isolation(self, rbac_sessions):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj_a = Project(id="vs-val-a", name="VS Val A", source_type="zip", owner_id="owner")
            proj_b = Project(id="vs-val-b", name="VS Val B", source_type="zip", owner_id="owner")
            task_b = AgentTask(
                id="vs-task-b",
                project_id="vs-val-b",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
            )
            finding_b = AgentFinding(
                id="vs-finding-b",
                task_id="vs-task-b",
                vulnerability_type="command_injection",
                severity="high",
                title="Cmd injection",
                file_path="cmd.py",
                line_start=3,
                line_end=3,
                code_snippet="subprocess.Popen(user_cmd, shell=True)",
                status="new",
            )
            db.add_all([proj_a, proj_b, task_b, finding_b])
            await db.commit()

            # Missing both finding_id and pattern
            with pytest.raises(MCPError) as exc1:
                await _exec_shadowlens_variant_sweep({"project_id": "vs-val-a"}, db, users["owner"])
            assert exc1.value.code == INVALID_PARAMS

            # Pattern given without project_id or target_project_ids
            with pytest.raises(MCPError) as exc2:
                await _exec_shadowlens_variant_sweep({"pattern": r"os\.system\("}, db, users["owner"])
            assert exc2.value.code == INVALID_PARAMS

            # ReDoS / unsafe custom pattern without finding_id
            with pytest.raises(MCPError) as exc3:
                await _exec_shadowlens_variant_sweep(
                    {"project_id": "vs-val-a", "pattern": "(a+)+$"}, db, users["owner"]
                )
            assert exc3.value.code == INVALID_PARAMS

            # ReDoS / unsafe custom pattern WITH finding_id
            with pytest.raises(MCPError) as exc4:
                await _exec_shadowlens_variant_sweep(
                    {"finding_id": "vs-finding-b", "pattern": "(a+)+$"}, db, users["owner"]
                )
            assert exc4.value.code == INVALID_PARAMS

            # Non-existent finding_id
            with pytest.raises(MCPError) as exc5:
                await _exec_shadowlens_variant_sweep(
                    {"finding_id": "no-such-finding"}, db, users["owner"]
                )
            assert exc5.value.code == NOT_FOUND

            # Cross-project finding mismatch: finding belongs to proj_b, caller specified proj_a
            with pytest.raises(MCPError) as exc6:
                await _exec_shadowlens_variant_sweep(
                    {"project_id": "vs-val-a", "finding_id": "vs-finding-b"}, db, users["owner"]
                )
            assert exc6.value.code == NOT_FOUND
            assert "Finding not found in project" in exc6.value.message

            # Outsider trying to sweep via finding_id alone is denied RBAC on finding's project
            with pytest.raises(MCPError) as exc7:
                await _exec_shadowlens_variant_sweep(
                    {"finding_id": "vs-finding-b"}, db, users["outsider"]
                )
            assert exc7.value.code == PERMISSION_DENIED

    async def test_variant_sweep_by_finding_id_real_zip_and_rbac(self, rbac_sessions, tmp_path):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj = Project(id="vs-find-proj", name="Origin App", source_type="zip", owner_id="owner")
            task = AgentTask(
                id="vs-find-task",
                project_id="vs-find-proj",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
            )
            finding = AgentFinding(
                id="vs-find-1",
                task_id="vs-find-task",
                vulnerability_type="command_injection",
                severity="critical",
                title="Popen Injection",
                file_path="app/exec_a.py",
                line_start=3,
                line_end=3,
                code_snippet="subprocess.Popen(req_cmd, shell=True)",
                status="confirmed",
            )
            db.add_all([proj, task, finding])
            await db.commit()

            await _save_zip_files(
                tmp_path,
                "vs-find-proj",
                "owner",
                {
                    "app/exec_a.py": (
                        "import subprocess\n"
                        "def run_a(req_cmd):\n"
                        "    return subprocess.Popen(req_cmd, shell=True)\n"
                    ),
                    "app/admin_exec.py": (
                        "import subprocess\n"
                        "def run_b(request):\n"
                        "    return subprocess.Popen(request.args['cmd'], shell=True)\n"
                    ),
                },
            )

            # Sweep via finding_id alone (no project_id) derives subprocess.Popen pattern,
            # excludes origin duplicate line (app/exec_a.py:3), and finds variant in app/admin_exec.py
            res = await _exec_shadowlens_variant_sweep(
                {"finding_id": "vs-find-1"}, db, users["owner"]
            )
            assert res["origin_project_id"] == "vs-find-proj"
            assert res["finding_id"] == "vs-find-1"
            assert "Popen" in res["pattern_used"]
            assert res["engine"] == "regex_index"
            assert res["projects_scanned"] == ["vs-find-proj"]
            assert res["projects_skipped"] == []
            assert res["total_matches"] == 1
            assert res["matches"][0]["file_path"] == "app/admin_exec.py"
            assert res["matches"][0]["line_start"] == 3

            # Providing BOTH matching project_id and finding_id succeeds identically
            res_both = await _exec_shadowlens_variant_sweep(
                {"project_id": "vs-find-proj", "finding_id": "vs-find-1"}, db, users["owner"]
            )
            assert res_both["total_matches"] == 1
            assert res_both["matches"][0]["file_path"] == "app/admin_exec.py"

    async def test_variant_sweep_explicit_targets_sibling_projects_rbac_and_error_sanitization(
        self, rbac_sessions, tmp_path, monkeypatch
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            t0 = datetime(2026, 3, 1, tzinfo=UTC)
            p_origin = Project(
                id="vs-origin", name="Origin", source_type="zip", owner_id="owner", updated_at=t0
            )
            p_sibling_ok = Project(
                id="vs-sib-ok",
                name="Sibling OK",
                source_type="zip",
                owner_id="owner",
                updated_at=t0 + timedelta(minutes=2),
            )
            p_sibling_nozip = Project(
                id="vs-sib-nozip",
                name="Sibling Repo",
                source_type="repository",
                owner_id="owner",
                updated_at=t0 + timedelta(minutes=1),
            )
            p_sibling_forbidden_later = Project(
                id="vs-sib-race",
                name="Sibling Race",
                source_type="zip",
                owner_id="owner",
                updated_at=t0 + timedelta(minutes=3),
            )
            p_outsider = Project(
                id="vs-outsider",
                name="Outsider Secret",
                source_type="zip",
                owner_id="outsider",
                updated_at=t0 + timedelta(minutes=4),
            )
            db.add_all(
                [p_origin, p_sibling_ok, p_sibling_nozip, p_sibling_forbidden_later, p_outsider]
            )
            await db.commit()

            await _save_zip_files(
                tmp_path,
                "vs-origin",
                "owner",
                {
                    "api/a.py": "def f(user):\n    return eval(user)\n",
                    "api/b.py": "def g(request):\n    return eval(request.body)\n",
                },
            )
            await _save_zip_files(
                tmp_path,
                "vs-sib-ok",
                "owner",
                {"svc/c.py": "def h(input_val):\n    return eval(input_val)\n"},
            )
            await _save_zip_files(
                tmp_path,
                "vs-outsider",
                "outsider",
                {"priv/x.py": "def secret(x):\n    return eval(x)\n"},
            )

            # Explicit target_project_ids containing unauthorized project -> PERMISSION_DENIED
            with pytest.raises(MCPError) as exc_rbac:
                await _exec_shadowlens_variant_sweep(
                    {
                        "pattern": r"\beval\s*\(",
                        "target_project_ids": ["vs-origin", "vs-outsider"],
                    },
                    db,
                    users["owner"],
                )
            assert exc_rbac.value.code == PERMISSION_DENIED

            # Explicit target_project_ids with duplicates + skipped non-zip + max_matches capping
            res_targets = await _exec_shadowlens_variant_sweep(
                {
                    "pattern": r"\beval\s*\(",
                    "target_project_ids": ["vs-origin", "vs-origin", "vs-sib-ok", "vs-sib-nozip"],
                    "max_matches": 2,
                },
                db,
                users["owner"],
            )
            assert res_targets["projects_scanned"] == ["vs-origin", "vs-sib-ok"]
            assert res_targets["projects_skipped"] == ["vs-sib-nozip"]
            assert res_targets["total_matches"] == 3
            assert res_targets["returned"] == 2

            # include_sibling_projects=True scans accessible siblings, skips outsider's project,
            # AND skips a sibling whose permission check raises HTTPException(403).
            async def gated_require_proj_perm(
                session: AsyncSession,
                project_id: str,
                user: User,
                perm: ProjectPermission,
                **kwargs: Any,
            ):
                if project_id == "vs-sib-race":
                    raise HTTPException(status_code=403, detail="revoked")
                return await require_project_permission(session, project_id, user, perm, **kwargs)

            monkeypatch.setattr(mcp_tools, "require_project_permission", gated_require_proj_perm)
            res_sibs = await _exec_shadowlens_variant_sweep(
                {
                    "project_id": "vs-origin",
                    "pattern": r"\beval\s*\(",
                    "include_sibling_projects": True,
                },
                db,
                users["owner"],
            )
            assert "vs-origin" in res_sibs["projects_scanned"]
            assert "vs-sib-ok" in res_sibs["projects_scanned"]
            assert "vs-sib-nozip" in res_sibs["projects_skipped"]
            assert "vs-sib-race" not in res_sibs["projects_scanned"]
            assert "vs-outsider" not in res_sibs["projects_scanned"]

            # Sweep runtime error strips workspace root and secrets
            def boom_sweep(ws_dir: Path, **_kwargs: Any):
                raise RuntimeError(
                    f"sweep crashed in {ws_dir}/api/a.py bearer=sk-proj-SweepSecret1234567890"
                )

            monkeypatch.setattr(variant_sweeper, "sweep_workspace_variants", boom_sweep)
            with pytest.raises(MCPError) as exc_err:
                await _exec_shadowlens_variant_sweep(
                    {"project_id": "vs-origin", "pattern": r"\beval\s*\("},
                    db,
                    users["owner"],
                )
            assert exc_err.value.code == INTERNAL_ERROR
            assert "Variant sweep failed" in exc_err.value.message
            assert "shadowlens-mcp-src-" not in exc_err.value.message
            assert "sk-proj-SweepSecret1234567890" not in exc_err.value.message

    async def test_variant_sweep_ast_grep_engine_real_subprocess_and_root_stripping(
        self, rbac_sessions, tmp_path, monkeypatch
    ):
        # Create a real executable ast-grep shim that scans cwd and emits valid --json=stream lines
        shim = tmp_path / "ast-grep"
        shim.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            "root = pathlib.Path('.').resolve()\n"
            "for py in sorted(root.rglob('*.py')):\n"
            "    for idx, line in enumerate(py.read_text(encoding='utf-8').splitlines()):\n"
            "        if 'eval(' in line:\n"
            "            print(json.dumps({\n"
            "                'file': str(py.relative_to(root)),\n"
            "                'lines': line,\n"
            "                'range': {'start': {'line': idx}, 'end': {'line': idx}},\n"
            "            }))\n",
            encoding="utf-8",
        )
        shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
        monkeypatch.setattr(variant_sweeper.shutil, "which", lambda cmd: str(shim) if cmd == "ast-grep" else None)

        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj = Project(id="vs-ast-proj", name="AST Proj", source_type="zip", owner_id="owner")
            db.add(proj)
            await db.commit()

            await _save_zip_files(
                tmp_path,
                "vs-ast-proj",
                "owner",
                {
                    "README.md": "# AST demo\n",
                    "handlers/calc.py": "def calc(expr):\n    return eval(expr)\n",
                },
            )

            res = await _exec_shadowlens_variant_sweep(
                {"project_id": "vs-ast-proj", "pattern": "eval($EXPR)"},
                db,
                users["owner"],
            )
            assert res["engine"] == "ast_grep"
            assert res["total_matches"] == 1
            assert res["matches"][0]["file_path"] == "handlers/calc.py"
            assert res["matches"][0]["line_start"] == 2
            assert "shadowlens-mcp-src-" not in res["matches"][0]["snippet"]


# ---------------------------------------------------------------------------
# 4. app/mcp/tool_handlers/triage_and_diff.py
# ---------------------------------------------------------------------------


class TestTriageAndDiff:
    async def test_get_task_diff_agent_auto_baseline_explicit_baseline_exclusions_and_isolation(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            t0 = datetime(2026, 4, 1, tzinfo=UTC)
            proj_a = Project(id="td-proj-a", name="TD A", source_type="zip", owner_id="owner")
            proj_b = Project(id="td-proj-b", name="TD B", source_type="zip", owner_id="owner")
            db.add_all([proj_a, proj_b])

            t_base = AgentTask(
                id="td-ag-base",
                project_id="td-proj-a",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
                created_at=t0,
            )
            t_failed_mid = AgentTask(
                id="td-ag-fail",
                project_id="td-proj-a",
                created_by="owner",
                status=AgentTaskStatus.FAILED,
                created_at=t0 + timedelta(minutes=1),
            )
            t_cur = AgentTask(
                id="td-ag-cur",
                project_id="td-proj-a",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
                created_at=t0 + timedelta(minutes=2),
            )
            t_other_proj = AgentTask(
                id="td-ag-other",
                project_id="td-proj-b",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
                created_at=t0,
            )
            db.add_all([t_base, t_failed_mid, t_cur, t_other_proj])

            db.add_all(
                [
                    # Persistent finding across base & cur
                    AgentFinding(
                        id="td-f-base-persist",
                        task_id="td-ag-base",
                        vulnerability_type="sql_injection",
                        severity="high",
                        title="SQLi in users",
                        file_path="app/users.py",
                        line_start=10,
                        status="new",
                    ),
                    # Fixed finding (only in base)
                    AgentFinding(
                        id="td-f-base-fixed",
                        task_id="td-ag-base",
                        vulnerability_type="xss",
                        severity="medium",
                        title="Old XSS",
                        file_path="app/old.py",
                        line_start=5,
                        status="new",
                    ),
                    # Excluded FP in base (must NOT count as fixed)
                    AgentFinding(
                        id="td-f-base-fp",
                        task_id="td-ag-base",
                        vulnerability_type="ssrf",
                        severity="high",
                        title="FP SSRF",
                        file_path="app/fp.py",
                        line_start=20,
                        status=FindingStatus.FALSE_POSITIVE,
                    ),
                    # Persistent in cur
                    AgentFinding(
                        id="td-f-cur-persist",
                        task_id="td-ag-cur",
                        vulnerability_type="sql_injection",
                        severity="high",
                        title="SQLi in users",
                        file_path="app/users.py",
                        line_start=10,
                        status="new",
                    ),
                    # New finding in cur
                    AgentFinding(
                        id="td-f-cur-new",
                        task_id="td-ag-cur",
                        vulnerability_type="command_injection",
                        severity="critical",
                        title="New RCE",
                        file_path="app/exec.py",
                        line_start=88,
                        status="new",
                    ),
                    # Rejected by critic in cur (must NOT count as new)
                    AgentFinding(
                        id="td-f-cur-rejected",
                        task_id="td-ag-cur",
                        vulnerability_type="path_traversal",
                        severity="high",
                        title="Rejected FP",
                        file_path="app/files.py",
                        line_start=12,
                        critic_verdict=CriticVerdict.REJECTED_FP,
                        status="new",
                    ),
                ]
            )
            await db.commit()

            # Invalid diff kind -> INVALID_PARAMS
            with pytest.raises(MCPError) as exc_kind:
                await _exec_get_task_diff(
                    {"project_id": "td-proj-a", "task_id": "td-ag-cur", "kind": "invalid"},
                    db,
                    users["owner"],
                )
            assert exc_kind.value.code == INVALID_PARAMS

            # Outsider denied
            with pytest.raises(MCPError) as exc_perm:
                await _exec_get_task_diff(
                    {"project_id": "td-proj-a", "task_id": "td-ag-cur"}, db, users["outsider"]
                )
            assert exc_perm.value.code == PERMISSION_DENIED

            # Task from another project rejected as NOT_FOUND
            with pytest.raises(MCPError) as exc_task_nf:
                await _exec_get_task_diff(
                    {"project_id": "td-proj-a", "task_id": "td-ag-other"}, db, users["owner"]
                )
            assert exc_task_nf.value.code == NOT_FOUND

            # Explicit baseline from another project rejected as NOT_FOUND
            with pytest.raises(MCPError) as exc_base_nf:
                await _exec_get_task_diff(
                    {
                        "project_id": "td-proj-a",
                        "task_id": "td-ag-cur",
                        "baseline_task_id": "td-ag-other",
                    },
                    db,
                    users["owner"],
                )
            assert exc_base_nf.value.code == NOT_FOUND

            # Auto-baseline selects td-ag-base (skips td-ag-fail) and excludes FPs/rejected_fp
            res_auto = await _exec_get_task_diff(
                {"project_id": "td-proj-a", "task_id": "td-ag-cur"}, db, users["owner"]
            )
            assert res_auto["kind"] == "agent"
            assert res_auto["baseline_task_id"] == "td-ag-base"
            assert res_auto["summary"]["baseline_total"] == 2
            assert res_auto["summary"]["current_total"] == 2
            assert res_auto["summary"]["new_count"] == 1
            assert res_auto["summary"]["fixed_count"] == 1
            assert res_auto["summary"]["persistent_count"] == 1

            # Explicit baseline works identically
            res_explicit = await _exec_get_task_diff(
                {
                    "project_id": "td-proj-a",
                    "task_id": "td-ag-cur",
                    "baseline_task_id": "td-ag-base",
                },
                db,
                users["owner"],
            )
            assert res_explicit["baseline_task_id"] == "td-ag-base"
            assert res_explicit["summary"] == res_auto["summary"]

            # Earliest task has no prior completed baseline -> baseline_task_id is None
            res_first = await _exec_get_task_diff(
                {"project_id": "td-proj-a", "task_id": "td-ag-base"}, db, users["owner"]
            )
            assert res_first["baseline_task_id"] is None
            assert res_first["summary"]["new_count"] == 2

    async def test_get_task_diff_audit_auto_baseline_explicit_baseline_and_validation(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            t0 = datetime(2026, 4, 2, tzinfo=UTC)
            proj_a = Project(id="tda-proj-a", name="TDA A", source_type="zip", owner_id="owner")
            proj_b = Project(id="tda-proj-b", name="TDA B", source_type="zip", owner_id="owner")
            db.add_all([proj_a, proj_b])

            au_base = AuditTask(
                id="tda-au-base",
                project_id="tda-proj-a",
                created_by="owner",
                task_type="repository",
                status="completed",
                created_at=t0,
            )
            au_cur = AuditTask(
                id="tda-au-cur",
                project_id="tda-proj-a",
                created_by="owner",
                task_type="repository",
                status="completed",
                created_at=t0 + timedelta(minutes=5),
            )
            au_other = AuditTask(
                id="tda-au-other",
                project_id="tda-proj-b",
                created_by="owner",
                task_type="repository",
                status="completed",
                created_at=t0,
            )
            db.add_all([au_base, au_cur, au_other])
            db.add_all(
                [
                    AuditIssue(
                        id="tda-i1",
                        task_id="tda-au-base",
                        file_path="app/a.py",
                        line_number=10,
                        issue_type="xss",
                        severity="high",
                        title="XSS A",
                    ),
                    AuditIssue(
                        id="tda-i2",
                        task_id="tda-au-base",
                        file_path="app/b.py",
                        line_number=20,
                        issue_type="sqli",
                        severity="critical",
                        title="SQLi B",
                    ),
                    AuditIssue(
                        id="tda-i3",
                        task_id="tda-au-cur",
                        file_path="app/a.py",
                        line_number=10,
                        issue_type="xss",
                        severity="high",
                        title="XSS A",
                    ),
                    AuditIssue(
                        id="tda-i4",
                        task_id="tda-au-cur",
                        file_path="app/c.py",
                        line_number=30,
                        issue_type="ssrf",
                        severity="high",
                        title="SSRF C",
                    ),
                ]
            )
            await db.commit()

            # Cross-project task / baseline -> NOT_FOUND
            with pytest.raises(MCPError) as exc_t:
                await _exec_get_task_diff(
                    {"project_id": "tda-proj-a", "task_id": "tda-au-other", "kind": "audit"},
                    db,
                    users["owner"],
                )
            assert exc_t.value.code == NOT_FOUND
            with pytest.raises(MCPError) as exc_b:
                await _exec_get_task_diff(
                    {
                        "project_id": "tda-proj-a",
                        "task_id": "tda-au-cur",
                        "baseline_task_id": "tda-au-other",
                        "kind": "audit",
                    },
                    db,
                    users["owner"],
                )
            assert exc_b.value.code == NOT_FOUND

            # Auto-baseline audit diff
            res_auto = await _exec_get_task_diff(
                {"project_id": "tda-proj-a", "task_id": "tda-au-cur", "kind": "audit"},
                db,
                users["owner"],
            )
            assert res_auto["kind"] == "audit"
            assert res_auto["baseline_task_id"] == "tda-au-base"
            assert res_auto["summary"]["new_count"] == 1
            assert res_auto["summary"]["fixed_count"] == 1
            assert res_auto["summary"]["persistent_count"] == 1

            # Explicit baseline audit diff
            res_exp = await _exec_get_task_diff(
                {
                    "project_id": "tda-proj-a",
                    "task_id": "tda-au-cur",
                    "baseline_task_id": "tda-au-base",
                    "kind": "audit",
                },
                db,
                users["owner"],
            )
            assert res_exp["summary"] == res_auto["summary"]

            # First audit task has no prior baseline
            res_first = await _exec_get_task_diff(
                {"project_id": "tda-proj-a", "task_id": "tda-au-base", "kind": "audit"},
                db,
                users["owner"],
            )
            assert res_first["baseline_task_id"] is None
            assert res_first["summary"]["new_count"] == 2

    async def test_submit_finding_review_validation_rbac_and_agent_transitions_with_redaction(
        self, rbac_sessions, monkeypatch
    ):
        published: list[tuple[str, str, dict[str, Any]]] = []
        writebacks: list[dict[str, Any]] = []

        monkeypatch.setattr(
            mcp_tools,
            "publish_nornelle_event_sync_or_async",
            lambda pid, event_type, data: published.append((pid, event_type, data)),
        )
        orig_record = nornelle_stream_hub.record_verifypack_writeback

        def track_writeback(**kwargs: Any) -> Any:
            writebacks.append(kwargs)
            return orig_record(**kwargs)

        monkeypatch.setattr(nornelle_stream_hub, "record_verifypack_writeback", track_writeback)

        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj = Project(id="rev-proj", name="Review Proj", source_type="zip", owner_id="owner")
            db.add(proj)
            db.add_all(
                [
                    ProjectMember(project_id="rev-proj", user_id="viewer", role="viewer"),
                    ProjectMember(project_id="rev-proj", user_id="member", role="member"),
                ]
            )
            task = AgentTask(
                id="rev-task",
                project_id="rev-proj",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
            )
            f1 = AgentFinding(
                id="rev-f1",
                task_id="rev-task",
                vulnerability_type="sqli",
                severity="critical",
                title="SQLi 1",
                file_path="app/a.py",
                status="new",
            )
            f2 = AgentFinding(
                id="rev-f2",
                task_id="rev-task",
                vulnerability_type="xss",
                severity="high",
                title="XSS 2",
                file_path="app/b.py",
                status="new",
            )
            db.add_all([task, f1, f2])
            await db.commit()

            # Parameter validations
            with pytest.raises(MCPError) as exc_kind:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "bogus",
                        "finding_id": "rev-f1",
                        "to_status": "confirmed",
                        "expected_status": "new",
                    },
                    db,
                    users["owner"],
                )
            assert exc_kind.value.code == INVALID_PARAMS

            with pytest.raises(MCPError) as exc_tier:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "agent_finding",
                        "finding_id": "rev-f1",
                        "to_status": "confirmed",
                        "expected_status": "new",
                        "verification_tier": "tier_z",
                    },
                    db,
                    users["owner"],
                )
            assert exc_tier.value.code == INVALID_PARAMS

            with pytest.raises(MCPError) as exc_status:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "agent_finding",
                        "finding_id": "rev-f1",
                        "to_status": "not_a_real_status",
                        "expected_status": "new",
                    },
                    db,
                    users["owner"],
                )
            assert exc_status.value.code == INVALID_PARAMS

            # Missing finding -> NOT_FOUND
            with pytest.raises(MCPError) as exc_nf:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "agent_finding",
                        "finding_id": "missing-id",
                        "to_status": "confirmed",
                        "expected_status": "new",
                    },
                    db,
                    users["owner"],
                )
            assert exc_nf.value.code == NOT_FOUND

            # RBAC: viewer has VIEW but lacks TRIAGE -> PERMISSION_DENIED
            with pytest.raises(MCPError) as exc_viewer:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "agent_finding",
                        "finding_id": "rev-f1",
                        "to_status": "confirmed",
                        "expected_status": "new",
                    },
                    db,
                    users["viewer"],
                )
            assert exc_viewer.value.code == PERMISSION_DENIED

            # 1) Nornelle external writeback auto-promotes to tier_a_live_verified and redacts PoC secrets
            res_nornelle = await _exec_submit_finding_review(
                {
                    "finding_kind": "agent_finding",
                    "finding_id": "rev-f1",
                    "to_status": "confirmed",
                    "expected_status": "new",
                    "note": "Exploited live",
                    "external_source": "Nornelle",
                    "verifypack_id": "vp-100",
                    "poc_output": "Authorization: Bearer sk-proj-LivePocSecret1234567890 -> 200 OK",
                },
                db,
                users["member"],
            )
            assert res_nornelle["to_status"] == "confirmed"
            await db.refresh(f1)
            await db.refresh(task)
            assert f1.is_verified is True
            assert f1.verified_at is not None
            assert f1.verification_tier == VerificationTier.TIER_A_LIVE_VERIFIED
            assert f1.finding_metadata["verification_status"] == "live_confirmed"
            assert f1.verification_result["verification_status"] == "live_confirmed"
            assert f1.finding_metadata["external_verification"]["verifypack_id"] == "vp-100"
            assert "sk-proj-LivePocSecret1234567890" not in (f1.poc_output or "")
            assert task.verified_count == 1
            assert len(writebacks) == 1
            assert writebacks[0]["promoted_tier"] == VerificationTier.TIER_A_LIVE_VERIFIED

            # 2) Explicit non-live verification_tier (tier_b_script) on f2
            await _exec_submit_finding_review(
                {
                    "finding_kind": "agent_finding",
                    "finding_id": "rev-f2",
                    "to_status": "verified",
                    "expected_status": "new",
                    "verification_tier": VerificationTier.TIER_B_SCRIPT,
                },
                db,
                users["owner"],
            )
            await db.refresh(f2)
            await db.refresh(task)
            assert f2.is_verified is True
            assert f2.verification_tier == VerificationTier.TIER_B_SCRIPT
            assert task.verified_count == 2

            # 3) Transition f2 to false_positive clears is_verified and updates task counters
            await _exec_submit_finding_review(
                {
                    "finding_kind": "agent_finding",
                    "finding_id": "rev-f2",
                    "to_status": "false_positive",
                    "expected_status": "verified",
                    "note": "Sanitized upstream",
                },
                db,
                users["owner"],
            )
            await db.refresh(f2)
            await db.refresh(task)
            assert f2.is_verified is False
            assert task.false_positive_count == 1
            assert task.verified_count == 1

            # 4) Confirming f1 -> verified preserves existing verified_at; moving to accepted_risk keeps is_verified
            orig_verified_at = f1.verified_at
            await _exec_submit_finding_review(
                {
                    "finding_kind": "agent_finding",
                    "finding_id": "rev-f1",
                    "to_status": "verified",
                    "expected_status": "confirmed",
                },
                db,
                users["owner"],
            )
            await db.refresh(f1)
            assert f1.verified_at == orig_verified_at

            await _exec_submit_finding_review(
                {
                    "finding_kind": "agent_finding",
                    "finding_id": "rev-f1",
                    "to_status": "accepted_risk",
                    "expected_status": "verified",
                    "note": "Compensating WAF control",
                },
                db,
                users["owner"],
            )
            await db.refresh(f1)
            assert f1.status == "accepted_risk"
            assert f1.is_verified is True

            # Verify FindingReview and SecurityAuditLog persistence
            reviews = (await db.execute(select(FindingReview))).scalars().all()
            logs = (
                await db.execute(
                    select(SecurityAuditLog).where(SecurityAuditLog.action == "finding.review")
                )
            ).scalars().all()
            assert len(reviews) == 5
            assert len(logs) == 5
            assert len(published) == 5

    async def test_submit_finding_review_optimistic_lock_precheck_and_sql_race_conflict(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj = Project(id="lock-proj", name="Lock Proj", source_type="zip", owner_id="owner")
            task = AgentTask(
                id="lock-task",
                project_id="lock-proj",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
            )
            f1 = AgentFinding(
                id="lock-f1",
                task_id="lock-task",
                vulnerability_type="sqli",
                severity="high",
                title="Race target",
                file_path="app/race.py",
                status="new",
            )
            db.add_all([proj, task, f1])
            await db.commit()

            # Pre-check conflict when caller sends stale expected_status
            with pytest.raises(MCPError) as exc_pre:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "agent_finding",
                        "finding_id": "lock-f1",
                        "to_status": "confirmed",
                        "expected_status": "needs_review",
                    },
                    db,
                    users["owner"],
                )
            assert exc_pre.value.code == CONFLICT
            assert exc_pre.value.data == {
                "expected_status": "needs_review",
                "current_status": "new",
            }

            # Real SQL conditional UPDATE race: a concurrent update flips status between SELECT and UPDATE,
            # causing SQLite's conditional UPDATE ... WHERE status = 'new' to return rowcount == 0.
            orig_execute = db.execute
            raced = False

            async def racing_execute(statement: Any, *args: Any, **kwargs: Any):
                nonlocal raced
                if not raced and getattr(statement, "is_update", False):
                    raced = True
                    await orig_execute(
                        update(AgentFinding)
                        .where(AgentFinding.id == "lock-f1")
                        .values(status="accepted_risk")
                    )
                return await orig_execute(statement, *args, **kwargs)

            db.execute = racing_execute  # type: ignore[method-assign]
            try:
                with pytest.raises(MCPError) as exc_race:
                    await _exec_submit_finding_review(
                        {
                            "finding_kind": "agent_finding",
                            "finding_id": "lock-f1",
                            "to_status": "confirmed",
                            "expected_status": "new",
                        },
                        db,
                        users["owner"],
                    )
            finally:
                db.execute = orig_execute  # type: ignore[method-assign]

            assert exc_race.value.code == CONFLICT
            assert exc_race.value.data == {
                "expected_status": "new",
                "current_status": "accepted_risk",
            }

    async def test_submit_finding_review_audit_issue_transitions_rbac_and_sql_race_conflict(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj = Project(id="arev-proj", name="Audit Rev", source_type="zip", owner_id="owner")
            db.add(proj)
            db.add(ProjectMember(project_id="arev-proj", user_id="viewer", role="viewer"))
            au_task = AuditTask(
                id="arev-task",
                project_id="arev-proj",
                created_by="owner",
                task_type="repository",
                status="completed",
            )
            issue = AuditIssue(
                id="arev-i1",
                task_id="arev-task",
                file_path="app/auth.py",
                line_number=11,
                issue_type="auth_bypass",
                severity="critical",
                title="Missing auth check",
                status="open",
            )
            db.add_all([au_task, issue])
            await db.commit()

            # Missing audit_issue -> NOT_FOUND
            with pytest.raises(MCPError) as exc_nf:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "audit_issue",
                        "finding_id": "missing-issue",
                        "to_status": "resolved",
                        "expected_status": "open",
                    },
                    db,
                    users["owner"],
                )
            assert exc_nf.value.code == NOT_FOUND

            # Viewer lacks TRIAGE -> PERMISSION_DENIED
            with pytest.raises(MCPError) as exc_perm:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "audit_issue",
                        "finding_id": "arev-i1",
                        "to_status": "resolved",
                        "expected_status": "open",
                    },
                    db,
                    users["viewer"],
                )
            assert exc_perm.value.code == PERMISSION_DENIED

            # Pre-check CONFLICT
            with pytest.raises(MCPError) as exc_pre:
                await _exec_submit_finding_review(
                    {
                        "finding_kind": "audit_issue",
                        "finding_id": "arev-i1",
                        "to_status": "resolved",
                        "expected_status": "confirmed",
                    },
                    db,
                    users["owner"],
                )
            assert exc_pre.value.code == CONFLICT
            assert exc_pre.value.data == {"expected_status": "confirmed", "current_status": "open"}

            # Real SQL conditional UPDATE race conflict on AuditIssue
            orig_execute = db.execute
            raced = False

            async def racing_audit_execute(statement: Any, *args: Any, **kwargs: Any):
                nonlocal raced
                if not raced and getattr(statement, "is_update", False):
                    raced = True
                    await orig_execute(
                        update(AuditIssue)
                        .where(AuditIssue.id == "arev-i1")
                        .values(status="confirmed")
                    )
                return await orig_execute(statement, *args, **kwargs)

            db.execute = racing_audit_execute  # type: ignore[method-assign]
            try:
                with pytest.raises(MCPError) as exc_race:
                    await _exec_submit_finding_review(
                        {
                            "finding_kind": "audit_issue",
                            "finding_id": "arev-i1",
                            "to_status": "resolved",
                            "expected_status": "open",
                        },
                        db,
                        users["owner"],
                    )
            finally:
                db.execute = orig_execute  # type: ignore[method-assign]

            assert exc_race.value.code == CONFLICT
            assert exc_race.value.data == {
                "expected_status": "open",
                "current_status": "confirmed",
            }
            await db.rollback()
            users = await _load_users(db)

            # Valid non-resolved transition open -> confirmed leaves resolved_by/resolved_at unset
            res_conf = await _exec_submit_finding_review(
                {
                    "finding_kind": "audit_issue",
                    "finding_id": "arev-i1",
                    "to_status": "confirmed",
                    "expected_status": "open",
                },
                db,
                users["owner"],
            )
            assert res_conf["to_status"] == "confirmed"
            reloaded_conf = await db.get(AuditIssue, "arev-i1")
            assert reloaded_conf is not None
            assert reloaded_conf.resolved_by is None
            assert reloaded_conf.resolved_at is None

            # Valid transition confirmed -> resolved populates resolved_by and resolved_at
            res_ok = await _exec_submit_finding_review(
                {
                    "finding_kind": "audit_issue",
                    "finding_id": "arev-i1",
                    "to_status": "resolved",
                    "expected_status": "confirmed",
                    "note": "Guard added",
                },
                db,
                users["owner"],
            )
            assert res_ok["to_status"] == "resolved"
            reloaded_issue = await db.get(AuditIssue, "arev-i1")
            assert reloaded_issue is not None
            assert reloaded_issue.status == "resolved"
            assert reloaded_issue.resolved_by == "owner"
            assert reloaded_issue.resolved_at is not None

    async def test_get_verified_patches_all_lookup_sources_applied_diff_ordering_and_rbac(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj = Project(id="vp-proj", name="VP Proj", source_type="zip", owner_id="owner")
            task = AgentTask(
                id="vp-task",
                project_id="vp-proj",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
                repo_stats={
                    "patch_verification": {
                        "vp-f1": {"patch_status": "patch_verified", "applied_diff": "--- a/1\n+++ b/1\n"},
                        "cand-2": {"patch_status": "patch_verified", "applied_diff": "--- a/2\n+++ b/2\n"},
                    }
                },
            )
            db.add_all([proj, task])
            db.add_all(
                [
                    # 1) Found via repo_stats[finding.id] + fallback to applied_diff when fix_code blank
                    AgentFinding(
                        id="vp-f1",
                        task_id="vp-task",
                        vulnerability_type="sqli",
                        severity="high",
                        title="Patch from finding id",
                        file_path="/Users/dev/repo/a.py",
                        fix_code="   ",
                        status="confirmed",
                    ),
                    # 2) Found via repo_stats[candidate_id]
                    AgentFinding(
                        id="vp-f2",
                        task_id="vp-task",
                        vulnerability_type="rce",
                        severity="critical",
                        title="Patch from candidate id",
                        file_path="b.py",
                        fix_code="-os.system(x)\n+subprocess.run(['echo', x])",
                        finding_metadata={"candidate_id": "cand-2"},
                        status="confirmed",
                    ),
                    # 3) Found via finding_metadata["patch_verification"]
                    AgentFinding(
                        id="vp-f3",
                        task_id="vp-task",
                        vulnerability_type="xss",
                        severity="medium",
                        title="Patch from metadata",
                        file_path="c.py",
                        fix_code="-innerHTML\n+textContent",
                        finding_metadata={
                            "patch_verification": {"patch_status": "patch_failed"}
                        },
                        status="new",
                    ),
                    # 4) Found via verification_result["patch_verification"]
                    AgentFinding(
                        id="vp-f4",
                        task_id="vp-task",
                        vulnerability_type="ssrf",
                        severity="low",
                        title="Patch from verification_result",
                        file_path="d.py",
                        fix_code=None,
                        verification_result={
                            "patch_verification": {
                                "patch_status": "patch_verified",
                                "applied_diff": "--- a/d.py\n+++ b/d.py\n",
                            }
                        },
                        status="new",
                    ),
                    # 5) fix_code only, no pv_entry -> patch_status="unverified"
                    AgentFinding(
                        id="vp-f5",
                        task_id="vp-task",
                        vulnerability_type="crypto",
                        severity="info",
                        title="Unverified fix code",
                        file_path="e.py",
                        fix_code="-md5\n+sha256",
                        status="new",
                    ),
                    # 6) Neither fix_code nor pv_entry -> skipped
                    AgentFinding(
                        id="vp-f6-skip",
                        task_id="vp-task",
                        vulnerability_type="info_leak",
                        severity="low",
                        title="No patch at all",
                        file_path="f.py",
                        status="new",
                    ),
                    # 7) Rejected FP -> excluded even though it has fix_code
                    AgentFinding(
                        id="vp-f7-fp",
                        task_id="vp-task",
                        vulnerability_type="sqli",
                        severity="critical",
                        title="Rejected FP with patch",
                        file_path="g.py",
                        fix_code="-bad\n+good",
                        critic_verdict=CriticVerdict.REJECTED_FP,
                        status="new",
                    ),
                ]
            )
            await db.commit()

            # Missing task -> NOT_FOUND
            with pytest.raises(MCPError) as exc_nf:
                await _exec_shadowlens_get_verified_patches({"task_id": "no-task"}, db, users["owner"])
            assert exc_nf.value.code == NOT_FOUND

            # Outsider -> PERMISSION_DENIED
            with pytest.raises(MCPError) as exc_perm:
                await _exec_shadowlens_get_verified_patches(
                    {"task_id": "vp-task"}, db, users["outsider"]
                )
            assert exc_perm.value.code == PERMISSION_DENIED

            res = await _exec_shadowlens_get_verified_patches({"task_id": "vp-task"}, db, users["owner"])
            assert res["total_patches"] == 5
            assert res["verified_count"] == 3
            assert res["patch_verification_summary"] == {
                "patch_verified": 3,
                "patch_failed": 1,
                "unverified": 1,
            }
            # Sorted by severity: critical -> high -> medium -> low -> info
            assert [p["finding_id"] for p in res["patches"]] == [
                "vp-f2",
                "vp-f1",
                "vp-f3",
                "vp-f4",
                "vp-f5",
            ]
            by_id = {p["finding_id"]: p for p in res["patches"]}
            assert by_id["vp-f1"]["fix_diff"] == "--- a/1\n+++ b/1\n"
            assert "/Users/dev" not in by_id["vp-f1"]["file_path"]
            assert by_id["vp-f2"]["candidate_id"] == "cand-2"
            assert by_id["vp-f3"]["patch_status"] == "patch_failed"
            assert by_id["vp-f4"]["fix_diff"] == "--- a/d.py\n+++ b/d.py\n"
            assert by_id["vp-f5"]["patch_status"] == "unverified"

    async def test_compare_tasks_new_fixed_persisted_reopened_verified_patches_and_isolation(
        self, rbac_sessions
    ):
        async with rbac_sessions() as db:
            users = await _load_users(db)
            proj_a = Project(id="ct-proj-a", name="CT A", source_type="zip", owner_id="owner")
            proj_b = Project(id="ct-proj-b", name="CT B", source_type="zip", owner_id="owner")
            db.add_all([proj_a, proj_b])

            t_base = AgentTask(
                id="ct-base",
                project_id="ct-proj-a",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
            )
            t_cur = AgentTask(
                id="ct-cur",
                project_id="ct-proj-a",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
                repo_stats={
                    "patch_verification": {
                        "ct-cur-new": {"patch_status": "patch_verified"},
                        "cand-persist": {"patch_status": "patch_verified"},
                    }
                },
            )
            t_other = AgentTask(
                id="ct-other",
                project_id="ct-proj-b",
                created_by="owner",
                status=AgentTaskStatus.COMPLETED,
            )
            db.add_all([t_base, t_cur, t_other])

            db.add_all(
                [
                    # Baseline: persistent active finding
                    AgentFinding(
                        id="ct-base-persist",
                        task_id="ct-base",
                        vulnerability_type="sql_injection",
                        severity="high",
                        title="SQLi search",
                        file_path="app/search.py",
                        line_start=12,
                        code_snippet="api_key = 'sk-proj-CompareLeakSecret1234567890'",
                        status="confirmed",
                    ),
                    # Baseline: fixed finding (absent in current)
                    AgentFinding(
                        id="ct-base-fixed",
                        task_id="ct-base",
                        vulnerability_type="xss",
                        severity="medium",
                        title="Banner XSS",
                        file_path="app/banner.py",
                        line_start=5,
                        status="confirmed",
                    ),
                    # Baseline: closed/fixed finding that reopens in current -> regressed!
                    AgentFinding(
                        id="ct-base-closed",
                        task_id="ct-base",
                        vulnerability_type="ssrf",
                        severity="high",
                        title="Webhook SSRF",
                        file_path="app/webhook.py",
                        line_start=40,
                        status=FindingStatus.FIXED,
                    ),
                    # Current: persistent finding with candidate_id verified patch
                    AgentFinding(
                        id="ct-cur-persist",
                        task_id="ct-cur",
                        vulnerability_type="sql_injection",
                        severity="high",
                        title="SQLi search",
                        file_path="app/search.py",
                        line_start=12,
                        finding_metadata={"candidate_id": "cand-persist"},
                        code_snippet="api_key = 'sk-proj-CompareLeakSecret1234567890'",
                        status="confirmed",
                    ),
                    # Current: new finding with finding.id verified patch
                    AgentFinding(
                        id="ct-cur-new",
                        task_id="ct-cur",
                        vulnerability_type="command_injection",
                        severity="critical",
                        title="Shell exec",
                        file_path="app/shell.py",
                        line_start=90,
                        status="new",
                    ),
                    # Current: reopened finding with verification_result verified patch
                    AgentFinding(
                        id="ct-cur-reopen",
                        task_id="ct-cur",
                        vulnerability_type="ssrf",
                        severity="high",
                        title="Webhook SSRF",
                        file_path="app/webhook.py",
                        line_start=40,
                        verification_result={
                            "patch_verification": {"patch_status": "patch_verified"}
                        },
                        status="new",
                    ),
                    # Current: active finding with failed patch (must NOT increment verified_patch_count)
                    AgentFinding(
                        id="ct-cur-unverified-patch",
                        task_id="ct-cur",
                        vulnerability_type="path_traversal",
                        severity="medium",
                        title="Export path traversal",
                        file_path="app/export.py",
                        line_start=18,
                        finding_metadata={
                            "patch_verification": {"patch_status": "patch_failed"}
                        },
                        status="new",
                    ),
                ]
            )
            await db.commit()

            # Missing task -> NOT_FOUND
            with pytest.raises(MCPError) as exc_t:
                await _exec_shadowlens_compare_tasks(
                    {"task_id": "missing", "baseline_task_id": "ct-base"}, db, users["owner"]
                )
            assert exc_t.value.code == NOT_FOUND

            # Outsider -> PERMISSION_DENIED
            with pytest.raises(MCPError) as exc_perm:
                await _exec_shadowlens_compare_tasks(
                    {"task_id": "ct-cur", "baseline_task_id": "ct-base"}, db, users["outsider"]
                )
            assert exc_perm.value.code == PERMISSION_DENIED

            # Cross-project baseline -> NOT_FOUND
            with pytest.raises(MCPError) as exc_b:
                await _exec_shadowlens_compare_tasks(
                    {"task_id": "ct-cur", "baseline_task_id": "ct-other"}, db, users["owner"]
                )
            assert exc_b.value.code == NOT_FOUND

            # Real comparison verifies counts & secret redaction in lifecycle snippets
            res = await _exec_shadowlens_compare_tasks(
                {"task_id": "ct-cur", "baseline_task_id": "ct-base"}, db, users["owner"]
            )
            assert res["project_id"] == "ct-proj-a"
            assert res["summary"]["new_count"] == 2
            assert res["summary"]["fixed_count"] == 1
            assert res["summary"]["persisted_count"] == 2
            assert res["summary"]["reopened_count"] == 1
            assert res["summary"]["verified_patch_count"] == 3
            assert "sk-proj-CompareLeakSecret1234567890" not in json.dumps(res)
