"""Tests for ShadowLens v11 Wave 11B Interactive Researcher Workbench backend API & services."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import deps
from app.api.v1.api import api_router
from app.api.v1.endpoints import research_workbench
from app.core.config import settings
from app.core.encryption import encrypt_sensitive_data
from app.db.base import Base
from app.db.session import get_db
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    AuditBlackboardNote,
    FindingStatus,
    VerificationTier,
)
from app.models.audit_log import SecurityAuditLog
from app.models.project import Project, ProjectMember
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.audit_engine import copilot_service, poc_replay_service
from app.services.audit_engine.sandbox.models import ExecResult, SandboxSpec
from app.services.llm.types import LLMError, LLMResponse, LLMUsage
from app.services.patch_verification_service import (
    OUTCOME_VERIFIED_FIX,
    POC_AFTER_BLOCKED,
    POC_BEFORE_VULNERABLE,
    DualProofResult,
)
from app.services.zip_storage import save_project_zip

_APP_PY = """\
import subprocess
from fastapi import FastAPI

app = FastAPI()


@app.get("/ping")
def ping(host: str):
    return subprocess.Popen(["ping", "-c", "1", host])


@app.get("/safe")
def safe_endpoint():
    return {"ok": True}
"""

_SIBLING_PY = """\
import subprocess


def run_diag(user_cmd: str):
    return subprocess.Popen(user_cmd, shell=True)
"""

_TEST_FILE_PY = """\
import subprocess


def test_ping_helper():
    return subprocess.Popen(["echo", "test"])
"""

_FIX_DIFF = (
    "--- a/app/routes.py\n"
    "+++ b/app/routes.py\n"
    "@@ -7,3 +7,5 @@\n"
    ' @app.get("/ping")\n'
    " def ping(host: str):\n"
    '-    return subprocess.Popen(["ping", "-c", "1", host])\n'
    "+    if not host.isalnum():\n"
    '+        raise ValueError("invalid host")\n'
    '+    return subprocess.Popen(["ping", "-c", "1", host])\n'
)


async def _write_project_zip(tmp_path: Path, project: Project, files: dict[str, str]) -> Path:
    archive_path = tmp_path / f"{project.id}_upload.zip"
    with zipfile.ZipFile(archive_path, "w") as zf:
        for rel_path, content in files.items():
            zf.writestr(rel_path, content)
    await save_project_zip(project.id, str(archive_path), f"{project.id}.zip", project.owner_id)
    return archive_path


@pytest.fixture
async def workbench_env(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ZIP_STORAGE_PATH", str(tmp_path / "zip_storage"))
    monkeypatch.setattr(research_workbench, "_http_replay_transport", None)

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id=str(uuid4()),
        email="owner@workbench.test",
        hashed_password="x",
        full_name="Owner",
        role="member",
        is_active=True,
    )
    viewer = User(
        id=str(uuid4()),
        email="viewer@workbench.test",
        hashed_password="x",
        full_name="Viewer",
        role="member",
        is_active=True,
    )
    outsider = User(
        id=str(uuid4()),
        email="outsider@workbench.test",
        hashed_password="x",
        full_name="Outsider",
        role="member",
        is_active=True,
    )

    project = Project(
        id=str(uuid4()),
        name="Primary App",
        source_type="zip",
        owner_id=owner.id,
        is_active=True,
    )
    sibling_allowed = Project(
        id=str(uuid4()),
        name="Allowed Sibling Service",
        source_type="zip",
        owner_id=outsider.id,
        is_active=True,
    )
    sibling_forbidden = Project(
        id=str(uuid4()),
        name="Forbidden Secret Repo",
        source_type="zip",
        owner_id=outsider.id,
        is_active=True,
    )

    task = AgentTask(
        id=str(uuid4()),
        project_id=project.id,
        name="Wave 11B Workbench Task",
        status=AgentTaskStatus.COMPLETED,
        engine_version="v2",
        engine_mode="standard",
        created_by=owner.id,
        audit_plan={},
        findings_count=1,
        high_count=1,
    )
    finding = AgentFinding(
        id=str(uuid4()),
        task_id=task.id,
        vulnerability_type="command_injection",
        severity="high",
        title="Command injection in ping endpoint",
        description="Untrusted host flows into subprocess.Popen.",
        file_path="app/routes.py",
        line_start=9,
        line_end=9,
        function_name="ping",
        code_snippet='return subprocess.Popen(["ping", "-c", "1", host])',
        status=FindingStatus.CONFIRMED,
        verification_tier=VerificationTier.TIER_C_STATIC,
        poc_code="curl -X GET 'http://target.local/ping?host=127.0.0.1;id'",
        fix_code=_FIX_DIFF,
        cwe_id="CWE-78",
        evidence_chain=[
            {
                "step": 1,
                "role": "sink",
                "file_path": "app/routes.py",
                "line_start": 9,
                "line_end": 9,
                "symbol": "ping",
                "code_snippet": 'return subprocess.Popen(["ping", "-c", "1", host])',
                "explanation": "Command execution sink",
            }
        ],
        finding_metadata={
            "verification_artifact": {
                "kind": "static_request_template",
                "not_executed": True,
                "format": "curl",
            }
        },
    )
    note = AuditBlackboardNote(
        id=str(uuid4()),
        task_id=task.id,
        note_type="defense",
        note_key="auth-middleware",
        payload={"name": "JWTAuth", "scope": "global", "description": "Validates bearer token"},
    )

    async with session_factory() as db:
        db.add_all(
            [
                owner,
                viewer,
                outsider,
                project,
                sibling_allowed,
                sibling_forbidden,
                ProjectMember(project_id=project.id, user_id=viewer.id, role="viewer"),
                ProjectMember(project_id=sibling_allowed.id, user_id=owner.id, role="viewer"),
                task,
                finding,
                note,
            ]
        )
        await db.commit()

    await _write_project_zip(
        tmp_path,
        project,
        {
            "app/routes.py": _APP_PY,
            "app/diag.py": _SIBLING_PY,
            "tests/test_routes.py": _TEST_FILE_PY,
            "vendor/third_party.py": "import subprocess\nsubprocess.Popen(['true'])\n",
        },
    )
    await _write_project_zip(
        tmp_path,
        sibling_allowed,
        {
            "services/runner.py": "import subprocess\n\ndef exec_job(arg):\n    return subprocess.Popen(arg)\n"
        },
    )
    await _write_project_zip(
        tmp_path,
        sibling_forbidden,
        {
            "secret/internal.py": "import subprocess\n\ndef secret_exec(x):\n    return subprocess.Popen(x)\n"
        },
    )

    current_user_holder = {"user": owner}

    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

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
            "session_factory": session_factory,
            "owner": owner,
            "viewer": viewer,
            "outsider": outsider,
            "project": project,
            "sibling_allowed": sibling_allowed,
            "sibling_forbidden": sibling_forbidden,
            "task": task,
            "finding": finding,
            "tmp_path": tmp_path,
            "set_user": lambda u: current_user_holder.__setitem__("user", u),
        }

    await engine.dispose()


async def test_source_file_preview_highlights_traversal_symlink_and_rbac(
    workbench_env, tmp_path, monkeypatch
):
    client = workbench_env["client"]
    task = workbench_env["task"]
    finding = workbench_env["finding"]

    # Valid read with highlights and finding_refs
    resp = await client.get(
        f"/api/v1/agent-tasks/{task.id}/source-file",
        params={"path": "app/routes.py", "start": 1, "end": 20},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["file_path"] == "app/routes.py"
    assert data["language"] == "python"
    assert data["start_line"] == 1
    assert data["total_lines"] == len(_APP_PY.splitlines())
    highlighted_nos = [line["line_no"] for line in data["lines"] if line["highlighted"]]
    assert 9 in highlighted_nos
    assert len(data["finding_refs"]) == 1
    assert data["finding_refs"][0]["finding_id"] == finding.id

    # Viewer (READ) can read source file
    workbench_env["set_user"](workbench_env["viewer"])
    viewer_resp = await client.get(
        f"/api/v1/agent-tasks/{task.id}/source-file",
        params={"path": "app/routes.py", "start": 1, "end": 10},
    )
    assert viewer_resp.status_code == 200

    # Outsider gets 403
    workbench_env["set_user"](workbench_env["outsider"])
    outsider_resp = await client.get(
        f"/api/v1/agent-tasks/{task.id}/source-file",
        params={"path": "app/routes.py"},
    )
    assert outsider_resp.status_code == 403
    workbench_env["set_user"](workbench_env["owner"])

    # Traversal, absolute path, drive letter, null byte -> HTTP 400
    for bad_path in (
        "../etc/passwd",
        "app/../../etc/passwd",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "app/routes.py\x00.txt",
    ):
        bad = await client.get(
            f"/api/v1/agent-tasks/{task.id}/source-file",
            params={"path": bad_path},
        )
        assert bad.status_code == 400, f"Expected 400 for {bad_path!r}, got {bad.status_code}"

    # Symlink escaping workspace root -> HTTP 400
    ws_root = tmp_path / "materialized_ws"
    task_ws = ws_root / task.id
    task_ws.mkdir(parents=True)
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP_SECRET_DATA\n", encoding="utf-8")
    (task_ws / "normal.py").write_text("x = 1\n", encoding="utf-8")
    (task_ws / "escape_link.py").symlink_to(outside_secret)
    monkeypatch.setattr(research_workbench, "_WORKSPACE_ROOT", ws_root)

    sym_resp = await client.get(
        f"/api/v1/agent-tasks/{task.id}/source-file",
        params={"path": "escape_link.py"},
    )
    assert sym_resp.status_code == 400, sym_resp.text


async def test_copilot_hard_gate_promotion_rejection_role_routing_and_history(
    workbench_env, monkeypatch
):
    client = workbench_env["client"]
    session_factory = workbench_env["session_factory"]
    owner = workbench_env["owner"]
    task = workbench_env["task"]

    # Configure custom copilot role model override in UserConfig
    async with session_factory() as db:
        cfg = UserConfig(
            id=str(uuid4()),
            user_id=owner.id,
            llm_config=json.dumps(
                {
                    "llmProvider": "openai",
                    "llmModel": "gpt-primary-model",
                    "llmApiKey": encrypt_sensitive_data("sk-primary-test-key"),
                    "roleModels": {
                        "copilot": {
                            "provider": "openai",
                            "model": "gpt-copilot-override",
                        }
                    },
                }
            ),
            other_config="{}",
        )
        db.add(cfg)
        await db.commit()

    # Verify build_copilot_llm_service picks up the copilot override
    async with session_factory() as db:
        db_task = await db.get(AgentTask, task.id)
        routed_llm = await copilot_service.build_copilot_llm_service(
            db, user_id=owner.id, task=db_task
        )
        assert routed_llm.config.model == "gpt-copilot-override"

    # Viewer cannot invoke POST /copilot/ask (403) but can read history (200)
    workbench_env["set_user"](workbench_env["viewer"])
    assert (
        await client.post(
            f"/api/v1/agent-tasks/{task.id}/copilot/ask",
            json={"question": "Check sibling issues"},
        )
    ).status_code == 403
    assert (await client.get(f"/api/v1/agent-tasks/{task.id}/copilot/history")).status_code == 200
    workbench_env["set_user"](workbench_env["owner"])

    # Fake adapter: Turn 1 proposes ONE valid grounded finding + ONE hallucinated finding; Turn 2 summarizes.
    call_count = {"n": 0}
    observed_models: list[str] = []

    class _FakeAdapter:
        def __init__(self, config):
            self.config = config

        async def complete(self, request):
            observed_models.append(self.config.model)
            call_count["n"] += 1
            if call_count["n"] == 1:
                return LLMResponse(
                    content="",
                    tool_calls=[
                        {
                            "id": "call-valid",
                            "type": "function",
                            "function": {
                                "name": "propose_finding",
                                "arguments": json.dumps(
                                    {
                                        "title": "Shell command injection in run_diag",
                                        "vulnerability_type": "command_injection",
                                        "severity": "critical",
                                        "file_path": "app/diag.py",
                                        "line_start": 5,
                                        "line_end": 5,
                                        "symbol_name": "run_diag",
                                        "summary": "user_cmd passed to subprocess.Popen with shell=True",
                                        "cwe_id": "CWE-78",
                                        "evidence_chain": [
                                            {
                                                "step": 1,
                                                "role": "sink",
                                                "file_path": "app/diag.py",
                                                "line_start": 5,
                                                "line_end": 5,
                                                "symbol": "run_diag",
                                                "code_snippet": "return subprocess.Popen(user_cmd, shell=True)",
                                                "explanation": "Direct shell execution of user_cmd",
                                            }
                                        ],
                                    }
                                ),
                            },
                        },
                        {
                            "id": "call-hallucinated",
                            "type": "function",
                            "function": {
                                "name": "propose_finding",
                                "arguments": json.dumps(
                                    {
                                        "title": "Hallucinated eval vulnerability",
                                        "vulnerability_type": "code_injection",
                                        "severity": "critical",
                                        "file_path": "app/diag.py",
                                        "line_start": 5,
                                        "line_end": 5,
                                        "summary": "Fabricated eval() call",
                                        "evidence_chain": [
                                            {
                                                "step": 1,
                                                "role": "sink",
                                                "file_path": "app/diag.py",
                                                "line_start": 5,
                                                "line_end": 5,
                                                "code_snippet": "eval(completely_fake_code)",
                                                "explanation": "Hallucinated sink",
                                            }
                                        ],
                                    }
                                ),
                            },
                        },
                    ],
                    usage=LLMUsage(prompt_tokens=10, completion_tokens=20, total_tokens=30),
                )
            return LLMResponse(
                content=(
                    "Found a real shell injection at app/diag.py:5 "
                    "(redaction check token sk-SecretToken1234567890abcdef)."
                ),
                usage=LLMUsage(prompt_tokens=15, completion_tokens=15, total_tokens=30),
            )

    monkeypatch.setattr(
        "app.services.llm.factory.LLMFactory.create_adapter",
        staticmethod(lambda config, **kwargs: _FakeAdapter(config)),
    )

    ask_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/copilot/ask",
        json={
            "question": "Check app/diag.py using token sk-UserSecret999999999999",
            "file_path": "app/diag.py",
            "line_start": 4,
            "line_end": 5,
            "allow_sandbox": False,
            "promote_findings": True,
        },
    )
    assert ask_resp.status_code == 200, ask_resp.text
    payload = ask_resp.json()
    assert observed_models and all(m == "gpt-copilot-override" for m in observed_models)
    assert "sk-SecretToken1234567890abcdef" not in payload["answer"]
    assert "[REDACTED]" in payload["answer"]
    assert len(payload["promoted_findings"]) == 1
    assert payload["promoted_findings"][0]["file_path"] == "app/diag.py"
    assert payload["promoted_findings"][0]["line_start"] == 5
    assert any("Rejected by HardGate" in tc["summary"] for tc in payload["tool_calls"])

    # Verify DB state: valid finding promoted with zero fabricated poc_output, hallucinated rejected!
    async with session_factory() as db:
        rows = list(
            (await db.execute(select(AgentFinding).where(AgentFinding.task_id == task.id)))
            .scalars()
            .all()
        )
        titles = {r.title for r in rows}
        assert "Shell command injection in run_diag" in titles
        assert "Hallucinated eval vulnerability" not in titles
        promoted_row = next(r for r in rows if r.title == "Shell command injection in run_diag")
        assert promoted_row.hard_gate_passed is True
        assert promoted_row.poc_output is None

    # Verify history persistence and secret redaction
    hist_resp = await client.get(f"/api/v1/agent-tasks/{task.id}/copilot/history")
    assert hist_resp.status_code == 200
    hist = hist_resp.json()
    assert hist["thread_id"] == payload["thread_id"]
    assert len(hist["messages"]) == 2
    assert "sk-UserSecret999999999999" not in hist["messages"][0]["content"]
    assert "[REDACTED]" in hist["messages"][0]["content"]

    # Verify explicit HTTP error when LLM fails (zero fake responses)
    class _BrokenAdapter:
        async def complete(self, request):
            raise LLMError("Upstream provider offline")

    monkeypatch.setattr(
        "app.services.llm.factory.LLMFactory.create_adapter",
        staticmethod(lambda config, **kwargs: _BrokenAdapter()),
    )
    err_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/copilot/ask",
        json={"question": "Any other bugs?"},
    )
    assert err_resp.status_code == 503

    # Verify tool-less fallback retry failure also translates cleanly to 503 (never 500)
    retry_attempts = {"n": 0}

    class _NoToolsThenBrokenAdapter:
        async def complete(self, request):
            retry_attempts["n"] += 1
            if retry_attempts["n"] == 1:
                raise LLMError("Native tool calling is unavailable for this adapter")
            raise RuntimeError("Upstream connection reset during fallback retry")

    monkeypatch.setattr(
        "app.services.llm.factory.LLMFactory.create_adapter",
        staticmethod(lambda config, **kwargs: _NoToolsThenBrokenAdapter()),
    )
    retry_err_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/copilot/ask",
        json={"question": "Fallback retry test"},
    )
    assert retry_err_resp.status_code == 503
    assert retry_attempts["n"] == 2


async def test_variant_sweep_sibling_files_excludes_tests_origin_and_enforces_rbac(workbench_env):
    client = workbench_env["client"]
    task = workbench_env["task"]
    finding = workbench_env["finding"]
    sibling_allowed = workbench_env["sibling_allowed"]
    sibling_forbidden = workbench_env["sibling_forbidden"]

    # Primary repo sweep only
    resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/variant-sweep",
        json={"include_sibling_projects": False, "max_matches": 50},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["engine"] in {"ast_grep", "regex_index"}
    assert "Popen" in data["pattern_used"]
    assert data["promoted_count"] == 0
    matched_paths = {(m["project_id"], m["file_path"], m["line_start"]) for m in data["matches"]}
    assert (workbench_env["project"].id, "app/diag.py", 5) in matched_paths
    # Must exclude exact origin location, test files, and vendor files
    assert (workbench_env["project"].id, "app/routes.py", 9) not in matched_paths
    assert not any("tests/" in m["file_path"] for m in data["matches"])
    assert not any("vendor/" in m["file_path"] for m in data["matches"])

    # Sibling project sweep: includes authorized sibling_allowed, NEVER touches sibling_forbidden!
    sib_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/variant-sweep",
        json={"include_sibling_projects": True, "max_matches": 50},
    )
    assert sib_resp.status_code == 200, sib_resp.text
    sib_matches = sib_resp.json()["matches"]
    matched_project_ids = {m["project_id"] for m in sib_matches}
    assert sibling_allowed.id in matched_project_ids
    assert sibling_forbidden.id not in matched_project_ids
    assert not any(m["file_path"] == "secret/internal.py" for m in sib_matches)

    # Unsafe catastrophic regex rejected with 400
    bad_regex = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/variant-sweep",
        json={"custom_pattern": "(a+)+$"},
    )
    assert bad_regex.status_code == 400


async def test_replay_http_target_and_sandbox_provenance_and_audit_redaction(
    workbench_env, monkeypatch
):
    client = workbench_env["client"]
    session_factory = workbench_env["session_factory"]
    task = workbench_env["task"]
    finding = workbench_env["finding"]

    # Viewer gets 403 on replay
    workbench_env["set_user"](workbench_env["viewer"])
    assert (
        await client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
            json={"mode": "http_target", "method": "GET", "url": "http://127.0.0.1:8080/ping"},
        )
    ).status_code == 403
    workbench_env["set_user"](workbench_env["owner"])

    # Invalid scheme rejected with 400
    assert (
        await client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
            json={"mode": "http_target", "method": "GET", "url": "file:///etc/passwd"},
        )
    ).status_code == 400

    # MockTransport verifying no redirects, 256KB body cap, baseline diff, and localhost warning
    seen_requests: list[tuple[str, str, bytes]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        seen_requests.append((req.method, str(req.url), req.content))
        if str(req.url).endswith("/redirect"):
            return httpx.Response(
                302, headers={"Location": "http://127.0.0.1:8080/final"}, text="moved"
            )
        if str(req.url).endswith("/large"):
            return httpx.Response(200, text="A" * (300 * 1024))
        if req.content == b'{"id": 1}':
            return httpx.Response(200, text='{"user": "alice"}\n')
        return httpx.Response(200, text='{"user": "admin_leaked"}\n')

    monkeypatch.setattr(
        research_workbench,
        "_http_replay_transport",
        httpx.MockTransport(_handler),
    )

    # Loopback/private targets are blocked by default for non-admin users (P0-2 SSRF gate).
    monkeypatch.delenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", raising=False)
    blocked_loopback = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
        json={"mode": "http_target", "method": "GET", "url": "http://127.0.0.1:8080/ping"},
    )
    assert blocked_loopback.status_code == 403

    # Opt-in private staging permits authorized loopback target replay.
    monkeypatch.setenv("SHADOWLENS_ALLOW_PRIVATE_STAGING", "1")

    # 1) Authorized target replay with secrets in headers + baseline diff + localhost warning
    http_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
        json={
            "mode": "http_target",
            "method": "POST",
            "url": "http://127.0.0.1:8080/api/user",
            "headers": {
                "Authorization": "Bearer super-secret-jwt-token",
                "Cookie": "JSESSIONID=secret-session-cookie",
                "X-API-Key": "secret-api-key-val",
                "X-Trace-Id": "trace-42",
            },
            "body": '{"id": 2}',
            "baseline_body": '{"id": 1}',
            "follow_redirects": False,
        },
    )
    assert http_resp.status_code == 200, http_resp.text
    http_data = http_resp.json()
    assert http_data["mode"] == "http_target"
    assert http_data["ok"] is True
    assert http_data["status_code"] == 200
    assert http_data["baseline_status_code"] == 200
    assert "admin_leaked" in http_data["body"]
    assert '-{"user": "alice"}' in http_data["diff"]
    assert '+{"user": "admin_leaked"}' in http_data["diff"]
    assert http_data["warning"] and "localhost" in http_data["warning"].lower()

    # AuditLog MUST exist and redact Authorization, Cookie, and X-API-Key values!
    async with session_factory() as db:
        logs = list(
            (
                await db.execute(
                    select(SecurityAuditLog).where(
                        SecurityAuditLog.action == "finding.replay_http_target"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(logs) == 1
        logged_headers = (logs[0].details or {}).get("headers") or {}
        assert logged_headers["Authorization"] == "[REDACTED]"
        assert logged_headers["Cookie"] == "[REDACTED]"
        assert logged_headers["X-API-Key"] == "[REDACTED]"
        assert logged_headers["X-Trace-Id"] == "trace-42"
        serialized_log = json.dumps(logs[0].details)
        assert "super-secret-jwt-token" not in serialized_log
        assert "secret-session-cookie" not in serialized_log
        assert "secret-api-key-val" not in serialized_log

    # 2) follow_redirects=False stops on 302
    redir_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
        json={
            "mode": "http_target",
            "method": "GET",
            "url": "http://127.0.0.1:8080/redirect",
            "follow_redirects": False,
        },
    )
    assert redir_resp.status_code == 200
    assert redir_resp.json()["status_code"] == 302

    # 3) Response body capped at 256KB
    large_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
        json={
            "mode": "http_target",
            "method": "GET",
            "url": "http://127.0.0.1:8080/large",
        },
    )
    assert large_resp.status_code == 200
    large_data = large_resp.json()
    assert large_data["truncated"] is True
    assert len(large_data["body"].encode("utf-8")) == poc_replay_service.MAX_HTTP_RESPONSE_BYTES

    # 4) Sandbox mode rejects static curl template when script_content omitted
    static_err = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
        json={"mode": "sandbox", "script_language": "python"},
    )
    assert static_err.status_code == 400

    # 5) Sandbox mode executes with --network none & hardened provenance
    captured_specs: list[SandboxSpec] = []

    class _MockSandbox:
        def __init__(self, spec: SandboxSpec, root: Path):
            captured_specs.append(spec)
            self.image = spec.image
            self.image_digest = "sha256:abcdef123456"
            self.network_mode = spec.network_mode
            self.written: dict[str, str] = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

        async def write_work_file(self, rel_path: str, content: str | bytes):
            self.written[rel_path] = content.decode() if isinstance(content, bytes) else content

        async def exec(
            self, cmd, workdir="/workspace", timeout=30.0, env=None, max_output_bytes=512_000
        ):
            return ExecResult(
                exit_code=0,
                stdout="SHADOWLENS_VULN_CONFIRMED\n",
                stderr="",
                duration_ms=42,
                timed_out=False,
                truncated=False,
            )

    monkeypatch.setattr(poc_replay_service, "PersistentSandbox", _MockSandbox)
    sb_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{finding.id}/replay",
        json={
            "mode": "sandbox",
            "script_language": "python",
            "script_content": "print('SHADOWLENS_VULN_CONFIRMED')\n",
        },
    )
    assert sb_resp.status_code == 200, sb_resp.text
    sb_data = sb_resp.json()
    assert sb_data["mode"] == "sandbox"
    assert sb_data["ok"] is True
    assert sb_data["exit_code"] == 0
    assert "SHADOWLENS_VULN_CONFIRMED" in sb_data["stdout"]
    assert captured_specs[0].network_mode == "none"
    prov = sb_data["sandbox_provenance"]
    assert prov["network_mode"] == "none"
    assert prov["user"] == "1000:1000"
    assert prov["cap_drop"] == ["ALL"]
    assert prov["security_opt"] == ["no-new-privileges:true"]


async def test_regression_pack_skips_tier_c_static_and_runs_dual_proof_for_dynamic_poc(
    workbench_env, monkeypatch
):
    client = workbench_env["client"]
    session_factory = workbench_env["session_factory"]
    task = workbench_env["task"]
    static_finding = workbench_env["finding"]

    dual_proof_calls: list[dict[str, Any]] = []

    def _fake_dual_proof(workspace_dir, patch_text, poc_script, poc_language="python", **kwargs):
        dual_proof_calls.append(
            {
                "workspace_dir": str(workspace_dir),
                "patch_text": patch_text,
                "poc_script": poc_script,
                "poc_language": poc_language,
            }
        )
        return DualProofResult(
            outcome=OUTCOME_VERIFIED_FIX,
            poc_before_outcome=POC_BEFORE_VULNERABLE,
            poc_after_outcome=POC_AFTER_BLOCKED,
            exit_code=0,
            duration_ms=120,
            summary="PoC reproduced before patch and blocked after patch",
        )

    monkeypatch.setattr(poc_replay_service, "run_dual_proof_verification", _fake_dual_proof)

    # 1) tier_c_static finding with curl template MUST skip Dual-Proof!
    static_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{static_finding.id}/regression-pack",
        json={"verify_in_sandbox": True},
    )
    assert static_resp.status_code == 200, static_resp.text
    static_pack = static_resp.json()
    assert static_pack["language"] == "python"
    assert static_pack["test_filename"].startswith("tests/test_regression_")
    assert static_pack["test_filename"].endswith(".py")
    assert "def test_regression_" in static_pack["test_code"]
    assert "--- a/app/routes.py" in static_pack["fix_diff"]
    assert "## Security Fix:" in static_pack["pr_markdown"]
    assert static_pack["dual_proof_result"] is None
    assert static_pack["dual_proof_skipped_reason"]
    assert "tier_c_static" in static_pack["dual_proof_skipped_reason"]
    assert len(dual_proof_calls) == 0

    # 2) Dynamic tier_b_script finding with executable Python PoC runs Dual-Proof cleanly
    dynamic_finding = AgentFinding(
        id=str(uuid4()),
        task_id=task.id,
        vulnerability_type="command_injection",
        severity="high",
        title="Dynamic verified command injection",
        description="Dynamic script verified.",
        file_path="app/routes.py",
        line_start=9,
        line_end=9,
        function_name="ping",
        status=FindingStatus.VERIFIED,
        is_verified=True,
        verification_tier=VerificationTier.TIER_B_SCRIPT,
        poc_code="import sys\nprint('SHADOWLENS_VULN_CONFIRMED')\nsys.exit(0)\n",
        fix_code=_FIX_DIFF,
        cwe_id="CWE-78",
        finding_metadata={
            "verification_artifact": {
                "kind": "sandbox_executed",
                "not_executed": False,
                "format": "script",
            }
        },
    )
    async with session_factory() as db:
        db.add(dynamic_finding)
        await db.commit()

    dyn_resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/findings/{dynamic_finding.id}/regression-pack",
        json={"verify_in_sandbox": True},
    )
    assert dyn_resp.status_code == 200, dyn_resp.text
    dyn_pack = dyn_resp.json()
    assert len(dual_proof_calls) == 1
    assert dual_proof_calls[0]["poc_language"] == "python"
    assert dyn_pack["dual_proof_skipped_reason"] is None
    assert dyn_pack["dual_proof_result"]["outcome"] == OUTCOME_VERIFIED_FIX
    assert "VERIFIED_FIX" in dyn_pack["pr_markdown"]

    # 3) Multi-language regression test templates & viewer RBAC 403
    for ext, expected_suffix in ((".go", "_test.go"), (".java", "Test.java"), (".ts", ".test.ts")):
        lang_finding = AgentFinding(
            id=str(uuid4()),
            task_id=task.id,
            vulnerability_type="sql_injection",
            severity="high",
            title="SQLi query handler",
            file_path=f"src/handler{ext}",
            line_start=12,
            line_end=14,
            verification_tier=VerificationTier.TIER_C_STATIC,
        )
        pack = await poc_replay_service.build_regression_pack(lang_finding, None)
        assert pack["test_filename"].endswith(expected_suffix)
        assert pack["pr_markdown"]

    workbench_env["set_user"](workbench_env["viewer"])
    assert (
        await client.post(
            f"/api/v1/agent-tasks/{task.id}/findings/{static_finding.id}/regression-pack",
            json={"verify_in_sandbox": False},
        )
    ).status_code == 403
    workbench_env["set_user"](workbench_env["owner"])


async def test_copilot_tools_read_search_trace_and_history_cap(workbench_env, monkeypatch):
    client = workbench_env["client"]
    session_factory = workbench_env["session_factory"]
    task = workbench_env["task"]

    # Pre-seed 39 messages to verify history is strictly bounded at 40 messages
    async with session_factory() as db:
        db_task = await db.get(AgentTask, task.id)
        db_task.audit_plan = {
            "copilot_threads": [
                {"id": f"m-{i}", "thread_id": "t-cap", "role": "user", "content": f"q{i}"}
                for i in range(39)
            ],
            "copilot_active_thread_id": "t-cap",
        }
        await db.commit()

    step = {"i": 0}

    class _ToolAdapter:
        async def complete(self, request):
            step["i"] += 1
            if step["i"] == 1:
                return LLMResponse(
                    content="",
                    tool_calls=[
                        {
                            "id": "c-read",
                            "type": "function",
                            "function": {
                                "name": "read_code",
                                "arguments": json.dumps(
                                    {"file_path": "app/routes.py", "start_line": 7, "end_line": 10}
                                ),
                            },
                        },
                        {
                            "id": "c-search",
                            "type": "function",
                            "function": {
                                "name": "search_code",
                                "arguments": json.dumps({"query": "Popen"}),
                            },
                        },
                        {
                            "id": "c-trace",
                            "type": "function",
                            "function": {
                                "name": "trace_call_chain",
                                "arguments": json.dumps(
                                    {"symbol_name": "ping", "file_path": "app/routes.py"}
                                ),
                            },
                        },
                    ],
                    usage=LLMUsage(prompt_tokens=10, completion_tokens=10, total_tokens=20),
                )
            return LLMResponse(
                content="Verified sink at app/routes.py:9 and sibling at app/diag.py:5.",
                usage=LLMUsage(prompt_tokens=10, completion_tokens=10, total_tokens=20),
            )

    monkeypatch.setattr(
        "app.services.llm.factory.LLMFactory.create_adapter",
        staticmethod(lambda config, **kwargs: _ToolAdapter()),
    )

    resp = await client.post(
        f"/api/v1/agent-tasks/{task.id}/copilot/ask",
        json={"question": "Trace ping and find Popen callers", "allow_sandbox": False},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    tool_names = [t["name"] for t in data["tool_calls"]]
    assert tool_names == ["read_code", "search_code", "trace_call_chain"]
    cited_files = {c["file_path"] for c in data["cited_locations"]}
    assert "app/routes.py" in cited_files
    assert "app/diag.py" in cited_files

    hist = (await client.get(f"/api/v1/agent-tasks/{task.id}/copilot/history")).json()
    assert len(hist["messages"]) == 40
